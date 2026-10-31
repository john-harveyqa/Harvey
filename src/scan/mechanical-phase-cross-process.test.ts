import { execFileSync, spawn } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { GroupCpuMeter } from "../process-group-cpu.js";
import { signalOwnedGroup } from "../process-group-signal.js";

interface ProcessResult {
  phases: Record<string, string>;
  events: string[];
}

// #1333: the child's own deadline outlives the test's, so a timed-out test used to delete the
// fixture under a still-running scan. Every child is owned here: afterEach kills its process group
// and waits for it to close before any fixture is removed.
//
// #1463: a wall-clock window on a CPU-bound child measures host load, not the child (the pair of
// scans took 11.7 s on a quiet host and timed out at 30 s under verify load). A child is bounded by
// CPU progress instead: a process group that gains no CPU for stallMs is hung. Total CPU is NOT a
// bound, because a VM guest charges host contention to the guest as CPU (GitLab #1669). A child that
// spins forever still makes progress, so wallCeilingMs is a backstop far above any healthy run, not a
// measure of speed.
const STALL_MS = 30_000;
const WALL_CEILING_MS = 300_000;
const CPU_SAMPLE_MS = 250;
const live = new Set<{ cancel: () => Promise<void>; closed: Promise<unknown> }>();

interface OwnedOptions { cwd: string; env: NodeJS.ProcessEnv; maxBuffer: number; stallMs?: number; wallCeilingMs?: number; sampleMs?: number }

function runOwned(command: string, args: string[], options: OwnedOptions): Promise<string> {
  const { stallMs = STALL_MS, wallCeilingMs = WALL_CEILING_MS, sampleMs = CPU_SAMPLE_MS } = options;
  const child = spawn(command, args, { cwd: options.cwd, env: options.env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "", stderr = "", failure: Error | undefined;
  const cancel = async (): Promise<void> => {
    if (child.pid) await signalOwnedGroup(child.pid, "SIGKILL");
  };
  const fail = (error: Error): void => { failure ??= error; void cancel(); };
  const meter = new GroupCpuMeter(child.pid ?? 0);
  const started = performance.now();
  let lastProgress = started, sampling = false;
  const sampler = setInterval(() => {
    if (sampling || child.pid === undefined || failure) return;
    sampling = true;
    meter.advance().then((gained) => {
      const now = performance.now();
      if (gained > 0) lastProgress = now;
      if (now - started > wallCeilingMs) fail(new Error(`${command} exceeded its ${wallCeilingMs}ms wall ceiling`));
      else if (now - lastProgress > stallMs) fail(new Error(`${command} made no CPU progress for ${stallMs}ms`));
    }, fail).finally(() => { sampling = false; });
  }, sampleMs);
  child.stdout.on("data", (chunk: Buffer) => { stdout += chunk; if (stdout.length > options.maxBuffer) fail(new Error(`${command} stdout exceeded ${options.maxBuffer} bytes`)); });
  child.stderr.on("data", (chunk: Buffer) => { stderr += chunk; });
  const closed = new Promise<string>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => {
      clearInterval(sampler);
      // A normally exiting leader must not leave descendants behind either.
      cancel().then(() => {
        if (failure) reject(failure);
        else if (code !== 0) reject(new Error(`${command} exited ${code ?? signal}: ${stderr}`));
        else resolve(stdout);
      }, reject);
    });
  });
  const entry = { cancel, closed };
  live.add(entry);
  void closed.finally(() => live.delete(entry)).catch(() => undefined);
  return closed;
}

async function drainOwnedChildren(): Promise<void> {
  const entries = [...live];
  await Promise.all(entries.map((entry) => entry.cancel()));
  await Promise.allSettled(entries.map((entry) => entry.closed));
}

describe("mechanical phase cache across real process and checkout boundaries (#1864)", () => {
  const dirs: string[] = [];
  afterEach(async () => {
    await drainOwnedChildren();
    dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }));
  });

  it("cancels and drains an owned child before its fixture is removed (#1333)", async () => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-phase-process-drain-"));
    dirs.push(fixture);
    const pending = runOwned(process.execPath, ["-e", "process.stdout.write('started'); setInterval(() => {}, 1000);"], { cwd: fixture, env: process.env, maxBuffer: 1024 });
    pending.catch(() => undefined);
    expect(live.size).toBe(1);
    const outcome = await Promise.race([drainOwnedChildren().then(() => "drained"), new Promise((done) => setTimeout(() => done("still running"), 3_000))]);
    expect(outcome).toBe("drained");
    expect(live.size).toBe(0);
    await expect(pending).rejects.toThrow(/exited SIGKILL/);
  });

  const spin = (ms: number): string[] => ["-e", `const end = process.cpuUsage().user + ${ms * 1000}; while (process.cpuUsage().user < end); console.log("done")`];
  const bounded = (args: string[], bound: Partial<OwnedOptions>): Promise<string> => runOwned(process.execPath, args, { cwd: process.cwd(), env: process.env, maxBuffer: 1024, ...bound });

  it("stops a child that makes no CPU progress (#1463)", async () => {
    await expect(bounded(["-e", "setInterval(() => {}, 1000)"], { stallMs: 1_500 })).rejects.toThrow(/no CPU progress/);
  });

  it("stops a child that spins past the wall ceiling (#1463)", async () => {
    await expect(bounded(spin(60_000), { stallMs: 5_000, wallCeilingMs: 1_000 })).rejects.toThrow(/wall ceiling/);
  });

  it("lets a child that is slow but still computing finish (#1463)", async () => {
    // About 1.5 s of CPU against a 1 s stall window: the child keeps gaining CPU, so it outlives the
    // window and is never cut off. Wall time is not asserted.
    await expect(bounded(spin(1_500), { stallMs: 1_000 })).resolves.toMatch(/done/);
  });

  it("misses cold, then hits every deterministic phase from a separate process at a different checkout path", async () => {
    const fixture = mkdtempSync(join(tmpdir(), "harvey-phase-process-"));
    dirs.push(fixture);
    const repoA = join(fixture, "checkout-a");
    const repoB = join(fixture, "checkout-b");
    symlinkSync(process.cwd(), repoA, "dir");
    symlinkSync(process.cwd(), repoB, "dir");
    const target = join(fixture, "target");
    const cacheDir = join(fixture, "cache");
    const binDir = join(fixture, "bin");
    mkdirSync(binDir);
    const semgrep = join(binDir, "semgrep");
    writeFileSync(semgrep, '#!/bin/sh\nprintf \'%s\\n\' \'{"version":"fixture","results":[],"errors":[],"paths":{"scanned":[],"skipped":[]}}\'\n');
    chmodSync(semgrep, 0o755);
    mkdirSync(join(target, "src"), { recursive: true });
    writeFileSync(join(target, "package.json"), `${JSON.stringify({ name: "phase-process-fixture", private: true })}\n`);
    writeFileSync(join(target, "src", "route.ts"), "export function route(tenantId: string) { console.log(tenantId); return { tenantId }; }\n");
    execFileSync("git", ["init", "-q", target]);
    execFileSync("git", ["-C", target, "config", "user.email", "phase-cache@example.test"]);
    execFileSync("git", ["-C", target, "config", "user.name", "Phase Cache Test"]);
    execFileSync("git", ["-C", target, "add", "."]);
    execFileSync("git", ["-C", target, "commit", "-qm", "fixture"]);

    const registries = Array.from({ length: 6 }, (_, index) => {
      const registry = join(fixture, `fixed-registry-${index + 1}.yml`);
      writeFileSync(registry, [
        "rules:",
        `  - id: phase-cache-cross-process-${index + 1}`,
        "    languages: [typescript]",
        "    message: fixed local registry control",
        "    severity: WARNING",
        "    pattern: console.log(...)",
        "",
      ].join("\n"));
      return registry;
    });

    const runner = join(fixture, "run-phase-cache.mts");
    const identityModule = pathToFileURL(join(process.cwd(), "src", "scan", "mechanical-phase-identity.ts")).href;
    const cacheModule = pathToFileURL(join(process.cwd(), "src", "scan", "mechanical-phase-cache.ts")).href;
    const mechanicalModule = pathToFileURL(join(process.cwd(), "src", "scan", "mechanical.ts")).href;
    writeFileSync(runner, `
import { buildMechanicalPhaseCache } from ${JSON.stringify(identityModule)};
import { resolveGitTree } from ${JSON.stringify(cacheModule)};
import { runMechanicalScanDetailed } from ${JSON.stringify(mechanicalModule)};
const [repoRoot, cacheDir, target, ...registries] = process.argv.slice(2);
async function main(): Promise<void> {
  const events: string[] = [];
  const phaseCache = buildMechanicalPhaseCache({
    repoRoot,
    cacheDir,
    mode: "read-write",
    targetRevision: "fixed-target-revision",
    targetTree: resolveGitTree(target),
    optionIdentity: JSON.stringify({ skipNetworkChecks: true, skipBundleScan: true }),
    registryPackIdentity: { identity: "fixed-local-registry-v1", files: registries },
    onEvent: (message) => events.push(message),
  });
  // This test isolates whole-phase transport across processes. Family partitioning has its own
  // cross-checks; keeping it enabled here would launch twelve redundant Semgrep child processes.
  delete phaseCache.semgrepFamilies;
  const result = await runMechanicalScanDetailed({
    dir: target,
    skipNetworkChecks: true,
    skipBundleScan: true,
    phaseCache,
  });
  console.log("PHASE_PROCESS_RESULT=" + JSON.stringify({ phases: Object.fromEntries(result.phases.map((phase) => [phase.phase, phase.cache])), events }));
}
void main();
`);

    const run = async (repoRoot: string): Promise<ProcessResult> => {
      const output = await runOwned(process.execPath, ["--import", "tsx", runner, repoRoot, cacheDir, target, ...registries], {
        cwd: process.cwd(),
        env: { ...process.env, NO_COLOR: "1", PATH: `${binDir}:${process.env.PATH ?? ""}` },
        maxBuffer: 1024 * 1024 * 8,
      });
      const marker = output.split("\n").find((line) => line.startsWith("PHASE_PROCESS_RESULT="));
      if (!marker) throw new Error(`child process emitted no phase result: ${output}`);
      return JSON.parse(marker.slice("PHASE_PROCESS_RESULT=".length)) as ProcessResult;
    };

    const cold = await run(repoA);
    const warm = await run(repoB);
    expect(cold.phases).toMatchObject({ semgrep: "miss", configuration: "miss", "structural-ast": "miss" });
    expect(warm.phases).toMatchObject({ semgrep: "hit", configuration: "hit", "structural-ast": "hit" });
    expect(warm.events.filter((event) => event.startsWith("CACHE HIT"))).toHaveLength(3);
  }, 2 * WALL_CEILING_MS + 60_000);
});

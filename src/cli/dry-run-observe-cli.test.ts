// GitLab #1036: the shipping red line of the daily observation job, tested where it lives. The
// scheduled job runs `dry-run.ts --observe-live-osv`; its only alert is a non-zero exit whose
// stderr names the advisory (acceptance verifier of MR !100: the vitest cases called generateDryRun,
// which never exits, so the exit decision in main() had no test). The real CLI is spawned with the
// four scanner binaries replaced by scripts on PATH, as src/cli/dry-run-registry-input-cli.test.ts
// does; the fake osv-scanner answers from FAKE_OSV_ADVISORY, so "the database moved" is one env change.
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CpuBoundKind } from "../process-group-cpu.js";
import { startCpuBoundedChild } from "./cpu-bound-child-test-support.js";
import { waitUntilGone } from "./wait-until-gone-test-support.js";

const REPO = realpathSync(resolve(import.meta.dirname, "../.."));
const SNAPSHOT_CLI = join(REPO, "src/cli/dry-run-advisory-snapshot.ts");
const DRY_RUN_CLI = join(REPO, "src/cli/dry-run.ts");

function fakeBinaries(dir: string): string {
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const write = (name: string, body: string): void => { writeFileSync(join(bin, name), body); chmodSync(join(bin, name), 0o755); };
  write("semgrep", `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === "--version") { process.stdout.write("1.173.0\\n"); process.exit(0); }
process.stdout.write(JSON.stringify({ version: "1.173.0", results: [], errors: [], paths: { scanned: [], skipped: [] }, skipped_rules: [], time: { rules: [], fixpoint_timeouts: [] } }));
`);
  write("trufflehog", `#!/usr/bin/env node
if (process.argv[2] === "--version") process.stdout.write("trufflehog 3.97.0\\n");
`);
  write("gitleaks", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2);
if (args[0] === "--version") process.stdout.write("8.30.1\\n"); else fs.writeFileSync(args[args.indexOf("--report-path") + 1], "[]");
`);
  // One resolved package per lockfile; the advisory on it comes from the environment.
  write("osv-scanner", `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args[0] === "--version") { process.stdout.write("osv-scanner version: fake\\n"); process.exit(0); }
const lock = args[args.indexOf("--lockfile") + 1];
const id = process.env.FAKE_OSV_ADVISORY;
const advisory = id ? { groups: [{ ids: [id], max_severity: "7.5" }], vulnerabilities: [{ id, summary: "chosen " + id, details: "chosen " + id + ".", aliases: [], affected: [{ package: { name: "chosen", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }], references: [], database_specific: { severity: "HIGH" } }] } : {};
process.stdout.write(JSON.stringify({ results: [{ source: { path: lock }, packages: [{ package: { name: "chosen", version: "1.0.0", ecosystem: "npm" }, ...advisory }] }] }));
process.exit(id ? 1 : 0);
`);
  return bin;
}

function fixtureTarget(dir: string): string {
  const target = join(dir, "target");
  mkdirSync(join(target, "supabase/migrations"), { recursive: true });
  writeFileSync(join(target, "index.ts"), "export const healthy = true;\n");
  writeFileSync(join(target, "supabase/migrations/001.sql"), "CREATE TABLE public.items (id uuid PRIMARY KEY, email text);\n");
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "observe-fixture", version: "1.0.0", dependencies: { chosen: "1.0.0" } }));
  writeFileSync(join(target, "package-lock.json"), JSON.stringify({ name: "observe-fixture", lockfileVersion: 3, packages: { "": { name: "observe-fixture" }, "node_modules/chosen": { version: "1.0.0" } } }));
  return target;
}

interface ChildResult { code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; killed: CpuBoundKind | null; cpuMs: number }

// GitLab #1668 (#1408 class): a fixed 12 s wall deadline measured the host, not the child. Both CLIs
// spend their time loading the tsx module graph, so a loaded host stretches them several-fold. A child
// is hung when its process group gains no CPU for STALL_MS; one that keeps computing, however slowly,
// is never cut off. Total CPU is NOT a bound (a VM guest charges host contention as CPU, #1669).
// WALL_CEILING_MS is only a backstop against a child that spins forever.
const STALL_MS = 30_000;
const WALL_CEILING_MS = 180_000;
const CPU_SAMPLE_MS = 250;
// A case holds at most one spawn; its own timeout must outlast the backstop, or vitest's 30 s default
// would reintroduce the wall deadline this file just removed.
const TEST_MS = WALL_CEILING_MS + 60_000;

function runBounded(nodeArgs: string[], env: Record<string, string>, bounds: { stallMs?: number; wallCeilingMs?: number } = {}): Promise<ChildResult> {
  const { stallMs = STALL_MS, wallCeilingMs = WALL_CEILING_MS } = bounds;
  return startCpuBoundedChild({
    command: process.execPath, args: nodeArgs, cwd: REPO, env: { ...process.env, ...env }, stallMs, wallCeilingMs, sampleMs: CPU_SAMPLE_MS,
  }).result;
}

const run = (cli: string, args: string[], env: Record<string, string>): Promise<ChildResult> => runBounded(["--import", "tsx", cli, ...args], env);

let root: string;
let target: string;
let bin: string;
let manifest: string;
const env = (advisory: string): Record<string, string> => ({ PATH: `${bin}:${process.env.PATH ?? ""}`, FAKE_OSV_ADVISORY: advisory });

// One fixture and ONE capture for the file: the capture's answer is identical for every case, and each
// spawn is a full tsx module-graph load, the dominant cost here (three loads instead of four).
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "harvey-dry-run-observe-cli-"));
  target = fixtureTarget(root);
  bin = fakeBinaries(root);
  manifest = join(root, "snapshot", "calibration-snapshot.json");
  const captured = await run(SNAPSHOT_CLI, ["--target", target, "--out", manifest], env("GHSA-aaaa-bbbb-cccc"));
  expect(captured.killed, `capture stopped for ${captured.killed}: ${captured.stderr}`).toBeNull();
  expect(captured.code, captured.stderr).toBe(0);
  expect(existsSync(manifest)).toBe(true);
}, TEST_MS);
afterAll(() => rmSync(root, { recursive: true, force: true }));

function observe(name: string, advisory: string): { receipt: string; family: string; result: Promise<ChildResult> } {
  const receipt = join(root, name, "observation.json"), family = join(root, name, "live-family");
  return { receipt, family, result: run(DRY_RUN_CLI, ["--target", target, "--out", family, "--osv-snapshot", manifest, "--observe-live-osv", receipt], env(advisory)) };
}

describe("dry-run --observe-live-osv exit code (GitLab #1036)", () => {
  it("exits 0 with an `equal` receipt when the live database matches the capture", async () => {
    const { receipt, result } = observe("unchanged", "GHSA-aaaa-bbbb-cccc");
    const unchanged = await result;
    expect(unchanged.killed, `observe stopped for ${unchanged.killed}: ${unchanged.stderr}`).toBeNull();
    expect(unchanged.signal).toBeNull();
    expect(unchanged.code, unchanged.stderr).toBe(0);
    expect((JSON.parse(readFileSync(receipt, "utf8")) as { comparison: { status: string } }).comparison.status).toBe("equal");
    expect(unchanged.stdout).toMatch(/Live OSV observation \(equal\)/);
  }, TEST_MS);

  it("exits 1 and names the advisory on stderr when the live database would change a delivered row", async () => {
    const { receipt, family, result } = observe("moved", "GHSA-dddd-eeee-ffff");
    const moved = await result;
    expect(moved.killed, `observe stopped for ${moved.killed}: ${moved.stderr}`).toBeNull();
    expect(moved.signal).toBeNull();
    expect(moved.code).toBe(1);
    expect(moved.stderr).toMatch(/Live OSV advisories moved against the committed snapshot/);
    expect(moved.stderr).toContain("DEP-OSV-GHSA-dddd-eeee-ffff-chosen@1.0.0");
    expect(moved.stderr).toContain("DEP-OSV-GHSA-aaaa-bbbb-cccc-chosen@1.0.0");
    // The receipt and the live-built family are still written: the alert carries its evidence.
    expect((JSON.parse(readFileSync(receipt, "utf8")) as { comparison: { status: string } }).comparison.status).toBe("finding-change");
    expect(existsSync(join(family, "findings.json"))).toBe(true);
  }, TEST_MS);
});

// The bound itself: it must fail a child that is genuinely stuck, and must not fail a slow one.
describe("child bound (GitLab #1668)", () => {
  it("kills a child that stops making CPU progress, naming the stall", async () => {
    const hung = await runBounded(["-e", "setInterval(() => {}, 1000)"], {}, { stallMs: 1_500 });
    expect(hung.killed).toBe("cpu-stall");
    expect(hung.signal).toBe("SIGKILL");
  }, TEST_MS);

  // A leader that starts one grandchild running `body`, reports its pid on stdout, then idles.
  const withGrandchild = (body: string): string => `const child = require('node:child_process').spawn(process.execPath, ['-e', ${JSON.stringify(body)}], { stdio: 'ignore' }); process.stdout.write(String(child.pid) + '\\n'); setInterval(() => {}, 1000)`;
  // The group kill is asynchronous: wait for the grandchild to be gone instead of probing the instant the leader is.
  // The bound is generous (load only lengthens the wait) and a grandchild that survives is killed at it (GitLab #2050).
  const GONE_MS = 20_000;
  const grandchildPid = (result: ChildResult): number => Number(result.stdout.split("\n")[0]);
  // A child killed before it printed its pid parses to 0 (or NaN): that is a failed row, never a pid to wait on or signal.
  const expectGrandchildGone = async (result: ChildResult): Promise<void> => {
    const pid = grandchildPid(result);
    expect(pid, `no grandchild pid in the child's output: ${JSON.stringify(result.stdout)}`).toBeGreaterThan(1);
    expect(await waitUntilGone(pid, { timeoutMs: GONE_MS }), `grandchild ${pid} still running ${GONE_MS} ms after the group kill`).toBe(true);
  };

  it("kills a child hung inside a grandchild, because the group is what is measured, and the grandchild is gone", async () => {
    const hung = await runBounded(["-e", withGrandchild("setInterval(() => {}, 1000)")], {}, { stallMs: 1_500 });
    expect(hung.killed).toBe("cpu-stall");
    await expectGrandchildGone(hung);
  }, TEST_MS);

  // #1684: both processes of the control above idle, so a meter that read the leader alone passed it too.
  // Here the leader idles and ONLY the grandchild spins: leader-only measurement sees no progress and
  // calls a stall; the group's measurement sees the grandchild, so only the wall ceiling can end it.
  it("does not call an idle leader with a CPU-spinning grandchild stalled", async () => {
    const spinning = await runBounded(["-e", withGrandchild("for (;;);")], {}, { stallMs: 1_500, wallCeilingMs: 6_000 });
    expect(spinning.killed).toBe("wall-ceiling");
    expect(spinning.cpuMs).toBeGreaterThan(1_500);
    await expectGrandchildGone(spinning);
  }, TEST_MS);

  it("kills a child that spins forever at the wall backstop", async () => {
    const spinning = await runBounded(["-e", "for (;;);"], {}, { wallCeilingMs: 1_000 });
    expect(spinning.killed).toBe("wall-ceiling");
    expect(spinning.signal).toBe("SIGKILL");
  }, TEST_MS);

  it("lets a child that is slow but still computing finish: it reads CPU progress, not wall time", async () => {
    // ~2.5 s of CPU against a 1 s stall window. A wall deadline of that size would have killed it.
    const slow = await runBounded(["-e", "const end = process.cpuUsage().user + 2_500_000; while (process.cpuUsage().user < end); console.log('done')"], {}, { stallMs: 1_000 });
    expect(slow.killed).toBeNull();
    expect(slow.code).toBe(0);
    expect(slow.stdout).toMatch(/done/);
  }, TEST_MS);
});

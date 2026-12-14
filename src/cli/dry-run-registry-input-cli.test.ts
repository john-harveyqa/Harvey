import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { createCpuBoundJudge, GroupCpuMeter } from "../process-group-cpu.js";
import { signalOwnedGroup } from "../process-group-signal.js";
import { REGISTRY_PACKS, registryPackIdentity } from "../scan/semgrep.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const ARTIFACTS = ["findings.json", "pii-data-map.json", "scorecard.json", "findings-report.json", "artifact-family.json"] as const;
const temporary: string[] = [];
const invocations = new Map<() => void, Promise<ChildResult>>();
let cleanupFailure: Error | undefined;
const READY = "harvey-dry-run-child-ready\n";
const IMPORTED = "\u0001harvey-dry-run-imported\n";

async function cleanupChildren(): Promise<void> {
  const pending = [...invocations];
  for (const [abort] of pending) abort();
  const results = await Promise.allSettled(pending.map(([, result]) => result));
  // Consumed, not sticky: a failure is reported by the test it happened in. Left set, one event
  // failed every later test in the file and read as seven defects on main (#1395).
  const failure = cleanupFailure;
  cleanupFailure = undefined;
  if (failure || results.some((result) => result.status === "rejected")) {
    const retained = temporary.splice(0);
    throw new Error(`dry-run child cleanup did not settle; fixtures retained: ${retained.join(", ")}${failure ? ` (${failure.message})` : ""}`);
  }
  temporary.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true }));
}

afterEach(cleanupChildren);

function temp(name: string): string {
  const path = mkdtempSync(join(tmpdir(), name));
  temporary.push(path);
  return path;
}

function registry(dir: string, suffix = "a"): string {
  const body = `rules:\n  - id: fixture-${suffix}\n    message: fixture\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n`;
  const identity = registryPackIdentity(REGISTRY_PACKS.map((pack) => ({ pack, body })));
  const packDir = join(dir, "registry-packs", identity);
  mkdirSync(packDir, { recursive: true });
  const digest = createHash("sha256").update(body).digest("hex");
  const files = REGISTRY_PACKS.map((pack, ordinal) => {
    const name = `${ordinal}-${pack.replaceAll("/", "-")}.yml`;
    writeFileSync(join(packDir, name), body);
    return { ordinal, name, bytes: Buffer.byteLength(body), sha256: digest, bodyBase64: Buffer.from(body).toString("base64") };
  });
  writeFileSync(join(dir, "registry-packs", "current.json"), `${JSON.stringify({ schema: 1, identity })}\n`);
  writeFileSync(join(dir, "receipt.json"), `${JSON.stringify({ schema: 1, aggregateSha256: identity, files })}\n`);
  return identity;
}

function target(dir: string): string {
  const target = join(dir, "arbitrary-target");
  mkdirSync(join(target, "supabase", "migrations"), { recursive: true });
  writeFileSync(join(target, "index.ts"), "export const healthy = true;\n");
  writeFileSync(join(target, "supabase", "migrations", "001.sql"), "CREATE TABLE public.items (id uuid PRIMARY KEY, email text);\n");
  writeFileSync(join(target, "package.json"), JSON.stringify({ name: "tiny-registry-control", version: "1.0.0" }));
  writeFileSync(join(target, "package-lock.json"), JSON.stringify({ name: "tiny-registry-control", lockfileVersion: 3, packages: { "": { name: "tiny-registry-control" }, "node_modules/tiny-dep": { version: "1.0.0" } } }));
  return target;
}

function binaries(dir: string): { bin: string; log: string } {
  const bin = join(dir, "bin");
  const log = join(dir, "tools.log");
  mkdirSync(bin);
  writeFileSync(log, "");
  const write = (name: string, body: string) => {
    const path = join(bin, name);
    writeFileSync(path, body);
    chmodSync(path, 0o755);
  };
  write("semgrep", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2);
fs.appendFileSync(process.env.FAKE_TOOL_LOG, "semgrep " + args.join(" ") + "\\n");
if (args[0] === "--version") { process.stdout.write("1.173.0\\n"); process.exit(0); }
const configs = args.flatMap((arg, i) => arg === "--config" ? [args[i + 1]] : []); if (configs.length) { const observed = configs.map((file) => { const body = fs.readFileSync(file, "utf8"); return require("node:crypto").createHash("sha256").update(body).digest("hex") + ":" + ((body.match(/id:\\s*([^\\s]+)/) || ["", "no-fixture-marker"])[1]); }); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "semgrep-" + (args.includes("--time") ? "producer" : "parser") + " " + observed.join(",") + "\\n"); }
if (args[0] === "scan") { if (configs.some((file) => file.startsWith("p/"))) { const result = require("node:child_process").spawnSync("curl", ["--output", require("node:path").join(require("node:os").tmpdir(), "endpoint-b.yml"), "https://semgrep.dev/c/p/typescript"], { encoding: "utf8" }); if (result.status !== 0) process.exit(result.status ?? 98); } else if (configs.length !== 6 || configs.some((file) => !/^rules:/m.test(fs.readFileSync(file, "utf8")))) process.exit(2); }
process.stdout.write(JSON.stringify({ version: "1.173.0", results: [], errors: [], paths: { scanned: [], skipped: [] }, skipped_rules: [], time: { rules: [], fixpoint_timeouts: [] } }));
`);
  write("trufflehog", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "trufflehog " + args.join(" ") + "\\n"); if (args[0] === "--version") process.stdout.write("trufflehog 3.97.0\\n");
`);
  write("gitleaks", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "gitleaks " + args.join(" ") + "\\n"); if (args[0] === "--version") process.stdout.write("8.30.1\\n"); else { const report = args[args.indexOf("--report-path") + 1]; fs.writeFileSync(report, "[]"); }
`);
  write("osv-scanner", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "osv-scanner " + args.join(" ") + "\\n"); if (args[0] === "--version") process.stdout.write("osv-scanner version: 2.3.8\\n"); else { const lock = args[args.indexOf("--lockfile") + 1]; process.stdout.write(JSON.stringify({ results: [{ source: { path: lock }, packages: [{ package: { name: "tiny-dep", version: "1.0.0", ecosystem: "npm" }, groups: [], vulnerabilities: [] }] }] })); }
`);
  write("curl", `#!/usr/bin/env node
const fs = require("node:fs"); const args = process.argv.slice(2); fs.appendFileSync(process.env.FAKE_TOOL_LOG, "curl " + args.join(" ") + "\\n"); if (process.env.FAKE_CURL_MODE === "fail") process.exit(97); const output = args[args.indexOf("--output") + 1]; fs.writeFileSync(output, process.env.FAKE_CURL_BODY); process.stdout.write("200");
`);
  return { bin, log };
}

interface ChildResult {
  pid: number | undefined; code: number | null; signal: NodeJS.Signals | null; stdout: string; stderr: string; heartbeats: number;
  readyAfterMs: number | null; elapsedMs: number; timeoutPhase: "startup" | "work" | "cleanup" | null;
  importedAfterMs: number | null; cpuMs: number | null;
}

// #1395: a fixed post-readiness window measured host contention, not the CLI. On the GitLab runner
// (a 4-vCPU colima VM sharing this Mac with sweep agents) the same green run took 3.6-4.4s on an
// idle host and was SIGTERMed at 8.2s on a busy one, `readyAfterMs` 142, so other jobs decided the
// verdict (~/.cache/claude-raw-logs/Harvey/2026-10-16-mr9-failed{2,3,4}.log). MEASURED 2026-10-16
// locally, where the time goes: the child is CPU-bound with its event loop blocked. `import()` of
// dry-run.ts resolves at 95-98% of the run (module loading plus main's synchronous start: 1.35-1.38s
// CPU of 1.65-1.85s wall with an explicit snapshot, 2.61-2.62s CPU of 2.50-2.69s wall with the
// committed carrier, whose receipt validation is the extra ~1.2s), and a child-side timer fired
// once per run. So neither a wall window nor child heartbeats can tell slow from stuck.
//
// In `cpuProgress` mode `workMs` is the longest STALL allowed: a window in which the child's own CPU
// time does not advance. A CPU-starved run keeps advancing, only more slowly, so it is never cut
// off for running on a busy host; a child waiting on something that never answers (the network
// this file exists to keep away) stops advancing and is terminated in the `work` phase. A child
// spinning forever keeps advancing: the test's own deadline fails it, and afterEach's cleanup
// terminates it and logs its receipt. Fixed mode stays for the boundary controls below.
interface ChildBounds {
  startupMs: number; workMs: number; cpuProgress?: boolean;
  /** Injected only by the late-sample control below; production runs read the child's process group. */
  cpuSample?: ConstructorParameters<typeof GroupCpuMeter>[1]; acknowledgeMs?: number;
}
const CPU_SAMPLE_MS = 250;

function runChild(args: string[], cwd: string, env: NodeJS.ProcessEnv, bounds: ChildBounds = { startupMs: 15_000, workMs: 8_000 }): Promise<ChildResult> {
  if (process.platform === "win32") throw new Error("dry-run fixture process groups require Linux or macOS");
  const child = spawn(process.execPath, args, { cwd, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  const started = performance.now();
  let stdout = "", stderr = "", heartbeats = 0;
  let firstStdoutAt: number | null = null;
  let readyAt: number | null = null;
  let importedAt: number | null = null, meter: GroupCpuMeter | null = null;
  let sampler: NodeJS.Timeout | undefined;
  let timeoutPhase: ChildResult["timeoutPhase"] = null;
  let force: NodeJS.Timeout | undefined, acknowledgement: NodeJS.Timeout | undefined;
  // #1333: a signal that fails is a failed receipt, never an exception thrown out of a timer or the
  // close handler, which left the run's promise pending and cascaded through the file.
  let signalFailure: Error | undefined;
  const signalGroup = async (signal: NodeJS.Signals): Promise<void> => {
    if (!child.pid) return;
    try { await signalOwnedGroup(child.pid, signal); }
    catch (error) { signalFailure ??= new Error(`dry-run child group ${signal} failed: ${String(error)}`, { cause: error }); }
  };
  let rejectRun!: (error: Error) => void;
  // Set once finish() has cleared every timer. Nothing may arm a timer or signal the group after it:
  // a closed child has no deadline left to miss (#1395).
  let settled = false;
  const terminate = (phase: NonNullable<ChildResult["timeoutPhase"]>): void => {
    if (timeoutPhase !== null || settled) return;
    timeoutPhase = phase;
    void signalGroup("SIGTERM");
    force = setTimeout(() => void signalGroup("SIGKILL"), 500);
    acknowledgement = setTimeout(() => {
      cleanupFailure = new Error(`dry-run ${phase} termination did not acknowledge close; fixtures retained`);
      child.stdout.destroy(); child.stderr.destroy(); child.unref();
      void finish().finally(() => rejectRun(cleanupFailure!));
    }, bounds.acknowledgeMs ?? 1_500);
  };
  let deadline = setTimeout(() => terminate("startup"), bounds.startupMs);
  const heartbeat = setInterval(() => { heartbeats += 1; }, 25);
  const abort = (): void => terminate("cleanup");
  const finish = async (): Promise<void> => {
    settled = true;
    clearInterval(heartbeat); clearInterval(sampler); clearTimeout(deadline); clearTimeout(force); clearTimeout(acknowledgement);
    await signalGroup("SIGKILL");
    invocations.delete(abort);
  };
  const result = new Promise<ChildResult>((resolveRun, reject) => {
    rejectRun = reject;
    child.stdout.on("data", (chunk: Buffer) => {
      firstStdoutAt ??= performance.now();
      stdout += chunk;
      if (readyAt === null && timeoutPhase === null && stdout.startsWith(READY)) {
        readyAt = firstStdoutAt;
        clearTimeout(deadline);
        if (bounds.cpuProgress) {
          // The group's CPU bounds the work (GitLab #1684): a stall of workMs, called only at a successful read,
          // replaces the wall deadline. The judge is the one shared with runGuardCommand.
          const groupMeter = meter = new GroupCpuMeter(child.pid ?? 0, bounds.cpuSample);
          const judge = createCpuBoundJudge({
            limits: { budgetMs: Number.POSITIVE_INFINITY, stallMs: bounds.workMs, wallCeilingMs: Number.POSITIVE_INFINITY }, meter: groupMeter,
            live: () => !settled && timeoutPhase === null, onBound: () => terminate("work"),
          });
          sampler = setInterval(() => { void judge.tick(); }, CPU_SAMPLE_MS);
        } else deadline = setTimeout(() => terminate("work"), Math.max(0, bounds.workMs - (performance.now() - readyAt)));
      }
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk;
      if (importedAt === null && stderr.includes(IMPORTED)) importedAt = performance.now();
    });
    child.once("error", (error) => { void finish().finally(() => reject(error)); });
    child.once("close", async (code, signal) => {
      await finish();
      if (signalFailure) { reject(signalFailure); return; }
      const receipt = {
        pid: child.pid, code, signal, heartbeats, readyAfterMs: readyAt === null ? null : readyAt - started,
        importedAfterMs: importedAt === null ? null : importedAt - started, cpuMs: meter === null ? null : meter.total, elapsedMs: performance.now() - started, timeoutPhase,
      };
      console.info(`dry-run child ${JSON.stringify(receipt)}`);
      resolveRun({ ...receipt, stdout: stdout.startsWith(READY) ? stdout.slice(READY.length) : stdout, stderr: stderr.replaceAll(IMPORTED, "") });
    });
  });
  invocations.set(abort, result);
  return result;
}

async function runCli(repo: string, targetDir: string, registryDir: string | undefined, outDir: string, bin: string, log: string, curlMode = "serve-b"): Promise<ChildResult> {
  const canonicalRepo = realpathSync(repo);
  const cli = join(canonicalRepo, "src", "cli", "dry-run.ts");
  const bootstrap = join(temp("harvey-dry-run-bootstrap-"), "bootstrap.mjs");
  // The flushed marker precedes every shipping import and all main work, including quiet scans.
  // IMPORTED marks where module loading and main's synchronous start end (#1395's attribution).
  writeFileSync(bootstrap, `import { pathToFileURL } from "node:url";\nawait new Promise((done) => process.stdout.write(${JSON.stringify(READY)}, done));\nprocess.argv[1] = ${JSON.stringify(cli)};\ntry { await import(pathToFileURL(process.argv[1]).href); process.stderr.write(${JSON.stringify(IMPORTED)}); } catch (error) { console.error(error); process.exitCode = 98; }\n`);
  const args = ["--import", "tsx", bootstrap, "--target", targetDir, ...(registryDir ? ["--semgrep-registry-dir", registryDir] : []), "--out", outDir];
  // GitLab #2422: Semgrep and TruffleHog children get a built environment, so the stand-ins' own variables reach them
  // through the operator's passthrough list, as any variable an operator wants a scanner to see does.
  const result = await runChild(args, canonicalRepo, { ...process.env, PATH: `${bin}:${process.env.PATH ?? ""}`, HARVEY_CLIENT_ENV_PASSTHROUGH: "FAKE_TOOL_LOG,FAKE_CURL_MODE,FAKE_CURL_BODY", FAKE_TOOL_LOG: log, FAKE_CURL_MODE: curlMode, FAKE_CURL_BODY: "rules:\n  - id: endpoint-b\n    message: b\n    severity: WARNING\n    languages: [typescript]\n    pattern: $X\n" }, { startupMs: 15_000, workMs: 8_000, cpuProgress: true });
  if (result.readyAfterMs === null || result.timeoutPhase !== null || result.signal !== null || (result.code !== 0 && result.code !== 1)) {
    throw new Error(`dry-run CLI did not complete its shipping bootstrap: ${JSON.stringify(result)}`);
  }
  return result;
}


interface DescendantRecord { pid: number; ppid: number; pgid: number }

function resistantTree(record: string): string {
  const descendant = `process.on("SIGTERM", () => {}); const fs = require("node:fs"); const cp = require("node:child_process"); fs.writeFileSync(${JSON.stringify(record + ".tmp")}, JSON.stringify({ pid: process.pid, ppid: process.ppid, pgid: Number(cp.execFileSync("ps", ["-o", "pgid=", "-p", String(process.pid)], { encoding: "utf8", timeout: 1000 }).trim()) })); fs.renameSync(${JSON.stringify(record + ".tmp")}, ${JSON.stringify(record)}); process.send("ready"); setInterval(() => {}, 1000);`;
  return `process.on("SIGTERM", () => {}); const child = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(descendant)}], { stdio: ["ignore", "inherit", "inherit", "ipc"] }); child.once("message", () => process.stdout.write(${JSON.stringify(READY)})); setInterval(() => {}, 1000);`;
}

function isRunning(pid: number): boolean {
  try {
    return !execFileSync("ps", ["-o", "stat=", "-p", String(pid)], { encoding: "utf8", timeout: 1_000 }).trim().startsWith("Z");
  } catch (error) {
    if ((error as { status?: number }).status === 1) return false;
    throw error;
  }
}

// The writer publishes the record by rename, so an existing file is complete. The retry on a parse
// failure is for a writer that does not (GitLab#2940: the reader won the race against a plain write).
async function descendantRecord(path: string, timeoutMs = 3_000): Promise<DescendantRecord> {
  const deadline = performance.now() + timeoutMs;
  let last = "the file never appeared";
  for (;;) {
    if (existsSync(path)) {
      try { return JSON.parse(readFileSync(path, "utf8")) as DescendantRecord; }
      catch (error) { last = (error as Error).message; }
    }
    if (performance.now() >= deadline) throw new Error(`descendant record ${path} not readable within ${timeoutMs} ms: ${last}`);
    await new Promise((done) => setTimeout(done, 20));
  }
}

async function expectStopped(pid: number): Promise<void> {
  const deadline = performance.now() + 1_000;
  while (isRunning(pid) && performance.now() < deadline) await new Promise((done) => setTimeout(done, 20));
  expect(isRunning(pid), `owned descendant ${pid} is still running`).toBe(false);
}

function stopOwned(record: string): void {
  if (!existsSync(record)) return;
  const { pid } = JSON.parse(readFileSync(record, "utf8")) as DescendantRecord;
  stopOwnedPid(pid);
}

function stopOwnedPid(pid: number): void {
  try { process.kill(pid, "SIGKILL"); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
}

describe("dry-run child startup and work boundaries", () => {
  it("waits out a record that exists but is not yet written, and names the path when it never completes", async () => {
    const root = temp("harvey-dry-run-record-race-"); const record = join(root, "descendant.json");
    writeFileSync(record, "");
    const reading = descendantRecord(record);
    // The reader polls every 20 ms: by now it has seen the empty file (the old reader had already thrown).
    await new Promise((done) => setTimeout(done, 100));
    writeFileSync(record, JSON.stringify({ pid: 1, ppid: 2, pgid: 3 }));
    await expect(reading).resolves.toEqual({ pid: 1, ppid: 2, pgid: 3 });
    writeFileSync(record, "");
    await expect(descendantRecord(record, 100)).rejects.toThrow(`descendant record ${record} not readable within 100 ms`);
  });

  it("keeps delayed startup outside the unchanged work budget", async () => {
    const result = await runChild(["-e", `setTimeout(() => { process.stdout.write(${JSON.stringify(READY)}); setTimeout(() => process.exit(0), 20); }, 400);`], ROOT, process.env, { startupMs: 3_000, workMs: 300 });
    expect(result).toMatchObject({ code: 0, signal: null, timeoutPhase: null });
    expect(result.readyAfterMs).toBeGreaterThan(300);
  });

  it("bounds a silent startup even when loader stderr arrives", async () => {
    const result = await runChild(["-e", 'process.stderr.write("loader diagnostic\\n"); setInterval(() => {}, 1000);'], ROOT, process.env, { startupMs: 300, workMs: 100 });
    expect(result).toMatchObject({ code: null, readyAfterMs: null, timeoutPhase: "startup" });
    expect(result.signal).not.toBeNull();
  });

  it("terminates quiet work after its first readiness byte", async () => {
    const result = await runChild(["-e", `process.stdout.write(${JSON.stringify(READY)}); setInterval(() => {}, 1000);`], ROOT, process.env, { startupMs: 3_000, workMs: 100 });
    expect(result).toMatchObject({ code: null, timeoutPhase: "work" });
    expect(result.readyAfterMs).not.toBeNull();
    expect(result.signal).not.toBeNull();
  });

  // The same CPU-bound child, loop blocked as the real CLI's is: only the fixed window kills it. It
  // spins until it has USED 1.5 s of CPU, not for 2.5 s of wall clock: on a contended host a wall-clock
  // spin got 710 ms of CPU and failed the `cpuMs > 1000` assertion below (verify run 5, load 23-30).
  const busy = `process.stdout.write(${JSON.stringify(READY)}, () => { const used = () => { const u = process.cpuUsage(); return (u.user + u.system) / 1000; }; while (used() < 1500); process.exit(0); });`;

  it("lets a child whose CPU keeps advancing outlast the window that would end fixed work", async () => {
    const fixed = await runChild(["-e", busy], ROOT, process.env, { startupMs: 3_000, workMs: 1_000 });
    expect(fixed).toMatchObject({ code: null, timeoutPhase: "work" });
    const progressing = await runChild(["-e", busy], ROOT, process.env, { startupMs: 3_000, workMs: 1_000, cpuProgress: true });
    expect(progressing).toMatchObject({ code: 0, signal: null, timeoutPhase: null });
    expect(progressing.cpuMs).toBeGreaterThan(1_000);
  });

  it("terminates a child whose CPU stops advancing, well before its test deadline", async () => {
    const idle = `process.stdout.write(${JSON.stringify(READY)}); setInterval(() => {}, 1000);`;
    const result = await runChild(["-e", idle], ROOT, process.env, { startupMs: 3_000, workMs: 1_000, cpuProgress: true });
    expect(result).toMatchObject({ code: null, timeoutPhase: "work" });
    expect(result.signal).not.toBeNull();
    expect(result.elapsedMs).toBeLessThan(6_000);
  });

  // #1395, main pipeline 2958107806: seven tests failed in afterEach while every child had closed
  // normally. A CPU read still in flight when `close` ran finish() re-armed the work deadline after
  // finish had cleared it; ~8s later that orphan timer "terminated" the dead child, its
  // acknowledgement timer set the file-level cleanupFailure, and every later afterEach threw it.
  // The child here exits only once a read is in flight, so the overlap is forced, not left to load.
  it("ignores a CPU read that resolves after the child has closed", async () => {
    const root = temp("harvey-dry-run-late-sample-"); const go = join(root, "exit-now");
    let calls = 0; let release!: (cpu: number) => void;
    const cpuSample = (pgid: number): Promise<Map<number, number>> => {
      calls += 1;
      writeFileSync(go, "");
      return new Promise((done) => { release = (cpu) => done(new Map([[pgid, cpu]])); });
    };
    const exitWhenTold = `process.stdout.write(${JSON.stringify(READY)}); setInterval(() => { if (require("node:fs").existsSync(${JSON.stringify(go)})) process.exit(0); }, 10);`;
    // workMs must outlast the first sample (CPU_SAMPLE_MS) plus the child's exit; it is also how
    // long an orphaned deadline would take to fire, so the wait below covers it plus acknowledgement.
    const workMs = 1_500;
    const result = await runChild(["-e", exitWhenTold], ROOT, process.env, { startupMs: 3_000, workMs, cpuProgress: true, cpuSample, acknowledgeMs: 20 });
    expect(result).toMatchObject({ code: 0, signal: null, timeoutPhase: null });
    expect(calls).toBe(1);
    release(50);
    await new Promise((done) => setTimeout(done, workMs + 500));
    expect(cleanupFailure?.message).toBeUndefined();
  });

  it("reports a cleanup failure once, in the test it happened in, and not in every later one", async () => {
    const retained = temp("harvey-dry-run-retained-");
    cleanupFailure = new Error("planted acknowledgement failure");
    await expect(cleanupChildren()).rejects.toThrow(`fixtures retained: ${retained} (planted acknowledgement failure)`);
    expect(existsSync(retained)).toBe(true);
    await expect(cleanupChildren()).resolves.toBeUndefined();
    rmSync(retained, { recursive: true, force: true });
  });

  it("kills the TERM-resistant leader and its stdio-holding descendant", async () => {
    const root = temp("harvey-dry-run-owned-tree-"); const record = join(root, "descendant.json");
    try {
      const result = await runChild(["-e", resistantTree(record)], ROOT, process.env, { startupMs: 3_000, workMs: 100 });
      const descendant = await descendantRecord(record);
      expect(result).toMatchObject({ code: null, signal: "SIGKILL", timeoutPhase: "work" });
      expect(descendant.ppid).toBe(result.pid);
      expect(descendant.pgid).toBe(result.pid);
      await expectStopped(descendant.pid);
    } finally { stopOwned(record); }
  });

  it("settles active owned children before removing their fixture", async () => {
    const root = temp("harvey-dry-run-owned-cleanup-"); const record = join(root, "descendant.json");
    let descendant: DescendantRecord | undefined;
    try {
      const pending = runChild(["-e", resistantTree(record)], ROOT, process.env, { startupMs: 3_000, workMs: 5_000 });
      descendant = await descendantRecord(record);
      await cleanupChildren();
      const result = await pending;
      expect(result).toMatchObject({ code: null, signal: "SIGKILL", timeoutPhase: "cleanup" });
      expect(descendant.ppid).toBe(result.pid);
      expect(descendant.pgid).toBe(result.pid);
      await expectStopped(descendant.pid);
      expect(existsSync(root)).toBe(false);
      expect(invocations.size).toBe(0);
    } finally {
      if (descendant) stopOwnedPid(descendant.pid);
      else stopOwned(record);
    }
  });

  // #1333: the leader exits cleanly while its group's last member is a zombie whose parent, in a
  // sibling job group, reaps nothing for `holdSeconds`. macOS answers the closing SIGKILL with EPERM
  // until that parent exits (Linux signals the zombie without error).
  const zombieAfterExit = (holdSeconds: number): string => `const sh = "set -m; perl -e '$g = shift; if (!fork) { setpgrp(0, $g); exit 0 } select(undef, undef, undef, ${holdSeconds})' " + process.pid + " </dev/null >/dev/null 2>&1 &"; require("node:child_process").spawn("/bin/sh", ["-c", sh], { stdio: "ignore" }); process.stdout.write(${JSON.stringify(READY)}); setTimeout(() => process.exit(0), 200);`;
  const settledWithin = <T>(run: Promise<T>, ms: number): Promise<{ value?: T; error?: unknown } | "unsettled"> =>
    Promise.race([run.then((value) => ({ value }), (error: unknown) => ({ error })), new Promise<"unsettled">((done) => setTimeout(() => done("unsettled"), ms))]);

  it("settles a clean exit whose group is still being reaped", async () => {
    const outcome = await settledWithin(runChild(["-e", zombieAfterExit(0.6)], ROOT, process.env, { startupMs: 3_000, workMs: 3_000 }), 4_000);
    expect(outcome).toMatchObject({ value: { code: 0, signal: null, timeoutPhase: null } });
  });

  it("settles a permission denial that never clears as a failed receipt, within a bounded interval", async () => {
    const outcome = await settledWithin(runChild(["-e", zombieAfterExit(4)], ROOT, process.env, { startupMs: 3_000, workMs: 3_000 }), 3_000);
    if (process.platform === "darwin") {
      expect(outcome).not.toBe("unsettled");
      expect(String((outcome as { error?: unknown }).error)).toContain("dry-run child group SIGKILL failed: Error: kill EPERM");
    } else {
      expect(outcome).toMatchObject({ value: { code: 0 } });
    }
  });

  it("rejects an actual Node loader failure before a semantic CLI refusal", async () => {
    const root = temp("harvey-dry-run-loader-failure-"); const loader = join(root, "reject-loader.mjs");
    writeFileSync(loader, 'throw new Error("fixture rejects Node startup");\n');
    const previous = process.env.NODE_OPTIONS;
    const f = binaries(root); const input = target(root);
    try {
      process.env.NODE_OPTIONS = `${previous ?? ""} --import ${pathToFileURL(loader).href}`;
      await expect(runCli(ROOT, input, undefined, join(root, "out"), f.bin, f.log)).rejects.toThrow("did not complete its shipping bootstrap");
      expect(readFileSync(f.log, "utf8")).toBe("");
    } finally {
      if (previous === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = previous;
    }
  });

  it("distinguishes a shipping module import failure from semantic refusal", async () => {
    const root = temp("harvey-dry-run-import-failure-"); const repo = join(root, "repo");
    mkdirSync(join(repo, "src", "cli"), { recursive: true });
    symlinkSync(join(ROOT, "node_modules"), join(repo, "node_modules"));
    writeFileSync(join(repo, "package.json"), '{"type":"module"}');
    writeFileSync(join(repo, "src", "cli", "dry-run.ts"), 'throw new Error("fixture rejects shipping import");\n');
    const f = binaries(root); const input = target(root);
    await expect(runCli(repo, input, undefined, join(root, "out"), f.bin, f.log)).rejects.toThrow('"code":98');
    expect(readFileSync(f.log, "utf8")).toBe("");
  });

});

function hashes(out: string): Record<string, string> {
  return Object.fromEntries(ARTIFACTS.map((name) => [name, createHash("sha256").update(readFileSync(join(out, name))).digest("hex")]));
}

function producerSelections(log: string): string {
  return log.split("\n").filter((line) => line.startsWith("semgrep-producer ")).join("\n");
}

function expectProducerMarker(log: string, expected: "a" | "b", absent: "a" | "b"): void {
  const selections = producerSelections(log);
  expect(selections, log).toContain(`fixture-${expected}`);
  expect(selections).not.toContain(`fixture-${absent}`);
}

function committedDefaultIdentity(repo = ROOT): string {
  const receipt = JSON.parse(readFileSync(join(repo, "src", "scan", "__fixtures__", "dry-run-semgrep-registry-receipt.json"), "utf8")) as { aggregateSha256: string };
  return receipt.aggregateSha256;
}

// #1395 — one CPU-bound dry-run child per test. The controls below used to run two or three
// children (green, then red or a repeat, then restored green) inside ONE test, so the children — tsx
// start-up plus the CLI's import, 1.5-2.4 s of CPU each on the CI runner, 4-7 s here — shared the
// suite's single 30 s budget. MEASURED 2026-10-21, full verify at a 4.05x-core peak: the selector
// control timed out at 30,926 ms with every child healthy, and the two-child controls reached 22.7 s
// at load ~40. As ordered stages each test owns one child and that child's assertions, the stages
// share one fixture that outlives them, and a later stage refuses to run on a missing earlier one.
function stagedFixture(): { root: (prefix: string) => string } {
  const roots: string[] = [];
  afterAll(() => roots.splice(0).forEach((path) => rmSync(path, { recursive: true, force: true })));
  return { root: (prefix) => { const path = mkdtempSync(join(tmpdir(), prefix)); roots.push(path); return path; } };
}

function stage<T>(value: T | undefined, earlier: string): T {
  if (value === undefined) throw new Error(`the earlier stage "${earlier}" did not complete, so this stage has nothing to compare against`);
  return value;
}

function mirroredRepo(root: string): string {
  const repo = join(root, "repo");
  cpSync(join(ROOT, "src"), join(repo, "src"), { recursive: true });
  cpSync(join(ROOT, "package.json"), join(repo, "package.json"));
  cpSync(join(ROOT, "tsconfig.json"), join(repo, "tsconfig.json"));
  mkdirSync(join(repo, "tools"), { recursive: true });
  symlinkSync(join(ROOT, "tools", "pii-classify.mjs"), join(repo, "tools", "pii-classify.mjs"));
  symlinkSync(join(ROOT, "report-template"), join(repo, "report-template"));
  symlinkSync(join(ROOT, "node_modules"), join(repo, "node_modules"));
  return repo;
}

describe("dry-run frozen Semgrep registry CLI boundary", () => {
  describe("uses explicit snapshot A without fetching endpoint B and repeats every deterministic artifact", () => {
    const fixture = stagedFixture();
    let produced: { root: string; snapshot: string; f: { bin: string; log: string }; input: string } | undefined;

    it("produces the family from snapshot A on a sampled shipping run", async () => {
      const root = fixture.root("harvey-dry-run-registry-cli-");
      const snapshot = join(root, "snapshot"); mkdirSync(snapshot); const identity = registry(snapshot, "a");
      const f = binaries(root); const input = target(root);
      const first = await runCli(ROOT, input, snapshot, join(root, "out-a"), f.bin, f.log);
      expect(first).toMatchObject({ code: 0, signal: null });
      // The shipping run was sampled, and says where module loading ended (#1395).
      expect(first.cpuMs).toBeGreaterThan(0);
      expect(first.importedAfterMs).toBeGreaterThan(first.readyAfterMs ?? Infinity);
      const receipt = JSON.parse(readFileSync(join(root, "out-a", "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } };
      expect(receipt.source.semgrepRegistry.identity).toBe(identity);
      produced = { root, snapshot, f, input };
    });

    it("repeats every deterministic artifact from snapshot A without reaching endpoint B", async () => {
      const { root, snapshot, f, input } = stage(produced, "first snapshot-A run");
      const second = await runCli(ROOT, input, snapshot, join(root, "out-b"), f.bin, f.log);
      expect(second).toMatchObject({ code: 0, signal: null });
      expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      expect(readFileSync(f.log, "utf8")).toContain("semgrep --version");
      expect(readFileSync(f.log, "utf8")).toContain("osv-scanner --format");
      expectProducerMarker(readFileSync(f.log, "utf8"), "a", "b");
      expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    });
  });

  describe("uses the committed default snapshot without an override or endpoint access", () => {
    const fixture = stagedFixture();
    let produced: { root: string; f: { bin: string; log: string }; input: string } | undefined;

    it("produces the family from the committed default snapshot", async () => {
      const root = fixture.root("harvey-dry-run-default-registry-cli-");
      const f = binaries(root); const input = target(root); const identity = committedDefaultIdentity();
      const first = await runCli(ROOT, input, undefined, join(root, "out-a"), f.bin, f.log, "fail");
      expect(first).toMatchObject({ code: 0, signal: null });
      const receipt = JSON.parse(readFileSync(join(root, "out-a", "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } };
      expect(receipt.source.semgrepRegistry.identity).toBe(identity);
      produced = { root, f, input };
    });

    it("repeats it byte for byte without an override or endpoint access", async () => {
      const { root, f, input } = stage(produced, "first default-snapshot run");
      const second = await runCli(ROOT, input, undefined, join(root, "out-b"), f.bin, f.log, "fail");
      expect(second).toMatchObject({ code: 0, signal: null });
      expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    });
  });

  describe("turns red when the shipping main default selector is broken, then restores it", () => {
    const fixture = stagedFixture();
    let green: { root: string; repo: string; source: string; original: string; f: { bin: string; log: string }; input: string; before: Record<string, string> } | undefined;

    it("runs green A through the committed default selector", async () => {
      const root = fixture.root("harvey-dry-run-default-registry-inverse-");
      const repo = mirroredRepo(root); const source = join(repo, "src", "cli", "dry-run.ts"); const original = readFileSync(source, "utf8");
      const f = binaries(root); const input = target(root); const identity = committedDefaultIdentity(repo);
      expect(original).toBe(readFileSync(join(ROOT, "src", "cli", "dry-run.ts"), "utf8"));
      const greenA = await runCli(repo, input, undefined, join(root, "out-a"), f.bin, f.log, "fail");
      expect(greenA.code, `${greenA.stdout}\n${greenA.stderr}`).toBe(0);
      expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      const greenReceipt = JSON.parse(readFileSync(join(root, "out-a", "artifact-family.json"), "utf8")) as { source: { semgrepRegistry: { identity: string } } };
      expect(greenReceipt.source.semgrepRegistry.identity).toBe(identity);
      green = { root, repo, source, original, f, input, before: hashes(join(root, "out-a")) };
    });

    it("goes red with the selector broken and leaves the prior outputs untouched", async () => {
      const { root, repo, source, original, f, input, before } = stage(green, "green A");
      try {
        const broken = original.replace('const semgrepRegistryDir = process.argv.includes("--semgrep-registry-dir") ? arg("--semgrep-registry-dir", "") : undefined;', 'const semgrepRegistryDir = arg("--semgrep-registry-dir", join(import.meta.dirname, "missing-semgrep-registry"));');
        expect(broken).not.toBe(original);
        writeFileSync(source, broken);
        writeFileSync(f.log, "");
        const red = await runCli(repo, input, undefined, join(root, "out-a"), f.bin, f.log, "fail");
        expect(red.code, `${red.stdout}\n${red.stderr}`).toBe(1);
        expect(readFileSync(f.log, "utf8")).not.toContain("osv-scanner --format");
        expect(hashes(join(root, "out-a"))).toEqual(before);
      } finally {
        writeFileSync(source, original);
        expect(readFileSync(source, "utf8")).toBe(original);
      }
    });

    it("restores exact green output once the selector is restored", async () => {
      const { root, repo, source, original, f, input } = stage(green, "green A");
      expect(readFileSync(source, "utf8")).toBe(original);
      writeFileSync(f.log, "");
      const greenB = await runCli(repo, input, undefined, join(root, "out-b"), f.bin, f.log, "fail");
      expect(greenB.code).toBe(0);
      expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    });
  });

  describe.each(["missing", "corrupt"] as const)("refuses the %s committed carrier before producers and retains prior outputs", (kind) => {
    const fixture = stagedFixture();
    let prior: { repo: string; f: { bin: string; log: string }; input: string; out: string; path: string; before: Record<string, string> } | undefined;

    it("produces the prior family from the intact committed carrier", async () => {
      const root = fixture.root("harvey-dry-run-carrier-refusal-"); const repo = mirroredRepo(root);
      const f = binaries(root); const input = target(root); const out = join(root, "out");
      const path = join(repo, "src", "scan", "__fixtures__", "dry-run-semgrep-registry-receipt.json");
      expect((await runCli(repo, input, undefined, out, f.bin, f.log, "fail")).code).toBe(0);
      const before = hashes(out); writeFileSync(f.log, "");
      prior = { repo, f, input, out, path, before };
    });

    it(`refuses the ${kind} carrier before any producer and leaves the prior family intact`, async () => {
      const { repo, f, input, out, path, before } = stage(prior, "prior family");
      if (kind === "missing") unlinkSync(path); else writeFileSync(path, "{corrupt");
      const refused = await runCli(repo, input, undefined, out, f.bin, f.log, "fail");
      expect(refused.code).toBe(1); expect(hashes(out)).toEqual(before);
      const calls = readFileSync(f.log, "utf8");
      expect(calls).not.toContain("--time"); expect(calls).not.toContain("osv-scanner --format"); expect(calls).not.toContain("curl ");
    });
  });

  describe.each(["missing", "corrupt", "incomplete"] as const)("refuses %s snapshots before producers and retains the prior family", (kind) => {
    const fixture = stagedFixture();
    let prior: { bad: string; f: { bin: string; log: string }; input: string; out: string; before: Record<string, string> } | undefined;

    it("produces the prior family from the good snapshot", async () => {
      const root = fixture.root("harvey-dry-run-registry-refusal-");
      const good = join(root, "good"); mkdirSync(good); registry(good);
      const bad = join(root, "bad"); cpSync(good, bad, { recursive: true });
      if (kind === "missing") unlinkSync(join(bad, "receipt.json"));
      if (kind === "corrupt") writeFileSync(join(bad, "registry-packs", JSON.parse(readFileSync(join(bad, "registry-packs", "current.json"), "utf8")).identity, "0-p-typescript.yml"), "rules: []\n");
      if (kind === "incomplete") unlinkSync(join(bad, "registry-packs", JSON.parse(readFileSync(join(bad, "registry-packs", "current.json"), "utf8")).identity, "5-p-security-audit.yml"));
      const f = binaries(root); const input = target(root); const out = join(root, "out");
      expect((await runCli(ROOT, input, good, out, f.bin, f.log)).code).toBe(0);
      const before = hashes(out); writeFileSync(f.log, "");
      prior = { bad, f, input, out, before };
    });

    it(`refuses the ${kind} snapshot before any producer and leaves the prior family intact`, async () => {
      const { bad, f, input, out, before } = stage(prior, "prior family");
      const refused = await runCli(ROOT, input, bad, out, f.bin, f.log);
      expect(refused.code).toBe(1);
      expect(hashes(out)).toEqual(before);
      const calls = readFileSync(f.log, "utf8");
      // Corrupt/incomplete inputs can reach the existing strict parser, but never the producer's
      // Semgrep execution (which supplies --time) or OSV invocation.
      expect(calls).not.toContain("--time");
      expect(calls).not.toContain("osv-scanner --format");
    });
  });

  describe("makes a valid downstream B substitution fail the selected-byte control, then restores A", () => {
    const fixture = stagedFixture();
    let green: { root: string; repo: string; a: string; b: string; source: string; original: string; f: { bin: string; log: string }; input: string } | undefined;

    it("selects snapshot A's bytes on the green run", async () => {
      const root = fixture.root("harvey-dry-run-registry-selected-bytes-");
      const repo = mirroredRepo(root); const a = join(root, "snapshot-a"); const b = join(root, "snapshot-b"); mkdirSync(a); mkdirSync(b); registry(a, "a"); registry(b, "b");
      const f = binaries(root); const input = target(root); const source = join(repo, "src", "cli", "dry-run.ts"); const original = readFileSync(source, "utf8");
      expect(original).toBe(readFileSync(join(ROOT, "src", "cli", "dry-run.ts"), "utf8"));
      const greenA = await runCli(repo, input, a, join(root, "out-a"), f.bin, f.log, "fail");
      expect(greenA.code, `${greenA.stdout}\n${greenA.stderr}`).toBe(0);
      expectProducerMarker(readFileSync(f.log, "utf8"), "a", "b");
      green = { root, repo, a, b, source, original, f, input };
    });

    it("fails the selected-byte control when B is substituted downstream", async () => {
      const { root, repo, a, b, source, original, f, input } = stage(green, "green A");
      try {
        const substituted = original.replace("skipBundleScan: true, semgrepRegistry", `skipBundleScan: true, semgrepRegistry: loadValidatedSemgrepRegistryInput(${JSON.stringify(b)})`);
        expect(substituted).not.toBe(original);
        writeFileSync(source, substituted);
        writeFileSync(f.log, "");
        const bRun = await runCli(repo, input, a, join(root, "out-bad"), f.bin, f.log, "fail");
        expect(bRun.code, `${bRun.stdout}\n${bRun.stderr}`).toBe(0);
        const calls = readFileSync(f.log, "utf8");
        expect(calls).not.toContain("curl ");
        expect(() => expectProducerMarker(calls, "a", "b")).toThrow();
        expectProducerMarker(calls, "b", "a");
      } finally {
        writeFileSync(source, original);
        expect(readFileSync(source, "utf8")).toBe(original);
      }
    });

    it("restores A's selected bytes and exact output once the substitution is removed", async () => {
      const { root, repo, a, source, original, f, input } = stage(green, "green A");
      expect(readFileSync(source, "utf8")).toBe(original);
      writeFileSync(f.log, "");
      const greenB = await runCli(repo, input, a, join(root, "out-b"), f.bin, f.log, "fail");
      expect(greenB.code).toBe(0);
      expectProducerMarker(readFileSync(f.log, "utf8"), "a", "b");
      expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    });
  });

  describe("turns red when only the production pass-through is reverted, then restores exact green output", () => {
    const fixture = stagedFixture();
    let green: { root: string; repo: string; snapshot: string; source: string; original: string; f: { bin: string; log: string }; input: string } | undefined;

    it("runs green A through the production pass-through without endpoint access", async () => {
      const root = fixture.root("harvey-dry-run-registry-red-green-");
      const repo = mirroredRepo(root); const snapshot = join(root, "snapshot"); mkdirSync(snapshot); registry(snapshot);
      const f = binaries(root); const input = target(root);
      const source = join(repo, "src", "cli", "dry-run.ts"); const original = readFileSync(source, "utf8");
      expect(original).toBe(readFileSync(join(ROOT, "src", "cli", "dry-run.ts"), "utf8"));
      const greenA = await runCli(repo, input, snapshot, join(root, "out-a"), f.bin, f.log);
      expect(greenA.code, `${greenA.stdout}\n${greenA.stderr}`).toBe(0); expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      green = { root, repo, snapshot, source, original, f, input };
    });

    it("goes red and reaches the endpoint when only the pass-through is reverted", async () => {
      const { root, repo, snapshot, source, original, f, input } = stage(green, "green A");
      try {
        const reverted = original.replace("skipBundleScan: true, semgrepRegistry", "skipBundleScan: true");
        expect(reverted).not.toBe(original);
        writeFileSync(source, reverted);
        writeFileSync(f.log, "");
        const red = await runCli(repo, input, snapshot, join(root, "out-red"), f.bin, f.log, "fail");
        expect(red.code, `${red.stdout}\n${red.stderr}\n${readFileSync(f.log, "utf8")}`).toBe(1); expect(readFileSync(f.log, "utf8")).toContain("curl ");
      } finally {
        writeFileSync(source, original);
        expect(readFileSync(source, "utf8")).toBe(original);
      }
    });

    it("restores exact green output once the pass-through is restored", async () => {
      const { root, repo, snapshot, source, original, f, input } = stage(green, "green A");
      expect(readFileSync(source, "utf8")).toBe(original);
      writeFileSync(f.log, "");
      const greenB = await runCli(repo, input, snapshot, join(root, "out-b"), f.bin, f.log, "fail");
      expect(greenB.code).toBe(0); expect(readFileSync(f.log, "utf8")).not.toContain("curl ");
      expect(hashes(join(root, "out-b"))).toEqual(hashes(join(root, "out-a")));
    });
  });
});

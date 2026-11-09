// GitLab #1684: the one runner for a test that spawns a child and bounds it by the CPU its PROCESS GROUP
// has used, not by wall time (a wall window measures host load: #1395, #1463, #1668). The decisions (stall
// only at a successful read, budget, wall ceiling, request-time stall window) are createCpuBoundJudge's in
// src/process-group-cpu.ts, shared with runGuardCommand. This file owns the spawn: detached, so the child
// leads its own group and GroupCpuMeter's default sampler (/proc on Linux, ps on macOS) measures the group,
// never the leader alone; every group it starts is killed when the child closes, on cancel, and when the
// vitest worker itself exits, so a dead worker does not leave a detached spinner behind (#1831).
import { spawn } from "node:child_process";
import { createCpuBoundJudge, GroupCpuMeter, type CpuBoundKind } from "../process-group-cpu.js";
import { signalOwnedGroup } from "../process-group-signal.js";
import { isZombie } from "./process-group-zombie-test-support.js";

export interface CpuBoundedResult {
  pid: number;
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  /** Which bound ended the child, or null when it ended by itself (or was cancelled / over `maxBuffer`). */
  killed: CpuBoundKind | null;
  /** The judge's reason, including how many CPU samples were sampler-unavailable. */
  cause: string | null;
  /** Set when stdout passed `maxBuffer`; the group was killed for it. */
  outputExceeded: boolean;
  cpuMs: number;
}

export interface OwnedChild { pid: number; cancel(): Promise<void>; result: Promise<CpuBoundedResult> }

const liveGroups = new Set<number>();
let hooksArmed = false;
function killLiveGroups(): void {
  for (const pid of liveGroups) { try { process.kill(-pid, "SIGKILL"); } catch { /* already gone */ } }
}

/**
 * Kills the detached group led by `pid` if this process exits, or is told to stop by SIGTERM, SIGINT or
 * SIGHUP, while it is still tracked ('exit' alone does not run on signal termination, which is how a
 * vitest worker is stopped). A signal handler kills the groups, removes itself and re-raises the signal
 * so the process still ends the way it was told to. Returns the untrack function: call it once the group
 * is gone, so a reused pid is never signalled.
 */
export function ownGroupUntilExit(pid: number): () => void {
  if (pid > 0) {
    liveGroups.add(pid);
    if (!hooksArmed) {
      hooksArmed = true;
      process.once("exit", killLiveGroups);
      for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"] as const) {
        const handler = (): void => { killLiveGroups(); process.removeListener(signal, handler); process.kill(process.pid, signal); };
        process.on(signal, handler);
      }
    }
  }
  return () => { liveGroups.delete(pid); };
}

/**
 * Starts `command` detached and bounds it by group CPU. `sample` and `now` are injectable so a control can
 * drive the decisions without a real sampler or wall time. The returned `result` rejects only when the
 * child fails to spawn or its group refuses a signal.
 */
export function startCpuBoundedChild(options: {
  command: string; args: string[]; cwd?: string; env?: NodeJS.ProcessEnv;
  stallMs: number; wallCeilingMs: number; budgetMs?: number; sampleMs?: number; maxBuffer?: number;
  sample?: ConstructorParameters<typeof GroupCpuMeter>[1]; now?: () => number;
}): OwnedChild {
  if (process.platform === "win32") throw new Error("CPU-bounded child process groups require Linux or macOS");
  const child = spawn(options.command, options.args, { cwd: options.cwd, env: options.env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
  const pid = child.pid ?? 0;
  const release = ownGroupUntilExit(pid);
  let stdout = "", stderr = "", killed: CpuBoundKind | null = null, cause: string | null = null, outputExceeded = false;
  const cancel = async (): Promise<void> => { if (pid > 0) await signalOwnedGroup(pid, "SIGKILL"); };
  const meter = new GroupCpuMeter(pid, options.sample);
  const judge = createCpuBoundJudge({
    limits: { budgetMs: options.budgetMs ?? Number.POSITIVE_INFINITY, stallMs: options.stallMs, wallCeilingMs: options.wallCeilingMs }, meter, now: options.now,
    onBound: (kind, why) => { killed ??= kind; cause ??= why; void cancel().catch(() => undefined); },
  });
  const timer = setInterval(() => { void judge.tick(); }, options.sampleMs ?? 250);
  child.stdout.on("data", (chunk: Buffer) => {
    stdout += chunk.toString("utf8");
    if (options.maxBuffer !== undefined && stdout.length > options.maxBuffer && !outputExceeded) { outputExceeded = true; void cancel().catch(() => undefined); }
  });
  child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
  const result = new Promise<CpuBoundedResult>((done, fail) => {
    child.once("error", (error) => { clearInterval(timer); release(); fail(error); });
    child.once("close", (code, signal) => {
      clearInterval(timer);
      // A leader that exits normally must not leave descendants behind either.
      cancel().then(() => { release(); done({ pid, code, signal, stdout, stderr, killed, cause, outputExceeded, cpuMs: meter.total }); }, (error) => { release(); fail(error); });
    });
  });
  return { pid, cancel, result };
}

/** True while `pid` is a running process: a killed child nobody has reaped yet (a zombie) is not running. */
export function isProcessRunning(pid: number): boolean {
  try { process.kill(pid, 0); } catch { return false; }
  if (process.platform !== "linux") return true;
  try { return !isZombie(pid); } catch { return false; }
}

/** Runs a judge on a timer for a child the caller spawned itself; returns the function that stops it. */
export function watchCpuBound(options: Parameters<typeof createCpuBoundJudge>[0] & { sampleMs?: number }): () => void {
  const judge = createCpuBoundJudge(options);
  const timer = setInterval(() => { void judge.tick(); }, options.sampleMs ?? 1_000);
  return () => clearInterval(timer);
}

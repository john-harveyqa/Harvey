// GitLab #4049 — a client-code run Harvey waits for synchronously, as the leader of its own process group, with what it
// leaves running ended before this returns. `spawnSync` gives a run's pid only once the run has ended, too late to watch
// its group while it lasts, so the run is started by a small process of Harvey's own (src/client-run-sync-runner.ts) that
// owns the group with src/client-run-group.ts, ends what is left of it and then reports.
//
// The runner is outside the client-code sandbox, so it never has the client's environment as its own: a NODE_OPTIONS
// preload in a folder the client can write would run there. Its environment is the constant below; the run's program,
// arguments, folder and environment reach it as data on its standard input.
import { spawnSync } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { RunGroupEnd } from "./run-group-end.js";

export interface OwnedRunRequest {
  /** Harvey's pid: the runner ends the run when this process is no longer its parent. */
  parent: number;
  file: string;
  args: string[];
  cwd: string;
  env: Record<string, string | undefined>;
  /** The most the runner keeps of each output stream; a run that writes more is killed and reported as ENOBUFS. */
  streamBytes: number;
  /** A run still going after this long is killed and reported as ETIMEDOUT. */
  timeoutMs?: number;
  /** The run's output goes to Harvey's standard error as it is written, and none of it is kept. */
  passOutput?: boolean;
  /** A folder Harvey made for the run's temporary files, removed once its processes are ended. */
  removeAfter?: string;
  /** A run with the `suite` option: the signal it is stopped with at `streamBytes`, and whether it gets the socket the runner holds as fd 3. */
  suite?: { stopSignal: "SIGTERM"; socket: boolean };
}

/** What the runner writes on its standard output; the two streams in base64. */
export interface OwnedRunReport {
  status: number | null;
  signal: NodeJS.Signals | null;
  /** The error code of a run that did not start or was stopped at `streamBytes`. */
  error?: string;
  stdout: string;
  stderr: string;
  end: RunGroupEnd;
}

// The committed runner, and the tsx that loads it, are named as written and found from this folder, never the client's.
const HARVEY = fileURLToPath(new URL("../", import.meta.url));
const RUNNER_ENV = { PATH: "/usr/bin:/bin", LC_ALL: "C", TSX_DISABLE_CACHE: "1" };
const STREAM_BYTES = 32 * 1024 * 1024;
const SUITE_STREAM_BYTES = 64 * 1024 * 1024;

/** How a run with the `suite` option ended, and what it wrote. */
export interface SuiteRun {
  status: number | null;
  signal: NodeJS.Signals | null;
  errorCode?: string;
  stdout: string;
  stderr: string;
  end: RunGroupEnd;
  /** The code of the failure to remove `removeAfter`; absent when it is gone. */
  scratchLeft?: string;
}

interface RunPlace {
  cwd: string;
  env: Record<string, string | undefined>;
  /** The run's deadline (GitLab #4031, src/child-deadline.ts); its whole process group ends with it. */
  timeoutMs?: number;
  /**
   * A folder Harvey made for this run's temporary files (GitLab #4258). The runner removes it after the run's processes
   * are ended, also when Harvey is stopped or gone, and so does this function when the runner ended without a report.
   */
  removeAfter?: string;
  /** For a run that takes long and whose output the operator watches: see OwnedRunRequest. */
  passOutput?: boolean;
}

/**
 * Runs `file args` to its end and ends what it left in its process group. `end` says what became of those processes:
 * `not-stopped` when some may still run, which includes a runner that ended without a report.
 *
 * With `suite` it is a run of the client's tests (M8), a build or command-line step, or the session mint, which keeps what
 * those runs had from `spawnSync`: `streamBytes` (64 MiB unless given) of each stream, SIGTERM and closed pipes past that,
 * the two streams apart and the signal that ended the run. `socketFd` is a descriptor of this process (Stryker's logging
 * socket) the run gets as its fd 3; the runner holds it and never reads it.
 */
export function ownedRunSync(file: string, args: readonly string[], options: RunPlace & { suite: { socketFd?: number; streamBytes?: number } }): SuiteRun;
export function ownedRunSync(file: string, args: readonly string[], options: RunPlace): { status: number | null; error?: string; output: string; end: RunGroupEnd };
export function ownedRunSync(file: string, args: readonly string[], options: RunPlace & { suite?: { socketFd?: number; streamBytes?: number } }): object {
  const { suite } = options;
  const streamBytes = suite === undefined ? STREAM_BYTES : suite.streamBytes ?? SUITE_STREAM_BYTES;
  const request: OwnedRunRequest = { parent: process.pid, file, args: [...args], cwd: options.cwd, env: { ...options.env }, streamBytes, ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }), ...(options.passOutput ? { passOutput: true } : {}), ...(options.removeAfter === undefined ? {} : { removeAfter: options.removeAfter }), ...(suite === undefined ? {} : { suite: { stopSignal: "SIGTERM", socket: suite.socketFd !== undefined } }) };
  // Two streams of `streamBytes` in base64, and room for the rest of the report.
  const runner = spawnSync(process.execPath, ["--import", "tsx", "src/client-run-sync-runner.ts"], { cwd: HARVEY, env: RUNNER_ENV, input: JSON.stringify(request), encoding: "utf8", stdio: ["pipe", "pipe", "inherit", ...(suite?.socketFd === undefined ? [] : [suite.socketFd])], maxBuffer: 3 * streamBytes });
  const left = options.removeAfter === undefined ? undefined : removalFailure(options.removeAfter);
  const kept = left === undefined ? {} : { scratchLeft: left };
  let report: OwnedRunReport;
  try {
    report = JSON.parse(runner.stdout) as OwnedRunReport;
  } catch {
    const code = (runner.error as NodeJS.ErrnoException | undefined)?.code ?? "no report from Harvey's runner";
    const end: RunGroupEnd = { state: "not-stopped", reason: "the process Harvey started the run through ended without a report" };
    return suite === undefined ? { status: null, error: code, output: "", end, ...kept } : { status: null, signal: null, errorCode: code, stdout: "", stderr: "", end, ...kept };
  }
  const text = (stream: string): string => Buffer.from(stream, "base64").toString("utf8");
  if (suite !== undefined) return { status: report.status, signal: report.signal, ...(report.error === undefined ? {} : { errorCode: report.error }), stdout: text(report.stdout), stderr: text(report.stderr), end: report.end, ...kept };
  return { status: report.status, ...(report.error === undefined ? {} : { error: report.error }), output: `${text(report.stdout)}${text(report.stderr)}`, end: report.end, ...kept };
}

/**
 * Removes the folder a run was given, and says why it is still there. Never throws: a process the run left can still be
 * writing in it, and the run's report is read whatever becomes of the folder. A writer can also make the folder again
 * after it was removed, which counts as left.
 */
function removalFailure(folder: string): string | undefined {
  try {
    rmSync(folder, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    return existsSync(folder) ? "made again" : undefined;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code ?? "error";
  }
}

/** How `run` failed, for a reason that has no output of the run to quote; undefined when it ended with exit code 0. */
export function runFailure(run: SuiteRun): string | undefined {
  if (run.errorCode !== undefined) return `did not run to completion (${run.errorCode})`;
  if (run.status === 0) return undefined;
  return run.signal === null ? `ended with exit code ${run.status}` : `was ended by ${run.signal}`;
}

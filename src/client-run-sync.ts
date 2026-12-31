// GitLab #4049 — a client-code run Harvey waits for synchronously, as the leader of its own process group, with what it
// leaves running ended before this returns. `spawnSync` gives a run's pid only once the run has ended, too late to watch
// its group while it lasts, so the run is started by a small process of Harvey's own (src/client-run-sync-runner.ts) that
// owns the group with src/client-run-group.ts, ends what is left of it and then reports.
//
// The runner is outside the client-code sandbox, so it never has the client's environment as its own: a NODE_OPTIONS
// preload in a folder the client can write would run there. Its environment is the constant below; the run's program,
// arguments, folder and environment reach it as data on its standard input.
import { spawnSync } from "node:child_process";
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
}

/** What the runner writes on its standard output; the two streams in base64. */
export interface OwnedRunReport {
  status: number | null;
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

/**
 * Runs `file args` to its end and ends what it left in its process group. `end` says what became of those processes:
 * `not-stopped` when some may still run, which includes a runner that ended without a report.
 */
export function ownedRunSync(file: string, args: readonly string[], options: { cwd: string; env: Record<string, string | undefined> }): { status: number | null; error?: string; output: string; end: RunGroupEnd } {
  const request: OwnedRunRequest = { parent: process.pid, file, args: [...args], cwd: options.cwd, env: { ...options.env }, streamBytes: STREAM_BYTES };
  // Two streams of STREAM_BYTES in base64, and room for the rest of the report.
  const runner = spawnSync(process.execPath, ["--import", "tsx", "src/client-run-sync-runner.ts"], { cwd: HARVEY, env: RUNNER_ENV, input: JSON.stringify(request), encoding: "utf8", stdio: ["pipe", "pipe", "inherit"], maxBuffer: 3 * STREAM_BYTES });
  let report: OwnedRunReport;
  try {
    report = JSON.parse(runner.stdout) as OwnedRunReport;
  } catch {
    const code = (runner.error as NodeJS.ErrnoException | undefined)?.code ?? "no report from Harvey's runner";
    return { status: null, error: code, output: "", end: { state: "not-stopped", reason: "the process Harvey started the run through ended without a report" } };
  }
  const text = (stream: string): string => Buffer.from(stream, "base64").toString("utf8");
  return { status: report.status, ...(report.error === undefined ? {} : { error: report.error }), output: `${text(report.stdout)}${text(report.stderr)}`, end: report.end };
}

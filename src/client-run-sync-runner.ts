// GitLab #4049 — the process src/client-run-sync.ts starts one client-code run through. It reads the request on its
// standard input, starts the run as the leader of a process group, ends what the run left in that group and writes the
// report. It stays in Harvey's own process group, so a terminal's interrupt reaches it; it ends the run on that, on a
// termination or a hang-up, and when Harvey is gone. Killed outright, it leaves that to the group's watcher
// (src/owned-group-watch.ts).
import { type ChildProcess, spawn } from "node:child_process";
import { removalFailure } from "./bounded-removal.js";
import { ownRunGroup } from "./client-run-group.js";
import type { OwnedRunReport, OwnedRunRequest } from "./client-run-sync.js";

const HARVEY_POLL_MS = 200;
// A process that left the group can hold the run's output open for as long as it lives; what the run itself wrote has
// arrived by the time its group is ended.
const DRAIN_MS = 2_000;
// How long a run asked to stop at its output limit has before it is killed.
const STOP_GRACE_MS = 5_000;
// The socket Harvey passed this process, if the request says so. Node marked it close-on-exec when this process started, so
// only the run, which names it below, gets it: neither `ps` nor the group's watcher does.
const SOCKET_FD = 3;

let group: ReturnType<typeof ownRunGroup> | undefined;
let abandoned = false;
const scratch: { folder?: string; withinMs?: number } = {};
function removeScratch(): void {
  // A folder that stays is tried again by Harvey when it reads the report, and Harvey says so.
  if (scratch.folder !== undefined) removalFailure(scratch.folder, scratch.withinMs!);
}
async function abandon(): Promise<void> {
  if (abandoned) return;
  abandoned = true;
  await group?.end();
  removeScratch();
  process.exit(1);
}

async function runOwned(request: OwnedRunRequest): Promise<OwnedRunReport> {
  let child: ChildProcess;
  try {
    child = spawn(request.file, request.args, { cwd: request.cwd, env: request.env, stdio: ["ignore", ...(request.passOutput ? [2, 2] as const : ["pipe", "pipe"] as const), ...(request.suite?.socket ? [SOCKET_FD] : [])], detached: true });
  } catch (thrown) {
    return { status: null, signal: null, error: (thrown as NodeJS.ErrnoException).code ?? "error", stdout: "", stderr: "", end: { state: "none" } };
  }
  group = ownRunGroup(child);
  let error: string | undefined;
  const overflow = (): void => {
    if (error !== undefined) return;
    error = "ENOBUFS";
    if (request.suite === undefined) {
      child.kill("SIGKILL");
      return;
    }
    child.kill(request.suite.stopSignal);
    child.stdout?.destroy();
    child.stderr?.destroy();
    setTimeout(() => child.kill("SIGKILL"), STOP_GRACE_MS);
  };
  const collect = (stream: NodeJS.ReadableStream | null): Buffer[] => {
    const chunks: Buffer[] = [];
    if (stream === null) return chunks;
    let size = 0;
    stream.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= request.streamBytes) {
        chunks.push(chunk);
        return;
      }
      overflow();
    });
    return chunks;
  };
  const stdout = collect(child.stdout);
  const stderr = collect(child.stderr);
  const closed = new Promise<void>((done) => child.once("close", () => done()));
  const deadline = request.timeoutMs === undefined ? undefined : setTimeout(() => {
    error ??= "ETIMEDOUT";
    child.kill("SIGKILL");
  }, request.timeoutMs);
  const { status, signal } = await new Promise<Pick<OwnedRunReport, "status" | "signal">>((done) => {
    child.once("error", (failed: NodeJS.ErrnoException) => {
      error ??= failed.code ?? "error";
      done({ status: null, signal: null });
    });
    child.once("exit", (code, ended) => done({ status: code, signal: ended }));
  });
  clearTimeout(deadline);
  const end = await group.end();
  await Promise.race([closed, new Promise((done) => setTimeout(done, DRAIN_MS))]);
  return { status, signal, ...(error === undefined ? {} : { error }), stdout: Buffer.concat(stdout).toString("base64"), stderr: Buffer.concat(stderr).toString("base64"), end };
}

for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(signal, () => void abandon());
let input = "";
process.stdin.setEncoding("utf8");
for await (const chunk of process.stdin) input += String(chunk);
let request: OwnedRunRequest;
try {
  request = JSON.parse(input) as OwnedRunRequest;
} catch {
  // Harvey ended while it wrote the request. The parser's own message would print a part of it.
  process.exit(1);
}
const harveyGone = (): boolean => process.ppid !== request.parent;
if (harveyGone()) process.exit(1);
setInterval(() => { if (harveyGone()) void abandon(); }, HARVEY_POLL_MS);
scratch.folder = request.removeAfter;
scratch.withinMs = request.removeWithinMs;
const report = await runOwned(request);
removeScratch();
process.stdout.write(JSON.stringify(report), () => process.exit(0));

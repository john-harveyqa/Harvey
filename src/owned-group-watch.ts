// GitLab #2968 — client code Harvey starts as the leader of its own process group (the journey task runner, the
// stand-ups' app servers) is stopped by the code that started it. When Harvey itself is stopped first (an interrupt, a
// termination, a hang-up, a kill, or an exit with the group still running), nothing signalled the group, and the client's
// code kept running with the environment it was given. MEASURED 2026-12-26 on Linux, Node 24, with a stand-in leader and
// a grandchild: both outlived the parent after SIGINT, SIGTERM and SIGHUP to the parent's group and after its exit, at
// every site.
//
// A signal handler in Harvey is not the remedy for the stand-ups: they run synchronously, and a handler runs only when
// the event loop turns (MEASURED the same day: a SIGTERM handler in a process blocked in a synchronous wait had not run
// 3.5 s later, when the wait ended), so the operator's interrupt would stop nothing until the stand-up finished. So each
// group gets a watcher: a small process of Harvey's own, in a session of its own, that holds the read end of a pipe from
// Harvey. When the pipe closes without the word `release` (Harvey is gone, however it went), the watcher kills the
// group. Harvey's own handling of signals is unchanged.
//
// A process group id is the leader's pid, which the system can give to another process once the leader has been
// reaped and no member is left. So the leader's start time is read here, while this process is its parent and has not
// reaped it, and the watcher signals only while no process has that pid or the one that has it started then.
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

// The watcher is the committed script beside this module, named as written and found from this folder.
const HERE = fileURLToPath(new URL(".", import.meta.url));
// The watcher is Harvey's own code and runs `ps`: it is given no more of the environment than that needs.
const WATCHER_ENV = { PATH: "/usr/bin:/bin", LC_ALL: "C" };

/** When the process `pid` started, as `ps` prints it; undefined when it could not be read. */
function startedAt(pid: number): string | undefined {
  try {
    const out = execFileSync("/bin/ps", ["-o", "lstart=", "-p", String(pid)], { encoding: "utf8", env: WATCHER_ENV, timeout: 5_000, stdio: ["ignore", "pipe", "ignore"] });
    return out.trim().replace(/\s+/g, " ") || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Has the group `leader` leads (a `detached` spawn, just made by this process) killed when this process ends before
 * calling the function returned. Call that once the group has been stopped, or its leader has exited.
 */
export function watchOwnedGroup(leader: ChildProcess): () => void {
  const pid = leader.pid;
  if (pid === undefined || process.platform === "win32") return () => {};
  const started = startedAt(pid);
  if (started === undefined) {
    process.stderr.write(`harvey: the start time of process ${pid} could not be read, so its process group is not stopped if this run is interrupted\n`);
    return () => {};
  }
  const watcher = spawn(process.execPath, ["owned-group-watcher.mjs", String(pid), started], { cwd: HERE, detached: true, env: WATCHER_ENV, stdio: ["pipe", "ignore", "ignore"] });
  // A watcher that did not start leaves the group as it was before this change; the run itself goes on.
  watcher.once("error", () => {});
  watcher.stdin!.once("error", () => {});
  // Neither the watcher nor its pipe keeps this process running.
  watcher.unref();
  (watcher.stdin as unknown as { unref?: () => void }).unref?.();
  let released = false;
  return () => {
    if (released) return;
    released = true;
    watcher.stdin!.end("release\n");
  };
}

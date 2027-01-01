// A test cleanup may signal a pid it recorded from a process it started only while the pid still names that process:
// a pid whose process has exited can be given to anything (GitLab#2604). The start time read here is compared for
// equality only, as in src/process-tree.ts.
import { execFileSync } from "node:child_process";

const OWN_ENV = { PATH: "/usr/bin:/bin", LC_ALL: "C" };

/**
 * The start time of a running process, or undefined when no process has that pid or the one that has it has ended.
 * An ended process stays listed, with its start time, until its parent reaps it. GitLab#4231: a cloud session
 * container's PID 1 reaps an orphan late, so a process Harvey had ended was still listed when the call returned.
 */
function startOf(pid: number): string | undefined {
  if (!Number.isSafeInteger(pid) || pid <= 1) return undefined;
  try {
    const row = execFileSync("/bin/ps", ["-o", "stat=,lstart=", "-p", String(pid)], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], env: OWN_ENV }).trim();
    const [, state, started] = /^(\S+)\s+(.+)$/.exec(row) ?? [];
    return state?.startsWith("Z") ? undefined : started;
  } catch {
    return undefined;
  }
}

export interface OwnedPid { readonly pid: number; readonly started: string }

/** The pid with its start time, or undefined when it is already gone (nothing to clean up). */
export function ownedNow(pid: number): OwnedPid | undefined {
  const started = startOf(pid);
  return started === undefined ? undefined : { pid, started };
}

/** SIGKILL the pid only if it still has the start time recorded for it, and is not this process or pid 0 or 1. */
export function killIfStillOwned(owned: OwnedPid): void {
  if (owned.pid <= 1 || owned.pid === process.pid || startOf(owned.pid) !== owned.started) return;
  try { process.kill(owned.pid, "SIGKILL"); } catch { /* already gone */ }
}

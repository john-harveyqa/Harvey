import { spawn, type SpawnOptions } from "node:child_process";
import { constants } from "node:os";

const FORWARDED = ["SIGTERM", "SIGINT", "SIGHUP"] as const;
/** How long a signalled group gets to wind down before it is killed outright. */
const GRACE_MS = 10_000;

/** `received` is the signal this process was sent while the group ran: a caller with more to do must treat it as a stop order, not as the child failing. */
interface GroupResult { status: number; received: NodeJS.Signals | null }

/**
 * Run `command` as the leader of its own process group and wait for it, owning everything it starts.
 *
 * GitLab #1530: `spawnSync` blocks the event loop, so a SIGTERM to the parent kills it on the spot
 * and the vitest pool (and any child a test started) is reparented to launchd and keeps running for
 * close to an hour. Here the signal is forwarded to the whole group, the group is killed outright if
 * it ignores that for `graceMs` (GRACE_MS unless a test shortens it), and whatever is still in the group when the leader has exited is
 * killed too, so a run that finished normally leaves nothing behind either. The returned status is
 * the shell's: the child's exit code, or 128 + the signal number.
 *
 * A child that deliberately starts its own session (setsid) leaves the group and outlives it.
 */
export function runInOwnGroup(command: string, args: readonly string[], options: SpawnOptions, graceMs = GRACE_MS): Promise<GroupResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { ...options, detached: true });
    const pgid = child.pid;
    let received: NodeJS.Signals | null = null;
    let killTimer: NodeJS.Timeout | undefined;
    const signalGroup = (signal: NodeJS.Signals): void => {
      if (pgid === undefined) return;
      try { process.kill(-pgid, signal); } catch { /* the group is already gone */ }
    };
    const handlers = FORWARDED.map((signal) => {
      const handler = (): void => {
        received ??= signal;
        signalGroup(signal);
        killTimer ??= setTimeout(() => signalGroup("SIGKILL"), graceMs);
      };
      process.on(signal, handler);
      return [signal, handler] as const;
    });
    const settle = (): void => {
      if (killTimer) clearTimeout(killTimer);
      for (const [signal, handler] of handlers) process.off(signal, handler);
    };
    child.once("error", (error) => { settle(); reject(error); });
    child.once("close", (code, signal) => {
      settle();
      signalGroup("SIGKILL");
      const by = received ?? signal;
      resolve({ status: by ? 128 + (constants.signals[by] ?? 0) : code ?? 1, received });
    });
  });
}

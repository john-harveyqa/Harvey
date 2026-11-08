// GitLab #1323: teardown of the corpus-cache-preflight test's detached CLI groups. Every signal goes
// through signalOwnedGroup (#1333/#1389/#1560), so darwin's EPERM for a zombie-only group is settled
// instead of surfacing as `kill EPERM` and hiding the failure that caused the teardown. A persistent
// EPERM and any other errno still throw. Kept out of the heavy test file so a light test can drive it.
import { signalOwnedGroup } from "../process-group-signal.js";

type Kill = (target: number, signal: NodeJS.Signals | 0) => void;

export interface OwnedInvocation {
  child: { pid?: number; kill?: (signal: NodeJS.Signals) => boolean };
  result: Promise<unknown>;
  finished: boolean;
  cleanup?: Promise<void>;
}

const wait = (milliseconds: number) => new Promise<void>((resolve) => { setTimeout(resolve, milliseconds); });

export async function signalOwnedInvocation(invocation: OwnedInvocation, signal: NodeJS.Signals | 0, settleMs?: number, kill?: Kill, platform: NodeJS.Platform = process.platform): Promise<boolean> {
  const pid = invocation.child.pid;
  if (pid === undefined) return false;
  // #1601: win32 has no process group to signal (the test spawns the child without `detached` there),
  // so it ends the child itself. Windows has no signal-0 probe, so "does the group still exist" is
  // answered false, as before !93; a grandchild is not reaped there, which is why no heavy test runs on Windows.
  if (platform === "win32") {
    if (signal === 0) return false;
    if (invocation.child.kill === undefined) throw new Error("corpus preflight teardown on win32 needs a child that can kill itself");
    return invocation.child.kill(signal);
  }
  // `detached` makes this pid the group leader. Never signal a bare PID on POSIX: the corpus CLI can
  // have scanner grandchildren that must leave before its fixture is removed.
  return (await signalOwnedGroup(pid, signal, settleMs, kill)) === "signalled";
}

async function ownedInvocationGroupExists(invocation: OwnedInvocation, settleMs?: number, kill?: Kill, platform?: NodeJS.Platform): Promise<boolean> {
  return signalOwnedInvocation(invocation, 0, settleMs, kill, platform);
}

export async function terminateAndReap(invocation: OwnedInvocation, options: { graceMs?: number; settleMs?: number; reapDeadlineMs?: number; kill?: Kill; platform?: NodeJS.Platform } = {}): Promise<void> {
  if (invocation.cleanup !== undefined) return invocation.cleanup;
  const { graceMs = 250, settleMs, reapDeadlineMs = 500, kill, platform } = options;
  invocation.cleanup = (async () => {
    if (!invocation.finished) {
      await signalOwnedInvocation(invocation, "SIGTERM", settleMs, kill, platform);
      await Promise.race([invocation.result.then(() => undefined), wait(graceMs)]);
      if (!invocation.finished) await signalOwnedInvocation(invocation, "SIGKILL", settleMs, kill, platform);
      await invocation.result;
    }
    // A successfully closed CLI should not have any process left in its own group either.
    // This remains scoped to its detached group and is a no-op after ordinary completion.
    if (await ownedInvocationGroupExists(invocation, settleMs, kill, platform)) {
      await signalOwnedInvocation(invocation, "SIGKILL", settleMs, kill, platform);
      const deadline = Date.now() + reapDeadlineMs;
      while (await ownedInvocationGroupExists(invocation, settleMs, kill, platform)) {
        if (Date.now() >= deadline) throw new Error(`corpus cache preflight left owned process group ${invocation.child.pid} alive`);
        await wait(10);
      }
    }
  })();
  return invocation.cleanup;
}

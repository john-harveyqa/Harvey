// #1333/#1389 — signal an owned process group without mistaking "still exiting" for "refused".
//
// macOS answers kill(-pgid) with EPERM, not ESRCH, while every remaining member of the group is a
// zombie. MEASURED 2026-10-16, darwin arm64, Node 24: a detached leader that leaves a short-lived
// grandchild walked OK > EPERM > ESRCH in 20 of 20 trials, the EPERM phase lasting 0.1-0.3 ms at load
// average ~9, and a zombie whose parent never reaps it holds the group at EPERM indefinitely. Linux
// signals zombies without error (MEASURED 2026-10-16, node:22-bookworm-slim under colima: a bash
// `set -m` zombie-only group answered kill(-pgid, 0) with OK), so it never reaches this branch. A
// caller that read that EPERM as a failure turned a cleanly exited child into an error after its
// `close` event, the unattributable `policy observation failed: exited` of #1389 and the stranded settle of #1333.
//
// So EPERM is retried until the kernel either accepts the signal or answers ESRCH, and one that is
// still EPERM after `settleMs` is thrown unchanged: a genuine permission denial stays a failure.
// `kill` is injectable so that policy is tested on every platform, not only where the kernel shows it.
export async function signalOwnedGroup(
  pid: number, signal: NodeJS.Signals | 0, settleMs = 1_000,
  kill: (target: number, signal: NodeJS.Signals | 0) => void = (target, sent) => { process.kill(target, sent); },
): Promise<"signalled" | "gone"> {
  if (!Number.isSafeInteger(pid) || pid <= 1) throw new Error(`refusing to signal process group ${pid}`);
  const deadline = performance.now() + settleMs;
  for (;;) {
    try {
      kill(-pid, signal);
      return "signalled";
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ESRCH") return "gone";
      if (code !== "EPERM" || performance.now() >= deadline) throw error;
    }
    await new Promise((done) => setTimeout(done, 5));
  }
}

// Wait until no member of an owned group is left, probing with signal 0 only: a SIGKILL is delivered at once but the
// members exit afterwards, and a directory they still write under is not yet safe to remove. A clean answer and EPERM
// (macOS, zombie members) both mean members remain; ESRCH means gone. Past `boundMs` the answer is "timeout", never a
// throw, so the caller can say so and go on; the group is not signalled again here.
export async function waitForGroupGone(
  pid: number, boundMs: number,
  kill: (target: number, signal: NodeJS.Signals | 0) => void = (target, sent) => { process.kill(target, sent); },
  now: () => number = () => performance.now(),
  sleep: () => Promise<unknown> = () => new Promise((done) => setTimeout(done, 25)),
): Promise<"gone" | "timeout"> {
  if (!Number.isSafeInteger(pid) || pid <= 1) throw new Error(`refusing to probe process group ${pid}`);
  const deadline = now() + boundMs;
  for (;;) {
    try {
      kill(-pid, 0);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ESRCH") return "gone";
      if (code !== "EPERM") throw error;
    }
    if (now() >= deadline) return "timeout";
    await sleep();
  }
}

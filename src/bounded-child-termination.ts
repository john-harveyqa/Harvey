// #1366 — bounded termination for an owned preparation child.
//
// `execFile` settles from its `close` event, which needs BOTH the child's exit AND every stdio pipe
// closed. Two shapes of child kept the package-manager and Knip-discovery lifecycles pending past
// their own deadline: a child whose SIGTERM handler returns without exiting (nothing ever exits it),
// and a child that exits but leaves a descendant holding its inherited stdout/stderr (the pipes
// never close). Both were reproduced against the real `observePackageManager`; the issue records the
// first one with the pending call released only by an external SIGKILL of the owned pid.
//
// OWNERSHIP BOUNDARY — stated exactly, not implied: this helper signals the DIRECTLY SPAWNED child
// only. It does not create a process group, does not enumerate descendants and does not claim to
// contain them. A descendant that inherited the child's stdio is NOT killed; after the close grace
// its descriptors are abandoned on the parent side, and that is disclosed in the receipt so the
// caller can say "captured output may be incomplete" rather than reading a truncated stream as the
// whole one.

import type { ChildProcess } from "node:child_process";

/** Grace between the first signal and SIGKILL, and between `exit` and abandoning open stdio. */
export const DEFAULT_TERMINATION_GRACE_MS = 5_000;

interface TerminationReceipt {
  /** The first signal the owner sent, if any. */
  signalled?: NodeJS.Signals;
  /** The child was still alive `graceMs` after `signalled` and received SIGKILL. */
  escalated: boolean;
  /** `exit` was observed: Node has reaped the child's pid. */
  exited: boolean;
  /** stdio was still open `graceMs` after `exit`; the parent-side pipes were destroyed. */
  stdioAbandoned: boolean;
}

interface BoundedTermination {
  readonly receipt: TerminationReceipt;
  /** Send `signal` once; escalate to SIGKILL if the child has not exited within the grace. */
  terminate(signal?: NodeJS.Signals): void;
}

export function boundChildTermination(child: ChildProcess, graceMs: number): BoundedTermination {
  if (!Number.isInteger(graceMs) || graceMs <= 0) throw new RangeError("termination graceMs must be a positive integer");
  const receipt: TerminationReceipt = { escalated: false, exited: false, stdioAbandoned: false };
  let closed = false;
  let killTimer: NodeJS.Timeout | undefined;
  let closeTimer: NodeJS.Timeout | undefined;
  child.once("exit", () => {
    receipt.exited = true;
    clearTimeout(killTimer);
    if (closed) return;
    // The child is gone; whatever still holds the pipes is not the process we own. Destroying the
    // parent ends emits each stream's `close`, which is what lets execFile's own `close` fire.
    closeTimer = setTimeout(() => {
      if (closed) return;
      receipt.stdioAbandoned = true;
      for (const stream of [child.stdout, child.stderr, child.stdin]) stream?.destroy();
    }, graceMs);
  });
  child.once("close", () => {
    closed = true;
    clearTimeout(killTimer);
    clearTimeout(closeTimer);
  });
  return {
    receipt,
    terminate(signal = "SIGTERM") {
      if (receipt.signalled || receipt.exited) return;
      receipt.signalled = signal;
      child.kill(signal);
      killTimer = setTimeout(() => {
        if (receipt.exited) return;
        receipt.escalated = true;
        child.kill("SIGKILL");
      }, graceMs);
    },
  };
}

/** One sentence per thing that happened beyond a plain exit; undefined when nothing did. */
export function describeTermination(receipt: TerminationReceipt, graceMs: number): string | undefined {
  const parts: string[] = [];
  if (receipt.escalated) parts.push(`the owned child ignored ${receipt.signalled} for ${graceMs}ms and was closed with SIGKILL${receipt.exited ? " (exit observed, pid reaped)" : ""}`);
  if (receipt.stdioAbandoned) parts.push(`its stdio stayed open ${graceMs}ms after exit (inherited by a descendant this owner does not track) and was abandoned — captured output may be incomplete`);
  return parts.length ? parts.join("; ") : undefined;
}

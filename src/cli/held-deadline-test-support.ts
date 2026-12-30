// GitLab#3930: a deadline under test is a wall clock and a child's write is not, so on a loaded runner the kill could land
// before the child had done what the row reads. This holds the one timer the code under test arms for that deadline and
// runs it only when the row's child is ready, unless the code under test has cleared it: a deadline that production
// cancels must not fire in the row either. Every other timer, the child and the signals stay real.
//
// A row that fails on a cleared deadline runs nothing that would stop its child, so give each child an end of its own.
//
// GitLab#3957: the same holds for the grace timer between a first signal and SIGKILL, which a child's handler has to beat.
// To hold both, call for the grace first and the deadline second, give them delays 50 ms or more apart, and restore them
// in the reverse order: the deadline's call wraps the grace's, so the timer the expired deadline arms is held too.
import { vi } from "vitest";

const READY_BOUND_MS = 30_000;

/** Call before the run under test: the first timer armed for `ms` (or for up to 50 ms less) is the one held. */
export function holdDeadline(ms: number): { armed(): boolean; expire(ready: () => boolean): Promise<number>; restore(): void } {
  const realSet = setTimeout;
  const realClear = clearTimeout;
  let held: { run: () => void; due: number; handle: NodeJS.Timeout; cleared: boolean } | undefined;
  const restore = (): void => { vi.stubGlobal("setTimeout", realSet); vi.stubGlobal("clearTimeout", realClear); };
  vi.stubGlobal("setTimeout", ((callback: (...args: unknown[]) => void, delay?: number, ...args: unknown[]) => {
    if (held !== undefined || delay === undefined || delay > ms || delay <= ms - 50) return realSet(callback, delay, ...args);
    const handle = realSet(() => {}, 2_147_483_647).unref(); // stands for the held timer and never fires
    held = { run: () => callback(...args), due: performance.now() + delay, handle, cleared: false };
    return handle;
  }) as unknown as typeof setTimeout);
  vi.stubGlobal("clearTimeout", ((handle?: NodeJS.Timeout) => {
    if (held !== undefined && handle === held.handle) held.cleared = true;
    realClear(handle);
  }) as typeof clearTimeout);
  return {
    /** For a row that holds a timer it never expires: false means no such timer was armed, so nothing was held. */
    armed: () => held !== undefined,
    /**
     * Waits for `ready` and for the deadline's own time, then expires it and returns when it did. Throws, without running
     * the deadline, when the code under test has cleared it.
     */
    async expire(ready) {
      const limit = performance.now() + READY_BOUND_MS;
      try {
        while (!(held !== undefined && performance.now() >= held.due && ready())) {
          if (performance.now() > limit) throw new Error(held === undefined ? `no ${ms} ms deadline was armed` : "the child was not ready, so there is nothing to expire the deadline on");
          await new Promise((done) => realSet(done, 20));
        }
        if (held.cleared) throw new Error(`the code under test cleared its ${ms} ms deadline before it was due`);
      } catch (error) {
        if (held?.cleared === false) held.run(); // still stop the child
        throw error;
      } finally {
        restore();
      }
      const expired = performance.now();
      held.run();
      return expired;
    },
    restore,
  };
}

/** Put first in a child script: it starts later than the row's deadline, as on a loaded runner. */
export const lateStart = (ms: number): string => `Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ${ms});`;

/** True once no process has the pid. An orphan stays listed until its new parent reaps it, so this waits, bounded. */
export async function goneWithin(pid: number, ms = 10_000): Promise<boolean> {
  const limit = performance.now() + ms;
  for (;;) {
    try { process.kill(pid, 0); } catch { return true; }
    if (performance.now() > limit) return false;
    await new Promise((done) => setTimeout(done, 20));
  }
}

// GitLab#3930: a deadline under test is a wall clock and a child's write is not, so on a loaded runner the kill could land
// before the child had done what the row reads. This holds the one timer the code under test arms for that deadline and
// runs it only when the row's child is ready. Every other timer, the child and the signals stay real.
import { vi } from "vitest";

const READY_BOUND_MS = 30_000;

/** Call before the run under test: the first timer armed for `ms` (or for up to 50 ms less) is the one held. */
export function holdDeadline(ms: number): { expire(ready: () => boolean): Promise<number>; restore(): void } {
  const real = globalThis.setTimeout;
  let held: { run: () => void; due: number } | undefined;
  const spy = vi.spyOn(globalThis, "setTimeout").mockImplementation(((callback: (...args: unknown[]) => void, delay?: number, ...args: unknown[]) => {
    if (held !== undefined || delay === undefined || delay > ms || delay <= ms - 50) return real(callback, delay, ...args);
    held = { run: () => callback(...args), due: performance.now() + delay };
    return real(() => {}, 2_147_483_647).unref(); // a handle the code under test can clear
  }) as unknown as typeof setTimeout);
  return {
    /** Waits for `ready` and for the deadline's own time, expires it, and returns when it did. */
    async expire(ready) {
      const limit = performance.now() + READY_BOUND_MS;
      try {
        while (!(held !== undefined && performance.now() >= held.due && ready())) {
          if (performance.now() > limit) throw new Error(held === undefined ? `no ${ms} ms deadline was armed` : "the child was not ready, so there is nothing to expire the deadline on");
          await new Promise((done) => real(done, 20));
        }
      } catch (error) {
        held?.run(); // still stop the child
        throw error;
      } finally {
        spy.mockRestore();
      }
      const expired = performance.now();
      held.run();
      return expired;
    },
    restore: () => spy.mockRestore(),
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

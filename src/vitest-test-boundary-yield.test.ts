// Guards vitest.test-boundary-yield.ts (#1361). Load-independent: it asserts that the event loop
// TURNED between two synchronous tests, not how long anything took. Remove the setup file from
// vitest.config.ts and the second test starts before the first test's check-phase callback has run.
import { afterAll, describe, expect, it, vi } from "vitest";

describe("every test boundary turns the event loop (#1361)", () => {
  let turned = false;

  it("schedules a check-phase callback and returns without awaiting anything", () => {
    turned = false;
    setImmediate(() => { turned = true; });
  });

  it("starts only after that callback ran", () => {
    expect(turned, "vitest ran this test without servicing the event loop after the previous one — is vitest.test-boundary-yield.ts still in setupFiles?").toBe(true);
  });

  // The fake timers stay installed through the boundary on purpose: a yield built on the global
  // setImmediate would wait on a faked one forever and fail this boundary at hookTimeout.
  describe("with fake timers still installed when the boundary yields", () => {
    afterAll(() => { vi.useRealTimers(); });

    it("installs fake timers and leaves them in place", () => {
      vi.useFakeTimers();
      expect(vi.isFakeTimers()).toBe(true);
    });

    it("is reached, because the setup file captured the real setImmediate before any test ran", () => {
      expect(vi.isFakeTimers()).toBe(true);
      vi.useRealTimers();
    });
  });
});

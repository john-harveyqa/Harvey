import { describe, expect, it } from "vitest";
import { holdDeadline } from "./held-deadline-test-support.js";

const pause = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

describe("holdDeadline (GitLab#3930)", () => {
  it("holds the timer past its own time until the row is ready, then runs it once", async () => {
    const deadline = holdDeadline(100);
    let fired = 0;
    try {
      const handle = setTimeout(() => { fired++; }, 100);
      let ready = false;
      const expired = deadline.expire(() => ready);
      await pause(160);
      expect(fired).toBe(0);
      ready = true;
      await expired;
      expect(fired).toBe(1);
      clearTimeout(handle);
    } finally { deadline.restore(); }
  });

  it("does not run a deadline the code under test cleared, and says so", async () => {
    const deadline = holdDeadline(100);
    let fired = 0;
    try {
      clearTimeout(setTimeout(() => { fired++; }, 100));
      await expect(deadline.expire(() => true)).rejects.toThrow("the code under test cleared its 100 ms deadline");
      expect(fired).toBe(0);
    } finally { deadline.restore(); }
  });

  it("holds a timer that an expired deadline arms, when that hold was asked for first (GitLab#3957)", async () => {
    const grace = holdDeadline(500);
    const deadline = holdDeadline(100);
    const fired: string[] = [];
    try {
      setTimeout(() => { fired.push("deadline"); setTimeout(() => fired.push("grace"), 500); }, 100);
      await deadline.expire(() => true);
      expect(fired).toEqual(["deadline"]);
      expect(grace.armed()).toBe(true);
      await pause(560);
      expect(fired).toEqual(["deadline"]);
      await grace.expire(() => true);
      expect(fired).toEqual(["deadline", "grace"]);
    } finally { deadline.restore(); grace.restore(); }
  });

  it("holds one timer only and leaves every other delay and every other clear real", async () => {
    const deadline = holdDeadline(100);
    const fired: string[] = [];
    try {
      setTimeout(() => fired.push("shorter"), 10);
      setTimeout(() => fired.push("held"), 100);
      setTimeout(() => fired.push("second"), 100);
      clearTimeout(setTimeout(() => fired.push("cleared"), 10));
      await deadline.expire(() => fired.length === 2);
      expect(fired).toEqual(["shorter", "second", "held"]);
    } finally { deadline.restore(); }
  });
});

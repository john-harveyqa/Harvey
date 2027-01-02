// GitLab#4231 — what "gone" means to the rows that check Harvey ended a process: one that has ended counts as gone
// while it still waits to be reaped.
import { spawn } from "node:child_process";
import { describe, expect, it } from "vitest";
import { ownedNow } from "./process-start-test-support.js";

describe("ownedNow", () => {
  it("does not count a process that has ended and is not yet reaped", () => {
    const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30_000)"], { stdio: "ignore" });
    try {
      const pid = child.pid!;
      expect(ownedNow(pid), "the child is running").toBeDefined();
      child.kill("SIGKILL");
      // No await from here: this process reaps its child only when its event loop turns, so the child stays listed.
      for (const by = Date.now() + 5_000; ownedNow(pid) !== undefined && Date.now() < by;) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
      expect(ownedNow(pid)).toBeUndefined();
      expect(() => process.kill(pid, 0), "the child is still listed, so the row above was about an unreaped one").not.toThrow();
    } finally {
      child.kill("SIGKILL");
    }
  });
});

import { describe, expect, it } from "vitest";
import { isProcessRunning as alive, startCpuBoundedChild } from "./cpu-bound-child-test-support.js";
import { waitUntilGone } from "./wait-until-gone-test-support.js";

// GitLab #2050: a group kill is asynchronous, so "gone" is something a test waits for, with a bound.
describe("waitUntilGone (#2050)", () => {
  it("returns true once a process that is still answering for a few polls stops, without killing it", async () => {
    let probes = 0;
    const killed: number[] = [];
    expect(await waitUntilGone(4242, { timeoutMs: 5_000, pollMs: 1, running: () => ++probes < 4, kill: (pid) => { killed.push(pid); } })).toBe(true);
    expect(probes).toBe(4);
    expect(killed).toEqual([]);
  });

  it("returns false at the bound for a process that survives, and kills it so a failed row leaves nothing behind", async () => {
    const killed: number[] = [];
    expect(await waitUntilGone(4242, { timeoutMs: 30, pollMs: 5, running: () => true, kill: (pid) => { killed.push(pid); } })).toBe(false);
    expect(killed).toEqual([4242]);
  });

  it("reports a real survivor of the group kill, and removes it", async () => {
    // The grandchild leads its own group, so the runner's group kill does not reach it: a stand-in for a kill that did not work.
    const body = "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', detached: true }); c.unref(); process.stdout.write(String(c.pid) + '\\n'); setInterval(() => {}, 1000)";
    const owned = startCpuBoundedChild({ command: process.execPath, args: ["-e", body], stallMs: 60_000, wallCeilingMs: 120_000 });
    await new Promise((done) => setTimeout(done, 1_000));
    await owned.cancel();
    const survivor = Number((await owned.result).stdout.split("\n")[0]);
    try {
      expect(survivor).toBeGreaterThan(1);
      expect(alive(survivor)).toBe(true);
      expect(await waitUntilGone(survivor, { timeoutMs: 300 })).toBe(false);
      expect(await waitUntilGone(survivor, { timeoutMs: 10_000 })).toBe(true);
    } finally {
      if (survivor > 1) { try { process.kill(survivor, "SIGKILL"); } catch { /* already gone */ } }
    }
  });
});

import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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

  // 454-S1-1: a child killed before it printed its pid parses to 0, and kill(0) is the caller's whole process group.
  // The stand-in kill records its target; nothing here ever signals pid 0 or 1 for real.
  it.each([[0], [1], [Number.NaN], [-5], [2.5], [Number.POSITIVE_INFINITY]])("refuses pid %s and signals nothing", async (pid) => {
    const signalled: number[] = [];
    let probed = 0;
    await expect(waitUntilGone(pid, { timeoutMs: 10, pollMs: 1, running: () => { probed += 1; return true; }, kill: (target) => { signalled.push(target); } })).rejects.toThrow(/refusing to wait on or signal process/);
    expect(signalled).toEqual([]);
    expect(probed).toBe(0);
  });

  it("reports a real survivor of the group kill, and removes it", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-wait-until-gone-"));
    const pidFile = join(dir, "grandchild.pid");
    // The grandchild leads its own group, so the runner's group kill does not reach it: a stand-in for a kill that did not work.
    // The child writes the grandchild's pid to a file: its first output, which the row waits for instead of a fixed delay.
    const body = "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore', detached: true }); c.unref(); require('node:fs').writeFileSync(process.argv[1], String(c.pid)); setInterval(() => {}, 1000)";
    const owned = startCpuBoundedChild({ command: process.execPath, args: ["-e", body, pidFile], stallMs: 60_000, wallCeilingMs: 120_000 });
    const deadline = Date.now() + 30_000;
    while (!existsSync(pidFile) && Date.now() < deadline) await new Promise((done) => setTimeout(done, 10));
    await owned.cancel();
    await owned.result;
    const survivor = existsSync(pidFile) ? Number(readFileSync(pidFile, "utf8")) : 0;
    rmSync(dir, { recursive: true, force: true });
    try {
      expect(survivor, "the child never wrote the grandchild's pid").toBeGreaterThan(1);
      expect(alive(survivor)).toBe(true);
      expect(await waitUntilGone(survivor, { timeoutMs: 300 })).toBe(false);
      expect(await waitUntilGone(survivor, { timeoutMs: 10_000 })).toBe(true);
    } finally {
      if (survivor > 1) { try { process.kill(survivor, "SIGKILL"); } catch { /* already gone */ } }
    }
  });
});

// GitLab #1323: the preflight teardown must settle darwin's EPERM for a zombie-only group instead of
// failing the run with `kill EPERM` after its own cause. Light-suite coverage of the heavy test's teardown.
import { spawn } from "node:child_process";
import { afterEach, describe, expect, it, vi } from "vitest";
import { terminateAndReap, type OwnedInvocation } from "./cli/corpus-preflight-teardown-test-support.js";
import { rawProbe, zombieGroup } from "./cli/process-group-zombie-test-support.js";

const leaders: number[] = [];
afterEach(() => {
  for (const pid of leaders.splice(0)) {
    try { process.kill(-pid, "SIGKILL"); } catch { /* already gone */ }
  }
});

const finishedInvocation = (pid: number): OwnedInvocation => ({ child: { pid }, result: Promise.resolve(undefined), finished: true });

function errno(code: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`kill ${code}`), { code });
}

// Each call consumes the next kernel answer; the last one repeats.
function scriptedKernel(answers: string[]) {
  let calls = 0;
  return (): void => {
    const answer = answers[Math.min(calls, answers.length - 1)]!;
    calls += 1;
    if (answer !== "OK") throw errno(answer);
  };
}

describe("corpus preflight teardown (#1323)", () => {
  it("waits out EPERM from a group whose members are all zombies, then reports it gone", async () => {
    await expect(terminateAndReap(finishedInvocation(4242), { kill: scriptedKernel(["EPERM", "EPERM", "ESRCH"]) })).resolves.toBeUndefined();
  });

  it("still fails when EPERM never clears within the settle window", async () => {
    await expect(terminateAndReap(finishedInvocation(4242), { settleMs: 100, kill: scriptedKernel(["EPERM"]) })).rejects.toMatchObject({ code: "EPERM" });
  });

  it("does not retry any other errno", async () => {
    await expect(terminateAndReap(finishedInvocation(4242), { kill: scriptedKernel(["EINVAL"]) })).rejects.toMatchObject({ code: "EINVAL" });
  });

  // #1601: win32 spawns the child without `detached`, so there is no group to signal there.
  it("on win32 ends the child itself and never signals a process group", async () => {
    const sent: string[] = [];
    let alive = true;
    const invocation: OwnedInvocation = {
      child: { pid: 4242, kill: (signal) => { sent.push(String(signal)); if (signal === "SIGKILL") alive = false; return true; } },
      result: new Promise((resolve) => { const poll = setInterval(() => { if (!alive) { clearInterval(poll); invocation.finished = true; resolve(undefined); } }, 5); }),
      finished: false,
    };
    const groupKill = vi.fn();
    await expect(terminateAndReap(invocation, { platform: "win32", graceMs: 20, kill: groupKill })).resolves.toBeUndefined();
    expect(sent).toEqual(["SIGTERM", "SIGKILL"]);
    expect(groupKill).not.toHaveBeenCalled();
  });

  it("on win32 refuses, attributably, a child that cannot kill itself", async () => {
    const invocation: OwnedInvocation = { child: { pid: 4242 }, result: new Promise(() => undefined), finished: false };
    await expect(terminateAndReap(invocation, { platform: "win32", graceMs: 5 })).rejects.toThrow("needs a child that can kill itself");
  });

  it("on POSIX still signals the negative pid, so the group and its grandchildren are reached", async () => {
    const targets: number[] = [];
    const kill = (target: number): void => { targets.push(target); if (targets.length > 1) throw errno("ESRCH"); };
    await expect(terminateAndReap(finishedInvocation(4242), { platform: "linux", kill })).resolves.toBeUndefined();
    expect(targets[0]).toBe(-4242);
  });

  it.runIf(process.platform === "darwin")("settles a real zombie-only group on darwin", async () => {
    const { leader, zombie } = await zombieGroup(leaders, spawn);
    expect(rawProbe(zombie)).toBe("EPERM");
    // Killing the leader is what lets launchd reap the zombie, ending the EPERM phase.
    setTimeout(() => process.kill(-leader, "SIGKILL"), 50);
    await expect(terminateAndReap(finishedInvocation(zombie), { settleMs: 2_000 })).resolves.toBeUndefined();
  });
});

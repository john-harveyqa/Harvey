// GitLab #1323: the preflight teardown must settle darwin's EPERM for a zombie-only group instead of
// failing the run with `kill EPERM` after its own cause. Light-suite coverage of the heavy test's teardown.
import { spawn } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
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

  it.runIf(process.platform === "darwin")("settles a real zombie-only group on darwin", async () => {
    const { leader, zombie } = await zombieGroup(leaders, spawn);
    expect(rawProbe(zombie)).toBe("EPERM");
    // Killing the leader is what lets launchd reap the zombie, ending the EPERM phase.
    setTimeout(() => process.kill(-leader, "SIGKILL"), 50);
    await expect(terminateAndReap(finishedInvocation(zombie), { settleMs: 2_000 })).resolves.toBeUndefined();
  });
});

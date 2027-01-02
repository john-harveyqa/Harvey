import { spawn } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { signalOwnedGroup, waitForGroupGone } from "./process-group-signal.js";
import { rawProbe, zombieGroup } from "./cli/process-group-zombie-test-support.js";

const leaders: number[] = [];

// Cleanup goes through the same EPERM policy as production: a darwin group still being reaped answers EPERM
// (#1560), which is waited out; any other errno, or an EPERM that never clears, still fails the hook.
afterEach(async () => {
  for (const pid of leaders.splice(0)) await signalOwnedGroup(pid, "SIGKILL");
});

function errno(code: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`kill ${code}`), { code });
}

// Replays a scripted kernel: each call consumes the next answer, and the last one repeats.
function scriptedKill(answers: string[]) {
  const calls: [number, NodeJS.Signals | 0][] = [];
  const kill = (target: number, signal: NodeJS.Signals | 0) => {
    calls.push([target, signal]);
    const answer = answers[Math.min(calls.length, answers.length) - 1]!;
    if (answer !== "OK") throw errno(answer);
  };
  return { kill, calls };
}

describe("signalOwnedGroup (#1333/#1389) — retry policy over a scripted kernel", () => {
  it("waits out EPERM until the group is gone", async () => {
    const { kill, calls } = scriptedKill(["EPERM", "EPERM", "ESRCH"]);
    await expect(signalOwnedGroup(4242, "SIGKILL", 2_000, kill)).resolves.toBe("gone");
    expect(calls).toEqual([[-4242, "SIGKILL"], [-4242, "SIGKILL"], [-4242, "SIGKILL"]]);
  });

  it("waits out EPERM until the signal is accepted", async () => {
    const { kill, calls } = scriptedKill(["EPERM", "OK"]);
    await expect(signalOwnedGroup(4242, "SIGTERM", 2_000, kill)).resolves.toBe("signalled");
    expect(calls).toHaveLength(2);
  });

  it("keeps a permission denial that never clears a failure", async () => {
    const { kill, calls } = scriptedKill(["EPERM"]);
    const started = performance.now();
    await expect(signalOwnedGroup(4242, "SIGKILL", 150, kill)).rejects.toMatchObject({ code: "EPERM" });
    expect(performance.now() - started).toBeGreaterThanOrEqual(150);
    expect(calls.length).toBeGreaterThan(1);
  });

  it("does not retry an error other than EPERM", async () => {
    const { kill, calls } = scriptedKill(["EINVAL", "OK"]);
    await expect(signalOwnedGroup(4242, "SIGKILL", 2_000, kill)).rejects.toMatchObject({ code: "EINVAL" });
    expect(calls).toHaveLength(1);
  });
});

describe.runIf(process.platform === "darwin")("signalOwnedGroup (#1333/#1389) — darwin zombie-only groups answer EPERM", () => {
  it("waits out the EPERM of a group whose last member is still being reaped", async () => {
    const { leader, zombie } = await zombieGroup(leaders, spawn);
    expect(rawProbe(zombie)).toBe("EPERM");
    setTimeout(() => process.kill(-leader, "SIGKILL"), 50);
    await expect(signalOwnedGroup(zombie, "SIGKILL", 2_000)).resolves.toBe("gone");
  });

  it("cleanup waits out the EPERM of a zombie-only group it is handed (#1560)", async () => {
    // The leader is SIGKILLed by afterEach just before this group, so the zombie is still unreaped when the
    // hook signals it: the exact window the old ESRCH-only cleanup threw in.
    const { zombie } = await zombieGroup(leaders, spawn);
    leaders.push(zombie);
    expect(rawProbe(zombie)).toBe("EPERM");
  });

  it("keeps a real permission denial that never clears a failure", async () => {
    const { zombie } = await zombieGroup(leaders, spawn);
    const started = performance.now();
    await expect(signalOwnedGroup(zombie, "SIGKILL", 150)).rejects.toMatchObject({ code: "EPERM" });
    expect(performance.now() - started).toBeGreaterThanOrEqual(150);
  });
});

describe.runIf(process.platform === "linux")("signalOwnedGroup (#1333/#1389) — linux signals zombie-only groups", () => {
  it("signals a zombie-only group on the first attempt", async () => {
    const { zombie } = await zombieGroup(leaders, spawn);
    expect(rawProbe(zombie)).toBe("OK");
    const calls: number[] = [];
    await expect(signalOwnedGroup(zombie, "SIGKILL", 2_000, (target, signal) => { calls.push(target); process.kill(target, signal); })).resolves.toBe("signalled");
    expect(calls).toEqual([-zombie]);
  });
});

describe("signalOwnedGroup (#1333/#1389) — boundaries", () => {
  it("reports an absent group as gone", async () => {
    const child = spawn(process.execPath, ["-e", ""], { detached: true, stdio: "ignore" });
    await new Promise((done) => child.once("close", done));
    await expect(signalOwnedGroup(child.pid!, "SIGKILL")).resolves.toBe("gone");
  });

  // GitLab#4346: a broadcast pid handed to the real process.kill would signal every process of the account if the refusal ever
  // broke. The kill here only records, so the refusal is the only thing under test and nothing can be signalled.
  it("refuses the groups kill() treats as broadcasts without calling kill for them", async () => {
    const { kill, calls } = scriptedKill(["OK"]);
    for (const pid of [0, 1, -1]) await expect(signalOwnedGroup(pid, "SIGKILL", 1_000, kill)).rejects.toThrow("refusing to signal");
    expect(calls).toEqual([]);
  });
});

// GitLab#2850: a case's directory is removed only once the reviewer's group is gone. The clock is scripted, so no row waits on elapsed time.
describe("waitForGroupGone (GitLab#2850)", () => {
  const clock = () => { let t = 0; return () => (t += 100); };
  const noSleep = () => Promise.resolve();

  it("returns gone only once the kernel answers ESRCH, probing with signal 0 and never signalling", async () => {
    const { kill, calls } = scriptedKill(["OK", "EPERM", "OK", "ESRCH"]);
    await expect(waitForGroupGone(4242, 1_000, 0, kill, clock(), noSleep)).resolves.toBe("gone");
    expect(calls).toEqual([[-4242, 0], [-4242, 0], [-4242, 0], [-4242, 0]]);
  });

  it("signals the group again on every iteration while members remain, and stops once the kernel answers ESRCH", async () => {
    const { kill, calls } = scriptedKill(["OK", "EPERM", "OK", "ESRCH"]);
    await expect(waitForGroupGone(4242, 1_000, "SIGKILL", kill, clock(), noSleep)).resolves.toBe("gone");
    expect(calls).toEqual([[-4242, "SIGKILL"], [-4242, "SIGKILL"], [-4242, "SIGKILL"], [-4242, "SIGKILL"]]);
  });

  it("answers timeout, and does not throw, when members remain past the bound", async () => {
    const { kill, calls } = scriptedKill(["OK"]);
    await expect(waitForGroupGone(4242, 350, 0, kill, clock(), noSleep)).resolves.toBe("timeout");
    expect(calls.length).toBeGreaterThan(1);
    expect(calls.every(([, signal]) => signal === 0)).toBe(true);
  });

  it("does not hide an error other than ESRCH and EPERM, and refuses the broadcast groups", async () => {
    await expect(waitForGroupGone(4242, 1_000, 0, scriptedKill(["EINVAL"]).kill, clock(), noSleep)).rejects.toMatchObject({ code: "EINVAL" });
    // GitLab#4346: the probe is recording, so a refusal that broke would show up as a recorded call, not as a signal to the account.
    const { kill, calls } = scriptedKill(["OK"]);
    for (const pid of [0, 1, -1]) await expect(waitForGroupGone(pid, 1_000, 0, kill, clock(), noSleep)).rejects.toThrow("refusing to probe");
    expect(calls).toEqual([]);
  });
});

// GitLab#2882: the rows above script the kernel, the clock and the sleep, so the defaults the review-replay CLI relies on ran in
// no test. These rows leave all three at their defaults and use a real detached group: nothing is stubbed, and a default that stopped
// signalling, stopped reading the clock or stopped sleeping changes the answer.
describe("waitForGroupGone (GitLab#2882) — the real kernel, clock and sleep", () => {
  const liveGroup = async (): Promise<number> => {
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { detached: true, stdio: "ignore" });
    await new Promise((done) => child.once("spawn", done));
    leaders.push(child.pid!);
    return child.pid!;
  };

  it("ends a live group with the default kill, sleeping between probes, and answers gone once the kernel says no member is left", async () => {
    const pid = await liveGroup();
    await expect(waitForGroupGone(pid, 10_000, "SIGKILL")).resolves.toBe("gone");
    expect(() => process.kill(-pid, 0)).toThrow(expect.objectContaining({ code: "ESRCH" }));
  });

  it("answers timeout after the bound on the default clock when probing with signal 0, and leaves the group alive", async () => {
    const pid = await liveGroup();
    const started = performance.now();
    await expect(waitForGroupGone(pid, 120)).resolves.toBe("timeout");
    expect(performance.now() - started).toBeGreaterThanOrEqual(120);
    expect(() => process.kill(-pid, 0)).not.toThrow();
  });
});

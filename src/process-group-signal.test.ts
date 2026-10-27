import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import { signalOwnedGroup } from "./process-group-signal.js";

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
  const calls: [number, NodeJS.Signals][] = [];
  const kill = (target: number, signal: NodeJS.Signals) => {
    calls.push([target, signal]);
    const answer = answers[Math.min(calls.length, answers.length) - 1]!;
    if (answer !== "OK") throw errno(answer);
  };
  return { kill, calls };
}

// A real zombie-only group we own: bash's `set -m` gives the background job its own process group,
// and after `exec sleep` nothing ever reaps it, so it stays a zombie until its parent (the leader)
// dies. The job sleeps briefly so it outlives the exec: a `true` job could exit first and be reaped
// by bash itself, which on Linux left no zombie at all. bash, not /bin/sh: Debian's dash turns job control off without a tty, which leaves the job
// in the leader's group and the "zombie group" absent (MEASURED 2026-10-16, node:22-bookworm-slim).
async function zombieGroup(): Promise<{ leader: number; zombie: number }> {
  const child = spawn("/bin/bash", ["-c", "set -m; sleep 0.1 & echo $!; exec sleep 30"], { detached: true, stdio: ["ignore", "pipe", "ignore"] });
  if (!child.pid) throw new Error("zombie fixture did not start");
  leaders.push(child.pid);
  const zombie = Number(await new Promise<string>((done) => child.stdout.once("data", (chunk: Buffer) => done(String(chunk).trim()))));
  child.stdout.destroy();
  const deadline = performance.now() + 2_000;
  while (!exited(zombie) && performance.now() < deadline) await new Promise((done) => setTimeout(done, 5));
  if (!exited(zombie)) throw new Error(`zombie fixture job ${zombie} never exited`);
  return { leader: child.pid, zombie };
}

// darwin exposes no /proc; there the group's raw answer leaves OK once its only member has exited.
function exited(pid: number): boolean {
  if (process.platform !== "linux") return rawProbe(pid) !== "OK";
  return readFileSync(`/proc/${pid}/stat`, "utf8").split(") ")[1]!.startsWith("Z");
}

function rawProbe(pid: number): string {
  try { process.kill(-pid, 0); return "OK"; } catch (error) { return (error as NodeJS.ErrnoException).code ?? "unknown"; }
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
    const { leader, zombie } = await zombieGroup();
    expect(rawProbe(zombie)).toBe("EPERM");
    setTimeout(() => process.kill(-leader, "SIGKILL"), 50);
    await expect(signalOwnedGroup(zombie, "SIGKILL", 2_000)).resolves.toBe("gone");
  });

  it("cleanup waits out the EPERM of a zombie-only group it is handed (#1560)", async () => {
    // The leader is SIGKILLed by afterEach just before this group, so the zombie is still unreaped when the
    // hook signals it: the exact window the old ESRCH-only cleanup threw in.
    const { zombie } = await zombieGroup();
    leaders.push(zombie);
    expect(rawProbe(zombie)).toBe("EPERM");
  });

  it("keeps a real permission denial that never clears a failure", async () => {
    const { zombie } = await zombieGroup();
    const started = performance.now();
    await expect(signalOwnedGroup(zombie, "SIGKILL", 150)).rejects.toMatchObject({ code: "EPERM" });
    expect(performance.now() - started).toBeGreaterThanOrEqual(150);
  });
});

describe.runIf(process.platform === "linux")("signalOwnedGroup (#1333/#1389) — linux signals zombie-only groups", () => {
  it("signals a zombie-only group on the first attempt", async () => {
    const { zombie } = await zombieGroup();
    expect(rawProbe(zombie)).toBe("OK");
    const calls: number[] = [];
    await expect(signalOwnedGroup(zombie, "SIGKILL", 2_000, (target, signal) => { calls.push(target); process.kill(target, signal); })).resolves.toBe("signalled");
    expect(calls).toEqual([-zombie]);
  });
});

describe("signalOwnedGroup (#1333/#1389) — boundaries", () => {
  it("reports an absent group as gone and refuses the groups kill() treats as broadcasts", async () => {
    const child = spawn(process.execPath, ["-e", ""], { detached: true, stdio: "ignore" });
    await new Promise((done) => child.once("close", done));
    await expect(signalOwnedGroup(child.pid!, "SIGKILL")).resolves.toBe("gone");
    for (const pid of [0, 1, -1]) await expect(signalOwnedGroup(pid, "SIGKILL")).rejects.toThrow("refusing to signal");
  });
});

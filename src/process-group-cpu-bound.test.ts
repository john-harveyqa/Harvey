// GitLab #1757, #1684, #1748: the CPU bound's decisions, driven without a CLI. Each rule has a control that
// goes red when the rule is removed (recorded in the MRs). createCpuBoundJudge is the one implementation
// runGuardCommand and every test-side runner use.
import { spawn } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { watchCpuBound } from "./cli/cpu-bound-child-test-support.js";
import { createCpuBoundJudge, GroupCpuMeter, type CpuBoundKind, type CpuMeterReading } from "./process-group-cpu.js";
import { signalOwnedGroup } from "./process-group-signal.js";

const limits = { budgetMs: 100_000, stallMs: 90_000, wallCeilingMs: 300_000 };
// One scripted answer per advance(): a CPU gain, a thrown error, or "none" (a sample that listed no member).
function scriptedMeter(answers: Array<number | "throw" | "none">, lowerBound: string | null = null): CpuMeterReading {
  let calls = 0;
  const meter = {
    total: 0, members: 1, lowerBound,
    async advance() {
      const answer = answers[Math.min(calls, answers.length - 1)]!;
      calls += 1;
      if (answer === "throw") throw new Error("ps timed out");
      meter.members = answer === "none" ? 0 : 1;
      if (answer === "none") return 0;
      meter.total += answer;
      return answer;
    },
  };
  return meter;
}

function drive(answers: Array<number | "throw" | "none">, ticks: number, stepMs: number, over = limits, lowerBound: string | null = null) {
  let clock = 0;
  const bounds: Array<{ kind: CpuBoundKind; cause: string }> = [];
  const judge = createCpuBoundJudge({ limits: over, meter: scriptedMeter(answers, lowerBound), now: () => clock, onBound: (kind, cause) => bounds.push({ kind, cause }) });
  return (async () => {
    for (let tick = 0; tick < ticks; tick += 1) { clock += stepMs; await judge.tick(); }
    return { bounds, judge };
  })();
}

describe("preflight CPU bound decisions (#1757)", () => {
  it("never calls a stall from a sample that failed, however long the failures last", async () => {
    // 200 failed samples over 200 s of fake time, past the 90 s stall window, still under the 300 s backstop.
    const { bounds, judge } = await drive(["throw"], 200, 1_000);
    expect(bounds).toEqual([]);
    expect(judge.samples).toEqual({ read: 0, "sampler-unavailable": 200 });
    expect(judge.lastSamplerError).toContain("ps timed out");
  });

  it("never calls a stall from a sample that listed no member of the group", async () => {
    const { bounds, judge } = await drive(["none"], 200, 1_000);
    expect(bounds).toEqual([]);
    expect(judge.samples["sampler-unavailable"]).toBe(200);
  });

  it("still ends a group whose every sample fails, at the wall backstop, and discloses the failures", async () => {
    const { bounds } = await drive(["throw"], 400, 1_000);
    expect(bounds).toHaveLength(1);
    expect(bounds[0]!.kind).toBe("wall-ceiling");
    expect(bounds[0]!.cause).toContain("CPU sample(s) sampler-unavailable, last: Error: ps timed out");
  });

  it("calls a stall at the first successful read that finds no CPU advance for the stall window", async () => {
    const { bounds } = await drive([5, 0], 200, 1_000);
    expect(bounds).toHaveLength(1);
    expect(bounds[0]).toMatchObject({ kind: "cpu-stall" });
    expect(bounds[0]!.cause).toBe("process group made no CPU progress for 90000ms (stall bound 90000ms)");
  });

  // #1744: a bound reached on a meter that could not read reaped-children CPU says the figure is a lower bound.
  it("names a lower-bound meter in the failure message of every bound, and a complete meter in none", async () => {
    const reason = "python3 proc_pid_rusage helper failed: spawn python3 ENOENT";
    const stall = await drive([5, 0], 200, 1_000, limits, reason);
    expect(stall.bounds[0]).toMatchObject({ kind: "cpu-stall" });
    expect(stall.bounds[0]!.cause).toContain(`the CPU figure is a lower bound, so the group may have used more: ${reason}`);
    expect(stall.judge.lowerBound).toBe(reason);
    const budget = await drive([60_000], 5, 1_000, limits, reason);
    expect(budget.bounds[0]).toMatchObject({ kind: "cpu-budget" });
    expect(budget.bounds[0]!.cause).toContain(reason);
    const ceiling = await drive(["throw"], 400, 1_000, limits, reason);
    expect(ceiling.bounds[0]).toMatchObject({ kind: "wall-ceiling" });
    expect(ceiling.bounds[0]!.cause).toContain(reason);
    const complete = await drive([5, 0], 200, 1_000);
    expect(complete.bounds[0]!.cause).not.toContain("lower bound");
    expect(complete.judge.lowerBound).toBeNull();
  });

  it("measures the stall from the last advance, so failed samples inside the window do not reset or extend it", async () => {
    // read at 1 s gains; 100 failed samples; a successful no-advance read at 102 s is 101 s after the advance.
    const { bounds } = await drive([5, ...Array<"throw">(100).fill("throw"), 0], 110, 1_000);
    expect(bounds).toHaveLength(1);
    expect(bounds[0]).toMatchObject({ kind: "cpu-stall" });
  });

  it("does not call a stall while CPU keeps advancing, and ends the budget with its own name", async () => {
    const steady = await drive([1_000], 99, 1_000);
    expect(steady.bounds).toEqual([]);
    const spent = await drive([1_000], 150, 1_000);
    expect(spent.bounds).toHaveLength(1);
    expect(spent.bounds[0]).toMatchObject({ kind: "cpu-budget" });
    expect(spent.bounds[0]!.cause).toBe("process group used its 100000ms CPU budget");
  });

  it("reports one bound only, however many ticks follow it", async () => {
    const { bounds } = await drive([0], 400, 1_000);
    expect(bounds).toHaveLength(1);
  });
});

describe("stall window with a slow sampler (#1748)", () => {
  // A read takes 5 s to land. Progress is seen by the first read (requested at 1 s, landed at 6 s); every
  // later read finds none. The first read REQUESTED 10 s after that landing is the first that can prove a
  // 10 s window; the one requested at 7 s (landed 12 s, 6 s after the progress) must not be called a stall.
  it("never ends a child for less than stallMs, even when every sample takes 5 s to land", async () => {
    let clock = 0;
    const requested: number[] = [];
    const meter = { total: 0, members: 1, async advance() { requested.push(clock); clock += 5_000; if (requested.length > 1) return 0; meter.total += 5; return 5; } };
    const bounds: Array<{ kind: CpuBoundKind; cause: string }> = [];
    const judge = createCpuBoundJudge({ limits: { budgetMs: 1e9, stallMs: 10_000, wallCeilingMs: 1e9 }, meter, now: () => clock, onBound: (kind, cause) => bounds.push({ kind, cause }) });
    while (bounds.length === 0 && clock < 100_000) { clock += 1_000; await judge.tick(); }
    expect(requested.slice(0, 4)).toEqual([1_000, 7_000, 13_000, 19_000]);
    // Progress landed at 6 s. The reads requested at 7 s and 13 s bracket windows of 1 s and 7 s: not stalls.
    // The read requested at 19 s brackets 13 s, past 10 s. Judged by landing time the 13 s read (landed 18 s,
    // 12 s after the progress) would have ended the child after only 7 s of observed idleness.
    expect(bounds).toHaveLength(1);
    expect(bounds[0]).toMatchObject({ kind: "cpu-stall" });
    expect(bounds[0]!.cause).toBe("process group made no CPU progress for 13000ms (stall bound 10000ms)");
    expect(requested).toHaveLength(4);
  });
});

describe("preflight CPU bound against a real process group (#1757)", () => {
  const leaders: number[] = [];
  afterEach(() => {
    for (const pid of leaders.splice(0)) {
      try { process.kill(-pid, "SIGKILL"); } catch { /* already gone */ }
    }
  });

  // A stall window well above the sampler's resolution (whole seconds under `ps`, 10 ms under /proc).
  async function bound(script: string, over: { budgetMs: number; stallMs: number; wallCeilingMs: number }) {
    const child = spawn(process.execPath, ["-e", script], { detached: true, stdio: "ignore" });
    leaders.push(child.pid!);
    const closed = new Promise<void>((done) => { child.once("close", () => done()); });
    return new Promise<{ kind: CpuBoundKind; cause: string }>((resolve) => {
      const stop = watchCpuBound({
        limits: over, meter: new GroupCpuMeter(child.pid!), sampleMs: 200,
        onBound: (kind, cause) => {
          stop();
          void signalOwnedGroup(child.pid!, "SIGKILL").then(() => closed).then(() => resolve({ kind, cause }));
        },
      });
    });
  }

  it("ends a child that makes no CPU progress, naming the stall (the HANG fixture's beat removed)", async () => {
    const ended = await bound("setInterval(() => {}, 1_000_000)", { budgetMs: 60_000, stallMs: 4_000, wallCeilingMs: 20_000 });
    expect(ended.kind).toBe("cpu-stall");
    expect(ended.cause).toContain("made no CPU progress for");
  });

  it("does not call a stall on a child that spends CPU, and ends it on the budget instead", async () => {
    const ended = await bound("for (;;) {}", { budgetMs: 1_000, stallMs: 10_000, wallCeilingMs: 1_000_000_000 });
    expect(ended.kind).toBe("cpu-budget");
  });
});

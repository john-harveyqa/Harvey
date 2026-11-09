// GitLab #1757: the CPU bound on the corpus-cache-preflight CLI invocations, driven without the CLI.
// Each rule has a control that goes red when the rule is removed (recorded in the MR for #1757).
import { spawn } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { createBoundHitCap, createCpuBoundJudge, watchCpuBound, type CpuBoundKind, type CpuMeterReading } from "./cli/corpus-preflight-cpu-bound-test-support.js";
import { GroupCpuMeter } from "./process-group-cpu.js";
import { signalOwnedGroup } from "./process-group-signal.js";

const limits = { budgetMs: 100_000, stallMs: 90_000, wallBackstopMs: 300_000 };

// One scripted answer per advance(): a CPU gain, a thrown error, or "none" (a sample that listed no member).
function scriptedMeter(answers: Array<number | "throw" | "none">): CpuMeterReading {
  let calls = 0;
  const meter = {
    total: 0, members: 1,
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

function drive(answers: Array<number | "throw" | "none">, ticks: number, stepMs: number, over = limits) {
  let clock = 0;
  const bounds: Array<{ kind: CpuBoundKind; cause: string }> = [];
  const judge = createCpuBoundJudge({ limits: over, meter: scriptedMeter(answers), now: () => clock, onBound: (kind, cause) => bounds.push({ kind, cause }) });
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
    expect(judge.samples).toEqual({ read: 0, unavailable: 200 });
    expect(judge.lastSamplerError).toContain("ps timed out");
  });

  it("never calls a stall from a sample that listed no member of the group", async () => {
    const { bounds, judge } = await drive(["none"], 200, 1_000);
    expect(bounds).toEqual([]);
    expect(judge.samples.unavailable).toBe(200);
  });

  it("still ends a group whose every sample fails, at the wall backstop, and discloses the failures", async () => {
    const { bounds } = await drive(["throw"], 400, 1_000);
    expect(bounds).toHaveLength(1);
    expect(bounds[0]!.kind).toBe("wall-backstop");
    expect(bounds[0]!.cause).toContain("CPU sample(s) unavailable, last: Error: ps timed out");
  });

  it("calls a stall at the first successful read that finds no CPU advance for the stall window", async () => {
    const { bounds } = await drive([5, 0], 200, 1_000);
    expect(bounds).toHaveLength(1);
    expect(bounds[0]).toMatchObject({ kind: "cpu-stall" });
    expect(bounds[0]!.cause).toBe("made no CPU progress for 90000 ms");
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
    expect(spent.bounds[0]!.cause).toBe("used its 100000 ms CPU budget");
  });

  it("reports one bound only, however many ticks follow it", async () => {
    const { bounds } = await drive([0], 400, 1_000);
    expect(bounds).toHaveLength(1);
  });
});

describe("preflight hang-cost cap (#1757)", () => {
  it("lets invocations run until the cap is reached, then refuses every later one by name", () => {
    const cap = createBoundHitCap(3);
    cap.assertRoom();
    cap.hit(); cap.hit();
    expect(() => cap.assertRoom()).not.toThrow();
    cap.hit();
    expect(() => cap.assertRoom()).toThrow("3 earlier corpus CLI invocations were ended by their CPU or wall bound");
    expect(() => cap.assertRoom()).toThrow("not run");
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
  async function bound(script: string, over: { budgetMs: number; stallMs: number; wallBackstopMs: number }) {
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
    const ended = await bound("setInterval(() => {}, 1_000_000)", { budgetMs: 60_000, stallMs: 4_000, wallBackstopMs: 20_000 });
    expect(ended.kind).toBe("cpu-stall");
    expect(ended.cause).toContain("made no CPU progress for 4000 ms");
  });

  it("does not call a stall on a child that spends CPU, and ends it on the budget instead", async () => {
    const ended = await bound("for (;;) {}", { budgetMs: 1_000, stallMs: 10_000, wallBackstopMs: 1_000_000_000 });
    expect(ended.kind).toBe("cpu-budget");
  });
});

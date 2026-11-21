import { describe, expect, it } from "vitest";
import { parseCapacityContract, type CapacityEngagementContract } from "./capacity-contract.js";
import {
  CapacityEvidenceError,
  capacityPhaseWindows,
  runnerSampleIntervalMs,
  startRunnerSampler,
  summarizeCapacitySamples,
  summarizeProcessSamples,
} from "./capacity-metrics.js";
import type { CapacitySchedulerTrace } from "./capacity-runner.js";

// GitLab #1150, criterion 1: latency, throughput, error rate and timeout/abort counts come from the
// raw per-attempt samples, for every admitted route and phase, and a sample stream that does not
// account for every attempt exactly once is refused instead of summarized.
type Sample = CapacitySchedulerTrace["results"][number];

const ORIGIN = "http://127.0.0.1:43123";

function contract(paths: readonly string[], warmupRequests = 0): CapacityEngagementContract {
  return parseCapacityContract({
    version: 1,
    target: { origin: ORIGIN, environment: "local" },
    authorization: { dynamicOptIn: true, connectedOptIn: false, writtenAuthorization: null },
    routes: paths.map((path) => ({ path, method: "GET" })),
    testData: { owner: "capacity-metrics-test", disposable: true },
    budget: { concurrency: 2, maxRequests: 1_000, maxDurationMs: 60_000, requestTimeoutMs: 1_000 },
    warmup: { requests: warmupRequests, countTowardBudget: true, applyAbortThresholds: true },
    abort: { maxErrors: 1_000, maxTimeouts: 1_000, maxLatencyMs: 1_000 },
  });
}

function sample(attempt: number, overrides: Partial<Sample> = {}): Sample {
  return { attempt, phase: "measure", method: "GET", url: `${ORIGIN}/fast`, startedOffsetMs: attempt * 10, durationMs: attempt, outcome: "success", status: 204, ...overrides };
}

function trace(results: readonly Sample[], attempted = results.length): CapacitySchedulerTrace {
  const count = (outcome: Sample["outcome"]): number => results.filter((result) => result.outcome === outcome).length;
  return {
    concurrencyLimit: 2,
    requestLimit: 1_000,
    durationLimitMs: 60_000,
    requestTimeoutMs: 1_000,
    attempted,
    maxInFlight: 2,
    elapsedMs: 0,
    stopReason: "request-cap",
    threshold: null,
    outcomes: { success: count("success"), httpError: count("http-error"), transportError: count("transport-error"), timeout: count("timeout"), aborted: count("aborted") },
    results,
  };
}

const twenty = (): Sample[] => Array.from({ length: 20 }, (_, index) => sample(index + 1));

describe("capacity metrics from raw samples", () => {
  it("reads the latency distribution, throughput and error rate off the samples themselves", () => {
    // Durations 1..20 ms, dispatched at 10..200 ms: nearest-rank p50 is the 10th value, p95 the 19th, p99 the 20th.
    const summary = summarizeCapacitySamples(contract(["/fast"]), trace(twenty()));

    expect(summary.rows).toEqual([{
      method: "GET",
      path: "/fast",
      phase: "measure",
      attempts: 20,
      outcomes: { success: 20, httpError: 0, transportError: 0, timeout: 0, aborted: 0 },
      latency: { samples: 20, boundedSamples: 0, minMs: 1, p50Ms: 10, p95Ms: 19, p99Ms: 20, maxMs: 20 },
      windowMs: 210,
      throughputPerSecond: 20 / 0.21,
      errorRate: 0,
    }]);
    expect(summary.conservation).toEqual({ attempted: 20, samples: 20, inRows: 20 });
  });

  it("moves when one raw sample moves: the figures are computed, not carried", () => {
    const samples = twenty();
    samples[19] = sample(20, { durationMs: 900 });
    expect(summarizeCapacitySamples(contract(["/fast"]), trace(samples)).rows[0]?.latency).toMatchObject({ p95Ms: 19, p99Ms: 900, maxMs: 900 });
  });

  // Rewritten for 288-R1-1. This case used to pin the opposite: the timeout and the aborts were left out
  // of the distribution, which let a route with timed-out requests show a fast p99.
  it("ranks every attempt: timed-out, aborted and transport-failed ones at the time they waited, as lower bounds", () => {
    const samples = [
      sample(1, { durationMs: 10 }),
      sample(2, { durationMs: 20 }),
      sample(3, { durationMs: 30 }),
      sample(4, { durationMs: 40 }),
      sample(5, { durationMs: 50, outcome: "http-error", status: 503 }),
      sample(6, { durationMs: 1_000, outcome: "timeout", status: undefined, error: "request-timeout" }),
      sample(7, { durationMs: 5, outcome: "transport-error", status: undefined, error: "made-up transport failure" }),
      sample(8, { durationMs: 7, outcome: "aborted", status: undefined, error: "safety-threshold" }),
      sample(9, { durationMs: 8, outcome: "aborted", status: undefined, error: "safety-threshold" }),
    ];
    const [row] = summarizeCapacitySamples(contract(["/fast"]), trace(samples)).rows;

    // Ranked: 5 (failed in transport), 7, 8 (aborted), 10, 20, 30, 40, 50, 1000 (timed out). Four of the nine got no answer.
    expect(row?.latency).toEqual({ samples: 9, boundedSamples: 4, minMs: 5, p50Ms: 20, p95Ms: 1_000, p99Ms: 1_000, maxMs: 1_000 });
    expect(row?.outcomes).toEqual({ success: 4, httpError: 1, transportError: 1, timeout: 1, aborted: 2 });
    // Three failures over the seven attempts the scheduler did not itself abort.
    expect(row?.errorRate).toBe(3 / 7);
  });

  it("reports every admitted route and phase, with nulls and not zeros where no request ran", () => {
    // Warm-up of 2, three routes, and a run that stopped after 3 attempts: /c never reached its measure phase.
    const samples = [
      sample(1, { phase: "warmup", url: `${ORIGIN}/a` }),
      sample(2, { phase: "warmup", url: `${ORIGIN}/b` }),
      sample(3, { url: `${ORIGIN}/c`, outcome: "aborted", status: undefined }),
    ];
    const summary = summarizeCapacitySamples(contract(["/a", "/b", "/c"], 2), trace(samples));

    expect(summary.rows.map((row) => `${row.path} ${row.phase} ${row.attempts}`)).toEqual(["/a warmup 1", "/a measure 0", "/b warmup 1", "/b measure 0", "/c warmup 0", "/c measure 1"]);
    expect(summary.rows.find((row) => row.path === "/a" && row.phase === "measure")).toMatchObject({ attempts: 0, latency: null, windowMs: null, throughputPerSecond: null, errorRate: null });
    // Aborted by the scheduler: its wait is a lower bound, and there is nothing to judge an error rate on.
    expect(summary.rows.find((row) => row.path === "/c" && row.phase === "measure")).toMatchObject({ attempts: 1, latency: { samples: 1, boundedSamples: 1 }, errorRate: null });
    // A route whose every attempt failed in transport is ranked at the time it waited, all of it a lower bound (288-R2-1).
    expect(summarizeCapacitySamples(contract(["/fast"]), trace([sample(1, { outcome: "transport-error", status: undefined })])).rows[0]?.latency).toMatchObject({ samples: 1, boundedSamples: 1 });
    expect(summary.conservation).toEqual({ attempted: 3, samples: 3, inRows: 3 });
  });

  it("has no warm-up rows when the contract has no warm-up", () => {
    expect(summarizeCapacitySamples(contract(["/fast"]), trace(twenty())).rows.map((row) => row.phase)).toEqual(["measure"]);
  });
});

describe("capacity request conservation", () => {
  const intact = (): Sample[] => twenty();

  it("accepts the intact stream", () => {
    expect(() => summarizeCapacitySamples(contract(["/fast"]), trace(intact()))).not.toThrow();
  });

  it.each([
    ["one sample deleted", (samples: Sample[]) => trace(samples.slice(1), 20), /attempted 20 request\(s\) and retained 19 sample\(s\)/],
    ["one sample duplicated over another", (samples: Sample[]) => trace([...samples.slice(0, 19), samples[0]!]), /attempt 1 has more than one sample/],
    ["a sample for a request never attempted", (samples: Sample[]) => trace([...samples.slice(0, 19), sample(21)]), /names attempt 21, outside 1 through 20/],
    ["a sample that went somewhere the contract does not admit", (samples: Sample[]) => trace([...samples.slice(0, 19), sample(20, { url: "http://capacity.invalid/fast" })]), /not an admitted route/],
    ["a measured sample relabelled as warm-up", (samples: Sample[]) => trace([...samples.slice(0, 19), sample(20, { phase: "warmup" })]), /recorded as warmup/],
    ["an outcome count the samples do not hold", (samples: Sample[]) => ({ ...trace(samples), outcomes: { success: 19, httpError: 1, transportError: 0, timeout: 0, aborted: 0 } }), /samples hold 20 success outcome\(s\) and the scheduler counted 19/],
  ])("refuses %s", (_label, tamper, message) => {
    const act = (): unknown => summarizeCapacitySamples(contract(["/fast"]), tamper(intact()));
    expect(act).toThrow(CapacityEvidenceError);
    expect(act).toThrow(message);
  });
});

describe("capacity phase windows and process indicators", () => {
  it("derives each phase's window from the transport's own dispatch record", () => {
    const samples = [sample(1, { phase: "warmup", durationMs: 30 }), sample(2, { durationMs: 40 }), sample(3, { durationMs: 5 })];
    const windows = capacityPhaseWindows(new Map([[1, 100.5], [2, 120], [3, 200]]), trace(samples));
    expect(windows).toEqual([
      { phase: "warmup", startOffsetMs: 100.5, endOffsetMs: 130.5 },
      { phase: "measure", startOffsetMs: 120, endOffsetMs: 205 },
    ]);
  });

  it("refuses a sample the transport never dispatched", () => {
    expect(() => capacityPhaseWindows(new Map([[1, 0]]), trace([sample(1), sample(2)]))).toThrow(/attempt 2 has a sample and no dispatch record/);
  });

  it("computes the mean and the peak CPU rate from the counters, and says why where there is none", () => {
    const reading = (atOffsetMs: number, cpuUserMicros: number, rssBytes: number) => ({ atOffsetMs, cpuUserMicros, cpuSystemMicros: 0, rssBytes });
    // 150,000 CPU microseconds over 100 ms is a mean of 1.5 cores; the busier half used 79,000 in 50 ms, a peak of 1.58.
    expect(summarizeProcessSamples([reading(0, 1_000, 50), reading(50, 80_000, 90), reading(100, 151_000, 70)])).toEqual({ samples: 3, maxRssBytes: 90, cpuUtilization: 1.5, peakCpuUtilization: 1.58, cpuUnreadable: null });
    expect(summarizeProcessSamples([reading(0, 1_000, 50)])).toEqual({ samples: 1, maxRssBytes: 50, cpuUtilization: null, peakCpuUtilization: null, cpuUnreadable: "CPU use needs two readings inside the phase, and only one fell inside it." });
    expect(summarizeProcessSamples([])).toEqual({ samples: 0, maxRssBytes: null, cpuUtilization: null, peakCpuUtilization: null, cpuUnreadable: null });
  });

  // 288-R1-4: four cores for half the phase, then idle. The mean is 2 and the readings show an interval at 4.
  it("reports the peak between consecutive readings, which a mean over the phase hides", () => {
    const series = [0, 1_000_000, 2_000_000, 2_000_000, 2_000_000].map((cpuUserMicros, index) => ({ atOffsetMs: index * 250, cpuUserMicros, cpuSystemMicros: 0, rssBytes: 10 }));
    expect(summarizeProcessSamples(series)).toMatchObject({ cpuUtilization: 2, peakCpuUtilization: 4, cpuUnreadable: null });
  });

  it.each([
    ["a counter that goes backwards, even between two readings in the middle", [[0, 0], [250, 1_000_000], [500, 500_000], [750, 3_000_000]], /went backwards/],
    ["two readings at the same instant", [[0, 0], [250, 1_000_000], [250, 2_000_000]], /not in increasing time order/],
    ["a reading earlier than the one before it", [[0, 0], [250, 1_000_000], [100, 2_000_000]], /not in increasing time order/],
  ])("claims no CPU rate for a phase holding %s", (_label, pairs, reason) => {
    const summary = summarizeProcessSamples(pairs.map(([atOffsetMs, cpuUserMicros]) => ({ atOffsetMs: atOffsetMs!, cpuUserMicros: cpuUserMicros!, cpuSystemMicros: 0, rssBytes: 10 })));
    expect(summary).toMatchObject({ cpuUtilization: null, peakCpuUtilization: null, maxRssBytes: 10 });
    expect(summary.cpuUnreadable).toMatch(reason);
  });

  it("samples the runner at the start and at stop, on the clock it is given", () => {
    let now = 5;
    const sampler = startRunnerSampler(() => now, 60_000);
    now = 25;
    const samples = sampler.stop();

    expect(samples.map((entry) => entry.atOffsetMs)).toEqual([5, 25]);
    for (const entry of samples) {
      expect(entry.rssBytes).toBeGreaterThan(0);
      expect(entry.cpuUserMicros + entry.cpuSystemMicros).toBeGreaterThan(0);
      expect(entry.eventLoopDelayMaxMs).toBeGreaterThanOrEqual(0);
    }
  });

  it("scales the runner's sampling interval to the longest run the contract allows", () => {
    expect(runnerSampleIntervalMs({ concurrency: 1, maxRequests: 9, maxDurationMs: 2_000, requestTimeoutMs: 1_000 })).toBe(100);
    expect(runnerSampleIntervalMs({ concurrency: 1, maxRequests: null, maxDurationMs: 3_600_000, requestTimeoutMs: 1_000 })).toBe(1_800);
    // No duration cap: the bound is every request running to its timeout.
    expect(runnerSampleIntervalMs({ concurrency: 1, maxRequests: 10_000, maxDurationMs: null, requestTimeoutMs: 1_000 })).toBe(5_000);
  });
});

// M7 capacity evidence (GitLab #1150): what the raw request samples say, per admitted route and
// phase, and the process indicators recorded beside them.
//
// Every figure here is computed from the scheduler's own per-attempt records (capacity-runner.ts).
// Nothing is estimated. A row with no samples reports `null`, which the verdict table turns into a
// not-assessed row; it never reports a zero that would read as a measurement.
import { monitorEventLoopDelay } from "node:perf_hooks";
import type { CapacityEngagementContract, CapacityMethod, CapacityPhase } from "./capacity-contract.js";
import type { CapacitySchedulerTrace } from "./capacity-runner.js";

export class CapacityEvidenceError extends Error {
  override readonly name = "CapacityEvidenceError";
}

/**
 * Why a subject was not assessed, set where the record is made (GitLab #3037): `contract-left-out` is an evidence term the
 * contract leaves null (scope the engagement chose not to measure); `not-observed` is a measurement that was asked for and
 * did not happen (an observer that could not be read, a trace or plan that failed, a statement refused).
 */
export type CapacityNotAssessedCause = "contract-left-out" | "not-observed";

/** A collector that did not observe its subject says so, with what it tried and what would change the answer. */
export interface CapacityNotAssessed {
  readonly status: "not-assessed";
  readonly reason: string;
  readonly provenance: string;
  readonly falsifier: string;
  readonly cause: CapacityNotAssessedCause;
}

export function capacityNotAssessed(reason: string, provenance: string, falsifier: string, cause: CapacityNotAssessedCause): CapacityNotAssessed {
  return Object.freeze({ status: "not-assessed", reason, provenance, falsifier, cause });
}

type CapacitySample = CapacitySchedulerTrace["results"][number];
type CapacityOutcomes = CapacitySchedulerTrace["outcomes"];

interface CapacityLatencyDistribution {
  /** Attempts ranked: every attempt of the row, the bounded ones below among them. */
  readonly samples: number;
  /**
   * Of `samples`, the attempts that timed out, were aborted or failed in transport. Each waited at least its recorded
   * time, so it is ranked at that time as a LOWER BOUND. While this is above zero every figure here
   * is a lower bound on the true one, and no verdict may call it within budget.
   */
  readonly boundedSamples: number;
  readonly minMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly p99Ms: number;
  readonly maxMs: number;
}

export interface CapacityRouteMetrics {
  readonly method: CapacityMethod;
  readonly path: string;
  readonly phase: CapacityPhase;
  readonly attempts: number;
  readonly outcomes: CapacityOutcomes;
  /** Over every attempt: completed responses and, as lower bounds, the timed-out, aborted and transport-failed ones. `null` without attempts. */
  readonly latency: CapacityLatencyDistribution | null;
  /** First dispatch to last settle among this row's attempts. `null` without attempts. */
  readonly windowMs: number | null;
  /** Completed responses per second of `windowMs`. `null` when the window has no measurable length. */
  readonly throughputPerSecond: number | null;
  /** HTTP errors, transport errors and timeouts over the attempts the scheduler did not itself abort. `null` when there were none. */
  readonly errorRate: number | null;
}

export interface CapacitySampleSummary {
  /** `samples` equals `attempted`, and every sample is in exactly one row, or the summary is refused. */
  readonly conservation: { readonly attempted: number; readonly samples: number; readonly inRows: number };
  readonly rows: readonly CapacityRouteMetrics[];
}

const OUTCOME_FIELD: Readonly<Record<CapacitySample["outcome"], keyof CapacityOutcomes>> = {
  success: "success",
  "http-error": "httpError",
  "transport-error": "transportError",
  timeout: "timeout",
  aborted: "aborted",
};

function conservationFailure(detail: string): never {
  throw new CapacityEvidenceError(`capacity request conservation failed: ${detail}`);
}

function tally(samples: readonly CapacitySample[]): CapacityOutcomes {
  const outcomes = { success: 0, httpError: 0, transportError: 0, timeout: 0, aborted: 0 };
  for (const sample of samples) outcomes[OUTCOME_FIELD[sample.outcome]] += 1;
  return Object.freeze(outcomes);
}

/** Nearest-rank percentile of an ascending list: the smallest value with at least `percent`% of the samples at or below it. */
function nearestRank(ascending: readonly number[], percent: number): number {
  const rank = Math.max(1, Math.ceil((percent / 100) * ascending.length));
  return ascending[rank - 1]!;
}

/**
 * How each outcome the runner records enters the latency ranking. Every attempt is ranked: an
 * answered one at its response time, an unanswered one at the time it waited, a lower bound. A new
 * outcome kind does not compile until it is placed here, so none is left out by default.
 */
const LATENCY_RANK: Readonly<Record<CapacitySample["outcome"], "exact" | "lower-bound">> = {
  success: "exact",
  "http-error": "exact",
  timeout: "lower-bound",
  aborted: "lower-bound",
  "transport-error": "lower-bound",
};

/**
 * Leaving unanswered attempts out would rank only the requests that came back, which are the fast
 * ones: 90 answers in 10 ms beside 10 timeouts would read as a 10 ms p99 (288-R1-1), and so would 5
 * connections reset after 900 ms (288-R2-1). Ranked at the time each waited, every percentile is at
 * most its true value, since replacing a value by a smaller one never raises an order statistic. A
 * connection refused at once ranks near zero, which lowers a percentile and never raises one.
 */
function latencyOf(samples: readonly CapacitySample[]): CapacityLatencyDistribution | null {
  if (samples.length === 0) return null;
  const ascending = samples.map((sample) => sample.durationMs).sort((left, right) => left - right);
  return Object.freeze({
    samples: ascending.length,
    boundedSamples: samples.filter((sample) => LATENCY_RANK[sample.outcome] === "lower-bound").length,
    minMs: ascending[0]!,
    p50Ms: nearestRank(ascending, 50),
    p95Ms: nearestRank(ascending, 95),
    p99Ms: nearestRank(ascending, 99),
    maxMs: ascending[ascending.length - 1]!,
  });
}

function routeMetrics(method: CapacityMethod, path: string, phase: CapacityPhase, samples: readonly CapacitySample[]): CapacityRouteMetrics {
  const outcomes = tally(samples);
  const latency = latencyOf(samples);
  // Reduced, not spread into Math.max: a contract may admit a million requests.
  const firstDispatch = samples.reduce((earliest, sample) => Math.min(earliest, sample.startedOffsetMs), Infinity);
  const lastSettle = samples.reduce((latest, sample) => Math.max(latest, sample.startedOffsetMs + sample.durationMs), -Infinity);
  const windowMs = samples.length === 0 ? null : lastSettle - firstDispatch;
  const judged = samples.length - outcomes.aborted;
  return Object.freeze({
    method,
    path,
    phase,
    attempts: samples.length,
    outcomes,
    latency,
    windowMs,
    throughputPerSecond: windowMs === null || windowMs <= 0 ? null : (outcomes.success + outcomes.httpError) / (windowMs / 1_000),
    errorRate: judged === 0 ? null : (outcomes.httpError + outcomes.transportError + outcomes.timeout) / judged,
  });
}

/**
 * One row per admitted route and phase, from the raw samples. Refuses (throws) when the sample stream
 * does not account for every attempt exactly once: a deleted or duplicated sample would otherwise move
 * a percentile with nothing to show for it.
 */
export function summarizeCapacitySamples(contract: CapacityEngagementContract, scheduler: CapacitySchedulerTrace): CapacitySampleSummary {
  const { results, attempted } = scheduler;
  if (results.length !== attempted) conservationFailure(`the scheduler attempted ${attempted} request(s) and retained ${results.length} sample(s)`);

  const seen = new Set<number>();
  const byRow = new Map<string, CapacitySample[]>();
  for (const sample of results) {
    if (!Number.isInteger(sample.attempt) || sample.attempt < 1 || sample.attempt > attempted) conservationFailure(`a sample names attempt ${sample.attempt}, outside 1 through ${attempted}`);
    if (seen.has(sample.attempt)) conservationFailure(`attempt ${sample.attempt} has more than one sample`);
    seen.add(sample.attempt);

    const phase: CapacityPhase = sample.attempt <= contract.warmup.requests ? "warmup" : "measure";
    if (sample.phase !== phase) conservationFailure(`attempt ${sample.attempt} is recorded as ${sample.phase}, and the contract's warm-up of ${contract.warmup.requests} request(s) makes it ${phase}`);

    const relative = sample.url.startsWith(contract.target.origin) ? sample.url.slice(contract.target.origin.length) : null;
    if (!contract.routes.some((route) => route.method === sample.method && route.path === relative)) conservationFailure(`attempt ${sample.attempt} went to ${sample.method} ${sample.url}, which is not an admitted route`);

    const key = `${sample.method} ${relative} ${phase}`;
    const row = byRow.get(key);
    if (row === undefined) byRow.set(key, [sample]);
    else row.push(sample);
  }

  const recorded = tally(results);
  for (const field of Object.keys(recorded) as (keyof CapacityOutcomes)[]) {
    if (recorded[field] !== scheduler.outcomes[field]) conservationFailure(`the samples hold ${recorded[field]} ${field} outcome(s) and the scheduler counted ${scheduler.outcomes[field]}`);
  }

  // A contract with no warm-up requests has no warm-up phase to report on.
  const phases: readonly CapacityPhase[] = contract.warmup.requests > 0 ? ["warmup", "measure"] : ["measure"];
  const rows = contract.routes.flatMap((route) => phases.map((phase) => routeMetrics(route.method, route.path, phase, byRow.get(`${route.method} ${route.path} ${phase}`) ?? [])));
  return Object.freeze({
    conservation: Object.freeze({ attempted, samples: results.length, inRows: rows.reduce((sum, row) => sum + row.attempts, 0) }),
    rows: Object.freeze(rows),
  });
}

export interface CapacityPhaseWindow {
  readonly phase: CapacityPhase;
  readonly startOffsetMs: number;
  readonly endOffsetMs: number;
}

/**
 * When each phase ran, on the evidence clock the observers also stamp their samples with.
 * `dispatchOffsets` is the transport's own record of when it sent each attempt; an attempt the
 * scheduler reports that the transport never sent is a conservation failure, not a gap to skip.
 */
export function capacityPhaseWindows(dispatchOffsets: ReadonlyMap<number, number>, scheduler: CapacitySchedulerTrace): readonly CapacityPhaseWindow[] {
  const windows = new Map<CapacityPhase, { startOffsetMs: number; endOffsetMs: number }>();
  for (const sample of scheduler.results) {
    const dispatched = dispatchOffsets.get(sample.attempt);
    if (dispatched === undefined) conservationFailure(`attempt ${sample.attempt} has a sample and no dispatch record`);
    const window = windows.get(sample.phase);
    const end = dispatched + sample.durationMs;
    if (window === undefined) windows.set(sample.phase, { startOffsetMs: dispatched, endOffsetMs: end });
    else {
      window.startOffsetMs = Math.min(window.startOffsetMs, dispatched);
      window.endOffsetMs = Math.max(window.endOffsetMs, end);
    }
  }
  return Object.freeze((["warmup", "measure"] as const).flatMap((phase) => {
    const window = windows.get(phase);
    return window === undefined ? [] : [Object.freeze({ phase, ...window })];
  }));
}

export function inCapacityWindow(atOffsetMs: number, window: CapacityPhaseWindow): boolean {
  return atOffsetMs >= window.startOffsetMs && atOffsetMs <= window.endOffsetMs;
}

/** Cumulative CPU time and resident memory of one process at one instant. The runner samples its own; a target reports its through an observer. */
export interface CapacityProcessSample {
  readonly atOffsetMs: number;
  readonly cpuUserMicros: number;
  readonly cpuSystemMicros: number;
  readonly rssBytes: number;
}

export interface CapacityRunnerSample extends CapacityProcessSample {
  /** Longest event-loop delay since the previous sample. A load generator that is itself stalled measures its own delay, not the target's. */
  readonly eventLoopDelayMaxMs: number;
}

export interface CapacityProcessSummary {
  readonly samples: number;
  readonly maxRssBytes: number | null;
  /** Mean CPU rate from the first reading to the last: CPU seconds per second of wall time, above 1 meaning more than one core. Descriptive only; no budget is compared with it. */
  readonly cpuUtilization: number | null;
  /**
   * Highest CPU rate between two consecutive readings: what a `maxCpuUtilization` budget is compared
   * with. A mean would let half a phase at four cores pass a budget of three (288-R1-4). It is a peak
   * at the sampling interval: a spike shorter than the interval is averaged within it.
   */
  readonly peakCpuUtilization: number | null;
  /** Why there is no CPU figure although readings exist. `null` when there is a figure, or no reading at all. */
  readonly cpuUnreadable: string | null;
}

export function summarizeProcessSamples(samples: readonly CapacityProcessSample[]): CapacityProcessSummary {
  const first = samples[0];
  const last = samples[samples.length - 1];
  if (first === undefined || last === undefined) return Object.freeze({ samples: 0, maxRssBytes: null, cpuUtilization: null, peakCpuUtilization: null, cpuUnreadable: null });

  const cpuMicros = (sample: CapacityProcessSample): number => sample.cpuUserMicros + sample.cpuSystemMicros;
  let cpuUnreadable: string | null = samples.length < 2 ? "CPU use needs two readings inside the phase, and only one fell inside it." : null;
  let peakCpuUtilization = 0;
  for (let index = 1; index < samples.length && cpuUnreadable === null; index += 1) {
    const wallMs = samples[index]!.atOffsetMs - samples[index - 1]!.atOffsetMs;
    const usedMicros = cpuMicros(samples[index]!) - cpuMicros(samples[index - 1]!);
    // One bad pair voids the phase: skipping it would report a peak that leaves out the interval nobody could read.
    if (wallMs <= 0) cpuUnreadable = "Two consecutive readings are not in increasing time order, so no CPU rate is claimed for the phase.";
    else if (usedMicros < 0) cpuUnreadable = "The CPU counters went backwards between two readings (a restarted process), so no CPU rate is claimed for the phase.";
    else peakCpuUtilization = Math.max(peakCpuUtilization, usedMicros / (wallMs * 1_000));
  }
  return Object.freeze({
    samples: samples.length,
    maxRssBytes: samples.reduce((peak, sample) => Math.max(peak, sample.rssBytes), 0),
    cpuUtilization: cpuUnreadable === null ? (cpuMicros(last) - cpuMicros(first)) / ((last.atOffsetMs - first.atOffsetMs) * 1_000) : null,
    peakCpuUtilization: cpuUnreadable === null ? peakCpuUtilization : null,
    cpuUnreadable,
  });
}

// How often the runner samples itself. A measurement cadence, not a budget: about 2,000 samples over
// the longest run the contract allows, and no more often than every 100 ms.
const RUNNER_SAMPLE_FLOOR_MS = 100;
const RUNNER_SAMPLE_TARGET = 2_000;

export function runnerSampleIntervalMs(budget: CapacityEngagementContract["budget"]): number {
  const longestRunMs = budget.maxDurationMs ?? (budget.maxRequests ?? 0) * budget.requestTimeoutMs;
  return Math.max(RUNNER_SAMPLE_FLOOR_MS, Math.ceil(longestRunMs / RUNNER_SAMPLE_TARGET));
}

interface CapacityRunnerSampler {
  stop(): readonly CapacityRunnerSample[];
}

/** Samples this process (the load generator) at the start, every `intervalMs`, and at `stop()`. */
export function startRunnerSampler(clock: () => number, intervalMs: number): CapacityRunnerSampler {
  const delay = monitorEventLoopDelay({ resolution: 20 });
  delay.enable();
  const samples: CapacityRunnerSample[] = [];
  const sample = (): void => {
    const cpu = process.cpuUsage();
    samples.push(Object.freeze({
      atOffsetMs: clock(),
      cpuUserMicros: cpu.user,
      cpuSystemMicros: cpu.system,
      rssBytes: process.memoryUsage.rss(),
      eventLoopDelayMaxMs: delay.max / 1e6,
    }));
    delay.reset();
  };

  sample();
  const timer = setInterval(sample, intervalMs);
  timer.unref();
  return {
    stop: () => {
      clearInterval(timer);
      sample();
      delay.disable();
      return Object.freeze([...samples]);
    },
  };
}

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { normalizeCapacityEvidence, requireEmptyCapacityArtifactDirectory, type CapacityNotAssessedRecord, type CapacityRawEvidence, type CapacityVerdictRow } from "./capacity-artifact.js";
import { admitCapacityContract, capacityContractTrace, parseCapacityContract } from "./capacity-contract.js";
import { capacityNotAssessed, capacityPhaseWindows, summarizeCapacitySamples } from "./capacity-metrics.js";
import type { CapacityGoldenPathAttribution, CapacityObserverSeries, CapacityPoolReading, CapacityProcessReading } from "./capacity-observers.js";
import type { CapacityPlanResult } from "./capacity-postgres.js";
import type { CapacitySchedulerTrace } from "./capacity-runner.js";

// GitLab #1150, criterion 5: every metric is compared with the number the engagement contract
// states and with nothing else. These cases hold the observation still and move only the contract,
// then hold the contract still and make the evidence partial.
type Sample = CapacitySchedulerTrace["results"][number];

const ORIGIN = "http://127.0.0.1:43123";
const SAMPLES: readonly Sample[] = [10, 20, 30, 40].map((durationMs, index) => ({
  attempt: index + 1,
  phase: "measure",
  method: "GET",
  url: `${ORIGIN}/orders`,
  startedOffsetMs: index * 100,
  durationMs,
  outcome: "success",
  status: 200,
}));
// Four completed responses between 0 and 340 ms.
const THROUGHPUT = 4 / 0.34;

interface Terms {
  budget?: Record<string, unknown>;
  pool?: Record<string, unknown> | null;
  resources?: Record<string, unknown> | null;
  maxQueriesPerRequest?: number | null;
  hotQuery?: Record<string, unknown>;
  routes?: string[];
}

function contractWith(terms: Terms, version: 1 | 2 = 2) {
  const observer = (path: string, budget: Record<string, unknown>) => ({ adapter: "http-json", path, sampleIntervalMs: 10, maxSamples: 100, budget });
  const loadOnly = {
    version,
    target: { origin: ORIGIN, environment: "local" },
    authorization: { dynamicOptIn: true, connectedOptIn: false, writtenAuthorization: null },
    routes: (terms.routes ?? ["/orders"]).map((path) => ({ path, method: "GET" })),
    testData: { owner: "capacity-artifact-test", disposable: true },
    budget: { concurrency: 1, maxRequests: 4, maxDurationMs: 5_000, requestTimeoutMs: 1_000 },
    warmup: { requests: 0, countTowardBudget: true, applyAbortThresholds: true },
    abort: { maxErrors: 10, maxTimeouts: 10, maxLatencyMs: 900 },
  };
  if (version === 1) return parseCapacityContract(loadOnly);
  return parseCapacityContract({
    ...loadOnly,
    evidence: {
      budgets: [{ path: "/orders", method: "GET", phase: "measure", latencyMs: { p50: null, p95: null, p99: null }, minThroughputPerSecond: null, maxErrorRate: null, maxTimeouts: null, maxAborted: null, ...terms.budget }],
      targetResources: terms.resources === null ? null : observer("/__harvey/process", { maxRssBytes: null, maxCpuUtilization: null, ...terms.resources }),
      pool: terms.pool === null ? null : observer("/__harvey/pool", { maxSaturation: null, maxWaiting: null, ...terms.pool }),
      queryCounts: { trace: { adapter: "http-json", path: "/__harvey/query-trace" }, goldenPaths: [{ path: "/orders", method: "GET", maxQueriesPerRequest: terms.maxQueriesPerRequest ?? null }] },
      plans: {
        database: { host: "127.0.0.1", port: 54322, name: "postgres" },
        statementTimeoutMs: 1_000,
        analyzeAuthorization: "made-up-analyze-approval-31",
        hotQueries: [{ id: "orders-by-note", sql: "select id from made_up_orders where note = 'made-up-note-17'", maxTotalCost: null, analyze: null, ...terms.hotQuery }],
      },
    },
  });
}

function series<T>(readings: readonly { atOffsetMs: number; value: T }[], failures: readonly number[] = []): CapacityObserverSeries<T> {
  return {
    adapter: "http-json",
    url: `${ORIGIN}/__harvey/observer`,
    sampleIntervalMs: 10,
    maxSamples: 100,
    requests: readings.length + failures.length,
    stoppedBy: "run-end",
    readings,
    failures: failures.map((atOffsetMs) => ({ atOffsetMs, error: "HTTP 500" })),
  };
}

const pool = (inUse: number, waiting = 0): CapacityPoolReading => ({ size: 10, inUse, waiting });
const attribution = (attributed: readonly number[], unattributed = 0): CapacityGoldenPathAttribution => ({
  method: "GET",
  path: "/orders",
  phase: "measure",
  completedRequests: attributed.length + unattributed,
  attributed: attributed.map((queries, index) => ({ attempt: index + 1, queries })),
  unattributed: Array.from({ length: unattributed }, (_, index) => ({ attempt: attributed.length + index + 1, reason: "overlapping-request" as const })),
});
const plan = (totalCost: number, executionMs: number | null) => ({ rawSha256: "0".repeat(64), totalCost, planningMs: null, executionMs, withheldKeys: [], plan: { "Node Type": "Seq Scan", "Total Cost": totalCost } });
const collected = (analyze: Extract<CapacityPlanResult, { status: "collected" }>["analyze"]): CapacityPlanResult => ({
  id: "orders-by-note",
  status: "collected",
  sqlSha256: "1".repeat(64),
  redactedSql: "select id from made_up_orders where note = '?'",
  statements: [],
  readOnly: { transactionReadOnly: "on", statementTimeoutMs: 1_000, ended: "rollback" },
  explain: plan(99.5, null),
  analyze,
});

interface Observed {
  samples?: readonly Sample[];
  pool?: CapacityRawEvidence["pool"];
  targetResources?: CapacityRawEvidence["targetResources"];
  queries?: readonly CapacityGoldenPathAttribution[];
  plans?: CapacityRawEvidence["plans"];
}

function verdicts(terms: Terms, observed: Observed = {}, version: 1 | 2 = 2): { row: (subject: string, metric: string) => CapacityVerdictRow; counts: { withinBudget: number; overBudget: number; notAssessed: number }; records: readonly CapacityNotAssessedRecord[] } {
  const contract = contractWith(terms, version);
  const results = observed.samples ?? SAMPLES;
  const scheduler: CapacitySchedulerTrace = {
    concurrencyLimit: 1,
    requestLimit: 4,
    durationLimitMs: 5_000,
    requestTimeoutMs: 1_000,
    attempted: results.length,
    maxInFlight: 1,
    elapsedMs: 340,
    stopReason: "request-cap",
    threshold: null,
    outcomes: {
      success: results.filter((sample) => sample.outcome === "success").length,
      httpError: results.filter((sample) => sample.outcome === "http-error").length,
      transportError: results.filter((sample) => sample.outcome === "transport-error").length,
      timeout: results.filter((sample) => sample.outcome === "timeout").length,
      aborted: results.filter((sample) => sample.outcome === "aborted").length,
    },
    results,
  };
  const raw: CapacityRawEvidence = {
    receipt: { receiptVersion: 1, parse: capacityContractTrace(contract), admission: admitCapacityContract(contract).trace, scheduler },
    samples: summarizeCapacitySamples(contract, scheduler),
    phaseWindows: capacityPhaseWindows(new Map(results.map((sample) => [sample.attempt, sample.startedOffsetMs])), scheduler),
    runner: { sampleIntervalMs: 100, samples: [] },
    targetResources: observed.targetResources ?? series<CapacityProcessReading>([{ atOffsetMs: 50, value: { cpuUserMicros: 1_000, cpuSystemMicros: 0, rssBytes: 500 } }, { atOffsetMs: 250, value: { cpuUserMicros: 101_000, cpuSystemMicros: 0, rssBytes: 700 } }]),
    pool: observed.pool ?? series([{ atOffsetMs: 50, value: pool(2) }, { atOffsetMs: 150, value: pool(4, 1) }]),
    queries: { requestHeader: "x-harvey-capacity-request", issued: [], trace: { requests: [], queries: [] }, attribution: observed.queries ?? [attribution([2, 2, 2, 2])] },
    plans: observed.plans ?? { sessionClosed: true, results: [collected({ status: "not-requested" })] },
  };
  const normalized = normalizeCapacityEvidence(contract, raw, new Date(0));
  return {
    records: normalized.notAssessed,
    counts: normalized.counts,
    row: (subject, metric) => {
      const found = normalized.verdicts.find((candidate) => candidate.subject === subject && candidate.metric === metric);
      if (found === undefined) throw new Error(`no verdict row for ${subject} ${metric}`);
      return found;
    },
  };
}

const ROUTE = "GET /orders (measure)";
const POOL = "connection pool (measure)";
const RESOURCES = "target resources (measure)";
const HOT = "hot query orders-by-note";

describe("capacity verdicts come from the contract's stated budgets", () => {
  it.each<[string, Terms, string, string, number, number]>([
    ["latency p95", { budget: { latencyMs: { p50: null, p95: 40, p99: null } } }, ROUTE, "latency.p95Ms", 40, 40],
    ["throughput", { budget: { minThroughputPerSecond: 10 } }, ROUTE, "throughputPerSecond", THROUGHPUT, 10],
    ["error rate", { budget: { maxErrorRate: 0 } }, ROUTE, "errorRate", 0, 0],
    ["timeouts", { budget: { maxTimeouts: 0 } }, ROUTE, "timeouts", 0, 0],
    ["pool saturation", { pool: { maxSaturation: 0.4 } }, POOL, "pool.saturation", 0.4, 0.4],
    ["pool waiting", { pool: { maxWaiting: 1 } }, POOL, "pool.waiting", 1, 1],
    ["target memory", { resources: { maxRssBytes: 700 } }, RESOURCES, "targetResources.maxRssBytes", 700, 700],
    ["target CPU", { resources: { maxCpuUtilization: 0.5 } }, RESOURCES, "targetResources.cpuUtilization", 0.5, 0.5],
    ["queries per request", { maxQueriesPerRequest: 2 }, ROUTE, "queries.maxPerRequest", 2, 2],
    ["plan cost", { hotQuery: { maxTotalCost: 150 } }, HOT, "plan.totalCost", 99.5, 150],
  ])("%s at its budget is within budget", (_label, terms, subject, metric, observed, budget) => {
    expect(verdicts(terms).row(subject, metric)).toMatchObject({ verdict: "within-budget", observed, budget, reason: null, budgetSource: expect.stringMatching(/^contract\.evidence\./) });
  });

  it.each<[string, Terms, string, string]>([
    ["latency p95", { budget: { latencyMs: { p50: null, p95: 39, p99: null } } }, ROUTE, "latency.p95Ms"],
    ["throughput", { budget: { minThroughputPerSecond: 12 } }, ROUTE, "throughputPerSecond"],
    ["pool saturation", { pool: { maxSaturation: 0.39 } }, POOL, "pool.saturation"],
    ["pool waiting", { pool: { maxWaiting: 0 } }, POOL, "pool.waiting"],
    ["target memory", { resources: { maxRssBytes: 699 } }, RESOURCES, "targetResources.maxRssBytes"],
    ["target CPU", { resources: { maxCpuUtilization: 0.49 } }, RESOURCES, "targetResources.cpuUtilization"],
    ["queries per request", { maxQueriesPerRequest: 1 }, ROUTE, "queries.maxPerRequest"],
    ["plan cost", { hotQuery: { maxTotalCost: 99 } }, HOT, "plan.totalCost"],
  ])("the same %s against a tighter contract is over budget", (_label, terms, subject, metric) => {
    expect(verdicts(terms).row(subject, metric)).toMatchObject({ verdict: "over-budget", reason: null });
  });

  it("is not assessed, with the observation still shown, once the contract's number is removed", () => {
    const unstated = verdicts({});

    for (const [subject, metric, observed] of [
      [ROUTE, "latency.p95Ms", 40],
      [ROUTE, "throughputPerSecond", THROUGHPUT],
      [POOL, "pool.saturation", 0.4],
      [RESOURCES, "targetResources.maxRssBytes", 700],
      [ROUTE, "queries.maxPerRequest", 2],
      [HOT, "plan.totalCost", 99.5],
    ] as const) {
      expect(unstated.row(subject, metric)).toEqual({ subject, metric, observed, budget: null, budgetSource: null, verdict: "not-assessed", reason: "The contract states no budget for this metric." });
    }
    // No stated budget anywhere means no verdict anywhere: nothing is compared with a built-in number.
    expect(unstated.counts).toMatchObject({ withinBudget: 0, overBudget: 0 });
    expect(verdicts({}, {}, 1).counts).toMatchObject({ withinBudget: 0, overBudget: 0 });
  });
});

// 288-R1-1, 288-R2-1: a route whose slowest requests never came back must not read as fast.
describe("capacity latency verdicts when requests timed out or were aborted", () => {
  const attempts = (answered: number, others: number, outcome: Sample["outcome"], otherMs = 1_000): Sample[] =>
    Array.from({ length: answered + others }, (_, index): Sample => ({
      attempt: index + 1,
      phase: "measure",
      method: "GET",
      url: `${ORIGIN}/orders`,
      startedOffsetMs: index * 10,
      durationMs: index < answered ? 10 : otherMs,
      outcome: index < answered ? "success" : outcome,
      status: index < answered || outcome === "success" ? 200 : outcome === "http-error" ? 502 : undefined,
    }));
  const p = (budget: Partial<Record<"p50" | "p95" | "p99", number>>): Terms => ({ budget: { latencyMs: { p50: null, p95: null, p99: null, ...budget } } });

  it.each(["timeout", "aborted"] as const)("is over budget when the lower bound already breaches: 90 answers at 10 ms and 10 %s attempts at 1,000 ms against a 50 ms p99", (outcome) => {
    expect(verdicts(p({ p99: 50 }), { samples: attempts(90, 10, outcome) }).row(ROUTE, "latency.p99Ms")).toMatchObject({
      verdict: "over-budget",
      observed: 1_000,
      budget: 50,
      reason: "Over budget on what was observed. 10 of 100 ranked attempt(s) got no answer (timed out, aborted or failed in transport) and are counted at the time they waited, so this figure is a lower bound.",
    });
  });

  // 288-R2-1: a connection reset after a wait is a slow request with no answer, as a timeout is.
  it("is over budget when 95 answer in 10 ms and 5 connections fail after 900 ms, against a 50 ms p99", () => {
    expect(verdicts(p({ p99: 50 }), { samples: attempts(95, 5, "transport-error", 900) }).row(ROUTE, "latency.p99Ms")).toMatchObject({
      verdict: "over-budget",
      observed: 900,
      budget: 50,
      reason: "Over budget on what was observed. 5 of 100 ranked attempt(s) got no answer (timed out, aborted or failed in transport) and are counted at the time they waited, so this figure is a lower bound.",
    });
  });

  it.each([0, 1])("is not assessed, not within budget, when one connection is refused at once (%i ms)", (refusedMs) => {
    const refused = verdicts(p({ p50: 50, p95: 50, p99: 50 }), { samples: attempts(99, 1, "transport-error", refusedMs) });
    expect(["latency.p50Ms", "latency.p95Ms", "latency.p99Ms"].map((metric) => refused.row(ROUTE, metric).verdict)).toEqual(["not-assessed", "not-assessed", "not-assessed"]);
    expect(refused.row(ROUTE, "latency.p99Ms")).toMatchObject({ observed: 10, reason: expect.stringContaining("1 of 100 ranked attempt(s) got no answer") });
    expect(refused.counts.withinBudget).toBe(0);
  });

  it("says so when every attempt failed in transport, and judges the time they waited as a lower bound", () => {
    const reason = "Every attempt to this route failed in transport in this phase, so no response time was measured; this figure is the time the attempts waited, a lower bound.";
    expect(verdicts(p({ p99: 50 }), { samples: attempts(0, 3, "transport-error", 1) }).row(ROUTE, "latency.p99Ms")).toMatchObject({ verdict: "not-assessed", observed: 1, reason });
    expect(verdicts(p({ p99: 50 }), { samples: attempts(0, 3, "transport-error", 900) }).row(ROUTE, "latency.p99Ms")).toMatchObject({ verdict: "over-budget", observed: 900, reason: `Over budget on what was observed. ${reason}` });
  });

  // The class rule: every attempt that was sent is ranked, at its response time when it was answered
  // and as a lower bound when it was not. An outcome kind the runner gains does not compile here
  // until it is given a row, and the two cases below then hold it to that row.
  const RANKED: Record<Sample["outcome"], "exact" | "lower-bound"> = { success: "exact", "http-error": "exact", timeout: "lower-bound", aborted: "lower-bound", "transport-error": "lower-bound" };
  it.each(Object.entries(RANKED) as [Sample["outcome"], "exact" | "lower-bound"][])("ranks a %s attempt (%s): slow ones breach the budget, and a fast one passes only when it was answered", (outcome, rank) => {
    // Five slow attempts of this kind are the top five of 100, so they are the p99 whatever the kind.
    expect(verdicts(p({ p99: 50 }), { samples: attempts(95, 5, outcome, 900) }).row(ROUTE, "latency.p99Ms")).toMatchObject({ verdict: "over-budget", observed: 900 });
    // One fast attempt of this kind beside 99 answers: only an answered one leaves the figure exact.
    const fast = verdicts(p({ p50: 50, p95: 50, p99: 50 }), { samples: attempts(99, 1, outcome, 1) });
    const expected = rank === "exact" ? "within-budget" : "not-assessed";
    expect(["latency.p50Ms", "latency.p95Ms", "latency.p99Ms"].map((metric) => fast.row(ROUTE, metric).verdict)).toEqual([expected, expected, expected]);
  });

  it("is not assessed, never within budget, when the lower bound does not breach", () => {
    // The same run against a p50 budget: the 50th ranked attempt answered in 10 ms, and the true median is no lower than that.
    const bounded = verdicts(p({ p50: 50, p95: 2_000 }), { samples: attempts(90, 10, "timeout") });
    expect(bounded.row(ROUTE, "latency.p50Ms")).toMatchObject({ verdict: "not-assessed", observed: 10, budget: 50, reason: expect.stringContaining("10 of 100 ranked attempt(s) got no answer") });
    expect(bounded.row(ROUTE, "latency.p95Ms")).toMatchObject({ verdict: "not-assessed", observed: 1_000, budget: 2_000 });
    expect(bounded.counts.withinBudget).toBe(0);

    // 60 of 100 timing out used to read as three passes at 10 ms.
    const mostlyTimedOut = verdicts(p({ p50: 50, p95: 50, p99: 50 }), { samples: attempts(40, 60, "timeout") });
    expect(["latency.p50Ms", "latency.p95Ms", "latency.p99Ms"].map((metric) => mostlyTimedOut.row(ROUTE, metric).verdict)).toEqual(["over-budget", "over-budget", "over-budget"]);
  });

  it("still judges a route normally when every attempt answered", () => {
    expect(verdicts(p({ p99: 50 }), { samples: attempts(100, 0, "timeout") }).row(ROUTE, "latency.p99Ms")).toMatchObject({ verdict: "within-budget", observed: 10, reason: null });
  });
});

describe("capacity verdicts on partial evidence", () => {
  const partialPool = series([{ atOffsetMs: 50, value: pool(2) }], [150]);

  it("does not call a phase within budget when one of its samples could not be read", () => {
    expect(verdicts({ pool: { maxSaturation: 0.5 } }, { pool: partialPool }).row(POOL, "pool.saturation")).toMatchObject({
      verdict: "not-assessed",
      observed: 0.2,
      budget: 0.5,
      reason: "1 of 2 sample(s) in this phase could not be read.",
    });
  });

  it("still reports a breach the readable samples show, since the full maximum is no lower", () => {
    expect(verdicts({ pool: { maxSaturation: 0.1 } }, { pool: partialPool }).row(POOL, "pool.saturation")).toMatchObject({
      verdict: "over-budget",
      observed: 0.2,
      reason: "Over budget on what was observed. 1 of 2 sample(s) in this phase could not be read.",
    });
  });

  it("applies the same rule to requests whose queries could not be attributed", () => {
    const partial = { queries: [attribution([2], 3)] };
    expect(verdicts({ maxQueriesPerRequest: 3 }, partial).row(ROUTE, "queries.maxPerRequest")).toMatchObject({ verdict: "not-assessed", observed: 2, reason: expect.stringContaining("3 of 4 completed request(s) could not be attributed (3 overlapping-request)") });
    expect(verdicts({ maxQueriesPerRequest: 1 }, partial).row(ROUTE, "queries.maxPerRequest")).toMatchObject({ verdict: "over-budget", observed: 2 });
    expect(verdicts({ maxQueriesPerRequest: 3 }, { queries: [attribution([], 4)] }).row(ROUTE, "queries.maxPerRequest")).toMatchObject({ verdict: "not-assessed", observed: null, reason: expect.stringContaining("None of the 4 completed request(s)") });
  });

  it("reports no observation, not a zero, where nothing was observed", () => {
    // A second admitted route that no request reached, with a budget stated for the first only.
    const unreached = verdicts({ routes: ["/orders", "/never"], budget: { maxTimeouts: 0 } });
    expect(unreached.row("GET /never (measure)", "timeouts")).toMatchObject({ verdict: "not-assessed", observed: null, reason: "No request was sent to this route in this phase." });
    expect(unreached.row(ROUTE, "timeouts")).toMatchObject({ verdict: "within-budget", observed: 0 });

    const outside = series([{ atOffsetMs: 5_000, value: pool(9, 9) }]);
    expect(verdicts({ pool: { maxSaturation: 0.5 } }, { pool: outside }).row(POOL, "pool.saturation")).toMatchObject({ verdict: "not-assessed", observed: null, reason: expect.stringContaining("No sample fell inside this phase") });

    const oneReading = series<CapacityProcessReading>([{ atOffsetMs: 50, value: { cpuUserMicros: 1, cpuSystemMicros: 1, rssBytes: 500 } }]);
    expect(verdicts({ resources: { maxCpuUtilization: 1 } }, { targetResources: oneReading }).row(RESOURCES, "targetResources.cpuUtilization")).toMatchObject({ verdict: "not-assessed", observed: null, reason: expect.stringContaining("two readings") });
  });
});

// 288-R1-4: a CPU ceiling is a maximum, so it is held against the busiest interval and not the phase average.
describe("capacity CPU verdict", () => {
  // One second of measured phase, so that readings every 250 ms fall inside it.
  const second: Sample[] = [0, 300, 600, 900].map((startedOffsetMs, index) => ({ attempt: index + 1, phase: "measure", method: "GET", url: `${ORIGIN}/orders`, startedOffsetMs, durationMs: 100, outcome: "success", status: 200 }));
  const cpu = (cumulativeMicros: readonly number[]) => series<CapacityProcessReading>(cumulativeMicros.map((cpuUserMicros, index) => ({ atOffsetMs: index * 250, value: { cpuUserMicros, cpuSystemMicros: 0, rssBytes: 10 } })));
  const row = (budget: number, cumulativeMicros: readonly number[]) => verdicts({ resources: { maxCpuUtilization: budget } }, { samples: second, targetResources: cpu(cumulativeMicros) }).row(RESOURCES, "targetResources.cpuUtilization");

  it("is over a budget of 3 when the target ran at 4 cores for half the phase, though the phase averages 2", () => {
    expect(row(3, [0, 1_000_000, 2_000_000, 2_000_000, 2_000_000])).toMatchObject({ verdict: "over-budget", observed: 4, budget: 3, reason: null });
    // The same load spread evenly is 2 cores in every interval, and within the same budget.
    expect(row(3, [0, 500_000, 1_000_000, 1_500_000, 2_000_000])).toMatchObject({ verdict: "within-budget", observed: 2 });
  });

  it("is not assessed when a counter goes backwards between two readings, with the reason", () => {
    expect(row(3, [0, 1_000_000, 500_000, 600_000, 700_000])).toMatchObject({ verdict: "not-assessed", observed: null, budget: 3, reason: expect.stringContaining("went backwards between two readings") });
  });
});

describe("capacity plan verdicts", () => {
  const budgets: Terms = { hotQuery: { maxTotalCost: 150, analyze: { maxExecutionMs: 1 } } };

  it("judges execution time only where the statement was executed", () => {
    const executed = verdicts(budgets, { plans: { sessionClosed: true, results: [collected({ status: "collected", authorization: "recorded", capture: plan(99.5, 1.5) })] } });
    expect(executed.row(HOT, "plan.executionMs")).toMatchObject({ verdict: "over-budget", observed: 1.5, budget: 1, budgetSource: "contract.evidence.plans.hotQueries[0].analyze.maxExecutionMs" });
    expect(executed.row(HOT, "plan.totalCost")).toMatchObject({ verdict: "within-budget", observed: 99.5 });

    const refused = verdicts(budgets, { plans: { sessionClosed: true, results: [collected({ status: "refused", reason: "The statement was not executed, because it is not proven read-only: it calls made_up_side_effect." })] } });
    expect(refused.row(HOT, "plan.executionMs")).toMatchObject({ verdict: "not-assessed", observed: null, reason: expect.stringContaining("made_up_side_effect") });
    expect(refused.row(HOT, "plan.totalCost").verdict).toBe("within-budget");

    expect(verdicts({ hotQuery: { maxTotalCost: 150 } }).row(HOT, "plan.executionMs")).toMatchObject({ verdict: "not-assessed", reason: expect.stringContaining("does not ask for EXPLAIN ANALYZE") });
  });

  it("carries a refusal or an unavailable database into both plan rows", () => {
    const refusedStatement: CapacityPlanResult = { id: "orders-by-note", status: "refused", refusal: "mutation", reason: "The statement was not sent: it begins with DELETE.", statementsSent: 0 };
    const refused = verdicts(budgets, { plans: { sessionClosed: true, results: [refusedStatement] } });
    for (const metric of ["plan.totalCost", "plan.executionMs"]) expect(refused.row(HOT, metric)).toMatchObject({ verdict: "not-assessed", observed: null, reason: "The statement was not sent: it begins with DELETE." });

    const noDatabase = verdicts(budgets, { plans: capacityNotAssessed("No database connection was given, so no query plan was collected.", "MEASURED: the environment variable HARVEY_CAPACITY_DB_URL is unset.", "Set it and rerun.", "not-observed") });
    for (const metric of ["plan.totalCost", "plan.executionMs"]) expect(noDatabase.row(HOT, metric)).toMatchObject({ verdict: "not-assessed", reason: "No database connection was given, so no query plan was collected." });
  });
});

describe("capacity artifact directory", () => {
  it("accepts an absent or empty directory, and refuses one that holds a file or only a link that does not resolve", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-capacity-artifact-"));
    try {
      const fresh = join(root, "fresh", "nested");
      expect(() => requireEmptyCapacityArtifactDirectory(fresh)).not.toThrow();
      // Created by the first call and still empty, so a second call accepts it too.
      expect(() => requireEmptyCapacityArtifactDirectory(fresh)).not.toThrow();

      const filled = join(root, "filled");
      mkdirSync(filled);
      writeFileSync(join(filled, "samples.json"), "{}");
      expect(() => requireEmptyCapacityArtifactDirectory(filled)).toThrow(/is not empty/);

      const linked = join(root, "linked");
      mkdirSync(linked);
      symlinkSync(join(root, "no-such-target"), join(linked, "evidence.json"));
      expect(() => requireEmptyCapacityArtifactDirectory(linked)).toThrow(/is not empty/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("capacity not-assessed records", () => {
  it("is empty when every collector read its subject", () => {
    expect(verdicts({}).records).toEqual([]);
  });

  it("carries a reason, what was measured and what would change it for every collector that did not read its subject", () => {
    const refusedStatement: CapacityPlanResult = { id: "orders-by-note", status: "refused", refusal: "mutation", reason: "The statement was not sent: it begins with DELETE.", statementsSent: 0 };
    const refusedExecution = collected({ status: "refused", reason: "The statement was not executed, because it is not proven read-only: it calls made_up_side_effect." });
    const undeclared = capacityNotAssessed("The contract declares no connection-pool observer.", "MEASURED: contract.evidence.pool is null.", "State contract.evidence.pool and rerun.", "contract-left-out");

    const { records } = verdicts({}, {
      pool: undeclared,
      targetResources: series<CapacityProcessReading>([{ atOffsetMs: 50, value: { cpuUserMicros: 1, cpuSystemMicros: 1, rssBytes: 500 } }], [150, 250]),
      plans: { sessionClosed: true, results: [refusedStatement, { ...refusedExecution, id: "second" }] },
    });

    expect(records.map((record) => record.subject)).toEqual(["target resources", "connection pool", "hot query orders-by-note", "hot query second (EXPLAIN ANALYZE)"]);
    expect(records[0]).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("2 of 3 sample(s)"), provenance: expect.stringContaining("HTTP 500") });
    expect(records[1]).toEqual({ subject: "connection pool", ...undeclared });
    expect(records[2]).toMatchObject({ reason: "The statement was not sent: it begins with DELETE.", provenance: expect.stringContaining("refused it as mutation; 0 statements reached the database") });
    expect(records[3]).toMatchObject({ reason: expect.stringContaining("made_up_side_effect"), provenance: expect.stringContaining("it was not sent under EXPLAIN ANALYZE") });
    for (const record of records) {
      for (const field of [record.reason, record.provenance, record.falsifier]) expect(field.length).toBeGreaterThan(20);
    }
  });
});

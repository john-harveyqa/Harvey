// M7 capacity evidence (GitLab #1150): the normalized evidence artifact and its verdict table.
//
// Two rules hold the table together.
//
// The only numbers a metric is compared with are the ones the engagement contract states. There is
// no default and no built-in threshold: a metric the contract gives no budget for is a not-assessed
// row that says so, with the observed value still shown.
//
// A row is `within-budget` only on complete evidence. Where a collector observed part of its
// subject (a sample that could not be read, a request whose queries could not be attributed), an
// observed breach is still a breach, because more evidence never lowers a maximum; anything else is
// not assessed, with the gap named.
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CapacityEngagementContract, CapacityPhase } from "./capacity-contract.js";
import { readEntriesSafe } from "./fs-walk.js";
import {
  CapacityEvidenceError,
  capacityNotAssessed,
  type CapacityNotAssessedCause,
  inCapacityWindow,
  summarizeProcessSamples,
  type CapacityNotAssessed,
  type CapacityPhaseWindow,
  type CapacityProcessSummary,
  type CapacityRunnerSample,
  type CapacitySampleSummary,
} from "./capacity-metrics.js";
import {
  observerSeriesInWindow,
  type CapacityGoldenPathAttribution,
  type CapacityIssuedRequest,
  type CapacityObserverSeries,
  type CapacityPoolReading,
  type CapacityProcessReading,
  type CapacityQueryTrace,
} from "./capacity-observers.js";
import type { CapacityPlanResult } from "./capacity-postgres.js";
import type { CapacityScanReceipt } from "./capacity-runner.js";

/** Everything the collectors observed, as observed. The files under `--out` preserve this unchanged. */
export interface CapacityRawEvidence {
  readonly receipt: CapacityScanReceipt;
  readonly samples: CapacitySampleSummary;
  readonly phaseWindows: readonly CapacityPhaseWindow[];
  readonly runner: { readonly sampleIntervalMs: number; readonly samples: readonly CapacityRunnerSample[] };
  readonly targetResources: CapacityObserverSeries<CapacityProcessReading> | CapacityNotAssessed;
  readonly pool: CapacityObserverSeries<CapacityPoolReading> | CapacityNotAssessed;
  readonly queries:
    | { readonly requestHeader: string; readonly issued: readonly CapacityIssuedRequest[]; readonly trace: CapacityQueryTrace; readonly attribution: readonly CapacityGoldenPathAttribution[] }
    | CapacityNotAssessed;
  /** `sessionClosed` false: the database session did not close cleanly after its plans were collected. */
  readonly plans: { readonly results: readonly CapacityPlanResult[]; readonly sessionClosed: boolean } | CapacityNotAssessed;
}

export type CapacityVerdict = "within-budget" | "over-budget" | "not-assessed";

export interface CapacityVerdictRow {
  readonly subject: string;
  readonly metric: string;
  readonly observed: number | null;
  /** The contract's own number and where the contract states it. Both `null` when it states none. */
  readonly budget: number | null;
  readonly budgetSource: string | null;
  readonly verdict: CapacityVerdict;
  /** Why the row is not assessed, or what a breach was observed on. `null` on a verdict from complete evidence. */
  readonly reason: string | null;
}

interface Observation {
  readonly value: number | null;
  /** Why there is no value, or why the value covers only part of its subject. */
  readonly limit: string | null;
}

interface Budget {
  readonly value: number | null;
  readonly source: string;
  /** Said instead of the default when the contract states no number here. */
  readonly unstated?: string;
}

const NO_BUDGET = "The contract states no budget for this metric.";

/**
 * Which way a metric's budget runs: a ceiling the observed value may not exceed, or a floor it may
 * not fall below (only throughput). The verdict here and the size of an overage in the report
 * (capacity-findings.ts) both read this one rule, so a metric has one direction everywhere.
 */
export function capacityBudgetDirection(metric: string): "at-most" | "at-least" {
  return metric === "throughputPerSecond" ? "at-least" : "at-most";
}

function verdictRow(subject: string, metric: string, observation: Observation, budget: Budget): CapacityVerdictRow {
  const direction = capacityBudgetDirection(metric);
  const row = (verdict: CapacityVerdict, reason: string | null): CapacityVerdictRow =>
    Object.freeze({ subject, metric, observed: observation.value, budget: budget.value, budgetSource: budget.value === null ? null : budget.source, verdict, reason });

  if (observation.value === null) return row("not-assessed", observation.limit ?? "Nothing was observed.");
  if (budget.value === null) return row("not-assessed", budget.unstated ?? NO_BUDGET);

  const breached = direction === "at-most" ? observation.value > budget.value : observation.value < budget.value;
  if (observation.limit === null) return row(breached ? "over-budget" : "within-budget", null);
  // Partial evidence: an observed maximum above the budget stands, since the full maximum is no lower.
  if (breached && direction === "at-most") return row("over-budget", `Over budget on what was observed. ${observation.limit}`);
  return row("not-assessed", observation.limit);
}

function isNotAssessed(value: object): value is CapacityNotAssessed {
  return "status" in value && value.status === "not-assessed";
}

function peak(values: readonly number[]): number | null {
  return values.length === 0 ? null : values.reduce((highest, value) => Math.max(highest, value), -Infinity);
}

export interface CapacityRunnerPhase extends CapacityProcessSummary {
  readonly phase: CapacityPhase;
  readonly maxEventLoopDelayMs: number | null;
}

export interface CapacityResourcePhase extends CapacityProcessSummary {
  readonly phase: CapacityPhase;
  readonly gap: string | null;
}

export interface CapacityPoolPhase {
  readonly phase: CapacityPhase;
  readonly samples: number;
  readonly maxSaturation: number | null;
  readonly maxWaiting: number | null;
  readonly gap: string | null;
}

export interface CapacityNotAssessedRecord extends Omit<CapacityNotAssessed, "cause"> {
  readonly subject: string;
  /** Written by every collector; absent only in a document recorded before the field existed (GitLab #3037). */
  readonly cause?: CapacityNotAssessedCause;
}

/** The one version this tree writes. The reader in capacity-findings.ts accepts exactly this and rejects every other value (GitLab #1151). */
export const CAPACITY_EVIDENCE_SCHEMA = "harvey-capacity-evidence/1";

/** The normalized artifact: `evidence.json`, less the digests of the raw files written beside it. */
export interface CapacityNormalizedEvidence {
  readonly schema: typeof CAPACITY_EVIDENCE_SCHEMA;
  readonly generatedAt: string;
  readonly contract: CapacityScanReceipt["parse"];
  readonly admission: CapacityScanReceipt["admission"];
  readonly scheduler: Omit<CapacityScanReceipt["scheduler"], "results">;
  readonly conservation: CapacitySampleSummary["conservation"];
  readonly phaseWindows: readonly CapacityPhaseWindow[];
  readonly routes: CapacitySampleSummary["rows"];
  /** Process-wide and so per phase, not per route: the scheduler interleaves routes, and a process counter has no per-route share. */
  readonly runner: readonly CapacityRunnerPhase[];
  readonly targetResources: readonly CapacityResourcePhase[] | CapacityNotAssessed;
  readonly pool: readonly CapacityPoolPhase[] | CapacityNotAssessed;
  readonly queries: readonly CapacityGoldenPathAttribution[] | CapacityNotAssessed;
  readonly plans: readonly CapacityPlanResult[] | CapacityNotAssessed;
  readonly verdicts: readonly CapacityVerdictRow[];
  readonly counts: { readonly withinBudget: number; readonly overBudget: number; readonly notAssessed: number };
  readonly notAssessed: readonly CapacityNotAssessedRecord[];
}

function runnerPhases(raw: CapacityRawEvidence): readonly CapacityRunnerPhase[] {
  return Object.freeze(raw.phaseWindows.map((window) => {
    const samples = raw.runner.samples.filter((sample) => inCapacityWindow(sample.atOffsetMs, window));
    return Object.freeze({ phase: window.phase, ...summarizeProcessSamples(samples), maxEventLoopDelayMs: peak(samples.map((sample) => sample.eventLoopDelayMaxMs)) });
  }));
}

function resourcePhases(series: CapacityObserverSeries<CapacityProcessReading>, windows: readonly CapacityPhaseWindow[]): readonly CapacityResourcePhase[] {
  return Object.freeze(windows.map((window) => {
    const { readings, gap } = observerSeriesInWindow(series, window);
    return Object.freeze({ phase: window.phase, ...summarizeProcessSamples(readings.map((reading) => ({ atOffsetMs: reading.atOffsetMs, ...reading.value }))), gap });
  }));
}

function poolPhases(series: CapacityObserverSeries<CapacityPoolReading>, windows: readonly CapacityPhaseWindow[]): readonly CapacityPoolPhase[] {
  return Object.freeze(windows.map((window) => {
    const { readings, gap } = observerSeriesInWindow(series, window);
    return Object.freeze({
      phase: window.phase,
      samples: readings.length,
      maxSaturation: peak(readings.map((reading) => reading.value.inUse / reading.value.size)),
      maxWaiting: peak(readings.map((reading) => reading.value.waiting)),
      gap,
    });
  }));
}

function routeVerdicts(contract: CapacityEngagementContract, raw: CapacityRawEvidence): CapacityVerdictRow[] {
  const budgets = contract.evidence?.budgets ?? [];
  return raw.samples.rows.flatMap((row) => {
    const subject = `${row.method} ${row.path} (${row.phase})`;
    const index = budgets.findIndex((budget) => budget.method === row.method && budget.path === row.path && budget.phase === row.phase);
    const stated = budgets[index];
    const source = `contract.evidence.budgets[${index}]`;
    const none = row.attempts === 0 ? "No request was sent to this route in this phase." : null;
    // An attempt that got no answer is ranked at the time it waited, so the figure is a lower bound: it
    // can show a breach, and it is never enough to call the route within budget (288-R1-1, 288-R2-1).
    const unanswered = row.latency !== null && row.latency.boundedSamples > 0
      ? `${row.latency.boundedSamples} of ${row.latency.samples} ranked attempt(s) got no answer (timed out, aborted or failed in transport) and are counted at the time they waited, so this figure is a lower bound.`
      : null;
    const bounded = row.attempts > 0 && row.outcomes.transportError === row.attempts
      ? "Every attempt to this route failed in transport in this phase, so no response time was measured; this figure is the time the attempts waited, a lower bound."
      : unanswered;
    const latency = (percentile: "p50" | "p95" | "p99"): CapacityVerdictRow =>
      verdictRow(
        subject,
        `latency.${percentile}Ms`,
        { value: row.latency?.[`${percentile}Ms`] ?? null, limit: none ?? bounded },
        { value: stated?.latencyMs[percentile] ?? null, source: `${source}.latencyMs.${percentile}` },
      );

    return [
      latency("p50"),
      latency("p95"),
      latency("p99"),
      verdictRow(subject, "throughputPerSecond", { value: row.throughputPerSecond, limit: none ?? (row.throughputPerSecond === null ? "The observed window had no measurable length." : null) }, { value: stated?.minThroughputPerSecond ?? null, source: `${source}.minThroughputPerSecond` }),
      verdictRow(subject, "errorRate", { value: row.errorRate, limit: none ?? (row.errorRate === null ? "The scheduler aborted every attempt, so none was judged." : null) }, { value: stated?.maxErrorRate ?? null, source: `${source}.maxErrorRate` }),
      verdictRow(subject, "timeouts", { value: none === null ? row.outcomes.timeout : null, limit: none }, { value: stated?.maxTimeouts ?? null, source: `${source}.maxTimeouts` }),
      verdictRow(subject, "aborted", { value: none === null ? row.outcomes.aborted : null, limit: none }, { value: stated?.maxAborted ?? null, source: `${source}.maxAborted` }),
    ];
  });
}

/** The phases the run was meant to have, whether or not a request reached them. */
function contractPhases(contract: CapacityEngagementContract): readonly CapacityPhase[] {
  return contract.warmup.requests > 0 ? ["warmup", "measure"] : ["measure"];
}

function observerVerdicts<P extends { readonly phase: CapacityPhase; readonly gap: string | null; readonly samples: number }>(
  contract: CapacityEngagementContract,
  subject: string,
  phases: readonly P[] | CapacityNotAssessed,
  metrics: readonly { readonly metric: string; readonly value: (phase: P) => number | null; readonly budget: number | null; readonly source: string; readonly unreadable: (phase: P) => string }[],
): CapacityVerdictRow[] {
  return contractPhases(contract).flatMap((phase) => metrics.map(({ metric, value, budget, source, unreadable }) => {
    const label = `${subject} (${phase})`;
    if (isNotAssessed(phases)) return verdictRow(label, metric, { value: null, limit: phases.reason }, { value: budget, source });
    const observed = phases.find((candidate) => candidate.phase === phase);
    if (observed === undefined) return verdictRow(label, metric, { value: null, limit: "No request ran in this phase." }, { value: budget, source });
    if (observed.samples === 0) {
      return verdictRow(label, metric, { value: null, limit: observed.gap ?? "No sample fell inside this phase: it was shorter than the contract's sampleIntervalMs." }, { value: budget, source });
    }
    const measured = value(observed);
    return verdictRow(label, metric, { value: measured, limit: measured === null ? unreadable(observed) : observed.gap }, { value: budget, source });
  }));
}

function summarizeUnattributed(attribution: CapacityGoldenPathAttribution): string {
  const byReason = new Map<string, number>();
  for (const { reason } of attribution.unattributed) byReason.set(reason, (byReason.get(reason) ?? 0) + 1);
  return [...byReason].map(([reason, count]) => `${count} ${reason}`).join(", ");
}

function queryVerdicts(contract: CapacityEngagementContract, raw: CapacityRawEvidence): CapacityVerdictRow[] {
  const terms = contract.evidence?.queryCounts ?? null;
  if (terms === null) {
    const limit = isNotAssessed(raw.queries) ? raw.queries.reason : "The contract approves no golden path.";
    return [verdictRow("golden paths", "queries.maxPerRequest", { value: null, limit }, { value: null, source: "" })];
  }

  return terms.goldenPaths.flatMap((golden, index) => contractPhases(contract).map((phase) => {
    const subject = `${golden.method} ${golden.path} (${phase})`;
    // Warm-up requests run against cold caches, so the contract's per-request budget is read as the measure phase's.
    const budget: Budget = phase === "measure"
      ? { value: golden.maxQueriesPerRequest, source: `contract.evidence.queryCounts.goldenPaths[${index}].maxQueriesPerRequest` }
      : { value: null, source: "", unstated: "The contract's query budget covers the measure phase; warm-up counts are recorded without a verdict." };
    if (isNotAssessed(raw.queries)) return verdictRow(subject, "queries.maxPerRequest", { value: null, limit: raw.queries.reason }, budget);

    const attribution = raw.queries.attribution.find((candidate) => candidate.method === golden.method && candidate.path === golden.path && candidate.phase === phase);
    if (attribution === undefined || attribution.completedRequests === 0) {
      return verdictRow(subject, "queries.maxPerRequest", { value: null, limit: "No request to this golden path completed in this phase." }, budget);
    }
    if (attribution.attributed.length === 0) {
      const limit = `None of the ${attribution.completedRequests} completed request(s) could be attributed (${summarizeUnattributed(attribution)}), so no query count is proven. Golden paths are attributed when requests do not overlap: use budget.concurrency 1.`;
      return verdictRow(subject, "queries.maxPerRequest", { value: null, limit }, budget);
    }
    const limit = attribution.unattributed.length === 0
      ? null
      : `${attribution.unattributed.length} of ${attribution.completedRequests} completed request(s) could not be attributed (${summarizeUnattributed(attribution)}) and are not counted.`;
    return verdictRow(subject, "queries.maxPerRequest", { value: peak(attribution.attributed.map((request) => request.queries)), limit }, budget);
  }));
}

function planVerdicts(contract: CapacityEngagementContract, raw: CapacityRawEvidence): CapacityVerdictRow[] {
  const terms = contract.evidence?.plans ?? null;
  if (terms === null) {
    const limit = isNotAssessed(raw.plans) ? raw.plans.reason : "The contract allowlists no hot query.";
    return [verdictRow("hot queries", "plan.totalCost", { value: null, limit }, { value: null, source: "" })];
  }

  return terms.hotQueries.flatMap((query, index) => {
    const subject = `hot query ${query.id}`;
    const source = `contract.evidence.plans.hotQueries[${index}]`;
    const cost: Budget = { value: query.maxTotalCost, source: `${source}.maxTotalCost` };
    const execution: Budget = { value: query.analyze?.maxExecutionMs ?? null, source: `${source}.analyze.maxExecutionMs` };
    const both = (limit: string): CapacityVerdictRow[] => [
      verdictRow(subject, "plan.totalCost", { value: null, limit }, cost),
      verdictRow(subject, "plan.executionMs", { value: null, limit }, execution),
    ];

    if (isNotAssessed(raw.plans)) return both(raw.plans.reason);
    const result = raw.plans.results.find((candidate) => candidate.id === query.id);
    if (result === undefined) return both("The plan collector returned no result for this query.");
    if (result.status !== "collected") return both(result.reason);

    const { analyze } = result;
    const executed: Observation = analyze.status === "collected"
      ? { value: analyze.capture.executionMs, limit: analyze.capture.executionMs === null ? "The executed plan carried no execution time." : null }
      : { value: null, limit: analyze.status === "not-requested" ? "The contract does not ask for EXPLAIN ANALYZE on this query, so it was not executed." : analyze.reason };
    return [
      verdictRow(subject, "plan.totalCost", { value: result.explain.totalCost, limit: result.explain.totalCost === null ? "The plan carried no total cost." : null }, cost),
      verdictRow(subject, "plan.executionMs", executed, execution),
    ];
  });
}

function notAssessedRecords(raw: CapacityRawEvidence): readonly CapacityNotAssessedRecord[] {
  const records: CapacityNotAssessedRecord[] = [];
  const add = (subject: string, record: CapacityNotAssessed): void => {
    records.push(Object.freeze({ subject, status: record.status, reason: record.reason, provenance: record.provenance, falsifier: record.falsifier, cause: record.cause }));
  };
  const unread = (subject: string, series: CapacityObserverSeries<unknown>): void => {
    if (series.failures.length === 0) return;
    add(subject, capacityNotAssessed(
      `${series.failures.length} of ${series.requests} sample(s) from the ${subject} observer could not be read; a phase holding one is not called within budget.`,
      `MEASURED: GET ${series.url} at offset ${Math.round(series.failures[0]!.atOffsetMs)} ms: ${series.failures[0]!.error}.`,
      `GET ${series.url} must answer 200 with the JSON shape capacity-observers.ts documents, for every sample of a rerun.`,
      "not-observed",
    ));
  };

  if (isNotAssessed(raw.targetResources)) add("target resources", raw.targetResources);
  else unread("target resources", raw.targetResources);
  if (isNotAssessed(raw.pool)) add("connection pool", raw.pool);
  else unread("connection pool", raw.pool);
  if (isNotAssessed(raw.queries)) add("query counts", raw.queries);
  if (isNotAssessed(raw.plans)) add("query plans", raw.plans);
  else {
    for (const result of raw.plans.results) {
      if (result.status === "not-assessed") add(`hot query ${result.id}`, result);
      else if (result.status === "refused") {
        add(`hot query ${result.id}`, capacityNotAssessed(
          result.reason,
          `MEASURED: the statement classifier read the allowlisted text and refused it as ${result.refusal}; ${result.statementsSent} statements reached the database for it.`,
          "Allowlist the statement as one SELECT (or WITH ... SELECT) with literal values and no comment; classifyCapacityStatement must accept it.",
          "not-observed",
        ));
      } else if (result.analyze.status === "not-assessed") add(`hot query ${result.id} (EXPLAIN ANALYZE)`, result.analyze);
      else if (result.analyze.status === "refused") {
        add(`hot query ${result.id} (EXPLAIN ANALYZE)`, capacityNotAssessed(
          result.analyze.reason,
          "MEASURED: EXPLAIN was collected; the three gates on executing the statement were checked, and it was not sent under EXPLAIN ANALYZE.",
          "State contract.evidence.plans.analyzeAuthorization, and allowlist a statement that calls only the built-in functions capacity-postgres.ts lists; rerun.",
          "contract-left-out",
        ));
      }
    }
  }
  return Object.freeze(records);
}

/** The scheduler trace without its per-attempt samples, which `samples.json` holds once. */
function schedulerSummary({ results, ...summary }: CapacityScanReceipt["scheduler"]): Omit<CapacityScanReceipt["scheduler"], "results"> {
  void results;
  return Object.freeze(summary);
}

export function normalizeCapacityEvidence(contract: CapacityEngagementContract, raw: CapacityRawEvidence, generatedAt: Date): CapacityNormalizedEvidence {
  const targetResources = isNotAssessed(raw.targetResources) ? raw.targetResources : resourcePhases(raw.targetResources, raw.phaseWindows);
  const pool = isNotAssessed(raw.pool) ? raw.pool : poolPhases(raw.pool, raw.phaseWindows);
  const resourceBudget = contract.evidence?.targetResources?.budget;
  const poolBudget = contract.evidence?.pool?.budget;

  const verdicts = Object.freeze([
    ...routeVerdicts(contract, raw),
    ...observerVerdicts(contract, "target resources", targetResources, [
      { metric: "targetResources.maxRssBytes", value: (phase) => phase.maxRssBytes, budget: resourceBudget?.maxRssBytes ?? null, source: "contract.evidence.targetResources.budget.maxRssBytes", unreadable: () => "No memory reading fell inside this phase." },
      // The peak between consecutive readings, like every other maximum in this table; the phase mean stays in `targetResources` as a description (288-R1-4).
      { metric: "targetResources.cpuUtilization", value: (phase) => phase.peakCpuUtilization, budget: resourceBudget?.maxCpuUtilization ?? null, source: "contract.evidence.targetResources.budget.maxCpuUtilization", unreadable: (phase) => phase.cpuUnreadable ?? "CPU use needs two readings inside the phase." },
    ]),
    ...observerVerdicts(contract, "connection pool", pool, [
      { metric: "pool.saturation", value: (phase) => phase.maxSaturation, budget: poolBudget?.maxSaturation ?? null, source: "contract.evidence.pool.budget.maxSaturation", unreadable: () => "No pool reading fell inside this phase." },
      { metric: "pool.waiting", value: (phase) => phase.maxWaiting, budget: poolBudget?.maxWaiting ?? null, source: "contract.evidence.pool.budget.maxWaiting", unreadable: () => "No pool reading fell inside this phase." },
    ]),
    ...queryVerdicts(contract, raw),
    ...planVerdicts(contract, raw),
  ]);

  return Object.freeze({
    schema: CAPACITY_EVIDENCE_SCHEMA,
    generatedAt: generatedAt.toISOString(),
    contract: raw.receipt.parse,
    admission: raw.receipt.admission,
    scheduler: schedulerSummary(raw.receipt.scheduler),
    conservation: raw.samples.conservation,
    phaseWindows: raw.phaseWindows,
    routes: raw.samples.rows,
    runner: runnerPhases(raw),
    targetResources,
    pool,
    queries: isNotAssessed(raw.queries) ? raw.queries : raw.queries.attribution,
    plans: isNotAssessed(raw.plans) ? raw.plans : raw.plans.results,
    verdicts,
    counts: Object.freeze({
      withinBudget: verdicts.filter((row) => row.verdict === "within-budget").length,
      overBudget: verdicts.filter((row) => row.verdict === "over-budget").length,
      notAssessed: verdicts.filter((row) => row.verdict === "not-assessed").length,
    }),
    notAssessed: notAssessedRecords(raw),
  });
}

interface CapacityArtifactFile {
  readonly name: string;
  readonly bytes: number;
  readonly sha256: string;
}

/** Creates the directory if needed and refuses one that already holds anything, so a rerun never leaves one run's raw file beside another's verdicts. */
export function requireEmptyCapacityArtifactDirectory(outDir: string): void {
  mkdirSync(outDir, { recursive: true });
  // A link that does not resolve is still something in the directory, so `dangling` counts.
  const { entries, dangling } = readEntriesSafe(outDir);
  if (entries.length + dangling.length > 0) throw new CapacityEvidenceError(`capacity artifact directory ${outDir} is not empty`);
}

/**
 * Writes the artifact family into an empty directory: the five raw files as observed, then
 * `evidence.json`, which names each raw file with its digest.
 */
export function writeCapacityArtifacts(outDir: string, raw: CapacityRawEvidence, normalized: CapacityNormalizedEvidence): readonly CapacityArtifactFile[] {
  requireEmptyCapacityArtifactDirectory(outDir);

  const write = (name: string, content: unknown): CapacityArtifactFile => {
    const text = `${JSON.stringify(content, null, 2)}\n`;
    writeFileSync(join(outDir, name), text);
    return Object.freeze({ name, bytes: Buffer.byteLength(text), sha256: createHash("sha256").update(text).digest("hex") });
  };

  const artifacts = [
    write("samples.json", { receipt: raw.receipt }),
    write("resources.json", { runner: raw.runner, targetResources: raw.targetResources }),
    write("pool.json", { pool: raw.pool }),
    write("queries.json", { queries: raw.queries }),
    write("plans.json", { plans: raw.plans }),
  ];
  return Object.freeze([...artifacts, write("evidence.json", { ...normalized, artifacts })]);
}

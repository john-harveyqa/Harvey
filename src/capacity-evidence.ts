// M7 capacity evidence (GitLab #1150): one evidence run over the bounded scheduler.
//
// The load itself is capacity-runner.ts, unchanged: this file starts the observers the contract
// declares, runs the admitted scan, then reads the query trace and the plans. Each collector the
// contract leaves out, or that could not read its subject, yields a not-assessed record with its
// reason; none of them can stop the others, and none reports a zero in place of an observation.
import { randomBytes } from "node:crypto";
import { performance } from "node:perf_hooks";
import { normalizeCapacityEvidence, type CapacityNormalizedEvidence, type CapacityRawEvidence } from "./capacity-artifact.js";
import { admitCapacityContract, parseCapacityContract, type CapacityDatabaseIdentity, type CapacityObserverTerms, type CapacityPhase } from "./capacity-contract.js";
import { capacityNotAssessed, capacityPhaseWindows, runnerSampleIntervalMs, startRunnerSampler, summarizeCapacitySamples, type CapacityNotAssessed } from "./capacity-metrics.js";
import {
  CAPACITY_REQUEST_TOKEN_HEADER,
  attributeGoldenPathQueries,
  parsePoolReading,
  parseProcessReading,
  readQueryTrace,
  startCapacityObserver,
  type CapacityIssuedRequest,
  type CapacityObserver,
} from "./capacity-observers.js";
import { collectCapacityPlans, type CapacityPlanResult, type CapacitySqlSession } from "./capacity-postgres.js";
import { createFetchCapacityTransport, executeCapacityScan, type CapacityScanReceipt, type CapacityTransport } from "./capacity-runner.js";

interface CapacityEvidenceOptions {
  /**
   * Opens the session the plan collector uses, or says why there is none. Called only when the
   * contract allowlists hot queries, and only after the load has finished.
   */
  readonly openSqlSession: (database: CapacityDatabaseIdentity) => Promise<CapacitySqlSession | CapacityNotAssessed>;
}

export interface CapacityEvidence {
  readonly raw: CapacityRawEvidence;
  readonly normalized: CapacityNormalizedEvidence;
}

function undeclared(subject: string, field: string, declare: string): CapacityNotAssessed {
  return capacityNotAssessed(
    `The contract ${subject}.`,
    `MEASURED: contract.evidence.${field} is null, or the contract is version 1 and states no evidence terms.`,
    `State contract.evidence.${field} (${declare}) in a version 2 contract and rerun.`,
    "contract-left-out",
  );
}

export async function collectCapacityEvidence(input: unknown, options: CapacityEvidenceOptions): Promise<CapacityEvidence> {
  // Parsed and admitted before anything is sent: a refused contract reaches neither a route nor an observer.
  const contract = parseCapacityContract(input);
  admitCapacityContract(contract);
  const terms = contract.evidence;
  const { origin } = contract.target;
  const timeoutMs = contract.budget.requestTimeoutMs;

  const startedAt = performance.now();
  const clock = (): number => performance.now() - startedAt;
  const runId = randomBytes(8).toString("hex");
  const tokenFor = (attempt: number): string => `${runId}.${attempt}`;
  const tagged = terms !== null && terms.queryCounts !== null;
  const send = createFetchCapacityTransport((request): Record<string, string> => (tagged ? { [CAPACITY_REQUEST_TOKEN_HEADER]: tokenFor(request.attempt) } : {}));
  const dispatchOffsets = new Map<number, number>();
  const transport: CapacityTransport = (request) => {
    dispatchOffsets.set(request.attempt, clock());
    return send(request);
  };

  const runnerIntervalMs = runnerSampleIntervalMs(contract.budget);
  const runner = startRunnerSampler(clock, runnerIntervalMs);
  const observe = <T>(observer: CapacityObserverTerms | null, parse: (body: unknown) => T): CapacityObserver<T> | null =>
    observer === null ? null : startCapacityObserver({ origin, terms: observer, timeoutMs, clock, parse, fetchImpl: fetch });
  const resourceObserver = observe(terms?.targetResources ?? null, parseProcessReading);
  const poolObserver = observe(terms?.pool ?? null, parsePoolReading);

  let receipt: CapacityScanReceipt;
  let runnerSamples: CapacityRawEvidence["runner"]["samples"];
  let resourceSeries: Awaited<ReturnType<NonNullable<typeof resourceObserver>["stop"]>> | null;
  let poolSeries: Awaited<ReturnType<NonNullable<typeof poolObserver>["stop"]>> | null;
  try {
    receipt = await executeCapacityScan(input, { transport });
  } finally {
    runnerSamples = runner.stop();
    [resourceSeries, poolSeries] = await Promise.all([resourceObserver?.stop() ?? null, poolObserver?.stop() ?? null]);
  }

  const samples = summarizeCapacitySamples(contract, receipt.scheduler);
  const phaseWindows = capacityPhaseWindows(dispatchOffsets, receipt.scheduler);

  let queries: CapacityRawEvidence["queries"];
  if (terms === null || terms.queryCounts === null) {
    queries = undeclared("approves no golden path", "queryCounts", "a trace endpoint and the approved golden paths");
  } else {
    const traceUrl = new URL(terms.queryCounts.trace.path, origin).href;
    const issued: CapacityIssuedRequest[] = receipt.scheduler.results.map((result) => ({
      attempt: result.attempt,
      token: tokenFor(result.attempt),
      method: result.method,
      path: result.url.slice(origin.length),
      phase: result.phase,
      completed: result.outcome === "success" || result.outcome === "http-error",
      dispatchedAtMs: result.startedOffsetMs,
      settledAtMs: result.startedOffsetMs + result.durationMs,
    }));
    const phases: readonly CapacityPhase[] = contract.warmup.requests > 0 ? ["warmup", "measure"] : ["measure"];
    try {
      const trace = await readQueryTrace(origin, terms.queryCounts.trace.path, timeoutMs, fetch);
      queries = { requestHeader: CAPACITY_REQUEST_TOKEN_HEADER, issued, trace, attribution: attributeGoldenPathQueries(trace, issued, terms.queryCounts.goldenPaths, phases) };
    } catch (error) {
      queries = capacityNotAssessed(
        "The query trace could not be read, so no query count is reported.",
        `MEASURED: GET ${traceUrl} after the run: ${error instanceof Error ? error.message : "unreadable response"}.`,
        `GET ${traceUrl} must answer 200 with the query-trace JSON capacity-observers.ts documents; rerun once it does.`,
        "not-observed",
      );
    }
  }

  let plans: CapacityRawEvidence["plans"];
  if (terms === null || terms.plans === null) {
    plans = undeclared("allowlists no hot query", "plans", "the database, a statement timeout and the allowlisted statements");
  } else {
    const session = await options.openSqlSession(terms.plans.database);
    if ("status" in session) plans = session;
    else {
      let results: readonly CapacityPlanResult[] = [];
      let sessionClosed = false;
      try {
        results = await collectCapacityPlans(session, terms.plans);
      } finally {
        // A session that will not close cleanly has already given its plans. That is recorded, and does not cost the run its evidence.
        sessionClosed = await session.close().then(() => true, () => false);
      }
      plans = { results, sessionClosed };
    }
  }

  const raw: CapacityRawEvidence = Object.freeze({
    receipt,
    samples,
    phaseWindows,
    runner: Object.freeze({ sampleIntervalMs: runnerIntervalMs, samples: runnerSamples }),
    targetResources: resourceSeries ?? undeclared("declares no target-resource observer", "targetResources", "the path of an endpoint reporting cpuUserMicros, cpuSystemMicros and rssBytes"),
    pool: poolSeries ?? undeclared("declares no connection-pool observer", "pool", "the path of an endpoint reporting size, inUse and waiting"),
    queries,
    plans,
  });
  return Object.freeze({ raw, normalized: normalizeCapacityEvidence(contract, raw, new Date()) });
}

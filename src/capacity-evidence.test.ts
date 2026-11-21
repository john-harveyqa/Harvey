import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { writeCapacityArtifacts, type CapacityVerdictRow } from "./capacity-artifact.js";
import { CapacityAdmissionError, parseCapacityContract } from "./capacity-contract.js";
import { collectCapacityEvidence, type CapacityEvidence } from "./capacity-evidence.js";
import {
  CAPACITY_FIXTURE_PATHS,
  CAPACITY_FIXTURE_STATEMENT_VALUE,
  capacityFixtureContract,
  startCapacityFixture,
  type CapacityFixture,
  type CapacityFixtureOptions,
} from "./cli/capacity-fixture-test-support.js";
import { readNamesSafe } from "./fs-walk.js";

// GitLab #1150, criterion 6: the healthy, vulnerable and unavailable-observability directions, run
// through the shipping collectors against the local fixture. The fixture's oracle, not the runner's
// own counters, is what each observation is checked against. Plans have their own engine-backed
// controls in src/capacity-postgres.pg.test.ts; here only the last case allowlists a hot query, and
// it answers from a script.
type FixtureContract = ReturnType<typeof capacityFixtureContract>;

const fixtures: CapacityFixture[] = [];
const scratch: string[] = [];
let sessionsOpened = 0;

afterEach(async () => {
  for (const fixture of fixtures.splice(0)) await fixture.close();
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
  sessionsOpened = 0;
});

async function run(options: CapacityFixtureOptions = {}, adjust: (contract: FixtureContract) => unknown = () => {}): Promise<{ fixture: CapacityFixture; evidence: CapacityEvidence; row: (subject: string, metric: string) => CapacityVerdictRow }> {
  const fixture = await startCapacityFixture(options);
  fixtures.push(fixture);
  const contract = capacityFixtureContract(fixture.origin);
  const input = adjust(contract) ?? contract;
  const evidence = await collectCapacityEvidence(input, {
    openSqlSession: async () => {
      sessionsOpened += 1;
      throw new Error("no contract in this file allowlists a hot query, so no database session may be opened");
    },
  });
  const row = (subject: string, metric: string): CapacityVerdictRow => {
    const found = evidence.normalized.verdicts.find((candidate) => candidate.subject === subject && candidate.metric === metric);
    if (found === undefined) throw new Error(`no verdict row for ${subject} ${metric}; rows: ${evidence.normalized.verdicts.map((candidate) => `${candidate.subject} ${candidate.metric}`).join(", ")}`);
    return found;
  };
  return { fixture, evidence, row };
}

const ordersOnly = (contract: FixtureContract): void => {
  contract.routes = [{ path: CAPACITY_FIXTURE_PATHS.orders, method: "GET" }];
  contract.evidence.budgets = contract.evidence.budgets.filter((budget) => budget.path === CAPACITY_FIXTURE_PATHS.orders);
};

describe("capacity evidence on the healthy fixture", () => {
  it("meets every budget the contract states, and its observations agree with the fixture's oracle", async () => {
    const { fixture, evidence, row } = await run();
    const oracle = fixture.oracle();
    const { normalized, raw } = evidence;

    const budgeted = normalized.verdicts.filter((verdict) => verdict.budget !== null);
    expect(budgeted.map((verdict) => `${verdict.subject} ${verdict.metric} ${verdict.verdict}`)).toEqual(budgeted.map((verdict) => `${verdict.subject} ${verdict.metric} within-budget`));
    expect(budgeted).toHaveLength(14);
    expect(normalized.counts).toEqual({ withinBudget: 14, overBudget: 0, notAssessed: normalized.verdicts.length - 14 });

    // Load: every request the oracle served is one sample, and the observers' requests are counted apart from it.
    expect(oracle.load).toEqual({ total: 16, maxActive: 1, byPath: { "/fast": 8, "/orders": 8 } });
    expect(normalized.conservation).toEqual({ attempted: 16, samples: 16, inRows: 16 });
    if (!("requests" in raw.pool) || !("requests" in raw.targetResources) || !("trace" in raw.queries)) throw new Error("a declared observer returned no series");
    expect(oracle.observerRequests).toEqual({ [CAPACITY_FIXTURE_PATHS.pool]: raw.pool.requests, [CAPACITY_FIXTURE_PATHS.process]: raw.targetResources.requests, [CAPACITY_FIXTURE_PATHS.trace]: 1 });

    // Queries: the attributed count per request is what each request really issued.
    const attributed = normalized.queries instanceof Array ? normalized.queries[0]?.attributed ?? [] : [];
    expect(attributed).toHaveLength(8);
    expect(Object.values(oracle.queriesByToken)).toEqual(attributed.map((request) => request.queries));
    expect(row("GET /orders (measure)", "queries.maxPerRequest")).toMatchObject({ observed: 2, budget: 3, budgetSource: "contract.evidence.queryCounts.goldenPaths[0].maxQueriesPerRequest" });

    // Pool: a sampled maximum is at most the true one.
    expect(row("connection pool (measure)", "pool.saturation").observed).toBeLessThanOrEqual(oracle.pool.maxInUse / 10);
    expect(row("connection pool (measure)", "pool.waiting")).toMatchObject({ observed: 0, budget: 0 });

    // A metric the contract gives no number for is observed and not judged.
    expect(row("GET /fast (measure)", "latency.p50Ms")).toMatchObject({ verdict: "not-assessed", budget: null, budgetSource: null, reason: "The contract states no budget for this metric." });
    expect(row("GET /fast (measure)", "latency.p50Ms").observed).toBeGreaterThanOrEqual(0);
    expect(row("target resources (measure)", "targetResources.cpuUtilization")).toMatchObject({ verdict: "not-assessed", budget: null });

    expect(normalized.runner).toMatchObject([{ phase: "measure" }]);
    expect(normalized.runner[0]?.maxRssBytes).toBeGreaterThan(0);
    expect(sessionsOpened).toBe(0);
  });

  it("reports the warm-up phase beside the measured one, for every route", async () => {
    const { evidence, row } = await run({}, (contract) => { contract.warmup.requests = 4; });

    expect(evidence.normalized.routes.map((route) => `${route.path} ${route.phase} ${route.attempts}`)).toEqual(["/fast warmup 2", "/fast measure 6", "/orders warmup 2", "/orders measure 6"]);
    expect(evidence.normalized.phaseWindows.map((window) => window.phase)).toEqual(["warmup", "measure"]);
    // The fixture contract budgets the measure phase only, so warm-up is observed and not judged.
    expect(row("GET /orders (warmup)", "latency.p95Ms")).toMatchObject({ verdict: "not-assessed", budget: null });
    expect(row("GET /orders (warmup)", "queries.maxPerRequest")).toMatchObject({ verdict: "not-assessed", observed: 2, reason: expect.stringContaining("covers the measure phase") });
    expect(row("GET /orders (measure)", "queries.maxPerRequest")).toMatchObject({ verdict: "within-budget", observed: 2 });
  });
});

describe("capacity evidence on the vulnerable fixture", () => {
  it("an N+1 golden path is over its query budget, by the count the oracle saw", async () => {
    const { fixture, row } = await run({ ordersQueries: 12 });

    expect(row("GET /orders (measure)", "queries.maxPerRequest")).toMatchObject({ verdict: "over-budget", observed: 12, budget: 3, reason: null });
    expect(new Set(Object.values(fixture.oracle().queriesByToken))).toEqual(new Set([12]));
  });

  it("a slow route is over the latency budget the contract states for it, and only that route", async () => {
    const { row } = await run({ fastDelayMs: 60 }, (contract) => { (contract.evidence.budgets[0]!.latencyMs as { p95: number }).p95 = 30; });

    expect(row("GET /fast (measure)", "latency.p95Ms")).toMatchObject({ verdict: "over-budget", budget: 30, budgetSource: "contract.evidence.budgets[0].latencyMs.p95" });
    expect(row("GET /fast (measure)", "latency.p95Ms").observed).toBeGreaterThanOrEqual(60);
    expect(row("GET /orders (measure)", "latency.p95Ms").verdict).toBe("within-budget");
  });

  it("a failing route is over its error-rate budget", async () => {
    const { row } = await run({}, (contract) => {
      contract.routes.push({ path: CAPACITY_FIXTURE_PATHS.error, method: "GET" });
      contract.evidence.budgets.push({ ...contract.evidence.budgets[0], path: CAPACITY_FIXTURE_PATHS.error });
    });

    expect(row("GET /error (measure)", "errorRate")).toMatchObject({ verdict: "over-budget", observed: 1, budget: 0 });
    expect(row("GET /fast (measure)", "errorRate")).toMatchObject({ verdict: "within-budget", observed: 0 });
  });

  it("an exhausted pool is over its saturation and waiting budgets", async () => {
    const { fixture, row } = await run({ poolSize: 1 }, (contract) => {
      ordersOnly(contract);
      contract.budget.concurrency = 3;
    });
    const oracle = fixture.oracle();

    expect(oracle.pool.maxWaiting).toBe(2);
    expect(row("connection pool (measure)", "pool.saturation")).toMatchObject({ verdict: "over-budget", observed: 1, budget: 0.5, budgetSource: "contract.evidence.pool.budget.maxSaturation" });
    const waiting = row("connection pool (measure)", "pool.waiting");
    expect(waiting).toMatchObject({ verdict: "over-budget", budget: 0 });
    expect(waiting.observed).toBeGreaterThanOrEqual(1);
    expect(waiting.observed).toBeLessThanOrEqual(oracle.pool.maxWaiting);
  });
});

describe("request-to-query attribution on the fixture", () => {
  const tokenCounts = (evidence: CapacityEvidence): Record<string, number> => {
    if (!("trace" in evidence.raw.queries)) throw new Error("the query trace was not read");
    const counts: Record<string, number> = {};
    for (const query of evidence.raw.queries.trace.queries) counts[query.token ?? "(no token)"] = (counts[query.token ?? "(no token)"] ?? 0) + 1;
    return counts;
  };

  it("rejects the budget verdict when queries from concurrent requests are mixed", async () => {
    const { fixture, evidence, row } = await run({ attribution: "shared-slot" }, (contract) => {
      ordersOnly(contract);
      contract.budget.concurrency = 3;
    });

    // The instrumentation really did mix: its per-token counts are not what each request issued.
    expect(tokenCounts(evidence)).not.toEqual(fixture.oracle().queriesByToken);
    expect(row("GET /orders (measure)", "queries.maxPerRequest")).toMatchObject({ verdict: "not-assessed", budget: 3, reason: expect.stringMatching(/be attributed \(\d+ overlapping-request\)/) });

    if (!(evidence.normalized.queries instanceof Array)) throw new Error("the query trace was not read");
    const [attribution] = evidence.normalized.queries;
    expect(new Set(attribution?.unattributed.map((request) => request.reason))).toEqual(new Set(["overlapping-request"]));
    expect(attribution?.unattributed.length).toBeGreaterThan(attribution?.attributed.length ?? Infinity);
    // A request that happened to run alone (the run's last, say) is still counted, and counted right.
    for (const request of attribution?.attributed ?? []) expect(request.queries).toBe(2);
  });

  it("attributes the same instrumentation's trace when requests do not overlap, where a shared slot mislabels nothing", async () => {
    const { fixture, evidence, row } = await run({ attribution: "shared-slot" }, ordersOnly);

    expect(tokenCounts(evidence)).toEqual(fixture.oracle().queriesByToken);
    expect(row("GET /orders (measure)", "queries.maxPerRequest")).toMatchObject({ verdict: "within-budget", observed: 2 });
  });

  // 288-R1-2, serial requests as the module recommends. The first request outlives the client's timeout
  // and keeps issuing queries in the target; it has no span when the trace is read, so nothing overlaps.
  it("rejects the budget verdict while a request that timed out may still be issuing queries in the target", async () => {
    const { fixture, evidence, row } = await run({ attribution: "shared-slot", stallFirstOrdersMs: 1_500 }, (contract) => {
      ordersOnly(contract);
      contract.budget.maxRequests = 4;
      contract.budget.requestTimeoutMs = 300;
    });

    expect(evidence.raw.receipt.scheduler.results.map((result) => result.outcome)).toEqual(["timeout", "success", "success", "success"]);
    // The stalled request's queries went to the requests that followed it: the trace credits them with more than they issued.
    const oracle = fixture.oracle().queriesByToken;
    const credited = tokenCounts(evidence);
    expect(Object.keys(oracle).slice(1).some((token) => (credited[token] ?? 0) > oracle[token]!)).toBe(true);

    if (!(evidence.normalized.queries instanceof Array)) throw new Error("the query trace was not read");
    expect(evidence.normalized.queries[0]).toMatchObject({ completedRequests: 3, attributed: [], unattributed: [2, 3, 4].map((attempt) => ({ attempt, reason: "unresolved-request" })) });
    expect(row("GET /orders (measure)", "queries.maxPerRequest")).toMatchObject({ verdict: "not-assessed", observed: null, budget: 3, reason: expect.stringContaining("3 unresolved-request") });
  });
});

describe("capacity evidence with observability unavailable", () => {
  it("reports unreadable observers as not assessed, with what was tried, and never as a clean zero", async () => {
    const { fixture, evidence, row } = await run({ pool: "absent", process: "unreadable", trace: "absent" });
    const { normalized } = evidence;

    for (const [subject, metric] of [
      ["connection pool (measure)", "pool.saturation"],
      ["connection pool (measure)", "pool.waiting"],
      ["target resources (measure)", "targetResources.maxRssBytes"],
      ["GET /orders (measure)", "queries.maxPerRequest"],
    ] as const) {
      expect(row(subject, metric)).toMatchObject({ verdict: "not-assessed", observed: null });
    }
    expect(row("connection pool (measure)", "pool.saturation").reason).toMatch(/^\d+ of \d+ sample\(s\) in this phase could not be read\.$/);
    expect(row("GET /orders (measure)", "queries.maxPerRequest").reason).toBe("The query trace could not be read, so no query count is reported.");

    const record = (subject: string) => normalized.notAssessed.find((candidate) => candidate.subject === subject);
    expect(record("connection pool")).toMatchObject({ status: "not-assessed", provenance: expect.stringContaining(`GET ${fixture.origin}${CAPACITY_FIXTURE_PATHS.pool}`) });
    expect(record("connection pool")?.provenance).toContain("HTTP 404");
    expect(record("target resources")?.provenance).toContain("the response body is not JSON");
    expect(record("query counts")).toMatchObject({ provenance: expect.stringContaining("HTTP 404"), falsifier: expect.stringContaining(CAPACITY_FIXTURE_PATHS.trace) });
    for (const entry of normalized.notAssessed) {
      for (const field of [entry.reason, entry.provenance, entry.falsifier]) expect(field.length).toBeGreaterThan(20);
    }

    // The load evidence does not depend on any observer.
    expect(row("GET /orders (measure)", "errorRate")).toMatchObject({ verdict: "within-budget", observed: 0 });
    expect(normalized.conservation).toEqual({ attempted: 16, samples: 16, inRows: 16 });
  });

  it("reports observers the contract does not declare as not assessed, and contacts none of them", async () => {
    const { fixture, evidence, row } = await run({}, (contract) => {
      Object.assign(contract.evidence, { targetResources: null, pool: null, queryCounts: null });
    });

    expect(fixture.oracle().observerRequests).toEqual({});
    expect(row("connection pool (measure)", "pool.saturation")).toMatchObject({ verdict: "not-assessed", observed: null, reason: "The contract declares no connection-pool observer." });
    expect(row("target resources (measure)", "targetResources.maxRssBytes").reason).toBe("The contract declares no target-resource observer.");
    expect(row("golden paths", "queries.maxPerRequest").reason).toBe("The contract approves no golden path.");
    expect(row("hot queries", "plan.totalCost").reason).toBe("The contract allowlists no hot query.");
    expect(evidence.normalized.notAssessed.map((entry) => entry.subject)).toEqual(["target resources", "connection pool", "query counts", "query plans"]);
    // No golden path approved, so no request carried a token.
    expect(Object.keys(fixture.oracle().queriesByToken)).toEqual(["(no token)"]);
  });

  it("gives a version 1 contract its metrics and no verdict: it states no budget to compare with", async () => {
    const { evidence } = await run({}, (contract) => {
      const { evidence: _terms, ...loadOnly } = contract;
      void _terms;
      return { ...loadOnly, version: 1 };
    });

    expect(evidence.normalized.routes.map((route) => route.attempts)).toEqual([8, 8]);
    expect(evidence.normalized.routes[0]?.latency?.samples).toBe(8);
    expect(evidence.normalized.counts).toEqual({ withinBudget: 0, overBudget: 0, notAssessed: evidence.normalized.verdicts.length });
    expect(evidence.normalized.verdicts.length).toBeGreaterThanOrEqual(14);
  });
});

describe("capacity evidence refusal", () => {
  it("sends nothing, to a route or to an observer, when the contract is not admitted", async () => {
    const fixture = await startCapacityFixture();
    fixtures.push(fixture);
    const contract = capacityFixtureContract(fixture.origin);
    contract.authorization.dynamicOptIn = false;

    await expect(collectCapacityEvidence(contract, { openSqlSession: async () => { throw new Error("unreachable"); } })).rejects.toBeInstanceOf(CapacityAdmissionError);
    // Exact, not a subset match: an observer request would show up as a key under observerRequests.
    expect(fixture.oracle()).toEqual({ load: { total: 0, maxActive: 0, byPath: {} }, observerRequests: {}, queriesByToken: {}, pool: { maxInUse: 0, maxWaiting: 0 } });
  });
});

// 288-R1-3. The budgets are found by walking the parsed contract, not by asking the code under test
// which budgets it knows, so a budget kind the verdict table forgets shows up here.
const NOT_A_BUDGET = new Set(["sampleIntervalMs", "maxSamples", "port", "statementTimeoutMs"]);
function statedBudgets(value: unknown, path: string): string[] {
  if (typeof value === "number") return [path];
  if (Array.isArray(value)) return value.flatMap((entry, index) => statedBudgets(entry, `${path}[${index}]`));
  if (value === null || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([key, entry]) => (NOT_A_BUDGET.has(key) ? [] : statedBudgets(entry, `${path}.${key}`)));
}

describe("every budget an accepted contract states", () => {
  it("has a row in the verdict table naming it, in both phases and for every kind of budget", async () => {
    const fixture = await startCapacityFixture();
    fixtures.push(fixture);
    const contract = capacityFixtureContract(fixture.origin);
    contract.warmup.requests = 4;
    contract.evidence.budgets = [CAPACITY_FIXTURE_PATHS.fast, CAPACITY_FIXTURE_PATHS.orders].flatMap((path) =>
      ["warmup", "measure"].map((phase) => ({ path, method: "GET", phase, latencyMs: { p50: 2_000, p95: 2_000, p99: 2_000 }, minThroughputPerSecond: 1, maxErrorRate: 0, maxTimeouts: 0, maxAborted: 0 })),
    );
    contract.evidence.targetResources = { adapter: "http-json", path: CAPACITY_FIXTURE_PATHS.process, sampleIntervalMs: 10, maxSamples: 2_000, budget: { maxRssBytes: 64 * 1024 ** 3, maxCpuUtilization: 1_000 } };
    contract.evidence.plans = {
      database: { host: "127.0.0.1", port: 54322, name: "postgres" },
      statementTimeoutMs: 1_000,
      analyzeAuthorization: "made-up-analyze-approval-31",
      hotQueries: [{ id: "orders-by-id", sql: "select id from made_up_orders where id = 42", maxTotalCost: 20, analyze: { maxExecutionMs: 50 } }],
    };

    const evidence = await collectCapacityEvidence(contract, {
      openSqlSession: async () => ({
        query: async (text) => {
          if (text === "SHOW transaction_read_only") return [{ transaction_read_only: "on" }];
          return text.startsWith("EXPLAIN") ? [{ "QUERY PLAN": [{ Plan: { "Node Type": "Index Scan", "Total Cost": 8.3 }, "Execution Time": 0.2 }] }] : [];
        },
        close: async () => {},
      }),
    });

    const stated = statedBudgets(parseCapacityContract(contract).evidence, "contract.evidence");
    // 4 route-and-phase budgets of 7 numbers each, 2 for the target's resources, 2 for the pool, 1 golden path, 2 for the hot query.
    expect(stated).toHaveLength(35);
    const named = new Set(evidence.normalized.verdicts.map((row) => row.budgetSource));
    expect(stated.filter((path) => !named.has(path))).toEqual([]);
    // And no row names a budget the contract does not state.
    expect([...named].filter((path) => path !== null && !stated.includes(path))).toEqual([]);
  });
});

describe("capacity evidence when the database session misbehaves", () => {
  it("keeps the run's evidence, plans included, when the session fails to close", async () => {
    const fixture = await startCapacityFixture();
    fixtures.push(fixture);
    const contract = capacityFixtureContract(fixture.origin);
    contract.evidence.plans = {
      database: { host: "127.0.0.1", port: 54322, name: "postgres" },
      statementTimeoutMs: 1_000,
      analyzeAuthorization: null,
      hotQueries: [{ id: "orders-by-id", sql: "select id from made_up_orders where id = 42", maxTotalCost: 20, analyze: null }],
    };
    let closes = 0;

    const evidence = await collectCapacityEvidence(contract, {
      openSqlSession: async () => ({
        query: async (text) => {
          if (text === "SHOW transaction_read_only") return [{ transaction_read_only: "on" }];
          return text.startsWith("EXPLAIN") ? [{ "QUERY PLAN": [{ Plan: { "Node Type": "Index Scan", "Total Cost": 8.3 } }] }] : [];
        },
        close: async () => {
          closes += 1;
          throw new Error("made-up failure while closing the session");
        },
      }),
    });

    expect(closes).toBe(1);
    // Recorded, not swallowed: plans.json says the session did not close.
    expect(evidence.raw.plans).toMatchObject({ sessionClosed: false, results: [{ id: "orders-by-id", status: "collected" }] });
    expect(evidence.normalized.verdicts.find((row) => row.metric === "plan.totalCost")).toMatchObject({ subject: "hot query orders-by-id", verdict: "within-budget", observed: 8.3, budget: 20 });
    expect(evidence.normalized.conservation).toEqual({ attempted: 16, samples: 16, inRows: 16 });
  });
});

describe("capacity artifact family", () => {
  it("preserves the raw samples, pool, resources, queries and plans beside the normalized evidence that names them", async () => {
    const { evidence } = await run();
    const outDir = mkdtempSync(join(tmpdir(), "harvey-capacity-evidence-"));
    scratch.push(outDir);

    const files = writeCapacityArtifacts(outDir, evidence.raw, evidence.normalized);
    expect(readNamesSafe(outDir).sort()).toEqual(["evidence.json", "plans.json", "pool.json", "queries.json", "resources.json", "samples.json"]);

    const read = (name: string): string => readFileSync(join(outDir, name), "utf8");
    const normalized = JSON.parse(read("evidence.json")) as { artifacts: { name: string; bytes: number; sha256: string }[]; verdicts: unknown[] };
    expect(normalized.artifacts.map((artifact) => artifact.name)).toEqual(["samples.json", "resources.json", "pool.json", "queries.json", "plans.json"]);
    for (const artifact of normalized.artifacts) {
      expect(artifact.sha256).toBe(createHash("sha256").update(read(artifact.name)).digest("hex"));
      expect(artifact.bytes).toBe(Buffer.byteLength(read(artifact.name)));
    }
    expect(files.map((file) => file.name)).toEqual([...normalized.artifacts.map((artifact) => artifact.name), "evidence.json"]);
    expect(normalized.verdicts).toEqual(JSON.parse(JSON.stringify(evidence.normalized.verdicts)));

    const samples = JSON.parse(read("samples.json")) as { receipt: { scheduler: { results: { attempt: number; durationMs: number }[] } } };
    expect(samples.receipt.scheduler.results.map((result) => result.attempt)).toEqual(Array.from({ length: 16 }, (_, index) => index + 1));
    expect((JSON.parse(read("pool.json")) as { pool: { readings: unknown[] } }).pool.readings.length).toBeGreaterThan(0);
    expect((JSON.parse(read("queries.json")) as { queries: { trace: { queries: unknown[] } } }).queries.trace.queries).toHaveLength(16);
    expect((JSON.parse(read("plans.json")) as { plans: { status: string } }).plans.status).toBe("not-assessed");
    // The fixture's trace carries statement text beside each query; no artifact keeps it.
    for (const name of readNamesSafe(outDir)) expect(read(name)).not.toContain(CAPACITY_FIXTURE_STATEMENT_VALUE);

    // A second run may not write over the first.
    expect(() => writeCapacityArtifacts(outDir, evidence.raw, evidence.normalized)).toThrow(/is not empty/);
  });
});

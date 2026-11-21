import { describe, expect, it } from "vitest";
import {
  CapacityAdmissionError,
  CapacityContractError,
  admitCapacityContract,
  capacityContractTrace,
  parseCapacityContract,
} from "./capacity-contract.js";
import { executeCapacityScan, type CapacityTransport } from "./capacity-runner.js";

function validContract(origin = "http://127.0.0.1:43123"): Record<string, unknown> {
  return {
    version: 1,
    target: { origin, environment: "local" },
    authorization: { dynamicOptIn: true, connectedOptIn: false, writtenAuthorization: null },
    routes: [{ path: "/fast", method: "GET" }],
    testData: { owner: "capacity-test", disposable: true },
    budget: { concurrency: 2, maxRequests: 4, maxDurationMs: 2_000, requestTimeoutMs: 500 },
    warmup: { requests: 1, countTowardBudget: true, applyAbortThresholds: true },
    abort: { maxErrors: 2, maxTimeouts: 2, maxLatencyMs: 400 },
  };
}

function deletePath(input: Record<string, unknown>, dottedPath: string): void {
  const parts = dottedPath.split(".");
  const leaf = parts.pop();
  if (!leaf) throw new Error("test path must have a leaf");
  let cursor: Record<string, unknown> = input;
  for (const part of parts) {
    const next = cursor[part];
    if (next === null || typeof next !== "object" || Array.isArray(next)) throw new Error(`test path ${dottedPath} is invalid at ${part}`);
    cursor = next as Record<string, unknown>;
  }
  delete cursor[leaf];
}

describe("capacity engagement contract", () => {
  it("parses every authorization and budget field into a redacted normalized trace", () => {
    const parsed = parseCapacityContract(validContract());

    expect(capacityContractTrace(parsed)).toEqual({
      version: 1,
      target: { origin: "http://127.0.0.1:43123", environment: "local" },
      authorization: { dynamicOptIn: true, connectedOptIn: false, writtenAuthorizationRecorded: false },
      routes: [{ path: "/fast", method: "GET" }],
      testData: { owner: "capacity-test", disposable: true },
      budget: { concurrency: 2, maxRequests: 4, maxDurationMs: 2_000, requestTimeoutMs: 500 },
      warmup: { requests: 1, countTowardBudget: true, applyAbortThresholds: true },
      abort: { maxErrors: 2, maxTimeouts: 2, maxLatencyMs: 400 },
    });
  });

  it.each([
    "version",
    "target",
    "target.origin",
    "target.environment",
    "authorization",
    "authorization.dynamicOptIn",
    "authorization.connectedOptIn",
    "authorization.writtenAuthorization",
    "routes",
    "testData",
    "testData.owner",
    "testData.disposable",
    "budget",
    "budget.concurrency",
    "budget.maxRequests",
    "budget.maxDurationMs",
    "budget.requestTimeoutMs",
    "warmup",
    "warmup.requests",
    "warmup.countTowardBudget",
    "warmup.applyAbortThresholds",
    "abort",
    "abort.maxErrors",
    "abort.maxTimeouts",
    "abort.maxLatencyMs",
  ])("fails closed when required field %s is missing", (path) => {
    const input = structuredClone(validContract());
    deletePath(input, path);
    expect(() => parseCapacityContract(input)).toThrow(CapacityContractError);
  });

  it("rejects unknown fields at every object boundary", () => {
    const root = validContract();
    root.surprise = true;
    expect(() => parseCapacityContract(root)).toThrow(/unknown field.*surprise/);

    const nested = validContract();
    (nested.budget as Record<string, unknown>).unlimited = true;
    expect(() => parseCapacityContract(nested)).toThrow(/unknown field.*unlimited/);

    const route = validContract();
    ((route.routes as Record<string, unknown>[])[0] as Record<string, unknown>).origin = "https://capacity.invalid";
    expect(() => parseCapacityContract(route)).toThrow(/unknown field.*origin/);
  });

  it("rejects unsupported versions and contracts with neither a request nor duration cap", () => {
    // Version 2 exists since GitLab #1150 (the evidence terms), so the first unsupported version is 3.
    const future = validContract();
    future.version = 3;
    expect(() => parseCapacityContract(future)).toThrow(/unsupported version 3; expected 1 or 2/);

    const unbounded = validContract();
    (unbounded.budget as Record<string, unknown>).maxRequests = null;
    (unbounded.budget as Record<string, unknown>).maxDurationMs = null;
    expect(() => parseCapacityContract(unbounded)).toThrow(/must set maxRequests, maxDurationMs, or both/);
  });

  it("admits an opted-in loopback contract without connected authorization", () => {
    const admission = admitCapacityContract(parseCapacityContract(validContract()));
    expect(admission.trace).toEqual({
      origin: "http://127.0.0.1:43123",
      environment: "local",
      loopback: true,
      dynamic: "accepted",
      connected: "local-not-required",
      writtenAuthorization: "local-not-required",
      budget: { concurrency: 2, maxRequests: 4, maxDurationMs: 2_000, requestTimeoutMs: 500 },
    });
  });

  it("refuses dynamic, non-loopback, and production traffic before transport call one", async () => {
    const cases = [
      (() => {
        const input = validContract();
        (input.authorization as Record<string, unknown>).dynamicOptIn = false;
        return input;
      })(),
      validContract("https://capacity.invalid"),
      (() => {
        const input = validContract();
        (input.target as Record<string, unknown>).environment = "production";
        return input;
      })(),
    ];

    for (const input of cases) {
      let transportCalls = 0;
      const transport: CapacityTransport = async () => {
        transportCalls += 1;
        return { status: 204 };
      };
      await expect(executeCapacityScan(input, { transport })).rejects.toBeInstanceOf(CapacityAdmissionError);
      expect(transportCalls).toBe(0);
    }
  });

  it("accepts a written non-loopback opt-in using an inert injected transport", async () => {
    const input = validContract("https://capacity.invalid");
    (input.authorization as Record<string, unknown>).connectedOptIn = true;
    (input.authorization as Record<string, unknown>).writtenAuthorization = "engagement-approval-1893";
    (input.budget as Record<string, unknown>).maxRequests = 1;
    (input.warmup as Record<string, unknown>).requests = 0;

    const contacted: string[] = [];
    const receipt = await executeCapacityScan(input, {
      transport: async (request) => {
        contacted.push(request.url);
        return { status: 204 };
      },
    });

    expect(contacted).toEqual(["https://capacity.invalid/fast"]);
    expect(receipt.admission).toMatchObject({ loopback: false, connected: "accepted", writtenAuthorization: "recorded" });
    expect(receipt.scheduler).toMatchObject({ attempted: 1, stopReason: "request-cap" });
    if (process.env.CAPACITY_TRACE === "1") {
      console.log("CAPACITY_AUTHORIZED_TRACE", JSON.stringify(receipt));
    }
  });

  it("rejects an origin-override route before request one", async () => {
    const input = validContract();
    input.routes = [{ path: "//capacity.invalid/escape", method: "GET" }];
    let transportCalls = 0;

    await expect(
      executeCapacityScan(input, {
        transport: async () => {
          transportCalls += 1;
          return { status: 204 };
        },
      }),
    ).rejects.toThrow(/must not override the authorized origin/);
    expect(transportCalls).toBe(0);
  });
});

// GitLab #1150: version 2 adds the evidence terms. Every budget, observer and hot query the
// collectors act on is stated here, so these cases pin that nothing outside the contract is accepted.
const HOT_QUERY = "select id from made_up_orders where note = 'made-up-note-17'";
const APPROVAL = "made-up-analyze-approval-31";

function evidenceContract(): Record<string, unknown> {
  const observer = (path: string): Record<string, unknown> => ({ adapter: "http-json", path, sampleIntervalMs: 50, maxSamples: 100 });
  return {
    ...validContract(),
    version: 2,
    evidence: {
      budgets: [{ path: "/fast", method: "GET", phase: "measure", latencyMs: { p50: null, p95: 120.5, p99: null }, minThroughputPerSecond: 5, maxErrorRate: 0.01, maxTimeouts: 0, maxAborted: null }],
      targetResources: { ...observer("/__harvey/process"), budget: { maxRssBytes: 1_000_000, maxCpuUtilization: 1.5 } },
      pool: { ...observer("/__harvey/pool"), budget: { maxSaturation: 0.8, maxWaiting: 0 } },
      queryCounts: { trace: { adapter: "http-json", path: "/__harvey/query-trace" }, goldenPaths: [{ path: "/fast", method: "GET", maxQueriesPerRequest: 4 }] },
      plans: {
        database: { host: "127.0.0.1", port: 54322, name: "postgres" },
        statementTimeoutMs: 2_000,
        analyzeAuthorization: APPROVAL,
        hotQueries: [{ id: "orders-by-note", sql: HOT_QUERY, maxTotalCost: 150, analyze: { maxExecutionMs: 20 } }],
      },
    },
  };
}

function setPath(input: Record<string, unknown>, dottedPath: string, value: unknown): void {
  const parts = dottedPath.split(".");
  const leaf = parts.pop()!;
  let cursor = input;
  for (const part of parts) cursor = cursor[part] as Record<string, unknown>;
  cursor[leaf] = value;
}

function listAt(input: Record<string, unknown>, dottedPath: string): unknown[] {
  return dottedPath.split(".").reduce<unknown>((cursor, part) => (cursor as Record<string, unknown>)[part], input) as unknown[];
}

const NO_ROUTE_BUDGET = { latencyMs: { p50: null, p95: null, p99: null }, minThroughputPerSecond: null, maxErrorRate: null, maxTimeouts: null, maxAborted: null };

describe("capacity engagement contract version 2: evidence terms (GitLab #1150)", () => {
  it("parses every stated budget and observer, and its trace keeps a digest in place of statement text and the approval reference", () => {
    const parsed = parseCapacityContract(evidenceContract());
    expect(parsed.evidence?.budgets).toEqual([{ path: "/fast", method: "GET", phase: "measure", latencyMs: { p50: null, p95: 120.5, p99: null }, minThroughputPerSecond: 5, maxErrorRate: 0.01, maxTimeouts: 0, maxAborted: null }]);
    expect(parsed.evidence?.plans?.hotQueries[0]).toEqual({ id: "orders-by-note", sql: HOT_QUERY, maxTotalCost: 150, analyze: { maxExecutionMs: 20 } });

    const trace = capacityContractTrace(parsed);
    expect(trace.evidence?.plans).toEqual({
      database: { host: "127.0.0.1", port: 54322, name: "postgres" },
      statementTimeoutMs: 2_000,
      analyzeAuthorizationRecorded: true,
      hotQueries: [{ id: "orders-by-note", sqlSha256: expect.stringMatching(/^[0-9a-f]{64}$/), maxTotalCost: 150, analyze: { maxExecutionMs: 20 } }],
    });
    expect(JSON.stringify(trace)).not.toContain("made-up-note-17");
    expect(JSON.stringify(trace)).not.toContain(APPROVAL);
  });

  it("keeps version 1 closed to evidence terms and makes version 2 state them", () => {
    expect(() => parseCapacityContract({ ...evidenceContract(), version: 1 })).toThrow(/unknown field.*evidence/);

    const unstated = evidenceContract();
    delete unstated.evidence;
    expect(() => parseCapacityContract(unstated)).toThrow(/missing field.*evidence/);

    expect(parseCapacityContract(validContract()).evidence).toBeNull();
    expect(capacityContractTrace(parseCapacityContract(validContract()))).not.toHaveProperty("evidence");
  });

  it.each([
    "evidence.budgets",
    "evidence.targetResources",
    "evidence.pool",
    "evidence.queryCounts",
    "evidence.plans",
    "evidence.pool.budget",
    "evidence.pool.budget.maxSaturation",
    "evidence.pool.sampleIntervalMs",
    "evidence.pool.maxSamples",
    "evidence.targetResources.budget.maxRssBytes",
    "evidence.queryCounts.trace",
    "evidence.queryCounts.goldenPaths",
    "evidence.plans.database",
    "evidence.plans.database.port",
    "evidence.plans.statementTimeoutMs",
    "evidence.plans.analyzeAuthorization",
    "evidence.plans.hotQueries",
  ])("fails closed when evidence field %s is missing: a budget is null on purpose, never absent", (path) => {
    const input = evidenceContract();
    deletePath(input, path);
    expect(() => parseCapacityContract(input)).toThrow(CapacityContractError);
  });

  it.each([
    ["a budget for a route the contract does not admit", "evidence.budgets", [{ path: "/not-admitted", method: "GET", phase: "measure", ...NO_ROUTE_BUDGET }], /not one of contract\.routes/],
    ["a golden path the contract does not admit", "evidence.queryCounts.goldenPaths", [{ path: "/not-admitted", method: "GET", maxQueriesPerRequest: 1 }], /not one of contract\.routes/],
    ["an observer on another origin", "evidence.pool.path", "//capacity.invalid/pool", /must not override the authorized origin/],
    ["an observer adapter Harvey does not have", "evidence.pool.adapter", "pgbouncer", /must be http-json/],
    ["an observer sampling faster than the floor", "evidence.pool.sampleIntervalMs", 1, /integer from 10 through/],
    ["an error-rate budget above 1", "evidence.budgets", [{ path: "/fast", method: "GET", phase: "measure", ...NO_ROUTE_BUDGET, maxErrorRate: 1.5 }], /maxErrorRate/],
    ["a phase that is not warmup or measure", "evidence.budgets", [{ path: "/fast", method: "GET", phase: "soak", ...NO_ROUTE_BUDGET }], /warmup, measure/],
    ["an empty hot-query allowlist", "evidence.plans.hotQueries", [], /1 through 50 allowlisted statements/],
    ["a hot-query id that is not a plain slug", "evidence.plans.hotQueries", [{ id: "Orders By Note", sql: HOT_QUERY, maxTotalCost: null, analyze: null }], /lower-case letters, digits or hyphens/],
    ["a database host carrying a path", "evidence.plans.database.host", "127.0.0.1/other", /bare host name/],
  ])("refuses %s", (_label, path, value, message) => {
    const input = evidenceContract();
    setPath(input, path, value);
    expect(() => parseCapacityContract(input)).toThrow(message);
  });

  it.each(["evidence.budgets", "evidence.queryCounts.goldenPaths", "evidence.plans.hotQueries"])("refuses a duplicate entry in %s, which would leave two answers for one metric", (path) => {
    const input = evidenceContract();
    const list = listAt(input, path);
    list.push(structuredClone(list[0]));
    expect(() => parseCapacityContract(input)).toThrow(/duplicates/);
  });

  // 288-R1-3: a budget that no verdict row could ever carry is refused, not accepted and then dropped.
  it("refuses a budget for a phase the contract gives no request, naming the budget", () => {
    const warmupBudget = [{ path: "/fast", method: "GET", phase: "warmup", ...NO_ROUTE_BUDGET, latencyMs: { p50: 1, p95: 1, p99: 1 } }];

    const noWarmup = evidenceContract();
    setPath(noWarmup, "warmup.requests", 0);
    setPath(noWarmup, "evidence.budgets", warmupBudget);
    expect(() => parseCapacityContract(noWarmup)).toThrow(CapacityContractError);
    expect(() => parseCapacityContract(noWarmup)).toThrow(/^contract\.evidence\.budgets\[0\]\.phase: names warmup, and contract\.warmup\.requests is 0/);

    // The same budget is accepted once the contract has a warm-up for it to be compared with.
    setPath(noWarmup, "warmup.requests", 1);
    expect(parseCapacityContract(noWarmup).evidence?.budgets[0]?.phase).toBe("warmup");

    // The measure phase is left no request when the warm-up uses the whole request cap.
    const allWarmup = evidenceContract();
    setPath(allWarmup, "warmup.requests", 4);
    expect(() => parseCapacityContract(allWarmup)).toThrow(/^contract\.evidence\.budgets\[0\]\.phase: names measure, and contract\.warmup\.requests uses all of contract\.budget\.maxRequests/);

    // Under a duration cap alone the measure phase's request count is not known when the contract is read, so its budget stands.
    setPath(allWarmup, "budget.maxRequests", null);
    expect(parseCapacityContract(allWarmup).evidence?.budgets[0]?.phase).toBe("measure");
  });

  it("refuses a hot query that asks to be executed when the contract carries no separate approval for EXPLAIN ANALYZE", () => {
    const input = evidenceContract();
    setPath(input, "evidence.plans.analyzeAuthorization", null);
    expect(() => parseCapacityContract(input)).toThrow(/analyze: requires contract\.evidence\.plans\.analyzeAuthorization/);

    // The same contract parses once the statement no longer asks for execution: the approval gates ANALYZE, not EXPLAIN.
    setPath(input, "evidence.plans.hotQueries", [{ id: "orders-by-note", sql: HOT_QUERY, maxTotalCost: 150, analyze: null }]);
    expect(parseCapacityContract(input).evidence?.plans?.analyzeAuthorization).toBeNull();
  });

  // 288-S1-2: the driver reads the text after a colon as a port, so it would dial `fd00` for `fd00::5`.
  it.each(["fd00::5", "::1", "::ffff:10.0.0.5", "[::1]"])("refuses the IPv6 database host %s when the contract is parsed, before anything could be dialed", (host) => {
    const input = evidenceContract();
    setPath(input, "evidence.plans.database.host", host);
    // Even with the opt-in and authorization a remote database needs: the refusal is the parser's, not admission's.
    setPath(input, "authorization.connectedOptIn", true);
    setPath(input, "authorization.writtenAuthorization", "made-up-engagement-approval-9");
    expect(() => parseCapacityContract(input)).toThrow(CapacityContractError);
    expect(() => parseCapacityContract(input)).toThrow(/^contract\.evidence\.plans\.database\.host: /);
    if (!host.startsWith("[")) expect(() => parseCapacityContract(input)).toThrow(/is an IPv6 literal, which the database driver in use does not dial as written/);
  });

  it("treats a database off this machine as a connected target: no admission without the opt-in and the written authorization", () => {
    const remote = evidenceContract();
    setPath(remote, "evidence.plans.database.host", "db.capacity.invalid");
    expect(() => admitCapacityContract(parseCapacityContract(remote))).toThrow(/a non-loopback database requires connectedOptIn=true/);

    setPath(remote, "authorization.connectedOptIn", true);
    expect(() => admitCapacityContract(parseCapacityContract(remote))).toThrow(/a non-loopback database requires a writtenAuthorization reference/);

    setPath(remote, "authorization.writtenAuthorization", "made-up-engagement-approval-9");
    expect(admitCapacityContract(parseCapacityContract(remote)).trace).toMatchObject({
      loopback: true,
      connected: "accepted",
      writtenAuthorization: "recorded",
      database: { host: "db.capacity.invalid", port: 54322, name: "postgres", loopback: false },
    });

    expect(admitCapacityContract(parseCapacityContract(evidenceContract())).trace).toMatchObject({
      connected: "local-not-required",
      database: { host: "127.0.0.1", loopback: true },
    });
  });
});

// The disposable local capacity fixture (GitLab #1150), shared by the capacity evidence tests.
//
// A loopback HTTP server standing in for a target application: load routes, a simulated connection
// pool, request-scoped query instrumentation, and the three observer endpoints capacity-observers.ts
// documents. Beside it sits an oracle: the fixture's own count of what it served, which query
// belonged to which request, and how full the pool really got. Tests compare the collectors'
// evidence with the oracle, never with the runner's counters.
//
// Each option turns one thing unhealthy or one observer dark, so a test can state the direction it
// exercises in one line.
import { once } from "node:events";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { performance } from "node:perf_hooks";
import { CAPACITY_REQUEST_TOKEN_HEADER } from "../capacity-observers.js";

/** `absent`: the endpoint answers 404. `unreadable`: it answers 200 with a body that is not the documented JSON. */
type FixtureObservability = "available" | "absent" | "unreadable";

export interface CapacityFixtureOptions {
  /** Response delay of GET /fast and GET /error. Default 2 ms. */
  readonly fastDelayMs?: number;
  /** Connections in the simulated pool. Default 10. */
  readonly poolSize?: number;
  /** How long one query holds a pool connection. Default 5 ms. */
  readonly queryDelayMs?: number;
  /** Queries GET /orders issues per request. Default 2; an N+1 handler issues 1 + N. */
  readonly ordersQueries?: number;
  /**
   * The first GET /orders stalls for this long, issuing a query every `queryDelayMs`, and has no span
   * in the trace until it ends: a request that outlives the client's timeout and is still running in
   * the target when the trace is read.
   */
  readonly stallFirstOrdersMs?: number;
  readonly pool?: FixtureObservability;
  readonly process?: FixtureObservability;
  readonly trace?: FixtureObservability;
  /**
   * `shared-slot` is the classic instrumentation defect: the current request's token is kept in one
   * shared variable, so under concurrency a query is credited to whichever request started last.
   */
  readonly attribution?: "request-scoped" | "shared-slot";
}

export const CAPACITY_FIXTURE_PATHS = Object.freeze({
  fast: "/fast",
  error: "/error",
  orders: "/orders",
  pool: "/__harvey/pool",
  process: "/__harvey/process",
  trace: "/__harvey/query-trace",
});

/** A made-up value the fixture's trace carries beside each query. No artifact may hold it: the trace reader keeps only the documented fields. */
export const CAPACITY_FIXTURE_STATEMENT_VALUE = "made-up-customer-7";

interface CapacityFixtureOracle {
  readonly load: { readonly total: number; readonly maxActive: number; readonly byPath: Readonly<Record<string, number>> };
  readonly observerRequests: Readonly<Record<string, number>>;
  /** Queries each request really issued, keyed by the token it carried. */
  readonly queriesByToken: Readonly<Record<string, number>>;
  readonly pool: { readonly maxInUse: number; readonly maxWaiting: number };
}

export interface CapacityFixture {
  readonly origin: string;
  oracle(): CapacityFixtureOracle;
  close(): Promise<void>;
}

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export async function startCapacityFixture(options: CapacityFixtureOptions = {}): Promise<CapacityFixture> {
  const poolSize = options.poolSize ?? 10;
  const byPath = new Map<string, number>();
  const observerRequests = new Map<string, number>();
  const queriesByToken = new Map<string, number>();
  const spans: { token: string | null; startedAtMs: number; endedAtMs: number }[] = [];
  const queries: { token: string | null; atMs: number; statement: string }[] = [];
  const waiters: (() => void)[] = [];
  let total = 0;
  let active = 0;
  let maxActive = 0;
  let inUse = 0;
  let maxInUse = 0;
  let maxWaiting = 0;
  let sharedSlot: string | null = null;

  const acquire = async (): Promise<void> => {
    if (inUse < poolSize) {
      inUse += 1;
      maxInUse = Math.max(maxInUse, inUse);
      return;
    }
    await new Promise<void>((resolve) => {
      waiters.push(resolve);
      maxWaiting = Math.max(maxWaiting, waiters.length);
    });
  };
  // A released connection goes straight to the longest waiter, so `inUse` stays at the pool size while anyone waits.
  const release = (): void => {
    const next = waiters.shift();
    if (next === undefined) inUse -= 1;
    else next();
  };

  const runQuery = async (token: string | null): Promise<void> => {
    await acquire();
    try {
      queriesByToken.set(token ?? "(no token)", (queriesByToken.get(token ?? "(no token)") ?? 0) + 1);
      queries.push({
        token: options.attribution === "shared-slot" ? sharedSlot : token,
        atMs: performance.now(),
        statement: `select * from orders where customer = '${CAPACITY_FIXTURE_STATEMENT_VALUE}'`,
      });
      await sleep(options.queryDelayMs ?? 5);
    } finally {
      release();
    }
  };

  const observe = (path: string, response: ServerResponse): void => {
    observerRequests.set(path, (observerRequests.get(path) ?? 0) + 1);
    const cpu = process.cpuUsage();
    const [mode, body] =
      path === CAPACITY_FIXTURE_PATHS.pool ? [options.pool, { size: poolSize, inUse, waiting: waiters.length }]
      : path === CAPACITY_FIXTURE_PATHS.process ? [options.process, { cpuUserMicros: cpu.user, cpuSystemMicros: cpu.system, rssBytes: process.memoryUsage.rss() }]
      : path === CAPACITY_FIXTURE_PATHS.trace ? [options.trace, { requests: spans, queries }]
      : ["absent" as const, null];
    if (mode === "absent") response.statusCode = 404;
    response.end(mode === "absent" ? "" : mode === "unreadable" ? "<html>not the documented JSON</html>" : JSON.stringify(body));
  };

  const serve = async (request: IncomingMessage, response: ServerResponse): Promise<void> => {
    const path = new URL(request.url ?? "/", "http://fixture.invalid").pathname;
    if (path.startsWith("/__harvey/")) return observe(path, response);

    total += 1;
    active += 1;
    maxActive = Math.max(maxActive, active);
    byPath.set(path, (byPath.get(path) ?? 0) + 1);
    const header = request.headers[CAPACITY_REQUEST_TOKEN_HEADER];
    const token = typeof header === "string" ? header : null;
    const startedAtMs = performance.now();
    sharedSlot = token;

    let status = 404;
    if (path === CAPACITY_FIXTURE_PATHS.orders) {
      if (options.stallFirstOrdersMs !== undefined && byPath.get(path) === 1) {
        const until = performance.now() + options.stallFirstOrdersMs;
        while (performance.now() < until) await runQuery(token);
      } else {
        for (let query = 0; query < (options.ordersQueries ?? 2); query += 1) await runQuery(token);
      }
      status = 200;
    } else if (path === CAPACITY_FIXTURE_PATHS.fast || path === CAPACITY_FIXTURE_PATHS.error) {
      await sleep(options.fastDelayMs ?? 2);
      status = path === CAPACITY_FIXTURE_PATHS.fast ? 204 : 503;
    }
    // Recorded before the response leaves, so a client that has its answer finds the span in the trace.
    spans.push({ token, startedAtMs, endedAtMs: performance.now() });
    active -= 1;
    response.statusCode = status;
    response.end();
  };

  const server = createServer((request, response) => void serve(request, response));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("the capacity fixture did not bind an IP port");

  return {
    origin: `http://127.0.0.1:${address.port}`,
    oracle: () => ({
      load: { total, maxActive, byPath: Object.fromEntries(byPath) },
      observerRequests: Object.fromEntries(observerRequests),
      queriesByToken: Object.fromEntries(queriesByToken),
      pool: { maxInUse, maxWaiting },
    }),
    close: async () => {
      const deadline = Date.now() + 2_000;
      while (active > 0 && Date.now() < deadline) await sleep(5);
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    },
  };
}

/**
 * A version 2 contract for the fixture at `origin`, with every HTTP observer declared and budgets a
 * healthy fixture meets with a wide margin. Requests are serial (concurrency 1) and there is no
 * warm-up, so each test changes only the field its direction is about. No plans: a test that wants
 * them adds `evidence.plans`.
 */
export function capacityFixtureContract(origin: string): {
  version: 2;
  target: Record<string, unknown>;
  authorization: Record<string, unknown>;
  routes: { path: string; method: string }[];
  testData: Record<string, unknown>;
  budget: Record<string, unknown>;
  warmup: Record<string, unknown>;
  abort: Record<string, unknown>;
  evidence: Record<string, unknown> & { budgets: Record<string, unknown>[] };
} {
  const routeBudget = (path: string): Record<string, unknown> => ({
    path,
    method: "GET",
    phase: "measure",
    latencyMs: { p50: null, p95: 2_000, p99: null },
    minThroughputPerSecond: 1,
    maxErrorRate: 0,
    maxTimeouts: 0,
    maxAborted: 0,
  });
  const observer = (path: string): Record<string, unknown> => ({ adapter: "http-json", path, sampleIntervalMs: 10, maxSamples: 2_000 });
  return {
    version: 2,
    target: { origin, environment: "local" },
    authorization: { dynamicOptIn: true, connectedOptIn: false, writtenAuthorization: null },
    routes: [{ path: CAPACITY_FIXTURE_PATHS.fast, method: "GET" }, { path: CAPACITY_FIXTURE_PATHS.orders, method: "GET" }],
    testData: { owner: "capacity-fixture", disposable: true },
    budget: { concurrency: 1, maxRequests: 16, maxDurationMs: 20_000, requestTimeoutMs: 3_000 },
    warmup: { requests: 0, countTowardBudget: true, applyAbortThresholds: true },
    abort: { maxErrors: 1_000, maxTimeouts: 1_000, maxLatencyMs: 2_900 },
    evidence: {
      budgets: [routeBudget(CAPACITY_FIXTURE_PATHS.fast), routeBudget(CAPACITY_FIXTURE_PATHS.orders)],
      targetResources: { ...observer(CAPACITY_FIXTURE_PATHS.process), budget: { maxRssBytes: 64 * 1024 ** 3, maxCpuUtilization: null } },
      pool: { ...observer(CAPACITY_FIXTURE_PATHS.pool), budget: { maxSaturation: 0.5, maxWaiting: 0 } },
      queryCounts: {
        trace: { adapter: "http-json", path: CAPACITY_FIXTURE_PATHS.trace },
        goldenPaths: [{ path: CAPACITY_FIXTURE_PATHS.orders, method: "GET", maxQueriesPerRequest: 3 }],
      },
      plans: null,
    },
  };
}

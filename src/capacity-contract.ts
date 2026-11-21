import { createHash } from "node:crypto";
import { isIP } from "node:net";

/** Version 1 is the load boundary alone. Version 2 adds `evidence`: the budgets and the observers the engagement authorizes (GitLab #1150). */
export type CapacityContractVersion = 1 | 2;
const CAPACITY_CONTRACT_VERSIONS: readonly CapacityContractVersion[] = [1, 2];

const CAPACITY_HARD_LIMITS = Object.freeze({
  concurrency: 256,
  maxRequests: 1_000_000,
  maxDurationMs: 24 * 60 * 60 * 1_000,
  requestTimeoutMs: 5 * 60 * 1_000,
  warmupRequests: 100_000,
  observerIntervalMs: 60 * 1_000,
  observerSamples: 10_000,
  hotQueries: 50,
  hotQueryLength: 20_000,
  planStatementTimeoutMs: 60 * 1_000,
});
// Floor on an observer's sampling interval, which keeps an observer from becoming a second load source.
const OBSERVER_MINIMUM_INTERVAL_MS = 10;

export type CapacityEnvironment = "local" | "development" | "test" | "staging" | "production";
export type CapacityMethod = "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS";
export type CapacityPhase = "warmup" | "measure";

export interface CapacityRoute {
  readonly path: string;
  readonly method: CapacityMethod;
}

/** Every budget is the engagement's own number. `null` states no budget, and the metric is then reported as not assessed, never compared with a default. */
export interface CapacityRouteBudget extends CapacityRoute {
  readonly phase: CapacityPhase;
  readonly latencyMs: { readonly p50: number | null; readonly p95: number | null; readonly p99: number | null };
  readonly minThroughputPerSecond: number | null;
  readonly maxErrorRate: number | null;
  readonly maxTimeouts: number | null;
  readonly maxAborted: number | null;
}

/** An observer reads JSON from a path on the admitted origin; it contacts no other host. */
export interface CapacityObserverTerms {
  readonly adapter: "http-json";
  readonly path: string;
  readonly sampleIntervalMs: number;
  readonly maxSamples: number;
}

export interface CapacityHotQuery {
  readonly id: string;
  readonly sql: string;
  readonly maxTotalCost: number | null;
  /** `null`: EXPLAIN only. An object asks for EXPLAIN ANALYZE, which also needs `analyzeAuthorization`. */
  readonly analyze: { readonly maxExecutionMs: number | null } | null;
}

export interface CapacityDatabaseIdentity {
  readonly host: string;
  readonly port: number;
  readonly name: string;
}

export interface CapacityEvidenceTerms {
  readonly budgets: readonly CapacityRouteBudget[];
  /**
   * `maxCpuUtilization` is in cores (CPU seconds per second of wall time) and is compared with the
   * PEAK rate between two consecutive readings, like `maxRssBytes` and the pool's maxima. The peak is
   * measured at `sampleIntervalMs`: a spike shorter than the interval is averaged within it, so the
   * interval the contract states is the resolution of this budget.
   */
  readonly targetResources: (CapacityObserverTerms & { readonly budget: { readonly maxRssBytes: number | null; readonly maxCpuUtilization: number | null } }) | null;
  readonly pool: (CapacityObserverTerms & { readonly budget: { readonly maxSaturation: number | null; readonly maxWaiting: number | null } }) | null;
  readonly queryCounts: {
    readonly trace: { readonly adapter: "http-json"; readonly path: string };
    readonly goldenPaths: readonly (CapacityRoute & { readonly maxQueriesPerRequest: number | null })[];
  } | null;
  readonly plans: {
    readonly database: CapacityDatabaseIdentity;
    readonly statementTimeoutMs: number;
    /** The written approval for EXPLAIN ANALYZE, separate from `authorization.writtenAuthorization`. */
    readonly analyzeAuthorization: string | null;
    readonly hotQueries: readonly CapacityHotQuery[];
  } | null;
}

export interface CapacityEngagementContract {
  readonly version: CapacityContractVersion;
  readonly target: {
    readonly origin: string;
    readonly environment: CapacityEnvironment;
  };
  readonly authorization: {
    readonly dynamicOptIn: boolean;
    readonly connectedOptIn: boolean;
    readonly writtenAuthorization: string | null;
  };
  readonly routes: readonly CapacityRoute[];
  readonly testData: {
    readonly owner: string;
    readonly disposable: true;
  };
  readonly budget: {
    readonly concurrency: number;
    readonly maxRequests: number | null;
    readonly maxDurationMs: number | null;
    readonly requestTimeoutMs: number;
  };
  readonly warmup: {
    readonly requests: number;
    readonly countTowardBudget: true;
    readonly applyAbortThresholds: true;
  };
  readonly abort: {
    readonly maxErrors: number;
    readonly maxTimeouts: number;
    readonly maxLatencyMs: number;
  };
  /** `null` on a version 1 contract, which states no evidence terms. */
  readonly evidence: CapacityEvidenceTerms | null;
}

type CapacityPlanTerms = NonNullable<CapacityEvidenceTerms["plans"]>;

/** The evidence terms as a receipt records them: statement text and the approval reference are replaced by a digest and a flag. */
export interface CapacityEvidenceTrace extends Omit<CapacityEvidenceTerms, "plans"> {
  readonly plans: (Omit<CapacityPlanTerms, "analyzeAuthorization" | "hotQueries"> & {
    readonly analyzeAuthorizationRecorded: boolean;
    readonly hotQueries: readonly (Omit<CapacityHotQuery, "sql"> & { readonly sqlSha256: string })[];
  }) | null;
}

export interface CapacityContractTrace {
  readonly version: CapacityContractVersion;
  readonly target: CapacityEngagementContract["target"];
  readonly authorization: {
    readonly dynamicOptIn: boolean;
    readonly connectedOptIn: boolean;
    readonly writtenAuthorizationRecorded: boolean;
  };
  readonly routes: readonly CapacityRoute[];
  readonly testData: CapacityEngagementContract["testData"];
  readonly budget: CapacityEngagementContract["budget"];
  readonly warmup: CapacityEngagementContract["warmup"];
  readonly abort: CapacityEngagementContract["abort"];
  readonly evidence?: CapacityEvidenceTrace;
}

export interface CapacityAdmissionTrace {
  readonly origin: string;
  readonly environment: CapacityEnvironment;
  readonly loopback: boolean;
  readonly dynamic: "accepted";
  readonly connected: "local-not-required" | "accepted";
  readonly writtenAuthorization: "local-not-required" | "recorded";
  readonly budget: CapacityEngagementContract["budget"];
  readonly database?: CapacityDatabaseIdentity & { readonly loopback: boolean };
}

export interface CapacityAdmission {
  readonly contract: CapacityEngagementContract;
  readonly trace: CapacityAdmissionTrace;
}

export class CapacityContractError extends Error {
  override readonly name = "CapacityContractError";
}

export class CapacityAdmissionError extends Error {
  override readonly name = "CapacityAdmissionError";
}

type JsonRecord = Record<string, unknown>;

const ENVIRONMENTS = new Set<CapacityEnvironment>(["local", "development", "test", "staging", "production"]);
const METHODS = new Set<CapacityMethod>(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const PHASES = new Set<CapacityPhase>(["warmup", "measure"]);
const LOOPBACK_DATABASE_HOSTS = new Set(["localhost", "127.0.0.1"]);
const ROUTE_BASE = "http://capacity.invalid";

function contractError(path: string, detail: string): never {
  throw new CapacityContractError(`${path}: ${detail}`);
}

function admissionError(detail: string): never {
  throw new CapacityAdmissionError(`capacity admission refused: ${detail}`);
}

function strictObject(value: unknown, path: string, fields: readonly string[]): JsonRecord {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return contractError(path, "must be an object");
  }

  const record = value as JsonRecord;
  const unknown = Object.keys(record).filter((field) => !fields.includes(field)).sort();
  if (unknown.length > 0) contractError(path, `unknown field(s): ${unknown.join(", ")}`);

  const missing = fields.filter((field) => !Object.prototype.hasOwnProperty.call(record, field));
  if (missing.length > 0) contractError(path, `missing field(s): ${missing.join(", ")}`);
  return record;
}

function strictString(value: unknown, path: string): string {
  if (typeof value !== "string" || value.length === 0) return contractError(path, "must be a non-empty string");
  if (value.trim() !== value) return contractError(path, "must not have leading or trailing whitespace");
  return value;
}

function strictBoolean(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") return contractError(path, "must be a boolean");
  return value;
}

function strictInteger(value: unknown, path: string, minimum: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || typeof value !== "number" || value < minimum || value > maximum) {
    return contractError(path, `must be an integer from ${minimum} through ${maximum}`);
  }
  return value;
}

function nullablePositiveInteger(value: unknown, path: string, maximum: number): number | null {
  return value === null ? null : strictInteger(value, path, 1, maximum);
}

function nullableInteger(value: unknown, path: string, minimum: number, maximum: number): number | null {
  return value === null ? null : strictInteger(value, path, minimum, maximum);
}

function nullableNumber(value: unknown, path: string, minimum: number, maximum: number): number | null {
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isFinite(value) || value < minimum || value > maximum) {
    return contractError(path, `must be null or a number from ${minimum} through ${maximum}`);
  }
  return value;
}

function literalTrue(value: unknown, path: string): true {
  if (value !== true) return contractError(path, "must be true");
  return true;
}

function parseOrigin(value: unknown): string {
  const origin = strictString(value, "contract.target.origin");
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return contractError("contract.target.origin", "must be an absolute HTTP(S) origin");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return contractError("contract.target.origin", "must use http or https");
  }
  if (parsed.username || parsed.password || parsed.pathname !== "/" || parsed.search || parsed.hash || parsed.origin !== origin) {
    return contractError("contract.target.origin", `must be the canonical origin ${parsed.origin} with no credentials, path, query, or hash`);
  }
  return parsed.origin;
}

function parseEnvironment(value: unknown): CapacityEnvironment {
  if (typeof value !== "string" || !ENVIRONMENTS.has(value as CapacityEnvironment)) {
    return contractError("contract.target.environment", `must be one of ${[...ENVIRONMENTS].join(", ")}`);
  }
  return value as CapacityEnvironment;
}

function parseMethod(value: unknown, path: string): CapacityMethod {
  if (typeof value !== "string" || !METHODS.has(value as CapacityMethod)) {
    return contractError(path, `must be one of ${[...METHODS].join(", ")}`);
  }
  return value as CapacityMethod;
}

function parseRoutePath(value: unknown, path: string): string {
  const routePath = strictString(value, path);
  if (!routePath.startsWith("/") || routePath.startsWith("//") || routePath.includes("\\")) {
    return contractError(path, "must be an origin-relative path and must not override the authorized origin");
  }

  let parsed: URL;
  try {
    parsed = new URL(routePath, ROUTE_BASE);
  } catch {
    return contractError(path, "must be a valid origin-relative URL path");
  }

  if (parsed.origin !== ROUTE_BASE || parsed.hash || `${parsed.pathname}${parsed.search}` !== routePath) {
    return contractError(path, "must be a canonical origin-relative path without a fragment");
  }
  return routePath;
}

function parseRoutes(value: unknown): readonly CapacityRoute[] {
  if (!Array.isArray(value) || value.length === 0) return contractError("contract.routes", "must be a non-empty array");

  const seen = new Set<string>();
  const routes = value.map((candidate, index): CapacityRoute => {
    const path = `contract.routes[${index}]`;
    const route = strictObject(candidate, path, ["path", "method"]);
    const parsed = Object.freeze({
      path: parseRoutePath(route.path, `${path}.path`),
      method: parseMethod(route.method, `${path}.method`),
    });
    const identity = `${parsed.method} ${parsed.path}`;
    if (seen.has(identity)) contractError(path, `duplicates route ${identity}`);
    seen.add(identity);
    return parsed;
  });
  return Object.freeze(routes);
}

function parseWrittenAuthorization(value: unknown): string | null {
  return value === null ? null : strictString(value, "contract.authorization.writtenAuthorization");
}

function parseVersion(value: unknown): CapacityContractVersion {
  const version = CAPACITY_CONTRACT_VERSIONS.find((supported) => supported === value);
  if (version === undefined) {
    return contractError("contract.version", `unsupported version ${String(value)}; expected ${CAPACITY_CONTRACT_VERSIONS.join(" or ")}`);
  }
  return version;
}

function parsePhase(value: unknown, path: string): CapacityPhase {
  if (typeof value !== "string" || !PHASES.has(value as CapacityPhase)) {
    return contractError(path, `must be one of ${[...PHASES].join(", ")}`);
  }
  return value as CapacityPhase;
}

/** A budget or golden path may only name a route the contract already admits for load. */
function admittedRoute(record: JsonRecord, path: string, routes: readonly CapacityRoute[]): CapacityRoute {
  const named = { path: parseRoutePath(record.path, `${path}.path`), method: parseMethod(record.method, `${path}.method`) };
  if (!routes.some((route) => route.path === named.path && route.method === named.method)) {
    return contractError(path, `names ${named.method} ${named.path}, which is not one of contract.routes`);
  }
  return named;
}

/** Requests the contract leaves each phase. `null`: only a duration cap bounds the measure phase, so its count is not known here. */
type PhaseRequests = Readonly<Record<CapacityPhase, number | null>>;

function parseRouteBudgets(value: unknown, routes: readonly CapacityRoute[], phaseRequests: PhaseRequests): readonly CapacityRouteBudget[] {
  if (!Array.isArray(value)) return contractError("contract.evidence.budgets", "must be an array");

  const seen = new Set<string>();
  const budgets = value.map((candidate, index): CapacityRouteBudget => {
    const path = `contract.evidence.budgets[${index}]`;
    const budget = strictObject(candidate, path, ["path", "method", "phase", "latencyMs", "minThroughputPerSecond", "maxErrorRate", "maxTimeouts", "maxAborted"]);
    const route = admittedRoute(budget, path, routes);
    const phase = parsePhase(budget.phase, `${path}.phase`);
    // A budget for a phase with no requests would be compared with nothing and appear in no verdict row,
    // while the client believes it was checked (288-R1-3). Refused here, where the mistake is cheap.
    if (phaseRequests[phase] === 0) {
      const why = phase === "warmup" ? "contract.warmup.requests is 0" : "contract.warmup.requests uses all of contract.budget.maxRequests";
      contractError(`${path}.phase`, `names ${phase}, and ${why}, so no request runs in that phase and the budget would be compared with nothing`);
    }
    const identity = `${route.method} ${route.path} ${phase}`;
    if (seen.has(identity)) contractError(path, `duplicates the budget for ${identity}`);
    seen.add(identity);

    const latency = strictObject(budget.latencyMs, `${path}.latencyMs`, ["p50", "p95", "p99"]);
    return Object.freeze({
      ...route,
      phase,
      latencyMs: Object.freeze({
        p50: nullableNumber(latency.p50, `${path}.latencyMs.p50`, 0, CAPACITY_HARD_LIMITS.requestTimeoutMs),
        p95: nullableNumber(latency.p95, `${path}.latencyMs.p95`, 0, CAPACITY_HARD_LIMITS.requestTimeoutMs),
        p99: nullableNumber(latency.p99, `${path}.latencyMs.p99`, 0, CAPACITY_HARD_LIMITS.requestTimeoutMs),
      }),
      minThroughputPerSecond: nullableNumber(budget.minThroughputPerSecond, `${path}.minThroughputPerSecond`, 0, CAPACITY_HARD_LIMITS.maxRequests),
      maxErrorRate: nullableNumber(budget.maxErrorRate, `${path}.maxErrorRate`, 0, 1),
      maxTimeouts: nullableInteger(budget.maxTimeouts, `${path}.maxTimeouts`, 0, CAPACITY_HARD_LIMITS.maxRequests),
      maxAborted: nullableInteger(budget.maxAborted, `${path}.maxAborted`, 0, CAPACITY_HARD_LIMITS.maxRequests),
    });
  });
  return Object.freeze(budgets);
}

function parseObserverAdapter(value: unknown, path: string): "http-json" {
  if (value !== "http-json") return contractError(path, "must be http-json");
  return "http-json";
}

const OBSERVER_FIELDS = ["adapter", "path", "sampleIntervalMs", "maxSamples", "budget"] as const;

function parseObserver(record: JsonRecord, path: string): CapacityObserverTerms {
  return {
    adapter: parseObserverAdapter(record.adapter, `${path}.adapter`),
    path: parseRoutePath(record.path, `${path}.path`),
    sampleIntervalMs: strictInteger(record.sampleIntervalMs, `${path}.sampleIntervalMs`, OBSERVER_MINIMUM_INTERVAL_MS, CAPACITY_HARD_LIMITS.observerIntervalMs),
    maxSamples: strictInteger(record.maxSamples, `${path}.maxSamples`, 1, CAPACITY_HARD_LIMITS.observerSamples),
  };
}

function parseTargetResources(value: unknown): CapacityEvidenceTerms["targetResources"] {
  if (value === null) return null;
  const path = "contract.evidence.targetResources";
  const record = strictObject(value, path, OBSERVER_FIELDS);
  const budget = strictObject(record.budget, `${path}.budget`, ["maxRssBytes", "maxCpuUtilization"]);
  return Object.freeze({
    ...parseObserver(record, path),
    budget: Object.freeze({
      maxRssBytes: nullableInteger(budget.maxRssBytes, `${path}.budget.maxRssBytes`, 1, Number.MAX_SAFE_INTEGER),
      // A process on N cores can use N seconds of CPU per second, so the ceiling is a core count, not 1.
      maxCpuUtilization: nullableNumber(budget.maxCpuUtilization, `${path}.budget.maxCpuUtilization`, 0, 1_024),
    }),
  });
}

function parsePool(value: unknown): CapacityEvidenceTerms["pool"] {
  if (value === null) return null;
  const path = "contract.evidence.pool";
  const record = strictObject(value, path, OBSERVER_FIELDS);
  const budget = strictObject(record.budget, `${path}.budget`, ["maxSaturation", "maxWaiting"]);
  return Object.freeze({
    ...parseObserver(record, path),
    budget: Object.freeze({
      maxSaturation: nullableNumber(budget.maxSaturation, `${path}.budget.maxSaturation`, 0, 1),
      maxWaiting: nullableInteger(budget.maxWaiting, `${path}.budget.maxWaiting`, 0, CAPACITY_HARD_LIMITS.maxRequests),
    }),
  });
}

function parseQueryCounts(value: unknown, routes: readonly CapacityRoute[]): CapacityEvidenceTerms["queryCounts"] {
  if (value === null) return null;
  const path = "contract.evidence.queryCounts";
  const record = strictObject(value, path, ["trace", "goldenPaths"]);
  const trace = strictObject(record.trace, `${path}.trace`, ["adapter", "path"]);
  if (!Array.isArray(record.goldenPaths) || record.goldenPaths.length === 0) return contractError(`${path}.goldenPaths`, "must be a non-empty array");

  const seen = new Set<string>();
  const goldenPaths = record.goldenPaths.map((candidate: unknown, index) => {
    const goldenPath = `${path}.goldenPaths[${index}]`;
    const golden = strictObject(candidate, goldenPath, ["path", "method", "maxQueriesPerRequest"]);
    const route = admittedRoute(golden, goldenPath, routes);
    const identity = `${route.method} ${route.path}`;
    if (seen.has(identity)) contractError(goldenPath, `duplicates golden path ${identity}`);
    seen.add(identity);
    return Object.freeze({
      ...route,
      maxQueriesPerRequest: nullableInteger(golden.maxQueriesPerRequest, `${goldenPath}.maxQueriesPerRequest`, 0, CAPACITY_HARD_LIMITS.maxRequests),
    });
  });

  return Object.freeze({
    trace: Object.freeze({
      adapter: parseObserverAdapter(trace.adapter, `${path}.trace.adapter`),
      path: parseRoutePath(trace.path, `${path}.trace.path`),
    }),
    goldenPaths: Object.freeze(goldenPaths),
  });
}

function parseDatabase(value: unknown): CapacityDatabaseIdentity {
  const path = "contract.evidence.plans.database";
  const database = strictObject(value, path, ["host", "port", "name"]);
  const host = strictString(database.host, `${path}.host`);
  // postgres.js reads the text after a colon in a host as a port, so it would dial `fd00` for
  // `fd00::5`: a host the contract never named, sent the role and password (288-S1-2). An IPv6
  // literal is refused here, where nothing has been dialed, until the driver takes one as written.
  if (host.includes(":")) contractError(`${path}.host`, "is an IPv6 literal, which the database driver in use does not dial as written; name the database by host name or IPv4 address");
  if (!/^[A-Za-z0-9._-]+$/.test(host)) contractError(`${path}.host`, "must be a bare host name or IPv4 address");
  return Object.freeze({
    host,
    port: strictInteger(database.port, `${path}.port`, 1, 65_535),
    name: strictString(database.name, `${path}.name`),
  });
}

function parseHotQuery(candidate: unknown, queryPath: string, analyzeAuthorization: string | null): CapacityHotQuery {
  const query = strictObject(candidate, queryPath, ["id", "sql", "maxTotalCost", "analyze"]);
  const id = strictString(query.id, `${queryPath}.id`);
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(id)) contractError(`${queryPath}.id`, "must be 1 through 63 lower-case letters, digits or hyphens");
  const sql = strictString(query.sql, `${queryPath}.sql`);
  if (sql.length > CAPACITY_HARD_LIMITS.hotQueryLength) contractError(`${queryPath}.sql`, `must be at most ${CAPACITY_HARD_LIMITS.hotQueryLength} characters`);

  let analyze: CapacityHotQuery["analyze"] = null;
  if (query.analyze !== null) {
    const terms = strictObject(query.analyze, `${queryPath}.analyze`, ["maxExecutionMs"]);
    // Fail closed at parse: a statement may not ask to be executed under an approval the contract does not carry.
    if (analyzeAuthorization === null) {
      contractError(`${queryPath}.analyze`, "requires contract.evidence.plans.analyzeAuthorization, the separate written approval for EXPLAIN ANALYZE");
    }
    analyze = Object.freeze({
      maxExecutionMs: nullableNumber(terms.maxExecutionMs, `${queryPath}.analyze.maxExecutionMs`, 0, CAPACITY_HARD_LIMITS.planStatementTimeoutMs),
    });
  }
  return Object.freeze({
    id,
    sql,
    maxTotalCost: nullableNumber(query.maxTotalCost, `${queryPath}.maxTotalCost`, 0, Number.MAX_SAFE_INTEGER),
    analyze,
  });
}

function parsePlans(value: unknown): CapacityEvidenceTerms["plans"] {
  if (value === null) return null;
  const path = "contract.evidence.plans";
  const record = strictObject(value, path, ["database", "statementTimeoutMs", "analyzeAuthorization", "hotQueries"]);
  const analyzeAuthorization = record.analyzeAuthorization === null ? null : strictString(record.analyzeAuthorization, `${path}.analyzeAuthorization`);
  if (!Array.isArray(record.hotQueries) || record.hotQueries.length === 0 || record.hotQueries.length > CAPACITY_HARD_LIMITS.hotQueries) {
    return contractError(`${path}.hotQueries`, `must be an array of 1 through ${CAPACITY_HARD_LIMITS.hotQueries} allowlisted statements`);
  }

  const seen = new Set<string>();
  const hotQueries = record.hotQueries.map((candidate: unknown, index) => {
    const query = parseHotQuery(candidate, `${path}.hotQueries[${index}]`, analyzeAuthorization);
    if (seen.has(query.id)) contractError(`${path}.hotQueries[${index}]`, `duplicates hot query ${query.id}`);
    seen.add(query.id);
    return query;
  });

  return Object.freeze({
    database: parseDatabase(record.database),
    statementTimeoutMs: strictInteger(record.statementTimeoutMs, `${path}.statementTimeoutMs`, 1, CAPACITY_HARD_LIMITS.planStatementTimeoutMs),
    analyzeAuthorization,
    hotQueries: Object.freeze(hotQueries),
  });
}

function parseEvidence(value: unknown, routes: readonly CapacityRoute[], phaseRequests: PhaseRequests): CapacityEvidenceTerms {
  const evidence = strictObject(value, "contract.evidence", ["budgets", "targetResources", "pool", "queryCounts", "plans"]);
  return Object.freeze({
    budgets: parseRouteBudgets(evidence.budgets, routes, phaseRequests),
    targetResources: parseTargetResources(evidence.targetResources),
    pool: parsePool(evidence.pool),
    queryCounts: parseQueryCounts(evidence.queryCounts, routes),
    plans: parsePlans(evidence.plans),
  });
}

const VERSION_1_FIELDS = ["version", "target", "authorization", "routes", "testData", "budget", "warmup", "abort"] as const;

export function parseCapacityContract(input: unknown): CapacityEngagementContract {
  // The field list depends on the version: version 2 requires `evidence`, and version 1 still refuses it as unknown.
  const declaresEvidence = input !== null && typeof input === "object" && !Array.isArray(input) && (input as JsonRecord).version === 2;
  const root = strictObject(input, "contract", declaresEvidence ? [...VERSION_1_FIELDS, "evidence"] : VERSION_1_FIELDS);
  const target = strictObject(root.target, "contract.target", ["origin", "environment"]);
  const authorization = strictObject(root.authorization, "contract.authorization", ["dynamicOptIn", "connectedOptIn", "writtenAuthorization"]);
  const testData = strictObject(root.testData, "contract.testData", ["owner", "disposable"]);
  const budget = strictObject(root.budget, "contract.budget", ["concurrency", "maxRequests", "maxDurationMs", "requestTimeoutMs"]);
  const warmup = strictObject(root.warmup, "contract.warmup", ["requests", "countTowardBudget", "applyAbortThresholds"]);
  const abort = strictObject(root.abort, "contract.abort", ["maxErrors", "maxTimeouts", "maxLatencyMs"]);

  const maxRequests = nullablePositiveInteger(budget.maxRequests, "contract.budget.maxRequests", CAPACITY_HARD_LIMITS.maxRequests);
  const maxDurationMs = nullablePositiveInteger(budget.maxDurationMs, "contract.budget.maxDurationMs", CAPACITY_HARD_LIMITS.maxDurationMs);
  if (maxRequests === null && maxDurationMs === null) {
    contractError("contract.budget", "must set maxRequests, maxDurationMs, or both");
  }

  const warmupRequests = strictInteger(warmup.requests, "contract.warmup.requests", 0, CAPACITY_HARD_LIMITS.warmupRequests);
  if (maxRequests !== null && warmupRequests > maxRequests) {
    contractError("contract.warmup.requests", "must not exceed contract.budget.maxRequests");
  }

  const version = parseVersion(root.version);
  const routes = parseRoutes(root.routes);

  return Object.freeze({
    version,
    target: Object.freeze({
      origin: parseOrigin(target.origin),
      environment: parseEnvironment(target.environment),
    }),
    authorization: Object.freeze({
      dynamicOptIn: strictBoolean(authorization.dynamicOptIn, "contract.authorization.dynamicOptIn"),
      connectedOptIn: strictBoolean(authorization.connectedOptIn, "contract.authorization.connectedOptIn"),
      writtenAuthorization: parseWrittenAuthorization(authorization.writtenAuthorization),
    }),
    routes,
    testData: Object.freeze({
      owner: strictString(testData.owner, "contract.testData.owner"),
      disposable: literalTrue(testData.disposable, "contract.testData.disposable"),
    }),
    budget: Object.freeze({
      concurrency: strictInteger(budget.concurrency, "contract.budget.concurrency", 1, CAPACITY_HARD_LIMITS.concurrency),
      maxRequests,
      maxDurationMs,
      requestTimeoutMs: strictInteger(budget.requestTimeoutMs, "contract.budget.requestTimeoutMs", 1, CAPACITY_HARD_LIMITS.requestTimeoutMs),
    }),
    warmup: Object.freeze({
      requests: warmupRequests,
      countTowardBudget: literalTrue(warmup.countTowardBudget, "contract.warmup.countTowardBudget"),
      applyAbortThresholds: literalTrue(warmup.applyAbortThresholds, "contract.warmup.applyAbortThresholds"),
    }),
    abort: Object.freeze({
      maxErrors: strictInteger(abort.maxErrors, "contract.abort.maxErrors", 1, CAPACITY_HARD_LIMITS.maxRequests),
      maxTimeouts: strictInteger(abort.maxTimeouts, "contract.abort.maxTimeouts", 1, CAPACITY_HARD_LIMITS.maxRequests),
      maxLatencyMs: strictInteger(abort.maxLatencyMs, "contract.abort.maxLatencyMs", 1, CAPACITY_HARD_LIMITS.requestTimeoutMs),
    }),
    evidence: version === 2 ? parseEvidence(root.evidence, routes, { warmup: warmupRequests, measure: maxRequests === null ? null : maxRequests - warmupRequests }) : null,
  });
}

function evidenceTrace(evidence: CapacityEvidenceTerms): CapacityEvidenceTrace {
  const { plans } = evidence;
  return Object.freeze({
    ...evidence,
    plans: plans === null ? null : Object.freeze({
      database: plans.database,
      statementTimeoutMs: plans.statementTimeoutMs,
      analyzeAuthorizationRecorded: plans.analyzeAuthorization !== null,
      hotQueries: Object.freeze(plans.hotQueries.map(({ sql, ...query }) => Object.freeze({ ...query, sqlSha256: createHash("sha256").update(sql).digest("hex") }))),
    }),
  });
}

export function capacityContractTrace(contract: CapacityEngagementContract): CapacityContractTrace {
  return Object.freeze({
    version: contract.version,
    target: contract.target,
    authorization: Object.freeze({
      dynamicOptIn: contract.authorization.dynamicOptIn,
      connectedOptIn: contract.authorization.connectedOptIn,
      writtenAuthorizationRecorded: contract.authorization.writtenAuthorization !== null,
    }),
    routes: contract.routes,
    testData: contract.testData,
    budget: contract.budget,
    warmup: contract.warmup,
    abort: contract.abort,
    ...(contract.evidence === null ? {} : { evidence: evidenceTrace(contract.evidence) }),
  });
}

function isLoopbackOrigin(origin: string): boolean {
  const hostname = new URL(origin).hostname;
  if (hostname === "localhost" || hostname === "[::1]") return true;
  return isIP(hostname) === 4 && hostname === "127.0.0.1";
}

export function admitCapacityContract(contract: CapacityEngagementContract): CapacityAdmission {
  const loopback = isLoopbackOrigin(contract.target.origin);
  // A database the plan collector would dial is a target too: off this machine it needs the same written approval.
  const database = contract.evidence?.plans?.database ?? null;
  const databaseLoopback = database === null || LOOPBACK_DATABASE_HOSTS.has(database.host);
  const requiresWrittenAuthorization = !loopback || !databaseLoopback || contract.target.environment === "production";
  const subject = databaseLoopback ? "production-classified or non-loopback targets require" : "a non-loopback database requires";

  if (!contract.authorization.dynamicOptIn) admissionError("dynamicOptIn must be true for capacity traffic");
  if (requiresWrittenAuthorization && !contract.authorization.connectedOptIn) {
    admissionError(`${subject} connectedOptIn=true`);
  }
  if (requiresWrittenAuthorization && contract.authorization.writtenAuthorization === null) {
    admissionError(`${subject} a writtenAuthorization reference`);
  }

  return Object.freeze({
    contract,
    trace: Object.freeze({
      origin: contract.target.origin,
      environment: contract.target.environment,
      loopback,
      dynamic: "accepted",
      connected: requiresWrittenAuthorization ? "accepted" : "local-not-required",
      writtenAuthorization: requiresWrittenAuthorization ? "recorded" : "local-not-required",
      budget: contract.budget,
      ...(database === null ? {} : { database: Object.freeze({ ...database, loopback: databaseLoopback }) }),
    }),
  });
}

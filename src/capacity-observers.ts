// M7 capacity evidence (GitLab #1150): what the target's own instrumentation reports while the load
// runs: connection-pool state, process indicators, and a per-request query trace.
//
// Each observer is optional and declared in the engagement contract. It reads JSON from a path on the
// admitted origin and contacts no other host. The shapes are Harvey's, small enough for any stack to
// emit:
//
//   pool        { "size": 10, "inUse": 3, "waiting": 0 }
//   process     { "cpuUserMicros": 1200, "cpuSystemMicros": 300, "rssBytes": 73400320 }
//               (CPU is cumulative. A CPU budget is compared with the highest rate between two
//               consecutive readings, so the contract's sampling interval is that budget's resolution.)
//   query trace { "requests": [{ "token": "<run>.<attempt>" | null, "startedAtMs": 1.5, "endedAtMs": 9.25 }],
//                 "queries":  [{ "token": "<run>.<attempt>" | null, "atMs": 4.0 }] }
//
// `token` is the value of the request header named below, which the runner sends with every load
// request when the contract approves golden paths. The trace lists every request that entered the
// application's request pipeline, on one clock fine enough to order one request's end before the
// next one's start; `null` marks a request or query that carried no token.
//
// A sample that could not be read is recorded as a failure with its time. It is never dropped and
// never read as zero: the verdict table reports a phase with an unread sample as not assessed.
import type { CapacityMethod, CapacityObserverTerms, CapacityPhase, CapacityRoute } from "./capacity-contract.js";
import { CapacityEvidenceError, inCapacityWindow, type CapacityPhaseWindow, type CapacityProcessSample } from "./capacity-metrics.js";

export const CAPACITY_REQUEST_TOKEN_HEADER = "x-harvey-capacity-request";

// A target's observer endpoint is read into memory; this bounds what one response may hold.
const OBSERVER_BODY_LIMIT_BYTES = 8 * 1024 * 1024;

function observerUrl(origin: string, path: string): string {
  const resolved = new URL(path, origin);
  if (resolved.origin !== origin) throw new CapacityEvidenceError(`observer path ${path} escaped the admitted origin`);
  return resolved.href;
}

/** What went wrong, without echoing anything the target sent. */
function failureText(error: unknown): string {
  if (!(error instanceof Error)) return "unreadable response";
  const code = (error.cause as { code?: unknown } | undefined)?.code;
  return typeof code === "string" ? `${error.message} (${code})` : error.message;
}

async function readObserverJson(url: string, timeoutMs: number, fetchImpl: typeof fetch): Promise<unknown> {
  const response = await fetchImpl(url, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(timeoutMs), headers: { accept: "application/json" } });
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error(`HTTP ${response.status}`);
  }
  const reader = response.body?.getReader();
  if (reader === undefined) throw new Error("the response had no body");

  const chunks: Uint8Array[] = [];
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > OBSERVER_BODY_LIMIT_BYTES) {
      await reader.cancel();
      throw new Error(`the response exceeded ${OBSERVER_BODY_LIMIT_BYTES} bytes`);
    }
    chunks.push(value);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new Error("the response body is not JSON");
  }
}

function readingObject(body: unknown, subject: string): Record<string, unknown> {
  if (body === null || typeof body !== "object" || Array.isArray(body)) throw new Error(`the ${subject} is not a JSON object`);
  return body as Record<string, unknown>;
}

function readingInteger(record: Record<string, unknown>, field: string, subject: string, minimum: number): number {
  const value = record[field];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) throw new Error(`${subject} field ${field} is not an integer of at least ${minimum}`);
  return value;
}

function readingNumber(record: Record<string, unknown>, field: string, subject: string): number {
  const value = record[field];
  if (typeof value !== "number" || !Number.isFinite(value)) throw new Error(`${subject} field ${field} is not a number`);
  return value;
}

export interface CapacityPoolReading {
  readonly size: number;
  readonly inUse: number;
  readonly waiting: number;
}

export function parsePoolReading(body: unknown): CapacityPoolReading {
  const record = readingObject(body, "pool reading");
  const reading = {
    size: readingInteger(record, "size", "pool reading", 1),
    inUse: readingInteger(record, "inUse", "pool reading", 0),
    waiting: readingInteger(record, "waiting", "pool reading", 0),
  };
  if (reading.inUse > reading.size) throw new Error("pool reading has more connections in use than the pool holds");
  return Object.freeze(reading);
}

export type CapacityProcessReading = Omit<CapacityProcessSample, "atOffsetMs">;

export function parseProcessReading(body: unknown): CapacityProcessReading {
  const record = readingObject(body, "process reading");
  return Object.freeze({
    cpuUserMicros: readingInteger(record, "cpuUserMicros", "process reading", 0),
    cpuSystemMicros: readingInteger(record, "cpuSystemMicros", "process reading", 0),
    rssBytes: readingInteger(record, "rssBytes", "process reading", 1),
  });
}

export interface CapacityObserverSeries<T> {
  readonly adapter: CapacityObserverTerms["adapter"];
  readonly url: string;
  readonly sampleIntervalMs: number;
  readonly maxSamples: number;
  /** Requests this observer sent to the target. They are observation, counted here and not in the load. */
  readonly requests: number;
  /** `sample-cap`: the contract's `maxSamples` was spent before the run ended, so its tail was not sampled. */
  readonly stoppedBy: "run-end" | "sample-cap";
  readonly readings: readonly { readonly atOffsetMs: number; readonly value: T }[];
  readonly failures: readonly { readonly atOffsetMs: number; readonly error: string }[];
}

export interface CapacityObserver<T> {
  stop(): Promise<CapacityObserverSeries<T>>;
}

interface ObserverOptions<T> {
  readonly origin: string;
  readonly terms: CapacityObserverTerms;
  readonly timeoutMs: number;
  readonly clock: () => number;
  readonly parse: (body: unknown) => T;
  readonly fetchImpl: typeof fetch;
}

/**
 * Samples one observer endpoint: once at the start, then every `sampleIntervalMs` until `stop()`, then
 * once more, never more than `maxSamples` times and never two requests at once.
 */
export function startCapacityObserver<T>(options: ObserverOptions<T>): CapacityObserver<T> {
  const { terms, clock } = options;
  const url = observerUrl(options.origin, terms.path);
  const readings: { atOffsetMs: number; value: T }[] = [];
  const failures: { atOffsetMs: number; error: string }[] = [];
  let requests = 0;
  let stopped = false;
  let wake: (() => void) | null = null;

  const sample = async (): Promise<void> => {
    requests += 1;
    const atOffsetMs = clock();
    try {
      readings.push(Object.freeze({ atOffsetMs, value: options.parse(await readObserverJson(url, options.timeoutMs, options.fetchImpl)) }));
    } catch (error) {
      failures.push(Object.freeze({ atOffsetMs, error: failureText(error) }));
    }
  };

  const loop = (async (): Promise<void> => {
    while (!stopped && requests < terms.maxSamples) {
      await sample();
      if (stopped || requests >= terms.maxSamples) return;
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, terms.sampleIntervalMs);
        wake = () => {
          clearTimeout(timer);
          resolve();
        };
      });
      wake = null;
    }
  })();

  return {
    stop: async () => {
      stopped = true;
      wake?.();
      await loop;
      const capped = requests >= terms.maxSamples;
      if (!capped) await sample();
      return Object.freeze({
        adapter: terms.adapter,
        url,
        sampleIntervalMs: terms.sampleIntervalMs,
        maxSamples: terms.maxSamples,
        requests,
        stoppedBy: capped ? "sample-cap" : "run-end",
        readings: Object.freeze([...readings]),
        failures: Object.freeze([...failures]),
      });
    },
  };
}

interface CapacitySeriesInWindow<T> {
  readonly readings: CapacityObserverSeries<T>["readings"];
  /** Why the readings do not cover the whole window, or `null` when they do. A window with a gap is never called within budget. */
  readonly gap: string | null;
}

export function observerSeriesInWindow<T>(series: CapacityObserverSeries<T>, window: CapacityPhaseWindow): CapacitySeriesInWindow<T> {
  const readings = series.readings.filter((reading) => inCapacityWindow(reading.atOffsetMs, window));
  const unread = series.failures.filter((failure) => inCapacityWindow(failure.atOffsetMs, window)).length;
  const lastSampleAt = [...series.readings, ...series.failures].reduce((latest, sample) => Math.max(latest, sample.atOffsetMs), -Infinity);

  let gap: string | null = null;
  if (unread > 0) gap = `${unread} of ${readings.length + unread} sample(s) in this phase could not be read.`;
  else if (series.stoppedBy === "sample-cap" && lastSampleAt < window.endOffsetMs) gap = `Sampling stopped at the contract's cap of ${series.maxSamples} sample(s) before this phase ended.`;
  return Object.freeze({ readings: Object.freeze(readings), gap });
}

export interface CapacityQueryTrace {
  readonly requests: readonly { readonly token: string | null; readonly startedAtMs: number; readonly endedAtMs: number }[];
  readonly queries: readonly { readonly token: string | null; readonly atMs: number }[];
}

function traceToken(record: Record<string, unknown>, subject: string): string | null {
  if (record.token !== null && typeof record.token !== "string") throw new Error(`${subject} field token is not a string or null`);
  return record.token;
}

/** Keeps only the fields the trace protocol names: anything else the target sent (statement text, for one) is not retained. */
export function parseQueryTrace(body: unknown): CapacityQueryTrace {
  const record = readingObject(body, "query trace");
  if (!Array.isArray(record.requests) || !Array.isArray(record.queries)) throw new Error("the query trace needs a requests array and a queries array");

  const requests = record.requests.map((entry: unknown) => {
    const request = readingObject(entry, "query trace request");
    const span = { token: traceToken(request, "query trace request"), startedAtMs: readingNumber(request, "startedAtMs", "query trace request"), endedAtMs: readingNumber(request, "endedAtMs", "query trace request") };
    if (span.endedAtMs < span.startedAtMs) throw new Error("a query trace request ends before it starts");
    return Object.freeze(span);
  });
  const queries = record.queries.map((entry: unknown) => {
    const query = readingObject(entry, "query trace query");
    return Object.freeze({ token: traceToken(query, "query trace query"), atMs: readingNumber(query, "atMs", "query trace query") });
  });
  return Object.freeze({ requests: Object.freeze(requests), queries: Object.freeze(queries) });
}

export async function readQueryTrace(origin: string, path: string, timeoutMs: number, fetchImpl: typeof fetch): Promise<CapacityQueryTrace> {
  try {
    return parseQueryTrace(await readObserverJson(observerUrl(origin, path), timeoutMs, fetchImpl));
  } catch (error) {
    throw new Error(failureText(error));
  }
}

/**
 * One load request as the runner sent it. `completed`: the target answered, so the request ran to its
 * end there. The two times are the scheduler's, in whole milliseconds from the start of the run.
 */
export interface CapacityIssuedRequest extends CapacityRoute {
  readonly attempt: number;
  readonly token: string;
  readonly phase: CapacityPhase;
  readonly completed: boolean;
  readonly dispatchedAtMs: number;
  readonly settledAtMs: number;
}

// The scheduler rounds a dispatch time and a duration to whole milliseconds, so two instants it
// reports can be out of order by up to this much.
const SCHEDULER_CLOCK_SLACK_MS = 2;

export type CapacityUnattributedReason =
  | "incomplete-trace"
  | "unresolved-request"
  | "no-request-span"
  | "duplicate-request-span"
  | "overlapping-request"
  | "query-outside-request"
  | "foreign-query-in-request";

export interface CapacityGoldenPathAttribution {
  readonly method: CapacityMethod;
  readonly path: string;
  readonly phase: CapacityPhase;
  /** Golden-path requests the target answered. Each is in exactly one of the two lists below. */
  readonly completedRequests: number;
  readonly attributed: readonly { readonly attempt: number; readonly queries: number }[];
  readonly unattributed: readonly { readonly attempt: number; readonly reason: CapacityUnattributedReason }[];
}

type TraceSpan = CapacityQueryTrace["requests"][number];

/**
 * Counts a golden-path request's queries only where the trace PROVES they are that request's own.
 *
 * A token on a query is the instrumentation's claim. Instrumentation that keeps "the current request"
 * in one shared slot hands a query to whichever request started last, and its trace still carries a
 * valid token on every query. So a token alone is not accepted. A request is attributed only when:
 *   - the trace holds a span for every request the target answered (else no overlap can be ruled out);
 *   - no request the target did not answer is left without a span from before this one settled. Such
 *     a request (timed out, aborted) may still be running in the target when the trace is read, with
 *     no span to overlap anything, and under shared-slot instrumentation its queries carry the token
 *     of whichever request started after it (288-R1-2);
 *   - exactly one span carries its token;
 *   - no other request's span overlaps it, so no other request could have issued a query meanwhile;
 *   - every query carrying its token falls inside that span, and every query inside it carries its token.
 * Anything else is unattributed with the reason, and counts toward no budget verdict. In practice a
 * golden path is measured under a contract with `budget.concurrency` 1, where requests never overlap.
 */
export function attributeGoldenPathQueries(
  trace: CapacityQueryTrace,
  issued: readonly CapacityIssuedRequest[],
  goldenPaths: readonly CapacityRoute[],
  phases: readonly CapacityPhase[],
): readonly CapacityGoldenPathAttribution[] {
  const spansByToken = new Map<string, TraceSpan[]>();
  for (const span of trace.requests) {
    if (span.token === null) continue;
    const spans = spansByToken.get(span.token);
    if (spans === undefined) spansByToken.set(span.token, [span]);
    else spans.push(span);
  }
  const incompleteTrace = issued.some((request) => request.completed && !spansByToken.has(request.token));
  // The earliest dispatch among requests that were not answered and have no span: from then on, an
  // unseen request may be issuing queries.
  const unresolved = issued.filter((request) => !request.completed && !spansByToken.has(request.token));
  const earliestUnresolvedDispatchMs = unresolved.reduce((earliest, request) => Math.min(earliest, request.dispatchedAtMs), Infinity);

  // The trace is sorted once, so a request costs a lookup and not a pass over every span and query:
  // a contract may admit a million requests, and this runs after the load, with its evidence unwritten.
  //
  // Overlap, in start order: a span overlaps an earlier one when the latest end seen so far is past its
  // start, and then it overlaps the span holding that end. Marking those two is enough: any other
  // earlier span still open at that instant overlaps the holder too, and was marked with it. (A
  // zero-length span that starts exactly where another starts is counted as overlapping it.)
  const overlapping = new Set<TraceSpan>();
  let latest: TraceSpan | null = null;
  for (const span of [...trace.requests].sort((left, right) => left.startedAtMs - right.startedAtMs)) {
    if (latest !== null && latest.endedAtMs > span.startedAtMs) overlapping.add(span).add(latest);
    if (latest === null || span.endedAtMs > latest.endedAtMs) latest = span;
  }

  const queries = [...trace.queries].sort((left, right) => left.atMs - right.atMs);
  const firstQueryAtOrAfter = (atMs: number): number => {
    let low = 0;
    let high = queries.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (queries[middle]!.atMs < atMs) low = middle + 1;
      else high = middle;
    }
    return low;
  };
  const queryTimesByToken = new Map<string, number[]>();
  for (const query of queries) {
    if (query.token === null) continue;
    const times = queryTimesByToken.get(query.token);
    if (times === undefined) queryTimesByToken.set(query.token, [query.atMs]);
    else times.push(query.atMs);
  }

  const attribute = (request: CapacityIssuedRequest): { reason: CapacityUnattributedReason } | { queries: number } => {
    if (incompleteTrace) return { reason: "incomplete-trace" };
    // Attributed only if it is shown to have settled before the first unresolved request was sent. A
    // time that is missing or not a number compares false here, which leaves the request unresolved.
    if (unresolved.length > 0 && !(request.settledAtMs + SCHEDULER_CLOCK_SLACK_MS < earliestUnresolvedDispatchMs)) return { reason: "unresolved-request" };
    const spans = spansByToken.get(request.token) ?? [];
    const span = spans[0];
    if (span === undefined) return { reason: "no-request-span" };
    if (spans.length > 1) return { reason: "duplicate-request-span" };
    if (overlapping.has(span)) return { reason: "overlapping-request" };

    const own = queryTimesByToken.get(request.token) ?? [];
    if (own.some((atMs) => atMs < span.startedAtMs || atMs > span.endedAtMs)) return { reason: "query-outside-request" };
    for (let index = firstQueryAtOrAfter(span.startedAtMs); index < queries.length && queries[index]!.atMs <= span.endedAtMs; index += 1) {
      if (queries[index]!.token !== request.token) return { reason: "foreign-query-in-request" };
    }
    return { queries: own.length };
  };

  return Object.freeze(goldenPaths.flatMap((golden) => phases.map((phase): CapacityGoldenPathAttribution => {
    const requests = issued.filter((request) => request.completed && request.method === golden.method && request.path === golden.path && request.phase === phase);
    const attributed: { attempt: number; queries: number }[] = [];
    const unattributed: { attempt: number; reason: CapacityUnattributedReason }[] = [];
    for (const request of requests) {
      const result = attribute(request);
      if ("reason" in result) unattributed.push(Object.freeze({ attempt: request.attempt, reason: result.reason }));
      else attributed.push(Object.freeze({ attempt: request.attempt, queries: result.queries }));
    }
    return Object.freeze({ method: golden.method, path: golden.path, phase, completedRequests: requests.length, attributed: Object.freeze(attributed), unattributed: Object.freeze(unattributed) });
  })));
}

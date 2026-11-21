import { describe, expect, it } from "vitest";
import type { CapacityObserverTerms } from "./capacity-contract.js";
import {
  attributeGoldenPathQueries,
  observerSeriesInWindow,
  parsePoolReading,
  parseProcessReading,
  parseQueryTrace,
  startCapacityObserver,
  type CapacityIssuedRequest,
  type CapacityObserverSeries,
  type CapacityPoolReading,
  type CapacityQueryTrace,
} from "./capacity-observers.js";

// GitLab #1150, criteria 2 and 3: pool evidence carries its adapter's provenance and an unreadable
// sample is recorded, never read as zero; a query count is attributed to a request only where the
// trace proves it, and queries mixed between concurrent requests are rejected.
const ORIGIN = "http://127.0.0.1:43123";
const TERMS: CapacityObserverTerms = { adapter: "http-json", path: "/__harvey/pool", sampleIntervalMs: 10, maxSamples: 3 };

/** A fetch that answers from a script, and resolves `drained` when the script is spent. */
function scripted(answers: readonly (() => Response)[]): { fetchImpl: typeof fetch; urls: string[]; drained: Promise<void> } {
  const urls: string[] = [];
  let finish: () => void = () => {};
  const drained = new Promise<void>((resolve) => { finish = resolve; });
  const fetchImpl = (async (url: string | URL | Request) => {
    const answer = answers[urls.length];
    urls.push(String(url));
    if (urls.length >= answers.length) finish();
    if (answer === undefined) throw new Error("the observer asked for more samples than the test scripted");
    return answer();
  }) as typeof fetch;
  return { fetchImpl, urls, drained };
}

const json = (body: unknown, status = 200) => (): Response => new Response(JSON.stringify(body), { status });

function counter(): () => number {
  let ticks = 0;
  return () => (ticks += 1);
}

describe("capacity observer readings", () => {
  it("accepts the documented pool and process shapes", () => {
    expect(parsePoolReading({ size: 10, inUse: 3, waiting: 0, vendorField: "ignored" })).toEqual({ size: 10, inUse: 3, waiting: 0 });
    expect(parseProcessReading({ cpuUserMicros: 12, cpuSystemMicros: 3, rssBytes: 4096 })).toEqual({ cpuUserMicros: 12, cpuSystemMicros: 3, rssBytes: 4096 });
  });

  it.each([
    ["an array", [10, 3, 0]],
    ["null", null],
    ["a missing field", { size: 10, inUse: 3 }],
    ["a count sent as text", { size: "10", inUse: 3, waiting: 0 }],
    ["a negative count", { size: 10, inUse: -1, waiting: 0 }],
    ["an empty pool", { size: 0, inUse: 0, waiting: 0 }],
    ["more connections in use than the pool holds", { size: 2, inUse: 3, waiting: 0 }],
    ["a fractional count", { size: 10, inUse: 2.5, waiting: 0 }],
  ])("refuses a pool reading that is %s", (_label, body) => {
    expect(() => parsePoolReading(body)).toThrow(/pool reading/);
  });

  it("refuses a process reading without its counters", () => {
    expect(() => parseProcessReading({ cpuUserMicros: 12, rssBytes: 4096 })).toThrow(/cpuSystemMicros/);
    expect(() => parseProcessReading({ cpuUserMicros: 12, cpuSystemMicros: 3, rssBytes: 0 })).toThrow(/rssBytes/);
  });
});

describe("capacity observer sampling", () => {
  it("samples at the start and at stop, and records the adapter, URL and request count as provenance", async () => {
    const { fetchImpl, urls } = scripted([json({ size: 10, inUse: 1, waiting: 0 }), json({ size: 10, inUse: 4, waiting: 2 })]);
    const observer = startCapacityObserver({ origin: ORIGIN, terms: { ...TERMS, sampleIntervalMs: 60_000 }, timeoutMs: 1_000, clock: counter(), parse: parsePoolReading, fetchImpl });

    expect(await observer.stop()).toEqual({
      adapter: "http-json",
      url: `${ORIGIN}/__harvey/pool`,
      sampleIntervalMs: 60_000,
      maxSamples: 3,
      requests: 2,
      stoppedBy: "run-end",
      readings: [{ atOffsetMs: 1, value: { size: 10, inUse: 1, waiting: 0 } }, { atOffsetMs: 2, value: { size: 10, inUse: 4, waiting: 2 } }],
      failures: [],
    });
    expect(urls).toEqual([`${ORIGIN}/__harvey/pool`, `${ORIGIN}/__harvey/pool`]);
  });

  it("never sends more than the contract's maxSamples, and says the cap ended sampling", async () => {
    const script = scripted([json({ size: 10, inUse: 1, waiting: 0 }), json({ size: 10, inUse: 2, waiting: 0 }), json({ size: 10, inUse: 3, waiting: 0 })]);
    const observer = startCapacityObserver({ origin: ORIGIN, terms: TERMS, timeoutMs: 1_000, clock: counter(), parse: parsePoolReading, fetchImpl: script.fetchImpl });
    await script.drained;
    // Several sampling intervals: an observer that ignored the cap would have asked a fourth time by now.
    await new Promise((resolve) => setTimeout(resolve, 40));
    const series = await observer.stop();

    expect(series).toMatchObject({ requests: 3, stoppedBy: "sample-cap", failures: [] });
    expect(script.urls).toHaveLength(3);
  });

  it("records each unreadable sample as a failure with its time, and echoes nothing the target sent", async () => {
    const script = scripted([
      () => new Response("made-up-secret-from-the-target-4471", { status: 500 }),
      () => new Response("<html>made-up-secret-from-the-target-4471</html>", { status: 200 }),
      json({ size: "made-up-secret-from-the-target-4471", inUse: 0, waiting: 0 }),
      () => { throw new TypeError("fetch failed", { cause: Object.assign(new Error("connect refused"), { code: "ECONNREFUSED" }) }); },
      json({ size: 10, inUse: 9, waiting: 0 }),
    ]);
    const observer = startCapacityObserver({ origin: ORIGIN, terms: { ...TERMS, maxSamples: 5 }, timeoutMs: 1_000, clock: counter(), parse: parsePoolReading, fetchImpl: script.fetchImpl });
    await script.drained;
    const series = await observer.stop();

    expect(series.failures).toEqual([
      { atOffsetMs: 1, error: "HTTP 500" },
      { atOffsetMs: 2, error: "the response body is not JSON" },
      { atOffsetMs: 3, error: "pool reading field size is not an integer of at least 1" },
      { atOffsetMs: 4, error: "fetch failed (ECONNREFUSED)" },
    ]);
    expect(series.readings).toEqual([{ atOffsetMs: 5, value: { size: 10, inUse: 9, waiting: 0 } }]);
    expect(JSON.stringify(series)).not.toContain("made-up-secret-from-the-target-4471");
  });
});

describe("capacity observer coverage of a phase", () => {
  const series = (overrides: Partial<CapacityObserverSeries<CapacityPoolReading>>): CapacityObserverSeries<CapacityPoolReading> => ({
    adapter: "http-json",
    url: `${ORIGIN}/__harvey/pool`,
    sampleIntervalMs: 10,
    maxSamples: 3,
    requests: 3,
    stoppedBy: "run-end",
    readings: [10, 20, 30].map((atOffsetMs) => ({ atOffsetMs, value: { size: 10, inUse: 1, waiting: 0 } })),
    failures: [],
    ...overrides,
  });
  const window = { phase: "measure" as const, startOffsetMs: 15, endOffsetMs: 40 };

  it("returns the readings inside the window, with no gap when sampling ran through it", () => {
    const covered = observerSeriesInWindow(series({}), window);
    expect(covered.readings.map((reading) => reading.atOffsetMs)).toEqual([20, 30]);
    expect(covered.gap).toBeNull();
  });

  it("names the gap when a sample inside the window could not be read", () => {
    const covered = observerSeriesInWindow(series({ readings: [{ atOffsetMs: 20, value: { size: 10, inUse: 1, waiting: 0 } }], failures: [{ atOffsetMs: 30, error: "HTTP 500" }] }), window);
    expect(covered.gap).toBe("1 of 2 sample(s) in this phase could not be read.");
  });

  it("names the gap when the sample cap ended sampling before the window did, and not when the cap fell after it", () => {
    expect(observerSeriesInWindow(series({ stoppedBy: "sample-cap" }), window).gap).toBe("Sampling stopped at the contract's cap of 3 sample(s) before this phase ended.");
    expect(observerSeriesInWindow(series({ stoppedBy: "sample-cap" }), { ...window, endOffsetMs: 25 }).gap).toBeNull();
  });
});

describe("capacity query trace", () => {
  it("keeps the documented fields only", () => {
    const trace = parseQueryTrace({
      requests: [{ token: "run.1", startedAtMs: 1, endedAtMs: 9, route: "/orders" }],
      queries: [{ token: "run.1", atMs: 4, statement: "select * from orders where customer = 'made-up-customer-7'" }, { token: null, atMs: 12 }],
    });
    expect(trace).toEqual({ requests: [{ token: "run.1", startedAtMs: 1, endedAtMs: 9 }], queries: [{ token: "run.1", atMs: 4 }, { token: null, atMs: 12 }] });
  });

  it.each([
    ["no queries array", { requests: [] }],
    ["a request with no end", { requests: [{ token: "run.1", startedAtMs: 1 }], queries: [] }],
    ["a request that ends before it starts", { requests: [{ token: "run.1", startedAtMs: 9, endedAtMs: 1 }], queries: [] }],
    ["a query with a numeric token", { requests: [], queries: [{ token: 7, atMs: 1 }] }],
    ["a query with no time", { requests: [], queries: [{ token: "run.1" }] }],
  ])("refuses a trace with %s", (_label, body) => {
    expect(() => parseQueryTrace(body)).toThrow(/query trace/);
  });
});

describe("request-to-query attribution", () => {
  const GOLDEN = [{ method: "GET" as const, path: "/orders" }];
  // The runner's own times: attempt n is sent at n x 100 ms and settles 50 ms later, so requests are serial.
  const issued = (attempt: number, overrides: Partial<CapacityIssuedRequest> = {}): CapacityIssuedRequest =>
    ({ attempt, token: `run.${attempt}`, method: "GET", path: "/orders", phase: "measure", completed: true, dispatchedAtMs: attempt * 100, settledAtMs: attempt * 100 + 50, ...overrides });
  const span = (attempt: number, startedAtMs: number, endedAtMs: number) => ({ token: `run.${attempt}`, startedAtMs, endedAtMs });
  const query = (attempt: number | null, atMs: number) => ({ token: attempt === null ? null : `run.${attempt}`, atMs });
  const attribute = (trace: CapacityQueryTrace, requests: readonly CapacityIssuedRequest[]) => attributeGoldenPathQueries(trace, requests, GOLDEN, ["measure"])[0]!;

  it("attributes the queries of requests the trace shows ran alone", () => {
    const result = attribute(
      { requests: [span(1, 0, 10), span(2, 10, 20)], queries: [query(1, 2), query(1, 5), query(2, 12), query(2, 14), query(2, 16)] },
      [issued(1), issued(2)],
    );
    expect(result).toEqual({ method: "GET", path: "/orders", phase: "measure", completedRequests: 2, attributed: [{ attempt: 1, queries: 2 }, { attempt: 2, queries: 3 }], unattributed: [] });
  });

  it("rejects queries mixed between concurrent requests, even though every query carries a valid token", () => {
    // Two overlapping requests that each issued two queries; shared-slot instrumentation credited all four to the later one.
    const result = attribute({ requests: [span(1, 0, 10), span(2, 3, 13)], queries: [query(2, 4), query(2, 6), query(2, 8), query(2, 11)] }, [issued(1), issued(2)]);
    expect(result.attributed).toEqual([]);
    expect(result.unattributed).toEqual([{ attempt: 1, reason: "overlapping-request" }, { attempt: 2, reason: "overlapping-request" }]);
  });

  it("finds every overlap in a trace that is nested and out of order, and still attributes the request that ran alone", () => {
    // 1 spans 0-10 and contains 2 (2-3) and 3 (5-6), which do not touch each other; 4 runs alone afterwards.
    const result = attribute(
      { requests: [span(4, 20, 30), span(3, 5, 6), span(1, 0, 10), span(2, 2, 3)], queries: [query(4, 25), query(1, 1), query(4, 21)] },
      [issued(1), issued(2), issued(3), issued(4)],
    );
    expect(result.unattributed).toEqual([1, 2, 3].map((attempt) => ({ attempt, reason: "overlapping-request" })));
    expect(result.attributed).toEqual([{ attempt: 4, queries: 2 }]);
  });

  it("rejects a request that overlapped traffic the runner did not send", () => {
    const result = attribute({ requests: [span(1, 0, 10), { token: null, startedAtMs: 5, endedAtMs: 6 }], queries: [query(1, 2)] }, [issued(1)]);
    expect(result.unattributed).toEqual([{ attempt: 1, reason: "overlapping-request" }]);
  });

  it.each([
    ["another request's query inside its window", { requests: [span(1, 0, 10), span(2, 20, 30)], queries: [query(1, 2), query(2, 5), query(2, 25)] }, "foreign-query-in-request"],
    ["an untokened query inside its window", { requests: [span(1, 0, 10), span(2, 20, 30)], queries: [query(1, 2), query(null, 5)] }, "foreign-query-in-request"],
    ["one of its own queries outside its window", { requests: [span(1, 0, 10), span(2, 20, 30)], queries: [query(1, 2), query(1, 15)] }, "query-outside-request"],
    ["two spans carrying its token", { requests: [span(1, 0, 10), span(1, 40, 50), span(2, 20, 30)], queries: [query(1, 2)] }, "duplicate-request-span"],
  ])("rejects a request with %s", (_label, trace, reason) => {
    expect(attribute(trace, [issued(1), issued(2)]).unattributed).toContainEqual({ attempt: 1, reason });
  });

  it("rejects every request when the trace is missing one the target answered: an unseen request may have overlapped any other", () => {
    const result = attribute({ requests: [span(1, 0, 10)], queries: [query(1, 2)] }, [issued(1), issued(2, { path: "/fast" })]);
    expect(result.unattributed).toEqual([{ attempt: 1, reason: "incomplete-trace" }]);
    expect(result.attributed).toEqual([]);
  });

  // 288-R1-2. Attempt 1 timed out at the client and is still running in the target when the trace is
  // read, so it has no span and nothing overlaps. Shared-slot instrumentation credits its late queries
  // to attempt 2, inside attempt 2's span: without this rule that reads as four proven queries.
  it("leaves a request unattributed while an earlier request that was not answered has no span", () => {
    const result = attribute(
      { requests: [span(2, 1_000, 1_100)], queries: [query(2, 1_010), query(2, 1_030), query(2, 1_050), query(2, 1_070)] },
      [issued(1, { completed: false }), issued(2)],
    );
    expect(result.attributed).toEqual([]);
    expect(result.unattributed).toEqual([{ attempt: 2, reason: "unresolved-request" }]);
  });

  it("leaves a request unattributed when it was still in flight as the unanswered one was sent", () => {
    // Attempt 1 settles at 150 ms; the unanswered attempt 2 was sent at 149 ms, while it was running.
    const result = attribute({ requests: [span(1, 0, 10)], queries: [query(1, 2)] }, [issued(1), issued(2, { completed: false, dispatchedAtMs: 149 })]);
    expect(result.unattributed).toEqual([{ attempt: 1, reason: "unresolved-request" }]);
  });

  it("still attributes a request that settled before the unanswered one was sent, and any request once the unanswered one has a span", () => {
    // Attempt 1 settled at 150 ms and the unanswered attempt 2 went out at 200 ms: attempt 1 ran alone. Attempt 3 did not.
    const before = attribute({ requests: [span(1, 0, 10), span(3, 40, 50)], queries: [query(1, 2), query(3, 45)] }, [issued(1), issued(2, { completed: false }), issued(3)]);
    expect(before).toMatchObject({ attributed: [{ attempt: 1, queries: 1 }], unattributed: [{ attempt: 3, reason: "unresolved-request" }] });

    // The same run once attempt 2 has finished in the target: it has a span, and the ordinary overlap rule decides.
    const finished = attribute({ requests: [span(1, 0, 10), span(2, 20, 30), span(3, 40, 50)], queries: [query(1, 2), query(3, 45)] }, [issued(1), issued(2, { completed: false }), issued(3)]);
    expect(finished).toMatchObject({ attributed: [{ attempt: 1, queries: 1 }, { attempt: 3, queries: 1 }], unattributed: [] });
  });

  it("treats a request whose settle time is not a number as unresolved, when an unanswered request has no span", () => {
    const result = attribute({ requests: [span(1, 0, 10)], queries: [query(1, 2)] }, [issued(1, { settledAtMs: Number.NaN }), issued(2, { completed: false })]);
    expect(result.unattributed).toEqual([{ attempt: 1, reason: "unresolved-request" }]);
  });

  it("counts only requests the target answered, per golden path and phase", () => {
    // Attempt 3 was not answered and has no span, and it was sent after attempts 1 and 2 had settled.
    const requests = [issued(1, { phase: "warmup" }), issued(2), issued(3, { completed: false }), issued(4, { path: "/fast" })];
    const trace = { requests: [span(1, 0, 10), span(2, 10, 20), span(4, 30, 40)], queries: [query(1, 1), query(2, 11)] };
    const [warmup, measure] = attributeGoldenPathQueries(trace, requests, GOLDEN, ["warmup", "measure"]);

    expect(warmup).toMatchObject({ phase: "warmup", completedRequests: 1, attributed: [{ attempt: 1, queries: 1 }] });
    expect(measure).toMatchObject({ phase: "measure", completedRequests: 1, attributed: [{ attempt: 2, queries: 1 }] });
  });
});

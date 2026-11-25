// GitLab #1989 — the one way a connected-tier probe reads an HTTP response. A target (or anything
// answering at its REST or auth URL) controls both how long it takes to answer and how much it sends;
// a bare `await res.text()` let it hang the scan or grow Harvey's memory without bound, and neither
// was ever disclosed because the scan never finished. Every read here has a deadline that covers the
// whole exchange (headers and body) and a byte cap, and hitting either throws a ProbeLimitError whose
// message names which limit was hit, for the caller to turn into its disclosure row.

export interface ProbeLimits {
  /** Deadline for the whole exchange, headers and body, in milliseconds. */
  timeoutMs: number;
  /** Most body bytes read before the read is abandoned. */
  maxBytes: number;
}

// A probe answers a few kilobytes; the Management API's catalog queries can be larger.
export const PROBE_LIMITS: ProbeLimits = { timeoutMs: 15_000, maxBytes: 1024 * 1024 };
export const MANAGEMENT_API_LIMITS: ProbeLimits = { timeoutMs: 60_000, maxBytes: 64 * 1024 * 1024 };

export class ProbeLimitError extends Error {
  constructor(readonly limit: "deadline" | "size cap", message: string) {
    super(message);
    this.name = "ProbeLimitError";
  }
}

interface BoundedResponse {
  ok: boolean;
  status: number;
  statusText: string;
  contentType: string | null;
  text: string;
}

const describeDeadline = (ms: number) => `the ${ms / 1000} s deadline passed before the response was complete`;
const describeCap = (bytes: number) => `the response body went past the ${bytes}-byte size cap`;

// The one capped body read, shared by the connected-tier probes above and the M2 live client
// (GitLab #2190): a body that grows past `maxBytes` throws what `capError` builds and abandons the
// read, which cancels the stream and so closes the connection. `race` lets a caller bound every await
// by its own deadline when an injected fetch ignores the abort signal.
export async function readCappedText(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  capError: () => Error,
  race: <T>(work: Promise<T>) => Promise<T> = (work) => work,
): Promise<string> {
  const reader = body?.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (reader) {
    try {
      for (;;) {
        const { done, value } = await race(reader.read());
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) throw capError();
        chunks.push(value);
      }
    } finally {
      reader.cancel().catch(() => undefined);
    }
  }
  // TextDecoder drops a leading BOM as res.text() does; Buffer.toString keeps it, and JSON.parse then refuses it.
  return new TextDecoder().decode(Buffer.concat(chunks));
}

export async function boundedFetch(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit = {},
  limits: ProbeLimits = PROBE_LIMITS,
): Promise<BoundedResponse> {
  const signal = AbortSignal.timeout(limits.timeoutMs);
  const deadline = new ProbeLimitError("deadline", describeDeadline(limits.timeoutMs));
  // An injected fetch may ignore the signal, so every await is also raced against it.
  const aborted = new Promise<never>((_, reject) => {
    if (signal.aborted) reject(deadline);
    signal.addEventListener("abort", () => reject(deadline), { once: true });
  });
  aborted.catch(() => undefined);
  const withinDeadline = <T>(work: Promise<T>): Promise<T> => Promise.race([work, aborted]);

  try {
    const res = await withinDeadline(fetchImpl(url, { ...init, signal }));
    const text = await readCappedText(res.body, limits.maxBytes, () => new ProbeLimitError("size cap", describeCap(limits.maxBytes)), withinDeadline);
    return {
      ok: res.ok,
      status: res.status,
      statusText: res.statusText,
      contentType: res.headers.get("content-type"),
      text,
    };
  } catch (e) {
    if (e instanceof ProbeLimitError) throw e;
    // fetch itself rejects with the signal's TimeoutError when its own stream is cut at the deadline.
    if (signal.aborted) throw deadline;
    throw e;
  }
}

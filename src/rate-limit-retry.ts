// Shared back-off for the tools that read GitLab (GitLab #2004, #2249, and the acceptance gate, #3441), and for the
// gate's GitHub reads (GitLab #3884, src/acceptance-github-pr.ts).
// GitLab's free plan allows 100 requests per minute per user (MEASURED 2026-11-20: `Ratelimit-Name:
// burst_traffic_per_user_free_plan`, `Ratelimit-Limit: 100`), so a long read meets HTTP 429 unless it
// waits. Four attempts in a row ended at issue 1830, 1856, 1706 and 1814 on 2026-11-20. The waits (1, 2, 4 ... 64 s) add up to more than one window. When the limit does not clear,
// the helper throws an error that names what was not fetched, so a caller that prints nothing on
// failure never prints a partial figure as if it were complete.

//
// This module is also the one place Harvey reads its own GitLab tracker through `glab api` (GitLab #3507);
// src/gitlab-read-sites.test.ts finds a read elsewhere. MEASURED 2026-12-24 with glab 1.122.0 against a local
// stand-in: `glab api` ends on the first 429, prints the response headers (Retry-After among them) only with
// `--include`, and sends a second request (`POST /api/v4/usage_data/track_event`) unless GLAB_SEND_TELEMETRY is false.
import { execFileSync } from "node:child_process";

/** The waits of one read's retries: the back-off for HTTP 429, a transient 502, 503 or 504 (GitLab #3658) and a transport failure (GitLab #3725). */
export const RATE_LIMIT_WAITS_SECONDS: readonly number[] = [1, 2, 4, 8, 16, 32, 64];
/** A Retry-After beyond this is not waited for: the run fails loudly instead of sitting for minutes. */
export const MAX_RETRY_AFTER_SECONDS = 120;

/** Whether a failure's text reports HTTP 429, in either of glab's forms: `HTTP 429` and `(HTTP 429)`. */
export const isRateLimited = (failure: unknown): boolean => /HTTP 429/.test(String(failure));

/**
 * The status of GitLab's answer when a retry may pass it (GitLab #3658): 502, 503 or 504, else undefined. It reads the
 * last `HTTP <status>` on a `glab:` line, glab's `glab: <message> (HTTP <status>)` or `glab: HTTP <status>`, so a 4xx
 * whose message quotes a 5xx is not retried, and a 4xx is never retried.
 */
export const transientStatus = (failure: unknown): string | undefined => {
  const status = /glab: [^\n]*HTTP (\d{3})\)?\s*$/m.exec(String(failure))?.[1];
  return status === "502" || status === "503" || status === "504" ? status : undefined;
};

/** A read that got no answer and may get one next time. A refused connection, a DNS failure and a TLS failure are not here. */
type TransportFailure = "connection reset" | "connection closed" | "timeout";

/**
 * glab's error box for a request that got no answer, decided by the fault in either of the two wordings glab has for it:
 * `Get "<url>": <fault>` while there are no response headers, and the fault alone with a capital once there are. Each
 * pattern starts at the box's `ERROR ` header and is applied only where that header opens the stderr (white space
 * collapsed: glab wraps the box). A text that was not measured is not retried.
 *
 * MEASURED 2026-12-28 with glab 1.122.0 on macOS only (no Linux glab was run), against local stand-ins:
 * - TCP reset, HTTP/1.1 and HTTP/2: `Get "<url>": read tcp <a>-><b>: read: connection reset by peer.` before the
 *   headers; `Read tcp <a>-><b>: read: connection reset by peer.` after them, with or without part of the body.
 * - Close (TLS or FIN): `Get "<url>": EOF.` (HTTP/1.1) or `Get "<url>": unexpected EOF.` (HTTP/2) before the headers;
 *   `Unexpected EOF.` after them, on both.
 * - HTTP/2 stream reset: `Get "<url>": stream error: stream ID 1; <code>; received from peer.` before the headers,
 *   `Stream error: ...` after them. One that follows the end of a short body reads `Unexpected EOF.`, whatever its code.
 * - HTTP/2 GOAWAY and close: `Get "<url>": http2: server sent GOAWAY and closed the connection; LastStreamID=1,
 *   ErrCode=<code>, debug="<text>".` before the headers, `Http2: server sent ...` after them.
 * - Before the headers only: `dial tcp <a>: i/o timeout.`, `net/http: TLS handshake timeout.` (both retried),
 *   `dial tcp <a>: connect: connection refused.` and `dial tcp: lookup <host>: no such host.` (both not).
 * - A server that accepts and then says nothing, in any of the three phases: glab does not end; see GLAB_NO_ANSWER.
 * MEASURED 2026-12-29, same glab and host: when the quoted URL is exactly 116, 232, 348 or 464 characters the colon
 * after it wraps to the next line (every length from 70 to 480 was tried over HTTP/1.1, with a close and a reset).
 * Deliberately left out (GitLab #3904), so they fail at once: a close inside the status line or a header line over
 * HTTP/1.1, `Get "<url>": net/http: HTTP/1.x transport connection broken: ` then `malformed HTTP status code "2".`,
 * `malformed MIME header: missing colon: "Content-Ty".` or `unexpected EOF.` (after a whole status line without its
 * line end). The first two quote the server's bytes.
 * Retried stream and GOAWAY codes, in every phase: INTERNAL_ERROR, and for GOAWAY NO_ERROR. Every other code fails at
 * once: ENHANCE_YOUR_CALM asks us not to come back, CANCEL and PROTOCOL_ERROR are not a passing fault. glab retries
 * REFUSED_STREAM itself and never prints it; the answer timeout below ends that.
 */
const GLAB_TRANSPORT: readonly (readonly [RegExp, TransportFailure])[] = [
  [/^ERROR (?:Get "[^"]*" ?: r|R)ead tcp .*?: read: connection reset by peer\./, "connection reset"],
  [/^ERROR (?:Get "[^"]*" ?: s|S)tream error: stream ID \d+; INTERNAL_ERROR; received from peer\./, "connection reset"],
  [/^ERROR (?:Get "[^"]*" ?: (?:unexpected )?EOF|Unexpected EOF)\./, "connection closed"],
  [/^ERROR (?:Get "[^"]*" ?: h|H)ttp2: server sent GOAWAY and closed the connection; LastStreamID=\d+, ErrCode=(?:NO_ERROR|INTERNAL_ERROR),/, "connection closed"],
  [/^ERROR Get "[^"]*" ?: (?:dial tcp .*?: i\/o timeout|net\/http: TLS handshake timeout)\./, "timeout"],
];
/** What glabReader writes, as its whole stderr, when it ends a glab that gave no answer. */
const GLAB_NO_ANSWER = "no answer from glab within";
const GLAB_NO_ANSWER_STDERR = new RegExp(`^${GLAB_NO_ANSWER} (\\d+) s$`);
/** What this module and src/acceptance-gitlab.ts put before glab's stderr in the errors they throw. */
const THROWN_BEFORE_STDERR = /^(?:Error: )?(?:Command failed: glab api [^\n]*\n|.glab api [^`]*. failed \(exit \d+\): )?/;

/** The fetch error names and cause codes of the HTTP reader, MEASURED 2026-12-28 on Node 24.19.0. */
const FETCH_TRANSPORT: Readonly<Record<string, TransportFailure>> = {
  ECONNRESET: "connection reset",
  UND_ERR_SOCKET: "connection closed",
  UND_ERR_CONNECT_TIMEOUT: "timeout",
  ETIMEDOUT: "timeout",
  TimeoutError: "timeout",
};

/** The transport failure a thrown `fetch` error reports, or undefined for one a retry would not pass. */
export function fetchTransportFailure(error: unknown): TransportFailure | undefined {
  const e = error as { name?: unknown; cause?: { code?: unknown } } | null;
  return FETCH_TRANSPORT[String(e?.cause?.code)] ?? FETCH_TRANSPORT[String(e?.name)];
}

/** glab's stderr inside a failure's text, or undefined when GitLab answered. */
function unansweredStderr(failure: unknown): string | undefined {
  const text = String(failure);
  return /(?:^|\): )glab: /m.test(text) ? undefined : text.replace(THROWN_BEFORE_STDERR, "").trim();
}

/** The deadline glabReader killed a silent glab at, when that is what the failure is. */
function killedAfterSeconds(failure: unknown): number | undefined {
  const seconds = GLAB_NO_ANSWER_STDERR.exec(unansweredStderr(failure) ?? "")?.[1];
  return seconds === undefined ? undefined : Number(seconds);
}

/**
 * The transport failure of a read (GitLab #3725): the `transport` the HTTP reader set on its error, else what glab's
 * stderr reports. A text with a line that starts `glab: ` is an answer from GitLab, whose message may hold any text,
 * line breaks and a copy of the error box included, so it is never a transport failure.
 */
export function transportFailure(failure: unknown): TransportFailure | undefined {
  const set = (failure as { transport?: TransportFailure } | null | undefined)?.transport;
  if (set !== undefined) return set;
  const stderr = unansweredStderr(failure);
  if (stderr === undefined) return undefined;
  if (GLAB_NO_ANSWER_STDERR.test(stderr)) return "timeout";
  const box = stderr.replace(/\s+/g, " ");
  return GLAB_TRANSPORT.find(([shape]) => shape.test(box))?.[1];
}

/** The delay GitLab asked for, when the failure text carries a `Retry-After: <seconds>` header line. */
export function retryAfterSeconds(failure: unknown): number | undefined {
  const m = /retry-after:\s*(\d+)/i.exec(String(failure));
  return m ? Number(m[1]) : undefined;
}

/** One total for every wait of a run that makes many reads (the acceptance gate, GitLab #3441). */
export interface RateLimitBudget {
  totalSeconds: number;
  spentSeconds: number;
}

export interface RateLimitHooks {
  /** Blocks for this many seconds. */
  sleep(seconds: number): void;
  /** Called before each wait, with the answer retried: `429 (rate limit)`, `HTTP 502` or `nothing (connection reset)`. */
  onRetry(seconds: number, answer: string): void;
  budget?: RateLimitBudget;
  /** Whose reads these are. GitLab's when absent. */
  source?: RetrySource;
}

export interface RetrySource {
  host: string;
  /** The answer a retry may pass, as the log and the errors name it, or undefined for one it would not. */
  retried(failure: unknown): string | undefined;
}

const RATE_LIMITED = "429 (rate limit)";

const GITLAB: RetrySource = {
  host: "GitLab",
  retried: (failure) => {
    if (isRateLimited(failure)) return RATE_LIMITED;
    const status = transientStatus(failure);
    if (status !== undefined) return `HTTP ${status}`;
    const transport = transportFailure(failure);
    return transport === undefined ? undefined : `nothing (${transport})`;
  },
};

/**
 * A read whose glab was killed at its deadline is made once more, not once per wait: each such attempt costs the whole
 * deadline, so the eight of a full back-off are 18 minutes on one path (GitLab #3906). The deadline is charged to the
 * run's budget with the waits.
 */
const KILLED_GLAB_RETRIES = 1;

/**
 * The seconds to wait before retry number `attempt` of one read, counted against the run's budget, and the answer it
 * retries. Rethrows a failure its source does not retry, and throws an error naming `what` when the run will not wait
 * any longer.
 */
function waitBeforeRetry(failure: unknown, attempt: number, waited: number, what: string, read: { killed: number }, { budget, source = GITLAB }: Pick<RateLimitHooks, "budget" | "source">): { seconds: number; answer: string } {
  const answer = source.retried(failure);
  if (answer === undefined) throw failure;
  const limited = answer === RATE_LIMITED;
  const deadline = killedAfterSeconds(failure);
  if (deadline !== undefined) {
    if (budget !== undefined) budget.spentSeconds += deadline;
    if (++read.killed > KILLED_GLAB_RETRIES) throw new Error(`GitLab could not be read: ${read.killed} times glab gave no answer within ${deadline} s and was killed; ${what} and everything after it was not fetched`);
  }
  const silent = deadline === undefined ? "" : ` (glab was killed after ${deadline} s without one)`;
  const label = limited ? "GitLab rate limit: answered HTTP 429" : `${source.host} answered ${answer}${silent}`;
  const backoff = RATE_LIMIT_WAITS_SECONDS[attempt];
  const asked = retryAfterSeconds(failure);
  if (backoff === undefined) {
    if (limited) throw new Error(`GitLab rate limit: still answered HTTP 429 after ${attempt} retries (${waited} s of waiting); ${what} and everything after it was not fetched`);
    throw new Error(`${source.host} stayed unavailable: ${attempt + 1} attempts (${attempt} retries, ${waited} s of waiting), the last answer ${answer}; ${what} and everything after it was not fetched`);
  }
  if (asked !== undefined && asked > MAX_RETRY_AFTER_SECONDS) throw new Error(`${label} with Retry-After ${asked} s, more than the ${MAX_RETRY_AFTER_SECONDS} s this run waits; ${what} and everything after it was not fetched`);
  const seconds = Math.max(backoff, asked ?? 0);
  if (budget !== undefined) {
    if (budget.spentSeconds + seconds > budget.totalSeconds) throw new Error(`${label} and waiting ${seconds} s more would pass this run's ${budget.totalSeconds} s retry budget (${budget.spentSeconds} s already waited); ${what} and everything after it was not fetched`);
    budget.spentSeconds += seconds;
  }
  return { seconds, answer };
}

/**
 * Runs `read`, retrying while it fails with HTTP 429, a transient 502, 503 or 504 (GitLab #3658) or a transport
 * failure (GitLab #3725), at most once per
 * entry of RATE_LIMIT_WAITS_SECONDS; each wait is the longer of that entry and the Retry-After GitLab sent. Any other
 * failure, a 4xx included, is rethrown unchanged.
 * `what` names the request, for the error that ends a run whose limit never cleared.
 */
export function retryOnRateLimit<T>(read: () => T, what: string, hooks: RateLimitHooks): T {
  let waited = 0;
  const made = { killed: 0 };
  for (let attempt = 0; ; attempt++) {
    try {
      return read();
    } catch (e) {
      const { seconds, answer } = waitBeforeRetry(e, attempt, waited, what, made, hooks);
      hooks.onRetry(seconds, answer);
      hooks.sleep(seconds);
      waited += seconds;
    }
  }
}

/** retryOnRateLimit for a reader that answers asynchronously: the same waits, limits and errors. */
export async function retryOnRateLimitAsync<T>(read: () => Promise<T>, what: string, hooks: Omit<RateLimitHooks, "sleep"> & { sleep(seconds: number): Promise<void> }): Promise<T> {
  let waited = 0;
  const made = { killed: 0 };
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (e) {
      const { seconds, answer } = waitBeforeRetry(e, attempt, waited, what, made, hooks);
      hooks.onRetry(seconds, answer);
      await hooks.sleep(seconds);
      waited += seconds;
    }
  }
}

/** A blocking sleep for the CLIs, which read GitLab synchronously. */
export const blockingSleep = (seconds: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, seconds * 1000); };

/** One `glab api <path>` call as it ended: the body on stdout, without the response headers. */
export interface GlabResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** The spacing of a paced reader: at most 60 requests a minute, which leaves 40 of the account's 100 to others. */
export const PACE_SECONDS = 1;

/**
 * How long a `glab api` or `gh api` read is waited for before its child is killed with SIGKILL, which a child that
 * ignores SIGTERM cannot refuse (GitLab #3906). Long enough for a slow but live host: MEASURED 2026-12-29 a read took
 * 0.5 to 0.8 s and a page of 100 GitLab issues 1.6 s. MEASURED 2026-12-28: glab 1.122.0 waited 187 s on a server that
 * accepted and never answered, until it was killed.
 */
export const HOST_ANSWER_TIMEOUT_SECONDS = 120;

/** What a `gh api` read throws: one killed at its deadline names the request and the deadline, any other is unchanged. */
export function killedRead(error: unknown, request: string, seconds: number): unknown {
  if ((error as { code?: unknown } | null)?.code !== "ETIMEDOUT") return error;
  return new Error(`could not read: no answer to ${request} within ${seconds} s, so the child was killed`);
}

interface GlabReaderOptions {
  /** The least time between the starts of two requests. Zero, the default, does not pace. */
  paceSeconds?: number;
  cwd?: string;
  bin?: string;
  sleep?: (seconds: number) => void;
  now?: () => number;
  /** A glab that has not ended after this long is killed and the read reported as a timeout. */
  timeoutSeconds?: number;
}

/** `--include` puts the status line and headers above the body; a body with no status line is returned as it is. */
export function splitResponse(out: string): { retryAfter?: string; body: string } {
  const end = /^HTTP\/[\d.]+ \d{3}/.test(out) ? /\r?\n\r?\n/.exec(out) : null;
  if (!end) return { body: out };
  return { retryAfter: /^retry-after:[ \t]*(\d+)/im.exec(out.slice(0, end.index))?.[1], body: out.slice(end.index + end[0].length) };
}

/**
 * One `glab api <path>` per call, without a retry. A failure is returned, with a `retry-after:` line after glab's
 * stderr when GitLab sent that header, which is what retryAfterSeconds reads. A glab that could not be started throws.
 */
export function glabReader(options: GlabReaderOptions = {}): (path: string) => GlabResult {
  const { paceSeconds = 0, cwd, bin = "glab", sleep = blockingSleep, now = () => Date.now() / 1000, timeoutSeconds = HOST_ANSWER_TIMEOUT_SECONDS } = options;
  let lastStart = Number.NEGATIVE_INFINITY;
  return (path) => {
    const early = lastStart + paceSeconds - now();
    // Capped: a wall clock set back mid-run would otherwise read as that long a wait.
    if (early > 0) sleep(Math.min(early, paceSeconds));
    lastStart = now();
    try {
      const out = execFileSync(bin, ["api", path, "--include"], { encoding: "utf8", cwd, stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024, timeout: timeoutSeconds * 1000, killSignal: "SIGKILL", env: { ...process.env, GLAB_SEND_TELEMETRY: "false" } });
      return { status: 0, stdout: splitResponse(out).body, stderr: "" };
    } catch (e) {
      const failed = e as { status?: number | null; code?: string; stdout?: unknown; stderr?: unknown; message?: string };
      if (failed.code === "ETIMEDOUT") return { status: 1, stdout: "", stderr: `${GLAB_NO_ANSWER} ${timeoutSeconds} s` };
      if (typeof failed.code === "string") throw e;
      const got = splitResponse(String(failed.stdout ?? ""));
      const after = got.retryAfter === undefined ? "" : `\nretry-after: ${got.retryAfter}`;
      return { status: failed.status ?? 1, stdout: got.body, stderr: `${String(failed.stderr || failed.message || "").trim()}${after}` };
    }
  };
}

/**
 * glabReader, parsed, retrying with retryOnRateLimit. A failed read throws with the `status`, `stdout`
 * and `stderr` isGitLabNotFound reads. `tool` names the caller on the line printed before each wait.
 */
export function glabJsonReader(tool: string, options: GlabReaderOptions = {}): (path: string) => unknown {
  const { sleep = blockingSleep } = options;
  const read = glabReader(options);
  const hooks = { sleep, onRetry: (s: number, answer: string) => console.error(`${tool}: GitLab answered ${answer}; retrying in ${s} s`) };
  return (path) => retryOnRateLimit(() => {
    const r = read(path);
    if (r.status !== 0) throw Object.assign(new Error(`Command failed: glab api ${path}\n${r.stderr}`), r);
    return r.stdout.trim() === "" ? null : JSON.parse(r.stdout);
  }, path, hooks);
}

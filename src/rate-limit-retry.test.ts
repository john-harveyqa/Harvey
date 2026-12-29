import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { gateRetryBudget, isGitLabNotFound, retryingGlabApi } from "./acceptance-gitlab.js";
import { githubApi } from "./github-read.js";
import { ghRest } from "./review-threads-cloud.js";
import { createGhApi } from "./review-threads-github.js";
import { createGlabApi } from "./review-threads.js";
import { createCommentsApi } from "./review-verdicts.js";
import { glabJsonReader, glabReader, MAX_RETRY_AFTER_SECONDS, PACE_SECONDS, RATE_LIMIT_WAITS_SECONDS, retryAfterSeconds, retryOnRateLimit, retryOnRateLimitAsync, splitResponse, fetchTransportFailure, transientStatus, transportFailure } from "./rate-limit-retry.js";

const limited = (extra = ""): Error => new Error(`Command failed: glab api projects/:id/issues/2169/notes\nglab: HTTP 429${extra}`);

function harness(): { slept: number[]; hooks: { sleep(s: number): void; onRetry(s: number): void }; logged: number[] } {
  const slept: number[] = [], logged: number[] = [];
  return { slept, logged, hooks: { sleep: (s) => { slept.push(s); }, onRetry: (s) => { logged.push(s); } } };
}

describe("retryOnRateLimit (GitLab #2249)", () => {
  it("retries a 429 with doubling waits and returns the later answer", () => {
    const h = harness();
    let n = 0;
    const r = retryOnRateLimit(() => { if (++n <= 3) throw limited(); return "ok"; }, "req", h.hooks);
    expect({ r, n, slept: h.slept, logged: h.logged }).toEqual({ r: "ok", n: 4, slept: [1, 2, 4], logged: [1, 2, 4] });
  });

  it("honours a longer Retry-After and never waits less than the back-off", () => {
    const h = harness();
    let n = 0;
    retryOnRateLimit(() => { if (++n === 1) throw limited(" Retry-After: 30"); if (n === 2) throw limited(" Retry-After: 0"); return 1; }, "req", h.hooks);
    expect(h.slept).toEqual([30, 2]);
  });

  it("fails loud, naming the request, once the waits are spent, after exactly one try per wait plus the first", () => {
    const h = harness();
    let n = 0;
    expect(() => retryOnRateLimit(() => { n++; throw limited(); }, "projects/:id/issues/9/notes", h.hooks)).toThrow(/still answered HTTP 429 after 7 retries \(127 s of waiting\); projects\/:id\/issues\/9\/notes and everything after it was not fetched/);
    expect(n).toBe(RATE_LIMIT_WAITS_SECONDS.length + 1);
    expect(h.slept).toEqual([...RATE_LIMIT_WAITS_SECONDS]);
  });

  it("refuses to sit through a Retry-After longer than the budget", () => {
    const h = harness();
    expect(() => retryOnRateLimit(() => { throw limited(` Retry-After: ${MAX_RETRY_AFTER_SECONDS + 1}`); }, "req", h.hooks)).toThrow(/Retry-After 121 s.*req and everything after it was not fetched/);
    expect(h.slept).toEqual([]);
  });

  it("rethrows any other failure at once, without waiting", () => {
    const h = harness();
    let n = 0;
    expect(() => retryOnRateLimit(() => { n++; throw new Error("glab: HTTP 404"); }, "req", h.hooks)).toThrow("HTTP 404");
    expect({ n, slept: h.slept }).toEqual({ n: 1, slept: [] });
  });

  it("reads Retry-After from the failure text", () => {
    expect(retryAfterSeconds(limited(" retry-after: 7"))).toBe(7);
    expect(retryAfterSeconds(limited())).toBeUndefined();
  });
});

describe("the run's retry budget (GitLab #3441)", () => {
  it("is shared by every read of the run, and ends it naming the read that would pass it", () => {
    const h = harness();
    const hooks = { ...h.hooks, budget: { totalSeconds: 4, spentSeconds: 0 } };
    let n = 0;
    retryOnRateLimit(() => { if (++n <= 2) throw limited(); return n; }, "first", hooks);
    expect(() => retryOnRateLimit(() => { throw limited(); }, "second", hooks)).toThrow(/waiting 2 s more would pass this run's 4 s retry budget \(4 s already waited\); second/);
    expect(h.slept).toEqual([1, 2, 1]);
  });

  it("holds for the asynchronous reader, which retries a 429 and rethrows anything else at once", async () => {
    const slept: number[] = [];
    const hooks = { sleep: async (s: number) => { slept.push(s); }, onRetry: () => undefined, budget: { totalSeconds: 3, spentSeconds: 0 } };
    let n = 0;
    expect(await retryOnRateLimitAsync(async () => { if (++n === 1) throw limited(); return "ok"; }, "req", hooks)).toBe("ok");
    await expect(retryOnRateLimitAsync(async () => { throw new Error("glab: HTTP 500"); }, "req", hooks)).rejects.toThrow("HTTP 500");
    await expect(retryOnRateLimitAsync(async () => { throw limited(); }, "req", hooks)).rejects.toThrow(/3 s retry budget/);
    expect(slept).toEqual([1, 1]);
  });
});

const scratch = mkdtempSync(join(tmpdir(), "rate-limit-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

/** A stand-in `glab` whose n-th call runs the n-th shell snippet (the last one after that) and records its argv and telemetry setting. */
function stubGlab(...answers: string[]): { bin: string; calls: () => string[] } {
  const dir = mkdtempSync(join(scratch, "stub-"));
  const log = join(dir, "calls");
  writeFileSync(log, "");
  const arms = answers.map((a, i) => `  ${i === answers.length - 1 ? "*" : i + 1}) ${a} ;;`).join("\n");
  writeFileSync(join(dir, "glab"), `#!/bin/sh\necho "$* telemetry=$GLAB_SEND_TELEMETRY" >> "${log}"\ncase "$(grep -c . "${log}")" in\n${arms}\nesac\n`);
  chmodSync(join(dir, "glab"), 0o755);
  return { bin: join(dir, "glab"), calls: () => readFileSync(log, "utf8").split("\n").filter(Boolean) };
}
const LIMITED = (headers: string): string => `printf 'HTTP/2.0 429 Too Many Requests\\n${headers}\\r\\nRetry later\\n'; echo 'glab: HTTP 429' >&2; exit 1`;
const OK = `printf 'HTTP/2.0 200 OK\\nContent-Type: application/json\\r\\n\\r\\n[1]'`;

describe("glabJsonReader (GitLab #3507)", () => {
  it("answers 429 then 200 with the 200, after the wait the Retry-After header asks, and sends no telemetry request", () => {
    const stub = stubGlab(LIMITED("Retry-After: 30\\r\\n"), OK);
    const slept: number[] = [];
    const said = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(glabJsonReader("tool", { bin: stub.bin, sleep: (s) => { slept.push(s); } })("projects/1")).toEqual([1]);
      expect(said.mock.calls).toEqual([["tool: GitLab answered 429 (rate limit); retrying in 30 s"]]);
    } finally { said.mockRestore(); }
    expect({ slept, calls: stub.calls() }).toEqual({ slept: [30], calls: Array(2).fill("api projects/1 --include telemetry=false") });
  });

  it("throws any other failure at once, still readable as a confirmed not-found", () => {
    const stub = stubGlab(`printf 'HTTP/2.0 404 Not Found\\nContent-Type: application/json\\r\\n\\r\\n{"message":"404 Not found"}'; echo 'glab: 404 Not found (HTTP 404)' >&2; exit 1`);
    let thrown: unknown;
    try { glabJsonReader("tool", { bin: stub.bin })("projects/1/issues/2"); } catch (e) { thrown = e; }
    expect(isGitLabNotFound(thrown as { status: number; stdout: string; stderr: string })).toBe(true);
    expect(stub.calls()).toHaveLength(1);
  });
});

describe("glabReader (GitLab #3507)", () => {
  it("spaces the requests of a paced reader under the account's 100 a minute, and does not pace one that did not ask", () => {
    let clock = 100;
    const slept: number[] = [];
    const sleep = (s: number): void => { slept.push(s); clock += s; };
    const paced = glabReader({ bin: stubGlab(OK).bin, paceSeconds: PACE_SECONDS, sleep, now: () => clock });
    paced("a");
    clock += 0.25;
    paced("b");
    clock += 5;
    paced("c");
    expect(slept).toEqual([PACE_SECONDS - 0.25]);
    expect(60 / PACE_SECONDS).toBeLessThan(100);
    const unpaced = glabReader({ bin: stubGlab(OK).bin, sleep, now: () => clock });
    unpaced("a");
    unpaced("b");
    expect(slept).toHaveLength(1);
  });

  it("never paces longer than one interval when the clock is set back mid-run", () => {
    let clock = 5000;
    const slept: number[] = [];
    const paced = glabReader({ bin: stubGlab(OK).bin, paceSeconds: PACE_SECONDS, sleep: (s) => { slept.push(s); }, now: () => clock });
    paced("a");
    clock -= 3600;
    paced("b");
    expect(slept).toEqual([PACE_SECONDS]);
  });

  it("throws the spawn error when glab cannot be started", () => {
    expect(() => glabReader({ bin: join(scratch, "absent") })("projects/1")).toThrow(/ENOENT/);
  });

  it("splits the response only when it starts with a status line", () => {
    expect(splitResponse("[1]")).toEqual({ body: "[1]" });
    expect(splitResponse('{"a":"HTTP/2.0 200\\n\\nb"}').body).toBe('{"a":"HTTP/2.0 200\\n\\nb"}');
    expect(splitResponse("HTTP/1.1 429 x\nRetry-After: 7\r\n\r\nbody\n\ntail")).toEqual({ retryAfter: "7", body: "body\n\ntail" });
  });
});

// GitLab #3658: a transient 502, 503 or 504 is retried with the 429 waits; a 4xx never is, and a write is never read through the reader.
const UNAVAILABLE = (status: string): string => `Command failed: glab api projects/:id/issues/9\nglab: HTTP ${status}`;

describe("a transient GitLab 5xx (GitLab #3658)", () => {
  it("names the status glab printed, in both of its forms, and nothing else", () => {
    expect(["glab: HTTP 502", "glab: boom (HTTP 503)", "glab: boom (HTTP 504)"].map(transientStatus)).toEqual(["502", "503", "504"]);
    expect(["glab: boom (HTTP 404)", "glab: upstream HTTP 502 (HTTP 404)", "glab: HTTP 500", "glab: boom (HTTP 429)"].map(transientStatus)).toEqual([undefined, undefined, undefined, undefined]);
  });

  it("retries a 502, 503 or 504 with the 429 waits, and returns the later answer", () => {
    for (const status of ["502", "503", "504"]) {
      const slept: number[] = [], answers: string[] = [];
      let n = 0;
      const hooks = { sleep: (s: number) => { slept.push(s); }, onRetry: (_s: number, answer: string) => { answers.push(answer); } };
      const r = retryOnRateLimit(() => { if (++n === 1) throw new Error(UNAVAILABLE(status)); return "ok"; }, "req", hooks);
      expect({ status, r, n, slept, answers }).toEqual({ status, r: "ok", n: 2, slept: [1], answers: [`HTTP ${status}`] });
    }
  });

  it("fails after the bound when every attempt is a 502, naming the attempts and the last status", () => {
    const slept: number[] = [];
    let n = 0;
    expect(() => retryOnRateLimit(() => { n++; throw new Error(UNAVAILABLE("502")); }, "projects/:id/issues/9", { sleep: (s) => { slept.push(s); }, onRetry: () => undefined }))
      .toThrow(/GitLab stayed unavailable: 8 attempts \(7 retries, 127 s of waiting\), the last answer HTTP 502; projects\/:id\/issues\/9 and everything after it was not fetched/);
    expect({ n, slept }).toEqual({ n: RATE_LIMIT_WAITS_SECONDS.length + 1, slept: [...RATE_LIMIT_WAITS_SECONDS] });
  });

  it("does not retry a 4xx, even one whose message quotes a 5xx", () => {
    for (const line of ["glab: boom (HTTP 404)", "glab: upstream HTTP 502 (HTTP 404)"]) {
      const slept: number[] = [];
      let n = 0;
      expect(() => retryOnRateLimit(() => { n++; throw new Error(`Command failed\n${line}`); }, "req", { sleep: (s) => { slept.push(s); }, onRetry: () => undefined })).toThrow(line);
      expect({ line, n, slept }).toEqual({ line, n: 1, slept: [] });
    }
  });

  it("retries through glabJsonReader: a 502 then a 200 succeeds, and the log names the answer", () => {
    const stub = stubGlab(`echo 'glab: HTTP 502' >&2; exit 1`, OK);
    const slept: number[] = [];
    const said = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(glabJsonReader("tool", { bin: stub.bin, sleep: (s) => { slept.push(s); } })("projects/1")).toEqual([1]);
      expect(said.mock.calls).toEqual([["tool: GitLab answered HTTP 502; retrying in 1 s"]]);
    } finally { said.mockRestore(); }
    expect({ slept, calls: stub.calls() }).toEqual({ slept: [1], calls: Array(2).fill("api projects/1 --include telemetry=false") });
  });

  it("stops after the bound through glabJsonReader when the 503 repeats", () => {
    const stub = stubGlab(`echo 'glab: boom (HTTP 503)' >&2; exit 1`);
    const slept: number[] = [];
    const said = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(() => glabJsonReader("tool", { bin: stub.bin, sleep: (s) => { slept.push(s); } })("projects/1")).toThrow(/GitLab stayed unavailable: 8 attempts \(7 retries, 127 s of waiting\), the last answer HTTP 503/);
    } finally { said.mockRestore(); }
    expect({ calls: stub.calls().length, slept }).toEqual({ calls: RATE_LIMIT_WAITS_SECONDS.length + 1, slept: [...RATE_LIMIT_WAITS_SECONDS] });
  });

  it("makes one call and no wait for a 404 through glabJsonReader", () => {
    const stub = stubGlab(`echo 'glab: boom (HTTP 404)' >&2; exit 1`);
    const slept: number[] = [];
    expect(() => glabJsonReader("tool", { bin: stub.bin, sleep: (s) => { slept.push(s); } })("projects/1")).toThrow("HTTP 404");
    expect({ calls: stub.calls().length, slept }).toEqual({ calls: 1, slept: [] });
  });

  it("does not retry a write: the review-thread writer makes one call and throws on a 502", () => {
    const stub = stubGlab(`echo 'glab: HTTP 502' >&2; exit 1`);
    expect(() => createGlabApi(stub.bin).send("POST", "projects/:id/merge_requests/1/discussions", { body: "x" })).toThrow();
    expect(stub.calls()).toHaveLength(1);
  });
});

// GitLab #3725: a read that got no answer is retried with the same waits. The texts are glab 1.122.0's, measured
// against a local stand-in, wrapped and padded as it prints them.
const box = (text: string): string => `          \n   ERROR  \n          \n  ${text}`;
const AT = 'Get "https://127.0.0.1:55371/api/v4/projects/1":';
const DROPPED: readonly (readonly [string, string])[] = [
  [box(`${AT} read tcp 127.0.0.1:55374->127.0.0.1:55371: read: connection reset  \n  by peer.`), "connection reset"],
  [box(`Read tcp 127.0.0.1:55400->127.0.0.1:55399: read: connection reset by peer.   `), "connection reset"],
  [box(`Get\n  "https://127.0.0.1:55452/api/v4/../graphql?query=abcdefgh%20a\n  bcdefgh": read tcp 127.0.0.1:55454->127.0.0.1:55452: read: connection reset by peer.`), "connection reset"],
  [box(`${AT} EOF.`), "connection closed"],
  [box("Unexpected EOF."), "connection closed"],
  [box(`${AT} dial tcp 10.255.255.1:443: i/o timeout.`), "timeout"],
  [box(`${AT} net/http: TLS handshake timeout.`), "timeout"],
  // Measured over HTTP/2.
  [box(`${AT} unexpected EOF.`), "connection closed"],
  [box(`${AT} http2: server sent GOAWAY and closed the connection; LastStreamID=1, \n  ErrCode=NO_ERROR, debug="".`), "connection closed"],
  [box(`${AT} http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=INTERNAL_ERROR, debug="".`), "connection closed"],
  [box(`${AT} stream error: stream ID 1; INTERNAL_ERROR; received from \n  peer.`), "connection reset"],
];

describe("a GitLab read that got no answer (GitLab #3725)", () => {
  it("names glab's measured reset, close and timeout texts", () => {
    expect(DROPPED.map(([text]) => transportFailure(text))).toEqual(DROPPED.map(([, kind]) => kind));
  });

  it("leaves a refused connection, a DNS failure and an answer that quotes a reset alone", () => {
    const left = [
      box(`${AT} dial tcp 127.0.0.1:1: connect: connection refused.`),
      box('Get "https://nonexistent.invalid/api/v4/projects/1": dial tcp: lookup nonexistent.invalid: no such host.'),
      box("The command execution has been interrupted."),
      `${box(`${AT} EOF.`)}\nglab: boom (HTTP 404)`,
      box(`${AT} stream error: stream ID 1; CANCEL; received from peer.`),
      box(`${AT} stream error: stream ID 1; PROTOCOL_ERROR; received from peer.`),
      // The debug text of a GOAWAY is the server's: neither a quoted box nor the timeout line in it is read.
      box(`${AT} http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug="ERROR ${AT} EOF. no answer from glab within 120 s".`),
    ];
    expect(left.map(transportFailure)).toEqual(left.map(() => undefined));
  });

  it("names the HTTP reader's fetch errors, and none for a refused connection or a DNS failure", () => {
    const failed = (code: string) => Object.assign(new TypeError("fetch failed"), { cause: { code } });
    expect(["ECONNRESET", "UND_ERR_SOCKET", "UND_ERR_CONNECT_TIMEOUT", "ETIMEDOUT", "ECONNREFUSED", "ENOTFOUND"].map((c) => fetchTransportFailure(failed(c))))
      .toEqual(["connection reset", "connection closed", "timeout", "timeout", undefined, undefined]);
    expect(fetchTransportFailure(new DOMException("The operation was aborted due to timeout", "TimeoutError"))).toBe("timeout");
  });

  it("retries a reset through glabJsonReader, then answers", () => {
    const stub = stubGlab(`printf '%s\\n' '   ERROR  ' '  Get "u": read tcp a->b: read: connection reset' '  by peer.' >&2; exit 1`, OK);
    const slept: number[] = [];
    const said = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(glabJsonReader("tool", { bin: stub.bin, sleep: (s) => { slept.push(s); } })("projects/1")).toEqual([1]);
      expect(said.mock.calls).toEqual([["tool: GitLab answered nothing (connection reset); retrying in 1 s"]]);
    } finally { said.mockRestore(); }
    expect({ slept, calls: stub.calls().length }).toEqual({ slept: [1], calls: 2 });
  });

  it("fails after the bound when every attempt is a timeout, and tries a refused connection once", () => {
    const run = (text: string) => {
      let n = 0;
      const slept: number[] = [];
      let thrown = "";
      try { retryOnRateLimit(() => { n++; throw new Error(text); }, "projects/:id/issues/9", { sleep: (s) => { slept.push(s); }, onRetry: () => undefined }); } catch (e) { thrown = String(e); }
      return { n, slept, thrown };
    };
    const timeout = run(box(`${AT} net/http: TLS handshake timeout.`));
    expect(timeout.thrown).toContain("8 attempts (7 retries, 127 s of waiting), the last answer nothing (timeout); projects/:id/issues/9 and everything after it was not fetched");
    expect({ n: timeout.n, slept: timeout.slept }).toEqual({ n: RATE_LIMIT_WAITS_SECONDS.length + 1, slept: [...RATE_LIMIT_WAITS_SECONDS] });
    const refused = run(box(`${AT} dial tcp 127.0.0.1:1: connect: connection refused.`));
    expect({ n: refused.n, slept: refused.slept }).toEqual({ n: 1, slept: [] });
  });

  it("reads its own timeout line in each form a reader throws it in", () => {
    const line = "no answer from glab within 120 s";
    const forms = [line, `Error: Command failed: glab api projects/1\n${line}`, `Error: \`glab api projects/1\` failed (exit 1): ${line}`];
    expect(forms.map(transportFailure)).toEqual(["timeout", "timeout", "timeout"]);
  });

  // The limit also bounds the answering stub, so it is generous beside the 74 to 88 ms a fresh stub takes.
  it("kills a glab that never answers and reads again", () => {
    const stub = stubGlab("exec sleep 30", OK);
    const slept: number[] = [];
    const said = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      expect(glabJsonReader("tool", { bin: stub.bin, timeoutSeconds: 5, sleep: (s) => { slept.push(s); } })("projects/1")).toEqual([1]);
      expect(said.mock.calls).toEqual([["tool: GitLab answered nothing (timeout); retrying in 1 s"]]);
    } finally { said.mockRestore(); }
    expect({ slept, calls: stub.calls().length }).toEqual({ slept: [1], calls: 2 });
  });
});

// GitLab #3725: one row per fault, phase and protocol measured with glab 1.122.0 on macOS against local stand-ins
// (2026-12-28). Each text is the stderr glabReader returned, with addresses normalised.
const CELLS: readonly (readonly [fault: string, phase: string, protocol: string, kind: string | undefined, stderr: string])[] = [
  ["reset", "before the headers", "HTTP/1.1", "connection reset", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer."],
  ["reset", "after the headers", "HTTP/1.1", "connection reset", "ERROR Read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer."],
  ["reset", "mid-body", "HTTP/1.1", "connection reset", "ERROR Read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer."],
  ["close-tls", "before the headers", "HTTP/1.1", "connection closed", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": EOF."],
  ["close-tls", "after the headers", "HTTP/1.1", "connection closed", "ERROR Unexpected EOF."],
  ["close-tls", "mid-body", "HTTP/1.1", "connection closed", "ERROR Unexpected EOF."],
  ["close-fin", "before the headers", "HTTP/1.1", "connection closed", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": EOF."],
  ["close-fin", "after the headers", "HTTP/1.1", "connection closed", "ERROR Unexpected EOF."],
  ["close-fin", "mid-body", "HTTP/1.1", "connection closed", "ERROR Unexpected EOF."],
  ["silent", "before the headers", "HTTP/1.1", "timeout", "no answer from glab within 120 s"],
  ["silent", "after the headers", "HTTP/1.1", "timeout", "no answer from glab within 120 s"],
  ["silent", "mid-body", "HTTP/1.1", "timeout", "no answer from glab within 120 s"],
  ["reset", "before the headers", "HTTP/2", "connection reset", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer."],
  ["reset", "after the headers", "HTTP/2", "connection reset", "ERROR Read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer."],
  ["reset", "mid-body", "HTTP/2", "connection reset", "ERROR Read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer."],
  ["close-tls", "before the headers", "HTTP/2", "connection closed", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": unexpected EOF."],
  ["close-tls", "after the headers", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["close-tls", "mid-body", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["close-fin", "before the headers", "HTTP/2", "connection closed", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": unexpected EOF."],
  ["close-fin", "after the headers", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["close-fin", "mid-body", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["silent", "before the headers", "HTTP/2", "timeout", "no answer from glab within 120 s"],
  ["silent", "after the headers", "HTTP/2", "timeout", "no answer from glab within 120 s"],
  ["silent", "mid-body", "HTTP/2", "timeout", "no answer from glab within 120 s"],
  ["refused", "before the headers", "no protocol yet", undefined, "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": dial tcp 127.0.0.1:2: connect: connection refused."],
  ["dns", "before the headers", "no protocol yet", undefined, "ERROR Get \"https://nonexistent.invalid/api/v4/projects/1\": dial tcp: lookup nonexistent.invalid: no such host."],
  ["dial-timeout", "before the headers", "no protocol yet", "timeout", "ERROR Get \"https://10.255.255.1/api/v4/projects/1\": dial tcp 10.255.255.1:443: i/o timeout."],
  ["tls-handshake-timeout", "before the headers", "no protocol yet", "timeout", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": net/http: TLS handshake timeout."],
  ["stream-INTERNAL_ERROR", "before the headers", "HTTP/2", "connection reset", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": stream error: stream ID 1; INTERNAL_ERROR; received from peer."],
  ["stream-INTERNAL_ERROR", "after the headers", "HTTP/2", "connection reset", "ERROR Stream error: stream ID 1; INTERNAL_ERROR; received from peer."],
  ["stream-INTERNAL_ERROR", "mid-body", "HTTP/2", "connection reset", "ERROR Stream error: stream ID 1; INTERNAL_ERROR; received from peer."],
  ["stream-CANCEL", "before the headers", "HTTP/2", undefined, "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": stream error: stream ID 1; CANCEL; received from peer."],
  ["stream-CANCEL", "after the headers", "HTTP/2", undefined, "ERROR Stream error: stream ID 1; CANCEL; received from peer."],
  ["stream-CANCEL", "mid-body", "HTTP/2", undefined, "ERROR Stream error: stream ID 1; CANCEL; received from peer."],
  ["stream-PROTOCOL_ERROR", "before the headers", "HTTP/2", undefined, "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": stream error: stream ID 1; PROTOCOL_ERROR; received from peer."],
  ["stream-PROTOCOL_ERROR", "after the headers", "HTTP/2", undefined, "ERROR Stream error: stream ID 1; PROTOCOL_ERROR; received from peer."],
  ["stream-PROTOCOL_ERROR", "mid-body", "HTTP/2", undefined, "ERROR Stream error: stream ID 1; PROTOCOL_ERROR; received from peer."],
  ["goaway-NO_ERROR", "before the headers", "HTTP/2", "connection closed", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug=\"\"."],
  ["goaway-NO_ERROR", "after the headers", "HTTP/2", "connection closed", "ERROR Http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug=\"\"."],
  ["goaway-NO_ERROR", "mid-body", "HTTP/2", "connection closed", "ERROR Http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug=\"\"."],
  ["goaway-INTERNAL_ERROR", "before the headers", "HTTP/2", "connection closed", "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=INTERNAL_ERROR, debug=\"\"."],
  ["goaway-INTERNAL_ERROR", "after the headers", "HTTP/2", "connection closed", "ERROR Http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=INTERNAL_ERROR, debug=\"\"."],
  ["goaway-INTERNAL_ERROR", "mid-body", "HTTP/2", "connection closed", "ERROR Http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=INTERNAL_ERROR, debug=\"\"."],
  ["goaway-ENHANCE_YOUR_CALM", "before the headers", "HTTP/2", undefined, "ERROR Get \"https://127.0.0.1:2/api/v4/projects/1\": http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug=\"\"."],
  ["goaway-ENHANCE_YOUR_CALM", "after the headers", "HTTP/2", undefined, "ERROR Http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug=\"\"."],
  ["goaway-ENHANCE_YOUR_CALM", "mid-body", "HTTP/2", undefined, "ERROR Http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug=\"\"."],
  ["stream-INTERNAL_ERROR, after an ended short body", "after the headers", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["stream-INTERNAL_ERROR, after an ended short body", "mid-body", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["stream-CANCEL, after an ended short body", "after the headers", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["stream-CANCEL, after an ended short body", "mid-body", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["stream-PROTOCOL_ERROR, after an ended short body", "after the headers", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
  ["stream-PROTOCOL_ERROR, after an ended short body", "mid-body", "HTTP/2", "connection closed", "ERROR Unexpected EOF."],
];

describe("every measured glab fault, phase and protocol (GitLab #3725)", () => {
  it.each(CELLS)("%s, %s, %s: %s", (_fault, _phase, _protocol, kind, stderr) => {
    const shown = stderr.startsWith("ERROR ") ? box(stderr.slice("ERROR ".length)).trim() : stderr;
    const forms = [shown, `Error: Command failed: glab api projects/1\n${shown}`, `Error: \`glab api projects/1\` failed (exit 1): ${shown}`];
    expect(forms.map(transportFailure)).toEqual([kind, kind, kind]);
  });

  // An answer from GitLab holds GitLab's own message, which may break lines and copy anything this module reads.
  it.each([
    ["a copy of glab's error box after a line break", `glab: no\n${box(`${AT} EOF.`)}\n (HTTP 403)`],
    ["the reader's own no-answer sentence as the last line of an errors list", "glab: first\nno answer from glab within 120 s"],
  ])("reads %s as an answer, in each form a reader throws it", (_shape, stderr) => {
    const forms = [stderr, `Error: Command failed: glab api projects/1\n${stderr}`, `Error: \`glab api projects/1\` failed (exit 1): ${stderr}`];
    expect(forms.map(transportFailure)).toEqual([undefined, undefined, undefined]);
  });

  it("reads nothing that does not open the stderr", () => {
    expect(["warning\nERROR Unexpected EOF.", "warning\nno answer from glab within 120 s"].map(transportFailure)).toEqual([undefined, undefined]);
  });
});

// GitLab #3904: glab 1.122.0 wraps its box at 116 characters, so a quoted URL of a whole number of lines sends the
// colon after it to the next line (measured 2026-12-29 at 116, 232, 348 and 464).
describe("a quoted URL that fills glab's error box", () => {
  const wrapped = (quoted: number, fault: string): string => {
    const prefix = "https://127.0.0.1:2/api/v4/projects/1?x=";
    const url = `"${prefix}${"a".repeat(quoted - prefix.length - 2)}"`;
    return box(`Get\n  ${url.match(/.{1,116}/g)!.join("\n  ")}\n  : ${fault}`);
  };
  const FAULTS: readonly (readonly [string, string])[] = [
    ["read tcp 127.0.0.1:2->127.0.0.1:2: read: connection reset by peer.", "connection reset"],
    ["stream error: stream ID 1; INTERNAL_ERROR; received from peer.", "connection reset"],
    ["EOF.", "connection closed"],
    ["unexpected EOF.", "connection closed"],
    ['http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=NO_ERROR, debug="".', "connection closed"],
    ["dial tcp 10.255.255.1:443: i/o timeout.", "timeout"],
    ["net/http: TLS handshake timeout.", "timeout"],
  ];

  it.each([116, 232, 348, 464])("is still read at a quoted length of %s", (quoted) => {
    expect(FAULTS.map(([fault]) => transportFailure(wrapped(quoted, fault)))).toEqual(FAULTS.map(([, kind]) => kind));
  });

  it("does not make a fault of what was not one before", () => {
    const left = ["connect: connection refused.", 'http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=ENHANCE_YOUR_CALM, debug="ERROR Get "u" : EOF.".'];
    expect(left.map((fault) => transportFailure(wrapped(116, fault)))).toEqual([undefined, undefined]);
    expect(transportFailure(`glab: no (HTTP 403)\n${wrapped(116, "EOF.")}`)).toBeUndefined();
  });

  // Left out by decision, so they fail at once: HTTP/1.1, which gitlab.com does not negotiate with glab.
  it.each(['malformed HTTP status code "2".', 'malformed MIME header: missing colon: "Content-Ty".', "unexpected EOF."])("leaves a broken HTTP/1.x connection alone: %s", (fault) => {
    expect(transportFailure(box(`${AT} net/http: HTTP/1.x transport connection broken: ${fault}`))).toBeUndefined();
  });
});

// GitLab #3906: a child that ignores SIGTERM and never answers. `survived` appears only when the child outlived its
// deadline, so no row reads a clock.
function deafStub(program: string): { dir: string; bin: string; calls: () => string[]; survived: () => boolean } {
  const dir = mkdtempSync(join(scratch, "deaf-"));
  const bin = join(dir, program);
  writeFileSync(bin, `#!/bin/sh\ntrap '' TERM\necho "$*" >> "${dir}/calls"\nsleep 6\necho . >> "${dir}/survived"\n`);
  chmodSync(bin, 0o755);
  return { dir, bin, calls: () => readFileSync(join(dir, "calls"), "utf8").split("\n").filter(Boolean), survived: () => existsSync(join(dir, "survived")) };
}

describe("a glab that never answers (GitLab #3906)", () => {
  const line = "no answer from glab within 120 s";
  const run = (failures: readonly string[], budget?: ReturnType<typeof gateRetryBudget>) => {
    let n = 0;
    const slept: number[] = [];
    let thrown = "";
    try {
      retryOnRateLimit(() => { throw new Error(failures[Math.min(n++, failures.length - 1)]); }, "projects/:id/issues/9", { sleep: (s) => { slept.push(s); }, onRetry: () => undefined, budget });
    } catch (e) { thrown = String(e); }
    return { n, slept, thrown };
  };

  it("is read once more and then fails, naming the request and the deadline", () => {
    expect(run([line])).toEqual({ n: 2, slept: [1], thrown: "Error: GitLab could not be read: 2 times glab gave no answer within 120 s and was killed; projects/:id/issues/9 and everything after it was not fetched" });
  });

  it("counts its own unanswered attempts apart from the other failures of one read", () => {
    const got = run(["glab: HTTP 429", line, "glab: HTTP 429", line]);
    expect({ n: got.n, slept: got.slept }).toEqual({ n: 4, slept: [1, 2, 4] });
    expect(got.thrown).toContain("2 times glab gave no answer within 120 s");
  });

  it("charges each deadline to the run's budget, and stops at it", () => {
    const budget = gateRetryBudget();
    run([line], budget);
    expect(budget.spentSeconds).toBe(241);
    // A second read of the same run has 59 s left, less than one deadline.
    const next = run([line], budget);
    expect({ n: next.n, slept: next.slept }).toEqual({ n: 1, slept: [] });
    expect(next.thrown).toContain("GitLab answered nothing (timeout) (glab was killed after 120 s without one) and waiting 1 s more would pass this run's 300 s retry budget");
  });

  it("stops the acceptance gate's reader with a failed read that names the path and the deadline", () => {
    const api = retryingGlabApi(() => ({ status: 1, stdout: "", stderr: line }), { sleep: () => undefined, onRetry: () => undefined });
    expect(() => api("projects/1/issues/9")).toThrow("there is no acceptance verdict (this is not an acceptance failure): GitLab could not be read: 2 times glab gave no answer within 120 s and was killed; `glab api projects/1/issues/9`");
  });

  it("ends the priority-census CLI, which exits 1 naming the path and the deadline", () => {
    const stub = deafStub("glab");
    const root = resolve(import.meta.dirname, "..");
    const got = spawnSync(join(root, "tools", "harvey-tsx"), ["src/cli/priority-census.ts", "--glab-deadline", "2"], { cwd: root, encoding: "utf8", timeout: 25_000, killSignal: "SIGKILL", env: { ...process.env, PATH: `${stub.dir}${delimiter}${process.env.PATH}` } });
    expect(got.stderr).toContain("priority-census: could not read GitLab or GitHub, so nothing is reported: GitLab could not be read: 2 times glab gave no answer within 2 s and was killed; projects/:id/issues?state=opened&per_page=100&page=1 and everything after it was not fetched");
    expect({ status: got.status, stdout: got.stdout, calls: stub.calls().length, survived: stub.survived() }).toEqual({ status: 1, stdout: "", calls: 2, survived: false });
  });
});

describe("a gh read that never answers (GitLab #3906)", () => {
  const repo = { owner: "o", name: "n" };

  it("is killed and names the request and the deadline, through each reader", () => {
    const stub = deafStub("gh");
    vi.stubEnv("PATH", `${stub.dir}${delimiter}${process.env.PATH}`);
    try {
      expect(() => githubApi("repos/o/n", 1)).toThrow("no answer to gh api repos/o/n within 1 s");
    } finally { vi.unstubAllEnvs(); }
    expect(() => createCommentsApi(stub.bin, 1).list(repo, 7)).toThrow("no answer to gh api repos/o/n/issues/7/comments?per_page=100&page=1 within 1 s");
    expect(() => createGhApi(stub.bin, 1).graphql("threads", {})).toThrow("no answer to gh api graphql (threads) within 1 s");
    expect(() => ghRest(stub.bin, 1)("GET", "repos/o/n/pulls/7")).toThrow("no answer to gh api repos/o/n/pulls/7 within 1 s");
    expect({ calls: stub.calls().length, survived: stub.survived() }).toEqual({ calls: 4, survived: false });
  });

  it("leaves a write without a deadline", () => {
    const dir = mkdtempSync(join(scratch, "slow-"));
    const bin = join(dir, "gh");
    writeFileSync(bin, `#!/bin/sh\nsleep 2\necho . >> "${dir}/done"\necho '{"data":{}}'\n`);
    chmodSync(bin, 0o755);
    createCommentsApi(bin, 1).post(repo, 7, "body");
    createGhApi(bin, 1).graphql("resolve", { thread: "T" });
    ghRest(bin, 1)("POST", "repos/o/n/pulls/7/comments", { body: "b" });
    expect(readFileSync(join(dir, "done"), "utf8")).toBe(".\n.\n.\n");
  });
});

// GitLab #3906, criterion 3: every other caller of the shared reader reports a glab that gave no answer. The stand-in
// writes the line glabReader returns for the child it killed, so no row waits out a deadline.
describe("each caller of the shared reader reports a glab that never answered (GitLab #3906)", () => {
  const root = resolve(import.meta.dirname, "..");
  const read = "GitLab could not be read: 2 times glab gave no answer within 120 s and was killed; ";
  const dir = mkdtempSync(join(scratch, "callers-"));
  writeFileSync(join(dir, "glab"), "#!/bin/sh\necho 'no answer from glab within 120 s' >&2\nexit 1\n");
  chmodSync(join(dir, "glab"), 0o755);
  // No row may reach GitHub: the hosted image has no `gh`, and the shared Mac's is logged in.
  writeFileSync(join(dir, "gh"), "#!/bin/sh\nexit 1\n");
  chmodSync(join(dir, "gh"), 0o755);
  writeFileSync(join(dir, "body.md"), "refs GitLab#3906\n");

  it.each([
    [1, "escape-rate: could not read GitLab, GitHub or git, so nothing is reported", "projects/:id/", ["src/cli/escape-rate.ts", "--ci", "gitlab"]],
    [1, "withheld check: could not read GitLab, so author no case", "projects/:id/issues?", ["src/cli/review-replay.ts", "--withheld", "3906"]],
    [1, "review-replay --escapes: could not read GitLab or GitHub, so nothing is reported", "projects/:id/issues?", ["src/cli/review-replay.ts", "--escapes"]],
    [1, "review-threads: ", "projects/:id/merge_requests?", ["src/cli/review-threads.ts", "count", "--forge", "gitlab"]],
    [2, "there is no acceptance verdict (this is not an acceptance failure)", "`glab api projects/", ["src/cli/validate-acceptance.ts", "--forge", "gitlab", "--repo", "harvieux-enterprises-group/Harvey", "--body-file", join(dir, "body.md")]],
    [1, "Error: ", "projects/:id/issues?state=all", ["tools/issue-reference-census.mjs", "--write-index", join(dir, "index.json")]],
  ] as const)("exits %i with %s", (status, said, path, argv) => {
    const got = spawnSync(join(root, "tools", "harvey-tsx"), [...argv], { cwd: root, encoding: "utf8", timeout: 25_000, killSignal: "SIGKILL", env: { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}` } });
    expect(got.stderr).toContain(said);
    expect(got.stderr).toContain(`${read}${path}`);
    expect({ status: got.status, stdout: got.stdout, wrote: existsSync(join(dir, "index.json")) }).toEqual({ status, stdout: "", wrote: false });
  });
});

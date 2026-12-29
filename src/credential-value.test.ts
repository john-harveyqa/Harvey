// GitLab #3890: a malformed credential is refused before it reaches a header, so no error can quote it. Every value
// here is made up at run time, and every CLI value is one fetch itself rejects before it opens a connection.

import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { headerRefusal } from "./credential-value.js";
import { createLiveClient } from "./pentest/client.js";
import { githubRequestInit, GITHUB_API_ORIGIN } from "./scan/advisory-freshness.js";
import { runSupabaseScan } from "./scan/supabase.js";
import { trackerFetch, trackerFetchJson } from "./trackers/http.js";
import { trackerRecoveryPages } from "./trackers/recovery.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const parts = [randomUUID(), randomUUID()] as const;
// The trailing line break matters: fetch quotes the value with it stripped, which no redaction by value matches.
const TWO_LINES = [`${parts[0]}\n${parts[1]}`, `${parts[0]}\n${parts[1]}\n`];

const holdsNone = (text: string): void => {
  for (const part of parts) expect(text).not.toContain(part);
};

function cli(script: string, args: string[], env: Record<string, string>) {
  const inherited = { ...process.env };
  delete inherited.SUPABASE_ACCESS_TOKEN;
  return spawnSync(`${ROOT}tools/harvey-tsx`, [`${ROOT}src/cli/${script}`, ...args], { cwd: ROOT, env: { ...inherited, ...env }, encoding: "utf8", timeout: 25_000 });
}

describe("a two-line credential reaches no output of either Supabase CLI (GitLab #3890)", () => {
  const ref = "abcdefghijklmnopqrst";
  it.each(TWO_LINES)("scan --supabase and perf-scan refuse the access token %#", (token) => {
    for (const [script, args, status] of [["scan.ts", ["--supabase", ref], 1], ["perf-scan.ts", [ref], 2]] as const) {
      const run = cli(script, [...args], { SUPABASE_ACCESS_TOKEN: token });
      holdsNone(run.stdout + run.stderr);
      expect(run.stderr).toContain("SUPABASE_ACCESS_TOKEN holds whitespace or a control character");
      expect(run.status).toBe(status);
    }
  });

  it.each(TWO_LINES)("scan refuses the GoTrue anon key %#", (key) => {
    const run = cli("scan.ts", ["--supabase", ref, "--gotrue-url", "http://127.0.0.1:9", "--gotrue-anon-key", key], {});
    holdsNone(run.stdout + run.stderr);
    expect(run.stderr).toContain("--gotrue-anon-key holds whitespace or a control character");
    expect(run.status).toBe(1);
  });
});

describe("a response body or a transport fault reaches perf-scan's and the trackers' errors safely (GitLab #3890)", () => {
  const token = `made-up-${parts[0]}`;

  // The shim replaces fetch inside the CLI's own process, so nothing is sent anywhere.
  function perfScanWith(fetchBody: string) {
    const shim = `data:text/javascript,${encodeURIComponent(`globalThis.fetch = async () => { ${fetchBody} };`)}`;
    return spawnSync(process.execPath, ["--import", `${ROOT}node_modules/tsx/dist/loader.mjs`, "--import", shim, `${ROOT}src/cli/perf-scan.ts`, "abcdefghijklmnopqrst"], { cwd: ROOT, env: { ...process.env, SUPABASE_ACCESS_TOKEN: token }, encoding: "utf8", timeout: 25_000 });
  }
  const fails = (cause: string) => `throw new TypeError("fetch failed", { cause: ${cause} });`;

  it.each([
    ["the errors of an AggregateError", `Object.assign(new AggregateError([new Error("connect ECONNREFUSED 127.0.0.1:443"), new Error("connect ECONNREFUSED ::1:443")], ""), { code: "ECONNREFUSED" })`, "fetch failed (connect ECONNREFUSED 127.0.0.1:443; connect ECONNREFUSED ::1:443)"],
    ["the code when no error has a message", `Object.assign(new AggregateError([], ""), { code: "ECONNREFUSED" })`, "fetch failed (ECONNREFUSED)"],
    ["no parentheses when there is nothing to say", `new Error("")`, "fetch failed\n"],
  ])("perf-scan prints %s", (_label, cause, printed) => {
    const run = perfScanWith(fails(cause));
    expect(run.stderr).toContain(printed);
    expect(run.status).toBe(1);
  });

  it("perf-scan hides a token a refused response echoes across its excerpt cut", () => {
    const run = perfScanWith(`return new Response("x".repeat(488) + ${JSON.stringify(token)}, { status: 401 });`);
    expect(run.stderr).toContain("returned 401: xxx");
    expect(run.stdout + run.stderr).not.toContain("made-up-");
    expect(run.status).toBe(1);
  });

  it("perf-scan quotes none of a 200 body that is not JSON", () => {
    const run = perfScanWith(`return new Response(${JSON.stringify(`${token} is not JSON`)});`);
    expect(run.stderr).toContain("returned a body that is not valid JSON");
    expect(run.stdout + run.stderr).not.toContain("made-up");
    expect(run.status).toBe(1);
  });

  it("neither tracker read quotes a 200 body that is not JSON", async () => {
    const fetchImpl: typeof fetch = async () => new Response(`${token} is not JSON`);
    const headers = { Authorization: `Bearer ${token}` };
    const reads = [
      () => trackerFetchJson(fetchImpl, "http://127.0.0.1:9/", { method: "GET", headers }),
      () => trackerRecoveryPages(fetchImpl, "http://127.0.0.1:9/", headers).next(),
    ];
    for (const read of reads) {
      const error = await read().then(() => undefined, (e: Error) => e);
      expect(error?.message).toContain("body that is not valid JSON");
      expect(error?.message).not.toContain("made-up");
    }
  });
});

describe("runSupabaseScan refuses a malformed credential before any request (GitLab #3890)", () => {
  // Fetch would send the last three, so the refusal is what keeps them out of a header.
  const malformed = [...TWO_LINES, `${parts[0]} ${parts[1]}`, `${parts[0]}\t${parts[1]}`, `${parts[0]}é${parts[1]}`, `${parts[0]}\n`];

  it.each(malformed)("management token %#", async (token) => {
    let requests = 0;
    const fetchImpl: typeof fetch = async () => { requests++; return new Response("{}"); };
    const error = await runSupabaseScan({ projectRef: "ref", managementApiToken: token, fetchImpl }).then(() => undefined, (e: Error) => e);
    expect(error?.message).toMatch(/^managementApiToken holds whitespace/);
    holdsNone(String(error?.message));
    expect(requests).toBe(0);
  });

  it.each(malformed)("GoTrue anon key %#, in local mode too", async (anonKey) => {
    let requests = 0;
    const fetchImpl: typeof fetch = async () => { requests++; return new Response("{}"); };
    for (const target of [{ projectRef: "ref", managementApiToken: "made-up" }, { local: true }]) {
      const error = await runSupabaseScan({ ...target, gotrueProbe: { authUrl: "http://127.0.0.1:9", anonKey }, fetchImpl }).then(() => undefined, (e: Error) => e);
      expect(error?.message).toMatch(/^--gotrue-anon-key holds whitespace/);
    }
    expect(requests).toBe(0);
  });
});

describe("the other sends that carry a credential (GitLab #3890)", () => {
  it.each(TWO_LINES)("the pentest client names the header, not the value %#", async (token) => {
    const client = createLiveClient({ allowDestructive: false, allowNonLocal: false, overrideHeaders: [] });
    const error = await client.send({ method: "GET", url: "http://127.0.0.1:9/", headers: { Authorization: `Bearer ${token}` } }).then(() => undefined, (e: Error) => e);
    expect(error?.message).toContain("its Authorization header holds a line break");
    holdsNone(String(error?.message));
    expect(client.dispatched?.()).toBe(0);
  });

  it.each(TWO_LINES)("a tracker's transport error hides the header fetch quotes %#", async (token) => {
    const error = await trackerFetch(fetch, "http://127.0.0.1:9/", { method: "GET", headers: { Authorization: `Bearer ${token}` } }).then(() => undefined, (e: Error) => e);
    expect(error?.message).toContain("is an invalid header value");
    holdsNone(String(error?.message));
  });

  it("the advisory token is refused, and one with only a trailing line break still works", () => {
    expect(() => githubRequestInit(TWO_LINES[0], GITHUB_API_ORIGIN)).toThrow(/^HARVEY_GITHUB_ADVISORY_TOKEN holds whitespace/);
    expect(githubRequestInit("made-up\n", GITHUB_API_ORIGIN).headers).toHaveProperty("authorization", "Bearer made-up");
  });

  it("headerRefusal refuses what fetch would quote and nothing fetch sends", () => {
    for (const value of ["Bearer made-up", "a=1; b=2", "made-up\n", " \r\n made-up \t", ""]) {
      expect(headerRefusal({ "x-made-up": value })).toBeNull();
      expect(() => new Headers({ "x-made-up": value })).not.toThrow();
    }
    for (const value of ["a\nb", "a\rb", "a\0b", "Bearer \na", "a\nb\n"]) {
      expect(headerRefusal({ "x-made-up": value })).toContain("x-made-up");
      expect(() => new Headers({ "x-made-up": value })).toThrow();
    }
  });
});

import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { detectAppRouterFindings } from "./app-router.js";

// GitLab #3097: the M9 retry and fan-out check reads four shapes it used to name as not assessed: a bound held in a loop body, retry by
// recursion, a cap held in a retry library's options, and a fan-out over a collection the request does not size. Each shape is counted
// from the handlers it read, and a site it could not read to a cap is the only thing the row calls unread. Every case runs the real
// detector over source text; the several-units cases put sites of one run together, in both orders, because a verdict remembered across
// sites (a counter name, a helper, a collection) shows only when more than one is analysed at once.

const RETRY = "M9 — Uncapped retry/fan-out";
const SCOPE = "M9 — Uncapped retry/fan-out — scope";
const ROUTE = "app/api/sync/route.ts";
const URL_ = "https://u.example.com/x";

const run = (files: Record<string, string>): Finding[] => detectAppRouterFindings(Object.entries(files).map(([path, text]) => ({ path, text })));
const reported = (findings: Finding[]): Finding[] => findings.filter((f) => f.taxonomy === RETRY);
const scopeOf = (findings: Finding[]): Finding => {
  const rows = findings.filter((f) => f.taxonomy === SCOPE);
  expect(rows).toHaveLength(1);
  return rows[0]!;
};
const only = (text: string, path = ROUTE): Finding[] => run({ [path]: text });

describe("retry loops: a bound held in the body is read (GitLab #3097)", () => {
  const getWith = (loop: string, prelude = "let attempt = 0;"): string => `export async function GET() {\n  ${prelude}\n  ${loop}\n}\n`;
  const tryCatch = (guard: string): string => `{\n    try {\n      return await fetch("${URL_}");\n    } catch (e) {\n      ${guard}\n    }\n  }`;

  it.each([
    ["a `while (true)` whose catch counts up and throws at a literal", getWith(`while (true) ${tryCatch("attempt += 1; if (attempt >= 3) throw e;")}`)],
    ["a `for (;;)` bounded by a file constant and a `break`", `const MAX = 5;\n${getWith(`for (;;) ${tryCatch("if (++attempt > MAX) break;")}`)}`],
    ["a counter counted down to a literal", getWith(`while (true) ${tryCatch("if (--left <= 0) throw e;")}`, "let left = 4;")],
    ["`while (!done)` with a bound in an `||` test", getWith(`let done = false;\n  while (!done) ${tryCatch("attempt++; if (done || attempt === 4) return null;")}`)],
    ["a counter written `n = n + 1`", getWith(`while (true) ${tryCatch("attempt = attempt + 1; if (attempt >= 6) return null;")}`)],
  ])("does not report %s, and counts it as bounded in the body", (_name, text) => {
    const findings = only(text);
    expect(reported(findings)).toEqual([]);
    expect(scopeOf(findings).evidence).toContain("1 loop read: 0 bounded in the header, 1 bounded in the body");
  });

  // Each of these keeps the loop reported: precision for the new rule means a comparison counts as a bound only when it is a counter
  // against a literal that then leaves the loop.
  it.each([
    ["a success test that leaves the loop is not a bound", getWith(`while (true) {\n    const r = await fetch("${URL_}").catch(() => null);\n    if (r && r.status === 200) break;\n  }`)],
    ["a counter restarted inside the body is not a bound", `export async function GET() {\n  while (true) {\n    let attempt = 0;\n    try { return await fetch("${URL_}"); } catch (e) { attempt += 1; if (attempt >= 3) throw e; }\n  }\n}\n`],
    ["a guard that leaves only a nested loop is not a bound", getWith(`while (true) {\n    try { return await fetch("${URL_}"); } catch (e) {\n      attempt += 1;\n      for (const x of [1]) { if (attempt >= 3) break; }\n    }\n  }`)],
    ["a throw inside a callback leaves the callback, not the loop", getWith(`while (true) {\n    try { return await fetch("${URL_}"); } catch (e) {\n      attempt += 1;\n      [1].forEach(() => { if (attempt >= 3) throw e; });\n    }\n  }`)],
    ["a comparison that leaves while the counter is still low is not a bound", getWith(`while (true) ${tryCatch("attempt += 1; if (attempt < 3) break;")}`)],
    ["an `&&` with another test is not read as a bound", getWith(`while (true) ${tryCatch("attempt += 1; if (attempt >= 3 && e instanceof Error) throw e;")}`)],
    ["a comparison on a name the loop never counts is not a bound", getWith(`while (true) ${tryCatch("if (attempt >= 3) throw e;")}`)],
  ])("still reports a loop where %s", (_name, text) => {
    const findings = only(text);
    expect(reported(findings).map((f) => f.title)).toEqual(["Retry loop with no attempt cap in a route/edge handler"]);
    expect(scopeOf(findings).evidence).toContain("1 loop read: 0 bounded in the header, 0 bounded in the body");
  });

  it("reports a loop whose body compares a counter with a value it cannot resolve, and says so in the finding and the row", () => {
    const findings = only(`export async function POST(request: Request) {\n  const { limit } = await request.json();\n  let attempt = 0;\n  while (true) {\n    try { return await fetch("${URL_}"); } catch (e) { attempt += 1; if (attempt >= limit) throw e; }\n  }\n}\n`);
    expect(reported(findings)[0]?.evidence).toContain("cannot resolve to a literal");
    expect(scopeOf(findings).evidence).toContain("1 of them compare a counter with a value this pass does not resolve");
  });

  it("keeps each loop's own verdict when several share one counter name, in either order", () => {
    const capped = `async function a() {\n  let attempt = 0;\n  while (true) ${tryCatch("attempt += 1; if (attempt >= 3) throw e;")}\n}\n`;
    const open = `async function b() {\n  let attempt = 0;\n  while (true) ${tryCatch("attempt += 1;")}\n}\n`;
    const header = `async function c() {\n  for (let i = 0; i < 3; i++) {\n    try { return await fetch("${URL_}"); } catch (e) {}\n  }\n}\n`;
    for (const text of [`${capped}${open}${header}export async function GET() { return [a(), b(), c()]; }\n`, `${header}${open}${capped}export async function GET() { return [a(), b(), c()]; }\n`]) {
      const findings = only(text);
      expect(reported(findings)).toHaveLength(1);
      expect(scopeOf(findings).evidence).toContain("3 loops read: 1 bounded in the header, 1 bounded in the body");
      expect(scopeOf(findings).evidence).toContain("1 reported above as uncapped");
    }
  });
});

describe("retry by recursion (GitLab #3097)", () => {
  const recursiveCatch = `async function fetchWithRetry(url: string): Promise<Response> {\n  try {\n    return await fetch(url);\n  } catch {\n    return fetchWithRetry(url);\n  }\n}\nexport async function GET() {\n  return fetchWithRetry("${URL_}");\n}\n`;

  it("reports a helper that calls itself from its catch block, at the self-call, with the evidence line", () => {
    const findings = only(recursiveCatch);
    const hits = reported(findings);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ title: "Retry by recursion with no attempt cap, reached from a route/edge handler", severity: "Medium", category: "Performance", location: `${ROUTE}:5` });
    expect(hits[0]?.evidence).toContain("`fetchWithRetry(url)` calls its own function again from a `catch` block");
    expect(scopeOf(findings).evidence).toContain("(2) Retry by recursion (a function that calls itself): 1 self-call read: 0 not on any failure path");
    expect(scopeOf(findings).evidence).toContain("1 reported above (nothing the call passes on changes");
  });

  it.each([
    ["a `.catch(…)` callback", `function go(url: string): Promise<Response> {\n  return fetch(url).catch(() => go(url));\n}\nexport async function GET() { return go("${URL_}"); }\n`, "a `.catch(…)` callback"],
    ["a non-ok response", `async function poll(url: string): Promise<unknown> {\n  const res = await fetch(url);\n  if (!res.ok) {\n    return poll(url);\n  }\n  return res.json();\n}\nexport async function GET() { return poll("${URL_}"); }\n`, "the branch of a failure test"],
    ["a 5xx status", `async function poll(url: string): Promise<unknown> {\n  const res = await fetch(url);\n  if (res.status >= 500) return poll(url);\n  return res.json();\n}\nexport async function GET() { return poll("${URL_}"); }\n`, "the branch of a failure test"],
    ["a backoff timer", `function again(url: string) {\n  return fetch(url).catch(() => new Promise((resolve) => setTimeout(() => resolve(again(url)), 500)));\n}\nexport async function GET() { return again("${URL_}"); }\n`, "a `.catch(…)` callback"],
    ["a method called through this", `class Client {\n  async send(url: string): Promise<Response> {\n    try { return await fetch(url); } catch { return this.send(url); }\n  }\n}\nexport async function GET() { return new Client().send("${URL_}"); }\n`, "a `catch` block"],
  ])("reports recursion from %s", (_name, text, where) => {
    const hits = reported(only(text));
    expect(hits).toHaveLength(1);
    expect(hits[0]?.title).toMatch(/^Retry by recursion/);
    expect(hits[0]?.evidence).toContain(where);
  });

  it.each([
    ["a depth argument compared with a literal", `async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= 3) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send("${URL_}"); }\n`],
    ["a depth argument compared with a file constant, written on the left", `const MAX_TRIES = 4;\nasync function send(url: string, attempt = 0): Promise<Response> {\n  if (MAX_TRIES <= attempt) throw new Error("gave up");\n  try { return await fetch(url); } catch { return send(url, attempt + 1); }\n}\nexport async function GET() { return send("${URL_}"); }\n`],
    ["a count handed down", `async function send(url: string, retries = 3): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok) {\n    if (retries <= 0) return res;\n    return send(url, retries - 1);\n  }\n  return res;\n}\nexport async function GET() { return send("${URL_}"); }\n`],
  ])("counts recursion with %s as bounded, and reports nothing", (_name, text) => {
    const findings = only(text);
    expect(reported(findings)).toEqual([]);
    expect(scopeOf(findings).evidence).toContain("1 bounded (a counter, option or flag");
    expect(scopeOf(findings).evidence).toContain("0 reported above");
  });

  it("counts a recursion bounded by a value it cannot resolve as not read, without reporting it", () => {
    const findings = only(`async function send(url: string, attempt = 0, max = 3): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= max) throw e;\n    return send(url, attempt + 1, max);\n  }\n}\nexport async function GET() { return send("${URL_}"); }\n`);
    expect(reported(findings)).toEqual([]);
    expect(scopeOf(findings).coverageClass).toBe("core-not-run");
    expect(scopeOf(findings).evidence).toContain("1 not decided (a value changes between attempts but its bound was not established");
  });

  // The shapes a precise rule must keep silent: a recursion is a retry only where it runs because an outbound call failed.
  it.each([
    ["a recursive walk that fetches each node", `async function crawl(node: { url: string; children: unknown[] }): Promise<void> {\n  await fetch(node.url);\n  for (const child of node.children as any[]) await crawl(child);\n}\nexport async function GET() { await crawl({ url: "${URL_}", children: [] }); return new Response("ok"); }\n`],
    ["pagination that recurses after a successful response", `async function all(url: string, acc: unknown[] = []): Promise<unknown[]> {\n  const res = await fetch(url);\n  if (!res.ok) throw new Error("bad");\n  const body = await res.json();\n  if (body.next) {\n    return all(body.next, [...acc, ...body.items]);\n  }\n  return acc;\n}\nexport async function GET() { return Response.json(await all("${URL_}")); }\n`],
    ["a recursion that sits beside the catch, not in it", `async function walk(url: string, depth: number): Promise<void> {\n  try { await fetch(url); } catch {}\n  if (depth > 0) await walk(url, depth - 1);\n}\nexport async function GET() { await walk("${URL_}", 2); return new Response("ok"); }\n`],
  ])("does not report %s", (_name, text) => {
    const findings = only(text);
    expect(reported(findings)).toEqual([]);
    expect(scopeOf(findings).evidence).toMatch(/Retry by recursion \(a function that calls itself\): 1 self-call read: 1 not on any failure path/);
  });

  it("counts a catch that recurses in a function making no recognised outbound call as not read as a retry, not as an ordinary recursion", () => {
    const fs = only(`function parse(text: string): unknown {\n  try { return JSON.parse(text); } catch { return parse(text.trim()); }\n}\nexport async function GET() { return Response.json(parse("{}")); }\n`);
    expect(reported(fs)).toEqual([]);
    expect(scopeOf(fs).evidence).toContain("1 self-call read: 0 not on any failure path");
    expect(scopeOf(fs).evidence).toContain("1 not decided");
    expect(scopeOf(fs).coverageClass).toBe("core-not-run");
  });

  it("states none found among the kinds read when the handlers hold no self-call", () => {
    expect(scopeOf(only(`export async function GET() { return new Response("ok"); }\n`)).evidence).toContain("(2) Retry by recursion (a function that calls itself): none found among the kinds read");
  });

  it("reaches a helper the handler imports by name, reports it once for two handlers, and leaves an unimported helper alone", () => {
    const helper = `export async function sendWithRetry(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return sendWithRetry(url); }\n}\nexport async function neverImported(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return neverImported(url); }\n}\n`;
    const handler = (name: string) => `import { sendWithRetry } from "../../../lib/http";\nexport async function GET() { return sendWithRetry("${URL_}"); }\n// ${name}\n`;
    for (const files of [
      { "app/api/a/route.ts": handler("a"), "app/api/b/route.ts": handler("b"), "lib/http.ts": helper },
      { "lib/http.ts": helper, "app/api/b/route.ts": handler("b"), "app/api/a/route.ts": handler("a") },
    ]) {
      const findings = run(files);
      const hits = reported(findings);
      expect(hits).toHaveLength(1);
      expect(hits[0]?.location).toBe("lib/http.ts:2");
      expect(scopeOf(findings).evidence).toContain("1 self-call read");
    }
    // The same helper with no handler importing it is not reached.
    const unreached = run({ "app/api/a/route.ts": `export async function GET() { return new Response("ok"); }\n`, "lib/http.ts": helper });
    expect(reported(unreached)).toEqual([]);
  });
});

describe("retry and concurrency libraries: a literal cap in the options is read (GitLab #3097)", () => {
  const scoped = (text: string): { findings: Finding[]; row: Finding } => {
    const findings = only(text);
    return { findings, row: scopeOf(findings) };
  };

  it.each([
    ["p-retry with a literal", `import pRetry from "p-retry";\nexport async function GET() { return pRetry(() => fetch("${URL_}"), { retries: 3 }); }\n`],
    ["p-retry with its options held in a constant of the file", `import pRetry from "p-retry";\nconst OPTIONS = { retries: 2, minTimeout: 100 };\nexport async function GET() { return pRetry(() => fetch("${URL_}"), OPTIONS); }\n`],
    ["async-retry with a file constant", `import retry from "async-retry";\nconst TRIES = 4;\nexport async function GET() { return retry(() => fetch("${URL_}"), { retries: TRIES }); }\n`],
    ["exponential-backoff", `import { backOff } from "exponential-backoff";\nexport async function GET() { return backOff(() => fetch("${URL_}"), { numOfAttempts: 5 }); }\n`],
    ["cockatiel's options object", `import { retry, handleAll } from "cockatiel";\nexport async function GET() { return retry(handleAll, { maxAttempts: 3 }).execute(() => fetch("${URL_}")); }\n`],
    ["cockatiel's fluent chain", `import { Policy } from "cockatiel";\nexport async function GET() { return Policy.handleAll().retry().attempts(3).execute(() => fetch("${URL_}")); }\n`],
    ["axios-retry", `import axios from "axios";\nimport axiosRetry from "axios-retry";\nconst client = axios.create();\naxiosRetry(client, { retries: 3 });\nexport async function GET() { return Response.json(await client.get("${URL_}")); }\n`],
    ["a required p-retry", `const pRetry = require("p-retry");\nexport async function GET() { return pRetry(() => fetch("${URL_}"), { retries: 3 }); }\n`],
  ])("reads the literal cap of %s", (_name, text) => {
    const { findings, row } = scoped(text);
    expect(reported(findings)).toEqual([]);
    expect(row.evidence).toContain("1 retry-library call (1 state a literal cap in their options, 0 state none this pass can read)");
    expect(row.coverageClass).toBe("method-limit");
  });

  it.each([
    ["no options at all", `import pRetry from "p-retry";\nexport async function GET() { return pRetry(() => fetch("${URL_}")); }\n`],
    ["a count that comes from a parameter", `import pRetry from "p-retry";\nexport async function GET(request: Request, maxRetries = 3) { return pRetry(() => fetch("${URL_}"), { retries: maxRetries }); }\n`],
    ["options held in an object the file does not declare", `import pRetry from "p-retry";\nimport { options } from "./config";\nexport async function GET() { return pRetry(() => fetch("${URL_}"), options); }\n`],
    ["options with a spread and no literal cap", `import pRetry from "p-retry";\nconst base = { retries: 3 };\nexport async function GET() { return pRetry(() => fetch("${URL_}"), { ...base, minTimeout: 1 }); }\n`],
    ["a key that is not a cap", `import pRetry from "p-retry";\nexport async function GET() { return pRetry(() => fetch("${URL_}"), { minTimeout: 100 }); }\n`],
  ])("counts a library call with %s as a call with no readable cap", (_name, text) => {
    const { row } = scoped(text);
    expect(row.evidence).toContain("1 retry-library call (0 state a literal cap in their options, 1 state none this pass can read)");
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.title).toContain("1 site not read to a cap");
  });

  it("counts a library used as a value, and ignores a library name that starts nothing", () => {
    const value = scoped(`import pRetry from "p-retry";\nexport async function GET() { return new Response(String(pRetry)); }\n`).row;
    expect(value.evidence).toContain("and 1 use of such a library other than a call");
    expect(value.coverageClass).toBe("core-not-run");
    const unused = scoped(`import pRetry, { AbortError } from "p-retry";\nexport async function GET() { throw new AbortError("stop"); }\n`).row;
    expect(unused.evidence).toContain("(3) Retry and concurrency libraries: none found among the kinds read");
    expect(unused.coverageClass).toBe("method-limit");
  });

  it("reads a limiter's literal concurrency, and says a limiter bounds simultaneous calls, not attempts", () => {
    const literal = scoped(`import pLimit from "p-limit";\nimport Bottleneck from "bottleneck";\nconst limit = pLimit(5);\nconst b = new Bottleneck({ maxConcurrent: 3 });\nexport async function GET() { return Response.json([limit, b].length); }\n`).row;
    expect(literal.evidence).toContain("2 concurrency-limiter calls (2 state a literal concurrency, 0 state none this pass can read; a limiter bounds simultaneous calls, not attempts)");
    expect(literal.coverageClass).toBe("method-limit");
    const open = scoped(`import pLimit from "p-limit";\nexport async function GET(request: Request, n = 2) { return Response.json(pLimit(n)); }\n`).row;
    expect(open.evidence).toContain("1 concurrency-limiter call (0 state a literal concurrency, 1 state none this pass can read");
    expect(open.coverageClass).toBe("core-not-run");
  });

  it("counts every call when several are read together, in either order", () => {
    const good = `await pRetry(() => fetch("${URL_}"), { retries: 3 });`;
    const bad = `await pRetry(() => fetch("${URL_}"), { retries: n });`;
    for (const body of [`${good}\n  ${bad}`, `${bad}\n  ${good}`]) {
      const { row } = scoped(`import pRetry from "p-retry";\nexport async function GET(request: Request, n = 3) {\n  ${body}\n  return new Response("ok");\n}\n`);
      expect(row.evidence).toContain("2 retry-library calls (1 state a literal cap in their options, 1 state none this pass can read)");
    }
  });
});

describe("fan-out over a collection the request does not size (GitLab #3097)", () => {
  const handler = (decl: string, mapped: string): string => `export async function POST(request: Request) {\n  const { ids, limit } = await request.json();\n  ${decl}\n  const out = await Promise.all(${mapped}.map((x) => fetch("${URL_}" + x)));\n  return Response.json(out.length);\n}\n`;

  it.each([
    ["a literal slice of a request collection", handler("", "ids.slice(0, 20)")],
    ["a negative literal slice", handler("", "ids.slice(-5)")],
    ["a slice bounded by a file constant", `const MAX = 10;\n${handler("", "ids.slice(0, MAX)")}`],
    ["a slice bounded by Math.min with a literal", handler("", "ids.slice(0, Math.min(limit, 50))")],
    ["an array literal", handler(`const targets = ["a", "b", "c"];`, "targets")],
    ["a read that asks for at most N rows", handler(`const { data: rows } = await supabase.from("jobs").select("id").limit(10);`, "rows")],
    ["a Prisma read with a literal take", handler(`const rows = await prisma.job.findMany({ take: 25 });`, "rows")],
    ["a request collection cut to a literal where it is declared", handler(`const picked = ids.slice(0, 8);`, "picked")],
  ])("reads %s as bounded and reports nothing", (_name, text) => {
    const findings = only(text);
    expect(reported(findings)).toEqual([]);
    expect(scopeOf(findings).evidence).toContain("1 site read: 1 over a collection that is itself bounded");
    expect(scopeOf(findings).coverageClass).toBe("method-limit");
  });

  it.each([
    ["a slice whose size the request chooses", handler("", "ids.slice(0, limit)")],
    ["a slice that only skips elements", handler("", "ids.slice(10)")],
  ])("counts %s as a bound it cannot resolve: not reported, and not read", (_name, text) => {
    const findings = only(text);
    expect(reported(findings)).toEqual([]);
    expect(scopeOf(findings).evidence).toContain("1 cut by a slice whose size this pass does not resolve");
    expect(scopeOf(findings).coverageClass).toBe("core-not-run");
  });

  it("reports a fan-out over the request's own collection, as before", () => {
    const findings = only(handler("", "ids"));
    expect(reported(findings).map((f) => f.title)).toEqual(["Request-sized fan-out of outbound calls in a route/edge handler"]);
    expect(scopeOf(findings).evidence).toContain("1 reported above over a collection that comes from the request");
  });

  it("counts a database read without a limit, and one declared elsewhere, as not read: the row stays partial (GitLab#3097 review R1-4)", () => {
    const server = only(handler(`const { data: rows } = await supabase.from("jobs").select("id");`, "rows"));
    expect(scopeOf(server).evidence).toContain("1 over a collection with no literal bound that is not the request's");
    expect(scopeOf(server).coverageClass).toBe("core-not-run");
    const elsewhere = only(`import { urls } from "./urls";\nexport async function GET() {\n  await Promise.all(urls.map((u) => fetch(u)));\n  return new Response("ok");\n}\n`);
    expect(scopeOf(elsewhere).evidence).toContain("1 over a collection declared outside the scope read");
    expect(scopeOf(elsewhere).coverageClass).toBe("core-not-run");
  });

  it("keeps each site's own verdict when several fan-outs are read together, in either order", () => {
    const capped = `await Promise.all(ids.slice(0, 5).map((x) => fetch("${URL_}" + x)));`;
    const open = `await Promise.all(ids.map((x) => fetch("${URL_}" + x)));`;
    const server = `await Promise.all(rows.map((x) => fetch("${URL_}" + x.id)));`;
    for (const body of [[capped, open, server], [server, open, capped], [open, capped, server]]) {
      const findings = only(`export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const { data: rows } = await supabase.from("jobs").select("id");\n  ${body.join("\n  ")}\n  return new Response("ok");\n}\n`);
      expect(reported(findings)).toHaveLength(1);
      const evidence = scopeOf(findings).evidence;
      expect(evidence).toContain("3 sites read: 1 over a collection that is itself bounded");
      expect(evidence).toContain("1 reported above over a collection that comes from the request");
      expect(evidence).toContain("1 over a collection with no literal bound that is not the request's");
    }
  });
});

describe("the row says what it counted, and only what it did not read (GitLab #3097, #3104)", () => {
  const states: Array<[string, string, "core-not-run" | "method-limit"]> = [
    ["nothing present", `export async function GET() { return new Response("ok"); }\n`, "method-limit"],
    ["every counted site decided", `import pRetry from "p-retry";\nexport async function GET() {\n  await pRetry(() => fetch("${URL_}"), { retries: 3 });\n  return new Response("ok");\n}\n`, "method-limit"],
    ["a library call with no readable cap", `import pRetry from "p-retry";\nexport async function GET() { return pRetry(() => fetch("${URL_}")); }\n`, "core-not-run"],
    ["a library used as a value", `import pRetry from "p-retry";\nexport async function GET() { return new Response(String(pRetry)); }\n`, "core-not-run"],
    ["a limiter with no readable concurrency", `import pLimit from "p-limit";\nexport async function GET(request: Request, n = 2) { return Response.json(pLimit(n)); }\n`, "core-not-run"],
    ["a recursion bound that did not resolve", `async function s(u: string, a = 0, m = 3): Promise<Response> {\n  try { return await fetch(u); } catch (e) { if (a >= m) throw e; return s(u, a + 1, m); }\n}\nexport async function GET() { return s("${URL_}"); }\n`, "core-not-run"],
    ["a slice bound that did not resolve", `export async function POST(request: Request) {\n  const { ids, n } = await request.json();\n  await Promise.all(ids.slice(0, n).map((x) => fetch("${URL_}" + x)));\n  return new Response("ok");\n}\n`, "core-not-run"],
    ["a collection declared elsewhere", `import { urls } from "./urls";\nexport async function GET() {\n  await Promise.all(urls.map((u) => fetch(u)));\n  return new Response("ok");\n}\n`, "core-not-run"],
  ];

  it.each(states)("%s: the class is read from the counts, and the title and impact agree with it", (_name, text, cls) => {
    const row = scopeOf(only(text));
    expect(row.coverageClass).toBe(cls);
    const wording = `${row.title} ${row.impact}`;
    if (cls === "core-not-run") {
      expect(row.title).toMatch(/^M9 partially assessed — uncapped retry\/fan-out \(\d+ sites? not read to a cap in \d+ route\/edge handlers?\)$/);
      expect(row.impact).toContain("partially assessed");
      expect(row.evidence).toMatch(/Not read to a cap on this target: \d+ sites?/);
    } else {
      expect(row.title).toMatch(/^M9 uncapped retry\/fan-out — \d+ route\/edge handlers? read, (no retry\/fan-out site of the kinds read was found|\d+ retry\/fan-out sites? decided)$/);
      expect(wording).not.toMatch(/partially assessed|not fully assessed|NOT fully|not read to a cap/i);
      expect(row.evidence).toContain("Every site this pass counted was decided: none was left unread.");
    }
  });

  it("never reads a population that is zero as a gap: each count of zero is stated as none found among the kinds read", () => {
    const evidence = scopeOf(only(`export async function GET() { return new Response("ok"); }\n`)).evidence;
    for (const shape of ["(1) Retry loops", "(2) Retry by recursion", "(3) Retry and concurrency libraries", "(4) `Promise.all` fan-out"]) {
      expect(evidence).toMatch(new RegExp(`${shape.replace(/[()`]/g, "\\$&")}[^:]*: none found among the kinds read`));
    }
  });

  it("emits no row on a target with no route/edge handler", () => {
    expect(run({ "lib/util.ts": "export const x = 1;\n" }).some((f) => f.taxonomy === SCOPE)).toBe(false);
  });
});

import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { detectAppRouterFindings } from "./app-router.js";

// GitLab #3097, review round 1 of the pull request (findings 163-R1-1 to 163-R1-6). The reviewer's base-against-head cases are the regression
// set: each is a handler (and sometimes a helper file) run through the real detector. The rule for every case is the one the review set:
// report only what the code positively establishes, never lose a finding the base delivers, and when the reader is unsure count the site as
// not read (the row is `core-not-run`, as the base had it) rather than clearing it or flagging it.

const RETRY = "M9 — Uncapped retry/fan-out";
const SCOPE = "M9 — Uncapped retry/fan-out — scope";
const run = (files: Record<string, string>): Finding[] => detectAppRouterFindings(Object.entries(files).map(([path, text]) => ({ path, text })));
const reported = (fs: Finding[]): Finding[] => fs.filter((f) => f.taxonomy === RETRY);
const row = (fs: Finding[]): Finding => fs.find((f) => f.taxonomy === SCOPE)!;

type Files = Record<string, string>;

// Recursion that is bounded in a form other than "stop when the counter passes the limit". Each is capped: no finding and the row stays assessed.
const BOUNDED_RECURSION: Array<[string, Files]> = [
  ["N1 continue form `if (retries > 0) return send(url, retries - 1)`", {
  "app/api/sync/route.ts": "async function send(url: string, retries = 3): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (retries > 0) { await new Promise((r) => setTimeout(r, 500)); return send(url, retries - 1); }\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N2 continue form against a file constant", {
  "app/api/sync/route.ts": "const MAX_RETRIES = 3;\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt < MAX_RETRIES) return send(url, attempt + 1);\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N3 falsy exit `if (!retries) throw`", {
  "app/api/sync/route.ts": "async function send(url: string, retries = 3): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (!retries) throw e;\n    return send(url, retries - 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N4 destructured option `{ attempt: attempt + 1 }`", {
  "app/api/sync/route.ts": "async function send(url: string, { attempt = 0 }: { attempt?: number } = {}): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= 3) throw e;\n    return send(url, { attempt: attempt + 1 });\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N5 options object `opts.retries - 1`", {
  "app/api/sync/route.ts": "async function send(url: string, opts = { retries: 3 }): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok) {\n    if (opts.retries <= 0) return res;\n    return send(url, { ...opts, retries: opts.retries - 1 });\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N6 once-only retry behind a boolean flag (token refresh)", {
  "app/api/sync/route.ts": "async function send(url: string, retried = false): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status === 401) {\n    if (retried) return res;\n    await fetch(\"https://api.example.com/x/refresh\", { method: \"POST\" });\n    return send(url, true);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N8 `!res.ok && attempt < 5`", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok && attempt < 5) {\n    await new Promise((r) => setTimeout(r, Math.min(2 ** attempt * 100, 5000)));\n    return send(url, attempt + 1);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N9 ternary `n < 3 ? send(url, n + 1) : res`", {
  "app/api/sync/route.ts": "async function send(url: string, n = 0): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status >= 500) return n < 3 ? send(url, n + 1) : res;\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N14 `if (attempt <= 3) return send(url, attempt + 1)`", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 1): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt <= 3) { return send(url, attempt + 1); }\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N15 class method `this.request(url, retries - 1)`", {
  "app/api/sync/route.ts": "class Client {\n  async request(url: string, retries = 2): Promise<Response> {\n    try { return await fetch(url); } catch (e) {\n      if (retries > 0) return this.request(url, retries - 1);\n      throw e;\n    }\n  }\n}\nexport async function GET() { return new Client().request(\"https://api.example.com/x\"); }\n"
}],
];

// Recursion that changes a value between attempts whose bound is not established: not reported, counted as not read (`core-not-run`).
const UNDECIDED_RECURSION: Array<[string, Files]> = [
  ["N7 exit form against an imported value", {
  "app/api/sync/route.ts": "import { config } from \"@/lib/config\";\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= config.maxRetries) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N7b continue form against an imported value", {
  "app/api/sync/route.ts": "import { config } from \"@/lib/config\";\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt < config.maxRetries) return send(url, attempt + 1);\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N13 polling after an `error` read from a parsed body", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<void> {\n  const { error } = await fetch(url).then((r) => r.json());\n  if (error) { await new Promise((r) => setTimeout(r, 60000)); return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["P3 counter compared in the wrong direction", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt < 0) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
];

// Recursion that is not a retry: nothing to report and nothing to leave unread.
const NOT_A_RETRY: Array<[string, Files]> = [
  ["N10 pagination after a successful response", {
  "app/api/sync/route.ts": "async function send(url: string, acc: unknown[] = []): Promise<unknown[]> {\n  const res = await fetch(url);\n  if (!res.ok) throw new Error(\"bad\");\n  const body = await res.json();\n  if (body.next) return send(body.next, [...acc, ...body.items]);\n  return [...acc, ...body.items];\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N11 tree walk, errors logged", {
  "app/api/sync/route.ts": "async function send(url: string, depth = 0): Promise<void> {\n  let kids: string[] = [];\n  try { kids = await (await fetch(url)).json(); } catch (err) { console.error(err); return; }\n  for (const k of kids) await send(k, depth + 1);\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["N12 pagination after a `.catch` that swallows", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<void> {\n  const body = await fetch(url).then((r) => r.json()).catch(() => null);\n  if (body?.next) await send(body.next);\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
];

// Recursion nothing bounds, on a failure path that is established: reported.
const UNBOUNDED_RECURSION: Array<[string, Files]> = [
  ["P1 catch recurses with nothing passed on", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["P2 arrow function, `.catch` recurses", {
  "app/api/sync/route.ts": "const send = (url: string): Promise<Response> => fetch(url).catch(() => send(url));\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["P5 helper imported by name", {
  "app/api/sync/route.ts": "import { send } from \"../../../lib/send\";\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n",
  "lib/send.ts": "export async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return send(url); }\n}\n"
}],
  ["P6 recursion through a timer in the catch", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<void> {\n  try { await fetch(url); } catch { setTimeout(() => send(url), 1000); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
];
const UNBOUNDED_RECURSION_ON_STATUS: Array<[string, Files]> = [
  ["M1 `!res.ok && res.status === 429`", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok && res.status === 429) { await new Promise((r) => setTimeout(r, 1000)); return send(url); }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["M2 `res.status === 429`", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status === 429) return send(url);\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["M3 a database `error`", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<unknown> {\n  const { data, error } = await supabase.from(\"jobs\").select(\"*\");\n  if (error) return send(url);\n  return data;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
];

// Loop counters that do not cap the loop: reported as the base reports them.
const NOT_A_CAP: Array<[string, Files]> = [
  ["L1 progress counter moves only on success; catch retries forever", {
  "app/api/sync/route.ts": "export async function GET() {\n  let page = 0;\n  while (true) {\n    try {\n      const res = await fetch(\"https://api.example.com/x?page=\" + page);\n      page++;\n      if (page >= 10) break;\n    } catch { await new Promise((r) => setTimeout(r, 1000)); }\n  }\n  return new Response(\"ok\");\n}\n"
}],
  ["L2 += success-side total, while(true)", {
  "app/api/sync/route.ts": "export async function GET() {\n  let fetched = 0;\n  while (true) {\n    try {\n      const r = await fetch(\"https://api.example.com/x\");\n      const d = await r.json();\n      fetched += d.items.length;\n      if (fetched >= 1000) break;\n    } catch (e) { console.error(e); }\n  }\n  return new Response(\"ok\");\n}\n"
}],
  ["L3 counter incremented in success branch, compared in catch", {
  "app/api/sync/route.ts": "export async function GET() {\n  let n = 0;\n  while (true) {\n    try { await fetch(\"https://api.example.com/x\"); n++; } catch (e) { if (n > 3) throw e; }\n  }\n}\n"
}],
  ["L4 bound Number.MAX_SAFE_INTEGER", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= Number.MAX_SAFE_INTEGER) throw e; }\n  }\n}\n"
}],
  ["L5 bound Infinity const", {
  "app/api/sync/route.ts": "const MAX = Infinity;\nexport async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= MAX) throw e; }\n  }\n}\n"
}],
  ["L6 bound huge literal 1e12", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 1e12) throw e; }\n  }\n}\n"
}],
  ["L7 counter reset in catch then compared", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) { attempt = 0; await new Promise((r) => setTimeout(r, 60000)); } if (attempt > 99) break; }\n  }\n}\n"
}],
  ["L8 counter reset in body by assignment each pass", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt = 0;\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) throw e; }\n  }\n}\n"
}],
  ["L9 unreachable break (after continue)", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) { continue; break; } }\n  }\n}\n"
}],
  ["L10 return only in a nested condition of the guard", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  const forever = true;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) { if (!forever) throw e; } }\n  }\n}\n"
}],
  ["L11 >= wrong direction on a countdown", {
  "app/api/sync/route.ts": "export async function GET() {\n  let left = 3;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { left--; if (left >= 5) throw e; }\n  }\n}\n"
}],
  ["L12 counter moves both ways (in try ++, catch --)", {
  "app/api/sync/route.ts": "export async function GET() {\n  let n = 0;\n  while (true) {\n    try { await fetch(\"https://api.example.com/x\"); n++; if (n >= 5) break; } catch (e) { n--; }\n  }\n}\n"
}],
  ["L13 for loop over items, inner retry with counter as for-of index", {
  "app/api/sync/route.ts": "export async function GET() {\n  const items = [1,2,3];\n  let i = 0;\n  while (true) {\n    try { await fetch(\"https://api.example.com/x\" + items[i]); i++; if (i === items.length) break; } catch {}\n  }\n}\n"
}],
];

describe("recursion: a bound in any of its forms is read, and only an established absence of one is reported (163-R1-1)", () => {
  it.each(BOUNDED_RECURSION)("%s: no finding, counted as bounded", (_name, files) => {
    const fs = run(files);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).coverageClass).toBe("method-limit");
    expect(row(fs).evidence).toContain("1 bounded (a counter, option or flag");
  });

  it.each(UNDECIDED_RECURSION)("%s: no finding, counted as not read", (_name, files) => {
    const fs = run(files);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).coverageClass).toBe("core-not-run");
    expect(row(fs).evidence).toContain("1 not decided");
  });

  it.each(NOT_A_RETRY)("%s: no finding, read as an ordinary recursion", (_name, files) => {
    const fs = run(files);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 not on any failure path");
  });

  it.each([...UNBOUNDED_RECURSION, ...UNBOUNDED_RECURSION_ON_STATUS])("%s: reported, and the text says what was established", (_name, files) => {
    const fs = run(files);
    const hits = reported(fs);
    expect(hits).toHaveLength(1);
    expect(hits[0]!.title).toMatch(/^Retry by recursion/);
    expect(hits[0]!.evidence).toContain("nothing the call passes on changes between attempts");
    expect(hits[0]!.evidence).not.toContain("is compared with a literal");
  });

  it("reads several recursive helpers of one file together, in either order, each by its own bound", () => {
    const bounded = `async function a(url: string, retries = 3): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (retries > 0) return a(url, retries - 1);\n    throw e;\n  }\n}\n`;
    const open = `async function b(url: string, retries = 3): Promise<Response> {\n  try { return await fetch(url); } catch { return b(url); }\n}\n`;
    const undecided = `async function c(url: string, retries = 3, max = 5): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (retries < max) return c(url, retries + 1, max);\n    throw e;\n  }\n}\n`;
    const tail = `export async function GET() { return [a("u"), b("u"), c("u")]; }\n`;
    for (const order of [[bounded, open, undecided], [undecided, open, bounded], [open, undecided, bounded]]) {
      const fs = run({ "app/api/sync/route.ts": order.join("") + tail });
      expect(reported(fs)).toHaveLength(1);
      expect(row(fs).evidence).toContain("3 self-calls read: 0 not on any failure path");
      expect(row(fs).evidence).toContain("1 bounded");
      expect(row(fs).evidence).toContain("1 not decided");
      expect(row(fs).coverageClass).toBe("core-not-run");
    }
  });
});

describe("loops: a body-side counter caps the loop only when it counts every failed pass (163-R1-2)", () => {
  it.each(NOT_A_CAP)("%s: reported as the base reports it", (_name, files) => {
    const fs = run(files);
    expect(reported(fs).map((f) => f.title)).toEqual(["Retry loop with no attempt cap in a route/edge handler"]);
    expect(row(fs).evidence).toContain("0 bounded in the body");
  });

  it("still reads the genuine body cap as a cap", () => {
    const fs = run(LOOP_CAPPED);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 bounded in the body");
  });

  it("holds each loop to its own counter when several share a name, in either order", () => {
    const good = `async function a() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch("https://u.example.com/x"); } catch (e) { attempt++; if (attempt >= 3) throw e; }\n  }\n}\n`;
    const bad = `async function b() {\n  let attempt = 0;\n  while (true) {\n    try { await fetch("https://u.example.com/x"); attempt++; if (attempt >= 3) break; } catch {}\n  }\n}\n`;
    const tail = `export async function GET() { return [a(), b()]; }\n`;
    for (const order of [[good, bad], [bad, good]]) {
      const fs = run({ "app/api/sync/route.ts": order.join("") + tail });
      expect(reported(fs)).toHaveLength(1);
      expect(row(fs).evidence).toContain("2 loops read: 0 bounded in the header, 1 bounded in the body");
    }
  });
});

const LOOP_CAPPED: Files = {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) throw e; }\n  }\n}\n"
};

describe("fan-out: a collection is bounded only when it is itself the bounded value (163-R1-3, 163-R1-4)", () => {
  const F = (id: string): Files => FAN[id]!;
  it.each(["F2", "F3", "F4"])("%s: a request-sized collection is still reported", (id) => {
    const fs = run(F(id));
    expect(reported(fs).map((f) => f.title)).toEqual(["Request-sized fan-out of outbound calls in a route/edge handler"]);
  });

  it.each(["F1", "F5", "F6"])("%s: not reported, and the site is counted as not read (the row stays partial)", (id) => {
    const fs = run(F(id));
    expect(reported(fs)).toEqual([]);
    expect(row(fs).coverageClass).toBe("core-not-run");
  });

  it("does not take a bound from a limit on some other call, a copy, a set or a filter", () => {
    const text = (decl: string) => ({ "app/api/sync/route.ts": `export async function POST(request: Request) {\n  const body = await request.json();\n  ${decl}\n  await Promise.all(items.map((x: string) => fetch("https://u.example.com/" + x)));\n  return new Response("ok");\n}\n` });
    for (const decl of ["const items = [...body.ids];", "const items = Array.from(body.ids);", "const items = body.ids.filter((x: string) => x);"]) {
      const fs = run(text(decl));
      expect(row(fs).evidence, decl).not.toContain("1 over a collection that is itself bounded");
    }
    // The same shapes over a collection that IS bounded stay bounded.
    for (const decl of ["const items = [...[\"a\", \"b\"]];", "const items = body.ids.slice(0, 5).filter((x: string) => x);", "const items = Array.from(new Set(body.ids.slice(0, 5)));"]) {
      const fs = run(text(decl));
      expect(reported(fs), decl).toEqual([]);
      expect(row(fs).evidence, decl).toContain("1 over a collection that is itself bounded");
    }
  });

  it("resolves a name by scope: a fixed list of the same name in another function is not the bound", () => {
    expect(reported(run(F("F3")))).toHaveLength(1);
    const own = `export async function POST() {\n  const ids = ["a", "b"];\n  await Promise.all(ids.map((x) => fetch("https://u.example.com/" + x)));\n  return new Response("ok");\n}\nfunction other(request: Request) { const { ids } = request as any; return ids; }\n`;
    const fs = run({ "app/api/sync/route.ts": own });
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 over a collection that is itself bounded");
  });

  it("keeps a library call that states its cap readable, and one that does not unread", () => {
    expect(row(run(F("F8"))).coverageClass).toBe("method-limit");
    expect(row(run(F("F7"))).coverageClass).toBe("core-not-run");
  });
});

const FAN: Record<string, Files> = {
  "F1": {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const unique = [...new Set(ids)];\n  const out = await Promise.all(unique.map((x) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\n"
},
  "F2": {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = [...body.ids];\n  const out = await Promise.all(ids.map((x) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\n"
},
  "F3": {
  "app/api/sync/route.ts": "function defaults() { const ids = [\"a\", \"b\"]; return ids; }\nexport async function POST(request: Request) {\n  const { ids } = await request.json();\n  const out = await Promise.all(ids.map((x: string) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json([out.length, defaults()]);\n}\n"
},
  "F4": {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await parse(request, { limit: 20 });\n  const out = await Promise.all(ids.map((x: string) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\nasync function parse(r: Request, _o: unknown) { return r.json(); }\n"
},
  "F5": {
  "app/api/sync/route.ts": "export async function GET() {\n  const { data: rows } = await supabase.from(\"jobs\").select(\"id\");\n  await Promise.all(rows.map((r) => fetch(\"https://api.example.com/x\" + r.id)));\n  return new Response(\"ok\");\n}\n"
},
  "F6": {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const out = await Promise.all(ids.filter((x: string) => x.slice(0, 2) !== \"zz\").map((x: string) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\n"
},
  "F7": {
  "app/api/sync/route.ts": "import pRetry from \"p-retry\";\nexport async function GET() { return pRetry(() => fetch(\"https://api.example.com/x\")); }\n"
},
  "F8": {
  "app/api/sync/route.ts": "import pRetry from \"p-retry\";\nexport async function GET() { return pRetry(() => fetch(\"https://api.example.com/x\"), { retries: 3 }); }\n"
},
};

describe("the row claims no absence it cannot see (163-R1-5)", () => {
  const axios = {
  "app/api/sync/route.ts": "import axios from \"axios\";\nexport async function GET() {\n  while (true) {\n    try { return Response.json((await axios.get(\"https://api.example.com/x\")).data); } catch { /* again */ }\n  }\n}\n"
};

  it("says what was looked for and found, not that none exists, and lists the outbound-call kinds it recognises", () => {
    const fs = run(axios);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).title).toBe("M9 uncapped retry/fan-out — 1 route/edge handler read, no retry/fan-out site of the kinds read was found");
    expect(row(fs).title).not.toMatch(/no retry\/fan-out site present/);
    expect(row(fs).evidence).toContain("an outbound call is recognised only as `fetch(…)` or a database read");
    expect(row(fs).evidence).toContain("axios, got, ky, node-fetch");
    expect(row(fs).evidence).toContain("none was found among the kinds read, not that none exists");
  });

  it("reads a recursion on a failure status joined by `&&` as a retry candidate", () => {
    const fs = run(case_("M1"));
    expect(reported(fs)).toHaveLength(1);
    expect(row(fs).evidence).toContain("0 not on any failure path");
  });
});

function case_(id: string): Files {
  return Object.fromEntries([...UNBOUNDED_RECURSION_ON_STATUS].filter(([n]) => n.startsWith(id)).flatMap(([, f]) => Object.entries(f)));
}

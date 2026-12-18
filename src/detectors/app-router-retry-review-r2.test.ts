import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { detectAppRouterFindings } from "./app-router.js";

// GitLab #3097, review round 2 (findings 163-R2-1 to 163-R2-3 and the acceptance finding on criterion 4). The reviewer's cases are the
// regression set. The rules are unchanged: report only what the code positively establishes, never lose a finding main delivers, and when
// the reader is unsure count the site as not read.

const RETRY = "M9 — Uncapped retry/fan-out";
const SCOPE = "M9 — Uncapped retry/fan-out — scope";
type Files = Record<string, string>;
const run = (files: Files): Finding[] => detectAppRouterFindings(Object.entries(files).map(([path, text]) => ({ path, text })));
const reported = (fs: Finding[]): Finding[] => fs.filter((f) => f.taxonomy === RETRY);
const row = (fs: Finding[]): Finding => fs.find((f) => f.taxonomy === SCOPE)!;

// A loop whose cap check does not run on the failing pass, or whose exit does not leave the loop: reported as main reports it.
const LOOPS_STILL_REPORTED: Array<[string, Files]> = [
  ["LL3 counter incremented in nested helper call", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  const bump = () => { attempt++; };\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) {\n      bump();\n      if (attempt >= 5) throw e;\n    }\n  }\n}\n"
}],
  ["LL4 counter in catch under a nested if (retryable only)", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e: any) {\n      if (e.code === \"ECONNRESET\") { attempt++; }\n      if (attempt >= 5) throw e;\n    }\n  }\n}\n"
}],
  ["LL5 bound check only on one failure kind (429), others loop forever", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e: any) {\n      attempt++;\n      if (e.status === 429) {\n        if (attempt > 5) throw e;\n        await new Promise((r) => setTimeout(r, 1000));\n      }\n    }\n  }\n}\n"
}],
  ["LL7 step by variable (attempt += step)", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  const step = Number(process.env.STEP ?? 0);\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { attempt += step; if (attempt >= 3) throw e; }\n  }\n}\n"
}],
  ["LL8 counter compared inside a callback", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { [1].forEach(() => { if (attempt > 3) throw e; }); }\n  }\n}\n"
}],
  ["LL10 counter is a property obj.n++ but obj reassigned each pass", {
  "app/api/sync/route.ts": "export async function GET() {\n  let state = { n: 0 };\n  while (true) {\n    state = { n: 0 };\n    state.n++;\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { if (state.n >= 3) throw e; }\n  }\n}\n"
}],
  ["LL11 labeled continue outer from inner loop", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  outer: while (true) {\n    for (const u of [\"https://api.example.com/x\"]) {\n      try { return Response.json(await (await fetch(u)).json()); } catch { continue outer; }\n    }\n    attempt++;\n    if (attempt >= 3) break;\n  }\n  return new Response(\"x\");\n}\n"
}],
  ["LL12 cap throw inside try, swallowed by the loop's own catch", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try {\n      const res = await fetch(\"https://api.example.com/x\");\n      if (res.ok) return res;\n      if (attempt >= 3) throw new Error(\"gave up\");\n    } catch (e) {\n      console.error(e);\n      await new Promise((r) => setTimeout(r, 1000));\n    }\n  }\n}\n"
}],
  ["LL13 for(;;) with break-in-try cap, catch swallows nothing relevant", {
  "app/api/sync/route.ts": "export async function GET() {\n  for (let attempt = 0; ; attempt++) {\n    try {\n      const res = await fetch(\"https://api.example.com/x\");\n      if (res.ok) return res;\n      if (attempt >= 3) break;\n    } catch (e) { console.error(e); }\n  }\n  return new Response(\"x\", { status: 502 });\n}\n"
}],
];

// A loop whose counter moves and whose check runs and exits on every pass, the failing one included: capped.
const LOOPS_CAPPED: Array<[string, Files]> = [
  ["LL2 exponential backoff delay*=2 with attempt counter in catch", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  let delay = 100;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) {\n      attempt++;\n      if (attempt >= 5) throw e;\n      await new Promise((r) => setTimeout(r, delay));\n      delay *= 2;\n    }\n  }\n}\n"
}],
  ["LL6 update in finally, cap", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { if (attempt >= 3) throw e; } finally { attempt += 1; }\n  }\n}\n"
}],
  ["LL9 do-while body counter", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  do {\n    attempt++;\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { if (attempt >= 3) throw e; }\n  } while (true);\n}\n"
}],
  ["LL12b cap throw in try with catch rethrow-on-cap (correct)", {
  "app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try {\n      const res = await fetch(\"https://api.example.com/x\");\n      if (res.ok) return res;\n    } catch (e) {\n      if (attempt >= 3) throw e;\n      await new Promise((r) => setTimeout(r, 1000));\n    }\n  }\n}\n"
}],
];

// A collection filled or replaced after its declaration is not bounded by the declaration: counted as not read.
const FANOUT_NOT_READ: Array<[string, Files]> = [
  ["FF1 empty literal then push from request", {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids: string[] = [];\n  for (const x of body.items) ids.push(x.id);\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"
}],
  ["FF2 let [] then reassigned from request", {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  let ids: string[] = [];\n  const body = await request.json();\n  ids = body.ids;\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"
}],
  ["FF3 closure reads handler's request ids", {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const run = async () => Promise.all(ids.map((id: string) => fetch(\"https://api.example.com/x/\" + id)));\n  const out = await run();\n  return Response.json(out.length);\n}\n"
}],
  ["FF5 Array.from(request ids) then map", {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const out = await Promise.all(Array.from(body.ids as string[]).map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"
}],
  ["FF6 concat onto empty literal", {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = ([] as string[]).concat(body.ids);\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"
}],
  ["FF7 literal array then splice in request items", {
  "app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = [\"seed\"];\n  ids.push(...body.ids);\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"
}],
  ["FF8 let rows = [] then assigned an unlimited db read", {
  "app/api/sync/route.ts": "export async function GET() {\n  let rows: { id: string }[] = [];\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  rows = data ?? [];\n  await Promise.all(rows.map((r) => fetch(\"https://api.example.com/x/\" + r.id)));\n  return new Response(\"ok\");\n}\n"
}],
  ["FF9 const rows = [] then push from unlimited db read", {
  "app/api/sync/route.ts": "export async function GET() {\n  const rows: string[] = [];\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  for (const r of data ?? []) rows.push(r.id);\n  await Promise.all(rows.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return new Response(\"ok\");\n}\n"
}],
];

// A count that restarts on every call bounds nothing: nothing persistent changes between attempts, so the recursion is reported.
const RECURSION_RESTARTED: Array<[string, Files]> = [
  ["R5 local counter reset every call (let attempts = 0; attempts++; if (attempts > 3) throw)", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  let attempts = 0;\n  try { return await fetch(url); } catch (e) {\n    attempts++;\n    if (attempts > 3) throw e;\n    return send(url);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R5b local counter reset every call, prefix in guard (if (++tries >= 3) throw)", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  let tries = 0;\n  const res = await fetch(url);\n  if (!res.ok) {\n    if (++tries >= 3) throw new Error(\"gave up\");\n    return send(url);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R5c local for-loop counter i, guard on i, recursion", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  for (let i = 0; i < 2; i++) { console.log(i); }\n  const res = await fetch(url);\n  if (!res.ok) { return send(url); }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R8 attempt reset by assignment then +1 (param reassigned)", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  attempt = 0;\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= 3) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
];

// A value that changes between attempts without an established bound, or a clock or signal: not reported, counted as not read.
const RECURSION_NOT_READ: Array<[string, Files]> = [
  ["R1 attempt+1 passed, no test anywhere", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { console.warn(\"retry\", attempt); return send(url, attempt + 1); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R2 no counter, logs new Date() timestamp", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch (e) { console.warn(new Date().toISOString(), \"retrying\"); return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R3 no counter, Date.now() metric", {
  "app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  const started = Date.now();\n  try { return await fetch(url); } catch (e) { metrics.timing(\"send\", Date.now() - started); return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R4 no counter, module metric count++", {
  "app/api/sync/route.ts": "let calls = 0;\nasync function send(url: string): Promise<Response> {\n  calls++;\n  try { return await fetch(url); } catch (e) { return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R6 signal param passed on, never checked", {
  "app/api/sync/route.ts": "async function send(url: string, signal?: AbortSignal): Promise<Response> {\n  try { return await fetch(url); } catch (e) { return send(url, signal); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R7 attempt+1 guard is a non-exit if", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt > 3) { console.warn(\"many retries\"); }\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R9 bound 5000 above ceiling", {
  "app/api/sync/route.ts": "const MAX = 5000;\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= MAX) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R10 delay+1000 change, guard on attempt unrelated name", {
  "app/api/sync/route.ts": "async function send(url: string, delay = 100): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    await new Promise((r) => setTimeout(r, delay));\n    return send(url, delay + 1000);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R11 flag passed true but guard tests a different flag", {
  "app/api/sync/route.ts": "async function send(url: string, refreshed = false, force = false): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status === 401) {\n    if (force) return res;\n    return send(url, true, false);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
  ["R12 attempt+1 but guard on attempt in caller scope only", {
  "app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status >= 500) return send(url, attempt + 1);\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"
}],
];

describe("loops: the cap check must run on every pass and leave the loop (163-R2-2)", () => {
  it.each(LOOPS_STILL_REPORTED)("%s: reported as main reports it", (_name, files) => {
    const fs = run(files);
    expect(reported(fs).map((f) => f.title)).toEqual(["Retry loop with no attempt cap in a route/edge handler"]);
  });

  it.each(LOOPS_CAPPED)("%s: capped, no finding", (_name, files) => {
    const fs = run(files);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 bounded in the body");
  });

  it("reads each loop of a file by its own check, in either order", () => {
    const swallowed = `async function a() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try {\n      const res = await fetch("https://u.example.com/x");\n      if (res.ok) return res;\n      if (attempt >= 3) throw new Error("gave up");\n    } catch (e) { console.error(e); }\n  }\n}\n`;
    const checked = `async function b() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return await fetch("https://u.example.com/x"); } catch (e) { if (attempt >= 3) throw e; }\n  }\n}\n`;
    const tail = `export async function GET() { return [a(), b()]; }\n`;
    for (const order of [[swallowed, checked], [checked, swallowed]]) {
      const fs = run({ "app/api/sync/route.ts": order.join("") + tail });
      expect(reported(fs)).toHaveLength(1);
      expect(row(fs).evidence).toContain("2 loops read: 0 bounded in the header, 1 bounded in the body");
    }
  });
});

describe("fan-out: a declaration bounds a collection only if nothing grows or replaces it afterwards (163-R2-1)", () => {
  it.each(FANOUT_NOT_READ)("%s: not bounded by its declaration, counted as not read", (_name, files) => {
    const fs = run(files);
    expect(row(fs).evidence).not.toContain("1 over a collection that is itself bounded");
    expect(row(fs).coverageClass).toBe("core-not-run");
  });

  it("still reads a declared literal nothing touches as bounded, and a pushed one not", () => {
    const text = (extra: string) => ({ "app/api/sync/route.ts": `export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = ["a", "b"];\n  ${extra}\n  await Promise.all(ids.map((x: string) => fetch("https://u.example.com/" + x)));\n  return new Response("ok");\n}\n` });
    expect(row(run(text(""))).evidence).toContain("1 over a collection that is itself bounded");
    for (const extra of ["ids.push(...body.items);", "ids.unshift(body.first);", "ids.splice(1, 0, ...body.more);", "ids[5] = body.x;", "audit(ids);"]) {
      expect(row(run(text(extra))).evidence, extra).not.toContain("1 over a collection that is itself bounded");
    }
  });
});

describe("recursion: only a value that survives the call counts (163-R2-3)", () => {
  it.each(RECURSION_RESTARTED)("%s: reported, since nothing persistent changes", (_name, files) => {
    const fs = run(files);
    expect(reported(fs).map((f) => f.title)).toEqual(["Retry by recursion with no attempt cap, reached from a route/edge handler"]);
  });

  it.each(RECURSION_NOT_READ)("%s: no finding, counted as not read", (_name, files) => {
    const fs = run(files);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).coverageClass).toBe("core-not-run");
  });
});

describe("recursion through a client the row does not read as outbound (acceptance, criterion 4)", () => {
  const axios = {
    "app/api/sync/route.ts": `import axios from "axios";\nasync function send(url: string): Promise<unknown> {\n  try { return (await axios.get(url)).data; } catch { return send(url); }\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n`,
  };

  it("is counted as not read as a retry, not as an ordinary recursion, and the limits text agrees", () => {
    const fs = run(axios);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).coverageClass).toBe("core-not-run");
    expect(row(fs).evidence).toContain("0 not on any failure path");
    expect(row(fs).evidence).toContain("1 not decided");
    expect(row(fs).evidence).toContain("counted as not read as a retry");
    expect(row(fs).title).toMatch(/^M9 partially assessed/);
  });

  it("holds for a `.catch` callback too", () => {
    const fs = run({ "app/api/sync/route.ts": `import got from "got";\nfunction send(url: string): Promise<unknown> {\n  return got(url).catch(() => send(url));\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n` });
    expect(row(fs).coverageClass).toBe("core-not-run");
  });

  it("keeps the method-limit impact free of the stale precision-hold phrase", () => {
    const fs = run({ "app/api/sync/route.ts": `export async function GET() { return new Response("ok"); }\n` });
    expect(row(fs).impact).not.toContain("left unflagged to hold precision");
  });
});

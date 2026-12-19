import { describe, expect, it, vi } from "vitest";
import type { Finding } from "../findings.js";
import { detectAppRouterFindings } from "./app-router.js";

// Counts the work every walk of the detector does, for the cost tests below: the compiler's `forEachChild` and every `ts.is…` predicate are
// wrapped (a test on a node costs as much as a visit), nothing else changes.
const walked = vi.hoisted(() => ({ n: 0 }));
vi.mock("typescript", async (importOriginal) => {
  const actual = await importOriginal<typeof import("typescript")>();
  const real = (actual as unknown as { default: Record<string, unknown> }).default;
  const counted: Record<string, unknown> = { ...real };
  for (const [name, value] of Object.entries(real)) {
    if (typeof value === "function" && (name === "forEachChild" || /^is[A-Z]/.test(name))) {
      counted[name] = (...args: unknown[]): unknown => {
        walked.n += 1;
        return (value as (...a: unknown[]) => unknown)(...args);
      };
    }
  }
  return { ...actual, default: counted };
});

// GitLab #3097 after the round-3 decision to shrink the change: it departs from main only where a shape is provably simple, and
// everywhere else behaves exactly as main. The reviewers' cases of the three rounds are pinned here, each with the answer main gives
// and the answer this change gives (the same, except for the recursions listed under SIMPLE_RECURSION). The refinements (a counter, an
// options object or a flag in a recursion, a cap in a loop body, a bound on a collection's declaration) are GitLab #3128.

const RETRY = "M9 — Uncapped retry/fan-out";
const SCOPE = "M9 — Uncapped retry/fan-out — scope";
type Files = Record<string, string>;
const run = (files: Files): Finding[] => detectAppRouterFindings(Object.entries(files).map(([path, text]) => ({ path, text })));
const reported = (fs: Finding[]): Finding[] => fs.filter((f) => f.taxonomy === RETRY);
const row = (fs: Finding[]): Finding => fs.find((f) => f.taxonomy === SCOPE)!;

/** [case, files, findings of the taxonomy, class of the scope row], as main answers every one of them. */
const AS_MAIN: Array<[string, Files, number, string]> = [
  ["rec:N1 continue-while: if (retries > 0) return send(url, retries - 1)", {"app/api/sync/route.ts": "async function send(url: string, retries = 3): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (retries > 0) { await new Promise((r) => setTimeout(r, 500)); return send(url, retries - 1); }\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N2 continue-while: if (attempt < MAX_RETRIES) return send(url, attempt + 1)", {"app/api/sync/route.ts": "const MAX_RETRIES = 3;\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt < MAX_RETRIES) return send(url, attempt + 1);\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N3 falsy guard: if (!retries) throw", {"app/api/sync/route.ts": "async function send(url: string, retries = 3): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (!retries) throw e;\n    return send(url, retries - 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N4 destructured options {attempt = 0} passed as {attempt: attempt + 1}", {"app/api/sync/route.ts": "async function send(url: string, { attempt = 0 }: { attempt?: number } = {}): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= 3) throw e;\n    return send(url, { attempt: attempt + 1 });\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N5 opts object retries: opts.retries - 1", {"app/api/sync/route.ts": "async function send(url: string, opts = { retries: 3 }): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok) {\n    if (opts.retries <= 0) return res;\n    return send(url, { ...opts, retries: opts.retries - 1 });\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N6 boolean flag once (token refresh on 401)", {"app/api/sync/route.ts": "async function send(url: string, retried = false): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status === 401) {\n    if (retried) return res;\n    await fetch(\"https://api.example.com/x/refresh\", { method: \"POST\" });\n    return send(url, true);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N7 imported config bound: attempt >= config.maxRetries", {"app/api/sync/route.ts": "import { config } from \"@/lib/config\";\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= config.maxRetries) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N7b imported config bound continue-while: attempt < config.maxRetries", {"app/api/sync/route.ts": "import { config } from \"@/lib/config\";\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt < config.maxRetries) return send(url, attempt + 1);\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N8 backoff helper: delay = Math.min(2**attempt*100, 5000), attempt < 5 && retryable", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok && attempt < 5) {\n    await new Promise((r) => setTimeout(r, Math.min(2 ** attempt * 100, 5000)));\n    return send(url, attempt + 1);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N9 status >= 500 continue-while with ternary", {"app/api/sync/route.ts": "async function send(url: string, n = 0): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status >= 500) return n < 3 ? send(url, n + 1) : res;\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N10 pagination after success", {"app/api/sync/route.ts": "async function send(url: string, acc: unknown[] = []): Promise<unknown[]> {\n  const res = await fetch(url);\n  if (!res.ok) throw new Error(\"bad\");\n  const body = await res.json();\n  if (body.next) return send(body.next, [...acc, ...body.items]);\n  return [...acc, ...body.items];\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N11 tree walk with fetch and catch-log", {"app/api/sync/route.ts": "async function send(url: string, depth = 0): Promise<void> {\n  let kids: string[] = [];\n  try { kids = await (await fetch(url)).json(); } catch (err) { console.error(err); return; }\n  for (const k of kids) await send(k, depth + 1);\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N12 pagination error-guarded in .catch then next page", {"app/api/sync/route.ts": "async function send(url: string): Promise<void> {\n  const body = await fetch(url).then((r) => r.json()).catch(() => null);\n  if (body?.next) await send(body.next);\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N13 polling loop with error -> recurse after long delay (intentional)", {"app/api/sync/route.ts": "async function send(url: string): Promise<void> {\n  const { error } = await fetch(url).then((r) => r.json());\n  if (error) { await new Promise((r) => setTimeout(r, 60000)); return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N14 attempt guard at top with > in continue form, recursion in catch", {"app/api/sync/route.ts": "async function send(url: string, attempt = 1): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt <= 3) { return send(url, attempt + 1); }\n    throw e;\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:N15 class method this.request retry with retries param > 0", {"app/api/sync/route.ts": "class Client {\n  async request(url: string, retries = 2): Promise<Response> {\n    try { return await fetch(url); } catch (e) {\n      if (retries > 0) return this.request(url, retries - 1);\n      throw e;\n    }\n  }\n}\nexport async function GET() { return new Client().request(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:P3 counter passed but compared with wrong direction exits", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt < 0) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["rec:P4 default export helper imported by default", {"app/api/sync/route.ts": "import send from \"@/lib/send\";\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n", "lib/send.ts": "export default async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return send(url); }\n}\n"}, 0, "method-limit"],
  ["rec:P5 export const helper imported by name via relative", {"app/api/sync/route.ts": "import { send } from \"../../../lib/send\";\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n", "lib/send.ts": "export async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return send(url); }\n}\n"}, 0, "method-limit"],
  ["rec:P7 helper with axios", {"app/api/sync/route.ts": "import axios from \"axios\";\nasync function send(url: string): Promise<unknown> {\n  try { return await axios.get(url); } catch { return send(url); }\n}\nexport async function GET() { return Response.json(await send(\"https://api.example.com/x\")); }\n"}, 0, "method-limit"],
  ["loops:L1 progress counter moves only on success; catch retries forever", {"app/api/sync/route.ts": "export async function GET() {\n  let page = 0;\n  while (true) {\n    try {\n      const res = await fetch(\"https://api.example.com/x?page=\" + page);\n      page++;\n      if (page >= 10) break;\n    } catch { await new Promise((r) => setTimeout(r, 1000)); }\n  }\n  return new Response(\"ok\");\n}\n"}, 1, "method-limit"],
  ["loops:L2 += success-side total, while(true)", {"app/api/sync/route.ts": "export async function GET() {\n  let fetched = 0;\n  while (true) {\n    try {\n      const r = await fetch(\"https://api.example.com/x\");\n      const d = await r.json();\n      fetched += d.items.length;\n      if (fetched >= 1000) break;\n    } catch (e) { console.error(e); }\n  }\n  return new Response(\"ok\");\n}\n"}, 1, "method-limit"],
  ["loops:L3 counter incremented in success branch, compared in catch", {"app/api/sync/route.ts": "export async function GET() {\n  let n = 0;\n  while (true) {\n    try { await fetch(\"https://api.example.com/x\"); n++; } catch (e) { if (n > 3) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L4 bound Number.MAX_SAFE_INTEGER", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= Number.MAX_SAFE_INTEGER) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L5 bound Infinity const", {"app/api/sync/route.ts": "const MAX = Infinity;\nexport async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= MAX) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L6 bound huge literal 1e12", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 1e12) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L7 counter reset in catch then compared", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) { attempt = 0; await new Promise((r) => setTimeout(r, 60000)); } if (attempt > 99) break; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L8 counter reset in body by assignment each pass", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt = 0;\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L9 unreachable break (after continue)", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) { continue; break; } }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L10 return only in a nested condition of the guard", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  const forever = true;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) { if (!forever) throw e; } }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L11 >= wrong direction on a countdown", {"app/api/sync/route.ts": "export async function GET() {\n  let left = 3;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { left--; if (left >= 5) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L12 counter moves both ways (in try ++, catch --)", {"app/api/sync/route.ts": "export async function GET() {\n  let n = 0;\n  while (true) {\n    try { await fetch(\"https://api.example.com/x\"); n++; if (n >= 5) break; } catch (e) { n--; }\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L13 for loop over items, inner retry with counter as for-of index", {"app/api/sync/route.ts": "export async function GET() {\n  const items = [1,2,3];\n  let i = 0;\n  while (true) {\n    try { await fetch(\"https://api.example.com/x\" + items[i]); i++; if (i === items.length) break; } catch {}\n  }\n}\n"}, 1, "method-limit"],
  ["loops:L14 OK: genuine body cap", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return await fetch(\"https://api.example.com/x\"); } catch (e) { attempt++; if (attempt >= 3) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["fan:F1 dedupe spread [...new Set(ids)] from request", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const unique = [...new Set(ids)];\n  const out = await Promise.all(unique.map((x) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["fan:F2 copy [...ids] from request", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = [...body.ids];\n  const out = await Promise.all(ids.map((x) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\n"}, 1, "method-limit"],
  ["fan:F3 same name declared as literal in another function of the file", {"app/api/sync/route.ts": "function defaults() { const ids = [\"a\", \"b\"]; return ids; }\nexport async function POST(request: Request) {\n  const { ids } = await request.json();\n  const out = await Promise.all(ids.map((x: string) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json([out.length, defaults()]);\n}\n"}, 1, "method-limit"],
  ["fan:F4 request ids with a {limit: 20} anywhere in initializer", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await parse(request, { limit: 20 });\n  const out = await Promise.all(ids.map((x: string) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\nasync function parse(r: Request, _o: unknown) { return r.json(); }\n"}, 1, "method-limit"],
  ["fan:F5 server-sized DB read fan-out (base row class)", {"app/api/sync/route.ts": "export async function GET() {\n  const { data: rows } = await supabase.from(\"jobs\").select(\"id\");\n  await Promise.all(rows.map((r) => fetch(\"https://api.example.com/x\" + r.id)));\n  return new Response(\"ok\");\n}\n"}, 0, "core-not-run"],
  ["fan:F6 request ids, filter callback has slice(0,2)", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const out = await Promise.all(ids.filter((x: string) => x.slice(0, 2) !== \"zz\").map((x: string) => fetch(\"https://api.example.com/x\" + x)));\n  return Response.json(out.length);\n}\n"}, 0, "method-limit"],
  ["fan:F7 pRetry with no cap only (base core-not-run)", {"app/api/sync/route.ts": "import pRetry from \"p-retry\";\nexport async function GET() { return pRetry(() => fetch(\"https://api.example.com/x\")); }\n"}, 0, "core-not-run"],
  ["fan:F8 pRetry with cap", {"app/api/sync/route.ts": "import pRetry from \"p-retry\";\nexport async function GET() { return pRetry(() => fetch(\"https://api.example.com/x\"), { retries: 3 }); }\n"}, 0, "core-not-run"],
  ["ax:axios while(true) retry", {"app/api/sync/route.ts": "import axios from \"axios\";\nexport async function GET() {\n  while (true) {\n    try { return Response.json((await axios.get(\"https://api.example.com/x\")).data); } catch { /* again */ }\n  }\n}\n"}, 0, "method-limit"],
  ["r2:R1 attempt+1 passed, no test anywhere", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { console.warn(\"retry\", attempt); return send(url, attempt + 1); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R2 no counter, logs new Date() timestamp", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch (e) { console.warn(new Date().toISOString(), \"retrying\"); return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R3 no counter, Date.now() metric", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  const started = Date.now();\n  try { return await fetch(url); } catch (e) { metrics.timing(\"send\", Date.now() - started); return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R4 no counter, module metric count++", {"app/api/sync/route.ts": "let calls = 0;\nasync function send(url: string): Promise<Response> {\n  calls++;\n  try { return await fetch(url); } catch (e) { return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R5 local counter reset every call (let attempts = 0; attempts++; if (attempts > 3) throw)", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  let attempts = 0;\n  try { return await fetch(url); } catch (e) {\n    attempts++;\n    if (attempts > 3) throw e;\n    return send(url);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R5b local counter reset every call, prefix in guard (if (++tries >= 3) throw)", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  let tries = 0;\n  const res = await fetch(url);\n  if (!res.ok) {\n    if (++tries >= 3) throw new Error(\"gave up\");\n    return send(url);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R5c local for-loop counter i, guard on i, recursion", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  for (let i = 0; i < 2; i++) { console.log(i); }\n  const res = await fetch(url);\n  if (!res.ok) { return send(url); }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R6 signal param passed on, never checked", {"app/api/sync/route.ts": "async function send(url: string, signal?: AbortSignal): Promise<Response> {\n  try { return await fetch(url); } catch (e) { return send(url, signal); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R7 attempt+1 guard is a non-exit if", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt > 3) { console.warn(\"many retries\"); }\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R8 attempt reset by assignment then +1 (param reassigned)", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  attempt = 0;\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= 3) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R9 bound 5000 above ceiling", {"app/api/sync/route.ts": "const MAX = 5000;\nasync function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= MAX) throw e;\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R10 delay+1000 change, guard on attempt unrelated name", {"app/api/sync/route.ts": "async function send(url: string, delay = 100): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    await new Promise((r) => setTimeout(r, delay));\n    return send(url, delay + 1000);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R11 flag passed true but guard tests a different flag", {"app/api/sync/route.ts": "async function send(url: string, refreshed = false, force = false): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status === 401) {\n    if (force) return res;\n    return send(url, true, false);\n  }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:R12 attempt+1 but guard on attempt in caller scope only", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status >= 500) return send(url, attempt + 1);\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r2:LL1 header-capped for i<3", {"app/api/sync/route.ts": "export async function GET() {\n  for (let i = 0; i < 3; i++) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch { await new Promise((r) => setTimeout(r, 200)); }\n  }\n  return new Response(\"x\", { status: 502 });\n}\n"}, 0, "method-limit"],
  ["r2:LL2 exponential backoff delay*=2 with attempt counter in catch", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  let delay = 100;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) {\n      attempt++;\n      if (attempt >= 5) throw e;\n      await new Promise((r) => setTimeout(r, delay));\n      delay *= 2;\n    }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL3 counter incremented in nested helper call", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  const bump = () => { attempt++; };\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) {\n      bump();\n      if (attempt >= 5) throw e;\n    }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL4 counter in catch under a nested if (retryable only)", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e: any) {\n      if (e.code === \"ECONNRESET\") { attempt++; }\n      if (attempt >= 5) throw e;\n    }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL5 bound check only on one failure kind (429), others loop forever", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e: any) {\n      attempt++;\n      if (e.status === 429) {\n        if (attempt > 5) throw e;\n        await new Promise((r) => setTimeout(r, 1000));\n      }\n    }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL6 update in finally, cap", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { if (attempt >= 3) throw e; } finally { attempt += 1; }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL7 step by variable (attempt += step)", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  const step = Number(process.env.STEP ?? 0);\n  while (true) {\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { attempt += step; if (attempt >= 3) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL8 counter compared inside a callback", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { [1].forEach(() => { if (attempt > 3) throw e; }); }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL9 do-while body counter", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  do {\n    attempt++;\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { if (attempt >= 3) throw e; }\n  } while (true);\n}\n"}, 1, "method-limit"],
  ["r2:LL10 counter is a property obj.n++ but obj reassigned each pass", {"app/api/sync/route.ts": "export async function GET() {\n  let state = { n: 0 };\n  while (true) {\n    state = { n: 0 };\n    state.n++;\n    try { return Response.json(await (await fetch(\"https://api.example.com/x\")).json()); } catch (e) { if (state.n >= 3) throw e; }\n  }\n}\n"}, 1, "method-limit"],
  ["r2:LL11 labeled continue outer from inner loop", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  outer: while (true) {\n    for (const u of [\"https://api.example.com/x\"]) {\n      try { return Response.json(await (await fetch(u)).json()); } catch { continue outer; }\n    }\n    attempt++;\n    if (attempt >= 3) break;\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r2:FF1 empty literal then push from request", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids: string[] = [];\n  for (const x of body.items) ids.push(x.id);\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r2:FF2 let [] then reassigned from request", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  let ids: string[] = [];\n  const body = await request.json();\n  ids = body.ids;\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r2:FF3 closure reads handler's request ids", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const { ids } = await request.json();\n  const run = async () => Promise.all(ids.map((id: string) => fetch(\"https://api.example.com/x/\" + id)));\n  const out = await run();\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r2:FF4 module literal ids shadowed by request ids", {"app/api/sync/route.ts": "const ids = [\"a\", \"b\"];\nexport async function POST(request: Request) {\n  const { ids } = await request.json();\n  const out = await Promise.all(ids.map((id: string) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"}, 1, "method-limit"],
  ["r2:FF5 Array.from(request ids) then map", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const out = await Promise.all(Array.from(body.ids as string[]).map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "method-limit"],
  ["r2:FF6 concat onto empty literal", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = ([] as string[]).concat(body.ids);\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r2:FF7 literal array then splice in request items", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const ids = [\"seed\"];\n  ids.push(...body.ids);\n  const out = await Promise.all(ids.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r2b:LL12 cap throw inside try, swallowed by the loop's own catch", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try {\n      const res = await fetch(\"https://api.example.com/x\");\n      if (res.ok) return res;\n      if (attempt >= 3) throw new Error(\"gave up\");\n    } catch (e) {\n      console.error(e);\n      await new Promise((r) => setTimeout(r, 1000));\n    }\n  }\n}\n"}, 1, "method-limit"],
  ["r2b:LL12b cap throw in try with catch rethrow-on-cap (correct)", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try {\n      const res = await fetch(\"https://api.example.com/x\");\n      if (res.ok) return res;\n    } catch (e) {\n      if (attempt >= 3) throw e;\n      await new Promise((r) => setTimeout(r, 1000));\n    }\n  }\n}\n"}, 1, "method-limit"],
  ["r2b:LL13 for(;;) with break-in-try cap, catch swallows nothing relevant", {"app/api/sync/route.ts": "export async function GET() {\n  for (let attempt = 0; ; attempt++) {\n    try {\n      const res = await fetch(\"https://api.example.com/x\");\n      if (res.ok) return res;\n      if (attempt >= 3) break;\n    } catch (e) { console.error(e); }\n  }\n  return new Response(\"x\", { status: 502 });\n}\n"}, 1, "method-limit"],
  ["r2b:FF8 let rows = [] then assigned an unlimited db read", {"app/api/sync/route.ts": "export async function GET() {\n  let rows: { id: string }[] = [];\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  rows = data ?? [];\n  await Promise.all(rows.map((r) => fetch(\"https://api.example.com/x/\" + r.id)));\n  return new Response(\"ok\");\n}\n"}, 0, "core-not-run"],
  ["r2b:FF9 const rows = [] then push from unlimited db read", {"app/api/sync/route.ts": "export async function GET() {\n  const rows: string[] = [];\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  for (const r of data ?? []) rows.push(r.id);\n  await Promise.all(rows.map((id) => fetch(\"https://api.example.com/x/\" + id)));\n  return new Response(\"ok\");\n}\n"}, 0, "core-not-run"],
  ["r2b:MIX reconcile: header-capped loop, reported loop, unread recursion, capped fan-out, unbounded fan-out", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { return send(url, attempt + 1); }\n}\nexport async function GET() {\n  for (let i = 0; i < 3; i++) { try { await fetch(\"https://api.example.com/x\"); break; } catch {} }\n  while (true) { try { await fetch(\"https://api.example.com/x\"); break; } catch {} }\n  await Promise.all([\"a\", \"b\"].map((x) => fetch(\"https://api.example.com/x/\" + x)));\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  await Promise.all((data ?? []).map((r: any) => fetch(\"https://api.example.com/x/\" + r.id)));\n  return send(\"https://api.example.com/x\");\n}\n"}, 1, "method-limit"],
  ["r3:E1 guard+counter in catch, try breaks only on 200 (fixture shape)", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { const res = await fetch(\"https://a.example/x\"); if (res.status === 200) break; } catch (e) { attempt += 1; if (attempt >= 4) throw e; }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E2 counter top, guard in catch, try falls through on !ok", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { const res = await fetch(\"https://a.example/x\"); if (res.ok) return res; } catch (e) { if (attempt >= 3) throw e; }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E2c control: try always returns/throws, guard in catch", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { const res = await fetch(\"https://a.example/x\"); if (!res.ok) throw new Error(\"bad\"); return res; } catch (e) { if (attempt >= 3) throw e; }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E3 guard after continue (unreachable on retry pass)", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return await fetch(\"https://a.example/x\"); } catch (e) { await new Promise((r) => setTimeout(r, 100)); continue; }\n    if (attempt >= 3) throw new Error(\"x\");\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E4 while cond cap with reset inside", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (attempt < 3) {\n    try { return await fetch(\"https://a.example/x\"); } catch (e) { attempt = 0; }\n  }\n  return new Response(\"x\");\n}\n"}, 0, "method-limit"],
  ["r3:E5 for bounded counter decremented on failure", {"app/api/sync/route.ts": "export async function GET() {\n  \n  for (let i = 0; i < 3; i++) {\n    try { return await fetch(\"https://a.example/x\"); } catch (e) { i--; }\n  }\n  return new Response(\"x\");\n}\n"}, 0, "method-limit"],
  ["r3:E6 cap breaks inner switch", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return await fetch(\"https://a.example/x\"); } catch (e) { switch (1) { default: if (attempt >= 3) break; } }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E6b cap breaks inner for", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return await fetch(\"https://a.example/x\"); } catch (e) { for (const k of [1]) { if (attempt >= 3) break; } }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E7 return inside callback in catch", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { return await fetch(\"https://a.example/x\"); } catch (e) { [1].forEach(() => { if (attempt >= 3) return; }); }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E8 guard in finally, try falls through on !ok", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    try { const res = await fetch(\"https://a.example/x\"); if (res.ok) return res; } catch (e) { console.log(e); } finally { attempt++; if (attempt >= 3) throw new Error(\"x\"); }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:E9 inner try catch swallows guard throw", {"app/api/sync/route.ts": "export async function GET() {\n  let attempt = 0;\n  while (true) {\n    attempt++;\n    try { try { return await fetch(\"https://a.example/x\"); } catch (e) { if (attempt >= 3) throw e; } } catch (e2) { console.log(e2); }\n  }\n  return new Response(\"x\");\n}\n"}, 1, "method-limit"],
  ["r3:FA1 alias push const b = a; b.push(...body.ids)", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a: string[] = [];\n  const b = a;\n  b.push(...body.ids);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA2 alias via object holder", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a: string[] = [];\n  const holder = { list: a };\n  holder.list.push(...(data ?? []).map((r: any) => r.id));\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA3 spread into new binding with request", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\"];\n  const b = [...a, ...body.ids];\n  const out = await Promise.all(b.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 1, "method-limit"],
  ["r3:FA3b spread copy then push", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\"];\n  const b = [...a];\n  b.push(...body.ids);\n  const out = await Promise.all(b.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA4 unshift", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\"];\n  a.unshift(...body.ids);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA5 splice insert", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\"];\n  a.splice(0, 0, ...body.ids);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA6 concat reassign let", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  let a = [\"x\"];\n  a = a.concat(body.ids);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA7 index assignment", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\"];\n  (data ?? []).forEach((r: any, i: number) => { a[i] = r.id; });\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA8 length =", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\"];\n  a.length = body.n;\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA9 passed to a function before", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a: string[] = [];\n  fill(a, body);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA10 Object.assign", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a: string[] = [];\n  Object.assign(a, body.ids);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA11 Array.prototype.push.apply", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a: string[] = [];\n  Array.prototype.push.apply(a, body.ids);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA12 constant literal (control: bounded)", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a = [\"x\", \"y\", \"z\"];\n  console.log(a);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA13 module-level const literal mutated in other function", {"app/api/sync/route.ts": "const a: string[] = [\"x\"];\nexport function add(id: string) { a.push(id); }\nexport async function POST(request: Request) {\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:FA14 alias let b = a in loop", {"app/api/sync/route.ts": "export async function POST(request: Request) {\n  const body = await request.json();\n  const { data } = await supabase.from(\"jobs\").select(\"id\");\n  const a: string[] = [];\n  let b = a;\n  for (const r of data ?? []) b.push(r.id);\n  const out = await Promise.all(a.map((id: string) => fetch(\"https://u.example/\" + id)));\n  return Response.json(out.length);\n}\n"}, 0, "core-not-run"],
  ["r3:RC1 counter passed +1 with guard (bounded)", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { if (attempt >= 3) throw e; return send(url, attempt + 1); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC2 counter passed unchanged with guard", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { if (attempt >= 3) throw e; return send(url, attempt); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC3 default param, call omits it (resets)", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { if (attempt >= 3) throw e; return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC4 postfix attempt++ passed (old value)", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { if (attempt >= 3) throw e; return send(url, attempt++); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC5 normalise retries = retries ?? 3, pass retries - 1", {"app/api/sync/route.ts": "async function send(url: string, retries?: number): Promise<Response> {\n  retries = retries ?? 3;\n  try { return await fetch(url); } catch (e) { if (retries <= 0) throw e; return send(url, retries - 1); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC5b if undefined assign default", {"app/api/sync/route.ts": "async function send(url: string, retries?: number): Promise<Response> {\n  if (retries === undefined) retries = 3;\n  try { return await fetch(url); } catch (e) { if (retries <= 0) throw e; return send(url, retries - 1); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC6 options normalised, retries - 1 passed", {"app/api/sync/route.ts": "async function send(url: string, opts: { retries?: number } = {}): Promise<Response> {\n  opts = { retries: 3, ...opts };\n  try { return await fetch(url); } catch (e) { if (opts.retries! <= 0) throw e; return send(url, { ...opts, retries: opts.retries! - 1 }); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC7 clamp attempt = Math.max(0, attempt)", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  attempt = Math.max(0, attempt);\n  try { return await fetch(url); } catch (e) { if (attempt >= 3) throw e; return send(url, attempt + 1); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:RC8 inner block shadows name", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) {\n    if (attempt >= 3) throw e;\n    [1].forEach(() => { const attempt = 9; console.log(attempt); });\n    return send(url, attempt + 1);\n  }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:NR1 recursion in catch of non-outbound try, fn calls fetch elsewhere", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  const res = await fetch(url);\n  try { return JSON.parse(await res.text()); } catch { return send(url.replace(\"v2\", \"v1\")); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:NR2 axios in catch recursion", {"app/api/sync/route.ts": "import axios from \"axios\";\nasync function send(url: string): Promise<unknown> {\n  try { return await axios.get(url); } catch { return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3:NR3 tree walk with fs in try, recursion in try", {"app/api/sync/route.ts": "import { readdir } from \"node:fs/promises\";\nasync function walk(dir: string): Promise<string[]> {\n  try { const out: string[] = []; for (const e of await readdir(dir)) out.push(...(await walk(dir + \"/\" + e))); return out; } catch { return []; }\n}\nexport async function GET() { const f = await walk(\"/x\"); await fetch(\"https://a.example\"); return Response.json(f); }\n"}, 0, "method-limit"],
  ["r3b:RC9 const o = {retries:3,...opts}; pass {...o, retries: o.retries - 1}", {"app/api/sync/route.ts": "async function send(url: string, opts: { retries?: number } = {}): Promise<Response> {\n  const o = { retries: 3, ...opts };\n  try { return await fetch(url); } catch (e) { if (o.retries <= 0) throw e; return send(url, { ...o, retries: o.retries - 1 }); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3b:RC10 const { retries = 3 } = options; pass {...options, retries: retries - 1}", {"app/api/sync/route.ts": "async function send(url: string, options: { retries?: number } = {}): Promise<Response> {\n  const { retries = 3 } = options;\n  try { return await fetch(url); } catch (e) { if (retries <= 0) throw e; return send(url, { ...options, retries: retries - 1 }); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3b:RC11 const max = options.retries ?? 3; pass retries: max - 1", {"app/api/sync/route.ts": "async function send(url: string, options: { retries?: number } = {}): Promise<Response> {\n  const max = options.retries ?? 3;\n  try { return await fetch(url); } catch (e) { if (max <= 0) throw e; return send(url, { retries: max - 1 }); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3b:RC12 param destructured default (control)", {"app/api/sync/route.ts": "async function send(url: string, { retries = 3 }: { retries?: number } = {}): Promise<Response> {\n  try { return await fetch(url); } catch (e) { if (retries <= 0) throw e; return send(url, { retries: retries - 1 }); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
  ["r3b:RC13 const next = attempt + 1; guard next; pass next", {"app/api/sync/route.ts": "async function send(url: string, attempt = 0): Promise<Response> {\n  try { return await fetch(url); } catch (e) { const next = attempt + 1; if (next > 3) throw e; return send(url, next); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}, 0, "method-limit"],
];

/** The recursions this change newly reports: on an established failure path, with nothing in the function that could bound them. */
const SIMPLE_RECURSION: Array<[string, Files]> = [
  ["rec:P1 catch recurses no counter", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return send(url); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}],
  ["rec:P2 arrow fn const, .catch recurse", {"app/api/sync/route.ts": "const send = (url: string): Promise<Response> => fetch(url).catch(() => send(url));\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}],
  ["rec:P6 recursion via setTimeout callback in catch", {"app/api/sync/route.ts": "async function send(url: string): Promise<void> {\n  try { await fetch(url); } catch { setTimeout(() => send(url), 1000); }\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}],
  ["miss:M1 429 retry with && (uncapped)", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  const res = await fetch(url);\n  if (!res.ok && res.status === 429) { await new Promise((r) => setTimeout(r, 1000)); return send(url); }\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}],
  ["miss:M2 status === 429 alone (uncapped)", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  const res = await fetch(url);\n  if (res.status === 429) return send(url);\n  return res;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}],
  ["miss:M3 supabase error recursion (uncapped)", {"app/api/sync/route.ts": "async function send(url: string): Promise<unknown> {\n  const { data, error } = await supabase.from(\"jobs\").select(\"*\");\n  if (error) return send(url);\n  return data;\n}\nexport async function GET() { return send(\"https://api.example.com/x\"); }\n"}],
  ["r2b:MIX2 all decided: capped loop + reported recursion", {"app/api/sync/route.ts": "async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch (e) { return send(url); }\n}\nexport async function GET() {\n  for (let i = 0; i < 3; i++) { try { await fetch(\"https://api.example.com/x\"); break; } catch {} }\n  return send(\"https://api.example.com/x\");\n}\n"}],
];

describe("every reviewer case answers as main answers, except the simple recursions (GitLab #3097, rounds 1 to 3)", () => {
  it.each(AS_MAIN)("%s", (_name, files, findings, cls) => {
    const fs = run(files);
    expect(reported(fs)).toHaveLength(findings);
    expect(row(fs).coverageClass).toBe(cls);
  });

  it("includes the loops main reports and a head that clears one would lose: a cap check inside the loop's own try, a counter moved back, a reset", () => {
    const loops = AS_MAIN.filter(([name]) => name.startsWith("loops:") || name.startsWith("r2:LL") || name.startsWith("r2b:LL"));
    expect(loops.length).toBeGreaterThan(20);
    for (const [name, files, findings] of loops) if (!name.includes("header-capped")) expect(reported(run(files)).length, name).toBe(findings);
    const caught = loops.find(([name]) => name.startsWith("r2b:LL12b"))!;
    expect(reported(run(caught[1]))).toHaveLength(1);
  });
});

describe("retry by recursion: only the provably simple shape is reported (163-R3-3)", () => {
  it.each(SIMPLE_RECURSION)("%s: reported, and the text says what was established", (_name, files) => {
    const fs = run(files);
    const hits = reported(fs).filter((f) => f.title.startsWith("Retry by recursion"));
    expect(hits).toHaveLength(1);
    expect(hits[0]!.evidence).toContain("every parameter is passed on unchanged");
    expect(hits[0]!.evidence).toContain("GitLab #3128");
    expect(row(fs).coverageClass).toBe("method-limit");
  });

  const send = (params: string, call: string, body = `try { return await fetch(url); } catch (e) { return ${"CALL"}; }`) =>
    ({ "app/api/sync/route.ts": `async function send(${params}): Promise<Response> {\n  ${body.replace("CALL", call)}\n}\nexport async function GET() { return send("https://u.example.com/x"); }\n` });

  it.each([
    ["a default parameter", send("url: string, attempt = 0", "send(url, attempt + 1)")],
    ["a numeric parameter passed on unchanged", send("url: string, attempt: number", "send(url, attempt)")],
    ["an options object", send("url: string, options: { retries?: number } = {}", "send(url, options)")],
    ["an options object read through a member", send("url: string, options: { retries: number }", "send(url, options)", "try { return await fetch(url); } catch (e) { if (options.retries <= 0) throw e; return send(url, options); }")],
    ["a flag", send("url: string, retried: boolean", "send(url, true)")],
    ["a parameter given a new value", send("url: string", "send(url)", "url = url.trim(); try { return await fetch(url); } catch (e) { return send(url); }")],
    ["a counter the function updates", send("url: string", "send(url)", "let n = 0; try { return await fetch(url); } catch (e) { n++; if (n > 3) throw e; return send(url); }")],
    ["a clock", send("url: string", "send(url)", "try { return await fetch(url); } catch (e) { if (Date.now() > 5) throw e; return send(url); }")],
    ["a `??` on a value", send("url: string", "send(url)", "const limit = Number(process.env.LIMIT ?? 3); try { return await fetch(url); } catch (e) { return send(url); }")],
  ])("reports nothing for %s, and counts the self-call as not read", (_name, files) => {
    const fs = run(files);
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 self-call on a failure path read as a retry that this pass could not decide or did not read");
  });

  it("reads an ordinary recursion (no failure path) as neither reported nor not read", () => {
    const fs = run({ "app/api/sync/route.ts": `async function crawl(url: string, kids: string[]): Promise<void> {\n  await fetch(url);\n  for (const k of kids) await crawl(k, []);\n}\nexport async function GET() { await crawl("u", []); return new Response("ok"); }\n` });
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 other self-call on no failure path this pass recognises (an ordinary recursion, or a failure path of a kind it does not recognise)");
  });
});

describe("a self-call in a function whose outbound call this pass does not recognise is counted as not read, and never moves the class (acceptance, 163-R3-4)", () => {
  const axiosCatch = `import axios from "axios";\nasync function send(url: string): Promise<unknown> {\n  try { return (await axios.get(url)).data; } catch { return send(url); }\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n`;
  it.each([
    ["a catch around an axios call", axiosCatch],
    ["a `.catch` on a got call", `import got from "got";\nfunction send(url: string): Promise<unknown> {\n  return got(url).catch(() => send(url));\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n`],
    ["a status test on an axios response", `import axios from "axios";\nasync function send(url: string): Promise<unknown> {\n  const res = await axios.get(url);\n  if (res.status >= 500) return send(url);\n  return res.data;\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n`],
    ["an `error` from an SDK call", `async function send(url: string): Promise<unknown> {\n  const { error, data } = await client.query(url);\n  if (error) return send(url);\n  return data;\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n`],
  ])("%s: no finding, counted as not read, text and class agree", (_name, text) => {
    const fs = run({ "app/api/sync/route.ts": text });
    expect(reported(fs)).toEqual([]);
    const r = row(fs);
    expect(r.evidence).toContain("1 self-call on a failure path read as a retry that this pass could not decide or did not read");
    expect(r.evidence).toContain("a client other than `fetch(…)` and a database read, which are the only calls it recognises");
    // Main's class on this input: nothing it counted as a population it could not judge, so a limit of the method.
    expect(r.coverageClass).toBe("method-limit");
    expect(r.title).not.toContain("partially assessed");
    expect(r.impact).not.toMatch(/partially assessed|not fully assessed/);
  });

  it("keeps main's class where main's own count says partial, and title and impact then say partial", () => {
    const fs = run({ "app/api/sync/route.ts": `import pRetry from "p-retry";\n${axiosCatch.replace('import axios from "axios";\n', 'import axios from "axios";\nconst keep = pRetry;\n')}` });
    const r = row(fs);
    expect(r.coverageClass).toBe("core-not-run");
    expect(r.title).toMatch(/^M9 partially assessed/);
    expect(r.impact).toContain("partially assessed");
    expect(r.evidence).toContain("1 self-call on a failure path read as a retry that this pass could not decide or did not read");
  });

  it("states the limit it reads from: only `fetch(…)` and database reads are outbound calls", () => {
    const fs = run({ "app/api/sync/route.ts": axiosCatch });
    expect(row(fs).evidence).toContain("axios, got, ky, node-fetch");
    expect(row(fs).evidence).toContain("neither counted nor reported");
  });
});

describe("the scope row says what is true in both branches (acceptance, GitLab#3097 criterion 1)", () => {
  const axiosCatch = `import axios from "axios";\nasync function send(url: string): Promise<unknown> {\n  try { return (await axios.get(url)).data; } catch { return send(url); }\n}\nexport async function GET() { return Response.json(await send("https://api.example.com/x")); }\n`;
  const plain = `export async function GET() { return new Response("ok"); }\n`;
  const withLibrary = (text: string) => `import pRetry from "p-retry";\nconst keep = pRetry;\n${text}`;

  it("method limit, nothing counted as not read: the impact says so in whole", () => {
    const r = row(run({ "app/api/sync/route.ts": plain }));
    expect(r.coverageClass).toBe("method-limit");
    expect(r.impact).toBe("No retry library import and no unscoped fan-out was counted on this target, which are the populations this pass could not judge, and no self-call was counted as not read; what it does not reach are limits of its method, counted in the evidence. Recorded so the absence of a retry/fan-out finding reads as 'a limit of the method', not 'assessed and clean'.");
  });

  it("method limit, a self-call counted as not read: the impact does not claim nothing was counted, and the limits sentence does not say it was not counted", () => {
    const r = row(run({ "app/api/sync/route.ts": axiosCatch }));
    expect(r.coverageClass).toBe("method-limit");
    expect(r.impact).toBe("No retry library import and no unscoped fan-out was counted on this target, which are the populations this pass could not judge; 1 self-call on a failure path was counted as not read as a retry, a limit of its method, so a missing recursion finding for it reads as 'not read', not 'assessed and clean'.");
    expect(r.evidence).toContain("a retry loop or a fan-out through any other HTTP client (axios, got, ky, node-fetch) or an SDK call is neither counted nor reported, and a self-call in a function that makes such a call is counted only as a self-call not read as a retry, in (3)");
    expect(r.evidence).not.toContain("a retry or fan-out through any other HTTP client");
  });

  it("partial, a self-call counted as not read: main's sentence stays and the count is added", () => {
    const r = row(run({ "app/api/sync/route.ts": withLibrary(axiosCatch) }));
    expect(r.coverageClass).toBe("core-not-run");
    expect(r.impact).toBe("These four sub-shapes are not fully assessed on this target. 1 self-call on a failure path was also counted as not read as a retry. Recorded explicitly with their counts so the absence of a retry/fan-out finding reads as 'partially assessed', not 'assessed and clean'.");
  });

  it("partial, nothing counted as not read: main's sentence, unchanged", () => {
    const r = row(run({ "app/api/sync/route.ts": withLibrary(plain) }));
    expect(r.coverageClass).toBe("core-not-run");
    expect(r.impact).toBe("These four sub-shapes are not fully assessed on this target. Recorded explicitly with their counts so the absence of a retry/fan-out finding reads as 'partially assessed', not 'assessed and clean'.");
  });

  it.each([
    ["method limit", plain],
    ["method limit with a self-call not read", axiosCatch],
    ["partial", withLibrary(plain)],
    ["partial with a self-call not read", withLibrary(axiosCatch)],
  ])("names the forms it does not examine, in the %s branch", (_name, text) => {
    expect(row(run({ "app/api/sync/route.ts": text })).evidence).toContain("Not examined at all, so in none of the counts above: a method or object member that calls itself on a failure path (`this.send(url)`, `api.send(url)`), and a retry helper in a file other than the handler's.");
  });

  it("does not examine a method that calls itself or a helper in another file: no finding and no count", () => {
    const method = run({ "app/api/sync/route.ts": `class Client {\n  async send(url: string): Promise<Response> {\n    try { return await fetch(url); } catch { return this.send(url); }\n  }\n}\nexport async function GET() { return new Client().send("https://u.example.com/x"); }\n` });
    expect(reported(method)).toEqual([]);
    expect(row(method).evidence).toContain("(3) retry by RECURSION other than the simple shape reported above — no self-call read as a retry");
    const member = run({ "app/api/sync/route.ts": `const api = { async send(url: string): Promise<Response> { try { return await fetch(url); } catch { return api.send(url); } } };\nexport async function GET() { return api.send("https://u.example.com/x"); }\n` });
    expect(reported(member)).toEqual([]);
    const helper = run({ "app/api/sync/route.ts": `import { send } from "../../../lib/http";\nexport async function GET() { return send("https://u.example.com/x"); }\n`, "lib/http.ts": `export async function send(url: string): Promise<Response> {\n  try { return await fetch(url); } catch { return send(url); }\n}\n` });
    expect(reported(helper)).toEqual([]);
  });
});

describe("cost: the recursion read does work in proportion to the file (163-S2-1, 163-S3-1, 163-S4-1)", () => {
  const work = (files: Files): number => {
    walked.n = 0;
    run(files);
    return walked.n;
  };
  const file = (text: string): Files => ({ "app/api/sync/route.ts": text });
  const catchChain = (n: number) => file(`function send(u: string): Promise<unknown> {\n  return fetch(u)${".catch(() => send(u))".repeat(n)};\n}\nexport async function GET() { return send("https://u.example.com/x"); }\n`);
  const wideTry = (n: number) => file(`async function send(u: string, k: unknown): Promise<unknown> {\n  try {\n${Array.from({ length: n }, (_, i) => `    log(${i});`).join("\n")}\n    return await fetch(u);\n  } catch (e) {\n${Array.from({ length: n }, (_, i) => `    if (k === ${i}) return send(u, k);`).join("\n")}\n    throw e;\n  }\n}\nexport async function GET() { return send("u", 1); }\n`);
  const elseIf = (n: number) => file(`async function send(u: string): Promise<unknown> {\n  const { data, error } = await supabase.from("jobs").select("*");\n  ${Array.from({ length: n }, (_, i) => (i % 2 === 0 ? "if (error) return send(u);" : `if (error && ${i} > 0) return send(u);`)).join("\n  else ")}\n  return data;\n}\nexport async function GET() { return send("u"); }\n`);
  const nested = (levels: number, links: number) => {
    let body = "";
    for (let i = levels - 1; i >= 0; i--) body = `async function f${i}(u: string): Promise<unknown> {\n  const x = fetch(u)${`.catch(() => f${i}(u))`.repeat(links)};\n${body}  return x;\n}\n`;
    return file(`${body}export async function GET() { return f0("u"); }\n`);
  };

  it.each([
    ["a chain of .catch links", catchChain, [100, 200, 400]],
    ["a wide try with self-calls in its catch", wideTry, [100, 200, 400]],
    ["a long else-if chain of failure tests", elseIf, [200, 400, 800]],
    ["nested functions each calling itself around long call chains", (n: number) => nested(n, 20), [25, 50, 100]],
    ["nested functions each calling itself, no chains", (n: number) => nested(n, 0), [50, 100, 200]],
    ["2000 self-calls in one function", wideTry, [500, 1000, 2000]],
  ] as Array<[string, (n: number) => Files, number[]]>)("%s: work grows about linearly with the size", (_name, make, sizes) => {
    const w = sizes.map((n) => work(make(n)));
    // Linear work doubles with the size; a quadratic read quadruples it and a cubic one multiplies it by eight.
    expect(w[1]! / w[0]!).toBeLessThan(2.3);
    expect(w[2]! / w[1]!).toBeLessThan(2.3);
  });
});

describe("the recursion read has a work budget; when it is spent the rest of the file is not read (163-S4-1)", () => {
  const send = "async function send(u: string): Promise<unknown> {\n  const res = await fetch(u);\n";
  // A left-nested `&&` of 400 tests makes the read of the one test cost far more than the file is long.
  const heavy = (n: number) => `${send}  if (${["res.status >= 400", ...Array.from({ length: n }, (_, i) => `res.status !== ${i}`)].join(" && ")}) return send(u);\n  return res;\n}\nexport async function GET() { return send("u"); }\n`;

  it("a normal-sized file is decided, and the same shape at a size that spends the budget is counted as not read, with the count in the row", () => {
    const small = run({ "app/api/sync/route.ts": heavy(5) });
    expect(reported(small)).toHaveLength(1);
    expect(row(small).evidence).not.toContain("work budget");
    const big = run({ "app/api/sync/route.ts": heavy(400) });
    expect(reported(big)).toEqual([]);
    expect(row(big).evidence).toContain("1 self-call on a failure path read as a retry that this pass could not decide or did not read");
    expect(row(big).evidence).toContain("(1 of them because the read of a file spent its work budget and stopped, so every self-call it had not yet decided in that file is not read)");
  });

  it("keeps main's class when the budget is spent, and the title and impact agree with it", () => {
    const r = row(run({ "app/api/sync/route.ts": heavy(400) }));
    expect(r.coverageClass).toBe("method-limit");
    expect(r.title).toBe("M9 uncapped retry/fan-out — 1 route/edge handler checked, limits of the method counted");
    expect(r.impact).toContain("1 self-call on a failure path was counted as not read as a retry");
    const withLibrary = row(run({ "app/api/sync/route.ts": `import pRetry from "p-retry";\nconst keep = pRetry;\n${heavy(400)}` }));
    expect(withLibrary.coverageClass).toBe("core-not-run");
    expect(withLibrary.title).toMatch(/^M9 partially assessed/);
  });

  it("clears and reports nothing it did not decide: another function of the file read before the budget ran out keeps its verdict", () => {
    const first = `async function ok(u: string): Promise<unknown> {\n  try { return await fetch(u); } catch { return ok(u); }\n}\n`;
    const fs = run({ "app/api/sync/route.ts": `${first}${heavy(400)}` });
    expect(reported(fs).map((f) => f.location)).toEqual(["app/api/sync/route.ts:2"]);
    expect(row(fs).evidence).toContain("(1 of them because the read of a file spent its work budget");
  });
});

describe("the row cites the tracker that holds the other-client gap, and says which failure paths it recognises (acceptance r4, defect review notes)", () => {
  const plain = `export async function GET() { return new Response("ok"); }\n`;

  it("names GitLab #3116, not the old number", () => {
    const evidence = row(run({ "app/api/sync/route.ts": plain })).evidence;
    expect(evidence).toContain("(the gap GitLab #3116 tracks)");
    expect(evidence).not.toContain("GitLab #1440 recorded");
  });

  it("lists the failure paths it recognises and the shapes it counts with the self-calls on no recognised path", () => {
    const evidence = row(run({ "app/api/sync/route.ts": plain })).evidence;
    expect(evidence).toContain("A failure path is recognised only as a `catch` block around a recognised call, a `.catch(…)` callback written inline on one, or the branch of a test on `res.ok`, a status or an `error` read from a database call; a self-call on any other failure path (the rejection argument of a two-argument `then`, a self-call joined to a response test by `||`, a `.catch` given a named handler) is counted with the other self-calls on no failure path this pass recognises.");
  });

  it.each([
    ["the rejection argument of a two-argument then", `function send(u: string): Promise<unknown> {\n  return fetch(u).then((r) => r, () => send(u));\n}\nexport async function GET() { return send("u"); }\n`],
    ["a self-call or-ed with a response test", `async function send(u: string): Promise<unknown> {\n  const res = await fetch(u);\n  return res.ok || send(u);\n}\nexport async function GET() { return send("u"); }\n`],
    ["a catch given a named handler", `function again(): void {}\nfunction send(u: string): Promise<unknown> {\n  return fetch(u).catch(send);\n}\nasync function wrap(u: string): Promise<unknown> {\n  const handler = () => wrap(u);\n  return fetch(u).catch(handler);\n}\nexport async function GET() { return [send("u"), wrap("u")]; }\n`],
  ])("counts %s with the self-calls on no recognised path, as before", (_name, text) => {
    const fs = run({ "app/api/sync/route.ts": text });
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toMatch(/[01] other self-calls? on no failure path this pass recognises/);
  });

  it("visits a catch clause's binding: a self-call there is counted as before", () => {
    const fs = run({ "app/api/sync/route.ts": `async function send(u: string): Promise<unknown> {\n  try { return await fetch(u); } catch ({ message = send(u) }) { return message; }\n}\nexport async function GET() { return send("u"); }\n` });
    expect(reported(fs)).toEqual([]);
    expect(row(fs).evidence).toContain("1 other self-call on no failure path this pass recognises");
  });
});

import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as branch from "./mw-sole-authz.js";
import { leftOutOfQueryScan } from "./shipping-path.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// MR !355 round 5 (355-S1-1, 355-S1-2, 355-S1-3). Four review rounds each fixed the shapes a reviewer
// named and the next round found another variant of the same class. This file is the class, generated.
//
// THE INVARIANT the secret-check credit implements (src/scan/mw-sole-authz.ts, SecretJudge): a route
// is self-authenticated only if (a) a value the caller controls from the request (b) is compared with
// a secret (a credential-named environment value, not configuration, not public) (c) by an expression
// whose result (d) reaches, on the code every request runs, a decision that denies when the comparison
// fails; through a helper or wrapper only when the binding called is really that function, awaited
// when async, and really executed.
//
// THE SET. Each carrier (how the comparison reaches the handler) is crossed with every way one clause
// can fail, and with the deny-capable twins. Every row states its truth up front: `check` when all
// four clauses hold, `none` when one is broken. Then, with main's detector run beside the branch's:
//   1. a `none` row REPORTS on the branch. The only exception is a row main clears too, whose broken
//      clause is owned by an open issue (`issue`): the branch keeps main's verdict there, it does not
//      widen this merge request, and the row is counted under that issue;
//   2. a `check` row CLEARS on the branch, unless its shape is one this pass does not follow
//      (`undercredit`), which must then report on main too;
//   3. whatever the labels say, no row main REPORTS is cleared by the branch unless it is a `check`.
// The reviewer probes of all four rounds ride along as named rows (reviewer-probes.json), each with
// the truth read from its source.
//
// Main's detector and its path rule are pinned verbatim (checked by git blob id; unchanged on main from
// aaf6c4710 to d8cb86a19) and loaded from a
// temporary copy whose imports point back at this tree, as src/pentest/redaction-differential.test.ts
// does: the `.pinned` extension keeps it out of typecheck, lint, knip and the duplication check.
const MAIN_BLOB = "5d042e4a7217fe39292f37816ad89f61c011f163";
const MAIN_PATH_RULE_BLOB = "9e1762d001fe6122876e5e138bb89b4270e35d82";
const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(HERE, "__fixtures__", "mw-sole-authz-differential");

type Analyze = typeof branch.analyzeMiddlewareSoleAuthz;
let main: Analyze;
let mainLeftOut: typeof leftOutOfQueryScan;
let mainDir: string;
const blobId = (bytes: Buffer): string => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

beforeAll(async () => {
  const bytes = readFileSync(join(FIXTURE, "mw-sole-authz.ts.pinned"));
  expect(blobId(bytes), "mw-sole-authz.ts.pinned is not main's file byte for byte").toBe(MAIN_BLOB);
  mainDir = mkdtempSync(join(tmpdir(), "harvey-mw-sole-authz-main-"));
  const source = bytes
    .toString("utf8")
    .replace(/from "\.\.\//g, `from "${dirname(HERE)}/`)
    .replace(/from "\.\//g, `from "${HERE}/`)
    .replace('from "typescript"', `from "${createRequire(import.meta.url).resolve("typescript")}"`);
  writeFileSync(join(mainDir, "mw-sole-authz.ts"), source);
  main = ((await import(join(mainDir, "mw-sole-authz.ts"))) as typeof branch).analyzeMiddlewareSoleAuthz;
  const rule = readFileSync(join(FIXTURE, "shipping-path.ts.pinned"));
  expect(blobId(rule), "shipping-path.ts.pinned is not main's file byte for byte").toBe(MAIN_PATH_RULE_BLOB);
  writeFileSync(join(mainDir, "shipping-path.ts"), rule);
  mainLeftOut = ((await import(join(mainDir, "shipping-path.ts"))) as { leftOutOfQueryScan: typeof leftOutOfQueryScan }).leftOutOfQueryScan;
});
afterAll(() => {
  rmSync(mainDir, { recursive: true, force: true });
});

type Verdict = "REPORT" | "clear";
type Owner = number | string;
interface Row {
  id: string;
  files: Record<string, string>;
  truth: "check" | "none";
  /** A `none` row main clears too: the open issue that owns the broken clause. */
  issue?: Owner;
  /** A `check` row this pass does not follow: the open issue or trade-off that owns the shape. */
  undercredit?: Owner;
}

// ---- The scaffold every row shares: a confirmed sign-in gate over every URL, and a service-role read. ----
const GATE = `import { NextResponse } from "next/server";\nimport { getToken } from "next-auth/jwt";\nexport async function middleware(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL("/login", req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };\n`;
const BASE: Record<string, string> = {
  "middleware.ts": GATE,
  "lib/admin.ts": `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);`,
  "package.json": JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11", "@supabase/supabase-js": "^2.45.0", "@t3-oss/env-nextjs": "0.13.11" } }),
};
const R = "app/api/report/route.ts";
const UP = "../../../";
const READ = `const { data } = await admin.from("reports").select("*");\n  return Response.json(data);`;
const DENY = `return new Response("no", { status: 401 });`;
const HEADER = `req.headers.get("authorization")`;
const HANDLER = `async (req) => {\n  ${READ}\n}`;
const T3 = { "env.ts": `import { createEnv } from "@t3-oss/env-nextjs";\nexport const env = createEnv({ server: { CRON_SECRET: 1, NEXTAUTH_URL: 1, KEYCLOAK_ISSUER: 1, APP_URL: 1, PLAN_TIER: 1, DEPLOY_STAGE: 1 }, client: { NEXT_PUBLIC_APP_KEY: 1 }, experimental__runtimeEnv: {} });` };

function verdict(analyze: Analyze, row: Row): Verdict {
  const r = analyze(Object.entries({ ...BASE, ...row.files }).map(([path, text]) => ({ path, text })));
  expect(r.census, `${row.id}: the scaffold must yield one gated route with a privileged read`).toMatchObject({ privilegedRoutes: 1, covered: 1 });
  expect(r.census.selfAuthenticatedByName, `${row.id}: cleared by a name, which this set does not test`).toBe(0);
  return r.census.emitted > 0 ? "REPORT" : "clear";
}

// ---- Clause (b): what is compared against. `pre` is what the file reading it needs at module level. ----
interface Secret { id: string; expr: string; pre: (up: string) => string; files: Record<string, string>; real: boolean; issue?: Owner }
const env = (name: string, real: boolean, issue?: Owner): Secret => ({ id: `process.env.${name}`, expr: `process.env.${name}`, pre: () => "", files: {}, real, issue });
const t3 = (name: string, real: boolean): Secret => ({ id: `T3 env.${name}`, expr: `env.${name}`, pre: (up) => `import { env } from "${up}env";`, files: T3, real });
const destructured = (name: string, real: boolean, fallback = ""): Secret => ({ id: `destructured ${name}${fallback ? " with a default" : ""}`, expr: name, pre: () => `const { ${name}${fallback} } = process.env;`, files: {}, real });
const ENV_SECRET = env("CRON_SECRET", true);
const T3_SECRET = t3("CRON_SECRET", true);
const SECRETS: Secret[] = [
  ENV_SECRET,
  T3_SECRET,
  destructured("CRON_SECRET", true),
  env("WEBHOOK_SIGNING_SECRET", true),
  t3("CRON_SECRET", true),
  // Configuration and public values: not secrets. Main's reader counts any `process.env.NAME` it sees (GitLab #2294).
  env("APP_URL", false, 2294),
  env("NEXTAUTH_URL", false, 2294),
  env("NEXT_PUBLIC_API_KEY", false),
  env("RECAPTCHA_SITE_KEY", false, 2294),
  env("API_KEY_ID", false, 2294),
  t3("APP_URL", false),
  t3("NEXTAUTH_URL", false),
  t3("KEYCLOAK_ISSUER", false),
  t3("NEXT_PUBLIC_APP_KEY", false),
  destructured("APP_URL", false),
  destructured("KEYCLOAK_ISSUER", false),
  destructured("CRON_SECRET", false, ` = "dev"`),
  // Names with no credential word and no configuration suffix: only the positive rule refuses them.
  env("PLAN_TIER", false, 2294),
  t3("PLAN_TIER", false),
  t3("DEPLOY_STAGE", false),
  destructured("PLAN_TIER", false),
];

// ---- Clause (a): what the secret is compared with, written for a function whose request is `req`. ----
interface Input { id: string; expr: string; real: boolean; issue?: Owner }
const INPUTS: Input[] = [
  { id: "a header", expr: HEADER, real: true },
  { id: "a query parameter", expr: `new URL(req.url).searchParams.get("token")`, real: true },
  { id: "a header with a fallback", expr: `(req.headers.get("x-api-key") ?? "")`, real: true },
  { id: "a constant", expr: `"static"`, real: false },
  { id: "a stored value", expr: `globalThis.lastKey`, real: false },
  // Request values the caller does not choose, and a lookup into the app's own values (GitLab #2295).
  { id: "the request method", expr: `req.method`, real: false, issue: 2295 },
  { id: "a lookup keyed by the request", expr: `({ pro: "p1", free: "p0" })[new URL(req.url).searchParams.get("tier")]`, real: false, issue: 2295 },
  { id: "whether a header is present", expr: `req.headers.has("authorization")`, real: false, issue: 2295 },
];

// ---- Clause (c): the comparison, as an expression that is truthy when the caller holds the secret. ----
interface Compare { id: string; ok: (i: string, s: string) => string; pre: string; real: boolean; issue?: Owner }
const EQ: Compare = { id: "===", ok: (i, s) => `${i} === ${s}`, pre: "", real: true };
const COMPARES: Compare[] = [
  EQ,
  { id: "timingSafeEqual", ok: (i, s) => `timingSafeEqual(Buffer.from(${i} ?? ""), Buffer.from(${s} ?? ""))`, pre: `import { timingSafeEqual } from "node:crypto";`, real: true },
  // `==`: an unset secret equals a missing header (GitLab #2295).
  { id: "loose ==", ok: (i, s) => `${i} == ${s}`, pre: "", real: false, issue: 2295 },
  { id: "lengths only", ok: (i, s) => `${i}.length === ${s}.length`, pre: "", real: false, issue: 2339 },
  { id: "types only", ok: (i, s) => `typeof ${i} === typeof ${s}`, pre: "", real: false, issue: 2339 },
  { id: "first characters only", ok: (i, s) => `${i}[0] === ${s}[0]`, pre: "", real: false, issue: 2339 },
  { id: "a prefix of the secret", ok: (i, s) => `${i} === ${s}.slice(0, 4)`, pre: "", real: false, issue: 2339 },
  { id: "the input with itself", ok: (i) => `${i} === ${i}`, pre: "", real: false },
  { id: "the secret with a constant", ok: (_i, s) => `${s} === "expected"`, pre: "", real: false },
  { id: "both merely present", ok: (i, s) => `Boolean(${i}) && Boolean(${s})`, pre: "", real: false },
];

// ---- Clause (d): what the code does with the comparison `ok`, in the function that receives `req`. ----
interface Use { id: string; of: (ok: string) => string; real: boolean; issue?: Owner; undercredit?: Owner }
const GUARD: Use = { id: "if (!ok) return 401", of: (ok) => `if (!(${ok})) ${DENY}`, real: true };
const USES: Use[] = [
  GUARD,
  { id: "a local, then if (!ok) return 401", of: (ok) => `const ok = ${ok};\n  if (!ok) ${DENY}`, real: true },
  { id: "if (!ok) throw", of: (ok) => `if (!(${ok})) throw new Error("unauthorized");`, real: true },
  { id: "if (!ok) { log; return 401 }", of: (ok) => `if (!(${ok})) {\n    console.warn("denied");\n    ${DENY}\n  }`, real: true },
  { id: "let ok = false; try { ok = … } catch { ok = false }; if (!ok) return 401", of: (ok) => `let ok = false;\n  try { ok = ${ok}; } catch { ok = false; }\n  if (!ok) ${DENY}`, real: true },
  { id: "the result ignored", of: (ok) => `${ok};`, real: false, issue: 2332 },
  { id: "the result only logged", of: (ok) => `console.log(${ok});`, real: false, issue: 2332 },
  { id: "the result assigned and never read", of: (ok) => `const ok = ${ok};`, real: false, issue: 2332 },
  { id: "a mismatch only logs", of: (ok) => `if (!(${ok})) console.warn("mismatch");`, real: false, issue: 2332 },
  { id: "a match only logs", of: (ok) => `if (${ok}) console.log("authorized");`, real: false, issue: 2332 },
  { id: "both outcomes only log", of: (ok) => `if (${ok}) { console.log("a"); } else { console.log("b"); }`, real: false, issue: 2332 },
  { id: "|| true", of: (ok) => `if (!(${ok} || true)) ${DENY}`, real: false, issue: 2333 },
  { id: "a throw the code's own try swallows", of: (ok) => `try { if (!(${ok})) throw new Error("no"); } catch (e) { console.warn(e); }`, real: false, issue: 2332 },
  { id: "the local reassigned to true", of: (ok) => `let ok = ${ok};\n  ok = true;\n  if (!ok) ${DENY}`, real: false, issue: 2339 },
  // Checks that run for some requests only: GitLab #2284 owns the flow-insensitive reading on main.
  { id: "only for POST, by &&", of: (ok) => `if (req.method === "POST" && !(${ok})) ${DENY}`, real: false, issue: 2284 },
  { id: "only for POST, by a nested if", of: (ok) => `if (req.method === "POST") { if (!(${ok})) ${DENY} }`, real: false, issue: 2284 },
  { id: "only when another header is sent", of: (ok) => `if (req.headers.get("x-strict") && !(${ok})) ${DENY}`, real: false, issue: 2284 },
  { id: "in a nested function never called", of: (ok) => `const verify = async () => { if (!(${ok})) throw new Error("no"); };`, real: false, issue: 2284 },
  { id: "a hard-coded bypass", of: (ok) => `if (!(${ok} || req.headers.get("x-debug") === "letmein")) ${DENY}`, real: false, issue: 2333 },
  // Inverted: the caller who does NOT hold the secret is the one who gets an answer fetched for them.
  { id: "a mismatch returns fetched data, a match gets the 401", of: (ok) => `if (!(${ok})) return Response.json(await (await fetch("http://internal/data")).json());\n  ${DENY}`, real: false, issue: 2339 },
  // "On every path": what can end the request before the check is reached.
  { id: "a 405 for other methods first, then the check", of: (ok) => `if (req.method !== "GET") return new Response("no", { status: 405 });\n  if (!(${ok})) ${DENY}`, real: true },
  { id: "a throw for a missing body first, then the check", of: (ok) => `if (!req.body) throw new Error("empty");\n  if (!(${ok})) ${DENY}`, real: true },
  { id: "the read is returned for GET before the check", of: (ok) => `if (req.method === "GET") {\n    ${READ}\n  }\n  if (!(${ok})) ${DENY}`, real: false, issue: 2284 },
  { id: "the read is returned inside a loop before the check", of: (ok) => `for (const id of new URL(req.url).searchParams.getAll("id")) {\n    ${READ}\n  }\n  if (!(${ok})) ${DENY}`, real: false, issue: 2284 },
  // An early answer built from literals alone carries nothing the route read (inbox-zero's /api/health).
  { id: "an unkeyed request gets a literal answer first, then the check", of: (ok) => `if (!req.headers.get("x-key")) return Response.json({ ok: true });\n  if (!(${ok})) ${DENY}`, real: true },
  // A real check this pass does not credit through #2204's readers: it does not tell a computed but
  // harmless early answer from an early return of the route's work.
  { id: "an unkeyed request gets a computed answer first, then the check", of: (ok) => `if (!req.headers.get("x-key")) return Response.json({ url: req.url });\n  if (!(${ok})) ${DENY}`, real: true, undercredit: 2276 },
];

// ---- A helper's body, given `eq` (truthy on a match) over its parameter `p`: what it returns. ----
interface Body { id: string; of: (eq: string, p: string) => string; real: boolean; issue?: Owner }
const BODIES: Body[] = [
  { id: "return eq", of: (eq) => `return ${eq};`, real: true },
  { id: "if (!eq) return false; return true", of: (eq) => `if (!(${eq})) return false; return true;`, real: true },
  { id: "if (!eq) throw; return true", of: (eq) => `if (!(${eq})) throw new Error("no"); return true;`, real: true },
  { id: "an absent value fails first", of: (eq, p) => `if (!${p}) return false; return ${eq};`, real: true },
  { id: "a local through ?: true : false", of: (eq) => `const ok = ${eq}; return ok ? true : false;`, real: true },
  // 355-S1-3: results under which `if (!helper(…)) return 401` denies nobody. GitLab #2301 owns the forms main clears.
  { id: "two truthy objects", of: (eq) => `if (!(${eq})) return { valid: false }; return { valid: true };`, real: false, issue: 2301 },
  { id: "a string against true", of: (eq) => `if (!(${eq})) return "mismatch"; return true;`, real: false, issue: 2301 },
  { id: "1 against true", of: (eq) => `if (!(${eq})) return 1; return true;`, real: false, issue: 2301 },
  { id: "the same value on both branches", of: (eq) => `if (${eq}) { return true; } else { return true; }`, real: false },
  { id: "a mismatch only logs, then true", of: (eq) => `if (!(${eq})) console.warn("mismatch"); return true;`, real: false },
  { id: "a throw its own try swallows", of: (eq) => `try { if (!(${eq})) throw new Error("no"); } catch (e) { console.warn(e); } return true;`, real: false },
  { id: "|| true", of: (eq) => `return ${eq} || true;`, real: false },
  { id: "nothing returned", of: (eq) => `${eq};`, real: false },
  { id: "true outside production", of: (eq) => `if (process.env.NODE_ENV !== "production") return true; return ${eq};`, real: false, issue: 2333 },
  { id: "a hard-coded bypass", of: (eq, p) => `return ${eq} || ${p} === "letmein";`, real: false, issue: 2333 },
  // A bypass that comes AFTER an honest early `return false`. A caller without the secret can then get
  // both a falsy and a truthy result, which is what the one-truthiness rule of `predicate` refuses: with
  // the bypass first, the helper's first result is truthy and the route's `if (!helper(…))` fails on its
  // own, so only this order shows that rule working (mutation M4 passed every row before these two).
  { id: "an absent value fails first, then true outside production", of: (eq, p) => `if (!${p}) return false; if (process.env.NODE_ENV !== "production") return true; return ${eq};`, real: false, issue: 2333 },
  { id: "an absent value fails first, then a hard-coded bypass", of: (eq, p) => `if (!${p}) return false; if (${p} === "letmein") return true; return ${eq};`, real: false, issue: 2333 },
];

// ---- Carriers: how the comparison reaches the handler. Each builds the files from one choice per clause. ----
interface Choice { input: Input; secret: Secret; compare: Compare; use: Use; body: Body }
const routeFn = (pre: string[], body: string) => `import { admin } from "${UP}lib/admin";\n${pre.filter((l) => l !== "").join("\n")}\nexport async function GET(req) {\n  ${body}\n  ${READ}\n}`;
const routeConst = (pre: string[], value: string) => `import { admin } from "${UP}lib/admin";\n${pre.filter((l) => l !== "").join("\n")}\nexport const GET = ${value};`;
const lib = (pre: string[], code: string) => `${pre.filter((l) => l !== "").join("\n")}\n${code}`;
const ERROR_WRAPPER = `export function withError(scope, h) { return async (req, ctx) => { try { return await h(req, ctx); } catch (e) { return new Response("error", { status: 500 }); } }; }`;
interface Carrier { id: string; helper: boolean; build: (c: Choice) => Record<string, string> }
const CARRIERS: Carrier[] = [
  { id: "inline", helper: false, build: ({ input, secret, compare, use }) => ({ ...secret.files, [R]: routeFn([secret.pre(UP), compare.pre], use.of(compare.ok(input.expr, secret.expr))) }) },
  {
    id: "a local helper",
    helper: true,
    build: ({ input, secret, compare, use, body }) => ({ ...secret.files, [R]: routeFn([secret.pre(UP), compare.pre, `function isCron(h) { ${body.of(compare.ok("h", secret.expr), "h")} }`], use.of(`isCron(${input.expr})`)) }),
  },
  {
    id: "an imported helper",
    helper: true,
    build: ({ input, secret, compare, use, body }) => ({ ...secret.files, "lib/chk.ts": lib([secret.pre("../"), compare.pre], `export function isCron(h) { ${body.of(compare.ok("h", secret.expr), "h")} }`), [R]: routeFn([`import { isCron } from "${UP}lib/chk";`], use.of(`isCron(${input.expr})`)) }),
  },
  {
    id: "an imported async helper, awaited",
    helper: true,
    build: ({ input, secret, compare, use, body }) => ({ ...secret.files, "lib/chk.ts": lib([secret.pre("../"), compare.pre], `export async function isCron(h) { ${body.of(compare.ok("h", secret.expr), "h")} }`), [R]: routeFn([`import { isCron } from "${UP}lib/chk";`], use.of(`(await isCron(${input.expr}))`)) }),
  },
  {
    id: "an imported compare helper",
    helper: true,
    build: ({ input, secret, compare, use, body }) => ({ ...secret.files, "lib/eq.ts": lib([compare.pre], `export function same(a, b) { ${body.of(compare.ok("a", "b"), "a")} }`), [R]: routeFn([secret.pre(UP), `import { same } from "${UP}lib/eq";`], use.of(`same(${input.expr}, ${secret.expr})`)) }),
  },
  {
    id: "a factory's comparer",
    helper: true,
    build: ({ input, secret, compare, use, body }) => ({ ...secret.files, "lib/guard.ts": lib([secret.pre("../"), compare.pre], `export function makeGuard() { return (v) => { ${body.of(compare.ok("v", secret.expr), "v")} }; }`), [R]: routeFn([`import { makeGuard } from "${UP}lib/guard";`], `const guard = makeGuard();\n  ${use.of(`guard(${input.expr})`)}`) }),
  },
  {
    id: "a wrapper argument",
    helper: true,
    build: ({ input, secret, compare, use, body }) => ({
      ...secret.files,
      "lib/guard.ts": lib([secret.pre("../"), compare.pre], `export function makeGuard() { return (v) => { ${body.of(compare.ok("v", secret.expr), "v")} }; }`),
      "lib/wrap.ts": `export function withGuard(guard, h) { return async (req) => {\n  ${use.of(`guard(${input.expr})`)}\n  return h(req);\n}; }`,
      [R]: routeConst([`import { makeGuard } from "${UP}lib/guard";`, `import { withGuard } from "${UP}lib/wrap";`], `withGuard(makeGuard(), ${HANDLER})`),
    }),
  },
  {
    id: "a wrapper's returned handler",
    helper: false,
    build: ({ input, secret, compare, use }) => ({ ...secret.files, "lib/wrap.ts": lib([secret.pre("../"), compare.pre], `export function withKey(h) { return async (req) => {\n  ${use.of(compare.ok(input.expr, secret.expr))}\n  return h(req);\n}; }`), [R]: routeConst([`import { withKey } from "${UP}lib/wrap";`], `withKey(${HANDLER})`) }),
  },
  {
    id: "composed wrappers",
    helper: false,
    build: ({ input, secret, compare, use }) => ({ ...secret.files, "lib/wrap.ts": lib([secret.pre("../"), compare.pre], `export function withKey(h) { return async (req) => {\n  ${use.of(compare.ok(input.expr, secret.expr))}\n  return h(req);\n}; }\n${ERROR_WRAPPER}`), [R]: routeConst([`import { withError, withKey } from "${UP}lib/wrap";`], `withError("report", withKey(${HANDLER}))`) }),
  },
];

const REAL: Choice = { input: INPUTS[0] as Input, secret: ENV_SECRET, compare: EQ, use: GUARD, body: BODIES[0] as Body };
// One row: the real choice with one clause varied (and the secret source named, since main's reader
// sees `process.env.NAME` only: the two sources exercise the parity and the strict judgement).
function row(section: string, carrier: Carrier, choice: Choice, varied: { id: string; real: boolean; issue?: Owner; undercredit?: Owner }): Row {
  return { id: `${section} | ${carrier.id} | ${choice.secret.id} | ${varied.id}`, files: carrier.build(choice), truth: varied.real ? "check" : "none", issue: varied.issue, undercredit: varied.undercredit };
}
const generated: Row[] = [];
for (const carrier of CARRIERS) {
  for (const secret of [ENV_SECRET, T3_SECRET]) {
    for (const use of USES) generated.push(row("(d) use", carrier, { ...REAL, secret, use }, use));
    for (const input of INPUTS) generated.push(row("(a) input", carrier, { ...REAL, secret, input }, input));
    for (const compare of COMPARES) generated.push(row("(c) comparison", carrier, { ...REAL, secret, compare }, compare));
    if (carrier.helper) for (const body of BODIES) generated.push(row("(c) helper result", carrier, { ...REAL, secret, body }, body));
  }
  for (const secret of SECRETS.slice(2)) generated.push(row("(b) secret", carrier, { ...REAL, secret }, secret));
}

// ---- Binding and execution: the call is not the function it seems, is not awaited, or never runs. ----
const GUARD_LIB = (s: Secret) => ({ ...s.files, "lib/guard.ts": lib([s.pre("../")], `export function makeGuard() { return (v) => v === ${s.expr}; }`) });
const wrapperArg = (s: Secret, wrap: string, value = `withGuard(makeGuard(), ${HANDLER})`, extra = ""): Record<string, string> => ({ ...GUARD_LIB(s), "lib/wrap.ts": wrap, [R]: `${routeConst([`import { makeGuard } from "${UP}lib/guard";`, `import { withGuard } from "${UP}lib/wrap";`], value)}${extra}` });
const CHECKED = (ok: string) => `if (!(${ok})) ${DENY}`;
const KEY_WRAPPER = (s: Secret, inner: string) => ({ ...s.files, "lib/wrap.ts": lib([s.pre("../")], `export function withKey(h) { ${inner} }`) });
const CHECKING = (s: Secret) => `return async (req) => {\n  ${CHECKED(`${HEADER} === ${s.expr}`)}\n  return h(req);\n};`;
const HELPER_LIB = (s: Secret, async = "") => ({ ...s.files, "lib/chk.ts": lib([s.pre("../")], `export ${async}function isCron(h) { return h === ${s.expr}; }`) });
const IMPORT_HELPER = `import { isCron } from "${UP}lib/chk";`;
for (const s of [ENV_SECRET, T3_SECRET]) {
  const add = (id: string, truth: Row["truth"], files: Record<string, string>, issue?: Owner) => generated.push({ id: `binding | ${s.id} | ${id}`, files, truth, issue });
  // A wrapper handed a comparer (355-S1-1).
  add("wrapper: the guard denies on the request", "check", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  ${CHECKED(`guard(${HEADER})`)}\n  return h(req);\n}; }`));
  add("wrapper: a mismatch still runs the handler", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  if (!guard(${HEADER})) return h(req);\n  return h(req);\n}; }`));
  add("wrapper: a mismatch runs the handler under await", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  if (!guard(${HEADER})) { console.warn("no key"); return await h(req); }\n  return h(req);\n}; }`));
  add("wrapper: the guard is never called", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => h(req); }`));
  add("wrapper: a shadowing local is the one called", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  { const guard = (v) => true; ${CHECKED(`guard(${HEADER})`)} }\n  return h(req);\n}; }`));
  add("wrapper: the parameter is reassigned first", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  guard = (v) => true;\n  ${CHECKED(`guard(${HEADER})`)}\n  return h(req);\n}; }`));
  add("wrapper: the parameter is reassigned after the check", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  ${CHECKED(`guard(${HEADER})`)}\n  guard = (v) => true;\n  return h(req);\n}; }`));
  add("wrapper: the guard is checked once at wrap time, on a stored value", "none", wrapperArg(s, `export function withGuard(guard, h) { if (!guard(globalThis.bootKey)) throw new Error("no"); return h; }`));
  add("wrapper: the handler is returned untouched", "none", wrapperArg(s, `export function withGuard(guard, h) { return h; }`));
  add("wrapper: the checked handler is returned only when a flag is unset", "none", wrapperArg(s, `export function withGuard(guard, h) { if (process.env.DISABLE_AUTH) return h; return async (req) => {\n  ${CHECKED(`guard(${HEADER})`)}\n  return h(req);\n}; }`));
  add("wrapper: the checked function is built and dropped", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  ${CHECKED(`guard(${HEADER})`)}\n  return h(req);\n}; }`, HANDLER, `\nwithGuard(makeGuard(), GET);`));
  add("wrapper: the handler runs before the guard's verdict is read", "none", wrapperArg(s, `export function withGuard(guard, h) { return async (req) => {\n  const res = await h(req);\n  guard(${HEADER});\n  return res;\n}; }`));
  add("wrapper: the guard is another argument, a logger", "none", { ...GUARD_LIB(s), "lib/wrap.ts": `export function withLog(log, h) { return async (req) => { log(req.url); return h(req); }; }`, [R]: routeConst([`import { makeGuard } from "${UP}lib/guard";`, `import { withLog } from "${UP}lib/wrap";`], `withLog(makeGuard(), ${HANDLER})`) });
  add("wrapper: two wrappers, the outer calling the guard and dropping the result", "none", { ...GUARD_LIB(s), "lib/wrap.ts": `export function withGuard(guard, h) { return async (req) => h(req); }\nexport function withOuter(check, h) { return async (req) => { check(${HEADER}); return h(req); }; }`, [R]: routeConst([`import { makeGuard } from "${UP}lib/guard";`, `import { withGuard, withOuter } from "${UP}lib/wrap";`], `withOuter(makeGuard(), withGuard(null, ${HANDLER}))`) });
  // A wrapper whose returned function checks.
  add("returned handler: exported", "check", { ...KEY_WRAPPER(s, CHECKING(s)), [R]: routeConst([`import { withKey } from "${UP}lib/wrap";`], `withKey(${HANDLER})`) });
  add("returned handler: exported under an alias", "check", { ...KEY_WRAPPER(s, CHECKING(s)), [R]: `import { admin } from "${UP}lib/admin";\nimport { withKey } from "${UP}lib/wrap";\nconst handler = withKey(${HANDLER});\nexport { handler as GET };` });
  add("returned handler: only POST is wrapped, GET reads unchecked", "none", { ...KEY_WRAPPER(s, CHECKING(s)), [R]: `${routeConst([`import { withKey } from "${UP}lib/wrap";`], `withKey(${HANDLER})`).replace("export const GET", "export const POST")}\nexport async function GET(req) {\n  ${READ}\n}` });
  add("returned handler: the wrapper returns the raw handler when a flag is set", "none", { ...KEY_WRAPPER(s, `if (process.env.SKIP_KEY_CHECK) return h;\n${CHECKING(s)}`), [R]: routeConst([`import { withKey } from "${UP}lib/wrap";`], `withKey(${HANDLER})`) });
  add("returned handler: the check sits in a function the wrapper returns but nothing calls", "none", { ...KEY_WRAPPER(s, `const checked = async (req) => {\n  ${CHECKED(`${HEADER} === ${s.expr}`)}\n  return h(req);\n};\nreturn h;`), [R]: routeConst([`import { withKey } from "${UP}lib/wrap";`], `withKey(${HANDLER})`) });
  add("returned handler: compares the wrapper's own argument, not the request", "none", { ...s.files, "lib/wrap.ts": lib([s.pre("../")], `export function withPlan(h, key) { return async (req) => {\n  ${CHECKED(`key === ${s.expr}`)}\n  return h(req);\n}; }`), [R]: routeConst([`import { withPlan } from "${UP}lib/wrap";`], `withPlan(${HANDLER}, "static")`) });
  // A helper the route calls.
  add("helper: called and tested", "check", { ...HELPER_LIB(s), [R]: routeFn([IMPORT_HELPER], CHECKED(`isCron(${HEADER})`)) });
  add("helper: async, awaited", "check", { ...HELPER_LIB(s, "async "), [R]: routeFn([IMPORT_HELPER], CHECKED(`await isCron(${HEADER})`)) });
  add("helper: async, tested without await", "none", { ...HELPER_LIB(s, "async "), [R]: routeFn([IMPORT_HELPER], CHECKED(`isCron(${HEADER})`)) }, 2301);
  add("helper: async, awaited into a local that is then replaced by the promise of another call", "none", { ...HELPER_LIB(s, "async "), [R]: routeFn([IMPORT_HELPER], `let ok = await isCron(${HEADER});\n  ok = isCron("x");\n  if (!ok) ${DENY}`) }, 2339);
  add("helper: a shadowing local of the same name is the one called", "none", { ...HELPER_LIB(s), [R]: routeFn([IMPORT_HELPER], `{ const isCron = (h) => true; ${CHECKED(`isCron(${HEADER})`)} }`) }, 2339);
  add("helper: the request-holding parameter is overwritten with the secret", "none", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export function isCron(h) { h = ${s.expr}; return h === ${s.expr}; }`), [R]: routeFn([IMPORT_HELPER], CHECKED(`isCron(${HEADER})`)) }, 2339);
  add("helper: throws on a mismatch, called as a statement", "check", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export function assertCron(h) { if (h !== ${s.expr}) throw new Error("no"); }`), [R]: routeFn([`import { assertCron } from "${UP}lib/chk";`], `assertCron(${HEADER});`) });
  add("helper: throws on a mismatch, but the route's own try swallows it", "none", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export function assertCron(h) { if (h !== ${s.expr}) throw new Error("no"); }`), [R]: routeFn([`import { assertCron } from "${UP}lib/chk";`], `try { assertCron(${HEADER}); } catch (e) { console.warn(e); }`) }, 2339);
  add("helper: async, throws on a mismatch, called without await", "none", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export async function assertCron(h) { if (h !== ${s.expr}) throw new Error("no"); }`), [R]: routeFn([`import { assertCron } from "${UP}lib/chk";`], `assertCron(${HEADER});`) }, 2339);
  add("helper: returns a 401 response or nothing, and the route returns it", "check", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export function verifyCron(req) { if (${HEADER} !== ${s.expr}) return new Response("no", { status: 401 }); }`), [R]: routeFn([`import { verifyCron } from "${UP}lib/chk";`], `const denied = verifyCron(req);\n  if (denied) return denied;`) });
  add("helper: returns a 401 response or nothing, and the route drops it", "none", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export function verifyCron(req) { if (${HEADER} !== ${s.expr}) return new Response("no", { status: 401 }); }`), [R]: routeFn([`import { verifyCron } from "${UP}lib/chk";`], `verifyCron(req);`) });
  add("helper: an object result, the route testing the object", "none", { ...s.files, "lib/chk.ts": lib([s.pre("../")], `export function check(h) { return { valid: h === ${s.expr} }; }`), [R]: routeFn([`import { check } from "${UP}lib/chk";`], CHECKED(`check(${HEADER})`)) }, 2301);
  // 355-S1-3: an async helper's promise is always truthy. Every helper carrier, called without `await`.
  const asyncLib = (code: string) => ({ ...s.files, "lib/chk.ts": lib([s.pre("../")], code) });
  add("no await: an async local helper", "none", { ...s.files, [R]: routeFn([s.pre(UP), `async function isCron(h) { return h === ${s.expr}; }`], CHECKED(`isCron(${HEADER})`)) }, 2301);
  add("no await: an async compare helper", "none", { ...s.files, "lib/eq.ts": `export async function same(a, b) { return a === b; }`, [R]: routeFn([s.pre(UP), `import { same } from "${UP}lib/eq";`], CHECKED(`same(${HEADER}, ${s.expr})`)) }, 2301);
  add("no await: an async factory comparer", "none", { ...asyncLib(`export function makeGuard() { return async (v) => v === ${s.expr}; }`), [R]: routeFn([`import { makeGuard } from "${UP}lib/chk";`], `const guard = makeGuard();\n  ${CHECKED(`guard(${HEADER})`)}`) }, 2301);
  add("no await: an async guard called by a wrapper", "none", { ...asyncLib(`export function makeGuard() { return async (v) => v === ${s.expr}; }`), "lib/wrap.ts": `export function withGuard(guard, h) { return async (req) => {\n  ${CHECKED(`guard(${HEADER})`)}\n  return h(req);\n}; }`, [R]: routeConst([`import { makeGuard } from "${UP}lib/chk";`, `import { withGuard } from "${UP}lib/wrap";`], `withGuard(makeGuard(), ${HANDLER})`) }, 2301);
  add("no await: an async helper two helpers deep", "none", { ...asyncLib(`async function inner(h) { return h === ${s.expr}; }\nexport function isCron(h) { return inner(h); }`), [R]: routeFn([IMPORT_HELPER], CHECKED(`isCron(${HEADER})`)) }, 2301);
  add("no await: the promise kept in a local and tested", "none", { ...HELPER_LIB(s, "async "), [R]: routeFn([IMPORT_HELPER], `const ok = isCron(${HEADER});\n  if (!ok) ${DENY}`) }, 2301);
  add("no await: the twin, awaited two helpers deep", "check", { ...asyncLib(`async function inner(h) { return h === ${s.expr}; }\nexport async function isCron(h) { return inner(h); }`), [R]: routeFn([IMPORT_HELPER], CHECKED(`await isCron(${HEADER})`)) });
  // Two handlers in one route module.
  add("two handlers: each checks", "check", { ...s.files, [R]: `import { admin } from "${UP}lib/admin";\n${s.pre(UP)}\nexport async function GET(req) {\n  ${CHECKED(`${HEADER} === ${s.expr}`)}\n  ${READ}\n}\nexport async function POST(req) {\n  ${CHECKED(`${HEADER} === ${s.expr}`)}\n  ${READ}\n}` });
  add("two handlers: POST checks, GET reads unchecked", "none", { ...s.files, [R]: `import { admin } from "${UP}lib/admin";\n${s.pre(UP)}\nexport async function POST(req) {\n  ${CHECKED(`${HEADER} === ${s.expr}`)}\n  return new Response("ok");\n}\nexport async function GET(req) {\n  ${READ}\n}` }, 2284);
  // What may stand beside the comparison in one condition.
  const inline = (body: string) => ({ ...s.files, [R]: routeFn([s.pre(UP)], body) });
  add("beside: an absent header fails first (!h || h !== secret)", "check", inline(`if (!${HEADER} || ${HEADER} !== ${s.expr}) ${DENY}`));
  add("beside: key rotation (h === secret || h === the old secret)", "check", inline(`if (!(${HEADER} === ${s.expr} || ${HEADER} === process.env.CRON_SECRET_OLD)) ${DENY}`));
  // The check is off while its own secret is unset: it still compares the request with the secret
  // wherever one is configured (inbox-zero's google/webhook). Credited, and listed as a trade-off.
  add("beside: off while the secret itself is unset (secret && h !== secret)", "check", inline(`if (${s.expr} && ${HEADER} !== ${s.expr}) ${DENY}`));
  add("beside: skipped when the header is absent (h && h !== secret)", "none", inline(`if (${HEADER} && ${HEADER} !== ${s.expr}) ${DENY}`), 2284);
  add("beside: skipped when a flag is set (!flag && h !== secret)", "none", inline(`if (!process.env.SKIP_AUTH && ${HEADER} !== ${s.expr}) ${DENY}`), 2333);
  add("beside: a literal fallback for the secret", "none", inline(`if (${HEADER} !== (${s.expr} ?? "dev-secret")) ${DENY}`), 2339);
}

const reviewer = (JSON.parse(readFileSync(join(FIXTURE, "reviewer-probes.json"), "utf8")) as { bases: Record<string, Record<string, string>>; rows: (Row & { base: string; parity?: Owner })[] });
const probes: Row[] = reviewer.rows.map((r) => ({ id: `reviewer | ${r.id}`, files: { ...reviewer.bases[r.base], ...r.files }, truth: r.truth, issue: r.parity, undercredit: r.undercredit }));

interface Tally { rows: number; check: number; none: number; reporting: number; clearing: number; parity: Record<string, number>; undercredited: Record<string, number>; mainReportsBranchClears: number; mainClearsBranchReports: number }
function judge(rows: readonly Row[]): { problems: string[]; tally: Tally } {
  const problems: string[] = [];
  const tally: Tally = { rows: rows.length, check: 0, none: 0, reporting: 0, clearing: 0, parity: {}, undercredited: {}, mainReportsBranchClears: 0, mainClearsBranchReports: 0 };
  const seen = new Set<string>();
  for (const r of rows) {
    if (seen.has(r.id)) problems.push(`${r.id}: a second row with this id`);
    seen.add(r.id);
    const now = verdict(branch.analyzeMiddlewareSoleAuthz, r);
    const was = verdict(main, r);
    tally[r.truth]++;
    tally[now === "REPORT" ? "reporting" : "clearing"]++;
    if (was === "REPORT" && now === "clear") tally.mainReportsBranchClears++;
    if (was === "clear" && now === "REPORT") tally.mainClearsBranchReports++;
    if (r.truth === "none" && now === "clear") {
      if (was === "REPORT") problems.push(`${r.id}: FALSE CLEAR. No real check, main reports it, the branch clears it`);
      else if (r.issue === undefined) problems.push(`${r.id}: no real check, cleared on main and on the branch, and no open issue is named for it`);
      else tally.parity[String(r.issue)] = (tally.parity[String(r.issue)] ?? 0) + 1;
    }
    if (r.truth === "check" && now === "REPORT") {
      if (r.undercredit === undefined) problems.push(`${r.id}: a real check the branch reports (main ${was === "clear" ? "clears" : "reports"} it)`);
      else if (was === "clear") problems.push(`${r.id}: PRECISION REGRESSION. A real check main clears and the branch reports`);
      else tally.undercredited[String(r.undercredit)] = (tally.undercredited[String(r.undercredit)] ?? 0) + 1;
    }
  }
  return { problems, tally };
}

describe("mw-sole-authz secret checks: the branch against main over the generated variant set (MR !355 round 5)", () => {
  // No timeout of its own (GitLab #1715: one measured budget for the light suite). Measured inside the
  // full suite at host load 74 to 96: this whole file, 7.6 s.
  it("every generated row with a broken clause reports and every deny-capable twin clears; none that main reports is cleared without a real check", () => {
    const { problems, tally } = judge(generated);
    expect(problems).toEqual([]);
    // The counts, pinned so a row that changes sides is seen: 898 rows with a broken clause, of which
    // 755 report and 143 are cleared on main too and left as main has them, by owning issue; 363 real
    // checks, of which 349 clear and 14 are a shape this pass does not follow (it reports, as main does).
    // All 264 routes main reports and the branch clears are real checks; all 30 the other way are not.
    expect(tally).toEqual({
      rows: 1261,
      check: 363,
      none: 898,
      reporting: 769,
      clearing: 492,
      parity: { 2284: 26, 2294: 20, 2295: 16, 2301: 13, 2332: 17, 2333: 21, 2339: 30 },
      undercredited: { 2276: 14 },
      mainReportsBranchClears: 264,
      mainClearsBranchReports: 30,
    });
  });

  it("every reviewer probe of rounds 1 to 4 holds the same three rules", () => {
    const { problems, tally } = judge(probes);
    expect(problems).toEqual([]);
    expect(tally).toEqual({
      rows: 151,
      check: 63,
      none: 88,
      reporting: 78,
      clearing: 73,
      parity: { 2284: 4, 2294: 3, 2295: 3, 2301: 1, 2332: 1, 2339: 1 },
      undercredited: { 2276: 1, 2334: 2 },
      mainReportsBranchClears: 31,
      mainClearsBranchReports: 9,
    });
  });

  // Every row above is one route analyzed alone, so none of them can show a verdict leaking from one
  // route to another. That leak happened in round 5: a judgement was remembered per wrapper function
  // and the SIZE of its closure, so the first route through a shared wrapper decided every route through
  // it, and the gated census cleared inbox-zero's public/bookings (which compares nothing) on another
  // route's internal API key while all 1187 single-route rows passed. These rows put several routes
  // behind ONE wrapper in ONE analysis, in each order, and hold every route to its own code.
  it("routes that share a wrapper in one analysis are each judged on their own handler, in any order", () => {
    // The function that runs the wrapper's callback is IMPORTED from another module, as inbox-zero's
    // runWithAuditContext is. That is what made the leak: an imported function starts from an empty
    // closure, so nothing about the route was left in what identified its judgement. With the same
    // function declared beside the wrapper the route's handler stays in the closure and nothing
    // collides (measured: that layout passes with the old key too, so it would guard nothing).
    const CONTEXT = `import { AsyncLocalStorage } from "node:async_hooks";\nconst storage = new AsyncLocalStorage();\nexport function runWithContext(context, callback) { return storage.run(context, callback); }`;
    const WRAP = [
      `import { runWithContext } from "./context";`,
      `function withMiddleware(handler, middleware, scope) {`,
      `  return async (req, context) => {`,
      `    return runWithContext({ scope }, async () => {`,
      `      try {`,
      `        let enhancedReq = req;`,
      `        if (middleware) { enhancedReq = await middleware(req); }`,
      `        const response = await handler(enhancedReq, context);`,
      `        return response;`,
      `      } catch (error) {`,
      `        return new Response("error", { status: 500 });`,
      `      }`,
      `    });`,
      `  };`,
      `}`,
      `export function withError(scope, handler) { return withMiddleware(handler, undefined, scope); }`,
    ].join("\n");
    // The secret comes from a T3 env object, which only the strict judgement reads: a check main's
    // reader could see would be cleared by the parity judgement and never reach the shared wrapper.
    const CRON = `import { env } from "../env";\nexport function hasCronSecret(request) { return request.headers.get("authorization") === \`Bearer \${env.CRON_SECRET}\`; }`;
    const up = (path: string) => "../".repeat(path.split("/").length - 1);
    const checked = (path: string) => `import { admin } from "${up(path)}lib/admin";\nimport { withError } from "${up(path)}lib/wrap";\nimport { hasCronSecret } from "${up(path)}lib/cron";\nexport const GET = withError("checked", async (request) => {\n  if (!hasCronSecret(request)) return new Response("no", { status: 401 });\n  const { data } = await admin.from("reports").select("*");\n  return Response.json(data);\n});`;
    const open = (path: string) => `import { admin } from "${up(path)}lib/admin";\nimport { withError } from "${up(path)}lib/wrap";\nexport const GET = withError("open", async (request) => {\n  const { data } = await admin.from("reports").select("*");\n  return Response.json(data);\n});`;
    const CHECKED = ["app/api/a-cron/route.ts", "app/api/z-cron/route.ts"];
    const OPEN = ["app/api/b-public/route.ts", "app/api/m-bookings/route.ts", "app/api/y-unsubscribe/route.ts"];
    const routes: [string, string][] = [...CHECKED.map((p): [string, string] => [p, checked(p)]), ...OPEN.map((p): [string, string] => [p, open(p)])];
    // Each order of evaluation: the checked routes first, and last.
    for (const ordered of [routes, [...routes].reverse()]) {
      const files = [...Object.entries({ ...BASE, ...T3, "lib/context.ts": CONTEXT, "lib/wrap.ts": WRAP, "lib/cron.ts": CRON }), ...ordered].map(([path, text]) => ({ path, text }));
      const r = branch.analyzeMiddlewareSoleAuthz(files);
      expect(r.census).toMatchObject({ privilegedRoutes: 5, covered: 5, selfAuthenticatedByName: 0 });
      const reported = r.findings.filter((f) => f.id.startsWith("AUTH-mw-sole-authz-")).map((f) => (f.location ?? "").split(":")[0]).sort();
      expect(reported, "exactly the routes with no check report").toEqual([...OPEN].sort());
      // Main does not read the wrapper, so it reports all five: the two real checks are #2204's.
      const before = main(files).findings.filter((f) => f.id.startsWith("AUTH-mw-sole-authz-")).length;
      expect(before).toBe(5);
    }
  });
  // The class the single-route rows missed once, generated: two routes in ONE analysis behind one
  // pass-through wrapper, one with a real check and one with none, for each way the wrapper hands the
  // request on, each place the check can sit, and each order. A verdict remembered for the wrapper
  // must never reach the other route.
  it("generated: two routes behind one shared wrapper, one checked and one not, are judged apart", () => {
    const CONTEXT = `import { AsyncLocalStorage } from "node:async_hooks";\nconst storage = new AsyncLocalStorage();\nexport function runWithContext(context, callback) { return storage.run(context, callback); }`;
    const RUNNER_BODY = `return runWithContext({ scope }, async () => {\n    const response = await h(req, ctx);\n    return response;\n  });`;
    const wrappers: Record<string, Record<string, string>> = {
      "returns the handler's result": { "lib/wrap.ts": `export function withError(scope, h) { return async (req, ctx) => h(req, ctx); }` },
      "awaits it inside try/catch": { "lib/wrap.ts": ERROR_WRAPPER },
      "runs it through an imported context runner": { "lib/context.ts": CONTEXT, "lib/wrap.ts": `import { runWithContext } from "./context";\nexport function withError(scope, h) { return async (req, ctx) => {\n  ${RUNNER_BODY}\n}; }` },
      "runs it through a local context runner": { "lib/wrap.ts": `${CONTEXT.replace("export function", "function")}\nexport function withError(scope, h) { return async (req, ctx) => {\n  ${RUNNER_BODY}\n}; }` },
      "passes it to an inner wrapper from another module": { "lib/inner.ts": `export function withMiddleware(h) { return async (req, ctx) => { const response = await h(req, ctx); return response; }; }`, "lib/wrap.ts": `import { withMiddleware } from "./inner";\nexport function withError(scope, h) { return withMiddleware(h); }` },
    };
    const checks: Record<string, (s: Secret) => { files: Record<string, string>; pre: string[]; handler: string }> = {
      "inline in the handler": (s) => ({ files: {}, pre: [s.pre(UP)], handler: `async (req) => {\n  ${CHECKED(`${HEADER} === ${s.expr}`)}\n  ${READ}\n}` }),
      "an imported helper": (s) => ({ files: HELPER_LIB(s), pre: [IMPORT_HELPER], handler: `async (req) => {\n  ${CHECKED(`isCron(${HEADER})`)}\n  ${READ}\n}` }),
      "an imported compare helper": (s) => ({ files: { "lib/eq.ts": `export function same(a, b) { return a === b; }` }, pre: [s.pre(UP), `import { same } from "${UP}lib/eq";`], handler: `async (req) => {\n  ${CHECKED(`same(${HEADER}, ${s.expr})`)}\n  ${READ}\n}` }),
      "an inner checking wrapper": (s) => ({ files: KEY_WRAPPER(s, CHECKING(s)), pre: [`import { withKey } from "${UP}lib/wrap-key";`], handler: `withKey(${HANDLER})` }),
    };
    const A = "app/api/a-checked/route.ts";
    const B = "app/api/b-open/route.ts";
    const problems: string[] = [];
    let cases = 0;
    for (const [wid, wrapper] of Object.entries(wrappers)) {
      for (const [cid, check] of Object.entries(checks)) {
        for (const s of [ENV_SECRET, T3_SECRET]) {
          const c = check(s);
          // The inner checking wrapper lives in its own module, so it does not replace the shared one.
          const extra = Object.fromEntries(Object.entries(c.files).map(([path, text]) => [path === "lib/wrap.ts" ? "lib/wrap-key.ts" : path, text]));
          const shared = `import { withError } from "${UP}lib/wrap";`;
          const routes: [string, string][] = [
            [A, routeConst([shared, ...c.pre], `withError("a", ${c.handler})`)],
            [B, routeConst([shared], `withError("b", ${HANDLER})`)],
          ];
          for (const [order, ordered] of [["checked first", routes], ["checked last", [...routes].reverse()]] as const) {
            cases++;
            const files = [...Object.entries({ ...BASE, ...s.files, ...wrapper, ...extra }), ...ordered].map(([path, text]) => ({ path, text }));
            const r = branch.analyzeMiddlewareSoleAuthz(files);
            const reported = r.findings.filter((f) => f.id.startsWith("AUTH-mw-sole-authz-")).map((f) => (f.location ?? "").split(":")[0]);
            if (r.census.privilegedRoutes !== 2 || r.census.selfAuthenticatedByName !== 0) problems.push(`${wid} | ${cid} | ${s.id} | ${order}: scaffold ${JSON.stringify(r.census)}`);
            else if (reported.includes(A)) problems.push(`${wid} | ${cid} | ${s.id} | ${order}: the checked route reports`);
            else if (!reported.includes(B)) problems.push(`${wid} | ${cid} | ${s.id} | ${order}: FALSE CLEAR of the route with no check`);
          }
        }
      }
    }
    expect(problems).toEqual([]);
    expect(cases).toBe(80);
  });

  // The reviewer probes that are not about the secret check: served paths (#2199, #2211), `.auth`
  // members (#2202) and the scope row. Round 5 changed none of that code; they ride along so every
  // probe file of the four rounds is held by this test. Each row pins the verdict on main and on the
  // branch, and the rule is one-way: the branch never judges a route more weakly than main does
  // (not read < cleared < cleared by name, disclosed < reported).
  it("the reviewers' served-path, .auth and scope probes: pinned on main and the branch, never weaker than main", () => {
    type Outcome = "not-read" | "clear" | "by-name" | "REPORT";
    const rows = JSON.parse(readFileSync(join(FIXTURE, "reviewer-route-probes.json"), "utf8")) as { id: string; files: Record<string, string>; main: Outcome; branch: Outcome }[];
    const outcome = (analyze: Analyze, files: Record<string, string>): Outcome => {
      const c = analyze(Object.entries(files).map(([path, text]) => ({ path, text }))).census;
      return c.privilegedRoutes === 0 ? "not-read" : c.emitted > 0 ? "REPORT" : c.selfAuthenticatedByName > 0 ? "by-name" : "clear";
    };
    const strength: Record<Outcome, number> = { "not-read": 0, clear: 1, "by-name": 2, REPORT: 3 };
    const problems: string[] = [];
    const moved: Record<string, number> = {};
    for (const r of rows) {
      const was = outcome(main, r.files);
      const now = outcome(branch.analyzeMiddlewareSoleAuthz, r.files);
      if (was !== r.main) problems.push(`${r.id}: main gives ${was}, the fixture records ${r.main}`);
      if (now !== r.branch) problems.push(`${r.id}: the branch gives ${now}, the fixture records ${r.branch}`);
      if (strength[now] < strength[was]) problems.push(`${r.id}: WEAKER than main (${was} -> ${now})`);
      if (was !== now) moved[`${was} -> ${now}`] = (moved[`${was} -> ${now}`] ?? 0) + 1;
    }
    expect(problems).toEqual([]);
    // 28 rows: 4 served test-named routes main skipped now report (#2199), 7 `.auth` calls on a client
    // that is not Supabase's or NextAuth's move from a silent clear to a disclosed one (#2202), and 2
    // routes whose only check is Supabase `auth.getSession()` on a Supabase client (s2202 A7 on an app
    // createClient() over createServerClient, auth's service-role `admin.auth.getSession()`) move from
    // a silent clear to a report: it reads the cookie's session without verifying it (GitLab #2283).
    // 28 more (`2283 r1:`, MR !366 round 1, 366-R1-2 and 366-S1-1): every spelling of a getSession on a
    // Supabase client the pass traces reports (8 cleared by name and 7 cleared silently on main, 4
    // already reported); 3 it does not trace stay by name (1 on main too, 2 cleared silently there);
    // verified reads through the same spellings keep main's verdict (3 by name; a getUser in a helper
    // given the client moves from a silent clear to by name, #2202); getSession beside a getUser clears.
    expect({ rows: rows.length, moved }).toEqual({ rows: 56, moved: { "not-read -> REPORT": 4, "clear -> by-name": 10, "clear -> REPORT": 9, "by-name -> REPORT": 8 } });
  });

  it("the reviewers' path probes: nothing main reads is left out, and only served routes are newly read", () => {
    const rows = JSON.parse(readFileSync(join(FIXTURE, "reviewer-path-probes.json"), "utf8")) as { path: string; served: boolean; notFollowed?: number; mainLeavesOut: boolean }[];
    const problems: string[] = [];
    let newlyRead = 0;
    for (const r of rows) {
      const was = mainLeftOut(r.path);
      const now = leftOutOfQueryScan(r.path);
      if (was !== r.mainLeavesOut) problems.push(`${r.path}: main ${was ? "leaves it out" : "reads it"}, the fixture records the opposite`);
      if (!was && now) problems.push(`${r.path}: main reads it and the branch leaves it out`);
      if (!now && !r.served) problems.push(`${r.path}: read as product code, and it is not a served route`);
      if (now && r.served && r.notFollowed === undefined) problems.push(`${r.path}: a served route left out, with no open issue named`);
      if (was && !now) newlyRead++;
    }
    expect(problems).toEqual([]);
    // 38 paths from paths.mts, paths2.mts and detect.mts (whose detector rows are this rule applied to
    // three of them): 16 served routes newly read, 4 served shapes still left out (GitLab #2293).
    expect({ rows: rows.length, newlyRead, notFollowed: rows.filter((r) => r.notFollowed !== undefined).length }).toEqual({ rows: 38, newlyRead: 16, notFollowed: 4 });
  });
});

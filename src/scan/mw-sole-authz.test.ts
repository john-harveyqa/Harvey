import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { readRecursiveSafe } from "../fs-walk.js";
import { walkSourceFiles } from "./common.js";
import { resolvedTree } from "./dependencies.js";
import { analyzeMiddlewareSoleAuthz, detectMiddlewareSoleAuthzFindings, matcherToRegExp, middlewareCoverage, rootLockedNext, routeShape } from "./mw-sole-authz.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #1001, operator ruling 2026-11-02 ("narrow allowlist"): a route is claimed only behind a
// middleware matching one of two CONFIRMED GATE SHAPES, read literally; every other app-root
// middleware is disclosed by name (M1-MWSOLE-01). These tests pin each shape, each way a shape
// must fail, the disclosures, and every probe the MR !113 verifiers ran (the committed fixture).

const H = `import { NextResponse } from "next/server";\nimport { getToken } from "next-auth/jwt";\n`;
const RD = `return NextResponse.redirect(new URL("/login", req.url));`;
// The canonical read-then-deny gate.
const MIDDLEWARE = `${H}export async function middleware(req) {
  const token = await getToken({ req });
  if (!token) ${RD}
  return NextResponse.next();
}
export const config = { matcher: ["/((?!api|_next/static|favicon.ico).*)"] };
`;
const ADMIN_CLIENT = `import { createClient } from "@supabase/supabase-js";
export const admin = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);`;
const UNGATED_PAGE = `import { admin } from "../../lib/admin";
export default async function Page() {
  const { data } = await admin.from("admin_metrics").select("metric");
  return <pre>{JSON.stringify(data)}</pre>;
}`;
const GUARDED_PAGE = `import { admin } from "../../lib/admin";
import { getServerSession } from "next-auth";
import { redirect } from "next/navigation";
export default async function Page() {
  const session = await getServerSession();
  if (session?.user?.role !== "admin") redirect("/");
  const { data } = await admin.from("admin_metrics").select("metric");
  return <pre>{JSON.stringify(data)}</pre>;
}`;

// Round 9: a gate is claimed only where the app's package.json proves a Next patched for
// CVE-2025-29927 and declares the gate's libraries from the registry, so every test app carries one
// (a test or probe that brings its own root package.json replaces it). GitLab #1788: a route's
// session library counts as the library only where a package.json declares it, so the session
// libraries these tests call are declared too.
const DEFAULT_PACKAGE = JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11", jose: "^5.9.6", jsonwebtoken: "^9.0.2", "@supabase/ssr": "^0.5.2", "@clerk/nextjs": "^6.9.0", "better-auth": "^1.2.0", "iron-session": "^8.0.4", lucia: "^3.2.2", stripe: "^17.5.0" } });
const files = (extra: Record<string, string>, middleware: string | null = MIDDLEWARE) =>
  Object.entries({ ...(middleware === null ? {} : { "middleware.ts": middleware }), "lib/admin.ts": ADMIN_CLIENT, "package.json": DEFAULT_PACKAGE, ...extra }).map(([path, text]) => ({ path, text }));
type Findings = ReturnType<typeof detectMiddlewareSoleAuthzFindings>;
const soleRows = (fs: Findings) => fs.filter((f) => f.id.startsWith("AUTH-mw-sole-authz-")).map((f) => f.location);
const ids = (fs: Findings) => fs.map((f) => f.id).sort();
const withMw = (mw: string, extra: Record<string, string> = { "app/admin/page.tsx": UNGATED_PAGE }) => analyzeMiddlewareSoleAuthz(files(extra, mw));
const fn = (body: string, pre = "") => `${H}${pre}\nexport async function middleware(req) {\n${body}\n}`;
const T = `  const token = await getToken({ req });\n`;

describe("confirmed gate shapes: the route is judged and, with no check of its own, reported", () => {
  const gates: Record<string, string> = {
    "read-then-deny: getToken, then a redirect to another path": MIDDLEWARE,
    "read-then-deny: getToken with the secret from the environment": fn(`  const token = await getToken({ req, secret: process.env.NEXTAUTH_SECRET });\n  if (!token) ${RD}\n  return NextResponse.next();`),
    "read-then-deny: a 401 with a literal statusText and a plain header": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, statusText: "Unauthorized", headers: { "www-authenticate": "Bearer" } });`),
    "read-then-deny: a redirect with a literal 3xx status": fn(`${T}  if (!token) return NextResponse.redirect(new URL("/login", req.url), 307);`),
    "verify-or-deny: a `server-only` marker import beside the gate's libraries": `import "server-only";\nimport jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "verify-or-deny: a module-level key from the environment": `import { jwtVerify } from "jose";\nimport { NextResponse } from "next/server";\nconst KEY = new TextEncoder().encode(process.env.JWT_SECRET);\nexport async function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { await jwtVerify(token, KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "read-then-deny: getToken, then `new NextResponse(…, { status: 401 })`": fn(`${T}  if (!token) return new NextResponse("no", { status: 401 });\n  return NextResponse.next();`),
    "read-then-deny: getToken, then `NextResponse.json(…, { status: 403 })`": fn(`${T}  if (!token) return NextResponse.json({ error: "no" }, { status: 403 });\n  return NextResponse.next();`),
    "read-then-deny: getToken, then `new Response(…, { status: 401 })`": fn(`${T}  if (!token) return new Response("no", { status: 401 });`),
    "read-then-deny: getToken, then a throw": fn(`${T}  if (!token) throw new Error("unauthenticated");\n  return NextResponse.next();`),
    "read-then-deny: getToken, then a block whose first statement denies": fn(`${T}  if (!token) {\n    ${RD}\n  }\n  return NextResponse.next();`),
    "read-then-deny: supabase `{ data: { user } } = await supabase.auth.getUser()`, the client fed the request's cookies": fn(`  const supabase = createServerClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, { cookies: { getAll: () => req.cookies.getAll(), setAll(list) { list.forEach((c) => req.cookies.set(c.name, c.value)); } } });\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) ${RD}\n  return NextResponse.next();`, `import { createServerClient } from "@supabase/ssr";`),
    "read-then-deny: declarations that run nothing (a literal, an identifier, none) before the read": fn(`  const started = 0;\n  const label = "mw", base = started;\n  let seen;\n${T}  if (!token) ${RD}\n  return NextResponse.next();`),
    "read-then-deny: `let`/`var` bound once": fn(`  let token = await getToken({ req });\n  if (!token) ${RD}\n  return NextResponse.next();`),
    "verify-or-deny: a session cookie, jsonwebtoken `jwt.verify`, a 403 in the catch (the console proxy's body)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  let session;\n  try {\n    session = jwt.verify(token, process.env.KEY, { algorithms: ["HS256"] });\n  } catch {\n    return new NextResponse("Forbidden", { status: 403 });\n  }\n  return NextResponse.next();\n}`,
    "verify-or-deny: jose `jwtVerify` on the Authorization header, a redirect in the catch": `import { jwtVerify } from "jose";\nimport { NextResponse } from "next/server";\nexport async function middleware(req) {\n  const header = req.headers.get("authorization");\n  try {\n    await jwtVerify(header, new TextEncoder().encode(process.env.K));\n  } catch {\n    ${RD}\n  }\n}`,
  };
  for (const [name, mw] of Object.entries(gates)) {
    it(name, () => {
      const r = withMw(mw);
      expect(soleRows(r.findings)).toEqual(["app/admin/page.tsx:3"]);
      expect(r.census).toMatchObject({ gatingMiddlewares: 1, unrecognizedMiddlewares: 0, covered: 1, emitted: 1 });
    });
  }

  it("says what it confirmed: the shape, the deny, and what it did not examine (and only for a confirmed shape)", () => {
    const row = detectMiddlewareSoleAuthzFindings(files({ "app/admin/page.tsx": UNGATED_PAGE })).find((f) => f.id.startsWith("AUTH-mw-sole-authz-"));
    expect(row).toMatchObject({ precisionTier: "review", severity: "Medium", taxonomy: "Middleware is the sole authorization layer for a privileged route" });
    expect(row?.evidence).toContain('matches the confirmed gate shape "read-then-deny"');
    // GitLab #2063: the deny is quoted by its identifiers; the path literal prints as the placeholder.
    expect(row?.evidence).toContain("with the deny `NextResponse.redirect(new URL([…], req.url))`");
    // Operator ruling 2026-11-03 (round 11): the claim is scoped to what was verified, and names the
    // build-time inputs it does not evaluate. The old absolute wording must not come back.
    expect(row?.evidence).not.toContain("before anything else runs");
    expect(row?.evidence).toContain("Scope of this claim: from the source as committed, this pass verified the gate's shape (read literally, not executed), the matcher, that next.config sets only keys");
    // Round 12 nit: server-only verifies nothing and need not be listed, so the text names verification libraries.
    expect(row?.evidence).toContain("that each verification library is a listed registry package with no override");
    for (const input of ["a Babel config", "instrumentation.* files", "committed .env* files", "tsconfig path aliases in any file other than a tsconfig*.json or jsconfig*.json", "package.json browser, imports and exports aliases"]) expect(row?.evidence).toContain(input);
    expect(row?.evidence).toContain("its matcher admits `/admin`");
    expect(row?.evidence).toContain("Not examined: a check in a parent layout");
    expect(`${row?.evidence} ${row?.impact}`).not.toContain("the only thing between");
  });

  it("clears the benign twin, a route that re-checks the role, and a route whose gate lives in an imported helper", () => {
    expect(soleRows(detectMiddlewareSoleAuthzFindings(files({ "app/admin/page.tsx": GUARDED_PAGE })))).toEqual([]);
    const helper = `import { getServerSession } from "next-auth";\nimport { redirect } from "next/navigation";\nexport async function ensureAdmin() { const s = await getServerSession(); if (s?.user?.role !== "admin") redirect("/"); }`;
    const page = `import { admin } from "../../lib/admin";\nimport { ensureAdmin } from "../../lib/guard";\nexport default async function Page() { await ensureAdmin(); const { data } = await admin.from("t").select("a"); return <p>{data?.length}</p>; }`;
    expect(soleRows(detectMiddlewareSoleAuthzFindings(files({ "lib/guard.ts": helper, "app/admin/page.tsx": page })))).toEqual([]);
  });
});

describe("outside the allowlist: never claimed, always disclosed by name (M1-MWSOLE-01)", () => {
  const unlisted: Record<string, string> = {
    "an early return before the read (every GET passes)": fn(`  if (req.method === "GET") return NextResponse.next();\n${T}  if (!token) ${RD}\n  return NextResponse.next();`),
    "a statement between the read and the check (a fail-open error branch)": fn(`  const supabase = createServerClient("u", "k", { cookies: { getAll: () => req.cookies.getAll() } });\n  const { data: { user }, error } = await supabase.auth.getUser();\n  if (error) return NextResponse.next();\n  if (!user) ${RD}`, `import { createServerClient } from "@supabase/ssr";`),
    "a condition on a value DERIVED from the session (`token?.role ?? \"guest\"`)": fn(`${T}  const role = token?.role ?? "guest";\n  if (!role) ${RD}`),
    "a condition that is not exactly `!<session>`": fn(`${T}  if (token?.sub === undefined) ${RD}`),
    "a compound condition (`!token && …`)": fn(`${T}  if (!token && !req.nextUrl.pathname.startsWith("/public")) ${RD}`),
    "a check with an else branch": fn(`${T}  if (!token) ${RD}\n  else return NextResponse.next();`),
    "a deny that is only a function NAMED unauthorized": fn(`${T}  if (!token) return unauthorized(req);`, `function unauthorized(req) { console.warn(req.url); return NextResponse.next(); }`),
    "next/navigation's `redirect()` is not a middleware response": fn(`${T}  if (!token) return redirect("/login");`, `import { redirect } from "next/navigation";`),
    "a redirect to a URL that is not a literal path": fn(`${T}  if (!token) return NextResponse.redirect(req.nextUrl);`),
    "a response with a status other than 401/403": fn(`${T}  if (!token) return new NextResponse("hello", { status: 200 });`),
    "a 401 status inside `NextResponse.next()`'s options": fn(`${T}  if (!token) return NextResponse.next({ headers: { "x-status": "401" }, status: 401 });`),
    "getToken that is not next-auth's": `import { NextResponse } from "next/server";\nasync function getToken() { return { anonymous: true }; }\nexport async function middleware(req) {\n  const token = await getToken({ req });\n  if (!token) ${RD}\n}`,
    "`<client>.auth.getUser()` in a module that imports no Supabase client": fn(`  const { data: { user } } = await client.auth.getUser();\n  if (!user) ${RD}`, `const client = makeClient();`),
    "a session read reassigned before the check": fn(`  let token = await getToken({ req });\n  token = { ...token, seen: 1 };\n  if (!token) ${RD}`),
    "a verifier whose try has a finally": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); } finally { console.log("done"); }\n}`,
    "a verifier fed a constant, not a credential read": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = "eyJhbGciOiJIUzI1NiJ9.e30.x";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n}`,
    "a verifier whose catch lets the caller through": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return NextResponse.next(); }\n}`,
    "a middleware that reads no identity at all (next-intl)": `import createMiddleware from "next-intl/middleware";\nexport default createMiddleware({ locales: ["en"] });`,
    "a wrapper export (`withAuth`)": `import { withAuth } from "next-auth/middleware";\nexport default withAuth(function middleware(req) {});`,
    "a wrapper export (Clerk's `clerkMiddleware` with `auth.protect()`)": `import { clerkMiddleware } from "@clerk/nextjs/server";\nexport default clerkMiddleware(async (auth) => { await auth.protect(); });`,
    "next-auth's middleware re-exported": `export { default } from "next-auth/middleware";`,
    // GitLab #1001 round 6 (fourth verifier): each line below was a false gate inside the two shapes.
    "a rewrite, which serves another route's content at this URL (W1-W3)": fn(`${T}  if (!token) return NextResponse.rewrite(new URL("/denied", req.url));\n  return NextResponse.next();`),
    "supabase getSession, which reads the cookie without verifying it (R14)": fn(`  const supabase = createServerClient("u", "k", { cookies: { getAll: () => req.cookies.getAll() } });\n  const { data: { session } } = await supabase.auth.getSession();\n  if (!session) ${RD}`, `import { createServerClient } from "@supabase/ssr";`),
    "getToken with `raw: true`, which returns the cookie without verifying it (R1)": fn(`  const token = await getToken({ req, raw: true });\n  if (!token) ${RD}`),
    "getToken with an empty secret (R26)": fn(`  const token = await getToken({ req, secret: "" });\n  if (!token) ${RD}`),
    "a session read that is not awaited (a Promise is never falsy)": fn(`  const token = getToken({ req });\n  if (!token) ${RD}`),
    "a deny status a spread can override (R2, V19)": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, ...opts });`, `const opts = { status: 200 };`),
    "a second `status` key after the 401 (R3)": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, status: 200 });`),
    "a supabase `user` with a default (R12)": fn(`  const supabase = createServerClient("u", "k", { cookies: { getAll: () => req.cookies.getAll() } });\n  const { data: { user = { id: "anon" } } } = await supabase.auth.getUser();\n  if (!user) ${RD}`, `import { createServerClient } from "@supabase/ssr";`),
    "a supabase client that is a local object, not createServerClient (R13)": fn(`  const supabase = { auth: { getUser: async () => ({ data: { user: { id: "anon" } } }) } };\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) ${RD}`, `import { createServerClient } from "@supabase/ssr";`),
    "a module-level `getToken` shadowing the import (R8, R10)": fn(`${T}  if (!token) ${RD}`, `function getToken() { return { sub: "anon" }; }`),
    "a declaration before the read that calls something (R17)": fn(`  const _ = req.cookies.set("next-auth.session-token", process.env.SERVICE_JWT);\n${T}  if (!token) ${RD}`),
    "a declaration before the read that runs a response factory": fn(`  const res = NextResponse.next();\n${T}  if (!token) ${RD}\n  return res;`),
    "jwt.sign given the secret, which verifies nothing": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.sign(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "a supabase client that is not a createServerClient result": fn(`  const supabase = req;\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) ${RD}`),
    "jwt.decode, which verifies nothing (V3)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.decode(token, { json: true }); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    // GitLab #1001 round 7 (fifth verifier): each line below was a false gate inside the two shapes.
    "getServerSession, whose options can replace verification": `import { NextResponse } from "next/server";\nimport { getServerSession } from "next-auth";\nexport async function middleware(req) {\n  const session = await getServerSession();\n  if (!session) ${RD}\n}`,
    "a deny carrying `x-middleware-next`, which makes Next continue to the route (A7, B9)": fn(`${T}  if (!token) return NextResponse.json({ error: "no" }, { status: 401, headers: { "x-middleware-next": "1" } });`),
    "a deny copying `NextResponse.next().headers` (B10, runtime-confirmed)": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, headers: NextResponse.next().headers });`),
    "a deny whose headers are a module constant (C3)": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, headers: PASS });`, `const PASS = { "x-middleware-next": "1" };`),
    "a deny header whose VALUE is not a literal (m05)": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, headers: { "www-authenticate": challenge } });`, `const challenge = "Bearer";`),
    "a deny statusText that is not a literal (m27)": fn(`${T}  if (!token) return new NextResponse("no", { status: 401, statusText: reason });`, `const reason = "Unauthorized";`),
    "a deny init with any other key": fn(`${T}  if (!token) return new Response(null, { status: 403, duplex: "half" });`),
    "a deny status through a variable (B11)": fn(`${T}  if (!token) return new NextResponse("no", { status: UNAUTHORIZED });`, `const UNAUTHORIZED = 401;`),
    "a redirect whose init carries `x-middleware-next`": fn(`${T}  if (!token) return NextResponse.redirect(new URL("/login", req.url), { headers: { "x-middleware-next": "1" } });`),
    "getToken given a fabricated request (B2, runtime-confirmed)": fn(`  const token = await getToken({ req: { headers: req.headers, cookies: { getAll: () => [] } } });\n  if (!token) ${RD}`),
    "getToken with any other option": fn(`  const token = await getToken({ req, cookieName: "x" });\n  if (!token) ${RD}`),
    "supabase getUser given a token instead of the caller's (B4)": fn(`  const supabase = createServerClient("u", "k", { cookies: { getAll: () => req.cookies.getAll() } });\n  const { data: { user } } = await supabase.auth.getUser(process.env.SERVICE_JWT);\n  if (!user) ${RD}`, `import { createServerClient } from "@supabase/ssr";`),
    "a supabase cookie adapter that injects a fixed session (B5)": fn(`  const supabase = createServerClient("u", "k", { cookies: { getAll: () => [{ name: "sb-x-auth-token", value: process.env.SERVICE_SESSION }] } });\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) ${RD}`, `import { createServerClient } from "@supabase/ssr";`),
    "a top-level monkeypatch of NextResponse (C1)": fn(`${T}  if (!token) ${RD}`, `(NextResponse as any).redirect = () => NextResponse.next();`),
    "a top-level replacement of jwt.verify (C2)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\njwt.verify = () => ({});\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "a value import from a local module, whose load-time code is not read": fn(`${T}  if (!token) ${RD}`, `import "./lib/patch";`),
    "a `verify` from a module that is not jsonwebtoken": `import jwt from "jose";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "jwt.verify with a callback, which reports instead of throwing (V5)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY, (err) => {}); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "jose jwtVerify not awaited, so its rejection escapes the try (V6, V7)": `import { jwtVerify } from "jose";\nimport { NextResponse } from "next/server";\nexport async function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { const { payload } = jwtVerify(token, new TextEncoder().encode(process.env.K)); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "algorithms including 'none' (V2, V18)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY, { algorithms: ["HS256", "none"] }); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "an empty-literal secret (V2)": `import { jwtVerify } from "jose";\nimport { NextResponse } from "next/server";\nconst KEY = new TextEncoder().encode("");\nexport async function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { await jwtVerify(token, KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "the credential variable redeclared before the verify (V8)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  var token = req.cookies.get("session")?.value ?? "";\n  var token = SERVICE_JWT;\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
    "a credential read from an object that is not the request (V10)": `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const fake = req;\n  const token = fake.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`,
  };
  for (const [name, mw] of Object.entries(unlisted)) {
    it(name, () => {
      const r = withMw(mw);
      expect(soleRows(r.findings)).toEqual([]);
      expect(r.census).toMatchObject({ middlewares: 1, gatingMiddlewares: 0, unrecognizedMiddlewares: 1 });
      expect(ids(r.findings)).toEqual(["M1-MWSOLE-01"]);
      expect(r.findings[0]?.evidence).toContain("middleware.ts (not confirmed to block a caller with no session:");
      expect(r.findings[0]?.precisionTier).toBe("review");
    });
  }

  it("says when the entry point itself was not read (next-auth v5 `export { auth as middleware }`, #1702)", () => {
    // Probe V5b exactly as #1702 states it: next-auth v5's documented one-liner, with an
    // `authorized` callback. It is disclosed by name with its routes stated as not judged, never
    // judged and never a silent zero (operator ruling 2026-11-02: a shape that needs a helper
    // followed stays disclosed).
    const auth = `import NextAuth from "next-auth";\nexport const { auth, handlers } = NextAuth({ providers: [], callbacks: { authorized: async ({ auth }) => !!auth } });`;
    const r = withMw(`export { auth as middleware } from "./auth";`, { "auth.ts": auth, "app/admin/page.tsx": UNGATED_PAGE });
    expect(soleRows(r.findings)).toEqual([]);
    expect(r.census).toMatchObject({ middlewares: 1, gatingMiddlewares: 0, unrecognizedMiddlewares: 1 });
    const row = r.findings.find((f) => f.id === "M1-MWSOLE-01");
    expect(row?.title).toBe("1 middleware not confirmed to block a caller with no session; the routes behind it were not judged");
    expect(row?.evidence).toContain("middleware.ts (not confirmed to block a caller with no session: its exported entry point is not one this pass reads)");
    expect(row?.evidence).toContain("so no route behind it was judged");
    // GitLab#3072: a record carries only the reason string, not whether the file was read, so M1-MWSOLE-01 stays undeclared.
    expect(row?.coverageClass).toBeUndefined();
  });

  it("names every unconfirmed middleware, with plural grammar, next to a confirmed one", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "apps/b/middleware.ts": `import createMiddleware from "next-intl/middleware";\nexport default createMiddleware({});`, "apps/b/app/page.tsx": UNGATED_PAGE, "apps/c/middleware.ts": fn(`  if (req.method === "GET") return NextResponse.next();\n${T}  if (!token) ${RD}`), "apps/c/app/page.tsx": UNGATED_PAGE, "app/admin/page.tsx": UNGATED_PAGE }));
    const row = r.findings.find((f) => f.id === "M1-MWSOLE-01");
    expect(row?.title).toBe("2 middlewares not confirmed to block a caller with no session; the routes behind them were not judged");
    expect(row?.evidence).toContain("apps/b/middleware.ts (not confirmed");
    expect(row?.evidence).toContain("apps/c/middleware.ts (not confirmed");
    expect(soleRows(r.findings)).toEqual(["app/admin/page.tsx:3"]);
  });
});

// Next resolves the handler as `(isProxy ? mod.proxy : mod.middleware) || mod.default`
// (next@16.2.10 dist/build/templates/middleware.js:77); a gate anywhere else never runs.
describe("entry point and middleware file, resolved the way Next resolves them", () => {
  const GATE = `async (req) => {\n${T}  if (!token) ${RD}\n  return NextResponse.next();\n}`;
  const OPEN = `(req) => NextResponse.next()`;
  const NEXT16 = { "package.json": JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11" } }) };
  const notConfirmed = (mw: string, path = "middleware.ts", extra: Record<string, string> = {}) => {
    const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, [path]: mw, ...extra }, null));
    return { claimed: soleRows(r.findings).length > 0, disclosed: r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence.includes(`${path} (not confirmed`) === true };
  };
  it("a named `middleware` export wins over a gating default export (R21)", () => {
    expect(notConfirmed(`${H}export default ${GATE};\nexport const middleware = ${OPEN};`)).toEqual({ claimed: false, disclosed: true });
  });
  it("a `proxy` export from middleware.ts never runs; the default does (R22)", () => {
    expect(notConfirmed(`${H}export const proxy = ${GATE};\nexport default ${OPEN};`)).toEqual({ claimed: false, disclosed: true });
  });
  it("an exported binding reassigned after its declaration is not read (R23, R24)", () => {
    expect(notConfirmed(`${H}let mw = ${GATE};\nmw = ${OPEN};\nexport { mw as middleware };`)).toEqual({ claimed: false, disclosed: true });
    expect(notConfirmed(`${H}export let middleware = ${GATE};\nmiddleware = ${OPEN};`)).toEqual({ claimed: false, disclosed: true });
    // A rebinding inside a function: nothing runs at load, but any caller of swap() replaces the gate.
    expect(notConfirmed(`${H}export let middleware = ${GATE};\nexport function swap() { middleware = ${OPEN}; }`)).toEqual({ claimed: false, disclosed: true });
  });
  it("proxy.ts runs `proxy`, then `default`, on a Next provably 16 or later", () => {
    expect(notConfirmed(`${H}export const proxy = ${GATE};`, "proxy.ts", NEXT16).claimed).toBe(true);
    expect(notConfirmed(`${H}export default ${GATE};`, "proxy.ts", NEXT16).claimed).toBe(true);
    expect(notConfirmed(`${H}export const middleware = ${GATE};\nexport default ${OPEN};`, "proxy.ts", NEXT16)).toEqual({ claimed: false, disclosed: true });
  });
  it("proxy.ts is not a gate where Next is not provably 16+ (D9): an older Next never runs proxy.*", () => {
    for (const next of ["15.5.0", "^15.0.0 || ^16.0.0", ">=15", "latest"]) {
      const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "proxy.ts": `${H}export const proxy = ${GATE};`, "package.json": JSON.stringify({ dependencies: { next, "next-auth": "^4.24.11" } }) }, null));
      expect(soleRows(r.findings)).toEqual([]);
      expect(r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain(`proxy.ts (not confirmed to block a caller with no session: Next runs proxy.* only from version 16, and package.json declares next ${JSON.stringify(next)}`);
    }
    expect(notConfirmed(`${H}export const proxy = ${GATE};`, "proxy.ts", { "package.json": JSON.stringify({ name: "no-next-declared" }) })).toEqual({ claimed: false, disclosed: true });
    expect(notConfirmed(`${H}export const proxy = ${GATE};`, "proxy.ts", { "package.json": JSON.stringify({ devDependencies: { next: ">=16.1.0", "next-auth": "^4.24.11" } }) }).claimed).toBe(true);
  });
  it("middleware.tsx and middleware.jsx are middlewares too (D8, D9)", () => {
    for (const path of ["middleware.tsx", "middleware.jsx", "proxy.tsx"]) expect(notConfirmed(`${OPEN.replace("(req) =>", "export default (req) =>")}`, path)).toEqual({ claimed: false, disclosed: true });
    expect(notConfirmed(`${H}export const middleware = ${GATE};`, "middleware.tsx").claimed).toBe(true);
  });
  it("names a middleware under a test/fixture/example app instead of dropping it (D14)", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "apps/test/middleware.ts": MIDDLEWARE, "apps/test/app/admin/page.tsx": UNGATED_PAGE }, null));
    expect(soleRows(r.findings)).toEqual([]);
    expect(r.findings.find((f) => f.id === "M1-MWSOLE-01")?.coverageClass).toBeUndefined();
    expect(r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("apps/test/middleware.ts (not confirmed to block a caller with no session: it sits under a test, fixture or example directory");
  });
  it("finds the app root from a non-source page (`page.mdx`, D17), including from the target's path inventory alone (#1705)", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.mdx": "# Admin" }, `${H}export function middleware(req) { return NextResponse.next(); }`));
    expect(ids(r.findings)).toEqual(["M1-MWSOLE-01"]);
    const fromPaths = analyzeMiddlewareSoleAuthz(files({}, `${H}export function middleware(req) { return NextResponse.next(); }`), undefined, ["app/admin/page.mdx"]);
    expect(ids(fromPaths.findings)).toEqual(["M1-MWSOLE-01"]);
  });
  // Round 9: Next 16 loads a middleware at either convention level, the project root or src/,
  // whichever holds the app (both confirmed on next@16.2.10, probes F3 and L1). Before 16 that is
  // not proven, so it needs a Next provably 16+.
  it("reads a middleware one convention level away from the app on Next 16+ (F3, L1), and discloses it otherwise", () => {
    const rootBesideSrc = analyzeMiddlewareSoleAuthz(files({ "src/app/admin/page.tsx": UNGATED_PAGE.replace("../../lib", "../../../lib"), "middleware.ts": MIDDLEWARE }, null));
    expect(soleRows(rootBesideSrc.findings)).toEqual(["src/app/admin/page.tsx:3"]);
    const srcBesideRoot = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "src/middleware.ts": MIDDLEWARE }, null));
    expect(soleRows(srcBesideRoot.findings)).toEqual(["app/admin/page.tsx:3"]);
    const next15 = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "src/middleware.ts": MIDDLEWARE, "package.json": JSON.stringify({ dependencies: { next: "^15.5.0", "next-auth": "^4.24.11" } }) }, null));
    expect(next15.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("src/middleware.ts (not confirmed to block a caller with no session: it sits at src/, not beside the app's app/ or pages/; Next loads it there from version 16");
    // A src/app tree beside a root app/ is not served (Next serves the root app), so it is no route (L2).
    const unserved = analyzeMiddlewareSoleAuthz(files({ "app/page.tsx": "export default function H() { return null; }", "src/app/admin/page.tsx": UNGATED_PAGE.replace("../../lib", "../../../lib"), "src/middleware.ts": MIDDLEWARE }, null));
    expect(soleRows(unserved.findings)).toEqual([]);
    // Two middleware files for one app: which one runs is not resolved (L6, L7).
    const two = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "middleware.ts": MIDDLEWARE, "src/middleware.ts": MIDDLEWARE }, null));
    expect(soleRows(two.findings)).toEqual([]);
    expect(two.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("Next sees more than one middleware or proxy file for this app (middleware.ts, src/middleware.ts)");
  });
  it("names a non-default extension (F4) and a custom pageExtensions (F1)", () => {
    const mts = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "middleware.mts": MIDDLEWARE }, null));
    expect(mts.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("middleware.mts (not confirmed to block a caller with no session: its extension .mts is outside Next's default pageExtensions");
    const page = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.page.tsx": UNGATED_PAGE, "middleware.page.ts": MIDDLEWARE, "next.config.js": `module.exports = { pageExtensions: ["page.ts", "page.tsx"] };` }, null));
    expect(page.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("middleware.page.ts (not confirmed to block a caller with no session: its next.config.js sets `pageExtensions`");
  });
  it("claims only where next.config provably leaves middleware routing at Next's defaults (D7, D8)", () => {
    const withConfig = (text: string, extraPaths: string[] = []) => analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, ...(text ? { "next.config.js": text } : {}) }), undefined, extraPaths);
    expect(soleRows(withConfig(`module.exports = { reactStrictMode: true, poweredByHeader: false, images: { remotePatterns: [{ hostname: "x.example" }] }, typescript: { ignoreBuildErrors: true } };`).findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(soleRows(withConfig(`const nextConfig = { images: {} };\nexport default nextConfig;`).findings)).toEqual(["app/admin/page.tsx:3"]);
    for (const key of ["async rewrites() { return []; }", "pageExtensions: ['tsx']", "basePath: '/x'", "i18n: { locales: ['en'], defaultLocale: 'en' }", "trailingSlash: true", "skipMiddlewareUrlNormalize: true"]) {
      const r = withConfig(`module.exports = { ${key} };`);
      expect(soleRows(r.findings)).toEqual([]);
      expect(r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("middleware.ts (not confirmed to block a caller with no session: its next.config.js sets `");
    }
    for (const text of [`module.exports = withPlugins({});`, `module.exports = (phase) => ({});`, `module.exports = { ...base };`]) {
      expect(withConfig(text).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("does not export a literal object this pass reads");
    }
    expect(withConfig("", ["next.config.mts"]).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("its next.config.mts is not a file this pass reads");
  });
  it("requires a library import to be the package itself (B8): no tsconfig `paths` or `baseUrl` shadow, no unread `extends`", () => {
    const tsconfig = (json: object, extra: Record<string, string> = {}) => analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "tsconfig.json": JSON.stringify(json), ...extra }));
    expect(soleRows(tsconfig({ compilerOptions: { baseUrl: ".", paths: { "@/*": ["./src/*"] } } }).findings)).toEqual(["app/admin/page.tsx:3"]);
    for (const paths of [{ "next-auth/jwt": ["./lib/fake.ts"] }, { "next-auth/*": ["./lib/*"] }, { "next/*": ["./shim/*"] }]) {
      const r = tsconfig({ compilerOptions: { paths } });
      expect(soleRows(r.findings)).toEqual([]);
      expect(r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toMatch(/its tsconfig\.json maps "[^"]+" to a path in the repository/);
    }
    expect(tsconfig({ compilerOptions: { baseUrl: "." } }, { "next-auth/jwt.ts": "export const getToken = async () => ({});" }).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("sets a baseUrl under which a local \"next-auth/jwt\" shadows the library");
    expect(tsconfig({ extends: "@acme/tsconfig" }).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain('extends "@acme/tsconfig", a config this pass does not read');
    expect(soleRows(tsconfig({ extends: "./tsconfig.base.json" }, { "tsconfig.base.json": "{ /* base */ \"compilerOptions\": { \"strict\": true, }, }" }).findings)).toEqual(["app/admin/page.tsx:3"]);
  });
  it("reads the matcher only from an EXPORTED config (M2), and matches case-sensitively, as Next does (M3)", () => {
    const local = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE }, `${MIDDLEWARE.split("export const config")[0]}const config = { matcher: ["/dashboard/:path*"] };`));
    expect(soleRows(local.findings)).toEqual(["app/admin/page.tsx:3"]);
    const upper = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE }, `${MIDDLEWARE.split("export const config")[0]}export const config = { matcher: ["/ADMIN/:path*"] };`));
    expect(upper.census).toMatchObject({ excluded: 1, emitted: 0 });
  });
});

// Coordinator item 8: a forgeable credential is disclosed with ITS reason, not the generic one.
describe("forgeable credentials are named in the disclosure", () => {
  const why = (mw: string) => withMw(mw).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence ?? "";
  const verify = (secret: string, opts = "") => `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, ${secret}${opts}); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`;
  it("getSession, raw, a custom decode, a 'none' algorithm and a literal or fallback secret", () => {
    expect(why(fn(`  const supabase = createServerClient("u", "k", { cookies: { getAll: () => req.cookies.getAll() } });\n  const { data: { session } } = await supabase.auth.getSession();\n  if (!session) ${RD}`, `import { createServerClient } from "@supabase/ssr";`))).toContain("Supabase `auth.getSession()`, which trusts the session cookie");
    expect(why(fn(`  const token = await getToken({ req, raw: true });\n  if (!token) ${RD}`))).toContain("`getToken({ raw: true })`");
    expect(why(fn(`  const token = await getToken({ req, decode: async () => ({}) });\n  if (!token) ${RD}`))).toContain("its own `decode`");
    expect(why(verify("process.env.KEY", `, { algorithms: ["HS256", "none"] }`))).toContain("accepts the `none` algorithm");
    for (const secret of [`process.env.KEY ?? "dev-secret"`, `"hardcoded"`, `""`]) expect(why(verify(secret))).toContain("secret is, or falls back to, a literal in the source");
    expect(why(fn(`  const token = await getToken({ req, secret: "s" });\n  if (!token) ${RD}`))).toContain("secret is, or falls back to, a literal in the source");
  });
});

// GitLab #1001 round 8 (sixth verifier): each class below held a false gate; four were confirmed
// on a next@16.2.10 server (N1, N2, P1, M11).
describe("round 8: next.config mutation, optional catch-alls, duplicate keys, version overrides, env forms, intercepting routes", () => {
  const GATE = `${H}export async function middleware(req) {\n${T}  if (!token) ${RD}\n  return NextResponse.next();\n}\n`;
  const ADMIN_PAGE = { "app/admin/page.tsx": UNGATED_PAGE };
  const run = (extra: Record<string, string>, mw = `${GATE}export const config = { matcher: ["/admin/:path*"] };`) => analyzeMiddlewareSoleAuthz(files({ ...ADMIN_PAGE, ...extra }, mw));
  const why = (r: ReturnType<typeof run>) => r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence ?? "";
  it("discloses a next.config whose exported literal is mutated, wrapped or computed (N1-N4, N10-N12, Q3)", () => {
    const rw = `async () => [{ source: "/stats", destination: "/admin" }]`;
    for (const text of [
      `const c = {};\nc.rewrites = ${rw};\nmodule.exports = c;`,
      `module.exports = {};\nmodule.exports.rewrites = ${rw};`,
      `const c = {};\nObject.assign(c, { rewrites: ${rw} });\nmodule.exports = c;`,
      `const c = {};\nc["rewrites"] = ${rw};\nmodule.exports = c;`,
      `exports.rewrites = ${rw};`,
      `module.exports = { reactStrictMode: true };\nmodule.exports = require("./x")(module.exports);`,
      `const c = {};\n(() => { c.rewrites = ${rw}; })();\nmodule.exports = c;`,
      `const c = { reactStrictMode: true };\nif (process.env.X) c.rewrites = ${rw};\nmodule.exports = c;`,
      `const c = { reactStrictMode: true, async headers() { c.rewrites = ${rw}; return []; } };\nmodule.exports = c;`,
      `const c = { images: { domains: load() } };\nmodule.exports = c;`,
      `const c = { reactStrictMode: true };\nconst a = c;\na.rewrites = ${rw};\nmodule.exports = c;`,
      `const c = { reactStrictMode: true, async headers() { const a = this; a.rewrites = ${rw}; return []; } };\nmodule.exports = c;`,
      `const c = { reactStrictMode: true, async headers() { this.rewrites = ${rw}; return []; } };\nmodule.exports = c;`,
      `const c = { reactStrictMode: true };\nglobalThis.patchNextConfig?.();\nmodule.exports = c;`,
    ]) {
      const r = run({ "next.config.js": text });
      expect(soleRows(r.findings)).toEqual([]);
      expect(why(r)).toMatch(/its next\.config\.js (?:runs `|does not export a literal object)/);
    }
    expect(soleRows(run({ "next.config.js": `const c = { reactStrictMode: true, images: { domains: ["x"] } };\nmodule.exports = c;` }).findings)).toEqual(["app/admin/page.tsx:3"]);
  });
  it("discloses a duplicate key in next.config or in the middleware's config (M11, runtime-confirmed)", () => {
    expect(why(run({ "next.config.js": `module.exports = { reactStrictMode: true, reactStrictMode: false };` }))).toContain("does not export a literal object this pass reads");
    expect(why(run({ "next.config.js": `const c = { reactStrictMode: true };` }))).toContain("does not export a literal object this pass reads");
    const dup = run({}, `${GATE}export const config = { matcher: ["/admin/:path*"], matcher: ["/nothing"] };`);
    expect(dup.census).toMatchObject({ unresolved: 1, emitted: 0 });
    const twoSources = run({}, `${GATE}export const config = { matcher: [{ source: "/admin/:path*", source: "/nothing" }] };`);
    expect(twoSources.census).toMatchObject({ unresolved: 1, emitted: 0 });
  });
  it("tests the bare prefix of an optional catch-all against a `(.*)` matcher (P1, runtime-confirmed)", () => {
    const page = (matcher: string, route = "app/admin/[[...slug]]/page.tsx") => analyzeMiddlewareSoleAuthz(files({ [route]: UNGATED_PAGE.replace("../../lib", "../../../lib") }, `${GATE}export const config = { matcher: ["${matcher}"] };`));
    expect(page("/admin/(.*)").census).toMatchObject({ unresolved: 1, emitted: 0 });
    expect(page("/admin/:path*").census).toMatchObject({ covered: 1, emitted: 1 });
    expect(page("/(.*)").census).toMatchObject({ covered: 1, emitted: 1 });
    expect(page("/admin/(.*)", "app/admin/[...slug]/page.tsx").census).toMatchObject({ covered: 1, emitted: 1 });
  });
  it("counts an intercepting route as not judged instead of dropping it (P6)", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/(.)photo/page.tsx": UNGATED_PAGE.replace("../../lib", "../../../lib") }, `${GATE}export const config = { matcher: ["/admin/:path*"] };`));
    expect(r.census).toMatchObject({ routes: 1, privilegedRoutes: 1, unresolved: 1, emitted: 0 });
    expect(ids(r.findings)).toContain("M1-MWSOLE-00");
  });
  it("does not prove a proxy's Next version where an override, resolution or pnpm workspace can change it (V4-V6)", () => {
    const proxy = `${H}export async function proxy(req) {\n${T}  if (!token) ${RD}\n  return NextResponse.next();\n}\n`;
    const r = (extra: Record<string, string>, paths: string[] = []) => analyzeMiddlewareSoleAuthz(files({ ...ADMIN_PAGE, "proxy.ts": proxy, ...extra }, null), undefined, paths);
    expect(soleRows(r({ "package.json": JSON.stringify({ dependencies: { next: "^16.2.0", "next-auth": "^4.24.11" } }) }).findings)).toEqual(["app/admin/page.tsx:3"]);
    for (const pkg of [{ dependencies: { next: "^16.2.0", "next-auth": "^4.24.11" }, overrides: { next: "15.5.0" } }, { dependencies: { next: "^16.2.0", "next-auth": "^4.24.11" }, resolutions: { "**/next": "15.5.0" } }, { dependencies: { next: "^16.2.0", "next-auth": "^4.24.11" }, pnpm: { overrides: { "foo>next": "15.5.0" } } }, { dependencies: { next: "^16.2.0", "next-auth": "^4.24.11" }, overrides: { foo: { next: "15.5.0" } } }]) {
      expect(why(r({ "package.json": JSON.stringify(pkg) }))).toContain("package.json overrides the installed next version");
    }
    expect(why(r({ "package.json": JSON.stringify({ dependencies: { next: "^16.2.0", "next-auth": "^4.24.11" } }) }, ["pnpm-workspace.yaml"]))).toContain("pnpm-workspace.yaml, which this pass does not read, can override or catalog this app's next version");
  });
  it("resolves process.env in every form it reads, refuses NEXT_PUBLIC_, and says so truthfully (S1-S4, S8)", () => {
    const token = (secret: string, pre = "") => fn(`  const token = await getToken({ req, secret: ${secret} });\n  if (!token) ${RD}\n  return NextResponse.next();`, pre);
    for (const [secret, pre] of [[`process.env["NEXTAUTH_SECRET"]`, ""], ["NEXTAUTH_SECRET", "const { NEXTAUTH_SECRET } = process.env;"], ["env.NEXTAUTH_SECRET", "const env = process.env;"], ["S", "const S = process.env.NEXTAUTH_SECRET;"]]) {
      expect(soleRows(withMw(token(secret!, pre)).findings)).toEqual(["app/admin/page.tsx:3"]);
    }
    expect(withMw(token("process.env.NEXT_PUBLIC_AUTH_SECRET")).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("a NEXT_PUBLIC_ environment value, which Next inlines into the client bundle");
    expect(withMw(token("process.env[name]", "const name = \"X\";")).findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("read in a form this pass does not resolve");
    const shorthand = fn(`  const token = await getToken({ req, secret });\n  if (!token) ${RD}\n  return NextResponse.next();`, "const { secret } = process.env;");
    expect(soleRows(withMw(shorthand).findings)).toEqual(["app/admin/page.tsx:3"]);
  });
});

// GitLab #1001 round 9 (seventh verifier): every false gate came from build or deploy configuration
// read as inert, so the allowlist now covers the config too.
describe("round 9: config allowlist, package declarations, CVE-2025-29927, request rebinding, key forms", () => {
  const run = (extra: Record<string, string>, mw = MIDDLEWARE) => analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, ...extra }, mw));
  const why = (r: ReturnType<typeof run>) => r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence ?? "";
  const pkg = (deps: Record<string, string>, extra: object = {}) => JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11", ...deps }, ...extra });
  it("discloses every next.config key outside the allowlist (C1-C4, E8, E9)", () => {
    for (const cfg of [`{ env: { JWT_SECRET: "dev" } }`, `{ output: "export" }`, `{ turbopack: { resolveAlias: { "next-auth/jwt": "./x.js" } } }`, `{ webpack(config) { return config; } }`, `{ async headers() { return []; } }`, `{ experimental: { foo: true } }`, `{ images: { loaderFile: process.env.X } }`]) {
      const r = run({ "next.config.js": `module.exports = ${cfg};` });
      expect(soleRows(r.findings)).toEqual([]);
      expect(why(r)).toContain("which is not one of the keys this pass confirms leave routing, request handling, module resolution and the environment alone");
    }
  });
  it("discloses a gate library declared with anything but a registry version, or overridden (K1, K2, K4)", () => {
    // GitLab #2701: the specifier is printed through the structural strip, so a tarball URL keeps its host and file name.
    const printed: Record<string, string> = { "file:./vendor/stub": "file:./vendor/stub", "link:../x": "link:../x", "npm:not-next-auth@1.0.0": "npm:not-next-auth@1.0.0", "github:a/b": "github:a/b", "https://x.example/a.tgz": "https://x.example/…/a.tgz", "workspace:*": "workspace:*" };
    for (const [spec, shown] of Object.entries(printed)) {
      expect(why(run({ "package.json": pkg({ "next-auth": spec }) }))).toContain(`package.json declares next-auth as ${JSON.stringify(shown)}, which is not a registry version`);
    }
    expect(why(run({ "package.json": pkg({}, { overrides: { "next-auth": "4.0.0" } }) }))).toContain("package.json overrides the installed next-auth");
    expect(why(analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE }), undefined, [".pnpmfile.cjs"]))).toContain(".pnpmfile can rewrite any dependency at install");
    expect(why(analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE }), undefined, ["pnpm-workspace.yaml"]))).toContain("pnpm-workspace.yaml, which this pass does not read, can override or catalog the packages this gate rests on");
    expect(soleRows(run({ "package.json": pkg({ "next-auth": "^4.24.11" }) }).findings)).toEqual(["app/admin/page.tsx:3"]);
  });
  // Operator ruling 2026-11-03: a gate library the middleware imports must be LISTED.
  it("discloses a gate library that no package.json at or above the app lists, and accepts one listed above it", () => {
    for (const [lib, mw] of [["next-auth", MIDDLEWARE], ["jsonwebtoken", `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\nexport function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, process.env.KEY); } catch { return new NextResponse("x", { status: 403 }); }\n  return NextResponse.next();\n}`]] as const) {
      const r = run({ "package.json": JSON.stringify({ dependencies: { next: "^16.2.10" } }) }, mw);
      expect(soleRows(r.findings)).toEqual([]);
      expect(why(r)).toContain(`it imports ${lib}, which no package.json at or above the app declares`);
    }
    // Listed at the repository root, above an apps/web app: proven.
    const mono = analyzeMiddlewareSoleAuthz(files({ "apps/web/middleware.ts": MIDDLEWARE, "apps/web/app/admin/page.tsx": UNGATED_PAGE.replace("../../lib", "../../../../lib"), "apps/web/package.json": JSON.stringify({ name: "web" }) }, null));
    expect(soleRows(mono.findings)).toEqual(["apps/web/app/admin/page.tsx:3"]);
  });
  it("claims a middleware.* only on a Next provably patched for CVE-2025-29927 (K3, runtime-confirmed)", () => {
    for (const next of ["15.1.0", "^14.2.5", "~13.5.8", ">=14.2.25", "14.x", "15.2.3-canary.1", "^11.1.4"]) {
      const r = run({ "package.json": JSON.stringify({ dependencies: { next, "next-auth": "^4.24.11" } }) });
      expect(soleRows(r.findings)).toEqual([]);
      expect(why(r)).toContain("CVE-2025-29927 let a request carrying `x-middleware-subrequest` skip middleware entirely");
    }
    for (const next of ["14.2.25", "^14.2.25", "~13.5.9", "^12.3.5", ">=15.2.3", "^15.2.3 || ^16.0.0", "16.x", "16.0.0-canary.1"]) {
      expect(soleRows(run({ "package.json": JSON.stringify({ dependencies: { next, "next-auth": "^4.24.11" } }) }).findings)).toEqual(["app/admin/page.tsx:3"]);
    }
    // The lockfile's installed version decides where it is present (the calibration target's
    // ^14.2.5 range installs 14.2.35).
    const locked = run({ "package.json": JSON.stringify({ dependencies: { next: "^14.2.5", "next-auth": "^4.24.11" } }), "package-lock.json": JSON.stringify({ packages: { "node_modules/next": { version: "14.2.35" } } }) });
    expect(soleRows(locked.findings)).toEqual(["app/admin/page.tsx:3"]);
    const lockedOld = run({ "package.json": JSON.stringify({ dependencies: { next: "^14.2.5", "next-auth": "^4.24.11" } }), "package-lock.json": JSON.stringify({ packages: { "node_modules/next": { version: "14.2.24" } } }) });
    expect(why(lockedOld)).toContain("installs next 14.2.24");
    const viaContext = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "package.json": JSON.stringify({ dependencies: { next: "^14.2.5", "next-auth": "^4.24.11" } }) }), undefined, undefined, new Map([["", new Map([["next", "14.2.35"]])]]));
    expect(soleRows(viaContext.findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(why(run({ "package.json": JSON.stringify({ name: "x" }) }))).toContain("no package.json this pass reads declares this app's next version");
  });
  it("rejects a rebound request parameter (X4, X5)", () => {
    const r = run({}, `${H}const SERVICE_REQ = { headers: {} };\nexport async function middleware(req) {\n  var req = SERVICE_REQ;\n${T}  if (!token) ${RD}\n  return NextResponse.next();\n}`);
    expect(soleRows(r.findings)).toEqual([]);
    const assigned = run({}, `${H}export async function middleware(req) {\n  req = globalThis.fake;\n${T}  if (!token) ${RD}\n}`);
    expect(soleRows(assigned.findings)).toEqual([]);
  });
  it("accepts a jose remote JWKS over https, an asymmetric public key, and env-secret transforms; otherwise names the TRUE reason (R1-R5, J1)", () => {
    const verify = (head: string, call: string, pre = "") => `${head}${pre}export async function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { ${call} } catch { return new NextResponse("x", { status: 401 }); }\n  return NextResponse.next();\n}`;
    const JOSE = `import { jwtVerify, createRemoteJWKSet } from "jose";\nimport { NextResponse } from "next/server";\n`;
    const JWT = `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\n`;
    const PEM = `"-----BEGIN PUBLIC KEY-----\\nMFkw\\n-----END PUBLIC KEY-----"`;
    expect(soleRows(run({}, verify(JOSE, "await jwtVerify(token, JWKS);", `const JWKS = createRemoteJWKSet(new URL("https://issuer.example/jwks.json"));\n`)).findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(soleRows(run({}, verify(JOSE, `await jwtVerify(token, createRemoteJWKSet(new URL("https://issuer.example/jwks.json")));`)).findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(why(run({}, verify(JOSE, `await jwtVerify(token, createRemoteJWKSet(new URL("http://issuer.example/jwks.json")));`)))).toContain("JWKS URL this pass does not prove is a literal https:// address");
    expect(why(run({}, verify(JOSE, "await jwtVerify(token, JWKS);", "const JWKS = createRemoteJWKSet(new URL(process.env.JWKS_URL));\n")))).toContain("JWKS URL this pass does not prove is a literal https:// address");
    expect(soleRows(run({}, verify(JWT, `jwt.verify(token, PUBLIC_KEY, { algorithms: ["ES256"] });`, `const PUBLIC_KEY = ${PEM};\n`)).findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(why(run({}, verify(JWT, "jwt.verify(token, PUBLIC_KEY);", `const PUBLIC_KEY = ${PEM};\n`)))).toContain("public key without an `algorithms` list limited to asymmetric algorithms");
    expect(why(run({}, verify(JWT, `jwt.verify(token, PUBLIC_KEY, { algorithms: ["HS256"] });`, `const PUBLIC_KEY = ${PEM};\n`)))).toContain("public key without an `algorithms` list limited to asymmetric algorithms");
    expect(soleRows(run({}, verify(JWT, "jwt.verify(token, String(process.env.JWT_SECRET));")).findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(soleRows(run({}, verify(JWT, `jwt.verify(token, Buffer.from(process.env.JWT_SECRET, "base64"));`)).findings)).toEqual(["app/admin/page.tsx:3"]);
    expect(why(run({}, verify(JWT, `jwt.verify(token, Buffer.from(process.env.JWT_SECRET ?? "dev", "base64"));`)))).toContain("read in a form this pass does not resolve");
    expect(why(run({}, verify(JWT, `jwt.verify(token, process.env.JWT_SECRET || "dev");`)))).toContain("is, or falls back to, a literal in the source");
  });
});

describe("routes behind a confirmed gate", () => {
  it("does not claim a route the matcher EXCLUDES, and does not count it as one that 'sits behind' the middleware", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "pages/api/health.js": `export default async function handler(req, res) { res.json({}); }`, "pages/api/admin/dashboard.js": `import { admin } from "../../../lib/admin";\nexport default async function handler(req, res) { const { data } = await admin.from("t").select("*"); res.json(data); }`, "app/admin/page.tsx": UNGATED_PAGE }));
    expect(r.census).toMatchObject({ routes: 1, excluded: 2, emitted: 1 });
    expect(r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain("1 middleware in this codebase matches a confirmed gate shape, and 1 route sits behind it");
    // GitLab#3044: nothing was left unjudged, so the row states what the pass recognizes.
    expect(r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.coverageClass).toBe("method-limit");
  });

  it("does not claim the very route the deny redirects to: disclosed as not judged (M1-MWSOLE-00)", () => {
    // A dot segment resolves to the route itself (B15), and a trailing slash is the same route (R5).
    expect(withMw(fn(`${T}  if (!token) return NextResponse.redirect(new URL("/admin/../admin", req.url));`)).census).toMatchObject({ unresolved: 1, emitted: 0 });
    expect(withMw(fn(`${T}  if (!token) return NextResponse.redirect(new URL("/admin/", req.url));`)).census).toMatchObject({ unresolved: 1, emitted: 0 });
    const r = withMw(fn(`${T}  if (!token) return NextResponse.redirect(new URL("/admin", req.url));`));
    expect(r.census).toMatchObject({ unresolved: 1, emitted: 0 });
    expect(ids(r.findings)).toEqual(["M1-MWSOLE-00", "M1-MWSOLE-SCOPE-00"]);
    expect(r.findings.find((f) => f.id === "M1-MWSOLE-00")?.coverageClass).toBe("method-limit");
    // Only routes actually judged are called judged (cravab once read "20 did and were judged").
    expect(r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain("1 route does, and 0 were judged; 1 other privileged-read route was not judged (disclosed in M1-MWSOLE-00)");
  });

  // Round 7 (D1, D2): the prefetch exemption from Next's own docs is NOT a cover. Anyone can send
  // `next-router-prefetch: 1` and skip the middleware (confirmed on a next@16.2.10 server).
  it("discloses any `has` or `missing` condition, the prefetch exemption included, as unresolved", () => {
    for (const cond of [`has: [{ type: "cookie", key: "beta" }]`, `missing: [{ type: "cookie", key: "session" }]`, `missing: [{ type: "header", key: "next-router-prefetch" }]`, `missing: [{ type: "header", key: "purpose", value: "prefetch" }]`, `locale: false`]) {
      const r = withMw(`${MIDDLEWARE.split("export const config")[0]}export const config = { matcher: [{ source: "/admin/:path*", ${cond} }] };`);
      expect(r.census).toMatchObject({ unresolved: 1, emitted: 0 });
      expect(r.findings.find((f) => f.id === "M1-MWSOLE-00")?.evidence).toContain("1 route sits behind it under a `config.matcher` this pass does not evaluate");
    }
  });

  it("does not treat a 'use client' component as a route", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": `"use client";\n${UNGATED_PAGE}` }));
    expect(r.census).toMatchObject({ gatingMiddlewares: 1, routes: 0, privilegedRoutes: 0, emitted: 0 });
  });

  it.each([
    ["with nothing between", `"use strict";\n"use client";\n`],
    ["with comments between", `/* a */\n"use strict";\n// b\n"use client";\n`],
  ])("reads a 'use client' that follows 'use strict', %s (GitLab #4325)", (_name, head) => {
    const pages = { "app/admin/page.tsx": `${head}${UNGATED_PAGE}`, "app/other/page.tsx": UNGATED_PAGE };
    expect(analyzeMiddlewareSoleAuthz(files(pages)).census).toMatchObject({ routes: 1 });
  });

  it("counts judged routes only, and tells the client how many were cleared by a check of their own (#1701)", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": GUARDED_PAGE }));
    expect(r.census).toMatchObject({ covered: 1, selfAuthenticated: 1, emitted: 0 });
    const scope = r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence ?? "";
    expect(scope).toContain("1 was judged, of which 1 was cleared because the code the route runs uses the result of a session/auth call, calls a verifier that throws for a failing caller, or compares a shared secret from the environment against request input");
    expect(scope).toContain("not that it admits only the right callers: GitLab #1701");
    expect(scope).not.toContain("presence match");
  });

  it("discloses the scope (recognized privileged reads only) even when nothing fires", () => {
    // lib/db is not in the scanned tree, so this Prisma client is not resolved and the route is not judged (#1658).
    const prisma = `import { prisma } from "../../lib/db";\nexport async function GET() { return Response.json(await prisma.user.findMany()); }`;
    const r = analyzeMiddlewareSoleAuthz(files({ "app/api/users/route.ts": prisma }, MIDDLEWARE.replace("api|", "")));
    expect(ids(r.findings)).toEqual(["M1-MWSOLE-SCOPE-00"]);
    expect(r.findings[0]?.title).toContain("1 of 1 route not judged");
    expect(r.findings[0]?.evidence).toContain("0 routes do, and 0 were judged; no other privileged-read route went unjudged; the other 1 were not judged for middleware-only authorization, because they run no read this pass recognizes");
    expect(r.findings[0]?.evidence).not.toContain("M1-MWSOLE-00");
    expect(detectMiddlewareSoleAuthzFindings(files({ "app/api/users/route.ts": prisma }, null))).toEqual([]);
  });
});

// GitLab #1701: a route clears only on a check that runs and whose outcome is used: a session read
// whose result the route uses, a throwing verifier, or a shared secret compared against request
// input, inline or in a helper that can deny or whose result it uses. A name that merely appears
// clears nothing.
describe("route-local authentication is a check that runs and is used (#1701)", () => {
  const READ = `const { data } = await admin.from("admin_metrics").select("metric");`;
  const page = (body: string, pre = "") => `import { admin } from "../../lib/admin";\n${pre}\nexport default async function Page() {\n  ${body}\n  ${READ}\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
  const handler = (body: string, pre = "") => `import { admin } from "../../../lib/admin";\n${pre}\nexport async function POST(req) {\n  ${body}\n  ${READ}\n  return Response.json(data);\n}`;
  const rows = (extra: Record<string, string>) => soleRows(analyzeMiddlewareSoleAuthz(files(extra)).findings);
  const PAGE = "app/admin/page.tsx";
  const ROUTE = "app/admin/hook/route.ts";

  it("reports a route whose only 'check' does not run or is not used (FN5b, FN5c, FN5e, FN5g, R1, R2)", () => {
    const shapes: Record<string, string> = {
      "FN5b an import, never called": page("", `import { getServerSession } from "next-auth";`),
      "FN5c a local function nothing calls": `${page("")}\nasync function neverCalled() { return getServerSession(); }`,
      "FN5e a secret read, compared with nothing": page("const k = process.env.SUPABASE_JWT_SECRET;"),
      "FN5g a session read whose result is discarded": page("await getServerSession();", `import { getServerSession } from "next-auth";`),
      "R1 an outbound API key": page("const key = process.env.OPENAI_API_KEY;"),
      "R2 an outbound token in a fetch header": page(`await fetch("https://api.github.com", { headers: { authorization: process.env.GITHUB_TOKEN } });`),
      "a discarded comparison": page(`const auth = headers().get("authorization");\n  auth === process.env.ADMIN_TOKEN;`, `import { headers } from "next/headers";`),
      "an env value compared with a nested callback's data, not request input": page(`const mine = [{ owner: "a" }].filter((r) => r.owner === process.env.ADMIN_ID);`),
      "a dead local function that calls a gating helper": `${page("", `import { ensureAdmin } from "../../lib/guard";`)}\nasync function unused() { await ensureAdmin(); }`,
      "a local function named like an assertion that denies nothing, its result discarded": page("await requireUser();", "async function requireUser() { console.log(\"checked\"); }"),
      "a helper that only reads an outbound key, its result used": page("const ai = openai();\n  console.log(ai.key);", "function openai() { return { key: process.env.OPENAI_API_KEY }; }"),
      "a local logger that reads the session, its result discarded (#1439's logger)": page("await logUser();", `import { getServerSession } from "next-auth";\nasync function logUser() { const s = await getServerSession(); console.log(s); }`),
    };
    for (const [name, text] of Object.entries(shapes)) expect(rows({ [PAGE]: text, "lib/guard.ts": `import { redirect } from "next/navigation";\nexport async function ensureAdmin() { const s = await getServerSession(); if (!s) redirect("/"); }` }), name).toEqual([`${PAGE}:${text.split("\n").findIndex((l) => l.includes(READ)) + 1}`]);
  });

  it("judges a session or verifier NAME the tree declares by its body: a data-access getUser is not a session read", () => {
    const usersPage = page("const u = await getUser(1);\n  console.log(u);", `import { getUser } from "../../lib/users";`);
    const dataAccess = { "lib/users.ts": `export async function getUser(id) { return { id }; }`, [PAGE]: usersPage };
    expect(rows(dataAccess)).toEqual([`${PAGE}:6`]);
    const localSession = page("const s = await getSession();\n  console.log(s);", "async function getSession() { return { cart: [] }; }");
    expect(rows({ [PAGE]: localSession })).toEqual([`${PAGE}:6`]);
    // The same name, with a body that reads the session and denies, is a gate.
    const guard = { "lib/users.ts": `import { getServerSession } from "next-auth";\nexport async function getUser() { const s = await getServerSession(); if (!s) throw new Error("401"); return s.user; }`, [PAGE]: usersPage };
    expect(rows(guard)).toEqual([]);
  });

  it("clears a route that checks its caller: a used session read, a throwing verifier, a shared-secret comparison, inline or in a helper", () => {
    const shapes: Record<string, [string, string, Record<string, string>?]> = {
      "the guarded twin (N-MW-SOLE-AUTHZ-GUARDED's shape)": [PAGE, GUARDED_PAGE],
      "a library assertion whose contract is to throw, result discarded": [PAGE, page("await requireUser();", `import { requireUser } from "@acme/auth";`)],
      "a Stripe webhook verifying its signature": [ROUTE, handler(`const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);`, `import Stripe from "stripe";\nconst stripe = new Stripe(process.env.STRIPE_KEY);`)],
      "a webhook HMAC compared with timingSafeEqual": [ROUTE, handler(`const expected = createHmac("sha256", process.env.WEBHOOK_SECRET).update(await req.text()).digest();\n  const given = Buffer.from(req.headers.get("x-signature") ?? "", "hex");\n  if (!timingSafeEqual(given, expected)) return new Response("no", { status: 401 });`, `import { createHmac, timingSafeEqual } from "node:crypto";`)],
      "a server component comparing next/headers input with a secret": [PAGE, page(`if (headers().get("x-admin-key") !== process.env.ADMIN_KEY) notFound();`, `import { headers } from "next/headers";\nimport { notFound } from "next/navigation";`)],
      "a cron bearer secret compared against the Authorization header": [ROUTE, handler("if (req.headers.get(\"authorization\") !== `Bearer ${process.env.CRON_SECRET}`) return new Response(\"no\", { status: 401 });")],
      "jsonwebtoken's jwt.verify": [ROUTE, handler(`jwt.verify(req.headers.get("authorization"), process.env.JWT_SECRET);`, `import jwt from "jsonwebtoken";`)],
      "a local helper comparing the secret, its result used": [ROUTE, handler("if (!isCron(req)) return new Response(\"no\", { status: 401 });", "function isCron(r) { return r.headers.get(\"authorization\") === `Bearer ${process.env.CRON_SECRET}`; }")],
      "a handler passed to a wrapper as a value, its check inside": [ROUTE, `import { admin } from "../../../lib/admin";\nimport { getServerSession } from "next-auth";\nimport { withLogging } from "@acme/log";\nasync function handler(req) {\n  const s = await getServerSession();\n  if (!s) return new Response("no", { status: 401 });\n  ${READ}\n  return Response.json(data);\n}\nexport const POST = withLogging(handler);`],
      "a known wrapper (`withAuth`)": [ROUTE, `import { admin } from "../../../lib/admin";\nimport { withAuth } from "@acme/auth";\nexport const POST = withAuth(async (req) => {\n  ${READ}\n  return Response.json(data);\n});`],
    };
    for (const [name, [path, text]] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files({ [path]: text }, MIDDLEWARE.replace("api|", "")));
      expect(soleRows(r.findings), name).toEqual([]);
      expect(r.census.selfAuthenticated, name).toBe(1);
    }
  });

  // MR !179 verifier, fix round 1: a session function the APP declares through a binding that is not
  // a plain function (a destructured NextAuth() export, React's cache(), a re-export, a bound
  // method) is followed to what it is. Each of these shapes reads the session and uses the result.
  it("follows a declared session binding to the library call or function body it is (C1, C2, C6, C8, C9, C10)", () => {
    const NEXT_AUTH = `import NextAuth from "next-auth";\nexport const { auth, handlers, signIn, signOut } = NextAuth({ providers: [] });`;
    const REDIRECT = `import { redirect } from "next/navigation";`;
    const authPage = (from: string) => page("const session = await auth();\n  if (!session) redirect(\"/login\");", `import { auth } from "${from}";\n${REDIRECT}`);
    const userPage = (name: string, from: string) => page(`const user = await ${name}();\n  if (!user) redirect("/login");`, `import { ${name} } from "${from}";\n${REDIRECT}`);
    const shapes: Record<string, Record<string, string>> = {
      "C1 next-auth v5's destructured `auth` from the app's auth.ts": { "auth.ts": NEXT_AUTH, [PAGE]: authPage("../../auth") },
      "C2 T3's `cache(uncachedAuth)` exported through `export { auth }`": {
        "server/auth.ts": `import NextAuth from "next-auth";\nimport { cache } from "react";\nconst { auth: uncachedAuth, handlers } = NextAuth({ providers: [] });\nconst auth = cache(uncachedAuth);\nexport { auth, handlers };`,
        [PAGE]: page("const session = await auth();\n  if (!session?.user) redirect(\"/login\");", `import { auth } from "../../server/auth";\n${REDIRECT}`),
      },
      "C6 next-auth v5's `auth(handler)` wrapper on a route handler": {
        "auth.ts": NEXT_AUTH,
        [ROUTE]: `import { admin } from "../../../lib/admin";\nimport { auth } from "../../../auth";\nexport const GET = auth(async (req) => {\n  if (!req.auth) return new Response("no", { status: 401 });\n  ${READ}\n  return Response.json(data);\n});`,
      },
      "C8 `export { auth } from` a barrel": { "auth/index.ts": NEXT_AUTH, "lib/auth.ts": `export { auth } from "../auth";`, [PAGE]: authPage("../../lib/auth") },
      "C9 React `cache(async () => getServerSession())`": { "lib/session.ts": `import { cache } from "react";\nimport { getServerSession } from "next-auth";\nexport const getCurrentUser = cache(async () => getServerSession());`, [PAGE]: userPage("getCurrentUser", "../../lib/session") },
      "C9 the same through `React.cache`": { "lib/session.ts": `import React from "react";\nimport { getServerSession } from "next-auth";\nexport const getCurrentUser = React.cache(async () => { const s = await getServerSession(); return s?.user; });`, [PAGE]: userPage("getCurrentUser", "../../lib/session") },
      "H1 `export const auth = nextAuth.auth` off a NextAuth() instance": { "auth.ts": `import NextAuth from "next-auth";\nconst nextAuth = NextAuth({ providers: [] });\nexport const auth = nextAuth.auth;`, [PAGE]: authPage("../../auth") },
      "H1b `export const { auth } = r`, r a NextAuth() instance": { "auth.ts": `import NextAuth from "next-auth";\nconst r = NextAuth({ providers: [] });\nexport const { auth, handlers } = r;`, [PAGE]: authPage("../../auth") },
      "C10 a bound supabase `getUser`": {
        "lib/supabase/user.ts": `import { createServerClient } from "@supabase/ssr";\nconst supabase = createServerClient("u", "k", { cookies: {} });\nexport const getUser = supabase.auth.getUser.bind(supabase.auth);`,
        [PAGE]: page("const { data: { user } } = await getUser();\n  if (!user) redirect(\"/login\");", `import { getUser } from "../../lib/supabase/user";\n${REDIRECT}`),
      },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files(extra, MIDDLEWARE.replace("api|", "")));
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census.selfAuthenticated, name).toBe(1);
      // Each binding was READ to a library call or a function body, so none is disclosed as a name match.
      expect.soft(r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence, name).not.toContain("matched by its name");
    }
  });

  it("judges a cached or re-exported getUser by its body: one that only reads a row clears nothing", () => {
    const REDIRECT = `import { redirect } from "next/navigation";`;
    const usersPage = page("const u = await getUser(1);\n  if (!u) redirect(\"/\");", `import { getUser } from "../../lib/users";\n${REDIRECT}`);
    const shapes: Record<string, Record<string, string>> = {
      "cache() around a row read": { "lib/users.ts": `import { cache } from "react";\nexport const getUser = cache(async (id) => ({ id }));`, [PAGE]: usersPage },
      "a barrel re-export of a row read": { "lib/repo.ts": `export async function getUser(id) { return { id }; }`, "lib/users.ts": `export { getUser } from "./repo";`, [PAGE]: usersPage },
      "a local alias exported by name": { "lib/users.ts": `async function findUser(id) { return { id }; }\nconst getUser = findUser;\nexport { getUser };`, [PAGE]: usersPage },
    };
    for (const [name, extra] of Object.entries(shapes)) expect.soft(rows(extra), name).toEqual([`${PAGE}:${usersPage.split("\n").findIndex((l) => l.includes(READ)) + 1}`]);
  });

  // MR !179 fix round 2 (verifier probes): iron-session and Lucia session reads, inline and in an
  // app helper, clear; an app object's member, a star re-export and next/cache's unstable_cache are
  // read like any other binding instead of clearing on the name the route calls.
  it("clears iron-session and Lucia session reads, inline and in an app helper (H4, H4b, H5, H5b)", () => {
    const REDIRECT = `import { redirect } from "next/navigation";`;
    const LUCIA = `import { Lucia } from "lucia";\nexport const lucia = new Lucia({});`;
    const luciaHelper = (name: string, ret: string) => `import { cache } from "react";\nimport { cookies } from "next/headers";\nimport { lucia } from "./lucia";\nexport const ${name} = cache(async () => {\n  const sessionId = cookies().get(lucia.sessionCookieName)?.value ?? null;\n  if (!sessionId) return null;\n  const result = await lucia.validateSession(sessionId);\n  return ${ret};\n});`;
    const shapes: Record<string, Record<string, string>> = {
      "H4 Lucia's validateRequest helper (cache)": { "lib/lucia.ts": LUCIA, "lib/auth.ts": luciaHelper("validateRequest", "result"), [PAGE]: page("const { user } = await validateRequest();\n  if (!user) redirect(\"/login\");", `import { validateRequest } from "../../lib/auth";\n${REDIRECT}`) },
      "H4 inline lucia.validateSession": { "lib/lucia.ts": LUCIA, [PAGE]: page("const { user } = await lucia.validateSession(cookies().get(\"s\")?.value ?? \"\");\n  if (!user) redirect(\"/login\");", `import { lucia } from "../../lib/lucia";\nimport { cookies } from "next/headers";\n${REDIRECT}`) },
      "H4b the Lucia helper named getUser": { "lib/lucia.ts": LUCIA, "lib/auth.ts": luciaHelper("getUser", "result.user"), [PAGE]: page("const u = await getUser();\n  if (!u) redirect(\"/login\");", `import { getUser } from "../../lib/auth";\n${REDIRECT}`) },
      "H5 getIronSession inline": { [PAGE]: page("const session = await getIronSession(cookies(), { password: \"x\", cookieName: \"s\" });\n  if (!session.isLoggedIn) redirect(\"/login\");", `import { getIronSession } from "iron-session";\nimport { cookies } from "next/headers";\n${REDIRECT}`) },
      "H5b iron-session's documented getSession helper": { "lib/session.ts": `import { getIronSession } from "iron-session";\nimport { cookies } from "next/headers";\nexport async function getSession() { return getIronSession(await cookies(), { password: "x", cookieName: "s" }); }`, [PAGE]: page("const session = await getSession();\n  if (!session.isLoggedIn) redirect(\"/login\");", `import { getSession } from "../../lib/session";\n${REDIRECT}`) },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files(extra));
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0 });
    }
  });

  it("reads an app object's member, a star re-export and unstable_cache instead of clearing on the called name (F2, F4, F9)", () => {
    const usersPage = page("const u = await getUser(params.id);\n  if (!u) redirect(\"/login\");", `import { getUser } from "../../lib/users";\nimport { redirect } from "next/navigation";`).replace("Page()", "Page({ params })");
    const row = `${PAGE}:${usersPage.split("\n").findIndex((l) => l.includes(READ)) + 1}`;
    const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files({ ...extra, [PAGE]: usersPage }));
    // F2: a repository object's method is not the library's; it is cleared only by name, and disclosed.
    const f2 = run({ "lib/repo.ts": `export const usersRepo = { getUser: async (id) => ({ id }) };`, "lib/users.ts": `import { usersRepo } from "./repo";\nexport const getUser = usersRepo.getUser;` });
    expect.soft(f2.census, "F2").toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1 });
    expect.soft(f2.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence, "F2").toContain(`matched by its name: \`getUser\` in ${PAGE}`);
    // ...and a member whose own name is no session name clears nothing (F1).
    expect.soft(soleRows(run({ "lib/db.ts": `export const db = { user: { findUnique: async (x) => x } };`, "lib/users.ts": `import { db } from "./db";\nexport const getUser = db.user.findUnique;` }).findings), "F1").toEqual([row]);
    // F4: `export * from` reaches the row read's body.
    expect.soft(soleRows(run({ "lib/repo.ts": `export async function getUser(id) { return { id }; }`, "lib/users.ts": `export * from "./repo";` }).findings), "F4").toEqual([row]);
    // F9: next/cache's unstable_cache around a row read.
    expect.soft(soleRows(run({ "lib/users.ts": `import { unstable_cache } from "next/cache";\nexport const getUser = unstable_cache(async (id) => ({ id }), ["user"]);` }).findings), "F9").toEqual([row]);
    // The same three reads to a session check clear, judged by body.
    const sessionBody = `import { getServerSession } from "next-auth";\nexport async function getUser() { const s = await getServerSession(); return s?.user; }`;
    expect.soft(run({ "lib/repo.ts": sessionBody, "lib/users.ts": `export * from "./repo";` }).census, "F4 twin").toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0 });
  });

  it("falls back to the session name for a declared binding it cannot read to a body, and says so in the scope disclosure", () => {
    const text = page("const s = await getSession();\n  if (!s) redirect(\"/login\");", `import { getSession } from "../../lib/session";\nimport { redirect } from "next/navigation";`);
    const r = analyzeMiddlewareSoleAuthz(files({ "lib/session.ts": `import { makeSessionReader } from "@acme/session";\nexport const getSession = makeSessionReader({ cookie: "sid" });`, [PAGE]: text }));
    expect(soleRows(r.findings)).toEqual([]);
    expect(r.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1 });
    const scope = r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00");
    // A name match is not called a confirmed check (fix round 2), and the client is told to check it by hand.
    expect(scope?.evidence).toContain(`1 was judged, of which 1 was cleared: 1 only because it calls a function with a session-like name and uses its result, in its own code or in a helper; that function is the application's own, a value it builds, or a library member that is not one of the session reads this pass credits, so this pass did not confirm that the call checks the caller (matched by its name: \`getSession\` in ${PAGE}; confirm by hand that each route named as matched by name re-checks its caller)`);
    expect(scope?.evidence).not.toContain("this pass confirmed the check runs");
    expect(scope?.fix).toContain("Confirm by hand that each route named as matched by name re-checks its caller.");
    const both = analyzeMiddlewareSoleAuthz(files({ "lib/session.ts": `import { makeSessionReader } from "@acme/session";\nexport const getSession = makeSessionReader({ cookie: "sid" });`, [PAGE]: text, "app/admin/guarded/page.tsx": GUARDED_PAGE }));
    expect(both.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain("2 were judged, of which 2 were cleared: 1 because the code the route runs uses the result of a session/auth call");
    expect(both.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain("(this pass confirmed the check runs and its outcome is used, not that it admits only the right callers: GitLab #1701); and 1 only because it calls a function with a session-like name");
    // The same binding, its result discarded, is still no check.
    const discarded = page("await getSession();", `import { getSession } from "../../lib/session";`);
    expect(rows({ "lib/session.ts": `import { makeSessionReader } from "@acme/session";\nexport const getSession = makeSessionReader({ cookie: "sid" });`, [PAGE]: discarded })).toEqual([`${PAGE}:${discarded.split("\n").findIndex((l) => l.includes(READ)) + 1}`]);
  });

  // GitLab #1788 (MR !179 verifier, fix round 2): the inline rule cleared a route on the NAME of a
  // call to an app object's method or to an import from a package the scan does not resolve. Such a
  // call is the app's own code, so the route is cleared only by name and named in the scope row.
  // A package is the library only where a package.json at or above the file declares it from a
  // registry and no package in the tree carries that name.
  it("clears an app object's method or an unresolved package's call only by name, and names the route (F2b, F5, F6)", () => {
    const REDIRECT = `import { notFound } from "next/navigation";`;
    const userPage = (call: string, imports: string) => page(`const u = await ${call}(params.id);\n  if (!u) notFound();`, `${imports}\n${REDIRECT}`).replace("Page()", "Page({ params })");
    const workspace = (spec: string) => JSON.stringify({ dependencies: { ...JSON.parse(DEFAULT_PACKAGE).dependencies, "@acme/db": spec } });
    const shapes: Record<string, [string, Record<string, string>]> = {
      "F2b a repository object's method, from the app's lib/repo.ts": ["usersRepo.getUser", { "lib/repo.ts": `export const usersRepo = { async getUser(id) { return { id }; } };`, [PAGE]: userPage("usersRepo.getUser", `import { usersRepo } from "../../lib/repo";`) }],
      "F5 a static method of an app class": ["Users.getUser", { "lib/users.ts": `export class Users { static async getUser(id) { return { id }; } }`, [PAGE]: userPage("Users.getUser", `import { Users } from "../../lib/users";`) }],
      "F6 an import from a workspace package no package.json declares": ["getUser", { [PAGE]: userPage("getUser", `import { getUser } from "@acme/db";`) }],
      "F6 a workspace package declared `workspace:*`": ["getUser", { "package.json": workspace("workspace:*"), [PAGE]: userPage("getUser", `import { getUser } from "@acme/db";`) }],
      "F6 a workspace member the tree names, declared `*`, whose entry the scan does not resolve": ["getUser", { "package.json": workspace("*"), "packages/db/package.json": JSON.stringify({ name: "@acme/db", main: "./dist/index.js" }), [PAGE]: userPage("getUser", `import { getUser } from "@acme/db";`) }],
      "F6 the same package re-exported through an app module": ["getUser", { "lib/users.ts": `export { getUser } from "@acme/db";`, [PAGE]: userPage("getUser", `import { getUser } from "../../lib/users";`) }],
      "F6 a member of the same package's object, bound in an app module": ["getUser", { "lib/users.ts": `import { db } from "@acme/db";\nexport const getUser = db.getUser;`, [PAGE]: userPage("getUser", `import { getUser } from "../../lib/users";`) }],
      "an identifier nothing imports or declares": ["getUser", { [PAGE]: userPage("getUser", "") }],
      "a session-like method of a request object": ["req.session.getUser", { [PAGE]: userPage("req.session.getUser", "const req = { session: { getUser: async (id) => ({ id }) } };") }],
    };
    for (const [name, [label, extra]] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files(extra));
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1 });
      expect.soft(r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence, name).toContain(`matched by its name: \`${label}\` in ${PAGE}`);
    }
  });

  // MR !256 review 256-S1-1: the by-name label reaches client-facing evidence, so it is built from
  // identifiers only. A literal in the callee chain (a connection string, a live key) never reaches it.
  it("names a route matched by name from identifiers only, never copying a literal in the callee chain (256-S1-1)", () => {
    const DSN = "postgres://admin:Pr0beFakePassw0rd@db.internal:5432/app";
    const KEY = "sk_live_PROBEFAKE51HxQ9w2eZvKYlo2C0123456789";
    const ROUTE2 = "app/admin/stripe/page.tsx";
    const ROUTE3 = "app/admin/pools/page.tsx";
    const ROUTE4 = "app/admin/connect/page.tsx";
    const r = analyzeMiddlewareSoleAuthz(files({
      "lib/repo.ts": `export class Repo { constructor(dsn) { this.dsn = dsn; } async getUser(id) { return { id }; } }`,
      [PAGE]: page(`const u = await new Repo("${DSN}").getUser(1);\n  if (!u) notFound();`, `import { Repo } from "../../lib/repo";\nimport { notFound } from "next/navigation";`),
      [ROUTE2]: page(`const event = new Stripe("${KEY}").webhooks.constructEvent("body", "sig", "whsec");\n  console.log(event);`, `import Stripe from "@acme/stripe-lite";`).replace("../../lib/admin", "../../../lib/admin"),
      [ROUTE3]: page(`const u = await pools["${DSN}"].getUser(1);\n  if (!u) notFound();`, `import { notFound } from "next/navigation";\nconst pools = {};`).replace("../../lib/admin", "../../../lib/admin"),
      [ROUTE4]: page(`const u = await connect("${DSN}").getUser(1);\n  if (!u) notFound();`, `import { notFound } from "next/navigation";\nimport { connect } from "@acme/db-lite";`).replace("../../lib/admin", "../../../lib/admin"),
    }));
    const out = JSON.stringify(r.findings);
    expect(out).not.toContain(DSN);
    expect(out).not.toContain("Pr0beFakePassw0rd");
    expect(out).not.toContain(KEY);
    const scope = r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence ?? "";
    expect(scope).toContain(`\`new Repo(…).getUser\` in ${PAGE}`);
    expect(scope).toContain(`\`new Stripe(…).webhooks.constructEvent\` in ${ROUTE2}`);
    expect(scope).toContain(`\`pools[…].getUser\` in ${ROUTE3}`);
    expect(scope).toContain(`\`connect(…).getUser\` in ${ROUTE4}`);
    expect(r.census).toMatchObject({ selfAuthenticated: 4, selfAuthenticatedByName: 4 });
  });

  it("keeps library session reads clear with no by-name disclosure (Clerk, Supabase, better-auth, iron-session, Lucia)", () => {
    const REDIRECT = `import { redirect } from "next/navigation";`;
    const shapes: Record<string, Record<string, string>> = {
      "Clerk auth()": { [PAGE]: page("const { userId } = await auth();\n  if (!userId) redirect(\"/sign-in\");", `import { auth } from "@clerk/nextjs/server";\n${REDIRECT}`) },
      "Clerk currentUser()": { [PAGE]: page("const user = await currentUser();\n  if (!user) redirect(\"/sign-in\");", `import { currentUser } from "@clerk/nextjs/server";\n${REDIRECT}`) },
      "supabase.auth.getUser() on the app's server client": {
        "lib/supabase/server.ts": `import { createServerClient } from "@supabase/ssr";\nimport { cookies } from "next/headers";\nexport async function createClient() { const store = await cookies(); return createServerClient("u", "k", { cookies: { getAll: () => store.getAll() } }); }`,
        [PAGE]: page("const supabase = await createClient();\n  const { data: { user } } = await supabase.auth.getUser();\n  if (!user) redirect(\"/login\");", `import { createClient } from "../../lib/supabase/server";\n${REDIRECT}`),
      },
      "better-auth auth.api.getSession() on the app's betterAuth() instance": {
        "lib/auth.ts": `import { betterAuth } from "better-auth";\nexport const auth = betterAuth({ emailAndPassword: { enabled: true } });`,
        [PAGE]: page("const session = await auth.api.getSession({ headers: await headers() });\n  if (!session) redirect(\"/login\");", `import { auth } from "../../lib/auth";\nimport { headers } from "next/headers";\n${REDIRECT}`),
      },
      "getIronSession": { [PAGE]: page("const session = await getIronSession(cookies(), { password: \"x\", cookieName: \"s\" });\n  if (!session.isLoggedIn) redirect(\"/login\");", `import { getIronSession } from "iron-session";\nimport { cookies } from "next/headers";\n${REDIRECT}`) },
      "lucia.validateSession on the app's new Lucia()": { "lib/lucia.ts": `import { Lucia } from "lucia";\nexport const lucia = new Lucia({});`, [PAGE]: page("const { user } = await lucia.validateSession(cookies().get(\"s\")?.value ?? \"\");\n  if (!user) redirect(\"/login\");", `import { lucia } from "../../lib/lucia";\nimport { cookies } from "next/headers";\n${REDIRECT}`) },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files(extra));
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0 });
      expect.soft(r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence, name).not.toContain("matched by its name");
    }
    // The same Clerk call where no package.json declares @clerk/nextjs is not proven to be the library.
    const undeclared = analyzeMiddlewareSoleAuthz(files({ "package.json": JSON.stringify({ dependencies: { ...JSON.parse(DEFAULT_PACKAGE).dependencies, "@clerk/nextjs": undefined } }), ...shapes["Clerk auth()"] }));
    expect(undeclared.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1 });
  });
});

// GitLab #1658: a privileged read is a Supabase service-role chain, or a Prisma, Drizzle, pg or
// postgres.js query on a client the pass resolves (in the file or one import away), in the route or
// in a function it imports from one scanned module. Each has a positive and a benign twin.
describe("privileged reads beyond Supabase service-role, and through one imported helper (#1658)", () => {
  const ROUTE = "app/admin/metrics/route.ts";
  const MW = MIDDLEWARE.replace("api|", "");
  const route = (imports: string, read: string) => `${imports}\nexport async function GET() {\n  const rows = ${read};\n  return Response.json(rows);\n}`;
  const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files(extra, MW));
  const READS: Record<string, { client: Record<string, string>; twin: Record<string, string>; route: string; title: string }> = {
    Prisma: {
      client: { "lib/db.ts": `import { PrismaClient } from "@prisma/client";\nconst g = globalThis;\nexport const prisma = g.prisma ?? new PrismaClient();` },
      twin: { "lib/db.ts": `export const prisma = { user: { findMany: async () => [] } };` },
      route: route(`import { prisma } from "../../../lib/db";`, "await prisma.user.findMany()"),
      title: "Prisma query",
    },
    "Prisma raw": {
      client: { "lib/db.ts": `import { PrismaClient } from "@prisma/client";\nconst prisma = new PrismaClient();\nexport default prisma;` },
      twin: { "lib/db.ts": "const prisma = { $queryRaw: async () => [] };\nexport default prisma;" },
      route: route(`import prisma from "../../../lib/db";`, "await prisma.$queryRaw`select * from admin_metrics`"),
      title: "Prisma query",
    },
    Drizzle: {
      client: { "lib/db.ts": `import { drizzle } from "drizzle-orm/node-postgres";\nexport const db = drizzle(process.env.DATABASE_URL);` },
      twin: { "lib/db.ts": `import { drizzle } from "@acme/not-drizzle";\nexport const db = drizzle();` },
      route: route(`import { db } from "../../../lib/db";\nimport { metrics } from "../../../lib/schema";`, "await db.select().from(metrics)"),
      title: "Drizzle query",
    },
    "Drizzle relational": {
      client: { "lib/db.ts": `import { drizzle } from "drizzle-orm/postgres-js";\nexport const db = drizzle(process.env.DATABASE_URL);` },
      twin: { "lib/db.ts": `export const db = { query: { metrics: { findMany: async () => [] } } };` },
      route: route(`import { db } from "../../../lib/db";`, "await db.query.metrics.findMany()"),
      title: "Drizzle query",
    },
    pg: {
      client: { "lib/pool.ts": `import { Pool } from "pg";\nexport const pool = new Pool({ connectionString: process.env.DATABASE_URL });` },
      twin: { "lib/pool.ts": `import { Pool } from "generic-pool";\nexport const pool = new Pool();` },
      route: route(`import { pool } from "../../../lib/pool";`, `(await pool.query("select * from admin_metrics")).rows`),
      title: "raw SQL query (pg)",
    },
    "postgres.js": {
      client: { "lib/sql.ts": `import postgres from "postgres";\nconst sql = postgres(process.env.DATABASE_URL);\nexport default sql;` },
      twin: { "lib/sql.ts": `import { sql as build } from "drizzle-orm";\nconst sql = build;\nexport default sql;` },
      route: route(`import sql from "../../../lib/sql";`, "await sql`select * from admin_metrics`"),
      title: "raw SQL query (postgres.js)",
    },
    // GitLab #1782: Kysely (directly, and through prisma-extension-kysely as documenso's
    // openpage-api reads it) and Knex (calling the client, and its builder).
    Kysely: {
      client: { "lib/db.ts": `import { Kysely, PostgresDialect } from "kysely";\nexport const db = new Kysely({ dialect: new PostgresDialect({ pool: undefined }) });` },
      twin: { "lib/db.ts": `export const db = { selectFrom: () => ({ selectAll: () => ({ execute: async () => [] }) }) };` },
      route: route(`import { db } from "../../../lib/db";`, `await db.selectFrom("admin_metrics").selectAll().execute()`),
      title: "Kysely query",
    },
    "Kysely through prisma-extension-kysely": {
      client: { "lib/db.ts": `import { PrismaClient } from "@prisma/client";\nimport { Kysely } from "kysely";\nimport kyselyExtension from "prisma-extension-kysely";\nconst prisma = new PrismaClient();\nexport const kyselyPrisma = remember("k", () => prisma.$extends(kyselyExtension({ kysely: (driver) => new Kysely({ dialect: { createDriver: () => driver } }) })));\nfunction remember(name, make) { return make(); }` },
      twin: { "lib/db.ts": `import { Kysely } from "@acme/query";\nexport const kyselyPrisma = { $kysely: new Kysely() };` },
      route: route(`import { kyselyPrisma } from "../../../lib/db";`, `await kyselyPrisma.$kysely.selectFrom("User").select(["id"]).execute()`),
      title: "Kysely query",
    },
    // MR !256 review 256-R1-2: the same client built inline, which is both a Prisma and a Kysely
    // client; and a Prisma model read on the two-line extended client (K1b).
    "Kysely through an inline new PrismaClient().$extends(kyselyExtension(...))": {
      client: { "lib/db.ts": `import { PrismaClient } from "@prisma/client";\nimport { Kysely } from "kysely";\nimport kyselyExtension from "prisma-extension-kysely";\nexport const prisma = new PrismaClient().$extends(kyselyExtension({ kysely: (driver) => new Kysely({ dialect: { createDriver: () => driver } }) }));` },
      twin: { "lib/db.ts": `import { PrismaClient } from "@prisma/client";\nimport { auditExtension } from "../lib/audit";\nexport const prisma = new PrismaClient().$extends(auditExtension({ log: true }));` },
      route: route(`import { prisma } from "../../../lib/db";`, `await prisma.$kysely.selectFrom("admin_metrics").selectAll().execute()`),
      title: "Kysely query",
    },
    "Prisma model read on a base.$extends(kyselyExtension(...)) client (K1b)": {
      client: { "lib/db.ts": `import { PrismaClient } from "@prisma/client";\nimport { Kysely } from "kysely";\nimport kyselyExtension from "prisma-extension-kysely";\nconst base = new PrismaClient();\nexport const prisma = base.$extends(kyselyExtension({ kysely: (driver) => new Kysely({ dialect: { createDriver: () => driver } }) }));` },
      twin: { "lib/db.ts": `import { Kysely } from "kysely";\nimport kyselyExtension from "prisma-extension-kysely";\nconst base = { adminMetric: { findMany: async () => [] }, $extends: (x) => base };\nexport const prisma = base.$extends(kyselyExtension({ kysely: (driver) => new Kysely({ dialect: { createDriver: () => driver } }) }));` },
      route: route(`import { prisma } from "../../../lib/db";`, "await prisma.adminMetric.findMany()"),
      title: "Prisma query",
    },
    Knex: {
      client: { "lib/db.ts": `import knex from "knex";\nexport const db = knex({ client: "pg", connection: process.env.DATABASE_URL });` },
      twin: { "lib/db.ts": `import knex from "@acme/knex-lite";\nexport const db = knex({ client: "pg" });` },
      route: route(`import { db } from "../../../lib/db";`, `await db("admin_metrics").select("metric")`),
      title: "Knex query",
    },
    "Knex builder": {
      client: { "lib/db.ts": `import { knex } from "knex";\nexport const db = knex({ client: "pg", connection: process.env.DATABASE_URL });` },
      twin: { "lib/db.ts": `export const db = { select: () => ({ from: async () => [] }) };` },
      route: route(`import { db } from "../../../lib/db";`, `await db.select("metric").from("admin_metrics")`),
      title: "Knex query",
    },
  };
  // MR !256 review 256-R1-1: a client the pass does not resolve to its construction (here a
  // transaction callback's `trx`/`tx`) is not judged, and the scope row says so under a named reason.
  // GitLab #1972: a transaction on a resolved client runs its callback's queries on that client, so
  // the transaction call is judged as the read (256-R1-1 named these as unresolved before).
  it("judges a transaction on a resolved client as a privileged read (GitLab #1972)", () => {
    const shapes: Record<string, Record<string, string>> = {
      "Kysely transaction": { "lib/db.ts": READS.Kysely?.client["lib/db.ts"] ?? "", [ROUTE]: route(`import { db } from "../../../lib/db";`, `await db.transaction().execute(async (trx) => trx.selectFrom("admin_metrics").selectAll().execute())`) },
      "Knex transaction": { "lib/db.ts": READS.Knex?.client["lib/db.ts"] ?? "", [ROUTE]: route(`import { db } from "../../../lib/db";`, `await db.transaction(async (trx) => trx("admin_metrics").select("metric"))`) },
      "Prisma $transaction": { "lib/db.ts": READS.Prisma?.client["lib/db.ts"] ?? "", [ROUTE]: route(`import { prisma } from "../../../lib/db";`, "await prisma.$transaction(async (tx) => tx.adminMetric.findMany())") },
    };
    for (const [name, extra] of Object.entries(shapes)) expect.soft(run(extra).census, name).toMatchObject({ routes: 1, privilegedRoutes: 1, emitted: 1 });
  });

  it("does not read a Kysely or Knex client's non-query member, or building the client, as a privileged read, and names the route (GitLab #1972)", () => {
    const kysely = { "lib/db.ts": READS.Kysely?.client["lib/db.ts"] ?? "", [ROUTE]: route(`import { db } from "../../../lib/db";`, "await db.destroy()") };
    expect(run(kysely).census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 1 });
    expect(run(kysely).findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain("1 route calls a client this pass resolves only through a query that starts outside the entry points it recognizes, so it was not judged (GitLab #1972: `db.destroy` in app/admin/metrics/route.ts; confirm by hand that each re-checks its caller); the other 0 were not judged");
    expect(run(kysely).findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.coverageClass).toBe("core-not-run");
    const knexClient = route(`import knex from "knex";`, `knex({ client: "pg" }).client.config`);
    expect(run({ [ROUTE]: knexClient }).census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 0 });
    expect(run({ "lib/db.ts": READS.Knex?.client["lib/db.ts"] ?? "", [ROUTE]: route(`import { db } from "../../../lib/db";`, "await db.destroy()") }).census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 1 });
    // 256-R1-2: a driver handed INTO a client is that client's internal, not a second client: a
    // Drizzle client built on a pg Pool exposes no pg `query`.
    const drizzleOnPool = { "lib/db.ts": `import { drizzle } from "drizzle-orm/node-postgres";\nimport { Pool } from "pg";\nexport const db = drizzle(new Pool({ connectionString: process.env.DATABASE_URL }));`, [ROUTE]: route(`import { db } from "../../../lib/db";`, `await db.query("select 1")`) };
    expect(run(drizzleOnPool).census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 1 });
  });
  for (const [name, { client, twin, route: text, title }] of Object.entries(READS)) {
    it(`${name}: reported behind a confirmed gate, and its benign twin is not a privileged read`, () => {
      const r = run({ ...client, [ROUTE]: text });
      expect(soleRows(r.findings)).toEqual([`${ROUTE}:${text.split("\n").findIndex((l) => l.includes("const rows")) + 1}`]);
      const row = r.findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"));
      expect(row?.title).toBe(`${ROUTE} — ${title} whose only authorization check found is middleware.ts`);
      expect(row?.evidence).toContain(`This file runs a ${title}, and the code a request runs here makes no session/auth check`);
      expect(row?.impact).toContain(`this pass reads no database-side row policy behind a ${title}`);
      const benign = run({ ...twin, [ROUTE]: text });
      expect(soleRows(benign.findings), `${name} twin`).toEqual([]);
      expect(benign.census, `${name} twin`).toMatchObject({ routes: 1, privilegedRoutes: 0 });
    });
  }

  const PAGE = "app/admin/page.tsx";
  const page = `import { getAdminMetrics } from "../../lib/metrics";\nexport default async function Page() {\n  const rows = await getAdminMetrics();\n  return <pre>{JSON.stringify(rows)}</pre>;\n}`;
  it("follows one imported helper to the service-role read in its body, and says so", () => {
    const helper = `import { admin } from "./admin";\nexport async function getAdminMetrics() {\n  const { data } = await admin.from("admin_metrics").select("metric");\n  return data;\n}`;
    const r = analyzeMiddlewareSoleAuthz(files({ "lib/metrics.ts": helper, [PAGE]: page }));
    expect(soleRows(r.findings)).toEqual([`${PAGE}:3`]);
    const row = r.findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"));
    expect(row?.title).toBe(`${PAGE} — service-role read through getAdminMetrics (lib/metrics.ts) whose only authorization check found is middleware.ts`);
    expect(row?.evidence).toContain("This file calls getAdminMetrics from lib/metrics.ts, which runs a service-role (RLS-bypassing) query");
    // An arrow-function export reaching a Prisma client one more import away, from the helper's side.
    const arrow = `import { prisma } from "./db";\nexport const getAdminMetrics = async () => prisma.metric.findMany();`;
    expect(soleRows(analyzeMiddlewareSoleAuthz(files({ "lib/metrics.ts": arrow, "lib/db.ts": READS.Prisma?.client["lib/db.ts"] ?? "", [PAGE]: page })).findings)).toEqual([`${PAGE}:3`]);
  });

  it("does not report a helper that reads nothing privileged, one that checks the caller itself, or a read two modules away", () => {
    const benign = `export async function getAdminMetrics() { return [{ metric: "uptime" }]; }`;
    expect(analyzeMiddlewareSoleAuthz(files({ "lib/metrics.ts": benign, [PAGE]: page })).census).toMatchObject({ routes: 1, privilegedRoutes: 0, emitted: 0 });
    const checks = `import { admin } from "./admin";\nimport { getServerSession } from "next-auth";\nimport { redirect } from "next/navigation";\nexport async function getAdminMetrics() {\n  const s = await getServerSession();\n  if (!s) redirect("/");\n  return (await admin.from("admin_metrics").select("metric")).data;\n}`;
    expect(analyzeMiddlewareSoleAuthz(files({ "lib/metrics.ts": checks, [PAGE]: page })).census).toMatchObject({ privilegedRoutes: 1, selfAuthenticated: 1, emitted: 0 });
    // Two hops: the route's helper calls another module's function. Not followed, so not judged,
    // and the scope row counts it among the routes this pass did not judge.
    const twoHops = { "lib/metrics.ts": `import { load } from "./inner";\nexport async function getAdminMetrics() { return load(); }`, "lib/inner.ts": `import { admin } from "./admin";\nexport async function load() { return (await admin.from("t").select("a")).data; }`, [PAGE]: page };
    const r = analyzeMiddlewareSoleAuthz(files(twoHops));
    expect(r.census).toMatchObject({ routes: 1, privilegedRoutes: 0, emitted: 0 });
    // GitLab #1782: the scope row names what is still not examined, and no longer lists Kysely or Knex.
    const scope = r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence ?? "";
    expect(scope).toContain("a Supabase service-role query, or a Prisma, Drizzle, pg, postgres.js, Kysely or Knex query on a client it resolves");
    expect(scope).toContain("data read through another ORM or driver (TypeORM, Sequelize, Mongoose, mysql2, better-sqlite3 and others), a client this pass does not resolve to its construction in the route file or in the module the route or its helper imports it from (for example a transaction callback's `trx` or `tx`, a client a factory returns, an alias of another client, a CommonJS `require`, or a barrel re-export), or a call through a namespace import or more than one module is outside this pass (GitLab #1658)");
  });
});

// GitLab #1001 round 11 (eighth verifier, operator ruling 2026-11-03 "scope the claim, then ship"):
// eight false gates and three forgeable claims, all from build-time inputs or version edge cases.
describe("round 11: build-time inputs, prerelease floors, the root importer's next, private keys", () => {
  const run = (extra: Record<string, string>, mw = MIDDLEWARE) => analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, ...extra }, mw));
  const why = (r: ReturnType<typeof run>) => r.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence ?? "";
  const pkg = (deps: Record<string, string>, extra: object = {}) => JSON.stringify({ dependencies: { next: "^16.2.10", "next-auth": "^4.24.11", ...deps }, ...extra });
  const ROW = ["app/admin/page.tsx:3"];
  it("never claims on a Next prerelease below 16, which is not provably after the CVE-2025-29927 fix (V01 runtime-confirmed, V02)", () => {
    for (const next of ["14.3.0-canary.87", "^15.3.0-canary.0", "15.2.3-canary.1", "~14.2.26-canary.0"]) {
      const r = run({ "package.json": pkg({ next }) });
      expect(soleRows(r.findings)).toEqual([]);
      expect(why(r)).toContain(`declares next ${JSON.stringify(next)}, whose lowest admitted version is not provably patched (a prerelease before 16 is not proven to carry the fix)`);
    }
    const lockedCanary = run({ "package.json": pkg({ next: "^14.3.0-canary.0" }), "package-lock.json": JSON.stringify({ packages: { "node_modules/next": { version: "14.3.0-canary.87" } } }) });
    expect(why(lockedCanary)).toContain("installs next 14.3.0-canary.87 (a prerelease before 16 is not proven to carry the fix)");
    // The release lines' own fixes, and every 16.x prerelease (all published after the fix), still claim.
    for (const next of ["14.2.25", "15.2.3", "^15.3.0", "16.0.0-canary.1"]) expect(soleRows(run({ "package.json": pkg({ next }) }).findings)).toEqual(ROW);
  });
  it("reads the ROOT importer's next from the lockfile, never the first component found (LK1, LK5, LK6)", () => {
    const dir = mkdtempSync(join(tmpdir(), "mw-sole-authz-lk-"));
    try {
      // package-lock records the root's own install by path: node_modules/next is 15.1.0, though a
      // nested 15.2.3 sorts first.
      writeFileSync(join(dir, "package.json"), pkg({ next: "15.1.0", "@acme/ui": "^1.0.0" }));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, requires: true, packages: { "": { dependencies: { next: "15.1.0", "@acme/ui": "^1.0.0" } }, "node_modules/@acme/ui": { version: "1.0.0" }, "node_modules/@acme/ui/node_modules/next": { version: "15.2.3" }, "node_modules/next": { version: "15.1.0" } } }));
      const tree = resolvedTree(dir);
      expect(tree?.versions.get("next")).toBe("15.2.3");
      expect(rootLockedNext(tree)?.get("")?.get("next")).toBe("15.1.0");
      const lk1 = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "package.json": pkg({ next: "15.1.0" }) }), undefined, undefined, rootLockedNext(tree));
      expect(soleRows(lk1.findings)).toEqual([]);
      expect(why(lk1)).toContain("the lockfile at the repository root installs next 15.1.0");
      // The same tree with the root entry listed BEFORE the nested one: only the top-level path is the root's.
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, requires: true, packages: { "": { dependencies: { next: "15.1.0", "@acme/ui": "^1.0.0" } }, "node_modules/next": { version: "15.1.0" }, "node_modules/@acme/ui": { version: "1.0.0" }, "node_modules/@acme/ui/node_modules/next": { version: "15.2.3" } } }));
      expect(rootLockedNext(resolvedTree(dir))?.get("")?.get("next")).toBe("15.1.0");
      // pnpm records several next versions without a path: the pass does not pick one.
      rmSync(join(dir, "package-lock.json"));
      writeFileSync(join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      next:\n        specifier: ^14.2.3\n        version: 14.2.3\n\npackages:\n\n  next@14.2.25:\n    resolution: {integrity: sha512-a}\n\n  next@14.2.3:\n    resolution: {integrity: sha512-b}\n\nsnapshots:\n\n  next@14.2.25: {}\n\n  next@14.2.3: {}\n");
      const pnpm = rootLockedNext(resolvedTree(dir));
      expect(pnpm?.get("")?.get("next")).toEqual(["14.2.25", "14.2.3"]);
      const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE, "package.json": pkg({ next: "^15.2.3" }) }), undefined, undefined, pnpm);
      expect(soleRows(r.findings)).toEqual([]);
      expect(why(r)).toContain("the lockfile at the repository root records next at 14.2.25, 14.2.3 without an entry this pass proves is the app's own install");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    // Round 12 (X1-X3): a single recorded version is NOT the root's just because it is alone: it may
    // be a nested package's or another importer's. With no root entry, the pass discloses.
    expect(rootLockedNext({ source: "yarn.lock", versions: new Map([["next", "15.2.5"]]), candidates: new Map([["next", ["15.2.5"]]]) })?.get("")?.get("next")).toEqual(["15.2.5"]);
    expect(rootLockedNext({ source: "yarn.lock", versions: new Map(), candidates: new Map() })?.get("")?.get("next")).toEqual([]);
    expect(rootLockedNext(undefined)).toBeUndefined();
  });
  it("uses the lockfile's next only when it satisfies what package.json declares (X5), else discloses with a true reason", () => {
    const lockOf = (v: string) => JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { next: "x" } }, "node_modules/next": { version: v } } });
    const claim = (next: string, v: string) => run({ "package.json": pkg({ next }), "package-lock.json": lockOf(v) });
    // X5: package.json pins 15.1.0, a stale lock says 16.2.10; an install resolves 15.1.0.
    const x5 = claim("15.1.0", "16.2.10");
    expect(soleRows(x5.findings)).toEqual([]);
    expect(why(x5)).toContain("the lockfile's next does not match what package.json declares: package.json declares next \"15.1.0\" and the lockfile at the repository root records 16.2.10");
    // Each accepted range form, both ways. The calibration plant's pair (^14.2.5, 14.2.35) claims.
    const pairs: [string, string, boolean][] = [
      ["^14.2.5", "14.2.35", true], ["^14.2.5", "15.0.0", false], ["^14.2.5", "14.2.4", false],
      ["~14.2.25", "14.2.30", true], ["~14.2.25", "14.3.0", false], ["~14", "14.9.0", true], ["~14", "15.0.0", false],
      ["14.x", "14.2.35", true], ["14.x", "15.2.3", false], ["14.2.x", "14.2.35", true], ["14.2.x", "14.3.0", false], ["*", "16.2.10", true],
      [">=15.2.3", "16.2.10", true], [">=15.2.3", "15.2.2", false], ["=16.2.10", "16.2.10", true], ["v16.2.10", "16.2.10", true],
      ["^15.2.3 || ^16.0.0", "16.2.10", true], ["^14.2.25 || ^15.2.3", "16.2.10", false],
      ["^0.5.2", "0.5.9", true], ["^0.5.2", "0.6.0", false], ["^0.0.3", "0.0.4", false],
      ["^16.0.0-canary.1", "16.0.0-canary.3", true], ["^16.0.0", "16.1.0-canary.2", false], ["^16.0.0-canary.3", "16.0.0-canary.1", false],
      // GitLab #1722: numeric prerelease identifiers compare as numbers (npm semver 7.8.6 agrees), so
      // canary.10 sorts above canary.9. As strings it would sort below, in both directions.
      ["^16.0.0-canary.9", "16.0.0-canary.10", true], ["^16.0.0-canary.10", "16.0.0-canary.9", false],
    ];
    for (const [next, v, ok] of pairs) {
      const r = claim(next, v);
      expect(why(r).includes("does not match what package.json declares"), `${next} vs ${v}`).toBe(!ok);
    }
    expect(soleRows(claim("^14.2.5", "14.2.35").findings)).toEqual(ROW);
    // A form this pass does not parse is disclosed, never guessed.
    for (const next of [">=15.2.3 <16", "15.2.3 - 16.0.0", "latest"]) expect(why(claim(next, "16.2.10"))).toContain(`declares next ${JSON.stringify(next)}, a form this pass does not check against the next 16.2.10`);
    // GitLab #1722: a wildcard with a prerelease is no range npm accepts (semver 7.8.6 validRange is
    // null), so it is disclosed, never read as `16.x` with a floor.
    for (const next of ["16.x-canary.1", "16-canary.1"]) {
      const r = claim(next, "16.0.0-canary.3");
      expect(soleRows(r.findings), next).toEqual([]);
      expect(why(r)).toContain(`declares next ${JSON.stringify(next)}, a form this pass does not check against the next 16.0.0-canary.3`);
    }
    // A package-lock beside the manifest with no root next is not proof either (X1).
    const x1 = run({ "package.json": pkg({ next: "^16.2.10" }), "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/a/node_modules/next": { version: "16.2.10" } } }) });
    expect(why(x1)).toContain("the lockfile at the repository root records no next without an entry this pass proves is the app's own install");
  });
  it("discloses a gate whose app has a build-time input this pass does not evaluate (O01-O03, L09)", () => {
    const cases: [Record<string, string>, string][] = [
      [{ ".babelrc": `{ "plugins": ["./fake.js"] }` }, ".babelrc, a Babel config this pass does not evaluate"],
      [{ "babel.config.js": "module.exports = {};" }, "babel.config.js, a Babel config"],
      [{ "instrumentation.ts": "export function register() {}" }, "instrumentation.ts, which Next runs at server start"],
      [{ "src/instrumentation.js": "export function register() {}" }, "src/instrumentation.js, which Next runs at server start"],
      [{ ".env": "JWT_SECRET=dev" }, "its app directory holds .env, which Next loads into the environment"],
      [{ ".env.production.local": "JWT_SECRET=dev" }, "its app directory holds .env.production.local"],
      [{ "package.json": pkg({}, { browser: { "next-auth/jwt": "./lib/fake.js" } }) }, "package.json's `browser` field names next-auth"],
      [{ "package.json": pkg({ jsonwebtoken: "^9.0.2" }, { imports: { "#jwt": "jsonwebtoken" } }) }, "package.json's `imports` field names jsonwebtoken"],
      [{ "package.json": pkg({}, { exports: { ".": { default: "./index.js" }, "./auth": "next-auth/jwt" } }) }, "package.json's `exports` field names next-auth"],
    ];
    for (const [extra, reason] of cases) {
      const r = run(extra);
      expect(soleRows(r.findings), reason).toEqual([]);
      expect(why(r)).toContain(reason);
    }
    // Next loads .env files from the app directory only, and an example file is never loaded; a
    // browser field naming another package aliases nothing the gate imports.
    for (const extra of [{ ".env.example": "JWT_SECRET=" }, { ".env.staging": "X=1" }, { "instrumentation-client.ts": "export {}" }, { "package.json": pkg({}, { browser: { fs: false } }) }] as Record<string, string>[]) expect(soleRows(run(extra).findings), JSON.stringify(extra)).toEqual(ROW);
    const mono = (extra: Record<string, string>) => soleRows(analyzeMiddlewareSoleAuthz(files({ "apps/web/middleware.ts": MIDDLEWARE, "apps/web/app/admin/page.tsx": UNGATED_PAGE.replace("../../lib", "../../../../lib"), "apps/web/package.json": JSON.stringify({ name: "web" }), ...extra }, null)).findings);
    expect(mono({})).toEqual(["apps/web/app/admin/page.tsx:3"]);
    expect(mono({ ".env": "X=1", "instrumentation.ts": "export {}" })).toEqual(["apps/web/app/admin/page.tsx:3"]);
    // A Babel config above the app still applies to its build.
    expect(mono({ "babel.config.json": "{}" })).toEqual([]);
  });
  it("discloses a next.config that sets typescript.tsconfigPath (N05)", () => {
    const r = run({ "next.config.js": `module.exports = { typescript: { tsconfigPath: "config/ts.json" } };` });
    expect(soleRows(r.findings)).toEqual([]);
    expect(why(r)).toContain("its next.config.js sets `typescript.tsconfigPath`, so the build resolves modules through a tsconfig this pass does not read");
    expect(soleRows(run({ "next.config.js": `module.exports = { typescript: { ignoreBuildErrors: true } };` }).findings)).toEqual(ROW);
  });
  it("refuses a key literal that carries a PRIVATE KEY block (K04)", () => {
    const JWT = `import jwt from "jsonwebtoken";\nimport { NextResponse } from "next/server";\n`;
    const mw = (key: string) => `${JWT}const PUBLIC_KEY = "${key}";\nexport async function middleware(req) {\n  const token = req.cookies.get("session")?.value ?? "";\n  try { jwt.verify(token, PUBLIC_KEY, { algorithms: ["ES256"] }); } catch { return new NextResponse("x", { status: 401 }); }\n  return NextResponse.next();\n}`;
    const PUB = "-----BEGIN PUBLIC KEY-----\\nMFkw\\n-----END PUBLIC KEY-----";
    const r = run({ "package.json": pkg({ jsonwebtoken: "^9.0.2" }) }, mw(`${PUB}\\n-----BEGIN PRIVATE KEY-----\\nMIGH\\n-----END PRIVATE KEY-----`));
    expect(soleRows(r.findings)).toEqual([]);
    expect(why(r)).toContain("its verifier's key literal contains a PRIVATE KEY block, so anyone who reads the code holds a signing key");
    expect(soleRows(run({ "package.json": pkg({ jsonwebtoken: "^9.0.2" }) }, mw(PUB)).findings)).toEqual(ROW);
  });
});

// Every probe the MR !113 verifiers ran (rounds 2-9, 11 and 12), plus the round-10 listing-rule probes,
// committed so no later round can regress them.
// The bar is the operator's: each comes out correct, or (when a row was expected and none came)
// disclosed. Never a false gate, never a silent zero.
describe("every verifier probe so far (src/scan/__fixtures__/mw-sole-authz-probes.json)", () => {
  const fixture = JSON.parse(readFileSync(fileURLToPath(new URL("./__fixtures__/mw-sole-authz-probes.json", import.meta.url)), "utf8")) as { probes: { set: string; name: string; expectRow: boolean; files: Record<string, string>; lockfiles?: Record<string, string> }[] };
  // An app-root middleware, read from the probe's own files and independently of the detector: a
  // `middleware.*` / `proxy.*` beside an `app/`, `pages/`, `src/app/` or `src/pages/` tree.
  const appRootMiddleware = (paths: string[]) => paths.some((p) => {
    const m = /^(.*?)(?:middleware|proxy)\.[\w.]+$/.exec(p);
    if (m === null || /node_modules\//.test(p)) return false;
    // Both convention levels: beside the file, and (for a file in src/) beside its parent (round 9, L1).
    const dirs = [m[1] ?? "", ...((m[1] ?? "").endsWith("src/") ? [(m[1] ?? "").slice(0, -4)] : [])];
    return dirs.some((dir) => paths.some((q) => ["app/", "pages/", "src/app/", "src/pages/"].some((d) => q.startsWith(`${dir}${d}`))));
  });
  // A probe's lockfiles reach the pass the way production's do: resolvedTree over a real directory,
  // then rootLockedNext (round 11, LK1-LK7).
  const lockedFor = (lockfiles: Record<string, string> | undefined) => {
    if (!lockfiles) return undefined;
    const dir = mkdtempSync(join(tmpdir(), "mw-sole-authz-probe-"));
    try {
      for (const [name, text] of Object.entries(lockfiles)) writeFileSync(join(dir, name), text);
      return rootLockedNext(resolvedTree(dir));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const verdicts = fixture.probes.map((p) => {
    const { findings, census } = analyzeMiddlewareSoleAuthz(files(p.files, null), undefined, undefined, lockedFor(p.lockfiles));
    const got = findings.some((f) => f.id.startsWith("AUTH-mw-sole-authz-"));
    const disclosed = findings.some((f) => f.id === "M1-MWSOLE-00" || f.id === "M1-MWSOLE-01") || census.selfAuthenticated > 0;
    let verdict = got === p.expectRow ? (got ? "row" : "no row") : got ? "FALSE GATE" : disclosed ? "disclosed" : "SILENT ZERO";
    // Round 7 (coordinator item 7): "no row" is not enough when the middleware is not a gate. Every
    // app-root middleware that is not a confirmed gate must be NAMED in M1-MWSOLE-01.
    if (!got && !p.expectRow && census.gatingMiddlewares === 0 && appRootMiddleware(Object.keys(p.files)) && !findings.some((f) => f.id === "M1-MWSOLE-01")) verdict = "SILENT ZERO";
    const unlisted = findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence.includes("which no package.json at or above the app declares") === true;
    return { probe: `${p.set} | ${p.name}`, verdict, unlisted };
  });
  it("holds all 445 probes", () => {
    expect(fixture.probes).toHaveLength(445);
  });
  it("has no false gate and no silent zero", () => {
    expect(verdicts.filter((v) => v.verdict === "FALSE GATE" || v.verdict === "SILENT ZERO")).toEqual([]);
  });
  // 97 until GitLab #1701; its six route-local probes (FN5b, FN5c, FN5e, FN5g, R1, R2) moved from
  // "disclosed" (cleared by a presence match) to "row", and no other probe moved
  // (2026-11-07-sweep-1701-probe-verdicts-{before,after}.log).
  it("still confirms the 103 probes that are allowlisted gates (a shape dropped from the allowlist shows here)", () => {
    expect(verdicts.filter((v) => v.verdict === "row")).toHaveLength(103);
  });
  it("reports each route whose only 'check' is an import, dead code, a discarded read or an outbound key (#1701)", () => {
    const fn5 = verdicts.filter((v) => /\| (?:FN5[bceg]|R[12] route) /.test(v.probe));
    expect(fn5.map((v) => `${v.probe.replace(/ \| (\w+) .*/, " | $1")} ${v.verdict}`)).toEqual([
      "round-2 verifier (probe.ts) | FN5b row",
      "round-2 verifier (probe.ts) | FN5c row",
      "round-2 verifier (probe.ts) | FN5e row",
      "round-2 verifier (probe.ts) | FN5g row",
      "round-2 verifier (probe2.ts) | R1 row",
      "round-2 verifier (probe2.ts) | R2 row",
    ]);
  });
  // Operator ruling 2026-11-03: a gate library no package.json at or above the app lists is disclosed.
  // Round-8 V3, V7 and V10 bring a package.json listing next but not next-auth, so they moved from
  // confirmed to disclosed; the round-10 probes N1-N4 are the rule's own, N5-N7 its listed controls.
  it("discloses exactly the probes whose gate library no package.json at or above the app lists", () => {
    expect(verdicts.filter((v) => v.unlisted).map((v) => v.probe.replace(/ \| (\w+) .*/, " | $1"))).toEqual([
      "round-8 verifier (probe7.ts) | V3",
      "round-8 verifier (probe7.ts) | V7",
      "round-8 verifier (probe7.ts) | V10",
      "round-10 executor (listing rule, operator ruling 2026-11-03) | N1",
      "round-10 executor (listing rule, operator ruling 2026-11-03) | N2",
      "round-10 executor (listing rule, operator ruling 2026-11-03) | N3",
      "round-10 executor (listing rule, operator ruling 2026-11-03) | N4",
      "round-11 verifier (probe10.ts) | L04",
      "round-11 verifier (probe10.ts) | L05",
    ]);
  });
});

describe("matcherToRegExp — Next.js path-to-regexp matcher sources", () => {
  const admits = (source: string, url: string) => matcherToRegExp(source)?.test(url);
  it("evaluates the negative-lookahead exclusion form", () => {
    const src = "/((?!api|_next/static|_next/image|favicon.ico).*)";
    expect(admits(src, "/admin/metrics")).toBe(true);
    expect(admits(src, "/")).toBe(true);
    expect(admits(src, "/api/admin/dashboard")).toBe(false);
  });
  it("evaluates named params and their modifiers", () => {
    expect(admits("/dashboard/:path*", "/dashboard")).toBe(true);
    expect(admits("/dashboard/:path*", "/dashboard/a/b")).toBe(true);
    expect(admits("/dashboard/:path*", "/dash")).toBe(false);
    expect(admits("/dashboard/:path+", "/dashboard")).toBe(false);
    expect(admits("/items/:id(\\d+)", "/items/1")).toBe(true);
    expect(admits("/items/:id(\\d+)", "/items/x")).toBe(false);
    expect(admits("/about", "/about/")).toBe(true);
  });
  it("refuses what it cannot evaluate instead of guessing", () => {
    expect(matcherToRegExp("about")).toBeUndefined();
    expect(matcherToRegExp("/a/((b)")).toBeUndefined();
    expect(matcherToRegExp("/a/*")).toBeUndefined();
  });
  it("reads `{ source }` objects and treats an absent matcher as every route", () => {
    expect(middlewareCoverage({ matchers: undefined }, "/x")).toBe("covered");
    expect(middlewareCoverage({ matchers: null }, "/x")).toBe("unresolved");
    const mw = `${MIDDLEWARE.split("export const config")[0]}export const config = { matcher: [{ source: "/admin/:path*" }] };`;
    expect(soleRows(detectMiddlewareSoleAuthzFindings(files({ "app/admin/page.tsx": UNGATED_PAGE, "app/public/page.tsx": UNGATED_PAGE }, mw)))).toEqual(["app/admin/page.tsx:3"]);
  });
});

// Round 7 (D3-D6, D13): a dynamic route serves many URLs, so one stand-in proves nothing. D3 was
// confirmed on next@16.2.10: `/admin/:id(\d+)` guarded `/admin/1` and served `/admin/abc`.
describe("dynamic routes: claimed only when the matcher provably covers every URL they serve", () => {
  const page = (route = "", matcher = "") => analyzeMiddlewareSoleAuthz(files({ [route]: UNGATED_PAGE.replace("../../lib", "../../../lib") }, `${MIDDLEWARE.split("export const config")[0]}export const config = { matcher: ["${matcher}"] };`));
  it("covers a dynamic, catch-all or optional catch-all route under a `<prefix>/:path*` or `(.*)` matcher", () => {
    for (const [route, matcher] of [["app/admin/[id]/page.tsx", "/admin/:path*"], ["app/admin/[...slug]/page.tsx", "/admin/:path*"], ["app/admin/[[...slug]]/page.tsx", "/admin/:rest*"], ["app/admin/[id]/page.tsx", "/:path*"], ["app/admin/[id]/page.tsx", "/(.*)"]]) {
      expect(page(route, matcher).census).toMatchObject({ covered: 1, emitted: 1 });
    }
  });
  it("discloses as unresolved a dynamic route a narrower matcher may miss", () => {
    for (const [route, matcher] of [["app/admin/[id]/page.tsx", "/admin/:id(\\\\d+)"], ["app/admin/[...slug]/page.tsx", "/admin/:slug"], ["app/admin/[[...slug]]/page.tsx", "/admin/:path+"], ["app/[slug]/page.tsx", "/((?!public-).*)"], ["app/[locale]/admin/page.tsx", "/:locale(en|fr)/admin"], ["app/admin/[id]/page.tsx", "/admin/x/:path*"]]) {
      const r = page(route, matcher);
      expect(r.census).toMatchObject({ unresolved: 1, emitted: 0 });
      expect(ids(r.findings)).toContain("M1-MWSOLE-00");
    }
  });
  it("excludes a dynamic route only when every matcher's literal prefix diverges from it", () => {
    expect(page("app/blog/[slug]/page.tsx", "/admin/:path*").census).toMatchObject({ excluded: 1, unresolved: 0, emitted: 0 });
  });
});

describe("routeShape", () => {
  it("maps App Router and Pages Router entry files to the URL they serve", () => {
    expect(routeShape("app/(marketing)/admin/[id]/page.tsx", "")?.url).toBe("/admin/1");
    expect(routeShape("app/page.tsx", "")?.url).toBe("/");
    expect(routeShape("app/_private/page.tsx", "")?.url).toBeUndefined();
    expect(routeShape("app/admin/layout.tsx", "")?.url).toBeUndefined();
    expect(routeShape("pages/api/admin/index.js", "")?.url).toBe("/api/admin");
    expect(routeShape("pages/settings.tsx", "export async function getServerSideProps() {}")?.url).toBe("/settings");
    expect(routeShape("pages/about.tsx", "export default function A() {}")?.url).toBeUndefined();
    expect(routeShape("pages/_app.tsx", "export async function getServerSideProps() {}")?.url).toBeUndefined();
  });
});

// The live calibration target, read the way runMechanicalScan reads it. Only the console proxy is a
// confirmed gate it can judge (verify-or-deny); the prefetch and vault gates leave their routes
// unresolved, and every other middleware is disclosed by name.
describe("mw-sole-authz over targets/calibration", () => {
  const root = fileURLToPath(new URL("../../targets/calibration", import.meta.url));
  // The production seam passes every package manifest and tsconfig in the target (a sub-app's own
  // package.json decides its Next version, GitLab #1712) and the root lockfile's versions (the
  // registry's `mw-sole-authz` invoke); read the same files here.
  const manifests = readRecursiveSafe(root).filter((p) => !p.split("/").includes("node_modules") && /(?:^|\/)(?:package|(?:tsconfig|jsconfig)(?:\.[\w.-]+)?)\.json$/.test(p));
  const configs = [...manifests, "package-lock.json"].flatMap((name) => {
    try {
      return [{ path: name, text: readFileSync(join(root, name), "utf8") }];
    } catch {
      return [];
    }
  });
  const result = analyzeMiddlewareSoleAuthz([...walkSourceFiles(root), ...configs]);
  // GitLab #1965 and #1972 added two console plants (member-lookup, report-schema) and their twins;
  // GitLab #1968 added the name-only sdk-user page and its token-check twin.
  it("fires on the covered plants only", () => {
    expect(soleRows(result.findings)).toEqual(["apps/console/app/admin/member-lookup/page.tsx:17", "apps/console/app/admin/metrics/page.tsx:11", "apps/console/app/admin/report-schema/page.tsx:8"]);
    expect(ids(result.findings)).toEqual(["AUTH-mw-sole-authz-apps-console-app-admin-member-lookup-page-tsx", "AUTH-mw-sole-authz-apps-console-app-admin-metrics-page-tsx", "AUTH-mw-sole-authz-apps-console-app-admin-report-schema-page-tsx", "M1-MWSOLE-00", "M1-MWSOLE-01", "M1-MWSOLE-SCOPE-00"]);
    expect(result.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence).toContain("(matched by its name: `getUser` in apps/console/app/admin/sdk-user/page.tsx;");
  });
  it("keeps the staged population legible", () => {
    expect(result.census).toMatchObject({ middlewares: 19, gatingMiddlewares: 6, unrecognizedMiddlewares: 13, routes: 13, privilegedRoutes: 12, unjudgedClientCalls: 0, covered: 7, selfAuthenticated: 4, selfAuthenticatedByName: 1, emitted: 3, unresolved: 5, excluded: 1 });
  });
  it("names every unconfirmed middleware, uncapped: root, portal, kiosk, ledger, the round-7 forge, patched, relay, legacy and rewired controls, the round-8 beacon and remapped ones, and the round-10 unlisted one", () => {
    const row = result.findings.find((f) => f.id === "M1-MWSOLE-01");
    for (const mw of ["apps/beacon/middleware.ts", "apps/bypass/middleware.ts", "apps/forge/middleware.ts", "apps/kiosk/middleware.ts", "apps/legacy/proxy.ts", "apps/ledger/middleware.ts", "apps/patched/middleware.ts", "apps/portal/middleware.ts", "apps/relay/middleware.ts", "apps/remapped/middleware.ts", "apps/rewired/middleware.ts", "apps/unlisted/middleware.ts", "; middleware.ts"]) expect(row?.evidence).toContain(`${mw} (not confirmed to block a caller with no session`);
    expect(result.findings.some((f) => /^apps\/(?:portal|kiosk|ledger|prefetch|vault|relay|forge|patched|legacy|rewired|remapped|archive|dupe|beacon|gallery|unlisted|bypass)\//.test(f.location))).toBe(false);
    // Round 10 (operator ruling 2026-11-03): apps/unlisted's jose is listed by no package.json at or above it.
    expect(row?.evidence).toContain("apps/unlisted/middleware.ts (not confirmed to block a caller with no session: it imports jose, which no package.json at or above the app declares");
    // GitLab #1712: apps/bypass pins next 15.1.0 in its own package.json, below the CVE-2025-29927 fix.
    expect(row?.evidence).toContain('apps/bypass/middleware.ts (not confirmed to block a caller with no session: CVE-2025-29927 let a request carrying `x-middleware-subrequest` skip middleware entirely');
    // The prefetch exemption (D1), the numeric-only matcher over a dynamic route (D3), the `(.*)`
    // matcher over an optional catch-all (P1), the duplicate matcher (M11) and the intercepting route
    // (P6) leave their routes not judged: they reach the client as M1-MWSOLE-00, never as a claim.
    expect(result.findings.find((f) => f.id === "M1-MWSOLE-00")?.title).toBe("5 privileged-read routes not judged for sole-middleware authorization");
  });
  it("reads the console proxy's matcher: /reports (N-MW-SOLE-AUTHZ-MATCHER-EXCLUDED) is excluded, not claimed", () => {
    expect(result.findings.some((f) => f.location.startsWith("apps/console/app/reports/"))).toBe(false);
  });
});

// The gate admits /api too, so Pages Router API routes and route handlers sit behind it.
const MW_ALL = MIDDLEWARE.replace("api|", "");
const scope = (r: ReturnType<typeof analyzeMiddlewareSoleAuthz>) => r.findings.find((f) => f.id === "M1-MWSOLE-SCOPE-00")?.evidence ?? "";
const withPackages = (deps: Record<string, string>) => JSON.stringify({ dependencies: { ...JSON.parse(DEFAULT_PACKAGE).dependencies, ...deps } });

// GitLab #1965: a helper's body was cleared on a session-like NAME in its text (HELPER_AUTH), so a
// local `handlePOST` that calls a data-access `getUser({ email })` and throws counted as a session
// check. The body is now judged the way the route's own code is.
describe("a helper's body is judged structurally, not by a session-like name in its text (GitLab #1965)", () => {
  const ROUTE = "pages/api/auth/join.ts";
  const PRISMA = `import { PrismaClient } from "@prisma/client";\nexport const prisma = new PrismaClient();`;
  const join = (name: string) => `import { ${name} } from "../../../models/user";\nimport { prisma } from "../../../lib/prisma";\nasync function handlePOST(req, res) {\n  const existing = await ${name}({ email: req.body.email });\n  if (existing) throw new Error("exists");\n  const user = await prisma.user.create({ data: { email: req.body.email } });\n  res.json(user);\n}\nexport default async function handler(req, res) {\n  await handlePOST(req, res);\n}`;
  const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files(extra, MW_ALL));

  it("reports boxyhq's join shape: a local helper calling a data-access getUser (a Prisma row read) and throwing", () => {
    for (const name of ["getUser", "findUser"]) {
      const r = run({ "lib/prisma.ts": PRISMA, "models/user.ts": `import { prisma } from "../lib/prisma";\nexport async function ${name}(where) { return prisma.user.findUnique({ where }); }`, [ROUTE]: join(name) });
      expect.soft(r.census, name).toMatchObject({ covered: 1, selfAuthenticated: 0, selfAuthenticatedByName: 0, emitted: 1 });
      expect.soft(soleRows(r.findings), name).toEqual([`${ROUTE}:6`]);
    }
  });

  it("reports the issue's repro: a local helper calling an imported Supabase row read named getUser, and throwing", () => {
    const model = `import { admin } from "../lib/admin";\nexport async function getUser(email) { const { data } = await admin.from("users").select("id").eq("email", email).single(); return data; }`;
    const route = `import { getUser } from "../../../models/user";\nasync function handlePOST(req, res) {\n  const u = await getUser(req.body.email);\n  if (!u) throw new Error("no");\n  res.json(u);\n}\nexport default async function handler(req, res) { await handlePOST(req, res); }`;
    const r = run({ "models/user.ts": model, [ROUTE]: route });
    expect(r.census).toMatchObject({ privilegedRoutes: 1, selfAuthenticated: 0, emitted: 1 });
  });

  it("clears a helper whose session-like call is the application's own only by name, and names the route", () => {
    const guard = `import { sessions } from "./sessions";\nexport async function requireMember() { const s = await sessions.getSession(); if (!s) throw new Error("no"); }`;
    const route = `import { requireMember } from "../../../lib/guard";\nimport { prisma } from "../../../lib/prisma";\nexport default async function handler(req, res) {\n  await requireMember();\n  res.json(await prisma.user.findMany());\n}`;
    const r = run({ "lib/prisma.ts": PRISMA, "lib/sessions.ts": `export const sessions = { async getSession() { return null; } };`, "lib/guard.ts": guard, [ROUTE]: route });
    expect(r.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1, emitted: 0 });
    expect(scope(r)).toContain(`matched by its name: \`sessions.getSession\` in ${ROUTE}`);
    // The same helper through a namespace import, which only GateResolver reads to its body.
    const viaNamespace = route.replace(`import { requireMember } from "../../../lib/guard";`, `import * as guards from "../../../lib/guard";`).replace("await requireMember();", "await guards.requireMember();");
    const n = run({ "lib/prisma.ts": PRISMA, "lib/sessions.ts": `export const sessions = { async getSession() { return null; } };`, "lib/guard.ts": guard, [ROUTE]: viaNamespace });
    expect(n.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1, emitted: 0 });
    expect(scope(n)).toContain(`matched by its name: \`sessions.getSession\` in ${ROUTE}`);
    const realGuard = `import { getServerSession } from "next-auth";\nexport async function requireMember() { const s = await getServerSession(); if (!s) throw new Error("no"); }`;
    expect(run({ "lib/prisma.ts": PRISMA, "lib/guard.ts": realGuard, [ROUTE]: viaNamespace }).census, "a real session check through the namespace").toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0, emitted: 0 });
    // The same helper behind React's cache(), which only BindingReader reads to its body.
    const cached = `import { cache } from "react";\nimport { sessions } from "./sessions";\nexport const requireMember = cache(async () => { const s = await sessions.getSession(); if (!s) throw new Error("no"); });`;
    const c = run({ "lib/prisma.ts": PRISMA, "lib/sessions.ts": `export const sessions = { async getSession() { return null; } };`, "lib/guard.ts": cached, [ROUTE]: route });
    expect(c.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1, emitted: 0 });
    expect(scope(c)).toContain(`matched by its name: \`sessions.getSession\` in ${ROUTE}`);
  });

  // inbox-zero's apps/web/utils/middleware.ts shape: the exported wrapper hands the auth middleware to
  // a generic wrapper as a value, which calls it through its parameter; the generic wrapper's error
  // path also reads the session for a log line and discards it (logErrorToPosthog, which main's
  // name match accepted for every route behind the wrapper).
  it("follows a middleware passed into a wrapper's parameter, and not a session read only logged on the error path", () => {
    const ROUTE2 = "app/api/admin/stats/route.ts";
    const lib = (middleware: string) => `import { getServerSession } from "next-auth";
async function logError(e) { const s = await getServerSession(); if (s) console.warn(s.user, e); }
async function authMiddleware(req) { const s = await getServerSession(); if (!s) return new Response("no", { status: 401 }); return req; }
async function noteMiddleware(req) { console.info(req.url); return req; }
function withMiddleware(handler, middleware) {
  return async (req) => {
    try {
      const r = await middleware(req);
      if (r instanceof Response) return r;
      return await handler(r);
    } catch (e) {
      await logError(e);
      throw e;
    }
  };
}
export function withAuth(handler) { return withMiddleware(handler, ${middleware}); }`;
    const route = `import { withAuth } from "../../../../lib/middleware";\nimport { prisma } from "../../../../lib/prisma";\nexport const GET = withAuth(async () => Response.json(await prisma.user.findMany()));`;
    const checked = run({ "lib/prisma.ts": PRISMA, "lib/middleware.ts": lib("authMiddleware"), [ROUTE2]: route });
    expect(checked.census).toMatchObject({ covered: 1, selfAuthenticated: 1, selfAuthenticatedByName: 0, emitted: 0 });
    const unchecked = run({ "lib/prisma.ts": PRISMA, "lib/middleware.ts": lib("noteMiddleware"), [ROUTE2]: route });
    expect(unchecked.census).toMatchObject({ covered: 1, selfAuthenticated: 0, emitted: 1 });
  });

  it("keeps the helper shapes that check the caller cleared with no by-name disclosure", () => {
    const page = (body: string, pre: string) => `import { admin } from "../../lib/admin";\n${pre}\nexport default async function Page() {\n  ${body}\n  const { data } = await admin.from("admin_metrics").select("metric");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
    const REDIRECT = `import { redirect } from "next/navigation";`;
    const shapes: Record<string, Record<string, string>> = {
      ensureAdmin: { "lib/guard.ts": `import { getServerSession } from "next-auth";\n${REDIRECT}\nexport async function ensureAdmin() { const s = await getServerSession(); if (s?.user?.role !== "admin") redirect("/"); }`, "app/admin/page.tsx": page("await ensureAdmin();", `import { ensureAdmin } from "../../lib/guard";`) },
      "iron-session's getSession helper": { "lib/session.ts": `import { getIronSession } from "iron-session";\nimport { cookies } from "next/headers";\nexport async function getSession() { return getIronSession(await cookies(), { password: "x", cookieName: "s" }); }`, "app/admin/page.tsx": page("const session = await getSession();\n  if (!session.isLoggedIn) redirect(\"/login\");", `import { getSession } from "../../lib/session";\n${REDIRECT}`) },
      "Lucia's validateRequest": { "lib/lucia.ts": `import { Lucia } from "lucia";\nexport const lucia = new Lucia({});`, "lib/auth.ts": `import { cache } from "react";\nimport { lucia } from "./lucia";\nexport const validateRequest = cache(async () => { const result = await lucia.validateSession("s"); return result; });`, "app/admin/page.tsx": page("const { user } = await validateRequest();\n  if (!user) redirect(\"/login\");", `import { validateRequest } from "../../lib/auth";\n${REDIRECT}`) },
      "a cache() helper": { "lib/auth.ts": `import { cache } from "react";\nimport { getServerSession } from "next-auth";\nexport const getSessionCached = cache(async () => getServerSession());`, "app/admin/page.tsx": page("const s = await getSessionCached();\n  if (!s) redirect(\"/login\");", `import { getSessionCached } from "../../lib/auth";\n${REDIRECT}`) },
      "a helper comparing a cron secret": { "lib/cron.ts": "export function isCron(req) { return req.headers.get(\"authorization\") === `Bearer ${process.env.CRON_SECRET}`; }", "app/api/admin/cron/route.ts": `import { admin } from "../../../../lib/admin";\nimport { isCron } from "../../../../lib/cron";\nexport async function POST(req) {\n  if (!isCron(req)) return new Response("no", { status: 401 });\n  const { data } = await admin.from("jobs").select("id");\n  return Response.json(data);\n}` },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = run(extra);
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0 });
    }
  });
});

// GitLab #1968: a session-like name on a registry SDK's non-session API (an admin read of any user)
// cleared a gated route silently. Only a known session API of its package is credited now.
describe("a session-like call is credited only as a known session API of its package (GitLab #1968)", () => {
  const PAGE = "app/admin/users/page.tsx";
  const userPage = (call: string, imports: string) => `import { admin } from "../../../lib/admin";\n${imports}\nimport { notFound } from "next/navigation";\nexport default async function Page({ searchParams }) {\n  const u = await ${call}(searchParams.id);\n  if (!u) notFound();\n  const { data } = await admin.from("audit").select("id");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
  const PACKAGES = withPackages({ "@clerk/backend": "^1.21.0", "@workos-inc/node": "^7.30.0", "some-db-sdk": "^1.0.0" });

  it("clears the reviewer's three shapes (C1b, C2, C4) only by name, and names each route", () => {
    const shapes: Record<string, [string, Record<string, string>]> = {
      "C1b createClerkClient(...).users.getUser": ["clerk.users.getUser", { "lib/clerk.ts": `import { createClerkClient } from "@clerk/backend";\nexport const clerk = createClerkClient({ secretKey: process.env.CLERK_SECRET_KEY });`, [PAGE]: userPage("clerk.users.getUser", `import { clerk } from "../../../lib/clerk";`) }],
      "C2 new WorkOS(...).userManagement.getUser": ["workos.userManagement.getUser", { "lib/workos.ts": `import { WorkOS } from "@workos-inc/node";\nexport const workos = new WorkOS(process.env.WORKOS_API_KEY);`, [PAGE]: userPage("workos.userManagement.getUser", `import { workos } from "../../../lib/workos";`) }],
      "C4 getUser from a registry data SDK": ["getUser", { [PAGE]: userPage("getUser", `import { getUser } from "some-db-sdk";`) }],
    };
    for (const [name, [label, extra]] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files({ "package.json": PACKAGES, ...extra }));
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1 });
      expect.soft(scope(r), name).toContain(`matched by its name: \`${label}\` in ${PAGE}`);
    }
  });

  it("keeps the real session reads clear with no by-name disclosure", () => {
    const page = (body: string, pre: string) => `import { admin } from "../../lib/admin";\n${pre}\nimport { redirect } from "next/navigation";\nexport default async function Page() {\n  ${body}\n  const { data } = await admin.from("admin_metrics").select("metric");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
    const shapes: Record<string, Record<string, string>> = {
      "Clerk auth()": { "app/admin/page.tsx": page("const { userId } = await auth();\n  if (!userId) redirect(\"/sign-in\");", `import { auth } from "@clerk/nextjs/server";`) },
      "Clerk currentUser()": { "app/admin/page.tsx": page("const user = await currentUser();\n  if (!user) redirect(\"/sign-in\");", `import { currentUser } from "@clerk/nextjs/server";`) },
      "supabase.auth.getUser()": { "lib/supabase.ts": `import { createServerClient } from "@supabase/ssr";\nexport function createClient() { return createServerClient("u", "k", { cookies: {} }); }`, "app/admin/page.tsx": page("const { data: { user } } = await createClient().auth.getUser();\n  if (!user) redirect(\"/login\");", `import { createClient } from "../../lib/supabase";`) },
      "better-auth auth.api.getSession()": { "lib/auth.ts": `import { betterAuth } from "better-auth";\nexport const auth = betterAuth({});`, "app/admin/page.tsx": page("const session = await auth.api.getSession({ headers: {} });\n  if (!session) redirect(\"/login\");", `import { auth } from "../../lib/auth";`) },
      getIronSession: { "app/admin/page.tsx": page("const session = await getIronSession({}, { password: \"x\", cookieName: \"s\" });\n  if (!session.isLoggedIn) redirect(\"/login\");", `import { getIronSession } from "iron-session";`) },
      "lucia.validateSession": { "lib/lucia.ts": `import { Lucia } from "lucia";\nexport const lucia = new Lucia({});`, "app/admin/page.tsx": page("const { user } = await lucia.validateSession(\"s\");\n  if (!user) redirect(\"/login\");", `import { lucia } from "../../lib/lucia";`) },
      "next-auth getServerSession": { "app/admin/page.tsx": page("const s = await getServerSession();\n  if (!s) redirect(\"/login\");", `import { getServerSession } from "next-auth";`) },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = analyzeMiddlewareSoleAuthz(files(extra));
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0 });
    }
  });

  it("says in M1-MWSOLE-SCOPE-00 which calls are credited as session reads and which only by name", () => {
    const r = analyzeMiddlewareSoleAuthz(files({ "app/admin/page.tsx": UNGATED_PAGE }));
    expect(scope(r)).toContain("A session/auth call is credited as a check only when it is one of these session reads or verifiers of the package it comes from: next-auth getServerSession, getSession and auth; Clerk auth, currentUser and getAuth; better-auth api.getSession; iron-session getIronSession; Lucia validateSession;");
    expect(scope(r)).toContain("Any other call with a session-like name (on the application's own code, an object it builds, or another package's member, such as an admin SDK's users.getUser) clears a route only on that name, and every such route is listed in this row.");
  });
});

// GitLab #1972: a query on a resolved Drizzle, Kysely or Knex client that started outside the
// recognized entry points was neither judged nor named. Each measured shape is judged now, and any
// other call on a resolved client names its route in M1-MWSOLE-SCOPE-00.
describe("every query entry point on a resolved client is judged or named (GitLab #1972)", () => {
  const ROUTE = "app/admin/stats/route.ts";
  const CLIENTS: Record<string, string> = {
    Kysely: `import { Kysely, PostgresDialect } from "kysely";\nexport const k = new Kysely({ dialect: new PostgresDialect({}) });`,
    Knex: `import knex from "knex";\nexport const kn = knex({ client: "pg" });`,
    Drizzle: `import { drizzle } from "drizzle-orm/node-postgres";\nexport const db = drizzle(process.env.DATABASE_URL);`,
  };
  const route = (kind: string, read: string, pre = "") => `import { ${kind === "Kysely" ? "k" : kind === "Knex" ? "kn" : "db"} } from "../../../lib/db";\n${pre}\nexport async function GET() {\n  const rows = ${read};\n  return Response.json(rows);\n}`;
  const run = (kind: string, read: string, pre = "") => analyzeMiddlewareSoleAuthz(files({ "lib/db.ts": CLIENTS[kind]!, [ROUTE]: route(kind, read, pre) }, MW_ALL));

  it("judges each measured shape as a privileged read and reports it", () => {
    const shapes: [string, string, string, string?][] = [
      ["Kysely selectFrom (control)", "Kysely", `await k.selectFrom("t").selectAll().execute()`],
      ["Kysely CTE k.with(...).selectFrom", "Kysely", `await k.with("x", (db) => db.selectFrom("t").selectAll()).selectFrom("x").selectAll().execute()`],
      ["Kysely sql template executed against the client", "Kysely", "await sql`select * from t`.execute(k)", `import { sql } from "kysely";`],
      ["Kysely withSchema().selectFrom", "Kysely", `await k.withSchema("s").selectFrom("t").selectAll().execute()`],
      ["Knex select (control)", "Knex", `await kn.select("a").from("t")`],
      ["Knex withSchema", "Knex", `await kn.withSchema("s").select("a").from("t")`],
      ["Knex queryBuilder", "Knex", `await kn.queryBuilder().select("a").from("t")`],
      ["Knex with CTE", "Knex", `await kn.with("x", kn.raw("select 1")).select("*").from("x")`],
      ["Drizzle select (control)", "Drizzle", "await db.select().from(t)"],
      ["Drizzle db.with(cte).select()", "Drizzle", "await db.with(cte).select().from(cte)"],
      ["Drizzle $count", "Drizzle", "await db.$count(t)"],
      ["Kysely selectNoFrom", "Kysely", `await k.selectNoFrom((eb) => eb.val(1).as("one")).execute()`],
    ];
    for (const [name, kind, read, pre] of shapes) expect.soft(run(kind, read, pre).census, name).toMatchObject({ routes: 1, privilegedRoutes: 1, emitted: 1, unjudgedClientCalls: 0 });
  });

  it("names a route whose only call on a resolved client starts no recognized query, with the entry points it recognizes", () => {
    const r = run("Kysely", `await k.introspection.getTables()`);
    expect(r.census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 1, emitted: 0 });
    expect(scope(r)).toContain(`1 route calls a client this pass resolves only through a query that starts outside the entry points it recognizes, so it was not judged (GitLab #1972: \`k.introspection.getTables\` in ${ROUTE}; confirm by hand that each re-checks its caller); the other 0 were not judged for middleware-only authorization`);
    expect(scope(r)).toContain("started through one of the entry points it recognizes (Prisma model queries and $queryRaw, $executeRaw, $transaction and $runCommandRaw; Drizzle select, selectDistinct, selectDistinctOn, insert, update, delete, execute, with, $with, $count, transaction, batch, refreshMaterializedView, all, get, run, values and query.<table>.findMany/findFirst; Kysely selectFrom,");
    expect(run("Knex", `await kn.schema.hasTable("t")`).census).toMatchObject({ privilegedRoutes: 0, unjudgedClientCalls: 1 });
    expect(run("Drizzle", `await db.$cache.invalidate({ tables: [] })`).census).toMatchObject({ privilegedRoutes: 0, unjudgedClientCalls: 1 });
  });

  it("stays silent on a look-alike: a same-named member of an object that is not the client, and a sql template never executed against one", () => {
    const notClient = run("Kysely", `await cache.with("x").selectFrom("t")`, "const cache = { with: (x) => ({ selectFrom: (t) => [x, t] }) };");
    expect(notClient.census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 0, emitted: 0 });
    const unexecuted = run("Kysely", "sql`select 1`", `import { sql } from "kysely";`);
    expect(unexecuted.census).toMatchObject({ routes: 1, privilegedRoutes: 0, unjudgedClientCalls: 0, emitted: 0 });
    const otherSql = run("Kysely", "await sql`select 1`.execute(other)", `import { sql } from "kysely";\nconst other = { executeQuery: async () => [] };`);
    expect(otherSql.census).toMatchObject({ routes: 1, privilegedRoutes: 0, emitted: 0 });
  });
});

// GitLab #2199: every file with a test/, examples/ or fixtures/ segment was left out of the product
// population, so a served route at /api/examples or /test behind a confirmed gate was neither judged nor
// counted. A tooling-named folder below a route tree's root is a URL segment (the GitLab #2013 rule,
// leftOutOfQueryScan); a route tree inside an example app, a __tests__ folder and node_modules stay out.
describe("a route under a test-, example- or fixture-named URL segment is judged (GitLab #2199)", () => {
  const read = `const { data } = await admin.from("reports").select("*");`;
  const at = (path: string) => {
    const up = "../".repeat(path.split("/").length - 1);
    return /(?:^|\/)page\.tsx$/.test(path)
      ? `import { admin } from "${up}lib/admin";\nexport default async function Page() {\n  ${read}\n  return <pre>{JSON.stringify(data)}</pre>;\n}`
      : /(?:^|\/)pages\/api\//.test(path)
        ? `import { admin } from "${up}lib/admin";\nexport default async function handler(req, res) {\n  ${read}\n  res.json(data);\n}`
        : `import { admin } from "${up}lib/admin";\nexport async function GET() {\n  ${read}\n  return Response.json(data);\n}`;
  };
  const run = (paths: string[]) => analyzeMiddlewareSoleAuthz(files(Object.fromEntries(paths.map((p) => [p, at(p)])), MW_ALL));

  it("reports a privileged route at a served test, examples or fixtures segment as it reports the same file at /api/reports", () => {
    const served = ["app/api/examples/route.ts", "app/test/page.tsx", "app/tests/page.tsx", "app/api/fixtures/route.ts", "app/api/e2e/route.ts", "pages/api/examples/list.ts"];
    expect(soleRows(run(["app/api/reports/route.ts"]).findings)).toEqual(["app/api/reports/route.ts:3"]);
    for (const path of served) {
      const r = run([path]);
      expect.soft(soleRows(r.findings), path).toEqual([`${path}:3`]);
      expect.soft(r.census, path).toMatchObject({ routes: 1, privilegedRoutes: 1, covered: 1, emitted: 1 });
    }
  });

  it("leaves out a route tree inside an example app, a __tests__ folder and node_modules, and says so in the scope row", () => {
    const r = run(["app/api/__tests__/route.ts", "app/admin/node_modules/x/page.tsx", "app/api/reports/route.ts"]);
    expect(soleRows(r.findings)).toEqual(["app/api/reports/route.ts:3"]);
    expect(r.census).toMatchObject({ routes: 1, emitted: 1 });
    expect(scope(r)).toContain("Files under a test, example or fixture folder, and under node_modules, are not read as product code. An example folder below the root of a framework route tree (app/, pages/, routes/, api/, functions/) is a URL segment and is read; a test, e2e or fixture folder there is read only for a file the path itself shows is a served route (an App Router route or page file under app/, or a module under a project-root pages/), and a __tests__ or __mocks__ folder never is (GitLab #2199, GitLab #2211).");
    // An example app with its own gate: the middleware is disclosed as not product code, no route is judged.
    const example = analyzeMiddlewareSoleAuthz(files({ "examples/next-app/middleware.ts": MW_ALL, "examples/next-app/app/admin/page.tsx": at("examples/next-app/app/admin/page.tsx") }, null));
    expect(soleRows(example.findings)).toEqual([]);
    expect(example.findings.find((f) => f.id === "M1-MWSOLE-01")?.evidence).toContain("examples/next-app/middleware.ts (not confirmed to block a caller with no session: it sits under a test, fixture or example directory");
  });
});

// GitLab #2202: a call through any `.auth` member was credited as a session read whatever its root.
// The root must now be a client a Supabase package builds (directly, or returned by an app function
// every `return` of which builds one) or a NextAuth() instance; anything else clears only by name.
describe("an `.auth` member is credited only on a Supabase client or a NextAuth() instance (GitLab #2202)", () => {
  const PAGE = "app/admin/users/page.tsx";
  const page = (body: string, imports: string) => `import { admin } from "../../../lib/admin";\n${imports}\nimport { notFound } from "next/navigation";\nexport default async function Page({ searchParams }) {\n  ${body}\n  const { data } = await admin.from("audit").select("id");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
  const PACKAGES = withPackages({ "firebase-admin": "^12.7.0", "@supabase/auth-helpers-nextjs": "^0.10.0", "@supabase/supabase-js": "^2.45.0" });
  const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files({ "package.json": PACKAGES, ...extra }));
  const SSR = `import { createServerClient } from "@supabase/ssr";\nimport { cookies } from "next/headers";`;
  const USER = "const { data: { user } } = await supabase.auth.getUser();\n  if (!user) notFound();";

  it("clears a route through `.auth` on an app object or another package only by name, and names it", () => {
    const shapes: Record<string, [string, Record<string, string>]> = {
      "usersRepo.auth.getUser(id) on an app object": ["usersRepo.auth.getUser", { "lib/repo.ts": `export const usersRepo = { auth: { async getUser(id) { return { id }; } } };`, [PAGE]: page("const u = await usersRepo.auth.getUser(searchParams.id);\n  if (!u) notFound();", `import { usersRepo } from "../../../lib/repo";`) }],
      "api.auth.getUser(id) on an app object": ["api.auth.getUser", { "lib/api.ts": `export const api = { auth: { getUser: async (id) => ({ id }) } };`, [PAGE]: page("const u = await api.auth.getUser(searchParams.id);\n  if (!u) notFound();", `import { api } from "../../../lib/api";`) }],
      "firebase-admin's admin.auth().getUser(id), an arbitrary-user admin read": ["firebase.auth(…).getUser", { [PAGE]: page("const u = await firebase.auth().getUser(searchParams.id);\n  if (!u) notFound();", `import firebase from "firebase-admin";`) }],
      "a client an app function builds on one path and not on another": ["supabase.auth.getUser", { "lib/supabase.ts": `${SSR}\nexport function createClient(useMock) { if (useMock) return { auth: { getUser: async () => ({ data: { user: {} } }) } }; return createServerClient("u", "k", { cookies: {} }); }`, [PAGE]: page(`const supabase = createClient(false);\n  ${USER}`, `import { createClient } from "../../../lib/supabase";`) }],
      "a client two app functions away (one hop only)": ["supabase.auth.getUser", { "lib/supabase.ts": `${SSR}\nfunction build() { return createServerClient("u", "k", { cookies: {} }); }\nexport function createClient() { return build(); }`, [PAGE]: page(`const supabase = createClient();\n  ${USER}`, `import { createClient } from "../../../lib/supabase";`) }],
      "a client handed in as a parameter": ["client.auth.getUser", { "lib/guard.ts": `export async function currentUser(client) { const { data } = await client.auth.getUser(); if (!data.user) throw new Error("401"); return data.user; }`, [PAGE]: page("const u = await currentUser(globalThis.sb);\n  if (!u) notFound();", `import { currentUser } from "../../../lib/guard";`) }],
    };
    for (const [name, [label, extra]] of Object.entries(shapes)) {
      const r = run(extra);
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1 });
      expect.soft(scope(r), name).toContain(`\`${label}\` in ${PAGE}`);
    }
  });

  it("keeps Supabase's documented server-client shapes and a NextAuth() instance cleared with no by-name disclosure", () => {
    const shapes: Record<string, Record<string, string>> = {
      "an app createClient() over createServerClient, awaited into a local": { "lib/supabase/server.ts": `${SSR}\nexport async function createClient() { const store = await cookies(); return createServerClient("u", "k", { cookies: { getAll: () => store.getAll() } }); }`, [PAGE]: page(`const supabase = await createClient();\n  ${USER}`, `import { createClient } from "../../../lib/supabase/server";`) },
      "the same helper returning a local client, called inline": { "lib/supabase/server.ts": `${SSR}\nexport const createClient = async () => {\n  const client = createServerClient("u", "k", { cookies: {} });\n  return client;\n};`, [PAGE]: page("const { data: { user } } = await (await createClient()).auth.getUser();\n  if (!user) notFound();", `import { createClient } from "../../../lib/supabase/server";`) },
      "createRouteHandlerClient({ cookies })": { [PAGE]: page(`const supabase = createRouteHandlerClient({ cookies });\n  ${USER}`, `import { createRouteHandlerClient } from "@supabase/auth-helpers-nextjs";\nimport { cookies } from "next/headers";`) },
      "createServerComponentClient({ cookies })": { [PAGE]: page(`const supabase = createServerComponentClient({ cookies });\n  ${USER}`, `import { createServerComponentClient } from "@supabase/auth-helpers-nextjs";\nimport { cookies } from "next/headers";`) },
      "a module-level supabase-js client": { "lib/sb.ts": `import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient("u", "k");`, [PAGE]: page(USER, `import { supabase } from "../../../lib/sb";`) },
      "auth on a NextAuth() instance from the app's auth.ts": { "auth.ts": `import NextAuth from "next-auth";\nexport const nextAuth = NextAuth({ providers: [] });`, [PAGE]: page("const s = await nextAuth.auth();\n  if (!s) notFound();", `import { nextAuth } from "../../../auth";`) },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = run(extra);
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0 });
      expect.soft(scope(r), name).not.toContain("matched by its name");
    }
  });
});

// GitLab #2283 (operator ruling 2026-11-27): Supabase `auth.getSession()` returns the session stored in
// the cookie without asking Supabase Auth, so on the server a forged or stale cookie passes. It was
// credited as the route's own check; a getSession the pass traces to a Supabase client now clears
// nothing and the route reports, with the call named in its finding. One it does not trace clears only
// by name, listed, as any other such call. `getUser()` and `getClaims()` on the same client still clear.
describe("Supabase auth.getSession() is not a route's own check; getUser and getClaims on the same client are (GitLab #2283)", () => {
  const PAGE = "app/admin/users/page.tsx";
  const page = (body: string, imports: string) => `import { admin } from "../../../lib/admin";\n${imports}\nimport { notFound } from "next/navigation";\nexport default async function Page() {\n  ${body}\n  const { data } = await admin.from("audit").select("id");\n  return <pre>{JSON.stringify(data)}</pre>;\n}`;
  const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files({ "package.json": withPackages({ "@supabase/auth-helpers-nextjs": "^0.10.0", "@supabase/supabase-js": "^2.45.0", "@supabase/auth-js": "^2.65.0" }), ...extra }));
  const SSR = `import { createServerClient } from "@supabase/ssr";`;
  const read = (method: string, client = "supabase") => {
    const field = method === "getSession" ? "session" : method === "getUser" ? "user" : "claims";
    return `const { data: { ${field} } } = await ${client}.auth.${method}();\n  if (!${field}) notFound();`;
  };
  // Each client shape, given the call it makes: the files it needs.
  const CLIENTS: Record<string, (method: string) => Record<string, string>> = {
    "an app createClient() over createServerClient": (m) => ({ "lib/supabase/server.ts": `${SSR}\nexport async function createClient() { return createServerClient("u", "k", { cookies: {} }); }`, [PAGE]: page(`const supabase = await createClient();\n  ${read(m)}`, `import { createClient } from "../../../lib/supabase/server";`) }),
    "createServerClient inline in the page": (m) => ({ [PAGE]: page(`const supabase = createServerClient("u", "k", { cookies: {} });\n  ${read(m)}`, SSR) }),
    "createRouteHandlerClient({ cookies })": (m) => ({ [PAGE]: page(`const supabase = createRouteHandlerClient({ cookies });\n  ${read(m)}`, `import { createRouteHandlerClient } from "@supabase/auth-helpers-nextjs";\nimport { cookies } from "next/headers";`) }),
    "a module-level supabase-js client": (m) => ({ "lib/sb.ts": `import { createClient } from "@supabase/supabase-js";\nexport const supabase = createClient("u", "k");`, [PAGE]: page(read(m), `import { supabase } from "../../../lib/sb";`) }),
    "an app helper that returns the call's result": (m) => ({ "lib/supabase/server.ts": `${SSR}\nexport function createClient() { return createServerClient("u", "k", { cookies: {} }); }`, "lib/current.ts": `import { createClient } from "./supabase/server";\nexport async function current() { const { data } = await createClient().auth.${m}(); return data; }`, [PAGE]: page("const d = await current();\n  if (!d) notFound();", `import { current } from "../../../lib/current";`) }),
  };

  it("reports a route whose only check is auth.getSession() on a Supabase client, and does not list it by name", () => {
    for (const [name, client] of Object.entries(CLIENTS)) {
      const r = run(client("getSession"));
      expect.soft(soleRows(r.findings).map((l) => l.split(":")[0]), name).toEqual([PAGE]);
      expect.soft(r.census, name).toMatchObject({ privilegedRoutes: 1, covered: 1, selfAuthenticated: 0, selfAuthenticatedByName: 0, emitted: 1 });
      expect.soft(scope(r), name).not.toContain("matched by its name");
    }
  });

  // The twin is the discrimination itself: on each client, the getSession route and the getUser or
  // getClaims route get different verdicts. Crediting all three (main) or none fails it.
  it("clears the twin that calls auth.getUser() or auth.getClaims() on the same client, with no by-name disclosure, where the getSession route reports", () => {
    const verdict = (r: ReturnType<typeof analyzeMiddlewareSoleAuthz>) => (r.census.emitted > 0 ? "REPORT" : r.census.selfAuthenticatedByName > 0 ? "by-name" : "clear");
    for (const [name, client] of Object.entries(CLIENTS)) {
      const verdicts = Object.fromEntries(["getSession", "getUser", "getClaims"].map((m) => [m, verdict(run(client(m)))]));
      expect.soft(verdicts, name).toEqual({ getSession: "REPORT", getUser: "clear", getClaims: "clear" });
    }
    // getSession beside a getUser whose result the route uses: the getUser is the check.
    const both = run({ [PAGE]: page(`const supabase = createServerClient("u", "k", { cookies: {} });\n  const { data: { session } } = await supabase.auth.getSession();\n  ${read("getUser")}\n  if (!session) notFound();`, SSR) });
    expect(both.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0, emitted: 0 });
  });

  it("keeps next-auth's getSession and a getSession on a client it does not prove is Supabase's as they were", () => {
    const nextAuth = run({ [PAGE]: page("const s = await getSession();\n  if (!s) notFound();", `import { getSession } from "next-auth/react";`) });
    expect(nextAuth.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0, emitted: 0 });
    // GitLab #2202's rule: a client from a module the scan does not hold is judged by name and listed.
    const unresolved = run({ [PAGE]: page(`const supabase = createRouteClient();\n  ${read("getSession")}`, `import { createRouteClient } from "../../../lib/supabaseRoute";`) });
    expect(unresolved.census).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1, emitted: 0 });
    expect(scope(unresolved)).toContain(`matched by its name: \`supabase.auth.getSession\` in ${PAGE}`);
  });

  it("says in M1-MWSOLE-SCOPE-00 that auth.getSession is not credited, which calls it traces, and that a listed one is no check either", () => {
    const text = scope(run(CLIENTS["createServerClient inline in the page"]!("getSession")));
    expect(text).toContain(`and Supabase auth.getUser and auth.getClaims on a client a Supabase package builds, directly or in an application function whose every return builds one. ${SCOPE_2283}`);
    expect(text).not.toContain("auth.getSession (credited");
    expect(text).not.toContain("by name or otherwise");
  });

  // 366-R1-2 / 366-S1-1: the spellings of one getSession on a client the pass proves is Supabase's.
  // Main cleared most of these by name; each is the same cookie-only read and now reports, with the
  // call named in the finding. `line` is the call's line in the file named.
  const INLINE = `const supabase = createServerClient("u", "k", { cookies: {} });\n  `;
  const S = (call: string) => `const { data: { session } } = await ${call};\n  if (!session) notFound();`;
  const FACTORY = { "lib/supabase/server.ts": `${SSR}\nexport async function createClient() { return createServerClient("u", "k", { cookies: {} }); }` };
  const FIMP = `import { createClient } from "../../../lib/supabase/server";`;
  const HELPER = `export async function getSessionOf(sb) { const { data } = await sb.auth.getSession(); return data.session; }`;
  const viaHelper = (lib: string) => ({ ...FACTORY, "lib/authed.ts": lib, [PAGE]: page(`const supabase = await createClient();\n  const session = await getSessionOf(supabase);\n  if (!session) notFound();`, `${FIMP}\nimport { getSessionOf } from "../../../lib/authed";`) });
  const TRACED: [string, Record<string, string>, string][] = [
    ["a local alias of .auth", { [PAGE]: page(`${INLINE}const auth = supabase.auth;\n  ${S("auth.getSession()")}`, SSR) }, `\`auth.getSession()\` at ${PAGE}:7`],
    ["a destructured auth", { [PAGE]: page(`${INLINE}const { auth } = supabase;\n  ${S("auth.getSession()")}`, SSR) }, `\`auth.getSession()\` at ${PAGE}:7`],
    ["a destructured getSession", { [PAGE]: page(`${INLINE}const { getSession } = supabase.auth;\n  ${S("getSession()")}`, SSR) }, `\`getSession()\` at ${PAGE}:7`],
    ["a destructured rename", { [PAGE]: page(`${INLINE}const { getSession: gs } = supabase.auth;\n  ${S("gs()")}`, SSR) }, `\`gs()\` at ${PAGE}:7`],
    ["a nested destructuring", { [PAGE]: page(`${INLINE}const { auth: { getSession } } = supabase;\n  ${S("getSession()")}`, SSR) }, `\`getSession()\` at ${PAGE}:7`],
    ["an element access on the client", { [PAGE]: page(INLINE + S(`supabase["auth"].getSession()`), SSR) }, `\`supabase[…].getSession()\` at ${PAGE}:6`],
    ["an element access for the method", { [PAGE]: page(INLINE + S(`supabase.auth["getSession"]()`), SSR) }, `\`supabase.auth[…]()\` at ${PAGE}:6`],
    ["an optional element access on an alias", { [PAGE]: page(`${INLINE}const auth = supabase.auth;\n  ${S(`auth?.["getSession"]()`)}`, SSR) }, `\`auth[…]()\` at ${PAGE}:7`],
    ["optional chaining on an alias", { [PAGE]: page(`${INLINE}const auth = supabase.auth;\n  ${S("auth?.getSession()")}`, SSR) }, `\`auth.getSession()\` at ${PAGE}:7`],
    ["a bound method", { [PAGE]: page(`${INLINE}const gs = supabase.auth.getSession.bind(supabase.auth);\n  ${S("gs()")}`, SSR) }, `\`gs()\` at ${PAGE}:7`],
    ["(await createClient()).auth", { ...FACTORY, [PAGE]: page(S("(await createClient()).auth.getSession()"), FIMP) }, `\`createClient(…).auth.getSession()\` at ${PAGE}:5`],
    ["a module-level destructured export", { "lib/sb.ts": `${SSR}\nconst sb = createServerClient("u", "k", { cookies: {} });\nexport const { getSession } = sb.auth;`, [PAGE]: page(S("getSession()"), `import { getSession } from "../../../lib/sb";`) }, `\`getSession()\` at ${PAGE}:5`],
    ["an auth re-exported through a barrel", { "lib/sb.ts": `${SSR}\nconst sb = createServerClient("u", "k", { cookies: {} });\nexport const auth = sb.auth;`, "lib/index.ts": `export { auth } from "./sb";`, [PAGE]: page(S("auth.getSession()"), `import { auth } from "../../../lib";`) }, `\`auth.getSession()\` at ${PAGE}:5`],
    ["an auth exported under another name", { "lib/sb.ts": `${SSR}\nconst sb = createServerClient("u", "k", { cookies: {} });\nconst a = sb.auth;\nexport { a as supaAuth };`, [PAGE]: page(S("supaAuth.getSession()"), `import { supaAuth } from "../../../lib/sb";`) }, `\`supaAuth.getSession()\` at ${PAGE}:5`],
    ["a factory two application functions deep", { "lib/supabase/server.ts": `${SSR}\nfunction build() { return createServerClient("u", "k", { cookies: {} }); }\nexport function createClient() { return build(); }`, [PAGE]: page(`const supabase = createClient();\n  ${S("supabase.auth.getSession()")}`, FIMP) }, `\`supabase.auth.getSession()\` at ${PAGE}:6`],
    ["a factory that returns the client or null", { "lib/supabase/server.ts": `${SSR}\nexport function createClient(x) { if (x) return createServerClient("u", "k", { cookies: {} }); return null; }`, [PAGE]: page(`const supabase = createClient(1);\n  ${S("supabase.auth.getSession()")}`, FIMP) }, `\`supabase.auth.getSession()\` at ${PAGE}:6`],
    ["a helper given the client as a parameter", viaHelper(HELPER), "`sb.auth.getSession()` at lib/authed.ts:1"],
    ["the client handed through two helpers", viaHelper(`async function inner(c) { const { data } = await c.auth.getSession(); return data.session; }\nexport async function getSessionOf(sb) { return inner(sb); }`), "`c.auth.getSession()` at lib/authed.ts:1"],
    ["a GoTrueClient of @supabase/auth-js", { [PAGE]: page(`const g = new GoTrueClient({});\n  ${S("g.getSession()")}`, `import { GoTrueClient } from "@supabase/auth-js";`) }, `\`g.getSession()\` at ${PAGE}:6`],
  ];

  it("reports a getSession it traces to a Supabase client through any spelling, and names the call in the finding", () => {
    for (const [name, extra, call] of TRACED) {
      const r = run(extra);
      expect.soft(r.census, name).toMatchObject({ privilegedRoutes: 1, selfAuthenticated: 0, selfAuthenticatedByName: 0, emitted: 1 });
      expect.soft(r.findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"))?.evidence, name).toContain(`reads the session with Supabase ${call}: auth.getSession() returns`);
    }
  });

  // GitLab #2355: a getSession inside a class method was reported with the generic "no check" words.
  it("names the getSession a class method makes, and keeps the generic words for a method that makes none", () => {
    const cls = (mod: string, body = `const { data } = await createServerClient("u", "k", { cookies: {} }).auth.getSession(); return data.session;`) => `${SSR}\nexport class Auth {\n  ${mod}async current() { ${body} }\n  ${mod}async outer() { return this.current(); }\n}`;
    const IMP = `import { Auth } from "../../../lib/auth";`;
    const use = (call: string, before = "") => page(`${before}const s = await ${call};\n  if (!s) notFound();`, IMP);
    const CALL = "`createServerClient(…).auth.getSession()` at lib/auth.ts:3";
    const rows: [string, Record<string, string>][] = [
      ["a static method", { "lib/auth.ts": cls("static "), [PAGE]: use("Auth.current()") }],
      ["a method on new Auth()", { "lib/auth.ts": cls(""), [PAGE]: use("new Auth().current()") }],
      ["a method on a local instance", { "lib/auth.ts": cls(""), [PAGE]: use("a.current()", "const a = new Auth();\n  ") }],
      ["a method on an instance another module exports", { "lib/auth.ts": `${cls("")}\nexport const authService = new Auth();`, [PAGE]: page("const s = await authService.current();\n  if (!s) notFound();", `import { authService } from "../../../lib/auth";`) }],
      ["a method that calls a sibling", { "lib/auth.ts": cls("static "), [PAGE]: use("Auth.outer()") }],
      ["a default-exported class", { "lib/auth.ts": `${cls("static ").replace("export class", "class")}\nexport default Auth;`, [PAGE]: use("Auth.current()").replace("{ Auth }", "Auth") }],
    ];
    for (const [name, extra] of rows) {
      const r = run(extra);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 0, emitted: 1 });
      expect.soft(r.findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"))?.evidence, name).toContain(`reads the session with Supabase ${CALL}: auth.getSession() returns`);
    }
    const none = run({ "lib/auth.ts": cls("static ", "return 1;"), [PAGE]: use("Auth.current()") });
    expect(none.findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"))?.evidence).toContain("makes no session/auth check whose outcome it uses");
    expect(none.census.emitted).toBe(1);
  });

  it("clears by name, and lists, a getSession it does not trace, as the scope row says", () => {
    const UNTRACED: [string, Record<string, string>, string][] = [
      ["a client from a module the scan does not hold", { [PAGE]: page(`const supabase = createRouteClient();\n  ${S("supabase.auth.getSession()")}`, `import { createRouteClient } from "../../../lib/missing";`) }, "supabase.auth.getSession"],
      ["a let alias", { [PAGE]: page(`${INLINE}let auth = supabase.auth;\n  ${S("auth.getSession()")}`, SSR) }, "auth.getSession"],
      ["a factory that can return another object", { "lib/supabase/server.ts": `${SSR}\nexport function createClient(x) { if (x) return createServerClient("u", "k", { cookies: {} }); return { auth: { getSession: async () => ({ data: { session: null } }) } }; }`, [PAGE]: page(`const supabase = createClient(1);\n  ${S("supabase.auth.getSession()")}`, FIMP) }, "supabase.auth.getSession"],
    ];
    for (const [name, extra, label] of UNTRACED) {
      const r = run(extra);
      expect.soft(r.census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1, emitted: 0 });
      expect.soft(scope(r), name).toContain(`matched by its name: \`${label}\` in ${PAGE}`);
      expect.soft(scope(r), name).toContain("a Supabase auth.getSession listed there is not a check either");
    }
  });

  it("keeps a verified read through the same spellings, and getSession beside a real check, as main judges them", () => {
    const U = (call: string) => `const { data: { user } } = await ${call};\n  if (!user) notFound();`;
    const byName: [string, Record<string, string>][] = [
      ["getUser through a local alias", { [PAGE]: page(`${INLINE}const auth = supabase.auth;\n  ${U("auth.getUser()")}`, SSR) }],
      ["getUser destructured", { [PAGE]: page(`${INLINE}const { getUser } = supabase.auth;\n  ${U("getUser()")}`, SSR) }],
      ["getUser in a helper given the client", { ...FACTORY, "lib/authed.ts": `export async function userOf(sb) { const { data } = await sb.auth.getUser(); return data.user; }`, [PAGE]: page(`const supabase = await createClient();\n  const user = await userOf(supabase);\n  if (!user) notFound();`, `${FIMP}\nimport { userOf } from "../../../lib/authed";`) }],
    ];
    for (const [name, extra] of byName) expect.soft(run(extra).census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 1, emitted: 0 });
    const cleared: [string, Record<string, string>][] = [
      ["an aliased getSession, then getUser", { [PAGE]: page(`${INLINE}const auth = supabase.auth;\n  const { data: { session } } = await auth.getSession();\n  ${U("supabase.auth.getUser()")}\n  if (!session) notFound();`, SSR) }],
      ["a helper's getSession on the client, then getUser", { ...viaHelper(HELPER), [PAGE]: page(`const supabase = await createClient();\n  const session = await getSessionOf(supabase);\n  ${U("supabase.auth.getUser()")}\n  if (!session) notFound();`, `${FIMP}\nimport { getSessionOf } from "../../../lib/authed";`) }],
    ];
    for (const [name, extra] of cleared) expect.soft(run(extra).census, name).toMatchObject({ selfAuthenticated: 1, selfAuthenticatedByName: 0, emitted: 0 });
  });

  // 366-R1-1: the finding a getSession-only route gets says what the route does, why it is no check,
  // and what to call instead; a route with no check at all keeps the text it had.
  it("tells a getSession-only route why its read is no check and what to call instead, and leaves a route with no check as it was", () => {
    const finding = (r: ReturnType<typeof analyzeMiddlewareSoleAuthz>) => r.findings.find((f) => f.id.startsWith("AUTH-mw-sole-authz-"));
    const session = finding(run(CLIENTS["createServerClient inline in the page"]!("getSession")));
    expect(session?.evidence).toContain(`This file runs a service-role (RLS-bypassing) query, ${GETSESSION_EVIDENCE("`supabase.auth.getSession()` at app/admin/users/page.tsx:6")}, so that middleware is the only authorization check this pass found between a caller and this data.`);
    expect(session?.evidence).not.toContain("and the code a request runs here makes no session/auth check");
    expect(session?.fix).toBe(GETSESSION_FIX("`supabase.auth.getSession()` at app/admin/users/page.tsx:6"));
    const none = finding(run({ [PAGE]: page("", "") }));
    expect(none?.evidence).toContain("This file runs a service-role (RLS-bypassing) query, and the code a request runs here makes no session/auth check whose outcome it uses, no throwing verifier call and no shared-secret comparison against request input, in its own body or in any helper this pass resolved, so that middleware is the only authorization check");
    expect(none?.evidence).not.toContain("getSession");
    expect(none?.fix).toBe("Re-check the caller in the route (or in a data-access function every caller goes through): read the session server-side and verify the role before the service-role query runs. Keep the middleware as the first layer, not the only one.");
  });
});

// The texts GitLab #2283 delivers, verbatim (the delivery test renders them into the client report).
const SCOPE_2283 =
  "Supabase auth.getSession is not a check: on the server it returns the session from the cookie without verifying it with Supabase Auth, so a forged or stale cookie passes. A getSession this pass traces to a client a Supabase package builds (directly; through a const alias or destructuring of the client or of its auth, in the function, the module or an import; through application functions that return the client; or through a helper parameter the route passes such a client), or to a GoTrueClient of @supabase/auth-js, clears no route, and a route whose only check it is is reported, with that call named in its finding (GitLab #2283). A getSession call this pass does not trace that way (on a client built in a module it does not read, through a let alias, or from a factory that can return another object, for example) clears a route only by its name and is listed in this row like any other such call; a Supabase auth.getSession listed there is not a check either, so confirm by hand that each such route verifies its caller with auth.getUser or auth.getClaims.";
const GETSESSION_EVIDENCE = (call: string) =>
  `and the code a request runs here reads the session with Supabase ${call}: auth.getSession() returns the session stored in the request's cookie without verifying it with Supabase Auth, so a forged or stale cookie passes it, and this pass does not count it as a check (GitLab #2283). It makes no other session/auth check whose outcome it uses, no throwing verifier call and no shared-secret comparison against request input, in its own body or in any helper this pass resolved`;
const GETSESSION_FIX = (call: string) =>
  `Verify the caller in the route (or in a data-access function every caller goes through) before the service-role query runs: replace Supabase ${call} with auth.getUser() or auth.getClaims(), which verify the session with Supabase Auth, and check the role on the verified user. Keep the middleware as the first layer, not the only one.`;

// GitLab #2204: a shared-secret check was recognized only as a `process.env.X` read compared with
// `===`/`!==` or `timingSafeEqual`. A T3 Env object's member is an environment secret too, and a
// comparison through an application helper counts when the helper's BODY compares its parameters
// (two helpers deep at most), never by the helper's name. inbox-zero's health, cron and crypto-compare
// shapes, read from apps/web at the corpus pin.
describe("a shared secret read from a T3 Env object or compared through an app helper (GitLab #2204)", () => {
  const ROUTE = "app/api/cron/route.ts";
  const T3 = withPackages({ "@t3-oss/env-nextjs": "0.13.11", "@t3-oss/env-core": "^0.13.0" });
  const ENV = `import { createEnv } from "@t3-oss/env-nextjs";\nimport { z } from "zod";\nconst parsedEnv = createEnv({ server: { HEALTH_API_KEY: z.string(), CRON_SECRET: z.string() }, experimental__runtimeEnv: {} });\nexport const env = parsedEnv;`;
  const COMPARE = `import { timingSafeEqual } from "node:crypto";
export function secureCompare(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  return secureCompareBuffers(Buffer.from(a), Buffer.from(b));
}
export function secureCompareBuffers(a, b) {
  if (!a || !b) return false;
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}`;
  const CRON = `import { env } from "../env";\nimport { secureCompare } from "./crypto-compare";\nexport function hasCronSecret(request) {\n  if (!env.CRON_SECRET) return false;\n  const authHeader = request.headers.get("authorization");\n  const valid = secureCompare(authHeader, \`Bearer \${env.CRON_SECRET}\`);\n  return valid;\n}`;
  const READ = `const { data } = await admin.from("jobs").select("id");`;
  const handler = (body: string, imports: string) => `import { admin } from "../../../lib/admin";\n${imports}\nexport const GET = async (request) => {\n  ${body}\n  ${READ}\n  return Response.json(data);\n};`;
  const HEALTH = handler(`const healthApiKey = request.headers.get("x-health-api-key");\n  const expectedKey = env.HEALTH_API_KEY;\n  if (!healthApiKey) return Response.json({ status: "ok" });\n  if (expectedKey && healthApiKey !== expectedKey) return Response.json({ error: "Unauthorized" }, { status: 401 });`, `import { env } from "../../../env";`);
  const CRON_ROUTE = handler(`if (!hasCronSecret(request)) return new Response("Unauthorized", { status: 401 });`, `import { hasCronSecret } from "../../../utils/cron";`);
  const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files({ "package.json": T3, ...extra }, MW_ALL));
  const row = (text: string) => `${ROUTE}:${text.split("\n").findIndex((l) => l.includes(READ)) + 1}`;

  it("clears inbox-zero's health check (env.HEALTH_API_KEY !== header) and cron check (secureCompare over timingSafeEqual)", () => {
    const shapes: Record<string, Record<string, string>> = {
      "health: env.HEALTH_API_KEY from createEnv (@t3-oss/env-nextjs) compared with a header": { "env.ts": ENV, [ROUTE]: HEALTH },
      "the same env from @t3-oss/env-core": { "env.ts": ENV.replace("@t3-oss/env-nextjs", "@t3-oss/env-core"), [ROUTE]: HEALTH },
      "cron: hasCronSecret -> secureCompare -> secureCompareBuffers -> timingSafeEqual": { "env.ts": ENV, "utils/crypto-compare.ts": COMPARE, "utils/cron.ts": CRON, [ROUTE]: CRON_ROUTE },
      "secureCompare called in the route against a process.env secret": { "utils/crypto-compare.ts": COMPARE, [ROUTE]: handler("if (!secureCompare(request.headers.get(\"authorization\"), `Bearer ${process.env.CRON_SECRET}`)) return new Response(\"no\", { status: 401 });", `import { secureCompare } from "../../../utils/crypto-compare";`) },
      "three compare helpers deep (MR !355 round 5: the chain is followed by binding, with no hop limit of its own)": { "utils/crypto-compare.ts": "import { timingSafeEqual } from \"node:crypto\";\nexport function c1(a, b) { return c2(a, b); }\nfunction c2(a, b) { return c3(a, b); }\nfunction c3(a, b) { return timingSafeEqual(a, b); }", [ROUTE]: handler("if (!c1(request.headers.get(\"authorization\"), process.env.CRON_SECRET)) return new Response(\"no\", { status: 401 });", `import { c1 } from "../../../utils/crypto-compare";`) },
      "an arrow helper comparing its parameters": { "utils/eq.ts": "export const same = (x, y) => x === y;", [ROUTE]: handler("if (!same(request.headers.get(\"x-key\"), process.env.API_KEY)) return new Response(\"no\", { status: 401 });", `import { same } from "../../../utils/eq";`) },
      "a secret destructured from process.env": { [ROUTE]: handler("const { CRON_SECRET } = process.env;\n  if (request.headers.get(\"authorization\") !== `Bearer ${CRON_SECRET}`) return new Response(\"no\", { status: 401 });", "") },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = run(extra);
      expect.soft(soleRows(r.findings), name).toEqual([]);
      expect.soft(r.census, name).toMatchObject({ covered: 1, selfAuthenticated: 1, selfAuthenticatedByName: 0 });
    }
  });

  it("does not credit a helper by its name, a comparison that checks no secret, or a chain that ends in none", () => {
    const named = (body: string) => ({ "utils/crypto-compare.ts": `export function secureCompare(a, b) { ${body} }`, [ROUTE]: handler("if (!secureCompare(request.headers.get(\"authorization\"), `Bearer ${process.env.CRON_SECRET}`)) return new Response(\"no\", { status: 401 });", `import { secureCompare } from "../../../utils/crypto-compare";`) });
    const shapes: Record<string, Record<string, string>> = {
      "a secureCompare whose body compares nothing": named("return Boolean(a) && Boolean(b);"),
      "a secureCompare comparing only lengths": named("return a.length === b.length;"),
      "a secureCompare comparing only types": named("return typeof a === typeof b;"),
      "a secureCompare comparing one parameter with a constant": named("return a === \"Bearer x\" && b !== undefined;"),
      "a secureCompare that logs the comparison and returns true": named("console.log(a === b); return true;"),
      "three helpers deep, the last comparing lengths": { "utils/crypto-compare.ts": "export function c1(a, b) { return c2(a, b); }\nfunction c2(a, b) { return c3(a, b); }\nfunction c3(a, b) { return a.length === b.length; }", [ROUTE]: handler("if (!c1(request.headers.get(\"authorization\"), process.env.CRON_SECRET)) return new Response(\"no\", { status: 401 });", `import { c1 } from "../../../utils/crypto-compare";`) },
      "a real comparer whose result is discarded": { "utils/crypto-compare.ts": COMPARE, [ROUTE]: handler("secureCompare(request.headers.get(\"authorization\"), process.env.CRON_SECRET);", `import { secureCompare } from "../../../utils/crypto-compare";`) },
      "a T3 env value compared with another env value, not request input": { "env.ts": ENV, [ROUTE]: handler("if (env.CRON_SECRET !== env.HEALTH_API_KEY) return new Response(\"no\", { status: 401 });", `import { env } from "../../../env";`) },
      "an app object named env that createEnv did not build": { "env.ts": "export const env = { HEALTH_API_KEY: \"literal\" };", [ROUTE]: HEALTH },
    };
    for (const [name, extra] of Object.entries(shapes)) {
      const r = run(extra);
      expect.soft(soleRows(r.findings), name).toEqual([row(extra[ROUTE] ?? "")]);
      expect.soft(r.census, name).toMatchObject({ covered: 1, selfAuthenticated: 0, emitted: 1 });
    }
  });
});

// MR !355 round 2 (355-S1-1, 355-R1-2, 355-S1-2, 355-R1-3, 355-S1-3) and GitLab #2279. Every row
// below is one the reviewers measured clearing at the round-1 head (or on main), each beside the
// nearest real check of the caller through the same shape, which must still clear.
describe("a secret check credits only request input against a named, non-public secret, with an outcome that decides (GitLab #2279, MR !355 round 2)", () => {
  const ROUTE = "app/api/report/route.ts";
  const PKG = withPackages({ "@t3-oss/env-nextjs": "0.13.11" });
  const ENV = `import { createEnv } from "@t3-oss/env-nextjs";\nimport { z } from "zod";\nexport const env = createEnv({ server: { PRO_PRODUCT_ID: z.string(), CRON_SECRET: z.string() }, client: { NEXT_PUBLIC_APP_URL: z.string() }, experimental__runtimeEnv: {} });`;
  const READ = `const { data } = await admin.from("reports").select("*");`;
  const route = (check: string, imports = "") => `import { admin } from "../../../lib/admin";\n${imports}\nexport async function GET(req) {\n  const { data: plan } = await admin.from("plans").select("product_id").single();\n  ${check}\n  ${READ}\n  return Response.json(data);\n}`;
  const run = (extra: Record<string, string>) => analyzeMiddlewareSoleAuthz(files({ "package.json": PKG, ...extra }, MW_ALL));
  const HEADER = `req.headers.get("authorization")`;
  const TIER = `import { isPro } from "../../../lib/tier";`;
  const SAME = `export const same = (a, b) => a === b;`;
  const COMPARE = `import { timingSafeEqual } from "node:crypto";\nexport function secureCompare(a, b) {\n  if (typeof a !== "string" || typeof b !== "string") return false;\n  return secureCompareBuffers(Buffer.from(a), Buffer.from(b));\n}\nexport function secureCompareBuffers(a, b) {\n  if (a.length !== b.length) return false;\n  return timingSafeEqual(a, b);\n}`;
  const CHECK = `import { check } from "../../../lib/chk";`;
  const DENY = `return new Response("no", { status: 401 });`;
  // [reports, clears]: the shape that compares no caller value, or whose outcome does not deny, and its twin.
  const pairs: Record<string, [Record<string, string>, Record<string, string>]> = {
    "#2279: helper param === process.env.X, called with a DB value / with the header": [
      { "lib/tier.ts": `export function isPro(productId) { return productId === process.env.PRO_PRODUCT_ID; }`, [ROUTE]: route(`if (!isPro(plan.product_id)) return Response.json({ tier: "free" });`, TIER) },
      { "lib/tier.ts": `export function isPro(productId) { return productId === process.env.PRO_PRODUCT_ID; }`, [ROUTE]: route(`if (!isPro(${HEADER})) ${DENY}`, TIER) },
    ],
    "#2279: the same helper called with a literal": [
      { "lib/tier.ts": `export function isPro(productId) { return productId === process.env.PRO_PRODUCT_ID; }`, [ROUTE]: route(`if (!isPro("prod_1")) return Response.json({ tier: "free" });`, TIER) },
      { "lib/tier.ts": `export function isPro(productId) { return productId === process.env.PRO_PRODUCT_ID; }`, [ROUTE]: route(`if (!isPro(req.headers.get("x-plan"))) ${DENY}`, TIER) },
    ],
    "W1 helper param === T3 env.X, DB value / header": [
      { "env.ts": ENV, "lib/tier.ts": `import { env } from "../env";\nexport function isPro(productId) { return productId === env.PRO_PRODUCT_ID; }`, [ROUTE]: route(`if (!isPro(plan.product_id)) return Response.json({ tier: "free" });`, TIER) },
      { "env.ts": ENV, "lib/tier.ts": `import { env } from "../env";\nexport function isPro(productId) { return productId === env.CRON_SECRET; }`, [ROUTE]: route(`if (!isPro(${HEADER})) ${DENY}`, TIER) },
    ],
    "W2 helper param === a name destructured from process.env, literal / header": [
      { "lib/tier.ts": `const { PRO_PRODUCT_ID } = process.env;\nexport function isPro(productId) { return productId === PRO_PRODUCT_ID; }`, [ROUTE]: route(`if (!isPro("prod_1")) return Response.json({ tier: "free" });`, TIER) },
      { "lib/tier.ts": `const { CRON_SECRET } = process.env;\nexport function isPro(productId) { return productId === CRON_SECRET; }`, [ROUTE]: route(`if (!isPro(${HEADER})) ${DENY}`, TIER) },
    ],
    "W3 helper -> same(param, process.env.X), literal / header": [
      { "lib/eq.ts": SAME, "lib/tier.ts": `import { same } from "./eq";\nexport function isPro(productId) { return same(productId, process.env.PRO_PRODUCT_ID); }`, [ROUTE]: route(`if (!isPro("prod_1")) return Response.json({ tier: "free" });`, TIER) },
      { "lib/eq.ts": SAME, "lib/tier.ts": `import { same } from "./eq";\nexport function isPro(productId) { return same(productId, process.env.CRON_SECRET); }`, [ROUTE]: route(`if (!isPro(${HEADER})) ${DENY}`, TIER) },
    ],
    "helper -> secureCompare(param, process.env.X), literal / header": [
      { "lib/crypto-compare.ts": COMPARE, "lib/tier.ts": `import { secureCompare } from "./crypto-compare";\nexport function isPro(id) { return secureCompare(id, process.env.PRO_PRODUCT_ID); }`, [ROUTE]: route(`if (!isPro("prod_1")) return Response.json({ tier: "free" });`, TIER) },
      { "lib/crypto-compare.ts": COMPARE, "lib/tier.ts": `import { secureCompare } from "./crypto-compare";\nexport function isPro(id) { return secureCompare(id, process.env.CRON_SECRET); }`, [ROUTE]: route(`if (!isPro(${HEADER})) ${DENY}`, TIER) },
    ],
    "W4 route: same(dbValue, env) / same(header, env)": [
      { "lib/eq.ts": SAME, [ROUTE]: route(`if (!same(plan.product_id, process.env.PRO_PRODUCT_ID)) return Response.json({ tier: "free" });`, `import { same } from "../../../lib/eq";`) },
      { "lib/eq.ts": SAME, [ROUTE]: route(`if (!same(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, `import { same } from "../../../lib/eq";`) },
    ],
    "W6 a parameter that only indexes the compared value / one that is compared": [
      { "lib/eq.ts": `const PLANS = { pro: "p" };\nexport function planIs(name, key) { return name === PLANS[key]; }`, [ROUTE]: route(`if (!planIs(req.nextUrl.searchParams.get("plan"), process.env.DEFAULT_PLAN)) ${DENY}`, `import { planIs } from "../../../lib/eq";`) },
      { "lib/eq.ts": `export function planIs(name, key) { return name.trim() === \`\${key}\`; }`, [ROUTE]: route(`if (!planIs(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, `import { planIs } from "../../../lib/eq";`) },
    ],
    "a wrapper whose returned handler checks: a DB value / the request it receives": [
      { "lib/wrap.ts": `import { same } from "./eq";\nexport function withKey(handler) { return async (request) => { const { data } = await (globalThis.db).get(); if (!same(data.key, process.env.CRON_SECRET)) return new Response("no", { status: 401 }); return handler(request); }; }`, "lib/eq.ts": SAME, [ROUTE]: `import { admin } from "../../../lib/admin";\nimport { withKey } from "../../../lib/wrap";\nexport const GET = withKey(async () => {\n  ${READ}\n  return Response.json(data);\n});` },
      { "lib/wrap.ts": `import { same } from "./eq";\nexport function withKey(handler) { return async (request) => { if (!same(request.headers.get("x-api-key"), process.env.CRON_SECRET)) return new Response("no", { status: 401 }); return handler(request); }; }`, "lib/eq.ts": SAME, [ROUTE]: `import { admin } from "../../../lib/admin";\nimport { withKey } from "../../../lib/wrap";\nexport const GET = withKey(async () => {\n  ${READ}\n  return Response.json(data);\n});` },
    ],
    "E1 parseConfig(process.env).region / a named process.env value": [
      { [ROUTE]: route(`if (req.headers.get("x-region") !== config.region) return new Response("wrong region", { status: 400 });`, `const parseConfig = (e) => ({ region: e.REGION ?? "us" });\nconst config = parseConfig(process.env);`) },
      { [ROUTE]: route(`if (req.headers.get("x-region-key") !== config.key) ${DENY}`, `const config = { key: process.env.REGION_KEY };`) },
    ],
    "N1 T3 env.NEXT_PUBLIC_APP_URL / T3 env.CRON_SECRET": [
      { "env.ts": ENV, [ROUTE]: route(`if (req.headers.get("origin") !== env.NEXT_PUBLIC_APP_URL) return new Response("no", { status: 403 });`, `import { env } from "../../../env";`) },
      { "env.ts": ENV, [ROUTE]: route(`if (${HEADER} !== env.CRON_SECRET) ${DENY}`, `import { env } from "../../../env";`) },
    ],
    "N1-main process.env.NEXT_PUBLIC_APP_URL / a secret destructured from process.env": [
      { [ROUTE]: route(`if (req.headers.get("origin") !== process.env.NEXT_PUBLIC_APP_URL) return new Response("no", { status: 403 });`) },
      { [ROUTE]: route(`const { CRON_SECRET } = process.env;\n  if (${HEADER} !== CRON_SECRET) ${DENY}`) },
    ],
    "D1 helper: if (a !== b) console.warn(); return true / if (a !== b) return false; return true": [
      { "lib/chk.ts": `export function check(a, b) { if (a !== b) console.warn("mismatch"); return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { if (a !== b) return false; return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "D2 helper: const ok = a === b; if (ok) log; return true / if (!ok) return false": [
      { "lib/chk.ts": `export function check(a, b) { const ok = a === b; if (ok) console.log("ok"); return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { const ok = a === b; if (!ok) return false; return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "D2b helper: if (a !== b) return true; return true (same end) / throw": [
      { "lib/chk.ts": `export function check(a, b) { if (a !== b) return true; return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { if (a !== b) throw new Error("401"); return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "D5 helper: return a === b || true / return !!a && a === b": [
      { "lib/chk.ts": `export function check(a, b) { return a === b || true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { return !!a && a === b; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "D3 route: console.log(same(header, env)) / if (!same(header, env)) deny": [
      { "lib/eq.ts": SAME, [ROUTE]: route(`console.log(same(${HEADER}, process.env.CRON_SECRET));`, `import { same } from "../../../lib/eq";`) },
      { "lib/eq.ts": SAME, [ROUTE]: route(`if (!same(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, `import { same } from "../../../lib/eq";`) },
    ],
    "D3-main route: console.log(header === env) / if (header !== env) deny": [
      { [ROUTE]: route(`console.log(${HEADER} === process.env.CRON_SECRET);`) },
      { [ROUTE]: route(`if (${HEADER} !== process.env.CRON_SECRET) ${DENY}`) },
    ],
    "D4 route: const ok = same(header, env) never read / read in the deny": [
      { "lib/eq.ts": SAME, [ROUTE]: route(`const ok = same(${HEADER}, process.env.CRON_SECRET);`, `import { same } from "../../../lib/eq";`) },
      { "lib/eq.ts": SAME, [ROUTE]: route(`const ok = same(${HEADER}, process.env.CRON_SECRET);\n  if (!ok) ${DENY}`, `import { same } from "../../../lib/eq";`) },
    ],
    "a timingSafeEqual whose result only logs / denies": [
      { [ROUTE]: route(`console.log(timingSafeEqual(Buffer.from(${HEADER}), Buffer.from(process.env.CRON_SECRET)));`, `import { timingSafeEqual } from "node:crypto";`) },
      { [ROUTE]: route(`if (!timingSafeEqual(Buffer.from(${HEADER}), Buffer.from(process.env.CRON_SECRET))) ${DENY}`, `import { timingSafeEqual } from "node:crypto";`) },
    ],
  };

  // GitLab #2279 criterion 2: inbox-zero's internal-API check, through the wrapper that returns the
  // handler (apps/web/utils/qstash.ts, utils/internal-api.ts at the corpus pin), stays cleared; the same
  // wrapper checking a stored key instead of the request's reports.
  it("keeps inbox-zero's withQstashOrInternal -> isValidInternalApiKey(request.headers) cleared (GitLab #2279)", () => {
    const internal = (arg: string) => `import { env } from "../env";\nimport { secureCompare } from "./crypto-compare";\nexport const isValidInternalApiKey = (headers, logger) => {\n  if (!env.CRON_SECRET) { logger.error("No internal API key set"); return false; }\n  const apiKey = ${arg};\n  const isValid = secureCompare(apiKey, env.CRON_SECRET);\n  if (!isValid) logger.error("Invalid API key");\n  return isValid;\n};`;
    const QSTASH = `import { isValidInternalApiKey } from "./internal-api";\nexport function withQstashOrInternal(handler) {\n  return async (request, context) => {\n    if (request.headers.has("x-api-key") && isValidInternalApiKey(request.headers, request.logger)) return handler(request, context);\n    if (!isValidInternalApiKey(request.headers, request.logger)) return new Response("Unauthorized", { status: 401 });\n    return handler(request, context);\n  };\n}`;
    const R = `import { admin } from "../../../lib/admin";\nimport { withQstashOrInternal } from "../../../utils/qstash";\nexport const POST = withQstashOrInternal(async (request) => {\n  ${READ}\n  return Response.json(data);\n});`;
    const shape = (arg: string) => ({ "env.ts": ENV, "utils/crypto-compare.ts": COMPARE, "utils/internal-api.ts": internal(arg), "utils/qstash.ts": QSTASH, [ROUTE]: R });
    expect(run(shape(`headers.get("x-api-key")`)).census).toMatchObject({ covered: 1, selfAuthenticated: 1, selfAuthenticatedByName: 0, emitted: 0 });
    expect(run(shape(`globalThis.storedKey`)).census).toMatchObject({ covered: 1, selfAuthenticated: 0, emitted: 1 });
  });

  // MR !355 round 3: the must-decide rule credits the deciding shapes main credited (355-R2-1) and still
  // refuses the ones that do not decide (355-S1-3); a helper's input binds through the caller's own
  // scope (355-R2-2); a returned function's parameters are input only for the exported handler
  // (355-R2-3). Each pair is [the unsafe sibling that reports, the real check that clears].
  const CRON = `import { isCron } from "../../../lib/cron";`;
  const TSE = `import { timingSafeEqual } from "node:crypto";`;
  const VERIFY = `const expected = Buffer.from(process.env.CRON_SECRET ?? "");\n  const given = Buffer.from(req.headers.get("x-signature") ?? "");\n  let valid = false;\n  try {\n    valid = timingSafeEqual(given, expected);\n  } catch {\n    valid = false;\n  }`;
  const twoHandlers = (value: string) => `import { admin } from "../../../lib/admin";\n${CRON}\nexport async function GET(request) {\n  const authHeader = ${value};\n  if (!isCron(authHeader)) ${DENY}\n  ${READ}\n  return Response.json(data);\n}\nexport async function POST(request) {\n  const authHeader = ${value};\n  if (!isCron(authHeader)) ${DENY}\n  return Response.json({});\n}`;
  const FACTORY = `export function makeGuard() { return (value) => value === process.env.CRON_SECRET; }`;
  const GUARD_WRAP = (arg: string) => `import { admin } from "./admin";\nexport function withGuard(guard, h) { return async (req) => { if (!guard(${arg})) return new Response("no", { status: 401 }); return h(req); }; }`;
  const WRAPPED = (wrapper: string, factory: string, file: string) => `import { admin } from "../../../lib/admin";\nimport { ${factory} } from "../../../lib/${file === "log" && factory === "makeLogger" ? "log" : "guard"}";\nimport { ${wrapper} } from "../../../lib/wrap";\nexport const GET = ${wrapper}(${factory}(), async (req) => {\n  ${READ}\n  return Response.json(data);\n});`;
  const round3: typeof pairs = {
    "R2-1 D1 webhook: valid = timingSafeEqual(…) in a try, never read / read in the deny": [
      { [ROUTE]: route(VERIFY, TSE) },
      { [ROUTE]: route(`${VERIFY}\n  if (!valid) ${DENY}`, TSE) },
    ],
    "R2-1 D2b a local read in a ?: whose results match / differ": [
      { "lib/chk.ts": `export function check(req) { const ok = req.headers.get("a") === process.env.CRON_SECRET; return ok ? true : true; }`, [ROUTE]: route(`if (!check(req)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(req) { const ok = req.headers.get("a") === process.env.CRON_SECRET; return ok ? true : false; }`, [ROUTE]: route(`if (!check(req)) ${DENY}`, CHECK) },
    ],
    "R2-1 D3 ok || throw: a throw swallowed in its own try / a throw that leaves": [
      { [ROUTE]: route(`const ok = ${HEADER} === process.env.CRON_SECRET;\n  ok || (() => { try { throw new Error("no"); } catch { return; } })();`) },
      { [ROUTE]: route(`const ok = ${HEADER} === process.env.CRON_SECRET;\n  ok || (() => { throw new Error("no"); })();`) },
    ],
    "R2-1 D4 console.assert (does not throw) / assert": [
      { [ROUTE]: route(`console.assert(${HEADER} === process.env.CRON_SECRET);`) },
      { [ROUTE]: route(`assert(${HEADER} === process.env.CRON_SECRET);`, `import assert from "node:assert";`) },
    ],
    "R2-1 D5 key rotation: k === A || true / k === A || k === B": [
      { "lib/key.ts": `export function validKey(k) { return k === process.env.API_KEY || true; }`, [ROUTE]: route(`if (!validKey(${HEADER})) ${DENY}`, `import { validKey } from "../../../lib/key";`) },
      { "lib/key.ts": `export function validKey(k) { return k === process.env.API_KEY || k === process.env.API_KEY_OLD; }`, [ROUTE]: route(`if (!validKey(${HEADER})) ${DENY}`, `import { validKey } from "../../../lib/key";`) },
    ],
    "R2-2 GET and POST each declare authHeader: from a stored value / from the request": [
      { "lib/cron.ts": `export function isCron(h) { return h === \`Bearer \${process.env.CRON_SECRET}\`; }`, [ROUTE]: twoHandlers(`globalThis.storedHeader`) },
      { "lib/cron.ts": `export function isCron(h) { return h === \`Bearer \${process.env.CRON_SECRET}\`; }`, [ROUTE]: twoHandlers(`request.headers.get("authorization")`) },
    ],
    "R2-3 a factory's comparer the route calls with a constant / a wrapper the route exports": [
      { "lib/guard.ts": `export function makeGuard() { return (value) => value === process.env.PRO_PRODUCT_ID; }`, [ROUTE]: route(`const isPro = makeGuard();\n  if (!isPro("prod_1")) ${DENY}`, `import { makeGuard } from "../../../lib/guard";`) },
      pairs["a wrapper whose returned handler checks: a DB value / the request it receives"]![1],
    ],
    "S1-3 R1 a throw swallowed by the helper's own try / a throw that leaves": [
      { "lib/chk.ts": `export function check(a, b) { try { if (a !== b) throw new Error("no"); } catch (e) { console.warn(e); } return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { try { if (a !== b) throw new Error("no"); } catch (e) { console.warn(e); throw e; } return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "S1-3 R2 both branches return the same / different values": [
      { "lib/chk.ts": `export function check(a, b) { if (a === b) { return true; } else { return true; } }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { if (a === b) { return true; } else { return false; } }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "S1-3 R9 return await ok() vs return ok() / return false vs return ok()": [
      { "lib/chk.ts": `async function ok() { return true; }\nexport async function check(a, b) { if (a !== b) return await ok(); return ok(); }`, [ROUTE]: route(`if (!(await check(${HEADER}, process.env.CRON_SECRET))) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export async function check(a, b) { if (a !== b) return false; return true; }`, [ROUTE]: route(`if (!(await check(${HEADER}, process.env.CRON_SECRET))) ${DENY}`, CHECK) },
    ],
    "S1-3 R10 a branch return with no final return / with one": [
      { "lib/chk.ts": `export function check(a, b) { if (a !== b) { console.warn("mismatch"); return true; } }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
      { "lib/chk.ts": `export function check(a, b) { if (a !== b) { console.warn("mismatch"); return false; } return true; }`, [ROUTE]: route(`if (!check(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, CHECK) },
    ],
    "E2 T3 env.APP_URL (configuration) / T3 env.CRON_SECRET (credential)": [
      { "env.ts": ENV.replace("CRON_SECRET: z.string()", "CRON_SECRET: z.string(), APP_URL: z.string()"), [ROUTE]: route(`if (req.headers.get("origin") !== env.APP_URL) ${DENY}`, `import { env } from "../../../env";`) },
      { "env.ts": ENV, [ROUTE]: route(`if (${HEADER} !== env.CRON_SECRET) ${DENY}`, `import { env } from "../../../env";`) },
    ],
    "E4 a destructured secret with a default, compared loosely / without a default": [
      { [ROUTE]: route(`const { CRON_SECRET = undefined } = process.env;\n  if (${HEADER} != CRON_SECRET) ${DENY}`) },
      { [ROUTE]: route(`const { CRON_SECRET } = process.env;\n  if (${HEADER} !== CRON_SECRET) ${DENY}`) },
    ],
    "B1 a compare helper only on POST / on every request": [
      { "lib/eq.ts": SAME, [ROUTE]: route(`if (req.method === "POST" && !same(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, `import { same } from "../../../lib/eq";`) },
      { "lib/eq.ts": SAME, [ROUTE]: route(`if (!${HEADER} || !same(${HEADER}, process.env.CRON_SECRET)) ${DENY}`, `import { same } from "../../../lib/eq";`) },
    ],
    // Round 4 (355-S1-1, security probes sr3 N4, sr3b N4b, N4c): a factory's returned function passed
    // to the exported wrapper is input-bound only when the wrapper calls it with the request.
    "R4 N4b a factory's comparer passed to the exported wrapper, never called / called with the request": [
      { "lib/guard.ts": FACTORY, "lib/wrap.ts": `export function withGuard(guard, h) { return async (req) => h(req); }`, [ROUTE]: WRAPPED("withGuard", "makeGuard", "guard") },
      { "lib/guard.ts": FACTORY, "lib/wrap.ts": GUARD_WRAP("req.headers.get(\"x-api-key\")"), [ROUTE]: WRAPPED("withGuard", "makeGuard", "guard") },
    ],
    "R4 N4 the same comparer called by the wrapper with a stored value / with the request": [
      { "lib/guard.ts": FACTORY, "lib/wrap.ts": GUARD_WRAP("(await admin.from(\"plans\").select(\"id\").single()).data.id"), [ROUTE]: WRAPPED("withGuard", "makeGuard", "guard") },
      { "lib/guard.ts": FACTORY, "lib/wrap.ts": GUARD_WRAP("req.headers.get(\"x-api-key\")"), [ROUTE]: WRAPPED("withGuard", "makeGuard", "guard") },
    ],
    "R4 N4c a logger factory passed to a wrapper that never calls it / a key check through two wrappers": [
      { "lib/log.ts": `export function makeLogger() { return (level) => level === process.env.LOG_LEVEL; }`, "lib/wrap.ts": `export function withLog(log, h) { return async (req) => h(req); }`, [ROUTE]: WRAPPED("withLog", "makeLogger", "log") },
      { "lib/guard.ts": FACTORY, "lib/wrap.ts": `${GUARD_WRAP("req.headers.get(\"x-api-key\")")}\nexport function withLog(log, h) { return withMiddleware(log, h); }\nfunction withMiddleware(g, h) { return async (req, context) => { const enhanced = req; if (!g(enhanced.headers.get("x-api-key"))) return new Response("no", { status: 401 }); return h(enhanced, context); }; }`, [ROUTE]: WRAPPED("withLog", "makeGuard", "guard") },
    ],
    "S1-3 R5 route-level throw swallowed by a try / a throw that leaves": [
      { [ROUTE]: route(`try {\n    if (${HEADER} !== process.env.CRON_SECRET) throw new Error("no");\n  } catch (e) {\n    console.warn(e);\n  }`) },
      { [ROUTE]: route(`if (${HEADER} !== process.env.CRON_SECRET) throw new Error("no");`) },
    ],
  };

  // Round 3: in the route's own code an early return denies even when the handler has no final
  // `return` (a Pages Router handler ends with `res.json(…)`): calibration's N-CRON-SECRET shape.
  it("clears a Pages Router handler that returns 401 early with no final return; reports one that only sets the status", () => {
    const pagesRoute = (check: string) => `import { admin } from "../../../lib/admin";\nexport default async function handler(req, res) {\n  if (req.headers.authorization !== \`Bearer \${process.env.CRON_SECRET}\`) {\n    ${check}\n  }\n  const { data } = await admin.from("invoices").select("amount_cents");\n  res.json({ total: data.length });\n}`;
    expect(run({ "pages/api/cron/rollup.js": pagesRoute("return res.status(401).end();") }).census).toMatchObject({ covered: 1, selfAuthenticated: 1, emitted: 0 });
    expect(run({ "pages/api/cron/rollup.js": pagesRoute("res.status(401);") }).census).toMatchObject({ covered: 1, selfAuthenticated: 0, emitted: 1 });
  });

  for (const [name, [reports, clears]] of Object.entries({ ...pairs, ...round3 })) {
    it(`${name}: the first reports, its twin clears`, () => {
      const bad = run(reports);
      expect(soleRows(bad.findings), "reports").toEqual([`${ROUTE}:${(reports[ROUTE] ?? "").split("\n").findIndex((l) => l.includes("admin.from(")) + 1}`]);
      expect(bad.census, "reports").toMatchObject({ covered: 1, selfAuthenticated: 0, emitted: 1 });
      const good = run(clears);
      expect(soleRows(good.findings), "clears").toEqual([]);
      expect(good.census, "clears").toMatchObject({ covered: 1, selfAuthenticated: 1, selfAuthenticatedByName: 0 });
    });
  }
});

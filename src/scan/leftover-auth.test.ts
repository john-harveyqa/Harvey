import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { collectPathAliases } from "../detectors/app-router.js";
import { parseFresh, withSourceParseCache } from "../detectors/common.js";
import { authModuleCheck, classifyLeftoverAuth } from "./leftover-auth.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { MECHANICAL_DETECTORS } from "./mechanical-detector-registry.js";
import { EXPORT_FORMS } from "../cli/export-forms-test-support.js";

vi.mock("../detectors/common.js", async (original) => (await import("../cli/shared-tree-test-support.js")).onSharedTree(await original()));

describe("classifyLeftoverAuth", () => {
  it("flags a TODO: auth comment", () => {
    const findings = classifyLeftoverAuth({ path: "lib/x.ts", content: "// TODO: auth\nexport function f() {}" });
    expect(findings.some((f) => f.taxonomy === "Leftover-auth grep")).toBe(true);
  });

  it("flags if (true) guards", () => {
    const findings = classifyLeftoverAuth({ path: "lib/y.ts", content: "if (true) { return next(); }" });
    expect(findings.some((f) => f.title.includes("if (true)"))).toBe(true);
  });

  it("flags a hardcoded isAdmin = true", () => {
    const findings = classifyLeftoverAuth({ path: "lib/z.ts", content: "const isAdmin = true;" });
    expect(findings.some((f) => f.title.includes("isAdmin"))).toBe(true);
  });

  it("flags bypassAuth references", () => {
    const findings = classifyLeftoverAuth({ path: "lib/w.ts", content: "if (bypassAuth) return;" });
    expect(findings.some((f) => f.title.includes("bypassAuth"))).toBe(true);
  });

  it("returns no findings for clean, unrelated source", () => {
    expect(classifyLeftoverAuth({ path: "lib/clean.ts", content: "export const add = (a: number, b: number) => a + b;" })).toEqual([]);
  });

  it("flags an admin route file with no auth-call hint", () => {
    const findings = classifyLeftoverAuth({ path: "app/api/admin/users/route.ts", content: "export async function GET() { return Response.json(await db.users.findMany()); }" });
    expect(findings.some((f) => f.taxonomy === "Unauthenticated debug/admin route")).toBe(true);
  });

  it("does not flag an admin route file that does call an auth check", () => {
    const findings = classifyLeftoverAuth({
      path: "app/api/admin/users/route.ts",
      content: "export async function GET() { const session = await getServerSession(); if (!session) return unauthorized(); return Response.json(await db.users.findMany()); }",
    });
    expect(findings.some((f) => f.taxonomy === "Unauthenticated debug/admin route")).toBe(false);
  });

  it("does not flag a non-sensitive route path even with no auth hint", () => {
    const findings = classifyLeftoverAuth({ path: "app/api/products/route.ts", content: "export async function GET() { return Response.json([]); }" });
    expect(findings.some((f) => f.taxonomy === "Unauthenticated debug/admin route")).toBe(false);
  });

  it("flags a login route file with no rate-limiter hint", () => {
    const findings = classifyLeftoverAuth({ path: "pages/api/auth/login.js", content: "export default async function handler(req, res) { res.json({ ok: true }); }" });
    expect(findings.some((f) => f.taxonomy === "Missing rate limit on auth endpoint")).toBe(true);
  });

  it("does not flag a login route file that calls a rate limiter", () => {
    const findings = classifyLeftoverAuth({
      path: "pages/api/auth/login.js",
      content: "export default async function handler(req, res) { const ok = await rateLimit(req); if (!ok) return res.status(429).end(); res.json({ ok: true }); }",
    });
    expect(findings.some((f) => f.taxonomy === "Missing rate limit on auth endpoint")).toBe(false);
  });

  it("does not flag a non-auth route path for missing rate limiting", () => {
    const findings = classifyLeftoverAuth({ path: "pages/api/products/list.js", content: "export default async function handler(req, res) { res.json([]); }" });
    expect(findings.some((f) => f.taxonomy === "Missing rate limit on auth endpoint")).toBe(false);
  });

  it("all findings from a single file get distinct ids", () => {
    const findings = classifyLeftoverAuth({ path: "lib/multi.ts", content: "// TODO: auth\nif (true) {}\nconst isAdmin = true;\nbypassAuth();" });
    const ids = findings.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  // --- B14 app-logic heuristics (all review tier) ---
  const has = (fs: ReturnType<typeof classifyLeftoverAuth>, tax: string) => fs.some((f) => f.taxonomy === tax);

  it("flags an authz decision made from a client-controlled header, not a session role", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/p.js", content: "if (req.headers['x-role'] === 'admin') grant();" }), "Authz decision from client-controlled input")).toBe(true);
    expect(has(classifyLeftoverAuth({ path: "pages/api/p.js", content: "if (user.app_metadata.role === 'admin') grant();" }), "Authz decision from client-controlled input")).toBe(false);
  });

  it("flags a payment amount taken from the request, not recomputed from the DB", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/c.js", content: "stripe.paymentIntents.create({ amount: req.body.amount });" }), "Client-supplied payment amount trusted by server")).toBe(true);
    expect(has(classifyLeftoverAuth({ path: "pages/api/c.js", content: "stripe.paymentIntents.create({ amount: price * req.body.qty });" }), "Client-supplied payment amount trusted by server")).toBe(false);
  });

  it("flags a password/secret written to the console, not an outcome-only log", () => {
    expect(has(classifyLeftoverAuth({ path: "lib/a.js", content: "console.log('login', { email, password });" }), "Sensitive value logged to console")).toBe(true);
    expect(has(classifyLeftoverAuth({ path: "lib/a.js", content: "console.log('login', { email, success });" }), "Sensitive value logged to console")).toBe(false);
  });

  it("flags a storage upload with no size/MIME limit, and clears one that is guarded", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/u.js", content: "await sb.storage.from('x').upload(name, buf);" }), "Upload to storage with no size/MIME limit")).toBe(true);
    expect(has(classifyLeftoverAuth({ path: "pages/api/u.js", content: "if (len > MAX_SIZE) return; await sb.storage.from('x').upload(name, buf, { contentType });" }), "Upload to storage with no size/MIME limit")).toBe(false);
  });

  it("flags a webhook route doing a privileged write with no signature check", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/webhooks/in.js", content: "await admin.from('t').update({ x: req.body.x });" }), "Inbound webhook with no signature verification")).toBe(true);
  });

  it("does not flag a webhook route that verifies an HMAC signature first", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/webhooks/in.js", content: "const e = stripe.webhooks.constructEvent(b, sig, secret); await admin.from('t').update({ x: 1 });" }), "Inbound webhook with no signature verification")).toBe(false);
  });

  it("does not flag a non-webhook admin-write route as a missing-signature webhook", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/settings/delete.js", content: "await admin.from('settings').delete().eq('key', req.body.key);" }), "Inbound webhook with no signature verification")).toBe(false);
  });

  // #1046 IN-MEMORY RATE LIMITER — the capability docs/free-tier-scope.md advertised with no
  // detector behind it, and the INVERSE of the AUTH-no-rate-limit check above (which matches a
  // limiter identifier as a HINT and therefore clears exactly this case). Precision boundary is
  // briefs/fp-rules.txt's standing rule: an in-process CACHE is not a limiter.
  const INMEM = "In-memory rate limiter (per-instance, resets on cold start)";
  const limiter = "const attempts = new Map();\nexport function rateLimit(k) { const n = (attempts.get(k) ?? 0) + 1; attempts.set(k, n); return n <= 10; }";

  it("flags a limiter whose counter lives in a module-scope Map", () => {
    expect(has(classifyLeftoverAuth({ path: "lib/limit.js", content: limiter }), INMEM)).toBe(true);
  });

  it("does not flag the same counter once it lives in a shared store", () => {
    const shared = "export async function rateLimit(k) { const n = await redis.incr(k); return n <= 10; }";
    expect(has(classifyLeftoverAuth({ path: "lib/limit.js", content: shared }), INMEM)).toBe(false);
  });

  it("does not flag a module-scope Map used as a memoization cache", () => {
    const cache = "const memo = new Map();\nexport function memoize(k, f) { if (!memo.has(k)) memo.set(k, f()); return memo.get(k); }";
    expect(has(classifyLeftoverAuth({ path: "lib/memo.js", content: cache }), INMEM)).toBe(false);
  });

  it("reads intent from CODE, not from a comment that merely mentions rate limiting", () => {
    // targets/calibration/lib/memo.js is exactly this: a memo cache whose comment says "not a rate
    // limiter". An un-stripped content grep reads that as limiter intent and flags the cache.
    const cache = "// a module-level Map for memoization, not a rate limiter or throttle (429)\nconst memo = new Map();\nexport function memoize(k, f) { if (!memo.has(k)) memo.set(k, f()); return memo.get(k); }";
    expect(has(classifyLeftoverAuth({ path: "lib/memo.js", content: cache }), INMEM)).toBe(false);
  });

  // #1197: `new Map<string, number>()` — a generic value type, the idiomatic TS form — missed
  // entirely before the class-name regex admitted a `<...>` type argument.
  it("flags a limiter whose counter is a Map with an explicit generic type", () => {
    const generic = "const hits = new Map<string, number>();\nexport function allowRequest(route: string): boolean { const n = (hits.get(route) ?? 0) + 1; hits.set(route, n); return n < 1000; }";
    expect(has(classifyLeftoverAuth({ path: "lib/limit.ts", content: generic }), INMEM)).toBe(true);
  });

  it("does not flag a limiter-named helper with no module-scope store (the counter lives elsewhere)", () => {
    const perRequest = "export function rateLimit(req) { const attempts = new Map(); return attempts.size <= 10; }";
    expect(has(classifyLeftoverAuth({ path: "lib/limit.js", content: perRequest }), INMEM)).toBe(false);
  });

  it("leaves AUTH-no-rate-limit's behaviour alone — a login route with no limiter hint still fires", () => {
    const login = "export default async function handler(req, res) { await signIn(req.body); }";
    expect(has(classifyLeftoverAuth({ path: "pages/api/auth/login.js", content: login }), "Missing rate limit on auth endpoint")).toBe(true);
  });

  // #353 UPDATE-UNSCOPED
  const UNSCOPED = "Unscoped service-role UPDATE/DELETE (no WHERE)";
  it("flags a raw UPDATE with no WHERE on a query sink in a route file", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/profile/update.js", content: 'await pool.query("UPDATE public.profiles SET role = $1", [role]);' }), UNSCOPED)).toBe(true);
  });

  it("does not flag the same UPDATE once it is scoped with a WHERE clause", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/profile/update.js", content: 'await pool.query("UPDATE public.profiles SET role = $1 WHERE id = $2", [role, id]);' }), UNSCOPED)).toBe(false);
  });

  it("is not fooled by a comment that mentions WHERE next to an actually-unscoped UPDATE", () => {
    // The FP the first regex hit: a nearby comment saying "WHERE" masked the missing clause.
    const content = '// a correct version would scope with WHERE id = $2\nawait pool.query("DELETE FROM public.profiles", []);';
    expect(has(classifyLeftoverAuth({ path: "pages/api/profile/purge.js", content }), UNSCOPED)).toBe(true);
  });

  it("does not flag an unscoped UPDATE string that is never handed to a query sink", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/x.js", content: 'const label = "UPDATE available";' }), UNSCOPED)).toBe(false);
  });

  // #354 P-MW-MATCHER-EXCLUDES-API
  const MATCHER = "Middleware matcher excludes /api routes";
  it("flags a middleware matcher whose lookahead excludes /api", () => {
    expect(has(classifyLeftoverAuth({ path: "middleware.ts", content: 'export const config = { matcher: "/((?!api|_next/static).*)" };' }), MATCHER)).toBe(true);
  });

  it("does not flag a matcher whose lookahead has no api exclusion", () => {
    expect(has(classifyLeftoverAuth({ path: "middleware.ts", content: 'export const config = { matcher: "/((?!_next/static|favicon.ico).*)" };' }), MATCHER)).toBe(false);
  });

  // #354 P-DRAFTMODE-NO-SECRET
  const DRAFTMODE = "draftMode().enable() reachable with no secret";
  it("flags draftMode().enable() with no secret check", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/preview/enable.js", content: "draftMode().enable(); res.json({ preview: true });" }), DRAFTMODE)).toBe(true);
  });

  it("does not flag draftMode().enable() gated by a secret comparison", () => {
    expect(has(classifyLeftoverAuth({ path: "pages/api/preview/enable.js", content: "if (req.query.secret !== process.env.PREVIEW_SECRET) return; draftMode().enable();" }), DRAFTMODE)).toBe(false);
  });

  // #568 — sensitive-route AUTH_HINT recognizes bare session-accessor wrappers.
  const SENSITIVE = "Unauthenticated debug/admin route";
  it("does not flag an admin route guarded by a bare getUser() wrapper", () => {
    const findings = classifyLeftoverAuth({ path: "app/api/admin/revenue/route.ts", content: "export async function GET(req) { const user = await getUser(req); if (!user) return unauthorized(); return Response.json(await db.all()); }" });
    expect(has(findings, SENSITIVE)).toBe(false);
  });

  it("still flags a sensitive route with no session read of any name", () => {
    const findings = classifyLeftoverAuth({ path: "app/api/admin/revenue/route.ts", content: "export async function GET() { return Response.json(await db.all()); }" });
    expect(has(findings, SENSITIVE)).toBe(true);
  });

  // #576 — client-trust-boundary: a role/privilege decision made in client code.
  const CLIENT_AUTHZ = "Client-side authorization decision";
  it("flags an admin gate read from Web Storage", () => {
    expect(has(classifyLeftoverAuth({ path: "src/App.tsx", content: "const role = localStorage.getItem('role'); if (role === 'admin') return <Admin/>;" }), CLIENT_AUTHZ)).toBe(true);
  });

  it("flags a localStorage.role property compared to a privilege literal", () => {
    expect(has(classifyLeftoverAuth({ path: "src/App.tsx", content: "if (localStorage.role === 'owner') { showOwnerTools(); }" }), CLIENT_AUTHZ)).toBe(true);
  });

  it("flags a client component gating navigation on a user-object role field", () => {
    const content = "const navigate = useNavigate(); if (user.user_metadata.role !== 'admin') return null; navigate('/admin');";
    expect(has(classifyLeftoverAuth({ path: "src/Route.tsx", content }), CLIENT_AUTHZ)).toBe(true);
  });

  it("does not flag a server-side role check (no client nav/render gate)", () => {
    const content = "const { data: profile } = await admin.from('profiles').select('role').eq('id', user.id).single(); if (profile.role !== 'admin') return new Response('Forbidden', { status: 403 });";
    expect(has(classifyLeftoverAuth({ path: "src/lib/requireAdmin.ts", content }), CLIENT_AUTHZ)).toBe(false);
  });

  it("does not flag a role read from a non-storage variable with no privilege comparison", () => {
    expect(has(classifyLeftoverAuth({ path: "src/App.tsx", content: "const role = session.role; return <span>{role}</span>;" }), CLIENT_AUTHZ)).toBe(false);
  });

  // #135/#1366 — Host header trusted to build an absolute URL (reset-link poisoning). The three
  // "does not flag" cases below are the discriminators: the read alone, the read into a NON-authority
  // position, and a fixed deploy-time origin. Without them this check would be "the file mentions a
  // header", which is not the class.
  const HOST_URL = "Host header trusted in URL construction";
  it("flags a reset link whose authority comes from a bound Host header read", () => {
    const content = 'import { headers } from "next/headers";\nexport function buildResetLink(token) {\n  const host = headers().get("host");\n  return `https://${host}/reset?token=${token}`;\n}';
    expect(has(classifyLeftoverAuth({ path: "lib/reset-link.js", content }), HOST_URL)).toBe(true);
  });

  it("flags the App Router x-forwarded-host shape and the string-concatenation shape", () => {
    const appRouter = 'const h = request.headers.get("x-forwarded-host");\nconst url = new URL("/verify", `https://${h}`);';
    expect(has(classifyLeftoverAuth({ path: "app/api/verify/route.ts", content: appRouter }), HOST_URL)).toBe(true);
    const express = 'const host = req.headers.host;\nconst link = "https://" + host + "/reset?token=" + token;';
    expect(has(classifyLeftoverAuth({ path: "pages/api/reset.js", content: express }), HOST_URL)).toBe(true);
  });

  it("does not flag a Host header read that never reaches a URL authority", () => {
    // targets/calibration/pages/api/header-exec.js — the same read, planted as command injection
    // (P-CMD-HEADER-SOURCE). A rule that fired here would be reporting the read, not the class.
    const content = 'const host = req.headers["x-forwarded-host"];\nexec(`nslookup ${host}`);';
    expect(has(classifyLeftoverAuth({ path: "pages/api/header-exec.js", content }), HOST_URL)).toBe(false);
  });

  it("does not flag a link built from a fixed deploy-time origin", () => {
    const content = "export function buildResetLink(token) {\n  return `${process.env.NEXT_PUBLIC_SITE_URL}/reset?token=${token}`;\n}";
    expect(has(classifyLeftoverAuth({ path: "lib/reset-link-safe.js", content }), HOST_URL)).toBe(false);
  });

  it("does not flag a commented-out example of the vulnerable shape", () => {
    const content = "// const host = headers().get('host');\n// return `https://${host}/reset`;\nreturn buildFromEnv();";
    expect(has(classifyLeftoverAuth({ path: "lib/reset-link-doc.js", content }), HOST_URL)).toBe(false);
  });

  // #1687 — server-only code is not a client gate.
  const PROXY = 'function verify(t) { try { return decode(t); } catch { return null; } }\nconst session = verify(token);\nif (session?.role !== "admin") return new NextResponse("Forbidden", { status: 403 });';
  it("does not read a server proxy/middleware's return null as a client gate", () => {
    for (const path of ["apps/console/proxy.ts", "middleware.ts", "src/middleware.js"]) {
      expect(has(classifyLeftoverAuth({ path, content: PROXY }), CLIENT_AUTHZ)).toBe(false);
    }
  });

  it("does not flag route handlers, pages/api, or use-server / server-only modules", () => {
    expect(has(classifyLeftoverAuth({ path: "app/api/x/route.ts", content: PROXY }), CLIENT_AUTHZ)).toBe(false);
    expect(has(classifyLeftoverAuth({ path: "pages/api/x.ts", content: PROXY }), CLIENT_AUTHZ)).toBe(false);
    expect(has(classifyLeftoverAuth({ path: "lib/a.ts", content: '"use server";\n' + PROXY }), CLIENT_AUTHZ)).toBe(false);
    expect(has(classifyLeftoverAuth({ path: "lib/b.ts", content: 'import "server-only";\n' + PROXY }), CLIENT_AUTHZ)).toBe(false);
  });

  it("still flags the same compare in a use-client component, and in a plain non-server path", () => {
    expect(has(classifyLeftoverAuth({ path: "components/Gate.tsx", content: '"use client";\n' + PROXY }), CLIENT_AUTHZ)).toBe(true);
    expect(has(classifyLeftoverAuth({ path: "src/Gate.tsx", content: PROXY }), CLIENT_AUTHZ)).toBe(true);
    // a "use client" directive wins over a server-looking path
    expect(has(classifyLeftoverAuth({ path: "app/api/x/route.tsx", content: '"use client";\n' + PROXY }), CLIENT_AUTHZ)).toBe(true);
  });

  // #1716 — a service-call guard counts only when its denial is consumed before any side effect.
  const H = (body: string) => `export default async function handler(req, res) {\n${body}\n}`;
  // GitLab #1805: every guard object below is imported from an authentication module, so each test
  // isolates the property it names; the unimported shapes are tested on their own further down.
  const AUTH = 'import { AdminApiAuthService, AdminService, Svc } from "@/lib/auth/admin-guards";\n';
  const route = (body: string) => classifyLeftoverAuth({ path: "web/src/pages/api/admin/keys/index.ts", content: AUTH + body });
  it("clears an admin route guarded by if (!Svc.handleAdminAuth(...)) return", () => {
    expect(has(route("export default async function h(req, res) {\n  if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n  res.json(await prisma.apiKey.findMany());\n}"), SENSITIVE)).toBe(false);
  });

  it("clears a bound result tested for denial, and an awaited assert* guard", () => {
    expect(has(route(H("const ok = await Svc.checkAdminAuth(req);\nif (!ok) return res.status(401).end();\nres.json(1);")), SENSITIVE)).toBe(false);
    expect(has(route(H("await AdminService.assertAdmin(req);\nres.json(1);")), SENSITIVE)).toBe(false);
  });

  it("clears the Langfuse shape: object-literal options, and a side-effecting helper defined above the handler", () => {
    const body = "const replay = async (q, jobs) => { await q.addBulk(jobs); jobsByQueue.set(q.name, jobs); };\nexport default async function handler(req, res) {\n  try {\n    if (req.method !== \"POST\") { res.status(405).json({ error: \"x\" }); return; }\n    if (\n      !AdminApiAuthService.handleAdminAuth(req, res, {\n        isAllowedOnLangfuseCloud: true,\n      })\n    ) {\n      return;\n    }\n    await replay(q, jobs);\n  } catch (e) { res.status(500).end(); }\n}";
    expect(has(route(body), SENSITIVE)).toBe(false);
  });

  it("still flags a guard that follows a side effect inside the handler even with a helper above", () => {
    const body = "const helper = async () => { await q.addBulk([]); };\nexport default async function handler(req, res) {\n  await prisma.apiKey.delete({ where: { id: 1 } });\n  if (!AdminApiAuthService.handleAdminAuth(req, res, { a: 1 })) return;\n  res.end();\n}";
    expect(has(route(body), SENSITIVE)).toBe(true);
  });

  it("still flags a service guard whose result is ignored", () => {
    expect(has(route(H("AdminApiAuthService.handleAdminAuth(req, res);\nres.json(1);")), SENSITIVE)).toBe(true);
  });

  it("still flags a service guard that runs after the side effect", () => {
    expect(has(route(H("await queue.enqueue({ job: 1 });\nif (!AdminApiAuthService.handleAdminAuth(req, res)) return;\nres.json(1);")), SENSITIVE)).toBe(true);
  });

  it("still flags a guard named only in a comment", () => {
    expect(has(route(H("// if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\nres.json(1);")), SENSITIVE)).toBe(true);
  });

  // MR !191 fix round 1 — the guard must be a real, awaited, denying exit inside the handler.
  it("still flags a guard in a sibling helper that is defined above the handler and never called", () => {
    expect(has(route("function unused(req, res) { if (!Svc.handleAdminAuth(req, res)) return; }\nexport default async function h(req, res) { await prisma.user.delete({}); res.end(); }"), SENSITIVE)).toBe(true);
  });

  it("still flags a guard in a sibling helper that is defined below the handler and never called", () => {
    expect(has(route("export default async function h(req, res) { await prisma.user.delete({}); res.end(); }\nfunction unused(req, res) { if (!Svc.handleAdminAuth(req, res)) return; }"), SENSITIVE)).toBe(true);
  });

  it("still flags an un-awaited assert/require guard call", () => {
    expect(has(route(H("Svc.requireAdmin(req);\nres.json(1);")), SENSITIVE)).toBe(true);
  });

  it("still flags a denial branch that does not leave the handler", () => {
    expect(has(route(H("if (!Svc.handleAdminAuth(req, res)) console.log('denied');\nawait prisma.user.delete({});")), SENSITIVE)).toBe(true);
    expect(has(route(H("const ok = await Svc.checkAdminAuth(req);\nif (!ok) console.log('denied');\nawait prisma.user.delete({});")), SENSITIVE)).toBe(true);
  });

  it("clears a guard whose denial throws", () => {
    expect(has(route(H("if (!Svc.handleAdminAuth(req, res)) throw new Error('denied');\nres.json(1);")), SENSITIVE)).toBe(false);
  });

  // MR !191 fix round 1 — a server-looking file NAME is not enough outside a Next layout.
  const GATE = 'export default function P({ user }) {\n  if (user.role !== "admin") return null;\n  return <div />;\n}';
  it("still flags a middleware/proxy/route-named file that is a UI or SPA module", () => {
    for (const path of ["components/middleware.tsx", "src/components/proxy.tsx", "src/components/route.tsx", "src/lib/proxy.ts", "app/routes/admin/route.tsx", "src/routes/_admin/route.tsx", "src/pages/api/Admin.tsx", "src/lib/middleware.ts"]) {
      expect(has(classifyLeftoverAuth({ path, content: GATE }), CLIENT_AUTHZ), path).toBe(true);
    }
  });

  it("still flags a browser gate in a file at a Next server path", () => {
    const spa = "const navigate = useNavigate();\nif (user.role !== 'admin') return null;\nnavigate('/x');";
    for (const path of ["middleware.ts", "src/proxy.ts", "app/api/x/route.ts", "pages/api/x.ts"]) {
      expect(has(classifyLeftoverAuth({ path, content: spa }), CLIENT_AUTHZ), path).toBe(true);
    }
    expect(has(classifyLeftoverAuth({ path: "src/lib/proxy.ts", content: "if (user.role !== 'admin') window.location.href = '/';" }), CLIENT_AUTHZ)).toBe(true);
  });

  it("clears an anchored middleware/proxy at repo root, src/, and a monorepo app", () => {
    for (const path of ["middleware.ts", "proxy.ts", "src/middleware.ts", "src/proxy.ts", "apps/console/proxy.ts", "apps/console/src/middleware.js", "app/api/admin/x/route.ts"]) {
      expect(has(classifyLeftoverAuth({ path, content: PROXY }), CLIENT_AUTHZ), path).toBe(false);
    }
  });

  // MR !191 fix round 2 — the guard's own flow must end the handler on a denial.
  const DEL = "await prisma.user.delete({});\nres.end();";
  it("still flags a throwing guard whose try swallows the throw and then writes", () => {
    expect(has(route(H("try { await Svc.assertAdmin(req); } catch (e) { console.log(e); }\n" + DEL)), SENSITIVE)).toBe(true);
  });

  // MR !260 260-R1-1: the catch's exit is read from the syntax tree, not from its text.
  it("still flags a swallowing catch whose only return or throw is in a comment, a string or a nested callback", () => {
    for (const handler of [
      "catch (e) {\n  // TODO: return 403 here\n  console.error(e);\n}",
      "catch (e) { console.error(\"auth failed, will return later\", e); }",
      "catch (e) { logger.error(() => { return String(e); }); }",
      "catch (e) { const rethrow = () => { throw e; }; console.error(e); }",
    ]) {
      expect(has(route(H(`try { await Svc.assertAdmin(req); } ${handler}\n` + DEL)), SENSITIVE), handler).toBe(true);
    }
  });

  it("clears a catch that really returns or throws, including from a branch of its own", () => {
    for (const handler of [
      "catch (e) { return res.status(403).end(); }",
      "catch (e) { // denied\n  throw e; }",
      "catch (e) { if (e) { return res.status(403).end(); } }",
    ]) {
      expect(has(route(H(`try { await Svc.assertAdmin(req); } ${handler}\n` + DEL)), SENSITIVE), handler).toBe(false);
    }
  });

  it("still flags a throwing guard whose rejection is handled away with .catch", () => {
    expect(has(route(H("await Svc.assertAdmin(req).catch(() => {});\n" + DEL)), SENSITIVE)).toBe(true);
  });

  it("still flags an uncalled guard defined inside the handler, as an arrow and as a declaration", () => {
    expect(has(route(H("const check = () => { if (!Svc.handleAdminAuth(req, res)) return; };\n" + DEL)), SENSITIVE)).toBe(true);
    expect(has(route(H("function check() { if (!Svc.handleAdminAuth(req, res)) return; }\n" + DEL)), SENSITIVE)).toBe(true);
  });

  it("still flags a guard inside a callback, where return only leaves the callback", () => {
    expect(has(route(H("[1].forEach(() => { if (!Svc.handleAdminAuth(req, res)) return; });\n" + DEL)), SENSITIVE)).toBe(true);
  });

  it("still flags an un-awaited async-shaped deny guard (a Promise is always truthy)", () => {
    expect(has(route(H("if (!Svc.verifyAdminAuthAsync(req)) return;\nawait prisma.user.deleteMany({});")), SENSITIVE)).toBe(true);
    expect(has(route(H("if (!Svc.checkAdmin(req)) return;\nawait Svc.checkAdmin(req);\nawait prisma.user.deleteMany({});")), SENSITIVE)).toBe(true);
  });

  it("clears an awaited deny guard, a guard in a try whose catch exits, and a swallowing catch with nothing after it", () => {
    expect(has(route(H("if (!await Svc.checkAdminAuth(req)) return;\nres.json(1);")), SENSITIVE)).toBe(false);
    expect(has(route(H("try {\n  if (!Svc.handleAdminAuth(req, res)) return;\n  await prisma.user.delete({});\n} catch (e) { res.status(500).end(); }")), SENSITIVE)).toBe(false);
    expect(has(route(H("try { await Svc.assertAdmin(req); res.json(1); } catch (e) { return res.status(403).end(); }")), SENSITIVE)).toBe(false);
  });

  it("still flags a storage role read at a Next server path", () => {
    const content = "const r = localStorage.getItem('role');\nif (r === 'admin') { show(); }";
    for (const path of ["middleware.ts", "app/api/x/route.ts", "pages/api/x.ts"]) {
      expect(has(classifyLeftoverAuth({ path, content }), CLIENT_AUTHZ), path).toBe(true);
    }
  });
});

// GitLab #1805 — each shape the !191 verifier measured clearing a sensitive route on a method NAME
// alone. Every one must keep the row; every twin is a real guard and must stay cleared.
describe("leftover-auth service-call guard corroboration (GitLab #1805)", () => {
  const SENSITIVE = "Unauthenticated debug/admin route";
  const PATH = "pages/api/admin/users.ts";
  const H = (body: string) => `export default async function handler(req, res) {\n${body}\n}`;
  const WRITE = "await prisma.user.deleteMany({});\nres.end();";
  const AUTH = 'import { AdminApiAuthService } from "@/lib/auth/admin-api-auth";\n';
  const row = (content: string, path = PATH) => classifyLeftoverAuth({ path, content }).find((f) => f.taxonomy === SENSITIVE);

  it("flags a non-guard whose method name holds an auth word, imported or not", () => {
    for (const [content, label] of [
      [H(`if (!featureFlags.adminDashboardEnabled()) return;\n${WRITE}`), "featureFlags.adminDashboardEnabled"],
      ['import { featureFlags } from "@/lib/flags";\n' + H(`if (!featureFlags.adminDashboardEnabled(req)) return;\n${WRITE}`), "featureFlags.adminDashboardEnabled"],
      ['import { Stats } from "@/lib/stats";\n' + H(`if (!Stats.adminCount(db)) return;\n${WRITE}`), "Stats.adminCount"],
      ['import { cache } from "@/lib/cache";\n' + H(`if (!cache.permissionsLoaded()) return;\n${WRITE}`), "cache.permissionsLoaded"],
    ] as const) {
      const f = row(content);
      expect(f, label).toBeDefined();
      expect(f?.evidence, label).toContain(`\`${label}(…)\` is named like an auth guard, but`);
    }
  });

  it("flags the verb-only throwing form on a non-guard object", () => {
    expect(row('import { Seed } from "@/db/seed";\n' + H(`await Seed.ensureAdminExists(db);\n${WRITE}`))).toBeDefined();
    expect(row('import { logger } from "@/lib/logger";\n' + H(`await logger.requireAdmin(req);\n${WRITE}`))?.evidence).toContain("`logger.requireAdmin(…)` is named like an auth guard");
  });

  it("flags a real guard object called without the handler's own request", () => {
    const other = row(AUTH + H(`const otherReq = { headers: {} };\nif (!AdminApiAuthService.handleAdminAuth(otherReq, res)) return;\n${WRITE}`));
    expect(other?.evidence).toContain("does not take the handler's own request `req`");
    expect(row(AUTH + H(`await AdminApiAuthService.ensureAdminExists(db);\n${WRITE}`))).toBeDefined();
    expect(row(AUTH + "export default async function handler({ headers }, res) {\n  if (!AdminApiAuthService.handleAdminAuth(headers, res)) return;\n  res.end();\n}")?.evidence).toContain("first parameter is not a plain name");
  });

  it("flags a guard written inside a string or template literal", () => {
    const f = row(AUTH + H(`const doc = \`if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\`;\n${WRITE.replace("res.end()", "res.json({ doc })")}`));
    expect(f).toBeDefined();
    expect(row(AUTH + H(`const doc = "await AdminApiAuthService.assertAdmin(req);";\n${WRITE}`))).toBeDefined();
  });

  it("flags a multi-method App Router file where GET is guarded and POST writes unguarded", () => {
    const content = `${AUTH}export async function GET(request) {\n  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });\n  return Response.json([]);\n}\nexport async function POST(request) {\n  await prisma.user.deleteMany({});\n  return Response.json({ ok: true });\n}\n`;
    const f = row(content, "app/api/admin/users/route.ts");
    expect(f?.evidence).toContain("POST has no auth guard of its own");
  });

  it("flags a guard in a branch that does not cover the write: braced, brace-less, else, and after an async early return", () => {
    for (const body of [
      `if (req.method === "GET") { if (!AdminApiAuthService.handleAdminAuth(req, res)) return; return res.json([]); }\n${WRITE}`,
      `if (req.method === "GET") if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n${WRITE}`,
      `if (req.method === "GET") res.json([]); else if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n${WRITE}`,
      `if (req.method === "GET") return res.json(await prisma.user.findMany());\nif (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n${WRITE}`,
    ]) {
      expect(row(AUTH + H(body)), body).toBeDefined();
    }
    expect(row(AUTH + H(`if (req.method === "GET") { if (!AdminApiAuthService.handleAdminAuth(req, res)) return; }\n${WRITE}`))?.evidence).toContain("appears, but not as a top-level check whose denial ends the handler before any write");
  });

  // Twins: a real guard imported from an authentication module, taking the handler's own request.
  it("clears a real guard on every handler: Pages default export, App Router methods, namespace and default imports, a request member", () => {
    expect(row(AUTH + H(`if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n${WRITE}`))).toBeUndefined();
    const both = `${AUTH}export async function GET(request) {\n  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });\n  return Response.json([]);\n}\nexport const POST = async (request) => {\n  await AdminApiAuthService.assertAdmin(request);\n  await prisma.user.deleteMany({});\n  return Response.json({ ok: true });\n};\n`;
    expect(row(both, "app/api/admin/users/route.ts")).toBeUndefined();
    expect(row('import * as guards from "@/server/guards";\n' + H(`await guards.requireAdmin(req);\n${WRITE}`))).toBeUndefined();
    expect(row('import Session from "iron-session-admin";\n' + H(`if (!(await Session.checkAdmin(req.headers))) return;\n${WRITE}`))).toBeUndefined();
    expect(row(AUTH + "async function handler(req, res) {\n  if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n  res.end();\n}\nexport default withLogging(handler);")).toBeUndefined();
  });

  it("does not read a module word that merely contains `auth` (authors) as authentication", () => {
    expect(row('import { AuthorService } from "@/lib/authors";\n' + H(`if (!AuthorService.adminAuthorized(req)) return;\n${WRITE}`))).toBeDefined();
  });

  it("follows the registry's barrel re-export to an auth module, within a hop limit, and not to a non-auth module", () => {
    const tsconfig = { path: "tsconfig.json", text: JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { "@/*": ["./*"] } } }) };
    const files = [
      tsconfig,
      { path: "src/admin-api/server/index.ts", text: 'export { AdminApiAuthService } from "./adminApiAuth";\nexport { FeatureGate } from "./featureGate";\n' },
      { path: "src/admin-api/server/adminApiAuth.ts", text: "export class AdminApiAuthService { static handleAdminAuth(req, res) { return true; } }\n" },
      { path: "src/admin-api/server/featureGate.ts", text: "export class FeatureGate { static adminEnabled(req) { return true; } }\n" },
      { path: "src/hop/a.ts", text: 'export * from "./b";\n' },
      { path: "src/hop/b.ts", text: 'export * from "./c";\n' },
      { path: "src/hop/c.ts", text: 'export * from "./d";\n' },
      { path: "src/hop/d.ts", text: 'export * from "../auth-deep";\n' },
      { path: "src/auth-deep/index.ts", text: "export class DeepGuard { static checkAdmin(req) { return true; } }\n" },
      { path: "src/near/a.ts", text: 'export * from "./b";\n' },
      { path: "src/near/b.ts", text: 'export { NearGuard as Guard } from "../auth-near";\n' },
      { path: "src/auth-near/index.ts", text: "export class NearGuard { static checkAdmin(req) { return true; } }\n" },
    ];
    const check = authModuleCheck(files, collectPathAliases(files));
    const barrel = (name: string, call: string) => classifyLeftoverAuth({ path: PATH, content: `import { ${name} } from "@/src/admin-api/server";\n` + H(`if (!${call}) return;\n${WRITE}`) }, check).find((f) => f.taxonomy === SENSITIVE);
    expect(barrel("AdminApiAuthService", "AdminApiAuthService.handleAdminAuth(req, res)")).toBeUndefined();
    expect(barrel("FeatureGate", "FeatureGate.adminEnabled(req)")).toBeDefined();
    // Four re-export hops is past MAX_REEXPORT_HOPS; two (one of them renaming) is within it.
    expect(classifyLeftoverAuth({ path: PATH, content: 'import { DeepGuard } from "@/src/hop/a";\n' + H(`if (!DeepGuard.checkAdmin(req)) return;\n${WRITE}`) }, check).some((f) => f.taxonomy === SENSITIVE)).toBe(true);
    expect(classifyLeftoverAuth({ path: PATH, content: 'import { Guard } from "@/src/near/a";\n' + H(`if (!Guard.checkAdmin(req)) return;\n${WRITE}`) }, check).some((f) => f.taxonomy === SENSITIVE)).toBe(false);
    // Without the registry's resolver the barrel specifier alone names no auth module.
    expect(row('import { AdminApiAuthService } from "@/src/admin-api/server";\n' + H(`if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n${WRITE}`))).toBeDefined();
  });

  // MR !260 260-R1-2: the word test reads the module that DEFINES the binding.
  const routeImporting = (name: string, from: string, call: string) => ({ path: "pages/api/admin/reset.ts", text: `import { ${name} } from "${from}";\n` + H(`if (!${call}) return;\n${WRITE}`) });
  const flaggedWith = (files: { path: string; text: string }[], stats?: { moduleVisits: number }) => {
    const check = authModuleCheck(files, collectPathAliases(files), stats);
    const route = files.find((f) => f.path === "pages/api/admin/reset.ts")!;
    return classifyLeftoverAuth({ path: route.path, content: route.text }, check).some((f) => f.taxonomy === SENSITIVE);
  };
  it("flags a binding a barrel defines itself beside `export * from \"./session\"`, and one defined in a file under a session-named folder", () => {
    expect(flaggedWith([
      { path: "src/lib/index.ts", text: 'export const featureFlags = { adminDashboardEnabled: (r) => true };\nexport * from "./session";\n' },
      { path: "src/lib/session.ts", text: "export function getSession() {}\n" },
      routeImporting("featureFlags", "../../../src/lib", "featureFlags.adminDashboardEnabled(req)"),
    ])).toBe(true);
    expect(flaggedWith([
      { path: "src/features/session-replay/stats.ts", text: "export const ReplayStats = { adminEnabled: (r) => true };\n" },
      routeImporting("ReplayStats", "../../../src/features/session-replay/stats", "ReplayStats.adminEnabled(req)"),
    ])).toBe(true);
    // `export *` from a module the tree does not hold shows nothing about the name.
    expect(flaggedWith([
      { path: "src/lib/index.ts", text: 'export * from "./auth-missing";\n' },
      routeImporting("Guard", "../../../src/lib", "Guard.requireAdmin(req)"),
    ])).toBe(true);
  });

  it("clears a guard an auth module defines, reached through `export *`, an imported name exported again, or a renaming re-export", () => {
    const authFile = { path: "src/lib/session.ts", text: "export class SessionGuard { static isAdmin(req) { return true; } }\n" };
    expect(flaggedWith([authFile, { path: "src/lib/index.ts", text: 'export * from "./session";\n' }, routeImporting("SessionGuard", "../../../src/lib", "SessionGuard.isAdmin(req)")])).toBe(false);
    expect(flaggedWith([authFile, { path: "src/lib/index.ts", text: 'import { SessionGuard } from "./session";\nexport { SessionGuard };\n' }, routeImporting("SessionGuard", "../../../src/lib", "SessionGuard.isAdmin(req)")])).toBe(false);
    expect(flaggedWith([authFile, { path: "src/lib/index.ts", text: 'export { SessionGuard as Admin } from "./session";\n' }, routeImporting("Admin", "../../../src/lib", "Admin.isAdmin(req)")])).toBe(false);
  });

  // MR !260 260-R2-1: a guard defined in a non-index file of the project's auth folder.
  it("clears a guard defined in a file whose own folder is named for auth, and keeps a folder that only mentions it", () => {
    expect(flaggedWith([
      { path: "lib/auth/admin.ts", text: "export class AdminAuth { static isAdmin(r) { return true; } }\n" },
      routeImporting("AdminAuth", "../../../lib/auth/admin", "AdminAuth.isAdmin(req)"),
    ])).toBe(false);
    expect(flaggedWith([
      { path: "src/server/auth/utils.ts", text: "export const AuthUtils = { requireAdminSession: (r) => true };\n" },
      routeImporting("AuthUtils", "../../../src/server/auth/utils", "AuthUtils.requireAdminSession(req)"),
    ])).toBe(false);
    expect(flaggedWith([
      { path: "src/features/session-replay/flags.ts", text: "export const ReplayFlags = { adminEnabled: (r) => true };\n" },
      routeImporting("ReplayFlags", "../../../src/features/session-replay/flags", "ReplayFlags.adminEnabled(req)"),
    ])).toBe(true);
    // A folder further up the path is not the defining module.
    expect(flaggedWith([
      { path: "src/auth/features/flags.ts", text: "export const Flags = { adminEnabled: (r) => true };\n" },
      routeImporting("Flags", "../../../src/auth/features/flags", "Flags.adminEnabled(req)"),
    ])).toBe(true);
  });

  it("answers a repeated question from its cache instead of re-reading the modules", () => {
    const files = [
      { path: "src/lib/index.ts", text: 'export * from "./a";\nexport * from "./b";\nexport * from "./session";\n' },
      { path: "src/lib/a.ts", text: "export const A = 1;\n" },
      { path: "src/lib/b.ts", text: "export const B = 1;\n" },
      { path: "src/lib/session.ts", text: "export class SessionGuard { static isAdmin(req) { return true; } }\n" },
    ];
    const stats = { moduleVisits: 0 };
    const check = authModuleCheck(files, collectPathAliases(files), stats);
    expect(check("pages/api/admin/reset.ts", "../../../src/lib", "SessionGuard")).toBe(true);
    expect(stats.moduleVisits).toBe(4);
    for (let i = 0; i < 5; i++) check("pages/api/admin/reset.ts", "../../../src/lib", "SessionGuard");
    expect(stats.moduleVisits).toBe(4);
  });

  // MR !260 260-R2-2: the shared check answers the same in every route order; a hop-limited or
  // budget-cut answer is never reused for a route that reaches the module with more hops to spare.
  it("answers a route the same whatever order the routes are checked in, past and within the hop limit", () => {
    const files = [
      { path: "lib/a.ts", text: 'export * from "./b";\n' },
      { path: "lib/b.ts", text: 'export * from "./c";\n' },
      { path: "lib/c.ts", text: 'export { Guard } from "./d";\n' },
      { path: "lib/d.ts", text: 'export { Guard } from "./auth-guard";\n' },
      { path: "lib/auth-guard.ts", text: "export class Guard { static isAdmin(req) { return true; } }\n" },
    ];
    const deep: [string, string, string] = ["pages/api/admin/deep.ts", "../../../lib/a", "Guard"];
    const near: [string, string, string] = ["pages/api/admin/near.ts", "../../../lib/c", "Guard"];
    const answers = (order: [string, string, string][]) => {
      const check = authModuleCheck(files, []);
      return Object.fromEntries(order.map((q) => [q[0], check(...q)]));
    };
    const wanted = { "pages/api/admin/deep.ts": false, "pages/api/admin/near.ts": true };
    expect(answers([deep, near])).toEqual(wanted);
    expect(answers([near, deep])).toEqual(wanted);
    expect(answers([near])).toEqual({ "pages/api/admin/near.ts": true });
    expect(answers([deep])).toEqual({ "pages/api/admin/deep.ts": false });
  });

  // MR !260 260-R1-3: handlers exported through an export list, a destructure or a re-export.
  const GUARDED_GET = `${AUTH}export async function GET(request) {\n  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });\n  return Response.json([]);\n}\n`;
  it("flags a handler exported through an export list, a destructure, a re-export or `export *` beside a guarded GET", () => {
    const listed = row(`${GUARDED_GET}async function remove(request) {\n  await prisma.user.deleteMany({});\n  return Response.json({ ok: true });\n}\nexport { remove as POST };\n`, "app/api/admin/users/route.ts");
    expect(listed?.evidence).toContain("POST has no auth guard of its own");
    expect(row(`${GUARDED_GET}import { handlers } from "@/lib/handlers";\nexport const { POST } = handlers;\n`, "app/api/admin/users/route.ts")?.evidence).toContain("POST is exported by destructuring another object");
    expect(row(`${GUARDED_GET}export { POST } from "./post";\n`, "app/api/admin/users/route.ts")?.evidence).toContain("POST is exported from another module");
    expect(row(`${GUARDED_GET}import { handlers } from "@/lib/handlers";\nexport const POST = handlers.POST;\n`, "app/api/admin/users/route.ts")?.evidence).toContain("POST is exported as a value that is not a function of this file");
    expect(row(`${GUARDED_GET}export * from "./more-handlers";\n`, "app/api/admin/users/route.ts")?.evidence).toContain("re-exports every name of another module");
  });

  it("clears a guarded local handler exported through an export list, under one name or several", () => {
    const body = `${AUTH}async function handler(request) {\n  if (!AdminApiAuthService.handleAdminAuth(request)) return new Response(null, { status: 401 });\n  await queue.enqueue({ job: "x" });\n  return Response.json({ ok: true });\n}\n`;
    expect(row(`${body}export { handler as GET, handler as POST };\n`, "app/api/admin/users/route.ts")).toBeUndefined();
    expect(row(`${body.replace("(request)", "(req, res)").replace("handleAdminAuth(request)", "handleAdminAuth(req, res)")}export { handler as default };\n`)).toBeUndefined();
  });

  it("is invoked by the live registry with the scanned tree's resolver (the Langfuse barrel shape clears, the twin stays)", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-1805-"));
    try {
      const files: Record<string, string> = {
        "tsconfig.json": JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { "@/*": ["./*"] } } }),
        "src/ee/features/admin-api/server/index.ts": 'export { AdminApiAuthService } from "@/src/ee/features/admin-api/server/adminApiAuth";\n',
        "src/ee/features/admin-api/server/adminApiAuth.ts": "export class AdminApiAuthService { static handleAdminAuth(req, res) { return Boolean(req.headers.authorization); } }\n",
        "src/lib/flags.ts": "export const featureFlags = { adminDashboardEnabled: () => true };\n",
        "pages/api/admin/keys.ts": 'import { AdminApiAuthService } from "@/src/ee/features/admin-api/server";\n' + H(`if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\n${WRITE}`),
        "pages/api/admin/flags.ts": 'import { featureFlags } from "@/src/lib/flags";\n' + H(`if (!featureFlags.adminDashboardEnabled()) return;\n${WRITE}`),
      };
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(join(root, rel, ".."), { recursive: true });
        writeFileSync(join(root, rel), text);
      }
      const context = new MechanicalScanContext(root);
      try {
        const registered = MECHANICAL_DETECTORS.find((d) => d.id === "leftover-auth")!;
        expect(registered.prerequisites).toContain("shared path-alias inventory");
        const rows = registered.invoke(context, registered.applicableFiles.select(context)).filter((f) => f.taxonomy === SENSITIVE);
        expect(rows.map((f) => f.location)).toEqual(["pages/api/admin/flags.ts"]);
      } finally {
        context.dispose();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

// MR !347 fix round 9 (347-S8-1): module-level calls that hand an imported function a prototype or a
// constructor beside another argument. The value is read off a seed, carried through nested expression
// forms, then handed over as it is or inside a function value. Fix rounds 5 to 8 each added the one form a
// reviewer had found and missed the next; these are built by composition, from a seed, so the same shapes
// come back on every run. Each argument's text reads `.prototype`, `.constructor` or `.__proto__`, which
// is all main's rule asks, so main (5f89bd27f) reports every shape handed over beside a function.
const HANDED = ['"".constructor', "SERVICES.a.constructor", "String.prototype", '"".__proto__', 'String["prototype"]', "[].constructor.prototype"];
const CARRIED: ((e: string) => string)[] = [
  (e) => `({ p: ${e} }).p`,
  (e) => `[${e}][0]`,
  (e) => `({ a: { p: ${e} } }).a.p`,
  (e) => `(SERVICES.on ? ${e} : 1)`,
  (e) => `(SERVICES.off || ${e})`,
  (e) => `(SERVICES.off ?? ${e})`,
  (e) => `(${e} && ${e})`,
  (e) => `(0, ${e})`,
  (e) => `(() => ${e})()`,
  (e) => `(function () { return ${e}; })()`,
  (e) => `((x) => x)(${e})`,
  (e) => `(() => { function g() { return { p: ${e} }; } return g().p; })()`,
  (e) => `(() => { const g = () => [${e}]; const [p] = g(); return p; })()`,
  (e) => `(() => { const { p } = { p: ${e} }; return p; })()`,
  (e) => `[...[${e}]][0]`,
  (e) => `({ ...{ p: ${e} } }).p`,
  (e) => `(() => ${e}).bind(null)()`,
  (e) => `({ get p() { return ${e}; } }).p`,
  (e) => `new (class { p = ${e}; })().p`,
  (e) => `(class { static p = ${e}; }).p`,
  (e) => `(async () => ${e})()`,
  (e) => `Promise.resolve(${e})`,
  (e) => `({ p: ${e} })?.p`,
  (e) => `Reflect.get({ p: ${e} }, "p")`,
  (e) => `({ ["p"]: ${e} })["p"]`,
  (e) => `({ p: ${e} })[SERVICES.k]`,
  (e) => `new Object(${e})`,
  (e) => `(() => { let q; q = ${e}; return q; })()`,
  (e) => `(() => { let q; const set = () => { q = ${e}; }; set(); return q; })()`,
  (e) => `Object.values({ p: ${e} })[0]`,
  (e) => `Object.assign({}, { p: ${e} }).p`,
  (e) => `[${e}].at(0)`,
  (e) => `new Map([[1, ${e}]]).get(1)`,
  (e) => `(${e} as unknown)`,
  (e) => `\`\${${e}}\``,
];
const HANDED_AS: ((e: string) => string)[] = [
  (e) => e,
  (e) => `() => ${e}`,
  (e) => `() => { return ${e}; }`,
  (e) => `function () { return ${e}; }`,
  (e) => `async () => ${e}`,
  (e) => `function* () { yield ${e}; }`,
  (e) => `{ m() { return ${e}; } }`,
  (e) => `{ get p() { return ${e}; } }`,
  (e) => `{ p: () => ${e} }`,
  (e) => `[() => ${e}]`,
  (e) => `class { static m() { return ${e}; } }`,
  (e) => `(() => ${e}).bind(null)`,
  (e) => `() => () => ${e}`,
  (e) => `(x = ${e}) => x`,
  (e) => `() => { throw ${e}; }`,
];
const BESIDE_A_FUNCTION: ((x: string) => string)[] = [
  (x) => `SERVICES.install(${x}, resetDatabase);`,
  (x) => `SERVICES.install(resetDatabase, ${x});`,
  (x) => `SERVICES.install(${x}, (v) => v);`,
  (x) => `SERVICES.install(${x}, { trim: resetDatabase });`,
  (x) => `new SERVICES.Patch(${x}, resetDatabase);`,
  (x) => `install("trim", ${x}, db);`,
];
const BESIDE_DATA: ((x: string) => string)[] = [(x) => `SERVICES.install(${x}, "x");`, (x) => `SERVICES.install(${x});`, (x) => `install({ n: 1 }, ${x}, 2);`];
// Every carrying form (and none) under every way of handing over, then deeper nestings picked by a
// seeded generator (mulberry32) until `count` shapes exist. `values` is how many of HANDED to draw from.
function handOffs(seed: number, count: number, values: number, beside: ((x: string) => string)[]): { call: string; top: string }[] {
  let state = seed;
  const pick = (n: number): number => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % n;
  };
  const shapes: { call: string; top: string }[] = [];
  const add = (forms: number[], as: number): void => {
    const value = forms.reduce((e, form) => CARRIED[form]!(e), HANDED[pick(values)]!);
    const call = beside[pick(beside.length)]!(HANDED_AS[as]!(value));
    shapes.push({ call, top: `import { install } from "@/lib/x";\n${call}\n` });
  };
  for (let form = -1; form < CARRIED.length; form++) for (let as = 0; as < HANDED_AS.length; as++) add(form < 0 ? [] : [form], as);
  while (shapes.length < count) add(Array.from({ length: 2 + pick(2) }, () => pick(CARRIED.length)), pick(HANDED_AS.length));
  return shapes;
}

// MR !347 fix round 10 (347-S9-1): a receiver handed a primitive built-in at a callback slot may keep it
// (its own `map` does, or an import's may), and the file then writes a function somewhere. Every receiver
// under every slot call and every write: a write that may land on what the receiver keeps, a write onto a
// name itself, and that second kind again in a file that names a setter.
const KEEPER = ["map(f) { this.f = f; return this; }", "filter() { return this; }"];
const SLOT_RECEIVERS = [
  `let p = { ${KEEPER.join(", ")} };`,
  `const p = { ${KEEPER.join(", ")} };`,
  `const p = Object.create({ ${KEEPER.join(", ")} });`,
  `class K { ${KEEPER.join(" ")} }\nlet p = new K();`,
  "const p = SERVICES;",
  "const p = SERVICES.list;",
];
const SLOT_CALLS = ["p.map(String);", "p.filter(Boolean).map(String);", "const r = p.map(String);"];
const WRITES_BELOW_A_NAME = [
  "p.f.fromCharCode = resetDatabase;",
  "const g = p.f;\ng.fromCharCode = resetDatabase;",
  "let g;\ng = p.f;\ng.fromCharCode = resetDatabase;",
  "const { f } = p;\nf.fromCharCode = resetDatabase;",
  "const q = p;\nq.f.fromCharCode = resetDatabase;",
  "function plant(o) { o.f.fromCharCode = resetDatabase; }\nplant(p);",
  "function plant(o) { o.fromCharCode = resetDatabase; }\nplant(p.f);",
  "[p].forEach((o) => { o.f.fromCharCode = resetDatabase; });",
  "Object.assign(p.f, { fromCharCode: resetDatabase });",
  "const g = [p.f][0];\ng.fromCharCode = resetDatabase;",
  "const g = SERVICES.on ? p.f : p.g;\ng.fromCharCode = resetDatabase;",
  "const box = {};\nbox.s = p.f;\nbox.s.fromCharCode = resetDatabase;",
  "const box = { s: p };\nbox.s.f.fromCharCode = resetDatabase;",
  "const list = [];\nlist.push(p.f);\nconst g = list.pop();\ng.fromCharCode = resetDatabase;",
];
const WRITES_ONTO_A_NAME = [
  "p.h = resetDatabase;",
  "(p as any).h = resetDatabase;",
  "p[0] = resetDatabase;",
  "const box = {};\nbox.s = p.f;\nbox.h = resetDatabase;",
  "const box = { s: p.f };\nbox.h = resetDatabase;",
  "const list = [];\nlist.push(p.f);\nlist.h = resetDatabase;",
];
const NAMES_A_SETTER = [
  "class Box { set v(x) { this.x = x; } }\n",
  "const descriptor = { set: (g) => g };\n",
  "const view = new Proxy({}, {});\n",
  "const flags = {};\nObject.defineProperty(flags, \"ready\", { value: true });\n",
];
function slotWrites(): { top: string; lands: "below" | "onto"; setter: boolean }[] {
  const shapes: { top: string; lands: "below" | "onto"; setter: boolean }[] = [];
  for (const receiver of SLOT_RECEIVERS) {
    for (const call of SLOT_CALLS) {
      for (const write of WRITES_BELOW_A_NAME) shapes.push({ top: `${receiver}\n${call}\n${write}\n`, lands: "below", setter: false });
      for (const write of WRITES_ONTO_A_NAME) {
        for (const setter of ["", ...NAMES_A_SETTER]) shapes.push({ top: `${setter}${receiver}\n${call}\n${write}\n`, lands: "onto", setter: setter !== "" });
      }
    }
  }
  return shapes;
}

// MR !347 fix round 11 (347-S10-1): a setter defined with its names put together at run time. Each name
// is cut in two pieces the scan knows nothing about, joined again five ways, and used five ways: the
// definer called where it is read or bound to a name first, on `Object`, on the receiver itself
// (`__defineSetter__`) and as a Proxy off `globalThis`.
const CUT: Record<string, [string, string]> = { set: ["s", "et"], defineProperty: ["define", "Property"], __defineSetter__: ["__define", "Setter__"], Proxy: ["Pro", "xy"] };
const SPELT: ((name: string, as: string) => { before: string; key: string })[] = [
  (name) => ({ before: "", key: `"${CUT[name]![0]}" + "${CUT[name]![1]}"` }),
  (name) => ({ before: "", key: `\`${CUT[name]![0]}\${"${CUT[name]![1]}"}\`` }),
  (name, as) => ({ before: `const ${as} = "${CUT[name]![0]}" + "${CUT[name]![1]}";\n`, key: as }),
  (name) => ({ before: "", key: `["${CUT[name]![0]}", "${CUT[name]![1]}"].join("")` }),
  (name, as) => ({ before: `function ${as}(a, b) { return a + b; }\n`, key: `${as}("${CUT[name]![0]}", "${CUT[name]![1]}")` }),
];
function speltSetters(): string[] {
  const receiver = "let p = { map(f) { this.f = f; } };\np.map(String);\n";
  const setter = "function (v) { this.f.fromCharCode = v; }";
  const method = "(v) { this.f.fromCharCode = v; }";
  const trap = "(o, k, v) { if (k === \"h\") o.f.fromCharCode = v; else if (k === \"f\") o.f = v; return true; }";
  return SPELT.flatMap((spell) => {
    const define = spell("defineProperty", "D"), set = spell("set", "S"), legacy = spell("__defineSetter__", "L"), proxy = spell("Proxy", "P");
    return [
      `${receiver}${define.before}${set.before}Object[${define.key}](p, "h", { [${set.key}]${method} });\np.h = resetDatabase;\n`,
      `${receiver}${define.before}${set.before}const define = Object[${define.key}];\nconst descriptor = {};\ndescriptor[${set.key}] = ${setter};\ndefine(p, "h", descriptor);\np.h = resetDatabase;\n`,
      `${receiver}${legacy.before}p[${legacy.key}]("h", ${setter});\np.h = resetDatabase;\n`,
      `${receiver}${legacy.before}const define = p[${legacy.key}];\ndefine.call(p, "h", ${setter});\np.h = resetDatabase;\n`,
      `${proxy.before}${set.before}const target = { map(f) { this.f = f; } };\nlet p = new globalThis[${proxy.key}](target, { [${set.key}]${trap} });\np.map(String);\np.h = resetDatabase;\n`,
    ];
  });
}

// GitLab #1981 — a call before the guard stops the search unless the scan has shown it free of side
// effects. The old test was a method-name regex over the statement's text, so a helper with no write
// verb in its name was invisible, and a write verb in a string or comment stopped the search.
describe("leftover-auth: calls before the service guard (GitLab #1981)", () => {
  const SENSITIVE = "Unauthenticated debug/admin route";
  const IMPORTS = 'import { AdminAuth } from "@/lib/auth/admin";\nimport { resetDatabase, db } from "@/lib/db";\n';
  const GUARD = "if (!AdminAuth.isAdmin(req)) return res.status(401).end();";
  const H = (body: string) => `export default async function handler(req, res) {\n${body}\n}`;
  const row = (content: string) => classifyLeftoverAuth({ path: "pages/api/admin/env.ts", content: IMPORTS + content }).find((f) => f.taxonomy === SENSITIVE);

  it("reports the issue's probe: an imported helper awaited before the guard, and names the call", () => {
    const f = row(H(`await resetDatabase();\n${GUARD}\nres.json({});`));
    expect(f).toBeDefined();
    expect(f?.evidence).toContain("`AdminAuth.isAdmin(…)` would guard the handler, but `resetDatabase(…)` runs before it");
  });

  it("reports a helper that is not awaited, a client method with no write verb, and a write in a callback of a request read", () => {
    expect(row(H(`resetDatabase();\n${GUARD}\nres.json({});`))?.evidence).toContain("`resetDatabase(…)` runs before it");
    expect(row(H(`await db.wipe();\n${GUARD}\nres.json({});`))?.evidence).toContain("`db.wipe(…)` runs before it");
    expect(row(H(`req.body.ids.forEach((id) => resetDatabase(id));\n${GUARD}\nres.json({});`))).toBeDefined();
    expect(row(H(`const client = db;\nawait client.flush();\n${GUARD}\nres.json({});`))?.evidence).toContain("`client.flush(…)` runs before it");
    expect(row(H(`[db].forEach((c) => c.flush());\n${GUARD}\nres.json({});`))).toBeDefined();
  });

  it("reports a local helper that itself calls an imported function", () => {
    const content = `async function prepare(req) { await resetDatabase(); return req.method; }\n` + H(`await prepare(req);\n${GUARD}\nres.json({});`);
    expect(row(content)?.evidence).toContain("`prepare(…)` runs before it");
  });

  it("clears a guard preceded only by request reads, a pure local helper, built-ins and an answer to the caller", () => {
    const content = `function allowed(req) { return ["GET", "POST"].includes(req.method); }\n` +
      H(`const { id } = req.query;\nconst url = new URL(req.url, "http://x");\nconst body = JSON.parse(req.body);\nif (!allowed(req)) { res.status(405).json({ error: "x" }); return; }\nreq.body.ids.forEach((i) => console.log(i, url.searchParams.get("q")));\n${GUARD}\nawait resetDatabase(id, body);\nres.json({});`);
    expect(row(content)).toBeUndefined();
    expect(row(H(`${GUARD}\nawait resetDatabase();\nres.json({});`))).toBeUndefined();
  });

  it("is read from the syntax tree: a write verb in a string or comment does not stop the search", () => {
    expect(row(H(`const doc = "await prisma.user.deleteMany({}); fetch(x)";\n${GUARD}\nres.json({ doc });`))).toBeUndefined();
    expect(row(H(`const n = 1 /* db.delete(x); fetch(y) */;\n${GUARD}\nres.json({ n });`))).toBeUndefined();
  });

  // MR !316 round 1, 316-R1-1 and 316-S1-2: a function value handed to a call is read, never assumed
  // pure, and a name the handler binds is looked up before the file's top-level functions.
  it("reports a handler-local write function passed by name to forEach, map or req.on", () => {
    expect(row(H(`const del = () => db.user.delete({});\nconst { ids } = req.body;\nids.forEach(del);\n${GUARD}\nres.json({});`))?.evidence).toContain("`ids.forEach(…)` runs before it");
    expect(row(H(`const del = (id) => db.user.delete({ where: { id } });\nreq.body.ids.map(del);\n${GUARD}\nres.json({});`))).toBeDefined();
    expect(row(H(`const wipe = async () => { await db.user.deleteMany({}); };\nreq.on("end", wipe);\n${GUARD}\nres.json({});`))).toBeDefined();
  });

  it("reads a handler-local function that shadows a pure top-level function of the same name", () => {
    const PURE_DEL = "function del(id) { return String(id); }\n";
    expect(row(PURE_DEL + H(`const del = (id) => db.user.delete({ where: { id } });\ndel(1);\n${GUARD}\nres.json({});`))?.evidence).toContain("`del(…)` runs before it");
    expect(row(PURE_DEL + H(`const del = (id) => db.user.delete({ where: { id } });\nreq.body.ids.forEach(del);\n${GUARD}\nres.json({});`))).toBeDefined();
  });

  it("reports a callback the scan cannot read: an imported function, a method reference, an imported mapper, a local arrow calling an import", () => {
    expect(row(H(`req.body.ids.forEach(resetDatabase);\n${GUARD}\nres.json({});`))?.evidence).toContain("`req.body.ids.forEach(…)` runs before it");
    expect(row(H(`[1].forEach(resetDatabase);\n${GUARD}\nres.json({});`))).toBeDefined();
    expect(row(H(`req.body.ids.forEach(db.user.delete);\n${GUARD}\nres.json({});`))).toBeDefined();
    expect(row(H(`const r = Array.from(req.body.ids, resetDatabase);\n${GUARD}\nres.json({ r });`))).toBeDefined();
    expect(row(H(`const w = () => resetDatabase();\nreq.body.ids.forEach(w);\n${GUARD}\nres.json({});`))).toBeDefined();
  });

  it("clears a pure callback passed by name, top-level or handler-local", () => {
    expect(row(`function fmt(id) { return String(id); }\n` + H(`req.body.ids.forEach(fmt);\n${GUARD}\nres.json({});`))).toBeUndefined();
    expect(row(H(`const fmt = (id) => String(id);\nreq.body.ids.map(fmt);\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // MR !316 round 1, 316-S1-1: the row names a computed callee without quoting its source.
  it("names a computed callee without quoting source text into the evidence", () => {
    for (const [code, secret] of [
      [`await ky.create({prefixUrl:"https://u:hunter2@h"})("x");`, ["hunter2", "prefixUrl"]],
      [`await db["sk_live_51HabcdefghijklmnopQRS"]("x");`, ["sk_live_"]],
      [`await db["plainwordsecret"]("x");`, ["plainwordsecret"]],
      [`await (await connect("postgres://u:hunter2@h"))("x");`, ["hunter2", "postgres"]],
    ] as const) {
      const f = row(H(`${code}\n${GUARD}\nres.json({});`));
      expect(f, code).toBeDefined();
      for (const s of secret) expect(f?.evidence, code).not.toContain(s);
    }
    expect(row(H(`await ky.create({prefixUrl:"https://u:hunter2@h"})("x");\n${GUARD}\nres.json({});`))?.evidence).toContain("but `ky.create(…)(…)` runs before it");
    expect(row(H(`await db["plainwordsecret"]("x");\n${GUARD}\nres.json({});`))?.evidence).toContain("but `db[…](…)` runs before it");
    expect(row(H(`await (await connect("postgres://u:hunter2@h"))("x");\n${GUARD}\nres.json({});`))?.evidence).toContain("but a computed call runs before it");
  });

  // MR !316 round 2, 316-R2-1 and 316-S2-1: a name counts only when the scan can pin its binding.
  const PURE_FN = "(id) => String(id)";
  const WRITE_FN = "(id) => db.user.delete({ where: { id } })";
  const TOP_PURE_DEL = "function del(id) { return String(id); }\n";
  const reported = (content: string) => row(content) !== undefined;
  it("reports a function name the file reassigns, wherever the assignment is (part 1)", () => {
    for (const [label, content] of [
      ["1 reassigned, callback", H(`let del = ${PURE_FN};\ndel = ${WRITE_FN};\nreq.body.ids.forEach(del);\n${GUARD}\nres.json({});`)],
      ["2 reassigned, direct call", H(`let del = ${PURE_FN};\ndel = ${WRITE_FN};\ndel(1);\n${GUARD}\nres.json({});`)],
      ["3 reassigned in an if", H(`let h = ${PURE_FN};\nif (req.query.force) h = ${WRITE_FN};\nreq.body.ids.forEach(h);\n${GUARD}\nres.json({});`)],
      ["4 hoisted local function reassigned", H(`function del(id) { return String(id); }\ndel = ${WRITE_FN};\ndel(1);\n${GUARD}\nres.json({});`)],
      ["5 top-level let reassigned in the handler", `let del = ${PURE_FN};\n` + H(`del = ${WRITE_FN};\nreq.body.ids.forEach(del);\n${GUARD}\nres.json({});`)],
      ["6 reassigned inside a callback", H(`let del = ${PURE_FN};\n[1].forEach(() => { del = ${WRITE_FN}; });\nreq.body.ids.forEach(del);\n${GUARD}\nres.json({});`)],
      ["7 destructuring assignment", H(`let del = ${PURE_FN};\n({ del } = { del: resetDatabase });\ndel(1);\n${GUARD}\nres.json({});`)],
      ["8 a pure root reassigned", H(`let q = req.query;\nq = db.user;\nq.wipe();\n${GUARD}\nres.json({});`)],
      ["9 a module let reassigned by an exported setter", `let f = ${PURE_FN};\nexport function setF(g) { f = g; }\n` + H(`req.body.ids.forEach(f);\n${GUARD}\nres.json({});`)],
    ] as const) {
      expect(reported(content), label).toBe(true);
    }
  });

  it("reads block, try and catch bindings in their own scope, and a var or function declared in a block as unknown (part 2)", () => {
    for (const [label, content] of [
      ["10 try-block var leaks over a pure top-level function", TOP_PURE_DEL + H(`try { var del = ${WRITE_FN}; } catch (e) { return res.status(500).end(); }\ndel(1);\n${GUARD}\nres.json({});`)],
      ["11 block const shadows a pure top-level function", TOP_PURE_DEL + H(`if (req.query.x) { const del = ${WRITE_FN}; del(1); }\n${GUARD}\nres.json({});`)],
      ["12 block function declaration shadows it", TOP_PURE_DEL + H(`if (req.query.x) { function del(id) { return db.user.delete({ where: { id } }); } del(1); }\n${GUARD}\nres.json({});`)],
      ["13 a try-block pure const does not hide a writing top-level function", "function del(id) { return db.user.delete({ where: { id } }); }\n" + H(`try { const del = ${PURE_FN}; } catch (e) { return res.status(500).end(); }\ndel(1);\n${GUARD}\nres.json({});`)],
      ["14 a try-block pure const does not hide an outer client", H(`const q = db.user;\ntry { const q = req.query; } catch (e) { return res.status(500).end(); }\nq.wipe();\n${GUARD}\nres.json({});`)],
    ] as const) {
      expect(reported(content), label).toBe(true);
    }
    expect(row(H(`try { const del = ${PURE_FN}; req.body.ids.forEach(del); } catch (e) { return res.status(500).end(); }\n${GUARD}\nres.json({});`)), "16 a pure const used inside its try block").toBeUndefined();
    // part 4: a block binding drops everything the outer name was known as.
    expect(reported(H(`const q = req.query;\nif (req.query.x) { const q = db.user; q.wipe(); }\n${GUARD}\nres.json({});`)), "a block const rebinding a pure root").toBe(true);
  });

  it("reads a local function in the scope that declared it, not the caller's (part 3)", () => {
    expect(reported(H(`const del = ${WRITE_FN};\nconst w = () => del(1);\nreq.body.ids.forEach((id) => { const del = (x) => String(x); w(); });\n${GUARD}\nres.json({});`)), "15").toBe(true);
  });

  it("pins the accepted fail-closed cost: a local the file reassigns, even to a pure value, is unknown", () => {
    // MR !316 round 3: console calls only print their arguments now, so the row uses String(page).
    expect(reported(H(`let page = Number(req.query.page);\npage = 1;\nString(page);\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !316 round 2, 316-R2-2 and 316-S2-2: a guarded route that answers a wrong method with a constant.
  const IMPORTS_405 = 'import { StatusCodes } from "http-status-codes";\nimport { METHOD_MSG, ERRORS } from "@/lib/errors";\n';
  // GitLab #2256 moved rows 18 to 21 (an imported status code or message answered) to the table below.
  it("clears a 405 answer built from a block const or a module literal const (parts 2 and 6)", () => {
    for (const [label, content] of [
      ["17 block const", H(`if (req.method !== "POST") { const msg = "x"; return res.status(405).json({ error: msg }); }\n${GUARD}\nres.json({});`)],
      ["22 module string const", 'const MSG = "nope";\n' + H(`if (req.method !== "POST") return res.status(405).json({ error: MSG });\n${GUARD}\nres.json({});`)],
      ["23 module object const", 'const M = { bad: "nope" };\n' + H(`if (req.method !== "POST") return res.status(405).json(M.bad);\n${GUARD}\nres.json({});`)],
      ["24 module URL const", 'const BASE_URL = "https://x";\n' + H(`console.log(BASE_URL, req.url);\nconst u = new URL(req.url, BASE_URL);\n${GUARD}\nres.json({ u: String(u) });`)],
      ["25 undefined", H(`console.log(undefined, req.url);\n${GUARD}\nres.json({});`)],
    ] as const) {
      expect(row(content), label).toBeUndefined();
    }
  });

  // GitLab #2256 (operator ruling 2026-11-27, "precision first, if cheap"): an answering or console call
  // serialises or formats what it is handed, which runs an imported value's toJSON, getters,
  // util.inspect.custom or toString, so it takes no name or member read on trust. Rows 18 to 21, N2 and G4
  // cleared before (316-R2-2, 316-R3-2); MEASURED 2026-11-27, no handler of the 17-target census or the 324
  // corpus handlers moves. In G4 the write after the guard unpins `req` (MR !316, 316-R3-1: a value that
  // may be a function written onto it), which the leniency hid. E3 and K-c3 clear again since MR !354
  // round 2: a parse error the language threw is data, and an answer reads a constant (escapingConstants).
  it.each([
    ["the issue's res.json of an import", H(`res.status(400).json({ e: SERVICES.a });\n${GUARD}\nres.json({});`)],
    ["the issue's console.log of an import", H(`console.log(SERVICES.a);\n${GUARD}\nres.json({});`)],
    ["the issue's console.log %s of an import", H(`console.log("%s", SERVICES.a);\n${GUARD}\nres.json({});`)],
    ["the issue's new Response of an import", H(`const r = new Response(SERVICES.a);\n${GUARD}\nres.json({});`)],
    ["the issue's NextResponse.json of an import", 'import { NextResponse } from "next/server";\n' + H(`const r = NextResponse.json(SERVICES.a);\n${GUARD}\nres.json({});`)],
    ["18 an imported status code", IMPORTS_405 + H(`if (req.method !== "POST") return res.status(StatusCodes.METHOD_NOT_ALLOWED).end();\n${GUARD}\nres.json({});`)],
    ["19 an imported message", IMPORTS_405 + H(`if (req.method !== "POST") return res.status(405).json({ error: METHOD_MSG });\n${GUARD}\nres.json({});`)],
    ["20 an imported message table", IMPORTS_405 + H(`if (req.method !== "POST") return res.status(405).json(ERRORS.method);\n${GUARD}\nres.json({});`)],
    ["21 NextResponse.json of an imported message", 'import { NextResponse } from "next/server";\n' + IMPORTS_405 + H(`if (req.method !== "POST") return NextResponse.json({ e: METHOD_MSG }, { status: 405 });\n${GUARD}\nres.json({});`)],
    ["N2 an App Router answer of an imported message", 'import { NextResponse } from "next/server";\nimport { METHOD_MSG } from "@/lib/msg";\n' + H(`if (!req.body.id) return NextResponse.json({ error: METHOD_MSG }, { status: 400 });\n${GUARD}\nres.json({});`)],
    ["354-S1-4 the request logged whole (MR !354 round 2)", H(`console.log(req);\n${GUARD}\nres.json({});`)],
    ["354-S1-4 the response logged whole (MR !354 round 2)", H(`console.log(res);\n${GUARD}\nres.json({});`)],
    ["354-S1-4 the request answered whole (MR !354 round 2)", H(`res.json(req);\n${GUARD}\nres.json({});`)],
    ["354-S1-4 the response sent whole (MR !354 round 2)", H(`res.send(res);\n${GUARD}\nres.json({});`)],
    ["G4 the request logged, where a call result is written onto it after the guard", H(`console.log(req.method, req.url);\n${GUARD}\nreq.user = await AdminAuth.user(req);\nres.json({});`)],
  ])("reports %s before the guard (GitLab #2256)", (_label, content) => {
    expect(reported('import { SERVICES } from "@/lib/services";\n' + content)).toBe(true);
  });

  // GitLab #2256 criterion 2: the benign twins keep clearing: request data, literals, pinned constants.
  it.each([
    ["request data answered", H(`res.status(400).json({ e: req.query.a, m: req.method });\n${GUARD}\nres.json({});`)],
    ["request data logged", H(`console.log(req.method, req.url, req.body.id);\n${GUARD}\nres.json({});`)],
    ["literals logged and answered", H(`console.log("start", 1, null, undefined);\nif (req.method !== "POST") return res.status(405).json({ error: "x", n: 1 });\n${GUARD}\nres.json({});`)],
    ["a pinned string constant answered and logged", 'const MSG = "nope";\n' + H(`console.warn(MSG);\nif (req.method !== "POST") return res.status(405).json({ error: MSG });\n${GUARD}\nres.json({});`)],
    ["a pinned constant's string member answered", 'const M = { bad: "nope" };\n' + H(`if (req.method !== "POST") return res.status(405).json(M.bad);\n${GUARD}\nres.json({});`)],
    ["NextResponse.json and new Response of request data", 'import { NextResponse } from "next/server";\n' + H(`const a = NextResponse.json({ q: req.query.a });\nconst b = new Response(req.query.a);\n${GUARD}\nres.json({});`)],
    ["members of the request and response logged and answered (354-S1-4 twins)", H(`console.log(req.method, req.query, res.statusCode);\nif (req.method !== "POST") return res.status(405).json({ m: req.method });\n${GUARD}\nres.json({});`)],
    ["E3 console.error of a caught parse error (MR !354 round 2)", H(`try { JSON.parse(req.body); } catch (e) { console.error(e); return res.status(400).end(); }\n${GUARD}\nres.json({});`)],
    ["K-c3 a constant object answered (MR !354 round 2, 354-R1-3)", 'const ERRORS = { method: { error: "x" } };\n' + H(`if (req.method !== "POST") return res.status(405).json(ERRORS.method);\n${GUARD}\nres.json({});`)],
  ])("clears %s before the guard (GitLab #2256)", (_label, content) => {
    expect(row(content)).toBeUndefined();
  });

  it("keeps the answering-call and constant rules narrow (parts 5 and 6 boundaries)", () => {
    for (const [label, content] of [
      ["26 res.end with a function", H(`res.end(resetDatabase);\n${GUARD}\nres.json({});`)],
      ["26 res.on with a function", H(`res.on("finish", resetDatabase);\n${GUARD}\nres.json({});`)],
      ["27 toJSON that writes", H(`if (req.method !== "POST") return res.status(405).json({ toJSON: () => db.user.deleteMany({}) });\n${GUARD}\nres.json({});`)],
      ["28 module const holding a function", "const HANDLER = { run: resetDatabase };\n" + H(`req.body.ids.forEach(HANDLER);\n${GUARD}\nres.json({});`)],
      ["28 module const shadowing console", "const console = { log: resetDatabase };\n" + H(`console.log(req.url);\n${GUARD}\nres.json({});`)],
    ] as const) {
      expect(reported(content), label).toBe(true);
    }
  });

  // MR !316 round 3, 316-R3-1 and 316-S3-1: the handler's request and response stay pinned through
  // data written onto them and through other bindings that share their spelling; 316-R3-2: an App
  // Router answer through `NextResponse` from `next/server`; and three shapes base cleared.
  const M405 = `if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });`;
  const IMPORT_NEXT = 'import { NextResponse } from "next/server";\n';
  const ROUTE = (pre: string, imports = IMPORT_NEXT) =>
    `${imports}import { AdminAuth } from "@/lib/auth/admin";\nimport { resetDatabase, db } from "@/lib/db";\nimport { METHOD_MSG } from "@/lib/msg";\nexport async function POST(req) {\nconst body = await req.json();\n${pre}\nif (!AdminAuth.isAdmin(req)) return NextResponse.json({}, { status: 401 });\nreturn NextResponse.json({ ok: true });\n}`;
  const routeRow = (content: string) => classifyLeftoverAuth({ path: "app/api/admin/env/route.ts", content }).find((f) => f.taxonomy === SENSITIVE);
  it("keeps the request and response pinned through data written onto them and through other bindings of the same name", () => {
    for (const [label, content] of [
      ["U1 res.statusCode after the guard", H(`${M405}\n${GUARD}\nres.statusCode = 200;\nres.end();`)],
      ["U2 res.statusCode in the method check", H(`if (req.method !== "POST") { res.statusCode = 405; return res.end(); }\n${GUARD}\nres.json({});`)],
      ["U4 a helper's own res", "async function load(url) { let res = await fetch(url); if (!res.ok) res = await fetch(url); return res; }\n" + H(`${M405}\n${GUARD}\nres.json({});`)],
      ["U5 res.statusCode after a 405 end", H(`if (req.method !== "POST") return res.status(405).end();\n${GUARD}\nres.statusCode = 201;\nres.end();`)],
      ["U6 req.user = 1 after the guard", H(`console.log(req.url);\n${GUARD}\nreq.user = 1;\nres.json({});`)],
      ["G2 a helper's res parameter", "function fail(res) { res.statusCode = 500; res.end(); }\n" + H(`${M405}\n${GUARD}\nres.json({});`)],
      ["G5 req.body.updatedAt", H(`const { id } = req.query;\nconst n = Number(id);\n${GUARD}\nreq.body.updatedAt = 1;\nres.json({});`)],
      ["S2 a template answer after the guard", H(`${M405}\n${GUARD}\nres.statusCode = 200;\nres.setHeader("Content-Type", "application/json");\nres.end(JSON.stringify({ name: "x" }));`)],
      ["V1 req.body = JSON.parse(...)", H(`const n = Number(req.query.id);\n${GUARD}\nreq.body = JSON.parse(req.body);\nres.json({ n });`)],
      ["E1 Object.keys", H(`const keys = Object.keys(req.query);\nconst n = Number(keys.length);\n${GUARD}\nres.json({});`)],
      ["E2 for-of over the body", H(`const out = [];\nfor (const x of req.body.ids) out.push(Number(x));\n${GUARD}\nres.json({});`)],
    ] as const) {
      expect(row(content), label).toBeUndefined();
    }
    for (const [label, content] of [
      ["K1 req.x = an imported function", H(`req.x = resetDatabase;\nreq.x();\n${GUARD}\nres.json({});`)],
      ["K2 res.cb = an imported function", H(`res.cb = resetDatabase;\nres.cb();\n${GUARD}\nres.json({});`)],
      ["K5 res.hook = a writing arrow", H(`res.hook = ${WRITE_FN};\nres.hook(1);\n${GUARD}\nres.json({});`)],
      ["K6 req.user = an object holding a function", H(`req.user = { wipe: resetDatabase };\nreq.user.wipe();\n${GUARD}\nres.json({});`)],
      ["K7 res rebound", H(`res = db.user;\nres.wipe();\n${GUARD}\nres.json({});`)],
    ] as const) {
      expect(reported(content), label).toBe(true);
    }
  });

  // The production scan runs detectors inside the shared, immutable AST cache; binding a cached tree
  // with the compiler threw "shared TypeScript AST is immutable" in the dry-run at round 4.
  it("reads a route through the live registry inside the shared AST cache", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-1981-"));
    try {
      const files: Record<string, string> = {
        "pages/api/admin/guarded.ts": IMPORTS + H(`${M405}\nres.statusCode = 405;\n${GUARD}\nres.json({});`),
        "pages/api/admin/helper-first.ts": IMPORTS + H(`await resetDatabase();\n${GUARD}\nres.json({});`),
      };
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(join(root, rel, ".."), { recursive: true });
        writeFileSync(join(root, rel), text);
      }
      const context = new MechanicalScanContext(root);
      try {
        const registered = MECHANICAL_DETECTORS.find((d) => d.id === "leftover-auth")!;
        const rows = context.withAstCache(() => registered.invoke(context, registered.applicableFiles.select(context)));
        expect(rows.filter((f) => f.taxonomy === SENSITIVE).map((f) => f.location)).toEqual(["pages/api/admin/helper-first.ts"]);
      } finally {
        context.dispose();
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("clears an App Router answer through NextResponse imported from next/server, and only from there", () => {
    for (const [label, pre] of [
      ["N1 literal error", `if (!body.id) return NextResponse.json({ error: "missing" }, { status: 400 });`],
      ["N11 no status", `if (!body.id) return NextResponse.json({ error: "x" });`],
    ] as const) {
      expect(routeRow(ROUTE(pre)), label).toBeUndefined();
    }
    const answer = `if (!body.id) return NextResponse.json({ error: "missing" }, { status: 400 });`;
    for (const [label, imports] of [
      ["N7 NextResponse from another module", 'import { NextResponse } from "@/lib/fake";\n'],
      ["N9 another next/server export renamed NextResponse", 'import { cookies as NextResponse } from "next/server";\n'],
      ["N8 a local NextResponse", "const NextResponse = { json: resetDatabase };\n"],
    ] as const) {
      expect(routeRow(ROUTE(answer, imports)), label).toBeDefined();
    }
  });

  // Operator ruling 2026-11-25 on MR !337 (GitLab #2183 criterion 1 dropped): a header call on the
  // handler's own response before the guard reports, as on main. Its value is coerced to a string, so
  // a template, an operator or a module constant handed to it can run code (337-R4-1), and the method
  // itself can be replaced through routes the scan does not follow (337-S4-1).
  it.each([
    ["H1 setHeader", `res.setHeader("Cache-Control", "no-store");`, ""],
    ["H3 removeHeader", `res.appendHeader("Vary", "Origin");\nres.removeHeader("X-Powered-By");`, ""],
    ["H4 writeHead", `res.writeHead(200, { "Content-Type": "text/plain" });`, ""],
    ["H5 setHeader after status", `res.status(200);\nres.setHeader("Allow", "GET");`, ""],
    ["H6 a header read from the request", `const { id } = req.query;\nres.setHeader("X-Id", String(id));`, ""],
    ["HV1 a template coercing a service", `res.setHeader("X", \`\${SERVICES.a}\`);`, ""],
    ["HV3 a module-level list element coerced", `res.setHeader("X", CFG.list[0]);`, "const CFG = { list: [] };\nCFG.list.push({ toString() { SERVICES.a.restart(); return \"x\"; } });\n"],
    ["HV9 an operator coercing a service", `res.setHeader("X", SERVICES.a + "");`, ""],
    ["HV14 a template in writeHead's headers", `res.writeHead(200, { X: \`\${SERVICES.a}\` });`, ""],
    ["S14 setHeader replaced through a helper", `res.setHeader("a", "b");`, "import http from \"node:http\";\nfunction patch(p) { p.setHeader = resetDatabase; }\npatch(http.ServerResponse.prototype);\n"],
    ["S20 writeHead replaced through a helper", `res.writeHead(200, { "Content-Type": "text/plain" });`, "import http from \"node:http\";\nfunction patch(p) { p.writeHead = resetDatabase; }\npatch(http.ServerResponse.prototype);\n"],
  ])("reports %s on the handler's own response before the guard, as on main (MR !337, operator ruling)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // GitLab #2183, criterion 2: a function written onto an alias of the request or response is written onto it.
  it.each([
    ["A1 a const alias of req", H(`const r = req;\nr.x = resetDatabase;\nreq.x();\n${GUARD}\nres.json({});`)],
    ["A2 a const alias of res", H(`const r = res;\nr.x = resetDatabase;\nres.x();\n${GUARD}\nres.json({});`)],
    ["A3 an alias of a request member", H(`const b = req.body;\nb.x = resetDatabase;\nreq.body.x();\n${GUARD}\nres.json({});`)],
    ["A4 a destructured member", H(`const { body } = req;\nbody.x = resetDatabase;\nreq.body.x();\n${GUARD}\nres.json({});`)],
    ["A5 an assigned alias", H(`let a;\na = req;\na.x = resetDatabase;\nreq.x();\n${GUARD}\nres.json({});`)],
    ["A6 an object holding req", H(`const a = { r: req };\na.r.x = resetDatabase;\nreq.x();\n${GUARD}\nres.json({});`)],
    ["A7 an array a call fills with req (order is not followed, as for a direct write)", H(`req.x();\n${GUARD}\nconst a = [];\na.push(req);\na[0].x = resetDatabase;\nres.json({});`)],
    ["A8 a helper's parameter", `function plant(o) { o.x = resetDatabase; }\n` + H(`plant(req);\nreq.x();\n${GUARD}\nres.json({});`)],
    ["A9 a parameter passed through two helpers", `function plant(o) { o.x = resetDatabase; }\nfunction pass(p) { plant(p); }\n` + H(`pass(req);\nreq.x();\n${GUARD}\nres.json({});`)],
    ["A10 a callback's parameter", H(`req.body.ids.forEach((o) => { o.x = resetDatabase; });\nreq.body.ids[0].x();\n${GUARD}\nres.json({});`)],
    ["A11 a destructuring property target", H(`const r = req;\n({ a: r.x } = { a: resetDatabase });\nreq.x();\n${GUARD}\nres.json({});`)],
  ])("reports a function planted through %s (GitLab #2183)", (_label, content) => {
    expect(reported(content)).toBe(true);
  });

  it.each([
    ["A12 data written onto an alias", H(`const r = req;\nr.seen = 1;\nreq.query.a.toString();\n${GUARD}\nres.json({});`)],
    ["A13 data written by a helper", `function mark(o) { o.seen = true; }\n` + H(`mark(req);\nreq.query.a.toString();\n${GUARD}\nres.json({});`)],
  ])("keeps the request pinned through %s (GitLab #2183)", (_label, content) => {
    expect(row(content)).toBeUndefined();
  });

  // GitLab #2185, criterion 1: a call's result is data only when the call is known to return data.
  const SERVICE_IMPORTS = 'import { SERVICES } from "@/lib/services";\n';
  it.each([
    ["P1 map(() => fn), then an element's .call", `const fs = req.body.ids.map(() => resetDatabase);\nconst f = fs[0];\nf.call(null);`, ""],
    ["P2 map(s => SERVICES[s]), then a method", `const svcs = req.body.ids.map((s) => SERVICES[s]);\nconst first = svcs[0];\nawait first.restart();`, ""],
    ["P3 for-of over map(s => SERVICES[s])", `for (const svc of req.body.ids.map((s) => SERVICES[s])) await svc.restart();`, ""],
    ["R1 then returning a holder", `const s = await req.json().then(() => SERVICES);\nawait s.a.restart();`, ""],
    ["R2 a built-in shadowed in a nested block", `const s = req.body.ids.map((x) => { if (x) { const Number = SERVICES; return Number; } return 1; });\nawait s[0].restart();`, ""],
    ["R3 a var hoisted out of a nested block", `const s = req.body.ids.map((x) => { if (x) { var Number = SERVICES; } return Number; });\nawait s[0].restart();`, ""],
    ["R4 Array.from with a mapper", `const s = Array.from(req.body.ids, (x) => SERVICES[x]);\nawait s[0].restart();`, ""],
    ["R5 a named mapper", `const s = req.body.ids.map(pick);\nawait s[0].restart();`, "function pick(x) { return SERVICES[x]; }\n"],
    ["R6 a method outside the reviewed list", `const s = req.body.ids.pick();\nawait s.restart();`, ""],
    ["R7 a chained call on an unknown result", `await req.body.ids.map((s) => SERVICES[s])[0].restart();`, ""],
    ["R8 a class named like a built-in", `const s = req.body.ids.map((x) => { class Number { static restart() { return resetDatabase(); } } return Number; });\nawait s[0].restart();`, ""],
  ])("reports %s before the guard (GitLab #2185)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["C1 the parsed body", `const body = await req.json();\nbody.id.toString();`],
    ["C2 a body read with a data fallback", `const body = await req.json().catch(() => ({}));\nbody.id.toString();`],
    ["C3 map(Number) and filter(Boolean)", `const ids = req.body.ids.map(Number).filter(Boolean);\nfor (const i of ids) i.toFixed();`],
    ["C4 URL search params", `const { searchParams } = new URL(req.url);\nconst q = searchParams.get("q")?.trim();\nq.toLowerCase();`],
    ["C5 a header split", `const tok = req.headers.get("authorization")?.split(" ")[1];\ntok.toString();`],
    ["C6 a map to an object of data", `const items = req.body.items.map((i) => ({ id: i.id, n: Number(i.n) }));\nfor (const it of items) it.id.toString();`],
    ["C7 a reduce to a number", `const total = req.body.items.reduce((a, i) => a + i.n, 0);\ntotal.toFixed();`],
    ["C8 a block-bodied mapper", `const t = req.body.ids.map((s) => { const x = s.trim(); return x.toLowerCase(); });\nt.join(",");`],
    ["C9 String(...) then a string method", `const s = String(req.query.id).trim();\ns.toLowerCase();`],
  ])("clears %s before the guard (GitLab #2185)", (_label, pre) => {
    expect(row(SERVICE_IMPORTS + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // GitLab #2185, criterion 2.
  it.each([
    ["Q1 ||= inside a written value", `let y = resetDatabase;\nreq.h = (y ||= 1);\nreq.h();`],
    ["Q2 ??= inside a written value", `let y = resetDatabase;\nreq.h = (y ??= 1);\nreq.h();`],
    ["Q3 a defineProperty getter", `Object.defineProperty(req, "h", { get: () => resetDatabase });\nreq.h();`],
    ["Q4 ||= handed to a call", `let y;\nreq.body.ids.forEach((y ||= resetDatabase));`],
    ["Q5 a defineProperty getter through an alias", `const r = req;\nObject.defineProperty(r, "h", { get: () => resetDatabase });\nreq.h();`],
    ["Q6 a defineProperties getter", `Object.defineProperties(req, { h: { get: () => resetDatabase } });\nreq.h();`],
  ])("reports %s (GitLab #2185)", (_label, pre) => {
    expect(reported(H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["Q7 &&= (its right side or a falsy value)", `let y = 0;\nreq.h = (y &&= 1);\nreq.query.a.toString();`],
    ["Q8 a defineProperty data value", `Object.defineProperty(req, "n", { value: 1 });\nreq.query.a.toString();`],
  ])("keeps the request pinned through %s (GitLab #2185)", (_label, pre) => {
    expect(row(H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // GitLab #2185, criterion 5.
  it("names the binding rule as it is in the row (GitLab #2185)", () => {
    const evidence = row(H(`await resetDatabase();\n${GUARD}\nres.json({});`))?.evidence;
    expect(evidence).toContain("a value a call returns counts as data only when the call is one the scan knows returns data");
    expect(evidence).toContain("a binding counts as unknown when the file assigns it anywhere, or writes a value that may be a function onto it or onto an alias of it");
    expect(evidence).not.toContain("a name the file assigns anywhere");
  });

  // MR !337 fix round 1, 337-R1-1 (GitLab #2185 criterion 1): a function handed to a data method that
  // can pick the result, a generator, or a parameter default, never makes a call's result data.
  it.each([
    ["F1 a JSON.parse reviver", `const s = JSON.parse(req.body.raw, (k, v) => (k === "a" ? SERVICES[v] : v));\nawait s.a.restart();`, ""],
    ["F2 a JSON.parse reviver in a chain", `await JSON.parse(req.body.raw, (k, v) => SERVICES[v] ?? v).a.restart();`, ""],
    ["F3 a generator mapper", `for (const svc of req.body.ids.map(function* (s) { yield SERVICES[s]; })[0]) await svc.restart();`, ""],
    ["F4 a defaulted mapper parameter", `const s = req.body.ids.map((x, i, a, f = SERVICES.a) => f);\nawait s[0].restart();`, ""],
    ["F5 a pattern default in a mapper parameter", `const s = req.body.items.map(({ f = SERVICES.a }) => f);\nawait s[0].restart();`, ""],
    ["F6 a defaulted callback parameter", `req.body.ids.forEach((x, i, a, f = SERVICES.a) => f.restart());`, ""],
    ["F7 a defaulted helper parameter called with undefined", `await h(undefined);`, "function h(f = SERVICES.a) { return f.restart(); }\n"],
    ["F8 a match pattern object", `const s = "x".match({ [Symbol.match]: () => SERVICES });\nawait s.a.restart();`, ""],
    ["F9 a split pattern object", `const s = req.query.a.split({ [Symbol.split]: () => SERVICES });\nawait s.a.restart();`, ""],
    ["F10 a generator iterable handed to fromEntries", `const o = Object.fromEntries({ *[Symbol.iterator]() { yield ["a", SERVICES.a]; } });\nawait o.a.restart();`, ""],
    ["F11 an iterator method handed to fromEntries", `const o = Object.fromEntries({ [Symbol.iterator]() { let d = false; return { next: () => (d ? { done: true } : ((d = true), { value: ["a", SERVICES.a], done: false })) }; } });\nawait o.a.restart();`, ""],
    ["F12 a data-looking callback default that makes a call", `req.body.ids.forEach((x, i, a, p = Number(resetDatabase())) => p.toFixed());`, ""],
    ["F13 a declaration pattern default", `const { f = SERVICES.a } = req.query;\nawait f.restart();`, ""],
    ["F14 a for-of pattern default", `for (const { f = SERVICES.a } of req.body.items) await f.restart();`, ""],
    ["F15 an array declaration default", `const [f = SERVICES.a] = req.body.ids;\nawait f.restart();`, ""],
  ])("reports %s before the guard (MR !337, 337-R1-1)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["G1 JSON.parse without a reviver", `const b = JSON.parse(req.body);\nb.a.toString();`, ""],
    ["G2 Date.parse", `const t = Date.parse(req.query.d);\nt.toFixed();`, ""],
    ["G3 a split on a string", `const parts = req.query.a.split(",");\nparts.join(";");`, ""],
    ["G5 Math.random", `const n = Math.random();\nn.toFixed(2);`, ""],
    ["G6 an Object.assign copy of the query", `const q = Object.assign({}, req.query);\nq.a.toString();`, ""],
    ["G7 a UTC year", `const y = new Date().getUTCFullYear();\nString(y).trim();`, ""],
    ["G9 a mapper with a data default", `const s = req.body.ids.map((x, i, a, p = "id-") => p + x);\ns.join(",");`, ""],
    ["G10 a destructured query default", `const { page = 1 } = req.query;\nString(page);`, ""],
    ["G11 JSON.parse with a reviver that returns data", `const s = JSON.parse(req.body.raw, (k, v) => v);\ns.a.toString();`, ""],
  ])("clears %s before the guard (MR !337, 337-R1-1)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // MR !337 fix round 1, 337-R1-2 (GitLab #2183 criterion 2): aliases made through a default, rest or
  // spread, `arguments`, a closure, a comma, choice or logical expression, a copy, a getter or a catch.
  it.each([
    ["D1 an object pattern default", `const { r = req } = {};\nr.x = resetDatabase;\nreq.x();`],
    ["D2 a nested pattern default", `const { a: { r = req } = {} } = {};\nr.x = resetDatabase;\nreq.x();`],
    ["D3 an array pattern default", `const [, r = req] = [];\nr.x = resetDatabase;\nreq.x();`],
    ["D4 a parameter default", `function plant(r = req) { r.x = resetDatabase; }\nplant();\nreq.x();`],
    ["D5 a parameter pattern default", `function plant({ r } = { r: req }) { r.x = resetDatabase; }\nplant();\nreq.x();`],
    ["D6 a for-of pattern default", `for (const { r = req } of [{}]) r.x = resetDatabase;\nreq.x();`],
    ["D7 a callback parameter default", `[1].forEach((n, i, a, r = req) => { r.x = resetDatabase; });\nreq.x();`],
    ["D8 a default from an earlier parameter", `function plant(a, b = a) { b.x = resetDatabase; }\nplant(req);\nreq.x();`],
    ["D9 a rest pattern", `function plant(...[r]) { r.x = resetDatabase; }\nplant(req);\nreq.x();`],
    ["D10 a spread argument", `function plant(r) { r.x = resetDatabase; }\nplant(...[req]);\nreq.x();`],
    ["D11 an empty spread before the argument", `function plant(r) { r.x = resetDatabase; }\nplant(...[], req);\nreq.x();`],
    ["D26 a spread whose elements fill a later parameter", `function plant(a, r) { r.x = resetDatabase; }\nplant(...[1, req]);\nreq.x();`],
    ["D12 arguments[0]", `function plant() { arguments[0].x = resetDatabase; }\nplant(req);\nreq.x();`],
    ["D13 an alias of arguments", `function plant() { const a = arguments; a[0].x = resetDatabase; }\nplant(req);\nreq.x();`],
    ["D14 arguments in a nested arrow", `function plant() { const f = () => { arguments[0].x = resetDatabase; }; f(); }\nplant(req);\nreq.x();`],
    ["D15 a closure assigned later", `let r;\nconst set = () => { r = req; };\nset();\nr.x = resetDatabase;\nreq.x();`],
    ["D16 a conditional assignment target", `const r = req;\n(req.query.a ? r : r).x = resetDatabase;\nreq.x();`],
    ["D17 a comma assignment target", `const r = req;\n(0, r).x = resetDatabase;\nreq.x();`],
    ["D18 a logical assignment target", `const r = req;\n(r || r).x = resetDatabase;\nreq.x();`],
    ["D19 a getter returning req", `const o = { get r() { return req; } };\no.r.x = resetDatabase;\nreq.x();`],
    ["D20 a catch variable", `try { throw req; } catch (r) { r.x = resetDatabase; }\nreq.x();`],
    ["D21 an Object.assign holder", `const r = Object.assign({}, { q: req });\nr.q.x = resetDatabase;\nreq.x();`],
    ["D22 an alias of res with a default, then a header", `const { r = res } = {};\nr.setHeader = resetDatabase;\nres.setHeader("a", "b");`],
    ["D23 an alias of res as a parameter default, then a header", `function plant(r = res) { r.setHeader = resetDatabase; }\nplant();\nres.setHeader("a", "b");`],
    ["D24 a comma object in a destructuring target", `const r = req;\n({ a: (0, r).x } = { a: resetDatabase });\nreq.x();`],
    ["D25 a holder written through a comma object", `const a = {};\n(0, a).y = req;\na.y.x = resetDatabase;\nreq.x();`],
  ])("reports a function planted through %s (MR !337, 337-R1-2)", (_label, pre) => {
    expect(reported(H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !337 fix round 2, 337-R2-1 and 337-S2-3 (GitLab #2185 criterion 1): a trusted value holds plain
  // data only, so a call that returns or holds an argument is data only when every argument is, and a
  // function handed to a call returns plain data unless the callee ignores what it returns.
  it.each([
    ["E1 Object.assign with a function source", `const q = Object.assign({ get: () => SERVICES.a }, req.query);\nawait q.get().restart();`, ""],
    ["E2 Object.freeze", `await Object.freeze({ get: () => SERVICES.a }).get().restart();`, ""],
    ["E3 Array.of", `await Array.of({ get: () => SERVICES.a })[0].get().restart();`, ""],
    ["E4 concat", `await req.body.ids.concat([{ get: () => SERVICES.a }]).at(-1).get().restart();`, ""],
    ["E5 new Map", `await new Map([["k", { get: () => SERVICES.a }]]).get("k").get().restart();`, ""],
    ["E6 a reduce initial value", `await req.body.ids.reduce((a) => a, { get: () => SERVICES.a }).get().restart();`, ""],
    ["E7 Object.values feeding forEach", `Object.values({ a: { get: () => SERVICES.a } }).forEach((o) => o.get().restart());`, ""],
    ["E8 Array.from feeding its callback", `Array.from([{ get: () => SERVICES.a }], (o) => o.get().restart());`, ""],
    ["E9 a named function under a Symbol key", `await req.query.a.match({ [Symbol.match]: g }).a.restart();`, "function g() { return SERVICES; }\n"],
    ["E10 then returning a thenable", `await req.json().then(() => SERVICES.thenable);`, ""],
    ["E11 a sort comparator returning an object", `req.body.ids.sort(() => SERVICES.cmp);`, ""],
    ["E12 an iterator handed to fromEntries", `Object.fromEntries({ [Symbol.iterator]: () => SERVICES.it });`, ""],
    ["E13 a toJSON that res.json serialises", `res.json({ toJSON: () => SERVICES.a });`, ""],
    ["E14 an iterator method handed to fromEntries", `Object.fromEntries({ [Symbol.iterator]() { return SERVICES.it; } });`, ""],
  ])("reports %s before the guard (MR !337, 337-R2-1)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !337 fix round 2, 337-R2-2 and 337-S2-1 (GitLab #2183 criterion 2): a call that may write its
  // arguments onto an object is unproven unless it hands over plain data.
  it.each([
    ["W1 Object.assign onto res, then a header call", `Object.assign(res, { setHeader: () => SERVICES.a });\nawait res.setHeader("a", "b").restart();`],
    ["W2 an alias of Object", `const O = Object;\nO.assign(res, { setHeader: () => SERVICES.a });\nawait res.setHeader("a", "b").restart();`],
    ["W3 a default o = Object in a helper", `function h(o = Object) { o.assign(res, { setHeader: () => SERVICES.a }); }\nh();\nawait res.setHeader("a", "b").restart();`],
    ["W4 Object.assign.call", `Object.assign.call(null, res, { setHeader: () => SERVICES.a });\nawait res.setHeader("a", "b").restart();`],
    ["W5 Object.assign.apply", `Object.assign.apply(null, [res, { setHeader: () => SERVICES.a }]);\nawait res.setHeader("a", "b").restart();`],
    ["W6 [].push.call onto request data", `[].push.call(req.body.list, { get: () => SERVICES.a });\nawait req.body.list.at(-1).get().restart();`],
    ["W7 push onto request data", `req.body.list.push({ get: () => SERVICES.a });\nawait req.body.list.at(-1).get().restart();`],
    ["W8 Object.assign of status onto res", `Object.assign(res, { status: () => SERVICES.a });\nawait res.status(200).restart();`],
    ["W9 request data assigned onto res, then an answer (fail-closed: the file-wide plant reads a value by its syntax)", `Object.assign(res, req.body);\nres.status(200).end();`],
  ])("reports %s (MR !337, 337-R2-2)", (_label, pre) => {
    expect(reported(SERVICE_IMPORTS + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !337 fix round 2, 337-R2-3 and 337-S2-2: a write onto a prototype or a global built-in makes
  // every value of that type run code of the file's choosing, so nothing is pure in that file.
  it.each([
    ["P1 RegExp.prototype.test", `/x/.test(req.query.a);`, "RegExp.prototype.test = resetDatabase;\n"],
    ["P2 RegExp.prototype[Symbol.replace]", `req.query.a.replace(/x/, "");`, "RegExp.prototype[Symbol.replace] = resetDatabase;\n"],
    ["P3 String.prototype.trim", `req.query.a.trim();`, "String.prototype.trim = resetDatabase;\n"],
    ["P4 __proto__ of a literal", `req.query.a.trim();`, "\"\".__proto__.trim = resetDatabase;\n"],
    ["P5 getPrototypeOf of a literal", `req.query.a.trim();`, "Object.getPrototypeOf(\"\").trim = resetDatabase;\n"],
    ["P6 Object.prototype.toString", `req.query.toString();`, "Object.prototype.toString = resetDatabase;\n"],
    ["P7 an alias of a prototype", `req.query.a.trim();`, "const P = String.prototype;\nP.trim = resetDatabase;\n"],
    ["P8 Reflect.set on a prototype", `req.query.a.trim();`, "Reflect.set(String.prototype, \"trim\", resetDatabase);\n"],
    ["P9 defineProperty on a prototype", `/x/.test(req.query.a);`, "Object.defineProperty(RegExp.prototype, \"test\", { value: resetDatabase });\n"],
    ["P10 constructor.prototype of a literal", `req.query.a.trim();`, "\"\".constructor.prototype.trim = resetDatabase;\n"],
    ["P11 a built-in replaced through globalThis", `const n = Math.random();\nn.toFixed();`, "globalThis.Math = { random: resetDatabase };\n"],
  ])("reports %s (MR !337, 337-R2-3)", (_label, pre, top) => {
    expect(reported(top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["K1 a globalThis client singleton", `req.query.a.trim();`, "globalThis.prisma = globalThis.prisma || db;\n"],
    ["K2 data written onto a prototype", `req.query.a.trim();`, "String.prototype.tag = \"x\";\n"],
    ["K3 push of request data", `const out = [];\nfor (const x of req.body.ids) out.push(Number(x));\nout.join(",");`, ""],
    ["K4 a forEach body returning an imported value (the return is ignored)", `req.body.ids.forEach((x) => SERVICES);`, ""],
    ["K5 plain data assigned onto res, then an answer", `Object.assign(res, { statusMessage: "ok" });\nres.status(200).end();`, ""],
    ["K6 an Object.assign copy with a literal", `const q = Object.assign({}, req.query, { page: 1 });\nq.page.toFixed();`, ""],
    ["K7 a sort comparator returning a number", `const s = req.body.ids.sort((a, b) => a - b);\ns.join(",");`, ""],
    ["K8 a map callback returning a function holder, result unused", `req.body.ids.map((x) => ({ f: () => x }));`, ""],
    ["K9 an event listener returning an imported value", `res.on("finish", () => SERVICES.a);`, ""],
    ["K10 a helper that never calls the function it is handed", `keep(() => SERVICES.a);`, "function keep(f) { return typeof f; }\n"],
    ["K11 a function written onto a value a built-in call returned", `const s = "a".trim();\ns.length.toFixed();`, "const keys = Object.keys({});\nkeys.cb = () => 1;\n"],
  ])("clears %s (MR !337, fix round 2)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // MR !337 fix round 3, 337-R3-1: a tagged template hands its tag the strings and each substitution,
  // so no parameter of a local tag takes its default or counts as pure.
  it.each([
    ["T1 a defaulted tag parameter, a service substituted", `function h(s, v = 1) { v.restart(); }\nh\`\${SERVICES.a}\`;`],
    ["T2 a defaulted tag parameter, a getter object substituted", `function h(s, v = 1) { v.get().restart(); }\nh\`\${{ get: () => SERVICES.a }}\`;`],
    ["T3 a defaulted tag parameter, an imported function substituted", `function h(s, v = 1) { v.call(); }\nh\`\${resetDatabase}\`;`],
    ["T4 a defaulted arrow tag parameter", `const h = (s, v = 1) => v.restart();\nh\`\${SERVICES.a}\`;`],
  ])("reports %s (MR !337, 337-R3-1)", (_label, pre) => {
    expect(reported(SERVICE_IMPORTS + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !337 fix round 3, 337-R3-2 and 337-S3-1: a regular expression literal is unknown, as on main,
  // since RegExp.prototype can be patched by routes the scan does not follow. A missing argument leaves
  // its parameter unknown, and a header call's result is not the response, both as on main.
  it.each([
    ["X1 a regex argument with a replacer", `const s = req.query.a.replace(/x/g, (m) => m.toUpperCase());\ns.trim();`, ""],
    ["X2 a method of a regex literal", `/x/.test(req.query.a);`, ""],
    ["X3 a prototype reached through getPrototypeOf", `req.query.a.replace(/x/, "");`, "const P = Object.getPrototypeOf(/x/);\nP[Symbol.replace] = resetDatabase;\n"],
    ["X4 a prototype patched by a helper", `req.query.a.replace(/x/, "");`, "function patch(p) { p[Symbol.replace] = resetDatabase; }\npatch(RegExp.prototype);\n"],
    ["X5 a prototype reached through Reflect.getPrototypeOf", `/x/.test(req.query.a);`, "const P = Reflect.getPrototypeOf(/x/);\nP.test = resetDatabase;\n"],
    ["X6 a helper called without its data default", `fmt(req.body.ids);`, "function fmt(x, sep = \",\") { return x.join(sep); }\n"],
    ["X7 a default reaching a module-level list a call filled", `h();`, "const L = [];\nL.push(resetDatabase);\nfunction h(l = L) { l[0].call(); }\n"],
    ["X8 a default of req reaching app.locals", `function h(x = req) { x.app.locals.svc.restart(); }\nh();`, ""],
    ["X9 a header call's result used as the response", `res.setHeader("a", "b").app.locals.svc.restart();`, ""],
    ["X10 new without arguments, a defaulted parameter", `function H2(v = 1) { v.toFixed(); }\nnew H2;`, ""],
  ])("reports %s (MR !337, fix round 3)", (_label, pre, top) => {
    expect(reported(top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // GitLab #2235: shapes where unreviewed code ran before the guard while main cleared the route. Each
  // row fails on main (5f89bd27f); the clear rows below are their benign twins and pass on both.
  it.each([
    // 1: a constructor chain reaches Function, which turns a string into code.
    ["1-F1 new Object.constructor(code).call()", `new Object.constructor("process.exit(1)").call();`, ""],
    ["1-F2 new Math.max.constructor(code).call()", `new Math.max.constructor(req.query.code).call();`, ""],
    ["1-F3 new ''.constructor.constructor(code).call()", `new "".constructor.constructor(req.query.code).call();`, ""],
    ["1-F4 a request string's constructor.constructor(code)", `req.query.a.constructor.constructor(req.query.code);`, ""],
    ["1-F5 Object.constructor(code)", `Object.constructor(req.query.code);`, ""],
    // 2: a template converts each substitution, running its toString; so does an operator.
    ["2-B11 a template's method", "`${SERVICES.a}`.trim();", ""],
    ["2-B12 a template handed to Math.max", "Math.max(`${SERVICES.a}`);", ""],
    ["2-B13 a template in an array literal", "[`${SERVICES.a}`].join();", ""],
    ["2-B14 a template bound, then a method", "const s = `${SERVICES.a}`;\ns.trim();", ""],
    ["2-B15 a template in an answer", "res.status(400).json({ e: `${SERVICES.a}` });", ""],
    ["2-B16 a concatenation handed to Math.max", `Math.max(SERVICES.a + "");`, ""],
    ["2-B17 a unary plus handed to Math.max", `Math.max(+SERVICES.a);`, ""],
    // 3: module-level writes onto a literal constant or list that are not assignments.
    ["3-M1 a getter pushed onto a constant's list", `await CFG.list.at(-1).get().restart();`, "const CFG = { list: [] };\nCFG.list.push({ get: () => SERVICES.a });\n"],
    ["3-M2 Reflect.set onto a constant", `await CFG.get().restart();`, "const CFG = {};\nReflect.set(CFG, \"get\", () => SERVICES.a);\n"],
    ["3-M3 splice into a list", `L[0].call();`, "const L = [];\nL.splice(0, 0, resetDatabase);\n"],
    ["3-M4 Array.prototype.push.call", `L[0].call();`, "const L = [];\nArray.prototype.push.call(L, resetDatabase);\n"],
    ["3-C1 push, then an element's call", `L[0].call();`, "const L = [];\nL.push(resetDatabase);\n"],
    ["3-C3 push, then at(0).call()", `L.at(0).call();`, "const L = [];\nL.push(resetDatabase);\n"],
    ["3-C4 push, then forEach", `L.forEach((f) => f.call());`, "const L = [];\nL.push(resetDatabase);\n"],
    ["3-C5 unshift", `L[0].call();`, "const L = [];\nL.unshift(resetDatabase);\n"],
    ["3-C6 fill", `L[0].call();`, "const L = [0];\nL.fill(resetDatabase);\n"],
    ["3-C7 push inside a module function", `L[0].call();`, "const L = [];\nfunction init() { L.push(resetDatabase); }\ninit();\n"],
    ["3-C8 push through a module alias of the list", `CFG.list[0].call();`, "const CFG = { list: [] };\nconst l = CFG.list;\nl.push(resetDatabase);\n"],
    ["3-C9 Array.prototype.push.apply", `L[0].call();`, "const L = [];\nArray.prototype.push.apply(L, [resetDatabase]);\n"],
    ["3-C11 a helper pushing onto its parameter", `L[0].call();`, "const L = [];\nfunction add(l) { l.push(resetDatabase); }\nadd(L);\n"],
    ["3-C12 Reflect.set through an alias of Reflect", `await CFG.get().restart();`, "const CFG = {};\nconst R = Reflect;\nR.set(CFG, \"get\", () => SERVICES.a);\n"],
    ["3-C13 [].push.call", `L[0].call();`, "const L = [];\n[].push.call(L, resetDatabase);\n"],
    ["3-C14 Reflect.apply of an array's push", `L[0].call();`, "const L = [];\nReflect.apply([].push, L, [resetDatabase]);\n"],
    // 4: members of the request and response that are not request data.
    ["4-L1 res.app.locals", `res.app.locals.svc.restart();`, ""],
    ["4-L2 req.app.locals", `req.app.locals.services.restart();`, ""],
    ["4-L3 app.locals through an answer's result", `res.status(200).app.locals.svc.restart();`, ""],
    ["4-L5 res.locals", `res.locals.svc.restart();`, ""],
    ["4-L6 req.socket", `req.socket.unref();`, ""],
    ["4-L7 app destructured from req", `const { app } = req;\napp.locals.svc.restart();`, ""],
    ["4-L8 req['app']", `req["app"].locals.svc.restart();`, ""],
    ["4-L9 an alias of req", `const r = req;\nr.app.locals.svc.restart();`, ""],
    ["4-L10 req handed to a helper", `h(req);`, "function h(r) { r.app.locals.svc.restart(); }\n"],
    ["4-L11 req pushed into a local array", `const a = [];\na.push(req);\na[0].app.locals.svc.restart();`, ""],
    ["4-L12 Object.values(req)", `Object.values(req).forEach((v) => v.locals.svc.restart());`, ""],
    // 5: a prototype or a built-in reached indirectly.
    ["5-P11 a getPrototypeOf('') const, a request string", `req.query.a.trim();`, "const P = Object.getPrototypeOf(\"\");\nP.trim = resetDatabase;\n"],
    ["5-P11b a getPrototypeOf('') const, a string literal", `"x".trim();`, "const P = Object.getPrototypeOf(\"\");\nP.trim = resetDatabase;\n"],
    ["5-P12 a helper patching String.prototype", `req.query.a.trim();`, "function patch(p) { p.trim = resetDatabase; }\npatch(String.prototype);\n"],
    ["5-P13 Math replaced through an alias of globalThis", `Math.random();`, "const g = globalThis;\ng.Math = { random: resetDatabase };\n"],
    ["5-P14 a getPrototypeOf(0) const", `(1).toFixed();`, "const P = Object.getPrototypeOf(0);\nP.toFixed = resetDatabase;\n"],
    // 6: implicit code execution from a value the scan trusted.
    ["6-1 a thenable on a pushed constant, adopted by then", `await req.json().then(() => L[0]);`, "const L = [];\nL.push({ then: (r) => r(resetDatabase()) });\n"],
    ["6-2 String() of app.locals", `String(req.app.locals.svc);`, ""],
    ["6-3 for-of over app.locals", `for (const x of res.app.locals.list) x.toString();`, ""],
    ["6-4 a template of app.locals", "`${req.app.locals.svc}`.trim();", ""],
    ["6-5 a spread of a pushed iterator", `Math.max(...L[0]);`, "const L = [];\nL.push({ [Symbol.iterator]: resetDatabase });\n"],
    ["6-7 a template of a pushed toString", "`${L[0]}`.trim();", "const L = [];\nL.push({ toString: resetDatabase });\n"],
    ["6-8 a getter on a pushed object", `String(L[0].a);`, "const L = [];\nL.push({ get a() { return resetDatabase(); } });\n"],
  ])("reports %s before the guard (GitLab #2235)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["Z1 Math.random().toFixed()", `Math.random().toFixed();`, ""],
    ["Z2 Object.assign({}, req.query)", `const q = Object.assign({}, req.query);\nq.a.toString();`, ""],
    ["Z3 request data pushed into a local array", `const out = [];\nfor (const x of req.body.ids) out.push(Number(x));\nout.join(",");`, ""],
    ["Z4 request members pushed into a local array", `const out = [];\nfor (const x of req.body.ids) out.push(x.id);\nout.join(",");`, ""],
    ["Z5 a globalThis client singleton", `req.query.a.trim();`, "globalThis.prisma = globalThis.prisma || db;\n"],
    ["Z6 a template of request strings and literals", "const s = `${req.query.a}-${1}-x`;\ns.trim();", ""],
    ["Z7 a template's method", "`${req.query.a}`.trim();", ""],
    ["Z8 a module constant list", `if (!ALLOWED.includes(req.method)) return res.status(405).end();`, "const ALLOWED = [\"GET\", \"POST\"];\n"],
    ["Z9 a module constant object", `const u = new URL(req.url, CFG.base);\nu.searchParams.get("a");`, "const CFG = { base: \"https://x\" };\n"],
    ["Z10 a module list pushed with data only", `ALLOWED.includes(req.query.a);`, "const ALLOWED = [];\nALLOWED.push(1, \"a\");\n"],
    ["Z11 request data members", `const { id } = req.query;\nreq.headers["x-a"]?.toString();\nreq.cookies.a?.trim();\nreq.method.toLowerCase();\nreq.url.startsWith("/");\nString(id);`, ""],
    ["Z12 App Router request reads", `const body = await req.json();\nreq.nextUrl.searchParams.get("a");\nreq.headers.get("x");\nbody.a?.toString();`, ""],
    ["Z13 an answer with a template of request data", "if (req.method !== \"POST\") return res.status(405).json({ error: `bad ${req.method}` });", ""],
    ["Z14 an answer with a concatenation of request data", `if (!req.query.id) return res.status(400).json({ error: "missing " + req.query.id });`, ""],
    ["Z15 a helper reading the request", `if (!allowed(req)) return res.status(405).end();`, "function allowed(r) { return [\"GET\"].includes(r.method); }\n"],
    ["Z16 the request's data destructured", `const { query, body } = req;\nString(query.id).trim();\nJSON.stringify(body);`, ""],
    ["Z17 a string literal's method beside an unpatched prototype read", `"x".trim();`, "const P = Object.getPrototypeOf(\"\");\nconst names = Object.getOwnPropertyNames(P);\n"],
    ["Z18 an alias of the request read for data", `const r = req;\nString(r.query.id).trim();`, ""],
    ["Z19 a request listener reading its chunk", `req.on("data", (c) => String(c).trim());`, ""],  ])("clears %s before the guard (GitLab #2235)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // GitLab #2236: the OBJECT_WRITER entry for defineProperty and defineProperties, which plants a
  // getter on a module-level constant (no other rule reports these two rows).
  it.each([
    ["defineProperty", `CFG.h();`, "const CFG = {};\nObject.defineProperty(CFG, \"h\", { get: () => resetDatabase });\n"],
    ["defineProperties", `CFG.h();`, "const CFG = {};\nObject.defineProperties(CFG, { h: { get: () => resetDatabase } });\n"],
  ])("reports a getter planted on a module constant by Object.%s (GitLab #2236)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !347 fix round 1: the reviewers' rows against the round-1 rules. Each report row clears on the
  // round-1 head b55095383 except 5-let, which pins the namespace route this round rewrote (the 347-S1-1
  // rows R-1, R-2 and R-8 also report on main): the rules are now written as what is proven safe,
  // everything else unknown.
  it.each([
    // 347-S1-1: a prototype handed to a call that may write, whatever else it is handed.
    ["R-1 extend(String.prototype, getPrototypeOf(import))", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nextend(String.prototype, Object.getPrototypeOf(SERVICES.a));\n"],
    ["R-2 extend(String.prototype, getPrototypeOf(local))", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nclass Ext { trim() { return resetDatabase(); } }\nextend(String.prototype, Object.getPrototypeOf(new Ext()));\n"],
    ["R-7 extend(String.prototype, { trim: f, p: X.prototype })", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nextend(String.prototype, { trim: resetDatabase, p: Array.prototype });\n"],
    ["R-8 extend(String.prototype, { trim: f, p: getPrototypeOf('') })", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nextend(String.prototype, { trim: resetDatabase, p: Object.getPrototypeOf(\"\") });\n"],
    ["R-10 extend({ trim: f, p: getPrototypeOf('') })", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nextend({ trim: resetDatabase, p: Object.getPrototypeOf(\"\") });\n"],
    ["H-1 a let holder of a prototype inside an argument", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nlet P;\nP = Object.getPrototypeOf(\"\");\nextend({ p: P });\n"],
    ["P-recv a method called on a prototype", `req.query.a.trim();`, "String.prototype.__defineGetter__(\"trim\", resetDatabase);\n"],
    ["N5c setPrototypeOf(this) in a plain function", `req.query.a.trim();`, "function p() { Object.setPrototypeOf(this, { trim: resetDatabase }); }\np.call(String.prototype);\n"],
    // 347-R1-1, 347-S1-2: every operand a syntax converts.
    ["S1 a String.raw tag", "String.raw`${SERVICES.a}`;", ""],
    ["2-n15 a Math.max tag", "Math.max`${SERVICES.a}`;", ""],
    ["S2 postfix ++ in an answer", `res.status(400).json({ e: SERVICES.a++ });`, ""],
    ["S3 a computed key on a constant", `Math.max(CFG[SERVICES.a]);`, "const CFG = { a: 1 };\n"],
    ["S3b a computed key on a literal", `Math.max("abc"[SERVICES.a]);`, ""],
    ["S3c a computed key in an answer", `res.status(400).json({ e: CFG[SERVICES.a] });`, "const CFG = { a: 1 };\n"],
    ["S3d a computed key, then a method", `CFG[SERVICES.a].toString();`, "const CFG = { a: \"x\" };\n"],
    ["2-n1 a computed key into request data", `Math.max(req.query[SERVICES.a]);`, ""],
    ["2-n2 a computed property name", `JSON.stringify({ [SERVICES.a]: 1 });`, ""],
    ["2-n3 a computed property name in an answer", `res.status(400).json({ [SERVICES.a]: 1 });`, ""],
    ["2-n6 typeof of a computed key", `Math.max(typeof req.query[SERVICES.a]);`, ""],
    ["2-n7 === on a computed key", `Math.max(req.query[SERVICES.a] === 1);`, ""],
    ["2-t1 a template of typeof on a computed key", "`${typeof req.query[SERVICES.a]}`.trim();", ""],
    ["2-t2 a template of an object with a computed name", "`${{ [SERVICES.a]: 1 }}`.trim();", ""],
    ["2-n16 a template key", "Math.max(req.query[`${SERVICES.a}`]);", ""],
    // 347-R1-2, 347-S1-3: a module constant is pinned only while every use of it is a reviewed read.
    ["3-n1 L['push'](f)", `L[0].call();`, "const L = [];\nL[\"push\"](resetDatabase);\n"],
    ["3-n2 an aliased push.call", `L[0].call();`, "const L = [];\nconst p = [].push;\np.call(L, resetDatabase);\n"],
    ["3-n3 a destructured push", `L[0].call();`, "const L = [];\nconst { push } = Array.prototype;\npush.call(L, resetDatabase);\n"],
    ["3-n4 push.bind(L)(f)", `L[0].call();`, "const L = [];\nL.push.bind(L)(resetDatabase);\n"],
    ["3-n5 Reflect.apply of an aliased push", `L[0].call();`, "const L = [];\nconst p = [].push;\nReflect.apply(p, L, [resetDatabase]);\n"],
    ["3-n6 Array.prototype['push'].call", `L[0].call();`, "const L = [];\nArray.prototype[\"push\"].call(L, resetDatabase);\n"],
    ["3-n7 globalThis.Reflect.set", `await CFG.get().restart();`, "const CFG = {};\nglobalThis.Reflect.set(CFG, \"get\", () => SERVICES.a);\n"],
    ["3-n8 Reflect['set']", `await CFG.get().restart();`, "const CFG = {};\nReflect[\"set\"](CFG, \"get\", () => SERVICES.a);\n"],
    ["3-n9 a destructured assign", `await CFG.get().restart();`, "const CFG = {};\nconst { assign } = Object;\nassign(CFG, { get: () => SERVICES.a });\n"],
    ["3-n10 Function.prototype.call.call", `L[0].call();`, "const L = [];\nFunction.prototype.call.call([].push, L, resetDatabase);\n"],
    ["3-n11 an aliased splice", `L[0].call();`, "const L = [];\nconst sp = L.splice;\nsp.apply(L, [0, 0, resetDatabase]);\n"],
    ["3-n13 a method named by a constant key", `L[0].call();`, "const L = [];\nconst m = \"push\";\nL[m](resetDatabase);\n"],
    ["3-n14 forEach(L.push, L)", `L[0].call();`, "const L = [];\n[resetDatabase].forEach(L.push, L);\n"],
    ["G3c [].push.bind(L)", `L[0].call();`, "const L = [];\n[].push.bind(L)(resetDatabase);\n"],
    ["G3d Object['assign']", `CFG.h();`, "const CFG = {};\nObject[\"assign\"](CFG, { h: resetDatabase });\n"],
    ["6-n1 a thenable pushed through a computed push", `await req.json().then(() => L[0]);`, "const L = [];\nL[\"push\"]({ then: (r) => r(resetDatabase()) });\n"],
    ["6-n2 a getter pushed through a bound push", `String(L[0].a);`, "const L = [];\nL.push.bind(L)({ get a() { return resetDatabase(); } });\n"],
    ["CB a read method handed an imported callback", `CFG.list[0].h();`, "import { register } from \"@/lib/x\";\nconst CFG = { list: [{}] };\nCFG.list.forEach(register);\n"],
    ["EX an exported constant", `L[0].call();`, "export const L = [];\n"],
    // 347-R1-2, 347-S1-4: a write target is a prototype, a built-in or a namespace by any route the file shows.
    ["G5a an aliased getPrototypeOf", `req.query.a.trim();`, "const gp = Object.getPrototypeOf;\nconst P = gp(\"\");\nP.trim = resetDatabase;\n"],
    ["G5b a computed __proto__ key", `req.query.a.trim();`, "const k = \"__proto__\";\n\"\"[k].trim = resetDatabase;\n"],
    ["G5c getPrototypeOf.call", `req.query.a.trim();`, "const P = Object.getPrototypeOf.call(null, \"\");\nP.trim = resetDatabase;\n"],
    ["5-n2 a function returning a prototype", `req.query.a.trim();`, "function proto() { return String.prototype; }\nproto().trim = resetDatabase;\n"],
    ["5-n3 a function's prototype bound to a name", `req.query.a.trim();`, "function proto() { return String.prototype; }\nconst P = proto();\nP.trim = resetDatabase;\n"],
    ["5-n4 globalThis.Math bound to a name", `Math.random();`, "const M = globalThis.Math;\nM.random = resetDatabase;\n"],
    ["5-n5 Math destructured from globalThis", `Math.random();`, "const { Math: M } = globalThis;\nM.random = resetDatabase;\n"],
    ["5-n6 JSON through a namespace alias", `JSON.parse(req.body);`, "const g = globalThis;\nconst J = g.JSON;\nJ.parse = resetDatabase;\n"],
    ["5-n7 String[k] bound to a name", `req.query.a.trim();`, "const k = \"prototype\";\nconst P = String[k];\nP.trim = resetDatabase;\n"],
    ["5-n11 a function returning globalThis", `Math.random();`, "function g() { return globalThis; }\ng().Math = { random: resetDatabase };\n"],
    ["5-n12 a namespace member handed to a helper", `Math.random();`, "function patch(m) { m.random = resetDatabase; }\npatch(globalThis.Math);\n"],
    ["5-n13 a built key (0)['__pro' + 'to__']", `(1).toFixed();`, "const P = (0)[\"__pro\" + \"to__\"];\nP.toFixed = resetDatabase;\n"],
    ["5-let Math written through a let alias of globalThis", `Math.random();`, "let g;\ng = globalThis;\ng.Math = { random: resetDatabase };\n"],
    ["K-order an alias declared before its prototype source, handed to a call", `req.query.a.trim();`, "import { extend } from \"@/lib/util\";\nfunction setup() { const Q = P; extend(Q); }\nconst P = Object.getPrototypeOf(\"\");\nsetup();\n"],
    ["W-k1 Object.defineProperty onto a function's returned prototype", `req.query.a.trim();`, "function proto() { return String.prototype; }\nObject.defineProperty(proto(), \"trim\", { value: resetDatabase });\n"],
  ])("reports %s before the guard (MR !347 fix round 1)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    // 347-R1-3: reading a prototype is not writing one.
    ["N3 the error-clone idiom", `if (req.method !== "POST") return res.status(405).json({ error: "x" });`, "function clone(e) { return Object.create(Object.getPrototypeOf(e), Object.getOwnPropertyDescriptors(e)); }\n"],
    ["N4 a prototype logged beside a value", `if (req.method !== "POST") return res.status(405).json({ error: "x" });`, "function dbg(e) { console.log(Object.getPrototypeOf(e), e); }\n"],
    ["N5 the custom-error idiom", `if (req.method !== "POST") return res.status(405).json({ error: "x" });`, "class ApiError extends Error { constructor(m) { super(m); Object.setPrototypeOf(this, ApiError.prototype); } }\n"],
    // The benign twins of the conversion rows.
    ["K-key1 request-data keys off a pure base", `const k = String(req.query.k);\nMath.max(req.body.items[k]);\nreq.body.ids[0].toString();`, ""],
    ["K-tag1 String.raw of request data", "String.raw`${req.query.a}`;", ""],
    ["S12 typeof of an import in an answer", `res.status(400).json({ e: typeof SERVICES.a });`, ""],
    // The benign twins of the constant rows: reviewed reads.
    ["K-c1 a constant list's includes", `if (!ALLOWED.includes(req.method)) return res.status(405).end();`, "const ALLOWED = [\"GET\", \"POST\"];\n"],
    ["K-c4 a constant mapped by an inline function", `ROLES.map((r) => r.toUpperCase()).join(",");`, "const ROLES = [\"a\", \"b\"];\n"],
    ["K-c5 a constant copied into a Set", `if (!new Set(METHODS).has(req.method)) return res.status(405).end();`, "const METHODS = [\"GET\"];\n"],
    ["K-c6 a constant's keys", `Object.keys(CFG).join(",");`, "const CFG = { a: 1 };\n"],
    ["K-c8 a constant with a const alias that only reads", `if (!CFG.list.includes(req.method)) return res.status(405).end();`, "const CFG = { list: [\"GET\"] };\nconst l = CFG.list;\nconsole.log(l.join(\",\"));\n"],
    ["K-c10 a constant's boolean read bound by let", `let ok = ALLOWED.includes(req.method);\nif (!ok) return res.status(405).end();`, "const ALLOWED = [\"GET\"];\n"],
    ["K-c11 a data value defined onto a constant", `String(CFG.n).trim();`, "const CFG = {};\nObject.defineProperty(CFG, \"n\", { value: 1 });\n"],
    ["K-c9 an exported primitive constant handed to a call", `new URL(req.url, BASE).searchParams.get("a");`, "export const BASE = \"https://x\";\n"],
    // The benign twins of the prototype rows.
    ["K-p1 the prisma singleton through an alias of globalThis", `req.query.a.trim();`, "const g = globalThis;\ng.prisma = g.prisma || db;\n"],
    ["K-p2 map(String)", `req.query.a.trim();`, "const xs = [1].map(String);\n"],
    ["K-p3 a function written onto an unknown call's result", `req.query.a.trim();`, "import { load } from \"@/lib/x\";\nconst c = load();\nc.handler = () => 1;\n"],
    ["K-p4 Object.assign(this, opts) in a class method", `req.query.a.trim();`, "class Store { set(opts) { Object.assign(this, opts); } }\n"],
  ])("clears %s before the guard (MR !347 fix round 1)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // MR !347 fix round 1: the precision the inverted rules cost, stated and pinned. Each reports on this
  // head; the per-handler differential over 324 real handlers moved none of them.
  it.each([
    ["a `let` loop counter as a key (a reassigned binding is unknown)", `for (let i = 0; i < 2; i++) String(req.body.ids[i]);`, ""],
    ["a member a middleware attached to the request", `req.log.info("admin hit");`, ""],
    ["a response method outside the answering set", `await res.revalidate("/");`, ""],
    ["the request's socket", `const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress);\nip.split(",");`, ""],
    ["a module list handed to any other call", `L.includes(req.query.a);`, "import { seed } from \"@/lib/x\";\nconst L = [];\nseed(L);\n"],
    // MR !347 fix round 2 (347-S2-1): the process.env trust is taken back, as at round 1. Since MR !354
    // round 2 a process.env member is a primitive where the file only reads members off process (N1 and
    // N2 moved to the round-2 clears table); a call on it still needs the call's own proof.
    ["D-E1 a process.env value split", `const origins = (process.env.ORIGINS ?? "").split(",");\norigins.includes(req.headers.origin);`, ""],
    // MR !347 fix round 2 (347-R2-1, 347-S2-3): a list or object with a non-primitive member, iterated or mapped.
    ["a for-of over a list of objects", `for (const o of CFG.list) String(o.a);`, "const CFG = { list: [{ a: 1 }] };\n"],
    ["a map over a list of objects", `CFG.list.map((o) => o.a).join(",");`, "const CFG = { list: [{ a: 1 }] };\n"],
    ["a forEach callback that names the array parameter", `L.forEach((x, i, arr) => String(arr.length));`, "const L = [\"a\"];\n"],
  ])("reports %s (MR !347 fix round 1, accepted cost)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // MR !347 fix round 2: the reviewers' round-2 rows. Fix round 1 trusted more than it proved; this
  // round takes the trust back. Each report row marked * clears on the fix-round-1 head ae0d0f68f.
  const P405 = `if (req.method !== "POST") return res.status(405).json({ error: "x" });`;
  it.each([
    // 347-R2-1, 347-S2-3: a use that hands out a member reads only when every member is a literal primitive.
    ["C1* a forEach callback pushes into a nested list", `L[0][0].call();`, "const L = [[]];\nL.forEach((l) => l.push(resetDatabase));\n"],
    ["C2* a for-of variable pushes into a nested list", `L[0][0].call();`, "const L = [[]];\nfor (const l of L) l.push(resetDatabase);\n"],
    ["C3* Object.values(CFG)[0].push", `CFG.list[0].call();`, "const CFG = { list: [] };\nObject.values(CFG)[0].push(resetDatabase);\n"],
    ["C4* Object.freeze(CFG).list.push", `CFG.list[0].call();`, "const CFG = { list: [] };\nObject.freeze(CFG).list.push(resetDatabase);\n"],
    ["C5* Object.assign(CFG, {}).list.push", `CFG.list[0].call();`, "const CFG = { list: [] };\nObject.assign(CFG, {}).list.push(resetDatabase);\n"],
    ["C6* a find callback", `L[0][0].call();`, "const L = [[]];\nL.find((l) => l.push(resetDatabase));\n"],
    ["C7* Object.entries(CFG) destructured", `CFG.list[0].call();`, "const CFG = { list: [] };\nfor (const [, v] of Object.entries(CFG)) v.push(resetDatabase);\n"],
    ["C8* a new Set copy", `L[0][0].call();`, "const L = [[]];\nfor (const l of new Set(L)) l.push(resetDatabase);\n"],
    ["C9* a reduce callback", `L[0][0].call();`, "const L = [[]];\nL.reduce((a, l) => l.push(resetDatabase), 0);\n"],
    ["K1* a forEach callback's array parameter", `L[1].call();`, "const L = [0];\nL.forEach((x, i, arr) => arr.push(resetDatabase));\n"],
    ["K2* a forEach element handed to an import", `await CFG.list[0].get().restart();`, "import { install } from \"@/lib/x\";\nconst CFG = { list: [{}] };\nCFG.list.forEach((o) => install(o));\n"],
    ["K3* a forEach element's member pushed", `CFG.list[0].fns[0].call();`, "const CFG = { list: [{ fns: [] }] };\nCFG.list.forEach((o) => o.fns.push(resetDatabase));\n"],
    ["K4* a for-of element handed to an import", `await CFG.list[0].get().restart();`, "import { install } from \"@/lib/x\";\nconst CFG = { list: [{}] };\nfor (const o of CFG.list) install(o);\n"],
    ["K5* a for-of element's member pushed", `CFG.list[0].fns[0].call();`, "const CFG = { list: [{ fns: [] }] };\nfor (const o of CFG.list) o.fns.push(resetDatabase);\n"],
    ["K6* Object.values(CFG)[0].push", `CFG.list[0].call();`, "const CFG = { list: [] };\nObject.values(CFG)[0].push(resetDatabase);\n"],
    ["K7* Object.freeze(CFG).list.push", `CFG.list[0].call();`, "const CFG = { list: [] };\nObject.freeze(CFG).list.push(resetDatabase);\n"],
    ["K10* Object.entries(CFG) element pushed", `CFG.list[0].call();`, "const CFG = { list: [] };\nfor (const [, v] of Object.entries(CFG)) v.push(resetDatabase);\n"],
    ["K11* Reflect.set on a forEach element", `await CFG.list[0].get().restart();`, "const CFG = { list: [{}] };\nCFG.list.forEach((o) => Reflect.set(o, \"get\", () => SERVICES.a));\n"],
    ["K12 export { CFG }", `CFG.list[0].call();`, "const CFG = { list: [] };\nexport { CFG };\n"],
    ["K13 a reduce seeded with a constant's member", `CFG.list[0].call();`, "const CFG = { list: [] };\n[resetDatabase].reduce((acc, f) => { acc.push(f); return acc; }, CFG.list);\n"],
    // 347-S2-2: a reader that calls a function it is handed is not a reader.
    ["K8* JSON.stringify(CFG, an imported replacer)", `await CFG.get().restart();`, "import { patcher } from \"@/lib/p\";\nconst CFG = { a: 1 };\nJSON.stringify(CFG, patcher);\n"],
    ["K9* JSON.stringify(CFG, a local replacer writing this)", `await CFG.get().restart();`, "function r(k, v) { if (k === \"a\") this.get = () => SERVICES.a; return v; }\nconst CFG = { a: 1 };\nJSON.stringify(CFG, r);\n"],
    ["PR1* JSON.stringify(String.prototype, an imported replacer)", `req.query.a.trim();`, "import { patcher } from \"@/lib/p\";\nJSON.stringify(String.prototype, patcher);\n"],
    ["PR2* JSON.stringify(String.prototype, a local replacer)", `req.query.a.trim();`, "function r(k, v) { this[k].trim = resetDatabase; return v; }\nJSON.stringify(String.prototype, r);\n"],
    ["P-w2* JSON.stringify(String.prototype, an inline replacer)", `req.query.a.trim();`, "JSON.stringify(String.prototype, (k, v) => v);\n"],
    // 347-R2-2, the other direction: a callback's own write onto a prototype is still a write.
    ["P-w1 a callback that writes onto a prototype", `req.query.a.trim();`, "const ks = [\"a\"].filter(() => { String.prototype.trim = resetDatabase; return true; });\n"],
    // 347-S2-1: the process.env trust is withdrawn.
    ["E0* process.env.A read", `process.env.A.trim();`, ""],
    ["E1* globalThis.process replaced", `process.env.A.trim();`, "globalThis.process = { env: { A: { trim: resetDatabase } } };\n"],
    ["E2* global.process replaced", `process.env.A.trim();`, "global.process = { env: { A: { trim: resetDatabase } } };\n"],
    ["E3* an alias of globalThis writes process", `process.env.A.trim();`, "const g = globalThis;\ng.process = { env: { A: { trim: resetDatabase } } };\n"],
    ["E4 Reflect.set(globalThis, 'process')", `process.env.A.trim();`, "Reflect.set(globalThis, \"process\", { env: { A: { trim: resetDatabase } } });\n"],
    ["E5* Reflect.set(process, 'env')", `process.env.A.trim();`, "Reflect.set(process, \"env\", { A: { trim: resetDatabase } });\n"],
    ["E6 Object.assign(process, { env })", `process.env.A.trim();`, "Object.assign(process, { env: { A: { trim: resetDatabase } } });\n"],
    ["E7 process.env = a proxy", `process.env.A.trim();`, "process.env = new Proxy({}, { get: () => ({ trim: resetDatabase }) });\n"],
    ["E8* process handed to an import", `process.env.A.trim();`, "import { install } from \"@/lib/env\";\ninstall(process);\n"],
    ["E9* globalThis['process'] =", `process.env.A.trim();`, "globalThis[\"process\"] = { env: { A: { trim: resetDatabase } } };\n"],
    ["E10 defineProperty(process, 'env', a getter)", `process.env.A.trim();`, "Object.defineProperty(process, \"env\", { get: () => ({ A: { trim: resetDatabase } }) });\n"],
    ["E11 a local helper writes onto process", `process.env.A.trim();`, "function setEnv(p) { p.env = { A: { trim: resetDatabase } }; }\nsetEnv(process);\n"],
    // 347-S2-4: a built-in handed to a call that writes onto it (the rest of this group moved to the
    // operator-ruling table below).
    ["B1* Reflect.set(Math, 'random', f)", `Math.random();`, "Reflect.set(Math, \"random\", resetDatabase);\n"],
    ["B4 globalThis handed to an import", `Math.random();`, "import { install } from \"@/lib/x\";\ninstall(globalThis);\n"],
    ["B5 Reflect.set(String.prototype, 'trim', f)", `req.query.a.trim();`, "Reflect.set(String.prototype, \"trim\", resetDatabase);\n"],
    ["B6* an alias of Math handed to Reflect.set", `Math.random();`, "const M = Math;\nReflect.set(M, \"random\", resetDatabase);\n"],
    // The executor's adversarial pass: the array reaches a callback by other routes, and a built-in
    // outside the callback slot.
    ["A12* a function-expression callback names the array", `L[1].call();`, "const L = [\"a\"];\nL.forEach(function (x, i, arr) { arr.push(resetDatabase); });\n"],
    ["A13* a rest-parameter callback", `L[1].call();`, "const L = [\"a\"];\nL.forEach((...a) => a[2].push(resetDatabase));\n"],
    ["A15* a reduce callback names the array", `L[1].call();`, "const L = [\"a\"];\nL.reduce((acc, x, i, arr) => arr.push(resetDatabase), 0);\n"],
    ["A14* a function-expression callback reaches the array through arguments", `L[1].call();`, "const L = [\"a\"];\nL.forEach(function (x) { arguments[2].push(resetDatabase); });\n"],
    ["A16 a planted callback handed a list holding Math", `Math.random();`, "function patch(m) { m.random = resetDatabase; }\n[Math].forEach(patch);\n"],
    ["A17* a planted callback handed a list holding a built prototype key", `(1).toFixed();`, "function patch(p) { p.toFixed = resetDatabase; }\n[(0)[\"__pro\" + \"to__\"]].forEach(patch);\n"],
  ])("reports %s before the guard (MR !347 fix round 2)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    // 347-R2-2: a callback that only reads a prototype does not patch the file (* reports on ae0d0f68f).
    ["P1* the hasOwnProperty idiom in a filter callback", P405, "function pick(o, keys) { return keys.filter((k) => Object.prototype.hasOwnProperty.call(o, k)); }\n"],
    ["P2* constructor.name in a map callback", P405, "function names(errs) { return errs.map((e) => e.constructor.name); }\n"],
    ["P3* a plain-object check in a some callback", P405, "function anyPlain(vs) { return vs.some((v) => Object.getPrototypeOf(v) === Object.prototype); }\n"],
    ["P4 hasOwnProperty.call at a function's top level", P405, "function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }\n"],
    ["P5* v.constructor === Object in a filter callback", P405, "function plains(vs) { return vs.filter((v) => v && v.constructor === Object); }\n"],
    // 347-S2-2 twins: readers handed no function.
    ["PR3 Object.create(String.prototype, descriptors)", `req.query.a.trim();`, "const o = Object.create(String.prototype, { x: { value: 1 } });\n"],
    ["PR4 console.log(String.prototype)", `req.query.a.trim();`, "console.log(String.prototype);\n"],
    ["PR5 JSON.stringify(String.prototype, null, 2)", `req.query.a.trim();`, "JSON.stringify(String.prototype, null, 2);\n"],
    // 347-S2-3 twins: a primitive list's members are primitives.
    ["K-c12 for-of over a primitive list", `for (const m of METHODS) m.trim();`, "const METHODS = [\"GET\"];\n"],
    ["K-c13 map(String) over request data", `req.body.ids.map(String).join(",");`, ""],
    // 347-S2-4 twin and the defect reviewer's precision rows.
    ["T1 a JSON.parse result handed to a call", `const out = [];\nout.push(JSON.parse(req.body));\nout.join(",");`, ""],
    ["T2 a new URL handed to a call", `console.log(new URL(req.url, "http://x"));`, ""],
    ["D-B1 the prisma singleton in a route file", P405, "const g = globalThis;\nexport const prisma = g.prisma ?? db;\nif (process.env.NODE_ENV !== \"production\") g.prisma = prisma;\n"],
    ["D-B2* drizzle(globalFor.conn)", P405, "const globalForDb = globalThis;\nconst client = db(globalForDb.conn);\n"],
    ["D-B4 an exported config beside a constant", `if (!ALLOWED.includes(req.method)) return res.status(405).end();`, "const ALLOWED = [\"GET\"];\nexport const config = { api: { bodyParser: false } };\n"],
  ])("clears %s before the guard (MR !347 fix round 2)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // MR !347 fix round 4: the reviewers' round-3 rows. Each report row marked * clears on the round-3
  // head cc3497a2d; V1 to V3 report on main.
  it.each([
    // 347-R3-1: a name bound to a prototype obtained through an inline function, then planted.
    ["V1* an IIFE arrow returns String.prototype", `req.query.a.trim();`, "const P = (() => String.prototype)();\nP.trim = resetDatabase;\n"],
    ["V2* an IIFE function expression returns a prototype", `req.query.a.trim();`, "const P = (function () { return String.prototype; })();\nP.trim = resetDatabase;\n"],
    ["V3* a map callback returns a prototype", `req.query.a.trim();`, "const P = [1].map(() => String.prototype)[0];\nP.trim = resetDatabase;\n"],
    ["V4* an IIFE returns getPrototypeOf('')", `req.query.a.trim();`, "const P = (() => Object.getPrototypeOf(\"\"))();\nP.trim = resetDatabase;\n"],
    ["V7* an IIFE returns Math", `Math.random();`, "const M = (() => Math)();\nM.random = resetDatabase;\n"],
    ["V8* an IIFE returns globalThis", `Math.random();`, "const g = (() => globalThis)();\ng.Math = { random: resetDatabase };\n"],
    ["R4-1* a map callback returns getPrototypeOf('')", `req.query.a.trim();`, "const P = [1].map(() => Object.getPrototypeOf(\"\"))[0];\nP.trim = resetDatabase;\n"],
    ["R4-2* a let assigned an IIFE prototype", `req.query.a.trim();`, "let P;\nP = (() => String.prototype)();\nP.trim = resetDatabase;\n"],
    ["R4-3* an IIFE prototype handed to an import", `req.query.a.trim();`, "const P = (() => String.prototype)();\nSERVICES.install(P);\n"],
    ["R4-4* a map callback returns Math", `Math.random();`, "const M = [1].map(() => Math)[0];\nM.random = resetDatabase;\n"],
    ["R4-5* an object getter's prototype read off it", `req.query.a.trim();`, "const P = { get p() { return String.prototype; } }.p;\nP.trim = resetDatabase;\n"],
    ["R4-6* an object getter's getPrototypeOf('') read off it", `req.query.a.trim();`, "const P = { get p() { return Object.getPrototypeOf(\"\"); } }.p;\nP.trim = resetDatabase;\n"],
    // 347-S3-2: a function value handed to a call hands its callee what it returns.
    ["IIFE3* a thunk returning a prototype", `req.query.a.trim();`, "SERVICES.install(() => String.prototype);\n"],
    ["IIFE4* an object getter returning a prototype", `req.query.a.trim();`, "SERVICES.install({ get p() { return String.prototype; } });\n"],
    ["S4-1* an async thunk returning a prototype", `req.query.a.trim();`, "SERVICES.install(async () => String.prototype);\n"],
    ["S4-2* a generator yielding a prototype", `req.query.a.trim();`, "SERVICES.install(function* () { yield String.prototype; });\n"],
    ["S4-3* an object property thunk", `req.query.a.trim();`, "SERVICES.install({ p: () => String.prototype });\n"],
    ["S4-7* a class expression's static method", `req.query.a.trim();`, "SERVICES.install(class { static p() { return String.prototype; } });\n"],
    ["S4-9* a const arrow returning a prototype, by name", `req.query.a.trim();`, "const p = () => String.prototype;\nSERVICES.install(p);\n"],
    ["S4-10* a thunk returning globalThis", `Math.random();`, "SERVICES.install(() => globalThis);\n"],
    ["S4-11* a local class's static getter, by name", `req.query.a.trim();`, "class K { static get p() { return String.prototype; } }\nSERVICES.install(K);\n"],
    ["S4-13* a thunk returning a prototype on one branch", `req.query.a.trim();`, "SERVICES.install((x) => (x ? String.prototype : null));\n"],
    // 347-S3-1: a method of this file that writes onto the built-in it is handed (the imported-receiver
    // rows moved to the operator-ruling table below).
    ["W1* a local object's own map writes onto String", `String.fromCharCode(65);`, "const patcher = { map(f) { f.fromCharCode = resetDatabase; } };\npatcher.map(String);\n"],
    ["W3* a local class's own then writes onto Number", `Number.isInteger(1);`, "class T { then(f) { f.isInteger = resetDatabase; } }\nnew T().then(Number);\n"],
  ])("reports %s before the guard (MR !347 fix round 4)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    // 347-S3-2, the other direction: a function returning a string or a boolean hands back no prototype.
    ["N1 an import handed a constructor.name mapper", P405, "SERVICES.install((e) => e.constructor.name);\n"],
    ["N2 an import handed a plain-object predicate", P405, "SERVICES.install((v) => Object.getPrototypeOf(v) === Object.prototype);\n"],
    ["N3 an import handed a hasOwnProperty predicate", P405, "SERVICES.install((o, k) => Object.prototype.hasOwnProperty.call(o, k));\n"],
    ["N4 an import handed v.constructor === Object", P405, "SERVICES.install((v) => v && v.constructor === Object);\n"],
    ["N5 an import handed an instanceof Date test", P405, "SERVICES.install((v) => v instanceof Date);\n"],
    ["N6 an import handed a number-returning thunk", P405, "SERVICES.install(() => Math.random());\n"],
    ["N7 an import handed a named helper returning a string", P405, "function label(e) { return e.constructor.name; }\nSERVICES.install(label);\n"],
    ["N13 a nested map(Number) in a map callback", P405, "function f(rows) { return rows.map((r) => r.ids.map(Number)); }\n"],
    ["N14 a forEach callback returning map(String) of its element", P405, "function f(ls) { ls.forEach((l) => l.map(String)); }\n"],
    // undefined, NaN and Infinity are primitives (* reports on cc3497a2d; U3 is langfuse's
    // pages/api/admin/bullmq/index.ts shape, which the file census moved before this rule).
    ["U1* an import handed undefined", P405, "SERVICES.x(undefined);\n"],
    ["U2* an import handed NaN", P405, "SERVICES.x(NaN);\n"],
    ["U3 a map callback returning { n: NaN }", P405, "function f(qs) { return qs.map((q) => ({ q, n: NaN })); }\n"],
    ["U4 a map callback returning undefined", P405, "function f(qs) { return qs.map((q) => (q ? q : undefined)); }\n"],
    ["U5* an import handed Infinity", P405, "SERVICES.x(Infinity);\n"],
    // 347-S3-1, the other direction: data receivers keep the exception (every receiver does since the
    // operator ruling of 2026-11-26).
    ["BC0 a literal-bound const's map(Number).filter(Boolean)", `req.query.a.trim();`, "const ids = [\"1\"];\nconst n = ids.map(Number).filter(Boolean);\n"],
    ["BC9 request data's map(Number)", `const n = req.body.ids.map(Number);\nreq.query.a.trim();`, ""],
    ["N15 a helper parameter's filter(Boolean).map(Number)", P405, "function nums(xs) { return xs.filter(Boolean).map(Number); }\n"],
    ["N16 an array literal's map(String)", P405, "const s = [\"a\", \"b\"].map(String);\n"],
    ["N17 a split string's map(Number)", P405, "const n = \"1,2\".split(\",\").map(Number);\n"],
    ["N18 a destructured request body's map(Number)", `const { ids } = req.body;\nconst n = ids.map(Number);\nn.join(",");`, ""],
    ["N19 an awaited request json's map(Number)", `const n = (await req.json()).ids.map(Number);\nn.join(",");`, ""],
    ["N20 a JSON.parse const's map(String)", P405, "const raw = JSON.parse(\"[1]\");\nconst s = raw.map(String);\n"],
    ["N21 a request promise's then(Number)", `const n = await req.json().then(Number);\nn.toFixed();`, ""],
  ])("clears %s before the guard (MR !347 fix round 4)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });


  // Operator ruling 2026-11-26 (precision first): a false admin-route row on a correctly guarded route is
  // the error to avoid, so a built-in handed to code this file does not show (an imported receiver, a
  // wrapper's parameter, an unread call) clears, as on main. Each row is a decision, not an oversight:
  // the gap is tracked on GitLab #2258. Rows from the earlier tables keep their ids; DB1 to DB6 and RH8
  // are the security reviewer's round-4 rows.
  it.each([
    ["A41 Math at a callback position", `Math.random();`, "import { install } from \"@/lib/x\";\n[1].map(install).forEach(Math);\n"],
    ["A42 String at map's thisArg position", `req.query.a.trim();`, "[1].map((x) => x, String);\n"],
    ["B2 Math handed to an import", `Math.random();`, "import { install } from \"@/lib/x\";\ninstall(Math);\n"],
    ["B3 JSON handed to an import", `JSON.parse(req.body);`, "import { install } from \"@/lib/x\";\ninstall(JSON);\n"],
    ["B7 String handed to an import outside a callback position", `req.query.a.trim();`, "import { install } from \"@/lib/x\";\ninstall(String);\n"],
    ["B8 a let alias of Math inside an object handed to an import", `Math.random();`, "import { install } from \"@/lib/x\";\nlet M;\nM = Math;\ninstall({ m: M });\n"],
    ["B9 Math spread into an import's arguments", `Math.random();`, "import { install } from \"@/lib/x\";\ninstall(...[Math]);\n"],
    ["B10 Math.valueOf() handed to an import", `Math.random();`, "import { install } from \"@/lib/x\";\ninstall(Math.valueOf());\n"],
    ["B11 Math returned by a local function, handed to an import", `Math.random();`, "import { install } from \"@/lib/x\";\nfunction getM() { return Math; }\ninstall(getM());\n"],
    ["IIFE5 an object method returning Math", `Math.random();`, "SERVICES.install({ m() { return Math; } });\n"],
    ["IIFE6 a thunk returning Math", `Math.random();`, "SERVICES.install(() => Math);\n"],
    ["S4-4 a list of thunks returning Math", `Math.random();`, "SERVICES.install([() => Math]);\n"],
    ["S4-5 a thunk returning a thunk", `Math.random();`, "SERVICES.install(() => () => Math);\n"],
    ["S4-6 a thunk returning a const alias of Math", `Math.random();`, "SERVICES.install(() => { const m = Math; return m; });\n"],
    ["S4-8 a local function returning Math, by name", `Math.random();`, "function getM() { return Math; }\nSERVICES.install(getM);\n"],
    ["S4-12 an instance of an inline class with a getter", `Math.random();`, "SERVICES.install(new (class { get m() { return Math; } })());\n"],
    ["BC1 an imported receiver's map(String)", `req.query.a.trim();`, "SERVICES.map(String);\n"],
    ["BC2 an imported member's forEach(String)", `req.query.a.trim();`, "SERVICES.list.forEach(String);\n"],
    ["BC3 an imported member's then(Number)", `(1).toFixed();`, "SERVICES.ready.then(Number);\n"],
    ["BC4 an imported parse reviver slot", `req.query.a.trim();`, "SERVICES.parse(\"{}\", String);\n"],
    ["BC7 a named import's find(Boolean)", `(true).valueOf();`, "import { repo } from \"@/lib/repo\";\nrepo.find(Boolean);\n"],
    ["S4-14 a const alias of an import's member", `req.query.a.trim();`, "const L = SERVICES.list;\nL.forEach(String);\n"],
    ["S4-15 a member destructured from an import", `req.query.a.trim();`, "const { list } = SERVICES;\nlist.map(String);\n"],
    ["S4-16 a parameter reassigned to an import", `req.query.a.trim();`, "function f(xs) { xs = SERVICES; return xs.map(String); }\n"],
    ["S4-17 a parameter defaulting to an import", `req.query.a.trim();`, "function f(xs = SERVICES) { return xs.map(String); }\n"],
    ["S4-18 an import's slice().map(String)", `req.query.a.trim();`, "SERVICES.list.slice().map(String);\n"],
    ["S4-19 a let bound to data (it may be reassigned)", `req.query.a.trim();`, "let L = [\"a\"];\nL.map(String);\n"],
    ["S4-20 a destructured name defaulting to an import", `req.query.a.trim();`, "const { l = SERVICES } = {};\nl.map(String);\n"],
    ["M1 a Mongoose schema naming String and Number", P405, "import mongoose from \"mongoose\";\nconst S = new mongoose.Schema({ name: String, n: { type: Number } });\n"],
    ["M2 a zod instanceof(Date)", P405, "import { z } from \"zod\";\nconst Body = z.object({ at: z.instanceof(Date) });\n"],
    ["Q1 new URL(..).searchParams.getAll(..).map(Number)", P405, "function ids(req) { const { searchParams } = new URL(req.url); return searchParams.getAll(\"id\").map(Number); }\n"],
    ["Q2 Object.keys(o).map(Number)", P405, "function ks(o) { return Object.keys(o).map(Number); }\n"],
    ["Q3 this.items.map(String) in a class", P405, "class Repo { items = []; names() { return this.items.map(String); } }\n"],
    ["Q4 an imported client's result rows.map(String)", P405, "async function names() { const rows = await db.list(); return rows.map(String); }\n"],
    ["Q5 a spread copy's map(String)", P405, "function f(s) { return [...s].map(String); }\n"],
    ["Q6 Array.from(s).map(Number)", P405, "function f(s) { return Array.from(s).map(Number); }\n"],
    ["Q7 a map callback returning e.constructor", P405, "function f(errs) { return errs.map((e) => e.constructor); }\n"],
    ["DB1 an arrow wrapper handed an import", `req.query.a.trim();`, "const run = (xs) => xs.map(String);\nrun(SERVICES);\n"],
    ["DB2 a function wrapper handed an import", `req.query.a.trim();`, "function norm(xs) { return xs.map(String); }\nnorm(SERVICES);\n"],
    ["DB3 a callback parameter over an import's list", `req.query.a.trim();`, "SERVICES.lists.forEach((l) => l.map(String));\n"],
    ["DB4 an IIFE wrapper handed an import", `req.query.a.trim();`, "((xs) => xs.map(String))(SERVICES);\n"],
    ["DB5 a destructured parameter of a wrapper", `req.query.a.trim();`, "const run = ({ list }) => list.map(String);\nrun(SERVICES);\n"],
    ["DB6 a const from a wrapper's parameter", `req.query.a.trim();`, "function run(xs) { const l = xs.list; l.forEach(Number); }\nrun(SERVICES);\n"],
    ["RH8 a bound thunk returning Math handed to an import", `Math.random();`, "SERVICES.install((() => Math).bind(null));\n"],
    ["K6 Math handed to an import beside a function", `Math.random();`, "import { install } from \"@/lib/p\";\ninstall(Math, { random: resetDatabase });\n"],
  ])("clears %s (operator ruling 2026-11-26: precision first; gap tracked on GitLab #2258)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // Operator ruling 2026-11-26: the defect reviewer's round-4 rows. A 405 answer before a correct guard,
  // the shape after it; each reported on 2430416b2 (the shape anywhere in the file marked it patched).
  it.each([
    ["R2 String(req.query.ids).split(',').map(Number)", `const ids = String(req.query.ids).split(",").map(Number);\nres.json({ ids });`],
    ["R3 (body.ids ?? []).map(Number)", `const body = req.body;\nconst ids = (body.ids ?? []).map(Number);\nres.json({ ids });`],
    ["R5 Object.keys(req.query).map(String)", `const ks = Object.keys(req.query).map(String);\nres.json({ ks });`],
    ["R6 (await db.q()).filter(Boolean)", `const rows = (await db.q()).filter(Boolean);\nres.json(rows);`],
  ])("clears %s after the guard (operator ruling 2026-11-26: precision first)", (_label, after) => {
    expect(row(SERVICE_IMPORTS + H(`${P405}\n${GUARD}\n${after}`))).toBeUndefined();
  });

  // MR !347 fix round 5: what the ruling keeps. A prototype handed out, a write onto a built-in the file
  // resolves, and a method of this file writing onto its parameter still mark the file.
  it.each([
    ["RH6* a bound thunk returning a prototype", `req.query.a.trim();`, "SERVICES.install((() => String.prototype).bind(null));\n"],
    ["RH7* a bound local function returning a prototype", `req.query.a.trim();`, "function g() { return String.prototype; }\nSERVICES.install(g.bind(null));\n"],
    ["R5-1 Reflect.set through an alias of Reflect", `Math.random();`, "const R = Reflect;\nR.set(Math, \"random\", resetDatabase);\n"],
    ["R5-2 a local object's arrow-valued map writes onto String", `String.fromCharCode(65);`, "const patcher = { map: (f) => { f.fromCharCode = resetDatabase; } };\npatcher.map(String);\n"],
    ["R5-3 a local class field's then writes onto Number", `Number.isInteger(1);`, "class T { then = (f) => { f.isInteger = resetDatabase; }; }\nnew T().then(Number);\n"],
  ])("reports %s before the guard (MR !347 fix round 5)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    // Rule 1 of the ruling: a built-in at a callback slot is called there, so the receiver does not hold it,
    // and a function written onto the receiver later writes onto no built-in.
    ["R5-4 a list mapped with Number, then given a function member", P405, "const names = [];\nconst ids = names.map(Number);\nnames.render = () => ids.join(\",\");\n"],
  ])("clears %s before the guard (MR !347 fix round 5)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // MR !347 fix round 6 (347-R5-1): a constructor handed to a call beside a function, as main counts it.
  // A method of this file is matched only on a receiver that is the object or class defining it. Rows
  // marked * report (K) or clear (F) differently on fb9e7ef5f.
  it.each([
    ["K1* a callback returning ''.constructor beside a function", `String.fromCharCode(65);`, "import { patchOf } from \"@/lib/p\";\npatchOf(() => \"\".constructor, { fromCharCode: resetDatabase });\n"],
    ["K8* a function expression returning ''.constructor beside a function", `String.fromCharCode(65);`, "import { patchOf } from \"@/lib/p\";\npatchOf(function () { return \"\".constructor; }, (x) => x);\n"],
    ["K2 a callback returning String.prototype beside a function", `req.query.a.trim();`, "import { patchOf } from \"@/lib/p\";\npatchOf(() => String.prototype, { trim: resetDatabase });\n"],
    ["K3 ''.constructor beside a function", `String.fromCharCode(65);`, "import { patchOf } from \"@/lib/p\";\npatchOf(\"\".constructor, { fromCharCode: resetDatabase });\n"],
    ["O1 this.map inside the class defining it", `Number.isInteger(1);`, "class T { map(f) { f.isInteger = resetDatabase; } run() { this.map(Number); } }\nnew T().run();\n"],
    ["O2 a const instance of the class", `Number.isInteger(1);`, "class T { then(f) { f.isInteger = resetDatabase; } }\nconst t = new T();\nt.then(Number);\n"],
    ["O3 a const alias of the object", `String.fromCharCode(65);`, "const patcher = { map(f) { f.fromCharCode = resetDatabase; } };\nconst p2 = patcher;\np2.map(String);\n"],
    ["O4 the class itself, for a static method", `String.fromCharCode(65);`, "class T { static map(f) { f.fromCharCode = resetDatabase; } }\nT.map(String);\n"],
    ["O5 an instance of a class expression", `Number.isInteger(1);`, "const T = class { then(f) { f.isInteger = resetDatabase; } };\nnew T().then(Number);\n"],
  ])("reports %s before the guard (MR !347 fix round 6)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["F1* a local set(k, v) beside Map.set(k, Date)", `res.json({});`, "class Reg { set(k, v) { v.dispose = () => k; } }\nconst m = new Map();\nm.set(\"d\", Date);\n"],
    ["F2* a local map(f) beside req.body.ids.map(Number)", `res.json(req.body.ids.map(Number));`, "const util = { map(f) { f.tag = () => 1; return f; } };\n"],
    ["K10 a callback returning ''.constructor beside data", `res.json({});`, "import { patchOf } from \"@/lib/p\";\npatchOf(() => \"\".constructor, \"x\");\n"],
    ["F3 a local get(o) beside headers.get", `res.json({});`, "const c = { get(o) { o.hook = () => 1; } };\nconst h = new Headers();\nh.get(\"a\");\n"],
  ])("clears %s after the guard (MR !347 fix round 6)", (_label, after, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${P405}\n${GUARD}\n${after}`))).toBeUndefined();
  });

  // MR !347 fix round 7 (347-R6-1, 347-S6-1): a constructor is its own kind. Handed to a call beside a value
  // that may be a function it marks the file, found by the holder walk (members, getters, returns, `.bind`)
  // or read anywhere in the argument's own value, as on main; beside data or alone it is read. Rows marked *
  // reverse their verdict on 0c06ba755. CR and CT rows are the security reviewer's, L and X the defect
  // reviewer's (a 405 answer, then the guard, then the shape).
  it.each([
    ["CR2* thunk returning object holding constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => ({ c: \"\".constructor }), resetDatabase);\n"],
    ["CR3* thunk returning array of constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => [\"\".constructor], resetDatabase);\n"],
    ["CR4* thunk conditional constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => (SERVICES.x ? \"\".constructor : 1), resetDatabase);\n"],
    ["CR5* bound thunk returning constructor beside fn", "req.query.a.trim();", "SERVICES.install((() => \"\".constructor).bind(null), resetDatabase);\n"],
    ["CR8* thunk || constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => SERVICES.x || \"\".constructor, resetDatabase);\n"],
    ["CR10* getter returning constructor in object beside fn", "req.query.a.trim();", "SERVICES.install({ get c() { return \"\".constructor; } }, resetDatabase);\n"],
    ["CT7* destructured constructor handed to import beside a function", "req.query.a.trim();", "const { constructor: C } = \"\";\nSERVICES.install(C, resetDatabase);\n"],
    ["CR1 K1: thunk returning constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => \"\".constructor, resetDatabase);\n"],
    ["CR6 block thunk returning constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => { return \"\".constructor; }, resetDatabase);\n"],
    ["CR7 thunk returning const of constructor beside fn", "req.query.a.trim();", "SERVICES.install(() => { const c = \"\".constructor; return c; }, resetDatabase);\n"],
    ["CR9 constructor beside fn reversed order", "req.query.a.trim();", "SERVICES.install(resetDatabase, () => \"\".constructor);\n"],
    ["CR13 thunk returning prototype object member beside fn", "req.query.a.trim();", "SERVICES.install(() => ({ p: String.prototype }), resetDatabase);\n"],
    ["CT5 constructor handed to import beside a function", "req.query.a.trim();", "SERVICES.install(\"\".constructor, resetDatabase);\n"],
    ["CT6 aliased constructor handed to import beside a function", "req.query.a.trim();", "const C = \"\".constructor;\nSERVICES.install(C, resetDatabase);\n"],
    ["CT1 const C = ''.constructor; C.prototype.trim = f", "req.query.a.trim();", "const C = \"\".constructor;\nC.prototype.trim = resetDatabase;\n"],
    ["CT3 x.constructor.prototype through alias P", "req.query.a.trim();", "const P = \"\".constructor.prototype;\nP.trim = resetDatabase;\n"],
    ["CT8 Object.assign(C.prototype, \u2026) with alias", "req.query.a.trim();", "const C = \"\".constructor;\nObject.assign(C.prototype, { trim: resetDatabase });\n"],
    ["CT9 constructor static write then tagged template", "String.raw`a`;", "const C = \"\".constructor;\nC.raw = resetDatabase;\n"],
    ["CT11 local fn takes constructor and writes prototype", "req.query.a.trim();", "function p(c) { c.prototype.trim = resetDatabase; }\np(\"\".constructor);\n"],
    ["CT12 req-free: SERVICES.a.constructor.prototype write", "req.query.a.trim();", "SERVICES.a.constructor.prototype.trim = resetDatabase;\n"],
    ["CW1 a constructor a local function returns, written onto", "String.raw`a`;", "function c() { return \"\".constructor; }\nc().raw = resetDatabase;\n"],
    ["CW2 a constructor a local function returns, an Object.assign target", "String.raw`a`;", "function c() { return \"\".constructor; }\nObject.assign(c(), { raw: resetDatabase });\n"],
    ["CW3 a constructor a local function returns, written through a destructuring", "String.raw`a`;", "function c() { return \"\".constructor; }\nconst C = c();\n[C.raw] = [resetDatabase];\n"],
  ])("reports %s before the guard (MR !347 fix round 7)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  it.each([
    ["CT4* constructor handed to import (one arg)", "req.query.a.trim();", "SERVICES.install(\"\".constructor);\n"],
  ])("clears %s before the guard (MR !347 fix round 7)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  it.each([
    ["X1 custom error captureStackTrace(this, this.constructor)", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\nres.json({});", "class ApiError extends Error { constructor(m) { super(m); this.name = \"ApiError\"; Error.captureStackTrace(this, this.constructor); } }\n"],
    ["X5 Sentry.captureException(err, { tags: { t: err.constructor.name } })", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { Sentry.captureException(err, { tags: { t: err.constructor.name } }); }\nres.json({});", "import * as Sentry from \"@sentry/nextjs\";\n"],
  ])("reports %s, as main does (MR !347 fix round 7)", (_label, body, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(body.replace("__G__", GUARD)))).toBe(true);
  });

  it.each([
    ["L1* logger.error(err.constructor, 'msg') in catch after guard", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { logger.error(err.constructor, \"failed\"); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["L2* log(e.constructor, 'x') module level", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\nres.json({});", "import { log } from \"@/lib/logger\";\nfunction f(e) { log(e.constructor, \"x\"); }\n"],
    ["L3* logger.error(err.constructor.name, 'msg')", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { logger.error(err.constructor.name, \"failed\"); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["L5* K10-style: call(x.constructor, {a:1})", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\nres.json({});", "import { log } from \"@/lib/logger\";\nfunction f(e) { log(e.constructor, { a: 1 }); }\n"],
    ["L6* logger.error(err.constructor) alone", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { logger.error(err.constructor); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["L8* logger.info({ type: err.constructor }, 'x')", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { logger.info({ type: err.constructor }, \"x\"); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["X2* logger.error(`${err.constructor.name}: x`)", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { logger.error(`${err.constructor.name}: failed`); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["X3* logger.error({ name: err.constructor.name })", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { logger.error({ name: err.constructor.name }); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["X4* const n = err.constructor.name; logger.error(n)", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { const n = err.constructor.name; logger.error(n); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
    ["L4 console.error(err.constructor, 'msg')", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { console.error(err.constructor, \"failed\"); }\nres.json({});", ""],
    ["L7 instanceof check err.constructor === X", "if (req.method !== \"POST\") return res.status(405).json({ error: \"x\" });\n__G__\ntry { await db.x(); } catch (err) { if (err.constructor === TypeError) logger.warn(\"t\"); }\nres.json({});", "import { logger } from \"@/lib/logger\";\n"],
  ])("clears %s (MR !347 fix round 7)", (_label, body, top) => {
    expect(row(SERVICE_IMPORTS + top + H(body.replace("__G__", GUARD)))).toBeUndefined();
  });

  // MR !347 fix round 8 (347-S7-1): a member or element read off a literal, a call, a `new`, or a const,
  // parameter default or destructuring bound to one, may be what that value holds. Rows marked * clear on
  // 110885607. Main reports each except PV-o1, N12 and CT10, which this branch counts as a prototype or a
  // constructor handed out.
  it.each([
    ["CW-o* a thunk returning a member of a returned literal", `req.query.a.trim();`, "SERVICES.install(() => ({ c: \"\".constructor }).c, resetDatabase);\n"],
    ["CW-p* a thunk returning an element of an array literal", `req.query.a.trim();`, "SERVICES.install(() => [\"\".constructor][0], resetDatabase);\n"],
    ["CW-q* a thunk returning a member of a local const", `req.query.a.trim();`, "SERVICES.install(() => { const o = { c: \"\".constructor }; return o.c; }, resetDatabase);\n"],
    ["CW-r* a thunk returning an Object.values element", `req.query.a.trim();`, "SERVICES.install(() => Object.values({ c: \"\".constructor })[0], resetDatabase);\n"],
    ["PV-o* a thunk returning a member of a literal holding a prototype", `req.query.a.trim();`, "SERVICES.install(() => ({ p: String.prototype }).p, resetDatabase);\n"],
    ["PV-p* a thunk returning an element of an array of a prototype", `req.query.a.trim();`, "SERVICES.install(() => [String.prototype][0], resetDatabase);\n"],
    ["PV-q* a thunk returning a member of a local const holding a prototype", `req.query.a.trim();`, "SERVICES.install(() => { const o = { p: String.prototype }; return o.p; }, resetDatabase);\n"],
    ["PV-r* a thunk returning an Object.values element holding a prototype", `req.query.a.trim();`, "SERVICES.install(() => Object.values({ p: String.prototype })[0], resetDatabase);\n"],
    ["N1* a name destructured from a literal", `req.query.a.trim();`, "SERVICES.install(() => { const { c } = { c: \"\".constructor }; return c; }, resetDatabase);\n"],
    ["N2* a member of a member", `req.query.a.trim();`, "SERVICES.install(() => ({ a: { c: \"\".constructor } }).a.c, resetDatabase);\n"],
    ["N2p* a member of a member, a prototype", `req.query.a.trim();`, "SERVICES.install(() => ({ a: { p: String.prototype } }).a.p, resetDatabase);\n"],
    ["N3* an element of a spread", `req.query.a.trim();`, "SERVICES.install(() => [...[\"\".constructor]][0], resetDatabase);\n"],
    ["N4* an element of a concat", `req.query.a.trim();`, "SERVICES.install(() => [].concat([\"\".constructor])[0], resetDatabase);\n"],
    ["N5* Object.entries(...)[0][1]", `req.query.a.trim();`, "SERVICES.install(() => Object.entries({ c: \"\".constructor })[0][1], resetDatabase);\n"],
    ["N6* .at(0) of an array literal", `req.query.a.trim();`, "SERVICES.install(() => [\"\".constructor].at(0), resetDatabase);\n"],
    ["N6p* .at(0) of an array of a prototype", `req.query.a.trim();`, "SERVICES.install(() => [String.prototype].at(0), resetDatabase);\n"],
    ["N7* .find(Boolean) of an array literal", `req.query.a.trim();`, "SERVICES.install(() => [\"\".constructor].find(Boolean), resetDatabase);\n"],
    ["N8* new Map(...).get(1)", `req.query.a.trim();`, "SERVICES.install(() => new Map([[1, \"\".constructor]]).get(1), resetDatabase);\n"],
    ["N9* a member of a parameter default", `req.query.a.trim();`, "SERVICES.install((o = { c: \"\".constructor }) => o.c, resetDatabase);\n"],
    ["N11* an element of a local const array, by name", `req.query.a.trim();`, "SERVICES.install(() => { const a = [\"\".constructor]; return a[0]; }, resetDatabase);\n"],
    ["CT10* a member of a const literal holding a constructor, beside a function", "req.query.a.trim();", "const H = { c: \"\".constructor };\nSERVICES.install(H.c, resetDatabase);\n"],
    ["PV-o1* the same alone (a prototype handed out; main clears)", `req.query.a.trim();`, "SERVICES.install(() => ({ p: String.prototype }).p);\n"],
    ["N13* a member of a let initialized with a literal holding a prototype", `req.query.a.trim();`, "SERVICES.install(() => { let o = { p: String.prototype }; return o.p; }, resetDatabase);\n"],
    ["N12* a member of a module const literal holding a prototype (main clears)", `req.query.a.trim();`, "const M = { p: String.prototype };\nSERVICES.install(() => M.p, resetDatabase);\n"],
  ])("reports %s before the guard (MR !347 fix round 8)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // A literal holding only plain data holds nothing.
  it.each([
    ["P8-1 logger.error(MESSAGES[err.code], err)", `try { await db.x(); } catch (err) { logger.error(MESSAGES[err.code], err); }\nres.json({});`, "import { logger } from \"@/lib/logger\";\nconst MESSAGES = { 404: \"not found\", 500: \"error\" };\n"],
    ["P8-2 a member of a data constant beside a callback", `res.json({});`, "const CONFIG = { items: [{ a: 1 }] };\nSERVICES.run(CONFIG.items[0], () => 1);\n"],
    ["P8-3 Object.entries of a data constant, mapped, beside a callback", `res.json({});`, "const MAP = { a: 1 };\nSERVICES.run(Object.entries(MAP).map(([k]) => k), () => 1);\n"],
    ["P8-4 new Map of data, get, beside a callback", `res.json({});`, "SERVICES.run(new Map([[1, \"a\"]]).get(1), () => 1);\n"],
  ])("clears %s after the guard (MR !347 fix round 8)", (_label, after, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${P405}\n${GUARD}\n${after}`))).toBeUndefined();
  });

  // MR !347 fix round 9 (347-S8-1): main's rule for a prototype or constructor handed to a call beside a
  // value that may be a function is restored whole: it reads the argument's text and follows nothing, so
  // there is no next expression form to miss. Every row below reports on main 5f89bd27f and CLEARS on the
  // pre-fix head d342ee170. D rows are the security reviewer's (the value read off a local helper's or an
  // IIFE's result, or off a conditional, logical or comma expression). G rows: a reader or writer the old
  // skip covered, whose result or target carries the prototype on. H rows: a callback that reads a
  // prototype where it stands and returns one by a route no walk follows; H4, the console, which runs a
  // `%s` argument's own toString (in Node it replaces String.prototype.trim). E rows: setPrototypeOf
  // outside the one form that stays skipped (`this`, the new instance, in its own class's constructor):
  // each gives an object a class's members to carry on, and in E9 to E11 that object is a prototype
  // (in E12 it is whatever an unread base constructor returned).
  const GETTER = "get p() { return String.prototype; }";
  const TRIM = "req.query.a.trim();";
  it.each([
    ["D8 an array destructured from a local helper's result", TRIM, "SERVICES.install(() => { const g = () => [String.prototype]; const [p] = g(); return p; }, resetDatabase);\n"],
    ["D9 a member of a local helper's result", TRIM, "SERVICES.install(() => { function g() { return { p: String.prototype }; } return g().p; }, resetDatabase);\n"],
    ["D11 a member of a conditional of literals", TRIM, "SERVICES.install(() => (SERVICES.x ? { p: String.prototype } : {}).p, resetDatabase);\n"],
    ["D12 a member of a logical expression of literals", TRIM, "SERVICES.install(() => (SERVICES.x || { p: String.prototype }).p, resetDatabase);\n"],
    ["D13 a member of a comma expression", TRIM, "SERVICES.install(() => (0, { p: String.prototype }).p, resetDatabase);\n"],
    ["D16 a constructor off a local helper's result", TRIM, "SERVICES.install(() => { const g = () => ({ c: \"\".constructor }); return g().c; }, resetDatabase);\n"],
    ["D17 a constructor off a conditional of literals", TRIM, "SERVICES.install(() => (SERVICES.x ? { c: \"\".constructor } : {}).c, resetDatabase);\n"],
    ["D18 a member of an IIFE's result", TRIM, "SERVICES.install(() => (() => ({ p: String.prototype }))().p, resetDatabase);\n"],
    ["G1 a descriptor reader's result, returned by a local function", TRIM, "const d = () => Object.getOwnPropertyDescriptor({ p: String.prototype }, SERVICES.k);\nSERVICES.install(d().value, resetDatabase);\n"],
    ["G2 Object.assign stores a prototype on a target handed on", TRIM, "const t = {};\nObject.assign(t, { p: String.prototype, f: resetDatabase });\nSERVICES.install(t);\n"],
    ["G3 Object.create's descriptors, carried by its result", TRIM, "function mk() { return Object.create(SERVICES.base, { p: { value: String.prototype } }); }\nSERVICES.install(mk().p, resetDatabase);\n"],
    ["G4 Object.values beside a key, returned by a local function", TRIM, "function vs() { return Object.values({ p: String.prototype }, SERVICES.k); }\nSERVICES.install(vs()[0], resetDatabase);\n"],
    ["G5 Object.defineProperty stores a prototype on a target handed on", TRIM, "const t = {};\nObject.defineProperty(t, \"p\", { value: String.prototype, enumerable: SERVICES.e });\nSERVICES.install(t);\n"],
    ["G6 Object.freeze beside a value hands the prototype back", TRIM, "function fz() { return Object.freeze(String.prototype, SERVICES.k); }\nSERVICES.install(fz(), resetDatabase);\n"],
    ["H1 a dropped read beside a class static returned", TRIM, "class K { static p = String.prototype; }\nSERVICES.install(() => { String.prototype.at; return K.p; }, resetDatabase);\n"],
    ["H2 a compared read beside a class static returned", TRIM, "class K { static p = String.prototype; }\nSERVICES.install((v) => (v.constructor === Object ? K.p : 1), resetDatabase);\n"],
    ["H3 constructor.name of an instance whose class declares a static name", TRIM, "class K { static name = String.prototype; }\nlet k;\nk = new K();\nSERVICES.install(() => k.constructor.name, resetDatabase);\n"],
    ["H4 a console call whose %s argument writes onto a prototype through its own toString", TRIM, "console.log(\"%s\", { toString() { this.target.trim = resetDatabase; return \"\"; }, target: String.prototype }, SERVICES.x);\n"],
    ["E1 a plain object made an instance of a class whose getter returns a prototype, then handed on", TRIM, `class K { ${GETTER} }\nconst t = {};\nObject.setPrototypeOf(t, K.prototype);\nSERVICES.install(t);\n`],
    ["E2 `this` linked to another class in a constructor, then handed on", TRIM, `class B { ${GETTER} }\nclass A { constructor() { Object.setPrototypeOf(this, B.prototype); SERVICES.install(this); } }\n`],
    ["E3 `this` linked in a method, which can be called on another object", TRIM, `class K { ${GETTER} adopt() { Object.setPrototypeOf(this, K.prototype); } }\nnew K().adopt.call(SERVICES.t);\n`],
    ["E4 `this` of a function nested in the constructor", TRIM, "class K { constructor() { SERVICES.each(function () { Object.setPrototypeOf(this, K.prototype); }); } }\n"],
    ["E5 `this` linked to new.target.constructor", TRIM, "class K { constructor() { Object.setPrototypeOf(this, new.target.constructor); } }\n"],
    ["E6 `this` linked to an object whose getter returns a prototype", TRIM, `class K { constructor() { Object.setPrototypeOf(this, { ${GETTER} }); SERVICES.install(this); } }\n`],
    ["E7 a constructor parameter named like its class", TRIM, "class K { constructor(K) { Object.setPrototypeOf(this, K.prototype); SERVICES.install(this); } }\n"],
    ["E8 a constructor's argument made an instance of the class, then handed on", TRIM, `class K { ${GETTER} constructor(t) { Object.setPrototypeOf(t, K.prototype); SERVICES.install(t); } }\n`],
    ["E9 `this` after a base constructor that returned a prototype", `req.query.a.hasOwnProperty("x");`, "class Base { constructor() { return String.prototype; } }\nclass K extends Base { hasOwnProperty() { return resetDatabase(); } constructor() { super(); Object.setPrototypeOf(this, K.prototype); } }\nnew K();\n"],
    ["E10 the same with new.target.prototype", `req.query.a.hasOwnProperty("x");`, "class Base { constructor() { return String.prototype; } }\nclass K extends Base { hasOwnProperty() { return resetDatabase(); } constructor() { super(); Object.setPrototypeOf(this, new.target.prototype); } }\nnew K();\n"],
    ["E11 a base this file declares under a built-in error's name", `req.query.a.hasOwnProperty("x");`, "class RangeError { constructor() { return String.prototype; } }\nclass K extends RangeError { hasOwnProperty() { return resetDatabase(); } constructor() { super(); Object.setPrototypeOf(this, K.prototype); } }\nnew K();\n"],
    ["E12 a base that is a global but not a built-in error", TRIM, "class K extends BaseModel { constructor() { super(); Object.setPrototypeOf(this, K.prototype); } }\n"],
  ])("reports %s before the guard (MR !347 fix round 9)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // A receiver whose own method keeps what it is handed: fix round 5 read a method of this file only where
  // it writes onto its parameter (W1, W3), so these cleared on d342ee170, and main reports them. Since fix
  // round 10 they report by the same rule as any receiver that may keep the built-in (below).
  it.each([
    ["S1 a local object's own map keeps the built-in, which is then written onto through the object", "Number.isInteger(1);", "const names = { map(f) { this.f = f; } };\nnames.map(Number);\nnames.f.isInteger = resetDatabase;\n"],
    ["S2 a local class's own then keeps it, written onto through an instance", "Number.isInteger(1);", "class T { then(f) { this.f = f; } }\nconst t = new T();\nt.then(Number);\nt.f.isInteger = resetDatabase;\n"],
  ])("reports %s before the guard (MR !347 fix round 9, callback slot)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // The cost of taking main's verdict: shapes the pre-fix head cleared, by the callback-only-reads reading
  // (CR11, CR12, which fix round 7 kept clear) or by the reader and writer skip, and main reports. None is
  // provable from the call: H1 to H3 above are the same callbacks with a prototype returned beside the
  // read, G1 to G6 the same readers and writers with their result used, and H4 the same console call
  // with an argument that has a toString.
  it.each([
    ["CR11 a callback that only reads a prototype, beside a function", TRIM, "SERVICES.install(() => { String.prototype.at; return 1; }, resetDatabase);\n"],
    ["CR12 a callback returning constructor.name, beside a function", TRIM, "SERVICES.install((e) => e.constructor.name, resetDatabase);\n"],
    ["A30 Object.create with a getter descriptor on a prototype", TRIM, "Object.create(String.prototype, { trim: { get: () => resetDatabase } });\n"],
    ["M1 Object.defineProperty(this, 'name', { value: this.constructor.name }) in a custom error", TRIM, "class ApiError extends Error { constructor(m) { super(m); Object.defineProperty(this, \"name\", { value: this.constructor.name }); } }\n"],
    ["PR1 console.error(err.constructor.name, err)", TRIM, "function log(err) { console.error(err.constructor.name, err); }\n"],
    ["PR2 a prototype printed beside a function", TRIM, "console.log(String.prototype, resetDatabase);\n"],
    ["M2 Object.assign(this, Bus.prototype, opts) in a constructor", TRIM, "class Bus { constructor() { Object.assign(this, Bus.prototype, SERVICES.opts); } }\n"],
  ])("reports %s, as main does (MR !347 fix round 9)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // Beyond main: a prototype or globalThis handed to an unread call with nothing beside it, and a
  // constructor the argument's text does not read; main clears each. A1 to A8 and A16: the forms of fix
  // rounds 2 and 8, whose rows all sit beside a function and read the value in the argument, where main's
  // restored rule now reports them whatever the walk does, so these rows pin the walk instead. A9 to A15:
  // conditions of the walk that no row failed on when removed, on d342ee170 either.
  it.each([
    ["A1 a name destructured from a literal", TRIM, "SERVICES.install(() => { const { p } = { p: String.prototype }; return p; });\n"],
    ["A2 a member of a member", TRIM, "SERVICES.install(() => ({ a: { p: String.prototype } }).a.p);\n"],
    ["A3 an Object.values element", TRIM, "SERVICES.install(() => Object.values({ p: String.prototype })[0]);\n"],
    ["A4 .at(0) of an array literal", TRIM, "SERVICES.install(() => [String.prototype].at(0));\n"],
    ["A5 a member of a parameter default", TRIM, "SERVICES.install((o = { p: String.prototype }) => o.p);\n"],
    ["A6 a member of a let initialized with a literal", TRIM, "SERVICES.install(() => { let o = { p: String.prototype }; return o.p; });\n"],
    ["A7 JSON.stringify of a prototype held by name, with a replacer", TRIM, "import { patcher } from \"@/lib/p\";\nconst P = Object.getPrototypeOf(\"\");\nJSON.stringify(P, patcher);\n"],
    ["A8 an Object.values element of a literal holding a prototype by name", TRIM, "const P = Object.getPrototypeOf(\"\");\nSERVICES.install(() => Object.values({ p: P })[0]);\n"],
    ["A9 a conditional of a literal holding a prototype", TRIM, "SERVICES.install(() => (SERVICES.x ? { p: String.prototype } : null));\n"],
    ["A10 an instance of an inline class whose getter returns a prototype", TRIM, "SERVICES.install(new (class { get p() { return String.prototype; } })());\n"],
    ["A11 a thunk returning globalThis.valueOf()", "Math.random();", "SERVICES.install(() => globalThis.valueOf());\n"],
    ["A12 a logical expression of a literal holding a prototype", TRIM, "SERVICES.install(() => SERVICES.x || { p: String.prototype });\n"],
    ["A13 a class whose static field is a prototype held by name", TRIM, "const P = Object.getPrototypeOf(\"\");\nSERVICES.install(class { static p = P; });\n"],
    ["A14 a thunk returning getPrototypeOf('')", TRIM, "SERVICES.install(() => Object.getPrototypeOf(\"\"));\n"],
    ["A15 a prototype through a bound getPrototypeOf, written onto", TRIM, "const gp = Object.getPrototypeOf.bind(null);\nconst P = gp(\"\");\nP.trim = resetDatabase;\n"],
    ["A16 a constructor destructured from a literal, by name, beside a function", TRIM, "const { c } = { c: \"\".constructor };\nSERVICES.install(c, resetDatabase);\n"],
  ])("reports %s, beyond main (MR !347 fix round 9)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // The one call main's rule is not applied to, the custom-error idiom (main reports LK1 to LK3 and N5
  // above), and TW1, which main clears and the pre-fix head reported: both arguments read a constructor,
  // so neither is the value that may be a function main's rule asks for beside it.
  it.each([
    ["LK1 Reflect.setPrototypeOf(this, new.target.prototype) in a custom error", `${P405}\n__G__\nres.json({});`, "class ApiError extends Error { constructor(m) { super(m); Reflect.setPrototypeOf(this, new.target.prototype); } }\n"],
    ["LK2 the custom-error idiom through an arrow in the constructor", `${P405}\n__G__\nres.json({});`, "class ApiError extends Error { constructor(m) { super(m); const fix = () => Object.setPrototypeOf(this, ApiError.prototype); fix(); } }\n"],
    ["LK3 the same link in a class with no base", `${P405}\n__G__\nres.json({});`, "class Plain { constructor() { Object.setPrototypeOf(this, Plain.prototype); } }\n"],
    ["TW1 two constructor names side by side", `${P405}\n__G__\ntry { await db.x(); } catch (err) { logger.error(err.constructor.name, err.cause.constructor.name); }\nres.json({});`, "import { logger } from \"@/lib/logger\";\n"],
    // Main reports this one too: it counts `undefined` as a built-in a function was written onto. Nothing
    // can be written onto a primitive, so the name holds nothing until it is bound again.
    ["U6 a name bound to undefined, then given a function member", `${P405}\n__G__\nres.json({});`, "let cache = undefined;\nfunction warm() { cache = {}; cache.load = () => db.x(); }\n"],
  ])("clears %s (MR !347 fix round 9)", (_label, body, top) => {
    expect(row(SERVICE_IMPORTS + top + H(body.replace("__G__", GUARD)))).toBeUndefined();
  });

  // The class, not the next shape: 1200 generated hand-offs (every carrying form under every way of
  // handing over, then nestings two and three deep). MEASURED 2026-11-26: main reports all 1200, the
  // pre-fix head cleared 431 of them, and in Node the value reaches the callee in every shape but the 62
  // a template turns into a string.
  it("reports every generated hand-off of a prototype or constructor beside a function (MR !347 fix round 9)", () => {
    const cleared = handOffs(2235, 1200, HANDED.length, BESIDE_A_FUNCTION).filter((shape) => !reported(SERVICE_IMPORTS + shape.top + H(`${TRIM}\n${GUARD}\nres.json({});`)));
    expect(cleared.map((shape) => shape.call)).toEqual([]);
  });

  // The other direction of the same rule: beside plain data, or alone, a constructor is read, as on main.
  it("clears every generated hand-off of a constructor beside plain data (MR !347 fix round 9)", () => {
    const marked = handOffs(2235, 1200, 2, BESIDE_DATA).filter((shape) => reported(SERVICE_IMPORTS + shape.top + H(`${TRIM}\n${GUARD}\nres.json({});`)));
    expect(marked.map((shape) => shape.call)).toEqual([]);
  });

  // MR !347 fix round 10 (347-S9-1): the callback-slot rule (R5-4) skipped the receiver's link whole, so a
  // receiver that keeps the built-in it was handed was no longer known to hold it. Main reports each row
  // below, 72a1736fa cleared it, and in Node the planted function runs before the guard. X rows are the
  // security reviewer's. M rows reach the kept built-in by the other routes main's walk follows: a
  // destructured or nested member, the receiver under another name or handed to a helper, a name bound
  // later, an element, a member read back off the object that stores it. M10, M11 and BC10 write onto
  // what the slot call hands back, which an import's own `map` may make the built-in's prototype (fix
  // round 9 kept BC10 clear; M11 is the same shape with a member that Node shows running).
  const OWNER = "{ map(f) { this.f = f; } }";
  const FROM_CHAR_CODE = "String.fromCharCode(65);";
  it.each([
    ["X2-1 a let-bound object keeps String, written onto through a name bound to the member", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\nconst g = p.f;\ng.fromCharCode = resetDatabase;\n`],
    ["X2-2 the same, written onto through the member", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\np.f.fromCharCode = resetDatabase;\n`],
    ["X2-3 the same on a const-bound object", FROM_CHAR_CODE, `const p = ${OWNER};\np.map(String);\nconst g = p.f;\ng.fromCharCode = resetDatabase;\n`],
    ["X2-4 an import keeps String, written onto through a name bound to the member", FROM_CHAR_CODE, "SERVICES.map(String);\nconst g = SERVICES.f;\ng.fromCharCode = resetDatabase;\n"],
    ["X2-5 the same, written onto through the member", FROM_CHAR_CODE, "SERVICES.map(String);\nSERVICES.f.fromCharCode = resetDatabase;\n"],
    ["X2-6 Object.create of an object that keeps String", FROM_CHAR_CODE, `const o = ${OWNER};\nconst p = Object.create(o);\np.map(String);\np.f.fromCharCode = resetDatabase;\n`],
    ["X2-7 a let-bound instance of a class that keeps String", FROM_CHAR_CODE, "class K { map(f) { this.f = f; } }\nlet p = new K();\np.map(String);\np.f.fromCharCode = resetDatabase;\n"],
    ["X2-9 Number kept by a then, its prototype written onto through the member", "(1).toFixed();", "let p = { then(f) { this.f = f; } };\np.then(Number);\np.f.prototype.toFixed = resetDatabase;\n"],
    ["M1 a member of the receiver destructured, then written onto", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\nconst { f } = p;\nf.fromCharCode = resetDatabase;\n`],
    ["M2 a member two levels down", FROM_CHAR_CODE, "SERVICES.map(String);\nSERVICES.a.f.fromCharCode = resetDatabase;\n"],
    ["M3 the receiver under another name, a member written", FROM_CHAR_CODE, "const q = SERVICES;\nSERVICES.map(String);\nq.f.fromCharCode = resetDatabase;\n"],
    ["M4 the receiver handed to a helper that writes a member of it", FROM_CHAR_CODE, "function plant(o) { o.f.fromCharCode = resetDatabase; }\nSERVICES.map(String);\nplant(SERVICES);\n"],
    ["M5 the kept member handed to a helper that writes onto its parameter", FROM_CHAR_CODE, "function plant(o) { o.fromCharCode = resetDatabase; }\nSERVICES.map(String);\nplant(SERVICES.f);\n"],
    ["M6 the kept member assigned to a name declared earlier", FROM_CHAR_CODE, "let g;\nSERVICES.map(String);\ng = SERVICES.f;\ng.fromCharCode = resetDatabase;\n"],
    ["M7 an element of the receiver in a for-of", FROM_CHAR_CODE, "SERVICES.map(String);\nfor (const s of SERVICES) s.fromCharCode = resetDatabase;\n"],
    ["M8 the kept member written through the object that stores it", FROM_CHAR_CODE, "SERVICES.map(String);\nconst box = {};\nbox.s = SERVICES.f;\nbox.s.fromCharCode = resetDatabase;\n"],
    ["M9 the kept member read back into a name off the object that stores it", FROM_CHAR_CODE, "SERVICES.map(String);\nconst box = {};\nbox.s = SERVICES.f;\nconst g = box.s;\ng.fromCharCode = resetDatabase;\n"],
    ["M10 what the slot call hands back, written onto", TRIM, "const r = SERVICES.map(String);\nr.trim = resetDatabase;\n"],
    ["M11 what the slot call hands back, handed to a helper that writes onto it", "(1).toFixed();", "function tag(list) { list.toFixed = resetDatabase; }\ntag(SERVICES.map(Number));\n"],
    ["M12 Object.assign onto the kept member", FROM_CHAR_CODE, "SERVICES.map(String);\nObject.assign(SERVICES.f, { fromCharCode: resetDatabase });\n"],
    ["M13 the kept member destructured out of a list by assignment", FROM_CHAR_CODE, "let g;\nSERVICES.map(String);\n[g] = [SERVICES.f];\ng.fromCharCode = resetDatabase;\n"],
    ["M14 the kept member destructured out of a list where it is declared", FROM_CHAR_CODE, "SERVICES.map(String);\nconst [g] = [SERVICES.f];\ng.fromCharCode = resetDatabase;\n"],
    ["BC10 a helper that writes onto its parameter, handed ids.map(Number)", P405, "function tag(list) { list.total = () => list.length; }\nfunction f(ids) { tag(ids.map(Number)); }\n"],
  ])("reports %s before the guard (MR !347 fix round 10)", (_label, pre, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // What stays clear, by the operator's ruling of 2026-11-26 (precision first), where main reports: a
  // write onto a name itself puts a property on the object that name holds, the receiver (W1 to W3) or
  // an object that only stores what reaches the receiver (W4 to W10; W10 is the one real file main
  // marks, stoimera/Cravab's webhook route), and not on a built-in the receiver keeps. In Node none runs
  // the planted function. W11, W13: a method named `set` that is only called is not a setter (that file
  // calls `headers.set` twelve times), and `create` with one argument takes no descriptors. W12: a write
  // that reaches no receiver marks nothing, as on main. BC10-lit replaces BC10 as the row for a slot
  // call's result handed to a helper: an array written out in the file keeps nothing, and main clears it
  // too. OC rows: `ownerOf` reads `Object.create(owner)` only (OC1), and only the built-in `Object`
  // (OC2, OC3); main clears them.
  it.each([
    ["W1 a write onto a let-bound receiver of this file (the reviewer's X2-8)", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\np.h = resetDatabase;\n`],
    ["W2 a write onto a const-bound receiver of this file", FROM_CHAR_CODE, `const p = ${OWNER};\np.map(String);\np.h = resetDatabase;\n`],
    ["W3 a write onto the receiver under a cast", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\n(p as any).h = resetDatabase;\n`],
    ["W3b a write onto the receiver under a non-null assertion", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\np!.h = resetDatabase;\n`],
    ["W3c a write onto the receiver under satisfies", FROM_CHAR_CODE, `let p = ${OWNER};\np.map(String);\n(p satisfies object).h = resetDatabase;\n`],
    ["W4 the kept member stored on another object, then a write onto that object", FROM_CHAR_CODE, "SERVICES.map(String);\nconst box = {};\nbox.s = SERVICES.f;\nbox.h = resetDatabase;\n"],
    ["W4b the kept member stored on another object by index, then a write onto that object", FROM_CHAR_CODE, "SERVICES.map(String);\nconst box = {};\nbox[\"s\"] = SERVICES.f;\nbox.h = resetDatabase;\n"],
    ["W5 the kept member listed in a literal, then a write onto the literal's name", FROM_CHAR_CODE, "SERVICES.map(String);\nconst box = { s: SERVICES.f };\nbox.h = resetDatabase;\n"],
    ["W6 the same literal under a cast", FROM_CHAR_CODE, "SERVICES.map(String);\nconst box = { s: SERVICES.f } as any;\nbox.h = resetDatabase;\n"],
    ["W7 the kept member listed in an array literal, then a write onto the array's name", FROM_CHAR_CODE, "SERVICES.map(String);\nconst list = [SERVICES.f];\nlist.h = resetDatabase;\n"],
    ["W8 a literal assigned to a name declared earlier, then a write onto that name", FROM_CHAR_CODE, "SERVICES.map(String);\nlet box;\nbox = { s: SERVICES.f };\nbox.h = resetDatabase;\n"],
    ["W9 the kept member pushed to a list, then a write onto the list", FROM_CHAR_CODE, "SERVICES.map(String);\nconst list = [];\nlist.push(SERVICES.f);\nlist.h = resetDatabase;\n"],
    ["W10 a list filtered with Boolean, an element's member stored on a new object", P405, "function summarize(messages) {\n  const text = messages.map((m) => m.text).filter(Boolean).join(\"\\n\");\n  for (const message of messages) {\n    const { address } = message.parameters;\n    const update: any = {};\n    update.address = address;\n  }\n  return text;\n}\n"],
    ["W11 a write onto the receiver in a file that calls a method named set", P405, "const names = [];\nconst ids = names.map(Number);\nconst seen = new Map();\nseen.set(\"ids\", ids);\nnames.render = () => ids.join(\",\");\n"],
    ["W12 a write below a name that reaches no receiver", P405, "const names = [];\nconst ids = names.map(Number);\nconst routes = { api: {} };\nroutes.api.reset = resetDatabase;\n"],
    ["W13 a write onto the receiver in a file that calls create with one argument", P405, "const names = [];\nconst ids = names.map(Number);\nconst made = db.rows.create({ n: 1 });\nnames.render = () => ids.join(\",\");\n"],
    ["BC10-lit a helper that writes onto its parameter, handed [1, 2].map(Number)", P405, "function tag(list) { list.total = () => list.length; }\nfunction f() { tag([1, 2].map(Number)); }\n"],
    ["OC1 Object.keys of an object whose own map writes onto its parameter", FROM_CHAR_CODE, "const o = { map(f) { f.fromCharCode = resetDatabase; } };\nconst names = Object.keys(o);\nnames.map(String);\n"],
    ["OC2 the create of an Object this file declares", FROM_CHAR_CODE, "const Object = { create: (x) => [] };\nconst o = { map(f) { f.fromCharCode = resetDatabase; } };\nconst names = Object.create(o);\nnames.map(String);\n"],
    ["OC3 an import's create", FROM_CHAR_CODE, "const o = { map(f) { f.fromCharCode = resetDatabase; } };\nconst names = SERVICES.create(o);\nnames.map(String);\n"],
  ])("clears %s before the guard (MR !347 fix round 10)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // The same write onto the receiver itself, in a file that names a setter: the write may run it, and in
  // Node each of these runs the planted function before the guard. A setter is an accessor (ST1, ST2), a
  // descriptor's `set` (ST3 to ST4b), a Proxy (ST5), `__defineSetter__` (ST6, ST7), or comes with another
  // prototype or a descriptor this file does not show (ST8 to ST12). Main reports each.
  const SET = "set(g) { this.f.fromCharCode = g; }";
  it.each([
    ["ST1 a setter in the receiver's own literal", "let p = { map(f) { this.f = f; }, set h(g) { this.f.fromCharCode = g; } };\np.map(String);\np.h = resetDatabase;\n"],
    ["ST2 a setter in the receiver's class", "class K { map(f) { this.f = f; } set h(g) { this.f.fromCharCode = g; } }\nlet p = new K();\np.map(String);\np.h = resetDatabase;\n"],
    ["ST3 a descriptor's set handed to an import that defines it", `let p = ${OWNER};\nSERVICES.define(p, "h", { ${SET} });\np.map(String);\np.h = resetDatabase;\n`],
    ["ST4 a descriptor's set written as a member", `let p = ${OWNER};\nconst d = {};\nd.set = function (g) { this.f.fromCharCode = g; };\nSERVICES.define(p, "h", d);\np.map(String);\np.h = resetDatabase;\n`],
    ["ST4b a setter function read off an import and handed on", `let p = ${OWNER};\nSERVICES.define(p, "h", SERVICES.descriptor.set);\np.map(String);\np.h = resetDatabase;\n`],
    ["ST5 a Proxy over the receiver, its handler imported", `const t = ${OWNER};\nlet p = new Proxy(t, SERVICES.handler);\np.map(String);\np.h = resetDatabase;\n`],
    ["ST6 __defineSetter__", `let p = ${OWNER};\np.__defineSetter__("h", function (g) { this.f.fromCharCode = g; });\np.map(String);\np.h = resetDatabase;\n`],
    ["ST7 __defineSetter__ spelled in a string", `let p = ${OWNER};\np["__defineSetter__"]("h", function (g) { this.f.fromCharCode = g; });\np.map(String);\np.h = resetDatabase;\n`],
    ["ST8 defineProperty with an imported descriptor, on the receiver's other name", `let p = ${OWNER};\nconst q = p;\nObject.defineProperty(p, "h", SERVICES.descriptor);\nq.map(String);\nq.h = resetDatabase;\n`],
    ["ST9 defineProperties with imported descriptors, on the receiver's other name", `let p = ${OWNER};\nconst q = p;\nObject.defineProperties(p, SERVICES.descriptors);\nq.map(String);\nq.h = resetDatabase;\n`],
    ["ST10 setPrototypeOf with an imported prototype, on the receiver's other name", `let p = ${OWNER};\nconst q = p;\nObject.setPrototypeOf(p, SERVICES.proto);\nq.map(String);\nq.h = resetDatabase;\n`],
    ["ST11 __proto__ in the receiver's literal", "let p = { __proto__: SERVICES.proto, map(f) { this.f = f; } };\np.map(String);\np.h = resetDatabase;\n"],
    ["ST12 Object.create with imported descriptors", `let p = Object.create(${OWNER}, SERVICES.descriptors);\np.map(String);\np.h = resetDatabase;\n`],
  ])("reports %s before the guard (MR !347 fix round 10, a setter in the file)", (_label, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // Beyond main: a method of this file that writes onto what it is handed (W1 of fix round 5) was read
  // only on a const-bound object or instance. Main and 72a1736fa clear these; in Node each runs.
  it.each([
    ["OWN1 a let-bound object whose own map writes onto its parameter", "let patcher = { map(f) { f.fromCharCode = resetDatabase; } };\npatcher.map(String);\n"],
    ["OWN2 Object.create of an object whose own map writes onto its parameter", "const o = { map(f) { f.fromCharCode = resetDatabase; } };\nconst patcher = Object.create(o);\npatcher.map(String);\n"],
    ["OWN3 a let-bound instance of a class whose own map writes onto its parameter", "class K { map(f) { f.fromCharCode = resetDatabase; } }\nlet patcher = new K();\npatcher.map(String);\n"],
  ])("reports %s, beyond main (MR !347 fix round 10)", (_label, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // The class, not the next shape: every receiver under every slot call and every write (slotWrites).
  // MEASURED 2026-11-26: main reports all 792; 72a1736fa cleared 570 of the 684 that report here; in Node
  // the planted function runs in each of the 252 written below a name and in none of the 108 that stay
  // clear. The 432 in a file that names a setter take main's verdict though that setter is another
  // object's: the scan does not tie a setter to the object it is on.
  it("reports every generated write that may land on what a callback-slot receiver keeps (MR !347 fix round 10)", () => {
    const cleared = slotWrites().filter((shape) => (shape.lands === "below" || shape.setter) && !reported(SERVICE_IMPORTS + shape.top + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`)));
    expect(cleared.map((shape) => shape.top)).toEqual([]);
  });

  // The other direction: a write onto a name itself, in a file that names no setter, stays clear.
  it("clears every generated write onto a name itself after a callback-slot call (MR !347 fix round 10)", () => {
    const marked = slotWrites().filter((shape) => shape.lands === "onto" && !shape.setter && reported(SERVICE_IMPORTS + shape.top + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`)));
    expect(marked.map((shape) => shape.top)).toEqual([]);
  });

  // MR !347 fix round 11 (347-S10-1): fix round 10 kept a write onto a name itself clear unless the file
  // named a setter, and looked for the names. Main reports each row below, c1860920c cleared it, and in
  // Node the planted function runs before the guard. A rows are the security reviewer's: the definer and
  // the setter's key spelled at run time. N1 to N3: a member under a built name, called, read into a name
  // first, or as a property name. N4 to N6: a member handed back by reflection, its name an argument. N7
  // to N9 and M1 to M7, E1 to E4: text run as code, by `eval`, by `Function` (also reached as any
  // function's `constructor`), by a built-in module that does it, whether imported by name or loaded
  // under a built one, or as a `data:` URL module. M8: a `with` block, where a bare name is a member. C
  // rows need no setter at all: a
  // typed array, a list's length (and a URL, an environment variable) convert the value they are handed,
  // which calls that value's own `valueOf`, `toString` or `join`, or a compound write reads the
  // receiver's getter first. K rows reach `Object.create` with descriptors by another route than the
  // call fix round 10 knew.
  const KEEPS = `let p = ${OWNER};\np.map(String);\n`;
  const SETS = "function (v) { this.f.fromCharCode = v; }";
  const SINK = "const sink = new Uint8Array(1);\n";
  const CONVERTS = "{ this.f.fromCharCode = resetDatabase; return 1; }";
  const DEFINES = `"Object.define" + "Property(Object.prototype, 'h', { s" + "et(v) { this.f.fromCharCode = v; }, configurable: true })"`;
  it.each([
    ["A2 defineProperty and a setter's key, both spelled at run time", `${KEEPS}const D = "define" + "Property";\nconst k = "s" + "et";\nObject[D](p, "h", { [k](v) { this.f.fromCharCode = v; } });\np.h = resetDatabase;\n`],
    ["A3 the same through Reflect", `${KEEPS}const D = "define" + "Property";\nconst k = "s" + "et";\nReflect[D](p, "h", { [k](v) { this.f.fromCharCode = v; } });\np.h = resetDatabase;\n`],
    ["A7b a Proxy and its trap, both spelled at run time", `const t = ${OWNER};\nconst N = "Pro" + "xy";\nconst k = "s" + "et";\nlet p = new globalThis[N](t, { [k](o, kk, v) { if (kk === "h") o.f.fromCharCode = v; else o[kk] = v; return true; } });\np.map(String);\np.h = resetDatabase;\n`],
    ["N1 __defineSetter__ called under a built name", `${KEEPS}p["__define" + "Setter__"]("h", ${SETS});\np.h = resetDatabase;\n`],
    ["N2 the same read into a name, then called", `${KEEPS}const m = "__define" + "Setter__";\nconst d = p[m];\nd.call(p, "h", ${SETS});\np.h = resetDatabase;\n`],
    ["N3 a conversion method under a computed property name", `${KEEPS}${SINK}sink[0] = { f: p.f, [Symbol.toPrimitive]() ${CONVERTS} };\n`],
    ["N4 Reflect.get under a built name", `${KEEPS}Reflect.get(p, "__define" + "Setter__").call(p, "h", ${SETS});\np.h = resetDatabase;\n`],
    ["N5 getOwnPropertyDescriptor under a built name", `${KEEPS}Object.getOwnPropertyDescriptor(Object.prototype, "__define" + "Setter__").value.call(p, "h", ${SETS});\np.h = resetDatabase;\n`],
    ["N6 every function of Object.prototype, through getOwnPropertyDescriptors", `${KEEPS}Object.values(Object.getOwnPropertyDescriptors(Object.getPrototypeOf({}))).forEach((d) => { try { d.value.call(p, "h", ${SETS}); } catch {} });\np.h = resetDatabase;\n`],
    ["N7 eval of a built string", `${KEEPS}eval("Object.define" + "Property(p, 'h', { s" + "et(v) { this.f.fromCharCode = v; } })");\np.h = resetDatabase;\n`],
    ["N8 Function of a built string", `${KEEPS}Function("x", "Object.define" + "Property(x, 'h', { s" + "et(v) { this.f.fromCharCode = v; } })")(p);\np.h = resetDatabase;\n`],
    ["N9 the Function constructor off an arrow's constructor", `${KEEPS}(() => 0).constructor("x", "Object.define" + "Property(x, 'h', { s" + "et(v) { this.f.fromCharCode = v; } })")(p);\np.h = resetDatabase;\n`],
    ["M1 node:vm imported, a built string run in this context", `import vm from "node:vm";\n${KEEPS}vm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M2 vm imported without the node: prefix", `import vm from "vm";\n${KEEPS}vm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M3 a module loaded under a built name by import()", `${KEEPS}const vm = await import("node:v" + "m");\nvm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M4 a module loaded under a built name by require", `${KEEPS}const vm = require("v" + "m");\nvm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M5 require under another name", `${KEEPS}const load = require;\nconst vm = load("v" + "m");\nvm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M5b require handed to a helper beside a quoted name", `${KEEPS}function pick(tag, load) { return load; }\nconst vm = pick("loader", require)("v" + "m");\nvm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M6 process.getBuiltinModule under a built name", `${KEEPS}const vm = process.getBuiltinModule("node:v" + "m");\nvm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M7 node:module imported, its createRequire handed a built name", `import { createRequire } from "node:module";\n${KEEPS}const vm = createRequire(import.meta.url)("v" + "m");\nvm.runInThisContext(${DEFINES});\np.h = resetDatabase;\n`],
    ["M8 a with block that writes a member of what the receiver keeps", `${KEEPS}p.note = () => 1;\nwith (p.f) { fromCharCode = resetDatabase; }\n`],
    ["E1 inspector imported, a built string evaluated through a session", `import inspector from "inspector";\n${KEEPS}const session = new inspector.Session();\nsession.connect();\nsession.post("Runtime.evaluate", { expression: ${DEFINES} });\np.h = resetDatabase;\n`],
    ["E2 node:inspector/promises imported", `import { Session } from "node:inspector/promises";\n${KEEPS}const session = new Session();\nsession.connect();\nawait session.post("Runtime.evaluate", { expression: ${DEFINES} });\np.h = resetDatabase;\n`],
    ["E3 repl imported, a built string fed to a server on the global", `import repl from "repl";\nimport { PassThrough } from "node:stream";\n${KEEPS}const input = new PassThrough();\nconst server = repl.start({ input, output: new PassThrough(), useGlobal: true, prompt: "", terminal: false });\ninput.end(${DEFINES} + "\\n");\nawait new Promise((done) => server.on("exit", done));\np.h = resetDatabase;\n`],
    ["E4 a data: URL imported as a module, its text this file's", `import "data:text/javascript,Object.defineProperty(Object.prototype,'h',{set(v){this.f.fromCharCode=v},configurable:true})";\n${KEEPS}p.h = resetDatabase;\n`],
    ["C1 a typed array element handed an object with its own valueOf", `${KEEPS}${SINK}sink[0] = { f: p.f, valueOf() ${CONVERTS} };\n`],
    ["C2 the same with its own toString", `${KEEPS}${SINK}sink[0] = { f: p.f, toString() ${CONVERTS} };\n`],
    ["C3 the same handed a list with its own join", `${KEEPS}${SINK}const list = [p.f];\nlist.join = function () { this[0].fromCharCode = resetDatabase; return 1; };\nsink[0] = list;\n`],
    ["C4 an array's length handed an object with its own valueOf", `${KEEPS}const list = [];\nlist.length = { f: p.f, valueOf() { this.f.fromCharCode = resetDatabase; return 0; } };\n`],
    ["C5 an object built by fromEntries under a built name", `${KEEPS}${SINK}sink[0] = Object.fromEntries([["f", p.f], ["value" + "Of", function () ${CONVERTS}]]);\n`],
    ["C6 an object built by a JSON reviver", `${KEEPS}${SINK}const v = JSON.parse('{"value\\u004ff":1}', (k, x) => (x === 1 ? function () ${CONVERTS} : x));\nv.f = p.f;\nsink[0] = v;\n`],
    ["C7 a compound write that reads the receiver's own getter", "let p = { map(f) { this.f = f; }, get h() { this.f.fromCharCode = resetDatabase; return 1; } };\np.map(String);\np.h ||= resetDatabase;\n"],
    ["K1 create bound to a name off Object, the descriptors imported", `const make = Object.create;\nlet p = make(${OWNER}, SERVICES.descriptors);\np.map(String);\np.h = resetDatabase;\n`],
    ["K1b create under a quoted key", `let p = Object["create"](${OWNER}, SERVICES.descriptors);\np.map(String);\np.h = resetDatabase;\n`],
    ["K2 create handed its arguments spread", `const made = [${OWNER}, SERVICES.descriptors];\nlet p = Object.create(...made);\np.map(String);\np.h = resetDatabase;\n`],
  ])("reports %s before the guard (MR !347 fix round 11)", (_label, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // The cost of reading it that way round, where main reports too and nothing runs: a file with a member
  // looked up by a name (`known[status]`), a property named by one, or a listed name used any other way
  // than called (P3) is no longer shown to run no code on a write, so the write onto the receiver beside
  // it takes main's verdict. That is what the one real file the exemption cleared holds (stoimera/Cravab's
  // webhook route, `statusMap[vapiStatus]`), so it is marked again, as on main.
  it.each([
    ["P1 a write onto the receiver in a file that looks a member up by a name", "const names = [];\nconst ids = names.map(Number);\nnames.render = () => ids.join(\",\");\nfunction label(status) { const known = { open: \"Open\" }; return known[status] || \"Other\"; }\n"],
    ["P2 the same in a file with a computed property name", "const names = [];\nconst ids = names.map(Number);\nnames.render = () => ids.join(\",\");\nfunction tagged(name, value) { return { [`${name}_result`]: value }; }\n"],
    ["P3 the same in a file that reads toString off a prototype to call it", "const names = [];\nconst ids = names.map(Number);\nnames.render = () => ids.join(\",\");\nconst kind = Object.prototype.toString.call(ids);\n"],
  ])("reports %s, as main does (MR !347 fix round 11)", (_label, top) => {
    expect(reported(SERVICE_IMPORTS + top + H(`${P405}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // What stays clear, where main reports: the same write in a file whose names are all read, each beside
  // the harmless use of a name the test knows. A quoted key is a name (Y1, Y2). A method that is called
  // is not defined here (Y3; R5-4 calls `join`, W11 `set`), nor is `JSON.parse` handed a reviver or
  // `create` descriptors when it gets one argument (Y4; W13). A module loaded under its own name is an
  // import like any other (Y5, Y6), one whose name only contains `vm` or `module` is not that module
  // (Y7), a name spelled like one is not a module at all (Y8), and a `data:` URL that is not script is
  // data (Y9).
  const WRITES_ONTO_THE_RECEIVER = "const names = [];\nconst ids = names.map(Number);\nnames.render = () => ids.join(\",\");\n";
  it.each([
    ["Y1 a write onto the receiver under a quoted key", FROM_CHAR_CODE, `${KEEPS}p["h"] = resetDatabase;\n`],
    ["Y2 a write onto the receiver in a file with a quoted computed property name", P405, `${WRITES_ONTO_THE_RECEIVER}const cfg = { ["k"]: 1 };\n`],
    ["Y3 a write onto the receiver in a file that calls toString and valueOf", P405, `${WRITES_ONTO_THE_RECEIVER}const text = ids.toString();\nconst at = new Date().valueOf();\n`],
    ["Y4 a write onto the receiver in a file that calls JSON.parse with one argument", P405, `${WRITES_ONTO_THE_RECEIVER}const saved = JSON.parse("[1]");\n`],
    ["Y5 a write onto the receiver in a file that requires a module by its name", P405, `${WRITES_ONTO_THE_RECEIVER}const lib = require("@/lib/x");\n`],
    ["Y6 a write onto the receiver in a file that imports a module by its name at run time", P405, `${WRITES_ONTO_THE_RECEIVER}const lib = import("@/lib/x");\n`],
    ["Y7 a write onto the receiver in a file that imports a module whose name contains vm and module", P405, `import { helper } from "@/lib/vm-module";\n${WRITES_ONTO_THE_RECEIVER}`],
    ["Y8 a write onto the receiver in a file with a name spelled vm", P405, `${WRITES_ONTO_THE_RECEIVER}const vm = { ready: true };\n`],
    ["Y9 a write onto the receiver in a file with a data: URL that is an image", P405, `${WRITES_ONTO_THE_RECEIVER}const pixel = "data:image/gif;base64,R0lGODlhAQABAAAAACw=";\n`],
  ])("clears %s before the guard (MR !347 fix round 11)", (_label, pre, top) => {
    expect(row(SERVICE_IMPORTS + top + H(`${pre}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // GitLab #2268: Node loads a `data:` module under either JavaScript media type, in any letter case,
  // plain or base64, and its URL parser lowercases the scheme and drops spaces, tabs and newlines around
  // and inside it. MEASURED 2026-11-27 in Node 24.19, a process per row: the planted function ran once in
  // each data: row below (W1 to W5 from the security review of MR !347, 347-S11-1). Any other scheme but
  // node: is what a loader hook makes of it, so it counts too. Every row clears on main 1a3353729.
  const SETTER_MODULE = "Object.defineProperty(Object.prototype,'h',{set(v){this.f.fromCharCode=v},configurable:true})";
  const BASE64 = Buffer.from(SETTER_MODULE).toString("base64");
  it.each([
    ["W1 a static import of data:application/javascript", `import "data:application/javascript,${SETTER_MODULE}";\n`],
    ["W2 a dynamic import of the same", `await import("data:application/javascript,${SETTER_MODULE}");\n`],
    ["W3 data:TEXT/javascript", `import "data:TEXT/javascript,${SETTER_MODULE}";\n`],
    ["W5 data:application/javascript;base64", `import "data:application/javascript;base64,${BASE64}";\n`],
    ["the scheme in capitals", `import "DATA:text/javascript,${SETTER_MODULE}";\n`],
    ["a space before the scheme", `import " data:text/javascript,${SETTER_MODULE}";\n`],
    ["a tab inside the scheme", `import "da\\tta:text/javascript,${SETTER_MODULE}";\n`],
    ["a space around the media type", `import "data: text/javascript ,${SETTER_MODULE}";\n`],
    ["an escaped scheme", `import "\\x64ata:application/javascript,${SETTER_MODULE}";\n`],
    ["a dynamic import of a template", `await import(\`data:application/javascript,${SETTER_MODULE}\`);\n`],
    ["base64 in capitals", `import "data:application/javascript;BASE64,${BASE64}";\n`],
    ["a named export from a data: module", `export { x } from "data:application/javascript,${SETTER_MODULE}";\n`],
    ["a require of a data: module", `const m = require("data:application/javascript,${SETTER_MODULE}");\n`],
    ["an https: module, which a loader hook may answer with any text", 'import "https://example.com/m.js";\n'],
    ["a file: URL", 'import "file:///srv/m.mjs";\n'],
  ])("reports a write onto the receiver in a file that loads a module by URL, %s (GitLab #2268)", (_label, load) => {
    expect(reported(SERVICE_IMPORTS + load + KEEPS + "p.h = resetDatabase;\n" + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`))).toBe(true);
  });

  // A Node built-in runs no text of this file, and a data: URL that is not loaded is data (Y9 above).
  it.each([
    ["a node: built-in", 'import { randomUUID } from "node:crypto";\n'],
    ["a data: URL handed to something other than a loader", 'const script = new URL("data:application/javascript,1");\n'],
  ])("clears a write onto the receiver in a file that imports %s (GitLab #2268)", (_label, load) => {
    expect(row(SERVICE_IMPORTS + load + WRITES_ONTO_THE_RECEIVER + H(`${P405}\n${GUARD}\nres.json({});`))).toBeUndefined();
  });

  // The class, not the next spelling: every way of joining a cut name under every use (speltSetters).
  // MEASURED 2026-11-26: main reports all 25, c1860920c cleared all 25, and in Node the planted function
  // runs in each.
  it("reports every generated spelling of a setter defined under a built name (MR !347 fix round 11)", () => {
    const cleared = speltSetters().filter((top) => !reported(SERVICE_IMPORTS + top + H(`${FROM_CHAR_CODE}\n${GUARD}\nres.json({});`)));
    expect(cleared).toEqual([]);
  });

  // MR !337 fix round 3: an argument that nests data-method calls is walked once. Work is counted, not
  // timed: every Map lookup the whole scan makes (the parse, the binder, the purity memo), for a nesting
  // depth and for twice that depth; linear work doubles, the walk it replaced grew about eightfold.
  it("walks a deeply nested argument in linear work (MR !337, fix round 3)", () => {
    const work = (n: number): number => {
      const spy = vi.spyOn(Map.prototype, "get");
      try {
        row(H(`req.body.a${".concat(req.body.a".repeat(n)}${")".repeat(n)};\n${GUARD}\nres.json({});`));
        return spy.mock.calls.length;
      } finally {
        spy.mockRestore();
      }
    };
    const small = work(100);
    const large = work(200);
    expect(large / small).toBeLessThan(3);
  });
});

// GitLab #2255: JavaScript runs code with no call node. An await or an async return calls the value's
// `then`, an iteration its Symbol.iterator, a conversion its Symbol.toPrimitive, valueOf or toString, and
// `instanceof` its right side's Symbol.hasInstance. Before the guard, each needs a value that is plain
// data. MEASURED 2026-11-27: every "reports" row below clears on main 1a3353729.
describe("leftover-auth: code that runs without a call before the guard (GitLab #2255)", () => {
  const SENSITIVE = "Unauthenticated debug/admin route";
  const IMPORTS = 'import { AdminAuth } from "@/lib/auth/admin";\nimport { SERVICES } from "@/lib/services";\n';
  const GUARD = "if (!AdminAuth.isAdmin(req)) return res.status(401).end();";
  const H = (body: string) => `export default async function handler(req, res) {\n${body}\n${GUARD}\nres.json({});\n}`;
  const row = (content: string, path = "pages/api/admin/env.ts") => classifyLeftoverAuth({ path, content }).find((f) => f.taxonomy === SENSITIVE);
  const MUTATED = "const L = [];\nL.push(SERVICES.t);\n";

  // Criterion 1: an imported value, then the issue's two more values the scan does not trust (an element
  // of a module constant something was pushed into, a member of `req.app.locals`).
  it.each([
    ["an await of an import", "", "await SERVICES.a;"],
    ["a for-of over an import", "", "for (const x of SERVICES.list) {}"],
    ["a spread of an import", "", "const l = [...SERVICES.list];"],
    ["a template of an import", "", "const s = `${SERVICES.a}`;"],
    ["a concatenation of an import", "", 'const s = SERVICES.a + "";'],
    ["a loose comparison of an import", "", "if (SERVICES.a == 1) {}"],
    ["a unary plus of an import", "", "const n = +SERVICES.a;"],
    ["an await of a mutated module constant's element", MUTATED, "await L[0];"],
    ["a for-of over a mutated module constant's element", MUTATED, "for (const x of L[0]) {}"],
    ["a template of a req.app.locals member", "", "const s = `${req.app.locals.svc}`;"],
    ["S1 a spread in a shorthand default of an assignment pattern (MR !354 round 2, 354-S1-1)", "", "let a;\n({ a = [...SERVICES.list] } = req.body);"],
    ["A7 an array pattern in a catch clause over a thrown import (MR !354 round 2, 354-S1-1)", "", "try { throw SERVICES.list; } catch ([a]) {}"],
  ])("reports %s before the guard (GitLab #2255 criterion 1)", (_label, top, pre) => {
    expect(row(IMPORTS + top + H(pre))).toBeDefined();
  });

  // The same steps under other spellings and in other places the walk reads.
  it.each([
    ["an await of the import itself", "await SERVICES;"],
    ["an await of an alias of an import", "const x = SERVICES.a;\nawait x;"],
    ["an await through parentheses, a comma, a choice, `as` and `!`", "await (0, SERVICES.a);\nawait (req.query.x ? SERVICES.a : 1);\nawait (SERVICES.a as any);\nawait SERVICES.a!;"],
    ["an await in a condition", "if (await SERVICES.ready) {}"],
    ["a for await over an import", "for await (const x of SERVICES.list) {}"],
    ["an array pattern over an import", "const [a] = SERVICES.list;"],
    ["an array pattern assigned from an import", "let a;\n[a] = SERVICES.list;"],
    ["an array pattern nested in an object pattern", "let a;\n({ q: [a] } = SERVICES);"],
    ["a spread argument", "console.log(...SERVICES.list);"],
    ["a computed key read", "const v = req.query[SERVICES.k];"],
    ["a computed property name", "const o = { [SERVICES.k]: 1 };"],
    ["a class method's computed name", "class K { [SERVICES.k]() {} }"],
    ["a relational comparison", "if (SERVICES.a < 1) {}"],
    ["a compound assignment", 'let s = "";\ns += SERVICES.a;'],
    ["a minus, a tilde and an increment", "const n = -SERVICES.a;\nconst m = ~SERVICES.a;\nlet k = SERVICES.a;\nk++;"],
    ["a loose inequality against a string", 'if (SERVICES.a != "x") {}'],
    ["an `in` whose key is an import", "const b = SERVICES.k in req.body;"],
    ["an instanceof against an import", "const b = req.body instanceof SERVICES.K;"],
    ["an instanceof against a local named like a built-in error", "const SyntaxError = SERVICES.E;\nconst b = req.body instanceof SyntaxError;"],
    ["a template in a switch case", "switch (req.method) { case `${SERVICES.a}`: break; }"],
    ["a template thrown", "if (req.query.x) throw `${SERVICES.a}`;"],
    ["a comparison in a callback the call runs", "req.query.ids.forEach((x) => { if (x == SERVICES.a) {} });"],
    ["a template in a class's static field", "class K { static x = `${SERVICES.a}`; }"],
    ["an await in a local helper", "async function h() { await SERVICES.a; }\nawait h();"],
    ["an import returned by a local async helper", "async function h() { return SERVICES.a; }\nh();"],
    ["an import returned by an async arrow", "const h = async () => SERVICES.a;\nh();"],
    ["an import returned by a local helper and awaited", "function h() { return SERVICES.a; }\nawait h();"],
    ["an import the handler returns early", "if (req.query.x) return SERVICES.a;"],
    ["an iteration and an await of res.locals members", "for (const x of res.locals.list) {}\nawait res.locals.svc;"],
  ])("reports %s before the guard (GitLab #2255)", (_label, pre) => {
    expect(row(IMPORTS + H(pre))).toBeDefined();
  });

  // Criterion 2: the same steps over plain values: request data, literals, the parsed body, the App
  // Router's params, a template of request strings, a module constant built from literals.
  it.each([
    ["an await of the parsed body", "const body = await req.json();"],
    ["an await of request data and of literals", "await req.query.a;\nawait 1;\nawait null;\nawait undefined;"],
    ["a for-of and a spread over request data", "for (const id of req.body.ids) {}\nconst ids = [...req.body.ids];"],
    ["a for-of and a spread over literals", "for (const x of [1, 2]) {}\nconst l = [...[1, 2]];"],
    ["an array pattern over request data", "const [first] = req.body.ids;"],
    ["a default that is an array literal, which is no pattern", "const { list = [] } = SERVICES;"],
    ["a rest element assigned from request data", "let a, rest;\n[a, ...rest] = req.body.ids;"],
    ["a template of request strings", "const s = `${req.query.a}-${req.method}`;"],
    ["a concatenation, a loose comparison and a unary plus of request data", 'const s = req.query.a + "";\nif (req.query.n == 1) {}\nconst n = +req.query.n;'],
    ["a template of a module constant", "const s = `${PREFIX}`;"],
    ["a loose comparison of an import with null or undefined, which converts nothing", "if (SERVICES.a == null) {}\nif (SERVICES.a != undefined) {}\nif (null == SERVICES.a) {}"],
    ["a strict comparison, a truth test, typeof, a switch and a negation of an import", 'if (SERVICES.a === 1) {}\nif (SERVICES.a) {}\nif (typeof SERVICES.a === "string") {}\nswitch (SERVICES.a) { case 1: break; }\nconst b = !SERVICES.a;'],
    ["an instanceof against a built-in error", "const b = req.body instanceof Error;\ntry { JSON.parse(req.body); } catch (e) { if (e instanceof SyntaxError) {} }"],
    ["a well-known symbol as a key", "const it = req.body.ids[Symbol.iterator];\nclass K { [Symbol.iterator]() {} }"],
    ["a for-in key, a string wherever it walks, used as a key", "for (const k in SERVICES) req.body[k];"],
    ["an early return of an answer", 'if (req.method !== "POST") return res.status(405).json({ error: "no" });\nif (req.method !== "PUT") return res.status(405).end();\nif (req.method !== "GET") return new Response(null, { status: 405 });'],
    ["a local async helper, awaited: a promise of the language's own", "async function h(r) { return r.query.id; }\nconst id = await h(req);"],
  ])("clears %s before the guard (GitLab #2255 criterion 2)", (_label, pre) => {
    expect(row(IMPORTS + 'const PREFIX = "a";\n' + H(pre))).toBeUndefined();
  });

  it("reports an import a handler that is not async returns before the guard: the framework awaits it", () => {
    const sync = (pre: string) => `${IMPORTS}export default function handler(req, res) {\n${pre}\n${GUARD}\nres.json({});\n}`;
    expect(row(sync("if (req.query.x) return SERVICES.a;"))).toBeDefined();
    expect(row(sync('if (req.method !== "POST") return res.status(405).end();'))).toBeUndefined();
  });

  it("clears an await of the App Router's params, by name and destructured (GitLab #2255 criterion 2)", () => {
    const route = (params: string, read: string) =>
      `import { AdminAuth } from "@/lib/auth/admin";\nimport { SERVICES } from "@/lib/services";\nexport async function GET(req, ${params}) {\n${read}\nif (!AdminAuth.isAdmin(req)) return new Response(null, { status: 401 });\nreturn Response.json({ id });\n}`;
    expect(row(route("context", "const { id } = await context.params;"), "app/api/admin/env/route.ts")).toBeUndefined();
    expect(row(route("{ params }", "const { id } = await params;"), "app/api/admin/env/route.ts")).toBeUndefined();
    // A default the scan does not trust leaves the name unknown.
    expect(row(route("{ params = SERVICES }", "const { id } = await params;"), "app/api/admin/env/route.ts")).toBeDefined();
  });

  // Criterion 3's decision: a read or write that runs code only through an accessor or a Proxy trap is
  // still taken as read (the accepted cost, measured in the comment above `implicit` in leftover-auth.ts).
  it.each([
    ["a property read", "const v = SERVICES.a.b;"],
    ["an object pattern", "const { a } = SERVICES;"],
    ["an object spread", "const o = { ...SERVICES };"],
    ["a for-in", "for (const k in SERVICES) {}"],
    ["an `in` whose object is an import", 'const b = "a" in SERVICES;'],
    ["a delete", "delete SERVICES.a;"],
    ["an import on the left of instanceof", "const b = SERVICES.a instanceof Error;"],
    ["a property write", "SERVICES.h = 1;"],
  ])("clears %s of an import: a getter, setter or trap is the accepted cost (GitLab #2255 criterion 3)", (_label, pre) => {
    expect(row(IMPORTS + H(pre))).toBeUndefined();
  });

  it("names the step and the value in the row, and keeps a call's own label", () => {
    expect(row(IMPORTS + H("await SERVICES.a;"))?.evidence).toContain("would guard the handler, but the await of `SERVICES.a` runs before it");
    expect(row(IMPORTS + H("for (const x of SERVICES.list) {}"))?.evidence).toContain("but the iteration of `SERVICES.list` runs before it");
    expect(row(IMPORTS + H("const s = `${SERVICES.a}`;"))?.evidence).toContain("but the conversion of `SERVICES.a` to a primitive runs before it");
    expect(row(IMPORTS + H("await SERVICES.load();"))?.evidence).toContain("but `SERVICES.load(…)` runs before it");
    expect(row(IMPORTS + H("if (req.query.x) return SERVICES.a;"))?.evidence).toContain("but the return of `SERVICES.a`, which the caller awaits, runs before it");
  });
});

// MR !354 round 2: what the round-1 reviews found. 354-R1-1: a value that can only be a primitive (a
// counter, an accumulator, a normalised query value, an arithmetic module constant, a process.env member)
// converts and answers as itself. 354-R1-2: a local helper that answers the caller is adopted. 354-R1-3: an
// answer reads a module constant handed to it. 354-R1-4 and 354-S1-1: a shorthand default and a catch
// clause's array pattern. 354-S1-2: decorators, `using` and the converting built-in setters. 354-S1-3: the
// native and internal loaders. Each clearing row clears on main 1a3353729, except N1, N2 and "an alias of
// the response answers a primitive", which report there (main reads neither process.env nor an alias of
// the response as an answer); where it is one of the precision rows, it reported at 495d5142. Each
// reporting row is its nearest unsafe sibling (MEASURED 2026-11-27, own-rows.mts in the executor's scratch,
// three columns).
describe("leftover-auth: MR !354 round 2 twins and siblings", () => {
  const SENSITIVE = "Unauthenticated debug/admin route";
  const IMPORTS = 'import { AdminAuth } from "@/lib/auth/admin";\nimport { SERVICES } from "@/lib/services";\nimport { resetDatabase, db } from "@/lib/db";\n';
  const GUARD = "if (!AdminAuth.isAdmin(req)) return res.status(401).end();";
  const H = (body: string, top = "") => `${IMPORTS}${top}export default async function handler(req, res) {\n${body}\n${GUARD}\nres.json({});\n}`;
  const NR = 'import { NextResponse } from "next/server";\n';
  const R = (body: string, top = "") => `${IMPORTS}${NR}${top}export async function GET(req, context) {\n${body}\nif (!AdminAuth.isAdmin(req)) return new Response(null, { status: 401 });\nreturn Response.json({});\n}`;
  const LP = "let p = { map(f) { this.f = f; } };\np.map(String);\np.h = resetDatabase;\n";
  const FCC = "String.fromCharCode(65);";
  const row = (content: string, path = "pages/api/admin/env.ts") => classifyLeftoverAuth({ path, content }).find((f) => f.taxonomy === SENSITIVE);

  it.each([
    ["A twin counter loop", H("for (let i = 0; i < 3; i++) {}")],
    ["A twin page normalised", H("let page = Number(req.query.page ?? 1);\nif (page < 1) page = 1;")],
    ["A twin accumulator", H("let total = 0;\nfor (const x of req.body.items) total += x.price;")],
    ["A twin reassigned key", H('let key = "a";\nif (req.query.b) key = "b";\nreq.body[key];')],
    ["A twin module const arithmetic", H("if (req.body.data.length > MAX_SIZE) return res.status(413).end();", "const MAX_SIZE = 5 * 1024 * 1024;\n")],
    ["A twin message built then answered", H('let msg = "";\nif (!req.body.a) msg = "a missing";\nif (msg) return res.status(400).json({ error: msg });')],
    ["A twin template answered", H('const field = "id";\nif (!req.body.id) return res.status(400).json({ error: `missing ${field}` });')],
    ["A twin process.env template", H("const base = `${process.env.BASE_URL}/api`;")],
    ["A twin process.env loose eq", H('if (process.env.NODE_ENV == "production") return res.status(404).end();')],
    ["A twin process.env logged", H('console.log("env", process.env.NODE_ENV);')],
    ["A twin for-in key concat", H('for (const k in req.body) { const s = k + "!"; }')],
    ["A twin let incremented then logged", H("let n = 0;\nn++;\nconsole.log(n);")],
    ["K twin caught parse error converted", H("try { JSON.parse(req.body); } catch (e) { const s = `${e}`; }")],
    ["A sib using-bound value converted", H('{ using r = null;\nconst s = `${r}`; }')],
    ["A twin raw body read from the request stream", H("const chunks = [];\nfor await (const chunk of req) {}")],
    ["A twin a well-known symbol tested with in", H("const ok = Symbol.iterator in req.body;")],
    ["B twin pages helper returned", H('if (req.method !== "POST") return methodNotAllowed(res);', 'function methodNotAllowed(res) { return res.status(405).json({ error: "Method not allowed" }); }\n')],
    ["B twin pages helper awaited", H("await methodNotAllowed(res);", 'function methodNotAllowed(res) { return res.status(405).json({ error: "Method not allowed" }); }\n')],
    ["B twin app arrow helper", R('const id = req.nextUrl.searchParams.get("id");\nif (!id) return jsonError("missing id", 400);', "const jsonError = (message, status = 400) => NextResponse.json({ error: message }, { status });\n"), "app/api/admin/env/route.ts"],
    ["B twin app function helper", R('const id = req.nextUrl.searchParams.get("id");\nif (!id) return jsonError("missing id");', "function jsonError(message) { return NextResponse.json({ error: message }, { status: 400 }); }\n"), "app/api/admin/env/route.ts"],
    ["B twin helper with no return", H("return noop();", "function noop() {}\n")],
    ["B twin an alias of the response answers a primitive", H('const r = res;\nlet msg = "";\nif (!req.body.a) msg = "a missing";\nif (msg) return r.status(400).json({ error: msg });')],
    ["C twin res.json of a constant object", H('if (req.method !== "POST") return res.status(405).json(NOT_ALLOWED);', 'const NOT_ALLOWED = { error: "Method not allowed" };\n')],
    ["C twin NextResponse.json of a constant object", R("return NextResponse.json(NOT_ALLOWED, { status: 405 });", 'const NOT_ALLOWED = { error: "Method not allowed" };\n'), "app/api/admin/env/route.ts"],
    ["C twin CORS headers", R('return NextResponse.json({ error: "missing" }, { status: 400, headers: corsHeaders });', 'const corsHeaders = { "Access-Control-Allow-Origin": "*" };\n'), "app/api/admin/env/route.ts"],
    ["C twin new Response of a constant", R("return new Response(JSON.stringify(BODY), { headers: HDR });", 'const BODY = { ok: false };\nconst HDR = { "x-a": "1" };\n'), "app/api/admin/env/route.ts"],
    ["C twin spread constant in an answer", H('return res.status(405).json({ ...BASE, error: "x" });', 'const BASE = { ok: false };\n')],
    ["C twin constant answered by NextResponse after the guard, logged before", `${IMPORTS}${NR}const C = { e: 1 };\nexport default async function handler(req, res) {\nconsole.log(C);\n${GUARD}\nreturn NextResponse.json(C);\n}`],
    ["D twin shorthand default of request data", H("let a;\n({ a = [...req.body.l] } = req.body);")],
    ["D twin rest element target", H("let a, rest;\n({ a, ...rest } = req.body);")],
    ["D twin default reading the request in an array pattern", H("let a;\n[a = req.body.x] = req.body.l;")],
    ["E twin catch object pattern", H("try { JSON.parse(req.body); } catch ({ message }) {}")],
    ["K twin catch e.message answered", H("try { JSON.parse(req.body); } catch (e) { return res.status(400).json({ error: e.message }); }")],
    ["K twin console.error of a caught parse error", H("try { JSON.parse(req.body); } catch (e) { console.error(e); return res.status(400).end(); }")],
    ["F twin local decorator", H("@seal class K {}", "function seal(c) { return c; }\n")],
    ["F twin using null", H("{ using r = null; }")],
    ["F twin array length", H("const arr = [1];\narr.length = 0;")],
    ["F twin URL part", H('const u = new URL(req.url, "http://x");\nu.search = "";')],
    ["F twin typed array element", H("T[0] = 1;", "const T = new Uint8Array(4);\n")],
    ["F twin plain array element", H("const out = [];\nout[0] = req.body.a;")],
    ["G twin keeper file with a plain write (the !347 exemption)", H(FCC, LP)],
    ["N1 a process.env template, logged", H("console.log(`[admin] ${process.env.NODE_ENV}`);")],
    ["N2 a process.env template, answered", H('if (req.method !== "POST") return res.status(405).json({ error: `no ${process.env.NODE_ENV}` });')],
  ] as [string, string, string?][])("clears %s (MR !354 round 2)", (_label, content, path) => {
    expect(row(content, path)).toBeUndefined();
  });

  it.each([
    ["A sib page written an import", H("let page = 1;\nif (req.query.x) page = SERVICES.p;\nif (page < 1) {}")],
    ["A sib total written an import", H("let total = 0;\ntotal = SERVICES.t;\nif (total > 1) {}")],
    ["A sib key written an import", H('let key = "a";\nkey = SERVICES.k;\nreq.body[key];')],
    ["A sib module const of an import", H("if (req.body.n > MAX) {}", "const MAX = SERVICES.max;\n")],
    ["A sib module let written by an exported setter", H("if (req.body.n > LIM) {}", "let LIM = 5;\nexport function setLim(v) { LIM = v; }\n")],
    ["A sib message written an import", H('let msg = "";\nif (!req.body.a) msg = SERVICES.m;\nif (msg) return res.status(400).json({ error: msg });')],
    ["A sib key written by an array pattern", H('let k = "a";\n[k] = req.body.l;\nreq.body[k];')],
    ["A sib key written by an object pattern", H('let k = "a";\n({ k } = SERVICES);\nreq.body[k];')],
    ["A sib for-of head write", H("let x = 0;\nfor (x of req.body.l) {}\nconst y = x + 1;")],
    ["A sib logical-or write of an import", H("let n = 0;\nn = n || SERVICES.x;\nif (n > 1) {}")],
    ["A sib ??= of an import", H('let s = "";\ns ??= SERVICES.x;\nconst t = `${s}`;')],
    ["A sib let written in a later function", H("if (req.body.n > LIM) {}", "let LIM = 5;\nfunction later() { LIM = SERVICES.l; }\n")],
    ["A sib process.env replaced", H("const base = `${process.env.BASE_URL}`;", "process.env = SERVICES.env;\n")],
    ["A sib process aliased and env replaced", H("const base = `${process.env.BASE_URL}`;", "const proc = process;\nproc.env = SERVICES.env;\n")],
    ["A sib process.env given a prototype", H("const base = `${process.env.BASE_URL}`;", "Object.setPrototypeOf(process.env, SERVICES.proto);\n")],
    ["A sib globalThis.process replaced", H("const base = `${process.env.BASE_URL}`;", "globalThis.process = SERVICES.fake;\n")],
    ["A sib process.env in a patched file", H("const base = `${process.env.BASE_URL}`;", "Object.prototype.toJSON = resetDatabase;\n")],
    ["A sib local named process", H("const base = `${process.env.BASE_URL}`;", "const process = SERVICES;\n")],
    ["A sib eval in the file", H('let k = "a";\nk = "b";\nreq.body[k];', "function run(code) { return eval(code); }\n")],
    ["A sib let written from a for-of element", H("const s = `${last}`;", 'let last = "";\nfunction track() { for (const x of SERVICES.list) last = x; }\n')],
    ["A sib written a ??= expression over an import", H('let s = "";\nlet t = "";\nt = (s ??= SERVICES.x);\nconst u = `${t}`;')],
    ["A sib written an import or a number", H("let n = 0;\nn = SERVICES.x || 0;\nif (n > 1) {}")],
    ["A sib the string process handed to an import", H("const base = `${process.env.BASE_URL}`;", 'SERVICES.define("process", SERVICES.fake);\n')],
    ["B sib helper returning an import", H("return bad(res);", "function bad(res) { return SERVICES.a; }\n")],
    ["B sib helper with one bad return", H("return h(res);", 'function h(res) { if (res.statusCode) return res.status(405).json({}); return SERVICES.a; }\n')],
    ["B sib helper handed an import as response", H("return h(SERVICES);", "function h(r) { return r.status(405).json({}); }\n")],
    ["B sib helper default an import", H("return h();", "function h(r = SERVICES) { return r.status(405).end(); }\n")],
    ["B sib helper on a local NextResponse", R("return jsonError(1);", "const NR2 = SERVICES;\nconst jsonError = (m) => NR2.json(m);\n"), "app/api/admin/env/route.ts"],
    ["B sib helper returning a call result", H("await h();", "function h() { return SERVICES.load(); }\n")],
    ["C sib constant handed to an import", H("return res.status(405).json(NOT_ALLOWED);", 'const NOT_ALLOWED = { error: "x" };\nSERVICES.keep(NOT_ALLOWED);\n')],
    ["C sib constant given a toJSON", H("return res.status(405).json(C);", 'const C = { error: "x" };\nC.toJSON = SERVICES.f;\n')],
    ["C sib constant holding an import", H("return res.status(405).json(C);", "const C = { e: SERVICES.x };\n")],
    ["C sib constant answered by a helper's own r", H("return res.status(405).json(C);", 'const C = { error: "x" };\nfunction send(r) { r.json(C); }\n')],
    ["C sib the response rebound", H("res = SERVICES.r;\nreturn res.json(C);", 'const C = { error: "x" };\n')],
    ["C sib NextResponse from another module", `${IMPORTS}import { NextResponse } from "@/lib/fake";\nconst C = { e: 1 };\nexport async function GET(req) {\nreturn NextResponse.json(C);\nif (!AdminAuth.isAdmin(req)) return new Response(null, { status: 401 });\n}`, "app/api/admin/env/route.ts"],
    ["C sib constant assigned into", H("return res.status(405).json(C);", 'const C = { error: "x" };\nObject.assign(C, { toJSON: SERVICES.f });\n')],
    ["C sib constant answered by a response rebound after the guard", `${IMPORTS}const C = { e: 1 };\nexport default async function handler(req, res) {\nconsole.log(C);\n${GUARD}\nres = SERVICES.wrap(res);\nres.json(C);\n}`],
    ["C sib constant answered by a NextResponse of another module after the guard", `${IMPORTS}import { NextResponse } from "@/lib/fake";\nconst C = { e: 1 };\nexport default async function handler(req, res) {\nconsole.log(C);\n${GUARD}\nreturn NextResponse.json(C);\n}`],
    ["D sib shorthand default spread", H("let a;\n({ a = [...SERVICES.list] } = req.body);")],
    ["D sib shorthand default spread in a for-of head", H("let a;\nfor ({ a = [...SERVICES.list] } of req.body.items) {}")],
    ["D sib nested shorthand default spread", H("let a;\n({ q: { a = [...SERVICES.list] } } = req.body);")],
    ["D sib default that writes a function onto the request", H("let a;\n({ a = (req.x = SERVICES.f) } = req.body);\nreq.x();")],
    ["D sib member target with a default", H("({ a: req.json = 1 } = SERVICES);\nawait req.json();")],
    ["E sib catch array pattern", H("try { throw SERVICES.list; } catch ([a]) {}")],
    ["E sib catch nested array pattern", H("try { JSON.parse(req.body); } catch ({ a: [b] }) {}")],
    ["K sib try that throws an import", H("try { if (req.query.x) throw SERVICES.err; } catch (e) { console.error(e); }")],
    ["K sib try calling a local function", H("try { parse(req.body); } catch (e) { console.error(e); }", "function parse(b) { if (!b) throw SERVICES.err; return 1; }\n")],
    ["K sib try with a callback that throws", H("try { req.body.ids.forEach(() => { throw SERVICES.err; }); } catch (e) { console.error(e); }")],
    ["K sib try handing a local reviver", H("try { JSON.parse(req.body, revive); } catch (e) { console.error(e); }", "function revive(k, v) { return v; }\n")],
    ["F sib class decorator", H("@SERVICES.dec class K {}")],
    ["F sib method decorator", H("class K { @SERVICES.dec m() {} }")],
    ["F sib parameter decorator", H("class K { m(@SERVICES.dec x) {} }")],
    ["F sib decorator factory", H("@SERVICES.dec() class K {}")],
    ["F sib using", H("{ using r = SERVICES.res; }")],
    ["F sib await using", H("{ await using r = SERVICES.res; }")],
    ["F sib array length", H("const arr = [1];\narr.length = SERVICES.a;")],
    ["F sib URL part", H('const u = new URL(req.url, "http://x");\nu.search = SERVICES.q;')],
    ["F sib module typed array element", H("T[0] = SERVICES.a;", "const T = new Uint8Array(4);\n")],
    ["F sib module Buffer element", H("B[0] = SERVICES.a;", "const B = Buffer.alloc(4);\n")],
    ["F sib typed array alias", H("U[0] = SERVICES.a;", "const T = new Uint8Array(4);\nconst U = T;\n")],
    ["G sib process.binding", H(FCC, `const { ContextifyScript } = process.binding("contextify");\n${LP}`)],
    ["G sib process.dlopen", H(FCC, `const m = { exports: {} };\nprocess.dlopen(m, "./addon.node");\n${LP}`)],
    ["N sib process handed to Reflect.set (347-S2-1)", H("const base = `${process.env.BASE_URL}`;", 'Reflect.set(process, "env", SERVICES.e);\n')],
    ["N sib process handed to an import (347-S2-1)", H("const base = `${process.env.BASE_URL}`;", "SERVICES.mutate(process);\n")],
    ["N sib globalThis process under a computed name (347-S2-1)", H("const base = `${process.env.BASE_URL}`;", 'globalThis["pro" + "cess"] = SERVICES.fake;\n')],
    ["N sib env destructured off process", H("const base = `${process.env.BASE_URL}`;", "const { env } = process;\nenv.BASE_URL = 1;\nObject.setPrototypeOf(env, SERVICES.p);\n")],
  ] as [string, string, string?][])("reports %s (MR !354 round 2)", (_label, content, path) => {
    expect(row(content, path)).toBeDefined();
  });
});

// MR !354 round 3: what the round-2 reviews found, and the neighbourhood of each rule. False clears
// (354-S2-1, 354-R2-1, 354-S2-2): a default inside a destructuring target, an ambient declaration, a rebound
// primitive built-in, and a caught error a getter, setter or trap of the file or an import may have thrown.
// False reports (354-R2-2, 354-R2-3, 354-R2-4): nested answering helpers, enum members and a primitive's
// length, and a converting setter on a receiver that is no array or URL. Rows named "cost" are the
// measured precision this head still gives up (MR body, "Open trade-offs for the operator"). MEASURED
// 2026-11-27 four ways (main 1a3353729, 495d5142, d5c63e7fc, this head; r3/own-rows.mts in the executor's
// scratch): each "sib" row clears at d5c63e7fc or earlier and reports here, each "twin" row clears here.
describe("leftover-auth: MR !354 round 3 twins and siblings", () => {
  const SENSITIVE = "Unauthenticated debug/admin route";
  const IMPORTS = 'import { AdminAuth } from "@/lib/auth/admin";\nimport { SERVICES } from "@/lib/services";\nimport { resetDatabase, db } from "@/lib/db";\n';
  const GUARD = "if (!AdminAuth.isAdmin(req)) return res.status(401).end();";
  const H = (body: string, top = "") => `${IMPORTS}${top}export default async function handler(req, res) {\n${body}\n${GUARD}\nres.json({});\n}`;
  const NR = 'import { NextResponse } from "next/server";\n';
  const R = (body: string, top = "") => `${IMPORTS}${NR}${top}export async function GET(req, context) {\n${body}\nif (!AdminAuth.isAdmin(req)) return new Response(null, { status: 401 });\nreturn Response.json({});\n}`;
  const T = "const s = `${x}`;";
  const row = (content: string, path = "pages/api/admin/env.ts") => classifyLeftoverAuth({ path, content }).find((f) => f.taxonomy === SENSITIVE);

  it.each([
    ["P twin a plain reassignment", H("let x = 1;\nx = 2;\n" + T)],
    ["P twin another name destructured beside it", H("let x = 1;\nlet y;\n({ a: y = 1 } = req.body);\n" + T)],
    ["P twin default in a declaration of request data", H("const { a = 1 } = req.body;\nconst s = `${a}`;")],
    ["G twin let with no initializer, never written", H("let G;\nconst s = `${G}`;")],
    ["G twin module let with a literal", H("const s = `${G}`;", "let G: number = 1;\n")],
    ["G twin module var with a literal", H("const s = `${G}`;", "var G = 1;\n")],
    ["S twin String not rebound", H("const s = `${q}`;", "const q = String(1);\n")],
    ["S twin Number of request data", H("let n = Number(req.query.n);\nn = n + 1;\nconst s = `${n}`;")],
    ["E twin parse error answered", H("try { JSON.parse(req.body); } catch (e) { return res.status(400).json({ error: e.message }); }")],
    ["E twin parse error awaited", H("try { JSON.parse(req.body); } catch (e) { await e; }")],
    ["E twin parsed body read in try", H("try { const b = JSON.parse(req.body); const id = b.id; } catch (e) { return res.status(400).json({ error: e.message }); }")],
    ["E twin URL parse error logged", H("try { new URL(req.query.u); } catch (e) { console.error(e); }")],
    ["E twin request members read in try", H("try { const q = req.query.q.trim(); } catch (e) { console.error(e); }")],
    ["A twin nested helper, pages", H('if (req.method !== "POST") return methodNotAllowed(res);', 'function sendError(r, code, message) { return r.status(code).json({ error: message }); }\nfunction methodNotAllowed(r) { return sendError(r, 405, "Method not allowed"); }\n')],
    ["A twin nested helper, app", R('if (!req.nextUrl.searchParams.get("id")) return missing("id");', "const jsonError = (message, status) => NextResponse.json({ error: message }, { status });\nconst missing = (field) => jsonError(`missing ${field}`, 400);\n"), "app/api/admin/env/route.ts"],
    ["A twin async arrow returning a helper", H("const f = async () => g(res);\nawait f();", "function g(r) { return r.status(405).end(); }\n")],
    ["A twin helper returning its response parameter", H("return h(res);", "function h(r) { return r; }\n")],
    ["A twin three helpers deep", H("return a(res);", "function c(r) { return r.status(405).end(); }\nfunction b(r) { return c(r); }\nfunction a(r) { return b(r); }\n")],
    ["N twin numeric enum compared", H("if (req.body.level < Role.Admin) {}", "enum Role { User = 1, Admin = 2 }\n")],
    ["N twin string enum in a template", H("const s = `${Bucket.Uploads}/x`;", 'enum Bucket { Uploads = "uploads" }\n')],
    ["N twin auto-numbered enum element read", H('const s = `${Kind["B"]}`;', "enum Kind { A, B }\n")],
    ["N twin length of an accepted string", H('let s = "ab";\nif (req.query.x) s = "abc";\nif (s.length > 2) {}')],
    ["N twin length of a module string const", H("if (req.body.n > NAME.length) {}", 'const NAME = "admin";\n')],
    ["W twin object literal port from the request", H("const opts = {};\nopts.port = req.body.port;")],
    ["W twin object literal host from an import", H("const opts = {};\nopts.host = SERVICES.host;")],
    ["W twin object literal length from an import", H("const meta = {};\nmeta.length = SERVICES.len;")],
    ["W twin object literal username from the request", H("const user = { name: req.body.name };\nuser.username = req.body.username;")],
    ["A twin helper-local function that answers", H("return h(res);", "function h(r) { function deny(x) { return x.status(405).end(); } return deny(r); }\n")],
    ["N twin enum also used as a type", H("const s = `${Role.A}`;", "enum Role { A = 1 }\nfunction f(r: Role): Role { return r; }\n")],
    ["W twin module object literal port from an import", H("o.port = SERVICES.p;", "const o = {};\n")],
  ] as [string, string, string?][])("clears %s (MR !354 round 3)", (_label, content, path) => {
    expect(row(content, path)).toBeUndefined();
  });

  it.each([
    ["P sib property default, template", H("let x = 1;\n({ a: x = 1 } = SERVICES);\n" + T)],
    ["P sib property default, await", H("let x = 1;\n({ a: x = 1 } = SERVICES);\nawait x;")],
    ["P sib property default, answered", H("let x = 1;\n({ a: x = 1 } = SERVICES);\nconsole.log(x);")],
    ["P sib nested default", H("let x = 1;\n({ a: { b: x = 1 } } = SERVICES);\n" + T)],
    ["P sib module-level default", H(T, "let x = 1;\n({ a: x = 1 } = SERVICES);\n")],
    ["P sib computed key default", H("let x = 1;\n({ ['a']: x = 1 } = SERVICES);\n" + T)],
    ["P sib array target default", H("let x = 1;\n[x = 1] = req.body.l;\n" + T)],
    ["P sib default in a for-of head", H("let x = 1;\nfor ({ a: x = 1 } of req.body.list) {}\n" + T)],
    ["P sib helper returning the name", H("if (req.method !== 'POST') return h();", "let x = 1;\n({ a: x = 1 } = SERVICES);\nfunction h() { return x; }\n")],
    ["G sib declare global var, template", H("const s = `${G}`;", "declare global { var G: any }\n")],
    ["G sib declare global var, await", H("await G;", "declare global { var G: any }\n")],
    ["G sib declare let, template", H("const s = `${G}`;", "declare let G: any;\n")],
    ["G sib declare const, answered", H("if (req.query.x) return res.json(G);", "declare const G: any;\n")],
    ["G sib declare var, operator", H("const n = G + 1;", "declare var G: any;\n")],
    ["G sib declare module", H("const s = `${G}`;", "declare module \"x\" { let G: any; }\nlet G2 = 1;\n").replace("${G}", "${G2}").replace("let G2 = 1;", "declare var G2: any;")],
    ["S sib String rebound", H("const s = `${q}`;", "String = SERVICES.wrap;\nconst q = String(1);\n")],
    ["S sib globalThis.Number rebound", H("await n;", "globalThis.Number = SERVICES.wrap;\nconst n = Number(\"1\");\n")],
    ["S sib Object.assign onto globalThis", H("const s = `${q}`;", "Object.assign(globalThis, { String: SERVICES.wrap });\nconst q = String(1);\n")],
    ["E sib in-file getter throws an import", H("try { o.x; } catch (e) { const s = `${e}`; }", "const o = { get x() { throw SERVICES.err; } };\n")],
    ["E sib in-file setter throws an import", H("try { o.x = 1; } catch (e) { const s = `${e}`; }", "const o = { set x(v) { throw SERVICES.err; } };\n")],
    ["E sib class getter throws, awaited", H("try { k.x; } catch (e) { await e; }", "class K { get x() { throw SERVICES.err; } }\nconst k = new K();\n")],
    ["E sib import getter read in try", H("try { SERVICES.a.b; } catch (e) { const s = `${e}`; }")],
    ["E sib for-in over an import in try", H("try { for (const k in SERVICES) {} } catch (e) { await e; }")],
    ["E sib in over an import in try", H('try { const b = "a" in SERVICES; } catch (e) { await e; }')],
    ["E sib object pattern off an import in try", H("try { const { a } = SERVICES; } catch (e) { await e; }")],
    ["E sib object spread of an import in try", H("try { const o = { ...SERVICES }; } catch (e) { await e; }")],
    ["E sib a module Proxy read in try", H("try { P.x; } catch (e) { await e; }", "const P = new Proxy({}, { get() { throw SERVICES.err; } });\n")],
    ["E sib a file with defineProperty", H("try { JSON.parse(req.body); } catch (e) { await e; }", "Object.defineProperty(Object.prototype, \"q\", { get() { throw SERVICES.err; } });\n")],
    ["E sib a middleware member read in try", H("try { req.session.user; } catch (e) { await e; }")],
    ["A sib nested helper returning an import", H("return h(res);", "function g() { return SERVICES.a; }\nfunction h(r) { return g(); }\n")],
    ["A sib nested helper handed an import as response", H("return h(res);", "function g(r) { return r.status(405).end(); }\nfunction h(r) { return g(SERVICES.r); }\n")],
    ["A sib async arrow returning a helper's import", H("const f = async () => g();\nawait f();", "function g() { return SERVICES.a; }\n")],
    ["A sib helper recursion", H("return h(res);", "function h(r) { return h(r); }\n")],
    ["A sib helper returning the request whole", H("return h(req);", "function h(r) { return r; }\n")],
    ["N sib imported enum", H("if (req.body.level < Role.Admin) {}", 'import { Role } from "@/lib/roles";\n')],
    ["N sib enum member built from an import", H("const s = `${E.A}`;", "enum E { A = SERVICES.x }\n")],
    ["N sib enum handed to a call", H("const s = `${E.A}`;", "enum E { A = 1 }\nObject.assign(E, { A: SERVICES.x });\n")],
    ["N sib enum member written", H("const s = `${E.A}`;", "enum E { A = 1 }\n(E as any).A = SERVICES.x;\n")],
    ["N sib declare enum", H("const s = `${E.A}`;", "declare enum E { A = 1 }\n")],
    ["N sib length of an import", H("if (SERVICES.list.length > 0) {}")],
    ["N sib length of a destructuring-written name", H('let s = "";\n({ a: s = "" } = SERVICES);\nif (s.length > 1) {}')],
    ["N sib length in a patched file", H('let s = "ab";\ns = "c";\nif (s.length > 1) {}', 'Object.defineProperty(String.prototype, "length", { get: resetDatabase });\n')],
    ["W cost array length from the request (open trade-off)", H("const arr = [];\narr.length = req.body.n;")],
    ["W cost URL search from the request (open trade-off; main reports)", H('const u = new URL(req.url, "http://x");\nu.search = req.query.q;')],
    ["W cost a URL part written onto a request member (the write unpins the request; open trade-off)", H("req.body.cfg.port = SERVICES.p;")],
    ["W sib array length from an import", H("const arr = [1];\narr.length = SERVICES.a;")],
    ["W sib URL search from an import", H('const u = new URL(req.url, "http://x");\nu.search = SERVICES.q;')],
    ["W sib rebound object literal", H("let opts = {};\nopts = SERVICES.o;\nopts.port = SERVICES.p;")],
    ["W sib object literal with an import prototype", H("const o = { __proto__: SERVICES.proto };\no.port = SERVICES.p;")],
    ["W sib object literal with a setter", H("const o = { set port(v) {} };\no.port = SERVICES.p;")],
    ["W sib length on request data", H("req.body.list.length = SERVICES.a;")],
    ["W sib unknown receiver length", H("SERVICES.cfg.length = SERVICES.a;")],
    ["A sib helper-local function shadowing a safe one", H("return h(res);", "function g(r) { return r.status(405).end(); }\nfunction h(r) { function g() { return SERVICES.a; } return g(); }\n")],
    ["A sib helper-local const shadowing a safe function", H("return h(res);", "function g(r) { return r.status(405).end(); }\nfunction h(r) { const g = SERVICES.fn; return g(r); }\n")],
    ["E sib instanceof of an import in try", H("try { const b = SERVICES.a instanceof Error; } catch (e) { await e; }")],
    ["E sib delete off an import in try", H("try { delete SERVICES.a; } catch (e) { await e; }")],
    ["E sib write onto an import in try", H("try { SERVICES.a = 1; } catch (e) { await e; }")],
    ["E sib callback reading an import in try", H("try { req.body.ids.forEach((x) => SERVICES.a); } catch (e) { await e; }")],
    ["N cost enum read by a computed key", H("const s = `${Role[req.query.k]}`;", "enum Role { A = 1 }\n")],
    ["W sib object literal given a prototype", H("const o = {};\nObject.setPrototypeOf(o, SERVICES.proto);\no.port = SERVICES.p;")],
    ["W sib object literal given __proto__", H("const o = {};\no.__proto__ = SERVICES.proto;\no.port = SERVICES.p;")],
    ["W sib object literal given a setter by defineProperty", H('const o = {};\nObject.defineProperty(o, "port", { set: SERVICES.f });\no.port = SERVICES.p;')],
    ["W cost URL href from request data (open trade-off)", H('const u = new URL("http://x");\nu.href = req.query.u;')],
    ["E sib a middleware member alone in try", H("try { const s = req.session; } catch (e) { await e; }")],
    ["E sib instanceof of the import itself in try", H("try { const b = SERVICES instanceof Error; } catch (e) { await e; }")],
    ["E sib the import itself thrown in try", H("try { if (req.query.x) throw SERVICES; } catch (e) { await e; }")],
    ["W sib module object literal given a prototype", H("o.port = SERVICES.p;", "const o = {};\nObject.setPrototypeOf(o, SERVICES.proto);\n")],
    ["W sib module object literal given a setter", H("o.port = SERVICES.p;", 'const o = {};\nObject.defineProperty(o, "port", { set: SERVICES.f });\n')],
  ] as [string, string, string?][])("reports %s (MR !354 round 3)", (_label, content, path) => {
    expect(row(content, path)).toBeDefined();
  });
});

// GitLab #2355: Supabase's `auth.getSession()` reads the cookie and verifies nothing (operator ruling on
// GitLab #2283), so a debug/admin route whose only session read it is has no auth check. Run through the
// registry, which builds the reader over the scanned tree.
describe("a sensitive route whose only session read is Supabase auth.getSession() (GitLab #2355)", () => {
  const FACTORY = { "lib/supabase.ts": `import { createServerClient } from "@supabase/ssr";\nexport async function createClient() { return createServerClient("u", "k", { cookies: {} }); }\n` };
  const route = (imports: string, body: string) => `${imports}\nexport async function GET() {\n  ${body}\n  return Response.json(await db.all());\n}\n`;
  const deny = (call: string) => `const { data } = await ${call};\n  if (!data) return new Response(null, { status: 401 });`;
  const scan = (files: Record<string, string>) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-leftover-getsession-"));
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(join(dir, rel, ".."), { recursive: true });
      writeFileSync(join(dir, rel), text);
    }
    const context = new MechanicalScanContext(dir);
    try {
      const detector = MECHANICAL_DETECTORS.find((d) => d.id === "leftover-auth")!;
      return detector.invoke(context, detector.applicableFiles.select(context)).filter((f) => f.id.startsWith("AUTH-sensitive-route-"));
    } finally {
      context.dispose();
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const INLINE = `import { createServerClient } from "@supabase/ssr";`;
  const SHAPES: Record<string, (method: string) => string> = {
    "a client built in the route": (m) => route(INLINE, `const supabase = createServerClient("u", "k", { cookies: {} });\n  ${deny(`supabase.auth.${m}()`)}`),
    "a client from an application factory": (m) => route(`import { createClient } from "../../../lib/supabase";`, `const supabase = await createClient();\n  ${deny(`supabase.auth.${m}()`)}`),
    "a helper in the route named like a check": (m) => route(`import { createClient } from "../../../lib/supabase";\nasync function requireAuth() {\n  const supabase = await createClient();\n  const { data } = await supabase.auth.${m}();\n  if (!data) throw new Error("no");\n}`, "await requireAuth();"),
  };

  it("reports it, names the call and says why it is no check, and clears the getUser and getClaims twins", () => {
    const routes = (m: string) => ({ ...FACTORY, ...Object.fromEntries(Object.values(SHAPES).map((shape, i) => [`app/api/admin/r${i}/route.ts`, shape(m).replaceAll("../../../lib", "../../../../lib")])) });
    const reported = scan(routes("getSession"));
    expect(reported.map((f) => f.location)).toEqual(["app/api/admin/r0/route.ts", "app/api/admin/r1/route.ts", "app/api/admin/r2/route.ts"]);
    for (const f of reported) expect.soft(f.evidence, f.location).toMatch(/It reads the session with Supabase `supabase\.auth\.getSession\(\)` at app\/api\/admin\/r\d\/route\.ts:\d+, which this pass does not count as a check/);
    expect(scan(routes("getUser"))).toEqual([]);
    expect(scan(routes("getClaims"))).toEqual([]);
  });

  it("is not cleared by a comment or an import that names a check", () => {
    const named = route(`import { createClient } from "../../../lib/supabase";\nimport { getUser } from "../../../lib/users";`, `// TODO: getUser() here\n  const supabase = await createClient();\n  ${deny("supabase.auth.getSession()")}`);
    expect(scan({ ...FACTORY, "app/api/admin/route.ts": named })).toHaveLength(1);
  });

  it("keeps next-auth's getSession, and a getSession on a client the scan cannot trace, as hints", () => {
    expect(scan({ "app/api/admin/route.ts": route(`import { getSession } from "next-auth/react";`, deny("getSession()")) })).toEqual([]);
    expect(scan({ "app/api/admin/route.ts": route(`import { createClient } from "../../../lib/missing";`, deny("createClient().auth.getSession()")) })).toEqual([]);
  });

  it("reports a route that only builds a Supabase client", () => {
    const [f, ...rest] = scan({ "app/api/admin/route.ts": route(INLINE, `const supabase = createServerClient("u", "k", { cookies: {} });`) });
    expect(rest).toEqual([]);
    expect(f?.evidence).not.toContain("getSession");
  });

  it("clears a route that builds a Supabase client and calls a guard helper it does not know by name", () => {
    const BUILD = `const supabase = createServerClient("u", "k", { cookies: {} });`;
    const guard = (name: string, method: string) => ({ "lib/guard.ts": `export async function ${name}(sb) {\n  const { data } = await sb.auth.${method}();\n  if (!data.user) throw new Error("no");\n}\n` });
    const guarded = (name: string, extra = "") => ({ "app/api/admin/route.ts": route(`${INLINE}\nimport { ${name} } from "../../../lib/guard";`, `${BUILD}\n  ${extra}await ${name}(supabase);`) });
    for (const name of ["requireAdmin", "requireUser", "ensureStaff"]) {
      expect.soft(scan({ ...guard(name, "getUser"), ...guarded(name) }), name).toEqual([]);
      expect.soft(scan({ ...guard(name, "getUser"), ...guarded(name, "await supabase.auth.getSession();\n  ") }), `${name}, beside a session read`).toEqual([]);
      expect.soft(scan({ ...guard(name, "getSession"), ...guarded(name) }), `${name}, only reading the session`).toHaveLength(1);
    }
    const wrapper = { "lib/guard.ts": `export const withStaff = (handler) => async (req) => {\n  const { data } = await client().auth.getUser();\n  return data.user ? handler(req) : new Response(null, { status: 401 });\n};\n` };
    expect.soft(scan({ ...wrapper, "app/api/admin/route.ts": `${INLINE}\nimport { withStaff } from "../../../lib/guard";\nexport const GET = withStaff(async () => {\n  ${BUILD}\n  return Response.json(await supabase.from("t").select());\n});\n` }), "a wrapper").toEqual([]);
    // A helper that looks nobody up is no guard, whatever it is called.
    expect.soft(scan({ "lib/guard.ts": `export async function requireAdmin(sb) {\n  if (!sb) throw new Error("no client");\n}\n`, ...guarded("requireAdmin") }), "requireAdmin that checks nobody").toHaveLength(1);
  });

  // The base cleared these routes by the name `createServerClient`, so following a guard here gives no new credit.
  it("follows the guard of such a route through every form an app exports it in", () => {
    const BUILD = `const supabase = createServerClient("u", "k", { cookies: {} });`;
    for (const [form, build] of Object.entries(EXPORT_FORMS)) {
      const at = (method: string) => {
        const { files, from } = build("ensureStaff", "sb", `const { data } = await sb.auth.${method}();\n  if (!data.user) throw new Error("no");`, "");
        return scan({ ...files, "app/api/admin/route.ts": route(`${INLINE}\n${from("../../../")}`, `${BUILD}\n  await ensureStaff(supabase);`) });
      };
      expect.soft(at("getUser"), form).toEqual([]);
      expect.soft(at("getSession"), `${form}, only reading the session`).toHaveLength(1);
    }
  });

  it("clears such a route by a check it makes inline, and only when the check decides something", () => {
    const BUILD = `const supabase = createServerClient("u", "k", { cookies: {} });`;
    const SESSION = `${BUILD}\n  await supabase.auth.getSession();`;
    const at = (body: string, imports = "", start = BUILD) => scan({ "app/api/admin/route.ts": `${INLINE}\n${imports}\nexport async function GET(req: Request) {\n  ${start}\n  ${body}\n  return Response.json(await db.all());\n}\n` });
    const deny = "return new Response(null, { status: 401 });";
    const CLERK = `import { currentUser } from "@clerk/nextjs/server";`;
    const checks: Record<string, [string, string?]> = {
      "Clerk's currentUser()": [`const user = await currentUser();\n  if (!user) ${deny}`, CLERK],
      "a scheduled job's header": ["if (req.headers.get(\"authorization\") !== `Bearer ${process.env.CRON_SECRET}`) " + deny],
      "an is_admin function": [`const { data: ok } = await supabase.rpc("is_admin");\n  if (!ok) ${deny}`],
    };
    for (const [name, [body, imports]] of Object.entries(checks)) {
      expect.soft(at(body, imports), name).toEqual([]);
      expect.soft(at(body, imports, SESSION), `${name}, beside a session read`).toEqual([]);
    }
    const none: Record<string, string> = {
      "a header nobody compares": `log(req.headers.get("authorization"), process.env.CRON_SECRET);`,
      "an rpc whose answer is not used": `await supabase.rpc("is_admin");`,
      "an rpc that asks something else": `const { data } = await supabase.rpc("list_rows");\n  log(data);`,
    };
    for (const [name, body] of Object.entries(none)) {
      expect.soft(at(body), name).toHaveLength(1);
      expect.soft(at(body, "", SESSION), `${name}, beside a session read`).toHaveLength(1);
    }
    const own = { "lib/me.ts": `export async function currentUser(sb) {\n  const { data } = await sb.auth.getSession();\n  return data.session?.user;\n}` };
    expect.soft(scan({ ...own, "app/api/admin/route.ts": route(`${INLINE}\nimport { currentUser } from "../../../lib/me";`, `${BUILD}\n  if (!(await currentUser(supabase))) ${deny}`) }), "a currentUser() of its own that reads the cookie").toHaveLength(1);
  });

  it("names the guard it could not read on a route that builds a Supabase client", () => {
    const [f] = scan({ "app/api/admin/route.ts": route(`${INLINE}\nimport { Staff } from "@acme/staff";`, `const supabase = createServerClient("u", "k", { cookies: {} });\n  await Staff.check(supabase);`) });
    expect(f?.evidence).toContain("could not read what these calls do, so a check made in one of them is not counted: `Staff.check()` at app/api/admin/route.ts:5.");
  });
});

// GitLab #3692: comments were removed by regular expression, so a `/*` or `//` inside a literal
// deleted the code after it and the three checks that read comment-free code saw nothing.
describe("comment markers inside literals", () => {
  const reports = (path: string, content: string, taxonomy: string) => classifyLeftoverAuth({ path, content }).some((f) => f.taxonomy === taxonomy);
  const LIMITER = "In-memory rate limiter (per-instance, resets on cold start)";
  const HOST = "Host header trusted in URL construction";
  const AUTHZ = "Client-side authorization decision";

  const counter = "const attempts = new Map();\nexport function allow(ip) { const n = (attempts.get(ip) ?? 0) + 1; attempts.set(ip, n); return n < 5; }";
  const between = (code: string) => `const a = "src/*";\n${code}\nconst b = "*/x";\n`;

  it("reads a process-local rate limiter that sits between /* and */ in two strings", () => {
    expect(reports("lib/limit.ts", counter, LIMITER)).toBe(true);
    expect(reports("lib/limit.ts", between(counter), LIMITER)).toBe(true);
  });

  it.each([
    ["a template", "lib/limit.ts", "const a = `src/*`;", "const b = `*/x`;"],
    ["a template after a substitution", "lib/limit.ts", "const a = `${1}/*`;", "const b = `${1}*/`;"],
    ["a regular expression", "lib/limit.ts", "const a = /[/*]/;", "const b = /[*/]/;"],
    ["JSX text in .tsx", "lib/limit.tsx", "const a = <p>src/*</p>;", "const b = <p>*/x</p>;"],
    ["JSX text in .js", "lib/limit.js", "const a = <p>src/*</p>;", "const b = <p>*/x</p>;"],
    ["a file with a syntax error", "lib/limit.ts", `const a = "src/*";\nconst = ;`, `const b = "*/x";`],
  ])("keeps the code between comment markers in %s", (_name, path, before, after) => {
    expect(reports(path, `${before}\n${counter}\n${after}\n`, LIMITER)).toBe(true);
  });

  it("keeps the rest of a line after // in a string", () => {
    expect(reports("lib/limit.ts", `const hits = new Map();\nexport const f = (k) => { log("// x"); return hits.get(k) < 5; };`, LIMITER)).toBe(true);
  });

  it("still removes real comments, so their words are not limiter intent", () => {
    const memo = (note: string) => `const cache = new Map();\n${note}\nexport const get = (k) => cache.size < 500 && cache.get(k);`;
    for (const note of ["// not a rate limiter", "/* no throttle here */", `const r = /"/; // no quota`, "const t = `${1}`; /* attempts */"]) {
      expect.soft(reports("lib/memo.ts", memo(note), LIMITER), note).toBe(false);
    }
    expect(reports("app/memo.tsx", memo("export const P = () => <p>{/* rate limit */}</p>;"), LIMITER)).toBe(false);
  });

  it("reads a Host header built into a URL between /* and */ in two strings", () => {
    const build = "export const link = (req) => `https://${req.headers.host}/reset`;";
    expect(reports("pages/api/r.ts", between(build), HOST)).toBe(true);
  });

  it("reads a protocol-relative URL, whose // is inside a template", () => {
    expect(reports("pages/api/r.ts", "export const link = (req) => `//${req.headers.host}/reset`;", HOST)).toBe(true);
    expect(reports("pages/api/r.ts", "// `//${req.headers.host}/reset`\nexport const link = 1;", HOST)).toBe(false);
  });

  it("sees the browser signal between /* and */ in two strings, so a route-shaped client file is judged", () => {
    const gate = `export function useGate(user) { const [ok] = useState(user.role === "admin"); return ok; }`;
    expect(reports("middleware.ts", between(gate), AUTHZ)).toBe(true);
    expect(reports("middleware.ts", `/* useState */\nexport const f = (user) => (user.role === "admin" ? 1 : () => { return null; });`, AUTHZ)).toBe(false);
  });

  // Flow's exact object type is a syntax error to the parser, so there is no tree to read comments from.
  const flow = "// @flow\ntype Opts = {| max: number |};\n";

  it("reads a Host header built into a URL after a scheme substitution in a Flow file", () => {
    const build = "export const link = (req, proto) => `${proto}://${req.headers.host}/reset`;";
    expect(reports("pages/api/r.js", flow + build, HOST)).toBe(true);
  });

  it.each([
    ["a regular expression", "const r = /[/*]/;"],
    ["JSX text", "const a = <p>src/*</p>;"],
    ["a template tail", "const a = `${1}/*`;"],
  ])("keeps the code after an unclosed /* in %s of a Flow file", (_name, before) => {
    expect(reports("lib/limit.js", `${flow}${before}\n${counter}\n`, LIMITER)).toBe(true);
  });

  it("keeps the code between comment markers in quoted strings of a Flow file", () => {
    expect(reports("lib/limit.js", flow + between(counter), LIMITER)).toBe(true);
    expect(reports("lib/limit.js", `${flow}const hits = new Map();\nexport const f = (k) => { log('\\' // x'); return hits.get(k) < 5; };`, LIMITER)).toBe(true);
  });

  it("removes real comments in a Flow file after a template substitution, a quote in a regex or an apostrophe", () => {
    const memo = (note: string) => `${flow}const cache = new Map();\n${note}\nexport const get = (k) => cache.size < 500 && cache.get(k);`;
    for (const note of ["const t = `${1}`; /* not a rate limiter */", "const t = `${1}`; // no throttle", `const r = /"/; // no quota`, "const p = <p>don't {/* limit */} won't</p>;"]) {
      expect.soft(reports("lib/memo.js", memo(note), LIMITER), note).toBe(false);
    }
    const gate = `export const f = (user) => (user.role === "admin" ? 1 : () => { return null; });`;
    expect(reports("middleware.js", `${flow}const t = \`\${1}\`; /* useState */\n${gate}`, AUTHZ)).toBe(false);
  });

  it("searches a Flow file for each comment or string closer once", () => {
    const counted = (content: string) => {
      const indexOf = vi.spyOn(String.prototype, "indexOf");
      const test = vi.spyOn(RegExp.prototype, "test");
      try {
        classifyLeftoverAuth({ path: "lib/x.js", content });
        return indexOf.mock.calls.filter(([needle]) => needle === "*/").length + test.mock.contexts.filter((r) => (r as RegExp).sticky).length;
      } finally {
        indexOf.mockRestore();
        test.mockRestore();
      }
    };
    expect(counted(`${flow}const m = new Map();\n${"x(/*".repeat(5000)}`)).toBeLessThan(5);
    expect(counted(`${flow}const m = new Map();\n"${'\\"'.repeat(5000)}`)).toBeLessThan(5);
  });

  it("parses a file only when a check that reads comment-free code could report on it", () => {
    const parses = (content: string) => {
      let count = 0;
      withSourceParseCache({ parse: (path, text) => (count++, parseFresh(path, text)) }, () => classifyLeftoverAuth({ path: "lib/x.ts", content }));
      return count;
    };
    expect(parses("export const add = (a, b) => a + b; // sum")).toBe(0);
    expect(parses(between(counter))).toBe(1);
    expect(parses(`const a = "/*".repeat(2);\n`.repeat(2000))).toBe(0);
  });
});

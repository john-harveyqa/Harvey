import { describe, expect, it } from "vitest";
import { classifyLeftoverAuth } from "./leftover-auth.js";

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
  const route = (body: string) => classifyLeftoverAuth({ path: "web/src/pages/api/admin/keys/index.ts", content: body });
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
    expect(has(route("AdminApiAuthService.handleAdminAuth(req, res);\nres.json(1);"), SENSITIVE)).toBe(true);
  });

  it("still flags a service guard that runs after the side effect", () => {
    expect(has(route("await queue.enqueue({ job: 1 });\nif (!AdminApiAuthService.handleAdminAuth(req, res)) return;\nres.json(1);"), SENSITIVE)).toBe(true);
  });

  it("still flags a guard named only in a comment", () => {
    expect(has(route("// if (!AdminApiAuthService.handleAdminAuth(req, res)) return;\nres.json(1);"), SENSITIVE)).toBe(true);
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

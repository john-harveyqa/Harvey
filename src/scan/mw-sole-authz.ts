// GitLab #1001 (GitHub #1679 archived) / B15 row P-MW-SOLE-AUTHZ — "middleware is the sole authz
// layer: a route reads privileged data with no session/role check of its own". #1366 ruled it a
// MEASURED GAP and named the discriminator: the signal is CROSS-FILE — does a Next.js middleware
// exist for this app, and does its `config.matcher` actually admit this route?
//
// OPERATOR RULING 2026-11-02 ("narrow allowlist"), after three verifier rounds found false gates in
// every general reading of middleware control flow: this pass does NOT evaluate middleware code. It
// claims only what is provable from what it reads, and DISCLOSES everything else. It claims a route
// only when ALL of these hold:
//   1. the app-root middleware (`middleware.*`, or `proxy.*` where the app's Next is provably 16+,
//      any of .ts/.tsx/.js/.jsx) matches one of the GATE SHAPES below, read literally from the
//      function Next runs, `(isProxy ? proxy : middleware) || default`, bound once; its module runs
//      nothing at load but imports of the gate's libraries (each the real package, not a tsconfig
//      alias) and inert declarations; and its app's next.config, if any, passes the same module rule
//      (one export of a literal, no write to it anywhere, no wrapper) and sets only allowlisted keys
//      with literal values (SAFE_CONFIG_KEYS); its packages are registry versions, unoverridden,
//      and a middleware.* runs on a Next provably patched for CVE-2025-29927 (design note:
//      docs/design/mw-sole-authz-allowlist.md). Both shapes deny a caller with no session before
//      any statement that could let that caller through, which is what makes the claim true;
//   2. the route is ADMITTED by that middleware's EXPORTED matcher, compared case-sensitively as Next
//      compares it (no exported config = every route). A matcher object with any key but `source`
//      (a `has`/`missing` condition, Next's documented prefetch exemption included) or a pattern this
//      pass does not evaluate, or a config with a duplicate key, is `unresolved` and disclosed
//      (M1-MWSOLE-00), never "covered". A dynamic route is covered only by a matcher that admits its
//      whole subtree (`<prefix>/:path*`, or `(.*)` when it also admits an optional catch-all's bare
//      prefix), and an intercepting route is never resolved;
//   3. the shape's deny does not redirect the caller to this very route (also M1-MWSOLE-00);
//   4. the route runs a privileged read this pass recognizes (privilegedRead: a Supabase service-role
//      chain, or a Prisma, Drizzle, pg, postgres.js, Kysely or Knex query, in the route file or one
//      imported function, GitLab #1658 and #1782), and the code a request runs makes
//      no session/auth check whose outcome is used, throwing verifier call, or shared-secret
//      comparison against request input, itself or in a helper GateResolver resolves that can deny
//      or whose result it uses (routeAuthenticates; cleared routes are counted in
//      M1-MWSOLE-SCOPE-00, GitLab #1701).
//
// GATE SHAPES (the whole allowlist; each has its own unit test and mutant). Every library name is
// the import itself, never shadowed or redeclared in the module:
//   read-then-deny — at the top of the exported function, after nothing but declarations that run
//     nothing (no initializer, a literal, or an identifier):
//       const <v> = await getToken({ req })      (next-auth/jwt; `req` the entry's own parameter,
//                                                optionally `secret: process.env.X`, nothing else), or
//       const { data: { user } } = await <c>.auth.getUser()
//                                                (no argument; <c> = createServerClient(…) from
//                                                @supabase/ssr, declared earlier in it, its cookie
//                                                adapter reading `<req>.cookies.getAll()`; no default
//                                                on `user`),
//     IMMEDIATELY followed by `if (!<v>) <deny>` with no else (nothing runs between the two, so a
//     later rebinding of <v> comes too late to change the check).
//     Supabase getSession, getToken `raw`/`decode` and getServerSession are NOT shapes.
//   verify-or-deny — at the top, after the same pure declarations, one of which reads the middleware's
//     own request parameter: `<req>.cookies.get("<name>")?.value` (optionally `?? ""`) or
//     `<req>.headers.get("authorization")` into <t>, bound once: `try { <s> = jwt.verify(<t>,
//     <secret>[, <opts>]) | await jwtVerify(<t>, <secret>[, <opts>]) … } catch { <deny> }` (jwt from
//     "jsonwebtoken", called with no callback; jwtVerify from "jose", awaited), with no `finally`, a
//     secret read from the environment and never a literal or a fallback to one, and no "none"
//     among `algorithms`. A caller with no session sends an empty token, the verifier throws, and
//     the catch denies.
//   <deny> is literal and structural, never a name match: `return NextResponse|Response.redirect(new
//   URL("<path>", …)[, <3xx | init>])` to a different path, `return new NextResponse|Response(…,
//   <init>)`, `return NextResponse|Response.json(…, <init>)`, or a `throw` (in read-then-deny), as the
//   first statement of the branch. <init> holds ONLY a literal 401/403 `status`, a literal
//   `statusText` and literal-string headers none of which is `x-middleware-*`. A rewrite is not a
//   deny: it serves another route's content at this URL, possibly this very page.
//
// EVERY other app-root middleware — whether it reads identity or not, whether it denies or not — is
// disclosed in M1-MWSOLE-01 by name as not confirmed to block a caller with no session, so no
// middleware produces a silent zero. The real gates in the pinned corpus (boxyhq, cravab,
// multi-tenant-starter, saas-lite) all fall outside the allowlist and are disclosed there.
//
// WHY THE ORIGINAL PLANT DOES NOT FIRE, and must not. `targets/calibration/pages/api/admin/
// dashboard.js` was planted as this class, but `middleware.ts`'s matcher excludes every `/api` path,
// and that middleware never denies anyone either. The row moved to a sub-app whose middleware really
// does deny (`apps/console/`, the verify-or-deny shape).
//
// SCOPE, stated so a silence is not read as a clean bill of health:
//   - privileged access means a read privilegedRead recognizes (GitLab #1658, GitLab #1782). Another ORM or
//     driver, a client not resolved to its construction (a transaction callback's `trx`, a factory's
//     return, an alias, a `require`, a barrel re-export), and a read more than one imported module
//     away are not examined, and M1-MWSOLE-SCOPE-00 says so.
//   - App Router `page.*` server components and `route.*` handlers, Pages Router `pages/api/**` and
//     `getServerSideProps` pages. Server Actions are not routes, and a check in a parent `layout.*`
//     is not read (operator ruling 2026-10-31: a layout does not clear a route).
// Review tier, never free-count.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { callChainNames, loc, parse, type SourceInput } from "../detectors/common.js";
import { canDeny, collectPathAliases, collectValueImports, GateResolver, resolveImport, resultIsConsumed, type PathAlias } from "../detectors/app-router.js";
import { collectServiceClientNames, isServiceRooted } from "../detectors/owner-id.js";
import { mechanicalFinding } from "./common.js";
import { redactedSourceText } from "./evidence-label.js";
import type { ResolvedTree } from "./dependencies.js";
import { parseJsonObject } from "../workspaces.js";
import { declaredSpecForReport, lockfileSourceForReport, reportVersions } from "../sbom.js";
import { leftOutOfQueryScan } from "./shipping-path.js";

const SOURCE_EXT = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/;
// Any `middleware.*` / `proxy.*` name, including the multi-part ones a custom `pageExtensions`
// admits (`middleware.page.ts`, verifier probe F1). Group 2 is everything after the base name.
const MIDDLEWARE_FILE = /(?:^|\/)(middleware|proxy)\.((?:[\w-]+\.)*(?:ts|tsx|js|jsx|mts|mjs|cts|cjs))$/;
// Next's default pageExtensions: a middleware with any other suffix loads only if next.config says so.
const DEFAULT_PAGE_EXTENSIONS = new Set(["ts", "tsx", "js", "jsx"]);
const NEXT_CONFIG = /^next\.config\.(?:js|mjs|cjs|ts|mts|cts)$/;
// The ONLY next.config keys a confirmed gate's app may set (supervisor decision 2026-11-02, the
// narrow allowlist applied to config): each takes literal values and none touches routing, request
// handling, module resolution or `process.env`. Every other key, method or computed config is
// disclosed (verifier round 9: webpack/turbopack aliases, `output: "export"`, `env` inlining a
// literal secret, a rewrite added by a helper called from `headers()`).
//   reactStrictMode, productionBrowserSourceMaps   client React/devtools behaviour only;
//   poweredByHeader, compress, generateEtags       response headers and encoding of served pages;
//   images                                         the /_next/image optimizer's sources and sizes;
//   typescript, eslint                             build-time type/lint failure flags.
const SAFE_CONFIG_KEYS = new Set(["reactStrictMode", "productionBrowserSourceMaps", "poweredByHeader", "compress", "generateEtags", "images", "typescript", "eslint"]);
const NON_PRODUCT_SEGMENT = /(?:^|\/)(?:node_modules|__tests__|__mocks__|test|tests|e2e|examples?|fixtures?)\//;
const NO_FILE = /(?!)/;
// GitLab #2199: whether this pass reads a file as product code. A test, example or fixture folder is
// left out, but one BELOW the root of a framework route tree is a URL segment (`app/api/examples/route.ts`
// serves /api/examples), so it is read through the shared classifier (leftOutOfQueryScan, the GitLab
// #2013 rule); a route tree inside such a folder (`examples/next-app/app/...`) stays out, and so does
// anything under node_modules, wherever it sits.
const notProduct = (path: string): boolean => /(?:^|\/)node_modules\//.test(path) || leftOutOfQueryScan(path, NON_PRODUCT_SEGMENT, NO_FILE);
// The same rule, in the deliverable's words (M1-MWSOLE-SCOPE-00).
const PRODUCT_PATH_TEXT =
  "Files under a test, example or fixture folder, and under node_modules, are not read as product code. An example folder below the root of a framework route tree (app/, pages/, routes/, api/, functions/) is a URL segment and is read; a test, e2e or fixture folder there is read only for a file the path itself shows is a served route (an App Router route or page file under app/, or a module under a project-root pages/), and a __tests__ or __mocks__ folder never is (GitLab #2199, GitLab #2211).";
// The only modules a confirmed gate may import: anything else runs load-time code this pass does
// not read (it could patch NextResponse or the verifier: probes C1, C2). `server-only` is the
// marker package whose only effect is to fail a client bundle.
const GATE_LIBRARIES = new Set(["next/server", "next-auth/jwt", "jose", "jsonwebtoken", "@supabase/ssr", "server-only"]);

// GitLab #1701: a route authenticates its caller only through a check that RUNS and whose outcome
// is USED. A name that merely appears (an import, dead code, a discarded read, an outbound API key)
// clears nothing. Three forms count, read from the code a request runs (routeRoots):
//  - a call that READS the caller's identity or verifies a credential, whose result the route uses
//    (SESSION_READ; app-router's resultIsConsumed, the test #1439 set for helpers);
//  - a library call whose contract is to THROW for a caller who fails it (SESSION_ASSERT, or
//    jsonwebtoken's `jwt.verify`), called from that code;
//  - a shared secret from the environment COMPARED against request input (`===`/`!==`/`==`/`!=` or
//    `timingSafeEqual`), as a cron bearer check or a webhook HMAC does.
// A helper the route calls clears it when its body, judged the same way as the route's own code
// (GitLab #1965), holds such a check, AND it can deny or the route uses its result (the #1439 rule).
// A name the scanned tree declares is read to what it is (BindingReader): a function body is judged
// as a helper, never by its name (a data-access `getUser(id)` is not a session read); a library
// export or instance member is credited only when it is a known session API of its package
// (SESSION_APIS, GitLab #1968); anything else with a session-like name (a binding this pass does not
// read, an app object's method, a package LibraryPackages does not prove is the library, a name
// nothing declares or imports, GitLab #1788, or another package's member) is judged by the name the
// code calls, and disclosed as matched by name.
const SESSION_READ = /^(?:getServerSession|getIronSession|validateSession|getSession|getUser|getClaims|getCurrentUser|getAuthUser|getAuthenticatedUser|auth|currentUser|getAuth|withAuth|checkAuth|verifySession|verifyToken|verifyJwt|verif\w*Signature)$/;
const SESSION_ASSERT = /^(?:requireAuth|requireUser|requireSession|requireAdmin|assertAuth\w*|assertPermission|jwtVerify|constructEvent)$/;

type MiddlewareCoverage = "covered" | "excluded" | "unresolved";
interface Matcher {
  source: string;
  re: RegExp;
}

interface Middleware {
  path: string;
  /** Directory the middleware governs: its routes live under `<root>app/` and `<root>pages/`. */
  root: string;
  /** Why the middleware is not a confirmed gate, quoted in M1-MWSOLE-01; undefined when it is one. */
  why: string | undefined;
  /** The allowlisted gate the middleware forms, or undefined (disclosed as M1-MWSOLE-01). */
  gate: Gate | undefined;
  /** `undefined` = no matcher, which Next reads as every route. `null` = present but not evaluable. */
  matchers: Matcher[] | null | undefined;
}

// Next.js `config.matcher` uses path-to-regexp source syntax: `:name`, `:name(<re>)`, unnamed
// `(<re>)` groups, and `? * +` modifiers that take the preceding `/` with them. Anything outside
// that grammar returns undefined so the route reads `unresolved`, never `covered`.
export function matcherToRegExp(source: string): RegExp | undefined {
  if (!source.startsWith("/")) return undefined;
  let out = "";
  let i = 0;
  const escape = (c: string) => c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  while (i < source.length) {
    const c = source[i] as string;
    if (c === "\\") {
      const next = source[i + 1];
      if (next === undefined) return undefined;
      out += escape(next);
      i += 2;
      continue;
    }
    if (c === ":" || c === "(") {
      let pattern = "[^\\/#\\?]+?";
      if (c === ":") {
        const name = /^[A-Za-z0-9_]+/.exec(source.slice(i + 1))?.[0];
        if (!name) return undefined;
        i += 1 + name.length;
      }
      if (source[i] === "(") {
        let depth = 0;
        let j = i;
        for (; j < source.length; j++) {
          if (source[j] === "\\") { j++; continue; }
          if (source[j] === "(") depth++;
          else if (source[j] === ")" && --depth === 0) break;
        }
        if (depth !== 0) return undefined;
        pattern = source.slice(i + 1, j);
        i = j + 1;
      }
      const mod = /[?*+]/.test(source[i] ?? "") ? (source[i++] as string) : "";
      let prefix = "";
      if (out.endsWith("\\/")) {
        out = out.slice(0, -2);
        prefix = "\\/";
      }
      const one = `${prefix}(?:${pattern})`;
      out += mod === "" ? one : mod === "?" ? `(?:${one})?` : mod === "*" ? `(?:${one})*` : `(?:${one})+`;
      continue;
    }
    if (c === "?" || c === "*" || c === "+") return undefined;
    out += escape(c);
    i++;
  }
  // Case-SENSITIVE, as Next matches: next@16.2.10 keeps only the regexp's source
  // (dist/lib/try-to-parse-path.js:58) and rebuilds it with no flags
  // (dist/shared/lib/router/utils/middleware-route-matcher.js:15). A case-insensitive reading
  // admitted /admin under an "/ADMIN" matcher Next never runs there (verifier probe M3).
  try {
    return new RegExp(`^${out}[\\/#\\?]?$`);
  } catch {
    return undefined;
  }
}

const unwrap = (e: ts.Expression): ts.Expression => {
  let x = e;
  while (ts.isAsExpression(x) || ts.isSatisfiesExpression(x) || ts.isParenthesizedExpression(x)) x = x.expression;
  return x;
};
const stringValue = (expr: ts.Expression): string | undefined => {
  const e = unwrap(expr);
  return ts.isStringLiteralLike(e) ? e.text : undefined;
};

// `export const config = { matcher: … }`, EXPORTED (Next reads no other: a module-local `config`
// leaves the middleware running on every route, verifier probe M2). One literal, an array of
// literals, or an array of `{ source: "<literal>" }` objects; anything else makes the whole matcher
// unevaluable. ANY other key on a matcher object (`has`, `missing`, `locale`) makes whether the
// middleware runs depend on the request or the config, so the matcher is unresolved. That includes
// the prefetch exemption from Next's own docs: anyone can send `next-router-prefetch: 1` and skip
// the middleware (verifier probes D1, D2; D1 confirmed on a next@16.2.10 server).
function readMatchers(sf: ts.SourceFile): Matcher[] | null | undefined {
  for (const stmt of sf.statements) {
    // `export { config }` is a form this pass does not resolve: unresolved, never "every route".
    if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause) && stmt.exportClause.elements.some((el) => el.name.text === "config")) return null;
    if (!ts.isVariableStatement(stmt) || !isExported(stmt)) continue;
    for (const decl of stmt.declarationList.declarations) {
      if (!ts.isIdentifier(decl.name) || decl.name.text !== "config") continue;
      if (!decl.initializer) return null;
      const init = unwrap(decl.initializer);
      // Only plain `key: value` pairs, each key once: a later duplicate or spread wins at runtime
      // (probe M11, confirmed on next@16.2.10: `matcher` twice ran the second), and a getter runs
      // code (M9). Any of these makes the matcher unresolved.
      if (!ts.isObjectLiteralExpression(init) || !uniquePlainKeys(init)) return null;
      const prop = init.properties.find((p) => propName(p) === "matcher");
      if (!prop) return undefined;
      if (!ts.isPropertyAssignment(prop)) return null;
      const value = unwrap(prop.initializer);
      const elements = ts.isArrayLiteralExpression(value) ? [...value.elements] : [value];
      const out: Matcher[] = [];
      for (const el0 of elements) {
        const el = unwrap(el0);
        let source = stringValue(el);
        if (source === undefined && ts.isObjectLiteralExpression(el)) {
          if (el.properties.length !== 1 || el.properties.some((p) => !ts.isPropertyAssignment(p) || propName(p) !== "source")) return null;
          const src = el.properties[0];
          if (src && ts.isPropertyAssignment(src)) source = stringValue(src.initializer);
        }
        const re = source === undefined ? undefined : matcherToRegExp(source);
        if (!re || source === undefined) return null;
        out.push({ source, re });
      }
      return out;
    }
  }
  return undefined;
}

// Every property is a plain `key: value` (or a method, where `methods` allows it) with a static,
// unique key: no spread, no computed key, no getter or setter, no key given twice.
function uniquePlainKeys(obj: ts.ObjectLiteralExpression, methods = false): boolean {
  const seen = new Set<string>();
  for (const p of obj.properties) {
    if (!(ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || (methods && ts.isMethodDeclaration(p)))) return false;
    const key = propName(p) ?? (p.name && ts.isNumericLiteral(p.name) ? p.name.text : undefined);
    if (key === undefined || seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}

const isExported = (s: ts.Statement) => ts.canHaveModifiers(s) && (ts.getModifiers(s) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
const isDefault = (s: ts.Statement) => ts.canHaveModifiers(s) && (ts.getModifiers(s) ?? []).some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);

// The function Next.js actually runs, resolved as Next resolves it:
//   const handlerUserland = (isProxy ? mod.proxy : mod.middleware) || mod.default;
// (next@16.2.10 dist/build/templates/middleware.js:77, isProxy for a `proxy.*` file). So a
// `middleware.*` exporting `middleware` runs that, never its default export (verifier probe R21),
// and a `proxy` export from a `middleware.*` never runs (R22). Undefined when the module exports
// neither; null when it exports the name in a form this pass does not read (a re-export, an imported
// binding, `export *`) or rebinds it after declaring it (R23, R24): the gate is then searched
// nowhere, rather than in code no request runs.
function middlewareEntry(sf: ts.SourceFile, isProxy: boolean): ts.Node | null | undefined {
  const named = exportedValue(sf, isProxy ? "proxy" : "middleware");
  return named !== undefined ? named : exportedValue(sf, "default");
}

function exportedValue(sf: ts.SourceFile, name: string): ts.Node | null | undefined {
  // A local declaration, bound exactly once in the whole module (no reassignment, no redeclaration).
  const local = (id: string): ts.Node | null => {
    if (bindingCount(sf, id) !== 1) return null;
    for (const s of sf.statements) {
      if (ts.isFunctionDeclaration(s) && s.name?.text === id) return s;
      if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === id) return d.initializer ? unwrap(d.initializer) : null;
    }
    return null;
  };
  let starExport = false;
  for (const s of sf.statements) {
    if (name === "default") {
      if (ts.isFunctionDeclaration(s) && isExported(s) && isDefault(s)) return s.name ? local(s.name.text) : s;
      if (ts.isExportAssignment(s) && !s.isExportEquals) return ts.isIdentifier(s.expression) ? local(s.expression.text) : unwrap(s.expression);
    } else {
      if (ts.isFunctionDeclaration(s) && isExported(s) && !isDefault(s) && s.name?.text === name) return local(name);
      if (ts.isVariableStatement(s) && isExported(s) && s.declarationList.declarations.some((d) => ts.isIdentifier(d.name) && d.name.text === name)) return local(name);
    }
    if (ts.isExportDeclaration(s) && s.exportClause === undefined) starExport = true;
    if (ts.isExportDeclaration(s) && s.exportClause && ts.isNamedExports(s.exportClause)) {
      for (const el of s.exportClause.elements) if (el.name.text === name) return s.moduleSpecifier ? null : local((el.propertyName ?? el.name).text);
    }
  }
  return starExport && name !== "default" ? null : undefined;
}

// ---- The allowlist (operator ruling 2026-11-02; tightened after the fourth and fifth verifiers).
// Literal, structural matching only, with every binding and argument the shape names resolved to
// the library and to the request itself. ----

type GateShape = "read-then-deny" | "verify-or-deny";
interface Gate {
  shape: GateShape;
  /** Source text of the deny statement, quoted in the client's evidence. */
  deny: string;
  /** Path a redirect deny sends the caller to; undefined for a 401/403 or a throw. */
  target: string | undefined;
}
const SHAPE_TEXT: Record<GateShape, string> = {
  "read-then-deny": "a verified session read at the top of the middleware immediately followed by `if (!<session>)` and a deny",
  "verify-or-deny": "a session cookie or Authorization header verified at the top of the middleware, with the verifier's catch denying",
};

// Reasons a shape was recognized but its credential is one a caller can forge (supervisor decision
// 2026-11-02, coordinator item 8: the disclosure names the specific reason).
const FORGEABLE = {
  getSession: "it reads the session with Supabase `auth.getSession()`, which trusts the session cookie without checking it with the Supabase server, so a forged cookie passes",
  raw: "it reads the token with `getToken({ raw: true })`, which returns the cookie string without verifying it, so a forged cookie passes",
  decode: "it gives `getToken` its own `decode`, which replaces next-auth's verification, so a forged cookie may pass",
  none: "its verifier accepts the `none` algorithm, so an unsigned token passes",
  literalSecret: "its verifier's secret is, or falls back to, a literal in the source, so anyone who reads the code can sign a token it accepts",
  publicSecret: "its verifier's secret is a NEXT_PUBLIC_ environment value, which Next inlines into the client bundle, so every visitor can sign a token it accepts",
  unresolvedSecret: "its verifier's secret is read in a form this pass does not resolve to an environment value",
  jwksNotHttps: "its verifier fetches keys from a JWKS URL this pass does not prove is a literal https:// address",
  publicKeyAlgorithms: "its verifier uses a public key without an `algorithms` list limited to asymmetric algorithms, so the key could be read as an HMAC secret anyone holding it can sign with",
  privateKey: "its verifier's key literal contains a PRIVATE KEY block, so anyone who reads the code holds a signing key",
} as const;

const strip = (e: ts.Expression): ts.Expression => {
  let x = e;
  while (ts.isParenthesizedExpression(x) || ts.isAwaitExpression(x) || ts.isAsExpression(x) || ts.isNonNullExpression(x) || ts.isSatisfiesExpression(x)) x = x.expression;
  return x;
};
// Like strip, but keeps an `await`: jose's jwtVerify only rejects INSIDE the try when awaited.
const stripTypes = (e: ts.Expression): ts.Expression => {
  let x = e;
  while (ts.isParenthesizedExpression(x) || ts.isAsExpression(x) || ts.isNonNullExpression(x) || ts.isSatisfiesExpression(x)) x = x.expression;
  return x;
};
// GitLab #2063: printed in evidence, so through the shared step: identifiers and placeholders only.
const snippet = (sf: ts.SourceFile, node: ts.Node) => redactedSourceText(node, sf, 140);
const propName = (p: ts.ObjectLiteralElementLike | ts.BindingElement): string | undefined => {
  const n = ts.isBindingElement(p) ? (p.propertyName ?? p.name) : p.name;
  return n !== undefined && (ts.isIdentifier(n) || ts.isStringLiteral(n)) ? n.text : undefined;
};

/** Local import binding -> { module, imported name } ("default" for a default or namespace import). */
function importsOf(sf: ts.SourceFile): Map<string, { module: string; name: string }> {
  const out = new Map<string, { module: string; name: string }>();
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier) || !s.importClause) continue;
    const module = s.moduleSpecifier.text;
    if (s.importClause.name) out.set(s.importClause.name.text, { module, name: "default" });
    const nb = s.importClause.namedBindings;
    if (nb && ts.isNamespaceImport(nb)) out.set(nb.name.text, { module, name: "default" });
    if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) out.set(el.name.text, { module, name: (el.propertyName ?? el.name).text });
  }
  return out;
}

function boundNames(name: ts.BindingName): string[] {
  if (ts.isIdentifier(name)) return [name.text];
  return name.elements.flatMap((el) => (ts.isOmittedExpression(el) ? [] : boundNames(el.name)));
}

// Declarations and writes of `name` inside `root`: each declaration (variable, function, class,
// parameter) and each assignment or ++/--.
function bindingCount(root: ts.Node, name: string): number {
  let n = 0;
  const visit = (x: ts.Node) => {
    if ((ts.isVariableDeclaration(x) || ts.isParameter(x)) && boundNames(x.name).includes(name)) n++;
    else if ((ts.isFunctionDeclaration(x) || ts.isClassDeclaration(x)) && x.name?.text === name) n++;
    else if (ts.isBinaryExpression(x) && x.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && x.operatorToken.kind <= ts.SyntaxKind.LastAssignment && ts.isIdentifier(strip(x.left)) && (strip(x.left) as ts.Identifier).text === name) n++;
    else if ((ts.isPrefixUnaryExpression(x) || ts.isPostfixUnaryExpression(x)) && (x.operator === ts.SyntaxKind.PlusPlusToken || x.operator === ts.SyntaxKind.MinusMinusToken) && ts.isIdentifier(x.operand) && x.operand.text === name) n++;
    ts.forEachChild(x, visit);
  };
  visit(root);
  return n;
}

type Imports = ReturnType<typeof importsOf>;
// `local` IS the named export of `module`: imported under that name and not re-declared anywhere in
// the file (a local `const getToken = …` shadows the import: verifier probe R10).
function isLibrary(sf: ts.SourceFile, imports: Imports, local: string, module: RegExp, name: string): boolean {
  const imp = imports.get(local);
  return imp !== undefined && module.test(imp.module) && imp.name === name && bindingCount(sf, local) === 0;
}

const isLiteral = (e: ts.Expression) => ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword;
// A declaration that runs nothing: no initializer, a literal, or an identifier.
const isPure = (d: ts.VariableDeclaration) => d.initializer === undefined || isLiteral(d.initializer) || ts.isIdentifier(d.initializer);
const isProcessEnv = (e0: ts.Expression): boolean => {
  const e = strip(e0);
  return ts.isPropertyAccessExpression(e) && e.name.text === "env" && ts.isIdentifier(e.expression) && e.expression.text === "process";
};
// `process.env.NAME` or `process.env["NAME"]`, optionally `!`: the name of the environment value
// read, never a literal in the source.
const envReadName = (e0: ts.Expression): string | undefined => {
  const e = strip(e0);
  if (ts.isPropertyAccessExpression(e) && isProcessEnv(e.expression)) return e.name.text;
  if (ts.isElementAccessExpression(e) && isProcessEnv(e.expression) && ts.isStringLiteralLike(e.argumentExpression)) return e.argumentExpression.text;
  return undefined;
};
const isEnvRead = (e0: ts.Expression): boolean => envReadName(e0) !== undefined;

// The environment variable an expression reads, resolving one module-level `const`: a direct read,
// `const X = process.env.X`, `const { X } = process.env` (probe S1), or `env.X` after
// `const env = process.env` (S8). Undefined when it is none of these.
function envName(sf: ts.SourceFile, e0: ts.Expression): string | undefined {
  const direct = envReadName(e0);
  if (direct !== undefined) return direct;
  const e = strip(e0);
  const moduleConst = (name: string): { init: ts.Expression; key: string | undefined } | undefined => {
    if (bindingCount(sf, name) !== 1) return undefined;
    for (const st of sf.statements) {
      if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of st.declarationList.declarations) {
        if (!d.initializer) continue;
        if (ts.isIdentifier(d.name) && d.name.text === name) return { init: d.initializer, key: undefined };
        if (ts.isObjectBindingPattern(d.name)) {
          const el = d.name.elements.find((x) => ts.isIdentifier(x.name) && x.name.text === name);
          if (el && !el.initializer && !el.dotDotDotToken) return { init: d.initializer, key: propName(el) };
        }
      }
    }
    return undefined;
  };
  if (ts.isIdentifier(e)) {
    const c = moduleConst(e.text);
    if (!c) return undefined;
    if (c.key !== undefined) return isProcessEnv(c.init) ? c.key : undefined;
    return envReadName(c.init);
  }
  if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression)) {
    const c = moduleConst(e.expression.text);
    return c && c.key === undefined && isProcessEnv(c.init) ? e.name.text : undefined;
  }
  return undefined;
}

// A secret the pass can trust as a secret: an environment value that is not `NEXT_PUBLIC_*`,
// which Next inlines into the client bundle by convention, so every visitor holds it (probe S4).
function secretEnv(ctx: ShapeContext, e: ts.Expression): boolean {
  const name = envName(ctx.sf, e);
  if (name === undefined) return false;
  if (name.startsWith("NEXT_PUBLIC_")) {
    ctx.notes.push(FORGEABLE.publicSecret);
    return false;
  }
  return true;
}
// `<req>`: the entry's own request parameter, exactly.
const isReq = (e: ts.Expression | undefined, req: string | undefined) => e !== undefined && req !== undefined && ts.isIdentifier(strip(e)) && (strip(e) as ts.Identifier).text === req;

// An options object this pass can read fully: a literal object with no spread.
function plainObject(e: ts.Expression | undefined): ts.ObjectLiteralExpression | undefined {
  if (!e) return undefined;
  const x = unwrap(e);
  if (!ts.isObjectLiteralExpression(x) || x.properties.some((p) => ts.isSpreadAssignment(p))) return undefined;
  return x;
}

interface ShapeContext {
  sf: ts.SourceFile;
  imports: Imports;
  req: string | undefined;
  /** The specific forgeable-credential reason, when a near-shape is refused for one. */
  notes: string[];
}

// `getToken({ req })` or `getToken({ req, secret: process.env.X })`, with `req` the entry's own
// request: nothing else. A fabricated request authenticates every caller (verifier probe B2,
// confirmed against next-auth), and a custom `decode` (B1) or `raw: true` (R1) skips verification.
function tokenArgsOk(ctx: ShapeContext, call: ts.CallExpression): boolean {
  const opts = plainObject(call.arguments[0]);
  if (!opts || call.arguments.length !== 1) return false;
  let req = false;
  for (const p of opts.properties) {
    const key = propName(p);
    if (key === "raw") ctx.notes.push(FORGEABLE.raw);
    if (key === "decode") ctx.notes.push(FORGEABLE.decode);
    if (key === "req" && ts.isShorthandPropertyAssignment(p) && p.name.text === ctx.req) req = true;
    else if (key === "req" && ts.isPropertyAssignment(p) && isReq(p.initializer, ctx.req)) req = true;
    else if (key === "secret" && ts.isPropertyAssignment(p) && secretEnv(ctx, p.initializer)) continue;
    else if (key === "secret" && ts.isShorthandPropertyAssignment(p) && secretEnv(ctx, p.name)) continue;
    else {
      if (key === "secret") secretRefusal(ctx, ts.isPropertyAssignment(p) ? p.initializer : p);
      return false;
    }
  }
  return req;
}

// The value a session read binds, for read-then-deny; undefined when the declaration is not one.
function sessionRead(ctx: ShapeContext, decl: ts.VariableDeclaration, clients: ReadonlySet<string>): string | undefined {
  const { sf, imports } = ctx;
  // Awaited: an un-awaited read binds a Promise, which `if (!<v>)` never finds falsy.
  if (!decl.initializer || !ts.isAwaitExpression(stripTypes(decl.initializer))) return undefined;
  const init = strip(decl.initializer);
  if (!ts.isCallExpression(init)) return undefined;
  const callee = init.expression;
  if (ts.isIdentifier(decl.name) && ts.isIdentifier(callee)) {
    return isLibrary(sf, imports, callee.text, /^next-auth\/jwt$/, "getToken") && tokenArgsOk(ctx, init) ? decl.name.text : undefined;
  }
  // `const { data: { user } } = await <client>.auth.getUser()`, where <client> is a Supabase
  // createServerClient result fed the request's own cookies, and getUser() takes NO argument (an
  // argument is a token it validates instead of the caller's: probe B4). getSession is not
  // accepted: it reads the session cookie without verifying it server-side (probe R14).
  if (!ts.isObjectBindingPattern(decl.name) || !ts.isPropertyAccessExpression(callee)) return undefined;
  const authAccess = callee.expression;
  if (!ts.isPropertyAccessExpression(authAccess) || authAccess.name.text !== "auth" || !ts.isIdentifier(authAccess.expression) || !clients.has(authAccess.expression.text)) return undefined;
  if (callee.name.text === "getSession") ctx.notes.push(FORGEABLE.getSession);
  if (callee.name.text !== "getUser" || init.arguments.length !== 0) return undefined;
  const data = decl.name.elements.find((el) => propName(el) === "data");
  if (!data || data.initializer || !ts.isObjectBindingPattern(data.name)) return undefined;
  const hit = data.name.elements.find((el) => propName(el) === "user");
  // A default (`{ user = {…} }`) replaces the null a caller with no session gets (probe R12).
  return hit && !hit.initializer && ts.isIdentifier(hit.name) ? hit.name.text : undefined;
}

// A function (arrow, function expression or method) whose whole body returns `<req>.cookies.getAll()`.
function returnsRequestCookies(fn: ts.Node, req: string | undefined): boolean {
  if (!(ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) || ts.isMethodDeclaration(fn)) || !fn.body || fn.parameters.length !== 0) return false;
  let body: ts.Expression | undefined;
  if (ts.isBlock(fn.body)) {
    const [only] = fn.body.statements;
    body = fn.body.statements.length === 1 && only && ts.isReturnStatement(only) ? only.expression : undefined;
  } else body = fn.body;
  if (!body) return false;
  const call = strip(body);
  return ts.isCallExpression(call) && call.arguments.length === 0 && ts.isPropertyAccessExpression(call.expression) && call.expression.name.text === "getAll"
    && ts.isPropertyAccessExpression(call.expression.expression) && call.expression.expression.name.text === "cookies" && isReq(call.expression.expression.expression, req);
}

// `const <c> = createServerClient(<url>, <key>, { cookies: { getAll: () => <req>.cookies.getAll(), setAll… } })`
// from @supabase/ssr: the only client whose auth.getUser() the read-then-deny shape trusts. The
// cookie adapter must read the request's own cookies, or it can inject a fixed session (probe B5);
// a local fake object (R13) or a wrapper module (B7) is not the library.
function supabaseClient(ctx: ShapeContext, decl: ts.VariableDeclaration): string | undefined {
  if (!ts.isIdentifier(decl.name) || !decl.initializer) return undefined;
  const init = strip(decl.initializer);
  if (!ts.isCallExpression(init) || !ts.isIdentifier(init.expression) || !isLibrary(ctx.sf, ctx.imports, init.expression.text, /^@supabase\/ssr$/, "createServerClient")) return undefined;
  const [url, key, options] = init.arguments;
  const configValue = (e: ts.Expression | undefined) => e !== undefined && (isEnvRead(e) || ts.isStringLiteralLike(strip(e)));
  if (init.arguments.length !== 3 || !configValue(url) || !configValue(key)) return undefined;
  const opts = plainObject(options);
  const cookies = opts?.properties.length === 1 && opts.properties[0] && ts.isPropertyAssignment(opts.properties[0]) && propName(opts.properties[0]) === "cookies" ? plainObject(opts.properties[0].initializer) : undefined;
  if (!cookies) return undefined;
  let getAll = false;
  for (const p of cookies.properties) {
    const name = propName(p);
    if (name === "setAll") continue;
    const fn = ts.isPropertyAssignment(p) ? p.initializer : p;
    if (name !== "getAll" || !returnsRequestCookies(fn, ctx.req)) return undefined;
    getAll = true;
  }
  return getAll ? decl.name.text : undefined;
}

const DENY_STATUS = new Set(["401", "403"]);
const REDIRECT_STATUS = new Set(["301", "302", "303", "307", "308"]);
// A literal number, allowing `401 as const`.
const numberText = (e: ts.Expression): string | undefined => {
  const x = unwrap(e);
  return ts.isNumericLiteral(x) ? x.text : undefined;
};
// A response init that carries ONLY what makes it a deny: a literal `status` from `statuses`, and
// optionally a literal `statusText` and literal-string headers none of which is an `x-middleware-*`
// instruction (an `x-middleware-next` header makes Next continue to the route: probes A7, B9; a
// spread, a variable or `NextResponse.next().headers` can carry one: B10 runtime-confirmed, C3).
function safeInit(e: ts.Expression | undefined, statuses: ReadonlySet<string>, statusRequired: boolean): boolean {
  if (e === undefined) return !statusRequired;
  const num = numberText(e);
  if (num !== undefined) return statuses === REDIRECT_STATUS && statuses.has(num);
  const obj = plainObject(e);
  if (!obj) return false;
  let status = false;
  for (const p of obj.properties) {
    if (!ts.isPropertyAssignment(p)) return false;
    const key = propName(p);
    if (key === "status") {
      const value = numberText(p.initializer);
      // Every `status` key must be a deny status, so a later duplicate has no other value to set (R3).
      if (value === undefined || !statuses.has(value)) return false;
      status = true;
    } else if (key === "statusText") {
      if (!ts.isStringLiteralLike(unwrap(p.initializer))) return false;
    } else if (key === "headers") {
      const headers = plainObject(p.initializer);
      if (!headers) return false;
      for (const h of headers.properties) {
        const name = ts.isPropertyAssignment(h) ? propName(h) : undefined;
        if (!ts.isPropertyAssignment(h) || name === undefined || /^x-middleware-/i.test(name) || !ts.isStringLiteralLike(unwrap(h.initializer))) return false;
      }
    } else return false;
  }
  return status || !statusRequired;
}

// A response that keeps the caller out, recognized by structure: a redirect to a literal path, or a
// 401/403 response, each with an init carrying nothing else. A rewrite is NOT a deny: it serves
// another route's content at this URL, which may be this very page (probes W1-W3). A call to a
// function merely NAMED like a deny is not one.
function denyExpression(sf: ts.SourceFile, e0: ts.Expression, imports: Imports): Omit<Gate, "shape"> | undefined {
  const e = strip(e0);
  const isResponse = (x: ts.Expression) => ts.isIdentifier(x) && ((x.text === "NextResponse" && isLibrary(sf, imports, "NextResponse", /^next\/server$/, "NextResponse")) || (x.text === "Response" && bindingCount(sf, "Response") === 0 && !imports.has("Response")));
  if (ts.isNewExpression(e) && isResponse(e.expression) && (e.arguments?.length ?? 0) === 2 && safeInit(e.arguments?.[1], DENY_STATUS, true)) return { deny: snippet(sf, e), target: undefined };
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression) || !isResponse(e.expression.expression)) return undefined;
  const method = e.expression.name.text;
  if (method === "json" && e.arguments.length === 2 && safeInit(e.arguments[1], DENY_STATUS, true)) return { deny: snippet(sf, e), target: undefined };
  if (method !== "redirect" || e.arguments.length > 2 || !safeInit(e.arguments[1], REDIRECT_STATUS, false)) return undefined;
  const url = e.arguments[0];
  if (!url || !ts.isNewExpression(url) || !ts.isIdentifier(url.expression) || url.expression.text !== "URL") return undefined;
  const path = url.arguments?.[0];
  if (!path || !ts.isStringLiteralLike(path) || !path.text.startsWith("/")) return undefined;
  return { deny: snippet(sf, e), target: normalizePath(path.text.split(/[?#]/)[0] as string) };
}

// The path a redirect lands on, as the URL parser resolves it: dot segments collapse
// (`/admin/../admin` is `/admin`, probe B15) and a trailing slash is the same route (R5).
const normalizePath = (raw: string) => {
  const p = new URL(raw, "http://h").pathname;
  return p.length > 1 && p.endsWith("/") ? p.slice(0, -1) : p;
};

// The deny that a branch takes FIRST: `return <deny>`, `throw …` (when allowed), or a block whose
// first statement is one of those.
function denyStatement(sf: ts.SourceFile, s: ts.Statement, allowThrow: boolean, imports: Imports): Omit<Gate, "shape"> | undefined {
  if (ts.isBlock(s)) {
    const first = s.statements[0];
    return first ? denyStatement(sf, first, allowThrow, imports) : undefined;
  }
  if (ts.isReturnStatement(s) && s.expression) return denyExpression(sf, s.expression, imports);
  if (allowThrow && ts.isThrowStatement(s)) return { deny: snippet(sf, s), target: undefined };
  return undefined;
}

// `<req>.cookies.get("<name>")?.value` (optionally `?? ""`) or `<req>.headers.get("authorization")`,
// where <req> is the middleware's own request parameter (a fake object's cookies is not: probe V10).
function isCredentialRead(e0: ts.Expression, req: string): boolean {
  let e = strip(e0);
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) {
    if (!ts.isStringLiteralLike(e.right) || e.right.text !== "") return false;
    e = strip(e.left);
  }
  if (ts.isPropertyAccessExpression(e) && e.name.text === "value") e = strip(e.expression);
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression) || e.expression.name.text !== "get") return false;
  const owner = e.expression.expression;
  const arg = e.arguments[0];
  if (!ts.isPropertyAccessExpression(owner) || !ts.isIdentifier(owner.expression) || owner.expression.text !== req || !arg || !ts.isStringLiteralLike(arg)) return false;
  return owner.name.text === "cookies" || (owner.name.text === "headers" && arg.text.toLowerCase() === "authorization");
}

// A secret read from the environment and nothing else: `process.env.X`,
// `new TextEncoder().encode(process.env.X)`, or a module constant holding one of those. A literal,
// or a fallback to one (`?? "dev-secret"`, probe A5; `?? ""`, V2), is refused: anyone who reads the
// code holds that key.
function envSecret(ctx: ShapeContext, e0: ts.Expression | undefined, depth = 0): boolean {
  if (!e0) return false;
  const e = strip(e0);
  if (envName(ctx.sf, e) !== undefined) return secretEnv(ctx, e);
  // `String(<env>)` and `Buffer.from(<env>, "<encoding>")` only change the form of an environment
  // secret (probes R4, R5), with the globals not shadowed.
  if (ts.isCallExpression(e) && e.arguments[0] && envName(ctx.sf, e.arguments[0]) !== undefined) {
    const c = e.expression;
    const isString = ts.isIdentifier(c) && c.text === "String" && e.arguments.length === 1 && bindingCount(ctx.sf, "String") === 0;
    const isBuffer = ts.isPropertyAccessExpression(c) && c.name.text === "from" && ts.isIdentifier(c.expression) && c.expression.text === "Buffer" && bindingCount(ctx.sf, "Buffer") === 0 && e.arguments.length === 2 && ts.isStringLiteralLike(e.arguments[1]!);
    if (isString || isBuffer) return secretEnv(ctx, e.arguments[0]);
  }
  if (ts.isCallExpression(e) && e.arguments.length === 1 && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "encode") {
    const enc = strip(e.expression.expression);
    if (ts.isNewExpression(enc) && ts.isIdentifier(enc.expression) && enc.expression.text === "TextEncoder" && (enc.arguments?.length ?? 0) === 0 && bindingCount(ctx.sf, "TextEncoder") === 0) return envSecret(ctx, e.arguments[0], depth);
  }
  if (ts.isIdentifier(e) && depth === 0 && bindingCount(ctx.sf, e.text) === 1) {
    for (const s of ctx.sf.statements) {
      if (!ts.isVariableStatement(s) || !(s.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of s.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === e.text) return envSecret(ctx, d.initializer, 1);
    }
  }
  secretRefusal(ctx, e);
  return false;
}

// The TRUE reason a secret was refused (verifier probes S1-S3 once read "a literal" for an
// environment value the pass did not resolve; R1, R2 and R5 called a JWKS URL, a PEM public key and
// a base64 encoding argument "a literal secret"). Only a secret that IS a literal, falls back to one
// (`??`, `||`), or is a module constant holding one, is called a literal.
function secretRefusal(ctx: ShapeContext, e: ts.Node): void {
  const literalSecret = (n0: ts.Node, depth = 0): boolean => {
    const n = ts.isExpression(n0 as ts.Expression) ? strip(n0 as ts.Expression) : n0;
    if (ts.isStringLiteralLike(n)) return true;
    if (ts.isBinaryExpression(n) && (n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || n.operatorToken.kind === ts.SyntaxKind.BarBarToken)) return literalSecret(n.left, depth) || literalSecret(n.right, depth);
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "encode" && n.arguments[0]) return literalSecret(n.arguments[0], depth);
    if (ts.isIdentifier(n) && depth === 0) {
      for (const st of ctx.sf.statements) {
        if (!ts.isVariableStatement(st)) continue;
        for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === n.text && d.initializer) return literalSecret(d.initializer, 1);
      }
    }
    return false;
  };
  ctx.notes.push(literalSecret(e) ? FORGEABLE.literalSecret : FORGEABLE.unresolvedSecret);
}

// A jose key set fetched from an issuer over https: `createRemoteJWKSet(new URL("https://…"))` from
// jose, inline or in a module constant. The keys are the issuer's public keys, so nothing in the
// source can sign a token they accept (probe R1). A URL from the environment is not proven https
// (R3) and keeps the unresolved reason.
function remoteJwks(ctx: ShapeContext, e0: ts.Expression | undefined, depth = 0): boolean {
  if (!e0) return false;
  const e = strip(e0);
  if (ts.isIdentifier(e) && depth === 0 && bindingCount(ctx.sf, e.text) === 1) {
    for (const st of ctx.sf.statements) {
      if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === e.text) return remoteJwks(ctx, d.initializer, 1);
    }
    return false;
  }
  if (!ts.isCallExpression(e) || !ts.isIdentifier(e.expression) || !isLibrary(ctx.sf, ctx.imports, e.expression.text, /^jose$/, "createRemoteJWKSet")) return false;
  const url = e.arguments[0] && strip(e.arguments[0]);
  const href = url && ts.isNewExpression(url) && ts.isIdentifier(url.expression) && url.expression.text === "URL" && bindingCount(ctx.sf, "URL") === 0 && url.arguments?.length === 1 ? url.arguments[0] : undefined;
  if (href && ts.isStringLiteralLike(href) && href.text.startsWith("https://")) return true;
  if (href) ctx.notes.push(FORGEABLE.jwksNotHttps);
  return false;
}

// jsonwebtoken given an asymmetric PUBLIC key literal (a PEM `-----BEGIN PUBLIC KEY-----` block,
// inline or in a module constant) with `algorithms` limited to asymmetric ones: the key in the
// source can only verify, never sign (probe R2). Without that algorithms list it is disclosed with
// its reason, since a public key read as an HMAC secret would let anyone holding it sign.
function publicKey(ctx: ShapeContext, e0: ts.Expression | undefined, opts: ts.Expression | undefined): boolean {
  if (!e0) return false;
  let e = strip(e0);
  if (ts.isIdentifier(e) && bindingCount(ctx.sf, e.text) === 1) {
    for (const st of ctx.sf.statements) {
      if (!ts.isVariableStatement(st) || !(st.declarationList.flags & ts.NodeFlags.Const)) continue;
      for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === (e as ts.Identifier).text && d.initializer) e = strip(d.initializer);
    }
  }
  if (!ts.isStringLiteralLike(e) || !/^-----BEGIN PUBLIC KEY-----/.test(e.text)) return false;
  // A literal that also carries a private key is a signing key in the source (verifier probe K04).
  if (/PRIVATE KEY/.test(e.text)) {
    ctx.notes.push(FORGEABLE.privateKey);
    return false;
  }
  const obj = plainObject(opts);
  const algs = obj?.properties.find((p) => propName(p) === "algorithms");
  const ok = algs !== undefined && ts.isPropertyAssignment(algs) && ts.isArrayLiteralExpression(algs.initializer) && algs.initializer.elements.length > 0 && algs.initializer.elements.every((x) => ts.isStringLiteralLike(x) && /^(?:RS|PS|ES)(?:256|384|512)$|^EdDSA$/.test(x.text));
  if (!ok) ctx.notes.push(FORGEABLE.publicKeyAlgorithms);
  return ok;
}

// Options a verifier is given: absent, or a plain object whose `algorithms` (if any) is a literal
// list without "none" (supervisor decision, probes V2, V18).
function safeOptions(ctx: ShapeContext, e: ts.Expression | undefined): boolean {
  if (e === undefined) return true;
  const obj = plainObject(e);
  if (!obj) return false;
  const algs = obj.properties.find((p) => propName(p) === "algorithms");
  if (!algs) return true;
  if (!ts.isPropertyAssignment(algs) || !ts.isArrayLiteralExpression(algs.initializer)) return false;
  if (algs.initializer.elements.some((x) => ts.isStringLiteralLike(x) && x.text.toLowerCase() === "none")) ctx.notes.push(FORGEABLE.none);
  return algs.initializer.elements.every((x) => ts.isStringLiteralLike(x) && x.text.toLowerCase() !== "none");
}

// The verifier call inside the try: `await jwtVerify(<t>, <secret>[, <opts>])` from jose (awaited,
// or its rejection escapes the try: probes V6, V7), or `jwt.verify(<t>, <secret>[, <opts>])` from
// jsonwebtoken with no callback (a callback makes it report instead of throw: probe V5). Returns the
// token identifier.
function verifiedToken(ctx: ShapeContext, e0: ts.Expression): string | undefined {
  const { sf, imports } = ctx;
  const e = stripTypes(e0);
  const awaited = ts.isAwaitExpression(e);
  const call = strip(e);
  if (!ts.isCallExpression(call)) return undefined;
  const c = call.expression;
  const jose = ts.isIdentifier(c) && isLibrary(sf, imports, c.text, /^jose$/, "jwtVerify");
  const jsonwebtoken = ts.isPropertyAccessExpression(c) && c.name.text === "verify" && ts.isIdentifier(c.expression) && isLibrary(sf, imports, c.expression.text, /^jsonwebtoken$/, "default");
  if (!(jose ? awaited : jsonwebtoken) || call.arguments.length > 3) return undefined;
  const [token, secret, opts] = call.arguments;
  const secretOk = (jose && remoteJwks(ctx, secret)) || (jsonwebtoken && publicKey(ctx, secret, opts)) || envSecret(ctx, secret);
  const optionsOk = safeOptions(ctx, opts);
  if (!token || !ts.isIdentifier(token) || !secretOk || !optionsOk) return undefined;
  return token.text;
}

/** The allowlisted gate the middleware's exported function forms, or undefined. */
function recognizeGate(sf: ts.SourceFile, entry: ts.Node | undefined, notes: string[]): Gate | undefined {
  if (!entry || !(ts.isFunctionDeclaration(entry) || ts.isArrowFunction(entry) || ts.isFunctionExpression(entry)) || !entry.body || !ts.isBlock(entry.body)) return undefined;
  const fn = entry.body;
  const reqParam = entry.parameters[0];
  const reqName = reqParam && ts.isIdentifier(reqParam.name) ? reqParam.name.text : undefined;
  // The request parameter is bound once, by the parameter itself: a `var req = SERVICE_REQ` or an
  // assignment inside the body feeds the shape a request of the module's choosing (probes X4, X5).
  if (reqName !== undefined && bindingCount(entry.body, reqName) !== 0) return undefined;
  const ctx: ShapeContext = { sf, imports: importsOf(sf), req: reqName, notes };
  const clients = new Set<string>();
  const credentials = new Set<string>();
  const stmts = fn.statements;
  for (let i = 0; i < stmts.length; i++) {
    const s = stmts[i]!;
    if (ts.isTryStatement(s)) {
      if (s.finallyBlock || !s.catchClause) return undefined;
      const denied = denyStatement(sf, s.catchClause.block, false, ctx.imports);
      const first = s.tryBlock.statements[0];
      if (!denied || !first) return undefined;
      let call: ts.Expression | undefined;
      if (ts.isExpressionStatement(first) && ts.isBinaryExpression(first.expression) && first.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken) call = first.expression.right;
      else if (ts.isVariableStatement(first) && first.declarationList.declarations.length === 1) call = first.declarationList.declarations[0]?.initializer;
      else if (ts.isExpressionStatement(first)) call = first.expression;
      const token = call ? verifiedToken(ctx, call) : undefined;
      // The token must be the request's own credential, bound once (no redeclaration or
      // reassignment in between: probes V8, V9).
      return token !== undefined && credentials.has(token) && bindingCount(fn, token) === 1 ? { shape: "verify-or-deny", ...denied } : undefined;
    }
    // Before the shape: only declarations that run nothing (a literal or identifier initializer),
    // the shape's own credential read, or a Supabase client. Anything else (an if, a return, a
    // call, an IIFE, a write to the request) may let a caller through first (probes R16, R17, V16).
    if (!ts.isVariableStatement(s)) return undefined;
    const decls = s.declarationList.declarations;
    if (decls.length !== 1) {
      if (decls.every(isPure)) continue;
      return undefined;
    }
    const decl = decls[0]!;
    const value = sessionRead(ctx, decl, clients);
    if (value !== undefined) {
      const check = stmts[i + 1];
      if (!check || !ts.isIfStatement(check) || check.elseStatement) return undefined;
      const cond = check.expression;
      if (!(ts.isPrefixUnaryExpression(cond) && cond.operator === ts.SyntaxKind.ExclamationToken && ts.isIdentifier(cond.operand) && cond.operand.text === value)) return undefined;
      const denied = denyStatement(sf, check.thenStatement, true, ctx.imports);
      return denied ? { shape: "read-then-deny", ...denied } : undefined;
    }
    const client = supabaseClient(ctx, decl);
    if (client !== undefined) clients.add(client);
    else if (ctx.req !== undefined && ts.isIdentifier(decl.name) && decl.initializer && isCredentialRead(decl.initializer, ctx.req)) credentials.add(decl.name.text);
    else if (!isPure(decl)) return undefined;
  }
  return undefined;
}

const TS_CONFIG = /(?:^|\/)(?:tsconfig|jsconfig)(?:\.[\w.-]+)?\.json$/;
const MODULE_EXTENSIONS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"];

function readJsonc(text: string): Record<string, unknown> | undefined {
  try {
    const body = text.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str: string | undefined) => str ?? "").replace(/,(\s*[}\]])/g, "$1");
    const value: unknown = JSON.parse(body);
    return value && typeof value === "object" ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

// Whether a library specifier the gate imports provably resolves to the package: no tsconfig or
// jsconfig governing the middleware maps it (exactly or by a wildcard) to a path in the repository,
// and no `baseUrl` puts a same-named local module ahead of node_modules (verifier probe B8). A
// config this pass does not read, or one that extends a config it does not have, is not proof.
function libraryAliasProblem(path: string, specs: readonly string[], files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): string | undefined {
  const configs = allPaths.filter((p) => TS_CONFIG.test(p) && !/(?:^|\/)node_modules\//.test(p) && path.startsWith(p.slice(0, p.lastIndexOf("/") + 1)));
  for (const configPath of configs) {
    const dir = configPath.slice(0, configPath.lastIndexOf("/") + 1);
    const seen = new Set<string>();
    let current: string | undefined = configPath;
    while (current !== undefined && !seen.has(current)) {
      seen.add(current);
      const file = files.get(current);
      const json = file ? readJsonc(file.text) : undefined;
      if (!json) return `its ${current} is not a config this pass reads, so whether it maps a library name to a local path is unknown`;
      const options = (json.compilerOptions ?? {}) as Record<string, unknown>;
      const paths = (options.paths ?? {}) as Record<string, unknown>;
      for (const spec of specs) {
        const key = Object.keys(paths).find((k) => k === spec || (k.endsWith("*") && spec.startsWith(k.slice(0, -1))));
        if (key !== undefined) return `its ${current} maps "${key}" to a path in the repository, so "${spec}" is not the library`;
        if (typeof options.baseUrl === "string") {
          const base = `${dir}${options.baseUrl}/`.replace(/\/\.\//g, "/").replace(/^\.\//, "");
          if (MODULE_EXTENSIONS.some((ext) => allPaths.includes(`${base}${spec}${ext}`))) return `its ${current} sets a baseUrl under which a local "${spec}" shadows the library`;
        }
      }
      const parent = json.extends;
      if (parent === undefined) current = undefined;
      else if (typeof parent === "string" && parent.startsWith(".")) {
        const resolved = `${current.slice(0, current.lastIndexOf("/") + 1)}${parent}`.split("/").reduce<string[]>((acc, seg) => (seg === ".." ? acc.slice(0, -1) : seg === "." || seg === "" ? acc : [...acc, seg]), []).join("/");
        current = resolved.endsWith(".json") ? resolved : `${resolved}.json`;
      } else return `its ${current} extends ${JSON.stringify(parent)}, a config this pass does not read, so whether it maps a library name to a local path is unknown`;
    }
  }
  return undefined;
}

// A module-level initializer that runs nothing that could patch a library: a literal (or a literal
// array/object), an identifier, a function, or an environment secret.
function inertInitializer(sf: ts.SourceFile, e0: ts.Expression): boolean {
  const e = unwrap(e0);
  if (isLiteral(e) || ts.isIdentifier(e) || ts.isArrowFunction(e) || ts.isFunctionExpression(e) || isEnvRead(e) || isProcessEnv(e)) return true;
  if (ts.isArrayLiteralExpression(e)) return e.elements.every((x) => inertInitializer(sf, x));
  if (ts.isObjectLiteralExpression(e)) return e.properties.every((p) => ts.isPropertyAssignment(p) && !ts.isComputedPropertyName(p.name) && inertInitializer(sf, p.initializer));
  return envSecret({ sf, imports: new Map(), req: undefined, notes: [] }, e, 1);
}

// The module around a confirmed gate runs nothing at load that this pass does not read: only
// imports of the gate's own libraries (type-only imports aside), inert declarations, functions, the
// entry and the config. A top-level assignment can patch NextResponse.redirect or jwt.verify
// (probes C1, C2), a local import runs its own load-time code, and a tsconfig `paths` alias can
// point a library name at a local stub (B8). Returns the reason, or undefined.
function moduleProblem(sf: ts.SourceFile, path: string, files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): string | undefined {
  const specs: string[] = [];
  for (const s of sf.statements) {
    if (ts.isImportDeclaration(s)) {
      if (s.importClause?.isTypeOnly) continue;
      const spec = ts.isStringLiteral(s.moduleSpecifier) ? s.moduleSpecifier.text : "";
      if (!GATE_LIBRARIES.has(spec)) return `it imports "${spec}", whose load-time code this pass does not read`;
      specs.push(spec);
      continue;
    }
    if (ts.isFunctionDeclaration(s) || ts.isInterfaceDeclaration(s) || ts.isTypeAliasDeclaration(s)) continue;
    if (ts.isExportDeclaration(s) && !s.moduleSpecifier) continue;
    if (ts.isExportAssignment(s) && !s.isExportEquals && inertInitializer(sf, s.expression)) continue;
    if (ts.isExpressionStatement(s) && ts.isStringLiteral(s.expression)) continue;
    // A jose remote key set is lazy (it fetches on first verify) and patches nothing, so a module
    // constant holding one, over a literal https URL, is inert too (probe R1).
    const imports = importsOf(sf);
    const jwksConst = (d: ts.VariableDeclaration) => d.initializer !== undefined && remoteJwks({ sf, imports, req: undefined, notes: [] }, d.initializer, 1);
    if (ts.isVariableStatement(s) && s.declarationList.declarations.every((d) => d.initializer === undefined || inertInitializer(sf, d.initializer) || jwksConst(d))) continue;
    return `its module runs \`${snippet(sf, s).slice(0, 80)}\` at load, which this pass does not evaluate`;
  }
  return libraryAliasProblem(path, specs, files, allPaths);
}

function readMiddleware(path: string, sf: ts.SourceFile, root: string, projectRoot: string, files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[], locked: LockedVersions | undefined): Middleware {
  const entry = middlewareEntry(sf, MIDDLEWARE_FILE.exec(path)?.[1] === "proxy");
  const notes: string[] = [];
  const shape = entry ? recognizeGate(sf, entry, notes) : undefined;
  const imported = [...importsOf(sf).values()].map((i) => i.module).concat(sf.statements.filter(ts.isImportDeclaration).map((d) => (ts.isStringLiteral(d.moduleSpecifier) ? d.moduleSpecifier.text : "")));
  const problem = shape ? (moduleProblem(sf, path, files, allPaths) ?? buildInputProblem(projectRoot, files, allPaths) ?? packageProblem(projectRoot, imported, files, allPaths, locked)) : undefined;
  const gate = problem ? undefined : shape;
  const why = gate ? undefined : (problem ?? (entry ? (notes[0] ?? "it matches none of the confirmed gate shapes") : "its exported entry point is not one this pass reads"));
  return { path, root, why, gate, matchers: readMatchers(sf) };
}

// A value made only of literals: strings, numbers, booleans, null, and arrays or plain objects of
// those, each key once. No identifier, function, method or environment read.
function literalTree(e0: ts.Expression): boolean {
  const e = unwrap(e0);
  if (isLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || (ts.isPrefixUnaryExpression(e) && ts.isNumericLiteral(e.operand))) return true;
  if (ts.isArrayLiteralExpression(e)) return e.elements.every((x) => literalTree(x));
  return ts.isObjectLiteralExpression(e) && uniquePlainKeys(e) && e.properties.every((p) => ts.isPropertyAssignment(p) && literalTree(p.initializer));
}

// A next.config value that runs nothing at load: a literal, an identifier, a function or method,
// an environment read, or an array or object of those with each key once (a duplicate key is read
// last-wins, M11's class).
function configValueInert(e0: ts.Expression): boolean {
  const e = unwrap(e0);
  if (isLiteral(e) || ts.isIdentifier(e) || ts.isArrowFunction(e) || ts.isFunctionExpression(e) || isEnvRead(e) || ts.isNoSubstitutionTemplateLiteral(e)) return true;
  if (ts.isPrefixUnaryExpression(e) && ts.isNumericLiteral(e.operand)) return true;
  if (ts.isArrayLiteralExpression(e)) return e.elements.every((x) => configValueInert(x));
  if (ts.isObjectLiteralExpression(e)) return uniquePlainKeys(e, true) && e.properties.every((p) => !ts.isPropertyAssignment(p) || configValueInert(p.initializer));
  return false;
}

// The next.config module runs nothing that could make the config Next reads differ from the literal
// this pass reads (the moduleProblem rule, applied to next.config): only imports, inert
// declarations, functions, the config literal and ONE export of it. A write to the config binding,
// to `module.exports` or `exports` (probes N1, N2: N1 confirmed on next@16.2.10, `/stats` served the
// data), an `Object.assign` (N3), an element write (N4), an IIFE (N12), a conditional (Q3) or a
// wrapper or function config (N5, N6) means the config is disclosed. Returns the literal or the reason.
function readNextConfig(sf: ts.SourceFile, configPath: string): ts.ObjectLiteralExpression | string {
  const unread = `its ${configPath} does not export a literal object this pass reads, so whether it rewrites or renames routes is unknown`;
  const runs = (node: ts.Node) => `its ${configPath} runs \`${snippet(sf, node).slice(0, 80)}\` at load, so the config Next reads may differ from the literal this pass reads`;
  let exported: ts.Expression | undefined;
  let exportStatement: ts.Node | undefined;
  for (const st of sf.statements) {
    if (ts.isImportDeclaration(st) || ts.isFunctionDeclaration(st) || ts.isInterfaceDeclaration(st) || ts.isTypeAliasDeclaration(st)) continue;
    if (ts.isExpressionStatement(st) && ts.isStringLiteral(st.expression)) continue;
    if (ts.isVariableStatement(st) && st.declarationList.declarations.every((d) => d.initializer === undefined || configValueInert(d.initializer))) continue;
    const isModuleExports = ts.isExpressionStatement(st) && ts.isBinaryExpression(st.expression) && st.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken && st.expression.left.getText(sf).replace(/\s+/g, "") === "module.exports";
    if ((isModuleExports || (ts.isExportAssignment(st) && !st.isExportEquals)) && exportStatement === undefined) {
      exported = ts.isExportAssignment(st) ? st.expression : ((st as ts.ExpressionStatement).expression as ts.BinaryExpression).right;
      exportStatement = st;
      continue;
    }
    return runs(st);
  }
  if (!exported) return unread;
  let value = unwrap(exported);
  let binding: string | undefined;
  if (ts.isIdentifier(value)) {
    binding = value.text;
    let found: ts.Expression | undefined;
    for (const st of sf.statements) if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name) && d.name.text === binding && d.initializer) found = d.initializer;
    if (!found || bindingCount(sf, binding) !== 1) return unread;
    value = unwrap(found);
  }
  if (!ts.isObjectLiteralExpression(value) || !configValueInert(value)) return unread;
  // No write to the config anywhere in the module, not even inside a function that might run: not
  // through its binding, `module.exports`, `exports`, `this` (a config method's receiver), or any
  // local alias of those (`const a = nextConfig`).
  const names = new Set(["module", "exports", ...(binding ? [binding] : [])]);
  for (let grew = true; grew; ) {
    grew = false;
    const collect = (n: ts.Node) => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && !names.has(n.name.text)) {
        const init = strip(n.initializer);
        if ((ts.isIdentifier(init) && names.has(init.text)) || init.kind === ts.SyntaxKind.ThisKeyword) {
          names.add(n.name.text);
          grew = true;
        }
      }
      ts.forEachChild(n, collect);
    };
    collect(sf);
  }
  let write: ts.Node | undefined;
  const root = (x: ts.Expression): ts.Expression => {
    let r = strip(x);
    while (ts.isPropertyAccessExpression(r) || ts.isElementAccessExpression(r)) r = strip(r.expression);
    return r;
  };
  const visit = (n: ts.Node) => {
    if (write || n === exportStatement) return;
    if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
      const r = root(n.left);
      if (r.kind === ts.SyntaxKind.ThisKeyword || (ts.isIdentifier(r) && names.has(r.text))) write = n;
    }
    if (ts.isDeleteExpression(n)) write = n;
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression) && /^(?:Object|Reflect)$/.test(n.expression.expression.text)) write = n;
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return write ? runs(write) : value;
}

// Why this app's next.config stops a claim, or undefined when it provably leaves middleware routing
// at Next's defaults: it passes the module rule, and every key it sets is in SAFE_CONFIG_KEYS with
// literal values. A blocklist of routing keys missed webpack/turbopack aliases, `output: "export"`
// and `env` (round 9), so only an allowlist is sound.
function nextConfigProblem(projectRoot: string, files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): string | undefined {
  const configPaths = allPaths.filter((p) => p.startsWith(projectRoot) && !p.slice(projectRoot.length).includes("/") && NEXT_CONFIG.test(p.slice(projectRoot.length)));
  for (const configPath of [...new Set(configPaths)].sort()) {
    const file = files.get(configPath);
    if (!file) return `its ${configPath} is not a file this pass reads, so whether it rewrites or renames routes is unknown`;
    const obj = readNextConfig(parse(configPath, file.text), configPath);
    if (typeof obj === "string") return obj;
    for (const p of obj.properties) {
      const key = propName(p) ?? "";
      if (!SAFE_CONFIG_KEYS.has(key) || !ts.isPropertyAssignment(p) || !literalTree(p.initializer)) return `its ${configPath} sets \`${key}\`, which is not one of the keys this pass confirms leave routing, request handling, module resolution and the environment alone`;
      // `typescript.tsconfigPath` points the build at a tsconfig whose `paths` this pass does not read (probe N05).
      if (key === "typescript" && ts.isObjectLiteralExpression(p.initializer) && p.initializer.properties.some((q) => propName(q) === "tsconfigPath")) return `its ${configPath} sets \`typescript.tsconfigPath\`, so the build resolves modules through a tsconfig this pass does not read`;
    }
  }
  return undefined;
}

// `next` declared at or above the app is provably 16 or later: a range whose every comparator has
// a lower bound of 16+ (`^16.2.0`, `>=16`, `16.1.0`). A `||`, `<` or hyphen-range token matches no
// comparator, so it fails the range.
function provablyNext16(range: string): boolean {
  const r = range.trim();
  if (!r) return false;
  return r.split(/\s+/).every((t) => {
    const m = /^(?:\^|~|>=|=)?v?(\d+)(?:\.\d+){0,2}(?:-[\w.]+)?$/.exec(t);
    return m !== null && Number(m[1]) >= 16;
  });
}

// The packages a gate's correctness rests on: Next itself and the libraries a shape may import.
const GATE_PACKAGES = ["next", "next-auth", "jose", "jsonwebtoken", "@supabase/ssr", "server-only"];
// The verification libraries that must be listed (operator ruling 2026-11-03). `next` is required
// separately (its version decides CVE-2025-29927); `server-only` verifies nothing.
const REQUIRED_LISTING = ["next-auth", "jose", "jsonwebtoken", "@supabase/ssr"];
const packageOf = (spec: string) => (spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : (spec.split("/")[0] ?? spec));
// An override, resolution or pnpm override that names `pkg` (`pkg`, `**/pkg`, `foo>pkg`,
// `pkg@^16`), at any depth of the block.
function overridesPackage(block: unknown, pkg: string): boolean {
  if (!block || typeof block !== "object") return false;
  const escaped = pkg.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  const re = new RegExp(`(?:^|[/>])${escaped}(?:@[^/>]*)?$`);
  return Object.entries(block as Record<string, unknown>).some(([key, value]) => re.test(key) || overridesPackage(value, pkg));
}
const overridesNext = (block: unknown) => overridesPackage(block, "next");
// A registry version or range (`^14.2.25`, `16.x`, `>=15.2.3`, `latest`): no `file:`, `link:`,
// `npm:` alias, `workspace:`, git or URL specifier, all of which carry a `:`, `/` or `#`.
const registrySpec = (spec: unknown) => typeof spec === "string" && spec.trim() !== "" && !/[:/#]/.test(spec);
// GitLab #2701: a declared specifier is judged raw and printed through the structural strip, since a git or tarball
// source can carry a credential. A value that is not a string is not a specifier and is printed as its kind.
const printedSpec = (spec: unknown): string => typeof spec === "string" ? JSON.stringify(declaredSpecForReport(spec)) : typeof spec === "object" && spec !== null ? "a value that is not a string" : JSON.stringify(spec);

// GitLab #2701: every installed next version this pass prints, from the scan context's tree, its unattributed list or a
// lockfile it reads itself, passes through printedNextVersion at the print boundary; decisions keep the raw value. The
// shared strip is not idempotent on its own kind phrases (`a URL source` becomes `a source that is not a URL`), so a
// value that is already one of the shared strip's wordings, or a plain release, dist-tag or partial version, is returned
// as it is, and anything else is stripped. The result is a fixed point of the function.
const sharedVersionStrip = (raw: string): string => reportVersions([{ name: "next", raw, where: "package-lock.json" }])("next", raw);
// The wordings the strip emits in place of a source's text, found by running it, not listed by hand.
const STRIP_WORDINGS: ReadonlySet<string> = new Set(["", "ftp://example.com/x", "git@example.com:org/repo.git", "file:/abs/x", "words with spaces"].map(sharedVersionStrip));
// The one identifier rule: each pre-release and build identifier is under 20 characters, so a whole token written there
// is never kept. Every form this function keeps (a plain release, a cut form, a value the strip helpers return) passes it.
const PRE_RELEASE = String.raw`(?:-[\w-]{1,19}(?:\.[\w-]{1,19})*)`;
const BUILD = String.raw`(?:\+[0-9A-Za-z-]{1,19}(?:\.[0-9A-Za-z-]{1,19})*)`;
const RELEASE_NUMBERS = String.raw`v?\d{1,9}`;
const PLAIN_NEXT_VERSION = new RegExp(`^${RELEASE_NUMBERS}(?:\\.\\d{1,9}){0,3}${PRE_RELEASE}?${BUILD}?$`);
const CUT_NEXT_VERSION = new RegExp(`^${RELEASE_NUMBERS}(?:\\.\\d{1,9})*${PRE_RELEASE}?…$`);
// A value that reads as a release or a cut release, whatever its identifiers hold.
const RELEASE_SHAPED = /^v?\d[\d.]*(?:[-+]\S*)?…?$/;
const NEXT_DIST_TAGS: ReadonlySet<string> = new Set(["latest", "next", "canary", "beta", "alpha", "rc", "stable", "experimental", "nightly", "dev"]);
const GENERIC_WORDING = lockfileSourceForReport("words with spaces");
const keptForm = (value: string): boolean => PLAIN_NEXT_VERSION.test(value) || CUT_NEXT_VERSION.test(value);
// What a strip helper returned is printed only when it is not release-shaped, or is a kept form.
const afterStrip = (value: string): string => (RELEASE_SHAPED.test(value) && !keptForm(value) ? GENERIC_WORDING : value);
function printedNextVersion(version: string): string {
  if (keptForm(version) || NEXT_DIST_TAGS.has(version) || STRIP_WORDINGS.has(version)) return version;
  const stripped = sharedVersionStrip(version);
  // A value the shared step keeps whole but that is not provably plain (a short word, a token after `+`) is not printed.
  return afterStrip(stripped === version ? lockfileSourceForReport(version) : stripped);
}

// CVE-2025-29927: a request carrying `x-middleware-subrequest` skipped middleware entirely, so a
// middleware.* is a gate only on a Next provably at or above the fix for its release line
// (GHSA-f82v-jwr5-mffw: 12.3.5, 13.5.9, 14.2.25, 15.2.3; 16.x was never affected). Confirmed on a
// next@15.1.0 server: the gated page served its data to `x-middleware-subrequest:
// middleware:middleware:middleware:middleware:middleware` (verifier probe K3).
const CVE_29927_FIXED: Record<number, [number, number, number]> = { 12: [12, 3, 5], 13: [13, 5, 9], 14: [14, 2, 25], 15: [15, 2, 3] };
function patchedFor29927(major: number, minor: number, patch: number, prerelease: boolean): boolean {
  if (major >= 16) return true;
  // A prerelease below 16 is not provably after the fix: 14.3.0-canary.87 sorts above 14.2.25 but
  // was published in May 2024, ten months before it (verifier probe V01, runtime-confirmed).
  if (prerelease) return false;
  const fixed = CVE_29927_FIXED[major];
  if (!fixed) return false;
  const [, fm, fp] = fixed;
  if (minor !== fm) return minor > fm;
  return patch >= fp;
}
// Every version the range admits is patched: each `||` branch is ONE comparator whose lower bound is
// patched and whose span stays on a patched line (`>=` reaches every later line, so its lower bound
// must be on 15 or later).
function patchedRange29927(range: string): boolean {
  const branches = range.split("||").map((b) => b.trim());
  return branches.length > 0 && branches.every((b) => {
    const m = /^(\^|~|>=|=)?v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(-[\w.]+)?$/.exec(b);
    if (!m) return false;
    const [, op = "", maj, min, pat, pre] = m;
    const num = (x: string | undefined) => (x === undefined || x === "x" || x === "*" ? 0 : Number(x));
    if (!patchedFor29927(Number(maj), num(min), num(pat), pre !== undefined)) return false;
    return op !== ">=" || Number(maj) >= 15;
  });
}

interface PackageScan {
  /** The disclosure reason, when the declared packages do not prove the gate. */
  problem?: string;
  /** Where `next` is declared, and how. */
  next?: { dir: string; spec: unknown };
  /** Every gate package some package.json at or above the app declares. */
  declared?: ReadonlySet<string>;
}

// Every package.json from the app up to the repository root, as the installed tree would read
// them: a gate package declared with anything but a registry range (a `file:` stub, probe K1; an
// `npm:` alias, K2), an override, resolution or pnpm override of one (V4-V6), a `.pnpmfile.cjs`
// whose readPackage can rewrite any of them (K4), or a pnpm-workspace.yaml (overrides, catalogs),
// none of which this pass resolves, makes the gate unproven.
function scanPackages(projectRoot: string, packages: readonly string[], files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): PackageScan {
  const dirs: string[] = [];
  for (let dir = projectRoot; ; dir = dir.slice(0, dir.slice(0, -1).lastIndexOf("/") + 1)) {
    dirs.push(dir);
    if (dir === "") break;
  }
  const declared = new Set<string>();
  let next: PackageScan["next"];
  for (const dir of dirs) {
    if (allPaths.includes(`${dir}pnpm-workspace.yaml`)) return { problem: `${dir}pnpm-workspace.yaml, which this pass does not read, can override or catalog the packages this gate rests on` };
    if (allPaths.includes(`${dir}.pnpmfile.cjs`) || allPaths.includes(`${dir}.pnpmfile.mjs`)) return { problem: `${dir}.pnpmfile can rewrite any dependency at install (readPackage), so the packages this gate rests on are not proven` };
    const manifest = files.get(`${dir}package.json`);
    if (!manifest) continue;
    const pkg = parseJsonObject(manifest.text);
    if (!pkg) {
      return { problem: `${dir}package.json does not parse, so the packages this gate rests on are not proven` };
    }
    const pnpm = pkg.pnpm as Record<string, unknown> | undefined;
    for (const name of packages) {
      if (overridesPackage(pkg.overrides, name) || overridesPackage(pkg.resolutions, name) || overridesPackage(pnpm?.overrides, name)) return { problem: `${dir}package.json overrides the installed ${name}, so the declared version does not prove it` };
      if (declared.has(name)) continue;
      const spec = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"].map((k) => (pkg[k] as Record<string, unknown> | undefined)?.[name]).find((v) => v !== undefined);
      if (spec === undefined) continue;
      declared.add(name);
      if (!registrySpec(spec)) return { problem: `${dir}package.json declares ${name} as ${printedSpec(spec)}, which is not a registry version, so the import may not be the library` };
      if (name === "next") next = { dir, spec };
    }
  }
  return { next, declared };
}

// Lockfile versions per package directory. An array is several versions this pass could not
// attribute to the app's own importer.
type LockedVersions = ReadonlyMap<string, ReadonlyMap<string, string | readonly string[]>>;

// GitLab #1001 rounds 11-12 (verifier probes LK1, LK5, LK6, X1-X3): the root importer's own next,
// never the first component found, and never "the only next in the lockfile", which can belong to a
// nested package or another importer. package-lock records the root's by path; with no such entry
// the versions recorded anywhere are passed as a list, which the pass discloses.
export function rootLockedNext(tree: ResolvedTree | undefined): LockedVersions | undefined {
  if (!tree) return undefined;
  const next = tree.rootVersions?.get("next") ?? tree.candidates?.get("next") ?? [];
  return new Map([["", new Map([["next", next]])]]);
}

// npm's `satisfies` for the range forms this pass accepts: `||` branches of ONE comparator each,
// `^`, `~`, `>=`, `=` or none, over X, X.Y or X.Y.Z with optional x/* wildcards and a prerelease.
// A prerelease version satisfies only a comparator whose own prerelease shares its X.Y.Z, as npm
// does. undefined: a form this pass does not parse (the caller discloses it).
function parseSemver(v: string): { n: [number, number, number]; pre: string[] } | undefined {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(v.trim());
  return m ? { n: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split(".") : [] } : undefined;
}
function compareSemver(a: { n: number[]; pre: string[] }, b: { n: number[]; pre: string[] }): number {
  for (let i = 0; i < 3; i++) if ((a.n[i] ?? 0) !== (b.n[i] ?? 0)) return (a.n[i] ?? 0) - (b.n[i] ?? 0);
  if (!a.pre.length || !b.pre.length) return (a.pre.length ? -1 : 0) + (b.pre.length ? 1 : 0);
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i], y = b.pre[i];
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    if (x === y) continue;
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) return Number(x) - Number(y);
    return nx ? -1 : ny ? 1 : x < y ? -1 : 1;
  }
  return 0;
}
function satisfiesSpec(version: string, spec: string): boolean | undefined {
  const v = parseSemver(version);
  if (!v) return undefined;
  const branches = spec.split("||").map((b) => b.trim());
  let any = false;
  for (const b of branches) {
    if (b === "" || b === "*" || b === "x") {
      if (!v.pre.length) any = true;
      continue;
    }
    const m = /^(\^|~|>=|=)?\s*v?(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(?:-([0-9A-Za-z.-]+))?$/.exec(b);
    if (!m) return undefined;
    const [, op = "", majS, minS, patS, preS] = m;
    const wild = (x: string | undefined) => x === undefined || x === "x" || x === "*";
    if (preS !== undefined && (wild(minS) || wild(patS))) return undefined;
    const n: [number, number, number] = [Number(majS), wild(minS) ? 0 : Number(minS), wild(patS) ? 0 : Number(patS)];
    const lo = { n, pre: preS ? preS.split(".") : [] };
    let hi: number[] | undefined;
    if (op === ">=") hi = undefined;
    else if (op === "^") hi = n[0] > 0 || wild(minS) ? [n[0] + 1, 0, 0] : n[1] > 0 || wild(patS) ? [0, n[1] + 1, 0] : [0, 0, n[2] + 1];
    else if (op === "~") hi = wild(minS) ? [n[0] + 1, 0, 0] : [n[0], n[1] + 1, 0];
    else if (wild(minS)) hi = [n[0] + 1, 0, 0];
    else if (wild(patS)) hi = [n[0], n[1] + 1, 0];
    else {
      if (compareSemver(v, lo) === 0) any = true;
      continue;
    }
    if (v.pre.length && !(lo.pre.length && lo.n.every((x, i) => x === v.n[i]))) continue;
    if (compareSemver(v, lo) >= 0 && (hi === undefined || compareSemver(v, { n: hi, pre: ["0"] }) < 0)) any = true;
  }
  return any;
}

// The installed next version, where a lockfile beside the declaring package.json records it: an
// npm package-lock.json among the inputs, or the scan context's root lockfile tree.
function lockedNext(dir: string, files: ReadonlyMap<string, SourceInput>, locked: LockedVersions | undefined): string | readonly string[] | undefined {
  const fromContext = locked?.get(dir)?.get("next");
  if (fromContext) return fromContext;
  const lock = files.get(`${dir}package-lock.json`);
  if (!lock) return undefined;
  try {
    const json = JSON.parse(lock.text) as { packages?: Record<string, { version?: string }>; dependencies?: Record<string, { version?: string }> };
    const version = json.packages?.["node_modules/next"]?.version ?? json.dependencies?.next?.version;
    return typeof version === "string" ? version : [];
  } catch {
    return [];
  }
}

// Build-time inputs this pass does not evaluate, each able to change what the gate runs (operator
// ruling 2026-11-03, verifier probes O01-O03, L09). Their presence stops a claim:
// - a Babel config at or above the app, which can rewrite any module at build (O01);
// - instrumentation.* at the app or its src/, which Next runs at server start and which can set
//   the environment the gate reads (O03);
// - a .env file Next loads from the app directory (.env, .env.local, .env.<mode>, .env.<mode>.local),
//   which can define the secret the gate reads (O02). This pass does not read their contents, so
//   presence alone discloses;
// - a package.json `browser`, `imports` or `exports` field naming a gate package (L09).
const BABEL_CONFIG = /^(?:\.babelrc(?:\.(?:json|js|cjs|mjs|cts))?|babel\.config\.(?:json|js|cjs|mjs|cts|ts))$/;
const INSTRUMENTATION = /^(?:src\/)?instrumentation\.(?:ts|tsx|js|jsx|mjs|cjs|mts|cts)$/;
const NEXT_ENV_FILE = /^\.env(?:\.(?:development|production|test))?(?:\.local)?$/;
function strings(v: unknown): string[] {
  if (typeof v === "string") return [v];
  if (Array.isArray(v)) return v.flatMap(strings);
  if (v && typeof v === "object") return Object.entries(v as Record<string, unknown>).flatMap(([k, x]) => [k, ...strings(x)]);
  return [];
}
function buildInputProblem(projectRoot: string, files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): string | undefined {
  const local = (p: string) => (p.startsWith(projectRoot) ? p.slice(projectRoot.length) : undefined);
  for (const p of allPaths) {
    const rel = local(p);
    if (rel === undefined) continue;
    if (INSTRUMENTATION.test(rel)) return `${p}, which Next runs at server start and this pass does not evaluate, can set the environment or patch the modules the gate relies on`;
    if (NEXT_ENV_FILE.test(rel)) return `its app directory holds ${p}, which Next loads into the environment and this pass does not read, so it may define the secret the gate reads`;
  }
  for (let dir = projectRoot; ; dir = dir.slice(0, dir.slice(0, -1).lastIndexOf("/") + 1)) {
    const babel = allPaths.find((p) => p.startsWith(dir) && BABEL_CONFIG.test(p.slice(dir.length)));
    if (babel) return `${babel}, a Babel config this pass does not evaluate, can rewrite any module the gate imports at build`;
    const manifest = files.get(`${dir}package.json`);
    if (manifest) {
      // scanPackages discloses an unparseable manifest.
      const pkg = parseJsonObject(manifest.text) ?? {};
      for (const field of ["browser", "imports", "exports"]) {
        const lib = strings(pkg[field]).map(packageOf).find((name) => GATE_PACKAGES.includes(name));
        if (lib) return `${dir}package.json's \`${field}\` field names ${lib}, an alias this pass does not resolve, so the import may not be the library`;
      }
    }
    if (dir === "") break;
  }
  return undefined;
}

// Why the packages behind a confirmed middleware.* gate do not prove it, or undefined.
function packageProblem(projectRoot: string, imported: readonly string[], files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[], locked: LockedVersions | undefined): string | undefined {
  const libraries = [...new Set(imported.map(packageOf).filter((p) => GATE_PACKAGES.includes(p)))];
  const scan = scanPackages(projectRoot, [...new Set(["next", ...libraries])], files, allPaths);
  if (scan.problem) return scan.problem;
  const advisory = "CVE-2025-29927 let a request carrying `x-middleware-subrequest` skip middleware entirely on Next before 12.3.5, 13.5.9, 14.2.25 and 15.2.3";
  if (!scan.next) return `${advisory}, and no package.json this pass reads declares this app's next version`;
  const { dir, spec } = scan.next;
  const installed = lockedNext(dir, files, locked);
  const pre = (v: string) => (/\d-/.test(v) ? " (a prerelease before 16 is not proven to carry the fix)" : "");
  // Several next versions in the root lockfile, none attributed to the app's own importer (probes LK5, LK6).
  const lockAt = dir === "" ? "the lockfile at the repository root" : `the lockfile in ${dir}`;
  if (typeof installed === "object") return `${advisory}, and ${lockAt} records ${installed.length ? `next at ${installed.map(printedNextVersion).join(", ")}` : "no next"} without an entry this pass proves is the app's own install`;
  // Round 12 (verifier probe X5): a lockfile whose next falls outside what package.json declares is
  // stale, and an install resolves the declaration, not the lockfile.
  if (installed !== undefined) {
    const sat = typeof spec === "string" ? satisfiesSpec(installed, spec) : undefined;
    if (sat === undefined) return `${advisory}, and ${dir}package.json declares next ${printedSpec(spec)}, a form this pass does not check against the next ${printedNextVersion(installed)} that ${lockAt} records`;
    if (!sat) return `${advisory}, and the lockfile's next does not match what package.json declares: ${dir}package.json declares next ${printedSpec(spec)} and ${lockAt} records ${printedNextVersion(installed)}`;
  }
  if (installed !== undefined && !patchedRange29927(installed)) return `${advisory}, and ${lockAt} installs next ${printedNextVersion(installed)}${pre(installed)}`;
  if (installed === undefined && !(typeof spec === "string" && patchedRange29927(spec))) return `${advisory}, and ${dir}package.json declares next ${printedSpec(spec)}, whose lowest admitted version is not provably patched${typeof spec === "string" ? pre(spec) : ""}`;
  // Operator ruling 2026-11-03: a gate library the middleware imports must be LISTED in a
  // package.json at or above the app; an unlisted one may resolve to anything on the module path
  // (a hoisted transitive copy, a stub), so the import is not proven to be the library.
  const unlisted = libraries.find((lib) => REQUIRED_LISTING.includes(lib) && !scan.declared?.has(lib));
  return unlisted ? `it imports ${unlisted}, which no package.json at or above the app declares, so this pass does not prove the import resolves to the library` : undefined;
}

// Next runs `proxy.*` only from version 16; an older Next ignores the file (probe D9). The declared
// range proves the installed version only when nothing at or above the app overrides it: npm
// `overrides`, yarn `resolutions` and `pnpm.overrides` can pin next below 16 (probes V4-V6), and a
// pnpm-workspace.yaml (which this pass does not read) can carry overrides and catalogs.
function proxyVersionProblem(projectRoot: string, files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): string | undefined {
  const dirs: string[] = [];
  for (let dir = projectRoot; ; dir = dir.slice(0, dir.slice(0, -1).lastIndexOf("/") + 1)) {
    dirs.push(dir);
    if (dir === "") break;
  }
  const lead = "Next runs proxy.* only from version 16";
  let declared: { dir: string; range: unknown } | undefined;
  for (const dir of dirs) {
    if (allPaths.includes(`${dir}pnpm-workspace.yaml`)) return `${lead}, and ${dir}pnpm-workspace.yaml, which this pass does not read, can override or catalog this app's next version`;
    if (allPaths.includes(`${dir}.pnpmfile.cjs`) || allPaths.includes(`${dir}.pnpmfile.mjs`)) return `${lead}, and ${dir}.pnpmfile can rewrite this app's next version at install`;
    const manifest = files.get(`${dir}package.json`);
    if (!manifest) continue;
    const pkg = parseJsonObject(manifest.text);
    if (!pkg) {
      return `${lead}, and ${dir}package.json does not parse, so this app's Next version is unknown`;
    }
    const pnpm = pkg.pnpm as Record<string, unknown> | undefined;
    if (overridesNext(pkg.overrides) || overridesNext(pkg.resolutions) || overridesNext(pnpm?.overrides)) return `${lead}, and ${dir}package.json overrides the installed next version, so the declared range does not prove it`;
    const deps = (key: string) => (pkg[key] as Record<string, unknown> | undefined)?.next;
    if (declared === undefined && (deps("dependencies") ?? deps("devDependencies")) !== undefined) declared = { dir, range: deps("dependencies") ?? deps("devDependencies") };
  }
  if (declared === undefined) return `${lead}, and no package.json this pass reads declares this app's Next version`;
  const { dir, range } = declared;
  return typeof range === "string" && provablyNext16(range) ? undefined : `${lead}, and ${dir}package.json declares next ${printedSpec(range)}, which is not provably 16 or later`;
}

interface RouteShape {
  url: string;
  /** Static segments before the first dynamic one. */
  prefix: string[];
  /** Any `[x]`, `[...x]` or `[[...x]]` segment: the route serves more than one URL. */
  dynamic: boolean;
  /** The first dynamic segment is an optional catch-all, so the route also serves its bare prefix. */
  servesPrefix: boolean;
  /** Under an intercepting segment (`(.)x`, `(..)x`, `(...)x`): which URL renders it depends on
   * client navigation, so coverage is never resolved (probe P6). */
  intercepting: boolean;
}

/** The URLs a route file serves (`url` puts `1` for each dynamic segment), or undefined when the
 * file is not a request entry point. */
export function routeShape(relative: string, text: string): RouteShape | undefined {
  let segments: string[];
  let intercepting = false;
  const app = /^app\/(.*\/)?(?:page|route)\.(?:ts|tsx|js|jsx|mjs)$/.exec(relative);
  const pages = /^pages\/(.*)\.(?:ts|tsx|js|jsx|mjs)$/.exec(relative);
  if (app) {
    const raw = (app[1] ?? "").split("/").filter(Boolean);
    if (raw.some((s) => s.startsWith("_"))) return undefined;
    intercepting = raw.some((s) => /^\(\.{1,3}\)/.test(s));
    segments = raw.filter((s) => !(s.startsWith("(") && s.endsWith(")")) && !s.startsWith("@")).map((s) => s.replace(/^\(\.{1,3}\)/, ""));
  } else if (pages) {
    segments = (pages[1] as string).split("/");
    if (segments[0] !== "api" && !/\bgetServerSideProps\b/.test(text)) return undefined;
    if (segments.some((s) => s.startsWith("_")) || /^(?:404|500)$/.test(segments.join("/"))) return undefined;
    if (segments[segments.length - 1] === "index") segments.pop();
  } else return undefined;
  const firstDynamic = segments.findIndex((s) => s.startsWith("["));
  return {
    url: `/${segments.map((s) => (s.startsWith("[") ? "1" : s)).join("/")}`,
    prefix: firstDynamic < 0 ? segments : segments.slice(0, firstDynamic),
    dynamic: firstDynamic >= 0,
    servesPrefix: firstDynamic >= 0 && (segments[firstDynamic] ?? "").startsWith("[[..."),
    intercepting,
  };
}

const LITERAL_SEGMENT = /^[A-Za-z0-9_.~-]+$/;
const literalPrefix = (source: string) => {
  const out: string[] = [];
  for (const seg of source.split("/").slice(1)) {
    if (!LITERAL_SEGMENT.test(seg)) break;
    out.push(seg);
  }
  return out;
};
// A matcher that admits every URL under its literal prefix: `<prefix>/:name*` or `<prefix>/(.*)`.
// `<prefix>/(.*)` does not admit the bare `<prefix>`, which an optional catch-all `[[...x]]` also
// serves (probe P1, confirmed on next@16.2.10: `/admin/(.*)` guarded `/admin/x` and served `/admin`),
// so that URL is tested too.
function coversSubtree(matcher: Matcher, shape: Pick<RouteShape, "prefix" | "servesPrefix">): boolean {
  const m = /^((?:\/[A-Za-z0-9_.~-]+)*)\/(?::[A-Za-z0-9_]+\*|\(\.\*\))$/.exec(matcher.source);
  if (!m) return false;
  const segs = (m[1] ?? "").split("/").filter(Boolean);
  if (shape.servesPrefix && !matcher.re.test(`/${shape.prefix.join("/")}`)) return false;
  return segs.length <= shape.prefix.length && segs.every((s, i) => s === shape.prefix[i]);
}
const disjoint = (a: readonly string[], b: readonly string[]) => a.slice(0, Math.min(a.length, b.length)).some((s, i) => s !== b[i]);

// Whether a middleware's matcher admits a route. A static route is tested at its one URL. A
// dynamic route serves many URLs, so testing one stand-in is unsound (probe D3: `/admin/:id(\d+)`
// admits `/admin/1` while `/admin/abc` is served unguarded, confirmed on next@16.2.10): it is
// covered only when a matcher provably admits its whole subtree, excluded only when every matcher's
// literal prefix diverges from the route's, and unresolved otherwise (D3-D6, D13).
export function middlewareCoverage(mw: Pick<Middleware, "matchers">, url: string, shape?: Pick<RouteShape, "prefix" | "dynamic" | "servesPrefix" | "intercepting">): MiddlewareCoverage {
  if (mw.matchers === null || shape?.intercepting) return "unresolved";
  if (mw.matchers === undefined) return "covered";
  if (!shape?.dynamic) return mw.matchers.some((m) => m.re.test(url)) ? "covered" : "excluded";
  if (mw.matchers.some((m) => coversSubtree(m, shape))) return "covered";
  if (mw.matchers.every((m) => disjoint(literalPrefix(m.source), shape.prefix))) return "excluded";
  return "unresolved";
}

// GitLab #1658: the privileged reads this pass recognizes. Each runs with no database-side row
// layer this pass reads in front of it, so behind a confirmed gate the middleware is the only check
// it can see:
//  - a Supabase SERVICE-ROLE `.from()`/`.rpc()` chain (owner-id.ts's `isServiceRooted`), which
//    bypasses RLS;
//  - a Prisma model or raw query (`prisma.<model>.<op>()` with an op in PRISMA_QUERY_OPS, or
//    `prisma.$queryRaw…`) on a client built by `new PrismaClient(…)`;
//  - a Drizzle query (`db.<op>(…)` with an op in DRIZZLE_QUERY_OPS, or `db.query.<table>.findMany|
//    findFirst()`) on a client built by drizzle-orm's `drizzle(…)`;
//  - raw SQL through pg (`<pool>.query(…)` on `new Pool|Client(…)` from "pg") or postgres.js (a
//    tagged template or `.unsafe(…)` on the client its default export builds);
//  - a Kysely query (`db.<op>(…)` with an op in KYSELY_QUERY_OPS, or the same through
//    prisma-extension-kysely's `$kysely`) on a client whose initializer builds `new Kysely(…)` from
//    "kysely" (GitLab #1782);
//  - a Knex query (`db("<table>")`, or `db.<op>(…)` with an op in KNEX_QUERY_OPS) on a client built
//    by calling the "knex" package's export (GitLab #1782).
// A client binding is resolved to its declaration in the route file, or in the scanned module it is
// imported from (one hop; a workspace package resolves through collectPathAliases like any module).
// A call to a function the route imports from a scanned module (one hop, collectValueImports) whose
// own body runs such a read makes the route privileged too. TypeORM, Sequelize, Mongoose, mysql2,
// better-sqlite3 and other drivers, a client not resolved to its construction (a transaction
// callback's `trx`/`tx`, a client a factory returns, an alias of another client, a CommonJS
// `require(...)(...)`, a barrel re-export: `export { db } from`, `export *`), and a call through a
// namespace import or a second module are not followed, and that population is disclosed in
// M1-MWSOLE-SCOPE-00 (review 256-R1-1).
//
// GitLab #1972: the entry points are read from each library's own type declarations at the major
// version the local corpora pin (drizzle-orm 0.45.2 pg-core/mysql-core/sqlite-core db.d.ts; kysely
// 0.29.2 kysely.d.ts and query-creator.d.ts; knex 3.3.0 types/index.d.ts), so a query that starts
// another way is no longer read as "no read". Every member of a resolved client that starts a query,
// directly or as the first step of a builder that can only end in one (a CTE, a schema prefix, a
// plugin, a transaction or connection whose callback queries the client), is judged. Any other call
// on a resolved client (Drizzle `$cache`/`dialect`/`session`, Kysely `schema`/`introspection`/`fn`/
// `dynamic`/`destroy`, Knex `schema`/`migrate`/`seed`/`fn`/`ref`/`destroy`, Prisma `$connect` or a
// model's `fields`, pg `connect`) is not judged, and a route whose only data access is such a call is
// NAMED in M1-MWSOLE-SCOPE-00 as starting outside the entry points this pass recognizes
// (unjudgedClientCall), never counted among the routes that read data another way.
const PRISMA_QUERY_OPS = /^(?:findMany|findFirst|findFirstOrThrow|findUnique|findUniqueOrThrow|count|aggregate|groupBy|create|createMany|createManyAndReturn|update|updateMany|updateManyAndReturn|upsert|delete|deleteMany|findRaw|aggregateRaw)$/;
const PRISMA_RAW = /^\$(?:queryRaw|queryRawUnsafe|executeRaw|executeRawUnsafe|transaction|runCommandRaw)$/;
const DRIZZLE_QUERY_OPS = /^(?:select|selectDistinct|selectDistinctOn|insert|update|delete|execute|with|\$with|\$count|transaction|batch|refreshMaterializedView|all|get|run|values)$/;
// Kysely's query starts (each returns a builder whose execute() runs it), the QueryCreator prefixes
// that return another creator, its raw executeQuery, and transaction/connection, whose callback runs
// on the client.
const KYSELY_QUERY_OPS = /^(?:selectFrom|selectNoFrom|insertInto|updateTable|deleteFrom|replaceInto|mergeInto|executeQuery|with|withRecursive|withSchema|withPlugin|withoutPlugins|withTables|\$extendTables|\$omitTables|\$pickTables|transaction|startTransaction|connection)$/;
// Knex: the client called as a function (`db("users")`), and every member except the ones its types
// declare that start no query (the Knex interface's own non-query members and EventEmitter's).
const KNEX_NOT_QUERY = /^(?:schema|migrate|seed|fn|ref|destroy|initialize|client|config|userParams|withUserParams|isTransaction|VERSION|__knex__|on|once|off|emit|addListener|prependListener|prependOnceListener|removeListener|removeAllListeners|listeners|rawListeners|listenerCount|eventNames|setMaxListeners|getMaxListeners)$/;
// pg: `query`; postgres.js: the tagged template, `unsafe`, and `begin`/`file`, which run queries.
const POSTGRES_JS_OPS = /^(?:unsafe|begin|file)$/;
// The recognized entry points, in the deliverable's words (M1-MWSOLE-SCOPE-00).
const ENTRY_POINTS_TEXT =
  "Prisma model queries and $queryRaw, $executeRaw, $transaction and $runCommandRaw; Drizzle select, selectDistinct, selectDistinctOn, insert, update, delete, execute, with, $with, $count, transaction, batch, refreshMaterializedView, all, get, run, values and query.<table>.findMany/findFirst; Kysely selectFrom, selectNoFrom, insertInto, updateTable, deleteFrom, replaceInto, mergeInto, executeQuery, the with/withRecursive/withSchema/withPlugin prefixes, transaction, startTransaction, connection and a kysely sql template executed against the client; Knex the client called as a function and every query-builder method, raw, transaction and batchInsert; pg query; postgres.js the tagged template, unsafe, begin and file";
type ClientKind = "Prisma" | "Drizzle" | "pg" | "postgres.js" | "Kysely" | "Knex";
type ReadKind = "service-role" | ClientKind;
const READ_TEXT: Record<ReadKind, string> = {
  "service-role": "service-role read",
  Prisma: "Prisma query",
  Drizzle: "Drizzle query",
  pg: "raw SQL query (pg)",
  "postgres.js": "raw SQL query (postgres.js)",
  Kysely: "Kysely query",
  Knex: "Knex query",
};
interface PrivilegedRead {
  kind: ReadKind;
  /** The node the finding points at: the read itself, or the route's call to the helper that runs it. */
  node: ts.Node;
  /** The imported helper whose body runs the read, when the route reaches it through one. */
  via?: { name: string; path: string };
}
interface ReadContext {
  sources: ReadonlyMap<string, ts.SourceFile>;
  sourcePaths: Set<string>;
  aliases: readonly PathAlias[];
}

// Every client kind a binding initializer builds, judged from what its declaring module imports
// (review 256-R1-2). An initializer can build more than one: prisma-extension-kysely's
// `new PrismaClient().$extends(kyselyExtension({ kysely: () => new Kysely(…) }))` is both a Prisma
// client and, through `$kysely`, a Kysely one. A recognized constructor's own ARGUMENTS are not
// searched: a driver handed to a client (`drizzle(new Pool())`, a Prisma adapter's pool) is that
// client's internal, not a second client the binding exposes. `<x>.$extends(…)` also takes the kinds
// of `x` when the module declares it (`const base = new PrismaClient(); base.$extends(…)`).
function clientKinds(sf: ts.SourceFile, init: ts.Node, depth = 0): Set<ClientKind> {
  const imports = importsOf(sf);
  const from = (local: string, module: RegExp) => module.test(imports.get(local)?.module ?? "");
  const kinds = new Set<ClientKind>();
  const visit = (n: ts.Node) => {
    let kind: ClientKind | undefined;
    if (ts.isNewExpression(n)) {
      const callee = n.expression;
      if (ts.isIdentifier(callee) && callee.text === "PrismaClient") kind = "Prisma";
      else if (ts.isIdentifier(callee) && /^(?:Pool|Client)$/.test(callee.text) && from(callee.text, /^pg$/)) kind = "pg";
      else if (ts.isPropertyAccessExpression(callee) && /^(?:Pool|Client)$/.test(callee.name.text) && ts.isIdentifier(callee.expression) && from(callee.expression.text, /^pg$/)) kind = "pg";
      else if (ts.isIdentifier(callee) && imports.get(callee.text)?.name === "Kysely" && from(callee.text, /^kysely$/)) kind = "Kysely";
    } else if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
      if (n.expression.text === "drizzle" && from("drizzle", /^drizzle-orm(?:\/|$)/)) kind = "Drizzle";
      else if (from(n.expression.text, /^postgres$/) && imports.get(n.expression.text)?.name === "default") kind = "postgres.js";
      else if (from(n.expression.text, /^knex$/) && /^(?:default|knex|Knex)$/.test(imports.get(n.expression.text)?.name ?? "")) kind = "Knex";
    } else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "$extends" && ts.isIdentifier(n.expression.expression) && depth < 2) {
      const base = topLevelInitializer(sf, n.expression.expression.text) ?? variableInitializer(sf, n.expression.expression.text);
      if (base) for (const k of clientKinds(sf, base, depth + 1)) kinds.add(k);
    }
    if (kind) kinds.add(kind);
    else ts.forEachChild(n, visit);
  };
  visit(init);
  return kinds;
}

// The initializer of a top-level binding `name` in `sf`, following `export default <name>`.
function topLevelInitializer(sf: ts.SourceFile, name: string): ts.Expression | undefined {
  const decl = topLevelDeclarations(sf).get(name);
  if (decl && ts.isVariableDeclaration(decl)) return decl.initializer;
  if (name !== "default") return undefined;
  for (const s of sf.statements) if (ts.isExportAssignment(s) && !s.isExportEquals) return ts.isIdentifier(s.expression) ? topLevelInitializer(sf, s.expression.text) : s.expression;
  return undefined;
}

// The client kinds a receiver identifier in `sf` is: declared in the file, or imported from a scanned
// module that declares it (one hop). Empty when it is no client this pass resolves.
function clientOf(ctx: ReadContext, sf: ts.SourceFile, name: string, imported: ReadonlyMap<string, { path: string; name: string }>): Set<ClientKind> {
  const local = topLevelInitializer(sf, name) ?? variableInitializer(sf, name);
  if (local) return clientKinds(sf, local);
  const imp = imported.get(name);
  const target = imp ? ctx.sources.get(imp.path) : undefined;
  const init = imp && target ? topLevelInitializer(target, imp.name) : undefined;
  return init && target ? clientKinds(target, init) : new Set();
}

// The receiver identifier and the property names from it to the call: `prisma.user.findMany` ->
// ["prisma", "user", "findMany"]. Undefined for any other callee shape.
function accessPath(e: ts.Expression): [string, ...string[]] | undefined {
  const names: string[] = [];
  let cur = e;
  while (ts.isPropertyAccessExpression(cur)) {
    names.unshift(cur.name.text);
    cur = cur.expression;
  }
  return ts.isIdentifier(cur) ? [cur.text, ...names] : undefined;
}

function isClientRead(kind: ClientKind, ops: readonly string[], tagged: boolean): boolean {
  const [a = "", b = "", c = ""] = ops;
  if (kind === "Prisma") return (!tagged && ops.length === 2 && PRISMA_QUERY_OPS.test(b)) || (ops.length === 1 && PRISMA_RAW.test(a));
  if (kind === "Drizzle") return !tagged && ((ops.length === 1 && DRIZZLE_QUERY_OPS.test(a)) || (ops.length === 3 && a === "query" && /^(?:findMany|findFirst)$/.test(c)));
  if (kind === "pg") return !tagged && ops.length === 1 && a === "query";
  if (kind === "postgres.js") return tagged ? ops.length === 0 : ops.length === 1 && POSTGRES_JS_OPS.test(a);
  if (kind === "Kysely") return !tagged && ((ops.length === 1 && KYSELY_QUERY_OPS.test(a)) || (ops.length === 2 && a === "$kysely" && KYSELY_QUERY_OPS.test(b)));
  if (kind === "Knex") return !tagged && (ops.length === 0 || (ops.length === 1 && !KNEX_NOT_QUERY.test(a)));
  return false;
}

// Kysely's `sql` template (imported from "kysely") run against a client: `sql\`…\`.execute(db)`, or
// `sql.raw(…).execute(db)`, `.executeTakeFirst(db)`. The client is the argument, not the receiver.
function kyselySqlClient(sf: ts.SourceFile, n: ts.CallExpression): string | undefined {
  const callee = n.expression;
  const arg = n.arguments[0];
  if (!ts.isPropertyAccessExpression(callee) || !/^execute(?:TakeFirst(?:OrThrow)?)?$/.test(callee.name.text) || !arg || !ts.isIdentifier(arg)) return undefined;
  let receiver: ts.Expression = callee.expression;
  if (ts.isCallExpression(receiver) && ts.isPropertyAccessExpression(receiver.expression) && receiver.expression.name.text === "raw") receiver = receiver.expression.expression;
  const tag = ts.isTaggedTemplateExpression(receiver) ? receiver.tag : receiver;
  if (!ts.isIdentifier(tag)) return undefined;
  const from = importsOf(sf).get(tag.text);
  return from?.module === "kysely" && from.name === "sql" ? arg.text : undefined;
}

// The first privileged read `node` itself runs, judged from the module at `path`. `unjudged` hears
// every other call on a client this pass resolves (GitLab #1972), as an identifier-only label.
function directRead(ctx: ReadContext, path: string, sf: ts.SourceFile, node: ts.Node, unjudged?: (label: string) => void): PrivilegedRead | undefined {
  const serviceNames = collectServiceClientNames(node, sf);
  const imported = collectValueImports(sf, path, ctx.sourcePaths, [...ctx.aliases]);
  const kinds = new Map<string, Set<ClientKind>>();
  const kindsOf = (name: string): Set<ClientKind> => {
    let hit = kinds.get(name);
    if (!hit) kinds.set(name, (hit = clientOf(ctx, sf, name, imported)));
    return hit;
  };
  let hit: PrivilegedRead | undefined;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(n)) {
      const names = callChainNames(n);
      if ((names.includes("from") || names.includes("rpc")) && isServiceRooted(n, serviceNames)) hit = { kind: "service-role", node: n };
    }
    const tagged = ts.isTaggedTemplateExpression(n);
    const access = ts.isCallExpression(n) ? accessPath(n.expression) : tagged ? accessPath(n.tag) : undefined;
    if (!hit && access) {
      const [root, ...ops] = access;
      const kinds = kindsOf(root);
      const kind = [...kinds].find((k) => isClientRead(k, ops, tagged));
      if (kind) hit = { kind, node: n };
      else if (kinds.size > 0 && unjudged) unjudged(tagged ? `${root}\`…\`` : [root, ...ops].join("."));
    }
    if (!hit && ts.isCallExpression(n)) {
      const client = kyselySqlClient(sf, n);
      if (client !== undefined && kindsOf(client).has("Kysely")) hit = { kind: "Kysely", node: n };
    }
    if (!hit) ts.forEachChild(n, visit);
  };
  visit(node);
  return hit;
}

// The route's first privileged read: in the file itself, or in the body of a function it calls
// that it imports from a scanned module (one hop).
// `unjudged`: when there is none, the first other call on a resolved client found the same way
// (GitLab #1972), so the route is named rather than counted as reading data another way.
function privilegedRead(ctx: ReadContext, path: string, sf: ts.SourceFile): { read?: PrivilegedRead; unjudged?: string } {
  let unjudged: string | undefined;
  const note = (label: string) => (unjudged ??= label);
  const direct = directRead(ctx, path, sf, sf, note);
  if (direct) return { read: direct };
  const imported = collectValueImports(sf, path, ctx.sourcePaths, [...ctx.aliases]);
  let hit: PrivilegedRead | undefined;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression)) {
      const imp = imported.get(n.expression.text);
      const target = imp ? ctx.sources.get(imp.path) : undefined;
      const decl = imp && target ? topLevelDeclarations(target).get(imp.name) : undefined;
      const body = decl && ts.isVariableDeclaration(decl) ? decl.initializer && unwrap(decl.initializer) : decl;
      if (imp && target && body && (ts.isFunctionDeclaration(body) || ts.isArrowFunction(body) || ts.isFunctionExpression(body))) {
        const read = directRead(ctx, imp.path, target, body, (label) => note(`${label} through ${redactedSourceText(n.expression, sf, 80)} (${imp.path})`));
        if (read) hit = { kind: read.kind, node: n, via: { name: n.expression.text, path: imp.path } };
      }
    }
    if (!hit) ts.forEachChild(n, visit);
  };
  visit(sf);
  return hit ? { read: hit } : { unjudged };
}

function isClientModule(sf: ts.SourceFile): boolean {
  const first = sf.statements[0];
  return first !== undefined && ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression) && first.expression.text === "use client";
}

const isFunctionLike = (n: ts.Node): n is ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration => ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n);

function topLevelDeclarations(sf: ts.SourceFile): Map<string, ts.Node> {
  const declared = new Map<string, ts.Node>();
  for (const s of sf.statements) {
    if ((ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s)) && s.name) declared.set(s.name.text, s);
    if (ts.isVariableStatement(s)) for (const d of s.declarationList.declarations) if (ts.isIdentifier(d.name)) declared.set(d.name.text, d);
  }
  return declared;
}

// GitLab #1701: the code a request runs. Each exported value of the route module (a page's default
// export, a route handler, getServerSideProps, a CommonJS `module.exports`), an exported local name
// read through to its declaration, and every top-level function those pass along as a VALUE
// (`export default withSession(handler)`). A local function they CALL is a helper, judged by
// GateResolver. Code nothing exports (FN5c's `neverCalled`) is not here. A module with no export
// this pass reads is read whole.
function routeRoots(sf: ts.SourceFile): ts.Node[] {
  const declared = topLevelDeclarations(sf);
  const byName = (e: ts.Expression): ts.Node => (ts.isIdentifier(e) ? (declared.get(e.text) ?? e) : e);
  const roots = new Set<ts.Node>();
  for (const s of sf.statements) {
    if ((ts.isFunctionDeclaration(s) || ts.isVariableStatement(s) || ts.isClassDeclaration(s)) && isExported(s)) roots.add(s);
    else if (ts.isExportAssignment(s)) roots.add(byName(s.expression));
    else if (ts.isExportDeclaration(s) && !s.moduleSpecifier && s.exportClause && ts.isNamedExports(s.exportClause)) {
      for (const el of s.exportClause.elements) {
        const d = declared.get((el.propertyName ?? el.name).text);
        if (d) roots.add(d);
      }
    } else if (ts.isExpressionStatement(s) && ts.isBinaryExpression(s.expression) && s.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken && /^(?:module\.exports|exports)\b/.test(s.expression.left.getText(sf))) roots.add(byName(s.expression.right));
  }
  if (roots.size === 0) return [sf];
  const queue = [...roots];
  while (queue.length) {
    const visit = (n: ts.Node) => {
      if (ts.isIdentifier(n) && !(ts.isCallExpression(n.parent) && n.parent.expression === n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)) {
        const d = declared.get(n.text);
        if (d && !roots.has(d)) {
          roots.add(d);
          queue.push(d);
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(queue.pop() as ts.Node);
  }
  return [...roots];
}

// The parameters of the function a request enters: the root itself, its initializer, or a function
// handed to the wrapper it calls (`withAuth(async (req) => …)`). A nested callback's parameter is
// data, not request input (`rows.filter((r) => r.owner === process.env.ADMIN_ID)`).
function entryParams(root: ts.Node): Set<string> {
  const out = new Set<string>();
  const add = (fn: ts.Node) => {
    if (isFunctionLike(fn)) for (const p of fn.parameters) for (const n of boundNames(p.name)) out.add(n);
  };
  const fromExpr = (e: ts.Node | undefined) => {
    if (!e) return;
    const x = ts.isExpression(e) ? unwrap(e) : e;
    add(x);
    if (ts.isCallExpression(x)) for (const a of x.arguments) add(unwrap(a));
  };
  if (ts.isVariableDeclaration(root)) fromExpr(root.initializer);
  else if (ts.isVariableStatement(root)) for (const d of root.declarationList.declarations) fromExpr(d.initializer);
  else fromExpr(root);
  return out;
}

// Whether `e` carries a value of the given origin: an environment read (`process.env.NAME`, never a
// `NEXT_PUBLIC_*` value, which every visitor holds: 355-S1-2, 355-R1-3), or request input (an entry
// parameter, or next/headers' `headers()`/`cookies()`), following a variable to its initializer.
// This is the PARITY judgement's reader (routeAuthenticates): it reads the forms main's reader read.
// The environment objects and destructured names GitLab #2204 added are read only by the strict
// judgement (SecretJudge), under its own rule.
function derives(sf: ts.SourceFile, e: ts.Node, origin: "env" | "input", params: ReadonlySet<string>, depth = 0): boolean {
  if (depth > 4) return false;
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit) return;
    const envName = origin === "env" && ts.isExpression(n) ? envReadName(n) : undefined;
    if (envName !== undefined) {
      hit = !PUBLIC_ENV.test(envName);
      return;
    }
    if (origin === "input" && ts.isCallExpression(n) && ts.isIdentifier(n.expression) && /^(?:headers|cookies)$/.test(n.expression.text)) hit = true;
    else if (ts.isIdentifier(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n)) {
      if (origin === "input" && params.has(n.text)) hit = true;
      else {
        const init = variableInitializer(sf, n.text);
        if (init && derives(sf, init, origin, params, depth + 1)) hit = true;
      }
    }
    if (!hit) ts.forEachChild(n, visit);
  };
  visit(e);
  return hit;
}

const PUBLIC_ENV = /^NEXT_PUBLIC_/;

// GitLab #2204: the environment object of T3 Env (`export const env = createEnv({ … })`), whose every
// member is a validated environment value.
const ENV_OBJECT_LIBRARY = /^@t3-oss\/env-(?:nextjs|core|nuxt)$/;

// MR !355 review 355-S1-3, round 3 (355-R2-1): whether a comparison's outcome can deny the request or
// decides what the code returns, inside `root` (a route's entry or a helper's body). It does when it
// is returned (or is a concise arrow body), passed to `assert`/`invariant`, the condition of an `if`
// that denies (branchDenies), the condition of a `?:` whose two results differ and which itself
// decides, or the value of a local (declared or assigned: `valid = timingSafeEqual(…)` in a `try`)
// whose read decides. It climbs parentheses, `await`, `!` and `&&`; `a || b` only where the other
// side is also a comparison (key rotation: `k === A || k === B`) or denies (`ok || deny()`), and
// any `||` inside an `if` condition, where either side runs the branch; never `??`.
// `console.log(a === b)`, a local never read and `return a === b || true` decide nothing.
// This is the parity judgement's test, for the comparisons main's reader saw (GitLab #2284 tracks its
// `cond && h !== s`); a comparison reached through #2204's readers is judged by SecretJudge.
const DECIDES_DEPTH = 3;
function decides(n: ts.Expression, root: ts.Node, depth = 0, entry = false): boolean {
  if (depth > DECIDES_DEPTH) return false;
  let x: ts.Node = n;
  let through = false;
  for (;;) {
    const p = x.parent;
    if (ts.isParenthesizedExpression(p) || ts.isAwaitExpression(p) || ts.isAsExpression(p) || ts.isNonNullExpression(p) || (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken)) x = p;
    else if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) x = p;
    else if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.BarBarToken) {
      const other = p.left === x ? p.right : p.left;
      if (p.left === x && deniesExpression(other, root)) return true;
      if (!comparisonLike(other)) through = true;
      x = p;
    } else break;
  }
  const p = x.parent;
  if (ts.isIfStatement(p) && p.expression === x) return branchDenies(p, root, entry);
  if (through) return false;
  if (ts.isReturnStatement(p) || (ts.isArrowFunction(p) && p.body === x)) return true;
  if (ts.isCallExpression(p) && p.arguments[0] === x && /^(?:assert|assert\.ok|assert\.strict|invariant)$/.test(p.expression.getText())) return true;
  if (ts.isConditionalExpression(p) && p.condition === x) return !sameValue(p.whenTrue, p.whenFalse) && decides(p, root, depth + 1, entry);
  const local = ts.isVariableDeclaration(p) && p.initializer === x && ts.isIdentifier(p.name) ? p.name
    : ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.right === x && ts.isIdentifier(p.left) ? p.left : undefined;
  if (local === undefined) return false;
  let decided = false;
  const visit = (m: ts.Node): void => {
    if (decided) return;
    const written = ts.isBinaryExpression(m.parent) && m.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && m.parent.left === m;
    if (ts.isIdentifier(m) && m !== local && m.text === local.text && !written && !ts.isVariableDeclaration(m.parent) && !(ts.isPropertyAccessExpression(m.parent) && m.parent.name === m)) decided = decides(m, root, depth + 1, entry);
    else ts.forEachChild(m, visit);
  };
  visit(root);
  return decided;
}

// A comparison of the kind decides() credits, as an operand of `||` (key rotation).
function comparisonLike(e0: ts.Expression): boolean {
  const e = strip(e0);
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) return comparisonLike(e.operand);
  if (ts.isBinaryExpression(e) && EQUALITY.has(e.operatorToken.kind)) return true;
  if (ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.BarBarToken || e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)) return comparisonLike(e.left) && comparisonLike(e.right);
  return ts.isCallExpression(e) && /(?:^|\.)timingSafeEqual$/.test(e.expression.getText());
}

// An expression that denies when it runs: a deny call (redirect, notFound, ...), or a function called
// on the spot whose body throws (`(() => { throw … })()`), neither inside a swallowing `try`.
function deniesExpression(e0: ts.Expression, root: ts.Node): boolean {
  const e = strip(e0);
  if (!ts.isCallExpression(e)) return false;
  const callee = strip(e.expression);
  if (ts.isIdentifier(callee) && DENY_CALL.test(callee.text)) return !swallowed(e, root);
  return (ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) && escapes(callee.body, root);
}
const DENY_CALL = /^(?:redirect|permanentRedirect|notFound|forbidden|unauthorized)$/;

// Whether a throw or deny call at `n` is caught by an enclosing `try` (inside `root`) whose `catch`
// does not throw again: a swallowed throw denies nothing (355-S1-3).
function swallowed(n: ts.Node, root: ts.Node): boolean {
  for (let c: ts.Node = n; c !== root && !ts.isSourceFile(c); c = c.parent) {
    const p = c.parent;
    if (ts.isTryStatement(p) && p.tryBlock === c && p.catchClause && !escapes(p.catchClause.block, root)) return true;
    if (isFunctionLike(p) && p !== root) return false;
  }
  return false;
}

// Whether `body` throws or calls a deny that leaves it (not swallowed), outside nested functions.
function escapes(body: ts.Node, root: ts.Node): boolean {
  let found = false;
  const visit = (m: ts.Node): void => {
    if (found || (m !== body && isFunctionLike(m))) return;
    if ((ts.isThrowStatement(m) || (ts.isCallExpression(m) && ts.isIdentifier(m.expression) && DENY_CALL.test(m.expression.text))) && !swallowed(m, root)) found = true;
    else ts.forEachChild(m, visit);
  };
  visit(body);
  return found;
}

// Two results that are the same value: equal after parentheses, `await` and casts, as source; two
// literals by their value. Conservative: unknown results that differ as text count as different.
function sameValue(a: ts.Expression | undefined, b: ts.Expression | undefined): boolean {
  if (a === undefined || b === undefined) return a === b;
  const x = strip(unwrapAwait(a));
  const y = strip(unwrapAwait(b));
  const lit = (e: ts.Expression) => (e.kind === ts.SyntaxKind.TrueKeyword ? "true" : e.kind === ts.SyntaxKind.FalseKeyword ? "false" : e.kind === ts.SyntaxKind.NullKeyword ? "null" : ts.isIdentifier(e) && e.text === "undefined" ? "undefined" : ts.isNumericLiteral(e) ? `n:${Number(e.text)}` : ts.isStringLiteralLike(e) ? `s:${e.text}` : undefined);
  const lx = lit(x);
  const ly = lit(y);
  if (lx !== undefined || ly !== undefined) return lx === ly;
  return x.getText() === y.getText();
}
const unwrapAwait = (e: ts.Expression): ts.Expression => (ts.isAwaitExpression(e) ? unwrapAwait(e.expression) : ts.isParenthesizedExpression(e) ? unwrapAwait(e.expression) : e);

// An `if` that decides: one of its branches throws or calls a deny that leaves the code (not caught
// by a swallowing `try`), or returns a value other than what the other path returns. The other path
// is the `else` branch, or the code after the `if`: its next `return`, or, when the function falls off
// its end, no value, which decides nothing (a helper with no final `return` is not credited; 355-S1-3).
// `entry`: the `if` is in the route's own code (not a helper), where any early return denies.
function branchDenies(stmt: ts.IfStatement, root: ts.Node, entry = false): boolean {
  const returned = (branch: ts.Statement): { found: boolean; value?: ts.Expression } => {
    let r: ts.ReturnStatement | undefined;
    const visit = (m: ts.Node): void => {
      if (r !== undefined || isFunctionLike(m)) return;
      if (ts.isReturnStatement(m)) r = m;
      else ts.forEachChild(m, visit);
    };
    visit(branch);
    return r === undefined ? { found: false } : { found: true, value: r.expression };
  };
  const after = (): { found: boolean; value?: ts.Expression } => {
    for (let s: ts.Node = stmt; !ts.isSourceFile(s) && s !== root; s = s.parent) {
      if (isFunctionLike(s.parent)) return { found: false };
      const block = s.parent;
      if (!ts.isBlock(block) && !ts.isSourceFile(block)) continue;
      for (const next of block.statements.slice(block.statements.indexOf(s as ts.Statement) + 1)) {
        if (ts.isThrowStatement(next)) return { found: false };
        const r = returned(next);
        if (r.found) return r;
      }
    }
    return { found: false };
  };
  const decidesFrom = (branch: ts.Statement | undefined, other: () => { found: boolean; value?: ts.Expression }): boolean => {
    if (branch === undefined) return false;
    if (escapes(branch, root)) return true;
    const mine = returned(branch);
    if (!mine.found) return false;
    // In the route's own code a return ends the request before the code after it: a Pages Router
    // `return res.status(401).end()` with no final `return` denies (calibration N-CRON-SECRET).
    if (entry) return true;
    const theirs = other();
    return theirs.found && !sameValue(mine.value, theirs.value);
  };
  const elseOrAfter = (branch: ts.Statement | undefined) => () => (branch !== undefined ? returned(branch) : after());
  return decidesFrom(stmt.thenStatement, elseOrAfter(stmt.elseStatement)) || decidesFrom(stmt.elseStatement, elseOrAfter(stmt.thenStatement));
}

// The initializer of the one variable `name` declares in the module (any scope), else undefined.
function variableInitializer(sf: ts.SourceFile, name: string): ts.Expression | undefined {
  const found: ts.VariableDeclaration[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && boundNames(n.name).includes(name)) found.push(n);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return found.length === 1 ? found[0]?.initializer : undefined;
}

const EQUALITY = new Set([ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken]);
// A shared secret from the environment compared against request input, with the outcome used: a
// cron bearer check (`auth !== \`Bearer ${process.env.CRON_SECRET}\``) or a webhook HMAC passed to
// `timingSafeEqual`. Reading the secret (FN5e), or sending a key outbound (R1, R2), is not one.
// `inputs` are the names that hold request input: a route's entry parameters, or, in a helper, only
// the parameters its call site bound to request input (GitLab #2279). Every comparison must decide
// (355-S1-3). The parity judgement: a comparison through an application compare helper, an
// environment object or a wrapper's returned handler (GitLab #2204) is SecretJudge's.
function comparesSecret(sf: ts.SourceFile, root: ts.Node, inputs: ReadonlySet<string> = entryParams(root), entry = false): boolean {
  const from = (e: ts.Node, origin: "env" | "input") => derives(sf, e, origin, inputs);
  const pair = (a: ts.Node | undefined, b: ts.Node | undefined) => a !== undefined && b !== undefined && ((from(a, "env") && from(b, "input")) || (from(b, "env") && from(a, "input")));
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if (ts.isBinaryExpression(n) && EQUALITY.has(n.operatorToken.kind) && decides(n, root, 0, entry) && pair(n.left, n.right)) hit = true;
    else if (ts.isCallExpression(n) && n.arguments.length === 2 && /(?:^|\.)timingSafeEqual$/.test(n.expression.getText(sf)) && decides(n, root, 0, entry) && pair(n.arguments[0], n.arguments[1])) hit = true;
    if (!hit) ts.forEachChild(n, visit);
  };
  visit(root);
  return hit;
}

// `export const GET = withAuth(…)`: the module exports the result, which resultIsConsumed (reads within
// the action) does not count.
function isExportedInitializer(call: ts.CallExpression): boolean {
  const value = ts.isAwaitExpression(call.parent) ? call.parent : call;
  const decl = value.parent;
  return ts.isVariableDeclaration(decl) && decl.initializer === value && ts.isVariableDeclarationList(decl.parent) && ts.isVariableStatement(decl.parent.parent) && isExported(decl.parent.parent);
}

// MR !179 fix round 1: what a name the scanned tree declares IS, read through the bindings an app
// puts between a route and its session library. A plain function (`function getUser`, `const f = () =>`)
// is a BODY. So is React's `cache(fn)`, which memoizes fn per request. next-auth v5's
// `export const { auth } = NextAuth(…)` is the LIBRARY's `auth`, as is a bound method
// (`supabase.auth.getUser.bind(supabase.auth)`), an alias of a package import, and a re-export of
// either (`export { auth } from`, `const auth = cache(uncachedAuth); export { auth }`). Anything else
// (a factory's return value, `export *`, a class, a chain past BINDING_HOPS) is UNREAD.
// An unread binding keeps the innermost name it was read to (`usersRepo.getUser` -> `getUser`), which
// the name fallback judges instead of the name the route calls. An INSTANCE is a value a library
// built (`new Lucia()`, `betterAuth({…})`, `new Stripe(key)`, a library's namespace import): its
// members are the library's, but calling it by name proves nothing.
// GitLab #1968: a library binding carries the package it came from (`module`) and the member path
// from that package's export (`member`: `["auth"]` for Clerk's `auth`, `["userManagement", "getUser"]`
// for `workos.userManagement.getUser`), and an instance carries its package, so a session-like call
// is credited as a session read only when (package, member path) is a known session API
// (SESSION_APIS). GitLab #2202: a chain through an `.auth` member belongs to the package that built
// the value it is read from (authOwner): Supabase's client or a NextAuth() instance; any other root
// (`usersRepo.auth`, firebase-admin's `admin.auth()`) is the app's or another package's, judged by name.
type Binding = { kind: "body"; path: string; node: ts.Node } | { kind: "library"; name: string; module: string; member: string[] } | { kind: "instance"; module: string } | { kind: "unread"; name?: string };
const UNREAD: Binding = { kind: "unread" };
const BINDING_HOPS = 6;
const AUTH_OWNER = /^(?:@supabase\/|next-auth(?:\/|$))/;

// GitLab #1968: the session reads and verifiers credited without disclosure, by package and member
// path. Every other library or instance member with a session-like name (an admin SDK's
// `users.getUser(id)`, a data SDK's `getUser`) clears a route only by its name, and is disclosed.
const SESSION_APIS: { module: RegExp; member: RegExp }[] = [
  { module: /^next-auth(?:\/|$)/, member: /^(?:getServerSession|unstable_getServerSession|getSession|auth)$/ },
  { module: /^@clerk\//, member: /^(?:auth|currentUser|getAuth)$/ },
  { module: /^better-auth(?:\/|$)/, member: /^api\.getSession$/ },
  { module: /^iron-session(?:\/|$)/, member: /^(?:getIronSession|getServerActionIronSession)$/ },
  { module: /^lucia(?:\/|$)/, member: /^validateSession$/ },
  { module: /^@auth0\//, member: /^getSession$/ },
  { module: /^@workos-inc\/authkit-nextjs$/, member: /^withAuth$/ },
  { module: /^jsonwebtoken$/, member: /^verify$/ },
  { module: /^jose$/, member: /^jwtVerify$/ },
  { module: /^stripe$/, member: /^webhooks\.constructEvent$/ },
  { module: /^@supabase\//, member: /^auth\.(?:getUser|getClaims)$/ },
];
// GitLab #2283 (operator ruling 2026-11-27): a session read that, on the server, returns what the
// cookie holds without asking the auth server. Supabase's `auth.getSession()` is one (Supabase's docs
// say to use getUser or getClaims on the server), so a forged or stale cookie passes. It is the package's own member, so it is not
// disclosed by name either: it clears nothing, and a route whose only check it is reports. A
// GoTrueClient of @supabase/auth-js is the auth client itself, so its `getSession` is the same read.
const UNVERIFIED_SESSION_APIS: { module: RegExp; member: RegExp }[] = [
  { module: /^@supabase\//, member: /^auth\.getSession$/ },
  { module: /^@supabase\/(?:auth-js|gotrue-js)$/, member: /^getSession$/ },
];
// The same lists, in the deliverable's words (M1-MWSOLE-SCOPE-00).
const SESSION_APIS_TEXT =
  "next-auth getServerSession, getSession and auth; Clerk auth, currentUser and getAuth; better-auth api.getSession; iron-session getIronSession; Lucia validateSession; Auth0 getSession; WorkOS AuthKit withAuth; jsonwebtoken verify; jose jwtVerify; Stripe webhooks.constructEvent; auth on a NextAuth() instance; and Supabase auth.getUser and auth.getClaims on a client a Supabase package builds, directly or in an application function whose every return builds one";
const UNVERIFIED_SESSION_APIS_TEXT =
  "Supabase auth.getSession is not a check: on the server it returns the session from the cookie without verifying it with Supabase Auth, so a forged or stale cookie passes. A getSession this pass traces to a client a Supabase package builds (directly; through a const alias or destructuring of the client or of its auth, in the function, the module or an import; through application functions that return the client; or through a helper parameter the route passes such a client), or to a GoTrueClient of @supabase/auth-js, clears no route, and a route whose only check it is is reported, with that call named in its finding (GitLab #2283). A getSession call this pass does not trace that way (on a client built in a module it does not read, through a let alias, or from a factory that can return another object, for example) clears a route only by its name and is listed in this row like any other such call; a Supabase auth.getSession listed there is not a check either, so confirm by hand that each such route verifies its caller with auth.getUser or auth.getClaims.";
type SessionApi = "verified" | "cookie" | undefined;
function sessionApi(module: string, member: readonly string[]): SessionApi {
  const path = member.join(".");
  const listed = (apis: { module: RegExp; member: RegExp }[]) => apis.some((api) => api.module.test(module) && api.member.test(path));
  return listed(UNVERIFIED_SESSION_APIS) ? "cookie" : listed(SESSION_APIS) ? "verified" : undefined;
}

// GitLab #1788: a non-relative import the scan does not resolve to a file is the LIBRARY it names
// only when a package.json at or above the importing file declares that package with a registry
// version (registrySpec) and no package.json in the tree carries that name. Anything else (a
// workspace package, `workspace:*`, a path alias that resolves to nothing) is the app's own code,
// and a session-like name on the app's own code is not a check this pass confirmed.
class LibraryPackages {
  private readonly members = new Set<string>();
  private readonly declaredMemo = new Map<string, ReadonlyMap<string, unknown>>();
  constructor(private readonly files: ReadonlyMap<string, SourceInput>) {
    for (const [path, file] of files) {
      if (!/(?:^|\/)package\.json$/.test(path) || /(?:^|\/)node_modules\//.test(path)) continue;
      const name = parseJsonObject(file.text)?.name;
      if (typeof name === "string") this.members.add(name);
    }
  }

  isLibrary(fromPath: string, module: string): boolean {
    if (module.startsWith("node:")) return true;
    if (module.startsWith(".") || module.startsWith("/")) return false;
    const pkg = packageOf(module);
    return !this.members.has(pkg) && registrySpec(this.declared(fromPath.slice(0, fromPath.lastIndexOf("/") + 1)).get(pkg));
  }

  // Every dependency a package.json at or above `dir` declares, the nearest declaration winning.
  private declared(dir: string): ReadonlyMap<string, unknown> {
    const memo = this.declaredMemo.get(dir);
    if (memo) return memo;
    const out = new Map(dir === "" ? [] : this.declared(dir.slice(0, dir.slice(0, -1).lastIndexOf("/") + 1)));
    const pkg = parseJsonObject(this.files.get(`${dir}package.json`)?.text ?? "");
    for (const key of ["optionalDependencies", "peerDependencies", "devDependencies", "dependencies"]) {
      const block = pkg?.[key];
      if (block && typeof block === "object") for (const [name, spec] of Object.entries(block as Record<string, unknown>)) out.set(name, spec);
    }
    this.declaredMemo.set(dir, out);
    return out;
  }
}

function packageImport(sf: ts.SourceFile, local: string): { module: string; name: string } | undefined {
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier) || !s.importClause || s.importClause.isTypeOnly) continue;
    const module = s.moduleSpecifier.text;
    const clause = s.importClause;
    if (clause.name?.text === local) return { module, name: "default" };
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings) && clause.namedBindings.name.text === local) return { module, name: "*" };
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) if (!el.isTypeOnly && el.name.text === local) return { module, name: (el.propertyName ?? el.name).text };
    }
  }
  return undefined;
}

const unwrapValue = (e: ts.Expression): ts.Expression =>
  ts.isAwaitExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e) ? unwrapValue(e.expression) : e;

// `cache(fn)` or `React.cache(fn)`, with `cache`/`React` imported from react.
function isReactCache(sf: ts.SourceFile, callee: ts.Expression): boolean {
  if (ts.isIdentifier(callee)) {
    const from = packageImport(sf, callee.text);
    return from?.module === "react" && from.name === "cache";
  }
  if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== "cache" || !ts.isIdentifier(callee.expression)) return false;
  const from = packageImport(sf, callee.expression.text);
  return from?.module === "react" && (from.name === "default" || from.name === "*");
}

// next/cache's `unstable_cache(fn, keys?, options?)`.
function isNextUnstableCache(sf: ts.SourceFile, callee: ts.Expression): boolean {
  if (!ts.isIdentifier(callee)) return false;
  const from = packageImport(sf, callee.text);
  return from?.module === "next/cache" && from.name === "unstable_cache";
}

// `NextAuth(...)` imported from next-auth, or a module-level const bound to one (`const r = NextAuth(...)`).
function isNextAuthValue(sf: ts.SourceFile, expr: ts.Expression): boolean {
  const e = unwrapValue(expr);
  if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) return /^next-auth(?:\/|$)/.test(packageImport(sf, e.expression.text)?.module ?? "");
  if (!ts.isIdentifier(e)) return false;
  const decl = topLevelDeclarations(sf).get(e.text);
  return decl !== undefined && ts.isVariableDeclaration(decl) && decl.initializer !== undefined && !ts.isIdentifier(unwrapValue(decl.initializer)) && isNextAuthValue(sf, decl.initializer);
}

// GitLab #2202: the declaration an identifier reads inside a function: a `const`/`let`/`var` of an
// enclosing block, or a parameter (no initializer: its value is the caller's). Undefined when the name
// is declared at module level or not at all, which BindingReader.bindingIn reads instead.
function localDeclaration(id: ts.Identifier): { initializer?: ts.Expression } | undefined {
  for (let n: ts.Node = id.parent; !ts.isSourceFile(n); n = n.parent) {
    if (isFunctionLike(n) && n.parameters.some((p) => boundNames(p.name).includes(id.text))) return {};
    if (!ts.isBlock(n) && !ts.isCaseClause(n) && !ts.isDefaultClause(n)) continue;
    for (const s of n.statements) {
      if (!ts.isVariableStatement(s)) continue;
      for (const d of s.declarationList.declarations) {
        if (ts.isIdentifier(d.name) ? d.name.text === id.text : boundNames(d.name).includes(id.text)) return ts.isIdentifier(d.name) ? { initializer: d.initializer } : {};
      }
    }
  }
  return undefined;
}

// GitLab #2283: the property path a binding pattern takes to `name` (`{ auth: { getSession: gs } }`
// gives `["auth", "getSession"]` for `gs`, a plain identifier `[]`); undefined when the pattern does
// not bind `name`, null when it binds it in a shape this pass does not follow (a rest element, an
// array pattern, a computed key or a default value, which may be what the name holds).
function bindingPath(pattern: ts.BindingName, name: string): string[] | null | undefined {
  if (ts.isIdentifier(pattern)) return pattern.text === name ? [] : undefined;
  if (ts.isArrayBindingPattern(pattern)) return boundNames(pattern).includes(name) ? null : undefined;
  for (const el of pattern.elements) {
    const below = bindingPath(el.name, name);
    if (below === undefined) continue;
    const key = el.propertyName === undefined ? (ts.isIdentifier(el.name) ? el.name.text : undefined) : ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName) ? el.propertyName.text : undefined;
    return below === null || key === undefined || el.dotDotDotToken !== undefined || el.initializer !== undefined ? null : [key, ...below];
  }
  return undefined;
}

// GitLab #2283: what an identifier reads inside a function (declarationOf's scoped lookup), keeping a
// destructuring's path: a plain parameter, a `const` with its initializer and path, or anything else
// (`let`, `var`, a catch or loop binding, a shape bindingPath does not follow). Undefined for a
// module-level declaration or import, which BindingReader.moduleConst reads.
function aliasOf(id: ts.Identifier): { kind: "param"; param: ts.ParameterDeclaration } | { kind: "const"; initializer: ts.Expression; prefix: string[] } | { kind: "other" } | undefined {
  const d = declarationOf(id);
  if (d === undefined || d.kind === "import" || (d.kind === "var" && ts.isSourceFile(d.scope))) return undefined;
  if (d.kind === "param") return ts.isParameter(d.node) && ts.isIdentifier(d.node.name) ? { kind: "param", param: d.node } : { kind: "other" };
  if (d.kind !== "var") return { kind: "other" };
  const prefix = bindingPath(d.decl.name, id.text);
  const isConst = ts.isVariableDeclarationList(d.decl.parent) && (d.decl.parent.flags & ts.NodeFlags.Const) !== 0;
  return prefix && d.decl.initializer && isConst ? { kind: "const", initializer: d.decl.initializer, prefix } : { kind: "other" };
}

// A member access's key: `a.b` and `a?.b` give "b", `a["b"]` and `a?.["b"]` give "b"; undefined otherwise.
function memberKey(e: ts.Expression): string | undefined {
  if (ts.isPropertyAccessExpression(e)) return e.name.text;
  return ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression) ? e.argumentExpression.text : undefined;
}

const isNullish = (e: ts.Expression): boolean => {
  const v = unwrapValue(e);
  return v.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(v) && v.text === "undefined");
};

// What a function returns: its concise body, or every `return` outside its nested functions (a bare
// `return;` as undefined).
function returnedExpressions(fn: ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration): (ts.Expression | undefined)[] {
  if (fn.body === undefined) return [];
  if (!ts.isBlock(fn.body)) return [fn.body];
  const out: (ts.Expression | undefined)[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isReturnStatement(n)) out.push(n.expression);
    else if (!isFunctionLike(n) && !ts.isClassLike(n)) ts.forEachChild(n, visit);
  };
  ts.forEachChild(fn.body, visit);
  return out;
}

export class BindingReader {
  private readonly memo = new Map<string, Binding>();
  constructor(
    private readonly sources: Map<string, ts.SourceFile>,
    private readonly sourcePaths: Set<string>,
    private readonly aliases: PathAlias[],
    private readonly packages: Pick<LibraryPackages, "isLibrary">,
  ) {}

  /** Whether a member call's callee is a known session API of the library it belongs to (GitLab #1968), and whether that API verifies the session (GitLab #2283). */
  memberSessionApi(path: string, member: ts.PropertyAccessExpression): SessionApi {
    const sf = this.sources.get(path);
    const lib = sf === undefined ? undefined : this.memberLibrary(path, sf, member, BINDING_HOPS);
    return lib === undefined ? undefined : sessionApi(lib.module, lib.member);
  }

  // The package a member belongs to and its path from that package's export: through `.auth` on a
  // value Supabase or NextAuth() built (`supabase.auth.getUser`, `nextAuth.auth`: authOwner), or from a
  // root that is a next-auth instance, a library import, or a value a library built (`lucia` from
  // `new Lucia()`, `auth` from `betterAuth()`). Undefined for any other root (`usersRepo`, an app class,
  // a workspace package, a request object), which is the app's own (GitLab #1788).
  private memberLibrary(path: string, sf: ts.SourceFile, member: ts.PropertyAccessExpression, hops: number): { module: string; member: string[] } | undefined {
    const names: string[] = [];
    let e: ts.Expression = member;
    while (ts.isPropertyAccessExpression(e)) {
      const owner = e.name.text === "auth" ? this.authOwner(path, sf, e.expression) : undefined;
      if (owner !== undefined) return { module: owner, member: ["auth", ...names] };
      names.unshift(e.name.text);
      e = unwrapValue(e.expression);
    }
    if (!ts.isIdentifier(e)) return undefined;
    if (isNextAuthValue(sf, e)) return { module: "next-auth", member: names };
    const root = this.bindingIn(path, e.text, hops - 1);
    if (root.kind === "library") return { module: root.module, member: [...root.member, ...names] };
    return root.kind === "instance" ? { module: root.module, member: names } : undefined;
  }

  // GitLab #2202: the package whose value an `.auth` member is read from, when that package is
  // Supabase or next-auth: a Supabase client (`createServerClient(…)`, `createRouteHandlerClient(…)`,
  // `createClient(…)` of @supabase/*) or a NextAuth() instance, read directly, through a variable
  // (module-level or local to the function), or as the call of an application function every
  // `return` of which builds a Supabase client itself (one hop). Undefined for anything else.
  // Names are read through `read` (memoized, a full hop budget, a cycle reads as unread), so an
  // `.auth` chain deep in a binding chain is judged the same as one in the route.
  // `appHops` and `nullable` widen the reading for GitLab #2283's refusal only (supabaseMember): more
  // application functions deep, and a `return null`/`undefined` beside the client's returns (calling
  // `.auth` on it throws, so every call that runs is on the client). A credit never uses them.
  private authOwner(path: string, sf: ts.SourceFile, expr: ts.Expression, depth = 0, appHops = 1, nullable = false): string | undefined {
    if (depth > BINDING_HOPS) return undefined;
    const e = unwrapValue(expr);
    if (ts.isIdentifier(e)) {
      if (isNextAuthValue(sf, e)) return "next-auth";
      const local = localDeclaration(e);
      if (local !== undefined) return local.initializer ? this.authOwner(path, sf, local.initializer, depth + 1, appHops, nullable) : undefined;
      const b = this.read(path, e.text);
      return b.kind === "instance" && AUTH_OWNER.test(b.module) ? b.module : undefined;
    }
    if (!ts.isCallExpression(e) && !ts.isNewExpression(e)) return undefined;
    const callee = unwrapValue(e.expression);
    if (!ts.isIdentifier(callee) || localDeclaration(callee) !== undefined) return undefined;
    const fn = this.read(path, callee.text);
    if (fn.kind === "library") return AUTH_OWNER.test(fn.module) ? fn.module : undefined;
    if (appHops <= 0 || fn.kind !== "body" || !isFunctionLike(fn.node)) return undefined;
    const fsf = this.sources.get(fn.path);
    const returned = returnedExpressions(fn.node).filter((r) => !(nullable && r !== undefined && isNullish(r)));
    if (fsf === undefined || returned.length === 0) return undefined;
    const owners = new Set(returned.map((r) => (r === undefined ? undefined : this.authOwner(fn.path, fsf, r, depth + 1, appHops - 1, nullable))));
    const [only] = owners;
    return owners.size === 1 && only !== undefined && /^@supabase\//.test(only) ? only : undefined;
  }

  // GitLab #2283: whether `expr` is the member path `target` read from a client a Supabase package
  // builds (`["auth", "getSession"]` for a callee, `[]` for the client itself), followed through what
  // memberLibrary does not read: a `const` alias or destructuring (in the function, at module level,
  // or imported, renamed or re-exported), a string-literal element access, optional chaining, `.bind`,
  // application functions up to BINDING_HOPS deep that return the client or nothing, and a helper
  // parameter the caller passes such a client (`clientParams`). It is used only to REFUSE a credit
  // (a session read from the cookie alone is no check, by name or otherwise), never to grant one, so
  // reading further than the credit path clears no route. A `new GoTrueClient()` of @supabase/auth-js is
  // the auth client itself, so its `getSession` is the same read.
  supabaseMember(path: string, expr: ts.Expression, target: readonly string[], clientParams: Pick<ReadonlySet<ts.Node>, "has">): boolean {
    let p = path;
    let s = this.sources.get(path);
    let e: ts.Expression = expr;
    let names: string[] = [];
    for (let hop = 0; s !== undefined && hop < 4 * BINDING_HOPS; hop++) {
      e = unwrapValue(e);
      if (names.length > target.length || !names.every((n, i) => n === target[target.length - names.length + i])) return false;
      if (names.length === target.length) {
        const d = ts.isIdentifier(e) ? aliasOf(e) : undefined;
        if (d?.kind === "param") return clientParams.has(d.param);
        if (/^@supabase\//.test(this.authOwner(p, s, e, 0, BINDING_HOPS, true) ?? "")) return true;
        if (d === undefined || d.kind === "other") return false;
      } else if (names.length === target.length - 1 && target[0] === "auth" && names[0] === "getSession" && (ts.isNewExpression(e) || ts.isCallExpression(e))) {
        const built = this.valueIn(p, s, e, BINDING_HOPS);
        if (built.kind === "instance" && /^@supabase\/(?:auth-js|gotrue-js)$/.test(built.module)) return true;
      }
      if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "bind") {
        e = e.expression.expression;
        continue;
      }
      const key = memberKey(e);
      if (key !== undefined && (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e))) {
        names = [key, ...names];
        e = e.expression;
        continue;
      }
      if (!ts.isIdentifier(e)) return false;
      const d = aliasOf(e);
      if (d?.kind === "const") {
        names = [...d.prefix, ...names];
        e = d.initializer;
        continue;
      }
      if (d !== undefined) return false;
      const m = this.moduleConst(p, e.text, BINDING_HOPS);
      if (m === undefined) return false;
      [p, s, e, names] = [m.path, this.sources.get(m.path), m.initializer, [...m.prefix, ...names]];
    }
    return false;
  }

  // The module-level `const` a name reads, in `path` or through the import that binds it (renamed and
  // re-exported exports followed), with the property path a destructuring takes from its initializer.
  private moduleConst(path: string, name: string, hops: number): { path: string; initializer: ts.Expression; prefix: string[] } | undefined {
    const sf = this.sources.get(path);
    if (!sf || hops <= 0) return undefined;
    for (const s of sf.statements) {
      if (!ts.isVariableStatement(s)) continue;
      for (const d of s.declarationList.declarations) {
        const prefix = bindingPath(d.name, name);
        if (prefix === undefined) continue;
        return prefix !== null && d.initializer && (s.declarationList.flags & ts.NodeFlags.Const) !== 0 ? { path, initializer: d.initializer, prefix } : undefined;
      }
    }
    const imported = this.importedFrom(path, name);
    return imported && imported.name !== "*" ? this.exportedConst(imported.path, imported.name, hops - 1) : undefined;
  }

  private exportedConst(path: string, exported: string, hops: number): { path: string; initializer: ts.Expression; prefix: string[] } | undefined {
    const sf = this.sources.get(path);
    if (!sf || hops <= 0) return undefined;
    for (const s of sf.statements) {
      if (!ts.isExportDeclaration(s) || s.isTypeOnly || !s.exportClause || !ts.isNamedExports(s.exportClause)) continue;
      const el = s.exportClause.elements.find((x) => !x.isTypeOnly && x.name.text === exported);
      if (!el) continue;
      const local = (el.propertyName ?? el.name).text;
      if (!s.moduleSpecifier) return this.moduleConst(path, local, hops - 1);
      const target = ts.isStringLiteral(s.moduleSpecifier) ? resolveImport(path, s.moduleSpecifier.text, this.sourcePaths, this.aliases) : undefined;
      return target ? this.exportedConst(target, local, hops - 1) : undefined;
    }
    return this.moduleConst(path, exported, hops - 1);
  }

  // GitLab #2355: the class method a member call runs: a static one (`Auth.current()`), one on an
  // instance (`new Auth().current()`, or a `const` holding one), or a sibling (`this.read()`). It only
  // tells a route's finding which getSession a method makes; it credits and refuses nothing.
  methodOf(path: string, callee: ts.PropertyAccessExpression): { path: string; node: ts.MethodDeclaration } | undefined {
    const inClass = (at: { path: string; node: ts.ClassLikeDeclaration } | undefined, isStatic: boolean | undefined) => {
      const node = at?.node.members.find((m): m is ts.MethodDeclaration => ts.isMethodDeclaration(m) && m.body !== undefined && ts.isIdentifier(m.name) && m.name.text === callee.name.text && (isStatic === undefined || isStatic === ((ts.getCombinedModifierFlags(m) & ts.ModifierFlags.Static) !== 0)));
      return at && node && { path: at.path, node };
    };
    const built = (at: string, e: ts.Expression) => {
      const v = unwrapValue(e);
      return ts.isNewExpression(v) && ts.isIdentifier(v.expression) ? inClass(this.classNamed(at, v.expression.text, BINDING_HOPS), false) : undefined;
    };
    const object = unwrapValue(callee.expression);
    if (object.kind === ts.SyntaxKind.ThisKeyword) {
      const node = ts.findAncestor(callee, ts.isClassLike);
      return node && inClass({ path, node }, undefined);
    }
    if (!ts.isIdentifier(object)) return built(path, object);
    const local = aliasOf(object);
    if (local !== undefined) return local.kind === "const" && local.prefix.length === 0 ? built(path, local.initializer) : undefined;
    const held = this.moduleConst(path, object.text, BINDING_HOPS);
    if (held !== undefined) return held.prefix.length === 0 ? built(held.path, held.initializer) : undefined;
    return inClass(this.classNamed(path, object.text, BINDING_HOPS), true);
  }

  // The class a name is in `path`: declared there, or imported (renamed and re-exported exports followed).
  private classNamed(path: string, name: string, hops: number): { path: string; node: ts.ClassLikeDeclaration } | undefined {
    const sf = this.sources.get(path);
    if (!sf || hops <= 0) return undefined;
    for (const s of sf.statements) {
      if (ts.isClassDeclaration(s) && (s.name?.text === name || (name === "default" && (ts.getCombinedModifierFlags(s) & ts.ModifierFlags.Default) !== 0))) return { path, node: s };
      if (name === "default" && ts.isExportAssignment(s) && ts.isIdentifier(s.expression)) return this.classNamed(path, s.expression.text, hops - 1);
      const el = ts.isExportDeclaration(s) && s.exportClause && ts.isNamedExports(s.exportClause) ? s.exportClause.elements.find((x) => x.name.text === name) : undefined;
      if (!el || !ts.isExportDeclaration(s)) continue;
      const local = (el.propertyName ?? el.name).text;
      if (s.moduleSpecifier === undefined) {
        if (local !== name) return this.classNamed(path, local, hops - 1);
        continue;
      }
      const target = ts.isStringLiteral(s.moduleSpecifier) ? resolveImport(path, s.moduleSpecifier.text, this.sourcePaths, this.aliases) : undefined;
      return target ? this.classNamed(target, local, hops - 1) : undefined;
    }
    const imported = this.importedFrom(path, name);
    return imported && imported.name !== "*" ? this.classNamed(imported.path, imported.name, hops - 1) : undefined;
  }

  /** The module and export a local name is imported from, when the scan loaded that module. */
  importedFrom(path: string, name: string): { path: string; name: string } | undefined {
    const sf = this.sources.get(path);
    return sf === undefined ? undefined : collectValueImports(sf, path, this.sourcePaths, this.aliases).get(name);
  }

  /** What `exported` is in the module at `path` (a namespace import's member, `cron.verifyCron`). */
  readExport(path: string, exported: string): Binding {
    return this.exportIn(path, exported, BINDING_HOPS);
  }

  // `new C(…)` or `C(…)` where C is a library export: the value it returns belongs to that library.
  private builtByLibrary(path: string, sf: ts.SourceFile, callee: ts.Expression, hops: number): Binding {
    const c = unwrapValue(callee);
    if (ts.isIdentifier(c)) {
      const b = this.bindingIn(path, c.text, hops - 1);
      return b.kind === "library" ? { kind: "instance", module: b.module } : UNREAD;
    }
    const lib = ts.isPropertyAccessExpression(c) ? this.memberLibrary(path, sf, c, hops) : undefined;
    return lib ? { kind: "instance", module: lib.module } : UNREAD;
  }

  read(path: string, name: string): Binding {
    const key = `${path}#${name}`;
    let hit = this.memo.get(key);
    if (!hit) {
      // In progress: a name an `.auth` chain reads back to itself (authOwner) reads as unread.
      this.memo.set(key, UNREAD);
      hit = this.bindingIn(path, name, BINDING_HOPS);
      this.memo.set(key, hit);
    }
    return hit;
  }

  private bindingIn(path: string, name: string, hops: number): Binding {
    const sf = this.sources.get(path);
    if (!sf || hops <= 0) return UNREAD;
    for (const s of sf.statements) {
      if (ts.isFunctionDeclaration(s) && s.name?.text === name && s.body) return { kind: "body", path, node: s };
      if (!ts.isVariableStatement(s)) continue;
      for (const d of s.declarationList.declarations) {
        if (ts.isIdentifier(d.name) && d.name.text === name) return d.initializer ? this.valueIn(path, sf, d.initializer, hops - 1) : UNREAD;
        if (!ts.isObjectBindingPattern(d.name)) continue;
        for (const el of d.name.elements) {
          if (el.dotDotDotToken || !ts.isIdentifier(el.name) || el.name.text !== name) continue;
          const prop = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : name;
          return d.initializer && isNextAuthValue(sf, d.initializer) ? { kind: "library", name: prop, module: "next-auth", member: [prop] } : UNREAD;
        }
      }
    }
    const imported = collectValueImports(sf, path, this.sourcePaths, this.aliases).get(name);
    if (imported) return imported.name === "*" ? UNREAD : this.exportIn(imported.path, imported.name, hops - 1);
    // A package import is the library only where LibraryPackages proves it (GitLab #1788); a
    // relative one the scan did not load, or a workspace package it did not resolve, is not.
    const pkg = packageImport(sf, name);
    if (!pkg || !this.packages.isLibrary(path, pkg.module)) return UNREAD;
    if (pkg.name === "*") return { kind: "instance", module: pkg.module };
    return pkg.name === "default" ? { kind: "library", name, module: pkg.module, member: [] } : { kind: "library", name: pkg.name, module: pkg.module, member: [pkg.name] };
  }

  private exportIn(path: string, exported: string, hops: number): Binding {
    const sf = this.sources.get(path);
    if (!sf || hops <= 0) return UNREAD;
    for (const s of sf.statements) {
      if (exported === "default" && ts.isExportAssignment(s) && !s.isExportEquals) return this.valueIn(path, sf, s.expression, hops - 1);
      if (exported === "default" && ts.isFunctionDeclaration(s) && s.body && (ts.getModifiers(s) ?? []).some((m) => m.kind === ts.SyntaxKind.DefaultKeyword)) return { kind: "body", path, node: s };
      if (!ts.isExportDeclaration(s) || s.isTypeOnly || !s.exportClause || !ts.isNamedExports(s.exportClause)) continue;
      const el = s.exportClause.elements.find((e) => !e.isTypeOnly && e.name.text === exported);
      if (!el) continue;
      const local = (el.propertyName ?? el.name).text;
      if (!s.moduleSpecifier) return this.bindingIn(path, local, hops - 1);
      if (!ts.isStringLiteral(s.moduleSpecifier)) return UNREAD;
      const target = resolveImport(path, s.moduleSpecifier.text, this.sourcePaths, this.aliases);
      if (target) return this.exportIn(target, local, hops - 1);
      return this.packages.isLibrary(path, s.moduleSpecifier.text) ? { kind: "library", name: local, module: s.moduleSpecifier.text, member: local === "default" ? [] : [local] } : UNREAD;
    }
    if (exported === "default") return UNREAD;
    // `export * from "./repo"`: the first star target that holds the name (a declaration wins over a star).
    if (!topLevelDeclarations(sf).has(exported)) {
      for (const s of sf.statements) {
        if (!ts.isExportDeclaration(s) || s.isTypeOnly || s.exportClause || !s.moduleSpecifier || !ts.isStringLiteral(s.moduleSpecifier)) continue;
        const target = resolveImport(path, s.moduleSpecifier.text, this.sourcePaths, this.aliases);
        const hit = target ? this.exportIn(target, exported, hops - 1) : UNREAD;
        if (hit.kind !== "unread" || hit.name !== undefined) return hit;
      }
    }
    return this.bindingIn(path, exported, hops - 1);
  }

  private valueIn(path: string, sf: ts.SourceFile, expr: ts.Expression, hops: number): Binding {
    if (hops <= 0) return UNREAD;
    const e = unwrapValue(expr);
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return { kind: "body", path, node: e };
    if (ts.isIdentifier(e)) return this.bindingIn(path, e.text, hops);
    // An app object's member (`usersRepo.getUser`) is unread and keeps its own name for the fallback.
    if (ts.isPropertyAccessExpression(e)) {
      const lib = this.memberLibrary(path, sf, e, hops);
      return lib ? { kind: "library", name: e.name.text, module: lib.module, member: lib.member } : { kind: "unread", name: e.name.text };
    }
    if (ts.isNewExpression(e)) return this.builtByLibrary(path, sf, e.expression, hops);
    if (!ts.isCallExpression(e)) return UNREAD;
    if (ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "bind") return this.valueIn(path, sf, e.expression.expression, hops - 1);
    const [first] = e.arguments;
    if (first && ((e.arguments.length === 1 && isReactCache(sf, e.expression)) || isNextUnstableCache(sf, e.expression))) return this.valueIn(path, sf, first, hops - 1);
    return this.builtByLibrary(path, sf, e.expression, hops);
  }
}

// The by-name label for a callee, built from identifiers alone (256-S1-1): the label lands in
// client-facing evidence, so a call, `new` or element-access segment is a fixed placeholder and no
// argument, literal or other source text (a connection string, a live key) is ever copied.
export function calleeLabel(e0: ts.Expression): string {
  const e = strip(e0);
  if (ts.isIdentifier(e) || ts.isPrivateIdentifier(e)) return e.text;
  if (e.kind === ts.SyntaxKind.ThisKeyword) return "this";
  if (ts.isPropertyAccessExpression(e)) return `${calleeLabel(e.expression)}.${e.name.text}`;
  if (ts.isCallExpression(e)) return `${calleeLabel(e.expression)}(…)`;
  if (ts.isNewExpression(e)) return `new ${calleeLabel(e.expression)}(…)`;
  if (ts.isElementAccessExpression(e)) return `${calleeLabel(e.expression)}[…]`;
  return "(…)";
}

interface InlineCheck {
  hit: boolean;
  /** A session/verifier call the route clears on only by its name: its binding was not read. */
  byName?: string;
  /** GitLab #2283: a Supabase auth.getSession() call it makes, which is no check: its label and location, for the finding. */
  cookieRead?: string;
}

// A check in `root` (the request's own code, or a helper's body): a session read whose result is
// used, a throwing verifier, or a shared-secret comparison. Every callee is first read to what it is
// (BindingReader): a body is judged as a helper (`helperGates`, which judges it by this same
// function, GitLab #1965), a library export or instance member by whether it is a known session API
// of its package (SESSION_APIS, GitLab #1968), and anything else (an unread binding, an app object's
// method, a package LibraryPackages does not prove is the library, a name nothing declares or
// imports, GitLab #1788) by the name the code calls, recorded in `byName` and disclosed.
// GitLab #2283: a Supabase auth.getSession() (UNVERIFIED_SESSION_APIS, or a call `cookieSessionRead`
// traces to one through an alias, a destructuring or a helper parameter) is no check at all: it is
// neither credited nor named, and it is kept in `cookieRead` so the route's finding can say why.
function checksInline(sf: ts.SourceFile, root: ts.Node, bindingOf: (name: string) => Binding, memberSessionApi: (member: ts.PropertyAccessExpression) => SessionApi, cookieSessionRead: (callee: ts.Expression) => boolean, methodCookieRead: (callee: ts.PropertyAccessExpression, call: ts.CallExpression) => string | undefined, helperGates: (body: Binding & { kind: "body" }, call: ts.CallExpression) => InlineCheck, inputs: ReadonlySet<string>, entry = false): InlineCheck {
  let hit = false;
  let byName: string | undefined;
  let cookieRead: string | undefined;
  const where = (n: ts.CallExpression) => `\`${calleeLabel(n.expression).slice(0, 80)}()\` at ${loc(sf.fileName, sf, n)}`;
  const visit = (n: ts.Node) => {
    if (hit) return;
    // Any callee shape, an element access included: it is only recorded, and clears nothing.
    const refused = ts.isCallExpression(n) && cookieSessionRead(n.expression);
    if (refused) cookieRead ??= where(n);
    else if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) cookieRead ??= methodCookieRead(n.expression, n);
    if (ts.isCallExpression(n) && (ts.isIdentifier(n.expression) || ts.isPropertyAccessExpression(n.expression))) {
      const callee = n.expression;
      const binding = ts.isIdentifier(callee) ? bindingOf(callee.text) : undefined;
      if (binding?.kind === "body") {
        const helper = helperGates(binding, n);
        if (helper.hit) hit = true;
        else {
          if (helper.byName !== undefined) byName ??= helper.byName;
          cookieRead ??= helper.cookieRead;
        }
      }
      let name: string | undefined = ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
      if (ts.isIdentifier(callee) && binding?.kind !== "body") name = binding?.kind === "library" || (binding?.kind === "unread" && binding.name !== undefined) ? binding.name : callee.text;
      const qualifier = ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) ? callee.expression.text : undefined;
      const session = !hit && name !== undefined && ((SESSION_READ.test(name) && (resultIsConsumed(n, root) || isExportedInitializer(n))) || SESSION_ASSERT.test(name) || (name === "verify" && qualifier === "jwt"));
      const api = !session ? undefined : ts.isIdentifier(callee) ? (binding?.kind === "library" ? sessionApi(binding.module, binding.member.length ? binding.member : [binding.name]) : undefined) : memberSessionApi(callee);
      if (api === "verified") hit = true;
      else if (api === "cookie") cookieRead ??= where(n);
      else if (session && !refused) byName ??= ts.isIdentifier(callee) ? name : calleeLabel(callee).slice(0, 80);
    }
    if (!hit) ts.forEachChild(n, visit);
  };
  visit(root);
  return hit || comparesSecret(sf, root, inputs, entry) ? { hit: true } : { hit: false, byName, cookieRead };
}

// ---- The strict judgement of a shared-secret check (GitLab #2204, GitLab #2279; MR !355 round 5) ----
//
// THE INVARIANT. A route authenticates its caller by a shared secret only if
//   (a) a value the caller controls from the request
//   (b) is compared with a secret: a credential-named environment value, never configuration and
//       never a public value,
//   (c) by an expression whose result
//   (d) reaches, in the code every request to that handler runs, a decision that ENDS the request
//       when the comparison fails (a return, a throw or a deny call), through helpers and wrappers
//       only when the binding called is really that function, awaited when it is async, and the call
//       really runs.
// Four review rounds of MR !355 each found another way a pattern-by-pattern reading credited code
// that breaks one clause (a result ignored, a shadowed or reassigned name, two truthy results, a
// missing `await`, a configuration name). So everything #2204 and #2279 add over main's reader (an
// environment object, a destructured name, an application compare helper, a helper's returned
// function, a wrapper) is judged here by ONE rule that follows values, not names:
//   - an identifier is read through its DECLARATION in scope (declarationOf), so a shadowing local is
//     the local, and a binding written to anywhere is unknown;
//   - a call binds each parameter to what the call site passes: request input, the secret, a function
//     value, a constant, or nothing known (valueOf, bind). A compare helper is not a special case: it
//     is a function whose parameters happen to be bound to the input and the secret;
//   - a comparison has a SENSE: what its truthiness is when the secret does NOT match (sense). `!`
//     flips it; `a && b` is falsy on a mismatch when either side is, `a || b` truthy when either
//     side is; anything else beside it must read only the secret (`secret && h !== secret`: the
//     check is off while the secret is unset, GitLab #2295's class), so `req.method === "POST" && …`,
//     `|| a === "letmein"` and `|| process.env.SKIP_AUTH` are refused;
//   - a helper is a PREDICATE when every result a non-matching caller can get has one truthiness
//     (predicate): `{valid:false}` against `{valid:true}`, `"mismatch"` against `true` are both truthy
//     on a mismatch, and the route's `if (!check(…)) return 401` then never denies;
//   - a function DENIES when a statement every call runs (not under a condition, not in a nested
//     function, not after a swallowing `catch`) ends it on a mismatch (denies): an `if` whose
//     mismatch branch exits, an assert, `ok || deny()`, or a call to a helper that throws, awaited
//     when async;
//   - a wrapper's result is evaluated, not matched: `withError("x", withGuard(makeGuard(), h))` is
//     the function those calls return, with their parameters bound; it is the handler, so its own
//     parameters are the request, and it denies itself or hands the request on to a function that
//     does (delegates).
// Where a shape is not followed, this judgement does not credit it: the route reports unless the
// parity judgement (routeAuthenticates), which reads only what main's reader read, clears it.
type Fn = ts.FunctionDeclaration | ts.FunctionExpression | ts.ArrowFunction | ts.MethodDeclaration;
type Bound = ReadonlyMap<ts.Node, Val>;
interface FnRef {
  fn: Fn;
  /** The parameters in scope where the function was created or called, each bound to its value. */
  bound: Bound;
}
type Val = { k: "input" } | { k: "secret" } | { k: "other" } | { k: "const"; truthy: boolean; type: string } | { k: "fn"; alts: readonly FnRef[] };
/** The truthiness of an expression when the secret does not match. */
type Sense = "truthy" | "falsy";
const INPUT: Val = { k: "input" };
const SECRET: Val = { k: "secret" };
const OTHER: Val = { k: "other" };
const UNDEFINED: Val = { k: "const", truthy: false, type: "undefined" };
const NO_BOUND: Bound = new Map();
const konst = (truthy: boolean, type: string): Val => ({ k: "const", truthy, type });
const flip = (s: Sense): Sense => (s === "truthy" ? "falsy" : "truthy");
const isAsync = (fn: Fn) => (ts.getModifiers(fn) ?? []).some((m) => m.kind === ts.SyntaxKind.AsyncKeyword);
const statementsOf = (s: ts.Statement): readonly ts.Statement[] => (ts.isBlock(s) ? s.statements : [s]);
const SECRET_JUDGE_DEPTH = 14;
const SECRET_JUDGE_STEPS = 40_000;

// Clause (b), 355-S1-2: a secret is an environment value NAMED as a credential. The name is read as
// words (`NEXTAUTH_URL` is NEXTAUTH + URL, `KEYCLOAK_ISSUER` holds no KEY), a name whose last word
// says configuration (`TOKEN_URL`, `API_KEY_ID`) is not one, and neither is a public value
// (`NEXT_PUBLIC_*`, a publishable or anon key).
const SECRET_WORD = /^(?:SECRETS?|TOKEN|KEY|APIKEY|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?|HMAC|SALT|PSK|SIGNING|SIGNATURE)$/;
const CONFIG_WORD = /^(?:URL|URI|HOST|HOSTNAME|DOMAIN|ORIGIN|ISSUER|ENDPOINT|PORT|IDS?|REGION|NAME|EMAIL|USER|USERNAME|PATH|DIR|FILE|ENV|MODE|LEVEL|ENABLED|DISABLED|TTL|EXPIRY|EXPIRES|EXPIRATION|ALG|ALGORITHM|TYPE|PREFIX|HEADER|VERSION|TIMEOUT|LENGTH|SIZE|COUNT|LIMIT)$/;
// A value a client bundle holds: a framework's public prefix, or a key named as public (a captcha
// site key, a search-only key).
const PUBLIC_WORD = /^(?:PUBLIC|PUBLISHABLE|ANON|ANONYMOUS|VITE|GATSBY|SITE|SEARCH)$/;
function credentialName(name: string): boolean {
  const words = name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toUpperCase().split(/[^A-Z0-9]+/).filter((w) => w !== "");
  const last = words.at(-1);
  const joined = words.join("_");
  if (last === undefined || CONFIG_WORD.test(last) || words.some((w) => PUBLIC_WORD.test(w)) || joined.startsWith("REACT_APP_")) return false;
  // Microsoft Graph's webhook secret is its `clientState`.
  return words.some((w) => SECRET_WORD.test(w)) || /(?:^|_)CLIENT_STATE$/.test(joined);
}

// A member that is not the value it is read from (`a.length`, `req.method`, a URL's fixed parts, what
// the platform sets on a request), and a method that answers a question about the value instead of
// returning it.
const NOT_THE_VALUE = /^(?:length|byteLength|size|method|pathname|protocol|constructor|bodyUsed|mode|cache|credentials|destination|keepalive)$/;
const NOT_THE_VALUE_METHOD = /^(?:includes|startsWith|endsWith|has|test|some|every|indexOf|lastIndexOf|search|localeCompare|equals|isArray|charCodeAt|codePointAt)$/;
// What still holds the whole secret: a method that returns it in another form, or an HMAC built from
// it being fed and finished. A part of the secret (`secret[0]`, `secret.slice(0, 4)`) is not the secret.
const KEEPS_THE_SECRET = /^(?:trim|toString|valueOf|normalize|update|digest)$/;
// A library wrapper that verifies the request before it runs the handler it is given, and answers a
// failing request itself. Listed so a route that takes this path INSTEAD of its shared-secret check
// (inbox-zero's withQstashOrInternal: Upstash's signature when QStash is configured, the internal API
// key otherwise) is not read as leaving a path unchecked. It does not clear a route by itself.
const REQUEST_VERIFIERS: { module: RegExp; name: RegExp }[] = [{ module: /^@upstash\/qstash(?:\/|$)/, name: /^verifySignature(?:AppRouter|Edge)?$/ }];
const ROUTE_CONFIG_EXPORT = /^(?:dynamic|dynamicParams|revalidate|fetchCache|runtime|preferredRegion|maxDuration|config|metadata|viewport|generateStaticParams)$/;

type Declaration =
  | { kind: "param"; node: ts.ParameterDeclaration | ts.BindingElement }
  | { kind: "var"; decl: ts.VariableDeclaration; element: ts.BindingElement | undefined; scope: ts.Node }
  | { kind: "function"; node: ts.FunctionDeclaration }
  | { kind: "import" }
  | { kind: "opaque" };

const declaredIn = (n: ts.BindingName, text: string): ts.Identifier | undefined => {
  if (ts.isIdentifier(n)) return n.text === text ? n : undefined;
  for (const el of n.elements) {
    const hit = ts.isOmittedExpression(el) ? undefined : declaredIn(el.name, text);
    if (hit) return hit;
  }
  return undefined;
};

// The declaration an identifier reads, found through the scopes that enclose it (a block's
// declarations, then the function's parameters, outward to the module): 355-S1-1's shadowed name is
// the inner declaration. Undefined for a global or a name nothing in the file declares.
function declarationOf(id: ts.Identifier): Declaration | undefined {
  const name = id.text;
  for (let n: ts.Node = id; !ts.isSourceFile(n); n = n.parent) {
    const p = n.parent;
    if (ts.isFunctionLike(p)) {
      for (const param of p.parameters) {
        const hit = declaredIn(param.name, name);
        if (hit) return isFunctionLike(p) ? { kind: "param", node: hit.parent as ts.ParameterDeclaration | ts.BindingElement } : { kind: "opaque" };
      }
      if (ts.isFunctionExpression(p) && p.name?.text === name) return { kind: "opaque" };
    }
    if (ts.isCatchClause(p) && p.variableDeclaration && declaredIn(p.variableDeclaration.name, name)) return { kind: "opaque" };
    if ((ts.isForStatement(p) || ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer && ts.isVariableDeclarationList(p.initializer) && p.initializer.declarations.some((d) => declaredIn(d.name, name))) return { kind: "opaque" };
    if (!ts.isBlock(p) && !ts.isSourceFile(p) && !ts.isModuleBlock(p) && !ts.isCaseClause(p) && !ts.isDefaultClause(p)) continue;
    for (const s of p.statements) {
      if (ts.isVariableStatement(s)) {
        for (const d of s.declarationList.declarations) {
          const hit = declaredIn(d.name, name);
          if (hit) return { kind: "var", decl: d, element: ts.isBindingElement(hit.parent) ? hit.parent : undefined, scope: p };
        }
      } else if (ts.isFunctionDeclaration(s) && s.name?.text === name) return s.body ? { kind: "function", node: s } : { kind: "opaque" };
      else if ((ts.isClassDeclaration(s) || ts.isEnumDeclaration(s)) && s.name?.text === name) return { kind: "opaque" };
      else if (ts.isImportDeclaration(s) && s.importClause) {
        const c = s.importClause;
        const nb = c.namedBindings;
        if (c.name?.text === name || (nb && ts.isNamespaceImport(nb) && nb.name.text === name) || (nb && ts.isNamedImports(nb) && nb.elements.some((el) => el.name.text === name))) return { kind: "import" };
      }
    }
  }
  return undefined;
}

class SecretJudge {
  private readonly pathOf: Map<ts.SourceFile, string>;
  private readonly memo = new Map<string, boolean | Sense | null>();
  private readonly written = new Map<ts.Node, { rhs: ts.Expression[]; opaque: boolean }>();
  private readonly reading = new Set<ts.Node>();
  private steps = 0;

  constructor(
    private readonly sources: Map<string, ts.SourceFile>,
    private readonly bindings: BindingReader,
  ) {
    this.pathOf = new Map([...sources].map(([p, s]) => [s, p] as const));
  }

  // Whether every handler the route module exports denies a caller who fails a secret comparison.
  // EVERY one: a check in POST does not protect GET (GitLab #2284's class, not credited here). An
  // export this judgement does not read as a handler or as plain configuration refuses the route.
  routeChecks(path: string, sf: ts.SourceFile): boolean {
    if (this.sources.get(path) !== sf) return false;
    this.steps = 0;
    const entries: FnRef[] = [];
    const add = (e: ts.Expression | undefined, name: string): boolean => {
      if (e === undefined) return false;
      const v = this.valueOf(e, NO_BOUND, 0);
      if (v.k === "fn") entries.push(...v.alts);
      // `export const maxDuration = 300` is configuration; an object or array under another name is
      // not read as either (it could hold handlers).
      return v.k === "fn" || (v.k === "const" && v.type !== "object") || ROUTE_CONFIG_EXPORT.test(name);
    };
    for (const s of sf.statements) {
      if (ts.isFunctionDeclaration(s) && isExported(s)) {
        if (s.body && !ROUTE_CONFIG_EXPORT.test(s.name?.text ?? "")) entries.push({ fn: s, bound: NO_BOUND });
      } else if (ts.isVariableStatement(s) && isExported(s)) {
        for (const d of s.declarationList.declarations) if (!ts.isIdentifier(d.name) || !add(d.initializer, d.name.text)) return false;
      } else if (ts.isClassDeclaration(s) && isExported(s)) return false;
      else if (ts.isExportAssignment(s)) {
        if (!add(s.expression, "default")) return false;
      } else if (ts.isExportDeclaration(s) && !s.isTypeOnly) {
        if (s.moduleSpecifier || !s.exportClause || !ts.isNamedExports(s.exportClause)) return false;
        for (const el of s.exportClause.elements) {
          const local = el.propertyName ?? el.name;
          if (!el.isTypeOnly && (!ts.isIdentifier(local) || !add(local, el.name.text))) return false;
        }
      } else if (ts.isExpressionStatement(s) && ts.isBinaryExpression(s.expression) && s.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken && /^(?:module\.exports|exports)\b/.test(s.expression.left.getText(sf))) {
        if (!add(s.expression.right, "default")) return false;
      }
    }
    return entries.length > 0 && entries.every((r) => this.denies(this.asEntry(r), "entry", 0));
  }

  // A handler's own parameters are the request (clause a): the request object, its context, a page's
  // props.
  private asEntry(ref: FnRef): FnRef {
    const bound = new Map(ref.bound);
    const all = (n: ts.BindingName, owner: ts.Node) => {
      if (ts.isIdentifier(n)) bound.set(owner, INPUT);
      else for (const el of n.elements) if (!ts.isOmittedExpression(el)) all(el.name, el);
    };
    for (const p of ref.fn.parameters) all(p.name, p);
    return { fn: ref.fn, bound };
  }

  private path(n: ts.Node): string {
    return this.pathOf.get(n.getSourceFile()) ?? "";
  }

  private spent(depth: number): boolean {
    return depth > SECRET_JUDGE_DEPTH || ++this.steps > SECRET_JUDGE_STEPS;
  }

  // A judgement is remembered per function AND per closure. The closure is identified by the binding
  // map itself, never by a summary of it: `withMiddleware`'s one callback is the same syntax for every
  // route and differs only in which handler it closes over, so a key built from the function and the
  // SIZE of its closure handed one route's check to every route sharing the wrapper (round 5: the
  // gated census cleared inbox-zero's public/bookings, which compares nothing, on another route's
  // internal API key). Two equal maps built separately get two ids: that costs a recomputation and
  // can never share a verdict between closures that differ.
  private readonly closureIds = new Map<Bound, number>();
  private closureId(bound: Bound): number {
    let id = this.closureIds.get(bound);
    if (id === undefined) {
      id = this.closureIds.size;
      this.closureIds.set(bound, id);
    }
    return id;
  }

  private key(mode: string, ref: FnRef): string {
    return `${mode}|${this.path(ref.fn)}:${ref.fn.pos}|${this.closureId(ref.bound)}`;
  }

  // Every assignment to a declared name, anywhere in its file: the right sides of plain `=`, and
  // whether any other write (`+=`, `++`, a destructuring assignment) makes the value unknown.
  private writes(node: ts.Node, name: string): { rhs: ts.Expression[]; opaque: boolean } {
    let w = this.written.get(node);
    if (w) return w;
    w = { rhs: [], opaque: false };
    const out = w;
    const isTarget = (id: ts.Identifier) => {
      const d = id.text === name ? declarationOf(id) : undefined;
      return d !== undefined && (d.kind === "param" ? d.node === node : d.kind === "var" && (d.element ?? d.decl) === node);
    };
    const mentions = (n: ts.Node): boolean => (ts.isIdentifier(n) && isTarget(n)) || ts.forEachChild(n, mentions) === true;
    const visit = (n: ts.Node) => {
      if (ts.isBinaryExpression(n) && n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment && n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) {
        const l = strip(n.left);
        if (ts.isIdentifier(l)) {
          if (isTarget(l)) {
            if (n.operatorToken.kind === ts.SyntaxKind.EqualsToken) out.rhs.push(n.right);
            else out.opaque = true;
          }
        } else if ((ts.isArrayLiteralExpression(l) || ts.isObjectLiteralExpression(l)) && mentions(l)) out.opaque = true;
      } else if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken) && ts.isIdentifier(n.operand) && isTarget(n.operand)) out.opaque = true;
      ts.forEachChild(n, visit);
    };
    visit(node.getSourceFile());
    this.written.set(node, w);
    return w;
  }

  // Code no call runs: under an `if` whose condition the bound arguments settle (`if (middleware)`
  // with no middleware passed).
  private dead(node: ts.Node, bound: Bound, depth: number): boolean {
    for (let n = node; !ts.isSourceFile(n.parent) && !ts.isFunctionLike(n.parent); n = n.parent) {
      const p = n.parent;
      if (!ts.isIfStatement(p) || p.expression === n) continue;
      const c = this.staticCond(p.expression, bound, depth);
      if ((c === false && p.thenStatement === n) || (c === true && p.elseStatement === n)) return true;
    }
    return false;
  }

  // A condition the bound arguments settle: the truthiness or `typeof` of a parameter bound to a
  // constant, a function or nothing. Undefined when it depends on anything else.
  private staticCond(e0: ts.Expression, bound: Bound, depth: number): boolean | undefined {
    const e = strip(e0);
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
      const c = this.staticCond(e.operand, bound, depth);
      return c === undefined ? undefined : !c;
    }
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      const equal = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
      if ((equal || op === ts.SyntaxKind.ExclamationEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken) && ts.isTypeOfExpression(e.left) && ts.isStringLiteralLike(e.right)) {
        const v = this.valueOf(e.left.expression, bound, depth + 1);
        const type = v.k === "const" ? v.type : v.k === "fn" ? "function" : undefined;
        return type === undefined ? undefined : (type === e.right.text) === equal;
      }
      return undefined;
    }
    if (!ts.isIdentifier(e)) return undefined;
    const v = this.valueOf(e, bound, depth + 1);
    return v.k === "const" ? v.truthy : v.k === "fn" ? true : undefined;
  }

  private carried(vals: readonly Val[]): Val {
    return vals.some((v) => v.k === "secret") ? SECRET : vals.some((v) => v.k === "input") ? INPUT : OTHER;
  }

  // One value from several sources (every assignment to a variable, every `return` of a call): what
  // they all are, or nothing known.
  private same(vals: readonly Val[]): Val {
    const [first] = vals;
    if (first === undefined) return OTHER;
    if (vals.every((v) => v.k === "fn")) return { k: "fn", alts: vals.flatMap((v) => (v.k === "fn" ? v.alts : [])) };
    if (first.k === "const") return vals.every((v) => v.k === "const" && v.truthy === first.truthy && v.type === first.type) ? first : OTHER;
    return vals.every((v) => v.k === first.k) ? first : OTHER;
  }

  private processEnv(e: ts.Expression): boolean {
    const x = strip(e);
    return isProcessEnv(x) && ts.isPropertyAccessExpression(x) && ts.isIdentifier(x.expression) && declarationOf(x.expression) === undefined;
  }

  // `env` built by T3 Env's createEnv: imported, or declared once at the top of its module.
  private envObject(e: ts.Expression): boolean {
    const x = strip(e);
    if (!ts.isIdentifier(x)) return false;
    const d = declarationOf(x);
    if (d === undefined || !(d.kind === "import" || (d.kind === "var" && ts.isSourceFile(d.scope) && d.element === undefined))) return false;
    const b = this.bindings.read(this.path(x), x.text);
    return b.kind === "instance" && ENV_OBJECT_LIBRARY.test(b.module);
  }

  // The value an expression carries (clauses a and b), by position: the value itself, a field or
  // method result of it, a text built from it, a known transform of it. Never a value that merely
  // mentions it (`PLANS[key]`, `lookup(key)`, `key.length`, `Boolean(key)`).
  private valueOf(e0: ts.Expression, bound: Bound, depth: number): Val {
    if (this.spent(depth)) return OTHER;
    const e = strip(e0);
    if (ts.isStringLiteralLike(e)) return konst(e.text !== "", "string");
    if (ts.isNumericLiteral(e)) return konst(Number(e.text) !== 0, "number");
    if (e.kind === ts.SyntaxKind.TrueKeyword) return konst(true, "boolean");
    if (e.kind === ts.SyntaxKind.FalseKeyword) return konst(false, "boolean");
    if (e.kind === ts.SyntaxKind.NullKeyword) return konst(false, "object");
    if (ts.isVoidExpression(e)) return UNDEFINED;
    if (ts.isObjectLiteralExpression(e) || ts.isArrayLiteralExpression(e) || ts.isRegularExpressionLiteral(e)) return konst(true, "object");
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return { k: "fn", alts: [{ fn: e, bound }] };
    if (ts.isIdentifier(e)) return this.identifierValue(e, bound, depth);
    if (ts.isTemplateExpression(e)) return this.carried(e.templateSpans.map((s) => this.valueOf(s.expression, bound, depth + 1)));
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op !== ts.SyntaxKind.PlusToken && op !== ts.SyntaxKind.QuestionQuestionToken && op !== ts.SyntaxKind.BarBarToken) return OTHER;
      const l = this.valueOf(e.left, bound, depth + 1);
      const r = this.valueOf(e.right, bound, depth + 1);
      if (op === ts.SyntaxKind.PlusToken) return this.carried([l, r]);
      // A fallback: `h ?? ""` is still the header. A secret that falls back to a literal in the
      // source is a value anyone who reads the code holds.
      if (l.k === "secret") return r.k === "secret" || (r.k === "const" && !r.truthy) ? SECRET : OTHER;
      if (l.k === "input") return r.k === "input" || r.k === "const" ? INPUT : OTHER;
      return OTHER;
    }
    if (ts.isConditionalExpression(e)) return this.same([this.valueOf(e.whenTrue, bound, depth + 1), this.valueOf(e.whenFalse, bound, depth + 1)]);
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      const member = ts.isPropertyAccessExpression(e) ? e.name.text : ts.isStringLiteralLike(e.argumentExpression) ? e.argumentExpression.text : undefined;
      if (this.processEnv(e.expression) || this.envObject(e.expression)) return member !== undefined && credentialName(member) ? SECRET : OTHER;
      if (ts.isPropertyAccessExpression(e) && NOT_THE_VALUE.test(e.name.text)) return OTHER;
      const held = member === undefined ? undefined : this.literalMember(e.expression, member);
      if (held !== undefined) return this.valueOf(held, NO_BOUND, depth + 1);
      // A field of request input is request input. A field or a character of the secret is not the secret.
      return this.valueOf(e.expression, bound, depth + 1).k === "input" ? INPUT : OTHER;
    }
    if (ts.isNewExpression(e)) {
      const [first] = e.arguments ?? [];
      const carrier = ts.isIdentifier(e.expression) && /^(?:URL|URLSearchParams|Headers|Uint8Array)$/.test(e.expression.text) && declarationOf(e.expression) === undefined;
      const v = carrier && first ? this.valueOf(first, bound, depth + 1) : OTHER;
      return v.k === "input" || v.k === "secret" ? v : konst(true, "object");
    }
    return ts.isCallExpression(e) ? this.callValue(e, bound, depth) : OTHER;
  }

  // `config.cronSecret` where a module declares `const config = { cronSecret: process.env.CRON_SECRET }`
  // once (here or in the module it is imported from) and never writes to it: the member's initializer.
  private literalMember(obj0: ts.Expression, member: string): ts.Expression | undefined {
    const obj = strip(obj0);
    if (!ts.isIdentifier(obj)) return undefined;
    const d = declarationOf(obj);
    let decl: ts.Node | undefined;
    if (d?.kind === "var" && d.element === undefined && ts.isSourceFile(d.scope)) decl = d.decl;
    else if (d?.kind === "import") {
      const from = this.bindings.importedFrom(this.path(obj), obj.text);
      const target = from === undefined ? undefined : this.sources.get(from.path);
      decl = target === undefined || from === undefined ? undefined : topLevelDeclarations(target).get(from.name);
    }
    if (decl === undefined || !ts.isVariableDeclaration(decl) || !ts.isIdentifier(decl.name) || !(decl.parent.flags & ts.NodeFlags.Const) || decl.initializer === undefined) return undefined;
    const init = unwrap(decl.initializer);
    if (!ts.isObjectLiteralExpression(init) || !uniquePlainKeys(init)) return undefined;
    const p = init.properties.find((x) => propName(x) === member);
    return p !== undefined && ts.isPropertyAssignment(p) ? p.initializer : undefined;
  }

  private identifierValue(id: ts.Identifier, bound: Bound, depth: number): Val {
    const d = declarationOf(id);
    if (d === undefined) return id.text === "undefined" ? UNDEFINED : OTHER;
    if (d.kind === "opaque") return OTHER;
    if (d.kind === "function") return { k: "fn", alts: [{ fn: d.node, bound }] };
    if (d.kind === "param") {
      const w = this.writes(d.node, id.text);
      // 355-S1-1: a parameter written to anywhere is no longer what the caller passed.
      return w.opaque || w.rhs.length > 0 ? OTHER : (bound.get(d.node) ?? OTHER);
    }
    if (d.kind === "import") {
      const path = this.path(id);
      const b = this.bindings.read(path, id.text);
      if (b.kind === "body") return isFunctionLike(b.node) ? { k: "fn", alts: [{ fn: b.node, bound: NO_BOUND }] } : OTHER;
      // A constant another module exports (`export const CRON_SECRET = process.env.CRON_SECRET`).
      const from = this.bindings.importedFrom(path, id.text);
      const target = from === undefined ? undefined : this.sources.get(from.path);
      const decl = target === undefined || from === undefined ? undefined : topLevelDeclarations(target).get(from.name);
      if (decl === undefined || !ts.isVariableDeclaration(decl) || !decl.initializer || !(decl.parent.flags & ts.NodeFlags.Const)) return OTHER;
      return this.valueOf(decl.initializer, NO_BOUND, depth + 1);
    }
    const node = d.element ?? d.decl;
    if (this.reading.has(node)) return OTHER;
    const w = this.writes(node, id.text);
    if (w.opaque) return OTHER;
    this.reading.add(node);
    try {
      const init = d.decl.initializer;
      if (d.element) {
        if (w.rhs.length > 0 || init === undefined) return OTHER;
        // `const { CRON_SECRET } = process.env` (or a T3 env object). A default is refused: an unset
        // secret would then compare equal to a missing header under `!=` (sr2 E4).
        if (d.element.parent.parent === d.decl && ts.isObjectBindingPattern(d.element.parent) && !d.element.dotDotDotToken && (this.processEnv(init) || this.envObject(init))) {
          const name = propName(d.element);
          return name !== undefined && !d.element.initializer && credentialName(name) ? SECRET : OTHER;
        }
        return this.valueOf(init, bound, depth + 1).k === "input" ? INPUT : OTHER;
      }
      const sources = [init === undefined ? UNDEFINED : this.valueOf(init, bound, depth + 1)];
      for (const r of w.rhs) if (!this.dead(r, bound, depth)) sources.push(this.valueOf(r, bound, depth + 1));
      return this.same(sources);
    } finally {
      this.reading.delete(node);
    }
  }

  // The function a callee is, when it is exactly one: a declared or bound function, or a member of a
  // module imported as a namespace (`cron.verifyCron`).
  private calleeFn(callee0: ts.Expression, bound: Bound, depth: number): FnRef | undefined {
    const callee = strip(callee0);
    if (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && declarationOf(callee.expression)?.kind === "import") {
      const from = this.bindings.importedFrom(this.path(callee), callee.expression.text);
      const b = from !== undefined && from.name === "*" ? this.bindings.readExport(from.path, callee.name.text) : undefined;
      return b?.kind === "body" && isFunctionLike(b.node) ? { fn: b.node, bound: NO_BOUND } : undefined;
    }
    const v = ts.isIdentifier(callee) || ts.isArrowFunction(callee) || ts.isFunctionExpression(callee) ? this.valueOf(callee, bound, depth) : OTHER;
    return v.k === "fn" && v.alts.length === 1 ? v.alts[0] : undefined;
  }

  private packageOf(id: ts.Identifier): string | undefined {
    return declarationOf(id)?.kind === "import" ? packageImport(id.getSourceFile(), id.text)?.module : undefined;
  }

  private callValue(e: ts.CallExpression, bound: Bound, depth: number): Val {
    const callee = strip(e.expression);
    const arg = (i: number): Val => {
      const a = e.arguments[i];
      return a === undefined || ts.isSpreadElement(a) ? OTHER : this.valueOf(a, bound, depth + 1);
    };
    const only = (v: Val): Val => (v.k === "input" || v.k === "secret" ? v : OTHER);
    if (ts.isIdentifier(callee)) {
      if (/^(?:headers|cookies)$/.test(callee.text) && this.packageOf(callee) === "next/headers") return INPUT;
      if (/^(?:String|encodeURIComponent|decodeURIComponent|atob|btoa)$/.test(callee.text) && declarationOf(callee) === undefined) return only(arg(0));
      if (callee.text === "createHmac" && /^(?:node:)?crypto$/.test(this.packageOf(callee) ?? "")) return arg(1).k === "secret" ? SECRET : OTHER;
    } else if (ts.isPropertyAccessExpression(callee)) {
      const method = callee.name.text;
      if (NOT_THE_VALUE_METHOD.test(method)) return OTHER;
      const receiver = this.valueOf(callee.expression, bound, depth + 1);
      if (receiver.k === "input") return INPUT;
      if (receiver.k === "secret") return KEEPS_THE_SECRET.test(method) ? SECRET : OTHER;
      const root = strip(callee.expression);
      // `createHash("sha256").update(value)`: the digest stands for the value hashed.
      if (method === "update" && ts.isCallExpression(root)) {
        const hash = strip(root.expression);
        const name = ts.isIdentifier(hash) ? hash : ts.isPropertyAccessExpression(hash) && ts.isIdentifier(strip(hash.expression)) ? hash.name : undefined;
        const owner = ts.isIdentifier(hash) ? hash : ts.isPropertyAccessExpression(hash) ? (strip(hash.expression) as ts.Identifier) : undefined;
        if (name?.text === "createHash" && owner !== undefined && (/^(?:node:)?crypto$/.test(this.packageOf(owner) ?? "") || (owner !== hash && owner.text === "crypto" && declarationOf(owner) === undefined))) return only(arg(0));
      }
      if (ts.isIdentifier(root)) {
        const d = declarationOf(root);
        const global = d === undefined;
        if (global && ((root.text === "Buffer" && method === "from") || (root.text === "JSON" && method === "parse") || (root.text === "Object" && (method === "fromEntries" || method === "assign")))) return only(arg(0));
        if (method === "createHmac" && (global ? root.text === "crypto" : /^(?:node:)?crypto$/.test(this.packageOf(root) ?? ""))) return arg(1).k === "secret" ? SECRET : OTHER;
      } else if (method === "encode" && ts.isNewExpression(root) && ts.isIdentifier(root.expression) && root.expression.text === "TextEncoder" && declarationOf(root.expression) === undefined) return only(arg(0));
    }
    // An application function: what its returns evaluate to, with its parameters bound.
    const f = this.calleeFn(callee, bound, depth);
    if (f === undefined) return OTHER;
    const called = { fn: f.fn, bound: this.bind(f, e.arguments, bound, depth) };
    return this.same(this.liveReturns(called, depth + 1).map((r) => (r === undefined ? UNDEFINED : this.valueOf(r, called.bound, depth + 1))));
  }

  // The parameters of a call, bound to what the call site passes (GitLab #2279): never to what a
  // parameter is called.
  private bind(ref: FnRef, args: readonly ts.Expression[], caller: Bound, depth: number): Bound {
    const bound = new Map(ref.bound);
    const spread = args.findIndex((a) => ts.isSpreadElement(a));
    const at = (i: number): ts.Expression | undefined => {
      const a = spread >= 0 && i >= spread ? args[spread] : args[i];
      return a !== undefined && ts.isSpreadElement(a) ? a.expression : a;
    };
    const pattern = (name: ts.BindingPattern, a: ts.Expression | undefined, whole: Val) => {
      const literal = a !== undefined && ts.isObjectLiteralExpression(strip(a)) ? (strip(a) as ts.ObjectLiteralExpression) : undefined;
      for (const el of name.elements) {
        if (ts.isOmittedExpression(el)) continue;
        let v: Val = whole.k === "input" ? INPUT : OTHER;
        if (literal !== undefined) {
          const p = literal.properties.find((x) => propName(x) !== undefined && propName(x) === propName(el));
          v = p !== undefined && ts.isPropertyAssignment(p) ? this.valueOf(p.initializer, caller, depth + 1) : p !== undefined && ts.isShorthandPropertyAssignment(p) ? this.valueOf(p.name, caller, depth + 1) : OTHER;
        }
        if (ts.isIdentifier(el.name)) bound.set(el, v);
        else pattern(el.name, undefined, v.k === "input" ? INPUT : OTHER);
      }
    };
    ref.fn.parameters.forEach((p, i) => {
      if (p.dotDotDotToken) {
        const rest = args.slice(i).map((a) => this.valueOf(ts.isSpreadElement(a) ? a.expression : a, caller, depth + 1));
        if (ts.isIdentifier(p.name)) bound.set(p, rest.length > 0 && rest.every((v) => v.k === "input") ? INPUT : OTHER);
        return;
      }
      const a = at(i);
      const passed = a === undefined ? UNDEFINED : this.valueOf(a, caller, depth + 1);
      // A default replaces a missing argument with a value this judgement does not follow.
      const v = p.initializer && passed.k === "const" && passed.type === "undefined" ? OTHER : passed;
      if (ts.isIdentifier(p.name)) bound.set(p, v);
      else pattern(p.name, a, v);
    });
    return bound;
  }

  // The `return` expressions a call can reach, leaving out branches the bound arguments rule out
  // (`withError(scope, handler)` against `withError(handler)`). A bare `return` is undefined.
  private liveReturns(ref: FnRef, depth: number): (ts.Expression | undefined)[] {
    const { fn, bound } = ref;
    if (fn.body === undefined) return [];
    if (!ts.isBlock(fn.body)) return [fn.body];
    const out: (ts.Expression | undefined)[] = [];
    const nested = (n: ts.Node): void => {
      if (ts.isReturnStatement(n)) out.push(n.expression);
      else if (!ts.isFunctionLike(n) && !ts.isClassLike(n)) ts.forEachChild(n, nested);
    };
    const walk = (stmts: readonly ts.Statement[]): boolean => {
      for (const s of stmts) {
        if (ts.isReturnStatement(s)) {
          out.push(s.expression);
          return true;
        }
        if (ts.isThrowStatement(s)) return true;
        if (ts.isBlock(s)) {
          if (walk(s.statements)) return true;
        } else if (ts.isIfStatement(s)) {
          const c = this.staticCond(s.expression, bound, depth);
          const then = c === false ? false : walk(statementsOf(s.thenStatement));
          const other = c === true || !s.elseStatement ? false : walk(statementsOf(s.elseStatement));
          if (c === true ? then : c === false ? other : then && other) return true;
        } else if (ts.isTryStatement(s)) {
          const tried = walk(s.tryBlock.statements);
          const caught = s.catchClause ? walk(s.catchClause.block.statements) : true;
          if ((s.finallyBlock && walk(s.finallyBlock.statements)) || (tried && caught)) return true;
        } else nested(s);
      }
      return false;
    };
    walk(fn.body.statements);
    return out;
  }

  private secretPair(a: ts.Expression | undefined, b: ts.Expression | undefined, bound: Bound, depth: number): boolean {
    if (a === undefined || b === undefined) return false;
    const x = this.valueOf(a, bound, depth + 1).k;
    const y = this.valueOf(b, bound, depth + 1).k;
    return (x === "input" && y === "secret") || (x === "secret" && y === "input");
  }

  private timingSafeEqual(callee: ts.Expression): boolean {
    const crypto = (id: ts.Identifier) => /^(?:node:)?crypto$/.test(this.packageOf(id) ?? "");
    if (ts.isIdentifier(callee)) return callee.text === "timingSafeEqual" && crypto(callee);
    if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== "timingSafeEqual") return false;
    const root = strip(callee.expression);
    return ts.isIdentifier(root) && (declarationOf(root) === undefined ? root.text === "crypto" : crypto(root));
  }

  // An operand that reads only the secret (`secret`, `!secret`, `secret !== ""`, `secret == null`):
  // whether the check is configured, never anything about the request.
  private readsOnlySecret(e0: ts.Expression, bound: Bound, depth: number): boolean {
    let e = strip(e0);
    while (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) e = strip(e.operand);
    if (ts.isBinaryExpression(e) && EQUALITY.has(e.operatorToken.kind)) {
      const l = this.valueOf(e.left, bound, depth + 1).k;
      const r = this.valueOf(e.right, bound, depth + 1).k;
      return (l === "secret" && r === "const") || (l === "const" && r === "secret");
    }
    return this.valueOf(e, bound, depth + 1).k === "secret";
  }

  private truthiness(e0: ts.Expression, bound: Bound, depth: number): boolean | undefined {
    const e = strip(e0);
    if (ts.isNewExpression(e)) return true;
    // `Response.json(…)`, `NextResponse.redirect(…)`: a response object.
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && ts.isIdentifier(e.expression.expression) && /^(?:Response|NextResponse)$/.test(e.expression.expression.text)) {
      const d = declarationOf(e.expression.expression);
      if (d === undefined || d.kind === "import") return true;
    }
    const v = this.valueOf(e, bound, depth + 1);
    return v.k === "const" ? v.truthy : v.k === "fn" ? true : undefined;
  }

  // Clause (c): the truthiness of `e` when the secret does not match, or undefined when `e` is not
  // settled by a comparison of request input with the secret. `flatten`: `e` is returned from an
  // async function, so a promise it holds is awaited by that function's caller.
  private sense(e0: ts.Expression, bound: Bound, depth: number, flatten = false): Sense | undefined {
    if (this.spent(depth)) return undefined;
    let e = stripTypes(e0);
    let awaited = flatten;
    while (ts.isAwaitExpression(e)) {
      awaited = true;
      e = stripTypes(e.expression);
    }
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
      const s = this.sense(e.operand, bound, depth + 1);
      return s === undefined ? undefined : flip(s);
    }
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      // Strict equality only: under `==` an unset secret equals a missing header (GitLab #2295).
      if (op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsEqualsToken) {
        if (!this.secretPair(e.left, e.right, bound, depth)) return undefined;
        return op === ts.SyntaxKind.EqualsEqualsEqualsToken ? "falsy" : "truthy";
      }
      if (op !== ts.SyntaxKind.AmpersandAmpersandToken && op !== ts.SyntaxKind.BarBarToken) return undefined;
      const l = this.sense(e.left, bound, depth + 1);
      const r = this.sense(e.right, bound, depth + 1);
      // `a && b` is falsy when either side is, `a || b` truthy when either side is: one operand of
      // that sense settles the result whatever stands beside it.
      const settles: Sense = op === ts.SyntaxKind.AmpersandAmpersandToken ? "falsy" : "truthy";
      if (l === settles || r === settles) return settles;
      if (l !== undefined && r !== undefined) return l;
      const one = l ?? r;
      return one !== undefined && this.readsOnlySecret(l === undefined ? e.left : e.right, bound, depth) ? one : undefined;
    }
    if (ts.isConditionalExpression(e)) {
      const c = this.sense(e.condition, bound, depth + 1);
      if (c === undefined) return undefined;
      const mismatch = this.truthiness(c === "truthy" ? e.whenTrue : e.whenFalse, bound, depth);
      const match = this.truthiness(c === "truthy" ? e.whenFalse : e.whenTrue, bound, depth);
      return mismatch === undefined || match === undefined || mismatch === match ? undefined : mismatch ? "truthy" : "falsy";
    }
    if (ts.isIdentifier(e)) return this.localSense(e, bound, depth);
    if (!ts.isCallExpression(e)) return undefined;
    const callee = strip(e.expression);
    if (this.timingSafeEqual(callee)) return e.arguments.length === 2 && this.secretPair(e.arguments[0], e.arguments[1], bound, depth) ? "falsy" : undefined;
    if (ts.isIdentifier(callee) && callee.text === "Boolean" && declarationOf(callee) === undefined) return e.arguments[0] === undefined ? undefined : this.sense(e.arguments[0], bound, depth + 1);
    const f = this.calleeFn(callee, bound, depth);
    // 355-S1-3: an async helper's promise is always truthy; only its awaited result is the check.
    if (f === undefined || (isAsync(f.fn) && !awaited)) return undefined;
    return this.predicate({ fn: f.fn, bound: this.bind(f, e.arguments, bound, depth) }, depth + 1);
  }

  // A local that holds a comparison's result: every assignment to it is a comparison of one sense
  // or a constant that fails closed (`let valid = false; try { valid = timingSafeEqual(…) } catch {
  // valid = false }`). One assignment of anything else (`ok = true`) and it holds nothing known.
  private localSense(id: ts.Identifier, bound: Bound, depth: number): Sense | undefined {
    const d = declarationOf(id);
    if (d?.kind !== "var" || d.element !== undefined || this.reading.has(d.decl)) return undefined;
    const w = this.writes(d.decl, id.text);
    if (w.opaque) return undefined;
    this.reading.add(d.decl);
    try {
      let found: Sense | undefined;
      const constants: boolean[] = d.decl.initializer === undefined ? [false] : [];
      for (const src of [...(d.decl.initializer ? [d.decl.initializer] : []), ...w.rhs.filter((r) => !this.dead(r, bound, depth))]) {
        const s = this.sense(src, bound, depth + 1);
        if (s !== undefined) {
          if (found !== undefined && found !== s) return undefined;
          found = s;
          continue;
        }
        const t = this.truthiness(src, bound, depth);
        if (t === undefined) return undefined;
        constants.push(t);
      }
      return found !== undefined && constants.every((t) => t === (found === "truthy")) ? found : undefined;
    } finally {
      this.reading.delete(d.decl);
    }
  }

  // A helper whose RESULT is the check (clause c through a helper): every result a caller who does
  // not hold the secret can get has one truthiness, which is the helper's sense. Results only a
  // matching caller reaches are not constrained; a result of unknown truthiness on a mismatch path,
  // or one of the other truthiness (`if (dev) return true`), refuses the helper.
  private predicate(ref: FnRef, depth: number): Sense | undefined {
    if (this.spent(depth)) return undefined;
    const key = this.key("predicate", ref);
    const memo = this.memo.get(key);
    if (memo !== undefined) return memo === null || typeof memo === "boolean" ? undefined : memo;
    this.memo.set(key, null);
    const r = this.predicateOf(ref, depth);
    if (this.steps <= SECRET_JUDGE_STEPS) this.memo.set(key, r ?? null);
    else this.memo.delete(key);
    return r;
  }

  private predicateOf(ref: FnRef, depth: number): Sense | undefined {
    const { fn, bound } = ref;
    if (fn.body === undefined) return undefined;
    const flatten = isAsync(fn);
    if (!ts.isBlock(fn.body)) return this.sense(fn.body, bound, depth, flatten);
    const exits: (Sense | "unknown")[] = [];
    let sited = false;
    const result = (e: ts.Expression | undefined): void => {
      if (e === undefined) return void exits.push("falsy");
      const s = this.sense(e, bound, depth, flatten);
      if (s !== undefined) sited = true;
      const t = s === undefined ? this.truthiness(e, bound, depth) : undefined;
      exits.push(s ?? (t === undefined ? "unknown" : t ? "truthy" : "falsy"));
    };
    const nested = (n: ts.Node): void => {
      if (ts.isReturnStatement(n)) result(n.expression);
      else if (!ts.isFunctionLike(n) && !ts.isClassLike(n)) ts.forEachChild(n, nested);
    };
    // Returns whether the statements always exit, and whether only a matching caller runs what
    // follows them. `matchOnly`: only a matching caller runs these statements.
    const walk = (stmts: readonly ts.Statement[], matchOnly: boolean): { exit: boolean; matchOnly: boolean } => {
      for (const s of stmts) {
        if (ts.isReturnStatement(s)) {
          if (!matchOnly) result(s.expression);
          return { exit: true, matchOnly };
        }
        if (ts.isThrowStatement(s)) {
          if (!matchOnly && this.swallowed(s, fn, "throw")) exits.push("unknown");
          return { exit: true, matchOnly };
        }
        if (ts.isBlock(s)) {
          const inner = walk(s.statements, matchOnly);
          if (inner.exit) return inner;
          matchOnly = inner.matchOnly;
        } else if (ts.isIfStatement(s)) {
          const then = statementsOf(s.thenStatement);
          const other = s.elseStatement ? statementsOf(s.elseStatement) : undefined;
          const fixed = this.staticCond(s.expression, bound, depth);
          if (fixed !== undefined) {
            const live = fixed ? then : other;
            const inner = live ? walk(live, matchOnly) : { exit: false, matchOnly };
            if (inner.exit) return inner;
            matchOnly = inner.matchOnly;
            continue;
          }
          const sn = matchOnly ? undefined : this.sense(s.expression, bound, depth);
          if (sn !== undefined) {
            sited = true;
            const mismatch = sn === "truthy" ? then : other;
            const match = sn === "truthy" ? other : then;
            const bad = mismatch ? walk(mismatch, false).exit : false;
            const good = match ? walk(match, true).exit : false;
            if (bad && good) return { exit: true, matchOnly };
            if (bad) matchOnly = true;
            continue;
          }
          const a = walk(then, matchOnly).exit;
          const b = other ? walk(other, matchOnly).exit : false;
          if (a && b) return { exit: true, matchOnly };
        } else if (ts.isTryStatement(s)) {
          const tried = walk(s.tryBlock.statements, matchOnly);
          const caught = s.catchClause ? walk(s.catchClause.block.statements, matchOnly).exit : true;
          if ((s.finallyBlock && walk(s.finallyBlock.statements, matchOnly).exit) || (tried.exit && caught)) return { exit: true, matchOnly };
          // A mismatch that left the `try` for good (its `catch`, if any, exits too) does not come back.
          if (caught) matchOnly = tried.matchOnly;
        } else if (!matchOnly) nested(s);
      }
      return { exit: false, matchOnly };
    };
    const end = walk(fn.body.statements, false);
    // Falling off the end returns undefined.
    if (!end.exit && !end.matchOnly) exits.push("falsy");
    const [first] = exits;
    return sited && first !== undefined && first !== "unknown" && exits.every((x) => x === first) ? first : undefined;
  }

  // Whether a throw or deny call at `n` is caught, inside `fn`, by a `catch` that carries on. In a
  // handler a `catch` that returns still ends the request; in a helper it must throw again.
  private swallowed(n: ts.Node, fn: Fn, how: "any" | "throw"): boolean {
    for (let c = n; c !== fn && !ts.isSourceFile(c); c = c.parent) {
      const p = c.parent;
      if (ts.isTryStatement(p) && p.tryBlock === c && p.catchClause && !this.exits(p.catchClause.block, fn, how)) return true;
    }
    return false;
  }

  private denyCall(e0: ts.Expression): boolean {
    const e = strip(e0);
    return ts.isCallExpression(e) && ts.isIdentifier(e.expression) && DENY_CALL.test(e.expression.text) && this.packageOf(e.expression) !== undefined;
  }

  // Whether a statement always leaves the function: a `return` (in a handler), a throw or deny call
  // no `catch` swallows, a block ending in one, or an `if` whose two branches both do.
  private exits(s: ts.Statement, fn: Fn, how: "any" | "throw"): boolean {
    if (ts.isBlock(s)) {
      const last = s.statements.at(-1);
      return last !== undefined && this.exits(last, fn, how);
    }
    if (ts.isReturnStatement(s)) return how === "any";
    if (ts.isThrowStatement(s)) return !this.swallowed(s, fn, how);
    if (ts.isExpressionStatement(s)) return this.denyCall(s.expression) && !this.swallowed(s, fn, how);
    return ts.isIfStatement(s) && s.elseStatement !== undefined && this.exits(s.thenStatement, fn, how) && this.exits(s.elseStatement, fn, how);
  }

  // The branch a non-matching caller takes ends the function AND is not the route's work in disguise
  // (an inverted check, `if (!ok) return handler(req)`): it awaits nothing and calls no function it
  // was handed. A denial needs neither; the work a route protects needs one or the other.
  private refuses(branch: ts.Statement, fn: Fn, how: "any" | "throw"): boolean {
    if (!this.exits(branch, fn, how)) return false;
    let works = false;
    const visit = (n: ts.Node): void => {
      if (works || ts.isFunctionLike(n)) return;
      if (ts.isAwaitExpression(n) || (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && declarationOf(n.expression)?.kind === "param")) works = true;
      else ts.forEachChild(n, visit);
    };
    visit(branch);
    return !works;
  }

  // What follows `if (<matches>) { …; return … }` with no `else` runs only for a caller who does not
  // match. It is a denial only when it is nothing but one: a throw, a deny call, or a `return` of a
  // 4xx response, after at most one other statement. Anything longer is the route's work.
  private denial(rest: readonly ts.Statement[], fn: Fn, how: "any" | "throw"): boolean {
    const last = rest.at(-1);
    if (last === undefined || rest.length > 2 || (rest.length === 2 && !ts.isExpressionStatement(rest[0] as ts.Statement))) return false;
    if (!ts.isReturnStatement(last)) return this.exits(last, fn, how);
    return how === "any" && this.denialReturn(last);
  }

  // The statements every call of a function runs, in order: its body, the `try` blocks in it, and
  // the branch of an `if` the bound arguments settle. Not a branch, a loop body, a `catch` or a
  // nested function: a check there runs for some requests only (GitLab #2284's class).
  private *mainline(stmts: readonly ts.Statement[], bound: Bound, depth: number): Generator<{ s: ts.Statement; rest: readonly ts.Statement[] }, boolean> {
    for (const [i, s] of stmts.entries()) {
      if (ts.isBlock(s)) {
        if (yield* this.mainline(s.statements, bound, depth)) return true;
      } else if (ts.isTryStatement(s)) {
        if (yield* this.mainline(s.tryBlock.statements, bound, depth)) return true;
      } else {
        const fixed = ts.isIfStatement(s) ? this.staticCond(s.expression, bound, depth) : undefined;
        if (ts.isIfStatement(s) && fixed !== undefined) {
          const live = fixed ? s.thenStatement : s.elseStatement;
          if (live && (yield* this.mainline(statementsOf(live), bound, depth))) return true;
          continue;
        }
        yield { s, rest: stmts.slice(i + 1) };
        if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) return true;
      }
    }
    return false;
  }

  // Clause (d). `entry`: `ref` is the request's handler, and the request ends on a mismatch.
  // `asserts`: `ref` is a helper that throws (or calls a deny) on a mismatch, so its caller need
  // only run it.
  private denies(ref: FnRef, mode: "entry" | "asserts", depth: number): boolean {
    if (this.spent(depth)) return false;
    const key = this.key(mode, ref);
    const memo = this.memo.get(key);
    if (memo !== undefined) return memo === true;
    this.memo.set(key, null);
    const r = this.deniesOf(ref, mode, depth);
    if (this.steps <= SECRET_JUDGE_STEPS) this.memo.set(key, r);
    else this.memo.delete(key);
    return r;
  }

  private deniesOf(ref: FnRef, mode: "entry" | "asserts", depth: number): boolean {
    const { fn, bound } = ref;
    if (fn.body === undefined) return false;
    if (!ts.isBlock(fn.body)) return mode === "entry" && this.delegates(fn.body, ref, depth);
    let last: ts.Statement | undefined;
    for (const { s, rest } of this.mainline(fn.body.statements, bound, depth)) {
      last = s;
      if (this.statementDenies(s, rest, ref, mode, depth)) return true;
      // "On every path": a statement before the check that can end the function WITHOUT denying
      // (`if (req.method === "GET") return work()`, `if (!header) return ok`) lets a caller past it.
      if (this.leavesUnchecked(s, ref, mode, depth)) return false;
    }
    return mode === "entry" && last !== undefined && ts.isReturnStatement(last) && last.expression !== undefined && this.delegates(last.expression, ref, depth);
  }

  // Whether a statement that comes before the check can return without denying. A `return` is
  // harmless when only a caller who MATCHES reaches it (the match branch of an `if` on the comparison),
  // when it is a denial (a 4xx or 5xx response, a deny call), or when it hands the request to a
  // function a known request verifier built (REQUEST_VERIFIERS). In a helper that throws on a
  // mismatch, any earlier `return` lets the caller through.
  private leavesUnchecked(s: ts.Statement, ref: FnRef, mode: "entry" | "asserts", depth: number): boolean {
    const { bound } = ref;
    let leaves = false;
    const visit = (n: ts.Node): void => {
      if (leaves || ts.isFunctionLike(n) || ts.isClassLike(n)) return;
      if (ts.isReturnStatement(n)) {
        if (mode === "asserts" || !(this.denialReturn(n) || this.constantAnswer(n.expression) || this.verifiedHandOff(n.expression))) leaves = true;
        return;
      }
      if (ts.isIfStatement(n)) {
        const fixed = this.staticCond(n.expression, bound, depth);
        const sn = fixed === undefined ? this.sense(n.expression, bound, depth) : undefined;
        if (fixed !== true && sn !== "falsy") visit(n.thenStatement);
        if (n.elseStatement && fixed !== false && sn !== "truthy") visit(n.elseStatement);
        return;
      }
      ts.forEachChild(n, visit);
    };
    if (!ts.isReturnStatement(s)) visit(s);
    return leaves;
  }

  // `return new Response("no", { status: 401 })`, `return res.status(405).end()`, `return notFound()`,
  // or a bare `return` straight after a statement that sent such a status.
  private denialReturn(r: ts.ReturnStatement): boolean {
    const sent = (e: ts.Expression): boolean => {
      let status = this.denyCall(e);
      const visit = (n: ts.Node): void => {
        if (status || ts.isFunctionLike(n)) return;
        const p = n.parent;
        const code = ts.isNumericLiteral(n) ? Number(n.text) : 0;
        if (code >= 400 && code < 600 && ((ts.isPropertyAssignment(p) && propName(p) === "status") || (ts.isCallExpression(p) && ts.isPropertyAccessExpression(p.expression) && /^(?:status|sendStatus|writeHead)$/.test(p.expression.name.text)))) status = true;
        else ts.forEachChild(n, visit);
      };
      visit(e);
      return status;
    };
    if (r.expression !== undefined) return sent(r.expression);
    const block = r.parent;
    const before = ts.isBlock(block) ? block.statements[block.statements.indexOf(r) - 1] : undefined;
    return before !== undefined && ts.isExpressionStatement(before) && sent(before.expression);
  }

  // `return NextResponse.json({ status: "ok" })`: a response built from literals alone carries nothing
  // the route read (inbox-zero's /api/health answers a load balancer this way before its key check).
  private constantAnswer(e: ts.Expression | undefined): boolean {
    if (e === undefined) return false;
    let constant = true;
    const visit = (n: ts.Node): void => {
      if (!constant) return;
      if (ts.isIdentifier(n)) {
        const p = n.parent;
        const label = (ts.isPropertyAccessExpression(p) && p.name === n) || (ts.isPropertyAssignment(p) && p.name === n);
        if (!label && !(/^(?:Response|NextResponse|undefined)$/.test(n.text) && declarationOf(n)?.kind !== "var" && declarationOf(n)?.kind !== "param")) constant = false;
      } else if (ts.isFunctionLike(n) || ts.isAwaitExpression(n) || ts.isShorthandPropertyAssignment(n) || ts.isSpreadElement(n) || ts.isSpreadAssignment(n) || ts.isTemplateExpression(n) || n.kind === ts.SyntaxKind.ThisKeyword) constant = false;
      else ts.forEachChild(n, visit);
    };
    visit(e);
    return constant;
  }

  // `return verified(request, context)` where `verified` is what a known request verifier of a
  // library returned (`const verified = verifySignatureAppRouter(handler)`): that path is checked by
  // the library, not left open.
  private verifiedHandOff(e0: ts.Expression | undefined): boolean {
    const e = e0 === undefined ? undefined : strip(e0);
    if (e === undefined || !ts.isCallExpression(e)) return false;
    let built: ts.Expression = strip(e.expression);
    if (ts.isIdentifier(built)) {
      const d = declarationOf(built);
      if (d?.kind !== "var" || d.element !== undefined || d.decl.initializer === undefined || this.writes(d.decl, built.text).rhs.length > 0) return false;
      built = strip(d.decl.initializer);
    }
    if (!ts.isCallExpression(built) || !ts.isIdentifier(built.expression) || declarationOf(built.expression)?.kind !== "import") return false;
    const b = this.bindings.read(this.path(built), built.expression.text);
    return b.kind === "library" && REQUEST_VERIFIERS.some((v) => v.module.test(b.module) && v.name.test(b.name));
  }

  private statementDenies(s: ts.Statement, rest: readonly ts.Statement[], ref: FnRef, mode: "entry" | "asserts", depth: number): boolean {
    const { fn, bound } = ref;
    const how = mode === "entry" ? "any" : "throw";
    if (ts.isIfStatement(s)) {
      const sn = this.sense(s.expression, bound, depth);
      if (sn === "truthy" && this.refuses(s.thenStatement, fn, how)) return true;
      if (sn === "falsy" && (s.elseStatement ? this.refuses(s.elseStatement, fn, how) : this.exits(s.thenStatement, fn, "any") && this.denial(rest, fn, how))) return true;
    }
    // What the statement RUNS denies, whatever is done with the result: an assert, `ok || deny()`, or
    // a call of a helper that throws on a mismatch, where the statement always makes that call (its own
    // expression, under `!` or `await`). A throw a `catch` swallows denies nothing.
    if (this.swallowed(s, fn, how)) return false;
    const values = ts.isExpressionStatement(s) || ts.isIfStatement(s) ? [s.expression] : ts.isReturnStatement(s) && s.expression ? [s.expression] : ts.isVariableStatement(s) ? s.declarationList.declarations.flatMap((d) => (d.initializer ? [d.initializer] : [])) : [];
    for (const v of values) {
      let e = stripTypes(v);
      let awaited = ts.isReturnStatement(s);
      for (;;) {
        if (ts.isAwaitExpression(e)) awaited = true;
        else if (!(ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)) break;
        e = stripTypes(ts.isAwaitExpression(e) ? e.expression : e.operand);
      }
      // `ok || deny()`, `bad && deny()`.
      if (ts.isExpressionStatement(s) && ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.BarBarToken || e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)) {
        const need: Sense = e.operatorToken.kind === ts.SyntaxKind.BarBarToken ? "falsy" : "truthy";
        if (this.sense(e.left, bound, depth) === need && this.throwsWhenRun(e.right)) return true;
      }
      if (!ts.isCallExpression(e)) continue;
      const [first] = e.arguments;
      if (first !== undefined && this.assertCall(e) && this.sense(first, bound, depth) === "falsy") return true;
      const f = this.calleeFn(e.expression, bound, depth);
      // An async helper's rejection reaches this function only when it is awaited (or returned).
      if (f !== undefined && (!isAsync(f.fn) || awaited) && this.denies({ fn: f.fn, bound: this.bind(f, e.arguments, bound, depth) }, "asserts", depth + 1)) return true;
    }
    return false;
  }

  // `assert(x)`, `assert.ok(x)`, `invariant(x)` from a package: it throws when `x` is falsy.
  private assertCall(e: ts.CallExpression): boolean {
    const callee = strip(e.expression);
    const root = ts.isPropertyAccessExpression(callee) ? strip(callee.expression) : callee;
    if (!ts.isIdentifier(root) || !/^(?:assert|invariant)$/.test(root.text) || this.packageOf(root) === undefined) return false;
    return callee === root || (ts.isPropertyAccessExpression(callee) && /^(?:ok|strict)$/.test(callee.name.text));
  }

  // A deny call, or a function called on the spot whose body ends in a throw.
  private throwsWhenRun(e0: ts.Expression): boolean {
    const e = strip(e0);
    if (this.denyCall(e)) return true;
    if (!ts.isCallExpression(e)) return false;
    const callee = strip(e.expression);
    if (!(ts.isArrowFunction(callee) || ts.isFunctionExpression(callee)) || !ts.isBlock(callee.body)) return false;
    const last = callee.body.statements.at(-1);
    return last !== undefined && ts.isThrowStatement(last) && !this.swallowed(last, callee, "throw");
  }

  // `<storage>.run(store, fn)` on a Node AsyncLocalStorage: it calls `fn` and returns its result.
  private asyncLocalStorage(e0: ts.Expression, depth = 0): boolean {
    const e = strip(e0);
    if (ts.isNewExpression(e)) return ts.isIdentifier(e.expression) && /^(?:node:)?async_hooks$/.test(this.packageOf(e.expression) ?? "") && packageImport(e.getSourceFile(), e.expression.text)?.name === "AsyncLocalStorage";
    if (!ts.isIdentifier(e) || depth > 1) return false;
    const d = declarationOf(e);
    if (d?.kind === "var") return d.element === undefined && d.decl.initializer !== undefined && ts.isSourceFile(d.scope) && this.writes(d.decl, e.text).rhs.length === 0 && this.asyncLocalStorage(d.decl.initializer, depth + 1);
    if (d?.kind !== "import") return false;
    const from = this.bindings.importedFrom(this.path(e), e.text);
    const target = from === undefined ? undefined : this.sources.get(from.path);
    const decl = target === undefined || from === undefined ? undefined : topLevelDeclarations(target).get(from.name);
    return decl !== undefined && ts.isVariableDeclaration(decl) && decl.initializer !== undefined && this.asyncLocalStorage(decl.initializer, depth + 1);
  }

  // A handler that hands the request on: its final `return` is a call (or a local holding one) of a
  // function that itself denies as a handler, with the arguments this one passes. That function's
  // result is this one's result, so its early return is the response.
  private delegates(e0: ts.Expression, ref: FnRef, depth: number): boolean {
    const { fn, bound } = ref;
    let e = strip(e0);
    if (ts.isIdentifier(e)) {
      const d = declarationOf(e);
      if (d?.kind !== "var" || d.element !== undefined || d.decl.initializer === undefined) return false;
      const w = this.writes(d.decl, e.text);
      if (w.opaque || w.rhs.length > 0) return false;
      let owner: ts.Node = d.decl;
      while (!ts.isSourceFile(owner) && !ts.isFunctionLike(owner)) owner = owner.parent;
      if (owner !== fn) return false;
      e = strip(d.decl.initializer);
    }
    if (!ts.isCallExpression(e)) return false;
    const callee = strip(e.expression);
    let targets: FnRef[] = [];
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === "run" && e.arguments.length === 2 && this.asyncLocalStorage(callee.expression)) {
      const v = this.valueOf(e.arguments[1] as ts.Expression, bound, depth + 1);
      if (v.k === "fn") targets = [...v.alts];
    } else {
      const v = ts.isIdentifier(callee) ? this.valueOf(callee, bound, depth + 1) : undefined;
      const member = v === undefined ? this.calleeFn(callee, bound, depth) : undefined;
      const alts = v?.k === "fn" ? v.alts : member ? [member] : [];
      targets = alts.map((a) => ({ fn: a.fn, bound: this.bind(a, e.arguments, bound, depth) }));
    }
    return targets.length > 0 && targets.every((t) => this.denies(t, "entry", depth + 1));
  }
}

// How deep a helper's own helpers are judged (the route's direct callee is depth 1).
const HELPER_DEPTH = 6;

// A helper's parameters bound to what the call site passes: a function value (`withMiddleware(handler,
// authMiddleware)`), so a helper that calls its parameter is judged by the function it was handed.
type Params = ReadonlyMap<string, Binding>;
const NO_PARAMS: Params = new Map();
const NO_CLIENTS: ReadonlySet<ts.Node> = new Set();

// `cleared` false when the route makes no check this pass credits, with `cookieRead` naming the
// Supabase auth.getSession() call it makes instead, if any (GitLab #2283); `byName` names the call it
// was cleared on when that call was matched only by its name.
//
// GitLab #1965: a helper's BODY is judged the way the route's own code is (checksInline, in the
// helper's own module, its callees read through BindingReader), never by a session-like name
// appearing in its text: a data-access `getUser({ email })` in a local `handlePOST` is a row read,
// not a session check. The helper clears the route when that judgement finds a check and the helper
// can deny or the route uses its result (the #1439 rule); a session-like name on app code inside it
// clears the route only by that name, disclosed. A helper that calls one of its own parameters is
// judged by the function value the caller passed for it (inbox-zero's `withEmailAccount` hands
// `emailAccountMiddleware` to `withMiddleware`, which calls it), up to HELPER_DEPTH helpers deep.
// GateResolver still finds the helpers BindingReader does not read (a namespace import, a dynamic
// import), with the same structural test; its gateWhere is unchanged for its other callers.
function routeAuthenticates(path: string, sf: ts.SourceFile, gates: GateResolver, bindings: BindingReader, sources: Map<string, ts.SourceFile>, secrets: SecretJudge): { cleared: true; byName?: string } | { cleared: false; cookieRead?: string } {
  const pathOf = new Map([...sources].map(([p, s]) => [s, p] as const));
  // Per helper body and parameter binding: the judgement and the depth it was made with (a deeper
  // allowance can only add).
  const judged = new Map<string, { depth: number; r: InlineCheck }>();
  const signature = (node: ts.Node, params: Params) => `${pathOf.get(node.getSourceFile()) ?? ""}:${node.pos}|${[...params].map(([k, b]) => `${k}=${b.kind === "body" ? `${b.path}:${b.node.pos}` : b.kind === "library" ? `${b.module}#${b.member.join(".")}` : b.kind}`).join(",")}`;
  // GitLab #2283: the Supabase getSession a callee reaches, with the helper parameters the caller
  // passes a Supabase client (`clients`).
  const cookieReadIn = (hpath: string, clients: ReadonlySet<ts.Node>) => (callee: ts.Expression) => bindings.supabaseMember(hpath, callee, ["auth", "getSession"], clients);
  const judge = (hpath: string, hsf: ts.SourceFile, node: ts.Node, depth: number, params: Params, inputs: ReadonlySet<string>, clients: ReadonlySet<ts.Node> = NO_CLIENTS): InlineCheck => {
    const key = `${signature(node, params)}|${[...inputs].sort().join(",")}|${[...clients].map((c) => c.pos).join(",")}`;
    const memo = judged.get(key);
    if (memo && memo.depth >= depth) return memo.r;
    if (depth <= 0) return { hit: false };
    judged.set(key, { depth, r: { hit: false } }); // a recursive helper: the inner visit sees no check
    const bindingOf = (name: string) => params.get(name) ?? bindings.read(hpath, name);
    const own = (b: Binding & { kind: "body" }, call: ts.CallExpression) => helperCheck(b, call, node, depth - 1, hpath, hsf, bindingOf, inputs, clients);
    const r = checksInline(hsf, node, bindingOf, (member) => bindings.memberSessionApi(hpath, member), cookieReadIn(hpath, clients), methodReadIn(hpath, node, depth - 1), own, inputs);
    judged.set(key, { depth, r });
    return r;
  };
  // GitLab #2355: the Supabase getSession a class method makes, under the same rule a function helper is
  // read by (it can deny, or its caller uses its result). For the finding's words only.
  const methodReadIn = (hpath: string, caller: ts.Node, depth: number) => (callee: ts.PropertyAccessExpression, call: ts.CallExpression): string | undefined => {
    const method = bindings.methodOf(hpath, callee);
    const msf = method && sources.get(method.path);
    return method && msf && (canDeny(method.node) || resultIsConsumed(call, caller)) ? judge(method.path, msf, method.node, depth, NO_PARAMS, unboundInputs).cookieRead : undefined;
  };
  // GitLab #2279: a helper's parameter holds request input only when the call site passes request
  // input for it (an input of the caller, `headers()`/`cookies()`, or a value derived from them: an
  // identifier argument is read through the caller's own scope first, so a GET and a POST that each
  // declare `authHeader` still bind it, 355-R2-2). The parameters of a function the helper RETURNS are
  // not bound here: whether a returned function becomes the route's handler, and what it is called
  // with, is SecretJudge's question (355-R2-3, 355-S1-1).
  const helperCheck = (body: Binding & { kind: "body" }, call: ts.CallExpression, caller: ts.Node, depth: number, callerPath: string, callerSf: ts.SourceFile, callerBinding: (name: string) => Binding, callerInputs: ReadonlySet<string>, callerClients: ReadonlySet<ts.Node> = NO_CLIENTS): InlineCheck => {
    const hsf = sources.get(body.path);
    if (hsf === undefined || !(canDeny(body.node) || resultIsConsumed(call, caller) || isExportedInitializer(call))) return { hit: false };
    const params = new Map<string, Binding>();
    const inputs = new Set<string>();
    const clients = new Set<ts.Node>();
    if (isFunctionLike(body.node)) {
      body.node.parameters.forEach((p, i) => {
        const arg = call.arguments[i];
        if (arg === undefined) return;
        const a0 = unwrapValue(arg);
        const local = ts.isIdentifier(a0) && !callerInputs.has(a0.text) ? localDeclaration(a0)?.initializer : undefined;
        if (derives(callerSf, local ?? arg, "input", callerInputs)) for (const n of boundNames(p.name)) inputs.add(n);
        if (!ts.isIdentifier(p.name)) return;
        if (bindings.supabaseMember(callerPath, arg, [], callerClients)) clients.add(p);
        const a = unwrapValue(arg);
        if (ts.isArrowFunction(a) || ts.isFunctionExpression(a)) params.set(p.name.text, { kind: "body", path: callerPath, node: a });
        else if (ts.isIdentifier(a)) params.set(p.name.text, callerBinding(a.text));
      });
    }
    const r = judge(body.path, hsf, body.node, depth, params, inputs, clients);
    if (!r.hit && r.byName === undefined && r.cookieRead !== undefined) refusedHelpers.add(body.node);
    return r;
  };
  // GitLab #2283: a helper whose bound call reads Supabase's getSession (its client parameter bound
  // to the caller's client) and nothing else. GateResolver re-reads the same helper with no binding,
  // so it is kept from clearing the route by name on that call.
  const refusedHelpers = new Set<ts.Node>();
  // A helper GateResolver finds without a call this pass reads: no parameter is known to hold request
  // input, not even one of a function it returns, since nothing shows that function becomes the
  // handler (GitLab #2279, 355-R2-3).
  const unboundInputs: ReadonlySet<string> = new Set<string>();
  let cookieRead: string | undefined;
  const structural = (hsf: ts.SourceFile, node: ts.Node) => {
    const hpath = pathOf.get(hsf);
    const r = hpath === undefined ? undefined : judge(hpath, hsf, node, HELPER_DEPTH, NO_PARAMS, unboundInputs);
    cookieRead ??= r?.cookieRead;
    return r?.hit === true;
  };
  let nameOnly: string | undefined;
  const byNameOnly = (hsf: ts.SourceFile, node: ts.Node) => {
    const hpath = pathOf.get(hsf);
    const label = hpath === undefined || refusedHelpers.has(node) ? undefined : judge(hpath, hsf, node, HELPER_DEPTH, NO_PARAMS, unboundInputs).byName;
    nameOnly ??= label;
    return label !== undefined;
  };
  const routeBinding = (name: string) => bindings.read(path, name);
  let byName: string | undefined;
  for (const root of routeRoots(sf)) {
    const rootInputs = entryParams(root);
    const inline = checksInline(sf, root, routeBinding, (member) => bindings.memberSessionApi(path, member), cookieReadIn(path, NO_CLIENTS), methodReadIn(path, root, HELPER_DEPTH), (b, call) => helperCheck(b, call, root, HELPER_DEPTH, path, sf, routeBinding, rootInputs), rootInputs, true);
    if (inline.hit || gates.gateWhere(structural, path, root) !== undefined) return { cleared: true };
    byName ??= inline.byName;
    cookieRead ??= inline.cookieRead;
    if (byName === undefined && gates.gateWhere(byNameOnly, path, root) !== undefined) byName = nameOnly;
  }
  // The strict judgement, after the parity one: it outranks a by-name clearance, which is weaker.
  if (secrets.routeChecks(path, sf)) return { cleared: true };
  return byName === undefined ? { cleared: false, cookieRead } : { cleared: true, byName };
}

/** Staged population counts, so a zero is legible as WHICH stage emptied. */
interface MwSoleAuthzCensus {
  middlewares: number;
  /** Middlewares matching an allowlisted gate shape. */
  gatingMiddlewares: number;
  /** Every other app-root middleware: disclosed as M1-MWSOLE-01. */
  unrecognizedMiddlewares: number;
  /** Request-entry routes behind a gate: its matcher admits them, or is not evaluable. */
  routes: number;
  /** Routes behind a gate that run a privileged read this pass recognizes (privilegedRead, #1658). */
  privilegedRoutes: number;
  /** Of the rest, routes whose only data access found is a call on a resolved client outside the recognized entry points (GitLab #1972). */
  unjudgedClientCalls: number;
  /** Privileged-read routes JUDGED: admitted, and not the target of the gate's own deny. */
  covered: number;
  /** Request-entry routes under a gate's root that its matcher excludes (any data access). */
  excluded: number;
  /** Privileged-read routes not judged: matcher not evaluable, or the deny sends the caller to the route itself. */
  unresolved: number;
  selfAuthenticated: number;
  /** Of those, routes cleared only by a session/verifier call matched by its name (a binding not read). */
  selfAuthenticatedByName: number;
  emitted: number;
}

// Why Next would not run this middleware file as written, or undefined. `projectRoot` holds
// next.config and package.json; `servedRoot` is where Next serves routes from (`app/`/`pages/` at
// the project root, else under `src/`). Next 16 loads a middleware at either convention level, the
// project root or `src/`, whichever holds the app (verified on next@16.2.10: `src/middleware.ts`
// beside a root `app/` and a root `middleware.ts` beside `src/app` both gated the page, probes L1
// and F3; next@16.2.10 dist/build/index.js treats `/` and `/src` as convention levels). That holds
// only from 16, so a middleware away from the app's own level needs a Next provably 16+.
function placementProblem(path: string, dir: string, projectRoot: string, servedRoot: string, siblings: readonly string[], files: ReadonlyMap<string, SourceInput>, allPaths: readonly string[]): string | undefined {
  const [, kind, ext] = MIDDLEWARE_FILE.exec(path) ?? [];
  if (notProduct(path)) return "it sits under a test, fixture or example directory, which this pass does not read as product code";
  if (siblings.length > 1) return `Next sees more than one middleware or proxy file for this app (${siblings.join(", ")}), and which one runs is not resolved`;
  const config = nextConfigProblem(projectRoot, files, allPaths);
  if (config) return config;
  if (!DEFAULT_PAGE_EXTENSIONS.has(ext ?? "")) return `its extension .${ext} is outside Next's default pageExtensions, so Next loads it only when next.config names that extension`;
  if (kind === "proxy") return proxyVersionProblem(projectRoot, files, allPaths);
  if (dir !== servedRoot) {
    const version = proxyVersionProblem(projectRoot, files, allPaths);
    if (version) return `it sits at ${dir || "the project root"}, not beside the app's ${servedRoot}app/ or ${servedRoot}pages/; Next loads it there from version 16, and ${version.replace(/^Next runs proxy\.\* only from version 16, and /, "")}`;
  }
  return undefined;
}

export function analyzeMiddlewareSoleAuthz(files: readonly SourceInput[], aliases: readonly PathAlias[] = collectPathAliases([...files]), targetPaths?: readonly string[], locked?: LockedVersions): { findings: Finding[]; census: MwSoleAuthzCensus } {
  const census: MwSoleAuthzCensus = { middlewares: 0, gatingMiddlewares: 0, unrecognizedMiddlewares: 0, routes: 0, privilegedRoutes: 0, unjudgedClientCalls: 0, covered: 0, excluded: 0, unresolved: 0, selfAuthenticated: 0, selfAuthenticatedByName: 0, emitted: 0 };
  const findings: Finding[] = [];
  const product = files.filter((f) => SOURCE_EXT.test(f.path) && !notProduct(f.path));
  const sources = new Map(product.map((f) => [f.path, parse(f.path, f.text)]));
  const byPath = new Map(files.map((f) => [f.path, f]));
  // Every path in the target when the caller has them (the registry passes the context's whole
  // path inventory, GitLab #1705), else every input path: an app whose only page is `page.mdx`
  // still has an app root, and its middleware is still disclosed (verifier probe D17).
  const allPaths = [...new Set([...(targetPaths ?? []), ...files.map((f) => f.path)])];
  const hasRoutes = (dir: string) => allPaths.some((p) => p.startsWith(`${dir}app/`) || p.startsWith(`${dir}pages/`));
  const gates = new GateResolver(sources, [...aliases]);
  const sourcePaths = new Set(sources.keys());
  const bindings = new BindingReader(sources, sourcePaths, [...aliases], new LibraryPackages(byPath));
  const secrets = new SecretJudge(sources, bindings);
  const matchedByName: string[] = [];
  const unjudgedCalls: string[] = [];
  const readContext: ReadContext = { sources, sourcePaths, aliases };

  const middlewares: (Middleware & { gate: Gate })[] = [];
  const unrecognized: Middleware[] = [];
  // A file at a project's convention level, the project root or its `src/`, where the project
  // serves an `app/` or `pages/` at either level, is Next's middleware; a
  // `utils/supabase/middleware.ts` helper is not.
  const candidates: { path: string; dir: string; projectRoot: string; servedRoot: string }[] = [];
  for (const path of allPaths.filter((p) => MIDDLEWARE_FILE.test(p) && !/(?:^|\/)node_modules\//.test(p) && !/\.d\.[cm]?ts$/.test(p)).sort()) {
    const dir = path.slice(0, path.lastIndexOf("/") + 1);
    const parent = dir.endsWith("src/") ? dir.slice(0, -4) : undefined;
    const projectRoot = parent !== undefined && (hasRoutes(parent) || hasRoutes(dir)) ? parent : hasRoutes(dir) || hasRoutes(`${dir}src/`) ? dir : undefined;
    if (projectRoot === undefined) continue;
    candidates.push({ path, dir, projectRoot, servedRoot: hasRoutes(projectRoot) ? projectRoot : `${projectRoot}src/` });
  }
  for (const { path, dir, projectRoot, servedRoot } of candidates) {
    census.middlewares++;
    const root = servedRoot;
    const siblings = candidates.filter((c) => c.projectRoot === projectRoot).map((c) => c.path);
    const placed = placementProblem(path, dir, projectRoot, servedRoot, siblings, byPath, allPaths);
    const sf = sources.get(path);
    let mw: Middleware;
    if (placed) mw = { path, root, why: placed, gate: undefined, matchers: undefined };
    else if (!sf) mw = { path, root, why: "it is not a file this pass reads", gate: undefined, matchers: undefined };
    else mw = readMiddleware(path, sf, root, projectRoot, byPath, allPaths, locked);
    if (mw.gate) {
      census.gatingMiddlewares++;
      middlewares.push({ ...mw, gate: mw.gate });
    } else unrecognized.push(mw);
  }
  census.unrecognizedMiddlewares = unrecognized.length;

  for (const mw of middlewares) {
    for (const [path, sf] of sources) {
      if (!path.startsWith(mw.root)) continue;
      const shape = routeShape(path.slice(mw.root.length), sf.text);
      if (shape === undefined || isClientModule(sf)) continue;
      const url = shape.url;
      // A route the matcher excludes is not behind the middleware at all, so it is counted apart
      // and never enters the "N routes sit behind it" scope statement.
      const coverage = middlewareCoverage(mw, url, shape);
      if (coverage === "excluded") {
        census.excluded++;
        continue;
      }
      census.routes++;
      const { read, unjudged } = privilegedRead(readContext, path, sf);
      if (!read) {
        if (unjudged !== undefined) unjudgedCalls.push(`\`${unjudged}\` in ${path}`);
        continue;
      }
      census.privilegedRoutes++;
      if (coverage === "unresolved" || mw.gate.target === url) {
        census.unresolved++;
        continue;
      }
      census.covered++;
      const cleared = routeAuthenticates(path, sf, gates, bindings, sources, secrets);
      if (cleared.cleared) {
        census.selfAuthenticated++;
        if (cleared.byName !== undefined) {
          census.selfAuthenticatedByName++;
          matchedByName.push(`\`${cleared.byName}\` in ${path}`);
        }
        continue;
      }
      census.emitted++;
      const what = `${READ_TEXT[read.kind]}${read.via ? ` through ${read.via.name} (${read.via.path})` : ""}`;
      const query = read.kind === "service-role" ? "service-role query" : READ_TEXT[read.kind];
      const runs = read.kind === "service-role" ? "a service-role (RLS-bypassing) query" : `a ${query}`;
      const database = read.kind === "service-role" ? "the database does not re-check either, because the service-role client bypasses RLS" : `this pass reads no database-side row policy behind a ${query}, which runs on the application's own database connection`;
      // GitLab #2283 (366-R1-1): a route whose only session read is Supabase's auth.getSession() is told
      // so, with the call, why it is no check and what to call instead; any other route keeps the text.
      const getSession = cleared.cookieRead;
      const noCheck = getSession
        ? `, and the code a request runs here reads the session with Supabase ${getSession}: auth.getSession() returns the session stored in the request's cookie without verifying it with Supabase Auth, so a forged or stale cookie passes it, and this pass does not count it as a check (GitLab #2283). It makes no other session/auth check whose outcome it uses, no throwing verifier call and no shared-secret comparison against request input, in its own body or in any helper this pass resolved`
        : ", and the code a request runs here makes no session/auth check whose outcome it uses, no throwing verifier call and no shared-secret comparison against request input, in its own body or in any helper this pass resolved";
      const recheck = getSession
        ? `Verify the caller in the route (or in a data-access function every caller goes through) before the ${query} runs: replace Supabase ${getSession} with auth.getUser() or auth.getClaims(), which verify the session with Supabase Auth, and check the role on the verified user. Keep the middleware as the first layer, not the only one.`
        : `Re-check the caller in the route (or in a data-access function every caller goes through): read the session server-side and verify the role before the ${query} runs. Keep the middleware as the first layer, not the only one.`;
      findings.push(
        mechanicalFinding({
          id: `AUTH-mw-sole-authz-${path.replace(/[^a-zA-Z0-9]+/g, "-")}`,
          title: `${path} — ${what} whose only authorization check found is ${mw.path}`,
          severity: "Medium",
          category: "Broken access control",
          taxonomy: "Middleware is the sole authorization layer for a privileged route",
          location: loc(path, sf, read.node),
          evidence: `Heuristic "mw-sole-authz": ${mw.path} matches the confirmed gate shape "${mw.gate.shape}" (${SHAPE_TEXT[mw.gate.shape]}), with the deny \`${mw.gate.deny}\`, and its matcher admits \`${url}\`, the URL this file serves. Scope of this claim: from the source as committed, this pass verified the gate's shape (read literally, not executed), the matcher, that next.config sets only keys it confirms leave routing and module resolution alone, that each verification library is a listed registry package with no override, and that the app's Next version is at or above the CVE-2025-29927 fix. It does not evaluate these build-time inputs: a Babel config, instrumentation.* files, committed .env* files, tsconfig path aliases in any file other than a tsconfig*.json or jsconfig*.json, and package.json browser, imports and exports aliases. Where it found one that could change the gate, it disclosed the middleware instead of making this claim. This file ${read.via ? `calls ${read.via.name} from ${read.via.path}, which runs ${runs}` : `runs ${runs}`}${noCheck}, so that middleware is the only authorization check this pass found between a caller and this data. Not examined: a check in a parent layout, a framework plugin, or a gateway outside the scanned tree.`,
          impact: `If the middleware stops running for this URL — a matcher edit, a framework middleware-bypass bug such as CVE-2025-29927 (one request header skipped Next.js middleware entirely), or a rewrite that lands here — no check this pass can see stands between the caller and the ${READ_TEXT[read.kind]}, and ${database}.`,
          fix: recheck,
          precisionTier: "review",
          cwe: ["CWE-862: Missing Authorization"],
          owasp: ["A01:2021 - Broken Access Control"],
        }),
      );
    }
  }
  census.unjudgedClientCalls = unjudgedCalls.length;
  findings.push(...coverageDisclosure(census), ...unrecognizedDisclosure(unrecognized), ...scopeDisclosure(census, matchedByName, unjudgedCalls));
  return { findings, census };
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

// Service-role routes behind a confirmed gate that were not judged are counted and disclosed.
function coverageDisclosure(census: MwSoleAuthzCensus): Finding[] {
  if (census.unresolved === 0) return [];
  const n = census.unresolved;
  return [
    {
      id: "M1-MWSOLE-00",
      title: `${n} privileged-read route${n === 1 ? "" : "s"} not judged for sole-middleware authorization`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — sole-middleware authorization not judged (middleware coverage unresolved)",
      // The middleware was read and judged; its matcher is one the pass does not evaluate, a limit of a step that ran (GitLab#3044).
      coverageClass: "method-limit",
      location: "(repo-wide)",
      status: "Open",
      evidence:
        `The mw-sole-authz pass found ${plural(census.gatingMiddlewares, "a middleware", `${census.gatingMiddlewares} middlewares`)} matching a confirmed gate shape, but ${routes(n)} behind ${plural(census.gatingMiddlewares, "it", "them")} under a \`config.matcher\` this pass does not evaluate ` +
        "(a non-literal or unparseable pattern, a `has`/`missing` request condition, a config key given twice or spread, or a pattern not proven to admit every URL a dynamic, catch-all or intercepting route serves), or at the very URL the deny sends a caller to, so whether the middleware keeps a caller with no session out of " +
        `${plural(n, "it", "them")} was not judged. The pass ran and read the middleware; what it does not establish is the reach of a matcher of these shapes, which is a limit of its method.`,
      impact:
        "For these routes, middleware-only authorization was neither confirmed nor ruled out. Zero AUTH-mw-sole-authz findings on this codebase is not a statement that every privileged-read route re-checks its caller.",
      fix: "Confirm by hand that each of these routes either re-checks the caller itself or is deliberately public; a static matcher literal lets the pass judge them.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// Operator ruling 2026-11-02: EVERY app-root middleware outside the allowlist is named, whether it
// reads identity or not and whether or not it denies. The allowlist is narrow on purpose, so not
// recognizing a gate is not evidence there is none; the client must see which layers were not
// examined rather than a silent zero.
function unrecognizedDisclosure(list: readonly Middleware[]): Finding[] {
  if (list.length === 0) return [];
  // Every one is named, with no "and N more" cap: a name the client never sees is not a
  // disclosure (the round-8 calibration target grew to 11 unconfirmed middlewares and the cap hid one).
  const shown = list.map((m) => `${m.path} (not confirmed to block a caller with no session: ${m.why})`).join("; ");
  return [
    {
      id: "M1-MWSOLE-01",
      title: `${list.length} ${plural(list.length, "middleware", "middlewares")} not confirmed to block a caller with no session; the routes behind ${plural(list.length, "it", "them")} were not judged`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — sole-middleware authorization not judged (middleware not confirmed to block anonymous callers)",
      location: "(repo-wide)",
      status: "Open",
      // Review, like M5-POLY-DISCLOSE-CSHARP: a coverage disclosure scored by the calibration gate
      // (P-MW-SOLE-AUTHZ-UNCONFIRMED-DISCLOSED) without entering the free count.
      precisionTier: "review",
      evidence:
        `The mw-sole-authz pass judges a route only behind a middleware matching one of its confirmed gate shapes: ${Object.values(SHAPE_TEXT).join("; or ")}. ` +
        `${plural(list.length, "This middleware does", "These middlewares do")} not: ${shown}. ` +
        `Whether ${plural(list.length, "it protects", "they protect")} any route was neither confirmed nor ruled out, so no route behind ${plural(list.length, "it", "them")} was judged (GitLab #1702).`,
      impact:
        "A route relying on one of these middlewares alone would not be reported. Zero AUTH-mw-sole-authz findings here is neither a statement that these routes re-check the caller nor that the middleware is not an authorization layer.",
      fix: "Confirm by hand whether each middleware denies a caller with no session and, for the routes it governs, whether each route re-checks the caller itself.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

function routes(n: number): string {
  return `${n} route${n === 1 ? " sits" : "s sit"}`;
}

// GitLab #1001 item 5: the scope limit reaches the client whenever there IS a confirmed gate, emitted
// or not. Only routes actually judged are called judged (a cravab report once called 20 routes judged
// while all 20 were disclosed as not judged: 2026-11-02 verifier).
function scopeDisclosure(census: MwSoleAuthzCensus, matchedByName: readonly string[], unjudgedCalls: readonly string[]): Finding[] {
  if (census.gatingMiddlewares === 0) return [];
  const g = census.gatingMiddlewares;
  const notJudged = census.routes - census.covered;
  const u = unjudgedCalls.length;
  const otherData = census.routes - census.privilegedRoutes - u;
  // Every route cleared on a name alone is named, and is not said to have a confirmed check: the
  // pass read only the name of what it calls (MR !179 fix round 2). The hand-check instruction is in
  // the evidence too, because the rendered report shows a coverage row's evidence, not its fix.
  const k = matchedByName.length;
  const read = census.selfAuthenticated - k;
  const because =
    "because the code the route runs uses the result of a session/auth call, calls a verifier that throws for a failing caller, or compares a shared secret from the environment against request input, itself or in a helper that can deny or whose result it uses (this pass confirmed the check runs and its outcome is used, not that it admits only the right callers: GitLab #1701)";
  const byName = `${k} only because ${plural(k, "it calls a function", "they call functions")} with a session-like name and ${plural(k, "uses its result", "use the result")}, in its own code or in a helper; that function is the application's own, a value it builds, or a library member that is not one of the session reads this pass credits, so this pass did not confirm that the call checks the caller (matched by its name: ${matchedByName.join(", ")}; confirm by hand that each route named as matched by name re-checks its caller)`;
  // GitLab #1968: which calls count as a session read, and which only by their name.
  const credited = ` A session/auth call is credited as a check only when it is one of these session reads or verifiers of the package it comes from: ${SESSION_APIS_TEXT}. ${UNVERIFIED_SESSION_APIS_TEXT} Any other call with a session-like name (on the application's own code, an object it builds, or another package's member, such as an admin SDK's users.getUser) clears a route only on that name, and every such route is listed in this row.`;
  const cleared = census.selfAuthenticated
    ? `, of which ${census.selfAuthenticated} ${plural(census.selfAuthenticated, "was", "were")} cleared${k ? `: ${read ? `${read} ${because}; and ` : ""}${byName}` : ` ${because}`}`
    : "";
  return [
    {
      id: "M1-MWSOLE-SCOPE-00",
      title: `Sole-middleware authorization was judged only for the privileged reads this pass recognizes (${notJudged} of ${census.routes} route${census.routes === 1 ? "" : "s"} not judged)`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — sole-middleware authorization scope (recognized privileged reads only)",
      // Routes calling a client the pass could not resolve were not judged; with none, the row states which reads the pass recognizes (GitLab#3044).
      coverageClass: u > 0 ? "core-not-run" : "method-limit",
      location: "(repo-wide)",
      status: "Open",
      // Review, like M1-MWSOLE-01: the calibration gate scores the routes this row names
      // (P-MW-SOLE-AUTHZ-SDK-NAME-DISCLOSED, GitLab #1968) without the row entering the free count.
      precisionTier: "review",
      evidence:
        `${g} middleware${g === 1 ? "" : "s"} in this codebase ${g === 1 ? "matches" : "match"} a confirmed gate shape, and ${routes(census.routes)} behind ${g === 1 ? "it" : "them"}. ` +
        `The mw-sole-authz pass judges a route only when it runs a privileged read it recognizes, in the route file or in a function the route imports from one scanned module: a Supabase service-role query, or a Prisma, Drizzle, pg, postgres.js, Kysely or Knex query on a client it resolves, started through one of the entry points it recognizes (${ENTRY_POINTS_TEXT}). ${census.privilegedRoutes} ${plural(census.privilegedRoutes, "route does", "routes do")}, and ${census.covered} ${plural(census.covered, "was", "were")} judged${cleared}; ` +
        (census.unresolved ? `${census.unresolved} other privileged-read route${census.unresolved === 1 ? " was" : "s were"} not judged (disclosed in M1-MWSOLE-00); ` : "no other privileged-read route went unjudged; ") +
        (u ? `${u} ${plural(u, "route calls", "routes call")} a client this pass resolves only through a query that starts outside the entry points it recognizes, so ${plural(u, "it was", "they were")} not judged (GitLab #1972: ${unjudgedCalls.join(", ")}; confirm by hand that each re-checks its caller); ` : "") +
        `the other ${otherData} were not judged for middleware-only authorization, because they run no read this pass recognizes: data read through another ORM or driver (TypeORM, Sequelize, Mongoose, mysql2, better-sqlite3 and others), a client this pass does not resolve to its construction in the route file or in the module the route or its helper imports it from (for example a transaction callback's \`trx\` or \`tx\`, a client a factory returns, an alias of another client, a CommonJS \`require\`, or a barrel re-export), or a call through a namespace import or more than one module is outside this pass (GitLab #1658).${credited} ${PRODUCT_PATH_TEXT}`,
      impact:
        "A route outside that scope may rely on the middleware alone and would not be reported. Zero AUTH-mw-sole-authz findings is a statement about the privileged reads this pass recognizes, not about every route behind the middleware.",
      fix: `For routes that read data another way, confirm by hand that each re-checks the caller server-side (in the route or in the data-access function it calls) rather than relying on the middleware alone.${k ? " Confirm by hand that each route named as matched by name re-checks its caller." : ""}${u ? " Confirm by hand that each route named as starting a query outside the recognized entry points re-checks its caller." : ""}`,
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

export function detectMiddlewareSoleAuthzFindings(files: SourceInput[], aliases?: readonly PathAlias[], targetPaths?: readonly string[], locked?: LockedVersions): Finding[] {
  return analyzeMiddlewareSoleAuthz(files, aliases, targetPaths, locked).findings;
}

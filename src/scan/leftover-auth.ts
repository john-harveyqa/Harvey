// Leftover-auth greps: stubbed-out or forgotten auth guards left in from development.
// Pure text patterns — no tool binary, no AST — so every hit here is "review" precision:
// a grep can't tell a genuinely bypassed guard from `// TODO: auth` in a comment explaining
// why auth is deliberately deferred, or `isAdmin = true` in a test fixture.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { resolveImport, resultIsConsumed, type PathAlias } from "../detectors/app-router.js";
import { parse, parseFresh, type SourceInput } from "../detectors/common.js";
import { hasCleanTree, sourceComments } from "../detectors/source-comments.js";
import type { UnverifiedSessionReads } from "../detectors/unverified-session.js";
import type { PathScopedClass } from "./path-scope.js";
import { mechanicalFinding } from "./common.js";
import { SourceBindings } from "./source-bindings.js";

interface SourceFile {
  path: string; // relative to the scanned project root
  content: string;
}

const GREP_PATTERNS: { id: string; regex: RegExp; title: string }[] = [
  { id: "todo-auth", regex: /\/\/\s*TODO:?\s*auth/i, title: "TODO: auth left in source" },
  { id: "if-true", regex: /if\s*\(\s*true\s*\)/, title: "if (true) — possible stubbed-out or bypassed guard" },
  { id: "is-admin-true", regex: /isAdmin\s*=\s*true\b/, title: "isAdmin hardcoded to true" },
  { id: "bypass-auth", regex: /bypassAuth/i, title: "bypassAuth reference" },
];

const SENSITIVE_ROUTE_SEGMENT = /(^|\/)(debug|seed|admin|api\/dev)(\/|$|\.)/i;
// #568: recognize the BARE session-accessor wrappers (getUser/getSession/getCurrentUser/…), not only
// the stock supabase.auth.getUser() METHOD call. A route that reads the session through a plain
// top-level helper — `const user = await getUser(req)` (the vandyand app/api/admin/revenue shape) —
// authenticates just as authoritatively and must not be labelled "Unauthenticated debug/admin route"
// (the #562 false-premise class, fixed there for harvey-route-noauth). `auth()` covers next-auth v5.
// #586: the same false-premise class for CUSTOM-JWT auth — a route that establishes its session with
// `jwt.verify(...)` (jsonwebtoken) or a verifyToken/verifySession/verifyJwt/jwtVerify/decodeToken
// helper (jose/next-auth/Clerk/Lucia shapes) authenticates just as authoritatively as getUser, and
// must not be mislabelled "Unauthenticated" simply because the mechanism isn't Supabase.
// Building a client (`createServerClient`) is not on the list: it asks nobody who the caller is, and it
// used to clear every route that builds the client its `auth.getSession()` is read on (GitLab #2355).
const AUTH_HINT = /(getServerSession|getSession|getUser|auth\.getClaims|getCurrentUser|getAuthUser|getAuthenticatedUser|auth\(\)|requireAuth|withAuth|assertAuth|jwt\.verify|jwtVerify|verifyToken|verifySession|verifyJwt|verifyJWT|decodeToken)/;

// GitLab #2355: a route whose session read is Supabase's `auth.getSession()` is judged by what else its
// code calls.
// A route that builds its client with `createServerClient` and names no check is judged by what its calls
// resolve to: `await requireAdmin(supabase)` counts when that helper calls getUser and can deny.
// Both used to be cleared by a name (`getSession`, `createServerClient`), so three more ways to check the
// caller are read for them alone: Clerk's `currentUser()`, a secret from the environment compared with the
// request, and a database function that answers for the caller (`rpc("is_admin")`).
function hasAuthHint(file: SourceFile, reads: UnverifiedSessionReads | undefined): boolean {
  const sf = reads?.source(file.path);
  if (reads === undefined || sf === undefined) return AUTH_HINT.test(file.content);
  const judged = AUTH_HINT.test(file.content) ? reads.read(file.path, sf) !== undefined : file.content.includes("createServerClient");
  if (!judged) return AUTH_HINT.test(file.content);
  return reads.credits(ROUTE_CHECK, file.path, sf) || asksRole(sf, sf) || reads.reaches(asksRole, file.path, sf) || reads.comparesSecret(file.path, sf);
}
const ROUTE_CHECK = new RegExp(`${AUTH_HINT.source}|\\bcurrentUser\\s*\\(`);
const ROLE_RPC = /^(?:is|has|can|require|assert|check|authorize)_?\w*(?:admin|role|permission|staff|owner|member|access|superuser)/i;

/** Whether `node` calls a database function named for the caller's role and uses the answer. */
function asksRole(_sf: ts.SourceFile, node: ts.Node): boolean {
  const visit = (n: ts.Node): boolean =>
    (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "rpc" && n.arguments[0] !== undefined && ts.isStringLiteralLike(n.arguments[0]) && ROLE_RPC.test(n.arguments[0].text) && resultIsConsumed(n, node)) ||
    (ts.forEachChild(n, (c) => visit(c) || undefined) ?? false);
  return visit(node);
}
const ROUTE_FILE = /(^|\/)(route\.(ts|tsx|js)|pages\/api\/.*\.(ts|tsx|js))$/;

// #1716: a route-local guard written as a call on a service object. Two shapes count, and only
// because the call's DENIAL is consumed: `if (!Svc.handleAdminAuth(req, res)) return;` (or a bound
// result tested the same way), and a bare `await Svc.assertAdmin(...)` whose assert/require/ensure/
// enforce/authorize verb says it throws. A name containing "Auth" is not proof (#1701): the bare call
// `Svc.handleAdminAuth(req, res);` discards the answer, and a guard after the first side effect
// guards nothing, so neither clears the route.
//
// GitLab #1805: the name is still not proof, so the guard is read from the syntax tree (a string
// literal or comment never counts) and must also show three things the name alone does not:
//   - the callee's object is IMPORTED from a module that names authentication (`@/lib/auth`,
//     `next-auth`, a `session` or `guards` module), followed through re-exports in the scanned tree
//     when the registry supplies them; a `featureFlags`, `logger` or `Seed` object is not;
//   - the call takes the handler's OWN request parameter, so it can be deciding about this caller;
//   - it is a top-level statement of the handler (or of a `try` whose catch leaves it), reached before
//     any write and before any early return that does async work, and EVERY handler the file exports
//     has one (a guarded GET does not cover an unguarded POST).
// A route that fails any of these keeps its row, and the row says which (a name, never source text).
const GUARD_METHOD = /^\w*(?:auth|admin|permission)\w*$/i;
const THROWING_GUARD_METHOD = /^(?:assert|require|ensure|enforce|authorize)(?:auth|admin|permission)\w*$/i;
const HTTP_METHOD = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/;

// MEASURED 2026-11-18 over the 16 real local targets (Langfuse @ 0ca8994 and the 15 pinned corpus
// checkouts in ~/.cache/harvey-corpus-mirror): the only guard-shaped service calls in any route file
// were Langfuse's seven web/src/pages/api/admin routes. Each imports `AdminApiAuthService` from
// `@/src/ee/features/admin-api/server`, a barrel that re-exports it from `.../adminApiAuth`, so the
// module word, not the method word, corroborates all seven and they stay cleared (0 flagged before
// and after); without the re-export lookup all seven would be flagged.
const AUTH_MODULE_WORD = new Set(["auth", "authn", "authz", "authentication", "authorization", "authorize", "session", "sessions", "guard", "guards", "rbac", "acl", "iam"]);
const MAX_REEXPORT_HOPS = 3;
const MAX_MODULE_VISITS = 32;

/** Is the binding `importedName` that `fromPath` imports from `specifier` defined by an authentication module? */
type AuthModuleCheck = (fromPath: string, specifier: string, importedName: string) => boolean;

function moduleWords(identity: string): string[] {
  return identity
    .split(/[^A-Za-z0-9]+/)
    .flatMap((part) => part.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(" "))
    .filter((word) => word !== "");
}

const namesAuthModule = (identity: string): boolean => moduleWords(identity).some((word) => AUTH_MODULE_WORD.has(word));

// GitLab !260 260-R1-2: the auth-word test reads the module that DEFINES the binding, never a folder
// further up its path or a barrel that merely passes names on. That is a bare package's own name
// (`next-auth`, `@auth/core`), a local module's file name (its folder's name for an index file), or
// (260-R2-1) the folder the file sits in when that folder is named for auth alone: `lib/auth/admin.ts`
// and `src/server/auth/utils.ts` are the project's auth module, `src/features/session-replay/stats.ts`
// is a replay feature whose folder only mentions a session. A folder counts when every word of its name
// is an auth word or one of the generic words below, and at least one is an auth word.
const AUTH_FOLDER_FILLER = new Set(["utils", "util", "helpers", "helper", "lib", "libs", "server", "core", "service", "services", "module", "modules", "common", "shared"]);
const isBarePackage = (spec: string): boolean => !/^(?:\.|\/|@\/|~\/|#)/.test(spec);

function folderNamesAuth(folder: string): boolean {
  const words = moduleWords(folder);
  return words.some((word) => AUTH_MODULE_WORD.has(word)) && words.every((word) => AUTH_MODULE_WORD.has(word) || AUTH_FOLDER_FILLER.has(word));
}

function definingModuleNamesAuth(specOrPath: string): boolean {
  if (isBarePackage(specOrPath) && !/\.[cm]?[jt]sx?$/.test(specOrPath)) {
    const parts = specOrPath.split("/");
    return namesAuthModule((specOrPath.startsWith("@") ? parts.slice(0, 2) : parts.slice(0, 1)).join("/"));
  }
  const segments = specOrPath.replace(/\.[cm]?[jt]sx?$/, "").split("/").filter((seg) => seg !== "" && seg !== "." && seg !== "..");
  const file = segments.pop() ?? "";
  if (file === "index") return namesAuthModule(segments.pop() ?? "");
  if (namesAuthModule(file)) return true;
  const folder = segments.pop();
  return folder !== undefined && folderNamesAuth(folder);
}

// Without the scanned tree (a direct classifyLeftoverAuth caller) the specifier is the only evidence
// of the defining module, so it is read the same way.
const specifierOnly: AuthModuleCheck = (_fromPath, specifier) => definingModuleNamesAuth(specifier);

const exportedModifier = (node: ts.Node): boolean => isExported(node);

// What the walk reads from one module, computed once per file (the security review of round 2 found
// the declared names and the import bindings recomputed per `export *` statement and per import).
interface ModuleFacts {
  sf: ts.SourceFile;
  imports: Map<string, ImportBinding>;
  /** Names declared at top level, exported or not, including import bindings. */
  declared: Set<string>;
}

function moduleFacts(sf: ts.SourceFile): ModuleFacts {
  const imports = importBindings(sf);
  const declared = new Set<string>(imports.keys());
  for (const stmt of sf.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt) || ts.isInterfaceDeclaration(stmt) || ts.isTypeAliasDeclaration(stmt) || ts.isModuleDeclaration(stmt)) && stmt.name) declared.add(stmt.name.getText(sf));
    if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) if (ts.isIdentifier(d.name)) declared.add(d.name.text);
  }
  return { sf, imports, declared };
}

// Does this module itself define the export `name` (not re-export it from elsewhere)?
function definesExport(facts: ModuleFacts, name: string): boolean {
  for (const stmt of facts.sf.statements) {
    if (name === "default" && ts.isExportAssignment(stmt) && !stmt.isExportEquals) return true;
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt)) && exportedModifier(stmt)) {
      if (name === "default" ? isDefault(stmt) : stmt.name?.text === name && !isDefault(stmt)) return true;
    }
    if (ts.isVariableStatement(stmt) && exportedModifier(stmt) && stmt.declarationList.declarations.some((d) => ts.isIdentifier(d.name) && d.name.text === name)) return true;
    if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier === undefined && stmt.exportClause !== undefined && ts.isNamedExports(stmt.exportClause)) {
      const el = stmt.exportClause.elements.find((e) => e.name.text === name);
      const local = el === undefined ? undefined : (el.propertyName ?? el.name).text;
      if (local !== undefined && !facts.imports.has(local) && facts.declared.has(local)) return true;
    }
  }
  return false;
}

/** Counts module files read by an authModuleCheck, so a test can pin the lookup work without timing it. */
interface AuthModuleStats {
  moduleVisits: number;
}

// The registry's check, through the scanned tree: resolve the import; at a file that defines the
// binding, read that file's identity; otherwise follow the binding's own re-export (`export { X }
// from`, an imported name exported again) and `export *` only when the file does not declare the
// name itself, at most MAX_REEXPORT_HOPS deep and MAX_MODULE_VISITS files per question. An import
// that resolves to no file in the tree is read by its specifier's identity, except through `export
// *`, where nothing shows that module exports the name.
//
// Cache (GitLab !260 260-R2-2): one check serves every route of a scan, so an answer is reused only
// when it does not depend on the order routes are read in. The key carries the hops still allowed, so
// the hop limit gives the same answer from every starting route; an answer cut short by the per-
// question file budget or by a cycle is not cached at all.
export function authModuleCheck(files: readonly SourceInput[], aliases: PathAlias[], stats?: AuthModuleStats): AuthModuleCheck {
  const texts = new Map(files.map((f) => [f.path, f.text]));
  const paths = new Set(texts.keys());
  const cache = new Map<string, boolean>();
  const facts = new Map<string, ModuleFacts>();
  const factsOf = (resolved: string): ModuleFacts => {
    let found = facts.get(resolved);
    if (found === undefined) {
      found = moduleFacts(parse(resolved, texts.get(resolved) ?? ""));
      facts.set(resolved, found);
    }
    return found;
  };
  return (fromPath, specifier, importedName) => {
    let visits = 0;
    const inProgress = new Set<string>();
    // `cut` is true when the answer is false only because the file budget or a cycle stopped the walk.
    const follow = (from: string, spec: string, name: string, hops: number, viaStar: boolean): { answer: boolean; cut: boolean } => {
      const key = `${from}\0${spec}\0${name}\0${viaStar ? "*" : ""}\0${MAX_REEXPORT_HOPS - hops}`;
      const cached = cache.get(key);
      if (cached !== undefined) return { answer: cached, cut: false };
      if (inProgress.has(key)) return { answer: false, cut: true };
      inProgress.add(key);
      let cut = false;
      const answer = ((): boolean => {
        const resolved = resolveImport(from, spec, paths, aliases);
        if (resolved === undefined) return !viaStar && definingModuleNamesAuth(spec);
        if (visits >= MAX_MODULE_VISITS) {
          cut = true;
          return false;
        }
        visits++;
        if (stats) stats.moduleVisits++;
        if (name === "*") return definingModuleNamesAuth(resolved);
        const mod = factsOf(resolved);
        if (definesExport(mod, name)) return definingModuleNamesAuth(resolved);
        if (hops >= MAX_REEXPORT_HOPS) return false;
        const step = (nextSpec: string, nextName: string, star: boolean): boolean => {
          const r = follow(resolved, nextSpec, nextName, hops + 1, star);
          cut ||= r.cut;
          return r.answer;
        };
        for (const stmt of mod.sf.statements) {
          if (!ts.isExportDeclaration(stmt) || stmt.isTypeOnly) continue;
          const clause = stmt.exportClause;
          const element = clause !== undefined && ts.isNamedExports(clause) ? clause.elements.find((e) => e.name.text === name) : undefined;
          if (stmt.moduleSpecifier === undefined || !ts.isStringLiteral(stmt.moduleSpecifier)) {
            const imported = element === undefined ? undefined : mod.imports.get((element.propertyName ?? element.name).text);
            if (imported !== undefined && step(imported.specifier, imported.importedName, false)) return true;
            continue;
          }
          if (element !== undefined && step(stmt.moduleSpecifier.text, (element.propertyName ?? element.name).text, false)) return true;
          if (clause === undefined && !mod.declared.has(name) && step(stmt.moduleSpecifier.text, name, true)) return true;
        }
        return false;
      })();
      inProgress.delete(key);
      if (answer || !cut) cache.set(key, answer);
      return { answer, cut: !answer && cut };
    };
    return follow(fromPath, specifier, importedName, 0, false).answer;
  };
}

interface ImportBinding {
  specifier: string;
  importedName: string;
}

function importBindings(sf: ts.SourceFile): Map<string, ImportBinding> {
  const bindings = new Map<string, ImportBinding>();
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier) || stmt.importClause === undefined) continue;
    const specifier = stmt.moduleSpecifier.text;
    const clause = stmt.importClause;
    if (clause.name) bindings.set(clause.name.text, { specifier, importedName: "default" });
    const named = clause.namedBindings;
    if (named && ts.isNamespaceImport(named)) bindings.set(named.name.text, { specifier, importedName: "*" });
    else if (named) for (const el of named.elements) bindings.set(el.name.text, { specifier, importedName: (el.propertyName ?? el.name).text });
  }
  return bindings;
}

interface RouteHandler {
  name: string;
  fn: ts.FunctionLikeDeclaration;
}

function functionOf(expr: ts.Expression | undefined, locals: Map<string, ts.FunctionLikeDeclaration>): ts.FunctionLikeDeclaration | undefined {
  if (expr === undefined) return undefined;
  if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr)) return functionOf(expr.expression, locals);
  if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) return expr;
  if (ts.isIdentifier(expr)) return locals.get(expr.text);
  // A wrapper (`export default withMiddleware(handler)`) runs the function it is handed.
  if (ts.isCallExpression(expr)) for (const arg of expr.arguments) {
    const inner = functionOf(arg, locals);
    if (inner !== undefined) return inner;
  }
  return undefined;
}

function isExported(node: ts.Node): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
}

function isDefault(node: ts.Node): boolean {
  return ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
}

// The request handlers a route module exports: its default export (a function, a local function it
// names, or the function a wrapper call is handed), each HTTP-method export, and (GitLab !260
// 260-R1-3) each `local as GET` / `local as default` in a local export list. A handler exported in a
// way the file does not resolve to one of its own functions (a destructure, a re-export from another
// module, a value that is not a function) is returned as unresolved, so the route keeps its row with
// that reason instead of the handler being treated as absent.
interface RouteHandlers {
  handlers: RouteHandler[];
  unresolved: string[];
}

const isHandlerName = (name: string): boolean => name === "default" || HTTP_METHOD.test(name);
const handlerLabel = (name: string): string => (name === "default" ? "the default export" : name);

// The functions a module defines at top level, by name.
function localFunctions(sf: ts.SourceFile): Map<string, ts.FunctionLikeDeclaration> {
  const locals = new Map<string, ts.FunctionLikeDeclaration>();
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && stmt.name) locals.set(stmt.name.text, stmt);
    if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) {
      const fn = ts.isIdentifier(d.name) ? functionOf(d.initializer, new Map()) : undefined;
      if (fn !== undefined && ts.isIdentifier(d.name)) locals.set(d.name.text, fn);
    }
  }
  return locals;
}

function routeHandlers(sf: ts.SourceFile, locals: Map<string, ts.FunctionLikeDeclaration>): RouteHandlers {
  const handlers: RouteHandler[] = [];
  const unresolved: string[] = [];
  const add = (name: string, fn: ts.FunctionLikeDeclaration | undefined, how: string) => {
    if (fn === undefined) unresolved.push(`${handlerLabel(name)} is exported ${how}, which the scan does not resolve to a function in this file, so no guard on it was read`);
    else if (!handlers.some((h) => h.fn === fn)) handlers.push({ name: handlerLabel(name), fn });
  };
  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt) && isExported(stmt) && (isDefault(stmt) || (stmt.name && HTTP_METHOD.test(stmt.name.text)))) add(isDefault(stmt) ? "default" : (stmt.name?.text ?? ""), stmt, "as a declaration");
    else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) add("default", functionOf(stmt.expression, locals), "as a value that is not a function of this file");
    else if (ts.isVariableStatement(stmt) && isExported(stmt)) for (const d of stmt.declarationList.declarations) {
      if (ts.isIdentifier(d.name) && HTTP_METHOD.test(d.name.text)) add(d.name.text, functionOf(d.initializer, locals), "as a value that is not a function of this file");
      else if (ts.isObjectBindingPattern(d.name) || ts.isArrayBindingPattern(d.name)) {
        for (const el of d.name.elements) {
          if (ts.isBindingElement(el) && ts.isIdentifier(el.name) && HTTP_METHOD.test(el.name.text)) add(el.name.text, undefined, "by destructuring another object");
        }
      }
    } else if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly) {
      const clause = stmt.exportClause;
      if (stmt.moduleSpecifier !== undefined && clause === undefined) unresolved.push("the file re-exports every name of another module (`export *`), which may include a handler the scan does not read");
      else if (clause !== undefined && ts.isNamedExports(clause)) for (const el of clause.elements) {
        if (el.isTypeOnly || !isHandlerName(el.name.text)) continue;
        if (stmt.moduleSpecifier !== undefined) add(el.name.text, undefined, "from another module");
        else add(el.name.text, locals.get((el.propertyName ?? el.name).text), "from an export list");
      }
    }
  }
  return { handlers, unresolved };
}

function unwrap(expr: ts.Expression): ts.Expression {
  return ts.isParenthesizedExpression(expr) ? unwrap(expr.expression) : expr;
}

interface GuardCall {
  call: ts.CallExpression;
  awaited: boolean;
  root: string;
  method: string;
}

// `[await] A.b.method(...)`, with the object chain rooted at an identifier.
function guardCall(expr: ts.Expression): GuardCall | undefined {
  let e = unwrap(expr);
  const awaited = ts.isAwaitExpression(e);
  if (ts.isAwaitExpression(e)) e = unwrap(e.expression);
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression)) return undefined;
  let obj: ts.Expression = e.expression.expression;
  while (ts.isPropertyAccessExpression(obj)) obj = obj.expression;
  if (!ts.isIdentifier(obj)) return undefined;
  return { call: e, awaited, root: obj.text, method: e.expression.name.text };
}

function exits(stmt: ts.Statement): boolean {
  if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true;
  if (!ts.isBlock(stmt)) return false;
  const last = stmt.statements[stmt.statements.length - 1];
  return last !== undefined && (ts.isReturnStatement(last) || ts.isThrowStatement(last));
}

// The guard a statement (with the one after it, for a bound result) expresses, if any.
function statementGuard(stmt: ts.Statement, next: ts.Statement | undefined): { guard: GuardCall; throws: boolean } | undefined {
  if (ts.isIfStatement(stmt) && exits(stmt.thenStatement)) {
    const cond = unwrap(stmt.expression);
    if (!ts.isPrefixUnaryExpression(cond) || cond.operator !== ts.SyntaxKind.ExclamationToken) return undefined;
    const guard = guardCall(cond.operand);
    return guard !== undefined && GUARD_METHOD.test(guard.method) ? { guard, throws: false } : undefined;
  }
  if (ts.isExpressionStatement(stmt) && ts.isAwaitExpression(unwrap(stmt.expression))) {
    const guard = guardCall(stmt.expression);
    return guard !== undefined && THROWING_GUARD_METHOD.test(guard.method) ? { guard, throws: true } : undefined;
  }
  if (ts.isVariableStatement(stmt) && next !== undefined && ts.isIfStatement(next) && exits(next.thenStatement)) {
    const [decl] = stmt.declarationList.declarations;
    const cond = unwrap(next.expression);
    if (stmt.declarationList.declarations.length !== 1 || decl === undefined || !ts.isIdentifier(decl.name) || decl.initializer === undefined) return undefined;
    if (!ts.isPrefixUnaryExpression(cond) || cond.operator !== ts.SyntaxKind.ExclamationToken || !ts.isIdentifier(unwrap(cond.operand))) return undefined;
    if ((unwrap(cond.operand) as ts.Identifier).text !== decl.name.text) return undefined;
    const guard = guardCall(decl.initializer);
    return guard !== undefined && GUARD_METHOD.test(guard.method) ? { guard, throws: false } : undefined;
  }
  return undefined;
}

function rootedAt(expr: ts.Expression, name: string): boolean {
  let e = unwrap(expr);
  while (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) e = e.expression;
  return ts.isIdentifier(e) && e.text === name;
}

function awaitedElsewhere(sf: ts.SourceFile, method: string): boolean {
  let found = false;
  const visit = (node: ts.Node) => {
    if (found) return;
    if (ts.isAwaitExpression(node)) {
      const inner = unwrap(node.expression);
      if (ts.isCallExpression(inner) && ts.isPropertyAccessExpression(inner.expression) && inner.expression.name.text === method) found = true;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

interface GuardFile {
  path: string;
  sf: ts.SourceFile;
  imports: Map<string, ImportBinding>;
  authModule: AuthModuleCheck;
  functions: Map<string, ts.FunctionLikeDeclaration>;
  /** Whether this reference's binding can change or leak out of its block (MR !316, 316-R2-1, 316-R3-1): never resolved to a function, never pure. */
  unstable: (reference: ts.Identifier) => boolean;
  /** The file writes a value that may be a function onto a prototype or a global built-in (MR !337, 337-R2-3): nothing is pure. */
  patched: boolean;
  /** A value that can only be a primitive (MR !354, 354-R1-1): converting it or answering with it runs no code. */
  primitive: (value: ts.Expression) => boolean;
  /** A typed array or Buffer this file builds and never rebinds (MR !354 round 2): writing an element converts the value. */
  typedArray: (value: ts.Expression) => boolean;
  /** A name this file binds only to an object literal and never rebinds (MR !354 round 3). */
  objectLiteral: (value: ts.Expression) => boolean;
  /** Every name the module declares at top level. */
  topNames: Set<string>;
  /** Top-level `const`s bound to a literal, or to an array or object built only from literals. */
  constants: Set<string>;
  /** The scope a local function was declared in: its body is read there, not where it is called. */
  declaredIn: WeakMap<ts.Node, Scope>;
}

// GitLab #1981: what runs before the guard is read from the syntax tree, call by call, so a comment
// or a string never moves the answer. A call stops the search for a guard (the route keeps its row)
// unless the scan has shown it free of side effects, which it does for these calls only:
//   - a method whose name does not start with a write verb, on the handler's own request or response
//     (reading the request, answering the caller), on a built-in below, on a literal, or on a local
//     value read off one of these;
//   - a built-in below called directly (`JSON.parse`, `new URL(…)`);
//   - a function this file defines whose own body, read the same way, makes only such calls.
// A callback handed to any of them is read the same way, since the call runs it.
// Anything else (an imported helper, a method of an imported client, a function from another file)
// is a call the scan has not followed, so it may write, and a guard after it does not cover it.
// The old method-name test is kept on method calls as a floor, read from the call's name node.
//
// MR !316, 316-R2-1: a name counts only when the scan can pin its binding. Blocks, loops, catch
// clauses and try blocks bind their own names; a local function is read in the scope that declared
// it; and a binding the file assigns anywhere (`del = …`, `({ del } = …)`, `++`, a `for (x of …)`),
// or a `var` or function declared in a nested block, is never a known function and never pure.
// MR !316, 316-R3-1: a binding is the compiler's, not a spelling, so a helper's own `res` leaves the
// handler's `res` alone. A property write (`x.y = v`) unpins its root `x` only when `v` may be a
// function: `res.statusCode = 405` or `req.body = JSON.parse(req.body)` stores data, `req.x = helper`
// does not. Rebinding a name to a pure value (`let page = 1; page = 2`) still reports: that is the
// accepted cost of reading names without following values.
// MR !316, 316-R2-2: a call that only answers the caller (`res.status(405).json(x)`,
// `NextResponse.json(x)`, `new Response(x)`) never calls its arguments, but it serialises them, which
// runs their toJSON, getters or toString, so since GitLab #2256 its arguments are read as any call's;
// an inline function or object method handed to it is still read (JSON.stringify runs `toJSON`).
// `res.end`, `res.write` and `res.on` take callbacks and are not answering calls. `console.log`,
// `error`, `warn`, `info` and `debug` print their arguments and are read the same way. A top-level
// `const` built only from literals, and `undefined`, `NaN` and `Infinity`, are pure; a built-in counts
// only when the module does not declare the same name, and `NextResponse` (316-R3-2) only when it is
// the one `next/server` exports.
const WRITE_METHOD = /^(?:insert|update|delete|upsert|rpc|remove|destroy|create|save|exec|execute|query|publish|enqueue|add|set|write|fetch|post|put|patch)/i;
const PURE_BUILTIN = new Set(["JSON", "Math", "Number", "String", "Boolean", "Array", "Date", "URL", "URLSearchParams", "Headers", "Response", "NextResponse", "Object", "Error", "TypeError", "Map", "Set", "console", "parseInt", "parseFloat", "isNaN", "encodeURIComponent", "decodeURIComponent", "undefined", "NaN", "Infinity"]);
// The response methods that only answer the caller: none of them calls an argument.
const ANSWER_METHOD = new Set(["status", "json", "send", "sendStatus", "redirect", "type"]);
// The console methods, which print their arguments and never call them.
const CONSOLE_METHOD = new Set(["log", "error", "warn", "info", "debug"]);
const MAX_HELPER_DEPTH = 4;

// What a call may be rooted at and still be shown free of side effects (`roots`: the request, the
// response, and locals read off them), and every name the function being read binds (`locals`): a
// local function maps to its declaration, any other binding to undefined. A local binding is looked
// up before the file's top-level functions, so a local `del` that writes is never read as a pure
// top-level `del` (MR !316, 316-R1-1).
interface Scope {
  roots: Set<string>;
  locals: Map<string, ts.FunctionLikeDeclaration | undefined>;
  /** The handler's response, whose answering methods (ANSWER_METHOD) never call their arguments. */
  answer: Set<string>;
  /** The handler's own request and response, and names bound to them (GitLab #2235): only their REQUEST_MEMBER or RESPONSE_MEMBER members are data. */
  live: Map<string, LiveRole>;
}

type LiveRole = "request" | "response";

const emptyScope = (): Scope => ({ roots: new Set(), locals: new Map(), answer: new Set(), live: new Map() });
const childScope = (scope: Scope): Scope => ({ roots: new Set(scope.roots), locals: new Map(scope.locals), answer: new Set(scope.answer), live: new Map(scope.live) });

// MR !337 fix round 3: purity answers per scope, node and helper depth, so an argument that nests
// data-method calls is walked once, not once per enclosing call. Every change to a scope goes through
// bindUnknown (a root or local is only ever added right after it), which drops that scope's answers.
// The lookups are inline in pureValue and returnsData, adding no stack frame per nesting level.
const purityMemo = new WeakMap<Scope, Map<ts.Node, Map<number, boolean>>>();
function memoFor(scope: Scope, node: ts.Node): Map<number, boolean> {
  let byNode = purityMemo.get(scope);
  if (byNode === undefined) purityMemo.set(scope, (byNode = new Map()));
  let byDepth = byNode.get(node);
  if (byDepth === undefined) byNode.set(node, (byDepth = new Map()));
  return byDepth;
}

// Every (re)binding goes through here, so a name bound again loses all it was known as.
function bindUnknown(scope: Scope, name: string): void {
  purityMemo.delete(scope);
  scope.locals.set(name, undefined);
  scope.roots.delete(name);
  scope.answer.delete(name);
  scope.live.delete(name);
}

// GitLab #2235: the request and response are live objects, not data. An Express `req.app.locals` or
// `res.locals` holds service clients, and a socket, a session or a user a middleware attached has
// methods of its own, so only these members of them are read as data or called as answers: the
// request's data and its body and header readers, and the response's answering methods and status
// reads (`params` is an App Router handler's second argument). Anything else on them is unknown, and
// the request or response itself is never a plain value (`Object.values(req)` would hand over `app`).
const REQUEST_MEMBER = new Set([
  "query", "body", "params", "headers", "cookies", "signedCookies", "method", "url", "originalUrl", "baseUrl", "path", "hostname", "host", "ip", "ips", "protocol",
  "secure", "subdomains", "xhr", "nextUrl", "geo", "httpVersion", "rawHeaders", "preview", "previewData", "draftMode", "env", "bodyUsed",
  "json", "text", "formData", "arrayBuffer", "blob", "get", "header", "is", "accepts", "acceptsCharsets", "acceptsEncodings", "acceptsLanguages", "param", "on", "once",
]);
const RESPONSE_MEMBER = new Set(["status", "json", "send", "sendStatus", "redirect", "type", "end", "statusCode", "statusMessage", "headersSent", "writableEnded", "finished", "getHeader", "getHeaders", "getHeaderNames", "hasHeader", "get", "params", "on", "once"]);

// The role of the live object `expr` is, if it is one: a name bound to the request or response, or an
// answering call on the response (`res.status(405)` hands back the response).
function liveRole(file: GuardFile, expr: ts.Expression, scope: Scope): LiveRole | undefined {
  const e = ts.isParenthesizedExpression(expr) || ts.isNonNullExpression(expr) || ts.isAsExpression(expr) ? expr.expression : expr;
  if (e !== expr) return liveRole(file, e, scope);
  if (ts.isIdentifier(e)) return file.unstable(e) ? undefined : scope.live.get(e.text);
  if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && ANSWER_METHOD.has(e.expression.name.text) && liveRole(file, e.expression.expression, scope) === "response") return "response";
  return undefined;
}

const memberName = (e: ts.PropertyAccessExpression | ts.ElementAccessExpression): string | undefined =>
  ts.isPropertyAccessExpression(e) ? e.name.text : ts.isStringLiteralLike(e.argumentExpression) ? e.argumentExpression.text : undefined;

// A member of a live object that counts as data or as an answer.
function liveMember(file: GuardFile, e: ts.Expression, scope: Scope): boolean {
  if (!ts.isPropertyAccessExpression(e) && !ts.isElementAccessExpression(e)) return false;
  const role = liveRole(file, e.expression, scope);
  const name = memberName(e);
  return role !== undefined && name !== undefined && (role === "request" ? REQUEST_MEMBER : RESPONSE_MEMBER).has(name);
}

// GitLab #2235: `constructor` leads from any value to its constructor and from there to Function, which
// turns a string into code (`new Object.constructor(code).call()`), so the walk never reads through it.
const namesConstructor = (e: ts.PropertyAccessExpression | ts.ElementAccessExpression): boolean => memberName(e) === "constructor";

// MR !347 fix round 1 (347-R1-1, 347-S1-2): JavaScript converts a computed key to a string, running
// its toString or Symbol.toPrimitive. A chain of reads is plain only when every key it computes is.
function keysPlain(file: GuardFile, expr: ts.Expression, scope: Scope, depth: number): boolean {
  let e: ts.Expression = expr;
  for (;;) {
    if (ts.isElementAccessExpression(e) && !pureValue(file, e.argumentExpression, scope, depth)) return false;
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isAwaitExpression(e) || ts.isCallExpression(e)) e = e.expression;
    else return true;
  }
}

// An operand the syntax only reads: a chain of reads with plain keys, or else a plain value.
function readOnly(file: GuardFile, x: ts.Expression, scope: Scope, depth: number): boolean {
  const e = unwrap(x);
  const chain = ts.isIdentifier(e) || ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isCallExpression(e) || ts.isNonNullExpression(e) || e.kind === ts.SyntaxKind.ThisKeyword;
  return chain ? keysPlain(file, e, scope, depth) : pureValue(file, e, scope, depth);
}

// What an expression's object chain starts from (`res.status(405).json` -> `res`).
function chainBase(expr: ts.Expression): ts.Expression {
  let e: ts.Expression = expr;
  while (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isCallExpression(e) || ts.isNewExpression(e) || ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isAwaitExpression(e)) e = e.expression;
  return e;
}

// GitLab #2185: a call's result is read off its receiver only when the call is known to return data.
// Reviewed list: on a pure value (request data, a literal, a pure built-in or a value read off one)
// these return a string, number, boolean, date, a member or slice of the receiver, a URL or header
// read, or the parsed request body, when their receiver is pure.
// MR !337 fix round 2, 337-R2-1 and 337-S2-3: a pure value holds plain data only, never a function,
// so a method of it is a built-in one. A call is walked only when every argument is plain data
// (pureValue), since many of these return or hold an argument (assign, freeze, of, concat, fill,
// with, fromEntries) or hand an object pattern to its own Symbol method (split, match, replace). The
// one exception is a function at a position of CALLBACK_METHOD, whose return never becomes the result.
// JSON.parse's reviver can pick the result, so it is in MAPPING_METHOD.
const DATA_METHOD = new Set([
  // strings and numbers
  "toString", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase", "trim", "trimStart", "trimEnd", "split", "substring", "substr", "padStart", "padEnd",
  "replace", "replaceAll", "match", "matchAll", "search", "startsWith", "endsWith", "charAt", "charCodeAt", "codePointAt", "repeat", "normalize", "localeCompare", "valueOf",
  "toFixed", "toPrecision", "toLocaleString",
  // arrays: members, slices, tests and joins of the receiver
  "filter", "find", "findLast", "findIndex", "findLastIndex", "some", "every", "includes", "indexOf", "lastIndexOf", "join", "slice", "concat", "at", "flat", "reverse",
  "sort", "toSorted", "toReversed", "forEach", "entries", "keys", "values", "fill", "with",
  // Object, JSON, Array, Number, Math and Date statics
  "fromEntries", "stringify", "isArray", "isInteger", "isSafeInteger", "isFinite", "isNaN", "parseInt", "parseFloat", "max", "min", "floor", "ceil", "round", "abs", "trunc", "sign",
  "sqrt", "cbrt", "pow", "exp", "log", "log2", "log10", "hypot", "random", "now", "UTC", "of", "fromCharCode", "fromCodePoint", "assign", "freeze", "hasOwn",
  "getOwnPropertyNames",
  // dates
  "getTime", "toISOString", "toJSON", "toDateString", "toUTCString", "toLocaleDateString", "toLocaleTimeString", "getFullYear", "getMonth", "getDate", "getDay", "getHours",
  "getMinutes", "getSeconds", "getMilliseconds", "getUTCFullYear", "getUTCMonth", "getUTCDate", "getUTCDay", "getUTCHours", "getUTCMinutes", "getUTCSeconds",
  "getUTCMilliseconds", "getTimezoneOffset",
  // request, URL, URLSearchParams, Headers and cookie reads, and the parsed body
  "get", "getAll", "has", "header", "param", "is", "accepts", "json", "text", "formData", "arrayBuffer", "finally",
]);
// The function positions whose return never becomes the result: a predicate picks members, a
// comparator orders them, a string replacer's result is made a string, and `finally` passes the
// receiver's value through.
const CALLBACK_METHOD = new Map<string, readonly number[]>([
  ["filter", [0]], ["find", [0]], ["findLast", [0]], ["findIndex", [0]], ["findLastIndex", [0]], ["some", [0]], ["every", [0]], ["sort", [0]],
  ["toSorted", [0]], ["forEach", [0]], ["replace", [1]], ["replaceAll", [1]], ["stringify", [1]], ["finally", [0]],
]);
// Calls whose result is what a function they are handed returns, by that function's argument
// position: data only when each such function provably returns data (returnsDataFunction) and every
// other argument (a reducer's initial value, Array.from's source, JSON.parse's text) is plain data.
const MAPPING_METHOD = new Map<string, readonly number[]>([["parse", [1]], ["map", [0]], ["flatMap", [0]], ["reduce", [0]], ["reduceRight", [0]], ["from", [1]], ["then", [0, 1]], ["catch", [0]]]);
// The built-in functions that return a primitive.
const DATA_FUNCTION = new Set(["Number", "String", "Boolean", "parseInt", "parseFloat", "isNaN", "encodeURIComponent", "decodeURIComponent"]);

// What an expression's value is read off, walking through a call only when returnsData shows it
// returns data or the receiver itself, and through a `new` only when every argument is plain data
// (`new Map([["get", f]])` holds `f`). A chain that stops at a call is not pure. GitLab #2235: it
// stops at a `constructor` member, and at a member of the live request or response, which pureBase
// then reads (liveMember). MR !347 fix round 1: it stops at a computed key that is not plain data.
function dataBase(file: GuardFile, expr: ts.Expression, scope: Scope, depth: number): ts.Expression {
  let e: ts.Expression = expr;
  for (;;) {
    if ((ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) && (namesConstructor(e) || liveRole(file, e.expression, scope) !== undefined)) return e;
    if (ts.isElementAccessExpression(e) && !pureValue(file, e.argumentExpression, scope, depth)) return e;
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isAwaitExpression(e)) e = e.expression;
    else if (ts.isNewExpression(e) && (e.arguments ?? []).every((a) => pureValue(file, a, scope, depth))) e = e.expression;
    else if (ts.isCallExpression(e) && returnsData(file, e, scope, depth)) e = e.expression;
    else return e;
  }
}

function returnsData(file: GuardFile, call: ts.CallExpression, scope: Scope, depth: number): boolean {
  const memo = memoFor(scope, call);
  const known = memo.get(depth);
  if (known !== undefined) return known;
  const answer = callReturnsData(file, call, scope, depth);
  memo.set(depth, answer);
  return answer;
}

function callReturnsData(file: GuardFile, call: ts.CallExpression, scope: Scope, depth: number): boolean {
  const callee = call.expression;
  // The walk goes on to the name, which must then be the built-in itself.
  if (ts.isIdentifier(callee)) return DATA_FUNCTION.has(callee.text);
  if (!ts.isPropertyAccessExpression(callee)) return false;
  const method = callee.name.text;
  // `res.status(405)` hands back the handler's own response (a rebound `res` then fails pureBase).
  if (ts.isIdentifier(callee.expression) && scope.answer.has(callee.expression.text) && ANSWER_METHOD.has(method)) return true;
  const plain = (a: ts.Expression): boolean => pureValue(file, a, scope, depth);
  if (DATA_METHOD.has(method)) {
    const callbacks = CALLBACK_METHOD.get(method) ?? [];
    return call.arguments.every((a, i) => callbacks.includes(i) || plain(a));
  }
  const functions = MAPPING_METHOD.get(method);
  if (functions === undefined) return false;
  return call.arguments.every((a, i) => (functions.includes(i) ? returnsDataFunction(file, a, scope, depth) : plain(a)));
}

// A function handed to a mapping call returns data when it is an inline function, a function of this
// file or a built-in of DATA_FUNCTION, and every value it returns is a pureValue, its parameters being
// pure (members of a pure receiver). A name bound below the body's own statement list is unknown.
// MR !337 fix round 1, 337-R1-1: a generator hands back what it yields, so it is refused; a parameter
// whose default (its own or its pattern's) is not pure (defaultPure) is unknown, since a missing
// argument takes the default.
// MR !337 fix round 2: `paramsPure` false (a callee that may hand the function anything) leaves every
// parameter unknown.
function returnsDataFunction(file: GuardFile, arg: ts.Expression, scope: Scope, depth: number, paramsPure = true): boolean {
  const a = unwrap(arg);
  let fn: ts.FunctionLikeDeclaration | undefined;
  if (ts.isArrowFunction(a) || ts.isFunctionExpression(a)) fn = a;
  else if (ts.isIdentifier(a) && !file.unstable(a)) {
    if (DATA_FUNCTION.has(a.text) && pureBase(file, a, scope, depth)) return true;
    fn = scope.locals.has(a.text) ? scope.locals.get(a.text) : file.functions.get(a.text);
  }
  return fn !== undefined && functionReturnsData(file, fn, scope, depth, paramsPure);
}

function functionReturnsData(file: GuardFile, fn: ts.FunctionLikeDeclaration, scope: Scope, depth: number, paramsPure: boolean): boolean {
  if (depth >= MAX_HELPER_DEPTH || fn.body === undefined || fn.asteriskToken !== undefined) return false;
  const inner: Scope = [...file.functions.values()].includes(fn) ? emptyScope() : childScope(file.declaredIn.get(fn) ?? scope);
  for (const p of fn.parameters) {
    const names = new Set<string>();
    bindingNames(p.name, names);
    const pure = paramsPure && parameterDefaults(p).every((d) => defaultPure(file, d, inner, depth + 1));
    for (const name of names) {
      bindUnknown(inner, name);
      if (pure) inner.roots.add(name);
    }
  }
  if (!ts.isBlock(fn.body)) return pureValue(file, fn.body, inner, depth + 1);
  const stmts = fn.body.statements;
  hoist(file, stmts, inner);
  const below = new Set<string>();
  const collect = (n: ts.Node): void => {
    if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name) below.add(n.name.text);
    if (ts.isVariableDeclaration(n)) bindingNames(n.name, below);
    if (!ts.isFunctionLike(n) && !ts.isClassLike(n)) ts.forEachChild(n, collect);
  };
  for (const stmt of stmts) {
    if (ts.isClassDeclaration(stmt) && stmt.name) bindUnknown(inner, stmt.name.text);
    if (ts.isVariableStatement(stmt)) {
      for (const d of stmt.declarationList.declarations) if (d.initializer) collect(d.initializer);
    } else if (!ts.isFunctionDeclaration(stmt)) ts.forEachChild(stmt, collect);
  }
  for (const stmt of stmts) {
    const nested = childScope(inner);
    for (const name of below) bindUnknown(nested, name);
    let pure = true;
    const visit = (n: ts.Node): void => {
      if (!pure || ts.isFunctionLike(n) || ts.isClassLike(n)) return;
      if (ts.isReturnStatement(n) && n.expression !== undefined && !pureValue(file, n.expression, n === stmt ? inner : nested, depth + 1)) pure = false;
      ts.forEachChild(n, visit);
    };
    visit(stmt);
    if (!pure) return false;
    if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) declare(file, d, inner, depth + 1);
  }
  return true;
}

// The default values a parameter declares, its own and its pattern's (`(a = x)`, `({ a = x })`).
function parameterDefaults(p: ts.ParameterDeclaration): ts.Expression[] {
  const out: ts.Expression[] = p.initializer === undefined ? [] : [p.initializer];
  const visit = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) return;
    for (const el of name.elements) {
      if (!ts.isBindingElement(el)) continue;
      if (el.initializer !== undefined) out.push(el.initializer);
      visit(el.name);
    }
  };
  visit(p.name);
  return out;
}

// A default value counts as pure only when it makes no call: a call in a default is never read
// (GitLab #2228), so it must not make the parameter trusted either.
function defaultPure(file: GuardFile, d: ts.Expression, scope: Scope, depth: number): boolean {
  const isCall = (n: ts.Node): boolean => ts.isCallExpression(n) || ts.isNewExpression(n) || ts.isTaggedTemplateExpression(n);
  return !isCall(d) && !containsOutsideFunctions(d, isCall) && pureValue(file, d, scope, depth);
}

// A value that holds no function the scan has not read: a primitive, a value read off a pure root
// (through dataBase), or an array, object or choice built only from these.
function pureValue(file: GuardFile, expr: ts.Expression, scope: Scope, depth: number): boolean {
  const memo = memoFor(scope, expr);
  const known = memo.get(depth);
  if (known !== undefined) return known;
  const answer = valueIsPure(file, expr, scope, depth);
  memo.set(depth, answer);
  return answer;
}

function valueIsPure(file: GuardFile, expr: ts.Expression, scope: Scope, depth: number): boolean {
  const e = ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isNonNullExpression(expr) || ts.isAwaitExpression(expr) || ts.isSpreadElement(expr) ? expr.expression : expr;
  if (e !== expr) return pureValue(file, e, scope, depth);
  const plain = (x: ts.Expression): boolean => pureValue(file, x, scope, depth);
  if (isLiteral(e, plain)) return true;
  // GitLab #2235, MR !347 fix round 1: a value is plain only when every operand some syntax converts
  // (to a string, a number or a property key) is plain, since the conversion runs that operand's
  // toString, valueOf or Symbol.toPrimitive. An operand that is only read, not converted (`typeof x`,
  // `x === y`), may be anything, as long as the keys its reads compute are plain.
  if (ts.isTypeOfExpression(e) || ts.isVoidExpression(e) || ts.isDeleteExpression(e)) return readOnly(file, e.expression, scope, depth);
  if (ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e)) return e.operator === ts.SyntaxKind.ExclamationToken ? readOnly(file, e.operand, scope, depth) : plain(e.operand);
  if (ts.isConditionalExpression(e)) return readOnly(file, e.condition, scope, depth) && plain(e.whenTrue) && plain(e.whenFalse);
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken) return plain(e.left) && plain(e.right);
    if (op === ts.SyntaxKind.CommaToken) return readOnly(file, e.left, scope, depth) && plain(e.right);
    if (op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsEqualsToken) return readOnly(file, e.left, scope, depth) && readOnly(file, e.right, scope, depth);
    return !isAssignment(op) && plain(e.left) && plain(e.right);
  }
  if (ts.isArrayLiteralExpression(e)) return e.elements.every((el) => ts.isOmittedExpression(el) || pureValue(file, ts.isSpreadElement(el) ? el.expression : el, scope, depth));
  if (ts.isObjectLiteralExpression(e)) {
    return e.properties.every((p) => {
      if (p.name !== undefined && ts.isComputedPropertyName(p.name) && !plain(p.name.expression)) return false;
      if (ts.isPropertyAssignment(p)) return pureValue(file, p.initializer, scope, depth);
      if (ts.isShorthandPropertyAssignment(p)) return pureValue(file, p.name, scope, depth);
      if (ts.isSpreadAssignment(p)) return pureValue(file, p.expression, scope, depth);
      return false;
    });
  }
  if (ts.isArrowFunction(e) || ts.isFunctionExpression(e) || ts.isClassExpression(e)) return false;
  return pureBase(file, dataBase(file, e, scope, depth), scope, depth);
}

// A literal holds no function of its own, so a method of it (`["GET"].includes(m)`, `"a".split(",")`)
// does nothing but compute. An array counts only when its elements are literals too: `[db].forEach(f)`
// hands `f` an imported client. A regular expression literal is not one (MR !337 fix round 3, 337-R3-2):
// RegExp.prototype can be reached and patched by routes the scan does not follow, so a regex counts
// only as main counts it, as unknown. GitLab #2235: building a template converts each substitution to
// a string, which runs its toString, so a template counts only when `span` accepts every substitution.
const isLiteral = (e: ts.Expression, span: (x: ts.Expression) => boolean = () => false): boolean =>
  ts.isStringLiteral(e) || ts.isNumericLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e) || (ts.isTemplateExpression(e) && e.templateSpans.every((s) => span(s.expression))) ||
  (ts.isArrayLiteralExpression(e) && e.elements.every((el) => isLiteral(el, span))) || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword;
// A template's value is a string whatever it substitutes: what it ran, it ran where it was built.
const anySpan = (): boolean => true;

// The callee as the row names it: identifiers and property names only, with `(…)` for a call and
// `[…]` for an element access in the chain (`req.body.ids.forEach(…)`, `res.status(…).json(…)`).
// MR !316, 316-S1-1: no source text is ever quoted, so a callee the chain does not reach to an
// identifier is "a computed call", whatever it holds.
function callLabel(callee: ts.Expression): string {
  return chainLabel(callee, "(…)", "a computed call");
}

// GitLab #2255: the value a step with no call node runs code of, named the same way.
const valueLabel = (value: ts.Expression): string => chainLabel(value, "", "a computed value");

function chainLabel(callee: ts.Expression, suffix: string, computed: string): string {
  const parts: string[] = [];
  let e: ts.Expression = callee;
  for (;;) {
    if (ts.isPropertyAccessExpression(e)) {
      parts.unshift(`.${e.name.text}`);
      e = e.expression;
    } else if (ts.isCallExpression(e)) {
      parts.unshift("(…)");
      e = e.expression;
    } else if (ts.isElementAccessExpression(e)) {
      parts.unshift("[…]");
      e = e.expression;
    } else if (ts.isNonNullExpression(e) || ts.isParenthesizedExpression(e)) {
      e = e.expression;
    } else break;
  }
  return ts.isIdentifier(e) ? `\`${e.text}${parts.join("")}${suffix}\`` : computed;
}

// GitLab #2255: the operators that convert both operands to a primitive (`+=` and kin read the target's
// value too). `===`, `!==`, `&&`, `||`, `??`, `,` and the logical assignments convert nothing.
const CONVERTING_OPERATOR = new Set([
  ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken, ts.SyntaxKind.AsteriskToken, ts.SyntaxKind.SlashToken, ts.SyntaxKind.PercentToken, ts.SyntaxKind.AsteriskAsteriskToken,
  ts.SyntaxKind.LessThanLessThanToken, ts.SyntaxKind.GreaterThanGreaterThanToken, ts.SyntaxKind.GreaterThanGreaterThanGreaterThanToken, ts.SyntaxKind.AmpersandToken, ts.SyntaxKind.BarToken,
  ts.SyntaxKind.CaretToken, ts.SyntaxKind.LessThanToken, ts.SyntaxKind.GreaterThanToken, ts.SyntaxKind.LessThanEqualsToken, ts.SyntaxKind.GreaterThanEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken, ts.SyntaxKind.PlusEqualsToken, ts.SyntaxKind.MinusEqualsToken, ts.SyntaxKind.AsteriskEqualsToken,
  ts.SyntaxKind.SlashEqualsToken, ts.SyntaxKind.PercentEqualsToken, ts.SyntaxKind.AsteriskAsteriskEqualsToken, ts.SyntaxKind.LessThanLessThanEqualsToken,
  ts.SyntaxKind.GreaterThanGreaterThanEqualsToken, ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken, ts.SyntaxKind.AmpersandEqualsToken, ts.SyntaxKind.BarEqualsToken,
  ts.SyntaxKind.CaretEqualsToken,
]);

const isAsync = (fn: ts.Node): boolean => ts.canHaveModifiers(fn) && (ts.getModifiers(fn) ?? []).some((m) => m.kind === ts.SyntaxKind.AsyncKeyword);

// GitLab #2255: a value an await or an async return adopts without running code the scan has not read:
// plain data, which has no `then`; a primitive (MR !354 round 2); or the response an answering call hands
// back (`res.status(405).end()`). What a function of this file returns is read by unprovenCall's adopts.
function adoptable(file: GuardFile, value: ts.Expression, scope: Scope, depth: number): boolean {
  if (pureValue(file, value, scope, depth) || file.primitive(value)) return true;
  const e = unwrap(value);
  if (!ts.isCallExpression(e)) return false;
  const callee = unwrap(e.expression);
  return ts.isPropertyAccessExpression(callee) && RESPONSE_MEMBER.has(callee.name.text) && liveRole(file, callee.expression, scope) === "response";
}

// Whether a node sits in what an assignment or a for-of/for-in writes to (`[a, ...rest] = xs`), where
// a spread collects rather than iterates.
function inAssignmentTarget(n: ts.Node): boolean {
  let child = n;
  for (let p = n.parent; p !== undefined; child = p, p = p.parent) {
    if (ts.isBinaryExpression(p)) return p.left === child && p.operatorToken.kind === ts.SyntaxKind.EqualsToken;
    if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer === child) return true;
    // MR !354 round 2 (354-R1-4, 354-S1-1): a shorthand's default (`{ a = [...xs] } = o`) runs as an
    // ordinary expression when the member is missing.
    if (ts.isShorthandPropertyAssignment(p) && p.objectAssignmentInitializer === child) return false;
    if (!ts.isArrayLiteralExpression(p) && !ts.isObjectLiteralExpression(p) && !ts.isSpreadElement(p) && !ts.isSpreadAssignment(p) && !ts.isPropertyAssignment(p) && !ts.isShorthandPropertyAssignment(p) && !ts.isParenthesizedExpression(p)) return false;
  }
  return false;
}

// A destructuring target that iterates its value: an array pattern, anywhere within it (a default
// value, `{ list = [] }`, is not part of the target).
function holdsArrayPattern(target: ts.Node): boolean {
  if (ts.isArrayBindingPattern(target) || ts.isArrayLiteralExpression(target)) return true;
  if (ts.isParenthesizedExpression(target)) return holdsArrayPattern(target.expression);
  if (ts.isObjectBindingPattern(target)) return target.elements.some((el) => holdsArrayPattern(el.name));
  if (ts.isObjectLiteralExpression(target)) return target.properties.some((p) => ts.isPropertyAssignment(p) && holdsArrayPattern(ts.isBinaryExpression(p.initializer) ? p.initializer.left : p.initializer));
  return false;
}

// The first call in `node` (outside nested functions, which run only when called) that the scan has
// not shown free of side effects, labelled for the row's evidence; undefined when there is none.
function unprovenCall(file: GuardFile, node: ts.Node, scope: Scope, depth: number, seen: Set<ts.Node>): string | undefined {
  let found: string | undefined;
  const isPureBase = (expr: ts.Expression): boolean => pureBase(file, dataBase(file, expr, scope, depth), scope, depth);
  // The function a name calls: the function being read binds it, or the file defines it at top level.
  const resolve = (id: ts.Identifier): ts.FunctionLikeDeclaration | undefined => (file.unstable(id) ? undefined : scope.locals.has(id.text) ? scope.locals.get(id.text) : file.functions.get(id.text));
  // A function's body runs when the call runs it. A function declared inside the one being read sees
  // the scope that declared it (a closure), not the caller's; a top-level function sees only its own
  // parameters. `pure` names the parameters the caller fills with pure values, `live` those it fills
  // with the handler's own request or response (GitLab #2235).
  type Fills = (p: ts.ParameterDeclaration, i: number) => boolean;
  type Lives = (p: ts.ParameterDeclaration, i: number) => LiveRole | undefined;
  const calleeScope = (fn: ts.FunctionLikeDeclaration, pure: Fills, live?: Lives, base: Scope = scope): Scope => {
    const inner: Scope = [...file.functions.values()].includes(fn) ? emptyScope() : childScope(file.declaredIn.get(fn) ?? base);
    fn.parameters.forEach((p, i) => {
      const names = new Set<string>();
      bindingNames(p.name, names);
      const defaultsPure = parameterDefaults(p).every((d) => defaultPure(file, d, inner, depth));
      const role = live?.(p, i);
      for (const name of names) {
        bindUnknown(inner, name);
        if (role !== undefined && defaultsPure) inner.live.set(name, role);
        else if (pure(p, i) && defaultsPure) inner.roots.add(name);
      }
    });
    return inner;
  };
  // How a call fills a function's parameters: a pure argument makes a pure parameter, the request or
  // response a live one. A missing argument leaves it unknown, as on main (MR !337 fix round 3, 337-R3-1):
  // a default can reach a module-level value the scan does not follow.
  const fills = (args: readonly ts.Expression[], sc: Scope = scope): [Fills, Lives] => {
    const given = (p: ts.ParameterDeclaration, i: number): ts.Expression | undefined => (ts.isIdentifier(p.name) ? args[i] : undefined);
    const pureIn = (x: ts.Expression): boolean => pureBase(file, dataBase(file, x, sc, depth), sc, depth);
    return [(p, i) => given(p, i) !== undefined && pureIn(given(p, i)!), (p, i) => (given(p, i) === undefined ? undefined : liveRole(file, given(p, i)!, sc))];
  };
  const body = (fn: ts.FunctionLikeDeclaration, pure: Fills, live?: Lives): string | undefined => {
    if (fn.body === undefined || depth >= MAX_HELPER_DEPTH || seen.has(fn)) return "unread";
    const inner = calleeScope(fn, pure, live);
    seen.add(fn);
    const why = unprovenStatements(file, ts.isBlock(fn.body) ? fn.body.statements : [fn.body], inner, depth + 1, seen);
    seen.delete(fn);
    // GitLab #2255: an async arrow's expression body is its return, adopted like an await (MR !354 round 3,
    // 354-R2-2: judged as any return is, so `async () => helper(res)` adopts what the helper answers).
    if (why === undefined && !ts.isBlock(fn.body) && isAsync(fn) && !adopts(fn.body, inner, depth + 1)) return `the return of ${valueLabel(fn.body)}, which the caller awaits,`;
    return why;
  };
  // MR !316, 316-R1-1 and 316-S1-2: a value handed to a call may be a function the call runs, so it is
  // accepted only when the scan can read it: an inline function, or a named function of this file or
  // of the function being read, whose body checks clean; a value read off a pure root or a literal;
  // a value that is never a function (arithmetic, a comparison, a negation); or an object, array or
  // conditional built only from these. An imported function, a method reference (`db.user.delete`),
  // an unknown local or another call's result is not, and the call stays unproven.
  // GitLab #2256 (operator ruling 2026-11-27, "precision first, if cheap"): an answering or console call
  // takes no name or member read on trust any more. MR !316 (316-R2-2) accepted one there because the
  // callee never calls it, but the callee serialises or formats it, which runs the value's toJSON, its
  // getters, its util.inspect.custom or its toString. So its arguments are read as any call's are: plain
  // data (request data, a literal, a module constant built from literals that every use only reads, an
  // answer included: escapingConstants), a value that can only be a primitive (file.primitive, MR !354
  // round 2), or a function the scan reads. MEASURED 2026-11-27: no handler of the 17-target census or
  // the 324 corpus handlers moves.
  // MR !337 fix round 2, 337-R2-1 and 337-S2-3: `feed` says whether the callee can hand a function it
  // runs only plain data (the call's receiver is pure and every other argument is plain data, see
  // check); otherwise that function's parameters are unknown, not pure.
  // MR !337 fix round 2, 337-S2-3: `returnMatters` says the callee may use what the function returns
  // (an iterator, a thenable, a value it coerces or serialises), so the function must also return plain
  // data; only a top-level argument at an IGNORED_RETURN position, or one handed to a function of this
  // file (whose body is read with it), is exempt. A function nested in an object or array always matters.
  // MR !354 round 2 (354-R1-1): `answers` (an answering or console call's arguments) also takes a value
  // that can only be a primitive (file.primitive), which serialises or prints as itself; what its syntax
  // converts on the way is read where it stands (implicit).
  const safeArg = (arg: ts.Expression, feed: boolean, returnMatters = true, answers = false): boolean => {
    const safe = (x: ts.Expression): boolean => safeArg(x, feed, true, answers);
    const returns = (fn: ts.FunctionLikeDeclaration): boolean => !returnMatters || functionReturnsData(file, fn, scope, depth, feed);
    const e = ts.isParenthesizedExpression(arg) || ts.isAsExpression(arg) || ts.isNonNullExpression(arg) || ts.isAwaitExpression(arg) ? arg.expression : arg;
    if (e !== arg) return safeArg(e, feed, returnMatters, answers);
    if (answers && file.primitive(e)) return true;
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return body(e, () => feed) === undefined && returns(e);
    if (ts.isIdentifier(e)) {
      const fn = resolve(e);
      if (fn !== undefined) return body(fn, () => feed) === undefined && returns(fn);
      return isPureBase(e);
    }
    if (ts.isSpreadElement(e)) return safe(e.expression);
    if (ts.isArrayLiteralExpression(e)) return e.elements.every((el) => ts.isOmittedExpression(el) || safe(el));
    if (ts.isObjectLiteralExpression(e)) {
      return e.properties.every((p) => {
        // MR !347 fix round 1: a computed name is converted to a key where the object is built.
        if (p.name !== undefined && ts.isComputedPropertyName(p.name) && !plain(p.name.expression)) return false;
        if (ts.isPropertyAssignment(p)) return safe(p.initializer);
        if (ts.isShorthandPropertyAssignment(p)) return safe(p.name);
        if (ts.isSpreadAssignment(p)) return safe(p.expression);
        if (ts.isMethodDeclaration(p)) return body(p, () => feed) === undefined && functionReturnsData(file, p, scope, depth, feed);
        return false;
      });
    }
    if (ts.isConditionalExpression(e)) return readOnly(file, e.condition, scope, depth) && safeArg(e.whenTrue, feed, returnMatters, answers) && safeArg(e.whenFalse, feed, returnMatters, answers);
    // GitLab #2235, MR !347 fix round 1: every syntax that converts an operand (a template, an operator,
    // a computed key) runs the operand's toString or valueOf here, before the callee sees anything, so
    // it is taken only when the operand is plain data; what is only read needs plain keys.
    if (ts.isTypeOfExpression(e) || ts.isVoidExpression(e)) return readOnly(file, e.expression, scope, depth);
    if (ts.isTemplateExpression(e) || ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e)) return plain(e);
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      return op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken ? safe(e.left) && safe(e.right) : op !== ts.SyntaxKind.CommaToken && plain(e);
    }
    return isPureBase(e);
  };
  // An answering call: an ANSWER_METHOD on the handler's response, a CONSOLE_METHOD on the global
  // console, or `NextResponse.json`/`.redirect` and `new Response(…)`/`new NextResponse(…)` while
  // those names are the built-ins. What it hands back is adopted without running code (adopts).
  const answering = (callee: ts.Expression, sc: Scope = scope): boolean => {
    const base = chainBase(callee);
    const pureIn = (x: ts.Expression): boolean => pureBase(file, dataBase(file, x, sc, depth), sc, depth);
    if (!ts.isIdentifier(base) || file.unstable(base)) return false;
    if (sc.answer.has(base.text) || sc.live.get(base.text) === "response") return ts.isPropertyAccessExpression(callee) && ANSWER_METHOD.has(callee.name.text);
    if (base.text === "console") return pureIn(base) && ts.isPropertyAccessExpression(callee) && callee.expression === base && CONSOLE_METHOD.has(callee.name.text);
    if ((base.text !== "NextResponse" && base.text !== "Response") || !pureIn(base)) return false;
    return ts.isIdentifier(callee) || (ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) && (callee.name.text === "json" || callee.name.text === "redirect"));
  };
  const plain = (a: ts.Expression): boolean => pureValue(file, a, scope, depth);
  const functionValue = (a: ts.Expression): boolean => {
    const u = unwrap(a);
    return ts.isArrowFunction(u) || ts.isFunctionExpression(u) || (ts.isIdentifier(u) && resolve(u) !== undefined);
  };
  const check = (callee: ts.Expression, args: readonly ts.Expression[]): string | undefined => {
    const label = callLabel(callee);
    // A function handed to a method is fed only plain data when the receiver is pure (or the live request
    // or response, GitLab #2235) and every other argument is plain data; a local helper or any other callee may feed it anything.
    const feed = ts.isPropertyAccessExpression(callee) && (isPureBase(callee.expression) || liveRole(file, callee.expression, scope) !== undefined) && args.every((a) => functionValue(a) || plain(a));
    const method = ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
    const helper = ts.isIdentifier(callee) && resolve(callee) !== undefined;
    const ignored = (i: number): boolean => helper || (method !== undefined && (IGNORED_RETURN.get(method)?.includes(i) ?? false));
    // GitLab #2235: the request or response itself may be handed to a call the scan has shown free of
    // side effects (a function of this file reads it as live), as it was when they were pure roots.
    // GitLab #2256, MR !354 round 2 (354-S1-4): not to an answering or console call, which serialises or
    // formats it whole and so runs util.inspect.custom, toJSON or a getter on whatever a middleware
    // attached to it. MEASURED 2026-11-27: no handler of the 17-target census or the 324 moves.
    const live = (a: ts.Expression): boolean => liveRole(file, a, scope) !== undefined;
    const answers = answering(callee);
    const argsSafe = (): boolean => args.every((a, i) => safeArg(a, feed, !ignored(i), answers) || (live(a) && !answers));
    // MR !337 fix round 2, 337-R2-2 and 337-S2-1: a call that may write its arguments onto an object
    // (Object.assign and kin on any receiver, an array mutator, or their `.call`/`.apply`) is unproven
    // unless everything it hands over is plain data, so no function is planted on the request, the
    // response or any pure value before the guard. GitLab #2235: the request or response may be the
    // object an Object.assign-style call writes onto, never a value it hands over (`a.push(req)`).
    const target = method !== undefined && OBJECT_WRITER.has(method) ? args[0] : undefined;
    if (writerCall(callee) && !args.every((a) => plain(a) || (a === target && live(a)))) return label;
    if (ts.isPropertyAccessExpression(callee)) return !WRITE_METHOD.test(callee.name.text) && isPureBase(callee) && argsSafe() ? undefined : label;
    if (!ts.isIdentifier(callee)) return label;
    const fn = resolve(callee);
    if (fn === undefined) return !scope.locals.has(callee.text) && isPureBase(callee) && argsSafe() ? undefined : label;
    return body(fn, ...fills(args)) === undefined && argsSafe() ? undefined : label;
  };
  // GitLab #2255: what the language runs with no call node. Each step below calls a method it looks up
  // on a value: an await or an async return its `then`, an iteration (for-of, a spread, an array pattern)
  // its Symbol.iterator, a conversion (a template, an arithmetic, relational or loose-equality operator,
  // a computed key) its Symbol.toPrimitive, valueOf or toString, and `instanceof` its right side's
  // Symbol.hasInstance. So the value must be plain data (pureValue), which holds no method of its own.
  // Decision (GitLab #2255, criterion 3): a read or write that runs code only through an accessor or a
  // Proxy trap (`X.a`, `X.a = v`, `const { a } = X`, `{ ...X }`, `k in X`, `for (k in X)`, `delete X.a`,
  // the left side of `instanceof`) is still taken as read, so a getter or setter on an import is the
  // accepted cost. MEASURED 2026-11-27 on the 324 corpus handlers, guard placed after each statement in
  // turn: these steps move 12 handlers (page components awaiting `props.searchParams` or a patched file's
  // `props.params`, none a route file the scan reads); reporting the reads as well moves 7 more, each an
  // everyday read of configuration before the guard (`env.teamFeatures.sso`, `process.env.X`,
  // `config.projects[0]`). The setter on an import, read from the file it is written in, is GitLab #2258.
  // MR !354 round 2 (354-R1-1): converting a primitive runs nothing (file.primitive), and iterating a
  // string runs String.prototype's iterator, which only a patched file has replaced. The request itself
  // is iterated by its own stream (`for await (const chunk of req)`, a raw webhook body).
  const converts = (x: ts.Expression): string | undefined => (plain(x) || file.primitive(x) ? undefined : `the conversion of ${valueLabel(x)} to a primitive`);
  const iterates = (x: ts.Expression): string | undefined => (plain(x) || (file.primitive(x) && !file.patched) || liveRole(file, x, scope) === "request" ? undefined : `the iteration of ${valueLabel(x)}`);
  const nullish = (x: ts.Expression): boolean => {
    const u = unwrap(x);
    return u.kind === ts.SyntaxKind.NullKeyword || ts.isVoidExpression(u) || (ts.isIdentifier(u) && u.text === "undefined" && isPureBase(u));
  };
  // What an answering call or `new Response(…)` hands back is a response of the built-in class, whatever
  // its arguments (which check reads), so adopting it runs nothing.
  // MR !354 round 2 (354-R1-2): a call of a function of this file hands back a promise of the language's
  // own when the function is async (its returns are read where its body is), and otherwise what its
  // returns hand back, each judged in the function's scope as this call fills its parameters
  // (`return methodNotAllowed(res)`, `return jsonError("missing id", 400)`).
  // MR !354 round 3 (354-R2-2): a helper's return that calls another helper of this file is followed the
  // same way, in the first helper's scope, up to MAX_HELPER_DEPTH (`methodNotAllowed(r)` returning
  // `sendError(r, 405, "…")`). The response itself, handed back, is adopted as an answering call's is.
  const adopts = (v: ts.Expression, sc: Scope = scope, level = depth): boolean => {
    const u = unwrap(v);
    if (adoptable(file, v, sc, level) || liveRole(file, v, sc) === "response") return true;
    if (!ts.isCallExpression(u) && !ts.isNewExpression(u)) return false;
    if (answering(u.expression, sc)) return true;
    const callee = unwrap(u.expression);
    if (!ts.isCallExpression(u) || !ts.isIdentifier(callee) || file.unstable(callee) || level >= MAX_HELPER_DEPTH) return false;
    const fn = sc.locals.has(callee.text) ? sc.locals.get(callee.text) : file.functions.get(callee.text);
    if (fn === undefined || fn.asteriskToken !== undefined || fn.body === undefined) return false;
    if (isAsync(fn)) return true;
    const inner = calleeScope(fn, ...fills(u.arguments, sc), sc);
    // Names the helper's body binds shadow the file's: its own functions are read as its own, and any other
    // name it declares is unknown (`function h(r) { const g = SERVICES.fn; return g(r); }`).
    if (fn.body !== undefined && ts.isBlock(fn.body)) {
      const names = new Set<string>();
      const collect = (x: ts.Node): void => {
        if (ts.isVariableDeclaration(x)) bindingNames(x.name, names);
        if ((ts.isClassDeclaration(x) || ts.isFunctionDeclaration(x)) && x.name) names.add(x.name.text);
        if (!ts.isFunctionLike(x) || x === fn) ts.forEachChild(x, collect);
      };
      ts.forEachChild(fn.body, collect);
      for (const name of names) bindUnknown(inner, name);
      hoist(file, fn.body.statements, inner);
    }
    return returnedValues(fn).every((r) => adopts(r, inner, level + 1));
  };
  const implicit = (n: ts.Node): string | undefined => {
    if (ts.isAwaitExpression(n)) return adopts(n.expression) ? undefined : `the await of ${valueLabel(n.expression)}`;
    if (ts.isReturnStatement(n) && n.expression !== undefined) {
      let fn: ts.Node | undefined = n.parent;
      while (fn !== undefined && !ts.isFunctionLike(fn)) fn = fn.parent;
      // The handler's own return is awaited by the framework that called it, async or not.
      const adopted = depth === 0 || (fn !== undefined && isAsync(fn as ts.FunctionLikeDeclaration));
      return !adopted || adopts(n.expression) ? undefined : `the return of ${valueLabel(n.expression)}, which the caller awaits,`;
    }
    if (ts.isForOfStatement(n)) return iterates(n.expression);
    if (ts.isSpreadElement(n) && !inAssignmentTarget(n)) return iterates(n.expression);
    if (ts.isVariableDeclaration(n) && n.initializer !== undefined && holdsArrayPattern(n.name)) return iterates(n.initializer);
    // MR !354 round 2 (354-S1-2): `using` and `await using` call the value's Symbol.dispose (or
    // asyncDispose) when the block ends, so the value must be plain data or nothing.
    if (ts.isVariableDeclaration(n) && n.initializer !== undefined && ts.isVariableDeclarationList(n.parent) && (n.parent.flags & ts.NodeFlags.Using) !== 0 && !plain(n.initializer) && !nullish(n.initializer)) return `the disposal of ${valueLabel(n.initializer)}`;
    // MR !354 round 2 (354-S1-1): a catch clause's array pattern iterates whatever was thrown.
    if (ts.isCatchClause(n) && n.variableDeclaration !== undefined && holdsArrayPattern(n.variableDeclaration.name)) return "the iteration of a caught value";
    if (ts.isTemplateExpression(n) && !ts.isTaggedTemplateExpression(n.parent)) {
      for (const s of n.templateSpans) {
        const why = converts(s.expression);
        if (why !== undefined) return why;
      }
      return undefined;
    }
    if (ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) return n.operator === ts.SyntaxKind.ExclamationToken ? undefined : converts(n.operand);
    if (ts.isElementAccessExpression(n) || ts.isComputedPropertyName(n)) {
      const key = ts.isElementAccessExpression(n) ? n.argumentExpression : n.expression;
      return wellKnownSymbol(key) ? undefined : converts(key);
    }
    if (ts.isBinaryExpression(n)) {
      const op = n.operatorToken.kind;
      if (op === ts.SyntaxKind.EqualsToken) {
        if (holdsArrayPattern(n.left)) return iterates(n.right);
        // MR !354 round 2 (354-S1-2): a built-in setter that converts what it is handed (`arr.length = v`,
        // `url.href = v`), or an element of a typed array or Buffer this file built. MR !354 round 3
        // (354-R2-4): not where the receiver is a plain object, a name this file binds only to an object
        // literal that keeps no setter (objectLiteral).
        const target = unwrap(n.left);
        if (!ts.isPropertyAccessExpression(target) && !ts.isElementAccessExpression(target)) return undefined;
        const name = memberName(target) ?? "";
        const receiver = unwrap(target.expression);
        const setter = CONVERTING_SETTER.has(name) && !file.objectLiteral(receiver);
        if (setter || (ts.isElementAccessExpression(target) && file.typedArray(receiver))) return converts(n.right);
        return undefined;
      }
      if (op === ts.SyntaxKind.InstanceOfKeyword) return plain(n.right) || globalConstructor(n.right) ? undefined : `the instanceof check against ${valueLabel(n.right)}`;
      if (op === ts.SyntaxKind.InKeyword) return wellKnownSymbol(n.left) ? undefined : converts(n.left);
      if ((op === ts.SyntaxKind.EqualsEqualsToken || op === ts.SyntaxKind.ExclamationEqualsToken) && (nullish(n.left) || nullish(n.right))) return undefined;
      if (CONVERTING_OPERATOR.has(op)) return converts(n.left) ?? converts(n.right);
    }
    return undefined;
  };
  // MR !354 round 3 (354-S2-2): a getter or setter of this file runs unnamed on a plain read or write, and a
  // read off anything that is not plain data may run an import's getter or trap, either of which can throw
  // what it likes. So the try block is read statement by statement in a scope of its own: nothing in it may
  // throw, name a function of this file, or read a member (or walk keys, test `in` or `instanceof`, spread or
  // destructure) off anything but plain data or a request or response member. That covers every accessor of
  // this file too: one sits on an object literal (which is not plain), on a defineProperty target (which
  // escapes) or on a prototype (which patches the file).
  const thrownByLanguage = (block: ts.Block): boolean => {
    const sc = childScope(scope);
    hoist(file, block.statements, sc);
    const plainIn = (x: ts.Expression): boolean => pureValue(file, x, sc, depth) || file.primitive(x);
    const clean = (x: ts.Node): boolean => {
      if (ts.isThrowStatement(x) || (ts.isIdentifier(x) && resolve(x) !== undefined)) return false;
      if ((ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) && !plainIn(x.expression) && !liveMember(file, x, sc)) return false;
      if (ts.isForInStatement(x) && !plainIn(x.expression)) return false;
      if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.InKeyword && !plainIn(x.right)) return false;
      if (ts.isBinaryExpression(x) && x.operatorToken.kind === ts.SyntaxKind.InstanceOfKeyword && !plainIn(x.left)) return false;
      if (ts.isSpreadAssignment(x) && !plainIn(x.expression)) return false;
      if (ts.isVariableDeclaration(x) && x.initializer !== undefined && ts.isObjectBindingPattern(x.name) && !plainIn(x.initializer) && liveRole(file, x.initializer, sc) === undefined) return false;
      return !(ts.forEachChild(x, (c) => !clean(c) || undefined) ?? false);
    };
    for (const stmt of block.statements) {
      if (!clean(stmt)) return false;
      if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) declare(file, d, sc, depth);
    }
    return true;
  };
  // A global built-in constructor the module does not rebind: its Symbol.hasInstance is the language's.
  const globalConstructor = (x: ts.Expression): boolean => {
    const u = unwrap(x);
    return ts.isIdentifier(u) && (BUILTIN_GLOBAL.has(u.text) || BUILTIN_ERROR.has(u.text)) && !file.unstable(u) && !scope.locals.has(u.text) && !file.topNames.has(u.text) && !file.imports.has(u.text) && !file.patched;
  };
  // `Symbol.iterator` and its kin: a symbol is its own key, so nothing is converted.
  const wellKnownSymbol = (x: ts.Expression): boolean => {
    const u = unwrap(x);
    return ts.isPropertyAccessExpression(u) && ts.isIdentifier(u.expression) && u.expression.text === "Symbol" && globalConstructor(u.expression);
  };
  const visit = (n: ts.Node) => {
    if (found !== undefined) return;
    if (ts.isFunctionLike(n)) {
      // GitLab #2255: a method's computed name is converted where the class or object is built, and (MR !354
      // round 2) its decorators and its parameters' decorators run there too.
      const name = (n as ts.FunctionLikeDeclaration).name;
      if (name !== undefined && ts.isComputedPropertyName(name)) visit(name);
      for (const d of ts.canHaveDecorators(n) ? (ts.getDecorators(n) ?? []) : []) visit(d);
      for (const p of (n as ts.FunctionLikeDeclaration).parameters ?? []) for (const d of ts.getDecorators(p) ?? []) visit(d);
      return;
    }
    // MR !354 round 2 (354-S1-2): a decorator is a call of its expression with what it decorates.
    if (ts.isDecorator(n)) {
      found = check(n.expression, []);
      if (found === undefined) ts.forEachChild(n, visit);
      return;
    }
    // 316-R2-1: a block, switch, loop or catch binds its own names, so it is read in a scope of its own.
    if (ts.isBlock(n) || ts.isCaseBlock(n)) {
      const stmts = ts.isBlock(n) ? n.statements : n.clauses.flatMap((c) => [...(ts.isCaseClause(c) ? [c.expression] : []), ...c.statements]);
      found = unprovenStatements(file, stmts, childScope(scope), depth, seen);
      return;
    }
    if (ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n) || ts.isCatchClause(n)) {
      const inner = childScope(scope);
      const decls = ts.isCatchClause(n) ? (n.variableDeclaration ? [n.variableDeclaration] : []) : n.initializer !== undefined && ts.isVariableDeclarationList(n.initializer) ? n.initializer.declarations : [];
      // A for-of over a pure value yields pure values (its elements). GitLab #2255: a for-in yields the
      // keys of whatever it walks, which are strings, so its variable is a string wherever it walks.
      const pureLoop = ts.isForInStatement(n) || (ts.isForOfStatement(n) && isPureBase(n.expression));
      // MR !354 round 2: a try block with no throw of its own (in any function it holds) that names no
      // function of this file can throw only what the language or the platform throws there, an error
      // object whose members are strings, so its catch variable is data (`catch (e) { … e.message … }`).
      // A getter or trap on an import that throws is the cost GitLab #2255 accepted for every read.
      const caught = ts.isCatchClause(n) && n.variableDeclaration !== undefined && ts.isIdentifier(n.variableDeclaration.name) && thrownByLanguage(n.parent.tryBlock);
      for (const d of decls) {
        const names = new Set<string>();
        bindingNames(d.name, names);
        const defaulted = impureDefaultNames(file, d.name, scope, depth);
        for (const name of names) {
          bindUnknown(inner, name);
          if ((pureLoop || caught) && !defaulted.has(name)) inner.roots.add(name);
        }
      }
      ts.forEachChild(n, (child) => {
        found ??= unprovenCall(file, child, inner, depth, seen);
      });
      found ??= implicit(n);
      return;
    }
    if (ts.isCallExpression(n)) found = check(n.expression, n.arguments);
    else if (ts.isNewExpression(n)) found = check(n.expression, n.arguments ?? []);
    // MR !347 fix round 1 (347-R1-1): a tag receives the strings and then each substitution, so the
    // template stands in for the strings array (plain when its substitutions are) and each substitution
    // is an argument; a defaulted tag parameter stays unknown because an argument fills it.
    else if (ts.isTaggedTemplateExpression(n)) found = check(n.tag, [n.template, ...(ts.isTemplateExpression(n.template) ? n.template.templateSpans.map((s) => s.expression) : [])]);
    if (found === undefined) ts.forEachChild(n, visit);
    // GitLab #2255: after what the step's own operands run, so a call inside keeps its own label.
    found ??= implicit(n);
  };
  visit(node);
  return found;
}

// The functions a statement list declares, which are bound before any statement runs.
function hoist(file: GuardFile, stmts: readonly ts.Node[], scope: Scope): void {
  for (const stmt of stmts) {
    if (!ts.isFunctionDeclaration(stmt) || !stmt.name) continue;
    bindUnknown(scope, stmt.name.text);
    scope.locals.set(stmt.name.text, stmt);
    file.declaredIn.set(stmt, scope);
  }
}

// Statement by statement, so a local read off a pure root (`const { id } = req.query`, `const url =
// new URL(req.url)`) or set to a literal becomes a pure root for the rest. A local bound to anything
// else (an imported client, an object literal that may hold functions) does not; a local bound to an
// arrow or function expression is read when it is called or handed to a call.
function unprovenStatements(file: GuardFile, stmts: readonly ts.Node[], scope: Scope, depth: number, seen: Set<ts.Node>): string | undefined {
  hoist(file, stmts, scope);
  for (const stmt of stmts) {
    const why = unprovenCall(file, stmt, scope, depth, seen);
    if (why !== undefined) return why;
    if (ts.isVariableStatement(stmt)) for (const d of stmt.declarationList.declarations) declare(file, d, scope, depth);
  }
  return undefined;
}

// The names a pattern binds under a default that is not pure (`const { f = SERVICES.a } = req.query`):
// a missing member takes the default, so a name read off a pure value is pure only when its default
// is (GitLab #2185, MR !337 fix round 1).
function impureDefaultNames(file: GuardFile, name: ts.BindingName, scope: Scope, depth: number): Set<string> {
  const out = new Set<string>();
  const visit = (n: ts.BindingName, under: boolean): void => {
    if (ts.isIdentifier(n)) {
      if (under) out.add(n.text);
      return;
    }
    for (const el of n.elements) if (ts.isBindingElement(el)) visit(el.name, under || (el.initializer !== undefined && !defaultPure(file, el.initializer, scope, depth)));
  };
  visit(name, false);
  return out;
}

function declare(file: GuardFile, d: ts.VariableDeclaration, scope: Scope, depth = 0): void {
  const names = new Set<string>();
  bindingNames(d.name, names);
  const init = d.initializer === undefined ? undefined : unwrap(d.initializer);
  const fn = init !== undefined && ts.isIdentifier(d.name) && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) ? init : undefined;
  const pure = d.initializer !== undefined && fn === undefined && pureBase(file, dataBase(file, d.initializer, scope, depth), scope, depth);
  const defaulted = impureDefaultNames(file, d.name, scope, depth);
  // GitLab #2235: a name bound to the request or response is live like it; a pattern over one binds
  // data only under a REQUEST_MEMBER or RESPONSE_MEMBER key (`const { query } = req`), never `app` or a rest element.
  const role = init === undefined ? undefined : liveRole(file, init, scope);
  const fromLive = new Set<string>();
  if (role !== undefined && ts.isObjectBindingPattern(d.name)) {
    for (const el of d.name.elements) {
      const key = el.propertyName ?? el.name;
      const keyName = ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? key.text : undefined;
      if (el.dotDotDotToken === undefined && keyName !== undefined && (role === "request" ? REQUEST_MEMBER : RESPONSE_MEMBER).has(keyName)) bindingNames(el.name, fromLive);
    }
  }
  if (fn !== undefined) file.declaredIn.set(fn, scope);
  for (const name of names) {
    bindUnknown(scope, name);
    scope.locals.set(name, fn);
    if (role !== undefined && ts.isIdentifier(d.name)) scope.live.set(name, role);
    else if ((pure || fromLive.has(name)) && !defaulted.has(name)) scope.roots.add(name);
  }
}

function pureBase(file: GuardFile, base: ts.Expression, scope: Scope, depth = 0): boolean {
  if (file.patched) return false;
  if (isLiteral(base, (x) => pureValue(file, x, scope, depth)) || liveMember(file, base, scope)) return true;
  if (!ts.isIdentifier(base)) return false;
  const name = base.text;
  if (file.unstable(base)) return false;
  if (scope.roots.has(name)) return true;
  if (scope.locals.has(name)) return false;
  if (file.constants.has(name)) return true;
  if (!PURE_BUILTIN.has(name) || file.topNames.has(name)) return false;
  const imported = file.imports.get(name);
  return imported === undefined || (name === "NextResponse" && imported.specifier === "next/server" && imported.importedName === "NextResponse");
}

// A value built only from literals holds no function, so nothing it is handed to runs code of it.
function literalOnly(expr: ts.Expression): boolean {
  const e = ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isParenthesizedExpression(expr) ? expr.expression : expr;
  if (e !== expr) return literalOnly(e);
  if (isLiteral(e, anySpan)) return true;
  if (ts.isPrefixUnaryExpression(e) && ts.isNumericLiteral(e.operand)) return true;
  if (ts.isArrayLiteralExpression(e)) return e.elements.every(literalOnly);
  if (ts.isObjectLiteralExpression(e)) return e.properties.every((p) => ts.isPropertyAssignment(p) && !ts.isComputedPropertyName(p.name) && literalOnly(p.initializer));
  return false;
}

// A value that is never a function: a literal or template, a primitive an operator yields, a
// one-argument `JSON.parse(x)` on the global JSON, or an array, object or choice built only from these.
function dataValue(e: ts.Expression, global: (id: ts.Identifier) => boolean): boolean {
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e) || ts.isAwaitExpression(e)) return dataValue(e.expression, global);
  if (isLiteral(e, anySpan) || ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e) || ts.isTypeOfExpression(e) || ts.isVoidExpression(e) || ts.isDeleteExpression(e)) return true;
  if (ts.isConditionalExpression(e)) return dataValue(e.whenTrue, global) && dataValue(e.whenFalse, global);
  if (ts.isArrayLiteralExpression(e)) return e.elements.every((x) => !ts.isSpreadElement(x) && dataValue(x, global));
  if (ts.isObjectLiteralExpression(e)) return e.properties.every((p) => ts.isPropertyAssignment(p) && !ts.isComputedPropertyName(p.name) && dataValue(p.initializer, global));
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken) return dataValue(e.left, global) && dataValue(e.right, global);
    // GitLab #2185: `y ||= v` and `y ??= v` may yield `y` itself, which may be a function.
    if (op === ts.SyntaxKind.BarBarEqualsToken || op === ts.SyntaxKind.QuestionQuestionEqualsToken) return false;
    if (op === ts.SyntaxKind.CommaToken || isAssignment(op)) return dataValue(e.right, global);
    return true;
  }
  if (!ts.isCallExpression(e) || e.arguments.length !== 1 || !ts.isPropertyAccessExpression(e.expression) || e.expression.name.text !== "parse") return false;
  const json = e.expression.expression;
  return ts.isIdentifier(json) && json.text === "JSON" && global(json);
}

// The references an assignment target rebinds: an identifier, every name in a destructuring pattern
// (over-counting a key there only reports more), and the root of `x.y` or `x[i]` when the value
// written may be a function (`mayStoreFunction`). `planted` receives the roots a function may have
// been written onto (GitLab #2183), whose aliases are unpinned with them.
function assignedNames(target: ts.Expression, mayStoreFunction: boolean, into: ts.Identifier[], planted: ts.Identifier[]): void {
  const e = ts.isParenthesizedExpression(target) || ts.isNonNullExpression(target) || ts.isAsExpression(target) ? target.expression : target;
  if (e !== target) return assignedNames(e, mayStoreFunction, into, planted);
  if (ts.isIdentifier(e)) into.push(e);
  else if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
    // MR !337 fix round 1: every name the object may be, so `(c ? r : q).x = f` plants both.
    if (!mayStoreFunction) return;
    const roots: ts.Identifier[] = [];
    valueRoots(e.expression, roots);
    into.push(...roots);
    planted.push(...roots);
  } else {
    // MR !354 round 2: a default in the pattern (`{ a = d }`, `[b = d]`) is evaluated, not assigned, so
    // only the target beside it is written (its own writes are visited where they stand).
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n)) into.push(n);
      else if (ts.isShorthandPropertyAssignment(n)) into.push(n.name);
      else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken) visit(n.left);
      else {
        if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) valueRoots(n.expression, planted);
        ts.forEachChild(n, visit);
      }
    };
    visit(e);
  }
}

// The names whose objects a value may be, or may hold (GitLab #2183): the root of a property chain,
// every argument of a call along it (`res.status(200)` is `res`; an unread call may hand back what it
// was given), both sides of a choice, and each member of an array or object literal, including what
// an object literal's getter or method returns (a getter runs on a plain read). Over-counting here only
// unpins more.
function valueRoots(expr: ts.Expression, into: ts.Identifier[]): void {
  const e = ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isNonNullExpression(expr) || ts.isAwaitExpression(expr) || ts.isSpreadElement(expr) ? expr.expression : expr;
  if (e !== expr) return valueRoots(e, into);
  if (ts.isIdentifier(e)) into.push(e);
  else if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) valueRoots(e.expression, into);
  else if (ts.isCallExpression(e) || ts.isNewExpression(e)) {
    for (const arg of e.arguments ?? []) valueRoots(arg, into);
    valueRoots(e.expression, into);
  } else if (ts.isConditionalExpression(e)) {
    valueRoots(e.whenTrue, into);
    valueRoots(e.whenFalse, into);
  } else if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken) valueRoots(e.left, into);
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.CommaToken || STORING_ASSIGNMENT.has(op)) valueRoots(e.right, into);
  } else if (ts.isArrayLiteralExpression(e)) {
    for (const el of e.elements) if (!ts.isOmittedExpression(el)) valueRoots(el, into);
  } else if (ts.isObjectLiteralExpression(e)) {
    for (const p of e.properties) {
      if (ts.isPropertyAssignment(p)) valueRoots(p.initializer, into);
      else if (ts.isShorthandPropertyAssignment(p)) into.push(p.name);
      else if (ts.isSpreadAssignment(p)) valueRoots(p.expression, into);
      else if ((ts.isGetAccessorDeclaration(p) || ts.isMethodDeclaration(p)) && p.body !== undefined) {
        const returns = (t: ts.Node): void => {
          if (ts.isFunctionLike(t)) return;
          if (ts.isReturnStatement(t) && t.expression !== undefined) valueRoots(t.expression, into);
          ts.forEachChild(t, returns);
        };
        ts.forEachChild(p.body, returns);
      }
    }
  }
}

// The identifiers an assignment or declaration target binds or writes into: a name, every name in a
// pattern, or the root of `x.y`.
function targetIds(target: ts.Node, into: ts.Identifier[]): void {
  const e = ts.isParenthesizedExpression(target) || ts.isNonNullExpression(target) || ts.isAsExpression(target) ? target.expression : target;
  if (e !== target) return targetIds(e, into);
  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return valueRoots(e.expression, into);
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) into.push(n);
    else ts.forEachChild(n, visit);
  };
  visit(e);
}

// MR !337 fix round 2, 337-S2-3: the function positions whose return the callee ignores or only tests
// for truth: a forEach body, a predicate, a mapper whose results are collected (the result is trusted
// only through returnsData), an event listener.
const IGNORED_RETURN = new Map<string, readonly number[]>([
  ["forEach", [0]], ["filter", [0]], ["find", [0]], ["findLast", [0]], ["findIndex", [0]], ["findLastIndex", [0]], ["some", [0]], ["every", [0]],
  ["map", [0]], ["from", [1]], ["on", [1]], ["once", [1]], ["addListener", [1]], ["addEventListener", [1]],
]);
// MR !337 fix round 2: the methods that may write their arguments onto an object, matched by name on
// any receiver (an alias of Object, a default `o = Object`), and through `.call` or `.apply`.
const WRITER_METHOD = new Set(["assign", "defineProperty", "defineProperties", "setPrototypeOf", "push", "unshift", "splice", "fill", "copyWithin"]);
function writerCall(callee: ts.Expression): boolean {
  const c = unwrap(callee);
  if (!ts.isPropertyAccessExpression(c)) return false;
  if (WRITER_METHOD.has(c.name.text)) return true;
  const inner = unwrap(c.expression);
  return (c.name.text === "call" || c.name.text === "apply") && ts.isPropertyAccessExpression(inner) && WRITER_METHOD.has(inner.name.text);
}

// The calls that install properties, getters included, on their first argument (a getter runs on a
// plain property read and hands back whatever it returns), matched by name on any receiver
// (MR !337 fix round 2, 337-R2-2: `const O = Object`, a default `o = Object`) and through `.call` or
// `.apply`, whose first argument is the receiver.
const OBJECT_WRITER = new Set(["assign", "defineProperty", "defineProperties", "setPrototypeOf"]);
// The writes that reach every value of a type (MR !337 fix round 2, 337-R2-3): onto a prototype, or
// onto a global built-in itself.
const PROTOTYPE_NAME = new Set(["prototype", "__proto__", "constructor"]);
const BUILTIN_GLOBAL = new Set([...PURE_BUILTIN, "RegExp", "Symbol", "Function", "Promise", "WeakMap", "Reflect", "Proxy"]);
// The global namespaces: a write through one counts when it reaches a built-in (`globalThis.Math = …`).
const GLOBAL_NAMESPACE = new Set(["globalThis", "global", "window", "self"]);
// MR !347 fix round 4: the read-only globals that are primitives, so nothing can be written onto them
// (`{ jobCount: NaN }` returned from a callback, `f(undefined)`).
const PRIMITIVE_GLOBAL = new Set(["undefined", "NaN", "Infinity"]);
function writesBuiltinThroughNamespace(node: ts.Node): boolean {
  const e = unwrap(node as ts.Expression);
  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
    const name = ts.isPropertyAccessExpression(e) ? e.name.text : ts.isStringLiteralLike(e.argumentExpression) ? e.argumentExpression.text : undefined;
    const base = unwrap(e.expression);
    if (ts.isIdentifier(base) && GLOBAL_NAMESPACE.has(base.text) && (name === undefined || BUILTIN_GLOBAL.has(name))) return true;
    return writesBuiltinThroughNamespace(e.expression);
  }
  return false;
}
// MR !347 fix round 1 (347-R1-3): the calls that only read a prototype or a built-in handed to them,
// by method of a global the file does not declare. Any other call may write onto what it is handed.
const PROTOTYPE_READER: Record<string, ReadonlySet<string>> = {
  Object: new Set(["create", "getPrototypeOf", "getOwnPropertyNames", "getOwnPropertyDescriptors", "getOwnPropertyDescriptor", "getOwnPropertySymbols", "keys", "values", "entries", "is", "hasOwn", "isFrozen", "isSealed", "isExtensible", "freeze"]),
  Reflect: new Set(["getPrototypeOf", "has", "ownKeys", "getOwnPropertyDescriptor"]),
  console: new Set(["log", "error", "warn", "info", "debug"]),
  JSON: new Set(["stringify"]),
  Array: new Set(["isArray"]),
};
// MR !347 fix round 2 (347-S2-2): JSON.stringify calls a replacer with the value it walks as `this`,
// so it reads only when it is handed no function (no second argument, or plain data there). It is the
// only reader entry that calls a function it is handed; Object.create stores descriptors on the new
// object and the console formats.
const readerCallsNothing = (call: ts.CallExpression | ts.NewExpression, global: (id: ts.Identifier) => boolean): boolean => {
  const c = unwrap(call.expression);
  return !ts.isPropertyAccessExpression(c) || c.name.text !== "stringify" || (call.arguments ?? []).slice(1).every((a) => dataValue(a, global));
};
// The global writers whose write target the scan judges itself (writerTargets), so the prototype
// handed to them as a value is read, not written (`Object.setPrototypeOf(this, ApiError.prototype)`).
const GLOBAL_WRITER: Record<string, ReadonlySet<string>> = { Object: OBJECT_WRITER, Reflect: new Set(["defineProperty", "setPrototypeOf"]) };
// MR !347 fix round 9 (347-S8-1): the one call main's rule (a prototype or constructor read handed to a
// call beside a value that may be a function) is not applied to: the custom-error idiom,
// `Object.setPrototypeOf(this, ApiError.prototype)` in ApiError's own constructor, or with
// `new.target.prototype`. It links `this`, the new instance, to the class it is already an instance of, so
// it gives no code a value it did not have. The two tables above are wider and serve only the rules that
// go beyond main's. Main's rule is applied to all their other calls: they return or store what they are
// handed (`Object.values`, the descriptors of `Object.create`, `Object.assign`), the console runs a `%s`
// argument's own toString, and setPrototypeOf on any other target or class gives that target the class's
// members.
const PROTOTYPE_LINKER: Record<string, ReadonlySet<string>> = { Object: new Set(["setPrototypeOf"]), Reflect: new Set(["setPrototypeOf"]) };
// The base classes whose constructor never hands back another object as `this`.
const BUILTIN_ERROR = new Set(["Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError", "AggregateError"]);
// The methods of a prototype itself that only read it (`Foo.prototype.isPrototypeOf(x)`).
const PROTOTYPE_READ_METHOD = new Set(["isPrototypeOf", "hasOwnProperty", "propertyIsEnumerable", "toString", "toLocaleString", "valueOf"]);

// What a value may be, for the writes that reach every value of a type: a prototype, a global built-in,
// a global namespace (globalThis), or a primitive (a computed member of one may be its prototype).
type ValueKind = "prototype" | "builtin" | "constructor" | "namespace" | "primitive" | undefined;
function memberKind(base: ValueKind, name: string | undefined): ValueKind {
  // MR !347 fix round 7 (347-R6-1, 347-S6-1): a constructor is its own kind: `x.constructor.prototype` is a
  // prototype, `x.constructor.name` holds nothing.
  if (name === "constructor") return "constructor";
  if (name !== undefined && PROTOTYPE_NAME.has(name)) return "prototype";
  if (name === undefined) return base === undefined ? undefined : "prototype";
  if (base === "namespace") return BUILTIN_GLOBAL.has(name) ? "builtin" : GLOBAL_NAMESPACE.has(name) ? "namespace" : undefined;
  return undefined;
}
// Memoized per node (MR !337 fix round 3): it is asked of every assignment target and call argument.
// MR !347: a getPrototypeOf call is read by kindOf at every write and by prototypeIn at a call.
const prototypeMemo = new WeakMap<ts.Node, boolean>();
function touchesPrototype(node: ts.Node): boolean {
  const known = prototypeMemo.get(node);
  if (known !== undefined) return known;
  const answer =
    (ts.isPropertyAccessExpression(node) && PROTOTYPE_NAME.has(node.name.text)) ||
    (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && PROTOTYPE_NAME.has(node.argumentExpression.text)) ||
    (ts.forEachChild(node, (child) => touchesPrototype(child) || undefined) ?? false);
  prototypeMemo.set(node, answer);
  return answer;
}
// MR !347 fix round 2 (347-R2-2): touchesPrototype for a value itself, stopping at a function it holds
// (`own`), or, as main judged a binding (fix round 4, 347-R3-1), searching into the functions it holds
// as well; a getPrototypeOf call counts in both.
const ownPrototypeMemo = new WeakMap<ts.Node, boolean>();
const anyPrototypeMemo = new WeakMap<ts.Node, boolean>();
// MR !347 fix round 7 (347-R6-1): the own-value search leaves a `constructor` read to kindOf, so
// `logger.error(err.constructor.name)` is a string handed out, not a prototype.
const prototypeName = (name: string, own: boolean): boolean => PROTOTYPE_NAME.has(name) && !(own && name === "constructor");
function prototypeIn(node: ts.Node, own: boolean): boolean {
  if (own && ts.isFunctionLike(node)) return false;
  const memo = own ? ownPrototypeMemo : anyPrototypeMemo;
  const known = memo.get(node);
  if (known !== undefined) return known;
  const callee = ts.isCallExpression(node) ? unwrap(node.expression) : undefined;
  const answer =
    (ts.isPropertyAccessExpression(node) && prototypeName(node.name.text, own)) ||
    (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression) && prototypeName(node.argumentExpression.text, own)) ||
    (callee !== undefined && ((ts.isPropertyAccessExpression(callee) && callee.name.text === "getPrototypeOf") || (ts.isIdentifier(callee) && callee.text === "getPrototypeOf"))) ||
    (ts.forEachChild(node, (child) => prototypeIn(child, own) || undefined) ?? false);
  memo.set(node, answer);
  return answer;
}
// MR !347 fix round 4 (347-S3-2): what a function value hands back to whoever calls it: an arrow's
// expression body, and each `return` or `yield` operand outside the functions it holds.
function returnedValues(fn: ts.Node): ts.Expression[] {
  const body = (fn as ts.FunctionLikeDeclaration).body;
  if (body === undefined) return [];
  if (!ts.isBlock(body)) return [body];
  const out: ts.Expression[] = [];
  const walk = (t: ts.Node): void => {
    if (ts.isFunctionLike(t)) return;
    if ((ts.isReturnStatement(t) || ts.isYieldExpression(t)) && t.expression !== undefined) out.push(t.expression);
    ts.forEachChild(t, walk);
  };
  ts.forEachChild(body, walk);
  return out;
}
// The assignments that store their right-hand value; the others (`+=`, `|=`, …) store a primitive.
const STORING_ASSIGNMENT = new Set([ts.SyntaxKind.EqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.AmpersandAmpersandEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken]);
const isFunctionBody = (node: ts.Node): boolean => ts.isBlock(node) && ts.isFunctionLike(node.parent);
const isAssignment = (kind: ts.SyntaxKind): boolean => kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment;

// MR !316, 316-R2-1: the bindings the statement-by-statement scope does not pin, file-wide (module
// level, closures and nested functions alike, with no flow analysis): every assignment target,
// `++`/`--` operand and `for (x of …)` / `for (x in …)` target, and every `var` or function declared
// below a function body's or the module's own statement list, where it leaks out of its block.
// MR !316, 316-R3-1: each is keyed by the compiler's symbol for it (src/scan/source-bindings.ts, this
// file alone), so a helper's own `res` leaves the handler's `res` pinned; a name the source does not
// declare (a global) is keyed by its spelling.
//
// GitLab #2183: a function written onto an alias is written onto what it aliases, so `const r = req;
// r.x = resetDatabase; req.x()` unpins `req` as well. An alias is a name bound or assigned to a value
// whose roots (valueRoots) include the other name, a receiver whose call is handed it (`list.push(req)`),
// a loop variable over it, a parameter a call of its function fills with it, and the parameter of a
// function handed to a call on it (`req.body.ids.forEach((o) => { o.x = f; })`). The links are followed
// from each planted name, transitively.
// MR !337 fix round 1, 337-R1-2: also a default value, in a parameter or any pattern position
// (`const { r = req } = {}`, `function plant(r = req)`); `arguments` inside a function, which may
// be any argument of its calls; and a catch variable, which may be anything its try block throws. A
// spread argument may fill any parameter from its position on.
// MR !337 fix round 2, 337-R2-3: `patched` says the file writes a value that may be a function onto a
// prototype or a global built-in (`RegExp.prototype.test = f`, `Object.defineProperty(String.prototype,
// …)`); every value of that type, literals included, then runs code of the file's choosing.
function unstableNames(sf: ts.SourceFile): { unstable: (reference: ts.Identifier) => boolean; patched: boolean } & PrimitiveFacts {
  const bindings = new SourceBindings(sf);
  const global = (id: ts.Identifier): boolean => bindings.symbol(id) === undefined;
  const key = (id: ts.Identifier): ts.Symbol | string => bindings.symbol(id) ?? id.text;
  const ids: ts.Identifier[] = [];
  const planted: ts.Identifier[] = [];
  const aliasOf = new Map<ts.Symbol | string, ts.Identifier[]>();
  const calls: (ts.CallExpression | ts.NewExpression)[] = [];
  // MR !347 fix round 1: the member writes and Object.assign-style targets that may store a function,
  // judged once every name's kind is known.
  const writes: { object: ts.Expression; name: string | undefined }[] = [];
  const writerTargets: ts.Expression[] = [];
  let patched = false;
  // Names bound to a prototype, a built-in or a namespace (`const P = String.prototype`, `const g =
  // globalThis`): planting a prototype or built-in holder patches it.
  const holders = new Map<ts.Symbol | string, ValueKind>();
  const prototypeSources = new Set<ts.Symbol | string>();
  const declaredHere = (id: ts.Identifier): boolean => bindings.symbol(id)?.declarations?.some((d) => d.getSourceFile() === sf) ?? false;
  const builtin = (id: ts.Identifier): boolean => BUILTIN_GLOBAL.has(id.text) && !declaredHere(id);
  // A primitive built-in (Number, Boolean, String, ...) at the callback position of a reviewed array or
  // promise method is called there: `ids.map(Number).filter(Boolean)` (GitLab #2185). Main links the
  // receiver to it like any other argument; by the operator's ruling of 2026-11-26 (precision first) this
  // does not. MR !347 fix round 10 (347-S9-1): the receiver may still keep it (`{ map(f) { this.f = f; } }`,
  // or an import's own `map`), so it is recorded in `keepers` and judged by where the file's writes land
  // (the keeper pass below). A method of this file that writes onto its parameter is read by
  // functionSources (`{ map(f) { f.x = g; } }.map(String)`).
  const keepers = new Set<ts.Symbol | string>();
  // The planted names a write lands on itself (`x.k = v`), not somewhere below it (`x.a.k = v`).
  const onto = new WeakSet<ts.Identifier>();
  // What a name is or is part of, as opposed to what it stores: aliasOf less the values written into it
  // (`x.k = v`), handed to its methods (`x.push(v)`) or listed in a literal it is bound to (`x = { k: v }`).
  const isOf = new Map<ts.Symbol | string, ts.Identifier[]>();
  // An expression under its parentheses and type-only wrappers.
  const bare = (expr: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isNonNullExpression(expr) ? bare(expr.expression) : expr);
  const literal = (value: ts.Expression): boolean => ts.isObjectLiteralExpression(bare(value)) || ts.isArrayLiteralExpression(bare(value));
  const builtinCallback = (call: ts.CallExpression | ts.NewExpression, a: ts.Expression, i: number): boolean => {
    const callee = unwrap(call.expression);
    const u = unwrap(a);
    if (!ts.isPropertyAccessExpression(callee) || !ts.isIdentifier(u) || !builtin(u) || !DATA_FUNCTION.has(u.text)) return false;
    return (CALLBACK_METHOD.get(callee.name.text) ?? MAPPING_METHOD.get(callee.name.text) ?? []).includes(i);
  };
  // The function a name is bound to in this file, if any.
  const localFunction = (id: ts.Identifier): ts.FunctionLikeDeclaration | undefined => {
    const d = bindings.symbol(id)?.valueDeclaration;
    if (d !== undefined && ts.isFunctionDeclaration(d) && d.body !== undefined) return d;
    const init = d !== undefined && ts.isVariableDeclaration(d) && d.initializer !== undefined ? unwrap(d.initializer) : undefined;
    return init !== undefined && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) ? init : undefined;
  };
  // The class a name is bound to in this file, if any.
  const localClass = (id: ts.Identifier): ts.ClassLikeDeclaration | undefined => {
    const d = bindings.symbol(id)?.valueDeclaration;
    return d !== undefined && ts.isClassDeclaration(d) && d.getSourceFile() === sf ? d : undefined;
  };
  // The initializer a name is declared with, `const` or not.
  const declaredInit = (id: ts.Identifier): ts.Expression | undefined => {
    const d = bindings.symbol(id)?.valueDeclaration;
    return d !== undefined && ts.isVariableDeclaration(d) ? d.initializer : undefined;
  };
  // The `const` initializer a name stands for.
  const constInit = (id: ts.Identifier): ts.Expression | undefined => {
    const d = bindings.symbol(id)?.valueDeclaration;
    return d !== undefined && ts.isVariableDeclaration(d) && (d.parent.flags & ts.NodeFlags.Const) !== 0 ? declaredInit(id) : undefined;
  };
  // The object literal or class of this file a value is: the literal or a name declared with it (MR !347
  // fix round 10: `let` as well as `const`), the class, an instance of it, or `Object.create` of one.
  const ownerOf = (expr: ts.Expression, depth: number): ts.Node | undefined => {
    const e = unwrap(expr);
    if (depth > 8) return undefined;
    if (ts.isObjectLiteralExpression(e) || ts.isClassExpression(e)) return e;
    if (ts.isNewExpression(e)) return ownerOf(e.expression, depth + 1);
    if (ts.isCallExpression(e) && e.arguments[0] !== undefined) {
      const callee = unwrap(e.expression);
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === "create" && ts.isIdentifier(callee.expression) && callee.expression.text === "Object" && !declaredHere(callee.expression)) return ownerOf(e.arguments[0], depth + 1);
    }
    const init = ts.isIdentifier(e) ? declaredInit(e) : undefined;
    return ts.isIdentifier(e) ? localClass(e) ?? (init === undefined ? undefined : ownerOf(init, depth + 1)) : undefined;
  };
  const isGetPrototypeOf = (expr: ts.Expression, depth: number): boolean => {
    const e = unwrap(expr);
    if (depth > 8) return false;
    if (ts.isPropertyAccessExpression(e)) return e.name.text === "getPrototypeOf" || (e.name.text === "bind" && isGetPrototypeOf(e.expression, depth + 1));
    if (ts.isCallExpression(e)) return isGetPrototypeOf(e.expression, depth + 1);
    if (!ts.isIdentifier(e)) return false;
    const init = constInit(e);
    return e.text === "getPrototypeOf" || (init !== undefined && isGetPrototypeOf(init, depth + 1));
  };
  // MR !347 fix round 1 (347-R1-2, 347-S1-4): what a value may be, read off its syntax, `const`
  // initializers, holders, and the returns of a function of this file. A value the file does not show
  // to be one of these kinds is taken not to be one, as on main: an imported function may return a
  // prototype, and a module the file imports may patch one at load; neither is in this file to read.
  const kindOf = (expr: ts.Expression, depth = 0, visiting = new Set<ts.Node>()): ValueKind => {
    const e = unwrap(expr);
    if (depth > 8 || visiting.has(e)) return undefined;
    visiting.add(e);
    const next = (x: ts.Expression): ValueKind => kindOf(x, depth + 1, visiting);
    if (ts.isAsExpression(e) || ts.isSatisfiesExpression(e) || ts.isNonNullExpression(e) || ts.isAwaitExpression(e)) return next(e.expression);
    if (ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) || ts.isTemplateExpression(e) || ts.isRegularExpressionLiteral(e) || ts.isBigIntLiteral(e) || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword) return "primitive";
    if (ts.isIdentifier(e)) {
      const held = holders.get(key(e));
      if (held !== undefined) return held;
      if (!declaredHere(e)) return PRIMITIVE_GLOBAL.has(e.text) ? "primitive" : BUILTIN_GLOBAL.has(e.text) ? "builtin" : GLOBAL_NAMESPACE.has(e.text) ? "namespace" : undefined;
      const init = constInit(e);
      return init === undefined ? undefined : next(init);
    }
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return memberKind(next(e.expression), memberName(e));
    if (ts.isCallExpression(e)) {
      const callee = unwrap(e.expression);
      if (isGetPrototypeOf(callee, 0) || (ts.isPropertyAccessExpression(callee) && (callee.name.text === "call" || callee.name.text === "apply") && isGetPrototypeOf(callee.expression, 0))) return "prototype";
      // MR !347 fix round 4 (347-R3-1): an inline function called where it stands, as well as a named one.
      const fn = ts.isIdentifier(callee) ? localFunction(callee) : ts.isArrowFunction(callee) || ts.isFunctionExpression(callee) ? callee : undefined;
      if (fn === undefined) return undefined;
      for (const r of returnedValues(fn)) {
        const k = next(r);
        if (k !== undefined) return k;
      }
      return undefined;
    }
    if (ts.isConditionalExpression(e)) return next(e.whenTrue) ?? next(e.whenFalse);
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.CommaToken || op === ts.SyntaxKind.EqualsToken) return next(e.right);
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken) return next(e.left) ?? next(e.right);
    }
    return undefined;
  };
  const returnsBuiltinMemo = new WeakMap<ts.Node, boolean>();
  const returnsBuiltin = (node: ts.Node): boolean => {
    const known = returnsBuiltinMemo.get(node);
    if (known !== undefined) return known;
    returnsBuiltinMemo.set(node, false);
    const fn = ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isMethodDeclaration(node) || ts.isGetAccessorDeclaration(node);
    const answer = (fn && returnedValues(node).some((r) => kindOf(r) === "builtin")) || (ts.forEachChild(node, (c) => returnsBuiltin(c) || undefined) ?? false);
    returnsBuiltinMemo.set(node, answer);
    return answer;
  };
  const hold = (name: ts.Identifier, kind: ValueKind): void => {
    if (kind !== undefined && kind !== "primitive") holders.set(key(name), kind);
  };
  const link = (names: readonly ts.Identifier[], value: ts.Expression, stores = false): void => {
    const kind = prototypeIn(value, true) ? "prototype" : kindOf(value);
    for (const name of names) hold(name, kind);
    // MR !347 fix round 4 (347-R3-1): main's rule, read only where main read it (a function planted onto
    // the name): a value that reads a prototype anywhere, a function it holds included, may be one
    // (`[1].map(() => String.prototype)[0]`). kindOf and the call rules keep the value's own kind, so a
    // callback that only reads a prototype marks nothing (347-R2-2).
    // Operator ruling 2026-11-26: likewise a function it holds that returns a built-in
    // (`[1].map(() => Math)[0]`), since a built-in now counts only where the file writes onto it.
    if (prototypeIn(value, false) || returnsBuiltin(value)) for (const name of names) prototypeSources.add(key(name));
    const roots: ts.Identifier[] = [];
    valueRoots(value, roots);
    if (roots.length === 0) return;
    for (const name of names) {
      aliasOf.set(key(name), [...(aliasOf.get(key(name)) ?? []), ...roots]);
      if (!stores) isOf.set(key(name), [...(isOf.get(key(name)) ?? []), ...roots]);
    }
  };
  const visit = (n: ts.Node): void => {
    if (ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind)) {
      const mayStoreFunction = STORING_ASSIGNMENT.has(n.operatorToken.kind) && !dataValue(n.right, global);
      const before = planted.length;
      assignedNames(n.left, mayStoreFunction, ids, planted);
      if (mayStoreFunction && (touchesPrototype(n.left) || writesBuiltinThroughNamespace(n.left))) patched = true;
      const target = unwrap(n.left);
      if (mayStoreFunction && (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target))) {
        writes.push({ object: target.expression, name: memberName(target) });
        const root = planted[before];
        if (root !== undefined && root === bare(target.expression)) onto.add(root);
      }
    }
    else if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) assignedNames(n.operand, false, ids, planted);
    else if ((ts.isForInStatement(n) || ts.isForOfStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) assignedNames(n.initializer, true, ids, planted);
    else if (ts.isVariableDeclarationList(n) && (n.flags & ts.NodeFlags.BlockScoped) === 0) {
      const owner = n.parent.parent;
      const top = ts.isVariableStatement(n.parent) && (ts.isSourceFile(owner) || isFunctionBody(owner));
      if (!top) for (const d of n.declarations) bindingIds(d.name, ids);
    } else if (ts.isFunctionDeclaration(n) && n.name && !ts.isSourceFile(n.parent) && !isFunctionBody(n.parent)) ids.push(n.name);
    if (ts.isBinaryExpression(n) && STORING_ASSIGNMENT.has(n.operatorToken.kind)) {
      const targets: ts.Identifier[] = [];
      targetIds(n.left, targets);
      const left = unwrap(n.left);
      link(targets, n.right, ts.isPropertyAccessExpression(left) || ts.isElementAccessExpression(left) || (ts.isIdentifier(left) && literal(n.right)));
    } else if (ts.isVariableDeclaration(n) && n.initializer !== undefined) {
      const names: ts.Identifier[] = [];
      bindingIds(n.name, names);
      link(names, n.initializer, ts.isIdentifier(n.name) && literal(n.initializer));
      // `const { Math: M } = globalThis`, `const { prototype: P } = String`.
      if (ts.isObjectBindingPattern(n.name)) {
        const base = kindOf(n.initializer);
        for (const el of n.name.elements) {
          const k = el.propertyName ?? el.name;
          const keyName = ts.isIdentifier(k) || ts.isStringLiteralLike(k) ? k.text : undefined;
          const elNames: ts.Identifier[] = [];
          bindingIds(el.name, elNames);
          if (base !== undefined) for (const name of elNames) hold(name, memberKind(base, el.dotDotDotToken ? undefined : keyName));
        }
      }
    } else if (ts.isForInStatement(n) || ts.isForOfStatement(n)) {
      const names: ts.Identifier[] = [];
      if (ts.isVariableDeclarationList(n.initializer)) for (const d of n.initializer.declarations) bindingIds(d.name, names);
      else targetIds(n.initializer, names);
      link(names, n.expression);
    } else if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
      calls.push(n);
      const receiver = ts.isPropertyAccessExpression(n.expression) || ts.isElementAccessExpression(n.expression) ? chainBase(n.expression) : undefined;
      if (receiver !== undefined && ts.isIdentifier(receiver)) (n.arguments ?? []).forEach((arg, i) => (builtinCallback(n, arg, i) ? keepers.add(key(receiver)) : link([receiver], arg, true)));
      // GitLab #2185: `Object.defineProperty(req, "h", { get: () => f })` and its kin write onto their
      // first argument like an assignment does.
      const callee = unwrap(n.expression);
      const inner = ts.isPropertyAccessExpression(callee) ? unwrap(callee.expression) : undefined;
      const viaCall = ts.isPropertyAccessExpression(callee) && (callee.name.text === "call" || callee.name.text === "apply") && inner !== undefined && ts.isPropertyAccessExpression(inner) && OBJECT_WRITER.has(inner.name.text);
      const writer = viaCall || (ts.isPropertyAccessExpression(callee) && OBJECT_WRITER.has(callee.name.text));
      const args = n.arguments ?? [];
      const [target, ...values] = viaCall ? args.slice(1) : args;
      const mayStoreFunction = (v: ts.Expression): boolean => !dataValue(v, global);
      if (writer && target !== undefined && (values.some(mayStoreFunction) || (viaCall && ts.isPropertyAccessExpression(callee) && callee.name.text === "apply"))) {
        const roots: ts.Identifier[] = [];
        valueRoots(target, roots);
        ids.push(...roots);
        planted.push(...roots);
        writerTargets.push(target);
        if (roots.some((r) => GLOBAL_NAMESPACE.has(r.text)) || touchesPrototype(target)) patched = true;
      }
    }
    if ((ts.isBindingElement(n) || ts.isParameter(n)) && n.initializer !== undefined) {
      const names: ts.Identifier[] = [];
      bindingIds(n.name, names);
      link(names, n.initializer);
    } else if (ts.isTryStatement(n) && n.catchClause?.variableDeclaration !== undefined) {
      const names: ts.Identifier[] = [];
      bindingIds(n.catchClause.variableDeclaration.name, names);
      const throws = (t: ts.Node): void => {
        if (ts.isFunctionLike(t)) return;
        if (ts.isThrowStatement(t)) link(names, t.expression);
        ts.forEachChild(t, throws);
      };
      throws(n.tryBlock);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  // MR !347 fix round 8 (347-S7-1): the literal, call or `new` a value is read off: itself, through members,
  // or through a variable, a parameter default or a destructuring initialized with one. A name bound to anything
  // else (`const globalForDb = globalThis`) has none, and is left to kindOf.
  const readSource = (x: ts.Expression, depth: number): ts.Expression | undefined => {
    const b = unwrap(x);
    if (depth > 8) return undefined;
    if (ts.isObjectLiteralExpression(b) || ts.isArrayLiteralExpression(b) || ts.isCallExpression(b) || ts.isNewExpression(b)) return b;
    if (ts.isPropertyAccessExpression(b) || ts.isElementAccessExpression(b)) return readSource(b.expression, depth + 1) === undefined ? undefined : b;
    let d: ts.Node | undefined = ts.isIdentifier(b) ? bindings.symbol(b)?.valueDeclaration : undefined;
    if (d === undefined || d.getSourceFile() !== sf) return undefined;
    while (ts.isBindingElement(d) || ts.isObjectBindingPattern(d) || ts.isArrayBindingPattern(d)) d = d.parent;
    const init = ts.isVariableDeclaration(d) || ts.isParameter(d) ? d.initializer : undefined;
    return init === undefined ? undefined : readSource(init, depth + 1);
  };
  // Whether a value may be or hold a holder, along the links valueRoots follows, memoized per node so a
  // deeply nested argument is walked once. `mode`: "strict" counts a prototype or a namespace; "builtins"
  // also a built-in or a constructor, for a call that writes onto what it is handed; "constructor" also a
  // constructor (fix round 7).
  type HolderMode = "strict" | "builtins" | "constructor";
  const holderKind = (kind: ValueKind, mode: HolderMode): boolean =>
    kind === "prototype" || kind === "namespace" || (mode === "builtins" && kind === "builtin") || (mode !== "strict" && kind === "constructor");
  const holdsMemo = { strict: new WeakMap<ts.Node, boolean>(), builtins: new WeakMap<ts.Node, boolean>(), constructor: new WeakMap<ts.Node, boolean>() };
  const holdsHolder = (expr: ts.Expression, mode: HolderMode = "builtins"): boolean => {
    const e = ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isNonNullExpression(expr) || ts.isAwaitExpression(expr) || ts.isSpreadElement(expr) ? expr.expression : expr;
    const memo = holdsMemo[mode];
    const known = memo.get(e);
    if (known !== undefined) return known;
    memo.set(e, false);
    let answer = false;
    if (ts.isIdentifier(e) || ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      // A name or a member is what kindOf reads it to be (a holder, a global built-in, a `const`
      // initializer): `globalForDb.conn` is not globalThis, `Math` inside `[Math]` is Math. MR !347 fix
      // round 8 (347-S7-1): a name or a member read off a literal, a call or a `new` (readSource) may also
      // be anything that holds: `({ c: "".constructor }).c`, `[String.prototype][0]`.
      const kind = kindOf(e);
      const fn = ts.isIdentifier(e) ? localFunction(e) ?? localClass(e) : undefined;
      const source = readSource(ts.isIdentifier(e) ? e : e.expression, 0);
      answer = holderKind(kind, mode) || (fn !== undefined && returnsHolder(fn, mode)) || (source !== undefined && source !== e && holdsHolder(source, mode));
    } else if (ts.isCallExpression(e) || ts.isNewExpression(e)) {
      // A call may hand back what it is handed, or the prototype or namespace it is called on; calling a
      // built-in (`Number(x)`, `new URL(u)`) hands back a fresh value, except `X.valueOf()`. A built-in at
      // a reviewed callback position of data is called, not handed back (`r.ids.map(Number)`), and a
      // class of this file hands back what its members return (347-S3-2). `f.bind(…)` is `f` (347-S4-2).
      const callee = unwrap(e.expression);
      const receiver = ts.isCallExpression(e) && ts.isPropertyAccessExpression(callee) ? kindOf(callee.expression) : undefined;
      const made = ts.isNewExpression(e) ? (ts.isClassExpression(callee) ? callee : ts.isIdentifier(callee) ? localClass(callee) : undefined) : undefined;
      const bound = ts.isCallExpression(e) && ts.isPropertyAccessExpression(callee) && callee.name.text === "bind" && holdsHolder(callee.expression, mode);
      // Fix round 8: a method of a value read off a literal may hand back what it holds (`[x].at(0)`).
      const read = ts.isCallExpression(e) && ts.isPropertyAccessExpression(callee) ? readSource(callee.expression, 0) : undefined;
      answer = (e.arguments ?? []).some((a, i) => holdsHolder(a, mode) && !builtinCallback(e, a, i)) || receiver === "prototype" || receiver === "namespace" || (mode === "builtins" && receiver === "builtin" && ts.isPropertyAccessExpression(callee) && callee.name.text === "valueOf") || (made !== undefined && returnsHolder(made, mode)) || bound || (read !== undefined && holdsHolder(read, mode));
    }
    else if (ts.isConditionalExpression(e)) answer = holdsHolder(e.whenTrue, mode) || holdsHolder(e.whenFalse, mode);
    else if (ts.isBinaryExpression(e)) {
      // MR !347 fix round 4: a comparison or arithmetic yields a boolean, number or string, so only a
      // logical operator, a comma or a storing assignment hands back an operand (`v.constructor === Object`).
      const op = e.operatorToken.kind;
      const logical = op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken;
      answer = ((logical || op === ts.SyntaxKind.CommaToken || STORING_ASSIGNMENT.has(op)) && holdsHolder(e.right, mode)) || (logical && holdsHolder(e.left, mode));
    }
    else if (ts.isArrayLiteralExpression(e)) answer = e.elements.some((el) => !ts.isOmittedExpression(el) && holdsHolder(el, mode));
    else if (ts.isObjectLiteralExpression(e)) {
      // MR !347 fix round 4 (347-S3-2): a getter or method hands back what it returns.
      answer = e.properties.some((p) => (ts.isPropertyAssignment(p) ? holdsHolder(p.initializer, mode) : ts.isShorthandPropertyAssignment(p) ? holdsHolder(p.name, mode) : ts.isSpreadAssignment(p) ? holdsHolder(p.expression, mode) : returnsHolder(p, mode)));
    }
    // MR !347 fix round 4 (347-S3-2): a function hands its callee what it returns (`() => String.prototype`),
    // and so does a class's member; a name bound to a function of this file is that function (above).
    else if (ts.isArrowFunction(e) || ts.isFunctionExpression(e) || ts.isClassExpression(e)) answer = returnsHolder(e, mode);
    memo.set(e, answer);
    return answer;
  };
  // The returned value's own kind, not what the function's body mentions: `(e) => e.constructor.name`
  // returns a string (347-R2-2), `() => Math` returns Math (347-S3-2). A class hands back what its
  // members return and its fields hold.
  const returnsHolder = (fn: ts.Node, mode: HolderMode): boolean => {
    if (ts.isClassLike(fn)) return fn.members.some((m) => (ts.isPropertyDeclaration(m) ? m.initializer !== undefined && holdsHolder(m.initializer, mode) : returnsHolder(m, mode)));
    return returnedValues(fn).some((r) => holderKind(kindOf(r), mode) || holdsHolder(r, mode));
  };
  // MR !347 fix round 2 (347-R2-2, 347-S2-4): the argument's own value, not the body of a function it
  // is (a callback's own writes are judged by the write rules), though what a function returns counts
  // (holdsHolder); the mode says which kinds count beside a prototype and a namespace.
  const mayBePrototype = (a: ts.Expression, mode: HolderMode = "builtins"): boolean => {
    const kind = prototypeIn(a, true) ? "prototype" : kindOf(a);
    return holderKind(kind, mode) || holdsHolder(a, mode);
  };
  // The values a planted parameter may be: what each call of its function hands it, and, for a
  // function handed to a call, that call's receiver and other arguments.
  const parameterSources = (id: ts.Identifier): ts.Identifier[] => {
    let decl: ts.Node | undefined = bindings.symbol(id)?.valueDeclaration;
    while (decl !== undefined && (ts.isBindingElement(decl) || ts.isObjectBindingPattern(decl) || ts.isArrayBindingPattern(decl))) decl = decl.parent;
    if (decl === undefined || !ts.isParameter(decl) || !ts.isFunctionLike(decl.parent)) return [];
    return functionSources(decl.parent, decl.parent.parameters.indexOf(decl), decl.dotDotDotToken !== undefined);
  };
  // `index` undefined reads every argument (`arguments`).
  const functionSources = (fn: ts.SignatureDeclaration, index: number | undefined, rest: boolean): ts.Identifier[] => {
    let holder: ts.Node = fn;
    while (ts.isParenthesizedExpression(holder.parent)) holder = holder.parent;
    const name = ts.isFunctionDeclaration(fn) ? fn.name : ts.isVariableDeclaration(holder.parent) && ts.isIdentifier(holder.parent.name) ? holder.parent.name : undefined;
    const fnKey = name === undefined ? undefined : key(name);
    // Operator ruling 2026-11-26: a method of this file is called by its name on any receiver
    // (`const patcher = { map(f) { f.x = g; } }; patcher.map(String)`).
    const member = ts.isMethodDeclaration(fn) ? fn.name : (ts.isPropertyAssignment(holder.parent) || ts.isPropertyDeclaration(holder.parent)) && holder.parent.initializer === holder ? holder.parent.name : undefined;
    const method = member !== undefined && (ts.isIdentifier(member) || ts.isStringLiteralLike(member)) ? member.text : undefined;
    // MR !347 fix round 6 (347-R5-1 follow-up, row F2): only on a receiver that is the object or class
    // defining it: the literal or a const bound to it, the class, an instance of it, or `this` inside it.
    const owner = ts.isMethodDeclaration(fn) ? fn.parent : holder.parent.parent;
    const onOwner = (call: ts.CallExpression | ts.NewExpression, recv: ts.Expression): boolean =>
      unwrap(recv).kind === ts.SyntaxKind.ThisKeyword ? call.pos >= owner.pos && call.end <= owner.end : ownerOf(recv, 0) === owner;
    const isFn = (arg: ts.Expression): boolean => {
      const a = unwrap(arg);
      return a === fn || (fnKey !== undefined && ts.isIdentifier(a) && key(a) === fnKey);
    };
    const roots: ts.Identifier[] = [];
    // GitLab #2235: a prototype, a built-in or a namespace handed to a planted parameter is written
    // onto (`function patch(p) { p.trim = f; } patch(String.prototype)`, `patch(globalThis.Math)`), and
    // so is an element of the receiver a planted callback is handed (`[Math].forEach(patch)`).
    const source = (x: ts.Expression): void => {
      if (touchesPrototype(x) || mayBePrototype(x)) patched = true;
      valueRoots(x, roots);
    };
    for (const call of calls) {
      const args = call.arguments ?? [];
      const callee = unwrap(call.expression);
      if ((fnKey !== undefined && ts.isIdentifier(callee) && key(callee) === fnKey) || (method !== undefined && ts.isPropertyAccessExpression(callee) && callee.name.text === method && onOwner(call, callee.expression))) {
        const spread = args.findIndex((a) => ts.isSpreadElement(a));
        const from = index === undefined ? 0 : spread !== -1 && spread < index ? spread : index;
        const all = index === undefined || rest || (spread !== -1 && spread <= index);
        for (let i = from; i < args.length && (i === from || all); i++) source(args[i]!);
      }
      if (args.some(isFn)) {
        source(ts.isPropertyAccessExpression(callee) ? callee.expression : call.expression);
        for (const arg of args) if (!isFn(arg)) source(arg);
      }
    }
    return roots;
  };
  // Every name `start` may be, through aliases, parameters and `arguments`, each handed to `reach` once.
  const follow = (start: readonly ts.Identifier[], reach: (id: ts.Identifier, k: ts.Symbol | string) => void): void => {
    const followed = new Set<ts.Symbol | string>();
    const work = [...start];
    const followedArguments = new Set<ts.Node>();
    for (let id = work.pop(); id !== undefined; id = work.pop()) {
      if (id.text === "arguments" && !bindings.symbol(id)?.declarations?.length) {
        let owner: ts.Node | undefined = id.parent;
        while (owner !== undefined && (!ts.isFunctionLike(owner) || ts.isArrowFunction(owner))) owner = owner.parent;
        if (owner !== undefined && !followedArguments.has(owner)) {
          followedArguments.add(owner);
          work.push(...functionSources(owner as ts.SignatureDeclaration, undefined, true));
        }
        continue;
      }
      const k = key(id);
      if (followed.has(k)) continue;
      followed.add(k);
      reach(id, k);
      work.push(...(aliasOf.get(k) ?? []), ...parameterSources(id));
    }
  };
  const unstable = new Set<ts.Symbol | string>(ids.map(key));
  // A direct write onto a built-in name the file does not declare (`JSON.parse = f`; `globalThis` has a
  // symbol of the compiler's own).
  if (ids.some(builtin)) patched = true;
  follow(planted, (_id, k) => {
    const held = holders.get(k);
    if (held === "prototype" || held === "builtin" || held === "constructor" || prototypeSources.has(k)) patched = true;
    unstable.add(k);
  });
  // MR !347 fix round 10 (347-S9-1): main marks the file when a function-valued write reaches a receiver
  // that was handed a built-in, and so does this, since the receiver may keep it and the write may land
  // on it (`p.f.x = g`, `const h = p.f; h.x = g`, `p.map(String).x = g`). For a write onto a name itself
  // (`x.k = g`) two reaches are left out, because the property goes on the object that name holds: the
  // name (`names.render = g` writes onto the receiver, not onto what it keeps) and what the name only
  // stores (`update.address = address` does not write onto `address`). What the name is, or is part of,
  // is still followed. Both rest on a plain property write running no code of this file: a file in which
  // one may (writeMayRunCode) takes main's verdict whole, and a setter in code this file does not show is
  // the implicit execution main does not read either (GitLab #2255).
  if (keepers.size > 0) {
    const plain = !writeMayRunCode(sf);
    const reaching = planted.flatMap((p) => (plain && onto.has(p) ? [...(isOf.get(key(p)) ?? []), ...parameterSources(p)] : [p]));
    follow(reaching, (_id, k) => {
      if (keepers.has(k)) patched = true;
    });
  }
  // MR !347 fix round 1 (347-S1-4): a member written onto a prototype or a built-in, or a built-in
  // written onto a namespace, by any route kindOf reads (`proto().trim = f`, `""[k].trim = f`,
  // `const M = globalThis.Math; M.random = f`), and the target of an Object.assign-style writer.
  for (const w of writes) {
    const kind = kindOf(w.object);
    if (kind === "prototype" || kind === "builtin" || kind === "constructor" || (kind === "namespace" && (w.name === undefined || BUILTIN_GLOBAL.has(w.name) || GLOBAL_NAMESPACE.has(w.name)))) patched = true;
  }
  for (const t of writerTargets) {
    const kind = kindOf(t);
    if (kind === "prototype" || kind === "builtin" || kind === "constructor" || kind === "namespace") patched = true;
  }
  // MR !347 fix round 1 (347-S1-1, 347-R1-3): a call handed a prototype or a namespace may write onto
  // it, whatever else it is handed, unless it only reads it (PROTOTYPE_READER) or is a global writer
  // whose target is judged above. A method called on a prototype itself may write onto it, unless it is
  // a reviewed read.
  const reflectSet = (callee: ts.Expression): boolean => {
    const c = unwrap(callee);
    if (!ts.isPropertyAccessExpression(c) || c.name.text !== "set") return false;
    let r = unwrap(c.expression);
    for (let depth = 0; ts.isIdentifier(r) && declaredHere(r) && depth < 8; depth++) {
      const init = constInit(r);
      if (init === undefined) return false;
      r = unwrap(init);
    }
    return ts.isIdentifier(r) && r.text === "Reflect" && !declaredHere(r);
  };
  const globalMember = (callee: ts.Expression, table: Record<string, ReadonlySet<string>>): boolean => {
    const c = unwrap(callee);
    if (!ts.isPropertyAccessExpression(c)) return false;
    const recv = unwrap(c.expression);
    return ts.isIdentifier(recv) && !declaredHere(recv) && (table[recv.text]?.has(c.name.text) ?? false);
  };
  const linksThisToItsClass = (call: ts.CallExpression | ts.NewExpression): boolean => {
    const [target, linked] = (call.arguments ?? []).map(unwrap);
    if (!globalMember(call.expression, PROTOTYPE_LINKER) || target?.kind !== ts.SyntaxKind.ThisKeyword || linked === undefined || !ts.isPropertyAccessExpression(linked) || linked.name.text !== "prototype") return false;
    // Whose `this` it is: an arrow has none of its own.
    let owner: ts.Node = call.parent;
    while (!ts.isSourceFile(owner) && (!ts.isFunctionLike(owner) || ts.isArrowFunction(owner))) owner = owner.parent;
    const itsClass = ts.isConstructorDeclaration(owner) ? owner.parent : undefined;
    // A base constructor may return another object, a prototype included, which is then `this`.
    const base = itsClass?.heritageClauses?.find((h) => h.token === ts.SyntaxKind.ExtendsKeyword)?.types[0]?.expression;
    if (base !== undefined && !(ts.isIdentifier(base) && BUILTIN_ERROR.has(base.text) && !declaredHere(base))) return false;
    if (ts.isMetaProperty(linked.expression)) return true;
    // By name, only in the class's constructor: a method can be called on another object.
    return ts.isIdentifier(linked.expression) && itsClass?.name !== undefined && key(itsClass.name) === key(linked.expression);
  };
  for (const call of calls) {
    const args = call.arguments ?? [];
    // GitLab #2235, MR !347 fix round 9 (347-S8-1): main's rule, kept whole. An argument whose text reads a
    // prototype or constructor ANYWHERE, inside a function it holds included, beside another argument that
    // may be a function, marks the file. Fix rounds 6 to 8 followed the read to the callee one expression
    // form at a time and cleared every form they did not follow, each of which main reports. Nothing is
    // followed here, so no form is missing: where main marks a file by this rule, so does this scan, but
    // for the custom-error idiom. A callback that only reads a prototype is not skipped: the same callback
    // can return one by a route this scan does not follow (`() => { String.prototype.at; return K.p; }`,
    // K's static field).
    if (!linksThisToItsClass(call) && args.some((a) => touchesPrototype(a)) && args.some((a) => !touchesPrototype(a) && !dataValue(a, global))) patched = true;
    if ((globalMember(call.expression, PROTOTYPE_READER) && readerCallsNothing(call, global)) || globalMember(call.expression, GLOBAL_WRITER)) continue;
    // Operator ruling 2026-11-26 (precision first): a built-in counts only for a call the file resolves as
    // a writer onto it, here `Reflect.set` with it as the target (the Object-style writers are judged by
    // writerTargets, a function of this file writing onto its parameter by functionSources). A schema
    // naming `String` and `install(Math)` clear, as on main (GitLab #2258).
    if (args.some((a, i) => mayBePrototype(a, "strict") || (i === 0 && reflectSet(call.expression) && mayBePrototype(a)))) patched = true;
    // MR !347 fix round 7 (347-S6-1), beyond main: a constructor the argument's text does not read (an
    // alias, a destructuring, a member of a constant: `const C = "".constructor; install(C, f)`) counts
    // beside a value that may be a function too, found by the same walk as a prototype. Beside plain data,
    // or alone, it is read (`logger.error(err.constructor, "failed")`, `errs.map((e) => e.constructor)`).
    if (args.some((a, i) => mayBePrototype(a, "constructor") && args.some((b, j) => j !== i && !dataValue(b, global)))) patched = true;
    const callee = unwrap(call.expression);
    if (ts.isPropertyAccessExpression(callee) && !PROTOTYPE_READ_METHOD.has(callee.name.text) && kindOf(callee.expression) === "prototype") patched = true;
  }
  for (const k of escapingConstants(sf, bindings)) unstable.add(k);
  return { unstable: (reference) => unstable.has(key(reference)), patched, ...primitiveValues(sf, bindings, patched) };
}

// Whether an identifier is written where it stands: assigned (`x = v`, `x += v`), incremented, the head of
// a for-of or for-in, or a name inside a destructuring assignment target.
function writtenAt(r: ts.Identifier): boolean {
  let e: ts.Node = r;
  while ((ts.isParenthesizedExpression(e.parent) || ts.isNonNullExpression(e.parent) || ts.isAsExpression(e.parent) || ts.isSatisfiesExpression(e.parent)) && e.parent.expression === e) e = e.parent;
  const p = e.parent;
  if (ts.isBinaryExpression(p) && p.left === e && isAssignment(p.operatorToken.kind)) return true;
  if ((ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) && (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken)) return true;
  if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer === e) return true;
  return inAssignmentTarget(r);
}

// MR !354 round 2 (354-R1-1): a value that can only be a primitive, so converting it, or answering the
// caller with it, runs no code of its own: a literal or a template, what an operator, `typeof`, `void` or a
// primitive built-in (`Number(x)`) yields, a member of `process.env` (Node stores only strings there), or a
// name of this file whose declaration and every write hand it one of these (`=` and the logical
// assignments by their value; `++`, `--` and the compound assignments always yield one; a for-in head
// yields keys). A name a destructuring, a for-of head, a catch clause, `using` or a parameter binds may
// hold anything, and so may every name in a file with `with` or a direct `eval`, which write names the
// syntax does not show. `process.env` is trusted only in an unpatched file that uses `process`,
// `process.env` and any member named `process` (`globalThis.process`) solely to read members off them, and
// hands no call the string "process": anything else could replace it, or give it a prototype with getters.
// It assumes no other module replaces `process.env` or gives it a prototype (MR !354 round 3): an import
// that does is the cross-file write GitLab #2258 is about, accepted here as it is for String.prototype.
// What the value's own syntax converts on the way (`a + b`) is read where it stands, as every such step is.
function primitiveValues(sf: ts.SourceFile, bindings: SourceBindings, patched: boolean): PrimitiveFacts {
  const global = (id: ts.Identifier): boolean => bindings.symbol(id) === undefined;
  const refs = new Map<ts.Symbol, ts.Identifier[]>();
  let opaque = false;
  let envTrusted = !patched;
  // MR !354 round 3 (354-R2-4): the file defines code a plain write may run: an accessor, or a name that
  // installs one or a trap (objectLiteral).
  let accessors = false;
  const memberNamed = (n: ts.Node, name: string): boolean => (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) && memberName(n) === name;
  const readOff = (n: ts.Node): boolean => (ts.isPropertyAccessExpression(n.parent) || ts.isElementAccessExpression(n.parent)) && n.parent.expression === n;
  const processRoot = (n: ts.Node): boolean => ts.isIdentifier(n) && n.text === "process" && global(n);
  const collect = (n: ts.Node): void => {
    if (ts.isWithStatement(n)) opaque = true;
    if (ts.isAccessor(n) || ((ts.isIdentifier(n) || ts.isStringLiteralLike(n)) && ACCESSOR_MAKER.has(n.text))) accessors = true;
    if (ts.isIdentifier(n)) {
      if (n.text === "eval" && global(n)) opaque = true;
      const sym = bindings.symbol(n);
      if (sym !== undefined) {
        let list = refs.get(sym);
        if (list === undefined) refs.set(sym, (list = []));
        list.push(n);
      }
    }
    const envOfProcess = memberNamed(n, "env") && processRoot(unwrap((n as ts.PropertyAccessExpression).expression));
    if ((processRoot(n) || memberNamed(n, "process") || envOfProcess) && !readOff(n)) envTrusted = false;
    if (ts.isStringLiteralLike(n) && n.text === "process" && (ts.isCallExpression(n.parent) || ts.isNewExpression(n.parent))) envTrusted = false;
    ts.forEachChild(n, collect);
  };
  collect(sf);
  // MR !354 round 3 (354-S2-1): `declare let G`, `declare global { var G }` and every declaration in an
  // ambient context bind nothing at run time; the name reads the global object, which an import can set
  // (the `declare global { var prisma }` singleton).
  const ambient = (d: ts.Node): boolean => {
    for (let n: ts.Node | undefined = d; n !== undefined; n = n.parent) {
      if (ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some((m) => m.kind === ts.SyntaxKind.DeclareKeyword)) return true;
    }
    return false;
  };
  const memo = new Map<ts.Symbol, boolean>();
  const binding = (id: ts.Identifier): boolean => {
    const sym = bindings.symbol(id);
    if (sym === undefined || opaque) return false;
    const known = memo.get(sym);
    if (known !== undefined) return known;
    memo.set(sym, false);
    const decls = sym.declarations ?? [];
    const declared = decls.length > 0 && decls.every((d) => {
      if (!ts.isVariableDeclaration(d) || !ts.isIdentifier(d.name) || d.getSourceFile() !== sf || !ts.isVariableDeclarationList(d.parent)) return false;
      if ((d.parent.flags & ts.NodeFlags.Using) !== 0 || ambient(d)) return false;
      const owner = d.parent.parent;
      if (ts.isForOfStatement(owner)) return false;
      if (ts.isForInStatement(owner)) return true;
      return d.initializer === undefined || value(d.initializer);
    });
    const answer = declared && (refs.get(sym) ?? []).every((r) => {
      if (ts.isVariableDeclaration(r.parent) && r.parent.name === r) return true;
      if (!writtenAt(r)) return true;
      let e: ts.Node = r;
      while ((ts.isParenthesizedExpression(e.parent) || ts.isNonNullExpression(e.parent) || ts.isAsExpression(e.parent) || ts.isSatisfiesExpression(e.parent)) && e.parent.expression === e) e = e.parent;
      const p = e.parent;
      if (ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) return true;
      if (ts.isForInStatement(p) && p.initializer === e) return true;
      if (!ts.isBinaryExpression(p) || p.left !== e) return false;
      // MR !354 round 3 (354-S2-1, 354-R2-1): `x = 1` inside a destructuring target (`({ a: x = 1 } = o)`)
      // is a default; the name takes the member when there is one, so it is destructuring-written.
      if (inAssignmentTarget(p)) return false;
      return STORING_ASSIGNMENT.has(p.operatorToken.kind) ? value(p.right) : true;
    });
    memo.set(sym, answer);
    return answer;
  };
  const value = (expr: ts.Expression): boolean => {
    const e = ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr) || ts.isNonNullExpression(expr) || ts.isAwaitExpression(expr) ? expr.expression : expr;
    if (e !== expr) return value(e);
    if (ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) || ts.isBigIntLiteral(e) || ts.isTemplateExpression(e)) return true;
    if (e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword) return true;
    if (ts.isTypeOfExpression(e) || ts.isVoidExpression(e) || ts.isDeleteExpression(e) || ts.isPrefixUnaryExpression(e) || ts.isPostfixUnaryExpression(e)) return true;
    if (ts.isIdentifier(e)) return global(e) ? PRIMITIVE_GLOBAL.has(e.text) : binding(e);
    if (ts.isConditionalExpression(e)) return value(e.whenTrue) && value(e.whenFalse);
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken) return value(e.left) && value(e.right);
      if (op === ts.SyntaxKind.CommaToken || op === ts.SyntaxKind.EqualsToken) return value(e.right);
      if (op === ts.SyntaxKind.BarBarEqualsToken || op === ts.SyntaxKind.AmpersandAmpersandEqualsToken || op === ts.SyntaxKind.QuestionQuestionEqualsToken) return value(e.left) && value(e.right);
      return true;
    }
    if (ts.isCallExpression(e)) {
      const callee = unwrap(e.expression);
      return ts.isIdentifier(callee) && global(callee) && DATA_FUNCTION.has(callee.text) && !patched;
    }
    // MR !354 round 3 (354-R2-3): a primitive's `length` (a string's, or nothing), in an unpatched file; and
    // a member of an enum of this file whose members are all literals and whose name is only ever read off.
    if (ts.isPropertyAccessExpression(e) && e.name.text === "length" && !patched && value(e.expression)) return true;
    if ((ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) && literalEnum(e.expression) && !writtenAtExpr(e)) return true;
    if ((ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) && envTrusted && !writtenAtExpr(e)) {
      const base = unwrap(e.expression);
      if (!memberNamed(base, "env")) return false;
      const root = unwrap((base as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression);
      return ts.isIdentifier(root) && root.text === "process" && global(root) && (ts.isPropertyAccessExpression(e) || ts.isStringLiteralLike(e.argumentExpression));
    }
    return false;
  };
  // MR !354 round 2 (354-S1-2): a name of this file bound only to a typed array or a Buffer it builds
  // (`new Uint8Array(n)`, `Buffer.alloc(n)`), or to another such name, and never written: an element
  // write converts the value it is handed to a number.
  const typedMemo = new Map<ts.Symbol, boolean>();
  const typedArray = (expr: ts.Expression): boolean => {
    const e = unwrap(expr);
    if (ts.isNewExpression(e)) {
      const c = unwrap(e.expression);
      return ts.isIdentifier(c) && global(c) && TYPED_ARRAY.has(c.text);
    }
    if (ts.isCallExpression(e)) {
      const c = unwrap(e.expression);
      return ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression) && c.expression.text === "Buffer" && global(c.expression) && BUFFER_MAKER.has(c.name.text);
    }
    if (!ts.isIdentifier(e)) return false;
    const sym = bindings.symbol(e);
    if (sym === undefined) return false;
    const known = typedMemo.get(sym);
    if (known !== undefined) return known;
    typedMemo.set(sym, false);
    const decls = sym.declarations ?? [];
    const answer = decls.length > 0 && decls.every((d) => ts.isVariableDeclaration(d) && ts.isIdentifier(d.name) && d.initializer !== undefined && typedArray(d.initializer)) && (refs.get(sym) ?? []).every((r) => (ts.isVariableDeclaration(r.parent) && r.parent.name === r) || !writtenAt(r));
    typedMemo.set(sym, answer);
    return answer;
  };
  const literalEnum = (expr: ts.Expression): boolean => {
    const e = unwrap(expr);
    const sym = ts.isIdentifier(e) ? bindings.symbol(e) : undefined;
    const decls = sym?.declarations ?? [];
    const literal = (m: ts.EnumMember): boolean => {
      const i = m.initializer === undefined ? undefined : unwrap(m.initializer);
      return i === undefined || ts.isStringLiteralLike(i) || ts.isNumericLiteral(i) || (ts.isPrefixUnaryExpression(i) && ts.isNumericLiteral(i.operand));
    };
    const typeOnly = (r: ts.Node): boolean => {
      for (let n: ts.Node | undefined = r.parent; n !== undefined && !ts.isStatement(n); n = n.parent) if (ts.isTypeNode(n)) return true;
      return false;
    };
    const literalKey = (r: ts.Identifier): boolean => ts.isPropertyAccessExpression(r.parent) || (ts.isElementAccessExpression(r.parent) && (ts.isStringLiteralLike(r.parent.argumentExpression) || ts.isNumericLiteral(r.parent.argumentExpression)));
    return sym !== undefined && decls.length > 0 && decls.every((d) => ts.isEnumDeclaration(d) && d.getSourceFile() === sf && !ambient(d) && d.members.every(literal)) &&
      (refs.get(sym) ?? []).every((r) => (ts.isEnumDeclaration(r.parent) && r.parent.name === r) || typeOnly(r) || (readOff(r) && literalKey(r) && !writtenAtExpr(r.parent)));
  };
  // MR !354 round 3 (354-R2-4): a name bound only to object literals with no accessor and no `__proto__`,
  // never rebound, never given a prototype, in a file that installs no accessor, holds no setter a plain
  // write could run, so a member named like a converting setter (`opts.port`) is an ordinary property.
  const objectLiteral = (expr: ts.Expression): boolean => {
    const e = unwrap(expr);
    const sym = ts.isIdentifier(e) ? bindings.symbol(e) : undefined;
    const decls = sym?.declarations ?? [];
    const literal = (d: ts.Declaration): boolean => {
      if (!ts.isVariableDeclaration(d) || !ts.isIdentifier(d.name) || d.initializer === undefined) return false;
      const init = unwrap(d.initializer);
      // `__proto__: p` gives the object p's setters (an accessor in the literal is `accessors`).
      return ts.isObjectLiteralExpression(init) && !init.properties.some((q) => q.name !== undefined && !ts.isComputedPropertyName(q.name) && q.name.getText(sf).replace(/["']/g, "") === "__proto__");
    };
    const settles = (r: ts.Identifier): boolean => {
      if (ts.isVariableDeclaration(r.parent) && r.parent.name === r) return true;
      if (writtenAt(r)) return false;
      // `Object.setPrototypeOf(o, p)` gives it p's setters, and so does `o.__proto__ = p`.
      const call = r.parent;
      if ((ts.isCallExpression(call) || ts.isNewExpression(call)) && call.expression !== r) {
        const callee = unwrap(call.expression);
        if (ts.isPropertyAccessExpression(callee) && callee.name.text === "setPrototypeOf") return false;
      }
      return !(readOff(r) && memberName(r.parent as ts.PropertyAccessExpression) === "__proto__" && writtenAtExpr(r.parent));
    };
    return !accessors && sym !== undefined && decls.length > 0 && decls.every(literal) && (refs.get(sym) ?? []).every(settles);
  };
  return { primitive: value, typedArray, objectLiteral };
}

interface PrimitiveFacts {
  primitive: (value: ts.Expression) => boolean;
  typedArray: (value: ts.Expression) => boolean;
  objectLiteral: (value: ts.Expression) => boolean;
}

// The names that install an accessor or a trap (MR !354 round 3).
const ACCESSOR_MAKER = new Set(["__defineGetter__", "__defineSetter__", "defineProperty", "defineProperties", "Proxy"]);

// The typed array constructors and the Buffer makers, whose element writes convert to a number.
const TYPED_ARRAY = new Set(["Uint8Array", "Uint8ClampedArray", "Int8Array", "Uint16Array", "Int16Array", "Uint32Array", "Int32Array", "Float16Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array", "Buffer"]);
const BUFFER_MAKER = new Set(["alloc", "allocUnsafe", "allocUnsafeSlow", "from", "concat"]);
// MR !354 round 2 (354-S1-2): the built-in setters that convert what they are handed, by member name: an
// array's length, and the URL parts.
const CONVERTING_SETTER = new Set(["length", "href", "protocol", "username", "password", "host", "hostname", "port", "pathname", "search", "hash"]);

// writtenAt for a member chain: assigned, incremented, deleted or a for-in/for-of head.
function writtenAtExpr(n: ts.Node): boolean {
  const p = n.parent;
  if (ts.isBinaryExpression(p) && p.left === n && isAssignment(p.operatorToken.kind)) return true;
  if ((ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) && (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken)) return true;
  if (ts.isDeleteExpression(p)) return true;
  return (ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer === n;
}

// MR !347 fix rounds 1 and 2 (347-R1-2, 347-S1-3, 347-R2-1, 347-S2-3): a module-level `const` built
// only from literals stays trusted only while every use of it, and of every `const` alias of it, is a
// reviewed read. A use reads when it reaches a primitive member (a string or a number holds no
// function), compares, converts or tests the value, iterates its keys, calls a read-only method of it
// with no callback, calls any method of it with plain data only, or hands it to a reader that prints it
// or returns names (CONSTANT_READER, with no function handed over). A use that hands out its members
// (for-of, a callback's elements, Object.values/entries/freeze, a copier such as `new Set`, the return
// of an Object.assign-style writer) reads only when every member is a literal primitive, and a callback
// may not reach the array itself. Anything else (handing it to any other call, a method named by a
// computed key, `.bind`/`.call`, storing it in another value, returning or exporting it) may store a
// function into it, so it is unknown. A store that is an assignment, or a global Object.assign-style
// writer with the constant as its target, is read by the plant rules, as before.
const CONSTANT_READ_METHOD = new Set([
  "includes", "indexOf", "lastIndexOf", "join", "slice", "at", "concat", "flat", "find", "findLast", "findIndex", "findLastIndex", "some", "every", "filter", "forEach", "map",
  "flatMap", "reduce", "reduceRight", "entries", "keys", "values", "toString", "toLocaleString", "valueOf", "hasOwnProperty", "propertyIsEnumerable", "toSorted", "toReversed", "with",
]);
// The read methods whose result is a boolean, a number or a string.
const PRIMITIVE_RESULT = new Set(["includes", "indexOf", "lastIndexOf", "join", "some", "every", "findIndex", "findLastIndex", "toString", "toLocaleString", "hasOwnProperty", "propertyIsEnumerable"]);
const CALLS_FIRST_ARGUMENT = new Set(["find", "findLast", "findIndex", "findLastIndex", "some", "every", "filter", "forEach", "map", "flatMap", "reduce", "reduceRight", "toSorted"]);
const CONSTANT_READER: Record<string, ReadonlySet<string>> = {
  Object: new Set(["keys", "values", "entries", "getOwnPropertyNames", "hasOwn", "freeze", "isFrozen"]),
  JSON: new Set(["stringify"]),
  console: new Set(["log", "error", "warn", "info", "debug"]),
  Array: new Set(["isArray"]),
  NextResponse: new Set(["json", "redirect"]),
};
// The global writers whose target is the constant: they install onto it and hand no reference to it
// anywhere, so the constant does not escape; whether what they install may be a function is the plant
// rule's question (OBJECT_WRITER in unstableNames), answered there.
const CONSTANT_WRITE_TARGET: Record<string, ReadonlySet<string>> = { Object: new Set(["assign", "defineProperty", "defineProperties"]) };
// The readers whose result holds the constant itself or its members.
const CONSTANT_MEMBER_READER: Record<string, ReadonlySet<string>> = { Object: new Set(["values", "entries", "freeze"]) };
const CONSTANT_READER_FUNCTION = new Set(["String", "Number", "Boolean", "encodeURIComponent", "decodeURIComponent", "parseInt", "parseFloat"]);
const CONSTANT_COPIER = new Set(["Set", "Map", "URL", "URLSearchParams", "Date", "Headers", "Response", "NextResponse", "Error", "TypeError"]);
const PRIMITIVE = "primitive";
type Shape = ts.Expression | typeof PRIMITIVE | undefined;

function escapingConstants(sf: ts.SourceFile, bindings: SourceBindings): (ts.Symbol | string)[] {
  const global = (id: ts.Identifier): boolean => bindings.symbol(id) === undefined;
  const refs = new Map<ts.Symbol, ts.Identifier[]>();
  const collect = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      const sym = bindings.symbol(n);
      if (sym !== undefined) refs.set(sym, [...(refs.get(sym) ?? []), n]);
    }
    ts.forEachChild(n, collect);
  };
  collect(sf);
  // MR !354 round 2 (354-R1-3): an answering call serialises what it is handed and keeps no reference to
  // it, so handing it a constant, directly or inside an object or array literal (`{ headers: CORS }`),
  // reads the constant: the answering methods on a route handler's own response (its second parameter,
  // which the file never writes), chained through them (`res.status(405).json(C)`), `NextResponse.json`
  // or `.redirect` with NextResponse imported from next/server, `Response.json`, and `new Response(…)` or
  // `new NextResponse(…)`. Any other receiver may keep what it is handed, so the constant escapes there.
  const unwritten = (sym: ts.Symbol | undefined): boolean => sym !== undefined && (refs.get(sym) ?? []).every((r) => (ts.isParameter(r.parent) && r.parent.name === r) || !writtenAt(r));
  const responses = new Set<ts.Symbol>();
  for (const h of routeHandlers(sf, localFunctions(sf)).handlers) {
    const second = h.fn.parameters[1];
    const sym = second !== undefined && ts.isIdentifier(second.name) ? bindings.symbol(second.name) : undefined;
    if (sym !== undefined && unwritten(sym)) responses.add(sym);
  }
  const builtinResponse = (id: ts.Identifier): boolean => {
    if (id.text === "Response") return global(id);
    const d = bindings.symbol(id)?.declarations?.[0];
    if (d === undefined || !ts.isImportSpecifier(d) || (d.propertyName ?? d.name).text !== "NextResponse") return false;
    const spec = d.parent.parent.parent.moduleSpecifier;
    return ts.isStringLiteral(spec) && spec.text === "next/server" && unwritten(bindings.symbol(id));
  };
  const responseChain = (expr: ts.Expression): boolean => {
    const e = unwrap(expr);
    if (ts.isIdentifier(e)) {
      const sym = bindings.symbol(e);
      return sym !== undefined && responses.has(sym);
    }
    return ts.isCallExpression(e) && ts.isPropertyAccessExpression(unwrap(e.expression)) && ANSWER_METHOD.has((unwrap(e.expression) as ts.PropertyAccessExpression).name.text) && responseChain((unwrap(e.expression) as ts.PropertyAccessExpression).expression);
  };
  const answersCaller = (call: ts.CallExpression | ts.NewExpression): boolean => {
    const callee = unwrap(call.expression);
    if (ts.isNewExpression(call)) return ts.isIdentifier(callee) && builtinResponse(callee);
    if (!ts.isPropertyAccessExpression(callee)) return false;
    const recv = unwrap(callee.expression);
    if (ts.isIdentifier(recv) && builtinResponse(recv)) return callee.name.text === "json" || callee.name.text === "redirect";
    return ANSWER_METHOD.has(callee.name.text) && responseChain(recv);
  };
  const answerArgument = (node: ts.Node): boolean => {
    let e: ts.Node = node;
    for (;;) {
      const p: ts.Node = e.parent;
      if ((ts.isPropertyAssignment(p) && p.initializer === e) || (ts.isShorthandPropertyAssignment(p) && p.name === e) || ts.isSpreadAssignment(p) || ts.isSpreadElement(p) || ts.isParenthesizedExpression(p)) e = p;
      else if (ts.isObjectLiteralExpression(p) || ts.isArrayLiteralExpression(p)) e = p;
      else return (ts.isCallExpression(p) || ts.isNewExpression(p)) && (p.arguments ?? []).some((x) => x === e) && answersCaller(p);
    }
  };
  const primitive = (s: Shape): boolean => {
    if (s === PRIMITIVE) return true;
    if (s === undefined) return false;
    const e = unwrap(s);
    return ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) || ts.isTemplateExpression(e) || ts.isPrefixUnaryExpression(e) || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword;
  };
  const member = (s: Shape, name: string | undefined): Shape => {
    if (s === undefined || s === PRIMITIVE || name === undefined) return undefined;
    const e = ts.isAsExpression(s) || ts.isSatisfiesExpression(s) || ts.isParenthesizedExpression(s) ? s.expression : s;
    if (name === "length" && (ts.isArrayLiteralExpression(e) || ts.isStringLiteralLike(e))) return PRIMITIVE;
    if (ts.isArrayLiteralExpression(e) && /^\d+$/.test(name)) return e.elements[Number(name)];
    if (!ts.isObjectLiteralExpression(e)) return undefined;
    const prop = e.properties.find((x) => ts.isPropertyAssignment(x) && (ts.isIdentifier(x.name) || ts.isStringLiteralLike(x.name)) && x.name.text === name);
    return prop !== undefined && ts.isPropertyAssignment(prop) ? prop.initializer : undefined;
  };
  // A global the file does not declare, called as `Name.method` from `table`.
  const reader = (callee: ts.Expression, table: Record<string, ReadonlySet<string>>): boolean => {
    const c = unwrap(callee);
    if (!ts.isPropertyAccessExpression(c)) return false;
    const recv = unwrap(c.expression);
    return ts.isIdentifier(recv) && global(recv) && (table[recv.text]?.has(c.name.text) ?? false);
  };
  // MR !347 fix round 2 (347-R2-1, 347-S2-3): a use that hands out the constant's members (a loop
  // variable, a callback's element, a copier, Object.values/entries/freeze, a write target's return)
  // reads only when every member is a literal primitive, so nothing handed out can hold a function.
  const allPrimitive = (sh: Shape): boolean => {
    if (sh === PRIMITIVE) return true;
    if (sh === undefined) return false;
    const e = ts.isAsExpression(sh) || ts.isSatisfiesExpression(sh) || ts.isParenthesizedExpression(sh) ? sh.expression : sh;
    if (ts.isArrayLiteralExpression(e)) return e.elements.every((el) => !ts.isSpreadElement(el) && (ts.isOmittedExpression(el) || primitive(el)));
    if (ts.isObjectLiteralExpression(e)) return e.properties.every((pr) => ts.isPropertyAssignment(pr) && primitive(pr.initializer));
    return primitive(e);
  };
  // A callback that receives only elements and indexes: an arrow with no rest parameter and no
  // parameter at the array's position, or a primitive built-in (String, Number, ...). The array itself
  // is the third argument (the fourth for reduce), and a sort comparator is handed elements only.
  const callbackTakesNoArray = (a: ts.Expression | undefined, method: string): boolean => {
    if (a === undefined) return true;
    const u = unwrap(a);
    if (ts.isIdentifier(u)) return global(u) && CONSTANT_READER_FUNCTION.has(u.text);
    if (!ts.isArrowFunction(u)) return false;
    const arrayAt = method === "reduce" || method === "reduceRight" ? 3 : method === "sort" || method === "toSorted" ? Infinity : 2;
    return u.parameters.length <= arrayAt && u.parameters.every((pr) => pr.dotDotDotToken === undefined);
  };
  // Whether every use of the constant's reference `ref` (whose value has shape `shape`) is a read.
  const readsOnly = (ref: ts.Expression, shape: Shape, aliasDepth: number): boolean => {
    let e: ts.Node = ref;
    let s = shape;
    for (;;) {
      const p = e.parent;
      if ((ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p) || ts.isAwaitExpression(p)) && p.expression === e) {
        e = p;
        continue;
      }
      if ((ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === e) {
        const name = memberName(p);
        const call = p.parent;
        if (ts.isCallExpression(call) && call.expression === p) {
          if (primitive(s)) return true;
          const readMethod = name !== undefined && CONSTANT_READ_METHOD.has(name) && (!CALLS_FIRST_ARGUMENT.has(name) || (allPrimitive(s) && callbackTakesNoArray(call.arguments[0], name)));
          if (!readMethod && !call.arguments.every((a) => dataValue(a, global))) return false;
          e = call;
          s = readMethod && PRIMITIVE_RESULT.has(name!) ? PRIMITIVE : undefined;
          continue;
        }
        s = member(s, name);
        e = p;
        continue;
      }
      break;
    }
    if (primitive(s)) return true;
    if (answerArgument(e)) return true;
    const p = e.parent;
    const value = e as ts.Expression;
    if (ts.isExpressionStatement(p) || ts.isTemplateSpan(p) || ts.isTypeOfExpression(p) || ts.isVoidExpression(p) || ts.isDeleteExpression(p) || ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) return true;
    if (ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p) || ts.isSwitchStatement(p) || ts.isCaseClause(p) || ts.isForInStatement(p)) return true;
    if (ts.isForOfStatement(p)) return p.expression !== value || allPrimitive(s);
    if (ts.isForStatement(p)) return p.condition === value || p.incrementor === value;
    if (ts.isConditionalExpression(p)) return p.condition === value || readsOnly(p, undefined, aliasDepth);
    if (ts.isBinaryExpression(p)) {
      const op = p.operatorToken.kind;
      if (isAssignment(op)) return p.left === value;
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken || op === ts.SyntaxKind.QuestionQuestionToken) return readsOnly(p, undefined, aliasDepth);
      if (op === ts.SyntaxKind.CommaToken) return p.left === value || readsOnly(p, undefined, aliasDepth);
      return true;
    }
    if ((ts.isCallExpression(p) || ts.isNewExpression(p)) && p.expression !== value) {
      const callee = unwrap(p.expression);
      if (ts.isNewExpression(p)) return ts.isIdentifier(callee) && global(callee) && CONSTANT_COPIER.has(callee.text) && allPrimitive(s);
      if (p.arguments[0] === value && reader(callee, CONSTANT_WRITE_TARGET)) return allPrimitive(s);
      if (reader(callee, CONSTANT_READER)) return readerCallsNothing(p, global) && (!reader(callee, CONSTANT_MEMBER_READER) || allPrimitive(s));
      return ts.isIdentifier(callee) && global(callee) && CONSTANT_READER_FUNCTION.has(callee.text);
    }
    if (ts.isCallExpression(p) || ts.isTaggedTemplateExpression(p)) return true;
    if (ts.isVariableDeclaration(p) && p.initializer === value && ts.isIdentifier(p.name) && (p.parent.flags & ts.NodeFlags.Const) !== 0 && aliasDepth < 4) {
      const sym = bindings.symbol(p.name);
      const exported = ts.isVariableStatement(p.parent.parent) && isExported(p.parent.parent);
      return sym !== undefined && !exported && (refs.get(sym) ?? []).every((r) => r === p.name || readsOnly(r, s, aliasDepth + 1));
    }
    if (ts.isVariableDeclaration(p) && p.initializer === value && ts.isObjectBindingPattern(p.name)) {
      return p.name.elements.every((el) => {
        const k = el.propertyName ?? el.name;
        return el.dotDotDotToken === undefined && (ts.isIdentifier(k) || ts.isStringLiteralLike(k)) && primitive(member(s, k.text));
      });
    }
    return false;
  };
  const escaped: (ts.Symbol | string)[] = [];
  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt) || (stmt.declarationList.flags & ts.NodeFlags.Const) === 0) continue;
    for (const d of stmt.declarationList.declarations) {
      if (!ts.isIdentifier(d.name) || d.initializer === undefined || !literalOnly(d.initializer) || primitive(d.initializer)) continue;
      const sym = bindings.symbol(d.name);
      if (sym === undefined) continue;
      const uses = (refs.get(sym) ?? []).filter((r) => r !== d.name);
      if (isExported(stmt) || !uses.every((r) => readsOnly(r, d.initializer, 0))) escaped.push(sym);
    }
  }
  return escaped;
}

// The names a file reaches code that a plain property write runs through. An identifier or a string
// spelling one counts wherever it stands, so an aliased, quoted or destructured one does too.
const WRITE_HOOK = new Set([
  // defines a setter or a trap, or gives an object another prototype (whose setters it then has)
  "Proxy", "Reflect", "__defineSetter__", "defineProperty", "defineProperties", "setPrototypeOf", "__proto__",
  // hands back a member, or builds an object, under a name made at run time
  "getOwnPropertyDescriptor", "getOwnPropertyDescriptors", "fromEntries",
  // runs text as code
  "eval", "Function", "constructor", "getBuiltinModule",
  // loads native code or Node's internal bindings (MR !354 round 2, 354-S1-3: `process.binding("contextify")`)
  "binding", "_linkedBinding", "dlopen",
]);
// The modules that run text as code, as an import or require names them: Node's own, and a `data:` URL,
// whose text is the module.
const CODE_RUNNING_MODULE = /^(?:(?:node:)?(?:vm|module|inspector|inspector\/promises|repl)$|data:text\/javascript)/;
// GitLab #2268: Node resolves a specifier that parses as a URL as that URL, and the URL parser strips
// surrounding spaces, drops tabs and newlines anywhere and lowercases the scheme, so ` DATA:` and
// `da\tta:` are `data:` too; it then loads a `data:` URL's text as a module under either JavaScript media
// type, in any letter case, plain or base64 (MEASURED 2026-11-27, Node 24.19, a process per spelling).
// What any other URL loads is up to Node's version and any loader hook the process registered, which this
// file need not show. So a module specifier with a URL scheme counts as text run as code, whatever follows
// the scheme, except `node:`, which names Node's own modules (the code-running ones are listed above).
// MEASURED 2026-11-27: neither this rule nor the narrower `data:`-only one moves a verdict in the 498
// corpus route files or the 324 handlers, so the stricter one is taken.
function urlModule(text: string): boolean {
  try {
    return new URL(text).protocol !== "node:";
  } catch {
    return false;
  }
}
// Where a string names a module to load: `import`/`export … from`, `import x = require()`, and the first
// argument of `import()` or of a call to `require` (or a `.require` method).
function moduleSpecifier(node: ts.StringLiteralLike): boolean {
  const p = node.parent;
  if ((ts.isImportDeclaration(p) || ts.isExportDeclaration(p)) && p.moduleSpecifier === node) return true;
  if (ts.isExternalModuleReference(p)) return true;
  if (!ts.isCallExpression(p) || p.arguments[0] !== node) return false;
  const c = p.expression;
  return c.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(c) && c.text === "require") || (ts.isPropertyAccessExpression(c) && c.name.text === "require");
}
// A hook only where it is defined: a setter's `set`, and what a built-in setter calls to turn the value it
// is handed into a string or a number (`url.href = v` runs `v.toString`, and a list's `join`). Calling
// one defines none (`headers.set(k, v)`, `ids.join(",")`).
const HOOK_UNLESS_CALLED = new Set(["set", "toString", "valueOf", "join"]);
// The same, as long as the call hands over one thing: a second can be descriptors (`Object.create`) or a
// reviver that builds the object (`JSON.parse`).
const HOOK_UNLESS_CALLED_WITH_ONE = new Set(["create", "parse"]);

// MR !347 fix round 11 (347-S10-1): whether a plain property write (`x.k = v`) may run code of this file,
// read as "whatever is not shown harmless counts". Fix round 10 looked for a setter's spellings, and a
// name built at run time passed (`Object["define" + "Property"](p, "h", { ["s" + "et"](v) { ... } })`).
// Code runs on such a write through an accessor (a compound write runs a getter too), a setter or trap
// defined by a call, or a built-in setter converting the value with a method of this file. Each needs a
// member reached by name, so the file passes only when every member name in it is one the scan reads (no
// key or property name computed from anything but a literal, no `with` block, where a bare name is a
// member), none is a name listed above outside its harmless use, and no module is loaded under a built
// name. An import's own code is GitLab #2255.
function writeMayRunCode(node: ts.Node): boolean {
  if (ts.isAccessor(node) || ts.isWithStatement(node)) return true;
  const literal = (key: ts.Expression | undefined): boolean => key !== undefined && (ts.isStringLiteralLike(key) || ts.isNumericLiteral(key));
  if ((ts.isElementAccessExpression(node) && !literal(node.argumentExpression)) || (ts.isComputedPropertyName(node) && !literal(node.expression))) return true;
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && !literal(node.arguments[0])) return true;
  if (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) {
    const member = ts.isPropertyAccessExpression(node.parent) ? node.parent : undefined;
    const call = member !== undefined && ts.isCallExpression(member.parent) && member.parent.expression === member ? member.parent : undefined;
    if (WRITE_HOOK.has(node.text) || (ts.isStringLiteralLike(node) && (CODE_RUNNING_MODULE.test(node.text) || (moduleSpecifier(node) && urlModule(node.text))))) return true;
    if (HOOK_UNLESS_CALLED.has(node.text)) return call === undefined;
    if (HOOK_UNLESS_CALLED_WITH_ONE.has(node.text)) return call === undefined || call.arguments.length > 1 || call.arguments.some(ts.isSpreadElement);
    // `require("x")` names its module; any other use of it may not.
    return node.text === "require" && !(ts.isCallExpression(node.parent) && node.parent.expression === node && literal(node.parent.arguments[0]));
  }
  return ts.forEachChild(node, (child) => writeMayRunCode(child) || undefined) ?? false;
}

function bindingIds(name: ts.BindingName, into: ts.Identifier[]): void {
  if (ts.isIdentifier(name)) into.push(name);
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindingIds(el.name, into);
}

function topLevelNames(sf: ts.SourceFile): { topNames: Set<string>; constants: Set<string> } {
  const topNames = new Set<string>();
  const constants = new Set<string>();
  for (const stmt of sf.statements) {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt)) && stmt.name) topNames.add(stmt.name.text);
    if (!ts.isVariableStatement(stmt)) continue;
    const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0;
    for (const d of stmt.declarationList.declarations) {
      bindingNames(d.name, topNames);
      if (isConst && ts.isIdentifier(d.name) && d.initializer !== undefined && literalOnly(d.initializer)) constants.add(d.name.text);
    }
  }
  return { topNames, constants };
}

function bindingNames(name: ts.BindingName, into: Set<string>): void {
  if (ts.isIdentifier(name)) into.add(name.text);
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindingNames(el.name, into);
}

// Why this guard-shaped call does not guard the handler, or undefined when it does.
function guardProblem(file: GuardFile, g: GuardCall, throws: boolean, request: string | undefined): string | undefined {
  const label = `\`${g.root}.${g.method}(…)\``;
  const binding = file.imports.get(g.root);
  if (binding === undefined || !file.authModule(file.path, binding.specifier, binding.importedName)) {
    return `${label} is named like an auth guard, but \`${g.root}\` is not imported from a module the scan recognises as authentication`;
  }
  if (request === undefined) return `${label} is not tied to the request: the handler's first parameter is not a plain name`;
  if (!g.call.arguments.some((a) => rootedAt(a, request))) return `${label} does not take the handler's own request \`${request}\``;
  if (!throws && !g.awaited && (/async$/i.test(g.method) || awaitedElsewhere(file.sf, g.method))) return `${label} is async and not awaited, so its answer is a Promise that never denies`;
  return undefined;
}

// A node of this kind inside `node`, outside any nested function (whose return or await is its own).
function containsOutsideFunctions(node: ts.Node, kind: (n: ts.Node) => boolean): boolean {
  let found = false;
  const visit = (n: ts.Node) => {
    if (found || ts.isFunctionLike(n)) return;
    if (kind(n)) found = true;
    else ts.forEachChild(n, visit);
  };
  ts.forEachChild(node, visit);
  return found;
}

const hasReturn = (node: ts.Node): boolean => containsOutsideFunctions(node, ts.isReturnStatement);
const hasAwait = (node: ts.Node): boolean => containsOutsideFunctions(node, ts.isAwaitExpression);
// GitLab !260 260-R1-1: a catch leaves the handler only through a return or throw statement of its
// own, read from the syntax tree; the word in a comment, a string or a nested callback is not one.
const leavesHandler = (node: ts.Node): boolean => containsOutsideFunctions(node, (n) => ts.isReturnStatement(n) || ts.isThrowStatement(n));

interface GuardSearch {
  guarded: boolean;
  problem?: string;
  stopped: boolean;
  /** The call before any guard that the scan has not shown free of side effects (GitLab #1981), and the statements after it. */
  unproven?: { call: string; rest: readonly ts.Statement[] };
}

// A guard among `stmts` that would clear the handler had nothing run before it (GitLab #1981 names
// it in the row, so the reader sees which call the scan stopped at, not only that it stopped).
function laterGuard(file: GuardFile, stmts: readonly ts.Statement[], request: string | undefined): string | undefined {
  for (let i = 0; i < stmts.length; i++) {
    const stmt = stmts[i]!;
    const candidate = statementGuard(stmt, stmts[i + 1]);
    if (candidate !== undefined && guardProblem(file, candidate.guard, candidate.throws, request) === undefined) return `\`${candidate.guard.root}.${candidate.guard.method}(…)\``;
    if (ts.isTryStatement(stmt)) {
      const inner = laterGuard(file, stmt.tryBlock.statements, request);
      if (inner !== undefined) return inner;
    }
  }
  return undefined;
}

// Scan a statement list in source order for the guard. `tail` is what follows the list in the
// handler, which decides whether a swallowing catch is harmless. `scope` is the handler's: it grows
// as locals are declared.
function findGuard(file: GuardFile, stmts: readonly ts.Statement[], request: string | undefined, tailEmpty: boolean, scope: Scope): GuardSearch {
  let problem: string | undefined;
  hoist(file, stmts, scope);
  for (let i = 0; i < stmts.length; i++) {
    const stmt = stmts[i]!;
    const candidate = statementGuard(stmt, stmts[i + 1]);
    if (candidate !== undefined) {
      const why = guardProblem(file, candidate.guard, candidate.throws, request);
      if (why === undefined) return { guarded: true, stopped: false };
      problem ??= why;
    }
    if (ts.isTryStatement(stmt)) {
      const catchBody = stmt.catchClause?.block;
      const after = stmts.slice(i + 1).length === 0 && tailEmpty;
      if (catchBody === undefined || leavesHandler(catchBody) || after) {
        const inner = findGuard(file, stmt.tryBlock.statements, request, after, childScope(scope));
        if (inner.guarded) return inner;
        problem ??= inner.problem;
        if (inner.stopped) return { guarded: false, problem, stopped: true, unproven: inner.unproven && { call: inner.unproven.call, rest: [...inner.unproven.rest, ...stmts.slice(i + 1)] } };
      }
    }
    // A call that may write, or an early return that has already done async work, happens before any
    // later guard.
    const unproven = unprovenStatements(file, [stmt], scope, 0, new Set());
    if (unproven !== undefined) return { guarded: false, problem, stopped: true, unproven: { call: unproven, rest: stmts.slice(i + 1) } };
    if (hasReturn(stmt) && hasAwait(stmt)) return { guarded: false, problem, stopped: true };
  }
  return { guarded: false, problem, stopped: false };
}

function nestedGuardName(fn: ts.FunctionLikeDeclaration): string | undefined {
  let name: string | undefined;
  const visit = (n: ts.Node) => {
    if (name !== undefined) return;
    if (ts.isCallExpression(n)) {
      const g = guardCall(n);
      if (g !== undefined && GUARD_METHOD.test(g.method)) name = `\`${g.root}.${g.method}(…)\``;
    }
    ts.forEachChild(n, visit);
  };
  if (fn.body) visit(fn.body);
  return name;
}

/** Undefined when every exported handler is guarded; otherwise why the service-call guard does not clear the route (empty when no guard-shaped call exists). */
function serviceGuardGap(path: string, content: string, authModule: AuthModuleCheck): string | undefined {
  // A tree of its own: unstableNames binds it with the compiler, which writes into the nodes, and the
  // scan's shared parse cache is immutable.
  const sf = parseFresh(path, content);
  const functions = localFunctions(sf);
  const { handlers, unresolved } = routeHandlers(sf, functions);
  if (unresolved.length > 0) return unresolved[0];
  if (handlers.length === 0) return "";
  const file: GuardFile = { path, sf, imports: importBindings(sf), authModule, functions, ...unstableNames(sf), ...topLevelNames(sf), declaredIn: new WeakMap() };
  for (const h of handlers) {
    const [first, second] = h.fn.parameters;
    const request = first !== undefined && ts.isIdentifier(first.name) ? first.name.text : undefined;
    // Reading the request and answering the caller are not writes; nothing else starts out proven.
    const scope = emptyScope();
    for (const p of h.fn.parameters) {
      const names = new Set<string>();
      bindingNames(p.name, names);
      for (const name of names) bindUnknown(scope, name);
    }
    if (first !== undefined && ts.isIdentifier(first.name)) scope.live.set(first.name.text, "request");
    if (second !== undefined && ts.isIdentifier(second.name)) {
      scope.live.set(second.name.text, "response");
      scope.answer.add(second.name.text);
    }
    // GitLab #2255: an App Router handler's `{ params }` is the second argument's member, read as data as
    // `const { params } = context` is (declare).
    if (second !== undefined && ts.isObjectBindingPattern(second.name) && second.initializer === undefined) {
      const defaulted = impureDefaultNames(file, second.name, scope, 0);
      for (const el of second.name.elements) {
        const key = el.propertyName ?? el.name;
        if (el.dotDotDotToken !== undefined || !(ts.isIdentifier(key) || ts.isStringLiteralLike(key)) || !RESPONSE_MEMBER.has(key.text)) continue;
        const names = new Set<string>();
        bindingNames(el.name, names);
        for (const name of names) if (!defaulted.has(name)) scope.roots.add(name);
      }
    }
    const result: GuardSearch = h.fn.body !== undefined && ts.isBlock(h.fn.body) ? findGuard(file, h.fn.body.statements, request, true, scope) : { guarded: false, stopped: false };
    if (result.guarded) continue;
    const who = handlers.length > 1 ? `${h.name} ` : "";
    if (result.problem !== undefined) return `${who}${result.problem}`;
    const later = result.unproven === undefined ? undefined : laterGuard(file, result.unproven.rest, request);
    if (later !== undefined) return `${who}${later} would guard the handler, but ${result.unproven!.call} runs before it and the scan has not shown that call to be free of side effects, so it runs for every caller, signed in or not (a call before the guard counts as harmless only when it reads the request, answers the caller, is a JavaScript built-in, or is a function of this file that makes only such calls; a function handed to a call counts only when the scan reads it the same way; a value a call returns counts as data only when the call is one the scan knows returns data; and a binding counts as unknown when the file assigns it anywhere, or writes a value that may be a function onto it or onto an alias of it)`;
    const nested = nestedGuardName(h.fn);
    if (nested !== undefined) return `${who}${nested} appears, but not as a top-level check whose denial ends the handler before any write (its answer is ignored, it runs after a write, a catch swallows it, or it sits in a branch or nested function)`;
    if (handlers.length > 1 && handlers.some((other) => other !== h && nestedGuardName(other.fn) !== undefined)) return `${h.name} has no auth guard of its own; a guard in another handler of this file does not cover it`;
    return "";
  }
  return undefined;
}

function leftoverSensitiveRoutePath(path: string): boolean {
  return ROUTE_FILE.test(path) && SENSITIVE_ROUTE_SEGMENT.test(path);
}

export function leftoverSensitiveRouteFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => leftoverSensitiveRoutePath(file.path));
}

// B7 (#71): a login/signup/OTP/password-reset route with no rate-limiter hint — an attacker can
// brute-force credentials/OTP codes with unlimited attempts. Same grep-and-hint shape as the
// sensitive-route check above (review tier — a limiter living in middleware/an edge config this
// file can't see is a false negative, not a gate concern).
const AUTH_SENSITIVE_ROUTE = /(^|\/)(login|signin|sign-in|signup|sign-up|register|otp|reset-password|forgot-password)(\/|$|\.)/i;
const RATE_LIMIT_HINT = /(rateLimit|ratelimit|Ratelimit|limiter\.)/;

function leftoverAuthRateLimitPath(path: string): boolean {
  return ROUTE_FILE.test(path) && AUTH_SENSITIVE_ROUTE.test(path);
}

export function leftoverAuthRateLimitFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => leftoverAuthRateLimitPath(file.path));
}

// #1046 — the INVERSE of the check above, and the case it actively clears. AUTH-no-rate-limit fires
// on the ABSENCE of a limiter hint, so a limiter backed by a process-local Map matches the hint and
// is passed as safe. On a serverless host that limiter does not limit: every cold start begins with
// an empty counter and concurrent instances each keep their own, so the attacker's effective budget
// is (limit × instances) and resets whenever the platform recycles. Free-tier-advertised capability
// (docs/free-tier-scope.md) that had no detector at all until this.
//
// briefs/fp-rules.txt already carries the precision rule this must obey — "IN-PROCESS CACHES ARE NOT
// LIMITERS … only flag when the structure is acting as a RATE LIMIT / QUOTA / THROTTLE (name or
// usage reads like rate/limit/attempt/bucket/quota/hits AND it gates request admission)". So all
// four of these must hold:
//   1. the store is a MODULE-SCOPE mutable container (const/let/var/globalThis = new Map/Set/WeakMap
//      or an object/array literal) — request-scoped state is re-created per call, a different bug,
//   2. an identifier reads like a limiter counter (rate/limit/attempt/throttle/quota/bucket/hits),
//   3. it GATES ADMISSION — a 429, or a comparison of the counter against a numeric budget,
//   4. no shared-store hint anywhere (Redis/Upstash/KV/Memcached/Dynamo/Durable Objects/a SQL or
//      Supabase/Prisma call) — a limiter already talking to a shared backend is the CORRECT shape.
// (2) and (3) are read from CODE ONLY: this is a grep layer, and targets/calibration/lib/memo.js is
// a memo cache whose own comment says "not a rate limiter", which un-stripped content reads as intent.
const RATE_LIMIT_IDENTIFIER = /(rate.?limit|ratelimit|throttle|attempts?\b|quota|token.?bucket|\bhits\b)/i;
// GitLab #4326: one digit answers the same as a run of them, and `\d+` rescans an unanchored run from each of its digits.
const ADMISSION_GATE = /(\b429\b|too.?many.?requests|[<>]=?\s*\d|\d\s*[<>]=?)/i;
// #1197: `new Map<string, number>()` — a generic type argument between the class name and the
// call parens — did not match here, so a module-scope counter declared with an explicit value
// type (the idiomatic TS form the fixture and most real code use) silently missed this detector
// entirely. Admitting it does not weaken the Map/Set/WeakMap requirement.
// GitLab #4256: under the m flag a leading `\s*` rescans a blank run from every line in it; an indent stops at the line end.
// GitLab #4272: the generic argument ends at the first `>`, which may be lines away. As part of this pattern it was
// searched for again from every declaration that never closes it, so `declaresProcessLocalStore` reads it instead.
// The head stops at the class name: a head that ran on over the line ends after it would hide a declaration on a later line.
const PROCESS_LOCAL_STORE_HEAD = /^[^\S\n\r\u2028\u2029]*(?:(?:export\s+)?(?:const|let|var)\s+[\w$]+|globalThis\.[\w$]+)\s*=\s*(?:new\s+(?:Map|Set|WeakMap)|\{\s*\}|\[\s*\])/gm;
const LEADING_SPACE = /\s*/y;
const CALL_PAREN = /\s*\(/y;

// `close` only moves forward, so the text is searched for `>` once, and the white space after each `>` is read once.
function declaresProcessLocalStore(content: string): boolean {
  let close = -1;
  let closeOpensCall = false;
  for (const head of content.matchAll(PROCESS_LOCAL_STORE_HEAD)) {
    const last = head[0].at(-1);
    if (last === "}" || last === "]") return true;
    LEADING_SPACE.lastIndex = head.index + head[0].length;
    LEADING_SPACE.test(content);
    const end = LEADING_SPACE.lastIndex;
    if (content[end] === "(") return true;
    if (content[end] !== "<") continue;
    if (close <= end) {
      close = content.indexOf(">", end + 1);
      if (close < 0) close = content.length;
      CALL_PAREN.lastIndex = close + 1;
      closeOpensCall = CALL_PAREN.test(content);
    }
    if (closeOpensCall) return true;
  }
  return false;
}
const SHARED_STORE_HINT = /(redis|upstash|@vercel\/kv|\bkv\.|memcach|dynamo|durable ?object|cloudflare|\.rpc\(|supabase|prisma|\bsql`|\bpool\.query|\bdb\.query)/i;

// A file the parser reports an error in (mostly Flow) has no tree to trust, and the bare scanner reads
// code after a template substitution, regex or JSX text as a comment (GitLab #3692). There, only a
// closed block comment or a `//` not after `:` is removed, and neither when it opens inside a one-line
// quoted string.
const COMMENT_OR_QUOTE = /\/\*|(?<!:)\/\/|(?<![\w$])["']/g;
const QUOTED_REST = { '"': /[^"\\\n]*(?:\\.[^"\\\n]*)*"/y, "'": /[^'\\\n]*(?:\\.[^'\\\n]*)*'/y };
const LINE_BREAK = /[\n\r\u2028\u2029]/g;

function commentsWithoutTree(content: string): { pos: number; end: number }[] {
  const found: { pos: number; end: number }[] = [];
  // Where a search for a closer has failed, so that no text is searched for one twice.
  const unclosed = { '"': 0, "'": 0 };
  let blocksCanClose = true;
  COMMENT_OR_QUOTE.lastIndex = 0;
  for (let open = COMMENT_OR_QUOTE.exec(content); open; open = COMMENT_OR_QUOTE.exec(content)) {
    const pos = open.index;
    const token = open[0] as "//" | "/*" | '"' | "'";
    if (token === "//") {
      LINE_BREAK.lastIndex = pos;
      const end = LINE_BREAK.exec(content)?.index ?? content.length;
      found.push({ pos, end });
      COMMENT_OR_QUOTE.lastIndex = end;
    } else if (token === "/*") {
      const close: number = blocksCanClose ? content.indexOf("*/", pos + 2) : -1;
      blocksCanClose = close >= 0;
      if (close < 0) continue;
      found.push({ pos, end: close + 2 });
      COMMENT_OR_QUOTE.lastIndex = close + 2;
    } else if (pos >= unclosed[token]) {
      const rest = QUOTED_REST[token];
      rest.lastIndex = pos + 1;
      if (rest.test(content)) COMMENT_OR_QUOTE.lastIndex = rest.lastIndex;
      else {
        const lineEnd = content.indexOf("\n", pos);
        unclosed[token] = lineEnd < 0 ? content.length : lineEnd;
      }
    }
  }
  return found;
}

// Comments are prose, not behaviour. In a file that parses cleanly their positions come from the tree
// (GitLab #3692): a `/*` or `//` inside a literal is code, and deleting from it hid what followed.
function stripComments({ path, content }: SourceFile): string {
  const sf = parse(path, content);
  let code = "";
  let from = 0;
  for (const comment of hasCleanTree(sf) ? sourceComments(sf) : commentsWithoutTree(content)) {
    code += content.slice(from, comment.pos);
    from = comment.end;
  }
  return code + content.slice(from);
}

function usesProcessLocalRateLimiter(file: SourceFile): boolean {
  if (!declaresProcessLocalStore(file.content) || SHARED_STORE_HINT.test(file.content)) return false;
  const code = stripComments(file);
  return RATE_LIMIT_IDENTIFIER.test(code) && ADMISSION_GATE.test(code);
}

// #576 — client-trust-boundary: a role/privilege decision made in CLIENT code, gating what the
// browser renders/navigates to or an action it takes. Client code is fully attacker-controlled — a
// role read from Web Storage (user-editable) or from a user object, compared to a privilege literal
// to open a gate, is bypassable by editing storage or the bundle. Framework-neutral: fires on any
// client source (a Vite/no-code SPA component or a Next "use client" component), which is why it
// lives in the file-walking grep layer rather than a Next-shaped semgrep rule. Review tier — a grep
// can't prove the same decision isn't ALSO re-enforced server-side/RLS.
const PRIV_LITERAL = `['"](?:admin|owner|staff|superadmin|super-admin)['"]`;
// A role read from tamperable Web Storage: localStorage.getItem('...role...'), or a .role/.userRole
// property on localStorage/sessionStorage.
const STORAGE_ROLE_READ = /(?:localStorage|sessionStorage)\s*\.\s*(?:getItem\s*\(\s*['"][^'"]*role[^'"]*['"]\s*\)|[\w$]*role\b)/i;
// A user/session/auth object's role field compared against a privilege literal (either operand order).
const USER_ROLE_COMPARE = new RegExp(`\\.(?:user_metadata\\.|app_metadata\\.)?role\\s*[=!]==?\\s*${PRIV_LITERAL}|${PRIV_LITERAL}\\s*[=!]==?\\s*[\\w.$]*\\.(?:user_metadata\\.|app_metadata\\.)?role`, "i");
// Browser-only navigation/render gating. Deliberately narrow (no generic JSX): a legitimate
// server-side role check — `if (profile.role !== 'admin') return new Response(403)` — must NOT match,
// so the .role branch requires one of these client-gate signals to co-occur.
const CLIENT_GATE = /\b(?:useNavigate|navigate\s*\(|router\s*\.\s*(?:push|replace)|useState|useEffect)\b|window\.location|return\s+null|<Navigate\b/;

// #1687: code Next runs only on the server is never "client code", whatever `return null` or a role
// compare it holds (a token-verify helper's `catch { return null }`; a proxy's 403). A "use client"
// directive always wins: such a module ships to the browser even from a route-looking path.
// The path shapes are Next's own conventions and are anchored: middleware/proxy at an app root
// (repo root, src/, apps|packages/<x>/[src/]), route.* only under a Next `app/` tree (not Remix's
// `app/routes/`), pages/api only as .ts/.js. The scan classifies one file at a time and has no
// project-framework fact, so a file that also shows an unmistakable browser signal (a React hook,
// navigation, window.location) stays a client file whatever its name: `return null` alone is the
// signal a server helper may legitimately contain, the others do not occur in server code.
const SERVER_ONLY_PATH = /^(?:(?:src|app)\/|(?:apps|packages)\/[^/]+\/(?:src\/)?)?(?:middleware|proxy)\.[cm]?[jt]s$|(?:^|\/)app\/(?!routes\/)(?:.+\/)?route\.[cm]?[jt]s$|(?:^|\/)pages\/api\/.+\.[cm]?[jt]s$/;
const BROWSER_ONLY_SIGNAL = /\b(?:useNavigate|navigate\s*\(|router\s*\.\s*(?:push|replace)|useState|useEffect|localStorage|sessionStorage)\b|window\.location|<Navigate\b/;

// Whether the file's first statement, past leading comments, is this directive. GitLab #4272: the pattern that skipped
// the comments let a block comment run past its own `*/`, and tried every split of a run of them. Each comment is read once.
const DIRECTIVES = { client: /['"]use client['"]/y, server: /['"]use server['"]/y };

function hasDirective(content: string, kind: keyof typeof DIRECTIVES): boolean {
  let at = 0;
  for (;;) {
    LEADING_SPACE.lastIndex = at;
    LEADING_SPACE.test(content);
    at = LEADING_SPACE.lastIndex;
    const block = content.startsWith("/*", at);
    if (!block && !content.startsWith("//", at)) break;
    const close = block ? content.indexOf("*/", at + 2) : content.indexOf("\n", at + 2);
    if (close < 0) return false;
    at = close + (block ? 2 : 1);
  }
  DIRECTIVES[kind].lastIndex = at;
  return DIRECTIVES[kind].test(content);
}
const SERVER_ONLY_IMPORT = /^[^\S\n\r\u2028\u2029]*import\s+['"]server-only['"]/m;

function runsOnlyOnServer(file: SourceFile): boolean {
  const { path, content } = file;
  if (hasDirective(content, "client") || BROWSER_ONLY_SIGNAL.test(stripComments(file))) return false;
  return SERVER_ONLY_PATH.test(path) || hasDirective(content, "server") || SERVER_ONLY_IMPORT.test(content);
}

// The server-only question parses the file, so it is asked only of a file that would otherwise report.
function isClientSideAuthz(file: SourceFile): boolean {
  const { content } = file;
  const gated =
    (STORAGE_ROLE_READ.test(content) && new RegExp(PRIV_LITERAL, "i").test(content)) || (USER_ROLE_COMPARE.test(content) && CLIENT_GATE.test(content));
  return gated && !runsOnlyOnServer(file);
}

// #135/#1366 — the Host header read, in the three forms the App Router and Express shapes use:
// `headers().get("host")`, `request.headers.get("x-forwarded-host")`, `req.headers["host"]` and
// `req.headers.host`.
const HOST_HEADER_READ_SRC = String.raw`(?:headers\s*\(\s*\)|(?:req|request)\s*\.\s*headers)\s*(?:\.\s*get\s*\(\s*['"]|\[\s*['"]|\.\s*)(?:x-forwarded-)?host\b`;
const HOST_HEADER_READ = new RegExp(HOST_HEADER_READ_SRC, "i");
const HOST_HEADER_BIND = new RegExp(String.raw`\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?[^;\n]*?` + HOST_HEADER_READ_SRC, "i");

// What makes this class rather than #984's header taint is the AUTHORITY POSITION: the header value
// becomes the host of an absolute URL (`//${host}` in a template, or `"https://" + host`). Reading
// the same header into a shell command (targets/calibration/pages/api/header-exec.js) or a DNS
// lookup is a different planted class and must not match here.
const urlAuthority = (expr: string): RegExp =>
  new RegExp(String.raw`(?:https?:)?//\$\{\s*` + expr + String.raw`\s*\}|['"](?:https?:)?//['"]\s*\+\s*` + expr, "i");

function buildsUrlFromHostHeader(file: SourceFile): boolean {
  // Every HOST_HEADER_READ names "host"; a file without it is not parsed.
  if (!/host/i.test(file.content)) return false;
  const code = stripComments(file);
  if (!HOST_HEADER_READ.test(code)) return false;
  if (urlAuthority(HOST_HEADER_READ_SRC).test(code)) return true;
  const bound = HOST_HEADER_BIND.exec(code);
  if (bound === null) return false;
  return urlAuthority((bound[1] as string).replace(/\$/g, String.raw`\$`)).test(code);
}

// #991 — allowlist-grant / multi-hop authz decision from untrusted input. Broadens the
// direct-equality client-priv-header check to the shape BenchProctor and real code use: a privileged
// branch reached via an allowlist MEMBERSHIP test on request-derived input, or a role/"granted"
// value echoed straight back into the response. Discriminated from the safe twin — a verified-session
// identity check (authzCheck / req.session) that denies by default (403/forbidden) — which is excluded.
const AUTHZ_REQ_SOURCE = /(req|request)\.(body|query|params|headers)\b/i;
// An array/Set literal listing a privilege value, so a membership hit grants a privilege.
const PRIV_ALLOWLIST = /(?:\[|new\s+Set\s*\(\s*\[)[^\]]*['"](?:admin|owner|root|superadmin|super-admin|superuser|staff|privileged|elevated)['"][^\]]*\]/i;
const MEMBERSHIP_TEST = /\.\s*(?:includes|has)\s*\(/;
// A privilege/access grant written into the response body.
const ROLE_GRANT_RESPONSE = /(?:res|response)\s*\.\s*(?:json|send)\s*\(\s*\{[^}]*(?:role\s*:\s*['"](?:admin|owner|root|superadmin|super-admin|superuser|staff)['"]|access\s*:\s*['"]granted['"])/i;
// Safe twin: a verified-session identity decision that denies by default.
const VERIFIED_SESSION_GUARD = /(req|request)\.session|\bauthzCheck\s*\(|\bsession\.user\b/i;
const DENY_DEFAULT = /status\s*\(\s*40[13]\s*\)|['"](?:forbidden|unauthorized)['"]/i;

function hasAllowlistGrant(content: string): boolean {
  if (!AUTHZ_REQ_SOURCE.test(content)) return false;
  const grant = (PRIV_ALLOWLIST.test(content) && MEMBERSHIP_TEST.test(content)) || ROLE_GRANT_RESPONSE.test(content);
  if (!grant) return false;
  if (VERIFIED_SESSION_GUARD.test(content) && DENY_DEFAULT.test(content)) return false;
  return true;
}

// B14 (#71): app-logic heuristics — all "review" tier (a grep can't prove the missing check
// isn't enforced elsewhere, only that its shape is absent here). See
// docs/design/corpus-roadmap-to-100.md §3f and GROUND-TRUTH.md §B14.
const B14_CHECKS: { id: string; title: string; taxonomy: string; category: string; impact: string; fix: string; test: (f: SourceFile) => boolean }[] = [
  {
    id: "client-priv-header",
    title: "authorization decision made from client-controlled input",
    taxonomy: "Authz decision from client-controlled input",
    category: "Broken access control",
    impact: "A client can set the header/body/query value themselves and grant the privilege.",
    fix: "Derive the role from the verified session (e.g. supabase.auth.getUser().app_metadata), never from the request.",
    // A privilege literal (admin/owner/…) compared directly against a req header/body/query value.
    test: (f) => /(req|request)\.(headers\s*\[[^\]]+\]|(body|query)\.\w+)\s*={2,3}\s*['"](admin|superadmin|super-admin|owner|root|staff)['"]/i.test(f.content),
  },
  {
    // #991 — the allowlist-grant / multi-hop variant of the same class: the privilege is granted by
    // an allowlist membership test on request-derived input (or echoed back as a role/"granted"
    // response), rather than a direct `=== 'admin'` comparison. Same taxonomy/class as above.
    id: "client-authz-allowlist-grant",
    title: "authorization decision made from client-controlled input (allowlist grant)",
    taxonomy: "Authz decision from client-controlled input",
    category: "Broken access control",
    impact: "A client can supply a value that passes the allowlist (or drives the granted role), so the privileged branch runs on attacker-controlled input.",
    fix: "Derive the role/permission from the verified session and deny by default; never grant a privilege from a request-derived value passing an allowlist check.",
    test: (f) => hasAllowlistGrant(f.content),
  },
  {
    id: "client-payment-amount",
    title: "payment amount taken directly from the request",
    taxonomy: "Client-supplied payment amount trusted by server",
    category: "Business logic",
    impact: "A client can set the charge amount themselves and pay an arbitrary (or zero) price.",
    fix: "Recompute the amount server-side from the trusted DB price; the request should only name the product/quantity.",
    test: (f) => /\bamount\w*\s*:\s*(req|request)\.(body|query|params)\b/i.test(f.content),
  },
  {
    id: "sensitive-console-log",
    title: "a password/secret/token is written to the console",
    taxonomy: "Sensitive value logged to console",
    category: "Sensitive data exposure",
    impact: "The credential persists in log aggregation, CI output, and crash dumps.",
    fix: "Log only non-sensitive identifiers and the outcome; never the credential itself.",
    test: (f) => /console\.(log|error|info|warn|debug)\s*\([^)]*\b(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|client[_-]?secret|credentials?)\b/i.test(f.content),
  },
  {
    // #576 — client-side authorization decision (Web Storage role or a user-object role gating the UI).
    id: "client-side-authz",
    title: "authorization decision enforced in client code (bypassable)",
    taxonomy: "Client-side authorization decision",
    category: "Broken access control",
    impact: "The role/privilege check runs in the browser, where the user controls Web Storage and the JS bundle — they can flip the gate open (edit storage, patch the bundle) and reach the privileged view/action. Any data the gate is supposed to protect is already in the client.",
    fix: "Enforce the privileged read/action server-side: an RLS policy, or a server route that re-derives the role from the verified session. Treat any client-side role as display-only, never as the gate.",
    test: isClientSideAuthz,
  },
  {
    // #135/#1366 — Host-header-trusted-in-URL-construction. Was recorded as "no mechanical rule …
    // needs taint-from-Host-into-URL reasoning" and carried as one of three permanent review-tier
    // recall misses; re-tested 2026-07-31 and the shape is a LOCAL, single-file dataflow fact.
    id: "host-header-url",
    title: "an absolute URL is built from the request's Host / X-Forwarded-Host header",
    taxonomy: "Host header trusted in URL construction",
    category: "Broken access control",
    impact:
      "Both Host and X-Forwarded-Host are set by the caller, and most proxies forward them untouched, so an attacker who triggers a password-reset/verification mail gets the victim's real token delivered inside a link pointing at a domain they control.",
    fix: "Build absolute links from a fixed deploy-time origin (an env var), or validate the incoming host against an allowlist before it reaches the URL.",
    test: buildsUrlFromHostHeader,
  },
];

const UPLOAD_SINK = /storage\s*\.\s*from\s*\([^)]*\)\s*\.\s*upload\s*\(/;
const UPLOAD_LIMIT_HINT = /content-?length|max[_-]?size|file[_-]?size|\.size\b|allowed[_-]?(types|mime)|mimetype|content-?type\s*[:=]|accept\s*:/i;
const WEBHOOK_PATH = /webhook/i;
const WEBHOOK_PRIVILEGED_WRITE = /\.(insert|update|delete|upsert|rpc)\s*\(|admin\.from|supabaseAdmin/i;
const WEBHOOK_SIG_HINT = /createHmac|constructEvent|timingSafeEqual|verif\w*Signature|x-signature|stripe-signature|hub-signature|svix|webhook[_-]?secret/i;

function leftoverWebhookPath(path: string): boolean {
  return ROUTE_FILE.test(path) && WEBHOOK_PATH.test(path);
}

export function leftoverWebhookFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => leftoverWebhookPath(file.path));
}

function leftoverUnscopedDmlPath(path: string): boolean {
  return ROUTE_FILE.test(path);
}

export function leftoverUnscopedDmlFiles(files: readonly SourceInput[]): SourceInput[] {
  return files.filter((file) => leftoverUnscopedDmlPath(file.path));
}

// #353 UPDATE-UNSCOPED: a raw UPDATE/DELETE SQL string with no WHERE clause, handed to a raw-SQL
// sink (`.query(`/`.execute(`/`.unsafe(`/`.raw(`) in a route handler. The SQL either scopes the
// write with a WHERE or it does not — a textual fact, like USING (true) (#333). The benign sibling
// adds `WHERE id = $2`. Review tier: a deliberate whole-table reset/backfill in a route is
// legitimate, so a grep can't prove intent — discriminator is the missing WHERE, FP shape the admin
// reset. Captures ONLY the string literal argument to the sink (not surrounding comments), so a
// nearby comment that says "WHERE" can't mask an actually-unscoped statement.
const SQL_SINK_ARG = /\.\s*(?:query|execute|unsafe|raw)\s*\(\s*(["'`])((?:(?!\1)[\s\S])*?)\1/gi;
const DML_STATEMENT = /^\s*(?:update\s+\S[\s\S]*?\bset\b|delete\s+from\b)/i;

// #354 P-MW-MATCHER-EXCLUDES-API: an exported Next.js middleware `config.matcher` whose
// negative-lookahead excludes `/api`, so the middleware (the app's auth layer) never runs for API
// routes. The benign sibling's matcher lists no `api` token in its lookahead. Review tier: excluding
// /api is correct when the API routes guard themselves — the discriminator is the api-in-lookahead
// contradiction with middleware presented as the gate, the FP shape is a self-guarded API surface.
const MW_MATCHER_EXCLUDES_API = /matcher\s*:\s*[\s\S]{0,200}?\(\?![^)]*\bapi\b/;

// #354 P-DRAFTMODE-NO-SECRET: `draftMode().enable()` reachable with no preceding secret/token
// comparison in the handler — any caller flips on preview mode. The benign sibling compares
// req.query.secret against process.env.*SECRET first. Review tier, shallow intra-file: a grep sees
// the enable call and the absence of a secret gate in THIS file, not a gate in a wrapper it can't
// see — discriminator is enable-without-secret, FP shape is an out-of-file guard.
const DRAFTMODE_ENABLE = /draftMode\s*\(\s*\)\s*\.\s*enable\s*\(/;
const DRAFTMODE_SECRET_HINT = /process\.env\.\w*(SECRET|TOKEN)|(req|request)\.(query|body|headers)[\s\S]{0,60}?secret|secret[\s\S]{0,20}?(===|!==|==|!=)/i;

function hasUnscopedDml(content: string): boolean {
  for (const m of content.matchAll(SQL_SINK_ARG)) {
    const sql = m[2] ?? "";
    if (DML_STATEMENT.test(sql) && !/\bwhere\b/i.test(sql)) return true;
  }
  return false;
}

export const LEFTOVER_AUTH_PATH_SCOPE_CLASSES: readonly PathScopedClass[] = [
  {
    rowId: "M1-PATHSCOPE-LEFTOVER-SENSITIVE-ROUTE-00",
    detector: "leftover-auth",
    classId: "Unauthenticated debug/admin route",
    ownerFile: "src/scan/leftover-auth.ts",
    selectorSymbol: "leftoverSensitiveRouteFiles",
    inventory: "source-files",
    convention: "route modules under a `debug`, `seed`, `admin`, or `api/dev` path segment",
    select: leftoverSensitiveRouteFiles,
    classes: "an unauthenticated sensitive debug, seed, admin, or development route",
  },
  {
    rowId: "M1-PATHSCOPE-LEFTOVER-AUTH-RATE-LIMIT-00",
    detector: "leftover-auth",
    classId: "Missing rate limit on auth endpoint",
    ownerFile: "src/scan/leftover-auth.ts",
    selectorSymbol: "leftoverAuthRateLimitFiles",
    inventory: "source-files",
    convention: "route modules under login, signup, OTP, or password-reset path segments",
    select: leftoverAuthRateLimitFiles,
    classes: "an authentication endpoint missing a rate limiter",
  },
  {
    rowId: "M1-PATHSCOPE-LEFTOVER-WEBHOOK-00",
    detector: "leftover-auth",
    classId: "Inbound webhook with no signature verification",
    ownerFile: "src/scan/leftover-auth.ts",
    selectorSymbol: "leftoverWebhookFiles",
    inventory: "source-files",
    convention: "route modules whose path contains `webhook`",
    select: leftoverWebhookFiles,
    classes: "an inbound privileged webhook with no signature verification",
  },
  {
    rowId: "M1-PATHSCOPE-LEFTOVER-UNSCOPED-DML-00",
    detector: "leftover-auth",
    classId: "Unscoped service-role UPDATE/DELETE (no WHERE)",
    ownerFile: "src/scan/leftover-auth.ts",
    selectorSymbol: "leftoverUnscopedDmlFiles",
    inventory: "source-files",
    convention: "Next route modules and Pages Router API modules",
    select: leftoverUnscopedDmlFiles,
    classes: "a raw UPDATE or DELETE without a WHERE clause in a request route",
  },
];

function slug(path: string): string {
  return path.replace(/[^a-zA-Z0-9]+/g, "-").replace(/^-|-$/g, "");
}

export function classifyLeftoverAuth(file: SourceFile, authModule: AuthModuleCheck = specifierOnly, reads?: UnverifiedSessionReads): Finding[] {
  const findings: Finding[] = [];
  for (const p of GREP_PATTERNS) {
    if (p.regex.test(file.content)) {
      findings.push(
        mechanicalFinding({
          id: `AUTH-${p.id}-${slug(file.path)}`,
          title: p.title,
          severity: "Medium",
          category: "Leftover auth",
          taxonomy: "Leftover-auth grep",
          location: file.path,
          evidence: `Pattern "${p.id}" matched in ${file.path}.`,
          impact: "May be a development-time auth bypass left in place; confirm it isn't reachable in production.",
          fix: "Remove the stub/bypass, or confirm and document why it's intentional (test fixture, dev-only branch).",
          precisionTier: "review",
        }),
      );
    }
  }
  const guardGap = leftoverSensitiveRoutePath(file.path) && !hasAuthHint(file, reads) ? serviceGuardGap(file.path, file.content, authModule) : undefined;
  if (guardGap !== undefined) {
    const sf = reads?.source(file.path);
    const unverified = reads && sf ? reads.note(file.path, sf) || (file.content.includes("createServerClient") ? reads.unread(file.path, sf) : "") : "";
    findings.push(
      mechanicalFinding({
        id: `AUTH-sensitive-route-${slug(file.path)}`,
        title: `${file.path} looks like a debug/seed/admin/dev route with no auth-call hint`,
        severity: "High",
        category: "Leftover auth",
        taxonomy: "Unauthenticated debug/admin route",
        location: file.path,
        evidence: `Route path matches /debug|seed|admin|api\\/dev/ and no auth-check call pattern was found in the file.${unverified}${guardGap === "" ? "" : ` A call named like an auth guard was not counted (GitLab #1805): ${guardGap}.`}`,
        impact: "If genuinely unauthenticated, this route is reachable by anyone who finds the path.",
        fix: "Add an auth/role check, or remove the route before shipping.",
        precisionTier: "review",
      }),
    );
  }
  if (leftoverAuthRateLimitPath(file.path) && !RATE_LIMIT_HINT.test(file.content)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-no-rate-limit-${slug(file.path)}`,
        title: `${file.path} looks like a login/signup/OTP/reset route with no rate-limiter hint`,
        severity: "Medium",
        category: "Leftover auth",
        taxonomy: "Missing rate limit on auth endpoint",
        location: file.path,
        evidence: `Route path matches /login|signup|otp|reset-password/ and no rate-limiter call pattern was found in the file.`,
        impact: "An attacker can brute-force credentials/OTP codes with unlimited attempts.",
        fix: "Add a rate limiter (e.g. Upstash Ratelimit, a token-bucket middleware) in front of this route.",
        precisionTier: "review",
      }),
    );
  }
  if (usesProcessLocalRateLimiter(file)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-inmemory-rate-limit-${slug(file.path)}`,
        title: `${file.path} rate-limits with process-local state, which does not limit on a serverless host`,
        severity: "Medium",
        category: "Leftover auth",
        taxonomy: "In-memory rate limiter (per-instance, resets on cold start)",
        location: file.path,
        evidence: `Rate-limit intent plus a module-scope Map/Set/object counter store, and no shared-store (Redis/KV/DB) hint anywhere in ${file.path}.`,
        impact:
          "Each serverless instance keeps its own counter and every cold start resets it, so the real budget is the limit times the number of live instances — and an attacker who paces requests never hits it at all.",
        fix: "Move the counter to a store shared across instances (Redis/Upstash, Vercel KV, or a database row with an atomic increment).",
        precisionTier: "review",
      }),
    );
  }
  for (const c of B14_CHECKS) {
    if (c.test(file)) {
      findings.push(
        mechanicalFinding({
          id: `AUTH-${c.id}-${slug(file.path)}`,
          title: `${file.path} — ${c.title}`,
          severity: "High",
          category: c.category,
          taxonomy: c.taxonomy,
          location: file.path,
          evidence: `Heuristic "${c.id}" matched in ${file.path}.`,
          impact: c.impact,
          fix: c.fix,
          precisionTier: "review",
        }),
      );
    }
  }
  // Upload sink with no size/MIME limit in the same file.
  if (UPLOAD_SINK.test(file.content) && !UPLOAD_LIMIT_HINT.test(file.content)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-upload-no-limit-${slug(file.path)}`,
        title: `${file.path} writes an upload to storage with no size/MIME limit`,
        severity: "High",
        category: "Broken access control",
        taxonomy: "Upload to storage with no size/MIME limit",
        location: file.path,
        evidence: `Heuristic "upload-no-limit" matched a storage .upload() with no content-length/MIME guard in ${file.path}.`,
        impact: "An attacker can store arbitrarily large or executable content, or exhaust the storage quota.",
        fix: "Enforce a content-length cap and a MIME allowlist before the storage write.",
        precisionTier: "review",
      }),
    );
  }
  // Inbound webhook route doing a privileged write with no signature-verification hint.
  if (leftoverWebhookPath(file.path) && WEBHOOK_PRIVILEGED_WRITE.test(file.content) && !WEBHOOK_SIG_HINT.test(file.content)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-webhook-no-sig-${slug(file.path)}`,
        title: `${file.path} is an inbound webhook doing a privileged write with no signature verification`,
        severity: "High",
        category: "Broken access control",
        taxonomy: "Inbound webhook with no signature verification",
        location: file.path,
        evidence: `Heuristic "webhook-no-sig" matched a webhook-path route with a privileged write and no HMAC/signature check in ${file.path}.`,
        impact: "Anyone who finds the URL can forge events and drive the privileged side effect.",
        fix: "Verify the provider signature (HMAC / constructEvent) against a shared secret before any write.",
        precisionTier: "review",
      }),
    );
  }
  // #353 — raw UPDATE/DELETE with no WHERE, on a raw-SQL sink in a route handler.
  if (leftoverUnscopedDmlPath(file.path) && hasUnscopedDml(file.content)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-unscoped-write-${slug(file.path)}`,
        title: `${file.path} runs a raw UPDATE/DELETE with no WHERE clause`,
        severity: "High",
        category: "Broken access control",
        taxonomy: "Unscoped service-role UPDATE/DELETE (no WHERE)",
        location: file.path,
        evidence: `Heuristic "unscoped-write" matched a raw-SQL UPDATE/DELETE string literal with no WHERE clause passed to a .query()/.execute() sink in ${file.path}.`,
        impact: "The write hits every row in the table (every tenant), not just the caller's — a single request rewrites or deletes all rows.",
        fix: "Scope the statement with a WHERE clause parameterised on the authenticated caller's id/tenant (e.g. `WHERE id = $2`).",
        precisionTier: "review",
      }),
    );
  }
  // #354 — Next.js middleware matcher whose lookahead excludes /api routes.
  if (MW_MATCHER_EXCLUDES_API.test(file.content)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-mw-matcher-excludes-api-${slug(file.path)}`,
        title: `${file.path} — middleware matcher excludes /api routes`,
        severity: "High",
        category: "Broken access control",
        taxonomy: "Middleware matcher excludes /api routes",
        location: file.path,
        evidence: `Heuristic "mw-matcher-excludes-api" matched an exported config.matcher whose negative-lookahead excludes paths beginning with "api" in ${file.path}.`,
        impact: "Every /api/* route is exempt from this middleware, so any auth/gate it enforces never runs for API routes — they are reachable directly.",
        fix: "Remove `api` from the matcher's exclusion lookahead, or confirm every API route enforces its own auth independently of the middleware.",
        precisionTier: "review",
      }),
    );
  }
  // #354 — draftMode().enable() reachable with no secret/token comparison in the same file.
  if (DRAFTMODE_ENABLE.test(file.content) && !DRAFTMODE_SECRET_HINT.test(file.content)) {
    findings.push(
      mechanicalFinding({
        id: `AUTH-draftmode-no-secret-${slug(file.path)}`,
        title: `${file.path} — draftMode().enable() with no secret check`,
        severity: "Medium",
        category: "Broken access control",
        taxonomy: "draftMode().enable() reachable with no secret",
        location: file.path,
        evidence: `Heuristic "draftmode-no-secret" matched a draftMode().enable() call with no secret/token comparison (process.env.*SECRET / req.*.secret) anywhere in ${file.path}.`,
        impact: "Any caller can flip on Next.js Draft/Preview mode and read unpublished/draft content on every page that honours it.",
        fix: "Compare a shared secret (e.g. req.query.secret against process.env.PREVIEW_SECRET) and return 401 before calling draftMode().enable().",
        precisionTier: "review",
      }),
    );
  }
  return findings;
}

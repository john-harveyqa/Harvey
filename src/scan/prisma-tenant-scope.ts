// #760 (part of #756) PRISMA-TENANT-SCOPE — the Prisma-idiom of the cross-tenant BOLA class the
// pg/Supabase detectors (src/scan/bola-owner.ts, src/scan/job-tenant-scope.ts) already catch. A
// Prisma app has NO database-level tenant enforcement — it lost the RLS safety net — so a query
// filtered ONLY by a primary key (`prisma.<model>.<verb>({ where: { id } })`) with no tenant/owner
// column reads or mutates whichever tenant owns that id: any authenticated user who substitutes
// another tenant's id gets that tenant's row. This is the exact shape that made proposit Critical
// (a service-role/ORM query with no organisation scope) and is endemic in Prisma-on-Next SaaS.
//
// Gates — each a deliberate precision boundary (boxyhq, a real Prisma app, had zero RLS-detector
// false positives; keep it that way):
//   - the call must be the Prisma model-delegate shape `<client>.<model>.<verb>(<object>)`, where
//     the client segment is named like a Prisma client (`prisma`/`db`/`tx`/`client`, bare or as
//     `this.prisma`/`ctx.prisma`) — a Drizzle `db.query.users.findFirst` or a Supabase
//     `.from(...).update().eq(...)` chain does not match this shape;
//   - the verb reads or mutates a specific row by filter (`update`/`updateMany`/`delete`/
//     `deleteMany`/`findUnique`/`findUniqueOrThrow`/`findFirst`/`findFirstOrThrow`) — `create`
//     names the tenant in its payload, `findMany` with no `where` is a different (list-all) class;
//   - the `where` object filters by a primary key (`id`) yet carries NO tenant/owner column
//     ANYWHERE in it (recursively, so a relational or `AND`/`OR`-nested scope clears the finding).
// Review tier, never free-count: the AST proves the where clause carries no tenant column, not that
// an ownership check in a wrapper/middleware it can't see is absent.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { collectPathAliases, resolveImport, type PathAlias } from "../detectors/app-router.js";
import { loc, parse, type SourceInput } from "../detectors/common.js";
import { mechanicalFinding } from "./common.js";
import { requestTaintIn, taintOf } from "./request-taint.js";
import { TENANT_SCOPE_COLUMN } from "./scope-vocabulary.js";
import { leftOutOfQueryScan } from "./shipping-path.js";

// Shared with the Drizzle idiom of this same cross-tenant BOLA class (#901,
// src/scan/drizzle-tenant-scope.ts): the source-extension gate, the tenant/owner column vocabulary,
// and the path filter (leftOutOfQueryScan, ./shipping-path.ts) are the same question asked of a different query shape, so the
// two detectors stay in lockstep by importing these rather than drifting apart.
export const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs)$/;

// The read/write verbs whose filter, if unscoped, selects WHOSE row comes back or is mutated.
// `create`/`createMany` name the tenant in the payload; `findMany`/`count` are the list-all class.
const SCOPED_VERBS = new Set([
  "update",
  "updateMany",
  "delete",
  "deleteMany",
  "findUnique",
  "findUniqueOrThrow",
  "findFirst",
  "findFirstOrThrow",
]);

// A Prisma client binding, by conventional name — bare (`prisma.user…`, `db.user…`) or as a
// property (`this.prisma.user…`, `ctx.prisma.user…`, `ctx.db.user…`). The `.model.verb({ where })`
// shape below is already Prisma-specific; this name gate keeps a same-shaped call on some other
// object (a plain data holder) from matching.
const CLIENT_NAME = /^(prisma|prismaclient|db|tx|client)$/i;

// The tenant/owner scoping column vocabulary moved, unchanged, to ./scope-vocabulary.ts (#1444) so
// the M4 diverged-clone pass can share it; re-exported here for this module's existing importers.
export { TENANT_SCOPE_COLUMN };

function propertyKeyName(prop: ts.ObjectLiteralElementLike): string | undefined {
  if ((ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) && prop.name) {
    if (ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name)) return prop.name.text;
  }
  return undefined;
}

// Any key ANYWHERE in the where object (descending through nested objects and `AND`/`OR` arrays)
// that names a tenant/owner column. Recursion fails SAFE toward silence: a scope nested under a
// relation or a boolean combinator still clears the finding.
function hasTenantScopeKey(node: ts.Node): boolean {
  let found = false;
  const visit = (n: ts.Node) => {
    if (found) return;
    if (ts.isObjectLiteralExpression(n)) {
      for (const prop of n.properties) {
        const key = propertyKeyName(prop);
        if (key && TENANT_SCOPE_COLUMN.test(key)) {
          found = true;
          return;
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

function hasIdKey(where: ts.ObjectLiteralExpression): boolean {
  return where.properties.some((p) => propertyKeyName(p) === "id");
}

function unwrap(expr: ts.Expression): ts.Expression {
  let e = expr;
  while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isAwaitExpression(e) || ts.isSatisfiesExpression(e)) e = e.expression;
  return e;
}

// A property or binding-pattern key, or an element-access argument, as a path segment. A computed
// key is "*", which every path comparison below treats as matching any member.
const ANY = "*";
function keyText(name: ts.PropertyName | ts.BindingName): string {
  return ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name) || ts.isPrivateIdentifier(name) ? name.text : ANY;
}
const literalKey = (e: ts.Expression): string => (ts.isStringLiteralLike(e) || ts.isNumericLiteral(e) ? e.text : ANY);

// The same-function `const`/`let` initializer an identifier was bound to (`const userId = ...` or
// `const { id } = session.user`), or undefined when the binding is a parameter or declared elsewhere.
// `path` is the member the pattern picks out of the initializer (`["id"]` above), which the write
// check of GitLab #1984 needs; which initializer is chosen is unchanged.
function bindingSource(name: ts.Identifier): { init: ts.Expression; path: string[] } | undefined {
  for (let scope: ts.Node | undefined = name.parent; scope && !ts.isSourceFile(scope); scope = scope.parent) {
    if (!ts.isBlock(scope)) continue;
    for (const statement of scope.statements) {
      if (statement.getStart() >= name.getStart() || !ts.isVariableStatement(statement)) continue;
      for (const decl of statement.declarationList.declarations) {
        if (!decl.initializer) continue;
        if (ts.isIdentifier(decl.name) && decl.name.text === name.text) return { init: decl.initializer, path: [] };
        if (ts.isObjectBindingPattern(decl.name)) {
          const el = decl.name.elements.find((e) => ts.isIdentifier(e.name) && e.name.text === name.text);
          if (el) return { init: decl.initializer, path: el.dotDotDotToken ? [] : [keyText(el.propertyName ?? el.name)] };
        }
      }
    }
  }
  return undefined;
}

// #1714: a value read off the caller's session (`ctx.session.user.id`, `session.user.id`,
// `req.session.userId`), directly or through same-function bindings. A user row selected by that id
// is the caller's own, so it needs no further tenant scope. Judged by the access chain's ROOT, never by
// a name merely containing "session" (fix round of GitLab #1714): `req.body.sessionUserId` and
// `lookupSessionUser(req.query.id)` are request values. The root is a session binding (`session`,
// `authSession`, a parameter or a same-function binding whose initializer is session-derived), a
// context or request object read through its `.session` member, or a `get…Session(...)`/`auth()` call
// given no request value. Any request bag on the chain (body, query, params, input, …) refuses it.
//
// GitLab #1984 adds one refusal and nothing else: a binding on the way is trusted only when every
// write to it, or to a member on the path the value is read through, itself passes this rule
// (FileAnalysis.writesKeep). Which roots are trusted in the first place is unchanged; trusting a
// parameter or callee by its name is the separate class of GitLab #2029.
const REQUEST_BAG = /^(body|query|params|input|searchParams|headers|cookies|nextUrl|url)$/i;
const SESSION_ROOT = /^(session|\w+Session)$/;
const CONTEXT_ROOT = /^(ctx|context|req|request|event|locals)$/;
const SESSION_CALL = /^(get\w*Session|auth)$/;

function accessChain(expr: ts.Expression): { root: ts.Expression; members: string[] } {
  const members: string[] = [];
  let e = unwrap(expr);
  for (;;) {
    if (ts.isPropertyAccessExpression(e)) {
      members.unshift(e.name.text);
      e = unwrap(e.expression);
    } else if (ts.isElementAccessExpression(e) && ts.isStringLiteralLike(e.argumentExpression)) {
      members.unshift(e.argumentExpression.text);
      e = unwrap(e.expression);
    } else return { root: e, members };
  }
}

function readsRequest(expr: ts.Expression): boolean {
  let found = false;
  const visit = (n: ts.Node): void => {
    if (found) return;
    if (ts.isPropertyAccessExpression(n) && REQUEST_BAG.test(n.name.text)) found = true;
    else if (ts.isIdentifier(n) && /^(req|request|input)$/.test(n.text)) found = true;
    else ts.forEachChild(n, visit);
  };
  visit(expr);
  return found;
}

// `suffix` is the path the caller reads below `expr` (empty at the query); it only widens the path
// the write check compares writes against.
function sessionDerived(expr: ts.Expression, analysis: FileAnalysis, depth = 0, suffix: readonly string[] = []): boolean {
  const { root, members } = accessChain(expr);
  if (members.some((m) => REQUEST_BAG.test(m))) return false;
  if (ts.isIdentifier(root)) {
    const path = [...members, ...suffix];
    if (!analysis.writesKeep(root, path)) return false;
    const source = depth < 4 ? bindingSource(root) : undefined;
    if (source !== undefined) return sessionDerived(source.init, analysis, depth + 1, [...source.path, ...path]);
    if (SESSION_ROOT.test(root.text)) return true;
    return CONTEXT_ROOT.test(root.text) && /^session$/i.test(members[0] ?? "");
  }
  if (ts.isCallExpression(root)) {
    const callee = unwrap(root.expression);
    return ts.isIdentifier(callee) && SESSION_CALL.test(callee.text) && !root.arguments.some(readsRequest);
  }
  return false;
}

// ------------------------------------------------------------------------------------------------
// GitLab #1984 / #2005: the writes a binding receives, resolved by JavaScript scope.
//
// A "place" is a declared binding plus a member path. A write changes the value read at (binding,
// path) when it assigns the binding itself or a member on that path (a read through
// `session.user.id` is changed by a write to `session`, `session.user` or `session.user.id`),
// directly or through an ALIAS: another binding that holds the same object, made by
// `const u = session.user`, `const { user } = session`, `const h = { s: session }`, `x = session`, or
// `for (const s of sessions)`. Rebinding an alias (`u = {…}`) does not change its source; writing a
// member through it (`u.id = …`) does. The writes recognised are: `=` and every compound assignment
// (`||=`, `??=`, `&&=`, `+=`, …), `++`/`--`, `delete`, a destructuring-assignment target, a
// `for…of`/`for…in` target, a mutating method call on it (MUTATING_METHODS), and the first argument
// of Object.assign / Object.defineProperty / Reflect.set and their siblings. Writes inside nested
// functions and closures count; a write to a shadowing inner binding of the same name does not
// (references are resolved through the scopes that declare them). A write to an unrelated member
// (`session.user.name` while `session.user.id` is read) does not count.
//
// Handing the binding to any other call as an argument (`switchOrg(session, …)`, 257-R4-1) counts as
// a write of every member below what was handed over: the callee may set `session.user.orgId`. It
// also reports correct code that only reads what it is handed (`audit(session)`). MEASURED
// 2026-11-19 over the 17-target census: it moved no row on any target, the condition GitLab #2002's
// phase-2 brief set for keeping it. An object literal HOLDING the binding handed to a call
// (`check({ session: ctx.session })`) is not counted: counting it moved one correct Langfuse row
// (organizationRouter.ts:136), so that shape stays a residual under GitLab #1984.
//
// Cost: one scope-resolving pass per file, built only when a candidate row needs it; per binding,
// one classification of its references and one memo per (binding, path); recursion through
// bindings uses an in-progress set, so a cycle of bindings written from each other ends. `steps`
// counts every unit of that work (FileAnalysis.step). The memo does not bound the total: a group of
// bindings assigned from each other is re-walked along every simple path (274-S1-1), so the walks
// of one file stop after WRITE_WALK_BUDGET steps. From then on every answer the file still needs is
// the one that reports (writesKeep false, requestData true), and each row reported on such an
// answer says so in its evidence (BUDGET_NOTE).
// ------------------------------------------------------------------------------------------------

type Decl = ts.Identifier | string;

interface Write {
  path: string[];
  // The value written, read at `valuePath` (a destructuring target picks a member of it). A write
  // that has no single value this check can judge (`++`, `delete`, a mutating method) has none and
  // never keeps a trusted binding trusted.
  value?: ts.Expression;
  valuePath: string[];
}

// (decl, aliasPath ++ R) is the same object as (owner, ownerPath ++ R) for every R.
interface Alias {
  decl: Decl;
  aliasPath: string[];
  ownerPath: string[];
}

const MUTATING_METHODS = new Set(["push", "unshift", "splice", "fill", "copyWithin", "sort", "reverse"]);
const COLLECTION_WRITE = /^(?:set|add|delete|clear)$/;
const OBJECT_WRITERS = new Set(["Object.assign", "Object.defineProperty", "Object.defineProperties", "Object.setPrototypeOf", "Reflect.set", "Reflect.defineProperty", "Reflect.deleteProperty", "Reflect.setPrototypeOf"]);
// Recursion through bindings deeper than this leaves the walk undecided, and an undecided walk
// reports: writesKeep is false and requestData is true (a refusal; no measured code comes near it).
const MAX_BINDING_DEPTH = 64;
// The steps one file's write walks may take (274-S1-1). MEASURED 2026-11-20: the most any file took
// is 47 over the 17 census targets (Langfuse inviteOrganizationMember.ts) and 129 over the committed
// tenant-identity table (P2-2005-alias-depth-63); this is over 700 times the larger. A step costs up
// to about a microsecond (a clique of 8 bindings: 800,623 steps in 0.9 s with no budget), so
// spending it takes at most about a tenth of a second per file.
const WRITE_WALK_BUDGET = 100_000;
const BUDGET_NOTE = ` The check of the writes to the values this row's verdict reads stopped at its work budget for this file (${WRITE_WALK_BUDGET.toLocaleString("en-US")} steps) before it finished, so the row is reported without it: a refusal, neither a cleared row nor a measured defect.`;

const segmentMatches = (a: string, b: string): boolean => a === b || a === ANY || b === ANY;
function startsWithPath(path: readonly string[], prefix: readonly string[]): boolean {
  return prefix.length <= path.length && prefix.every((p, i) => segmentMatches(p, path[i]!));
}

const isFunctionScope = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n) || ts.isConstructorDeclaration(n) || ts.isGetAccessorDeclaration(n) || ts.isSetAccessorDeclaration(n);

function bindingIdentifiers(name: ts.BindingName, out: ts.Identifier[]): void {
  if (ts.isIdentifier(name)) out.push(name);
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindingIdentifiers(el.name, out);
}

// `var` declarations hoisted to the function (or file) that contains them.
function hoistedVars(body: ts.Node, out: ts.Identifier[]): void {
  const visit = (n: ts.Node): void => {
    if (isFunctionScope(n) || ts.isClassLike(n)) return;
    if (ts.isVariableDeclarationList(n) && (n.flags & ts.NodeFlags.BlockScoped) === 0) for (const d of n.declarations) bindingIdentifiers(d.name, out);
    ts.forEachChild(n, visit);
  };
  ts.forEachChild(body, visit);
}

function blockDeclarations(statements: readonly ts.Statement[], out: ts.Identifier[]): void {
  for (const s of statements) {
    if (ts.isVariableStatement(s) && (s.declarationList.flags & ts.NodeFlags.BlockScoped) !== 0) for (const d of s.declarationList.declarations) bindingIdentifiers(d.name, out);
    else if ((ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s) || ts.isEnumDeclaration(s)) && s.name) out.push(s.name);
    else if (ts.isImportDeclaration(s) && s.importClause) {
      const c = s.importClause;
      if (c.name) out.push(c.name);
      if (c.namedBindings && ts.isNamespaceImport(c.namedBindings)) out.push(c.namedBindings.name);
      if (c.namedBindings && ts.isNamedImports(c.namedBindings)) for (const el of c.namedBindings.elements) out.push(el.name);
    }
  }
}

// The bindings a node introduces when it is a scope, or undefined when it is not one.
function scopeDeclarations(n: ts.Node): ts.Identifier[] | undefined {
  const out: ts.Identifier[] = [];
  if (ts.isSourceFile(n)) {
    hoistedVars(n, out);
    blockDeclarations(n.statements, out);
  } else if (isFunctionScope(n)) {
    if (ts.isFunctionExpression(n) && n.name) out.push(n.name);
    for (const p of n.parameters) bindingIdentifiers(p.name, out);
    if (n.body) hoistedVars(n.body, out);
  } else if (ts.isBlock(n) || ts.isModuleBlock(n)) {
    blockDeclarations(n.statements, out);
  } else if (ts.isCaseBlock(n)) {
    for (const clause of n.clauses) blockDeclarations(clause.statements, out);
  } else if ((ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n)) && n.initializer && ts.isVariableDeclarationList(n.initializer)) {
    if ((n.initializer.flags & ts.NodeFlags.BlockScoped) !== 0) for (const d of n.initializer.declarations) bindingIdentifiers(d.name, out);
  } else if (ts.isCatchClause(n)) {
    if (n.variableDeclaration) bindingIdentifiers(n.variableDeclaration.name, out);
  } else if (ts.isClassExpression(n) && n.name) {
    out.push(n.name);
  } else return undefined;
  return out;
}

// An identifier that reads or writes a binding, as opposed to a member name, a key, a label or a
// declaration's own name.
function isReference(id: ts.Identifier): boolean {
  const p = id.parent;
  if ((ts.isPropertyAccessExpression(p) || ts.isQualifiedName(p)) && (ts.isPropertyAccessExpression(p) ? p.name : p.right) === id) return false;
  if ((ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p) || ts.isMethodDeclaration(p) || ts.isPropertySignature(p) || ts.isMethodSignature(p) || ts.isGetAccessorDeclaration(p) || ts.isSetAccessorDeclaration(p) || ts.isEnumMember(p)) && p.name === id) return false;
  if (ts.isBindingElement(p) && p.propertyName === id) return false;
  if ((ts.isImportSpecifier(p) || ts.isExportSpecifier(p)) && p.propertyName === id) return false;
  if ((ts.isLabeledStatement(p) || ts.isBreakOrContinueStatement(p)) && p.label === id) return false;
  if (ts.isJsxAttribute(p) || ts.isMetaProperty(p)) return false;
  return true;
}

// The outermost access chain a reference roots, through transparent wrappers, with the member path
// it names (`session.user.id` -> ["user", "id"]).
function placeOf(ref: ts.Identifier): { top: ts.Expression; path: string[] } {
  let top: ts.Expression = ref;
  const path: string[] = [];
  for (;;) {
    const p = top.parent;
    if ((ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p) || ts.isTypeAssertionExpression(p)) && p.expression === top) top = p;
    else if (ts.isPropertyAccessExpression(p) && p.expression === top) {
      path.push(p.name.text);
      top = p;
    } else if (ts.isElementAccessExpression(p) && p.expression === top) {
      path.push(literalKey(p.argumentExpression));
      top = p;
    } else return { top, path };
  }
}

// A value carried through unchanged (or as one of several candidates) to its parent.
function carriesValue(p: ts.Node, n: ts.Node): boolean {
  if (ts.isParenthesizedExpression(p) || ts.isNonNullExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p) || ts.isTypeAssertionExpression(p) || ts.isAwaitExpression(p)) return true;
  if (ts.isConditionalExpression(p)) return p.condition !== n;
  if (!ts.isBinaryExpression(p)) return false;
  const op = p.operatorToken.kind;
  if (op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken) return true;
  return op === ts.SyntaxKind.CommaToken && p.right === n;
}

const isAssignment = (kind: ts.SyntaxKind): boolean => kind >= ts.SyntaxKind.FirstAssignment && kind <= ts.SyntaxKind.LastAssignment;
const VALUE_ASSIGNMENTS = new Set([ts.SyntaxKind.EqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.AmpersandAmpersandEqualsToken]);

// Each binding a destructuring target names, with the member of the assigned value it receives.
function patternTargets(target: ts.Node, sub: string[], out: { target: ts.Expression | ts.Identifier; sub: string[] }[]): void {
  if (ts.isObjectBindingPattern(target) || ts.isArrayBindingPattern(target)) {
    target.elements.forEach((el) => {
      if (!ts.isBindingElement(el)) return;
      const seg = ts.isArrayBindingPattern(target) ? ANY : keyText(el.propertyName ?? el.name);
      patternTargets(el.name, el.dotDotDotToken ? sub : [...sub, seg], out);
    });
  } else if (ts.isObjectLiteralExpression(target)) {
    for (const prop of target.properties) {
      if (ts.isPropertyAssignment(prop)) patternTargets(prop.initializer, [...sub, keyText(prop.name)], out);
      else if (ts.isShorthandPropertyAssignment(prop)) out.push({ target: prop.name, sub: [...sub, prop.name.text] });
      else if (ts.isSpreadAssignment(prop)) patternTargets(prop.expression, sub, out);
    }
  } else if (ts.isArrayLiteralExpression(target)) {
    for (const el of target.elements) patternTargets(ts.isSpreadElement(el) ? el.expression : el, [...sub, ANY], out);
  } else if (ts.isBinaryExpression(target) && target.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    patternTargets(target.left, sub, out);
  } else if (ts.isIdentifier(target) || ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target) || ts.isParenthesizedExpression(target)) {
    out.push({ target: target as ts.Expression, sub });
  }
}

// When `top` sits inside a destructuring-assignment or for…of/for…in target pattern: the value the
// pattern takes apart and the member of it `top` receives.
function patternWrite(top: ts.Expression): { value?: ts.Expression; valuePath: string[] } | undefined {
  let n: ts.Node = top;
  const sub: string[] = [];
  for (;;) {
    const p = n.parent;
    if (ts.isPropertyAssignment(p) && p.initializer === n) {
      sub.unshift(keyText(p.name));
      n = p.parent;
    } else if (ts.isShorthandPropertyAssignment(p) && p.name === n) {
      sub.unshift(p.name.text);
      n = p.parent;
    } else if (ts.isSpreadAssignment(p) || (ts.isSpreadElement(p) && ts.isArrayLiteralExpression(p.parent))) {
      n = p.parent;
    } else if (ts.isArrayLiteralExpression(p)) {
      sub.unshift(ANY);
      n = p;
    } else if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.left === n && (ts.isObjectLiteralExpression(p.parent) || ts.isArrayLiteralExpression(p.parent) || ts.isPropertyAssignment(p.parent))) {
      n = p; // `{ a: x = 1 }`: a default inside the pattern
    } else break;
  }
  if (n === top || !(ts.isObjectLiteralExpression(n) || ts.isArrayLiteralExpression(n))) return undefined;
  const p = n.parent;
  if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.left === n) return { value: p.right, valuePath: sub };
  if (ts.isForOfStatement(p) && p.initializer === n) return { value: p.expression, valuePath: [ANY, ...sub] };
  if (ts.isForInStatement(p) && p.initializer === n) return { valuePath: sub };
  return undefined;
}

function calleeName(e: ts.Expression): string | undefined {
  const c = unwrap(e);
  if (ts.isIdentifier(c)) return c.text;
  if (ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression)) return `${c.expression.text}.${c.name.text}`;
  return undefined;
}

// Memoised recursion over (binding, key) that ends on a cycle. A call that reaches a binding still
// being evaluated gets `onCycle`, and every frame since then is tentative: its result is not
// memoised, so it is recomputed once the binding it leaned on is decided. Past MAX_BINDING_DEPTH a
// call gets `tooDeep`, also tentatively.
class CycleMemo<T> {
  readonly #memo = new Map<Decl, Map<string, T>>();
  readonly #active = new Map<Decl, number>();
  readonly #frames: { low: number }[] = [];

  run(decl: Decl, key: string, onCycle: T, tooDeep: T, compute: () => T): T {
    const known = this.#memo.get(decl)?.get(key);
    if (known !== undefined) return known;
    const top = this.#frames[this.#frames.length - 1];
    const at = this.#active.get(decl);
    if (at !== undefined || this.#frames.length >= MAX_BINDING_DEPTH) {
      if (top) top.low = Math.min(top.low, at ?? -1);
      return at !== undefined ? onCycle : tooDeep;
    }
    const index = this.#frames.length;
    const frame = { low: index };
    this.#frames.push(frame);
    this.#active.set(decl, index);
    let result = tooDeep;
    try {
      result = compute();
    } finally {
      this.#active.delete(decl);
      this.#frames.pop();
      if (frame.low >= index) {
        const byKey = this.#memo.get(decl) ?? new Map<string, T>();
        byKey.set(key, result);
        this.#memo.set(decl, byKey);
      }
      const parent = this.#frames[this.#frames.length - 1];
      if (parent) parent.low = Math.min(parent.low, frame.low);
    }
    return result;
  }
}

interface Affecting {
  write: Write;
  // The part of the read path below the written member (what the written value is read at); none
  // when the write's own path has a computed member.
  below?: string[];
}

class FileAnalysis {
  #declOf?: Map<ts.Identifier, Decl>;
  #refs = new Map<Decl, ts.Identifier[]>();
  readonly #effects = new Map<Decl, { writes: Write[]; aliases: Alias[] }>();
  readonly #writeMemo = new CycleMemo<Affecting[] | undefined>();
  readonly #keepMemo = new CycleMemo<boolean>();
  #taintAt?: (node: ts.Node) => ReadonlyMap<string, string>;
  // Steps the write walks have taken (the one-pass index is linear and not counted here), and how
  // many answers were the reporting one because those steps passed WRITE_WALK_BUDGET.
  #walked = 0;
  #refused = 0;

  constructor(
    readonly sf: ts.SourceFile,
    readonly counters: { steps: number },
  ) {}

  get walked(): number {
    return this.#walked;
  }

  get refused(): number {
    return this.#refused;
  }

  step(): void {
    this.counters.steps += 1;
  }

  #walk(): void {
    this.step();
    this.#walked += 1;
  }

  get #spent(): boolean {
    return this.#walked > WRITE_WALK_BUDGET;
  }

  #refuse<T>(answer: T): T {
    this.#refused += 1;
    return answer;
  }

  declOf(id: ts.Identifier): Decl {
    if (!this.#declOf) this.#index();
    return this.#declOf!.get(id) ?? `global:${id.text}`;
  }

  // Is `id` declared at the top level of this file (an import, or a top-level statement's binding)?
  declaredAtTopLevel(id: ts.Identifier): boolean {
    const decl = this.declOf(id);
    if (typeof decl === "string") return false;
    let n: ts.Node = decl;
    while (n.parent && !ts.isSourceFile(n.parent)) n = n.parent;
    return n.parent !== undefined && (ts.isImportDeclaration(n) || ts.isVariableStatement(n));
  }

  // One pass over the file: every reference resolved to the declaration that introduces its name.
  #index(): void {
    const declOf = new Map<ts.Identifier, Decl>();
    const refs = this.#refs;
    const stack: Map<string, ts.Identifier>[] = [];
    const addRef = (decl: Decl, id: ts.Identifier) => {
      const list = refs.get(decl);
      if (list) list.push(id);
      else refs.set(decl, [id]);
    };
    const visit = (n: ts.Node): void => {
      if (ts.isTypeNode(n) || ts.isTypeAliasDeclaration(n) || ts.isInterfaceDeclaration(n)) return;
      this.step();
      const declared = scopeDeclarations(n);
      if (declared) {
        const scope = new Map<string, ts.Identifier>();
        for (const id of declared) {
          const first = scope.get(id.text);
          if (first) {
            declOf.set(id, first);
            addRef(first, id); // `var x = …` again: a write of the first declaration
          } else {
            scope.set(id.text, id);
            declOf.set(id, id);
          }
        }
        stack.push(scope);
      }
      if (ts.isIdentifier(n) && !declOf.has(n) && isReference(n)) {
        let decl: Decl = `global:${n.text}`;
        for (let i = stack.length - 1; i >= 0; i--) {
          const hit = stack[i]!.get(n.text);
          if (hit) {
            decl = hit;
            break;
          }
        }
        declOf.set(n, decl);
        addRef(decl, n);
      }
      ts.forEachChild(n, visit);
      if (declared) stack.pop();
    };
    visit(this.sf);
    this.#declOf = declOf;
  }

  // What each reference of `decl` does: the writes it makes and the aliases it creates.
  #effectsOf(decl: Decl): { writes: Write[]; aliases: Alias[] } {
    const known = this.#effects.get(decl);
    if (known) return known;
    if (!this.#declOf) this.#index();
    const writes: Write[] = [];
    const aliases: Alias[] = [];
    const effects = { writes, aliases };
    this.#effects.set(decl, effects);
    for (const ref of this.#refs.get(decl) ?? []) {
      this.#walk();
      // A repeated `var` declaration with an initializer writes the first one.
      if (ref !== decl && ts.isVariableDeclaration(ref.parent) && ref.parent.name === ref) {
        if (ref.parent.initializer) writes.push({ path: [], value: ref.parent.initializer, valuePath: [] });
        continue;
      }
      if (ts.isBindingElement(ref.parent) && ref.parent.name === ref) {
        writes.push({ path: [], valuePath: [] });
        continue;
      }
      const { top, path } = placeOf(ref);
      const p = top.parent;
      if (ts.isBinaryExpression(p) && p.left === top && isAssignment(p.operatorToken.kind)) {
        writes.push({ path, value: VALUE_ASSIGNMENTS.has(p.operatorToken.kind) ? p.right : undefined, valuePath: [] });
      } else if ((ts.isPrefixUnaryExpression(p) || ts.isPostfixUnaryExpression(p)) && (p.operator === ts.SyntaxKind.PlusPlusToken || p.operator === ts.SyntaxKind.MinusMinusToken)) {
        writes.push({ path, valuePath: [] });
      } else if (ts.isDeleteExpression(p)) {
        writes.push({ path, valuePath: [] });
      } else if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.initializer === top) {
        writes.push({ path, value: ts.isForOfStatement(p) ? p.expression : undefined, valuePath: [ANY] });
      } else if (ts.isCallExpression(p) && p.expression === top && path.length > 0 && MUTATING_METHODS.has(path[path.length - 1]!)) {
        writes.push({ path: [...path.slice(0, -1), ANY], valuePath: [] });
      } else if (ts.isCallExpression(p) && p.arguments[0] === top && OBJECT_WRITERS.has(calleeName(p.expression) ?? "")) {
        const key = p.arguments[1];
        const named = key && /^(Reflect\.set|Reflect\.defineProperty|Reflect\.deleteProperty|Object\.defineProperty)$/.test(calleeName(p.expression)!) ? literalKey(key) : ANY;
        writes.push({ path: [...path, named], valuePath: [] });
      } else {
        const destructured = patternWrite(top);
        if (destructured) writes.push({ path, value: destructured.value, valuePath: destructured.valuePath });
        else this.#flowsInto(top, path, writes, aliases);
      }
    }
    return effects;
  }

  // `top` (the value at `path` of the binding) flows into another binding: record the alias. Handed
  // to a call as an argument, the callee may write any member of it.
  #flowsInto(top: ts.Expression, path: string[], writes: Write[], aliases: Alias[]): void {
    let n: ts.Node = top;
    let held: string[] = []; // where the value sits inside the enclosing literal
    const bind = (target: ts.Node, sub: string[]) => {
      const targets: { target: ts.Expression | ts.Identifier; sub: string[] }[] = [];
      patternTargets(target, sub, targets);
      for (const t of targets) {
        const { root, members } = accessChain(t.target as ts.Expression);
        if (!ts.isIdentifier(root)) continue;
        const decl = this.declOf(root);
        // (target, t.sub ++ R) holds (literal, R); (literal, held ++ R') is (binding, path ++ R').
        if (startsWithPath(t.sub, held)) aliases.push({ decl, aliasPath: members, ownerPath: [...path, ...t.sub.slice(held.length)] });
        else if (startsWithPath(held, t.sub)) aliases.push({ decl, aliasPath: [...members, ...held.slice(t.sub.length)], ownerPath: path });
      }
    };
    for (;;) {
      const p = n.parent;
      if (!p) return;
      if (carriesValue(p, n)) n = p;
      else if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.EqualsToken && p.right === n) {
        bind(p.left, []);
        n = p;
      } else if (ts.isPropertyAssignment(p) && p.initializer === n) {
        held = [keyText(p.name), ...held];
        n = p.parent;
      } else if (ts.isShorthandPropertyAssignment(p) && p.name === n) {
        held = [p.name.text, ...held];
        n = p.parent;
      } else if (ts.isSpreadAssignment(p) || (ts.isSpreadElement(p) && ts.isArrayLiteralExpression(p.parent))) {
        n = p.parent;
      } else if (ts.isArrayLiteralExpression(p)) {
        held = [ANY, ...held];
        n = p;
      } else if (ts.isVariableDeclaration(p) && p.initializer === n) {
        bind(p.name, []);
        return;
      } else if ((ts.isCallExpression(p) || ts.isNewExpression(p)) && p.expression !== n) {
        if (held.length === 0) writes.push({ path: [...path, ANY], valuePath: [] });
        return;
      } else if ((ts.isForOfStatement(p) || ts.isForInStatement(p)) && p.expression === n) {
        if (ts.isForOfStatement(p)) {
          const init = p.initializer;
          if (ts.isVariableDeclarationList(init)) for (const d of init.declarations) bind(d.name, [ANY]);
          else bind(init, [ANY]);
        }
        return;
      } else return;
    }
  }

  // The writes that change the value read at (decl, path): writes to `decl` at a member on the path
  // (the whole binding counts only when `minLength` is 0), and, through every binding that holds part
  // of its value (an alias), the member writes made through that binding. An alias of a member beside
  // or below the read path is not followed. Each (binding, path, minLength) is computed once.
  // undefined (undecided) past MAX_BINDING_DEPTH or once the file's walk budget is spent; both
  // callers then report.
  #writesTo(decl: Decl, path: readonly string[], minLength = 0): Affecting[] | undefined {
    if (this.#spent) return undefined;
    return this.#writeMemo.run(decl, `${minLength}\u0001${path.join("\u0000")}`, [], undefined, () => {
      const effects = this.#effectsOf(decl);
      const out: Affecting[] = [];
      for (const write of effects.writes) {
        this.#walk();
        if (write.path.length < minLength || !startsWithPath(path, write.path)) continue;
        out.push({ write, below: write.path.includes(ANY) ? undefined : path.slice(write.path.length) });
      }
      for (const a of effects.aliases) {
        this.#walk();
        // (a.decl, a.aliasPath ++ R) is (decl, a.ownerPath ++ R). Rebinding the alias's own slot
        // (R empty) does not change `decl`.
        if (!startsWithPath(path, a.ownerPath)) continue;
        const through = this.#writesTo(a.decl, [...a.aliasPath, ...path.slice(a.ownerPath.length)], a.aliasPath.length + Math.max(1, minLength - a.ownerPath.length));
        if (through === undefined) return undefined;
        out.push(...through);
      }
      return out;
    });
  }

  // GitLab #1984: true when every write that changes the value read at (root, path) assigns a value
  // sessionDerived accepts. A binding currently being judged is assumed to hold (a cycle of bindings
  // written only from each other adds no source); a verdict that leaned on that assumption is not
  // memoised, so it is re-judged once the binding it assumed is decided.
  writesKeep(root: ts.Identifier, path: readonly string[]): boolean {
    if (this.#spent) return this.#refuse(false);
    const keep = this.#keep(this.declOf(root), path);
    return this.#spent ? this.#refuse(false) : keep;
  }

  #keep(decl: Decl, path: readonly string[]): boolean {
    this.#walk();
    return this.#keepMemo.run(decl, path.join("\u0000"), true, false, () => {
      const writes = this.#writesTo(decl, path);
      return writes !== undefined && writes.every(({ write, below }) => write.value !== undefined && below !== undefined && this.#valueKeeps(write.value, [...write.valuePath, ...below]));
    });
  }

  // A written value keeps the binding trusted when it is session-derived; `a ?? b`, `a || b`,
  // `a && b` and `c ? a : b` when every candidate is (GitLab #1984 criterion 2:
  // `userId = session.impersonating?.id ?? userId`).
  #valueKeeps(value: ts.Expression, suffix: string[]): boolean {
    const v = unwrap(value);
    if (ts.isBinaryExpression(v) && [ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken].includes(v.operatorToken.kind)) {
      return this.#valueKeeps(v.left, suffix) && this.#valueKeeps(v.right, suffix);
    }
    if (ts.isConditionalExpression(v)) return this.#valueKeeps(v.whenTrue, suffix) && this.#valueKeeps(v.whenFalse, suffix);
    return sessionDerived(v, this, 0, suffix);
  }

  // GitLab #2005: the compared value is request data inside the handler, as client-supplied-tenant's
  // request tracing recognises it, directly, through same-function bindings, or because a write
  // assigns request data to the binding (or the member) it is read through. A walk that did not
  // finish (too deep, or the budget spent) may have missed such a write, so it counts as request
  // data and the owner check does not clear the row (274-S1-2).
  requestData(expr: ts.Expression, at: ts.Node): boolean {
    this.#taintAt ??= requestTaintIn(this.sf);
    const tainted = this.#taintAt(at);
    if (taintOf(expr, tainted) !== undefined) return true;
    const { root, members } = accessChain(expr);
    if (!ts.isIdentifier(root)) return false;
    if (this.#spent) return this.#refuse(true);
    const writes = this.#writesTo(this.declOf(root), members);
    if (this.#spent) return this.#refuse(true);
    return writes === undefined || writes.some(({ write }) => write.value !== undefined && taintOf(write.value, tainted) !== undefined);
  }
}

function idValue(where: ts.ObjectLiteralExpression): ts.Expression | undefined {
  for (const p of where.properties) {
    if (propertyKeyName(p) !== "id") continue;
    if (ts.isPropertyAssignment(p)) return p.initializer;
    if (ts.isShorthandPropertyAssignment(p)) return p.name;
  }
  return undefined;
}

const USER_MODEL = /^users?$/i;

// #1714: the tenant row itself, selected by its own tenant key, ONLY where that key is proven to be
// the caller's: read off the session (`organization.update({ where: { id: ctx.session.orgId } })`),
// or the `input.<key>` of a tRPC procedure whose name gates that entity's membership
// (`protectedProjectProcedure` for `input.projectId`, Langfuse's shape). A key from a request bag or
// an unknown parameter (`prisma.organization.findUnique({ where: { id: req.query.orgId } })`) is the
// cross-tenant IDOR itself and keeps the finding (fix round of GitLab #1714: the first version
// cleared every own-key lookup whatever the key's source).
const TENANT_ENTITY: Record<string, string> = {
  project: "project", org: "org", organization: "org", organisation: "org", tenant: "tenant", workspace: "workspace", team: "team", account: "account", company: "company", customer: "customer",
};
function terminalName(expr: ts.Expression): string | undefined {
  const e = unwrap(expr);
  return ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : undefined;
}
const PROCEDURE_ENTITY: Record<string, RegExp> = { project: /Project/, org: /Org/, tenant: /Tenant/, workspace: /Workspace/, team: /Team/, account: /Account/, company: /Company/, customer: /Customer/ };

// The steps a procedure may take between its definition and its resolver without adding middleware.
const PLAIN_STEP = /^(input|output|meta)$/;

// The resolver of `<procedure>.input(...).query(({ input }) => ...)` encloses `node`, and the
// procedure's name says it gates membership of `entity` (`protectedProjectProcedure`). `uses` are the
// `.use(…)` steps of the chain at the call site (middleware of its own); `other` is true when that
// chain has any other step outside PLAIN_STEP.
interface ProcedureGate {
  procedure: ts.Identifier;
  uses: Use[];
  other: boolean;
}
function procedureGate(node: ts.Node, entity: string, counters: Steps): ProcedureGate | undefined {
  for (let n: ts.Node | undefined = node.parent; n && !ts.isSourceFile(n); n = n.parent) {
    if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression) || !/^(query|mutation|subscription)$/.test(n.expression.name.text)) continue;
    let receiver: ts.Expression = n.expression.expression;
    const uses: Use[] = [];
    let other = false;
    while (ts.isCallExpression(receiver) || ts.isPropertyAccessExpression(receiver)) {
      if (ts.isCallExpression(receiver)) {
        const callee = receiver.expression;
        if (ts.isPropertyAccessExpression(callee)) {
          const use = callee.name.text === "use" ? useOf(receiver.arguments[0], counters) : undefined;
          if (use) uses.push(use);
          else if (!PLAIN_STEP.test(callee.name.text)) other = true;
          receiver = callee.expression;
        } else {
          other = true;
          receiver = callee;
        }
      } else {
        other = true;
        receiver = receiver.expression;
      }
    }
    if (ts.isIdentifier(receiver) && /^protected\w*Procedure$/.test(receiver.text) && (PROCEDURE_ENTITY[entity]?.test(receiver.text) ?? false)) return { procedure: receiver, uses, other };
  }
  return undefined;
}

type OwnKey = "no" | "session" | (ProcedureGate & { key: string; entity: string });

function tenantRowByOwnKey(model: string, id: ts.Expression, call: ts.Node, analysis: FileAnalysis): OwnKey {
  const entity = TENANT_ENTITY[model.toLowerCase().replace(/s$/, "")];
  const key = /^(.+?)_?id$/i.exec(terminalName(id) ?? "");
  if (entity === undefined || key === null || TENANT_ENTITY[key[1]!.toLowerCase()] !== entity) return "no";
  if (sessionDerived(id, analysis)) return "session";
  const { root, members } = accessChain(id);
  if (!(ts.isIdentifier(root) && root.text === "input" && members.length === 1)) return "no";
  const gate = procedureGate(call, entity, analysis.counters);
  return gate ? { ...gate, key: members[0]!, entity } : "no";
}
const READ_VERBS = new Set(["findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow"]);

// The guard's branch rejects: it throws, or returns something that does not carry the fetched row
// (fix round of GitLab #1714: `if (row.ownerId !== user.id) return res.json(row)` hands the row out).
function mentions(node: ts.Node, row: string): boolean {
  let found = false;
  const visit = (n: ts.Node): void => {
    if (found) return;
    if (ts.isIdentifier(n) && n.text === row) found = true;
    else ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}
function rejects(statement: ts.Statement, row: string): boolean {
  if (ts.isThrowStatement(statement)) return true;
  if (ts.isReturnStatement(statement)) return statement.expression === undefined || !mentions(statement.expression, row);
  if (!ts.isBlock(statement)) return false;
  const exit = statement.statements.find((s) => ts.isThrowStatement(s) || ts.isReturnStatement(s));
  return exit !== undefined && rejects(exit, row);
}

const isLiteral = (e: ts.Expression): boolean =>
  ts.isLiteralExpression(e) || ts.isNoSubstitutionTemplateLiteral(e) || e.kind === ts.SyntaxKind.NullKeyword || e.kind === ts.SyntaxKind.TrueKeyword || e.kind === ts.SyntaxKind.FalseKeyword || (ts.isIdentifier(e) && e.text === "undefined");

// `row.projectId !== projectId` (or `row?.projectId`), compared against a non-literal value that is
// not request data (GitLab #2005: `row.orgId !== req.query.orgId` lets the caller pick both sides).
function ownerMismatch(e: ts.Expression, row: string, isRequest: (b: ts.Expression) => boolean): boolean {
  if (!ts.isBinaryExpression(e) || ![ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(e.operatorToken.kind)) return false;
  const side = (a: ts.Expression, b: ts.Expression): boolean => {
    const left = unwrap(a);
    return ts.isPropertyAccessExpression(left) && ts.isIdentifier(left.expression) && left.expression.text === row && TENANT_SCOPE_COLUMN.test(left.name.text) && !isLiteral(unwrap(b)) && !ownerAccess(unwrap(b), row) && !isRequest(b);
  };
  return side(e.left, e.right) || side(e.right, e.left);
}
const ownerAccess = (e: ts.Expression, row: string): boolean => ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === row;

// A guard condition the mismatch decides: the comparison alone, in a `||` (it alone still ends the
// flow), or `&&`-joined only with a presence check of the row itself (`row && row.projectId !== p`).
function guardCondition(expr: ts.Expression, row: string, isRequest: (b: ts.Expression) => boolean): boolean {
  const e = unwrap(expr);
  if (ownerMismatch(e, row, isRequest)) return true;
  if (!ts.isBinaryExpression(e)) return false;
  if (e.operatorToken.kind === ts.SyntaxKind.BarBarToken) return guardCondition(e.left, row, isRequest) || guardCondition(e.right, row, isRequest);
  if (e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
    const present = (x: ts.Expression) => { const u = unwrap(x); return ts.isIdentifier(u) && u.text === row; };
    return (present(e.left) && guardCondition(e.right, row, isRequest)) || (present(e.right) && guardCondition(e.left, row, isRequest));
  }
  return false;
}

// #1714: `const row = await prisma.m.findUnique({ where: { id } })` followed within the next few
// statements by `if (row.projectId !== projectId) throw ...` is the post-fetch ownership check the
// finding's own fix text names as a remedy, so it clears the read.
const OWNER_CHECK_WINDOW = 3;
function ownerCheckedAfterFetch(call: ts.CallExpression, analysis: FileAnalysis): boolean {
  let node: ts.Node = call;
  while (ts.isAwaitExpression(node.parent) || ts.isParenthesizedExpression(node.parent) || ts.isAsExpression(node.parent)) node = node.parent;
  const decl = node.parent;
  if (!ts.isVariableDeclaration(decl) || decl.initializer !== node || !ts.isIdentifier(decl.name)) return false;
  const statement = decl.parent.parent;
  const block = statement.parent;
  if (!ts.isVariableStatement(statement) || !(ts.isBlock(block) || ts.isSourceFile(block))) return false;
  const row = decl.name.text;
  const index = block.statements.indexOf(statement);
  const isRequest = (b: ts.Expression) => analysis.requestData(b, call);
  return block.statements.slice(index + 1, index + 1 + OWNER_CHECK_WINDOW).some((s) => ts.isIfStatement(s) && guardCondition(s.expression, row, isRequest) && rejects(s.thenStatement, row));
}

// The `prisma.<model>.<verb>` shape: a call whose callee is `<clientAccess>.<model>.<verb>`, with a
// client-named root. Returns the model and verb when it matches, else undefined. NO verb filter —
// which verbs count is the caller's question: this detector wants the row-selecting ones
// (SCOPED_VERBS), while client-supplied-tenant.ts (#1194) wants any verb that takes a `where`,
// `findMany` included.
export function prismaModelCall(node: ts.CallExpression): { model: string; verb: string } | undefined {
  const verbAccess = node.expression;
  if (!ts.isPropertyAccessExpression(verbAccess)) return undefined;
  const verb = verbAccess.name.text;

  const modelAccess = verbAccess.expression;
  if (!ts.isPropertyAccessExpression(modelAccess)) return undefined;
  const model = modelAccess.name.text;
  if (model.startsWith("$")) return undefined; // prisma.$transaction / $queryRaw are not models

  const client = modelAccess.expression;
  const clientName = ts.isIdentifier(client) ? client.text : ts.isPropertyAccessExpression(client) ? client.name.text : undefined;
  if (!clientName || !CLIENT_NAME.test(clientName)) return undefined;

  return { model, verb };
}

// ------------------------------------------------------------------------------------------------
// GitLab #1845: a procedure whose name says it gates membership used to clear the row above by that
// name alone. Now the name is followed to its definition. A bare alias of a procedure with no
// middleware (`const protectedProjectProcedure = publicProcedure`, where `publicProcedure =
// t.procedure` and `t = initTRPC.…create()`) reports, saying so. A chain whose `.use(…)` middleware
// checks membership of the resolver's key (membershipProof, below) clears. Every other outcome
// reports, its evidence saying the name alone would have cleared it (procedureNote): a
// middleware that checks something else or is not read, any step other than PLAIN_STEP or `.use`, an
// import the shared resolver does not place (a package outside the scan), an ambient `declare`, a
// `let`, a cycle, a chain longer than MAX_ALIAS_HOPS. Imports resolve by the module their specifier
// names (relative, tsconfig `paths`, workspace packages; ../detectors/app-router.ts#resolveImport),
// never by the imported name alone.
//
// Cost: each module's top-level declarations are summarised once, from the parse the detector
// already made (or, for a file it does not report on, one parse through the shared cache); no
// syntax tree is kept, only these summaries. A procedure is resolved once per run, and within a
// resolution each (module, name, hops) re-export key is walked once (ProcedureResolver.#exported),
// so one resolution enters at most modules x names x (MAX_ALIAS_HOPS + 1) keys, each costing its
// module's `export *` lines. The walk behind a router file's import is shared by every router file
// that imports the same name from the same module (ProcedureResolver.#sharedImport, GitLab #2062), so
// a scan pays that bound once per distinct import, not once per router file. Since GitLab #2168 the
// `export *` lines are resolved once per module, and the part of a walk that can meet no module
// exporting the name (other than by `export *`) is answered from a table kept per (module, hops)
// for every name (ProcedureResolver.#plain), so an imported name that no module defines costs a
// lookup, not a walk of the graph. A walk is entered only where it may still meet such a module at
// a (module, name, hops) key it has not entered (ProcedureResolver.#quiet); every answer, and every
// step that changes what a later step reads, is the one the full walk gives.
// ------------------------------------------------------------------------------------------------

const MAX_ALIAS_HOPS = 8;

// GitLab #1845 criterion 1, the rest of the refusal: a procedure named like a membership gate clears
// its row only when the walk below finds, in its definition, a middleware that CHECKS membership of
// the key the resolver reads. Everything else this check does not show (a `.use(…)` whose middleware
// does something else or is not read, an import it does not place, a `let`, a cycle) reports, with
// procedureNote's reason in the row's evidence.
//
// A middleware checks membership of `projectId` when no caller who is not a member gets past its throws to
// `next` (GitLab #3646, `throwing` below), judged by `if` conditions that, following the function's own
// `const` bindings, hold a comparison (`===`, `!==`, `==`, `!=`) or a call that reads BOTH the signed-in
// caller (`ctx.session…`, `ctx.user…`, `ctx.auth…`, through `opts.ctx` or a destructured `ctx`) and a
// value named `projectId`. Langfuse's `enforceUserIsAuthedAndProjectMember` is the shape: `if
// (!sessionProject) { …; throw }` where `sessionProject = ctx.session.user.organizations…find((p) => p.id
// === projectId)`. So is a membership query keyed by both (`prisma.membership.findFirst({ where: {
// projectId, userId: ctx.session.user.id } })` then `if (!m) throw`). A helper handed both values
// (`isMember(ctx.session.user.id, input.projectId)`) counts only when its own body, read one call deep, is
// such a read (GitLab #2214). A middleware that only checks a session exists (`if (!ctx.session) throw`)
// checks no membership.
type Use = { name: string } | { proof: Proof };
const IDENTITY_MEMBER = /^(?:session|user|auth|userId|currentUser)$/;

// The function a middleware value runs: an inline function, or `<x>.middleware(fn)` (tRPC v10/v11)
// or `<factory>().create(fn)` (`experimental_standaloneMiddleware`).
function middlewareFunction(e0: ts.Expression): ts.ArrowFunction | ts.FunctionExpression | undefined {
  const e = unwrap(e0);
  if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return e;
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression) || !/^(middleware|create)$/.test(e.expression.name.text) || e.arguments.length !== 1) return undefined;
  const f = unwrap(e.arguments[0]!);
  return ts.isArrowFunction(f) || ts.isFunctionExpression(f) ? f : undefined;
}

function useOf(arg: ts.Expression | undefined, counters: Steps): Use | undefined {
  if (!arg) return undefined;
  const a = unwrap(arg);
  if (ts.isIdentifier(a)) return { name: a.text };
  const named = middlewareOfName(a);
  if (named) return { name: named };
  const fn = middlewareFunction(a);
  return fn ? { proof: membershipProof(fn, counters) } : undefined;
}

// `t.middleware(enforce)`: the function `enforce` names is the middleware.
function middlewareOfName(e: ts.Expression): string | undefined {
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression) || e.expression.name.text !== "middleware" || e.arguments.length !== 1) return undefined;
  const arg = unwrap(e.arguments[0]!);
  return ts.isIdentifier(arg) ? arg.text : undefined;
}

// Which keys a condition proves (GitLab #2214). `keys`: these, ANY_INPUT_KEY standing for every key.
// `any`: a key one part proves; `all`: a key every part proves. `call`: the keys a call to the
// module-level helper `call` proves, known once ProcedureResolver has found that helper; `value` is
// what the helper must return for the literal it was compared with to mean anything. `admin`: `but`,
// for every caller except one the session marks as the platform's administrator. `check`: what the
// membership check at that place in the source proves. `asks`: every key, unless what the helper of that name does
// with the arguments it is handed there refuses the check (GitLab #4284, #4285).
type Proof =
  | { keys: readonly string[] }
  | { any: readonly Proof[] }
  | { all: readonly Proof[] }
  | { admin: true; but: Proof }
  | { check: string; of: Proof }
  | { call: string; args: readonly ArgShape[]; awaited: boolean; value?: ReadValue }
  | { asks: string; refused: (helper: HelperRead | undefined, find: (name: string) => HelperRead | undefined) => boolean };
// What a call site hands a helper in one argument: the signed-in caller, an input key, or an object
// literal of those.
// `held`: whether the caller's member at that path under it has a value in a request nobody signed (`[]`: itself).
interface ArgShape {
  caller: boolean;
  held?: (rest: readonly string[]) => boolean;
  key?: string;
  props?: ReadonlyMap<string, ArgShape>;
}
// What a helper's result is for a non-member, so a call site that compares it with a literal can be
// judged: `row` is null in one client and undefined in another, `nullish` is null or undefined.
type ReadValue = "boolean" | "number" | "row" | "undefined" | "nullish";
// A helper that is a membership read: its result is falsy for every caller that `pairs` misses. A pair
// is two parameter slots (`0|1`, `0.userId|0.projectId`) that one read in the helper holds together. No pair: it is
// no membership read, and the rest says what it does with what it is handed.
interface HelperRead {
  pairs: readonly string[];
  value: ReadValue | "mixed";
  promise: boolean;
  // The slots a lookup's object filter takes: undefined there drops the filter. `under`: the slot an optional
  // chain in the helper steps over, which must have a value.
  dropped: readonly { slot: string; under?: string }[];
  unread: boolean; // whether such a filter is made of the parameters in a way that gives no slot
  // The slots whose value it may return, or return the items of; undefined: not read to the end. `within`: it returns
  // only what is also in the lists of those slots.
  handsBack?: readonly { slot: string; within?: readonly string[] }[];
}
const NOTHING: Proof = { keys: [] };
const EVERY_KEY: Proof = { keys: ["*"] };
const isNothing = (p: Proof): boolean => "keys" in p && p.keys.length === 0;
const isEvery = (p: Proof): boolean => "keys" in p && p.keys.includes("*");
function anyOf(parts: readonly Proof[]): Proof {
  const kept = parts.filter((p) => !isNothing(p));
  return kept.find(isEvery) ?? (kept.length === 0 ? NOTHING : kept.length === 1 ? kept[0]! : { any: kept });
}
function allOf(parts: readonly Proof[]): Proof {
  const kept = parts.filter((p) => !isEvery(p));
  return kept.find(isNothing) ?? (kept.length === 0 ? EVERY_KEY : kept.length === 1 ? kept[0]! : { all: kept });
}
// Whether `proof` proves `key`. A `const` read twice is one shared part, so each part is judged once.
// `exception`: whether a check that lets a platform administrator through still counts.
function proves(proof: Proof, key: string, call: (c: Extract<Proof, { call: string } | { asks: string }>) => boolean, exception = true, seen = new Map<Proof, boolean>()): boolean {
  let r = seen.get(proof);
  if (r === undefined) {
    r = "keys" in proof ? checksKey(proof.keys, key) : "any" in proof ? proof.any.some((p) => proves(p, key, call, exception, seen)) : "all" in proof ? proof.all.every((p) => proves(p, key, call, exception, seen)) : "admin" in proof ? exception && proves(proof.but, key, call, exception, seen) : "check" in proof ? proves(proof.of, key, call, exception, seen) : call(proof);
    seen.set(proof, r);
  }
  return r;
}
// Where the checks of `proof` stand that prove a key only with the exception (`counts`). When it is the
// control flow around them that lets the administrator past, each check that proves the key (`holds`).
function exceptionsIn(proof: Proof, counts: (p: Proof) => boolean, holds: (p: Proof) => boolean, into: Set<string>): void {
  let bypassed = false;
  const visit = (p: Proof, keep: (p: Proof) => boolean, seen: Set<Proof>): void => {
    if (seen.has(p) || !keep(p)) return;
    seen.add(p);
    if ("check" in p) into.add(p.check);
    else if ("admin" in p) bypassed = true;
    else if ("any" in p || "all" in p) for (const q of "any" in p ? p.any : p.all) visit(q, keep, seen);
  };
  visit(proof, counts, new Set());
  if (bypassed) visit(proof, holds, new Set());
}
// `proof` without the parts that hold no membership check: a function that throws for everyone, or for
// everyone but the platform's administrator, checks no membership.
function checked(proof: Proof): Proof {
  const empty = (p: Proof): boolean => p === EVERY_KEY || ("admin" in p ? empty(p.but) : "any" in p ? p.any.some(empty) : "all" in p && p.all.every(empty));
  if ("any" in proof) return anyOf(proof.any.map(checked));
  return empty(proof) ? NOTHING : proof;
}

// What one argument gives at a helper's parameter slot: `0.user.id` is member `user`, then `id`, of
// argument 0. An object literal is followed by name; a member of the caller is still the caller; a
// member of a key is not the key.
function slotValue(args: readonly ArgShape[], slot: string): (ArgShape & { rest: string[] }) | undefined {
  const [index, ...path] = slot.split(".");
  let a = args[Number(index)];
  while (a?.props && path.length > 0) a = a.props.get(path.shift()!);
  return a && (path.length === 0 ? { ...a, rest: path } : { caller: a.caller, held: a.held, rest: path });
}
function helperProves(h: HelperRead, c: Extract<Proof, { call: string }>, key: string): boolean {
  if (h.promise && !c.awaited) return false;
  if (c.value !== undefined && c.value !== h.value && !(c.value === "nullish" && (h.value === "row" || h.value === "undefined")) && !(c.value === "undefined" && h.value === "row")) return false;
  // The caller's id may not be one the lookup drops. A member read with no `?.` throws when nobody is signed in.
  const kept = (slot: string): boolean => h.dropped.every((d) => {
    if (d.slot !== slot) return true;
    const a = slotValue(c.args, d.under ?? slot);
    return a?.held === undefined || (d.under === undefined && a.rest.length > 0) || a.held(d.under === undefined ? [] : [...a.rest, ""]);
  });
  return h.pairs.some((pair) => {
    const slots = pair.split("|");
    const [a, b] = slots.map((slot) => slotValue(c.args, slot));
    return (a?.caller === true && b?.key === key && kept(slots[0]!)) || (b?.caller === true && a?.key === key && kept(slots[1]!));
  });
}

// Every name declared below the top level of the statement that holds `id`: such a name may not be
// the module's, so a helper called by it is not followed.
const nestedNames = new WeakMap<ts.Node, ReadonlySet<string>>();
function declaredBelowTopLevel(id: ts.Identifier): boolean {
  let top: ts.Node = id;
  while (top.parent && !ts.isSourceFile(top.parent)) top = top.parent;
  let names = nestedNames.get(top);
  if (names === undefined) {
    const found = new Set<string>();
    const visit = (n: ts.Node): void => {
      const topLevel = n.parent === top || (ts.isVariableDeclaration(n) && n.parent.parent === top);
      if ((ts.isVariableDeclaration(n) && !topLevel) || ts.isParameter(n)) {
        const ids: ts.Identifier[] = [];
        bindingIdentifiers(n.name, ids);
        for (const i of ids) found.add(i.text);
      } else if ((ts.isFunctionLike(n) || ts.isClassLike(n)) && n !== top && n.name && ts.isIdentifier(n.name)) found.add(n.name.text);
      ts.forEachChild(n, visit);
    };
    visit(top);
    nestedNames.set(top, (names = found));
  }
  return names.has(id.text);
}

const hasAwait = (e0: ts.Expression): boolean => {
  for (let e = e0; ; e = e.expression) {
    if (ts.isAwaitExpression(e)) return true;
    if (!(ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e))) return false;
  }
};

const LOOKUP_ROW = /^(?:findFirst|findFirstOrThrow|findUnique|findUniqueOrThrow|findOne|findOneBy|findOneOrFail)$/;
const LOOKUP_NUMBER = /^(?:count|countBy|countDocuments)$/;
const BUILDER_ROW = /^(?:executeTakeFirst|executeTakeFirstOrThrow|first|get)$/;
const BUILDER_READ = /^(?:select|selectDistinct|selectFrom|where)$/;
const BUILDER_WRITE = /^(?:insert|insertInto|update|updateTable|delete|deleteFrom|del|upsert|values|set|increment|decrement|returning|returningAll)$/;
// A database lookup, by the shape of the call and not by who is called: an ORM's own read verb handed
// an object (`member.findFirst({ where })`), or a query builder's chain with no write step. A list is
// truthy even when it is empty.
function lookupValue(call: ts.CallExpression, isObject: (e: ts.Expression) => boolean): { value: "row" | "number" | "exists"; list: boolean } | undefined {
  if (!ts.isPropertyAccessExpression(call.expression)) return undefined;
  const verb = call.expression.name.text;
  if (LOOKUP_ROW.test(verb) || LOOKUP_NUMBER.test(verb) || verb === "exists" || verb === "findMany") {
    return call.arguments[0] && isObject(call.arguments[0]) ? { value: LOOKUP_NUMBER.test(verb) ? "number" : verb === "exists" ? "exists" : "row", list: verb === "findMany" } : undefined;
  }
  let read = false;
  for (let e: ts.Expression = call; ts.isCallExpression(e) || ts.isPropertyAccessExpression(e); e = e.expression) {
    if (!ts.isPropertyAccessExpression(e)) continue;
    if (BUILDER_WRITE.test(e.name.text)) return undefined;
    if (BUILDER_READ.test(e.name.text)) read = true;
  }
  return read ? { value: "row", list: !BUILDER_ROW.test(verb) } : undefined;
}
// Fix round 1 of GitLab #2214 (346-R1-1, 346-R1-2). The lookups below are credited only by operands
// that filter: an equality joined by AND (`filterOf`), so an OR, a `not` or a left join gives none.
// The steps of a builder chain such a reading allows, and the ones whose result is a row for everyone.
const FILTER_STEP = /^(?:select|selectDistinct|selectDistinctOn|selectFrom|selectAll|from|where|andWhere|(?:left|inner|right|full|outer)?Join(?:AndSelect)?|limit|take|orderBy|addOrderBy|groupBy|execute|createQueryBuilder|getRepository|getOne|getCount|getMany|\$dynamic)$/i;
const NOT_A_FILTER = /^(?:OR|NOT|not|notIn|in|none|every|isNot|lt|lte|gt|gte|contains|startsWith|endsWith|search|mode|\$(?!eq$|and$).*)$/;
// GitLab #3754: what a lookup takes beside its filter, and the filter operators the caller limits nothing by.
const LOOKUP_OPTION = /^(?:orderBy|order|sort|take|skip|limit|offset|cursor|distinct|omit|columns|projection|lock|cache|extras|relationLoadStrategy)$/;
const RELATION_OPTION = /^(?:select|include|with|relations)$/;
const EXCLUDES = /^(?:NOT|not|notIn|none|isNot|\$ne|\$nin|\$nor)$/;
const RANGES = /^(?:gte?|lte?|\$gte?|\$lte?)$/;
const MATCHES_PART = /^(?:contains|startsWith|endsWith|search)$/;
const NO_FILTER_STEP = /^(?:select|orderBy|addOrderBy|sort|limit|offset|take|skip|populate|lean|catch|finally)$/;
const FALLBACK_OPS = new Set([ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken]);
const CALLER_ID = /(?:id|sub|email)$/i;
const OWN_ID = /^(?:id|sub|email|userId)$/;
// GitLab #3810: how deep a value is followed through consts, objects and calls, and how many things it may be.
const MAX_VALUE_DEPTH = 24;
const MAX_VALUES = 32;
const MAX_VALUE_STEPS = 50_000;
// An id that no row has: empty, zero, minus one, or the nil UUID.
const NOBODYS_ID = /^-?[-0]*$/;
const PROMISE_STEP = /^(?:then|catch|finally)$/;
const BUILT_IN = /^(?:Object|Array|JSON|Math|String|Number|Boolean|Promise|Reflect|Symbol|Date)$/;
const SAME_VALUE = /^(?:Promise\.resolve|Object\.freeze|structuredClone)$/;
const MAKES_TEXT = /^(?:String|Number|BigInt|parseInt|parseFloat)$/;
// The steps on a list that only pick from it, and those that give a list again.
const PICKS = /^(?:some|every|find|findLast|filter|includes|sort|toSorted)$/;
const LIST_STEP = /^(?:map|flatMap|filter|flat|slice|concat)$/;
// Drizzle's operators, by name as `filterOf` takes them.
const COMPARES = /^(?:eq|inArray)$/;
const OPERATOR = /^(?:and|or|eq|inArray)$/;
const LIST_NAME = /(?:Ids|IDs|List|Set|Array)$/;
// What each top-level name of a module is: an import (`from`), a const with its initializer, or neither.
interface ModuleName {
  init?: ts.Expression;
  from?: { specifier: string; name: string };
}
const MODULE_NAMES = new WeakMap<ts.SourceFile, ReadonlyMap<string, ModuleName>>();
function moduleNames(sf: ts.SourceFile): ReadonlyMap<string, ModuleName> {
  const known = MODULE_NAMES.get(sf);
  if (known) return known;
  const names = new Map<string, ModuleName>();
  for (const st of sf.statements) {
    if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) {
      const ids: ts.Identifier[] = [];
      if (ts.isIdentifier(d.name)) names.set(d.name.text, (st.declarationList.flags & ts.NodeFlags.Const) !== 0 ? { init: d.initializer } : {});
      else bindingIdentifiers(d.name, ids);
      for (const id of ids) names.set(id.text, {});
    }
    if ((ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st) || ts.isEnumDeclaration(st)) && st.name) names.set(st.name.text, {});
    if (!ts.isImportDeclaration(st) || !st.importClause || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const specifier = st.moduleSpecifier.text;
    const { name, namedBindings } = st.importClause;
    if (name) names.set(name.text, { from: { specifier, name: "default" } });
    if (namedBindings && ts.isNamespaceImport(namedBindings)) names.set(namedBindings.name.text, { from: { specifier, name: "*" } });
    if (namedBindings && ts.isNamedImports(namedBindings)) for (const el of namedBindings.elements) names.set(el.name.text, { from: { specifier, name: (el.propertyName ?? el.name).text } });
  }
  MODULE_NAMES.set(sf, names);
  return names;
}
// `.lean()` and `.exec()` (Mongoose) keep the lookup's answer.
const SAME_ROW_STEP = /^(?:lean|exec)$/;
const TRANSACTION = /^\$?transaction$/;
// The one expression a callback returns: its expression body, or a block whose only return is its last statement.
function callbackResult(f0: ts.Expression | undefined): ts.Expression | undefined {
  const f = f0 && unwrap(f0);
  if (!f || !(ts.isArrowFunction(f) || ts.isFunctionExpression(f)) || f.asteriskToken) return undefined;
  if (!ts.isBlock(f.body)) return f.body;
  const last = f.body.statements[f.body.statements.length - 1];
  return last && ts.isReturnStatement(last) && returnsOf(f.body).length === 1 ? last.expression : undefined;
}
function returnsOf(body: ts.Node): ts.ReturnStatement[] {
  const out: ts.ReturnStatement[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n)) return;
    if (ts.isReturnStatement(n)) out.push(n);
    ts.forEachChild(n, visit);
  };
  visit(body);
  return out;
}
// Whether control never runs past `s`: every path through it returns or throws.
function alwaysEnds(s: ts.Statement | undefined): boolean {
  if (!s) return false;
  if (ts.isReturnStatement(s) || ts.isThrowStatement(s)) return true;
  if (ts.isBlock(s)) return alwaysEnds(s.statements[s.statements.length - 1]);
  if (ts.isIfStatement(s)) return alwaysEnds(s.thenStatement) && alwaysEnds(s.elseStatement);
  return ts.isTryStatement(s) && alwaysEnds(s.tryBlock) && (!s.catchClause || alwaysEnds(s.catchClause.block));
}
// Whether `n` holds a node `is` accepts, outside nested functions.
// `list.some` of `list.some(…)`.
function isCallee(n: ts.Expression): boolean {
  return ts.isCallExpression(n.parent) && n.parent.expression === n;
}

function holdsNode(n: ts.Node, is: (n: ts.Node) => boolean): boolean {
  return is(n) || ts.forEachChild(n, (c) => !ts.isFunctionLike(c) && holdsNode(c, is)) === true;
}
// JavaScript's own answer to `a op b`, for the plain values a read and a literal can have.
function compares(op: ts.SyntaxKind, a: unknown, b: unknown): boolean {
  const loose = a == null || b == null ? a == null && b == null : a === b || (typeof a !== "object" && typeof b !== "object" && Number(a) === Number(b));
  switch (op) {
    case ts.SyntaxKind.EqualsEqualsEqualsToken: return a === b;
    case ts.SyntaxKind.ExclamationEqualsEqualsToken: return a !== b;
    case ts.SyntaxKind.EqualsEqualsToken: return loose;
    case ts.SyntaxKind.ExclamationEqualsToken: return !loose;
    case ts.SyntaxKind.LessThanToken: return Number(a) < Number(b);
    case ts.SyntaxKind.LessThanEqualsToken: return Number(a) <= Number(b);
    case ts.SyntaxKind.GreaterThanToken: return Number(a) > Number(b);
    default: return Number(a) >= Number(b);
  }
}

// The request-input keys a middleware function checks against the signed-in caller before it throws
// (GitLab #1845, fix rounds 2 and 3: 327-R1-1, 327-S1-2, 327-R2-1, 327-S2-1, 327-R2-2).
// A key counts only when BOTH hold:
// (a) INPUT: the operand the read compares with the caller, or hands to its lookup, EVALUATES to the
//     key of the procedure's own input (inputKey): `input.<k>` or `opts.input.<k>` on the middleware's
//     own parameter, a destructured `{ <k> }` of it, or a member of a value parsed from it
//     (`schema.safeParse(await opts.getRawInput())` then `parsed.data.<k>`, Langfuse's shape). Only
//     operand positions are read: a call's arguments (and the values of an object literal passed to
//     it, through a `const`), and each side of an equality, a predicate's included. `a ?? b`, `a || b`
//     and `c ? a : b` give a key only when both branches give the same one (Prisma reads
//     `{ projectId: undefined }` as no filter). A nested function's own `input` parameter, an object's
//     `.input` that is not the middleware's parameter, and a name ever re-assigned are not followed.
// (b) POLARITY: the `if` condition is true exactly for NON-members (presence -1). presence reads the
//     read's kind (a truthy read such as includes, some, find, findFirst, count, filter(...).length;
//     an index read: indexOf, findIndex, whose miss is -1; or a list read: filter, findMany, a query
//     not awaited, always truthy) and the values it can have for a non-member, each compared with the
//     literal as JavaScript does (a read behind `?.` can also be undefined), and a predicate's own `===`/`!==` folded with its quantifier
//     (some/find/findIndex/filter with `===` is a membership read; every with `!==` is a
//     non-membership read; any other pairing is not a membership read).
// GitLab #2214, how the parts of a condition combine: `A || B` denies whom either side denies, `A && B`
// only whom BOTH sides deny, and `!` swaps the two. So `!member && flag` proves nothing: a non-member
// without the flag passes. One conjunct is set aside, `!ctx.session.user.admin` (platformAdmin): it
// lets through only an account the session itself marks as the platform's administrator, as Langfuse's
// organization middleware does. The flag is session data, never the request's. The operator kept the
// exception on 2026-12-25 on condition that the client is told: M1-ADMIN-FLAG-00 counts the checks and
// the queries it credited. It is that function and its calls in `denies` and `onlyAdminFails`; without
// them, such a conjunct proves nothing.
// GitLab #3646, the control flow around the conditions: the function's statements are followed in order,
// and a key counts only when every caller who is not a member of it reaches a `throw` that nothing
// catches, before `next` runs and before any `return`. A condition says nothing about a caller it does not
// deny, so a request flag that skips the check, by a nested or an enclosing `if` or an early return,
// leaves the row reported. The administrator flag is set aside here as in one condition.
// Any other `if` than one whose own branch throws (`if (member) return next(); throw …`) is held to a
// stricter reading (374-R1-1, 374-S1-1), `cautious` below: only a lookup's filter counts, on
// joined tables; only the caller's own data is compared with the key; the key is a direct member of the
// input; no helper is followed; and the function writes to nothing.
type Steps = { steps: number };
function membershipProof(fn: ts.FunctionLikeDeclaration, counters: Steps): Proof {
  return reader(fn, false, counters).throwing();
}
// The helper `fn` is, or undefined when its result says nothing about membership (GitLab #2214). Read
// with the function's parameters as the operands; a helper it calls in turn is not followed.
function helperRead(fn: ts.FunctionLikeDeclaration, counters: Steps): HelperRead | undefined {
  return fn.parameters.length === 0 || fn.asteriskToken ? undefined : reader(fn, true, counters).returning();
}
function reader(fn: ts.FunctionLikeDeclaration, helper: boolean, counters: Steps): { throwing: () => Proof; returning: () => HelperRead | undefined } {
  const body = fn.body;
  if (!body) return { throwing: () => NOTHING, returning: () => undefined };
  // The function's single-declaration bindings: name -> initializer, or the object a `{ name }`
  // pattern destructures it from, with the pattern's default. A name bound twice, or ever assigned to, is not
  // followed (null).
  type Binding = { init: ts.Expression; prop?: string; fallback?: ts.Expression };
  const inits = new Map<string, Binding | null>();
  const assigned = new Set<string>();
  const functions = new Map<string, ts.FunctionDeclaration | null>(); // null: a name declared twice
  const firsts = new Map<string, ts.Expression | null>(); // `const [row] = <init>`
  const harmlessDefault = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    return e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === "undefined");
  };
  // Each member written to after its object was made, by name: what is written, or undefined where that is not read
  // (`delete`, a pattern, `+=`), to which object, and where it stands (GitLab #3810).
  const written = new Map<string, { to: ts.Expression; at: number; value?: ts.Expression }[]>();
  // Each value a name is given, for one that is given several: `let ids = a; if (b) ids = b`. `from`: what a pattern
  // takes it from. `plain`: the statement `at` always gives it, so a later read in that block finds no earlier value.
  // `inside`: the function it is given in.
  type Gift = { value: ts.Expression; from?: Binding; at: ts.Node; plain: boolean; inside: ts.Node };
  const givenTo = new Map<string, Gift[]>();
  let inside: ts.Node = fn;
  const giveTo = (name: string, value: ts.Expression, at: ts.Node, plain: boolean, from?: Binding): void => {
    const known = givenTo.get(name);
    const gift = { value, from, at, plain: plain && ts.isBlock(at.parent), inside };
    if (known) known.push(gift);
    else givenTo.set(name, [gift]);
  };
  const mergedIn: { to: ts.Expression; at: number; value: ts.Expression }[] = []; // `Object.assign(<a name>, …)`: its sources
  const write = (target: ts.Expression, value?: ts.Expression): void => {
    const name = ts.isPropertyAccessExpression(target) ? target.name.text : ts.isElementAccessExpression(target) ? literalKey(target.argumentExpression) : undefined;
    if (name === undefined) return;
    const known = written.get(name) ?? [];
    written.set(name, known);
    known.push({ to: (target as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression, at: target.pos, value });
  };
  const assign = (to: ts.Node, value?: ts.Expression): void => {
    const targets: { target: ts.Expression; sub: string[] }[] = [];
    patternTargets(to, [], targets);
    for (const { target, sub } of targets) {
      const t = unwrap(target);
      if (ts.isIdentifier(t)) {
        assigned.add(t.text);
        const plain = ts.isBinaryExpression(to.parent) && to.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isExpressionStatement(to.parent.parent);
        if (value) giveTo(t.text, value, plain ? to.parent.parent : to, plain, sub.length > 0 ? { init: value, prop: sub[0]! } : undefined);
      } else write(t, sub.length === 0 ? value : undefined);
    }
  };
  const visitDecls = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n)) {
      const names: ts.Identifier[] = [];
      bindingIdentifiers(n.name, names);
      const first = firstElement(n.name);
      if (n.initializer && first) firsts.set(first, firsts.has(first) ? null : n.initializer);
      const own = new Map<string, Binding>();
      if (n.initializer && ts.isIdentifier(n.name)) {
        own.set(n.name.text, { init: n.initializer });
        giveTo(n.name.text, n.initializer, n.parent.parent, true);
      }
      else if (n.initializer && ts.isObjectBindingPattern(n.name)) for (const el of n.name.elements) {
        const prop = keyText(el.propertyName && ts.isComputedPropertyName(el.propertyName) && ts.isStringLiteralLike(el.propertyName.expression) ? el.propertyName.expression : (el.propertyName ?? el.name));
        if (!el.dotDotDotToken && ts.isIdentifier(el.name) && prop !== ANY) {
          const binding = { init: n.initializer, prop, fallback: el.initializer && !harmlessDefault(el.initializer) ? el.initializer : undefined };
          own.set(el.name.text, binding);
          giveTo(el.name.text, n.initializer, n.parent.parent, true, binding);
        }
      }
      // A name this does not follow still hides one of an outer block.
      for (const { text } of names) if (text !== first) inits.set(text, inits.has(text) ? null : (own.get(text) ?? null));
    }
    // `for (const id of ids)`: an item of the list.
    if (ts.isForOfStatement(n) && ts.isVariableDeclarationList(n.initializer)) {
      const names: ts.Identifier[] = [];
      bindingIdentifiers(n.initializer.declarations[0]!.name, names);
      for (const { text } of names) giveTo(text, n.expression, n.initializer, false);
    }
    if (ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind)) assign(n.left, VALUE_ASSIGNMENTS.has(n.operatorToken.kind) ? n.right : undefined);
    if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) assign(n.operand);
    if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) assign(n.initializer);
    if (ts.isDeleteExpression(n)) write(unwrap(n.expression));
    const to = ts.isCallExpression(n) && OBJECT_WRITERS.has(calleeName(n.expression) ?? "") ? n.arguments[0] : undefined;
    if (to && !ts.isObjectLiteralExpression(unwrap(to))) {
      const { expression, arguments: args } = n as ts.CallExpression;
      if (calleeName(expression) === "Object.assign") mergedIn.push(...args.slice(1).map((value) => ({ to, at: n.pos, value })));
      else written.set(ANY, [...(written.get(ANY) ?? []), { to, at: n.pos }]);
    }
    if (ts.isFunctionDeclaration(n) && n.name && n.body) functions.set(n.name.text, functions.has(n.name.text) ? null : n);
    const outer = inside;
    if (ts.isFunctionLike(n)) inside = n;
    ts.forEachChild(n, visitDecls);
    inside = outer;
  };
  visitDecls(body);
  for (const name of assigned) inits.set(name, null);
  for (const name of firsts.keys()) if (inits.has(name)) {
    inits.set(name, null);
    firsts.set(name, null);
  }
  // Each name the body declares, counted, with where the declaration is visible, and the names (and whether
  // its parameter's `.ctx`) it writes to: a destructuring assignment, a loop and a default other than
  // false, null or undefined included. Read for the administrator exception only (346-S2-1, 346-S3-1).
  const declared = new Map<string, number>();
  const visibleIn = new Map<string, ts.Node>();
  const rewritten = new Set<string>();
  let ctxRewritten = false;
  // The names that hold the middleware's whole parameter: its own, and each one given it or an object of it.
  const holders = new Set<string>();
  const holds = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    if (ts.isIdentifier(e)) return holders.has(e.text);
    if (ts.isConditionalExpression(e)) return holds(e.whenTrue) || holds(e.whenFalse);
    if (ts.isBinaryExpression(e)) return holds(e.left) || holds(e.right);
    if (ts.isArrayLiteralExpression(e)) return e.elements.some(holds);
    return ts.isObjectLiteralExpression(e) && e.properties.some((p) => (ts.isPropertyAssignment(p) ? holds(p.initializer) : ts.isShorthandPropertyAssignment(p) && holders.has(p.name.text)));
  };
  const holderOf = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    return ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) ? holderOf(e.expression) : ts.isIdentifier(e) && holders.has(e.text);
  };
  const visitHolders = (n: ts.Node): void => {
    const add = (x: ts.Node): void => {
      if (ts.isIdentifier(x)) holders.add(x.text);
      ts.forEachChild(x, add);
    };
    const [to, value] = ts.isVariableDeclaration(n) ? [n.name, n.initializer] : ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind) ? [n.left, n.right] : [];
    // `const { ctx } = opts` takes members of the parameter, not the parameter.
    if (to && value && holds(value) && (ts.isIdentifier(to) || !ts.isIdentifier(unwrap(value)))) add(to);
    ts.forEachChild(n, visitHolders);
  };
  const declare = (b: ts.BindingName, scope?: ts.Node): void => {
    if (ts.isIdentifier(b)) {
      declared.set(b.text, (declared.get(b.text) ?? 0) + 1);
      if (scope) visibleIn.set(b.text, scope);
    } else for (const el of b.elements) if (!ts.isOmittedExpression(el)) {
      declare(el.name, scope);
      if (ts.isIdentifier(el.name) && ((el.propertyName && !ts.isIdentifier(el.propertyName)) || (el.initializer && !harmlessDefault(el.initializer)))) rewritten.add(el.name.text);
    }
  };
  const rewrite = (target: ts.Expression): void => {
    const x = unwrap(target);
    if (ts.isIdentifier(x)) rewritten.add(x.text);
    else if (ts.isPropertyAccessExpression(x)) ctxRewritten ||= holderOf(x.expression) && x.name.text === "ctx";
    else if (ts.isElementAccessExpression(x)) ctxRewritten ||= ts.isStringLiteralLike(x.argumentExpression) ? holderOf(x.expression) && x.argumentExpression.text === "ctx" : holds(x.expression);
    else if (ts.isBinaryExpression(x)) rewrite(x.left);
    else if (ts.isSpreadElement(x)) rewrite(x.expression);
    else if (ts.isArrayLiteralExpression(x)) x.elements.forEach(rewrite);
    else if (ts.isObjectLiteralExpression(x)) for (const p of x.properties) {
      if (ts.isPropertyAssignment(p)) rewrite(p.initializer);
      else if (ts.isShorthandPropertyAssignment(p)) rewrite(p.name);
      else if (ts.isSpreadAssignment(p)) rewrite(p.expression);
    }
  };
  // Whether the function writes to anything after declaring it, a list changed in place included.
  let writes = false;
  const visitWrites = (n: ts.Node): void => {
    writes ||=
      (ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind)) ||
      ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) ||
      ts.isDeleteExpression(n) ||
      ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) ||
      (ts.isCallExpression(n) && (OBJECT_WRITERS.has(calleeName(n.expression) ?? "") || ts.isElementAccessExpression(unwrap(n.expression)) || accessChain(n.expression).members.some((m) => MUTATING_METHODS.has(m) || COLLECTION_WRITE.test(m))));
    if (ts.isVariableDeclaration(n)) {
      const block = (ts.getCombinedNodeFlags(n) & ts.NodeFlags.BlockScoped) !== 0;
      let scope: ts.Node = n.parent;
      while (scope !== fn && !ts.isFunctionLike(scope) && !(block && (ts.isBlock(scope) || ts.isCaseBlock(scope) || ts.isIterationStatement(scope, false)))) scope = scope.parent;
      declare(n.name, scope);
    }
    // `Object.assign(opts, …)` and the like write to their first argument.
    if (ts.isCallExpression(n) && n.arguments[0] && /^(?:Object\.(?:assign|definePropert(?:y|ies)|setPrototypeOf)|Reflect\.(?:set|defineProperty))$/.test(n.expression.getText())) ctxRewritten ||= holds(n.arguments[0]);
    if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n) || ts.isEnumDeclaration(n)) && n.name) declare(n.name);
    if (ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind)) rewrite(n.left);
    if ((ts.isForOfStatement(n) || ts.isForInStatement(n)) && !ts.isVariableDeclarationList(n.initializer)) rewrite(n.initializer);
    ts.forEachChild(n, visitWrites);
  };
  // The names the middleware function's own parameter list binds: a parameter, or a `{ name }` of it.
  // `whole`: those that hold the parameter itself (`opts`, or `...rest` of it), not a member of it.
  const params = new Set<string>();
  const whole = new Set<string>();
  const renamed = new Set<string>();
  for (const p of fn.parameters) {
    if (ts.isIdentifier(p.name)) for (const names of [params, whole]) names.add(p.name.text);
    else if (ts.isObjectBindingPattern(p.name)) for (const el of p.name.elements) if (ts.isIdentifier(el.name)) {
      params.add(el.name.text);
      if (el.dotDotDotToken) whole.add(el.name.text);
      if (el.propertyName) renamed.add(el.name.text);
    }
  }
  const parameterNames = new Set<string>();
  if (!helper) {
    const bind = (b: ts.BindingName): void => {
      if (ts.isIdentifier(b)) parameterNames.add(b.text);
      else for (const el of b.elements) if (!ts.isOmittedExpression(el)) bind(el.name);
    };
    for (const p of fn.parameters) bind(p.name);
    for (const name of whole) holders.add(name);
    for (let size = 0; size !== holders.size; ) {
      size = holders.size;
      visitHolders(body);
    }
    for (const part of [...fn.parameters, body]) visitWrites(part);
  }
  // A helper's parameters as slots: `0`, or `0.userId` for a `{ userId }` of the first.
  const slots = new Map<string, string>();
  if (helper) fn.parameters.forEach((p, i) => {
    if (p.initializer || p.dotDotDotToken) return;
    if (ts.isIdentifier(p.name)) slots.set(p.name.text, `${i}`);
    else if (ts.isObjectBindingPattern(p.name)) for (const el of p.name.elements) {
      if (ts.isIdentifier(el.name) && !el.dotDotDotToken && !el.initializer && (!el.propertyName || ts.isIdentifier(el.propertyName))) slots.set(el.name.text, `${i}.${el.propertyName ? (el.propertyName as ts.Identifier).text : el.name.text}`);
    }
  });
  // Each name a function's parameters bind: the parameter and the members it is read from, and, where a default stands
  // in for a missing one of them, how many of those come before it. Read once for a function.
  type Bound = { path: string[]; filled?: { upTo: number; by: ts.Expression } };
  const boundBy = new Map<ts.SignatureDeclaration, Map<string, Bound>>();
  const namesOf = (f: ts.SignatureDeclaration): Map<string, Bound> => {
    let names = boundBy.get(f);
    if (names) return names;
    boundBy.set(f, (names = new Map()));
    const bind = (n: ts.BindingName, path: string[], filled: Bound["filled"]): void => {
      counters.steps += 1;
      if (ts.isIdentifier(n)) names.set(n.text, { path, filled });
      else for (const el of n.elements) if (!ts.isOmittedExpression(el)) {
        const at = ts.isObjectBindingPattern(n) && !el.dotDotDotToken ? [...path, keyText(el.propertyName ?? (el.name as ts.Identifier))] : path;
        bind(el.name, at, el.initializer ? { upTo: at.length, by: el.initializer } : filled);
      }
    };
    for (const [i, p] of f.parameters.entries()) bind(p.name, [`${i}`], p.initializer && { upTo: 1, by: p.initializer });
    return names;
  };
  // The nested function whose parameters rebind an identifier's name between it and `fn`.
  const rebinder = (id: ts.Identifier): ts.SignatureDeclaration | undefined => {
    for (let p = id.parent; p && p !== fn; p = p.parent) if (ts.isFunctionLike(p) && namesOf(p).has(id.text)) return p;
    return undefined;
  };
  const shadowed = (id: ts.Identifier): boolean => rebinder(id) !== undefined;
  // What a name stands for: its const's initializer, or, for the parameter of a `.then` callback, the
  // awaited receiver. `first`: the first element of that.
  const sourceOf = (id: ts.Identifier): { init: ts.Expression; awaited: boolean; first: boolean } | undefined => {
    const f = rebinder(id);
    if (!f) {
      const b = inits.get(id.text);
      if (b) return b.prop === undefined ? { init: b.init, awaited: false, first: false } : undefined;
      const list = firsts.get(id.text);
      return list ? { init: list, awaited: false, first: true } : undefined;
    }
    let at: ts.Node = f.parent;
    while (ts.isParenthesizedExpression(at)) at = at.parent;
    if (assigned.has(id.text) || f.parameters.length !== 1 || !ts.isCallExpression(at) || at.arguments.length !== 1 || !ts.isPropertyAccessExpression(at.expression) || at.expression.name.text !== "then") return undefined;
    const p = f.parameters[0]!;
    if (p.initializer || p.dotDotDotToken || unwrap(at.arguments[0]!) !== f) return undefined;
    if (ts.isIdentifier(p.name)) return { init: at.expression.expression, awaited: true, first: false };
    return ts.isArrayBindingPattern(p.name) && firstElement(p.name) === id.text ? { init: at.expression.expression, awaited: true, first: true } : undefined;
  };
  // The middleware's own parameter (`opts`), read where no nested function rebinds it.
  const isOwnParam = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    return ts.isIdentifier(e) && params.has(e.text) && inits.get(e.text) === undefined && !shadowed(e);
  };
  // The server's context: the middleware's own `ctx` (`{ ctx }` of its parameter, `opts.ctx`, or a const
  // named ctx that holds it). A `ctx` member of anything else, the request's input included, is not
  // (346-S1-2). A const named ctx built by a call or an object counts unless the request's input is in it.
  const isCtx = (e: ts.Expression, depth = 0): boolean => (cautious ? isServerCtx(e) : namesCtx(e, depth));
  const namesCtx = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    const own = (x0: ts.Expression): boolean => {
      const x = unwrap(x0);
      return ts.isIdentifier(x) && whole.has(x.text) && isOwnParam(x);
    };
    if (ts.isPropertyAccessExpression(e)) return e.name.text === "ctx" && own(e.expression);
    if (!ts.isIdentifier(e) || depth > 6 || shadowed(e)) return false;
    const b = inits.get(e.text);
    if (b && b.prop !== undefined) return b.prop === "ctx" && own(b.init);
    if (e.text !== "ctx" || renamed.has(e.text)) return false;
    if (!b) return true;
    const init = unwrap(b.init);
    return ts.isIdentifier(init) || ts.isPropertyAccessExpression(init) ? namesCtx(init, depth + 1) : !mentionsInput(init);
  };
  const mentionsInput = (n: ts.Node): boolean => ((ts.isIdentifier(n) || ts.isPropertyAccessExpression(n)) && isInput(n)) || ts.forEachChild(n, mentionsInput) === true;
  const isIdentity = (n: ts.Node): boolean => {
    if (ts.isPropertyAccessExpression(n)) return IDENTITY_MEMBER.test(n.name.text) && isCtx(n.expression);
    if (!ts.isIdentifier(n)) return false;
    const b = inits.get(n.text);
    return b != null && b.prop !== undefined && IDENTITY_MEMBER.test(b.prop) && isCtx(b.init);
  };
  // Whether `n` holds data of the signed-in caller that limits what it gives, following the function's bindings
  // (bounded). A condition that asks for the caller limits nothing (`ctx.session?.user ? a : b`), nor does a lookup's
  // `select` or `orderBy`; a lookup is read by its filter, where an undefined value filters nothing (GitLab #3754).
  const readsCaller = (n: ts.Node): boolean => {
    const read = new Map<ts.Node, boolean>(); // what each const's initializer answered
    const once = (x: ts.Expression, judge: (x: ts.Expression) => boolean): boolean => {
      if (!read.has(x)) {
        read.set(x, false); // a const that reads itself
        read.set(x, judge(x));
      }
      return read.get(x)!;
    };
    // The default of a destructured name is used in its place. Asked at each use: names of one pattern share an
    // initializer, and a guard may stand before one use and not before another.
    const filled = (x: ts.Expression, limited: (fallback: ts.Expression) => boolean): boolean => {
      const fallback = ts.isIdentifier(x) ? fallbackOf(x) : undefined;
      return !fallback || givesNobody(fallback) || once(fallback, limited);
    };
    const bound = (x: ts.Identifier, depth: number, judge: (init: ts.Expression) => boolean): boolean => {
      const b = depth < 4 ? inits.get(x.text) : undefined;
      return b != null && once(b.init, judge) && filled(x, judge);
    };
    // `judges`: in the callback of `some`, `find` and the like, where a condition picks the rows.
    const reads = (x: ts.Node, depth: number, judges: boolean): boolean => {
      if (ts.isIdentifier(x) && !isReference(x)) return false;
      if (isIdentity(x)) return filled(x as ts.Expression, (fallback) => reads(fallback, depth + 1, false));
      if (ts.isIdentifier(x)) return bound(x, depth, (init) => reads(init, depth + 1, false));
      if (ts.isCallExpression(x)) {
        // A query builder's comparison with undefined matches no row, so only another value in the id's place counts.
        if (ts.isIdentifier(x.expression) && COMPARES.test(x.expression.text)) return x.arguments.some((a) => kindOf(gives(a), true) === "caller" && reads(a, depth, false));
        const at = dropsUndefined(x) ? x.arguments.findIndex((a) => objectOf(a) !== undefined) : -1;
        if (at >= 0) return reads(x.expression, depth, judges) || x.arguments.slice(0, at).some((a) => reads(a, depth, judges)) || lookup(objectOf(x.arguments[at]!)!);
        const method = ts.isPropertyAccessExpression(x.expression) ? x.expression.name.text : "";
        if (NO_FILTER_STEP.test(method)) return reads(x.expression, depth, judges);
        if ((LIST_READ.test(method) || PREDICATE.test(method)) && (method === "filter" && lookedUp(x.arguments[0], true) ? isJoined : mixed)((x.expression as ts.PropertyAccessExpression).expression)) return false;
        if (PREDICATE.test(method)) return reads(x.expression, depth, judges) || x.arguments.some((a) => reads(a, depth, true));
      }
      // A member of an object written out is what it holds there, not whatever else the object holds. A step on a list
      // (`(<the caller's> ?? []).some(…)`) and its length are no member of it: the list is read as a whole.
      const onList = ts.isPropertyAccessExpression(x) && (isCallee(x) || x.name.text === "length");
      if ((ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) && [...gives(x.expression)].some((g) => isMade(g) && !(onList && isEmptyArray(g))) && gives(x).has("other")) return false;
      if (ts.isConditionalExpression(x)) return each(x, (side) => reads(side, depth, judges));
      if (!judges && asksOnly(x)) return false;
      if (ts.isBinaryExpression(x) && (x.operatorToken.kind === K.QuestionQuestionToken || (!judges && x.operatorToken.kind === K.BarBarToken))) return each(x, (side) => reads(side, depth, judges));
      if (judges && ts.isBinaryExpression(x) && EQUALITY_OPS.has(x.operatorToken.kind)) return reads(x.left, depth, false) || reads(x.right, depth, false);
      if (!judges && ts.isBinaryExpression(x) && x.operatorToken.kind === K.AmpersandAmpersandToken) return reads(x.right, depth, judges);
      if (!judges && ts.isIfStatement(x)) return reads(x.thenStatement, depth, judges) || (x.elseStatement !== undefined && reads(x.elseStatement, depth, judges));
      return ts.forEachChild(x, (y) => reads(y, depth, judges)) === true;
    };
    // GitLab #3821: of the values a choice can give, one is limited by the caller and every other one is too, or
    // gives nobody. A value the request names, or any other, would be used in the caller's place.
    const each = (x: ts.ConditionalExpression | ts.BinaryExpression, limited: (side: ts.Expression) => boolean): boolean => {
      const sides = choices(x);
      const answers = sides.map(limited);
      return answers.includes(true) && sides.every((side, i) => answers[i] || asksOnly(unwrap(side)) || givesNobody(side));
    };
    // `[...<the caller's>, ...input.ids]` and `<the caller's>.concat(input.ids)`, a step on it or a const of it: a list
    // that something else than the caller's was joined to.
    const isJoined = (e0: ts.Expression, depth = 0): boolean => {
      const e = unwrap(e0);
      if (depth > MAX_VALUE_DEPTH) return true;
      return kept(joined, e, "", () => {
        const parts = (of: readonly ts.Expression[]): boolean =>
          of.some((p0) => {
            const p = ts.isSpreadElement(p0) ? p0.expression : p0;
            return mentions(p) ? !reads(p, 0, false) || isJoined(p, depth + 1) : foreign(p);
          });
        if (ts.isIdentifier(e)) {
          const b = shadowed(e) ? undefined : inits.get(e.text);
          return b != null && b.prop === undefined && isJoined(b.init, depth + 1);
        }
        if (ts.isArrayLiteralExpression(e)) return parts(e.elements);
        if (ts.isBinaryExpression(e)) return isJoined(e.left, depth + 1) || isJoined(e.right, depth + 1);
        if (ts.isConditionalExpression(e)) return isJoined(e.whenTrue, depth + 1) || isJoined(e.whenFalse, depth + 1);
        if (ts.isNewExpression(e) || (ts.isCallExpression(e) && /^(?:Array|Object)\.|^structuredClone$/.test(calleeName(e.expression) ?? ""))) return (e.arguments ?? []).some((a) => isJoined(a, depth + 1));
        if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression)) return false;
        // `.map(() => input.projectId)` puts the request's own value in it as well.
        return isJoined(e.expression.expression, depth + 1) || (/^(?:concat|with|toSpliced)$/.test(e.expression.name.text) && parts(e.arguments)) || (/^(?:map|flatMap|reduce|reduceRight)$/.test(e.expression.name.text) && e.arguments.some(foreign));
      });
    };
    const joined = new Map<string, boolean>();
    const limited = new Map<readonly ts.Expression[], boolean>();
    // The same of what the list is made of, and of a list that is the request's on another way (GitLab #4284). It only
    // adds to the rule above, which judges what has no parts here.
    const mixed = (e: ts.Expression): boolean => isJoined(e) || partsOf(e)?.every((p) => !p.joined || isOwnPart(p.x, p.joined) || (p.within !== undefined && eachIn(limited, p.within, (x) => mentions(x) && reads(x, 0, false)))) !== true;
    const isOwnPart = (x: ts.Expression, joined: Part["joined"]): boolean => !ts.isFunctionLike(x) && (mentions(x) ? reads(x, 0, false) || (joined === "named" && !isNamed(x)) : !(joined === "named" ? isNamed(x) : foreign(x)));
    // A lookup's options, or the filter itself (`findOneBy({ … })`).
    const lookup = (o: ts.ObjectLiteralExpression): boolean => {
      const where = propertyOf(o, "where", 0);
      if (!where.more && kindOf(where.found) === "caller") return true;
      const more = o.properties.some((p) => RELATION_OPTION.test(nameOf(p)) && valueOf(p) !== undefined && relations(valueOf(p)!));
      const names = new Set<string>();
      namesIn(o, names);
      return more || (!names.has("where") && madeKind(o, false, (name) => !LOOKUP_OPTION.test(name) && !RELATION_OPTION.test(name)) === "caller");
    };
    // The `where` of a related row (`include: { members: { where: { userId } } }`).
    const relations = (v: ts.Expression): boolean =>
      objectOf(v)?.properties.some((p) => {
        const inner = valueOf(p);
        return inner !== undefined && (nameOf(p) === "where" ? kindOf(gives(inner)) === "caller" : ts.isObjectLiteralExpression(unwrap(inner)) && relations(inner));
      }) === true;
    return !(ts.isExpression(n) && mixed(n)) && reads(n, 0, false);
  };
  // `!x`, `Boolean(x)` or `x == null`: it says whether there is a caller, not which one.
  const asksOnly = (n: ts.Node): boolean =>
    (ts.isPrefixUnaryExpression(n) && n.operator === K.ExclamationToken) || (ts.isCallExpression(n) && booleanArgument(n) !== undefined) || (ts.isBinaryExpression(n) && EQUALITY_OPS.has(n.operatorToken.kind) && (literal(n.left) ?? literal(n.right)) !== undefined);
  // `m.projectId` of `m = await findMember(ctx.session?.user?.id, …)`: a helper given an id that can be undefined, or a
  // whole session that may hold no user, and nothing else of the caller, may give anybody's row: "absent".
  // Else the helper calls the value comes from, each judged by what that helper looks up (GitLab #4285). Followed
  // through consts, members, choices and promise steps.
  type Origin = "absent" | readonly ts.CallExpression[];
  const originOf = (e0: ts.Expression, depth = 0): Origin => (depth > MAX_VALUE_DEPTH ? "absent" : kept(origins, unwrap(e0), "", () => readOrigin(unwrap(e0), depth)));
  const origins = new Map<string, Origin>();
  const readOrigin = (e: ts.Expression, depth: number): Origin => {
    const next = (x: ts.Expression): Origin => originOf(x, depth + 1);
    if (ts.isIdentifier(e)) {
      const b = shadowed(e) ? undefined : inits.get(e.text);
      return b != null ? next(b.init) : [];
    }
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return next(e.expression);
    if (ts.isConditionalExpression(e) || (ts.isBinaryExpression(e) && FALLBACK_OPS.has(e.operatorToken.kind))) {
      const sides = choices(e).map(next);
      return sides.includes("absent") ? "absent" : [...new Set((sides as (readonly ts.CallExpression[])[]).flat())];
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.AmpersandAmpersandToken) return next(e.right);
    if (!ts.isCallExpression(e)) return [];
    if (ts.isPropertyAccessExpression(e.expression)) {
      if (PROMISE_STEP.test(e.expression.name.text)) return next(e.expression.expression);
      if (FILTER_STEP.test(e.expression.name.text) || dropsUndefined(e) || BUILT_IN.test(accessChain(e.expression).root.getText()) || mentions(e.expression)) return [];
    } else if (!ts.isIdentifier(e.expression) || !moduleNames(e.getSourceFile()).has(e.expression.text)) return [];
    const handed = e.arguments.flatMap((a) => objectOf(a)?.properties.flatMap((p) => valueOf(p) ?? []) ?? [a]).filter((a) => mentions(a));
    return handed.length > 0 && handed.every((a) => isAbsent(a) || isUnprovenWhole(a)) ? "absent" : ts.isIdentifier(e.expression) && e.arguments.some((a) => mentions(a)) ? [e] : [];
  };
  // Whether the helper `h` may look up by an id that is undefined, or not the caller's, in what `call` hands it. One
  // id of the caller's that is there limits the rows, whatever another is. A helper that is not read is taken to
  // read the id of the user.
  const looksUpAnybody = (call: ts.CallExpression, h: HelperRead | undefined): boolean => {
    // `email: ctx.session.user.email` beside it throws when nobody is signed in.
    const beside = call.arguments.flatMap((a) => objectOf(a)?.properties.flatMap((p) => valueOf(p) ?? []) ?? [a]).filter((v) => mentions(v) && !isAbsent(v) && !isUnprovenWhole(v));
    if (beside.some((v) => gives(v).has("throws") && [...gives(v)].every((g) => g === "throws" || g === "caller" || g === "perhaps"))) return false;
    const unproven = (g: Given): boolean => g.has("missing") || g.has("unsure") || g.has("other");
    if (h && !h.unread) {
      const ids = new Map<string, number>(); // how many members from the first are read by `?.`
      for (const { slot, under } of h.dropped) ids.set(slot, Math.max(ids.get(slot) ?? 0, under === undefined ? 0 : under.split(".").length));
      const asked = [...ids].flatMap(([slot, optional]) => {
        const [index, ...path] = slot.split(".");
        const a = call.arguments[Number(index)];
        return a && mentions(a) && (path.length === 0 || OWN_ID.test(path.at(-1)!)) ? [valueAt(a, path, optional)] : [];
      });
      return asked.length > 0 && asked.every(unproven);
    }
    const handed = call.arguments.filter((a) => mentions(a));
    return handed.length > 0 && handed.every((a) => [...gives(a)].some(isMade) && [["user", "id"], ["userId"], ["id"]].every((path) => unproven(valueAt(a, path, path.length))));
  };
  // What a helper reads at `path` of the value `e0` it is handed at the place `at`, the first `optional` members by
  // `?.`. `present`: a default stands in where `e0` is missing.
  const valueAt = (e0: ts.Expression, path: readonly string[], optional: number, present = false, depth = 0, at: ts.Node = e0): Given => {
    const e = unwrap(e0);
    if (depth > MAX_VALUE_DEPTH || overspent(1)) return only("other");
    const next = (x: ts.Expression, there = present): Given => valueAt(x, path, optional, there, depth + 1, at);
    const all = [...gives(e)];
    const t = trail(e);
    // The id or the email of a user is there when the user is, but not in an object written out.
    const need = /^(?:id|sub|email)$/.test(path.at(-1) ?? "") && !all.some(isMade) ? path.length - 1 : path.length;
    if (t && path.length > 0 && [e, at].some((n) => holdsAt(n, [...t.path, ...path, ""], t.path.length + need))) return only("caller");
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    if (path.length > 0 && b && b.prop === undefined) return next(b.init);
    if (path.length > 0 && (ts.isConditionalExpression(e) || (ts.isBinaryExpression(e) && FALLBACK_OPS.has(e.operatorToken.kind)))) {
      const sides = choices(e);
      // A left side that holds a proved session is what there is.
      const sure = ts.isBinaryExpression(e) && sides.length > 1 ? next(e.left, false) : undefined;
      if (sure && sure.size > 0 && [...sure].every((g) => g === "caller")) return sure;
      return union(sides.map((x) => next(x, present || (sides.length > 1 && ts.isBinaryExpression(e) && x === e.left))));
    }
    const inner = path.length > 0 ? heldBy(e) : undefined;
    if (inner) return next(inner);
    if (path.length > 0 && ts.isObjectLiteralExpression(e) && !isTouched(e)) {
      const { names, loose } = layersOf(e);
      const own = names.get(path[0]!);
      const value = own === undefined ? undefined : valueOf(e.properties[own]!);
      const over = loose.filter((i) => own === undefined || i > own).map((i) => e.properties[i]!);
      if ((own === undefined || value) && over.every(ts.isSpreadAssignment)) {
        const found: Given[] = [];
        for (const p of over) { // a spread of nothing leaves what stands before it
          const g = valueAt(p.expression, path, Math.max(1, optional), false, depth + 1, at);
          // A user of null spread over another leaves null.
          found.push(path.length > 1 && g.size > 1 ? g : without(g, "missing"));
          if (!g.has("missing")) return union(found);
        }
        return union([...found, value ? valueAt(value, path.slice(1), optional - 1, false, depth + 1, at) : path.length > 1 && optional < 2 ? only("throws") : only("missing")]);
      }
    }
    let g: Given = present ? new Set(all.filter((x) => x !== "missing" && x !== "null").map((x) => (x === "perhaps" ? "caller" : x))) : new Set(all);
    path.forEach((name, i) => (g = union([...g].map((x) => (isMade(x) ? memberIn(x, name, depth + 1) : x === "nobody" ? only("missing") : stepFrom(x, i < optional ? "optional" : "plain", name))))));
    return g;
  };
  // `ctx.session` for `h.s` of `h = { s: ctx.session }`, which nothing writes to, and for `g()` of `g = () => ctx.session`.
  const heldBy = (e: ts.Expression): ts.Expression | undefined => {
    if (ts.isCallExpression(e)) {
      const f = e.arguments.length === 0 ? writtenFunction(e.expression) : undefined;
      return f && f.parameters.length === 0 ? callbackResult(f) : undefined;
    }
    if (!ts.isPropertyAccessExpression(e) && !ts.isElementAccessExpression(e)) return undefined;
    const of = unwrap(e.expression);
    const o = objectOf(heldBy(of) ?? of);
    if (!o || mergedIn.length > 0 || isTouched(o)) return undefined;
    const at = layersOf(o).names.get(ts.isPropertyAccessExpression(e) ? e.name.text : literalKey(e.argumentExpression));
    return at === undefined || layersOf(o).loose.some((i) => i > at) ? undefined : valueOf(o.properties[at]!);
  };
  const declaredFunction = (e0: ts.Expression): ts.FunctionDeclaration | undefined => {
    const e = unwrap(e0);
    const f = ts.isIdentifier(e) && !shadowed(e) && !inits.has(e.text) ? functions.get(e.text) : undefined;
    return f && !f.asteriskToken && within(e, f.parent) ? f : undefined;
  };
  // What the items of a list come from, followed through consts, members, choices, steps and functions written here
  // (GitLab #4284). `joined`: put beside others, or given on one way out of several. "named": where only a value the
  // request names refuses the list, so that rows anybody may see, kept so beside the caller's, do not. `within`: only
  // what is also in each of these is in it. Undefined: not read to the end.
  type Part = { x: ts.Expression; joined: false | "named" | "any"; within?: readonly ts.Expression[] };
  const onlyNamed = (parts: readonly Part[] | undefined): readonly Part[] | undefined => parts?.map((p) => ({ ...p, joined: p.joined && "named" }));
  const keptWithin = (parts: readonly Part[] | undefined, list: ts.Expression, depth: number): readonly Part[] | undefined => {
    const of = partsOf(list, depth + 1);
    const lists = of?.map(({ x }) => x); // one for all the parts, so that it is judged once
    return lists?.length ? parts?.map((p) => ({ ...p, within: p.within ?? lists })) : parts;
  };
  // Whether `judge` holds for each of a looked-in list, answered once for the parts that share it. Past the limit, no.
  const eachIn = (answers: Map<readonly ts.Expression[], boolean>, list: readonly ts.Expression[], judge: (x: ts.Expression) => boolean): boolean => {
    let r = answers.get(list);
    if (r === undefined) answers.set(list, (r = !overspent(list.length) && list.every((x) => judge(x))));
    return r;
  };
  const partsRead = new Map<ts.Node, readonly Part[] | undefined>();
  const partsOf = (e0: ts.Expression, depth = 0): readonly Part[] | undefined => {
    const e = unwrap(e0);
    if (partsRead.has(e)) return partsRead.get(e);
    if (depth > MAX_VALUE_DEPTH || overspent(1)) return undefined;
    partsRead.set(e, []); // a list made of itself
    const r = readParts(e, depth);
    partsRead.set(e, r);
    return r;
  };
  const LIST_OF = /^(?:map|flatMap|filter|flat|slice|sort|toSorted|reverse|toReversed|reduce|reduceRight|values|keys|entries)$/;
  const readParts = (e: ts.Expression, depth: number): readonly Part[] | undefined => {
    const self: readonly Part[] = [{ x: e, joined: false }];
    const all = (of: readonly ts.Expression[], joined: Part["joined"]): readonly Part[] | undefined => {
      const found = new Map<ts.Expression, Part>();
      for (const x of of) {
        const parts = partsOf(x, depth + 1);
        if (!parts || overspent(parts.length)) return undefined;
        for (const p of parts) {
          const before = found.get(p.x);
          found.set(p.x, { x: p.x, joined: [before?.joined, joined, p.joined].includes("any") ? "any" : before?.joined || joined || p.joined, within: before && !before.within ? undefined : p.within });
        }
      }
      return [...found.values()];
    };
    const list = checkedAgainst(e);
    if (list) return keptWithin(unchecked(e, depth, self, all), list, depth);
    return unchecked(e, depth, self, all);
  };
  const unchecked = (e: ts.Expression, depth: number, self: readonly Part[], all: (of: readonly ts.Expression[], joined: Part["joined"]) => readonly Part[] | undefined): readonly Part[] | undefined => {
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    if (b && b.prop === undefined) return all([b.init], false);
    // The member `name` of an object written out here.
    const memberParts = (of: ts.Expression, name: string): readonly Part[] | undefined | "unmade" => {
      const o = objectOf(of);
      const at = o && layersOf(o).names.get(name);
      const value = at !== undefined && !layersOf(o!).loose.some((i) => i > at) ? valueOf(o!.properties[at]!) : undefined;
      const made = value ? [value] : [...memberOf(of, name, "plain", depth)].filter(isMade);
      return made.length > 0 ? onlyNamed(all(made, false)) : "unmade";
    };
    const several = ts.isIdentifier(e) ? heldAt(e) : undefined;
    if (several) {
      const given = all(several.gifts.flatMap((g) => (g.from ? [] : [g.value])), several.gifts.length + (several.handed ? 1 : 0) > 1 ? "named" : false);
      const members = several.gifts.flatMap((g) => (g.from ? [memberParts(g.from.init, g.from.prop!)] : []));
      if (!given || members.some((m) => m === undefined)) return undefined;
      // What it is handed, or is taken out of an object not written here, stands for itself.
      const itself = several.handed || members.includes("unmade");
      return [...given, ...members.flatMap((m) => (m === "unmade" ? [] : m!.map((p) => ({ ...p, joined: p.joined || ("named" as const) })))), ...(itself ? [{ x: e, joined: "named" as const }] : [])];
    }
    if (b || ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      const parts = b ? memberParts(b.init, b.prop!) : ts.isPropertyAccessExpression(e) ? memberParts(e.expression, e.name.text) : memberParts((e as ts.ElementAccessExpression).expression, literalKey((e as ts.ElementAccessExpression).argumentExpression));
      return parts === "unmade" ? self : parts;
    }
    if (ts.isArrayLiteralExpression(e)) return all(e.elements.map((x) => (ts.isSpreadElement(x) ? x.expression : x)), "any");
    if (ts.isConditionalExpression(e) || (ts.isBinaryExpression(e) && FALLBACK_OPS.has(e.operatorToken.kind))) return all(choices(e), false);
    if (ts.isBinaryExpression(e)) return all([e.left, e.right], false);
    const callee = ts.isCallExpression(e) ? (calleeName(e.expression) ?? "") : "";
    if (/^Object\.(?:values|entries)$/.test(callee)) {
      const a = (e as ts.CallExpression).arguments[0];
      const objects = a ? [...gives(a)].filter(isMade).filter(ts.isObjectLiteralExpression) : [];
      if (objects.length > 0) return onlyNamed(all(objects.flatMap((o) => o.properties.flatMap((p) => (ts.isSpreadAssignment(p) ? p.expression : (valueOf(p) ?? [])))), "named"));
    }
    if (ts.isNewExpression(e) || /^(?:Array|Object)\.|^structuredClone$/.test(callee)) return all([...((e as ts.NewExpression | ts.CallExpression).arguments ?? [])], false);
    if (!ts.isCallExpression(e)) return self;
    const f = writtenFunction(e.expression) ?? declaredFunction(e.expression);
    if (f) {
      const parts = onlyNamed(all(returnedBy(f), "named"));
      // What it is handed and gives back is the argument, or the parameter's default; the call itself where neither is found.
      const handed = (x: ts.Expression): readonly Part[] => {
        const slot = slotIn(x, f, true);
        const found = slot ? argumentsAt(e.arguments, slot) : [x];
        const filled = slot?.length === 1 && found.length === 0 ? f.parameters[Number(slot[0])]!.initializer : undefined;
        return (filled && partsOf(filled, depth + 1)) ?? (found.length > 0 ? found : [e]).map((y) => ({ x: y, joined: false }));
      };
      const lists = new Map<readonly ts.Expression[], readonly ts.Expression[]>();
      for (const { within } of parts ?? []) if (within && !lists.has(within)) {
        if (overspent(within.length)) return undefined;
        lists.set(within, within.flatMap((w) => handed(w).map((y) => y.x)));
      }
      return parts?.flatMap((p) => handed(p.x).map((q) => ({ x: q.x, joined: p.joined || q.joined, within: p.within ? lists.get(p.within) : q.within })));
    }
    if (!ts.isPropertyAccessExpression(e.expression) || (dropsUndefined(e) && e.arguments.some((a) => objectOf(a) !== undefined))) return self;
    const { name, expression: from } = e.expression;
    if (/^(?:concat|with|toSpliced)$/.test(name.text)) {
      const [before, after] = [all([from], "named"), all(e.arguments.map((a) => (ts.isSpreadElement(a) ? a.expression : a)), "any")];
      return before && after && [...before, ...after];
    }
    // `input.ids.filter((id) => <a list>.includes(id))` is in both.
    const looked = name.text === "filter" ? lookedUp(e.arguments[0], true) : undefined;
    if (looked) return keptWithin(all([from], false), looked, depth);
    // `input.ids.reduce((all, id) => [...all, id], <the caller's>)` joins the two, unless it looks up what it adds.
    const folds = /^reduce/.test(name.text) ? e.arguments[0] : undefined;
    if (folds && holdsNode(folds, (x) => ts.isCallExpression(x) && ts.isPropertyAccessExpression(x.expression) && /^(?:includes|has)$/.test(x.expression.name.text) && isLimitedList(x.expression.expression) && !isOfCallback(x.expression.expression, folds))) return self;
    const seed = folds && e.arguments[1];
    const seeded = seed && partsOf(seed, depth + 1)?.length !== 0;
    const start = seeded ? all([seed], "any") : [];
    const source = all([from], seeded ? "named" : false);
    const parts = source && start && [...source, ...start];
    // `.map(() => input.projectId)` puts the request's own value in it as well.
    const put = /^(?:map|flatMap|reduce|reduceRight)$/.test(name.text) ? e.arguments.filter(foreign).map((x): Part => ({ x, joined: "any" })) : [];
    if (!parts) return undefined;
    if (put.length > 0 || parts.some((p) => p.joined)) return [...parts, ...put];
    return !LIST_OF.test(name.text) || e.arguments.some(limits) ? self : parts;
  };
  // Whether `n` is made of what the caller limits; in a helper, where the caller is one of the parameters, of any.
  const limiting = new Map<ts.Node, boolean>();
  const limits = (n: ts.Node): boolean => {
    if (!helper) return mentions(n);
    const known = limiting.get(n);
    if (known !== undefined) return known;
    counters.steps += 1;
    limiting.set(n, false); // a const that reads itself
    const b = ts.isIdentifier(n) && isReference(n) && !shadowed(n) ? inits.get(n.text) : undefined;
    const several = b === null ? givenTo.get((n as ts.Identifier).text) : undefined;
    const r = (ts.isIdentifier(n) && isReference(n) && slotIn(n, fn) !== undefined) || (b != null && limits(b.init)) || (b === null && helper && namesOf(fn).has((n as ts.Identifier).text)) || several?.some((g) => limits(g.value)) === true || ts.forEachChild(n, limits) === true;
    limiting.set(n, r);
    return r;
  };
  // Each value a function written out returns, but those a guard rules out.
  const returnedBy = (f: ts.FunctionLikeDeclaration): ts.Expression[] => {
    const block = f.body;
    if (!block || !ts.isBlock(block)) return block ? [block] : [];
    return returnsOf(block).flatMap((x) => (x.expression && isReached(x, block) ? [x.expression] : []));
  };
  const within = (n: ts.Node, x: ts.Node): boolean => x.pos <= n.pos && n.end <= x.end;
  // What a name given several values can hold where `e` reads it, and whether that may be what its function was handed.
  const heldAt = (e: ts.Identifier): { gifts: readonly Gift[]; handed: boolean } | undefined => {
    const known = givenTo.get(e.text);
    if (!known || !(shadowed(e) || inits.get(e.text) === null) || overspent(known.length)) return undefined;
    const f = rebinder(e) ?? fn;
    const isParameter = namesOf(f).has(e.text);
    const own = isParameter ? known.filter((g) => within(g.at, f)) : known;
    if (own.length === 0) return undefined;
    const last = own.findLast((g) => g.plain && g.at.end <= e.pos && within(e, g.at.parent));
    // One given in a function of its own may be given at any time.
    return { gifts: last ? own.filter((g) => g.at.pos >= last.at.pos || !within(e, g.inside)) : own, handed: isParameter && !last };
  };
  // `i.ids` of `i.ids`, as text, for a name and the members read of it.
  const placeOf = (e0: ts.Expression): { text: string; root: ts.Identifier } | undefined => {
    const e = unwrap(e0);
    if (ts.isIdentifier(e)) return { text: e.text, root: e };
    const of = ts.isPropertyAccessExpression(e) ? placeOf(e.expression) : undefined;
    return of && { text: `${of.text}.${(e as ts.PropertyAccessExpression).name.text}`, root: of.root };
  };
  // `if (ids.every((id) => <a list>.includes(id))) return ids`, `if (!<a list>.includes(id)) return []; return [id]`:
  // what a condition shows to be in a list the caller limits, and from where to where it holds. A name given another
  // value, and a member written to, is not taken from it.
  type Check = { root: ts.Identifier; list: ts.Expression; from: number; to: number };
  let checks: Map<string, Check[]> | undefined;
  const checkedAgainst = (e: ts.Expression): ts.Expression | undefined => {
    if (!ts.isIdentifier(e) && !ts.isPropertyAccessExpression(e)) return undefined;
    checks ??= readChecks();
    const place = checks.size > 0 ? placeOf(e) : undefined;
    const known = place && checks.get(place.text);
    if (!known || assigned.has(place.root.text) || (ts.isPropertyAccessExpression(e) && (written.has(e.name.text) || written.has(ANY)))) return undefined;
    return known.findLast((c) => !overspent(1) && c.from <= e.pos && e.end <= c.to && rebinder(c.root) === rebinder(place.root))?.list;
  };
  const readChecks = (): Map<string, Check[]> => {
    const found = new Map<string, Check[]>();
    const add = (shown: readonly Shown[], from: number, to: number): void => {
      for (const { text, root, list } of shown) {
        const known = found.get(text);
        if (known) known.push({ root, list, from, to });
        else found.set(text, [{ root, list, from, to }]);
      }
    };
    const visit = (n: ts.Node): void => {
      if (ts.isConditionalExpression(n)) for (const [side, truth] of [[n.whenTrue, true], [n.whenFalse, false]] as const) add(shownBy(n.condition, truth), side.pos, side.end);
      if (ts.isIfStatement(n)) {
        add(shownBy(n.expression, true), n.thenStatement.pos, n.thenStatement.end);
        const otherwise = shownBy(n.expression, false);
        if (n.elseStatement) add(otherwise, n.elseStatement.pos, n.elseStatement.end);
        if (otherwise.length > 0 && ts.isBlock(n.parent) && alwaysEnds(n.thenStatement)) add(otherwise, n.end, n.parent.end);
      }
      ts.forEachChild(n, visit);
    };
    visit(body);
    return found;
  };
  type Shown = { text: string; root: ts.Identifier; list: ts.Expression };
  const shownBy = (c0: ts.Expression, truth: boolean): Shown[] => {
    const c = unwrap(c0);
    counters.steps += 1;
    if (ts.isPrefixUnaryExpression(c) && c.operator === K.ExclamationToken) return shownBy(c.operand, !truth);
    if (ts.isBinaryExpression(c)) {
      const op = c.operatorToken.kind;
      if (op !== K.AmpersandAmpersandToken && op !== K.BarBarToken) return [];
      if ((op === K.AmpersandAmpersandToken) === truth) return [...shownBy(c.left, truth), ...shownBy(c.right, truth)];
      // `ids && !ids.every(…)` is false for no list at all, too.
      const there = op === K.AmpersandAmpersandToken ? placeOf(c.left)?.text : undefined;
      return there === undefined ? [] : shownBy(c.right, truth).filter((s) => s.text === there);
    }
    if (!ts.isCallExpression(c) || !ts.isPropertyAccessExpression(c.expression) || !c.arguments[0]) return [];
    const { name, expression: of } = c.expression;
    // `<a list>.some((p) => p === id)`: as `includes` reads it.
    const some = truth && name.text === "some" ? callbackResult(c.arguments[0]) : undefined;
    const [p, same] = some ? [(unwrap(c.arguments[0]) as ts.ArrowFunction).parameters[0]?.name, unwrap(some)] : [];
    if (p && same && ts.isIdentifier(p) && ts.isBinaryExpression(same) && /^={2,3}$/.test(ts.tokenToString(same.operatorToken.kind)!)) {
      const [left, right] = [placeOf(same.left), placeOf(same.right)];
      const id = left?.text === p.text ? right : right?.text === p.text ? left : undefined;
      return id && id.root.text !== p.text && isLimitedList(of) ? [{ ...id, list: of }] : [];
    }
    const item = /^(?:includes|has)$/.test(name.text);
    const place = placeOf(item ? c.arguments[0] : ts.isBinaryExpression(unwrap(of)) && isEmptyArray((unwrap(of) as ts.BinaryExpression).right) ? (unwrap(of) as ts.BinaryExpression).left : of);
    if (!place) return [];
    const list = item ? (truth && isLimitedList(of) ? of : undefined) : name.text === (truth ? "every" : "some") ? lookedUp(c.arguments[0], truth) : undefined;
    return list ? [{ ...place, list }] : [];
  };
  // The list each item is in for which `(id) => <a list>.includes(id)` is true, or its negation false.
  const lookedUp = (callback: ts.Expression | undefined, truth: boolean): ts.Expression | undefined => {
    const test = callbackResult(callback);
    const p = test && (unwrap(callback!) as ts.ArrowFunction | ts.FunctionExpression).parameters[0];
    if (!p || !ts.isIdentifier(p.name)) return undefined;
    const item = p.name.text;
    const names = (n: ts.Node): boolean => (ts.isIdentifier(n) && n.text === item && isReference(n)) || ts.forEachChild(n, names) === true;
    return shownBy(test, truth).find((s) => s.text === item && !names(s.list))?.list;
  };
  // A list that may limit what is looked up in it: in a helper one made of what it is handed, elsewhere any, judged by
  // what it holds. A text is none: one that holds the id itself includes it, whoever asks.
  const isLimitedList = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    if (b && b.prop === undefined && isText(unwrap(b.init))) return false;
    return !isText(e) && (!helper || limits(e));
  };
  const isOfCallback = (e: ts.Expression, callback: ts.Expression): boolean => {
    const root = placeOf(e)?.root;
    return root !== undefined && rebinder(root) === unwrap(callback);
  };
  const isText = (e: ts.Expression): boolean =>
    ts.isStringLiteralLike(e) || ts.isTemplateExpression(e) || (ts.isBinaryExpression(e) && e.operatorToken.kind === K.PlusToken) ||
    (ts.isCallExpression(e) && (/^(?:String|JSON\.stringify)$/.test(calleeName(e.expression) ?? "") || (ts.isPropertyAccessExpression(e.expression) && (e.expression.name.text === "join" || STRING_NORMALISER.test(e.expression.name.text)))));
  // The parameter of `f`, and the members of it, that `e0` is read from. `held`: a name given another value too stands for
  // what it was handed, or taken from.
  const slotIn = (e0: ts.Expression, f: ts.SignatureDeclaration, held = false, depth = 0): string[] | undefined => {
    const e = unwrap(e0);
    if (depth > MAX_VALUE_DEPTH) return undefined;
    const then = (of: ts.Expression, name: string): string[] | undefined => {
      const slot = slotIn(of, f, held, depth + 1);
      return slot && (name === ANY ? slot : [...slot, name]);
    };
    if (ts.isPropertyAccessExpression(e)) return then(e.expression, e.name.text);
    if (ts.isElementAccessExpression(e)) return then(e.expression, literalKey(e.argumentExpression));
    if (ts.isBinaryExpression(e) && FALLBACK_OPS.has(e.operatorToken.kind) && isEmptyObject(e.right)) return slotIn(e.left, f, held, depth + 1);
    if (!ts.isIdentifier(e)) return undefined;
    const by = rebinder(e);
    const b = by ? undefined : inits.get(e.text);
    if (b) return then(b.init, b.prop ?? ANY);
    const from = b === null && held ? givenTo.get(e.text)?.find((g) => g.from)?.from : undefined;
    if (from) return then(from.init, from.prop!);
    return (b === null && !held) || (by ?? fn) !== f ? undefined : namesOf(f).get(e.text)?.path;
  };
  // What a call hands over at that slot. Of the whole context only what the request sent is the request's.
  const argumentsAt = (args: readonly ts.Expression[], [index, ...path]: readonly string[]): ts.Expression[] => {
    let a = args[Number(index)];
    const over: ts.Expression[] = [];
    while (a && path.length > 0) {
      const o = objectOf(a);
      if (!o) break;
      const { names, loose } = layersOf(o);
      const at = names.get(path.shift()!);
      for (const i of loose) if (at === undefined || i > at) over.push(...[o.properties[i]!].filter(ts.isSpreadAssignment).map((p) => p.expression));
      a = at === undefined ? undefined : valueOf(o.properties[at]!);
    }
    return a && !((isCtx(a) || isOwnParam(a)) && !isInput(a) && !path.some((name) => INPUT_NAME.test(name))) ? [...over, a] : over;
  };
  // For a list made of what helpers give: each, unless it gives back something of the request's.
  const isHelperCall = (x: ts.Expression): x is ts.CallExpression & { expression: ts.Identifier } => ts.isCallExpression(x) && ts.isIdentifier(x.expression) && !declaredBelowTopLevel(x.expression);
  const ownLists = new Map<readonly ts.Expression[], boolean>();
  const callerLists = new Map<readonly ts.Expression[], boolean>();
  const listAsks = (list: ts.Expression): Proof[] =>
    helper || cautious ? [] : (partsOf(list) ?? []).flatMap(({ x, within }) => (isHelperCall(x) && !(within && eachIn(ownLists, within, readsCaller)) ? [asking(x, (h, find) => givesRequests(x, h, find))] : []));
  // Answered once: every key asks it, and an answer may not hang on how many asked before.
  const asking = (call: ts.CallExpression, judge: Extract<Proof, { asks: string }>["refused"]): Proof => {
    let answer: boolean | undefined;
    return { asks: (call.expression as ts.Identifier).text, refused: (h, find) => (answer ??= judge(h, find)) };
  };
  // Whether the helper `h` gives back what it is handed and that is the request's, a list another helper gives included.
  const givesRequests = (call: ts.CallExpression, h: HelperRead | undefined, find: (name: string) => HelperRead | undefined, depth = 0): boolean => {
    if (!h) return false;
    if (depth > MAX_VALUE_DEPTH) return true;
    const named = (a: ts.Expression): boolean => {
      const parts = partsOf(a);
      return !parts || overspent(parts.length) || parts.some(({ x, within }) => !(within && eachIn(callerLists, within, mentions)) && (isHelperCall(x) ? givesRequests(x, find(x.expression.text), find, depth + 1) : !mentions(x) && isNamed(x)));
    };
    const at = (slot: string): boolean => argumentsAt(call.arguments, slot.split(".")).some(named);
    return h.handsBack ? h.handsBack.some(({ slot, within }) => at(slot) && (!within || within.some(at))) : call.arguments.some(named);
  };
  // Whether the request names the value `n`, or something in it: the procedure's input, or `ctx.req.body`.
  const requested = new Map<ts.Node, boolean>();
  const isNamed = (n: ts.Node): boolean => {
    const known = requested.get(n);
    if (known !== undefined) return known;
    counters.steps += 1;
    requested.set(n, false); // a const that reads itself
    const b = ts.isIdentifier(n) && isReference(n) && !shadowed(n) ? inits.get(n.text) : undefined;
    const several = b === null ? givenTo.get((n as ts.Identifier).text) : undefined;
    const r =
      ((ts.isIdentifier(n) ? isReference(n) : ts.isPropertyAccessExpression(n)) && isInput(n as ts.Expression)) ||
      (ts.isPropertyAccessExpression(n) && REQUEST_BAG.test(n.name.text)) ||
      (b === null ? several === undefined || several.some((g) => isNamed(g.value)) : b !== undefined && isNamed(b.init)) ||
      ts.forEachChild(n, isNamed) === true;
    requested.set(n, r);
    return r;
  };
  // Whether `n` names the caller at all.
  const naming = new Map<ts.Node | string, boolean>(); // of a name, once for all its uses
  const mentioning = new Set<string>(); // the names that do, with the depth they were read at
  const mentions = (n: ts.Node, depth = 0, seen = new Set<string>()): boolean => {
    if (ts.isIdentifier(n) && !isReference(n)) return false;
    if (isIdentity(n)) return true;
    counters.steps += 1;
    const fresh = depth === 0 && seen.size === 0;
    const at = ts.isIdentifier(n) ? n.text : n;
    const known = fresh ? naming.get(at) : undefined;
    if (known !== undefined) return known;
    const b = ts.isIdentifier(n) && depth < 4 && !seen.has(n.text) ? inits.get(n.text) : undefined;
    const inner = b ? `${(n as ts.Identifier).text}:${depth}` : "";
    if (mentioning.has(inner)) return true;
    if (b) seen.add((n as ts.Identifier).text);
    const r = b ? mentions(b.init, depth + 1, seen) : ts.forEachChild(n, (c) => mentions(c, depth, seen)) === true;
    if (b && r) mentioning.add(inner);
    if (fresh) naming.set(at, r);
    return r;
  };
  // `and(…)` or `eq(…)`, where the module has no function of its own by that name.
  const isOperatorCall = (e: ts.Expression): boolean => {
    if (!ts.isCallExpression(e) || !ts.isIdentifier(e.expression) || !OPERATOR.test(e.expression.text)) return false;
    const own = moduleNames(e.getSourceFile()).get(e.expression.text);
    return !inits.has(e.expression.text) && !declared.has(e.expression.text) && (own === undefined || own.from !== undefined);
  };
  const INPUT_NAME = /^(?:input|rawInput)$/;
  // The procedure's own request input, or a value parsed from it.
  const isInput = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (depth > 6) return false;
    if (ts.isPropertyAccessExpression(e)) return INPUT_NAME.test(e.name.text) ? isOwnParam(e.expression) : isInput(e.expression, depth + 1);
    if (ts.isCallExpression(e)) {
      const callee = e.expression;
      if (ts.isPropertyAccessExpression(callee) && callee.name.text === "getRawInput") return isOwnParam(callee.expression);
      if (ts.isIdentifier(callee) && callee.text === "getRawInput") return params.has("getRawInput") && !shadowed(callee);
      const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isIdentifier(callee) ? callee.text : "";
      return /^(?:parse|safeParse|parseAsync|safeParseAsync)$/.test(name) && e.arguments.some((a) => isInput(a, depth + 1));
    }
    if (!ts.isIdentifier(e) || shadowed(e)) return false;
    const b = inits.get(e.text);
    if (b === undefined) return INPUT_NAME.test(e.text) && params.has(e.text);
    if (b === null) return false;
    if (b.prop !== undefined && INPUT_NAME.test(b.prop) && isOwnParam(b.init)) return true;
    return isInput(b.init, depth + 1);
  };
  // The input key (in a helper: the parameter slot) `e` evaluates to, or undefined.
  const inputKey = (e0: ts.Expression, depth = 0): string | undefined => {
    const e = unwrap(e0);
    if (depth > 6) return undefined;
    if (ts.isBinaryExpression(e) && (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken || e.operatorToken.kind === ts.SyntaxKind.BarBarToken)) {
      const [l, r] = [inputKey(e.left, depth + 1), inputKey(e.right, depth + 1)];
      return l !== undefined && r === l ? l : undefined;
    }
    if (ts.isConditionalExpression(e)) {
      const [l, r] = [inputKey(e.whenTrue, depth + 1), inputKey(e.whenFalse, depth + 1)];
      return l !== undefined && l === r ? l : undefined;
    }
    // GitLab #2213 (327-R3-1): `input.projectId.trim()` is still the request's key.
    if (ts.isCallExpression(e) && e.arguments.length === 0 && ts.isPropertyAccessExpression(e.expression) && STRING_NORMALISER.test(e.expression.name.text)) return cautious ? undefined : inputKey(e.expression.expression, depth + 1);
    const member = (of: ts.Expression, name: string): string | undefined => {
      if (!helper) return (cautious ? isWholeInput(of) : isInput(of)) ? name : undefined;
      const slot = inputKey(of, depth + 1);
      return slot === undefined ? undefined : `${slot}.${name}`;
    };
    if (ts.isPropertyAccessExpression(e)) return member(e.expression, e.name.text);
    if (!ts.isIdentifier(e) || shadowed(e)) return undefined;
    const b = inits.get(e.text);
    if (b === undefined) return slots.get(e.text);
    if (!b || (helper && b.fallback && !isEmptyObject(b.fallback))) return undefined;
    if (b.prop !== undefined) return member(b.init, b.prop);
    return inputKey(b.init, depth + 1);
  };
  // The procedure's input object itself (not a member of it): `input`, `opts.input`, `rawInput`, or
  // `await opts.getRawInput()`, directly or through a const.
  const isInputRoot = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (helper || depth > 6) return false;
    if (ts.isPropertyAccessExpression(e)) return INPUT_NAME.test(e.name.text) && isOwnParam(e.expression);
    if (ts.isCallExpression(e)) return ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "getRawInput" && isOwnParam(e.expression.expression);
    if (!ts.isIdentifier(e) || shadowed(e)) return false;
    const b = inits.get(e.text);
    if (b === undefined) return INPUT_NAME.test(e.text) && params.has(e.text);
    if (b === null) return false;
    if (b.prop !== undefined) return INPUT_NAME.test(b.prop) && isOwnParam(b.init);
    return isInputRoot(b.init, depth + 1);
  };
  // What a schema library made: an imported name, or a builder call without a step that gives other values. An
  // object or a function of the module's own with a `parse` can return anything.
  const isSchema = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (depth > 12) return false;
    if (ts.isPropertyAccessExpression(e)) return isSchema(e.expression, depth + 1);
    if (ts.isIdentifier(e)) {
      if (shadowed(e) || parameterNames.has(e.text)) return false;
      const b = inits.get(e.text);
      if (b !== undefined || declared.has(e.text)) return b != null && b.prop === undefined && isSchema(b.init, depth + 1);
      const own = moduleNames(e.getSourceFile()).get(e.text);
      return own === undefined ? e.text !== "JSON" : own.from !== undefined || (own.init !== undefined && isSchema(own.init, depth + 1));
    }
    const changes = (n: ts.Node): boolean => ts.isPropertyAccessExpression(n) && /^(?:transform|preprocess|pipe|overwrite|codec|decode|catch|default|prefault)$/.test(n.name.text);
    return ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && !changes(e.expression) && !e.arguments.some((a) => holdsNode(a, changes)) && isSchema(e.expression.expression, depth + 1);
  };
  // The same, or a value parsed from the whole of it. `result`: what `safeParse` gives, whose `data` is that.
  const isWholeInput = (e0: ts.Expression, result = false, depth = 0): boolean => {
    const e = unwrap(e0);
    if (depth > 6) return false;
    const opts = (x: ts.Expression): boolean => isOwnParam(x) && whole.has((unwrap(x) as ts.Identifier).text);
    const member = (of: ts.Expression, name: string): boolean => !result && (INPUT_NAME.test(name) ? opts(of) : name === "data" && isWholeInput(of, true, depth + 1));
    if (ts.isPropertyAccessExpression(e)) return member(e.expression, e.name.text);
    if (ts.isCallExpression(e)) {
      const name = ts.isPropertyAccessExpression(e.expression) ? e.expression.name.text : ts.isIdentifier(e.expression) ? e.expression.text : "";
      if (name === "getRawInput") return !result && (ts.isPropertyAccessExpression(e.expression) ? opts(e.expression.expression) : params.has(name) && !shadowed(e.expression as ts.Identifier));
      return ts.isPropertyAccessExpression(e.expression) && isSchema(e.expression.expression) && (result ? /^safeParse(?:Async)?$/ : /^parse(?:Async)?$/).test(name) && e.arguments[0] !== undefined && isWholeInput(e.arguments[0], false, depth + 1);
    }
    if (!ts.isIdentifier(e) || shadowed(e)) return false;
    const b = inits.get(e.text);
    if (b === undefined) return !result && INPUT_NAME.test(e.text) && params.has(e.text);
    return b !== null && (b.prop === undefined ? isWholeInput(b.init, result, depth + 1) : member(b.init, b.prop));
  };
  // The input keys at the operand positions of a read: each call argument (and the values of an
  // object literal passed to it, directly or through a const), and each side of an equality.
  const operandKeys = (read: ts.Node): string[] => {
    const found: string[] = [];
    const arg = (a0: ts.Expression, depth: number): void => {
      const k = inputKey(a0);
      if (k !== undefined) found.push(k);
      let a = unwrap(a0);
      if (ts.isIdentifier(a) && !shadowed(a)) {
        const b = inits.get(a.text);
        if (b && b.prop === undefined && ts.isObjectLiteralExpression(unwrap(b.init))) a = unwrap(b.init);
      }
      if (!ts.isObjectLiteralExpression(a) || depth > 4) return;
      for (const p of a.properties) {
        // GitLab #2213 (327-R3-1): a Prisma `AND` array scopes the lookup like a plain where, so its
        // elements are read; an `OR` or `NOT` array does not, and is not.
        const and = ts.isPropertyAssignment(p) && propertyKeyName(p) === "AND" && ts.isArrayLiteralExpression(unwrap(p.initializer));
        if (and) for (const el of (unwrap((p as ts.PropertyAssignment).initializer) as ts.ArrayLiteralExpression).elements) arg(el, depth + 1);
        else if (ts.isPropertyAssignment(p)) arg(p.initializer, depth + 1);
        else if (ts.isShorthandPropertyAssignment(p)) arg(p.name, depth + 1);
        // `{ ...input, userId }`: every key of the request's input reaches the lookup.
        else if (ts.isSpreadAssignment(p) && isInputRoot(p.expression)) found.push(ANY_INPUT_KEY);
      }
    };
    const visit = (x: ts.Node): void => {
      if (ts.isCallExpression(x)) for (const a of x.arguments) arg(a, 0);
      if (ts.isBinaryExpression(x) && EQUALITY_OPS.has(x.operatorToken.kind)) for (const side of [x.left, x.right]) {
        const k = inputKey(side);
        if (k !== undefined) found.push(k);
      }
      ts.forEachChild(x, visit);
    };
    visit(read);
    return found;
  };
  // An object literal, directly or through a const.
  const objectOf = (e0: ts.Expression): ts.ObjectLiteralExpression | undefined => {
    const e = unwrap(e0);
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    const o = b && b.prop === undefined ? unwrap(b.init) : e;
    return ts.isObjectLiteralExpression(o) ? o : undefined;
  };
  // The operands that filter a lookup, each an equality and all joined by AND: the keys (in a helper: the
  // slots) and whether the caller's own id is one. Anything else in the filter only narrows it, except
  // an OR in a query's text, which voids the whole.
  // `seen`: the least depth each expression was read at, so a const named many times is read once a depth.
  type Filter = { keys: string[]; caller: boolean; seen?: Map<ts.Node, number>; builder?: boolean };
  const callerPart = (e0: ts.Expression, depth = 0): "id" | "object" | undefined => {
    const e = unwrap(e0);
    if (depth > 6) return undefined;
    if (ts.isCallExpression(e) && e.arguments.length === 0 && ts.isPropertyAccessExpression(e.expression) && STRING_NORMALISER.test(e.expression.name.text)) return callerPart(e.expression.expression, depth + 1) === "id" ? "id" : undefined;
    const member = (of: ts.Expression, name: string): "id" | "object" | undefined => (cautious && !IDENTITY_MEMBER.test(name) && !OWN_ID.test(name) ? undefined : (IDENTITY_MEMBER.test(name) && isCtx(of)) || callerPart(of, depth + 1) === "object" ? (CALLER_ID.test(name) ? "id" : "object") : undefined);
    if (ts.isPropertyAccessExpression(e)) return member(e.expression, e.name.text);
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    return b && !(b.fallback && !isEmptyObject(b.fallback)) ? (b.prop === undefined ? callerPart(b.init, depth + 1) : member(b.init, b.prop)) : undefined;
  };
  // Whether the function writes to a member of anything, or hands a call (but a lookup or `next`) the context or an
  // object of the caller's, which that call may write to. Either can change the caller a guard has judged (576-S2-2).
  let changed: boolean | undefined;
  const mayChange = (): boolean => (changed ??= written.size > 0 || mergedIn.length > 0 || handsOver(body));
  const handsOver = (n: ts.Node): boolean => (ts.isCallExpression(n) && !runsNext(n) && !dropsUndefined(n) && !BUILT_IN.test(accessChain(n.expression).root.getText()) && n.arguments.some(isWhole)) || ts.forEachChild(n, handsOver) === true;
  const isWhole = (n: ts.Node): boolean => {
    if (ts.isFunctionLike(n) || (ts.isIdentifier(n) && !isReference(n))) return false;
    if (ts.isPropertyAccessExpression(n) || ts.isIdentifier(n)) return !CALLER_ID.test(ts.isIdentifier(n) ? n.text : n.name.text) && (mentions(n) || isCtx(n));
    return ts.forEachChild(n, isWhole) === true;
  };
  // `ctx.user` for `auth.user` of `auth = { user: ctx.user }`, where nothing spreads over that member or changes one.
  const writtenOut = (e: ts.PropertyAccessExpression | ts.ElementAccessExpression): ts.Expression | undefined => {
    const o = objectOf(e.expression);
    const name = ts.isPropertyAccessExpression(e) ? e.name.text : literalKey(e.argumentExpression);
    const at = o && layersOf(o).names.get(name);
    return o === undefined || at === undefined || layersOf(o).loose.some((i) => i > at) || mayChange() ? undefined : valueOf(o.properties[at]!);
  };
  // The members `e` is read through from its root, consts followed. `sure`: how many of them must hold a value
  // for `e` to have one: those an optional chain steps over. A const of anything else is a root of its own.
  type Trail = { path: string[]; sure: number };
  const trail = (e0: ts.Expression, depth = 0): Trail | undefined => {
    const e = unwrap(e0);
    if (depth > 12) return undefined;
    // `chained`: a missing `of` gives undefined; without it, reading a member of one throws.
    const then = (of0: ts.Expression, name: string | undefined, chained: boolean, optional = false): Trail | undefined => {
      const { t, empty } = orEmpty(of0, depth + 1);
      return t && { path: name === undefined ? t.path : [...t.path, name], sure: optional || empty ? t.path.length : chained ? t.sure : 0 };
    };
    const chained = ts.isOptionalChain(e);
    const out = ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) ? writtenOut(e) : undefined;
    const through = out && trail(out, depth + 1);
    if (through) return through;
    if (ts.isPropertyAccessExpression(e)) return then(e.expression, e.name.text, chained, e.questionDotToken !== undefined);
    if (ts.isElementAccessExpression(e)) return literalKey(e.argumentExpression) !== ANY ? then(e.expression, literalKey(e.argumentExpression), chained, e.questionDotToken !== undefined) : undefined;
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
      const { name, expression, questionDotToken } = e.expression;
      return then(expression, STRING_NORMALISER.test(name.text) ? undefined : `${name.text}(${e.arguments.map((a) => a.getText()).join()})`, chained, questionDotToken !== undefined);
    }
    if (!ts.isIdentifier(e) || shadowed(e)) return undefined;
    const b = inits.get(e.text);
    const root = { path: [e.text], sure: 0 };
    // A name with a default has a value whether its source has one or not.
    return b === undefined || b?.fallback ? root : b === null ? undefined : ((b.prop === undefined ? trail(b.init, depth + 1) : then(b.init, b.prop, false)) ?? root);
  };
  // `x` for `x ?? {}`, or for a name taken out with the default `{}`: a member of it is read as `x?.` reads it.
  const orEmpty = (e0: ts.Expression, depth: number): { t: Trail | undefined; empty: boolean } => {
    const e = unwrap(e0);
    if (depth > 12) return { t: undefined, empty: false };
    if (ts.isBinaryExpression(e) && FALLBACK_OPS.has(e.operatorToken.kind) && isEmptyObject(e.right)) return { t: trail(e.left, depth), empty: true };
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    if (b?.fallback && isEmptyObject(b.fallback)) return { t: sourceTrail(b, depth), empty: true };
    const init = b && b.prop === undefined ? unwrap(b.init) : undefined;
    const source = init && (ts.isIdentifier(init) || ts.isBinaryExpression(init)) ? orEmpty(init, depth + 1) : undefined;
    return source?.empty ? source : { t: trail(e, depth), empty: false };
  };
  // What a destructured name is taken from, its default set aside.
  const sourceTrail = (b: Binding, depth = 0): Trail | undefined => {
    const { t, empty } = orEmpty(b.init, depth + 1);
    return t && { path: [...t.path, b.prop!], sure: empty ? t.path.length : 0 };
  };
  // Whether a member on `path`, of an object written out here, is written to after the place `from`: a check there says
  // nothing of what it holds then (576-R2-5).
  const isOverwritten = (path: readonly string[], from: number): boolean => {
    const b = written.size > 0 || mergedIn.length > 0 ? inits.get(path[0]!) : undefined;
    const o = b && b.prop === undefined ? unwrap(b.init) : undefined;
    if (!o || !(ts.isObjectLiteralExpression(o) || ts.isArrayLiteralExpression(o) || (ts.isCallExpression(o) && calleeName(o.expression) === "Object.assign"))) return false;
    return path.slice(1).some((name, i) => {
      const writes = written.get(name) ?? [];
      return overspent(writes.length + mergedIn.length) || [...writes, ...mergedIn].some((w) => w.at > from && reaches(w.to, o, i > 0));
    });
  };
  // What a condition says of a value: it is not null, not undefined, or neither.
  type Fact = { path: string[]; not: "null" | "undefined" | "either" };
  const facts = new Map<string, Fact[]>();
  // The facts that hold when `e` is true (`truth`) or false.
  const factsOf = (e0: ts.Expression, truth: boolean): Fact[] => {
    const e = unwrap(e0);
    counters.steps += 1;
    const of = (x: ts.Expression, not: Fact["not"]): Fact[] => {
      const t = trail(x);
      if (t && isOverwritten(t.path, x.pos)) return [];
      // A value that is not undefined has every member its optional chain steps over.
      return t ? [{ path: t.path, not }, ...(not === "undefined" && t.sure > 0 ? [{ path: t.path.slice(0, t.sure), not: "either" as const }] : [])] : [];
    };
    if (ts.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) return factsOf(e.operand, !truth);
    const coerced = booleanArgument(e);
    if (coerced) return factsOf(coerced, truth);
    if (!ts.isBinaryExpression(e)) return truth ? of(e, "either") : [];
    const op = e.operatorToken.kind;
    if (op === K.AmpersandAmpersandToken || op === K.BarBarToken) return (op === K.AmpersandAmpersandToken) === truth ? [...factsOf(e.left, truth), ...factsOf(e.right, truth)] : [];
    if (!EQUALITY_OPS.has(op)) return [];
    const [x, value] = literal(e.left) !== undefined || ts.isStringLiteralLike(unwrap(e.left)) ? [unwrap(e.right), unwrap(e.left)] : [unwrap(e.left), unwrap(e.right)];
    const same = (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken) === truth;
    if (ts.isTypeOfExpression(x) && ts.isStringLiteralLike(value)) return value.text === "undefined" ? (same ? [] : of(x.expression, "undefined")) : same ? of(x.expression, value.text === "object" ? "undefined" : "either") : [];
    const lit = literal(value);
    if (lit === "true" || lit === "false") return isCoerced(x) ? factsOf(x, same === (lit === "true")) : [];
    return same || (lit !== "null" && lit !== "undefined") ? [] : of(x, op === K.EqualsEqualsToken || op === K.ExclamationEqualsToken ? "either" : lit);
  };
  const factsWhen = (e: ts.Expression, truth: boolean): Fact[] => {
    const at = `${e.pos}:${e.end}:${truth}`;
    let r = facts.get(at);
    if (r === undefined) facts.set(at, (r = factsOf(e, truth)));
    return r;
  };
  // Whether `s` stops the function: a throw, or, in a helper, a falsy result.
  const refuses = (s: ts.Statement | undefined): boolean => {
    if (!s || runsNext(s) || returnsOf(s).some((x) => !helper || !isFalsyReturn(x))) return false;
    const last = ts.isBlock(s) ? s.statements.at(-1) : s;
    return last !== undefined && (ts.isThrowStatement(last) || ts.isReturnStatement(last));
  };
  const isFalsyReturn = (x: ts.ReturnStatement): boolean => {
    const lit = x.expression ? literal(x.expression) : "undefined";
    return lit !== undefined && !LITERAL_VALUE[lit];
  };
  // What holds after the statement `s`: `if (!<x>) throw …`, or a throw in its else branch.
  const guardFacts = (s: ts.Statement): Fact[] => {
    counters.steps += 1;
    const found: Fact[] = [];
    // `else if` too: the request goes on only when no part of the chain refused it.
    for (let at: ts.Statement | undefined = s; at && ts.isIfStatement(at) && !runsNext(at.expression); at = at.elseStatement) {
      if (at.elseStatement && !ts.isIfStatement(at.elseStatement) && refuses(at.elseStatement)) found.push(...factsWhen(at.expression, true));
      if (!refuses(at.thenStatement)) break;
      found.push(...factsWhen(at.expression, false));
    }
    return found;
  };
  // The guards of the function's own statements that stand before anything runs `next` (in a helper: returns a
  // value). They refuse the request wherever they stand among those, before the lookup or after it.
  // A `try` around them counts when its catch refuses too.
  let guards: Fact[] | undefined;
  const guardsOf = (list: readonly ts.Statement[]): Fact[] => {
    const found: Fact[] = [];
    for (const s of list) {
      const whole = ts.isTryStatement(s) && (!s.catchClause || refuses(s.catchClause.block)) && !(s.finallyBlock && (runsNext(s.finallyBlock) || returnsOf(s.finallyBlock).length > 0));
      found.push(...(whole ? guardsOf(s.tryBlock.statements) : guardFacts(s)));
      if (runsNext(s) || (helper && returnsOf(s).some((x) => !isFalsyReturn(x)))) break;
    }
    return found;
  };
  // What the guards of a block say, read once for all its statements: `place`, the statement each fact is of. One fact
  // said again adds nothing, so a block costs its length and not that times the values read in it.
  type Said = { facts: Fact[]; place: Map<Fact, number>; at: Map<ts.Node, number> };
  const blocks = new Map<ts.Block, Said>();
  const saidIn = (block: ts.Block): Said => {
    let r = blocks.get(block);
    if (r) return r;
    blocks.set(block, (r = { facts: [], place: new Map(), at: new Map() }));
    const known = new Set<string>();
    for (const [i, s] of block.statements.entries()) {
      r.at.set(s, i);
      for (const f of guardFacts(s)) {
        const key = [f.not, ...f.path].join("\0");
        if (known.has(key)) continue;
        known.add(key);
        r.facts.push(f);
        r.place.set(f, i);
      }
    }
    return r;
  };
  // The facts of a list whose path starts with the first `need` members of `path`: no other says anything of it.
  const indexes = new Map<readonly Fact[], Map<number, Map<string, Fact[]>>>();
  const about = (list: readonly Fact[], path: readonly string[], need: number): readonly Fact[] => {
    if (list.length < 8) return list;
    const byNeed = indexes.get(list) ?? new Map<number, Map<string, Fact[]>>();
    indexes.set(list, byNeed);
    let byStart = byNeed.get(need);
    if (byStart === undefined) {
      byNeed.set(need, (byStart = new Map()));
      for (const f of list) {
        const start = f.path.slice(0, need).join("\0");
        const same = byStart.get(start);
        if (same) same.push(f);
        else byStart.set(start, [f]);
      }
    }
    return byStart.get(path.slice(0, need).join("\0")) ?? [];
  };
  // `a && b && c`, read once for all its operands: what each says to those after it. `place`: the operand to the
  // right of each `&&`, and the operand each fact is of.
  type Chain = { top: ts.BinaryExpression; facts: Fact[]; place: Map<ts.Node | Fact, number> };
  const chains = new Map<ts.Node, Chain>();
  const chainOf = (p: ts.BinaryExpression): Chain => {
    const known = chains.get(p);
    if (known) return known;
    const op = p.operatorToken.kind;
    const same = (n: ts.Node): n is ts.BinaryExpression => ts.isBinaryExpression(n) && n.operatorToken.kind === op;
    let top = p;
    while (same(top.parent) && top.parent.left === top) top = top.parent;
    const spine = [top];
    while (same(spine.at(-1)!.left)) spine.push(spine.at(-1)!.left as ts.BinaryExpression);
    spine.reverse();
    const chain: Chain = { top, facts: [], place: new Map() };
    [spine[0]!.left, ...spine.map((b) => b.right)].forEach((operand, i) => {
      for (const f of factsWhen(operand, op === K.AmpersandAmpersandToken)) {
        chain.facts.push(f);
        chain.place.set(f, i);
      }
    });
    spine.forEach((b, i) => {
      chain.place.set(b, i + 1);
      chains.set(b, chain);
    });
    return chain;
  };
  // Whether a value is there at `n` for the first `need` members of `path`, or `path` itself is not undefined; with
  // `but`, whether the value at `need` is at least not that one.
  const holdsAt = (n: ts.Node, path: readonly string[], need: number, but?: "null"): boolean => {
    const missing = new Set(["null", "undefined"]);
    const met = (f: Fact): boolean => {
      let shared = 0;
      while (shared < f.path.length && shared < path.length && f.path[shared] === path[shared]) shared += 1;
      const whole = shared === f.path.length;
      if (whole && shared === need && f.not !== "either") missing.delete(f.not);
      if (missing.size === 0 || (but && !missing.has(but))) return true;
      if (f.not === "null") return false; // undefined is not null either
      // A member that has a value has a value above it.
      return (whole && shared === path.length) || (whole && f.not === "undefined" ? shared - 1 : shared) >= need;
    };
    if (about((guards ??= ts.isBlock(body) ? guardsOf(body.statements) : []), path, need).some(met)) return true;
    let at = n;
    while (at !== fn && at.parent) {
      const p = at.parent;
      if (overspent(1)) return false; // no fact is found, so the value is not taken to be there
      if (ts.isBinaryExpression(p) && (p.operatorToken.kind === K.AmpersandAmpersandToken || p.operatorToken.kind === K.BarBarToken)) {
        const { top, facts: all, place } = chainOf(p);
        const own = at === p.right ? place.get(p)! : 0;
        if (about(all, path, need).some((f) => place.get(f)! < own && met(f))) return true;
        at = top; // go on above the whole chain
        continue;
      }
      if (ts.isBlock(p) && p !== body) {
        const { facts: all, place, at: order } = saidIn(p);
        const own = order.get(at)!;
        if (about(all, path, need).some((f) => place.get(f)! < own && met(f))) return true;
      }
      const given =
        ts.isConditionalExpression(p) && at !== p.condition ? factsWhen(p.condition, at === p.whenTrue)
        : ts.isIfStatement(p) && at !== p.expression ? factsWhen(p.expression, at === p.thenStatement)
        : [];
      if (about(given, path, need).some(met)) return true;
      at = p;
    }
    return false;
  };
  // 374-S3-2: whether the caller's id is there for every caller. Prisma drops a filter whose value is undefined,
  // so `ctx.session?.user?.id` finds any member when nobody is signed in. It is there when no `?.` stands in it
  // and it is the id of a user object, or when the middleware refuses the request without it.
  const isPresent = (v: ts.Expression): boolean => {
    const t = trail(v);
    if (!t) return false;
    const need = /^(?:id|sub)$/.test(t.path.at(-1)!) ? t.sure : t.path.length;
    return need === 0 || holdsAt(v, t.path, need);
  };
  // GitLab #3754, #3810, #3821: what a value can be in a request nobody signed and nothing refuses. One rule: a lookup
  // is credited only when every way the value it filters by can come about is read, and each gives the signed-in
  // caller's own or an id nobody has. What is not read is never taken for either.
  //   caller:  the caller's own, and there: a guard refuses the request without it, or it is the id of a user read plainly
  //   perhaps: the caller's own, which nothing shows to be there (`ctx.user`). A plain read of a member of it throws; by
  //            itself it is taken to have a value (GitLab #3795)
  //   nobody, null: an id nobody has; Prisma refuses null
  //   missing: undefined, which Prisma drops
  //   throws:  reading it throws, which refuses the request where nothing catches it
  //   unsure:  what code this does not read makes of a caller who may be missing
  //   other:   anything else: a value the request names, one the code makes up, one from a call not read here
  // An object or array written out, and an `Object.assign`, stands for itself and is read by the member asked for.
  type Made = ts.ObjectLiteralExpression | ts.ArrayLiteralExpression | ts.CallExpression;
  type Gives = "caller" | "perhaps" | "nobody" | "null" | "missing" | "throws" | "unsure" | "other" | Made;
  type Given = ReadonlySet<Gives>;
  const only = (...g: Gives[]): Given => new Set(g);
  const union = (parts: readonly Given[]): Given => {
    const all = new Set(parts.flatMap((p) => [...p]));
    return all.size > MAX_VALUES ? only("other") : all;
  };
  const without = (g: Given, ...drop: Gives[]): Given => new Set([...g].filter((x) => !drop.includes(x)));
  const isMade = (g: Gives): g is Made => typeof g !== "string";
  // Each answer is kept, so a const named many times, in objects spread into each other, is read once.
  const kept = <T>(answers: Map<string, T>, n: ts.Node, more: string, judge: () => T): T => {
    const at = `${n.pos}:${n.end}:${n.kind}:${more}`;
    let r = answers.get(at);
    if (r === undefined) {
      counters.steps += 1;
      answers.set(at, (r = judge()));
    }
    return r;
  };
  const nobodys = new Map<string, boolean>();
  const properties = new Map<string, Property>();
  const held = new Map<string, Given>();
  const given = new Map<ts.Node, Given>();
  // Every value read, and every part of an object looked at for one. Past MAX_VALUE_STEPS in one function, nothing
  // more is read: what is left is "other", so the row reports.
  let spent = 0;
  const overspent = (by: number): boolean => {
    if (spent > MAX_VALUE_STEPS) return true;
    counters.steps += by;
    spent += by;
    return false;
  };
  const gives = (e0: ts.Expression, depth = 0): Given => {
    const e = unwrap(e0);
    let r = given.get(e);
    if (r !== undefined) return r;
    given.set(e, only("other")); // a const that reads itself
    if (overspent(1)) return only("other");
    r = guarded(e, depth > MAX_VALUE_DEPTH ? only("other") : valuesOf(e, depth));
    given.set(e, r);
    return r;
  };
  // What is left of `r` where a guard says something of `e`.
  const guarded = (e: ts.Expression, r: Given): Given => {
    if (!["perhaps", "null", "missing", "unsure"].some((g) => r.has(g as Gives))) return r;
    const there = isThere(e);
    const set = there || isThere(e, false);
    if (there || isThere(e, "null")) r = without(r, "null");
    if (!set) return r;
    // `if (!w) throw` says nothing of what `w = Object.fromEntries(…)` holds: it is an object either way.
    return new Set([...without(r, "missing")].map((g) => (g === "perhaps" && there) || (g === "unsure" && !isBuilt(e)) ? (there ? "caller" : "perhaps") : g));
  };
  const isBuilt = (e: ts.Expression): boolean => {
    const init = ts.isIdentifier(e) ? inits.get(e.text) : undefined;
    const call = init && init.prop === undefined ? unwrap(init.init) : undefined;
    return call !== undefined && (ts.isNewExpression(call) || (ts.isCallExpression(call) && BUILT_IN.test(accessChain(call.expression).root.getText())));
  };
  const isAbsent = (e: ts.Expression): boolean => gives(e).has("missing") || gives(e).has("unsure") || (gives(e).has("other") && mentions(e));
  // Nothing but an id nobody has, null or undefined. A set left empty, or that only throws, is not one.
  const givesNobody = (e: ts.Expression, depth = 0): boolean =>
    kept(nobodys, e, `${depth}`, () => {
      const all = [...without(gives(e), "throws")];
      return all.length > 0 && all.every((g) => {
        if (!isMade(g)) return g === "nobody" || g === "null" || g === "missing";
        if (ts.isCallExpression(g) || isTouched(g)) return false;
        const parts = ts.isObjectLiteralExpression(g) ? g.properties.map(valueOf) : g.elements;
        return depth < 4 && parts.every((v) => v !== undefined && givesNobody(v, depth + 1));
      });
    });
  // Whether a guard leaves `e` with a value: not null and not undefined, or only not null, or only not undefined (`false`).
  const isThere = (e: ts.Expression, what: "null" | boolean = true): boolean => {
    const t = ts.isIdentifier(e) || ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e) || ts.isCallExpression(e) ? trail(e) : undefined;
    return t !== undefined && holdsAt(e, what === false ? t.path : [...t.path, ""], t.path.length, what === "null" ? "null" : undefined);
  };
  // The sides of `a ? b : c`, `a ?? b` or `a || b` that can be the value: not the one that stands for no caller when
  // the caller is there.
  const choices = (e: ts.ConditionalExpression | ts.BinaryExpression): ts.Expression[] => {
    if (ts.isConditionalExpression(e)) {
      const truth = settledTruth(e.condition);
      return truth === undefined ? [e.whenTrue, e.whenFalse] : [truth ? e.whenTrue : e.whenFalse];
    }
    return isSure(e.left) ? [e.left] : [e.left, e.right];
  };
  // The answer of a condition on a value that is there: `x`, `!x`, `Boolean(x)`.
  const settledTruth = (e0: ts.Expression): boolean | undefined => {
    let [c, truth] = [unwrap(e0), true];
    while (ts.isPrefixUnaryExpression(c) && c.operator === K.ExclamationToken) [c, truth] = [unwrap(c.operand), !truth];
    return isSure(booleanArgument(c) ?? c) ? truth : undefined;
  };
  const isSure = (e: ts.Expression): boolean => gives(e).size > 0 && [...gives(e)].every((g) => g === "caller" || g === "throws" || isMade(g)) && !(gives(e).size === 1 && gives(e).has("throws"));
  // The default of a destructured name, unless its source is there.
  const fallbackOf = (e: ts.Identifier): ts.Expression | undefined => {
    const b = shadowed(e) ? undefined : inits.get(e.text);
    if (!b?.fallback) return undefined;
    const t = [...gives(b.init)].some(isMade) ? undefined : sourceTrail(b);
    // An object written out says itself whether the member is there.
    if (!t) return [...gives(b.init), ...memberOf(b.init, b.prop!, "plain", 0)].some((g) => g === "missing" || g === "unsure" || g === "other" || g === "perhaps") ? b.fallback : undefined;
    const need = /^(?:id|sub)$/.test(b.prop!) && t.path.length > 1 ? t.sure : t.path.length;
    return need === 0 || holdsAt(e, t.path, need) ? undefined : b.fallback;
  };
  const valuesOf = (e: ts.Expression, depth: number): Given => {
    const next = (x: ts.Expression): Given => gives(x, depth + 1);
    const lit = literal(e);
    if (lit === "undefined") return only("missing");
    if (lit === "null") return only("null");
    if (lit !== undefined) return only(LITERAL_VALUE[lit] && lit !== "minus1" ? "other" : "nobody");
    if (ts.isStringLiteralLike(e)) return only(NOBODYS_ID.test(e.text) ? "nobody" : "other");
    if (ts.isObjectLiteralExpression(e) || ts.isArrayLiteralExpression(e)) return only(e);
    if (ts.isIdentifier(e)) {
      const b = shadowed(e) ? undefined : inits.get(e.text);
      if (!b) return only("other");
      if (b.prop === undefined) return next(b.init);
      const own = isIdentity(e) ? only("perhaps") : memberOf(b.init, b.prop, "plain", depth);
      if (!b.fallback) return own;
      const fallback = fallbackOf(e);
      const there = without(own, "missing");
      if (!fallback && [...gives(b.init)].some(isMade)) return there;
      if (!fallback) return new Set([...without(there, "null")].map((g) => (g === "perhaps" ? "caller" : g)));
      return ["missing", "perhaps", "unsure", "other"].some((g) => own.has(g as Gives)) ? union([there, next(fallback)]) : there;
    }
    if (ts.isPropertyAccessExpression(e) || (ts.isElementAccessExpression(e) && literalKey(e.argumentExpression) !== ANY)) {
      return isIdentity(e) ? only("perhaps") : memberOf(e.expression, ts.isPropertyAccessExpression(e) ? e.name.text : literalKey(e.argumentExpression), stepOf(e), depth);
    }
    if (ts.isConditionalExpression(e)) return union(choices(e).map(next));
    if (ts.isBinaryExpression(e)) {
      const op = e.operatorToken.kind;
      if (FALLBACK_OPS.has(op)) {
        const left = next(e.left);
        if (!(["missing", "null", "perhaps", "unsure", "other"] as const).some((g) => left.has(g)) && !(op === K.BarBarToken && left.has("nobody"))) return left;
        return union([new Set([...without(left, "missing", "null")].map((g) => (g === "perhaps" ? "caller" : g))), next(e.right)]);
      }
      if (op === K.AmpersandAmpersandToken) return union([falsyOf(e.left, depth + 1), next(e.right)]);
      if (op === K.CommaToken) return next(e.right);
      if (op === K.PlusToken) return asText([e.left, e.right], depth);
    }
    if (isCoerced(e)) return only("nobody"); // true or false is no id
    if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return resultOf(e, depth);
    if (ts.isTemplateExpression(e)) return asText(e.templateSpans.map((x) => x.expression), depth);
    return ts.isCallExpression(e) ? calledValue(e, depth) : contents(e, depth);
  };
  const calledValue = (e: ts.CallExpression, depth: number): Given => {
    const next = (x: ts.Expression): Given => gives(x, depth + 1);
    const own = writtenFunction(e.expression);
    if (own && e.arguments.length === 0) return resultOf(own, depth + 1);
    const callee = calleeName(e.expression) ?? "";
    const a = e.arguments[0];
    const whole = a !== undefined && !e.arguments.some(ts.isSpreadElement);
    if (whole && SAME_VALUE.test(callee)) return next(a);
    if (whole && callee === "Object.assign") return only(e);
    if (whole && callee === "JSON.stringify") return asText([a], depth);
    const copied = whole && callee === "JSON.parse" ? unwrap(a) : undefined;
    if (copied && ts.isCallExpression(copied) && calleeName(copied.expression) === "JSON.stringify" && copied.arguments.length === 1) return union([without(next(copied.arguments[0]!), "missing"), only("throws")]);
    if (whole && MAKES_TEXT.test(callee) && !moduleNames(e.getSourceFile()).has(callee) && !declared.has(callee)) return asText(e.arguments, depth);
    if (isOperatorCall(e)) return only(readsCaller(e) ? "perhaps" : "other");
    if (!ts.isPropertyAccessExpression(e.expression)) return contents(e, depth);
    const { name, expression: from } = e.expression;
    if (dropsUndefined(e) && e.arguments.some((x) => objectOf(x) !== undefined)) {
      if (readsCaller(e)) return only("perhaps", "throws");
      // Prisma refuses a unique lookup by undefined, so its row is unproved rather than anybody's.
      return /^findUnique/.test(name.text) ? contents(e, depth) : only("other");
    }
    if (PROMISE_STEP.test(name.text)) return settledValue(name.text, from, e, depth);
    const of = next(from);
    const empty = [...of].filter((g) => isMade(g) && isEmptyArray(g));
    const some = without(of, ...(LIST_STEP.test(name.text) ? empty : []));
    if (STRING_NORMALISER.test(name.text) && e.arguments.length === 0 && ![...of].some(isMade)) return union([...of].map((g) => (isMade(g) ? only() : stepFrom(g, stepOf(e.expression as ts.PropertyAccessExpression), "id"))));
    // A step on the caller's own data: `ctx.session.user.projects.map(…)`. What it is handed can add to the data, but
    // for a step that only picks from it.
    if ((of.has("caller") || of.has("perhaps")) && [...some].every((g) => g === "caller" || g === "perhaps" || g === "missing" || g === "throws")) {
      const added = PICKS.test(name.text) ? [] : e.arguments.map((x): Given => (mentions(x) ? contentsOf([x], depth) : only(...(foreign(x) ? (["other"] as const) : []))));
      return union([...[...some].map((g) => (isMade(g) ? only() : stepFrom(g, stepOf(e.expression as ts.PropertyAccessExpression), ""))), ...added, of.size > some.size ? only(...empty) : only()]);
    }
    return contents(e, depth);
  };
  // `.then(f)`, `.catch(f)` and `.finally(f)` of a promise. What throws is replaced by what the handler gives.
  const settledValue = (name: string, from: ts.Expression, e: ts.CallExpression, depth: number): Given => {
    const handled = (r: Given, handler: ts.Expression | undefined): Given => {
      const f = handler && writtenFunction(handler);
      return r.has("throws") ? union([without(r, "throws"), f ? resultOf(f, depth + 1) : only("other")]) : r;
    };
    const of = gives(from, depth + 1);
    if (name === "finally") return of;
    if (name === "catch") return handled(of, e.arguments[0]);
    const f = e.arguments[0] && writtenFunction(e.arguments[0]);
    const settled = sameValue(from);
    const r =
      // `Promise.resolve(ctx.session).then((s) => …)`: the callback is given a caller who may be missing.
      // What is no caller's in what it is handed, or in what it gives, stays so behind a check of the result.
      isAbsent(settled) || gives(settled).has("null") || isUnprovenWhole(settled) ? only("unsure", ...(gives(settled).has("other") || (e.arguments[0] && (f ? adds(f) : foreign(e.arguments[0]))) ? (["other"] as const) : []))
      : f && f.parameters.length === 0 ? union([resultOf(f, depth + 1), of.has("throws") ? only("throws") : only()])
      : contents(e, depth);
    return e.arguments[1] ? handled(union([r, only("throws")]), e.arguments[1]) : r;
  };
  // Whether a callback can give something of the request's, or an id it makes up, beside what it is handed (576-R2-2).
  const added = new Map<ts.Node, boolean>();
  const usesHanded = (n: ts.Node): boolean => (ts.isIdentifier(n) && isReference(n) && shadowed(n)) || ts.forEachChild(n, usesHanded) === true;
  const adds = (x0: ts.Expression): boolean => {
    const x = unwrap(x0);
    const f = writtenFunction(x);
    if (f && !added.has(f)) added.set(f, ts.isBlock(f.body) ? returnsOf(f.body).some((y) => y.expression !== undefined && adds(y.expression)) : adds(f.body));
    if (f) return added.get(f)!;
    if (ts.isConditionalExpression(x)) return adds(x.whenTrue) || adds(x.whenFalse);
    if (ts.isBinaryExpression(x) && (FALLBACK_OPS.has(x.operatorToken.kind) || x.operatorToken.kind === K.AmpersandAmpersandToken)) return adds(x.left) || adds(x.right);
    if (!usesHanded(x)) return gives(x).has("other");
    if (mentions(x)) return false;
    return ts.isCallExpression(x) ? foreignCallee(x.expression) || x.arguments.some(foreign) : foreign(x);
  };
  // What `e` holds, followed through consts, `Promise.resolve` and the like.
  const sameValue = (e0: ts.Expression): ts.Expression => {
    let e = unwrap(e0);
    for (let i = 0; i < MAX_VALUE_DEPTH; i++) {
      const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
      const inner = b && b.prop === undefined ? b.init : ts.isCallExpression(e) && SAME_VALUE.test(calleeName(e.expression) ?? "") ? e.arguments[0] : undefined;
      if (!inner) break;
      e = unwrap(inner);
    }
    return e;
  };
  // Text or a number made of `parts`: of undefined it is "undefined" or NaN, nobody's id.
  const asText = (parts: readonly ts.Expression[], depth: number): Given => {
    const all = union(parts.map((p): Given => {
      if (!mentions(p)) return only(...(foreign(p) ? (["other"] as const) : []));
      return union([...gives(p, depth + 1)].map((g) => (isMade(g) ? contents(g, depth + 1) : g === "perhaps" ? only("caller", "nobody") : only(g === "missing" || g === "null" ? "nobody" : g))));
    }));
    return all.size > 0 ? all : only("other");
  };
  // How a member is read: `?.`, in a chain with one before it, or plainly.
  type Step = "optional" | "chained" | "plain";
  const stepOf = (e: ts.PropertyAccessExpression | ts.ElementAccessExpression): Step => (e.questionDotToken ? "optional" : ts.isOptionalChain(e) ? "chained" : "plain");
  // What reading the member `name` of `g` gives. Of undefined or null it throws, but behind `?.`. The id of a user
  // object is there when the object is.
  const stepFrom = (g: Exclude<Gives, Made>, step: Step, name: string): Given => {
    const member = /^(?:id|sub)$/.test(name) ? "caller" : "perhaps";
    if (g === "missing") return only(step === "plain" ? "throws" : "missing");
    if (g === "null") return only(step === "optional" ? "missing" : "throws");
    if (g === "caller") return only(member);
    return g === "perhaps" ? only(member, step === "optional" ? "missing" : "throws") : only(g);
  };
  const memberOf = (of: ts.Expression, name: string, step: Step, depth: number): Given =>
    union([...gives(of, depth + 1)].map((g): Given => (isMade(g) ? unsettled(memberIn(g, name, depth + 1), name, step) : g === "nobody" ? only("missing") : stepFrom(g, step, name))));
  // A caller kept in an object, where the function may change one: a guard elsewhere does not speak for its id, and
  // neither does a `?.` on the object for an id written to one of the caller's (576-S2-2).
  const unsettled = (g: Given, name: string, step: Step): Given => {
    if (!g.has("caller")) return g;
    if (!OWN_ID.test(name)) return mayChange() ? union([without(g, "caller"), only("perhaps")]) : g;
    if (step === "optional" && !rewrites.has(name)) rewrites.set(name, (written.get(name) ?? []).some((w) => !objectOf(w.to) && mentions(w.to)));
    return step === "optional" && rewrites.get(name) ? union([g, only("other")]) : g;
  };
  const rewrites = new Map<string, boolean>();
  const memberIn = (o: Made, name: string, depth: number): Given => {
    if (depth > MAX_VALUE_DEPTH) return only("other");
    if (ts.isArrayLiteralExpression(o)) {
      if (!/^\d+$/.test(name) || o.elements.some(ts.isSpreadElement)) return contents(o, depth);
      if (overspent((written.get(name)?.length ?? 0) + (written.get(ANY)?.length ?? 0) + mergedIn.length)) return only("other");
      const el = o.elements[Number(name)];
      return union([el && !ts.isOmittedExpression(el) ? gives(el, depth + 1) : only("missing"), ...writesTo(o, name, depth)]);
    }
    const { found, more } = propertyOf(o, name, depth);
    return more ? union([found, only("missing")]) : found;
  };
  // Whether a write to a member of `to` can be one to `o`, or with `inside` to an object in `o`. Where only the name of
  // `o` leads to it, a write through that name is (576-R2-4). Else a write to a member of the const that holds an object
  // is that object's alone, and which object any other write reaches is not followed, so it counts for each.
  const reaches = (to: ts.Expression, o: Made, inside = false): boolean => {
    const e = unwrap(to);
    const home = inside ? undefined : homeOf(o);
    if (home !== undefined) return home !== "" && names(e, home);
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    const init = b && b.prop === undefined ? unwrap(b.init) : undefined;
    return !init || !(ts.isObjectLiteralExpression(init) || ts.isArrayLiteralExpression(init)) || init === o;
  };
  const names = (n: ts.Node, name: string): boolean => (ts.isIdentifier(n) && n.text === name) || ts.forEachChild(n, (c) => names(c, name)) === true;
  // The one name that leads to `o`, "" when none does; undefined when something else may (a getter's `this`).
  const homeOf = (o: Made): string | undefined => {
    if (!homes.has(o)) homes.set(o, (ts.isCallExpression(o) ? !ts.isObjectLiteralExpression(unwrap(o.arguments[0]!)) : ts.isObjectLiteralExpression(o) && o.properties.some(ts.isAccessor)) ? undefined : endsIn(o));
    return homes.get(o);
  };
  const homes = new Map<Made, string | undefined>();
  // Where the object at `n` goes: "" when it is read there, copied, or handed to a lookup, and the name of a const when
  // it is kept in one and each use of the name ends so too. `deep`: it is in another object, a member of which is it.
  const endsIn = (n: ts.Node, follow = true, inside = false): string | undefined => {
    let deep = inside;
    for (let [at, p] = [n, n.parent]; ; [at, p] = [p, p.parent]) {
      if (ts.isCallExpression(p) && at !== p.expression) {
        if (calleeName(p.expression) === "Object.assign") return at === p.arguments[0] ? (ts.isExpressionStatement(p.parent) ? "" : undefined) : deep ? undefined : "";
        return dropsUndefined(p) ? "" : undefined;
      }
      if (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) return at !== p.expression || deep || (isCallee(p) && !(ts.isPropertyAccessExpression(p) && (LIST_READ.test(p.name.text) || PREDICATE.test(p.name.text) || LIST_STEP.test(p.name.text)))) ? undefined : "";
      if (ts.isVariableDeclaration(p)) {
        if (!follow || !ts.isIdentifier(p.name) || inits.get(p.name.text) == null) return undefined;
        return usesOf(p.name.text).every((id) => id === p.name || (!deep && ts.isSpreadAssignment(id.parent)) || endsIn(id, false, deep) === "") ? p.name.text : undefined;
      }
      if (ts.isObjectLiteralExpression(p) || ts.isArrayLiteralExpression(p)) deep = true;
      else if (!(ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p) || ts.isSpreadAssignment(p) || ts.isParenthesizedExpression(p) || ts.isAsExpression(p) || ts.isSatisfiesExpression(p) || ts.isNonNullExpression(p) || ts.isConditionalExpression(p) || (ts.isBinaryExpression(p) && FALLBACK_OPS.has(p.operatorToken.kind)))) return undefined;
    }
  };
  let uses: Map<string, ts.Identifier[]> | undefined;
  const usesOf = (name: string): readonly ts.Identifier[] => {
    if (!uses) {
      const all = (uses = new Map<string, ts.Identifier[]>());
      const visit = (n: ts.Node): void => {
        if (ts.isIdentifier(n) && isReference(n)) {
          const known = all.get(n.text);
          if (known) known.push(n);
          else all.set(n.text, [n]);
        }
        ts.forEachChild(n, visit);
      };
      visit(body);
    }
    return uses.get(name) ?? [];
  };
  const isTouched = (o: Made): boolean => written.size > 0 && homeOf(o) !== "" && [...written.values()].some((all) => overspent(all.length) || all.some((w) => reaches(w.to, o)));
  // What the function writes to the member `name` of `o` after it was made.
  const writesTo = (o: Made, name: string, depth: number): Given[] => {
    return [
      ...[...(written.get(name) ?? []), ...(written.get(ANY) ?? [])].filter((w) => reaches(w.to, o)).map(({ value }) => (value ? gives(value, depth + 1) : only("other"))),
      ...mergedIn.filter((w) => reaches(w.to, o)).map(({ value }) => layerOf(value, name, depth).found),
    ];
  };
  // What the property `name` of an object holds. `more`: it may have no such property, which is not the same as one
  // that holds undefined when the object is spread over another: "lacks" when an object with others in it may lack it,
  // "empty" when what may lack it is no object, or one with nothing in it.
  type Property = { found: Given; more?: "empty" | "lacks" };
  const propertyOf = (o: ts.ObjectLiteralExpression | ts.CallExpression, name: string, depth: number): Property =>
    depth > MAX_VALUE_DEPTH ? { found: only("other") } : kept(properties, o, name, () => {
      if (overspent(layersOf(o).loose.length + (written.get(name)?.length ?? 0) + (written.get(ANY)?.length ?? 0) + mergedIn.length)) return { found: only("other") };
      const { found, more } = readProperty(o, name, depth);
      const writes = writesTo(o, name, depth);
      return writes.length > 0 ? { found: union([found, ...writes]), more } : { found, more };
    });
  // The parts an object is made of, the last first, and where each name was written last.
  type Layers = { names: Map<string, number>; loose: number[] };
  const layers = new Map<ts.Node, Layers>();
  const layersOf = (o: ts.ObjectLiteralExpression | ts.CallExpression): Layers => {
    let r = layers.get(o);
    if (r) return r;
    layers.set(o, (r = { names: new Map(), loose: [] }));
    const parts: readonly ts.Node[] = ts.isCallExpression(o) ? o.arguments : o.properties;
    for (const [i, p] of parts.entries()) {
      const name = ts.isObjectLiteralElementLike(p) && p.name && !ts.isSpreadAssignment(p) ? literalName(p.name) : ANY;
      if (name === ANY) r.loose.push(i);
      else r.names.set(name, i);
    }
    r.loose.reverse();
    return r;
  };
  const literalName = (name: ts.PropertyName): string => (ts.isComputedPropertyName(name) ? literalKey(name.expression) : keyText(name));
  const readProperty = (o: ts.ObjectLiteralExpression | ts.CallExpression, name: string, depth: number): Property => {
    const { names, loose } = layersOf(o);
    const at = names.get(name) ?? -1;
    const found: Given[] = [];
    let more: Property["more"];
    let certain = false; // whether a spread of the caller's own data was met, whose member is taken to be there
    for (const i of loose) {
      if (i < at) break;
      const p = ts.isCallExpression(o) ? o.arguments[i]! : o.properties[i]!;
      if (ts.isObjectLiteralElementLike(p) && !ts.isSpreadAssignment(p)) {
        found.push(only("other")); // a computed name may be this one
        continue;
      }
      const layer = layerOf(ts.isSpreadAssignment(p) ? p.expression : (p as ts.Expression), name, depth);
      if (layer.more && layer.found.size === 0) continue;
      found.push(layer.found);
      if (!layer.more && !layer.own) return { found: union(found) };
      certain ||= layer.own === true && !layer.more;
      if (more !== "lacks") more = layer.more ?? more;
    }
    if (at >= 0) {
      const p = (o as ts.ObjectLiteralExpression).properties[at]!;
      const v = valueOf(p);
      found.push(v ? gives(v, depth + 1) : ts.isFunctionLike(p) && !ts.isSetAccessor(p) ? resultOf(p, depth + 1) : only("other"));
      return { found: union(found) };
    }
    return { found: union(found), more: certain ? undefined : (more ?? "lacks") };
  };
  // The same of one object spread into another, or merged into one. `own`: the caller's data, of which a member other
  // than the id may not be there.
  const layerOf = (e: ts.Expression, name: string, depth: number): Property & { own?: boolean } => {
    if (isFixed(e, name)) return { found: only(), more: "lacks" };
    const found: Given[] = [];
    let [more, own]: [Property["more"], boolean] = [undefined, false];
    for (const g of without(gives(e, depth + 1), "throws")) {
      if (isMade(g)) {
        const inner: Property = ts.isArrayLiteralExpression(g) ? { found: only("other") } : propertyOf(g, name, depth + 1);
        found.push(inner.found);
        if (inner.more && more !== "lacks") more = isEmptyObject(g) && inner.found.size === 0 ? "empty" : inner.more;
      } else if (g === "caller" || g === "perhaps") {
        const t = trail(e);
        const sure = /^(?:id|sub)$/.test(name) || (t !== undefined && holdsAt(e, [...t.path, name, ""], t.path.length + 1));
        found.push(only(sure ? "caller" : "perhaps"));
        own ||= !sure;
        if (g === "perhaps") more ??= "empty";
      } else if (g === "unsure" || g === "other") {
        found.push(only(g));
        more = "lacks";
      } else more ??= "empty";
    }
    return { found: union(found), more, own };
  };
  // `...notDeleted` or `...notDeleted()`: an object of the module's own, the same for every request. As with any
  // constant it is set aside, but where this module writes out the very name asked for.
  const isFixed = (e0: ts.Expression, name: string): boolean => {
    const e = unwrap(e0);
    if (ts.isCallExpression(e)) return ts.isIdentifier(e.expression) && isFixed(e.expression, name) && !e.arguments.some((a) => mentions(a) || foreign(a));
    if (!ts.isIdentifier(e) || shadowed(e) || inits.has(e.text) || foreign(e)) return false;
    const init = moduleNames(e.getSourceFile()).get(e.text)?.init;
    const o = init && unwrap(init);
    return !o || !ts.isObjectLiteralExpression(o) || (layersOf(o).loose.length === 0 && !layersOf(o).names.has(name));
  };
  // What the left side of `&&` gives when it is falsy.
  const falsyOf = (e0: ts.Expression, depth: number): Given => {
    const e = unwrap(e0);
    if (depth > MAX_VALUE_DEPTH) return only("other");
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.AmpersandAmpersandToken) return union([falsyOf(e.left, depth + 1), falsyOf(e.right, depth + 1)]);
    if (isCoerced(e)) return only("nobody");
    if (trail(e)?.path.length === 1 && isCtx(e)) return only();
    const lit = literal(e);
    if (lit !== undefined) return LITERAL_VALUE[lit] ? only() : gives(e, depth);
    return union([...gives(e, depth)].map((g) => (isMade(g) || g === "caller" ? only() : g === "perhaps" || g === "other" ? only("missing", "null") : only(g))));
  };
  // Whether a value that does not name the caller is more than a constant of the program: what the request sends, a
  // call gives or a name written to again holds. A function is judged by what it gives.
  const strange = new Map<ts.Node, boolean>();
  const foreign = (x: ts.Node): boolean => {
    const n = ts.isExpression(x) ? unwrap(x) : x;
    if (ts.isTypeNode(n) || ts.isLiteralExpression(n) || (ts.isIdentifier(n) && !isReference(n)) || (ts.isExpression(n) && literal(n) !== undefined)) return false;
    const known = strange.get(n);
    if (known !== undefined) return known;
    strange.set(n, false);
    const r = ((): boolean => {
      if (ts.isFunctionLike(n)) {
        const block = "body" in n ? (n.body as ts.Node | undefined) : undefined;
        if (n.parameters.some((q) => q.initializer !== undefined && foreign(q.initializer))) return true;
        return block !== undefined && (ts.isBlock(block) ? returnsOf(block).some((y) => y.expression !== undefined && foreign(y.expression)) : foreign(block));
      }
      if (ts.isIdentifier(n)) {
        if (shadowed(n)) return false; // what the callback is handed
        const b = inits.get(n.text);
        return b === undefined ? params.has(n.text) || declared.has(n.text) : b === null || foreign(b.init);
      }
      if (ts.isExpression(n) && isCoerced(n)) return false;
      if (ts.isCallExpression(n) && isHanded(n)) return n.arguments.some(foreign);
      return ts.isCallExpression(n) || ts.isNewExpression(n) || ts.forEachChild(n, foreign) === true;
    })();
    strange.set(n, r);
    return r;
  };
  // A parameter of a callback, a member of it or a step on it: `(org) => org.projects.map(…)`.
  const isHanded = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    return ts.isIdentifier(e) ? shadowed(e) : (ts.isPropertyAccessExpression(e) || (ts.isCallExpression(e) && ts.isPropertyAccessExpression(unwrap(e.expression)))) && isHanded(e.expression);
  };
  // The same of what is called: a name of the module, a service of the context and the like hold nothing of their own.
  const foreignCallee = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    if (ts.isPropertyAccessExpression(e)) return isInput(e) || foreignCallee(e.expression);
    return ts.isIdentifier(e) && !shadowed(e) && params.has(e.text) && inits.get(e.text) === undefined ? isInput(e) : foreign(e);
  };
  // A value made of others by code this does not read. It is the caller's only when all it is made of is, constants set
  // aside: an id nobody has, or an object that stands for no caller, may come back as anything.
  const contents = (n: ts.Node, depth: number): Given =>
    depth > MAX_VALUE_DEPTH ? only("other") : kept(held, n, "", () => {
      const callee = ts.isCallExpression(n) || ts.isNewExpression(n) ? n.expression : undefined;
      const inner = contentsOf(childrenOf(n), depth, callee);
      return callee ? union([inner, only("throws")]) : inner;
    });
  const childrenOf = (n: ts.Node): ts.Node[] => {
    const all: ts.Node[] = [];
    ts.forEachChild(n, (c) => void all.push(c));
    return all;
  };
  const contentsOf = (nodes: readonly ts.Node[], depth: number, callee?: ts.Expression): Given => {
    const found = new Set<Gives>();
    const add = (g: Gives, handed = false): void => void found.add(g === "caller" ? "perhaps" : g === "missing" || g === "null" || g === "nobody" || (g === "throws" && handed) ? "unsure" : g);
    // `inside`: in an object or list handed over, which is there whether what it holds is or not.
    const visit = (x: ts.Node, inside = false): void => {
      if (ts.isTypeNode(x) || (ts.isIdentifier(x) && !isReference(x))) return;
      if (!mentions(x)) {
        const list = x === callee && ts.isPropertyAccessExpression(x) ? [...gives(x.expression)].filter(isMade).filter(ts.isArrayLiteralExpression) : [];
        list.forEach((g) => g.elements.forEach((y) => visit(y)));
        if (x === callee ? foreignCallee(x as ts.Expression) : foreign(x)) found.add("other");
        // A list the caller is joined to, and a constant beside the caller in a list is one of the values a step on the list may pick.
        else if (ts.isArrayLiteralExpression(x.parent) || (ts.isCallExpression(x.parent) && x !== callee && ts.isPropertyAccessExpression(x.parent.expression) && x.parent.expression.name.text === "concat")) gives(x as ts.Expression).forEach((g) => g !== "nobody" && g !== "null" && found.add(g === "missing" ? "unsure" : "other"));
      } else if (ts.isFunctionLike(x)) resultOf(x, depth + 1).forEach((g) => (isMade(g) ? contents(g, depth + 1).forEach((y) => add(y, true)) : add(inside && g === "missing" ? "other" : g, true)));
      else if (ts.isExpression(x) && !ts.isSpreadElement(x)) {
        if (asksOnly(unwrap(x))) return;
        if (isUnprovenWhole(x)) found.add("unsure");
        else for (const g of gives(x, depth + 1)) {
          if (!isMade(g)) add(inside && g === "missing" ? "other" : g, mayReject(x));
          else if (g === unwrap(x)) childrenOf(g).forEach((y) => visit(y, true));
          else if (mentions(g)) contents(g, depth + 1).forEach((y) => add(y === "unsure" ? "other" : y));
          else found.add("other");
        }
      } else {
        // A copy of a caller who may be missing is an object with no id, which a check that it is there lets through.
        if (ts.isSpreadAssignment(x) && ["missing", "null", "perhaps"].some((g) => gives(x.expression).has(g as Gives))) found.add("other");
        childrenOf(x).forEach((y) => visit(y, inside));
      }
    };
    nodes.forEach((y) => visit(y));
    return found.has("perhaps") || found.has("unsure") ? found : only("other");
  };
  // Whether what `e0` throws reaches the code it is handed to as a rejected promise, which that code may catch.
  const mayReject = (e0: ts.Expression, depth = 0): boolean => {
    let e = e0;
    while (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isNonNullExpression(e) || ts.isSatisfiesExpression(e)) e = e.expression;
    if (ts.isAwaitExpression(e)) return false;
    if (ts.isIdentifier(e)) {
      const b = shadowed(e) ? undefined : inits.get(e.text);
      return depth > 6 || (b != null && b.prop === undefined && mayReject(b.init, depth + 1));
    }
    if (ts.isConditionalExpression(e)) return mayReject(e.whenTrue, depth + 1) || mayReject(e.whenFalse, depth + 1);
    if (ts.isBinaryExpression(e)) return mayReject(e.left, depth + 1) || mayReject(e.right, depth + 1);
    if (!ts.isCallExpression(e)) return false;
    const name = ts.isPropertyAccessExpression(e.expression) ? e.expression.name.text : "";
    return !MAKES_TEXT.test(calleeName(e.expression) ?? "") && !STRING_NORMALISER.test(name);
  };
  // `(() => …)()`, or a const that holds such a function.
  const writtenFunction = (e0: ts.Expression): ts.ArrowFunction | ts.FunctionExpression | undefined => {
    const e = unwrap(e0);
    const b = ts.isIdentifier(e) && !shadowed(e) ? inits.get(e.text) : undefined;
    const f = b && b.prop === undefined ? unwrap(b.init) : e;
    return (ts.isArrowFunction(f) || ts.isFunctionExpression(f)) && !f.asteriskToken ? f : undefined;
  };
  // What a function written in the middleware gives where it is called, read once for all its calls (576-R2-6).
  const results = new Map<ts.Node, Given>();
  const resultOf = (f: ts.SignatureDeclaration, depth: number): Given => {
    let r = results.get(f);
    if (r !== undefined) return r;
    results.set(f, only("other")); // one that calls itself
    results.set(f, (r = readResult(f, depth)));
    return r;
  };
  const reachable = new Map<ts.Node, boolean>(); // of each block on the way, once for all that stands in it
  const isReached = (x: ts.Node, block: ts.Node): boolean => {
    const way: ts.Node[] = [];
    let r: boolean | undefined;
    for (let at = x; r === undefined; at = at.parent) {
      if (at !== x && ts.isBlock(at)) {
        r = reachable.get(at);
        if (r !== undefined) break;
        way.push(at);
      }
      if (at === block) r = true;
      else if (ts.isIfStatement(at.parent) && at !== at.parent.expression && settledTruth(at.parent.expression) === (at === at.parent.elseStatement)) r = false;
    }
    for (const at of way) reachable.set(at, r);
    return r;
  };
  const readResult = (f: ts.SignatureDeclaration, depth: number): Given => {
    const block = "body" in f ? (f.body as ts.Node | undefined) : undefined;
    if (!block || ("asteriskToken" in f && f.asteriskToken)) return only("other");
    const judged = (x: ts.Expression): Given => (isCoerced(x) ? contents(x, depth) : gives(x, depth));
    const reached = (x: ts.Node): boolean => isReached(x, block);
    // A promise of it may be rejected, and the rejection replaced: by a throw, a call, or a plain read of a missing value.
    const rejects = (x: ts.Node): boolean => ts.isThrowStatement(x) || ts.isCallExpression(x) || ts.isNewExpression(x) || ((ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)) && mentions(x) && gives(x).has("throws"));
    const throws = holdsNode(block, (x) => (counters.steps += 1) > 0 && rejects(x) && reached(x)) ? only("throws") : only();
    if (!ts.isBlock(block)) return union([judged(block as ts.Expression), throws]);
    return union([...returnsOf(block).filter(reached).map((x) => (x.expression ? judged(x.expression) : only("missing"))), alwaysEnds(block) ? only() : only("missing"), throws]);
  };
  // GitLab #3754, #3821: what a filter by `g` lets through: the caller's rows ("caller"), no row ("nobody"), or
  // undefined: others too. Each thing the value can be must do one of the first two. `compared`: undefined matches no
  // row either, as in a query builder's `eq` or a unique key, which Prisma refuses with a part undefined. `joined`: a
  // list in `g` holds filters joined by AND.
  type Kind = "caller" | "nobody" | undefined;
  const each = (kinds: readonly Kind[]): Kind => (kinds.length === 0 || kinds.includes(undefined) ? undefined : kinds.includes("caller") ? "caller" : "nobody");
  const kindOf = (g: Given, compared = false, joined = false): Kind =>
    each([...without(g, "throws")].map((x): Kind => {
      if (isMade(x)) return madeKind(x, joined);
      return x === "caller" || x === "perhaps" ? "caller" : x === "nobody" || x === "null" || (compared && x === "missing") ? "nobody" : undefined;
    }));
  const kinds = new Map<string, { kind: Kind }>();
  // Of an object, one of whose properties must filter; of a list joined by AND, one of its filters; of any other (`in`,
  // TypeORM's `where`), each, where Prisma refuses undefined. `counts`: the properties of a filter that stands among a
  // lookup's options.
  const madeKind = (o: Made, joined = false, counts?: (name: string) => boolean): Kind => {
    const at = `${o.pos}:${o.end}:${joined}:${counts !== undefined}`;
    const known = kinds.get(at);
    if (known) return known.kind;
    kinds.set(at, { kind: undefined }); // one that holds itself
    const oneOf = (all: readonly Kind[]): Kind => (all.includes("caller") ? "caller" : all.find((k) => k !== undefined));
    let kind: Kind;
    if (ts.isArrayLiteralExpression(o)) {
      const all = o.elements.map((el) => gives(ts.isSpreadElement(el) ? el.expression : el));
      kind = joined ? oneOf(all.map((g) => kindOf(g, false, true))) : all.length === 0 ? "nobody" : each(all.map((g) => kindOf(g, true)));
    } else {
      const names = new Set<string>();
      kind = namesIn(o, names) ? "caller" : oneOf([...names].filter((name) => !counts || counts(name)).map((name) => filterKind(name, propertyOf(o, name, 0))));
    }
    kinds.set(at, { kind });
    return kind;
  };
  // The names an object may have, those spread into it included. Whether it holds the caller's own data whole.
  const namesIn = (o: ts.ObjectLiteralExpression | ts.CallExpression, into: Set<string>, depth = 0, seen = new Set<ts.Node>()): boolean => {
    if (depth > MAX_VALUE_DEPTH || seen.has(o)) return false;
    seen.add(o);
    for (const name of layersOf(o).names.keys()) into.add(name);
    return layersOf(o).loose.map((i) => {
      const p = ts.isCallExpression(o) ? o.arguments[i]! : o.properties[i]!;
      if (ts.isObjectLiteralElementLike(p) && !ts.isSpreadAssignment(p)) return false;
      const spread = without(gives(ts.isSpreadAssignment(p) ? p.expression : (p as ts.Expression)), "throws");
      for (const g of spread) if (isMade(g) && !ts.isArrayLiteralExpression(g)) namesIn(g, into, depth + 1, seen);
      return spread.size === 1 && spread.has("caller");
    }).includes(true);
  };
  // What a filter's property `name` lets through. A filter spread in only for a signed-in caller is taken as there
  // (GitLab #3795).
  const filterKind = (name: string, { found, more }: Property): Kind => {
    if (more === "lacks" || EXCLUDES.test(name) || RANGES.test(name)) return undefined;
    const all = [...without(found, "throws")];
    if (MATCHES_PART.test(name)) return all.length > 0 && all.every((g) => g === "caller" || g === "perhaps") ? "caller" : undefined; // every text contains the empty one
    return each(all.map((g): Kind => {
      if (!isMade(g)) return kindOf(only(g));
      if (ts.isArrayLiteralExpression(g)) {
        // GitLab #3822: one alternative that is the caller's is enough, when no other is a lookup of no caller.
        return name === "OR" ? either(g.elements) : madeKind(g, /^(?:AND|\$and)$/.test(name));
      }
      if (!ts.isObjectLiteralExpression(g) || !isCompoundKey(name, g)) return madeKind(g);
      const parts = g.properties.map((part) => kindOf(propertyOf(g, nameOf(part), 0).found, true));
      return parts.includes("caller") ? "caller" : parts.find((k) => k !== undefined);
    }));
  };
  const either = (sides: readonly ts.Expression[]): Kind => {
    const all = sides.map((side) => kindOf(gives(ts.isSpreadElement(side) ? side.expression : side)));
    return all.includes("caller") && !sides.some((side, i) => all[i] !== "caller" && !asksOnly(unwrap(side)) && mentions(side)) ? "caller" : undefined;
  };
  // A whole session or user handed on, which may be undefined or hold no user.
  const isUnprovenWhole = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    const t = trail(e);
    const last = t?.path.at(-1) ?? "";
    if (!t || !(gives(e).has("caller") || gives(e).has("perhaps")) || !/^(?:session|auth|user|currentUser)$/.test(last)) return false;
    return /user/i.test(last) ? !isThere(e) : !["user", "userId"].some((name) => holdsAt(e, [...t.path, name, ""], t.path.length + 1));
  };
  const nameOf = (p: ts.ObjectLiteralElementLike): string => (p.name ? keyText(p.name) : "");
  // The value a property gives a filter.
  const valueOf = (p: ts.ObjectLiteralElementLike): ts.Expression | undefined => (ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : undefined);
  // `userId_projectId: { userId, projectId }`: Prisma refuses a unique key with a part undefined.
  const isCompoundKey = (name: string, o: ts.ObjectLiteralExpression): boolean => {
    return o.properties.length > 1 && o.properties.map(nameOf).sort().join() === name.split("_").sort().join();
  };
  // A lookup handed an object that filters it, where an undefined value is no filter. A builder's `.where({ … })`
  // is not one: Knex refuses undefined.
  const dropsUndefined = (call: ts.CallExpression): boolean => {
    const verb = ts.isPropertyAccessExpression(call.expression) ? call.expression.name.text : "";
    return LOOKUP_ROW.test(verb) || LOOKUP_NUMBER.test(verb) || /^(?:exists|existsBy|find|findMany)$/.test(verb);
  };
  const operandInto = (v: ts.Expression, into: Filter): boolean => {
    const k = inputKey(v);
    if (k !== undefined) into.keys.push(k);
    else if (!helper && callerPart(v) === "id") into.caller = true;
    else return false;
    return true;
  };
  const filterOf = (e0: ts.Expression, into: Filter, depth = 0, required = false): void => {
    const o = objectOf(e0);
    let e = unwrap(e0);
    if (depth > 6) return;
    counters.steps += 1;
    const again = (n: ts.Node): boolean => {
      into.seen ??= new Map();
      if ((into.seen.get(n) ?? Infinity) <= depth) return true;
      into.seen.set(n, depth);
      return false;
    };
    if (o) {
      if (again(o)) return;
      const from = o.properties.map((p) => ts.isSpreadAssignment(p)).lastIndexOf(true); // a spread can overwrite what stands before it
      for (const p of o.properties.slice(from + 1)) {
        const name = p.name && !ts.isComputedPropertyName(p.name) ? keyText(p.name) : "OR";
        const v = ts.isPropertyAssignment(p) ? unwrap(p.initializer) : ts.isShorthandPropertyAssignment(p) ? p.name : undefined;
        if (!v || NOT_A_FILTER.test(name)) continue;
        if (/^(?:AND|\$and)$/.test(name) && ts.isArrayLiteralExpression(v)) for (const el of v.elements) filterOf(el, into, depth + 1);
        else if (callerPart(v) === "id" && !required && (cautious ? !isPresent(v) : !into.builder && isAbsent(v))) continue;
        else if (!operandInto(v, into) && objectOf(v)) filterOf(v, into, depth + 1, isCompoundKey(nameOf(p), objectOf(v)!));
      }
      return;
    }
    if (ts.isIdentifier(e)) {
      const b = shadowed(e) ? undefined : inits.get(e.text);
      if (!b || b.prop !== undefined) return;
      e = unwrap(b.init);
    }
    if (again(e)) return;
    if (ts.isArrowFunction(e) && !ts.isBlock(e.body)) e = unwrap(e.body); // Drizzle's `where: (m, { eq }) => eq(…)`
    if (!ts.isCallExpression(e) || !ts.isIdentifier(e.expression) || (cautious && !isOperator(e.expression))) return;
    if (e.expression.text === "and") for (const a of e.arguments) filterOf(a, into, depth + 1);
    const [l, r] = e.arguments;
    if (e.expression.text !== "eq" || e.arguments.length !== 2) return;
    const isValue = (x: ts.Expression): boolean => inputKey(x) !== undefined || callerPart(x) !== undefined;
    if (cautious && !ts.isPropertyAccessExpression(unwrap(isValue(l!) ? r! : l!))) return;
    if (isValue(l!) !== isValue(r!)) operandInto(isValue(l!) ? l! : r!, into);
  };
  // Drizzle's own `eq` or `and`: imported by that name from its package, or an un-renamed member of a filter
  // callback's second parameter.
  const isOperator = (id: ts.Identifier): boolean => {
    if (declared.has(id.text) || parameterNames.has(id.text)) return false;
    const from = moduleNames(id.getSourceFile()).get(id.text)?.from;
    if (!shadowed(id)) return from !== undefined && /^drizzle-orm(?:\/|$)/.test(from.specifier) && from.name === id.text;
    const operators = rebinder(id)?.parameters[1]?.name;
    return operators !== undefined && ts.isObjectBindingPattern(operators) && operators.elements.some((el) => ts.isIdentifier(el.name) && el.name.text === id.text && !el.propertyName && !el.initializer && !el.dotDotDotToken);
  };
  // `member`, or `schema.member`, as one name.
  const chainName = (e: ts.Expression): string | undefined => {
    const { root, members } = accessChain(e);
    return ts.isIdentifier(root) ? [root.text, ...members].join(".") : undefined;
  };
  // The keys that one table, or tables joined to each other, hold beside the caller: `eq(<table>.<column>, …)` with the key
  // on one, with the caller's id on it or another, and with a column of one table for each step between them.
  const joinedKeys = (steps: readonly { name: string; args: readonly ts.Expression[] }[], tables: ReadonlySet<string | undefined>): string[] => {
    const keys: [table: string, key: string][] = [];
    const callers: string[] = [];
    const ties: [string, string][] = [];
    const tableOf = (x0: ts.Expression): string | undefined => {
      const x = unwrap(x0);
      const { root } = accessChain(x);
      const table = ts.isPropertyAccessExpression(x) && ts.isIdentifier(root) && !params.has(root.text) && !inits.has(root.text) ? chainName(x.expression) : undefined;
      return tables.has(table) ? table : undefined;
    };
    // A const named again adds nothing, and a chain past 200 is not read: fewer keys, so the row reports.
    const seen = { true: new Set<ts.Node>(), false: new Set<ts.Node>() };
    const visit = (e0: ts.Expression, filters: boolean, depth = 0): void => {
      counters.steps += 1;
      const b = ts.isIdentifier(unwrap(e0)) && !shadowed(unwrap(e0) as ts.Identifier) ? inits.get((unwrap(e0) as ts.Identifier).text) : undefined;
      const e = b && b.prop === undefined ? unwrap(b.init) : unwrap(e0);
      if (depth > 200 || seen[`${filters}`].has(e) || !ts.isCallExpression(e) || !ts.isIdentifier(e.expression) || !isOperator(e.expression)) return;
      seen[`${filters}`].add(e);
      if (e.expression.text === "and") for (const a of e.arguments) visit(a, filters, depth + 1);
      if (e.expression.text !== "eq" || e.arguments.length !== 2) return;
      const [l, r] = [tableOf(e.arguments[0]!), tableOf(e.arguments[1]!)];
      if (l !== undefined && r !== undefined) ties.push([l, r]);
      const [table, value] = l !== undefined ? [l, e.arguments[1]!] : [r, e.arguments[0]!];
      if (!filters || table === undefined || (l !== undefined && r !== undefined)) return;
      const key = inputKey(value);
      if (key !== undefined) keys.push([table, key]);
      else if (callerPart(value) === "id") callers.push(table);
    };
    const where = steps.find((s) => s.name === "where"); // the last one written
    for (const s of steps) if (/join/i.test(s.name) && s.args.length === 2) visit(s.args[1]!, s.name === "innerJoin");
    if (where?.args.length === 1) visit(where.args[0]!, true);
    const reached = new Set(callers);
    for (let size = -1; size !== reached.size; ) {
      size = reached.size;
      for (const [a, b] of ties) if (reached.has(a) || reached.has(b)) reached.add(a).add(b);
    }
    return keys.filter(([table]) => reached.has(table)).map(([, key]) => key);
  };
  // A builder chain's filter, or undefined when a step is not one of FILTER_STEP's or a column is
  // computed (`count()` gives a row for everyone).
  const chainFilter = (call: ts.CallExpression): (Filter & { steps: string[] }) | undefined => {
    const steps: { name: string; args: readonly ts.Expression[] }[] = [];
    for (let e: ts.Expression = call; ts.isCallExpression(e) || ts.isPropertyAccessExpression(e); e = unwrap(e.expression)) {
      if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) steps.push({ name: e.expression.name.text, args: e.arguments });
    }
    // The tables the chain reads. When cautious, a selected column must be one of theirs, not an aggregate kept
    // in an object.
    const tables = new Set(steps.filter((x) => (x.name === "from" || /join/i.test(x.name)) && x.args[0]).map((x) => chainName(x.args[0]!)));
    const met = new Set<ts.Node>();
    const plain = (a0: ts.Expression): boolean => {
      const a = objectOf(a0) ?? unwrap(a0);
      counters.steps += 1;
      if (met.has(a)) return true;
      met.add(a);
      if (ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a)) return !a.text.includes("(");
      if (ts.isArrayLiteralExpression(a)) return a.elements.every(plain);
      if (ts.isObjectLiteralExpression(a)) return a.properties.every((p) => ts.isPropertyAssignment(p) && plain(p.initializer));
      return ts.isPropertyAccessExpression(a) && (!cautious || tables.has(chainName(a.expression)));
    };
    const text = (a: ts.Expression | undefined): string | undefined => (a && (ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a)) ? a.text : undefined);
    const into: Filter = { keys: [], caller: false, builder: !steps.some((s) => s.name === "createQueryBuilder") };
    const outer = steps.some((s) => /^(?:right|full|outer)Join/i.test(s.name));
    // A filter Drizzle's operators make names its tables, and is read by them, as is any join.
    const byTable = steps.some((s) => /join/i.test(s.name) || (s.name === "where" && s.args.length === 1 && text(s.args[0]) === undefined && !objectOf(s.args[0]!)));
    if (cautious && byTable) return { keys: outer || !steps.every((s) => FILTER_STEP.test(s.name) && (!/^select(?!From$|All$)/.test(s.name) || s.args.every(plain))) ? [] : joinedKeys(steps, tables), caller: true, steps: steps.map((s) => s.name) };
    let replaced = false; // a later `.where(expr)` of the same chain replaces this one in some builders
    for (const { name, args } of steps) {
      if (!FILTER_STEP.test(name) || (/^select(?!From$|All$)/.test(name) && !args.every(plain))) return undefined;
      if (name === "innerJoin" && !outer && args.length === 2) filterOf(args[1]!, into);
      if (name !== "where" && name !== "andWhere") continue;
      const sql = text(args[0]);
      if (sql !== undefined && /\b(?:or|not|case)\b/i.test(sql)) return undefined;
      const columns = sql !== undefined && !sql.includes(":");
      const operand = !columns ? undefined : args.length === 2 ? args[1] : args.length === 3 && text(args[1]) === "=" ? args[2] : undefined;
      if (operand) operandInto(operand, into);
      if (columns || replaced) continue;
      if (sql === undefined && args.length === 1) filterOf(args[0]!, into);
      const named = sql !== undefined && args[1] ? objectOf(args[1]) : undefined;
      if (named && !/[<>!]=|<>/.test(sql!)) for (const p of named.properties) {
        const v = ts.isPropertyAssignment(p) ? p.initializer : ts.isShorthandPropertyAssignment(p) ? p.name : undefined;
        if (!v || !p.name || !new RegExp(`=\\s*:${keyText(p.name as ts.PropertyName).replace(/\W/g, "")}\\b`).test(sql!)) continue;
        operandInto(v, into);
      }
      if (name === "where") replaced = true;
    }
    return { ...into, steps: steps.map((s) => s.name) };
  };
  // An object-form lookup's filter: its `where`, or the object itself where that is the filter
  // (Mongoose, TypeORM's `…By`).
  const objectFilter = (a: ts.Expression, flat: boolean): Filter => {
    const into: Filter = { keys: [], caller: false };
    const o = objectOf(a);
    const where = o?.properties.find((p) => p.name && !ts.isComputedPropertyName(p.name) && keyText(p.name) === "where");
    if (where && !o!.properties.some((p) => ts.isSpreadAssignment(p))) filterOf(ts.isPropertyAssignment(where) ? where.initializer : (where.name as ts.Identifier), into);
    else if (o && !where && flat) filterOf(a, into);
    return into;
  };
  const filterKeys = (f: Filter | undefined): string[] => (!f ? [] : helper ? pairsOf(f.keys) : f.caller ? f.keys : []);
  // The values a `.catch` handler gives, `[]` as an empty array; none when it only throws; undefined when not known.
  const handlerValues = (call: ts.CallExpression): unknown[] | undefined => {
    const f = call.arguments[0] && unwrap(call.arguments[0]);
    if (call.arguments.length !== 1 || !f || !(ts.isArrowFunction(f) || ts.isFunctionExpression(f)) || f.asteriskToken) return undefined;
    const given = ts.isBlock(f.body) ? returnsOf(f.body).map((r) => r.expression) : [f.body];
    const values: unknown[] = ts.isBlock(f.body) && !alwaysEnds(f.body) ? [undefined] : [];
    for (const g of given) {
      const lit = g ? literal(g) : "undefined";
      if (lit !== undefined) values.push(LITERAL_VALUE[lit]);
      else if (g && isEmptyArray(g)) values.push([]);
      else return undefined;
    }
    return values;
  };
  // The parameter slots a helper's list is read by: `projects` in `projects.map(f).includes(id)`, or
  // what filters the lookup the list came from (346-R1-2).
  const listSlots = (e0: ts.Expression, depth = 0): string[] => {
    const e = unwrap(e0);
    const k = inputKey(e);
    if (k !== undefined) return [k];
    if (depth > 8) return [];
    if (ts.isIdentifier(e)) {
      const init = sourceOf(e)?.init ?? (shadowed(e) ? undefined : inits.get(e.text)?.init);
      return init ? listSlots(init, depth + 1) : [];
    }
    if (ts.isBinaryExpression(e)) return e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken && isEmptyArray(e.right) ? listSlots(e.left, depth + 1) : [];
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) return listSlots(e.expression, depth + 1);
    if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression)) return [];
    const method = e.expression.name.text;
    if (method === "catch") return handlerValues(e)?.every((v) => !v || Array.isArray(v)) ? listSlots(e.expression.expression, depth + 1) : [];
    if ((LOOKUP_ROW.test(method) || method === "findMany" || method === "find") && e.arguments[0] && objectOf(e.arguments[0])) return objectFilter(e.arguments[0], method !== "findMany").keys;
    if (lookupValue(e, () => false)) return chainFilter(e)?.keys ?? [];
    // `rows.map(() => projectId)` holds the key whoever calls; a filter by it only narrows.
    const holdsSlot = (n: ts.Node): boolean => (ts.isIdentifier(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) && inputKey(n) !== undefined) || ts.forEachChild(n, holdsSlot) === true;
    return method !== "filter" && e.arguments.some(holdsSlot) ? [] : listSlots(e.expression.expression, depth + 1);
  };
  // Two slots one read holds together. More than MAX_READ_SLOTS is no helper's lookup, and is not read.
  const pairsOf = (found: readonly (string | undefined)[]): string[] => {
    const own = [...new Set(found.filter((k) => k !== undefined))];
    return own.length > MAX_READ_SLOTS ? [] : own.flatMap((a, i) => own.slice(i + 1).map((b) => [a, b].sort().join("|")));
  };
  // The keys a read holds beside the caller, whose data `list` (when given) must be.
  const readKeys = (call: ts.CallExpression, list?: ts.Expression): string[] => {
    if (helper) {
      const roots = list ? listSlots(list) : [];
      return list && roots.length === 0 ? [] : pairsOf([...roots, ...call.arguments.flatMap((a) => [inputKey(a), ...operandKeys(a)]), ...(list ? [] : operandKeys(call))]);
    }
    return readsCaller(list ?? call) ? operandKeys(call) : [];
  };
  let sawLookup = false;
  // `misses`: the values the read can have for a non-member, one set for each client it may come from;
  // `hits`: some it has for a member. `first`: the keys its first element proves, for a list.
  // `asks`: what must hold beside, of the helpers its list comes from.
  type Read = { kind: "truthy" | "index" | "list"; misses: readonly (readonly unknown[])[]; hits: readonly unknown[]; keys: string[]; first?: string[]; asks?: readonly Proof[] };
  const LIST_READ = /^(?:includes|has|get|indexOf|lastIndexOf)$/;
  const PREDICATE = /^(?:some|every|find|findIndex|findLastIndex|findLast|filter)$/;
  const INDEX_READ = /^(?:indexOf|lastIndexOf|findIndex|findLastIndex)$/;
  // A predicate read's sign: its body's caller-vs-key equality, folded with the quantifier.
  const predicateSign = (method: string, call: ts.CallExpression): 1 | -1 | 0 => {
    const f = call.arguments[0] && unwrap(call.arguments[0]);
    if (!f || !(ts.isArrowFunction(f) || ts.isFunctionExpression(f))) return 0;
    let ret: ts.Expression | undefined = ts.isBlock(f.body) ? undefined : f.body;
    if (ts.isBlock(f.body) && f.body.statements.length === 1) {
      const only = f.body.statements[0]!;
      if (ts.isReturnStatement(only)) ret = only.expression;
    }
    const eq = ret && unwrap(ret);
    if (!eq || !ts.isBinaryExpression(eq) || !EQUALITY_OPS.has(eq.operatorToken.kind)) return 0;
    if (inputKey(eq.left) === undefined && inputKey(eq.right) === undefined) return 0;
    if (cautious) {
      const { root } = accessChain(inputKey(eq.left) === undefined ? eq.left : eq.right);
      if (f.parameters.length !== 1 || f.parameters[0]!.initializer || !ts.isIdentifier(root) || rebinder(root) !== f) return 0;
    }
    const positive = eq.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || eq.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken;
    if (method === "every") return positive ? 0 : -1;
    return positive ? 1 : 0;
  };
  // Set while an expression round 1 taught the reader is judged (a promise step, `.lean()`, a transaction,
  // `??`, `? :`, `m?.role`): a lookup inside it counts only by the operands that filter it (`filterOf`).
  let strict = false;
  const strictly = <T>(judge: () => T): T => {
    const was = strict;
    strict = true;
    const r = judge();
    strict = was;
    return r;
  };
  // Set, with `strict`, while an `if` is judged whose own branch does not throw. It credits nothing unless
  // the body is `steady`: each name is declared once, is read where it is declared, and nothing is written to.
  let cautious = false;
  const isSteady = (): boolean => {
    const within = (id: ts.Identifier): boolean => {
      const scope = visibleIn.get(id.text);
      if (!scope || shadowed(id)) return true;
      for (let p: ts.Node = id; p !== fn; p = p.parent) if (p === scope) return true;
      return scope === fn;
    };
    const visible = (n: ts.Node): boolean => (!ts.isIdentifier(n) || !isReference(n) || within(n)) && ts.forEachChild(n, (c) => !visible(c)) !== true;
    const plainInput = fn.parameters.every((p) => !ts.isObjectBindingPattern(p.name) || p.name.elements.every((el) => !bindsInput(el.name) || (ts.isIdentifier(el.name) && !el.propertyName && !el.initializer && !el.dotDotDotToken)));
    const ownNames = moduleNames(fn.getSourceFile());
    return !writes && ["Boolean", "undefined"].every((name) => !declared.has(name) && !ownNames.has(name)) && ![...fn.parameters, body].some(handsOnInput) && rewritten.size === 0 && [...declared].every(([name, times]) => times === 1 && !parameterNames.has(name)) && plainInput && visible(body);
  };
  const bindsInput = (b: ts.BindingName): boolean => (ts.isIdentifier(b) ? INPUT_NAME.test(b.text) : b.elements.some((el) => !ts.isOmittedExpression(el) && bindsInput(el.name)));
  let steady: boolean | undefined;
  const cautiously = (judge: () => Proof): Proof => {
    if (!(steady ??= isSteady())) return NOTHING;
    cautious = true;
    const r = strictly(judge);
    cautious = false;
    return r;
  };
  // Data of the caller's own session and nothing else: a member of it, `?? []`, or a list step whose
  // callback reads only its own parameters.
  const callersOwn = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (depth > 12) return false;
    if (isIdentity(e)) return true;
    if (ts.isPropertyAccessExpression(e)) return callersOwn(e.expression, depth + 1);
    if (ts.isIdentifier(e)) {
      const b = shadowed(e) ? undefined : inits.get(e.text);
      return b != null && callersOwn(b.init, depth + 1);
    }
    if (ts.isBinaryExpression(e)) return (e.operatorToken.kind === K.QuestionQuestionToken || e.operatorToken.kind === K.BarBarToken) && isEmptyArray(e.right) && callersOwn(e.left, depth + 1);
    const own = (n: ts.Node): boolean => (!ts.isIdentifier(n) || !isReference(n) || shadowed(n)) && ts.forEachChild(n, (c) => !own(c)) !== true;
    return ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && /^(?:map|flatMap|filter|flat)$/.test(e.expression.name.text) && e.arguments.every(own) && callersOwn(e.expression.expression, depth + 1);
  };
  // Whether the caller's own data `e` is a list and not a string, any part of which `includes` matches: what a
  // list step gives, or a name of many ids or of many of what the key names (`projects` for `projectId`).
  const isListed = (e0: ts.Expression, key: string | undefined, depth = 0): boolean => {
    const e = unwrap(e0);
    const many = (name: string): boolean => LIST_NAME.test(name) || (key !== undefined && name.toLowerCase().endsWith(`${key.replace(/(?<=.)Id$/, "").toLowerCase()}s`));
    if (ts.isPropertyAccessExpression(e)) return many(e.name.text);
    const b = ts.isIdentifier(e) && depth < 12 ? inits.get(e.text) : undefined;
    if (b) return b.prop === undefined ? isListed(b.init, key, depth + 1) : many(b.prop);
    return ts.isBinaryExpression(e) ? isListed(e.left, key, depth + 1) : ts.isCallExpression(e);
  };
  const ROW = { misses: [[null], [undefined]], hits: [{}] };
  const COUNT = { misses: [[0]], hits: [1, 2] };
  const FOUND = { misses: [[undefined]], hits: [{}] };
  const TRUTH = { misses: [[false]], hits: [true] };
  // The membership read `e` is, or undefined. `awaited`: an `await` already stands around it.
  const readOf = (e0: ts.Expression, depth = 0, awaited0 = false): Read | undefined => {
    const e = unwrap(e0);
    const awaited = awaited0 || hasAwait(e0);
    if (depth > 12) return undefined;
    // A read reached through `?.` can be undefined as well.
    const made = (r: Read | undefined): Read | undefined => (r === undefined || r.keys.length + (r.first?.length ?? 0) === 0 ? undefined : ts.isOptionalChain(e) ? { ...r, misses: r.misses.map((m) => [...m, undefined]) } : r);
    // `m?.role` of a row that is not there.
    const optionalMember = (r: Read | undefined): Read | undefined => r && { ...FOUND, kind: "truthy", keys: r.keys, asks: r.asks };
    const elementOf = (list: Read | undefined): Read | undefined => (list?.kind === "list" && list.first && list.first.length > 0 ? { kind: "truthy", ...FOUND, keys: list.first, asks: list.asks } : undefined);
    if (ts.isIdentifier(e)) {
      const b = sourceOf(e);
      const r = b && readOf(b.init, depth + 1, b.awaited || (awaited && !b.first));
      return b?.first ? elementOf(r) : r;
    }
    if (ts.isElementAccessExpression(e)) return literal(e.argumentExpression) === "zero" ? elementOf(readOf(e.expression, depth + 1)) : undefined;
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.QuestionQuestionToken) {
      const r = strictly(() => readOf(e.left, depth + 1));
      if (r?.kind === "list") return isEmptyArray(e.right) ? r : undefined;
      const lit = literal(e.right);
      return r && lit !== undefined ? { ...r, misses: r.misses.map((m) => m.map((v) => v ?? LITERAL_VALUE[lit])) } : undefined;
    }
    if (ts.isPropertyAccessExpression(e)) {
      const r = readOf(e.expression, depth + 1);
      if (r?.kind === "truthy") return ts.isOptionalChain(e) && r.misses.every((m) => m.every((v) => v == null)) ? optionalMember(strict ? r : strictly(() => readOf(e.expression, depth + 1))) : undefined;
      if (r?.kind === "list") return e.name.text === "length" || e.name.text === "size" ? made({ kind: "truthy", ...COUNT, keys: r.keys, asks: r.asks }) : undefined;
      return undefined;
    }
    if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression)) return undefined;
    const method = e.expression.name.text;
    const list = e.expression.expression;
    const steps = settled(e);
    if (steps) {
      if (!awaited || steps === "unknown") return undefined;
      if ("body" in steps) return strictly(() => readOf(steps.body, depth + 1, true));
      const r = strictly(() => readOf(list, depth + 1, true));
      if (!r || "truth" in steps) return r?.kind === "truthy" ? { ...r, misses: r.misses.map((m) => m.map(Boolean)), hits: r.hits.map(Boolean) } : undefined;
      if (r.kind === "list") return steps.caught.every((v) => !v || Array.isArray(v)) ? r : undefined;
      return { ...r, misses: r.misses.map((m) => [...m, ...steps.caught]) };
    }
    if (SAME_ROW_STEP.test(method) && ts.isCallExpression(unwrap(list)) && !(method === "exec" && e.arguments.length > 0)) return strictly(() => readOf(list, depth + 1, awaited));
    if (method === "at" && e.arguments.length === 1 && literal(e.arguments[0]!) === "zero") return elementOf(readOf(list, depth + 1));
    if (PREDICATE.test(method) && !(e.arguments[0] && objectOf(e.arguments[0]))) {
      const sign = predicateSign(method, e);
      if (sign === 0) return undefined;
      const keys = helper ? readKeys(e, list) : cautious && !callersOwn(list) ? [] : readKeys(e);
      const asks = listAsks(list);
      if (method === "filter") return made({ kind: "list", ...FOUND, keys, first: keys, asks });
      if (method === "every") return made({ kind: "truthy", misses: [[true]], hits: [false], keys, asks });
      return made(INDEX_READ.test(method) ? { kind: "index", misses: [[-1]], hits: [0, 1], keys, asks } : { kind: "truthy", ...(method === "some" ? TRUTH : FOUND), keys, asks });
    }
    if (LIST_READ.test(method) && e.arguments[0] && !objectOf(e.arguments[0])) {
      const key = cautious && callersOwn(list) && (/^(?:has|get)$/.test(method) || isListed(list, inputKey(e.arguments[0]))) ? inputKey(e.arguments[0]) : undefined;
      const keys = !cautious ? readKeys(e, list) : key === undefined ? [] : [key];
      const asks = keys.length > 0 ? listAsks(list) : [];
      if (keys.length > 0) return made(INDEX_READ.test(method) ? { kind: "index", misses: [[-1]], hits: [0, 1], keys, asks } : { kind: "truthy", ...(method === "get" ? FOUND : TRUTH), keys, asks });
    }
    const lookup = filteredLookup(e, method) ?? plainLookup(e, method);
    // A count with a `select` gives an object, whatever it counts.
    if (!lookup || (cautious && (!awaited || (LOOKUP_NUMBER.test(method) && objectOf(e.arguments[0]!)?.properties.some((p) => p.name && keyText(p.name) === "select"))))) return undefined;
    // `filterOf` reads a filter where it is written out; what is written to it later must leave it the caller's too.
    if (strict && !helper && dropsUndefined(e) && e.arguments.some((a) => objectOf(a) !== undefined) && !readsCaller(e)) return undefined;
    if (e.arguments.some((a) => isReplaced(a))) return undefined;
    sawLookup = true;
    return made(awaited ? lookup : { ...lookup, kind: "list" });
  };
  // Whether the key or the AND list of a filter is written to later: `delete where.projectId` (576-S2-2).
  const isReplaced = (a: ts.Expression, options = true): boolean => {
    const o = objectOf(a);
    return o?.properties.some((p) => {
      const [name, v] = [nameOf(p), valueOf(p)];
      if (v && name === "where") return options && isReplaced(v, false);
      const later = v && (name === "AND" || inputKey(v) !== undefined) ? (written.get(name) ?? []) : [];
      return overspent(later.length) || later.some((w) => reaches(w.to, o) && !(w.value && inputKey(v!) !== undefined && inputKey(w.value) === inputKey(v!)));
    }) === true;
  };
  // A lookup read since fix round 1, credited only by the operands that filter it (346-R1-1): TypeORM's
  // getOne, getMany, getCount, existsBy and a verb handed the entity first, Drizzle's `$count(table, filter)`,
  // and `find` handed an object.
  const filteredLookup = (e: ts.CallExpression, method: string): Read | undefined => {
    const [a, b] = e.arguments;
    if (/^get(?:One|OneOrFail|Many|Count)$/.test(method) && !a) {
      const f = chainFilter(e);
      const keys = filterKeys(f?.steps.includes("createQueryBuilder") ? f : undefined);
      return method === "getMany" ? { kind: "list", ...FOUND, keys, first: keys } : { kind: "truthy", ...(method === "getCount" ? COUNT : ROW), keys };
    }
    if (method === "$count" && b) {
      const into: Filter = { keys: [], caller: false };
      filterOf(b, into);
      return { kind: "truthy", ...COUNT, keys: filterKeys(into) };
    }
    const entity = a && b && objectOf(b) && ts.isIdentifier(unwrap(a)) && /^[A-Z]/.test((unwrap(a) as ts.Identifier).text);
    const where = entity ? b : a;
    if (!where || !objectOf(where)) return undefined;
    if (method === "find") {
      const keys = filterKeys(objectFilter(where, true));
      return { kind: "list", ...FOUND, keys, first: keys };
    }
    if (method === "existsBy") return { kind: "truthy", ...TRUTH, keys: filterKeys(objectFilter(where, true)) };
    if (!entity || !(LOOKUP_ROW.test(method) || LOOKUP_NUMBER.test(method) || method === "exists")) return undefined;
    return { kind: "truthy", ...(LOOKUP_ROW.test(method) ? ROW : method === "exists" ? TRUTH : COUNT), keys: filterKeys(objectFilter(where, true)) };
  };
  const plainLookup = (e: ts.CallExpression, method: string): Read | undefined => {
    const lookup = lookupValue(e, (a) => objectOf(a) !== undefined);
    if (!lookup) return undefined;
    const filtered = filterKeys(lookupValue(e, () => false) ? chainFilter(e) : objectFilter(e.arguments[0]!, method !== "findMany"));
    const keys = strict ? filtered : readKeys(e);
    if (lookup.list) return { kind: "list", ...FOUND, keys, first: filtered };
    // Mongoose's `exists` gives a document or null, TypeORM's (`{ where }`) a boolean.
    if (lookup.value === "exists") {
      const boolean = objectOf(e.arguments[0]!)?.properties.some((p) => p.name && !ts.isComputedPropertyName(p.name) && keyText(p.name) === "where");
      return { kind: "truthy", misses: boolean ? [[false]] : strict ? [[false, null]] : [[false], [null]], hits: [true, {}], keys };
    }
    return { kind: "truthy", ...(lookup.value === "number" ? COUNT : ROW), keys };
  };
  // What a promise step or a transaction callback makes of the promise: the expression it returns, its
  // truth (`.then(Boolean)`), or the value itself beside the ones a `.catch` handler gives.
  type Settled = { body: ts.Expression } | { truth: true } | { caught: unknown[] } | "unknown";
  const settled = (e: ts.CallExpression): Settled | undefined => {
    if (!ts.isPropertyAccessExpression(e.expression)) return undefined;
    const method = e.expression.name.text;
    if (method === "catch") {
      const caught = handlerValues(e);
      return caught ? { caught } : "unknown";
    }
    if (method !== "then" && !TRANSACTION.test(method)) return undefined;
    const a = e.arguments[0] && unwrap(e.arguments[0]);
    if (method === "then" && e.arguments.length !== 1) return "unknown";
    if (method === "then" && a && ts.isIdentifier(a) && a.text === "Boolean") return { truth: true };
    const body = callbackResult(a);
    return body ? { body } : "unknown";
  };
  const literal = (e0: ts.Expression): Literal => {
    const e = unwrap(e0);
    if (e.kind === ts.SyntaxKind.NullKeyword) return "null";
    if ((ts.isIdentifier(e) && e.text === "undefined") || (ts.isVoidExpression(e) && ts.isNumericLiteral(e.expression))) return "undefined";
    if (ts.isStringLiteral(e) && e.text === "") return "empty";
    if (e.kind === ts.SyntaxKind.FalseKeyword) return "false";
    if (e.kind === ts.SyntaxKind.TrueKeyword) return "true";
    if (ts.isNumericLiteral(e) && e.text === "0") return "zero";
    if (ts.isNumericLiteral(e) && e.text === "1") return "one";
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(e.operand) && e.operand.text === "1") return "minus1";
    return undefined;
  };
  const RELATIONAL = new Set([ts.SyntaxKind.LessThanToken, ts.SyntaxKind.LessThanEqualsToken, ts.SyntaxKind.GreaterThanToken, ts.SyntaxKind.GreaterThanEqualsToken]);
  const MIRROR: Partial<Record<ts.SyntaxKind, ts.SyntaxKind>> = { [ts.SyntaxKind.LessThanToken]: ts.SyntaxKind.GreaterThanToken, [ts.SyntaxKind.GreaterThanToken]: ts.SyntaxKind.LessThanToken, [ts.SyntaxKind.LessThanEqualsToken]: ts.SyntaxKind.GreaterThanEqualsToken, [ts.SyntaxKind.GreaterThanEqualsToken]: ts.SyntaxKind.LessThanEqualsToken };
  const K = ts.SyntaxKind;
  // A comparison with `true` or `false` as the value it is about: 1 when `x === lit` is x itself,
  // -1 when it is `!x`, 0 for any other comparison.
  const asTruth = (op: ts.SyntaxKind, lit: Literal): 1 | -1 | 0 => (!EQUALITY_OPS.has(op) || (lit !== "true" && lit !== "false") ? 0 : (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken) === (lit === "true") ? 1 : -1);
  // An expression that is exactly true or false: `!x`, `Boolean(x)`, a comparison, `c ? true : false`,
  // directly, through a const, or as what a promise step gives.
  const isCoerced = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (depth > 12) return false;
    const boolean = (x: ts.Expression): boolean => literal(x) === "true" || literal(x) === "false" || isCoerced(x, depth + 1);
    if (ts.isIdentifier(e)) {
      const b = sourceOf(e);
      return b !== undefined && !b.first && isCoerced(b.init, depth + 1);
    }
    if (ts.isConditionalExpression(e)) return boolean(e.whenTrue) && boolean(e.whenFalse);
    if (ts.isBinaryExpression(e)) return EQUALITY_OPS.has(e.operatorToken.kind) || RELATIONAL.has(e.operatorToken.kind);
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression)) {
      const steps = settled(e);
      if (!steps || steps === "unknown") return false;
      return "truth" in steps || ("body" in steps ? boolean(steps.body) : steps.caught.every((v) => typeof v === "boolean") && isCoerced(e.expression.expression, depth + 1));
    }
    return (ts.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) || booleanArgument(e) !== undefined;
  };
  // The one binding of a name the body declares once, where that declaration is visible, and never writes to
  // again; no name the parameter's own pattern also binds.
  const onlyBinding = (e: ts.Expression): { init: ts.Expression; prop?: string } | undefined => {
    if (!ts.isIdentifier(e) || shadowed(e) || declared.get(e.text) !== 1 || rewritten.has(e.text) || parameterNames.has(e.text)) return undefined;
    const scope = visibleIn.get(e.text);
    for (let p: ts.Node = e; p !== fn; p = p.parent) if (p === scope) return inits.get(e.text) ?? undefined;
    return scope === fn ? (inits.get(e.text) ?? undefined) : undefined;
  };
  // The server's context where the administrator exception trusts it (346-S2-1), stricter than isCtx: an
  // un-renamed `{ ctx }` of the middleware's own parameter, `opts.ctx`, or a const of that. Never a ctx
  // the body builds, takes out of another object or writes to.
  const ctxElement = fn.parameters.some((p) => ts.isObjectBindingPattern(p.name) && p.name.elements.some((el) => !el.propertyName && !el.dotDotDotToken && ts.isIdentifier(el.name) && el.name.text === "ctx" && (!el.initializer || harmlessDefault(el.initializer))));
  // A name of the whole parameter that the body never writes to or declares again.
  const isUntouched = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    return ts.isIdentifier(e) && !rewritten.has(e.text) && !declared.has(e.text);
  };
  const isServerCtx = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (ctxRewritten || depth > 6) return false;
    if (ts.isPropertyAccessExpression(e)) return namesCtx(e) && isUntouched(e.expression);
    if (!ts.isIdentifier(e) || shadowed(e)) return false;
    if (!declared.has(e.text)) return e.text === "ctx" && ctxElement && !rewritten.has("ctx");
    const b = onlyBinding(e);
    return b !== undefined && namesCtx(e) && (b.prop !== undefined ? isUntouched(b.init) : isServerCtx(b.init, depth + 1));
  };
  const isCallerUser = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    const user = (name: string, of: ts.Expression): boolean => /^(?:user|currentUser)$/.test(name) && (isServerCtx(of) || isServerIdentity(unwrap(of)));
    if (ts.isPropertyAccessExpression(e)) return user(e.name.text, e.expression);
    const b = depth < 6 ? onlyBinding(e) : undefined;
    return b !== undefined && (b.prop === undefined ? isCallerUser(b.init, depth + 1) : user(b.prop, b.init));
  };
  const isServerIdentity = (e: ts.Expression): boolean => {
    if (ts.isPropertyAccessExpression(e)) return IDENTITY_MEMBER.test(e.name.text) && isServerCtx(e.expression);
    const b = onlyBinding(e);
    return b?.prop !== undefined && IDENTITY_MEMBER.test(b.prop) && isServerCtx(b.init);
  };
  // `e` (with `negated`, `!e`) is false only for a caller whose own session marks it as the platform's
  // administrator. A flag only: `role !== "ADMIN"` is as often the administrator of one tenant. The flag
  // may be unset, so it is compared with false only once `!` has made it a boolean (346-S1-1).
  const platformAdmin = (e0: ts.Expression, negated: boolean, depth = 0): boolean => {
    const e = unwrap(e0);
    if (helper || depth > 6) return false;
    if (ts.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) return platformAdmin(e.operand, !negated, depth + 1);
    if (ts.isBinaryExpression(e)) {
      const truth = asTruth(e.operatorToken.kind, literal(e.right));
      return truth !== 0 && (literal(e.right) === "true" || isCoerced(e.left)) && platformAdmin(e.left, truth === 1 ? negated : !negated, depth + 1);
    }
    if (ts.isPropertyAccessExpression(e)) return negated && PLATFORM_ADMIN.test(e.name.text) && isCallerUser(e.expression);
    const b = onlyBinding(e);
    if (!b) return false;
    return b.prop === undefined ? platformAdmin(b.init, negated, depth + 1) : negated && PLATFORM_ADMIN.test(b.prop) && isCallerUser(b.init);
  };
  // What an argument of a helper call is, by name for an object literal without a spread.
  const shapeOf = (e: ts.Expression, depth = 0): ArgShape => {
    const o = objectOf(e);
    if (!o || depth > 1) {
      // `rest`: the members the helper reads under it; an empty last one means the member before it.
      const held = (rest: readonly string[]): boolean => {
        if (rest.length === 0) return !isAbsent(e);
        const t = trail(e);
        const path = t && [...t.path, ...rest.slice(0, -1)];
        return path !== undefined && holdsAt(e, [...path, ""], path.length);
      };
      const own = [...gives(e)].every((g) => g !== "other" && (typeof g === "string" || isEmptyObject(g)));
      return { caller: !o && own && readsCaller(e), held, key: inputKey(e) };
    }
    const props = new Map<string, ArgShape>();
    if (!o.properties.some((p) => ts.isSpreadAssignment(p))) for (const p of o.properties) {
      if (ts.isPropertyAssignment(p)) props.set(keyText(p.name), shapeOf(p.initializer, depth + 1));
      else if (ts.isShorthandPropertyAssignment(p)) props.set(p.name.text, shapeOf(p.name, depth + 1));
    }
    return { caller: false, props };
  };
  // A call to a helper of this module or an imported one, directly or through a const.
  const helperCall = (e0: ts.Expression, value: ReadValue | undefined, awaited0: boolean, depth = 0): Proof => {
    const e = unwrap(e0);
    const awaited = awaited0 || hasAwait(e0);
    if (helper || cautious || depth > 6) return NOTHING;
    if (ts.isIdentifier(e)) {
      const b = sourceOf(e);
      return b && !b.first ? helperCall(b.init, value, awaited || b.awaited, depth + 1) : NOTHING;
    }
    if (!ts.isCallExpression(e) || !ts.isIdentifier(e.expression) || e.arguments.some((a) => ts.isSpreadElement(a)) || declaredBelowTopLevel(e.expression)) return NOTHING;
    return { call: e.expression.text, args: e.arguments.map((a) => shapeOf(a)), awaited, value };
  };
  // For a helper's result: whether its truth (1) or its absence (-1) is what the comparison is true for; 0 says neither.
  const truthySign = (op: ts.SyntaxKind, lit: Literal): number => {
    if (lit === "null" || lit === "undefined" || lit === "false" || lit === "zero") {
      if (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken || (op === K.LessThanEqualsToken && lit === "zero")) return -1;
      if (op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken || (op === K.GreaterThanToken && lit === "zero")) return 1;
    }
    if (lit === "one" && op === K.LessThanToken) return -1;
    if (lit === "one" && op === K.GreaterThanEqualsToken) return 1;
    return lit === "true" ? asTruth(op, lit) : 0;
  };
  const named = new Map<ts.Node, Map<string, Proof>>();
  // The keys for which `e` (with `negated`, `!e`) is true for every caller who is not a member.
  const denies = (e0: ts.Expression, negated: boolean, depth = 0, awaited0 = false): Proof => {
    const e = unwrap(e0);
    const awaited = awaited0 || hasAwait(e0);
    if (depth > 40) return NOTHING;
    // Each of these can be met many times over, so its answer is kept.
    const once = (at: ts.Node, awaits: boolean, judge: () => Proof): Proof => {
      const answers = named.get(at) ?? new Map<string, Proof>();
      named.set(at, answers);
      const memo = `${ts.isIdentifier(e)} ${negated} ${awaits} ${strict} ${cautious}`; // a const's initializer is met as itself too
      let r = answers.get(memo);
      if (r === undefined) {
        answers.set(memo, NOTHING); // a binding that reads itself
        r = judge();
        answers.set(memo, r);
      }
      return r;
    };
    if (ts.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) return denies(e.operand, !negated, depth + 1);
    const coerced = booleanArgument(e);
    if (coerced) return denies(coerced, negated, depth + 1);
    if (ts.isBinaryExpression(e) && (e.operatorToken.kind === K.AmpersandAmpersandToken || e.operatorToken.kind === K.BarBarToken)) {
      const sides = [e.left, e.right];
      if ((e.operatorToken.kind === K.BarBarToken) !== negated) return anyOf(sides.map((x) => denies(x, negated, depth + 1)));
      const judged = sides.filter((x) => !platformAdmin(x, negated));
      const but = judged.length === 0 ? NOTHING : allOf(judged.map((x) => denies(x, negated, depth + 1)));
      return judged.length === sides.length || isNothing(but) ? but : { admin: true, but };
    }
    // A helper's own `return false`: falsy whoever calls. A middleware's constant condition is no check.
    const constant = (x: ts.Expression): Proof | undefined => {
      const lit = literal(x);
      return lit === undefined ? undefined : negated === !LITERAL_VALUE[lit] ? EVERY_KEY : NOTHING;
    };
    if (helper && literal(e) !== undefined) return constant(e)!;
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.QuestionQuestionToken) {
      const lit = literal(e.right);
      return lit !== undefined && !LITERAL_VALUE[lit] ? strictly(() => denies(e.left, negated, depth + 1)) : NOTHING;
    }
    if (ts.isConditionalExpression(e)) return strictly(() => once(e, awaited, () => {
      const branch = (x: ts.Expression): Proof => constant(x) ?? denies(x, negated, depth + 1, awaited);
      return allOf([anyOf([denies(e.condition, true, depth + 1), branch(e.whenTrue)]), anyOf([denies(e.condition, false, depth + 1), branch(e.whenFalse)])]);
    }));
    const steps = ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) ? settled(e) : undefined;
    if (steps) {
      if (!awaited || steps === "unknown" || ("caught" in steps && !steps.caught.every((v) => negated === !v))) return NOTHING;
      return strictly(() => once(e, true, () => denies("body" in steps ? steps.body : ((e as ts.CallExpression).expression as ts.PropertyAccessExpression).expression, negated, depth + 1, true)));
    }
    if (ts.isIdentifier(e)) {
      const b = sourceOf(e);
      if (!b) return NOTHING;
      if (!b.first) return once(b.init, awaited || b.awaited, () => denies(b.init, negated, depth + 1, awaited || b.awaited));
    }
    const want = negated ? 1 : -1;
    if (ts.isBinaryExpression(e) && (EQUALITY_OPS.has(e.operatorToken.kind) || RELATIONAL.has(e.operatorToken.kind))) {
      let [left, right, op]: [ts.Expression, ts.Expression, ts.SyntaxKind] = [e.left, e.right, e.operatorToken.kind];
      if (literal(left) !== undefined && literal(right) === undefined) [left, right, op] = [right, left, MIRROR[op] ?? op];
      const lit = literal(right);
      if (lit === undefined) {
        // No literal side: the caller compared with the input key itself.
        if (!EQUALITY_OPS.has(op) || want !== (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken ? 1 : -1)) return NOTHING;
        const [l, r] = [inputKey(left), inputKey(right)];
        if (helper) return l !== undefined && r !== undefined ? { keys: pairsOf([l, r]) } : NOTHING;
        const k = l ?? r;
        const other = l !== undefined ? right : left;
        if (k === undefined) return NOTHING;
        if (cautious) return callersOwn(other) ? { keys: [k] } : NOTHING;
        const origin = originOf(other);
        if (origin === "absent" || !readsCaller(other)) return NOTHING;
        return allOf([{ keys: [k] }, ...origin.map((c) => asking(c, (h) => looksUpAnybody(c, h)))]);
      }
      if (isCoerced(left)) {
        const truth = asTruth(op, lit);
        return truth === 0 ? NOTHING : denies(left, truth === 1 ? negated : !negated, depth + 1);
      }
      const r = readOf(left);
      if (!r) {
        // Any falsy result is not `true`, whatever kind it is.
        const loose = op === K.EqualsEqualsToken || op === K.ExclamationEqualsToken;
        const value = lit === "true" ? undefined : lit === "false" ? "boolean" : lit === "null" || lit === "undefined" ? (loose ? "nullish" : lit === "null" ? "row" : "undefined") : "number";
        return truthySign(op, lit) === want ? helperCall(left, value, false) : NOTHING;
      }
      if (r.kind === "list" || (RELATIONAL.has(op) && (typeof LITERAL_VALUE[lit] !== "number" || typeof r.hits[0] !== "number"))) return NOTHING;
      return provenBy(r, (v) => compares(op, v, LITERAL_VALUE[lit]) !== negated);
    }
    // Truthiness of a read: an index read's 0 is falsy and a list is always truthy, so theirs says nothing.
    const r = readOf(e, 0, awaited);
    if (r) return r.kind === "truthy" ? provenBy(r, (v) => Boolean(v) !== negated) : NOTHING;
    return negated ? helperCall(e, undefined, awaited) : NOTHING;
  };
  // A condition denies when it is true for every value the read has for a non-member, and not for all it has.
  // Which client a lookup is made on is not known: either will do, or, when cautious, both must.
  const provenBy = (r: Read, denied: (v: unknown) => boolean): Proof => ((cautious ? r.misses.every((m) => m.every(denied)) : r.misses.some((m) => m.every(denied))) && !r.hits.every(denied) ? allOf([{ keys: r.keys }, ...(r.asks ?? [])]) : NOTHING);
  // Whether `e` (with `negated`, `!e`) is false only for the platform's administrator, `&&` and `||` followed.
  const onlyAdminFails = (e0: ts.Expression, negated: boolean): boolean => {
    const e = unwrap(e0);
    if (platformAdmin(e, negated)) return true;
    if (ts.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) return onlyAdminFails(e.operand, !negated);
    if (!ts.isBinaryExpression(e) || (e.operatorToken.kind !== K.AmpersandAmpersandToken && e.operatorToken.kind !== K.BarBarToken)) return false;
    const [l, r] = [onlyAdminFails(e.left, negated), onlyAdminFails(e.right, negated)];
    return (e.operatorToken.kind === K.BarBarToken) !== negated ? l || r : l && r;
  };
  // The keys for which an `if` on `e` goes one way (`negated`: the other) for every caller who is not a
  // member. `deny`: it goes into a branch that throws, the one spelling read before GitLab #3646; any other
  // is read cautiously.
  const goes = (e: ts.Expression, negated: boolean, deny: boolean): Proof => {
    if (helper) return denies(e, negated);
    const of = deny ? denies(e, negated) : cautiously(() => denies(e, negated));
    return anyOf([isNothing(of) ? NOTHING : { check: `${e.getSourceFile().fileName}:${e.getStart()}`, of }, onlyAdminFails(e, negated) ? { admin: true, but: EVERY_KEY } : NOTHING]);
  };
  // The names that stand for the middleware's `next`, or for a function of the body that runs it.
  const nexts = new Set<string>();
  const mentionsNext = (n: ts.Node): boolean => {
    if (ts.isIdentifier(n)) return nexts.has(n.text) && isReference(n) && !shadowed(n);
    const member = ts.isPropertyAccessExpression(n) ? n.name.text : ts.isElementAccessExpression(n) ? literalKey(n.argumentExpression) : undefined;
    if (member === "next" && ((ts.isCallExpression(n.parent) && n.parent.expression === n) || holds((n as ts.PropertyAccessExpression).expression))) return true;
    return ts.forEachChild(n, mentionsNext) === true;
  };
  const visitNexts = (n: ts.Node): void => {
    if (ts.isBindingElement(n) && ts.isIdentifier(n.name) && keyText(n.propertyName ?? n.name) === "next") nexts.add(n.name.text);
    if ((ts.isVariableDeclaration(n) || ts.isBindingElement(n) || ts.isParameter(n)) && ts.isIdentifier(n.name) && n.initializer && mentionsNext(n.initializer)) nexts.add(n.name.text);
    if (ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind) && ts.isIdentifier(n.left) && mentionsNext(n.right)) nexts.add(n.left.text);
    if (ts.isFunctionDeclaration(n) && n.name && n.body && mentionsNext(n.body)) nexts.add(n.name.text);
    ts.forEachChild(n, visitNexts);
  };
  // Whether `n` can hand `next` another input: any use of it, or of a name that stands for it, but a call with
  // object literals that name no input, and a const given it.
  const replacesInput = (a0: ts.Expression): boolean => {
    const a = unwrap(a0);
    return !ts.isObjectLiteralExpression(a) || a.properties.some((p) => ts.isSpreadAssignment(p) || ts.isComputedPropertyName(p.name!) || /^(?:input|rawInput|getRawInput)$/.test(keyText(p.name!)));
  };
  const handsOnInput = (n: ts.Node): boolean => {
    const member = ts.isPropertyAccessExpression(n) ? n.name.text : ts.isElementAccessExpression(n) ? literalKey(n.argumentExpression) : undefined;
    const isNext = ts.isIdentifier(n) ? nexts.has(n.text) && isReference(n) && !shadowed(n) : member === "next" || (member === ANY && holds((n as ts.ElementAccessExpression).expression));
    if (isNext) {
      let at: ts.Node = n;
      while (ts.isParenthesizedExpression(at.parent) || ts.isAsExpression(at.parent) || ts.isNonNullExpression(at.parent) || ts.isSatisfiesExpression(at.parent)) at = at.parent;
      const p = at.parent;
      const called = ts.isCallExpression(p) && p.expression === at && !p.arguments.some(replacesInput);
      const naming = (ts.isVariableDeclaration(p) || ts.isBindingElement(p) || ts.isParameter(p) || ts.isFunctionDeclaration(p)) && (p.name === n || (!ts.isFunctionDeclaration(p) && ts.isIdentifier(p.name) && p.initializer === at));
      if (!called && !naming) return true;
    }
    return ts.forEachChild(n, handsOnInput) === true;
  };
  // Whether evaluating `n` may run `next`: a call of it, or one handed it or a callback that calls it.
  const runsNext = (n: ts.Node): boolean => !ts.isFunctionLike(n) && (ts.isCallExpression(n) || ts.isNewExpression(n) ? mentionsNext(n) : ts.forEachChild(n, runsNext) === true);
  const throwing = (): Proof => {
    if (!ts.isBlock(body) || !holdsNode(body, ts.isThrowStatement)) return NOTHING;
    for (const p of fn.parameters) {
      if (ts.isIdentifier(p.name) && p.name.text === "next") nexts.add("next");
      visitNexts(p);
    }
    for (let size = -1; size !== nexts.size; ) {
      size = nexts.size;
      visitNexts(body);
    }
    if (fn.parameters.some((p) => ts.forEachChild(p, runsNext) === true)) return NOTHING;
    const { refused, ends } = sequence(body.statements);
    return checked(allOf([refused, ends]));
  };
  // What a function's statements do for a caller who is not a member. `refused`: in a helper, every value
  // they return is falsy (or they throw); in a middleware, they neither run `next` nor return. `ends`: they
  // do not run on into the next statement.
  type Outcome = { refused: Proof; ends: Proof };
  const returned: (ts.Expression | undefined)[] = []; // undefined: a bare `return;`
  const RUNS_ON: Outcome = { refused: EVERY_KEY, ends: NOTHING };
  const returnedFalsy = (e: ts.Expression): Proof => {
    returned.push(e);
    return denies(e, true, 0, true); // the call site awaits what is returned
  };
  const sequence = (list: readonly ts.Statement[]): Outcome =>
    list.map(outcome).reduceRight((rest, s) => ({ refused: allOf([s.refused, anyOf([s.ends, rest.refused])]), ends: anyOf([s.ends, rest.ends]) }), RUNS_ON);
  const outcome = (s: ts.Statement): Outcome => {
    if (ts.isThrowStatement(s)) return { refused: !helper && runsNext(s) ? NOTHING : EVERY_KEY, ends: EVERY_KEY };
    if (ts.isReturnStatement(s)) {
      if (!helper) return { refused: NOTHING, ends: EVERY_KEY };
      if (!s.expression) returned.push(undefined);
      return { refused: s.expression ? returnedFalsy(s.expression) : EVERY_KEY, ends: EVERY_KEY };
    }
    if (ts.isBlock(s)) return sequence(s.statements);
    if (ts.isIfStatement(s)) {
      const [skipped, taken] = [goes(s.expression, true, false), goes(s.expression, false, holdsNode(s.thenStatement, ts.isThrowStatement))];
      const [then, other] = [outcome(s.thenStatement), s.elseStatement ? outcome(s.elseStatement) : RUNS_ON];
      const refused = !helper && runsNext(s.expression) ? NOTHING : allOf([anyOf([skipped, then.refused]), anyOf([taken, other.refused])]);
      return { refused, ends: allOf([anyOf([skipped, then.ends]), anyOf([taken, other.ends])]) };
    }
    if (ts.isTryStatement(s)) {
      const parts = [s.tryBlock, ...(s.catchClause ? [s.catchClause.block] : [])].map(outcome);
      const last = s.finallyBlock ? outcome(s.finallyBlock) : RUNS_ON;
      return { refused: allOf([...parts, last].map((p) => p.refused)), ends: allOf(parts.map((p) => p.ends)) };
    }
    if (!helper) return step(s);
    // A loop or a switch: every value it can return, in whatever order.
    const found = returnsOf(s).map((r) => {
      if (!r.expression) returned.push(undefined);
      return r.expression ? returnedFalsy(r.expression) : EVERY_KEY;
    });
    return { refused: allOf(found), ends: NOTHING };
  };
  // A middleware's other statements. A loop may run no round and a label may be left early, so neither
  // ends; a switch does when it has a default, no `break`, and a last clause that ends.
  const step = (s: ts.Statement): Outcome => {
    if (ts.isIterationStatement(s, false) || ts.isLabeledStatement(s)) {
      const header = ts.forEachChild(s, (c) => c !== s.statement && runsNext(c)) === true;
      return { refused: header ? NOTHING : outcome(s.statement).refused, ends: NOTHING };
    }
    if (ts.isSwitchStatement(s)) {
      const { clauses } = s.caseBlock;
      const each = clauses.map((c) => sequence(c.statements));
      const header = runsNext(s.expression) || clauses.some((c) => ts.isCaseClause(c) && runsNext(c.expression));
      const whole = clauses.some(ts.isDefaultClause) && !holdsNode(s, ts.isBreakStatement);
      return { refused: header ? NOTHING : allOf(each.map((o) => o.refused)), ends: whole ? each[each.length - 1]!.ends : NOTHING };
    }
    return { refused: runsNext(s) ? NOTHING : EVERY_KEY, ends: NOTHING };
  };
  // What every return gives a non-member, so a call site that compares the result with a literal can be
  // judged. A path that runs off the end gives undefined, and is not followed further than that.
  const returnedValue = (): HelperRead["value"] => {
    if (ts.isBlock(body) && !alwaysEnds(body)) return "mixed";
    const values = new Set(returned.map((e0): HelperRead["value"] => {
      const lit = e0 ? literal(e0) : "undefined";
      if (lit === "null" || lit === "undefined") return "nullish";
      if (lit !== undefined) return lit === "true" || lit === "false" ? "boolean" : "mixed";
      if (isCoerced(e0!)) return "boolean";
      const r = readOf(e0!, 0, true);
      if (r?.kind !== "truthy") return "mixed";
      if (r.misses.every((m) => m.every((v) => v === undefined))) return "undefined";
      if (r.misses.every((m) => m.every((v) => v == null))) return r.misses.length === 2 && r.misses.every((m) => m.length === 1) ? "row" : "nullish";
      return r.misses[0]!.every((v) => v === false) ? "boolean" : r.misses[0]!.every((v) => v === 0) ? "number" : "mixed";
    }));
    if (values.size === 1) return [...values][0]!;
    return [...values].every((v) => v === "nullish" || v === "row" || v === "undefined") ? "nullish" : "mixed";
  };
  // Whether the value at `place` is there when the condition is true (`truth`) or false.
  const showsThere = (c0: ts.Expression, truth: boolean, place: string): boolean => {
    const c = unwrap(c0);
    if (ts.isPrefixUnaryExpression(c) && c.operator === K.ExclamationToken) return showsThere(c.operand, !truth, place);
    if (!ts.isBinaryExpression(c)) return truth && placeOf(c)?.text === place;
    const op = c.operatorToken.kind;
    if (op === K.AmpersandAmpersandToken || op === K.BarBarToken) return (op === K.AmpersandAmpersandToken) === truth && (showsThere(c.left, truth, place) || showsThere(c.right, truth, place));
    // `=== null` says nothing of a value that is undefined.
    const loose = op === K.EqualsEqualsToken || op === K.ExclamationEqualsToken;
    const none = [c.left, c.right].some((x) => literal(x) === "undefined" || (loose && literal(x) === "null"));
    return none && EQUALITY_OPS.has(op) && (op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken) === truth && [c.left, c.right].some((x) => placeOf(x)?.text === place);
  };
  // `id ??= ""`, `if (!id) id = ""`: what the name is given stands in where it is missing.
  const fillsIn = (g: Gift, name: string): boolean => {
    if (ts.isBinaryExpression(g.at.parent) && (g.at.parent.operatorToken.kind === K.QuestionQuestionEqualsToken || g.at.parent.operatorToken.kind === K.BarBarEqualsToken)) return true;
    const s = ts.isBlock(g.at.parent) ? g.at.parent : g.at;
    return ts.isIfStatement(s.parent) && s === s.parent.thenStatement && showsThere(s.parent.expression, false, name);
  };
  // Whether a helper does not go on to `n` when the value at `place` is missing: `if (!id) return null`, `if (id) …`.
  const refusedWithout = new Map<string, boolean>();
  const isRefusedWithout = (place: string, n: ts.Node): boolean => kept(refusedWithout, n, place, () => {
    const shows = (c: ts.Expression, truth: boolean): boolean => showsThere(c, truth, place);
    for (let at = n; at !== fn && at.parent; at = at.parent) {
      if (overspent(1)) return false;
      const p = at.parent;
      if (ts.isConditionalExpression(p) && at !== p.condition && shows(p.condition, at === p.whenTrue)) return true;
      if (ts.isIfStatement(p) && at !== p.expression && shows(p.expression, at === p.thenStatement)) return true;
      if (ts.isBlock(p)) for (const s of p.statements) {
        if (s === at) break;
        if (overspent(1)) return false;
        if (ts.isIfStatement(s) && refuses(s.thenStatement) && shows(s.expression, false)) return true;
      }
    }
    return false;
  });
  // The slots the helper's lookups take in an object filter, but those it refuses to look up without.
  const droppedSlots = (): Pick<HelperRead, "dropped" | "unread"> => {
    const found: { slot: string; under?: string }[] = [];
    let unread = false;
    const seen = new Set<ts.Node>();
    // `v`, a value of the filter of a lookup at `at`. `may`: a condition leaves it out of the filter.
    const take = (v0: ts.Expression, at: ts.Node, may: boolean, depth = 0): void => {
      let v = unwrap(v0);
      // `id || undefined` is dropped as `id` is. A const of one is that.
      const orNothing = (x: ts.Expression): x is ts.BinaryExpression => ts.isBinaryExpression(x) && FALLBACK_OPS.has(x.operatorToken.kind) && literal(x.right) === "undefined";
      const isChoice = (x: ts.Expression): boolean => orNothing(x) || ts.isConditionalExpression(x) || (ts.isBinaryExpression(x) && x.operatorToken.kind === K.AmpersandAmpersandToken);
      const init = ts.isIdentifier(v) && !shadowed(v) ? inits.get(v.text) : undefined;
      if (init && init.prop === undefined && isChoice(unwrap(init.init))) {
        if (isRefusedWithout((v as ts.Identifier).text, at)) return;
        v = unwrap(init.init);
      }
      while (orNothing(v)) v = unwrap(v.left);
      if (depth > MAX_VALUE_DEPTH) return void (unread = true);
      if (isChoice(v)) {
        const sides = ts.isConditionalExpression(v) ? [v.whenTrue, v.whenFalse] : [(v as ts.BinaryExpression).right];
        for (const x of sides) take(x, at, may || sides.length === 1 || sides.some((y) => literal(y) === "undefined"), depth + 1);
        return;
      }
      const several = ts.isIdentifier(v) ? heldAt(v) : undefined;
      if (several && ts.isIdentifier(v)) {
        const values = several.gifts.flatMap((g) => (g.from ? [] : [g]));
        if (isRefusedWithout(v.text, at)) return;
        // `let id = ""`: with no other value it is the id of nobody.
        const empty = values.filter((g) => literal(g.value) !== "undefined" && givesNobody(g.value));
        if (empty.some((g) => fillsIn(g, (v as ts.Identifier).text))) return;
        const filled = empty.length > 0;
        for (const g of values) take(g.value, at, may || !(filled || (g.plain && within(at, g.at.parent))), depth + 1);
        return;
      }
      const slot = inputKey(v) ?? slotIn(v, fn)?.join(".");
      const t = trail(v);
      const nobody = ts.isBinaryExpression(v) && FALLBACK_OPS.has(v.operatorToken.kind) && givesNobody(v.right);
      const from = may ? at : v;
      const isId = t !== undefined && t.path.length > 1 && /^(?:id|sub|email)$/.test(t.path.at(-1)!);
      if (slot !== undefined && may && isId && holdsAt(at, t!.path, t!.path.length - 1)) return void found.push({ slot });
      if (depth === 0 && slot === undefined && !objectOf(v) && !ts.isArrayLiteralExpression(v) && limits(v) && !nobody && !(t && (t.sure === 0 || holdsAt(v, t.path, t.sure)))) unread = true;
      if (slot === undefined || !t || holdsAt(from, t.path, t.path.length)) return;
      const { path: root, filled } = namesOf(fn).get(t.path[0]!) ?? { path: undefined, filled: undefined };
      // `{ userId = "" }`: the default is the id of nobody.
      if (filled && t.path.length === 1 && filled.upTo === root!.length && !isEmptyObject(filled.by) && givesNobody(filled.by)) return;
      found.push({ slot });
      if (!root) return;
      const under = (members: number): void => void found.push({ slot, under: [...root, ...t.path.slice(1)].slice(0, members).join(".") });
      if (t.sure > 0 && !holdsAt(from, t.path, t.sure)) under(root.length - 1 + t.sure);
      // `({ user } = {})`: a member is read of the default as `?.` reads it, unless the helper refuses it missing.
      if (filled && !holdsAt(from, t.path, Math.min(t.path.length, Math.max(1, filled.upTo - root.length + 2)))) under(filled.upTo);
      const whole = root.length - 1 + t.path.length;
      if (may) under(isId ? whole - 1 : whole);
    };
    const filter = (e: ts.Expression, at: ts.Node, may: (name: string) => boolean): void => {
      const o = objectOf(e);
      if (!o || seen.has(o)) return;
      seen.add(o);
      for (const p of o.properties) {
        // `...(session?.user ? { userId: session.user.id } : {})`
        if (ts.isSpreadAssignment(p)) picked(p.expression, at, may);
        const v = valueOf(p);
        if (!v || (objectOf(v) && isCompoundKey(nameOf(p), objectOf(v)!))) continue;
        take(v, at, may(nameOf(p)));
        filter(v, at, may);
        if (ts.isArrayLiteralExpression(unwrap(v))) for (const x of (unwrap(v) as ts.ArrayLiteralExpression).elements) filter(x, at, may);
      }
      // What is written to it after it is made: `if (session?.user) where.userId = session.user.id`.
      for (const [name, all] of written) for (const w of all) {
        if (overspent(1)) return void (unread = true);
        if (!w.value || w.at > at.pos || !reaches(w.to, o)) continue;
        const own = layersOf(o).names.get(name);
        const first = own === undefined ? undefined : valueOf(o.properties[own]!);
        const place = placeOf(w.to)?.text;
        const filled = first !== undefined && literal(first) !== "undefined" && givesNobody(first);
        if (place !== undefined && isRefusedWithout(`${place}.${name}`, at)) continue;
        take(w.value, at, may(name) || !(filled || isAlwaysRun(w.to, at)));
      }
      if (overspent(mergedIn.length)) return void (unread = true);
      for (const w of mergedIn) if (w.at <= at.pos && reaches(w.to, o)) picked(w.value, at, isAlwaysRun(w.to, at) ? may : () => true);
    };
    // One of several objects, or none: a name each of them has is always there.
    const picked = (e: ts.Expression, at: ts.Node, may: (name: string) => boolean): void => {
      const sides = partly(e);
      for (const x of sides) filter(x, at, sides[0] === e ? may : (name) => may(name) || !sides.every((y) => objectOf(y) !== undefined && layersOf(objectOf(y)!).names.has(name)));
    };
    // The objects an expression may be, where a condition picks one of them or nothing.
    const partly = (e0: ts.Expression): ts.Expression[] => {
      const e = unwrap(e0);
      if (ts.isConditionalExpression(e)) return [...partly(e.whenTrue), ...partly(e.whenFalse)];
      if (ts.isBinaryExpression(e) && e.operatorToken.kind === K.AmpersandAmpersandToken) return [...partly(e.right), e.left];
      if (ts.isBinaryExpression(e) && FALLBACK_OPS.has(e.operatorToken.kind)) return [...partly(e.left), ...partly(e.right)];
      return [e0];
    };
    // Whether the statement `n` is in is one of a block `at` stands in, later.
    const isAlwaysRun = (n: ts.Node, at: ts.Node): boolean => {
      let s = n;
      while (!ts.isStatement(s)) s = s.parent;
      return ts.isExpressionStatement(s) && ts.isBlock(s.parent) && s.end <= at.pos && at.end <= s.parent.end;
    };
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && dropsUndefined(n)) for (const a of n.arguments) filter(a, n, () => false);
      ts.forEachChild(n, visit);
    };
    visit(body);
    return { dropped: found, unread };
  };
  const handsBack = (): HelperRead["handsBack"] => {
    const found = new Map<string, { slot: string; within?: readonly string[] }>();
    const slotOf = (x: ts.Expression): string | undefined => slotIn(x, fn, true)?.join(".");
    const slotsOf = new Map<readonly ts.Expression[], readonly string[]>();
    for (const x of returnedBy(fn)) {
      const parts = partsOf(x);
      if (!parts || overspent(parts.length)) return undefined;
      for (const p of parts) {
        const slot = slotOf(p.x);
        if (p.within && !slotsOf.has(p.within)) {
          if (overspent(p.within.length)) return undefined;
          slotsOf.set(p.within, [...new Set(p.within.flatMap((w) => slotOf(w) ?? []))]);
        }
        const within = p.within && slotsOf.get(p.within)!;
        // A list it looks up itself limits what it keeps.
        if (slot === undefined || within?.length === 0) continue;
        if (overspent(within?.length ?? 0)) return undefined;
        found.set([slot, ...(within ?? [])].join("|"), { slot, within });
      }
    }
    return [...found.values()];
  };
  const returning = (): HelperRead | undefined => {
    const { refused: falsy } = ts.isBlock(body) ? sequence(body.statements) : { refused: returnedFalsy(body) };
    const candidates = new Set<string>();
    const visited = new Set<Proof>();
    const collect = (p: Proof): void => {
      if (visited.has(p)) return;
      visited.add(p);
      if ("keys" in p) for (const k of p.keys) candidates.add(k);
      else if ("any" in p || "all" in p) for (const q of "any" in p ? p.any : p.all) collect(q);
    };
    collect(falsy);
    candidates.delete(ANY_INPUT_KEY);
    const pairs = [...candidates].filter((pair) => proves(falsy, pair, () => false));
    const isAsync = (ts.getCombinedModifierFlags(fn) & ts.ModifierFlags.Async) !== 0;
    return { pairs, value: returnedValue(), promise: isAsync || sawLookup, ...droppedSlots(), handsBack: handsBack() };
  };
  return { throwing, returning };
}
// The literals a read is compared with, by the value each has.
const LITERAL_VALUE = { null: null, undefined: undefined, false: false, true: true, minus1: -1, one: 1, zero: 0, empty: "" };
type Literal = keyof typeof LITERAL_VALUE | undefined;
const isEmptyArray = (e0: ts.Expression): boolean => {
  const e = unwrap(e0);
  return ts.isArrayLiteralExpression(e) && e.elements.length === 0;
};
const isEmptyObject = (e0: ts.Expression): boolean => {
  const e = unwrap(e0);
  return ts.isObjectLiteralExpression(e) && e.properties.length === 0;
};
// The name `[name]` or `[name, …]` binds to the first element.
const firstElement = (b: ts.BindingName): string | undefined => {
  const el = ts.isArrayBindingPattern(b) ? b.elements[0] : undefined;
  return el && !ts.isOmittedExpression(el) && ts.isIdentifier(el.name) && !el.dotDotDotToken && !el.initializer ? el.name.text : undefined;
};
const MAX_READ_SLOTS = 12;
const PLATFORM_ADMIN = /^(?:is)?(?:super|platform|site|system|global)?admin$/i;
// The argument of `Boolean(x)`.
const booleanArgument = (e: ts.Expression): ts.Expression | undefined => (ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === "Boolean" && e.arguments.length === 1 ? e.arguments[0] : undefined);
// GitLab #2213: a no-argument call on the key that keeps it the same string, and the key a spread of
// the whole input stands for (it carries every key the request sent).
const STRING_NORMALISER = /^(?:trim|toString|toLowerCase|toUpperCase)$/;
const ANY_INPUT_KEY = "*";
const checksKey = (keys: readonly string[], key: string): boolean => keys.includes(key) || keys.includes(ANY_INPUT_KEY);
const EQUALITY_OPS = new Set([ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken]);

// `chain`: a procedure built from `base` (undefined: the tRPC instance's own `.procedure`) with
// `.use(…)` steps. `middleware`: a middleware value, with the keys it checks.
type ConstDef =
  | { kind: "alias"; target: string }
  | { kind: "procedure"; base: string }
  | { kind: "trpc-init" }
  | { kind: "chain"; base: string | undefined; uses: Use[] }
  | { kind: "middleware"; proof: Proof }
  | { kind: "other" };

interface ModuleSummary {
  consts: Map<string, ConstDef>;
  helpers: Map<string, HelperRead>; // top-level functions whose result is a membership read (GitLab #2214)
  imports: Map<string, { specifier: string; name: string }>;
  exported: Set<string>; // top-level consts declared with `export`
  localExports: Map<string, string>; // export { local as exported }
  reExports: Map<string, { specifier: string; name: string }>; // export { a as b } from "…"
  starExports: string[];
  otherDecls: Set<string>; // any other top-level binding (let, var, function, class, declare, destructured)
}

function hasUseCall(node: ts.Node): boolean {
  let found = false;
  const visit = (n: ts.Node): void => {
    if (found) return;
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "use") found = true;
    else ts.forEachChild(n, visit);
  };
  visit(node);
  return found;
}

function classifyConst(init: ts.Expression, trpcInitNames: ReadonlySet<string>, counters: Steps): ConstDef {
  const e = unwrap(init);
  if (ts.isIdentifier(e)) return { kind: "alias", target: e.text };
  const mw = middlewareFunction(e);
  if (mw) return { kind: "middleware", proof: membershipProof(mw, counters) };
  const named = middlewareOfName(e);
  if (named) return { kind: "alias", target: named };
  const steps: { name: string; call: boolean; use?: Use }[] = [];
  let cur: ts.Expression = e;
  for (;;) {
    if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
      const name = cur.expression.name.text;
      steps.unshift({ name, call: true, use: name === "use" ? useOf(cur.arguments[0], counters) : undefined });
      cur = cur.expression.expression;
    } else if (ts.isPropertyAccessExpression(cur)) {
      steps.unshift({ name: cur.name.text, call: false });
      cur = cur.expression;
    } else break;
  }
  if (!ts.isIdentifier(cur) || steps.length === 0) return { kind: "other" };
  const plain = (s: { name: string; call: boolean }) => s.call && PLAIN_STEP.test(s.name);
  const plainOrUse = (s: { name: string; call: boolean; use?: Use }) => plain(s) || s.use !== undefined;
  const uses = steps.flatMap((s) => (s.use ? [s.use] : []));
  if (trpcInitNames.has(cur.text)) {
    return steps.every((s) => s.call && /^(context|meta|create)$/.test(s.name)) && steps[steps.length - 1]!.name === "create" && !hasUseCall(e) ? { kind: "trpc-init" } : { kind: "other" };
  }
  if (!steps[0]!.call && steps[0]!.name === "procedure" && steps.slice(1).every(plainOrUse)) {
    if (uses.length > 0) return { kind: "chain", base: undefined, uses };
    return hasUseCall(e) ? { kind: "other" } : { kind: "procedure", base: cur.text };
  }
  if (steps.every(plainOrUse)) {
    if (uses.length > 0) return { kind: "chain", base: cur.text, uses };
    return hasUseCall(e) ? { kind: "other" } : { kind: "alias", target: cur.text };
  }
  return { kind: "other" };
}

// The function a const holds, looked at through React's `cache(fn)`, which gives the same answers.
function cachedFunction(init: ts.Expression, imports: ModuleSummary["imports"]): ts.Expression {
  const e = unwrap(init);
  if (!ts.isCallExpression(e) || e.arguments.length !== 1) return e;
  const callee = e.expression;
  const from = ts.isIdentifier(callee) ? imports.get(callee.text) : ts.isPropertyAccessExpression(callee) && callee.name.text === "cache" && ts.isIdentifier(callee.expression) ? imports.get(callee.expression.text) : undefined;
  return from?.specifier === "react" && from.name === (ts.isIdentifier(callee) ? "cache" : from.name === "*" ? "*" : "default") ? unwrap(e.arguments[0]!) : e;
}

function summarise(sf: ts.SourceFile, counters: Steps): ModuleSummary {
  const s: ModuleSummary = { consts: new Map(), helpers: new Map(), imports: new Map(), exported: new Set(), localExports: new Map(), reExports: new Map(), starExports: [], otherDecls: new Set() };
  const trpcInitNames = new Set<string>();
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier) || !stmt.importClause || stmt.importClause.isTypeOnly) continue;
    const specifier = stmt.moduleSpecifier.text;
    const clause = stmt.importClause;
    if (clause.name) s.imports.set(clause.name.text, { specifier, name: "default" });
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) s.imports.set(clause.namedBindings.name.text, { specifier, name: "*" });
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) {
        if (el.isTypeOnly) continue;
        const name = (el.propertyName ?? el.name).text;
        s.imports.set(el.name.text, { specifier, name });
        if (name === "initTRPC" && /^@trpc\/server(\/|$)/.test(specifier)) trpcInitNames.add(el.name.text);
      }
    }
  }
  for (const stmt of sf.statements) {
    if (ts.isVariableStatement(stmt)) {
      const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) ?? [] : [];
      const ambient = mods.some((m) => m.kind === ts.SyntaxKind.DeclareKeyword);
      const exported = mods.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      const isConst = (stmt.declarationList.flags & ts.NodeFlags.Const) !== 0;
      for (const d of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(d.name)) {
          const ids: ts.Identifier[] = [];
          bindingIdentifiers(d.name, ids);
          for (const id of ids) s.otherDecls.add(id.text);
          continue;
        }
        if (ambient || !isConst || !d.initializer) s.otherDecls.add(d.name.text);
        else {
          s.consts.set(d.name.text, classifyConst(d.initializer, trpcInitNames, counters));
          const f = cachedFunction(d.initializer, s.imports);
          const read = ts.isArrowFunction(f) || ts.isFunctionExpression(f) ? helperRead(f, counters) : undefined;
          if (read) s.helpers.set(d.name.text, read);
        }
        if (exported) s.exported.add(d.name.text);
      }
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body && !s.consts.has(stmt.name.text)) {
      // A function declaration used as `.use(enforce)` or `t.middleware(enforce)`; an overload or a
      // second declaration of the name is not followed.
      s.consts.set(stmt.name.text, { kind: "middleware", proof: membershipProof(stmt, counters) });
      const read = helperRead(stmt, counters);
      if (read) s.helpers.set(stmt.name.text, read);
      if ((ts.getModifiers(stmt) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) s.exported.add(stmt.name.text);
    } else if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt) || ts.isEnumDeclaration(stmt) || ts.isModuleDeclaration(stmt)) && stmt.name && ts.isIdentifier(stmt.name)) {
      s.otherDecls.add(stmt.name.text);
    } else if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly) {
      const specifier = stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : undefined;
      if (!stmt.exportClause) {
        if (specifier) s.starExports.push(specifier);
      } else if (ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          if (el.isTypeOnly) continue;
          const local = (el.propertyName ?? el.name).text;
          if (specifier) s.reExports.set(el.name.text, { specifier, name: local });
          else s.localExports.set(el.name.text, local);
        }
      }
    }
  }
  return s;
}

// "verified": a procedure whose chain holds a middleware that checks membership of the walk's key;
// "mw-verifies" / "mw-other": a middleware value that does or does not.
type Resolution = "bare" | "trpc-init" | "unknown" | "not-found" | "verified" | "mw-verifies" | "mw-other";

// One resolution's bookkeeping: the key it asks about, the (module, name) pairs `#local` has
// entered, the (module, name, hops) keys `#exported` has entered (also kept per name as one module
// bitset per hops, `entered`), and the modules `#local` has entered.
interface Walk {
  key: string;
  locals: Set<string>;
  exported: Set<string>;
  entered: Map<string, bigint[]>;
  modules: Set<string>;
}

const freshWalk = (key: string): Walk => ({ key, locals: new Set(), exported: new Set(), entered: new Map(), modules: new Set() });

// GitLab #2062: what one router file's first import leads to, shared with every other router file.
interface SharedImport {
  answer: Resolution;
  modules: ReadonlySet<string>;
}

class ProcedureResolver {
  readonly #summaries: Map<string, ModuleSummary | undefined>;
  readonly #procedures = new Map<string, Resolution>();
  readonly #revisits = new Map<string, Resolution>();
  readonly #shared = new Map<string, SharedImport>();
  readonly #helpers = new Map<string, HelperRead | undefined>();
  // GitLab #2168, the name-independent part of the `export *` walk: each module's bit, the modules
  // that export each name other than through `export *` (its "definers"), each module's resolved
  // `export *` targets, the modules each reaches in exactly d `export *` steps, and the answer of a
  // module none of whose reach defines the name asked for (`#plain`).
  readonly #bits = new Map<string, bigint>();
  readonly #definers = new Map<string, bigint>();
  readonly #stars = new Map<string, readonly (string | undefined)[]>();
  readonly #reach = new Map<string, bigint>();
  readonly #plains = new Map<string, Resolution>();
  readonly #order: string[] = [];
  readonly #definerPaths = new Map<string, string[]>();
  readonly #preds = new Map<string, bigint>();
  readonly #starBits = new Map<string, bigint>();
  readonly #positions = new Map<string, Map<string, number[]>>();
  readonly #behinds = new Map<string, { version: number; sets: bigint[] }>();
  readonly #paths: Set<string>;
  #aliases?: PathAlias[];

  constructor(
    readonly files: readonly SourceInput[],
    readonly aliasSource: () => PathAlias[],
    readonly parseFile: (file: SourceInput) => ts.SourceFile,
    readonly counters: { steps: number },
    // `exception`: whether a check that lets a platform administrator through counts. `exceptions`:
    // where the ones that counted stand.
    readonly exception = true,
    readonly exceptions = new Set<string>(),
    // Whether a chain is read to its end, not to the first step that verifies: to count its checks.
    readonly everyStep = false,
    summaries = new Map<string, ModuleSummary | undefined>(),
  ) {
    this.#summaries = summaries;
    this.#paths = new Set(files.map((f) => f.path));
  }

  // A resolver over the same modules that has answered nothing yet.
  fresh(exception: boolean, everyStep = false): ProcedureResolver {
    return new ProcedureResolver(this.files, this.aliasSource, this.parseFile, this.counters, exception, new Set(), everyStep, this.#summaries);
  }

  remember(path: string, summary: ModuleSummary | undefined): void {
    this.#summaries.set(path, summary);
  }

  #summary(path: string): ModuleSummary | undefined {
    if (this.#summaries.has(path)) return this.#summaries.get(path);
    const file = SOURCE_EXT.test(path) ? this.files.find((f) => f.path === path) : undefined;
    let summary: ModuleSummary | undefined;
    try {
      summary = file ? summarise(this.parseFile(file), this.counters) : undefined;
    } catch {
      summary = undefined;
    }
    this.#summaries.set(path, summary);
    return summary;
  }

  #resolveImport(from: string, specifier: string): string | undefined {
    this.#aliases ??= this.aliasSource();
    return resolveImport(from, specifier, this.#paths, this.#aliases);
  }

  // The procedure named `name` at the top level of `path`, asked about the input key `key`: "bare"
  // when it resolves to a tRPC base procedure with no middleware, "verified" when its chain holds a
  // middleware that checks membership of `key`, "unknown" for everything else.
  // A pure function of (path, name, key): each resolution starts from an empty Walk, so it is
  // computed once per run however many rows name the same procedure.
  procedure(path: string, name: string, key: string): Resolution {
    const memo = `${path}\u0000${name}\u0000${key}`;
    let r = this.#procedures.get(memo);
    if (r === undefined) {
      try {
        const answer = this.#local(path, name, 0, freshWalk(key));
        r = answer === "bare" || answer === "verified" ? answer : "unknown";
      } catch {
        r = "unknown";
      }
      this.#procedures.set(memo, r);
    }
    return r;
  }

  // Whether the middleware value `name` at the top level of `path` checks membership of `key`.
  middleware(path: string, name: string, key: string): boolean {
    try {
      return this.#local(path, name, 0, freshWalk(key)) === "mw-verifies";
    } catch {
      return false;
    }
  }

  // Whether `proof`, read in the module `path`, checks membership of `key`: a helper it calls is looked
  // up as that module names it.
  proves(path: string, proof: Proof, key: string): boolean {
    const call = (c: Extract<Proof, { call: string } | { asks: string }>): boolean => {
      const h = this.#helper(path, "asks" in c ? c.asks : c.call);
      return "asks" in c ? !c.refused(h, (name) => this.#helper(path, name)) : h !== undefined && helperProves(h, c, key);
    };
    if (!proves(proof, key, call, this.exception)) return false;
    if (this.exception && !proves(proof, key, call, false)) exceptionsIn(proof, (p) => proves(p, key, call) && !proves(p, key, call, false), (p) => proves(p, key, call), this.exceptions);
    return true;
  }

  // GitLab #2214: the membership helper the name means in `path`, its own or an imported one. Not
  // found, found twice, or behind a module or specifier the scan does not hold: undefined, so the row reports.
  #helper(path: string, name: string): HelperRead | undefined {
    const s = this.#summary(path);
    if (!s || s.otherDecls.has(name)) return undefined;
    if (s.consts.has(name)) return s.helpers.get(name);
    const imp = s.imports.get(name);
    const target = imp && imp.name !== "*" && imp.name !== "default" ? this.#resolveImport(path, imp.specifier) : undefined;
    return target === undefined ? undefined : this.#exportedHelper(target, imp!.name);
  }

  // Each (module, name) is entered once per distinct import, and the answer is kept for the run.
  #exportedHelper(from: string, exported: string): HelperRead | undefined {
    const memo = `${from}\u0000${exported}`;
    if (this.#helpers.has(memo)) return this.#helpers.get(memo);
    const found: (HelperRead | undefined)[] = [];
    const seen = new Set<string>();
    const stack: { path: string | undefined; name: string }[] = [{ path: from, name: exported }];
    while (stack.length > 0) {
      const { path, name } = stack.pop()!;
      if (path !== undefined && seen.has(`${path}\u0000${name}`)) continue;
      this.counters.steps += 1;
      const s = path === undefined ? undefined : this.#summary(path);
      if (path === undefined || !s) {
        found.push(undefined);
        continue;
      }
      seen.add(`${path}\u0000${name}`);
      const local = s.exported.has(name) ? name : s.localExports.get(name);
      const next = local === undefined ? s.reExports.get(name) : s.imports.get(local);
      if (next) stack.push({ path: next.name === "*" || next.name === "default" ? undefined : this.#resolveImport(path, next.specifier), name: next.name });
      else if (local !== undefined) found.push(s.otherDecls.has(local) ? undefined : s.helpers.get(local));
      else for (const target of this.#starTargets(path, s)) stack.push({ path: target, name });
    }
    const helper = found.length === 1 ? found[0] : undefined;
    this.#helpers.set(memo, helper);
    return helper;
  }

  // `walk.locals` holds every pair entered in this resolution and is never emptied, so a pair met
  // again, through a cycle or through a second path, is "unknown".
  #local(path: string, name: string, hops: number, walk: Walk): Resolution {
    this.counters.steps += 1;
    const key = `${path}\u0000${name}`;
    walk.modules.add(path);
    if (hops > MAX_ALIAS_HOPS || walk.locals.has(key)) return "unknown";
    walk.locals.add(key);
    const s = this.#summary(path);
    if (!s) return "unknown";
    if (s.otherDecls.has(name)) return "unknown";
    const def = s.consts.get(name);
    if (def) {
      if (def.kind === "alias") return this.#local(path, def.target, hops + 1, walk);
      if (def.kind === "trpc-init") return "trpc-init";
      if (def.kind === "procedure") return this.#local(path, def.base, hops + 1, walk) === "trpc-init" ? "bare" : "unknown";
      if (def.kind === "middleware") return this.proves(path, def.proof, walk.key) ? "mw-verifies" : "mw-other";
      if (def.kind === "chain") {
        let verified = false;
        for (const use of def.uses) {
          if (!("proof" in use ? this.proves(path, use.proof, walk.key) : this.#local(path, use.name, hops + 1, walk) === "mw-verifies")) continue;
          if (!this.everyStep) return "verified";
          verified = true;
        }
        return (def.base !== undefined && this.#local(path, def.base, hops + 1, walk) === "verified") || verified ? "verified" : "unknown";
      }
      return "unknown";
    }
    const imp = s.imports.get(name);
    if (imp) {
      if (imp.name === "*" || imp.name === "default") return "unknown";
      const target = this.#resolveImport(path, imp.specifier);
      if (!target) return "unknown";
      return walk.exported.size === 0 ? this.#sharedImport(path, target, imp.name, hops + 1, walk) : this.#exported(target, imp.name, hops + 1, walk);
    }
    return "not-found";
  }

  // GitLab #2062: every router file that imports a procedure starts a resolution, and each used to
  // walk the whole re-export graph behind its import again, so one scan cost (router files) x
  // (re-export lines reachable). The walk behind a resolution's FIRST cross-module step is shared:
  // until then `#exported` has entered nothing and every `#local` pair is in the starting module
  // `from` (an alias chain inside one file). So the walk behind the import, run from an empty Walk,
  // meets the real Walk's state only if it enters `from` itself. It is computed once per (module,
  // name, hops) and reused by every resolution whose starting module it never entered; a resolution
  // starting in a module it did enter walks its own way, unshared, exactly as before.
  #sharedImport(from: string, target: string, name: string, hops: number, walk: Walk): Resolution {
    const key = `${target}\u0000${name}\u0000${hops}\u0000${walk.key}`;
    let shared = this.#shared.get(key);
    if (shared === undefined) {
      const own = freshWalk(walk.key);
      shared = { answer: this.#exported(target, name, hops, own), modules: own.modules };
      this.#shared.set(key, shared);
    } else this.counters.steps += 1;
    return shared.modules.has(from) ? this.#exported(target, name, hops, walk) : shared.answer;
  }

  // 274-S1-1: entered once per (path, name, hops) in a resolution. A key met again (a diamond of
  // re-exports, or a file re-exporting itself) gets what walking it again would give: every
  // `#local` pair under it was entered the first time, so each answers "unknown". That answer does
  // not depend on the resolution, so it is computed once per run (`walk` undefined below). Every
  // call raises `hops` except `#exported` -> `#local` at the same hops, and `#local` -> `#exported`
  // raises it, so no key is met again while it is still being walked.
  //
  // GitLab #2168: the walk below a key that meets no definer of `name` the walk has not entered
  // (`#quiet`) changes nothing in `walk` that any later step reads, and answers what the key met
  // again answers (`#settled`); so it is not walked. Its keys are not entered, and entering them
  // would change no answer: each of them is quiet too, now and later, and answers the same.
  #exported(path: string, name: string, hops: number, walk: Walk | undefined): Resolution {
    this.counters.steps += 1;
    if (hops > MAX_ALIAS_HOPS) return "unknown";
    if (walk !== undefined) {
      const key = `${path}\u0000${name}\u0000${hops}`;
      if (!walk.exported.has(key)) {
        const quiet = this.#quiet(path, name, hops, walk);
        walk.exported.add(key);
        const entered = walk.entered.get(name) ?? new Array<bigint>(MAX_ALIAS_HOPS + 1).fill(0n);
        entered[hops]! |= this.#bit(path);
        walk.entered.set(name, entered);
        if (!quiet) return this.#exportedFrom(path, name, hops, walk);
      }
    }
    return this.#settled(path, name, hops);
  }

  // What (path, name, hops) answers walked with no walk: "not-found" or "unknown", the same for
  // every resolution. When no module within reach defines `name`, that is `#plain`'s answer, which
  // does not depend on the name, so a scan pays for it once per (module, hops), not once per name.
  #settled(path: string, name: string, hops: number): Resolution {
    if (this.#quiet(path, name, hops, undefined)) return this.#plain(path, hops);
    const key = `${path}\u0000${name}\u0000${hops}`;
    let again = this.#revisits.get(key);
    if (again === undefined) {
      again = this.#exportedFrom(path, name, hops, undefined);
      this.#revisits.set(key, again);
    }
    return again;
  }

  // True when walking (path, name, hops) can meet no (definer, name, h) key that `walk` has not
  // entered (with no walk: no definer at all). Reach through every `export *` line (`#reachIn`)
  // says "may meet" too often, since a walk stops at a definer of `name` and so never meets one
  // reached only through another; where it says so, the definer's back-reach through modules that
  // do not define `name` (`#behind`) decides.
  #quiet(path: string, name: string, hops: number, walk: Walk | undefined): boolean {
    const entered = walk?.entered.get(name);
    for (let d = 0; hops + d <= MAX_ALIAS_HOPS; d++) {
      this.counters.steps += 1;
      const reach = this.#reachIn(path, d);
      const meets = reach & (this.#definers.get(name) ?? 0n) & ~(entered?.[hops + d] ?? 0n);
      if (meets === 0n) continue;
      if (d === 0) return false;
      const bit = this.#bit(path);
      for (const definer of this.#definerPaths.get(name) ?? []) {
        this.counters.steps += 1;
        if ((meets & this.#bit(definer)) !== 0n && (this.#behind(name, definer, d) & bit) !== 0n) return false;
      }
    }
    return true;
  }

  // The modules that reach `definer` in exactly `d` `export *` steps, through modules that do not
  // define `name` (each step from a module that does not define it). Recomputed when a module has
  // been met or resolved since, so a step known only later is not missed.
  #behind(name: string, definer: string, d: number): bigint {
    const memo = `${name}\u0000${definer}`;
    const version = this.#bits.size + this.#stars.size;
    let layers = this.#behinds.get(memo);
    if (layers === undefined || layers.version !== version) {
      layers = { version, sets: [this.#bit(definer)] };
      this.#behinds.set(memo, layers);
    }
    while (layers.sets.length <= d) {
      const last = layers.sets[layers.sets.length - 1]!;
      let next = 0n;
      const digits = last.toString(2);
      for (let i = 0; i < digits.length; i++) {
        if (digits[digits.length - 1 - i] !== "1") continue;
        this.counters.steps += 1;
        next |= this.#preds.get(this.#order[i]!) ?? 0n;
      }
      layers.sets.push(next & ~(this.#definers.get(name) ?? 0n));
    }
    return layers.sets[d]!;
  }

  #bit(path: string): bigint {
    let bit = this.#bits.get(path);
    if (bit === undefined) {
      bit = 1n << BigInt(this.#bits.size);
      this.#bits.set(path, bit);
      this.#order.push(path);
      const s = this.#summary(path);
      for (const n of s ? new Set([...s.exported, ...s.localExports.keys(), ...s.reExports.keys()]) : []) {
        this.#definers.set(n, (this.#definers.get(n) ?? 0n) | bit);
        const paths = this.#definerPaths.get(n);
        if (paths) paths.push(path);
        else this.#definerPaths.set(n, [path]);
      }
    }
    return bit;
  }

  #starTargets(path: string, s: ModuleSummary): readonly (string | undefined)[] {
    let targets = this.#stars.get(path);
    if (targets === undefined) {
      this.counters.steps += s.starExports.length;
      targets = s.starExports.map((specifier) => this.#resolveImport(path, specifier));
      this.#stars.set(path, targets);
      const bit = this.#bit(path);
      let starBits = 0n;
      const positions = new Map<string, number[]>();
      targets.forEach((target, at) => {
        if (target === undefined) return;
        starBits |= this.#bit(target);
        this.#preds.set(target, (this.#preds.get(target) ?? 0n) | bit);
        const seen = positions.get(target);
        if (seen) seen.push(at);
        else positions.set(target, [at]);
      });
      this.#starBits.set(path, starBits);
      this.#positions.set(path, positions);
    }
    return targets;
  }

  // The modules `path` reaches in exactly `d` `export *` steps.
  #reachIn(path: string, d: number): bigint {
    if (d === 0) return this.#bit(path);
    const memo = `${path}\u0000${d}`;
    let reach = this.#reach.get(memo);
    if (reach === undefined) {
      reach = 0n;
      const s = this.#summary(path);
      for (const target of s ? this.#starTargets(path, s) : []) {
        this.counters.steps += 1;
        if (target !== undefined) reach |= this.#reachIn(target, d - 1);
      }
      this.#reach.set(memo, reach);
    }
    return reach;
  }

  // `#exportedFrom` for a name no module within reach of `path` defines: only `export *` lines are
  // followed, so the answer is "unknown" when they meet a module with no summary, an unresolved
  // specifier or the hop bound, and "not-found" otherwise.
  #plain(path: string, hops: number): Resolution {
    if (hops > MAX_ALIAS_HOPS) return "unknown";
    const memo = `${path}\u0000${hops}`;
    let answer = this.#plains.get(memo);
    if (answer === undefined) {
      const s = this.#summary(path);
      answer = s ? "not-found" : "unknown";
      for (const target of s ? this.#starTargets(path, s) : []) {
        this.counters.steps += 1;
        if (target === undefined || this.#plain(target, hops + 1) !== "not-found") {
          answer = "unknown";
          break;
        }
      }
      this.#plains.set(memo, answer);
    }
    return answer;
  }

  #exportedFrom(path: string, name: string, hops: number, walk: Walk | undefined): Resolution {
    const s = this.#summary(path);
    if (!s) return "unknown";
    const local = (n: string, h: number): Resolution => (walk ? this.#local(path, n, h, walk) : "unknown");
    if (s.exported.has(name)) return local(name, hops);
    const named = s.localExports.get(name);
    if (named !== undefined) return local(named, hops + 1);
    const re = s.reExports.get(name);
    if (re) {
      const target = this.#resolveImport(path, re.specifier);
      return target ? this.#exported(target, re.name, hops + 1, walk) : "unknown";
    }
    // With no walk every answer but "not-found" is "unknown", so the first one decides. With a
    // walk, once two answers are found this one is "unknown" whatever the rest answer (`#rest`).
    const found: Resolution[] = [];
    const targets = this.#starTargets(path, s);
    for (let i = 0; i < targets.length; i++) {
      this.counters.steps += 1;
      if (walk !== undefined && found.length >= 2) {
        this.#rest(path, name, hops, walk, i);
        break;
      }
      const target = targets[i];
      const r = target ? this.#exported(target, name, hops + 1, walk) : "unknown";
      if (r !== "not-found") found.push(r);
      if (walk === undefined && r !== "not-found") return "unknown";
    }
    if (found.length === 0) return "not-found";
    return found.length === 1 ? found[0]! : "unknown";
  }

  // The `export *` targets of `path` from index `from` on that may still meet a definer of `name` at
  // a key `walk` has not entered, walked in their order; the others are skipped, since walking them
  // changes nothing a later step reads. They are found from the back-reach of each such key
  // (`#behind`), not by testing every target, so a module with many `export *` lines costs no more.
  #rest(path: string, name: string, hops: number, walk: Walk, from: number): void {
    this.#reachIn(path, MAX_ALIAS_HOPS - hops); // resolves every `export *` line within reach, which `#behind` reads
    const entered = walk.entered.get(name);
    let open = 0n;
    for (let d = 0; hops + 1 + d <= MAX_ALIAS_HOPS; d++) {
      for (const definer of this.#definerPaths.get(name) ?? []) {
        this.counters.steps += 1;
        if (((entered?.[hops + 1 + d] ?? 0n) & this.#bit(definer)) === 0n) open |= this.#behind(name, definer, d);
      }
    }
    const targets = this.#stars.get(path)!;
    const positions = this.#positions.get(path)!;
    const digits = (this.#starBits.get(path)! & open).toString(2);
    const next: number[] = [];
    for (let i = 0; i < digits.length; i++) {
      if (digits[digits.length - 1 - i] !== "1") continue;
      for (const at of positions.get(this.#order[i]!) ?? []) {
        this.counters.steps += 1;
        if (at >= from) {
          next.push(at);
          break;
        }
      }
    }
    for (const at of next.sort((a, b) => a - b)) {
      this.counters.steps += 1;
      const target = targets[at]!;
      if (!this.#quiet(target, name, hops + 1, walk)) this.#exported(target, name, hops + 1, walk);
    }
  }
}

interface Candidate {
  finding: Finding;
  // Set when main's rule cleared the row by its procedure's name; the row now clears only when the
  // procedure's definition, or a `.use(…)` at the call site, checks membership of `key` (GitLab #1845).
  // `local`: the procedure is not a top-level binding of the file (a parameter, a nested `const`).
  procedure?: { path: string; name: string; key: string; entity: string; uses: Use[]; local: boolean; other: boolean };
}

// The reason a row the procedure's name would have cleared reports (GitLab #1845), from identifiers only.
function procedureNote(p: NonNullable<Candidate["procedure"]>, bare: boolean): string {
  return bare
    ? ` The \`input.${p.key}\` key is cleared by the name of the tRPC procedure \`${p.name}\` only, and that procedure is an alias of one with no middleware, so nothing checks that the caller belongs to the ${p.entity} (GitLab #1845).`
    : ` Cleared by procedure name only; membership check not verified: the tRPC procedure \`${p.name}\` is named like a ${p.entity} membership gate, but this check did not find in its definition or at this call a middleware that compares \`${p.key}\` with the signed-in caller's session (or hands both to one lookup) and throws when they do not match (GitLab #1845).`;
}

function detectFile(path: string, sf: ts.SourceFile, counters: { steps: number; walks?: Record<string, number> }): Candidate[] {
  const candidates: Candidate[] = [];
  const analysis = new FileAnalysis(sf, counters);
  const visit = (node: ts.Node) => {
    const refusedBefore = analysis.refused;
    if (ts.isCallExpression(node)) {
      const call = prismaModelCall(node);
      const shape = call && SCOPED_VERBS.has(call.verb) ? call : undefined;
      const arg = node.arguments[0];
      if (shape && arg && ts.isObjectLiteralExpression(arg)) {
        const whereProp = arg.properties.find((p) => propertyKeyName(p) === "where");
        if (whereProp && ts.isPropertyAssignment(whereProp) && ts.isObjectLiteralExpression(whereProp.initializer)) {
          const where = whereProp.initializer;
          if (hasIdKey(where) && !hasTenantScopeKey(where) && !(READ_VERBS.has(shape.verb) && ownerCheckedAfterFetch(node, analysis))) {
            const id = idValue(where);
            const own: OwnKey = id === undefined ? "no" : USER_MODEL.test(shape.model) && sessionDerived(id, analysis) ? "session" : tenantRowByOwnKey(shape.model, id, node, analysis);
            const finding = (): Finding =>
              mechanicalFinding({
                id: `AUTH-prisma-tenant-scope-${shape.model}-${path.replace(/[^a-zA-Z0-9]+/g, "-")}-${node.getStart(sf)}`,
                title: `${path} — \`prisma.${shape.model}.${shape.verb}\` filters by \`id\` alone, with no tenant/owner scope`,
                severity: "High",
                category: "Broken access control",
                taxonomy: "Object-level authorization gap: Prisma query filtered by primary key with no tenant scope",
                location: loc(path, sf, node),
                evidence: `Heuristic "prisma-tenant-scope": \`prisma.${shape.model}.${shape.verb}({ where: { id, … } })\` filters by the primary key alone — no tenant/owner column (organizationId/tenantId/teamId/userId/…) appears anywhere in the where clause.${analysis.refused > refusedBefore ? BUDGET_NOTE : ""}`,
                impact: "A Prisma app has no database-level tenant enforcement (no RLS), so this query's where clause is the only isolation gate. Filtered by id alone, any authenticated user who substitutes another tenant's id reads or mutates that tenant's row — the cross-tenant BOLA/IDOR that made proposit Critical.",
                fix: `Add the caller's tenant/owner to the filter (e.g. \`where: { id, organizationId }\` scoped from the verified session), or compare the fetched row's owner against the session and reject a mismatch before returning/mutating it. Prefer \`findFirst\`/\`updateMany\`/\`deleteMany\` for a non-unique tenant predicate.`,
                precisionTier: "review",
              });
            if (own === "no") candidates.push({ finding: finding() });
            else if (own !== "session") {
              candidates.push({ finding: finding(), procedure: { path, name: own.procedure.text, key: own.key, entity: own.entity, uses: own.uses, local: !analysis.declaredAtTopLevel(own.procedure), other: own.other } });
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  if (counters.walks) counters.walks[path] = analysis.walked;
  return candidates;
}

// #911: an APPLICATION built on a tenant-scoping wrapper library still draws findings from this
// detector, because the wrapper injects the tenant predicate at runtime — a `db.post.findUnique({
// where: { id } })` call site is safe when `db` is a prisma-rls/ZenStack-enhanced client, but the
// AST at the call site is identical to the genuinely-unscoped case (#896 measured this as an open
// question: the three library repos it scanned are not applications, so no such call site existed
// to measure there). Rather than try to tell an enhanced client binding apart from a raw one at
// each call site — which the AST cannot do reliably — this gates the WHOLE detector off for a
// target that shows either recognized signal, matching the dependency-gated precedent in
// framework-detect.ts's detectOrm/recogniseDataLayer:
//   - a package.json dependency on a known wrapper package (prisma-rls, ZenStack's runtime); or
//   - an in-tree Prisma client extension using the `$extends(...).$allOperations` idiom those
//     wrappers are built on, vendored rather than imported (prisma-rls's own shape, see
//     extension-scoping-negative).
// This is a coarser gate than per-call-site precision: a target that depends on the wrapper but
// doesn't route every query through it has its unscoped call sites withheld too. #1067 made that
// cost visible instead of silent — the gate no longer returns an empty result, it returns
// M1-WRAPPER-00 naming the signal that fired and counting exactly what was withheld, so the
// deliverable never shows a wrapper-using target as an assessed-and-clean one.
const TENANT_SCOPING_WRAPPER_DEPS = ["prisma-rls", "@zenstackhq/runtime", "zenstack"];

function wrapperDependencies(pkgText: string | undefined): string[] {
  if (!pkgText) return [];
  let pkg: unknown;
  try {
    pkg = JSON.parse(pkgText);
  } catch {
    return [];
  }
  if (typeof pkg !== "object" || pkg === null) return [];
  const p = pkg as Record<string, Record<string, unknown> | undefined>;
  const sections = { dependencies: p.dependencies, devDependencies: p.devDependencies, peerDependencies: p.peerDependencies };
  const hits: string[] = [];
  for (const [section, deps] of Object.entries(sections)) {
    for (const d of TENANT_SCOPING_WRAPPER_DEPS) if (deps && typeof deps === "object" && d in deps) hits.push(`${d} (${section})`);
  }
  return hits;
}

const EXTENDS_CALL = /\$extends\s*\(/;
const ALL_OPERATIONS = /\$allOperations\b/;

// Which signals fired, in the deliverable's words. Empty means the detector reports normally.
function tenantScopingWrapperSignals(files: SourceInput[]): string[] {
  const signals = wrapperDependencies(files.find((f) => f.path === "package.json")?.text).map((d) => `package.json declares ${d}`);
  for (const f of files) {
    if (SOURCE_EXT.test(f.path) && EXTENDS_CALL.test(f.text) && ALL_OPERATIONS.test(f.text)) {
      signals.push(`${f.path} vendors the $extends(...).$allOperations wrapper idiom in-tree`);
    }
  }
  return signals;
}

// #1067: the wrapper gate used to `return []`, which is indistinguishable in every deliverable
// from "assessed, nothing found". This states what was gated off and how many call sites it cost.
function wrapperDisclosure(signals: string[], withheld: Finding[]): Finding {
  const locations = withheld.length > 0 ? ` Withheld: ${withheld.map((f) => f.location).join("; ")}.` : "";
  return {
    id: "M1-WRAPPER-00",
    title: `Prisma tenant-scope detector gated off by a tenant-scoping wrapper (${withheld.length} call site${withheld.length === 1 ? "" : "s"} withheld)`,
    severity: "Info",
    confidence: "N/A",
    category: "Multi-tenant isolation",
    taxonomy: "Coverage — Prisma tenant-scope not assessed (wrapper-gated)",
    // The whole detector was gated off, so its call sites were not assessed (GitLab#3044).
    coverageClass: "core-not-run",
    location: "(repo-wide)",
    status: "Open",
    evidence: `Recognised tenant-scoping wrapper signals: ${signals.join("; ")}. Because such a wrapper injects the tenant predicate at runtime, an unscoped-looking \`prisma.<model>.<verb>({ where: { id } })\` is indistinguishable at the AST from a genuinely unscoped one, so the whole detector is gated off for this target. It matched ${withheld.length} call site${withheld.length === 1 ? "" : "s"} that were withheld as a result.${locations}`,
    impact:
      "Prisma tenant-scope coverage for this target is NOT ASSESSED, not clean. The signal can be a devDependency or a vendored extension the production query path never uses — in which case the withheld call sites are real cross-tenant BOLA exposure that no other mechanical detector covers (a Prisma app has no database-level RLS).",
    fix: "Confirm every Prisma query in this codebase actually routes through the enhanced/wrapped client. Review the withheld call sites above by hand — each must be reached only via the wrapper, or must carry its own tenant/owner predicate.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

// GitLab #2214, operator ruling 2026-12-25: a membership check that lets a platform administrator
// through is credited, and the client is told how many were and how many queries that cleared. Counts
// only. No row when the exception cleared nothing.
function administratorFlagDisclosure(checks: number, queries: number): Finding[] {
  if (queries === 0) return [];
  const s = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
  return [
    {
      id: "M1-ADMIN-FLAG-00",
      title: `${s(checks, "membership check", "membership checks")} credited although a platform-administrator flag lets a caller through`,
      severity: "Info",
      confidence: "N/A",
      category: "Multi-tenant isolation",
      taxonomy: "Coverage — membership check credited with a platform-administrator exception",
      // The detector ran and read the check; what the flag means is a limit of reading code.
      coverageClass: "method-limit",
      location: "(repo-wide)",
      status: "Open",
      evidence: `${s(checks, "membership check was", "membership checks were")} credited although ${checks === 1 ? "it lets" : "they let"} a caller who is not a member through when a platform-administrator flag is set on the signed-in user's own session record. On that basis ${s(queries, "Prisma query that filters", "Prisma queries that filter")} by \`id\` alone ${queries === 1 ? "is" : "are"} not reported as a finding. Confirm that the flag marks an administrator of the whole platform and not an administrator of one tenant: this check cannot tell the two apart.`,
      impact: "If the flag marks an administrator of one tenant, that account can pass the membership check for every other tenant and read or change its rows through these queries.",
      fix: "Confirm who can set the flag and what it grants. If it is given to an administrator of one tenant, remove it from the membership check, or compare the tenant it applies to with the tenant the request names.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// `pathAliases`: the scan's own path-alias inventory (the registry passes the shared context's);
// without it the aliases are read from the tsconfig/jsconfig files among `files`. `counters` is
// test instrumentation: the work done, the parses made per file, and (when `walks` is given) the
// write-walk steps per file that WRITE_WALK_BUDGET bounds, in this run.
export function detectPrismaTenantScopeFindings(
  files: SourceInput[],
  options: { pathAliases?: readonly PathAlias[]; counters?: { steps: number; parses: Record<string, number>; walks?: Record<string, number> } } = {},
): Finding[] {
  const counters = options.counters ?? { steps: 0, parses: {} };
  const parseFile = (file: SourceInput): ts.SourceFile => {
    counters.parses[file.path] = (counters.parses[file.path] ?? 0) + 1;
    return parse(file.path, file.text);
  };
  const resolver = new ProcedureResolver(files, () => (options.pathAliases ? [...options.pathAliases] : collectPathAliases(files)), parseFile, counters);
  const candidates = files
    .filter((f) => SOURCE_EXT.test(f.path) && !leftOutOfQueryScan(f.path))
    .flatMap((f) => {
      const sf = parseFile(f);
      let summary: ModuleSummary | undefined;
      try {
        summary = summarise(sf, counters);
      } catch {
        summary = undefined;
      }
      resolver.remember(f.path, summary);
      return detectFile(f.path, sf, counters);
    });
  const verifies = (p: NonNullable<Candidate["procedure"]>, u: Use, by: ProcedureResolver): boolean => ("proof" in u ? by.proves(p.path, u.proof, p.key) : !p.local && by.middleware(p.path, u.name, p.key));
  const resolution = (p: NonNullable<Candidate["procedure"]>, by: ProcedureResolver): Resolution => {
    if (p.uses.some((u) => verifies(p, u, by))) return "verified";
    return p.local ? "unknown" : by.procedure(p.path, p.name, p.key);
  };
  const cleared: NonNullable<Candidate["procedure"]>[] = [];
  const matches = candidates.flatMap((c): Finding[] => {
    const p = c.procedure;
    if (p === undefined) return [c.finding];
    const r = resolution(p, resolver);
    if (r === "verified") {
      cleared.push(p);
      return [];
    }
    return [{ ...c.finding, evidence: `${c.finding.evidence}${procedureNote(p, r === "bare" && p.uses.length === 0 && !p.other)}` }];
  });
  // The queries only the administrator exception cleared, and then every check it credited on them: each
  // `.use` of the call site, each step of the procedure's chain and its base (346-R2-1). A check of that
  // kind beside one that needs no exception is not counted.
  const plain = resolver.exceptions.size > 0 ? resolver.fresh(false) : undefined;
  const excepted = plain ? cleared.filter((p) => resolution(p, plain) !== "verified") : [];
  const counting = resolver.fresh(true, true);
  for (const p of excepted) {
    for (const u of p.uses) verifies(p, u, counting);
    if (!p.local) counting.procedure(p.path, p.name, p.key);
  }
  const disclosed = administratorFlagDisclosure(counting.exceptions.size, excepted.length);
  const signals = tenantScopingWrapperSignals(files);
  return [...(signals.length > 0 ? [wrapperDisclosure(signals, matches)] : matches), ...disclosed];
}

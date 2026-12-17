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
function procedureGate(node: ts.Node, entity: string): ProcedureGate | undefined {
  for (let n: ts.Node | undefined = node.parent; n && !ts.isSourceFile(n); n = n.parent) {
    if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression) || !/^(query|mutation|subscription)$/.test(n.expression.name.text)) continue;
    let receiver: ts.Expression = n.expression.expression;
    const uses: Use[] = [];
    let other = false;
    while (ts.isCallExpression(receiver) || ts.isPropertyAccessExpression(receiver)) {
      if (ts.isCallExpression(receiver)) {
        const callee = receiver.expression;
        if (ts.isPropertyAccessExpression(callee)) {
          const use = callee.name.text === "use" ? useOf(receiver.arguments[0]) : undefined;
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
  const gate = procedureGate(call, entity);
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
// checks membership of the resolver's key (membershipKeys, above) clears. Every other outcome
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
// A middleware checks membership of `projectId` when its function has an `if` whose then-branch
// throws (outside nested functions) and whose condition, following the function's own `const`
// bindings, holds a comparison (`===`, `!==`, `==`, `!=`) or a call that reads BOTH the signed-in
// caller (`ctx.session…`, `ctx.user…`, `ctx.auth…`, through `opts.ctx` or a destructured `ctx`) and
// a value named `projectId`. Langfuse's `enforceUserIsAuthedAndProjectMember` is the shape: `if
// (!sessionProject) { …; throw }` where `sessionProject = ctx.session.user.organizations…find((p) =>
// p.id === projectId)`. So is a membership query keyed by both (`prisma.membership.findFirst({ where:
// { projectId, userId: ctx.session.user.id } })` then `if (!m) throw`). A call that is handed both
// values is counted as the comparison: what that callee does with them is not read. A middleware
// that only checks a session exists (`if (!ctx.session) throw`) checks no membership.
type Use = { name: string } | { keys: string[] };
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

function useOf(arg: ts.Expression | undefined): Use | undefined {
  if (!arg) return undefined;
  const a = unwrap(arg);
  if (ts.isIdentifier(a)) return { name: a.text };
  const named = middlewareOfName(a);
  if (named) return { name: named };
  const fn = middlewareFunction(a);
  return fn ? { keys: membershipKeys(fn) } : undefined;
}

// `t.middleware(enforce)`: the function `enforce` names is the middleware.
function middlewareOfName(e: ts.Expression): string | undefined {
  if (!ts.isCallExpression(e) || !ts.isPropertyAccessExpression(e.expression) || e.expression.name.text !== "middleware" || e.arguments.length !== 1) return undefined;
  const arg = unwrap(e.arguments[0]!);
  return ts.isIdentifier(arg) ? arg.text : undefined;
}

function insideNestedFunction(n: ts.Node, fn: ts.Node): boolean {
  for (let p = n.parent; p && p !== fn; p = p.parent) if (ts.isFunctionLike(p)) return true;
  return false;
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
//     read's kind (a truthy read such as includes, some, find, findFirst, count, filter(...).length, a
//     helper given both values; or an index read: indexOf, findIndex, whose miss is -1), the literal it
//     is compared with (null, undefined, false, 0, true, -1), relational operators, and a predicate's
//     own `===`/`!==` folded with its quantifier (some/find/findIndex/filter with `===` is a membership
//     read; every with `!==` is a non-membership read; any other pairing is not a membership read).
function membershipKeys(fn: ts.FunctionLikeDeclaration): string[] {
  const body = fn.body;
  if (!body) return [];
  // The function's single-declaration bindings: name -> initializer, or the object a `{ name }`
  // pattern destructures it from. A name bound twice, or ever assigned to, is not followed (null).
  const inits = new Map<string, { init: ts.Expression; prop?: string } | null>();
  const assigned = new Set<string>();
  const visitDecls = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer) {
      if (ts.isIdentifier(n.name)) inits.set(n.name.text, inits.has(n.name.text) ? null : { init: n.initializer });
      else if (ts.isObjectBindingPattern(n.name)) {
        for (const el of n.name.elements) {
          if (el.dotDotDotToken || !ts.isIdentifier(el.name)) continue;
          const prop = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
          inits.set(el.name.text, inits.has(el.name.text) ? null : { init: n.initializer, prop });
        }
      }
    }
    if (ts.isBinaryExpression(n) && isAssignment(n.operatorToken.kind) && ts.isIdentifier(n.left)) assigned.add(n.left.text);
    if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken) && ts.isIdentifier(n.operand)) assigned.add(n.operand.text);
    ts.forEachChild(n, visitDecls);
  };
  visitDecls(body);
  for (const name of assigned) inits.set(name, null);
  // The names the middleware function's own parameter list binds: a parameter, or a `{ name }` of it.
  const params = new Set<string>();
  for (const p of fn.parameters) {
    if (ts.isIdentifier(p.name)) params.add(p.name.text);
    else if (ts.isObjectBindingPattern(p.name)) for (const el of p.name.elements) if (ts.isIdentifier(el.name)) params.add(el.name.text);
  }
  // An identifier whose name a nested function's parameters rebind between it and `fn`.
  const shadowed = (id: ts.Identifier): boolean => {
    for (let p = id.parent; p && p !== fn; p = p.parent) {
      if (!ts.isFunctionLike(p)) continue;
      for (const q of p.parameters) {
        const names: string[] = [];
        const collect = (b: ts.BindingName): void => {
          if (ts.isIdentifier(b)) names.push(b.text);
          else for (const el of b.elements) if (!ts.isOmittedExpression(el)) collect(el.name);
        };
        collect(q.name);
        if (names.includes(id.text)) return true;
      }
    }
    return false;
  };
  // The middleware's own parameter (`opts`), read where no nested function rebinds it.
  const isOwnParam = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    return ts.isIdentifier(e) && params.has(e.text) && inits.get(e.text) === undefined && !shadowed(e);
  };
  // `ctx` (a parameter's destructured `ctx`, or `const { ctx } = opts`) or `<x>.ctx`.
  const isCtx = (e0: ts.Expression): boolean => {
    const e = unwrap(e0);
    if (ts.isPropertyAccessExpression(e)) return e.name.text === "ctx";
    if (!ts.isIdentifier(e)) return false;
    const b = inits.get(e.text);
    return e.text === "ctx" || (b != null && b.prop === "ctx");
  };
  const isIdentity = (n: ts.Node): boolean => {
    if (ts.isPropertyAccessExpression(n)) return IDENTITY_MEMBER.test(n.name.text) && isCtx(n.expression);
    if (!ts.isIdentifier(n)) return false;
    const b = inits.get(n.text);
    return b != null && b.prop !== undefined && IDENTITY_MEMBER.test(b.prop) && isCtx(b.init);
  };
  // Whether `n` reads the signed-in caller, following the function's bindings (bounded).
  const readsCaller = (n: ts.Node): boolean => {
    let hit = false;
    const seen = new Set<string>();
    const visit = (x: ts.Node, depth: number): void => {
      if (hit) return;
      if (isIdentity(x)) hit = true;
      if (ts.isIdentifier(x) && depth < 4 && !seen.has(x.text) && !(ts.isPropertyAccessExpression(x.parent) && x.parent.name === x)) {
        const b = inits.get(x.text);
        if (b) {
          seen.add(x.text);
          visit(b.init, depth + 1);
        }
      }
      ts.forEachChild(x, (y) => visit(y, depth));
    };
    visit(n, 0);
    return hit;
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
  // The input key `e` evaluates to, or undefined.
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
    if (ts.isCallExpression(e) && e.arguments.length === 0 && ts.isPropertyAccessExpression(e.expression) && STRING_NORMALISER.test(e.expression.name.text)) return inputKey(e.expression.expression, depth + 1);
    if (ts.isPropertyAccessExpression(e)) return isInput(e.expression) ? e.name.text : undefined;
    if (!ts.isIdentifier(e) || shadowed(e)) return undefined;
    const b = inits.get(e.text);
    if (!b) return undefined;
    if (b.prop !== undefined) return isInput(b.init) ? b.prop : undefined;
    return inputKey(b.init, depth + 1);
  };
  // The procedure's input object itself (not a member of it): `input`, `opts.input`, `rawInput`, or
  // `await opts.getRawInput()`, directly or through a const.
  const isInputRoot = (e0: ts.Expression, depth = 0): boolean => {
    const e = unwrap(e0);
    if (depth > 6) return false;
    if (ts.isPropertyAccessExpression(e)) return INPUT_NAME.test(e.name.text) && isOwnParam(e.expression);
    if (ts.isCallExpression(e)) return ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === "getRawInput" && isOwnParam(e.expression.expression);
    if (!ts.isIdentifier(e) || shadowed(e)) return false;
    const b = inits.get(e.text);
    if (b === undefined) return INPUT_NAME.test(e.text) && params.has(e.text);
    if (b === null) return false;
    if (b.prop !== undefined) return INPUT_NAME.test(b.prop) && isOwnParam(b.init);
    return isInputRoot(b.init, depth + 1);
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
  type Read = { kind: "truthy" | "index"; presence: 1 | -1; keys: string[] };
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
    const positive = eq.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken || eq.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken;
    if (method === "every") return positive ? 0 : -1;
    return positive ? 1 : 0;
  };
  // The membership read `e` is, with the presence its truthy value has, or undefined.
  const readOf = (e0: ts.Expression, depth = 0): Read | undefined => {
    const e = unwrap(e0);
    if (depth > 6) return undefined;
    if (ts.isPropertyAccessExpression(e) && (e.name.text === "length" || e.name.text === "size")) {
      const r = readOf(e.expression, depth + 1);
      return r && { ...r, kind: "truthy" };
    }
    if (ts.isIdentifier(e)) {
      if (shadowed(e)) return undefined;
      const b = inits.get(e.text);
      return b && b.prop === undefined ? readOf(b.init, depth + 1) : undefined;
    }
    if (!ts.isCallExpression(e)) return undefined;
    const method = ts.isPropertyAccessExpression(e.expression) ? e.expression.name.text : ts.isIdentifier(e.expression) ? e.expression.text : "";
    const presence = PREDICATE.test(method) ? predicateSign(method, e) : 1;
    if (presence === 0 || !readsCaller(e)) return undefined;
    const keys = operandKeys(e);
    if (keys.length === 0) return undefined;
    return { kind: INDEX_READ.test(method) ? "index" : "truthy", presence, keys };
  };
  type Literal = "empty" | "true" | "minus1" | "one" | "zero" | undefined;
  const literal = (e0: ts.Expression): Literal => {
    const e = unwrap(e0);
    if (e.kind === ts.SyntaxKind.NullKeyword || e.kind === ts.SyntaxKind.FalseKeyword || (ts.isIdentifier(e) && e.text === "undefined")) return "empty";
    if (e.kind === ts.SyntaxKind.TrueKeyword) return "true";
    if (ts.isNumericLiteral(e) && e.text === "0") return "zero";
    if (ts.isNumericLiteral(e) && e.text === "1") return "one";
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(e.operand) && e.operand.text === "1") return "minus1";
    return undefined;
  };
  const RELATIONAL = new Set([ts.SyntaxKind.LessThanToken, ts.SyntaxKind.LessThanEqualsToken, ts.SyntaxKind.GreaterThanToken, ts.SyntaxKind.GreaterThanEqualsToken]);
  const MIRROR: Partial<Record<ts.SyntaxKind, ts.SyntaxKind>> = { [ts.SyntaxKind.LessThanToken]: ts.SyntaxKind.GreaterThanToken, [ts.SyntaxKind.GreaterThanToken]: ts.SyntaxKind.LessThanToken, [ts.SyntaxKind.LessThanEqualsToken]: ts.SyntaxKind.GreaterThanEqualsToken, [ts.SyntaxKind.GreaterThanEqualsToken]: ts.SyntaxKind.LessThanEqualsToken };
  const K = ts.SyntaxKind;
  // +1: truthy exactly for members; -1: truthy exactly for non-members; 0: not a membership read.
  const presence = (e0: ts.Expression, depth = 0): { p: number; keys: string[] } => {
    const none = { p: 0, keys: [] as string[] };
    const e = unwrap(e0);
    if (depth > 8) return none;
    if (ts.isPrefixUnaryExpression(e) && e.operator === K.ExclamationToken) {
      const r = presence(e.operand, depth + 1);
      return { p: -r.p, keys: r.keys };
    }
    if (ts.isIdentifier(e) && !shadowed(e)) {
      const b = inits.get(e.text);
      if (b && b.prop === undefined && !readOf(e)) return presence(b.init, depth + 1);
    }
    if (ts.isBinaryExpression(e) && (EQUALITY_OPS.has(e.operatorToken.kind) || RELATIONAL.has(e.operatorToken.kind))) {
      let [left, right, op]: [ts.Expression, ts.Expression, ts.SyntaxKind] = [e.left, e.right, e.operatorToken.kind];
      if (literal(left) !== undefined && literal(right) === undefined) [left, right, op] = [right, left, MIRROR[op] ?? op];
      const lit = literal(right);
      if (lit === undefined) {
        // No literal side: the caller compared with the input key itself.
        if (!EQUALITY_OPS.has(op)) return none;
        const k = inputKey(left) ?? inputKey(right);
        const callerSide = inputKey(left) !== undefined ? right : left;
        if (k === undefined || !readsCaller(callerSide)) return none;
        return { p: op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken ? 1 : -1, keys: [k] };
      }
      const r = readOf(left);
      if (!r) return none;
      const same = (s: number) => ({ p: s * r.presence, keys: r.keys });
      if (r.kind === "truthy") {
        if (lit === "empty" || lit === "zero") {
          if (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken || (op === K.LessThanEqualsToken && lit === "zero")) return same(-1);
          if (op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken || (op === K.GreaterThanToken && lit === "zero")) return same(1);
        }
        if (lit === "one" && op === K.LessThanToken) return same(-1);
        if (lit === "one" && op === K.GreaterThanEqualsToken) return same(1);
        if (lit === "true" && (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken)) return same(1);
        if (lit === "true" && (op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken)) return same(-1);
        return none;
      }
      if (lit === "minus1" && (op === K.EqualsEqualsEqualsToken || op === K.EqualsEqualsToken || op === K.LessThanEqualsToken)) return same(-1);
      if (lit === "zero" && op === K.LessThanToken) return same(-1);
      if (lit === "minus1" && (op === K.ExclamationEqualsEqualsToken || op === K.ExclamationEqualsToken || op === K.GreaterThanToken)) return same(1);
      if (lit === "zero" && op === K.GreaterThanEqualsToken) return same(1);
      return none;
    }
    // Truthiness of a read: an index read's 0 is falsy, so its truthiness says nothing.
    const r = readOf(e);
    if (!r || r.kind === "index") return none;
    return { p: r.presence, keys: r.keys };
  };
  const keys = new Set<string>();
  // `&&`/`||` in the condition: each side is judged on its own.
  const scan = (e0: ts.Expression, depth: number): void => {
    const e = unwrap(e0);
    if (depth < 6 && ts.isBinaryExpression(e) && (e.operatorToken.kind === K.AmpersandAmpersandToken || e.operatorToken.kind === K.BarBarToken)) {
      scan(e.left, depth + 1);
      scan(e.right, depth + 1);
      return;
    }
    const r = presence(e);
    if (r.p === -1) for (const k of r.keys) keys.add(k);
  };
  const visitIfs = (n: ts.Node): void => {
    if (ts.isIfStatement(n) && !insideNestedFunction(n, fn)) {
      let throws = false;
      const findThrow = (x: ts.Node): void => {
        if (throws || ts.isFunctionLike(x)) return;
        if (ts.isThrowStatement(x)) throws = true;
        else ts.forEachChild(x, findThrow);
      };
      findThrow(n.thenStatement);
      if (throws) scan(n.expression, 0);
    }
    ts.forEachChild(n, visitIfs);
  };
  visitIfs(body);
  return [...keys];
}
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
  | { kind: "middleware"; keys: string[] }
  | { kind: "other" };

interface ModuleSummary {
  consts: Map<string, ConstDef>;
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

function classifyConst(init: ts.Expression, trpcInitNames: ReadonlySet<string>): ConstDef {
  const e = unwrap(init);
  if (ts.isIdentifier(e)) return { kind: "alias", target: e.text };
  const mw = middlewareFunction(e);
  if (mw) return { kind: "middleware", keys: membershipKeys(mw) };
  const named = middlewareOfName(e);
  if (named) return { kind: "alias", target: named };
  const steps: { name: string; call: boolean; use?: Use }[] = [];
  let cur: ts.Expression = e;
  for (;;) {
    if (ts.isCallExpression(cur) && ts.isPropertyAccessExpression(cur.expression)) {
      const name = cur.expression.name.text;
      steps.unshift({ name, call: true, use: name === "use" ? useOf(cur.arguments[0]) : undefined });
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

function summarise(sf: ts.SourceFile): ModuleSummary {
  const s: ModuleSummary = { consts: new Map(), imports: new Map(), exported: new Set(), localExports: new Map(), reExports: new Map(), starExports: [], otherDecls: new Set() };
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
        else s.consts.set(d.name.text, classifyConst(d.initializer, trpcInitNames));
        if (exported) s.exported.add(d.name.text);
      }
    } else if (ts.isFunctionDeclaration(stmt) && stmt.name && stmt.body && !s.consts.has(stmt.name.text)) {
      // A function declaration used as `.use(enforce)` or `t.middleware(enforce)`; an overload or a
      // second declaration of the name is not followed.
      s.consts.set(stmt.name.text, { kind: "middleware", keys: membershipKeys(stmt) });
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
  readonly #summaries = new Map<string, ModuleSummary | undefined>();
  readonly #procedures = new Map<string, Resolution>();
  readonly #revisits = new Map<string, Resolution>();
  readonly #shared = new Map<string, SharedImport>();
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
  ) {
    this.#paths = new Set(files.map((f) => f.path));
  }

  remember(path: string, summary: ModuleSummary | undefined): void {
    this.#summaries.set(path, summary);
  }

  #summary(path: string): ModuleSummary | undefined {
    if (this.#summaries.has(path)) return this.#summaries.get(path);
    const file = SOURCE_EXT.test(path) ? this.files.find((f) => f.path === path) : undefined;
    let summary: ModuleSummary | undefined;
    try {
      summary = file ? summarise(this.parseFile(file)) : undefined;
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
      if (def.kind === "middleware") return checksKey(def.keys, walk.key) ? "mw-verifies" : "mw-other";
      if (def.kind === "chain") {
        for (const use of def.uses) {
          if ("keys" in use ? checksKey(use.keys, walk.key) : this.#local(path, use.name, hops + 1, walk) === "mw-verifies") return "verified";
        }
        return def.base !== undefined && this.#local(path, def.base, hops + 1, walk) === "verified" ? "verified" : "unknown";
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
  procedure?: { path: string; name: string; key: string; entity: string; uses: string[]; local: boolean; other: boolean };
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
            else if (own !== "session" && !own.uses.some((u) => "keys" in u && checksKey(u.keys, own.key))) {
              const uses = own.uses.flatMap((u) => ("name" in u ? [u.name] : []));
              candidates.push({ finding: finding(), procedure: { path, name: own.procedure.text, key: own.key, entity: own.entity, uses, local: !analysis.declaredAtTopLevel(own.procedure), other: own.other } });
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
        summary = summarise(sf);
      } catch {
        summary = undefined;
      }
      resolver.remember(f.path, summary);
      return detectFile(f.path, sf, counters);
    });
  const matches = candidates.flatMap((c): Finding[] => {
    const p = c.procedure;
    if (p === undefined) return [c.finding];
    if (!p.local && p.uses.some((u) => resolver.middleware(p.path, u, p.key))) return [];
    const r = p.local ? "unknown" : resolver.procedure(p.path, p.name, p.key);
    if (r === "verified") return [];
    return [{ ...c.finding, evidence: `${c.finding.evidence}${procedureNote(p, r === "bare" && p.uses.length === 0 && !p.other)}` }];
  });
  const signals = tenantScopingWrapperSignals(files);
  return signals.length > 0 ? [wrapperDisclosure(signals, matches)] : matches;
}

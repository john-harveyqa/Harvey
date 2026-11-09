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
import { loc, parse, type SourceInput } from "../detectors/common.js";
import { mechanicalFinding } from "./common.js";
import { TENANT_SCOPE_COLUMN } from "./scope-vocabulary.js";
import { NON_SHIPPING_FILE, NON_SHIPPING_PATH } from "./shipping-path.js";

// Shared with the Drizzle idiom of this same cross-tenant BOLA class (#901,
// src/scan/drizzle-tenant-scope.ts): the source-extension gate, the tenant/owner column vocabulary,
// and the non-shipping-path filter are the same question asked of a different query shape, so the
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

// The same-function `const`/`let` initializer an identifier was bound to (`const userId = ...` or
// `const { id } = session.user`), or undefined when the binding is a parameter or declared elsewhere.
function bindingInitializer(name: ts.Identifier): ts.Expression | undefined {
  for (let scope: ts.Node | undefined = name.parent; scope && !ts.isSourceFile(scope); scope = scope.parent) {
    if (!ts.isBlock(scope)) continue;
    for (const statement of scope.statements) {
      if (statement.getStart() >= name.getStart() || !ts.isVariableStatement(statement)) continue;
      for (const decl of statement.declarationList.declarations) {
        if (!decl.initializer) continue;
        if (ts.isIdentifier(decl.name) && decl.name.text === name.text) return decl.initializer;
        if (ts.isObjectBindingPattern(decl.name) && decl.name.elements.some((el) => ts.isIdentifier(el.name) && el.name.text === name.text)) return decl.initializer;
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

function sessionDerived(expr: ts.Expression, depth = 0): boolean {
  const { root, members } = accessChain(expr);
  if (members.some((m) => REQUEST_BAG.test(m))) return false;
  if (ts.isIdentifier(root)) {
    const init = depth < 4 ? bindingInitializer(root) : undefined;
    if (init !== undefined) return sessionDerived(init, depth + 1);
    if (SESSION_ROOT.test(root.text)) return true;
    return CONTEXT_ROOT.test(root.text) && /^session$/i.test(members[0] ?? "");
  }
  if (ts.isCallExpression(root)) {
    const callee = unwrap(root.expression);
    return ts.isIdentifier(callee) && SESSION_CALL.test(callee.text) && !root.arguments.some(readsRequest);
  }
  return false;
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

// The resolver of `<procedure>.input(...).query(({ input }) => ...)` encloses `node`, and the
// procedure's name says it gates membership of `entity` (`protectedProjectProcedure`).
function gatedByProcedure(node: ts.Node, entity: string): boolean {
  for (let n: ts.Node | undefined = node.parent; n && !ts.isSourceFile(n); n = n.parent) {
    if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression) || !/^(query|mutation|subscription)$/.test(n.expression.name.text)) continue;
    let receiver: ts.Expression = n.expression.expression;
    while (ts.isCallExpression(receiver) || ts.isPropertyAccessExpression(receiver)) receiver = ts.isCallExpression(receiver) ? receiver.expression : receiver.expression;
    if (ts.isIdentifier(receiver) && /^protected\w*Procedure$/.test(receiver.text) && (PROCEDURE_ENTITY[entity]?.test(receiver.text) ?? false)) return true;
  }
  return false;
}

function tenantRowByOwnKey(model: string, id: ts.Expression, call: ts.Node): boolean {
  const entity = TENANT_ENTITY[model.toLowerCase().replace(/s$/, "")];
  const key = /^(.+?)_?id$/i.exec(terminalName(id) ?? "");
  if (entity === undefined || key === null || TENANT_ENTITY[key[1]!.toLowerCase()] !== entity) return false;
  if (sessionDerived(id)) return true;
  const { root, members } = accessChain(id);
  return ts.isIdentifier(root) && root.text === "input" && members.length === 1 && gatedByProcedure(call, entity);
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

// `row.projectId !== projectId` (or `row?.projectId`), compared against a non-literal value.
function ownerMismatch(e: ts.Expression, row: string): boolean {
  if (!ts.isBinaryExpression(e) || ![ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(e.operatorToken.kind)) return false;
  const side = (a: ts.Expression, b: ts.Expression): boolean => {
    const left = unwrap(a);
    return ts.isPropertyAccessExpression(left) && ts.isIdentifier(left.expression) && left.expression.text === row && TENANT_SCOPE_COLUMN.test(left.name.text) && !isLiteral(unwrap(b)) && !ownerAccess(unwrap(b), row);
  };
  return side(e.left, e.right) || side(e.right, e.left);
}
const ownerAccess = (e: ts.Expression, row: string): boolean => ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === row;

// A guard condition the mismatch decides: the comparison alone, in a `||` (it alone still ends the
// flow), or `&&`-joined only with a presence check of the row itself (`row && row.projectId !== p`).
function guardCondition(expr: ts.Expression, row: string): boolean {
  const e = unwrap(expr);
  if (ownerMismatch(e, row)) return true;
  if (!ts.isBinaryExpression(e)) return false;
  if (e.operatorToken.kind === ts.SyntaxKind.BarBarToken) return guardCondition(e.left, row) || guardCondition(e.right, row);
  if (e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
    const present = (x: ts.Expression) => { const u = unwrap(x); return ts.isIdentifier(u) && u.text === row; };
    return (present(e.left) && guardCondition(e.right, row)) || (present(e.right) && guardCondition(e.left, row));
  }
  return false;
}

// #1714: `const row = await prisma.m.findUnique({ where: { id } })` followed within the next few
// statements by `if (row.projectId !== projectId) throw ...` is the post-fetch ownership check the
// finding's own fix text names as a remedy, so it clears the read.
const OWNER_CHECK_WINDOW = 3;
function ownerCheckedAfterFetch(call: ts.CallExpression): boolean {
  let node: ts.Node = call;
  while (ts.isAwaitExpression(node.parent) || ts.isParenthesizedExpression(node.parent) || ts.isAsExpression(node.parent)) node = node.parent;
  const decl = node.parent;
  if (!ts.isVariableDeclaration(decl) || decl.initializer !== node || !ts.isIdentifier(decl.name)) return false;
  const statement = decl.parent.parent;
  const block = statement.parent;
  if (!ts.isVariableStatement(statement) || !(ts.isBlock(block) || ts.isSourceFile(block))) return false;
  const row = decl.name.text;
  const index = block.statements.indexOf(statement);
  return block.statements.slice(index + 1, index + 1 + OWNER_CHECK_WINDOW).some((s) => ts.isIfStatement(s) && guardCondition(s.expression, row) && rejects(s.thenStatement, row));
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

function detectFile(path: string, sf: ts.SourceFile): Finding[] {
  const findings: Finding[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const call = prismaModelCall(node);
      const shape = call && SCOPED_VERBS.has(call.verb) ? call : undefined;
      const arg = node.arguments[0];
      if (shape && arg && ts.isObjectLiteralExpression(arg)) {
        const whereProp = arg.properties.find((p) => propertyKeyName(p) === "where");
        if (whereProp && ts.isPropertyAssignment(whereProp) && ts.isObjectLiteralExpression(whereProp.initializer)) {
          const where = whereProp.initializer;
          const id = idValue(where);
          const ownRow = id !== undefined && ((USER_MODEL.test(shape.model) && sessionDerived(id)) || tenantRowByOwnKey(shape.model, id, node));
          const ownerChecked = READ_VERBS.has(shape.verb) && ownerCheckedAfterFetch(node);
          if (hasIdKey(where) && !hasTenantScopeKey(where) && !ownRow && !ownerChecked) {
            findings.push(
              mechanicalFinding({
                id: `AUTH-prisma-tenant-scope-${shape.model}-${path.replace(/[^a-zA-Z0-9]+/g, "-")}-${node.getStart(sf)}`,
                title: `${path} — \`prisma.${shape.model}.${shape.verb}\` filters by \`id\` alone, with no tenant/owner scope`,
                severity: "High",
                category: "Broken access control",
                taxonomy: "Object-level authorization gap: Prisma query filtered by primary key with no tenant scope",
                location: loc(path, sf, node),
                evidence: `Heuristic "prisma-tenant-scope": \`prisma.${shape.model}.${shape.verb}({ where: { id, … } })\` filters by the primary key alone — no tenant/owner column (organizationId/tenantId/teamId/userId/…) appears anywhere in the where clause.`,
                impact: "A Prisma app has no database-level tenant enforcement (no RLS), so this query's where clause is the only isolation gate. Filtered by id alone, any authenticated user who substitutes another tenant's id reads or mutates that tenant's row — the cross-tenant BOLA/IDOR that made proposit Critical.",
                fix: `Add the caller's tenant/owner to the filter (e.g. \`where: { id, organizationId }\` scoped from the verified session), or compare the fetched row's owner against the session and reject a mismatch before returning/mutating it. Prefer \`findFirst\`/\`updateMany\`/\`deleteMany\` for a non-unique tenant predicate.`,
                precisionTier: "review",
              }),
            );
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return findings;
}

// #896 — non-shipping code, which this detector must not report on (an ORM test suite is wall-to-
// wall `prisma.post.update({ where: { id } })` by construction). The classifier moved, widened, to
// ./shipping-path.ts (GitLab #1715) so the secret producers and Semgrep rules share it; re-exported
// here for this module's existing importers.
export { NON_SHIPPING_FILE, NON_SHIPPING_PATH };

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

export function detectPrismaTenantScopeFindings(files: SourceInput[]): Finding[] {
  const matches = files
    .filter((f) => SOURCE_EXT.test(f.path) && !NON_SHIPPING_PATH.test(f.path) && !NON_SHIPPING_FILE.test(f.path))
    .flatMap((f) => detectFile(f.path, parse(f.path, f.text)));
  const signals = tenantScopingWrapperSignals(files);
  return signals.length > 0 ? [wrapperDisclosure(signals, matches)] : matches;
}

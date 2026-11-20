// #1194 CLIENT-SUPPLIED-TENANT — a tenant predicate that is PRESENT, correct-looking, and populated
// from the request. OWASP Multi-Tenant Application Security Cheat Sheet section 1, "Never trust
// client-supplied tenant IDs" / "Bind tenant context to authenticated user sessions"; found as a
// measured gap by that sheet's independent corpus (src/scan/calibration/owasp-multitenant.entries.ts,
// P-OWASP-MT-CLIENT-TENANT).
//
//   const body = await req.json();
//   return prisma.invoice.findMany({ where: { tenantId: body.tenantId } });
//
// WHY THE EXISTING DETECTORS ARE BLIND TO IT. prisma-tenant-scope.ts (#760) and
// drizzle-tenant-scope.ts (#901) both ask whether a tenant predicate EXISTS. Here it exists and
// names the right column, so both read the query as properly scoped. The defect is entirely in
// where the predicate's VALUE came from, which is a different question — and the more dangerous
// shape of the two, because a missing predicate looks wrong in review while this one looks right.
//
// Gates — this reports at HIGH tier, unlike its two siblings, and the difference is what the AST
// proves. They prove an ABSENCE (no tenant column here) and must stay review-tier because a wrapper
// or middleware they cannot see may supply the scope. This proves a PRESENCE: the request value
// reaches the tenant predicate along a chain of assignments in one function. There is no unseen
// middleware that makes `where: { tenantId: body.tenantId }` correct.
//   - the value must originate in a recognised REQUEST source (./request-taint.ts) and reach the
//     predicate through same-function `const`/`let` bindings only — no cross-function or cross-file
//     dataflow, so an unseen helper is never assumed to be tainted;
//   - the predicate key must be a tenant/owner column (TENANT_SCOPE_COLUMN, shared with #760). A
//     `where: { id: body.id }` is the ordinary IDOR class those detectors and bola-owner.ts already
//     own, and is deliberately NOT reported here.
//
// NO CLEARING GUARD (GitLab #1983, operator ruling of 2026-11-19 on GitLab #2002, Option A). Until
// then a same-function comparison against a "session" expression cleared the row, decided by
// matching words such as `session` or `auth` in the printed source of either side, so a comment or
// an unrelated property name was enough, and an equality after the query that rejected nothing
// counted. It was removed, not rewritten: a correct comparison against a session
// (`if (body.tenantId !== session.user.tenantId) throw`) is now reported too, an accepted false
// positive that clears again only when an identity-source issue for its login library is built
// (GitLab #2021 to #2028). Membership checks (`allowedTenants.includes(body.tenantId)`) never
// cleared: existence in a list is not ownership by the caller (the #989 lesson).
//
// #1210 (the #1194 remainder) added a THIRD sink shape: the Supabase/PostgREST builder idiom
// `.eq("tenant_id", <request value>)` and its `.match()`/`.in()`/`.filter()` siblings. Unlike the
// Prisma object key or the Drizzle `eq(table.col, …)` call, the column here is a STRING LITERAL
// first argument, not a property access — a different matcher (supabaseHits), same taint machinery.

import ts from "typescript";
import type { Finding } from "../findings.js";
import { loc, parse, type SourceInput } from "../detectors/common.js";
import { mechanicalFinding } from "./common.js";
import { COMPARISON_OPS } from "./drizzle-tenant-scope.js";
import {
  NON_SHIPPING_FILE,
  NON_SHIPPING_PATH,
  SOURCE_EXT,
  TENANT_SCOPE_COLUMN,
  prismaModelCall,
} from "./prisma-tenant-scope.js";
import { requestTaintIn, taintOf } from "./request-taint.js";
import { PROJECT_SCOPE_COLUMN } from "./scope-vocabulary.js";

// GitLab #1714 admitted `project` to TENANT_SCOPE_COLUMN, which clears an ABSENCE finding in the
// Prisma/Drizzle passes. Here a present key REPORTS at high tier, and on Langfuse @ 0ca8994 the
// admission produced 3 rows, all false (blob-storage/[id].ts reads `where: { projectId: req.query.id }`
// and then rejects a row whose project.orgId differs from the API key's org). This pass has no
// post-fetch ownership clearing, so project-keyed predicates stay out of it until it does (GitLab #1813).
const isClientTenantColumn = (name: string): boolean => TENANT_SCOPE_COLUMN.test(name) && !PROJECT_SCOPE_COLUMN.test(name);

function propertyKeyName(prop: ts.ObjectLiteralElementLike): string | undefined {
  if (
    (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) &&
    prop.name &&
    (ts.isIdentifier(prop.name) || ts.isStringLiteralLike(prop.name))
  ) {
    return prop.name.text;
  }
  return undefined;
}

// The expression a `where` property scopes on. Shorthand (`where: { workspaceId }` after
// `const { workspaceId } = await req.json()`) is the SAME defect written shorter, and reading only
// PropertyAssignment.initializer would have missed it — the destructuring idiom is the common one
// in Next.js route handlers.
function propertyValue(prop: ts.ObjectLiteralElementLike): ts.Expression | undefined {
  if (ts.isPropertyAssignment(prop)) return prop.initializer;
  if (ts.isShorthandPropertyAssignment(prop)) return prop.name;
  return undefined;
}

interface Hit {
  node: ts.Node;
  column: string;
  source: string;
  sink: string;
}

// Prisma: `<client>.<model>.<verb>({ where: { <tenantColumn>: <request value> } })`, descending
// through nested objects and AND/OR arrays so a scope buried under a relation still counts.
function prismaHits(call: ts.CallExpression, tainted: ReadonlyMap<string, string>): Hit[] {
  const shape = prismaModelCall(call);
  const arg = call.arguments[0];
  if (!shape || !arg || !ts.isObjectLiteralExpression(arg)) return [];
  const whereProp = arg.properties.find((p) => propertyKeyName(p) === "where");
  if (!whereProp || !ts.isPropertyAssignment(whereProp)) return [];

  const hits: Hit[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isObjectLiteralExpression(n)) {
      for (const prop of n.properties) {
        const key = propertyKeyName(prop);
        const value = propertyValue(prop);
        if (!key || !value || !isClientTenantColumn(key)) continue;
        const taint = taintOf(value, tainted);
        if (taint) hits.push({ node: prop, column: key, source: taint, sink: `prisma.${shape.model}.${shape.verb}` });
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(whereProp.initializer);
  return hits;
}

// Query-builder idiom (Drizzle and anything sharing its operator vocabulary):
// `.where(eq(table.<tenantColumn>, <request value>))`, recursing through `and`/`or`/`not`.
function builderHits(whereCall: ts.CallExpression, tainted: ReadonlyMap<string, string>): Hit[] {
  const hits: Hit[] = [];
  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && COMPARISON_OPS.has(n.expression.text.toLowerCase())) {
      const col = n.arguments[0];
      const value = n.arguments[1];
      if (col && value && ts.isPropertyAccessExpression(col) && isClientTenantColumn(col.name.text)) {
        const taint = taintOf(value, tainted);
        if (taint) {
          hits.push({ node: n, column: col.name.text, source: taint, sink: `.where(${n.expression.text}(…))` });
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  for (const a of whereCall.arguments) visit(a);
  return hits;
}

// Is this call chained (anywhere down its receiver) off a `.from(...)` call? Restricts the sink
// below to the PostgREST query-builder idiom rather than any object that happens to expose an
// `.eq`/`.in`/`.match`/`.filter` method.
function chainMentionsFrom(node: ts.Expression): boolean {
  let current: ts.Expression = node;
  for (;;) {
    if (ts.isCallExpression(current) && ts.isPropertyAccessExpression(current.expression)) {
      if (current.expression.name.text === "from") return true;
      current = current.expression.expression;
      continue;
    }
    if (ts.isPropertyAccessExpression(current)) {
      current = current.expression;
      continue;
    }
    return false;
  }
}

const SUPABASE_SINK_METHOD = /^(eq|in|match|filter)$/;

// Supabase/PostgREST idiom: `supabase.from("invoices").select("*").eq("tenant_id", <request value>)`,
// plus `.in("tenant_id", […])`, `.filter("tenant_id", "eq", …)` and `.match({ tenant_id: … })`.
function supabaseHits(call: ts.CallExpression, tainted: ReadonlyMap<string, string>): Hit[] {
  if (!ts.isPropertyAccessExpression(call.expression) || !chainMentionsFrom(call.expression.expression)) return [];
  const method = call.expression.name.text;
  const hits: Hit[] = [];

  const record = (col: string, value: ts.Expression) => {
    if (!isClientTenantColumn(col)) return;
    const taint = taintOf(value, tainted);
    if (taint) hits.push({ node: call, column: col, source: taint, sink: `.${method}("${col}", …)` });
  };

  if (method === "eq" || method === "in") {
    const [col, value] = call.arguments;
    if (col && value && ts.isStringLiteralLike(col)) record(col.text, value);
  } else if (method === "filter") {
    const [col, , value] = call.arguments;
    if (col && value && ts.isStringLiteralLike(col)) record(col.text, value);
  } else if (method === "match") {
    const [obj] = call.arguments;
    if (obj && ts.isObjectLiteralExpression(obj)) {
      for (const prop of obj.properties) {
        const key = propertyKeyName(prop);
        const value = propertyValue(prop);
        if (key && value) record(key, value);
      }
    }
  }
  return hits;
}

function detectFile(path: string, sf: ts.SourceFile): Finding[] {
  const findings: Finding[] = [];

  const taintAt = requestTaintIn(sf);

  const visit = (n: ts.Node) => {
    if (ts.isCallExpression(n)) {
      // No early-out on an empty binding map: `where: { organizationId: req.body.orgId }` reads the
      // request inline and declares nothing, so a "are there any tainted locals?" gate would have
      // skipped the most direct form of the defect.
      const tainted = taintAt(n);
      const method = ts.isPropertyAccessExpression(n.expression) ? n.expression.name.text : undefined;
      const hits =
        method === "where"
          ? builderHits(n, tainted)
          : method && SUPABASE_SINK_METHOD.test(method)
            ? supabaseHits(n, tainted)
            : prismaHits(n, tainted);
      for (const hit of hits) {
        const start = hit.node.getStart(sf);
        findings.push(
            mechanicalFinding({
              id: `AUTH-client-supplied-tenant-${hit.column}-${path.replace(/[^a-zA-Z0-9]+/g, "-")}-${start}`,
              title: `${path} — tenant scope \`${hit.column}\` is populated from the request (\`${hit.source}\`)`,
              severity: "High",
              category: "Broken access control",
              taxonomy: "Object-level authorization gap: tenant predicate populated from the request",
              location: loc(path, sf, hit.node),
              evidence: `Heuristic "client-supplied-tenant": \`${hit.sink}\` scopes on \`${hit.column}\`, and that value traces to \`${hit.source}\` through same-function assignments. The query carries a tenant predicate and looks correctly scoped; the caller chooses which tenant it selects.`,
              impact:
                "The tenant discriminator is attacker-controlled, so the isolation gate is set by the request it is supposed to constrain: any authenticated caller reads or mutates another tenant's rows by editing one field. Because the predicate is present and names the right column, this passes code review and every detector that checks whether a tenant filter exists.",
              fix: `Derive \`${hit.column}\` from the verified session on the server (\`session.user.${hit.column}\` / the JWT claim), never from the request. If the caller must name a tenant — a multi-tenant admin or account switcher — compare the supplied value against the session's tenant membership and reject a mismatch before the query runs.`,
            precisionTier: "high",
          }),
        );
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return findings;
}

export function detectClientSuppliedTenantFindings(files: SourceInput[]): Finding[] {
  return files
    .filter((f) => SOURCE_EXT.test(f.path) && !NON_SHIPPING_PATH.test(f.path) && !NON_SHIPPING_FILE.test(f.path))
    .flatMap((f) => detectFile(f.path, parse(f.path, f.text)));
}

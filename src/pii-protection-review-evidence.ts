import { createHash } from "node:crypto";
import { readRegularFileBytes, statSafe } from "./fs-walk.js";
import type { Finding } from "./findings.js";
import { protectionEvidenceFinding, type ClassifiedColumn } from "./pii-protection-review.js";
import { redactSecrets } from "./secret-redact.js";

// GitLab #3099: the protection checks M10-PROT-00 used to list as "require evidence". Four are read from the catalog the
// live tier already reads (views, functions callable as RPCs, the row policies on classified tables, Supabase Storage);
// backups and key management are not in the database, so their source is an attributable statement file the operator
// supplies (`--protection-statement <file>` or PII_PROTECTION_STATEMENT). Each check reports what it examined, a measured
// absence, or why it did not run, and M10-PROT-00 states every one of them.

type ProtectionCheckId = "views" | "functions" | "policies" | "storage" | "backups" | "keyManagement";
/**
 * examined: the check read its population (or a valid statement section). not-applicable: the catalog showed the layer is
 * absent. not-requested: the operator's statement records that this evidence was not part of the engagement. not-supplied:
 * no statement file was given, so backups and key management were not assessed in this run (scope left out, not a failure;
 * the operator ruled on GitLab #3113 that it reads not assessed in this run). partial: the check read its population but could
 * not read some objects' text (counted; a step that did not complete). not-run: a read failed or was refused, or a supplied
 * statement was refused or left the check out.
 */
type ProtectionCheckState = "examined" | "partial" | "not-applicable" | "not-requested" | "not-supplied" | "not-run";
export interface ProtectionCheck {
  id: ProtectionCheckId;
  state: ProtectionCheckState;
  source: "catalog" | "operator-statement";
  examined: number;
  flagged: number;
  text: string;
}
export const PROTECTION_CHECK_LABELS: Readonly<Record<ProtectionCheckId, string>> = {
  views: "Views", functions: "Functions callable as RPCs", policies: "Caller-dependent row policies", storage: "Storage buckets",
  backups: "Backups", keyManagement: "Key management",
};
export const PROTECTION_CHECK_IDS: readonly ProtectionCheckId[] = ["views", "functions", "policies", "storage", "backups", "keyManagement"];

type EvidenceQuery = (text: string, parameters?: string[]) => Promise<Record<string, unknown>[]>;
/** Runs `body` inside one database transaction and returns what it returns: postgres.js `sql.begin`, PGlite `transaction`. */
export type EvidenceTransaction = <T>(body: (query: EvidenceQuery) => Promise<T>) => Promise<T>;

// Every statement below names its functions, operators, types and catalog relations in pg_catalog, as the rest of the M10
// SQL does (GitLab #2271), so the audited database's search_path answers none of them; src/scan/supabase.test.ts reads
// every one. Each runs in a transaction PostgreSQL itself holds read-only, confirmed before the first catalog read.
const SET_READ_ONLY_SQL = "set transaction read only";
const CONFIRM_READ_ONLY_SQL = `/* harvey-m10-evidence-read-only-v1 */ select pg_catalog.current_setting('transaction_read_only') as "readOnly"`;
// The storage row read runs with row security off, so no policy the target attached to storage.buckets runs inside it; a
// role that row security applies to is refused by PostgreSQL (SQLSTATE 42501) and the check reads not-run.
const ROW_SECURITY_OFF_SQL = "set local row_security = off";
// Import-time values here are plain literals (the environment census holds a module's import-time code to inert data).
const IN_SCHEMAS = "n.nspname operator(pg_catalog.=) any (pg_catalog.string_to_array($1, ','))";
const CLIENT_ROLES = "from pg_catalog.pg_roles r where r.rolname operator(pg_catalog.=) any (array['anon','authenticated']) and pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')";

// 164-R4-1: the functions a view's definition calls are named by oid from pg_depend (its rewrite rule), as a policy's are.
const VIEWS_SQL = `/* harvey-m10-views-v3 */
select n.nspname as schema, c.relname as name, c.relkind::pg_catalog.text as kind, pg_catalog.pg_get_userbyid(c.relowner) as owner,
 coalesce((select true from pg_catalog.unnest(c.reloptions) o where pg_catalog.lower(o) operator(pg_catalog.=) any (array['security_invoker=true','security_invoker=on','security_invoker=1','security_invoker=yes']) limit 1), false) as "securityInvoker",
 coalesce((select pg_catalog.jsonb_agg(r.rolname order by r.rolname) ${CLIENT_ROLES} and pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT')), '[]'::pg_catalog.jsonb) as readers,
 pg_catalog.left(coalesce(pg_catalog.pg_get_viewdef(c.oid), ''), 20001) as definition,
 coalesce((select pg_catalog.jsonb_agg(distinct f.oid::pg_catalog.text)
  from pg_catalog.pg_rewrite w join pg_catalog.pg_depend d on d.classid operator(pg_catalog.=) 'pg_catalog.pg_rewrite'::pg_catalog.regclass and d.objid operator(pg_catalog.=) w.oid
  join pg_catalog.pg_proc f on f.oid operator(pg_catalog.=) d.refobjid join pg_catalog.pg_namespace fn on fn.oid operator(pg_catalog.=) f.pronamespace
  where w.ev_class operator(pg_catalog.=) c.oid and d.refclassid operator(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass and fn.nspname operator(pg_catalog.<>) 'pg_catalog'), '[]'::pg_catalog.jsonb) as functions
from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace
where c.relkind operator(pg_catalog.=) any (array['v','m']::pg_catalog."char"[]) and ${IN_SCHEMAS}
 and not exists (select 1 from pg_catalog.pg_depend e where e.classid operator(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass and e.objid operator(pg_catalog.=) c.oid and e.deptype operator(pg_catalog.=) 'e')
order by 1, 2`;

// GitLab #3099 (164-R1-5): the columns a view reads, followed through the views it reads (pg_rewrite and pg_depend), at most
// VIEW_DEPTH levels deep. A view over a view of a classified table reaches that table's columns at depth 2. What a nested
// view reads is the whole of its own reads: which of its output columns the outer view selects is not traced.
const VIEW_DEPTH = 8;
const VIEW_READS_SQL = `/* harvey-m10-view-reads-v1 */
with recursive reads as (
 select w.ev_class as root, d.refobjid as ref, d.refobjsubid as att, 1 as depth
 from pg_catalog.pg_rewrite w join pg_catalog.pg_class c on c.oid operator(pg_catalog.=) w.ev_class join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace
 join pg_catalog.pg_depend d on d.classid operator(pg_catalog.=) 'pg_catalog.pg_rewrite'::pg_catalog.regclass and d.objid operator(pg_catalog.=) w.oid
  and d.refclassid operator(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass and d.refobjsubid operator(pg_catalog.>) 0 and d.refobjid operator(pg_catalog.<>) w.ev_class
 where c.relkind operator(pg_catalog.=) any (array['v','m']::pg_catalog."char"[]) and ${IN_SCHEMAS}
 union
 select r.root, d.refobjid, d.refobjsubid, r.depth operator(pg_catalog.+) 1
 from reads r join pg_catalog.pg_class rc on rc.oid operator(pg_catalog.=) r.ref and rc.relkind operator(pg_catalog.=) any (array['v','m']::pg_catalog."char"[])
 join pg_catalog.pg_rewrite w on w.ev_class operator(pg_catalog.=) rc.oid
 join pg_catalog.pg_depend d on d.classid operator(pg_catalog.=) 'pg_catalog.pg_rewrite'::pg_catalog.regclass and d.objid operator(pg_catalog.=) w.oid
  and d.refclassid operator(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass and d.refobjsubid operator(pg_catalog.>) 0 and d.refobjid operator(pg_catalog.<>) w.ev_class
 where r.depth operator(pg_catalog.<) ${VIEW_DEPTH}
)
select n0.nspname as "rootSchema", c0.relname as "rootName", rn.nspname as schema, rc.relname as relation, ra.attname as attribute,
 rc.relkind::pg_catalog.text as kind, pg_catalog.min(r.depth)::pg_catalog.int4 as depth
from reads r join pg_catalog.pg_class c0 on c0.oid operator(pg_catalog.=) r.root join pg_catalog.pg_namespace n0 on n0.oid operator(pg_catalog.=) c0.relnamespace
 join pg_catalog.pg_class rc on rc.oid operator(pg_catalog.=) r.ref join pg_catalog.pg_namespace rn on rn.oid operator(pg_catalog.=) rc.relnamespace
 join pg_catalog.pg_attribute ra on ra.attrelid operator(pg_catalog.=) rc.oid and ra.attnum operator(pg_catalog.=) r.att
group by 1, 2, 3, 4, 5, 6
order by 1, 2, 7, 3, 4, 5`;

// 164-R1-1: a trigger or event-trigger function is never callable over the API (PostgreSQL refuses a direct call), and
// prokind 'f' already leaves out aggregates, window functions and procedures.
const FUNCTIONS_SQL = `/* harvey-m10-functions-v4 */
select p.oid::pg_catalog.text as oid, n.nspname as schema, p.proname as name, pg_catalog.pg_get_function_identity_arguments(p.oid) as arguments, p.prosecdef as definer,
 pg_catalog.pg_get_userbyid(p.proowner) as owner, l.lanname as language, pg_catalog.left(coalesce(p.prosrc, ''), 20001) as body, p.prosqlbody is not null as atomic,
 coalesce((select pg_catalog.jsonb_agg(r.rolname order by r.rolname) ${CLIENT_ROLES} and pg_catalog.has_function_privilege(r.oid, p.oid, 'EXECUTE')), '[]'::pg_catalog.jsonb) as callers,
 coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(rn.nspname, rc.relname)) from pg_catalog.pg_type t
  join pg_catalog.pg_class rc on rc.oid operator(pg_catalog.=) t.typrelid join pg_catalog.pg_namespace rn on rn.oid operator(pg_catalog.=) rc.relnamespace
  where t.oid operator(pg_catalog.=) p.prorettype), '[]'::pg_catalog.jsonb) as returns,
 coalesce((select pg_catalog.jsonb_agg(distinct pg_catalog.jsonb_build_array(rn.nspname, rc.relname)) from pg_catalog.pg_depend d
  join pg_catalog.pg_class rc on rc.oid operator(pg_catalog.=) d.refobjid join pg_catalog.pg_namespace rn on rn.oid operator(pg_catalog.=) rc.relnamespace
  where d.classid operator(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass and d.objid operator(pg_catalog.=) p.oid
   and d.refclassid operator(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass), '[]'::pg_catalog.jsonb) as "dependsOn"
from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) p.pronamespace join pg_catalog.pg_language l on l.oid operator(pg_catalog.=) p.prolang
where p.prokind operator(pg_catalog.=) 'f' and ${IN_SCHEMAS}
 and p.prorettype operator(pg_catalog.<>) all (array['pg_catalog.trigger'::pg_catalog.regtype, 'pg_catalog.event_trigger'::pg_catalog.regtype]::pg_catalog.oid[])
 and not exists (select 1 from pg_catalog.pg_depend e where e.classid operator(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass and e.objid operator(pg_catalog.=) p.oid and e.deptype operator(pg_catalog.=) 'e')
order by 2, 3, 4`;

// The functions a policy's expressions call are named by oid from pg_depend, and their bodies read once each (CALLEES_SQL), so
// a predicate written as `tenant_id = current_tenant_id()` is judged by what that current_tenant_id reads (one level deep),
// never by another function of the same name (164-R4-1).
const POLICIES_SQL = `/* harvey-m10-policies-v3 */
select n.nspname as schema, c.relname as "table", p.polname as name, p.polcmd::pg_catalog.text as command, p.polpermissive as permissive,
 coalesce((select pg_catalog.jsonb_agg(case when role_oid operator(pg_catalog.=) 0 then 'public' else pg_catalog.pg_get_userbyid(role_oid)::pg_catalog.text end)
  from pg_catalog.unnest(p.polroles) as role_oid), '[]'::pg_catalog.jsonb) as roles,
 pg_catalog.left(pg_catalog.pg_get_expr(p.polqual, p.polrelid), 20001) as "using", pg_catalog.left(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid), 20001) as "check",
 coalesce((select pg_catalog.jsonb_agg(f.oid::pg_catalog.text)
  from pg_catalog.pg_depend d join pg_catalog.pg_proc f on f.oid operator(pg_catalog.=) d.refobjid join pg_catalog.pg_namespace fn on fn.oid operator(pg_catalog.=) f.pronamespace
  where d.classid operator(pg_catalog.=) 'pg_catalog.pg_policy'::pg_catalog.regclass and d.objid operator(pg_catalog.=) p.oid
   and d.refclassid operator(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass and fn.nspname operator(pg_catalog.<>) 'pg_catalog'), '[]'::pg_catalog.jsonb) as functions
from pg_catalog.pg_policy p join pg_catalog.pg_class c on c.oid operator(pg_catalog.=) p.polrelid join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace
where ${IN_SCHEMAS}
order by 1, 2, 3`;

// 164-S3-1: a called function's body is fetched once, as its own row, never copied into each policy row that names it.
const CALLEES_SQL = `/* harvey-m10-callees-v1 */
select p.oid::pg_catalog.text as oid, n.nspname as schema, p.proname as name, pg_catalog.pg_get_function_identity_arguments(p.oid) as arguments,
 pg_catalog.left(coalesce(p.prosrc, ''), 20001) as body, p.prosqlbody is not null as atomic
from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) p.pronamespace
where p.oid operator(pg_catalog.=) any (pg_catalog.string_to_array($1, ',')::pg_catalog.oid[])`;

// 164-R4-1: a function body has no dependency record, so a schema-qualified call in it is resolved by the schema and name it
// is written with (sent as a bind parameter, never spliced), and the argument count; each function is fetched once. The
// pairs travel as text cast in SQL: a parameter typed jsonb would be JSON-encoded a second time by postgres.js.
const QUALIFIED_CALLEES_SQL = `/* harvey-m10-qualified-callees-v1 */
select p.oid::pg_catalog.text as oid, n.nspname as schema, p.proname as name, pg_catalog.pg_get_function_identity_arguments(p.oid) as arguments,
 pg_catalog.left(coalesce(p.prosrc, ''), 20001) as body, p.prosqlbody is not null as atomic
from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) p.pronamespace
where n.nspname operator(pg_catalog.<>) 'pg_catalog' and exists (select 1 from pg_catalog.jsonb_array_elements($1::pg_catalog.text::pg_catalog.jsonb) as q
 where (q.value operator(pg_catalog.->>) 0) operator(pg_catalog.=) n.nspname::pg_catalog.text and (q.value operator(pg_catalog.->>) 1) operator(pg_catalog.=) p.proname::pg_catalog.text)`;

const STORAGE_PRESENCE_SQL = `/* harvey-m10-storage-presence-v1 */
select pg_catalog.to_regnamespace('storage') is not null as "schemaPresent", pg_catalog.to_regclass('storage.buckets') is not null as "bucketsPresent"`;
// GitLab #2229 (349-S1-1, 349-S2-1): reading storage.buckets could run the audited database's code. Before any row is read,
// the catalog has to show a plain table (no rule, child, partition or row-security policy run: see ROW_SECURITY_OFF_SQL)
// whose id and public columns are stored pg_catalog text and boolean (no cast or domain check runs), and nothing the planner
// evaluates when it plans the read: no expression or partial index, no expression statistics, and no CHECK constraint while
// constraint_exclusion is on. Not closed here, as in GitLab #2264: DDL a concurrent session runs between this statement
// and the read in the same transaction.
const STORAGE_SHAPE_SQL = `/* harvey-m10-storage-shape-v1 */
select c.relkind::pg_catalog.text as kind, c.relhasrules as rules, c.relhassubclass as children, c.relispartition as "isPartition",
 (select pg_catalog.count(*) from pg_catalog.pg_attribute a where a.attrelid operator(pg_catalog.=) c.oid and not a.attisdropped and a.attgenerated operator(pg_catalog.=) ''
   and ((a.attname operator(pg_catalog.=) 'id' and a.atttypid operator(pg_catalog.=) 'pg_catalog.text'::pg_catalog.regtype)
     or (a.attname operator(pg_catalog.=) 'public' and a.atttypid operator(pg_catalog.=) 'pg_catalog.bool'::pg_catalog.regtype)))::pg_catalog.int4 as "plainColumns",
 (select pg_catalog.count(*) from pg_catalog.pg_index i where i.indrelid operator(pg_catalog.=) c.oid and (i.indexprs is not null or i.indpred is not null))::pg_catalog.int4 as "expressionIndexes",
 (select pg_catalog.count(*) from pg_catalog.pg_statistic_ext s where s.stxrelid operator(pg_catalog.=) c.oid and s.stxexprs is not null)::pg_catalog.int4 as "expressionStatistics",
 (select pg_catalog.count(*) from pg_catalog.pg_constraint k where k.conrelid operator(pg_catalog.=) c.oid and k.contype operator(pg_catalog.=) 'c')::pg_catalog.int4 as "checkConstraints",
 pg_catalog.current_setting('constraint_exclusion') as "constraintExclusion"
from pg_catalog.pg_class c where c.oid operator(pg_catalog.=) pg_catalog.to_regclass('storage.buckets')`;
const STORAGE_BUCKETS_SQL = `/* harvey-m10-storage-buckets-v1 */ select b.id, b.public from storage.buckets b order by b.id`;

// GitLab #3099 (164-S1-1, 164-R1-2, 164-R1-4): client SQL read from the catalog (policy predicates, function bodies, view
// definitions) is the client's source text. Before any rule reads it or any finding quotes it, its comments are dropped and
// every string, dollar-quoted, escape, bit and hex literal and every number is replaced by the placeholder
// src/scan/evidence-label.ts prints for written text (EVIDENCE_PLACEHOLDER; the same character string, held here so this
// module does not load the TypeScript compiler). Kept as written: identifiers, operators, quoted identifiers, `$n`
// parameters, and the fixed names the caller rules read (the PostgREST request settings and claim keys, and the client roles).
const SQL_PLACEHOLDER = "[…]";
const KEPT_LITERAL = /^(?:request\.headers|request\.header\.[A-Za-z0-9_-]{1,64}|request\.jwt\.claims|request\.jwt\.claim\.[A-Za-z0-9_]{1,64}|sub|email|role|app_metadata|user_metadata|anon|authenticated|service_role)$/;
const IDENTIFIER_CHAR = /[A-Za-z0-9_$\u0080-￿]/;
const NUMBER = /(?:0[xXoObB][0-9A-Fa-f_]+|(?:\d[\d_]*(?:\.\d[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d+)?)/y;
const DOLLAR_TAG = /\$([A-Za-z_\u0080-￿][A-Za-z0-9_\u0080-￿]*)?\$/y;
/** The end (exclusive) of a quoted literal opened at `start` (the quote); `backslash` reads E'' escapes. Unclosed runs to the end. */
function quotedEnd(sql: string, start: number, quote: string, backslash: boolean): number {
  let i = start + 1;
  while (i < sql.length) {
    if (backslash && sql[i] === "\\") { i += 2; continue; }
    if (sql[i] === quote) {
      if (sql[i + 1] === quote) { i += 2; continue; }
      return i + 1;
    }
    i += 1;
  }
  return sql.length;
}
export function maskSqlLiterals(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const c = sql[i]!;
    const next = sql[i + 1];
    const prev = i > 0 ? sql[i - 1]! : "";
    if (c === "-" && next === "-") {
      const end = sql.indexOf("\n", i);
      out += " ";
      i = end === -1 ? sql.length : end;
    } else if (c === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < sql.length && depth > 0) {
        if (sql[j] === "/" && sql[j + 1] === "*") { depth += 1; j += 2; } else if (sql[j] === "*" && sql[j + 1] === "/") { depth -= 1; j += 2; } else j += 1;
      }
      out += " ";
      i = j;
    } else if (c === "$" && /\d/.test(next ?? "")) {
      const m = /\$\d+/y; m.lastIndex = i; const hit = m.exec(sql)!;
      out += hit[0]; i += hit[0].length;
    } else if (c === "$" && (DOLLAR_TAG.lastIndex = i, DOLLAR_TAG.test(sql)) && !IDENTIFIER_CHAR.test(prev)) {
      DOLLAR_TAG.lastIndex = i;
      const tag = DOLLAR_TAG.exec(sql)![0];
      const close = sql.indexOf(tag, i + tag.length);
      out += SQL_PLACEHOLDER;
      i = close === -1 ? sql.length : close + tag.length;
    } else if (c === "'" ) {
      const end = quotedEnd(sql, i, "'", false);
      const body = sql.slice(i + 1, end - 1).replace(/''/g, "'");
      out += KEPT_LITERAL.test(body) ? sql.slice(i, end) : SQL_PLACEHOLDER;
      i = end;
    } else if (/[eEbBxXnN]/.test(c) && next === "'" && !IDENTIFIER_CHAR.test(prev)) {
      out += SQL_PLACEHOLDER;
      i = quotedEnd(sql, i + 1, "'", c === "e" || c === "E");
    } else if ((c === "u" || c === "U") && next === "&" && sql[i + 2] === "'" && !IDENTIFIER_CHAR.test(prev)) {
      out += SQL_PLACEHOLDER;
      i = quotedEnd(sql, i + 2, "'", false);
    } else if (c === '"') {
      const end = quotedEnd(sql, i, '"', false);
      out += sql.slice(i, end);
      i = end;
    } else if (IDENTIFIER_CHAR.test(c) && !/\d/.test(c)) {
      let j = i + 1;
      while (j < sql.length && IDENTIFIER_CHAR.test(sql[j]!)) j += 1;
      out += sql.slice(i, j);
      i = j;
    } else if ((/\d/.test(c) || (c === "." && /\d/.test(next ?? ""))) && !IDENTIFIER_CHAR.test(prev)) {
      NUMBER.lastIndex = i;
      const hit = NUMBER.exec(sql);
      out += SQL_PLACEHOLDER;
      i += hit ? hit[0].length : 1;
    } else {
      out += c;
      i += 1;
    }
  }
  return out;
}
/** Client SQL as a finding prints it: literals masked first, then the shared credential patterns, then a length bound. */
const sqlQuote = (sql: string): string => quote(redactSecrets(maskSqlLiterals(sql)).replace(/\s+/g, " ").trim());

// What a predicate (or a function body, or a view definition) reads about its caller, read from the masked text so a name in
// a comment or a string literal does not count. GitLab #3099 round 2 (164-S2-1, 164-R2-1): read by one linear pass over the
// text's tokens, never by a pattern that can backtrack, and only from a text no longer than TEXT_LIMIT.
//
// "identity" is a caller check: the signed-in user's id or e-mail (auth.uid(), auth.email(), the sub or email claim) or a
// claim under app_metadata (which only the server sets), as an operand of `=`, of `<>`/`!=` in a deny form (`... then
// raise`), of `IN (...)` or `= ANY (...)` (a subquery included), of `IS NOT DISTINCT FROM`; or passed as an argument to a
// function whose own body (one level) compares that parameter; or first assigned to a variable (`:=`, `DEFAULT`, `INTO`)
// that the same text then compares; or compared inside a function the text calls (one level), as a tenant looked up from
// the user is. A mention that compares nothing is "identity-unbound". "role" is only a role: the token's role claim or the
// database role (current_user, session_user, current_role, pg_has_role, has_*_privilege): every signed-in API caller shares
// one database role, and inside a SECURITY DEFINER function current_user is the owner. A user_metadata claim, which the
// user can edit, is no caller check. "client-header" is a request header the client sends; "session-setting" is any other
// setting, which a session can set for itself. Not judged: whether a comparison isolates every row (an OR beside it, a
// column that is not the owner), which stays the review question each finding states.
type CallerDependence = "identity" | "identity-unbound" | "role" | "client-header" | "session-setting";
/** The longest client text a rule reads; a longer one (the SQL reads TEXT_LIMIT + 1 to see it) is counted as not fully read. */
const TEXT_LIMIT = 20_000;
const isCut = (text: string | null | undefined): boolean => typeof text === "string" && text.length > TEXT_LIMIT;
/** How far one check looks across wrapping parentheses, casts or a claim path: past this, a comparison is not read. */
const STEP_BOUND = 64;
const DEPENDENCE_RULES: readonly [CallerDependence, RegExp][] = [
  ["client-header", /current_setting\s*\(\s*'request\.headers?\b/i],
  ["role", /\bauth\s*\.\s*role\s*\(|current_setting\s*\(\s*'request\.jwt\.claim\.role'|->>?\s*'role'|\b(?:current_user|session_user|current_role)\b|\bpg_has_role\s*\(|\bhas_(?:table|column|schema|function|any_column)_privilege\s*\(/i],
  ["session-setting", /current_setting\s*\(\s*(?:\[…\]|'(?!request\.)[^']*')/i],
];

interface Token { text: string; kind: "word" | "literal" | "op" | "punct" }
const OP_CHAR = /[+\-*/<>=~!@#%^&|`?:]/;
/** The tokens of a masked text, in one pass: words lowercased, quoted identifiers as words, kept literals by their value. */
function sqlTokens(masked: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < masked.length) {
    const c = masked[i]!;
    if (c === " " || c === "\t" || c === "\n" || c === "\r") { i += 1; continue; }
    if (masked.startsWith(SQL_PLACEHOLDER, i)) { out.push({ text: "", kind: "literal" }); i += SQL_PLACEHOLDER.length; continue; }
    if (c === "'" || c === '"') {
      const end = quotedEnd(masked, i, c, false);
      out.push({ text: masked.slice(i + 1, Math.max(i + 1, end - 1)).replaceAll(c + c, c).toLowerCase(), kind: c === "'" ? "literal" : "word" });
      i = end;
      continue;
    }
    let j = i + 1;
    if ((c === "$" && /\d/.test(masked[i + 1] ?? "")) || (IDENTIFIER_CHAR.test(c) && !/\d/.test(c))) {
      while (j < masked.length && IDENTIFIER_CHAR.test(masked[j]!)) j += 1;
      out.push({ text: masked.slice(i, j).toLowerCase(), kind: "word" });
    } else if (OP_CHAR.test(c)) {
      while (j < masked.length && OP_CHAR.test(masked[j]!)) j += 1;
      out.push({ text: masked.slice(i, j), kind: "op" });
    } else out.push({ text: c, kind: "punct" });
    i = j;
  }
  return out;
}

const STATEMENT_START = new Set([";", "declare", "begin", "then", "else", "loop"]);
/**
 * The tokens with, for each, the parenthesis around it, its argument position there, its statement and the next `then`/`;`;
 * for an opening parenthesis, how many arguments it holds (the argument count of the call it opens).
 */
interface Reading { tokens: Token[]; open: Int32Array; close: Int32Array; arity: Int32Array; argument: Int32Array; statement: Int32Array; stop: Int32Array }
function readTokens(masked: string): Reading {
  const tokens = sqlTokens(masked);
  const n = tokens.length;
  const open = new Int32Array(n).fill(-1);
  const close = new Int32Array(n).fill(-1);
  const arity = new Int32Array(n);
  const argument = new Int32Array(n);
  const statement = new Int32Array(n).fill(-1);
  const stop = new Int32Array(n + 1).fill(n);
  const stack: number[] = [];
  const commas: number[] = [];
  let lastStatement = -1;
  for (let i = 0; i < n; i += 1) {
    const t = tokens[i]!.text;
    open[i] = stack.length ? stack[stack.length - 1]! : -1;
    argument[i] = commas.length ? commas[commas.length - 1]! : 0;
    statement[i] = lastStatement;
    if (t === "(" && tokens[i]!.kind === "punct") { stack.push(i); commas.push(0); }
    else if (t === ")" && tokens[i]!.kind === "punct" && stack.length) {
      const opened = stack.pop()!;
      const separators = commas.pop()!;
      close[opened] = i;
      arity[opened] = i === opened + 1 ? 0 : separators + 1;
    }
    else if (t === "," && commas.length) commas[commas.length - 1]! += 1;
    if (STATEMENT_START.has(t) && tokens[i]!.kind !== "literal") lastStatement = i;
  }
  for (let i = n - 1; i >= 0; i -= 1) stop[i] = tokens[i]!.text === ";" || tokens[i]!.text === "then" ? i : stop[i + 1]!;
  return { tokens, open, close, arity, argument, statement, stop };
}
const at = (r: Reading, i: number): string => (i >= 0 && i < r.tokens.length ? r.tokens[i]!.text : "");
const kindAt = (r: Reading, i: number): Token["kind"] | "" => (i >= 0 && i < r.tokens.length ? r.tokens[i]!.kind : "");

/** The end (exclusive) of a claim path `-> 'k' ->> 'k'` after a claims source ending at `from`, if it reads the caller. */
function claimPathEnd(r: Reading, from: number): number {
  const keys: string[] = [];
  let k = from;
  let end = -1;
  for (let steps = 0; k < r.tokens.length && steps < STEP_BOUND; steps += 1) {
    if (at(r, k) === ")") k += 1;
    // 164-R3-1: PostgreSQL stores `(select auth.jwt())` as `( SELECT auth.jwt() AS jwt)`.
    else if (at(r, k) === "as" && kindAt(r, k + 1) === "word") k += 2;
    else if (at(r, k) === "::" && kindAt(r, k + 1) === "word") k += at(r, k + 2) === "[" && at(r, k + 3) === "]" ? 4 : 2;
    else if ((at(r, k) === "->" || at(r, k) === "->>") && kindAt(r, k + 1) === "literal") { keys.push(at(r, k + 1)); k += 2; end = k; }
    else break;
  }
  return keys[0] === "app_metadata" || (keys.length === 1 && (keys[0] === "sub" || keys[0] === "email")) ? end : -1;
}
/** The end (exclusive) of the identity expression starting at token `i`, or -1. */
function identityEnd(r: Reading, i: number): number {
  if (at(r, i) === "auth" && at(r, i + 1) === "." && at(r, i + 3) === "(" && at(r, i + 4) === ")") {
    const name = at(r, i + 2);
    if (name === "uid" || name === "email") return i + 5;
    if (name === "jwt") return claimPathEnd(r, i + 5);
  }
  if (at(r, i) === "current_setting" && at(r, i + 1) === "(" && kindAt(r, i + 2) === "literal" && r.close[i + 1]! > 0) {
    const setting = at(r, i + 2);
    const end = r.close[i + 1]! + 1;
    if (setting === "request.jwt.claim.sub" || setting === "request.jwt.claim.email") return end;
    if (setting === "request.jwt.claims") return claimPathEnd(r, end);
  }
  return -1;
}
const COMPARISON = new Set(["=", "in", "any"]);
const deny = (r: Reading, op: number): boolean => at(r, r.stop[op]!) === "then" && at(r, r.stop[op]! + 1) === "raise";
const notAround = (r: Reading, i: number): boolean => r.open[i]! > 0 && at(r, r.open[i]! - 1) === "not";
interface Handed { name: string; schema?: string; arity: number; position: number; call: { start: number; end: number } }
type Use = { compared: true } | { assigned: string } | { argument: Handed } | undefined;
const NOT_A_CALL = new Set(["select", "in", "any", "exists", "and", "or", "not", "where", "when", "values", "array"]);
/** How the operand at tokens [s, e) is used: compared, assigned to a variable, passed to a function, or none of these. */
function useOf(r: Reading, s: number, e: number): Use {
  let j = e;
  for (let steps = 0; steps < STEP_BOUND; steps += 1) {
    if (at(r, j) === ")") j += 1;
    else if (at(r, j) === "::" && kindAt(r, j + 1) === "word") j += at(r, j + 2) === "[" && at(r, j + 3) === "]" ? 4 : 2;
    else if (at(r, j) === "as" && kindAt(r, j + 1) === "word") j += 2;
    else break;
  }
  const right = at(r, j);
  if (right === "=" || right === "in") return { compared: true };
  if ((right === "<>" || right === "!=") && deny(r, j)) return { compared: true };
  if (right === "is" && at(r, j + 1) === "not" && at(r, j + 2) === "distinct" && at(r, j + 3) === "from") return { compared: true };
  if (right === "is" && at(r, j + 1) === "distinct" && at(r, j + 2) === "from" && notAround(r, j)) return { compared: true };
  if (right === "into") {
    const name = at(r, j + 1) === "strict" ? j + 2 : j + 1;
    if (kindAt(r, name) === "word") return { assigned: at(r, name) };
  }
  if ((at(r, s - 1) === "(" || at(r, s - 1) === ",") && r.open[s]! > 0 && at(r, e) !== "=") {
    // The call the operand is an argument of, stepping out of grouping parentheses the deparser adds: lower((x)).
    let paren = r.open[s]!;
    let inner = s;
    for (let steps = 0; steps < STEP_BOUND && paren > 0 && at(r, paren - 1) === "(" && kindAt(r, paren - 1) === "punct"; steps += 1) { inner = paren; paren = r.open[paren]!; }
    const fn = paren - 1;
    if (paren > 0 && kindAt(r, fn) === "word" && !NOT_A_CALL.has(at(r, fn)) && r.close[paren]! > 0) {
      const schema = at(r, fn - 1) === "." ? at(r, fn - 2) : undefined;
      return { argument: { name: at(r, fn), ...(schema ? { schema } : {}), arity: r.arity[paren]!, position: r.argument[inner]!, call: { start: schema ? fn - 2 : fn, end: r.close[paren]! + 1 } } };
    }
  }
  let k = s - 1;
  for (let steps = 0; steps < STEP_BOUND && (at(r, k) === "(" || at(r, k) === "select"); steps += 1) k -= 1;
  const left = at(r, k);
  if (COMPARISON.has(left) && kindAt(r, k) !== "literal") return { compared: true };
  if ((left === "<>" || left === "!=") && deny(r, k)) return { compared: true };
  if (left === "from" && at(r, k - 1) === "distinct" && at(r, k - 2) === "not" && at(r, k - 3) === "is") return { compared: true };
  if (left === "from" && at(r, k - 1) === "distinct" && at(r, k - 2) === "is" && notAround(r, k)) return { compared: true };
  if (left === ":=" || left === "default") {
    const name = r.statement[k]! + 1;
    if (kindAt(r, name) === "word" && name < k) return { assigned: at(r, name) };
  }
  return undefined;
}

/** A function a text may call, by its oid, with what the catalog returned for it; an unreadable one is cut or has a SQL-standard body. */
interface Callee { key: string; schema: string; name: string; arguments: string; body: string; readable: boolean }
/** A call written in a text: its name, the schema it is qualified with (if any) and its argument count. */
interface Call { name: string; schema?: string; arity: number }
interface TextReading { identity: boolean; mentioned: boolean; calls: Call[]; arguments: Handed[] }
/** Whether a call runs a built-in (so an operand passed to it is read as the whole call) rather than a function to follow. */
type IsBuiltin = (name: string, schema: string | undefined, arity: number) => boolean;
/** The parameter names of an identity-argument list (`p_user uuid, p_team uuid`), by position; an unnamed one is undefined. */
function parameterNames(list: string): (string | undefined)[] {
  return list.split(",").map((part) => {
    const words = part.trim().toLowerCase().split(/\s+/).filter((w) => !["in", "out", "inout", "variadic"].includes(w));
    return words.length >= 2 ? words[0]!.replace(/^"|"$/g, "") : undefined;
  });
}
/**
 * One masked text read: whether it compares the caller's identity (or a variable or seed holding it), and what it calls. An
 * operand passed to a built-in (lower, coalesce, ...: see CallerReader for how a call is resolved) is read as the whole call
 * (164-R3-1); one passed to any other function is handed to that function's parameter.
 */
function readMasked(masked: string, isBuiltin: IsBuiltin, seeds: ReadonlySet<string> = new Set()): TextReading {
  const r = readTokens(masked);
  let identity = false;
  let mentioned = false;
  const variables = new Set(seeds);
  const handed: Handed[] = [];
  const settle = (s: number, e: number): Use => {
    let use = useOf(r, s, e);
    for (let lifts = 0; lifts < STEP_BOUND && use && "argument" in use; lifts += 1) {
      const { name, schema, arity, call } = use.argument;
      if (!isBuiltin(name, schema, arity)) break;
      use = useOf(r, call.start, call.end);
    }
    return use;
  };
  for (let i = 0; i < r.tokens.length; i += 1) {
    const end = identityEnd(r, i);
    if (end < 0) continue;
    mentioned = true;
    const use = settle(i, end);
    if (use && "compared" in use) identity = true;
    else if (use && "assigned" in use) variables.add(use.assigned);
    else if (use && "argument" in use) handed.push(use.argument);
  }
  const calls = new Map<string, Call>();
  for (let i = 0; i < r.tokens.length; i += 1) {
    const token = r.tokens[i]!;
    if (token.kind === "word" && at(r, i + 1) === "(") {
      const schema = at(r, i - 1) === "." && kindAt(r, i - 2) === "word" ? at(r, i - 2) : undefined;
      const call: Call = { name: token.text, ...(schema ? { schema } : {}), arity: r.arity[i + 1]! };
      calls.set(`${schema ?? ""}.${call.name}/${call.arity}`, call);
    }
    if (token.kind !== "word" || !variables.has(token.text) || at(r, i - 1) === "." || at(r, i - 1) === "into") continue;
    if (at(r, i + 1) === ":=" || at(r, i + 1) === "default" || (r.statement[i]! + 1 === i && kindAt(r, i + 1) === "word")) continue;
    if (seeds.size === 0) mentioned = true;
    const use = settle(i, i + 1);
    if (use && "compared" in use) identity = true;
    else if (use && "argument" in use) handed.push(use.argument);
  }
  return { identity, mentioned: mentioned || identity, calls: [...calls.values()], arguments: handed };
}
const ruleKinds = (masked: string): CallerDependence[] => DEPENDENCE_RULES.filter(([, rule]) => rule.test(masked)).map(([kind]) => kind);

/**
 * The total characters the caller rules read in one run (texts, and each function body once); past it, an object is counted
 * as not fully read (164-S3-1: a catalog whose texts each name many functions is not read without bound).
 */
const WORK_BUDGET = 50_000_000;
/** What one function's own body says, read once per run. */
interface CalleeVerdict { readable: boolean; identity: boolean; mentioned: boolean; kinds: CallerDependence[] }
/** What a call written in a text runs: a built-in, a function the run read (by oid), none the catalog holds, or not known. */
type Target = Callee | "builtin" | "outside" | "unresolved";
const arityOf = (callee: Callee): number => (callee.arguments.trim() === "" ? 0 : callee.arguments.split(",").length);
/** The one function among `named` the call runs: the only one, or the only one taking that many arguments (an overload). */
const pick = (named: readonly Callee[], arity: number): Target => {
  if (named.length === 1) return named[0]!;
  const fit = named.filter((callee) => arityOf(callee) === arity);
  return fit.length === 1 ? fit[0]! : "unresolved";
};
/**
 * Reads the caller context of client texts against the functions they call (one level). A call is resolved to one function
 * by its catalog id, never matched by its bare name across the run (164-R4-1): a policy or view follows only the functions
 * pg_depend records for it, matched by name, schema and argument count among those alone; a function body, which has no
 * such record, follows a schema-qualified call to the function of that schema, name and argument count, and an unqualified
 * call to a name an audited function has is not resolved, as the function's search path decides which one runs. A call the catalog
 * does not resolve to one function leaves the text not fully read. Each function's body is masked and read once per run, by
 * oid, and its verdict is combined into every text that calls it, so a caller never re-reads a called body. `unread` is
 * also set when a text is longer than TEXT_LIMIT, calls a function whose body was not read, or arrives after the run's work
 * budget is spent.
 */
class CallerReader {
  /** The functions the run read from the audited schemas, by lowercased name (an unqualified call in a body is checked here). */
  private readonly audited = new Map<string, Callee[]>();
  /** Functions by lowercased `schema.name` (what a body's schema-qualified call resolves to): the audited ones and those fetched for such calls. */
  private readonly qualified = new Map<string, Callee[]>();
  private readonly qualifiedKeys = new Set<string>();
  private readonly keys = new Map<string, Callee>();
  private readonly verdicts = new Map<string, CalleeVerdict>();
  private readonly parameter = new Map<string, boolean>();
  private work = 0;
  constructor(audited: readonly Callee[], private readonly budget: number) {
    this.addQualified(audited);
    for (const callee of audited) {
      const name = callee.name.toLowerCase();
      this.audited.set(name, [...(this.audited.get(name) ?? []), callee]);
    }
  }
  /** Functions fetched by the schema and name a body's qualified call is written with, each kept once. */
  addQualified(callees: readonly Callee[]): void {
    this.add(callees);
    for (const callee of callees) {
      if (this.qualifiedKeys.has(callee.key)) continue;
      this.qualifiedKeys.add(callee.key);
      const name = `${callee.schema.toLowerCase()}.${callee.name.toLowerCase()}`;
      this.qualified.set(name, [...(this.qualified.get(name) ?? []), callee]);
    }
  }
  /** The schema and name of every schema-qualified call outside pg_catalog in these function bodies (charged to the budget). */
  qualifiedCalls(bodies: readonly string[]): [string, string][] {
    const pairs = new Map<string, [string, string]>();
    for (const body of bodies) {
      if (!this.charge(body.length)) break;
      const r = readTokens(maskSqlLiterals(body));
      for (let i = 2; i < r.tokens.length; i += 1) {
        if (kindAt(r, i) !== "word" || at(r, i + 1) !== "(" || at(r, i - 1) !== "." || kindAt(r, i - 2) !== "word" || at(r, i - 2) === "pg_catalog") continue;
        pairs.set(`${at(r, i - 2)}.${at(r, i)}`, [at(r, i - 2), at(r, i)]);
      }
    }
    return [...pairs.values()];
  }
  /** Functions the run learns about later (the functions a policy or view calls, read by oid), each kept once. */
  add(callees: readonly Callee[]): void {
    for (const callee of callees) if (!this.keys.has(callee.key)) this.keys.set(callee.key, callee);
  }
  has(key: string): boolean { return this.keys.has(key); }
  /** The schema-qualified name of a function the reader holds, by oid. */
  nameOf(key: string): string { const callee = this.keys.get(key); return callee ? `${callee.schema}.${callee.name}` : `(function ${key})`; }
  /** The budget, when it is spent (for the check's text); undefined before. */
  get spentBudget(): number | undefined { return this.work > this.budget ? this.budget : undefined; }
  private charge(units: number): boolean { this.work += units; return this.work <= this.budget; }
  /**
   * A call in a function body: a qualified one is the function of that schema, name and argument count; an unqualified one
   * to a name an audited function has is not resolved (the body's search path decides); any other unqualified call is a built-in.
   */
  private readonly inBody = (name: string, schema: string | undefined, arity: number): Target => {
    if (schema === "pg_catalog") return "builtin";
    if (schema === undefined) return this.audited.has(name) ? "unresolved" : "builtin";
    const named = this.qualified.get(`${schema}.${name}`) ?? [];
    return named.length === 0 ? "outside" : pick(named, arity);
  };
  private readonly builtinInBody: IsBuiltin = (name, schema, arity) => this.inBody(name, schema, arity) === "builtin";
  /** A call in a policy or view: only the functions pg_depend records for it (`oids`); any other qualified call is not resolved. */
  private recorded(oids: readonly string[]): (name: string, schema: string | undefined, arity: number) => Target {
    const held = new Map<string, Callee[]>();
    // pg_depend names a function once per expression that calls it (USING and WITH CHECK), so the same oid can repeat.
    for (const oid of new Set(oids)) {
      const callee = this.keys.get(oid);
      if (callee) held.set(callee.name.toLowerCase(), [...(held.get(callee.name.toLowerCase()) ?? []), callee]);
    }
    return (name, schema, arity) => {
      if (schema === "pg_catalog") return "builtin";
      const named = (held.get(name) ?? []).filter((callee) => schema === undefined || callee.schema.toLowerCase() === schema);
      if (named.length === 0) return schema === undefined ? "builtin" : "unresolved";
      return pick(named, arity);
    };
  }
  private verdict(callee: Callee): CalleeVerdict | undefined {
    let verdict = this.verdicts.get(callee.key);
    if (!verdict) {
      if (!callee.readable) verdict = { readable: false, identity: false, mentioned: false, kinds: [] };
      else {
        if (!this.charge(callee.body.length)) return undefined;
        const masked = maskSqlLiterals(callee.body);
        const own = readMasked(masked, this.builtinInBody);
        verdict = { readable: true, identity: own.identity, mentioned: own.mentioned, kinds: ruleKinds(masked) };
      }
      this.verdicts.set(callee.key, verdict);
    }
    return verdict;
  }
  /** Whether the callee's own body compares the parameter at `position` (its name, or $n in a SQL body); read once per pair. */
  private comparesParameter(callee: Callee, position: number): boolean | undefined {
    const key = `${callee.key}#${position}`;
    let result = this.parameter.get(key);
    if (result === undefined) {
      if (!this.charge(callee.body.length)) return undefined;
      const name = parameterNames(callee.arguments)[position];
      result = readMasked(maskSqlLiterals(callee.body), this.builtinInBody, new Set([`$${position + 1}`, ...(name ? [name] : [])])).identity;
      this.parameter.set(key, result);
    }
    return result;
  }
  /** Reads `texts`: a policy's or view's with the oids pg_depend records for it (`calls`), a function body's without. */
  read(texts: readonly (string | null | undefined)[], calls?: readonly string[]): { deps: CallerDependence[]; unread: boolean } {
    const present = texts.filter((t): t is string => typeof t === "string");
    const none = { deps: [] as CallerDependence[], unread: true };
    if (!this.charge(present.reduce((n, t) => n + t.length, 0) + (calls?.length ?? 0))) return none;
    const resolve = calls ? this.recorded(calls) : this.inBody;
    const isBuiltin: IsBuiltin = (name, schema, arity) => resolve(name, schema, arity) === "builtin";
    let unread = present.some(isCut) || (calls?.some((oid) => !this.keys.has(oid)) ?? false);
    let identity = false;
    let mentioned = false;
    const kinds = new Set<CallerDependence>();
    for (const text of present) {
      const masked = maskSqlLiterals(text);
      const reading = readMasked(masked, isBuiltin);
      for (const kind of ruleKinds(masked)) kinds.add(kind);
      identity ||= reading.identity;
      mentioned ||= reading.mentioned;
      for (const handed of reading.arguments) {
        if (!this.charge(1)) return none;
        const callee = resolve(handed.name, handed.schema, handed.arity);
        if (callee === "unresolved") { unread = true; continue; }
        if (typeof callee === "string") continue;
        if (!callee.readable) { unread = true; continue; }
        const compares = this.comparesParameter(callee, handed.position);
        if (compares === undefined) return none;
        identity ||= compares;
      }
      for (const call of reading.calls) {
        if (!this.charge(1)) return none;
        const callee = resolve(call.name, call.schema, call.arity);
        if (callee === "unresolved") { unread = true; continue; }
        if (typeof callee === "string") continue;
        const verdict = this.verdict(callee);
        if (!verdict) return none;
        if (!verdict.readable) { unread = true; continue; }
        identity ||= verdict.identity;
        mentioned ||= verdict.mentioned;
        for (const kind of verdict.kinds) kinds.add(kind);
      }
    }
    const deps: CallerDependence[] = identity ? ["identity"] : mentioned ? ["identity-unbound"] : [];
    for (const [kind] of DEPENDENCE_RULES) if (kinds.has(kind)) deps.push(kind);
    return { deps, unread };
  }
}
/** A reader over the functions read from the audited schemas for one run, with the run's work budget (the checks share one; the shape tests read with none). */
export function callerReader(callees: readonly Callee[] = [], budget: number = WORK_BUDGET): CallerReader {
  return new CallerReader(callees, budget);
}
const bindsCaller = (deps: readonly CallerDependence[]): boolean => deps.includes("identity");
const HEURISTIC_LIMIT = "The caller check is read from the text: the signed-in user's id or e-mail (or an app_metadata claim) compared with =, IN, ANY, IS NOT DISTINCT FROM or a deny-form <>, directly, through a built-in call around it, through a variable, or inside a function the text calls or passes it to (one level: for a policy or view, the function the catalog's dependency record names; for a function body, a schema-qualified call, resolved by its schema, name and argument count), counts; the database role, the role claim, a user_metadata claim and a mention that compares nothing do not; whether the comparison isolates every row is not judged.";
const NOT_READ = (n: number, spent?: number): string => n ? ` ${n} object(s) were not fully read (a text over ${TEXT_LIMIT} characters, or a function with a SQL-standard body (BEGIN ATOMIC or RETURN), whose text the catalog read does not return, or one calling such a function, or one making a call the catalog does not resolve to one function (in a function body, an unqualified call to a name a function in the audited schemas has, which the function's search path resolves)${spent !== undefined ? `, or an object reached after the run's work budget of ${spent} characters for the caller rules was spent` : ""}); they are counted here, neither cleared nor reported, and the check is not complete.` : "";

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const json = (value: unknown): unknown => (typeof value === "string" ? JSON.parse(value) : value);
const stringList = (value: unknown): string[] => {
  const parsed = json(value);
  if (!Array.isArray(parsed) || !parsed.every((v) => typeof v === "string")) throw new Error("unsupported list");
  return parsed as string[];
};
const tuples = (value: unknown, width: number): string[][] => {
  const parsed = json(value);
  if (!Array.isArray(parsed) || !parsed.every((t) => Array.isArray(t) && t.length === width && t.every((v) => typeof v === "string"))) throw new Error("unsupported tuples");
  return parsed as string[][];
};
const text = (row: Record<string, unknown>, key: string): string => {
  if (typeof row[key] !== "string") throw new Error(`unsupported ${key}`);
  return row[key] as string;
};
const flag = (row: Record<string, unknown>, key: string): boolean => {
  if (typeof row[key] !== "boolean") throw new Error(`unsupported ${key}`);
  return row[key] as boolean;
};
const count = (row: Record<string, unknown>, key: string): number => {
  const n = row[key];
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new Error(`unsupported ${key}`);
  return n;
};
const quote = (value: string): string => `\`${value.replace(/[`\r\n]/g, " ").slice(0, 200)}\``;

/** A transaction PostgreSQL holds read-only: set before the first statement and read back, or the body does not run. */
export function readOnlyTransaction(transaction: EvidenceTransaction): EvidenceTransaction {
  return (body) => transaction(async (query) => {
    await query(SET_READ_ONLY_SQL);
    const confirmed = await query(CONFIRM_READ_ONLY_SQL);
    if (confirmed.length !== 1 || confirmed[0]?.readOnly !== "on") throw new Error("the database did not confirm a read-only transaction");
    return body(query);
  });
}

interface Classified { byTable: Map<string, ClassifiedColumn[]>; byColumn: Map<string, ClassifiedColumn> }
const tableKey = (schema: string, table: string): string => `${schema}.${table}`;
function indexClassified(columns: readonly ClassifiedColumn[]): Classified {
  const byTable = new Map<string, ClassifiedColumn[]>();
  const byColumn = new Map<string, ClassifiedColumn>();
  for (const column of columns) {
    byTable.set(tableKey(column.schema, column.table), [...(byTable.get(tableKey(column.schema, column.table)) ?? []), column]);
    byColumn.set(`${tableKey(column.schema, column.table)}.${column.column}`, column);
  }
  return { byTable, byColumn };
}
const strongest = (columns: readonly ClassifiedColumn[]): ClassifiedColumn["category"] => (columns.some((c) => c.category !== "PII") ? columns.find((c) => c.category !== "PII")!.category : "PII");

interface CheckOutcome { check: ProtectionCheck; findings: Finding[] }
const notRun = (id: ProtectionCheckId, what: string, next: string): CheckOutcome => ({
  check: { id, state: "not-run", source: "catalog", examined: 0, flagged: 0, text: `${PROTECTION_CHECK_LABELS[id]}: not run — ${what}; no absence or clean result is inferred. Falsifier: ${next}` },
  findings: [],
});
const FAILED_READ = "the read-only catalog read failed or returned an unsupported shape";
const RERUN = "rerun with a role that can read pg_catalog (and storage.buckets for storage) on a direct database connection; the check then reports what it examined.";

/** The schemas the API serves: the run's list when it has one, else PostgREST's default (public), said so in the check's text. */
interface Exposure { schemas: ReadonlySet<string>; known: boolean }
const exposureText = (exposure: Exposure): string => exposure.known
  ? `API-exposed schemas ${[...exposure.schemas].join(", ") || "(none)"}`
  : "the API-exposed schema list was not known on this run, so only public (PostgREST's default) is read as exposed";

interface FunctionRow { oid: string; schema: string; name: string; arguments: string; definer: boolean; owner: string; language: string; body: string; atomic: boolean; callers: string[]; reach: string[][] }
async function readFunctions(run: EvidenceTransaction, schemas: string[]): Promise<FunctionRow[]> {
  return (await run((query) => query(FUNCTIONS_SQL, [schemas.join(",")]))).map((row) => ({
    oid: text(row, "oid"), schema: text(row, "schema"), name: text(row, "name"), arguments: text(row, "arguments"), definer: flag(row, "definer"), owner: text(row, "owner"),
    language: text(row, "language"), body: text(row, "body"), atomic: flag(row, "atomic"), callers: stringList(row.callers), reach: [...tuples(row.returns, 2), ...tuples(row.dependsOn, 2)],
  }));
}
const asCallee = (f: { oid: string; schema: string; name: string; arguments: string; body: string; atomic: boolean }): Callee => ({ key: f.oid, schema: f.schema, name: f.name, arguments: f.arguments, body: f.body, readable: !f.atomic && !isCut(f.body) });
/** The functions these policies or views call that the reader does not hold yet, read once each by oid and added to it. */
async function addCallees(run: EvidenceTransaction, reader: CallerReader, callers: readonly { functions: string[] }[]): Promise<void> {
  const missing = [...new Set(callers.flatMap((p) => p.functions))].filter((oid) => !reader.has(oid));
  if (missing.length === 0) return;
  reader.add((await run((query) => query(CALLEES_SQL, [missing.join(",")]))).map((row) => asCallee({
    oid: text(row, "oid"), schema: text(row, "schema"), name: text(row, "name"), arguments: text(row, "arguments"), body: text(row, "body"), atomic: flag(row, "atomic"),
  })));
}

/** The functions the definer bodies call by schema-qualified name, fetched once each so each such call resolves to an oid. */
async function addQualifiedCallees(run: EvidenceTransaction, reader: CallerReader, functions: readonly FunctionRow[]): Promise<void> {
  const pairs = reader.qualifiedCalls(functions.filter((f) => f.definer && !f.atomic && !isCut(f.body)).map((f) => f.body));
  if (pairs.length === 0) return;
  reader.addQualified((await run((query) => query(QUALIFIED_CALLEES_SQL, [JSON.stringify(pairs)]))).map((row) => asCallee({
    oid: text(row, "oid"), schema: text(row, "schema"), name: text(row, "name"), arguments: text(row, "arguments"), body: text(row, "body"), atomic: flag(row, "atomic"),
  })));
}

async function viewsCheck(run: EvidenceTransaction, schemas: string[], classified: Classified, exposure: Exposure, reader: CallerReader): Promise<CheckOutcome> {
  let views: { schema: string; name: string; kind: string; owner: string; invoker: boolean; readers: string[]; definition: string; functions: string[] }[];
  let reads: { root: string; schema: string; relation: string; attribute: string; kind: string; depth: number }[];
  try {
    views = (await run((query) => query(VIEWS_SQL, [schemas.join(",")]))).map((row) => ({
      schema: text(row, "schema"), name: text(row, "name"), kind: text(row, "kind"), owner: text(row, "owner"), invoker: flag(row, "securityInvoker"),
      readers: stringList(row.readers), definition: text(row, "definition"), functions: stringList(row.functions),
    }));
    reads = (await run((query) => query(VIEW_READS_SQL, [schemas.join(",")]))).map((row) => ({
      root: tableKey(text(row, "rootSchema"), text(row, "rootName")), schema: text(row, "schema"), relation: text(row, "relation"), attribute: text(row, "attribute"), kind: text(row, "kind"), depth: count(row, "depth"),
    }));
    await addCallees(run, reader, views);
  } catch { return notRun("views", FAILED_READ, RERUN); }
  if (views.length === 0) return { check: { id: "views", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Views: not applicable — pg_class holds no view or materialized view in the authorized schemas (${schemas.join(", ")}).` }, findings: [] };
  const findings: Finding[] = [];
  const nested = new Set<string>();
  const cut: string[] = [];
  let unread = 0;
  for (const view of views) {
    const key = tableKey(view.schema, view.name);
    const mine = reads.filter((r) => r.root === key);
    for (const r of mine) if (r.depth > 1) nested.add(tableKey(r.schema, r.relation));
    const hits = mine.map((r) => classified.byColumn.get(`${tableKey(r.schema, r.relation)}.${r.attribute}`)).filter((c): c is ClassifiedColumn => c !== undefined);
    const exposed = [...new Map(hits.map((c) => [`${c.schema}.${c.table}.${c.column}`, c])).values()];
    const truncated = mine.some((r) => r.depth >= VIEW_DEPTH && (r.kind === "v" || r.kind === "m"));
    if (truncated) cut.push(key);
    const deepest = Math.max(1, ...mine.filter((r) => exposed.some((c) => c.schema === r.schema && c.table === r.relation)).map((r) => r.depth));
    const ownerRights = view.kind === "m" || !view.invoker;
    if (!ownerRights || view.readers.length === 0 || !exposure.schemas.has(view.schema) || (exposed.length === 0 && !truncated)) continue;
    const { deps, unread: notRead } = reader.read([view.definition], view.functions);
    if (notRead) { unread += 1; continue; }
    if (bindsCaller(deps)) continue;
    const mode = view.kind === "m" ? "a materialized view (its stored rows are read with grants only; row security does not apply)" : "a view without security_invoker (it reads its tables with its owner's rights, so the caller's row policies do not apply)";
    const reach = exposed.length
      ? `reads classified column(s) ${exposed.map((c) => `${c.schema}.${c.table}.${c.column} (${c.category}/${c.infotype})`).join(", ")}${deepest > 1 ? `, ${deepest} view level(s) down` : ""}`
      : `reads through more than ${VIEW_DEPTH} levels of nested views, where the walk stopped before reaching base tables, so whether it reaches classified columns is not established`;
    findings.push(protectionEvidenceFinding({
      check: "VIEW", category: exposed.length ? strongest(exposed) : "PII", location: key,
      title: `Owner-rights view exposes classified columns: ${key}`,
      evidence: `${key} is ${mode}, owned by ${quote(view.owner)}, readable by ${view.readers.join(", ")} through an API-exposed schema, and ${reach}. Its definition compares nothing with the signed-in user${deps.length ? ` (it reads only ${deps.join(", ")})` : ""}. ${HEURISTIC_LIMIT} [MEASURED — pg_class reloptions, pg_rewrite/pg_depend column dependencies followed through nested views, has_table_privilege; no row was read.]`,
      question: "Is every row of this view meant to be readable by these client roles, or should the view run with the caller's rights (security_invoker) or filter by the caller?",
      fix: "Recreate the view `with (security_invoker = true)` so the caller's grants and row policies apply, filter it by the caller, or revoke SELECT from the client roles.",
    }));
  }
  const cutText = cut.length ? ` The walk stopped at ${VIEW_DEPTH} levels for ${cut.join(", ")}; those are reported, not cleared.` : "";
  return { check: { id: "views", state: unread ? "partial" : "examined", source: "catalog", examined: views.length, flagged: findings.length, text: `Views: examined ${views.length} view(s)/materialized view(s) in ${schemas.join(", ")} for security mode (security_invoker), owner, client-role SELECT and the classified columns they read, following ${nested.size} nested view(s) up to ${VIEW_DEPTH} levels; ${exposureText(exposure)}; ${findings.length} owner-rights view(s) in an exposed schema reach classified columns for a client role without a caller filter.${cutText}${NOT_READ(unread, reader.spentBudget)} ${HEURISTIC_LIMIT}` }, findings };
}

function functionsCheck(functions: FunctionRow[] | undefined, schemas: string[], classified: Classified, exposure: Exposure, reader: CallerReader): CheckOutcome {
  if (!functions) return notRun("functions", FAILED_READ, RERUN);
  if (functions.length === 0) return { check: { id: "functions", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Functions callable as RPCs: not applicable — pg_proc holds no function in the authorized schemas (${schemas.join(", ")}) outside installed extensions and trigger functions.` }, findings: [] };
  const findings: Finding[] = [];
  const definers = functions.filter((f) => f.definer).length;
  const exposedCount = functions.filter((f) => exposure.schemas.has(f.schema)).length;
  let unread = 0;
  for (const fn of functions) {
    if (!fn.definer || fn.callers.length === 0 || !exposure.schemas.has(fn.schema)) continue;
    // 164-R2-1: a BEGIN ATOMIC body has no source text in the catalog read, and a cut one is not all there: not read.
    if (fn.atomic || isCut(fn.body)) { unread += 1; continue; }
    const words = new Set(sqlTokens(maskSqlLiterals(fn.body)).filter((t) => t.kind === "word").map((t) => t.text));
    const named = [...classified.byTable.values()].map((columns) => columns[0]!).filter(({ schema, table }) =>
      fn.reach.some(([s, t]) => s === schema && t === table) || words.has(table.toLowerCase()),
    ).map(({ schema, table }) => tableKey(schema, table));
    const dynamic = fn.language !== "sql" && words.has("execute") && classified.byTable.size > 0;
    if (named.length === 0 && !dynamic) continue;
    const { deps, unread: notRead } = reader.read([fn.body]);
    if (notRead) { unread += 1; continue; }
    if (bindsCaller(deps)) continue;
    const columns = (named.length ? named : [...classified.byTable.keys()]).flatMap((key) => classified.byTable.get(key) ?? []);
    const reach = named.length ? `reads classified table(s) ${named.join(", ")}` : `runs dynamic SQL (EXECUTE), so it can read any table its owner can, classified tables included`;
    findings.push(protectionEvidenceFinding({
      check: "RPC", category: strongest(columns), location: `${fn.schema}.${fn.name}(${fn.arguments})`,
      title: `SECURITY DEFINER function reaches classified data with no caller check: ${fn.schema}.${fn.name}`,
      evidence: `${fn.schema}.${fn.name}(${fn.arguments}) is SECURITY DEFINER (runs with the rights of ${quote(fn.owner)}), sits in an API-exposed schema, is EXECUTE-able by ${fn.callers.join(", ")}, and ${reach}. Its ${fn.language} body compares nothing with the signed-in user${deps.length ? ` (it reads only ${deps.join(", ")}; inside a definer function current_user is the owner)` : ""}. ${HEURISTIC_LIMIT} [MEASURED — pg_proc prosecdef, has_function_privilege, return type and pg_depend; the body text is read from the catalog, no function was called.]`,
      question: "Is every row this function returns meant for any caller holding these roles, or should it run as the caller (SECURITY INVOKER) or check who is calling?",
      fix: "Make the function SECURITY INVOKER so the caller's row policies apply, add a caller check (auth.uid() against the row owner or tenant) before it reads, or revoke EXECUTE from anon/authenticated.",
    }));
  }
  return { check: { id: "functions", state: unread ? "partial" : "examined", source: "catalog", examined: functions.length, flagged: findings.length, text: `Functions callable as RPCs: examined ${functions.length} function(s) in ${schemas.join(", ")} (${definers} SECURITY DEFINER; trigger functions, aggregates, window functions and installed extensions left out, as none is callable as an RPC); ${exposureText(exposure)} (${exposedCount} of the functions); ${findings.length} definer function(s) in an exposed schema reach classified data for a client role with no caller check.${NOT_READ(unread, reader.spentBudget)} ${HEURISTIC_LIMIT}` }, findings };
}

interface PolicyRow { schema: string; table: string; name: string; command: string; permissive: boolean; roles: string[]; using: string | null; check: string | null; functions: string[] }
async function readPolicies(run: EvidenceTransaction, schemas: string[]): Promise<PolicyRow[]> {
  return (await run((query) => query(POLICIES_SQL, [schemas.join(",")]))).map((row) => {
    const functions = stringList(row.functions);
    if ((row.using !== null && typeof row.using !== "string") || (row.check !== null && typeof row.check !== "string")) throw new Error("unsupported expression");
    return { schema: text(row, "schema"), table: text(row, "table"), name: text(row, "name"), command: text(row, "command"), permissive: flag(row, "permissive"), roles: stringList(row.roles), using: row.using as string | null, check: row.check as string | null, functions };
  });
}
/** A policy's predicates read against the functions pg_depend records for it, one level deep. */
const policyReading = (reader: CallerReader, p: PolicyRow): { deps: CallerDependence[]; unread: boolean } => reader.read([p.using, p.check], p.functions);
const COMMAND_NAMES: Record<string, string> = { r: "SELECT", a: "INSERT", w: "UPDATE", d: "DELETE", "*": "ALL" };
const readsRows = (p: PolicyRow): boolean => p.command === "r" || p.command === "*";
const ROLE_ONLY = new Set<CallerDependence>(["role", "identity-unbound"]);

async function policiesCheck(run: EvidenceTransaction, schemas: string[], classified: Classified, reader: CallerReader): Promise<CheckOutcome> {
  let rows: PolicyRow[];
  try { rows = await readPolicies(run, schemas); await addCallees(run, reader, rows); } catch { return notRun("policies", FAILED_READ, RERUN); }
  const onClassified = rows.filter((p) => classified.byTable.has(tableKey(p.schema, p.table)));
  if (onClassified.length === 0) return { check: { id: "policies", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Caller-dependent row policies: not applicable — pg_policy holds no row policy on the ${classified.byTable.size} classified table(s) in ${schemas.join(", ")}.` }, findings: [] };
  const tally = new Map<string, number>();
  const findings: Finding[] = [];
  let unread = 0;
  for (const policy of onClassified) {
    const { deps, unread: notRead } = policyReading(reader, policy);
    if (notRead) { unread += 1; tally.set("not fully read", (tally.get("not fully read") ?? 0) + 1); continue; }
    const kind = deps.length === 0 ? "no caller context" : deps.join("+");
    tally.set(kind, (tally.get(kind) ?? 0) + 1);
    const columns = classified.byTable.get(tableKey(policy.schema, policy.table))!;
    const via = policy.functions.length ? `; the predicate calls ${policy.functions.map((oid) => reader.nameOf(oid)).join(", ")}, read one level deep` : "";
    const where = `${policy.name} on ${policy.schema}.${policy.table}`;
    const shown = `${COMMAND_NAMES[policy.command] ?? policy.command} ${policy.permissive ? "permissive" : "restrictive"} policy for ${policy.roles.join(", ") || "no role"}; USING ${policy.using === null ? "(none)" : sqlQuote(policy.using)}, WITH CHECK ${policy.check === null ? "(none)" : sqlQuote(policy.check)}${via} (literals print as ${SQL_PLACEHOLDER})`;
    const controlled = deps.includes("client-header") ? "a request header the client sends (PostgREST's request.headers)" : deps.includes("session-setting") && !bindsCaller(deps) ? "a session setting, which any session can set for itself with SET or set_config" : undefined;
    if (policy.permissive && controlled) {
      findings.push(protectionEvidenceFinding({
        check: "POLICY", category: strongest(columns), location: `${policy.schema}.${policy.table} (policy ${policy.name})`,
        title: `Row policy on a classified table trusts a caller-controlled value: ${where}`,
        evidence: `${shown}. The predicate depends on ${controlled}, so the caller can choose the value the policy compares. The table holds classified column(s) ${columns.map((c) => `${c.column} (${c.category})`).join(", ")}. [MEASURED — pg_policy expressions and the bodies of the functions they call, from the catalog.]`,
        question: "Can a caller set the value this policy reads (a header, or a setting its session can change), and so read or write rows of another user or tenant?",
        fix: "Compare against the verified token (auth.uid(), auth.jwt()) or a value derived from it in a SECURITY DEFINER lookup, never against a header or a session setting the caller can set.",
      }));
    } else if (policy.permissive && readsRows(policy) && deps.length > 0 && deps.every((d) => ROLE_ONLY.has(d))) {
      findings.push(protectionEvidenceFinding({
        check: "POLICY", category: strongest(columns), location: `${policy.schema}.${policy.table} (policy ${policy.name})`,
        title: `Row policy on a classified table checks only the caller's role, not who the caller is: ${where}`,
        evidence: `${shown}. The predicate reads only ${deps.join(" and ")}: the token's role claim or the database role (every signed-in API caller shares one), or a mention of the user that compares nothing, so every caller holding that role passes it for every row. The table holds classified column(s) ${columns.map((c) => `${c.column} (${c.category})`).join(", ")}. ${HEURISTIC_LIMIT} [MEASURED — pg_policy expressions and the bodies of the functions they call, from the catalog.]`,
        question: "Is every row of this table meant to be readable by every signed-in caller, or should the policy compare the caller's user or tenant?",
        fix: "Compare the row's owner or tenant column with auth.uid() (or a tenant looked up from it) in the USING clause.",
      }));
    }
  }
  const summary = [...tally.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([kind, n]) => `${n} ${kind}`).join(", ");
  return { check: { id: "policies", state: unread ? "partial" : "examined", source: "catalog", examined: onClassified.length, flagged: findings.length, text: `Caller-dependent row policies: examined ${onClassified.length} policy(ies) on ${new Set(onClassified.map((p) => tableKey(p.schema, p.table))).size} classified table(s) and classified what each predicate reads about the caller (${summary}); ${findings.length} trust a caller-controlled value or only the caller's role. Predicates with no caller context are judged by the column-access rows (M10-PII).${NOT_READ(unread, reader.spentBudget)} ${HEURISTIC_LIMIT}` }, findings };
}

const BUCKET_OF = /\bbucket_id\s*=\s*'((?:[^']|'')+)'/i;
async function storageCheck(run: EvidenceTransaction, reader: CallerReader): Promise<CheckOutcome> {
  let presence: Record<string, unknown> | undefined;
  try { presence = (await run((query) => query(STORAGE_PRESENCE_SQL)))[0]; flag(presence ?? {}, "schemaPresent"); flag(presence ?? {}, "bucketsPresent"); } catch { return notRun("storage", FAILED_READ, RERUN); }
  if (!presence!.schemaPresent || !presence!.bucketsPresent) return { check: { id: "storage", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Storage buckets: not applicable — the database has no ${presence!.schemaPresent ? "storage.buckets table" : "storage schema"} (pg_namespace/pg_class), so no Supabase Storage bucket exists.` }, findings: [] };
  let buckets: { id: string; public: boolean }[];
  let refusal: string | undefined;
  try {
    buckets = await run(async (query) => {
      const [shape] = await query(STORAGE_SHAPE_SQL);
      if (!shape) throw new Error("no storage.buckets");
      const problems = [
        text(shape, "kind") !== "r" && "it is not a plain table", flag(shape, "rules") && "it has a rewrite rule", flag(shape, "children") && "it has child tables",
        flag(shape, "isPartition") && "it is a partition", count(shape, "plainColumns") !== 2 && "its id and public columns are not stored pg_catalog text and boolean",
        count(shape, "expressionIndexes") > 0 && "it has an expression or partial index", count(shape, "expressionStatistics") > 0 && "it has expression statistics",
        count(shape, "checkConstraints") > 0 && text(shape, "constraintExclusion") === "on" && "it has a CHECK constraint while constraint_exclusion is on",
      ].filter((p): p is string => typeof p === "string");
      if (problems.length) { refusal = problems.join("; "); throw new Error(refusal); }
      await query(ROW_SECURITY_OFF_SQL);
      return (await query(STORAGE_BUCKETS_SQL)).map((row) => ({ id: text(row, "id"), public: flag(row, "public") }));
    });
  } catch {
    return refusal
      ? notRun("storage", `storage.buckets was not read because ${refusal}, so reading it could run code from the audited database`, "restore storage.buckets to the plain table Supabase Storage creates and rerun.")
      : notRun("storage", "the read-only read of storage.buckets (id, public; row security off) failed or was refused", "rerun as a role that bypasses row security (BYPASSRLS) on a direct database connection; the check then reports every bucket.");
  }
  if (buckets.length === 0) return { check: { id: "storage", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: "Storage buckets: not applicable — storage.buckets holds no bucket (read with row security off, so no bucket was hidden), so no object can be stored." }, findings: [] };
  let policies: PolicyRow[];
  try {
    policies = (await readPolicies(run, ["storage"])).filter((p) => p.table === "objects" || p.table === "buckets");
    await addCallees(run, reader, policies);
  } catch { return notRun("storage", `${FAILED_READ} (storage policies)`, RERUN); }
  const findings: Finding[] = [];
  const storageSeverity: ClassifiedColumn["category"] = "PII";
  const bucketIds = new Set(buckets.map((b) => b.id));
  for (const bucket of buckets.filter((b) => b.public)) {
    findings.push(protectionEvidenceFinding({
      check: "STORAGE", category: storageSeverity, location: `storage.buckets ${quote(bucket.id)}`,
      title: `Public storage bucket serves every object without authorization: ${bucket.id}`,
      evidence: `storage.buckets row ${quote(bucket.id)} has public = true, so Supabase Storage serves each object in it by URL with no authorization and no storage.objects policy applies to that path. Harvey did not read the bucket's objects, so whether it holds personal data is not established. [MEASURED — storage.buckets id/public read in a read-only transaction with row security off.]`,
      question: "Does this bucket hold personal data (uploads, documents, avatars, exports)? If so, is serving it to anyone with the URL intended?",
      fix: "Make the bucket private (public = false) and serve objects through signed URLs or storage.objects policies that compare the owner or tenant.",
    }));
  }
  // Open to anon: no caller context at all, or only a mention of the user that compares nothing. A policy whose text was not
  // fully read is counted and neither cleared nor reported.
  let unread = 0;
  const openToAnon = policies.filter((p) => {
    if (p.table !== "objects" || !p.permissive || !readsRows(p) || !p.roles.some((r) => r === "anon" || r === "public")) return false;
    const reading = policyReading(reader, p);
    if (reading.unread) { unread += 1; return false; }
    return reading.deps.every((d) => d === "identity-unbound");
  });
  for (const policy of openToAnon) {
    // A bucket id is printed only when it is one storage.buckets holds; any other literal in the predicate stays masked.
    const named = BUCKET_OF.exec(policy.using ?? "")?.[1]?.replace(/''/g, "'");
    const bucket = named !== undefined && bucketIds.has(named) ? named : undefined;
    findings.push(protectionEvidenceFinding({
      check: "STORAGE", category: storageSeverity, location: `storage.objects (policy ${policy.name})`,
      title: `Storage read policy opens ${bucket ? `bucket ${bucket}` : "objects"} to unauthenticated callers: ${policy.name}`,
      evidence: `${COMMAND_NAMES[policy.command]} policy ${policy.name} on storage.objects applies to ${policy.roles.join(", ")} with USING ${policy.using === null ? "(none)" : sqlQuote(policy.using)} (literals print as ${SQL_PLACEHOLDER}), which compares nothing with the signed-in user, so anyone holding the anon key can read ${bucket ? `every object in bucket ${quote(bucket)}` : "the objects it matches"}. [MEASURED — pg_policy on storage.objects.]`,
      question: "Does the bucket this policy opens hold personal data, and is reading it without signing in intended?",
      fix: "Restrict the policy to authenticated callers and compare the object's owner or folder with auth.uid().",
    }));
  }
  const examined = buckets.length + policies.length;
  return { check: { id: "storage", state: unread ? "partial" : "examined", source: "catalog", examined, flagged: findings.length, text: `Storage buckets: examined ${buckets.length} bucket(s) (${buckets.filter((b) => b.public).length} public) and ${policies.length} storage policy(ies); ${findings.length} open stored objects to callers who are not signed in. Object contents were not read.${NOT_READ(unread, reader.spentBudget)}` }, findings };
}

// --- the operator's statement (backups, key management) -------------------------------------------------------------

const PROTECTION_STATEMENT_KIND = "harvey-m10-protection-statement";
const STATEMENT_KEYS = ["attestedBy", "attestedOn", "backups", "keyManagement", "kind", "schemaVersion", "scope"];
const SECTION_KEYS = ["evidence", "statement", "status"];
const SECTION_STATUSES = ["in-place", "not-in-place", "not-requested"] as const;
type SectionStatus = (typeof SECTION_STATUSES)[number];
interface StatementSection { status: SectionStatus; statement: string; evidence: string[] }
interface ProtectionStatement { attestedBy: string; attestedOn: string; scope: string; backups?: StatementSection; keyManagement?: StatementSection }
const STATEMENT_MAX_BYTES = 64 * 1024;
const controlCharacter = (value: string): boolean => [...value].some((ch) => { const code = ch.charCodeAt(0); return (code < 32 && code !== 9 && code !== 10) || code === 127; });
const shortText = (value: unknown, max: number): value is string => typeof value === "string" && value.trim() !== "" && value.length <= max && !controlCharacter(value);
/**
 * A real calendar date written YYYY-MM-DD that no time zone has yet passed: at most one calendar day after the UTC date of
 * `today` (164-R2-2: a statement signed today east of UTC, up to UTC+14, carries tomorrow's UTC date).
 */
function pastDate(value: unknown, today: Date): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00Z`);
  const latest = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() + 1)).toISOString().slice(0, 10);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value && value <= latest;
}

/**
 * The statement file the operator supplies: JSON, at most 64 KiB, exactly these keys —
 * `{"schemaVersion":1,"kind":"harvey-m10-protection-statement","attestedBy":"<name, role>","attestedOn":"YYYY-MM-DD",
 *   "scope":"<deployment covered>","backups":{...},"keyManagement":{...}}`, each section
 * `{"status":"in-place"|"not-in-place"|"not-requested","statement":"<what the operator attests>","evidence":["<reference>", ...]}`.
 * `attestedOn` is a real date, no later than one calendar day after the run's UTC date. A section may be left out; a file that is not exactly this shape
 * is refused whole.
 */
export function readProtectionStatement(path: string, today: Date = new Date()): { statement: ProtectionStatement; sha256: string } | { refused: string } {
  let bytes: Buffer;
  try {
    const stat = statSafe(path);
    if (!stat?.isFile()) return { refused: "the file could not be read as a regular file" };
    if (stat.size > STATEMENT_MAX_BYTES) return { refused: `the file is larger than ${STATEMENT_MAX_BYTES} bytes` };
    bytes = readRegularFileBytes(path);
  } catch { return { refused: "the file could not be read as a regular file" }; }
  if (bytes.length > STATEMENT_MAX_BYTES) return { refused: `the file is larger than ${STATEMENT_MAX_BYTES} bytes` };
  let raw: unknown;
  try { raw = JSON.parse(bytes.toString("utf8")); } catch { return { refused: "the file is not JSON" }; }
  if (!isRecord(raw) || Object.keys(raw).some((key) => !STATEMENT_KEYS.includes(key))) return { refused: "the file has a key outside the statement schema" };
  if (raw.schemaVersion !== 1 || raw.kind !== PROTECTION_STATEMENT_KIND) return { refused: `schemaVersion must be 1 and kind "${PROTECTION_STATEMENT_KIND}"` };
  if (!shortText(raw.attestedBy, 200) || !shortText(raw.scope, 500)) return { refused: "attestedBy and scope must be non-empty text (at most 200 and 500 characters)" };
  if (!pastDate(raw.attestedOn, today)) return { refused: "attestedOn must be a real date written YYYY-MM-DD, no later than one calendar day after the UTC date of the run (the latest date in use in any time zone)" };
  const sections: Partial<Record<"backups" | "keyManagement", StatementSection>> = {};
  for (const key of ["backups", "keyManagement"] as const) {
    const section = raw[key];
    if (section === undefined) continue;
    if (!isRecord(section) || JSON.stringify(Object.keys(section).sort()) !== JSON.stringify(SECTION_KEYS)) return { refused: `${key} must hold exactly status, statement and evidence` };
    if (!SECTION_STATUSES.includes(section.status as SectionStatus) || !shortText(section.statement, 2000)) return { refused: `${key}.status must be one of ${SECTION_STATUSES.join(", ")} and ${key}.statement non-empty text (at most 2000 characters)` };
    if (!Array.isArray(section.evidence) || section.evidence.length > 20 || !section.evidence.every((e) => shortText(e, 500))) return { refused: `${key}.evidence must be a list of at most 20 non-empty references` };
    if (section.status !== "not-requested" && section.evidence.length === 0) return { refused: `${key}.evidence must name at least one reference for a control the statement attests` };
    sections[key] = { status: section.status as SectionStatus, statement: redactSecrets(section.statement as string), evidence: (section.evidence as string[]).map((e) => redactSecrets(e)) };
  }
  // The statement's text reaches the client report; a credential an operator pasted into it is masked as scanned lines are.
  return { statement: { attestedBy: redactSecrets(raw.attestedBy), attestedOn: raw.attestedOn as string, scope: redactSecrets(raw.scope), ...sections }, sha256: createHash("sha256").update(bytes).digest("hex") };
}

const STATEMENT_HOW = "supply an attributable statement file with --protection-statement <file> or PII_PROTECTION_STATEMENT (schema in src/pii-protection-review-evidence.ts#readProtectionStatement); the check then reports what the operator attests.";
function statementChecks(path: string | undefined, today: Date): CheckOutcome[] {
  const ids = ["backups", "keyManagement"] as const;
  const missing = (id: ProtectionCheckId, why: string): CheckOutcome => ({ check: { id, state: "not-run", source: "operator-statement", examined: 0, flagged: 0, text: `${PROTECTION_CHECK_LABELS[id]}: not run — ${why}; the database catalog does not hold this evidence. Falsifier: ${STATEMENT_HOW}` }, findings: [] });
  // Supervisor decision 2026-12-17 (operator unavailable; the operator's question is filed as a follow-up): with no statement
  // file at all, the two checks are scope this run left out, not a step that failed.
  if (!path) return ids.map((id) => ({ check: { id, state: "not-supplied", source: "operator-statement", examined: 0, flagged: 0, text: `${PROTECTION_CHECK_LABELS[id]}: not assessed in this run: no protection statement was supplied (the database catalog does not hold this evidence; ${STATEMENT_HOW})` }, findings: [] }));
  const read = readProtectionStatement(path, today);
  if ("refused" in read) return ids.map((id) => missing(id, `the operator statement was refused: ${read.refused}`));
  const { statement, sha256 } = read;
  const attribution = `attested by ${quote(statement.attestedBy)} on ${statement.attestedOn} for ${quote(statement.scope)} (statement sha256 ${sha256})`;
  return ids.map((id): CheckOutcome => {
    const section = statement[id];
    const label = PROTECTION_CHECK_LABELS[id];
    if (!section) return missing(id, `the operator statement (sha256 ${sha256}) has no ${id} section`);
    const said = `${quote(section.statement)}${section.evidence.length ? `; evidence references: ${section.evidence.map(quote).join(", ")}` : ""}`;
    if (section.status === "not-requested") return { check: { id, state: "not-requested", source: "operator-statement", examined: 0, flagged: 0, text: `${label}: not requested for this engagement — ${attribution}: ${said}. [ATTESTED — operator statement.]` }, findings: [] };
    const findings = section.status === "not-in-place" ? [protectionEvidenceFinding({
      check: id === "backups" ? "BACKUP" : "KEYS", category: id === "backups" ? "PII" : "SENSITIVE_PII", location: "(engagement-wide)",
      title: `${label} control stated as not in place by the operator`,
      evidence: `The operator's protection statement, ${attribution}, records ${id === "backups" ? "backups" : "key management"} as not in place: ${said}. [ATTESTED — operator statement; Harvey did not inspect the infrastructure.]`,
      question: id === "backups" ? "How is personal data recovered after loss or corruption, and is a restore tested?" : "Who holds the keys that protect personal data at rest and in backups, and how are they rotated and revoked?",
      fix: id === "backups" ? "Put scheduled, encrypted backups with a tested restore in place for every store of personal data, and record the evidence." : "Keep encryption keys in a managed key store with separated access, rotation and revocation, and record the evidence.",
      impact: id === "backups" ? "Personal data could be lost, or restored incompletely, after corruption, deletion or an incident, with no tested way back." : "Whoever holds the keys can read personal data at rest and in backups; without managed custody, rotation and revocation, a leaked key stays usable.",
    })] : [];
    return { check: { id, state: "examined", source: "operator-statement", examined: 1, flagged: findings.length, text: `${label}: ${section.status === "in-place" ? "stated in place" : "stated NOT in place"} — ${attribution}: ${said}. [ATTESTED — operator statement; Harvey did not inspect the infrastructure or verify the references.]` }, findings };
  });
}

interface ProtectionEvidenceOptions {
  schemas: string[];
  classified: readonly ClassifiedColumn[];
  /** The schemas the API serves, when the run knows them (the operator's list or pgrst.db_schemas); unknown reads public only. */
  exposedSchemas?: readonly string[];
  statementPath?: string;
  /** The day the run is made, for the statement's date check. */
  today?: Date;
  /** The characters the caller rules may read in this run (WORK_BUDGET unless a test sets it). */
  workBudget?: number;
}

/** The six protection checks, in a fixed order, each with its result and its findings. */
export async function loadProtectionEvidence(transaction: EvidenceTransaction, options: ProtectionEvidenceOptions): Promise<{ checks: ProtectionCheck[]; findings: Finding[] }> {
  const run = readOnlyTransaction(transaction);
  const schemas = [...new Set(options.schemas.map((s) => s.trim()).filter(Boolean))];
  const classified = indexClassified(options.classified);
  const exposure: Exposure = options.exposedSchemas ? { schemas: new Set(options.exposedSchemas.map((s) => s.trim()).filter(Boolean)), known: true } : { schemas: new Set(["public"]), known: false };
  let functions: FunctionRow[] | undefined;
  try { functions = await readFunctions(run, schemas); } catch { functions = undefined; }
  // One reader for every check in the run: each function a text calls is read once, by oid, and its verdict reused.
  const reader = callerReader((functions ?? []).map(asCallee), options.workBudget ?? WORK_BUDGET);
  if (functions) {
    try { await addQualifiedCallees(run, reader, functions); } catch { functions = undefined; }
  }
  const outcomes = [
    await viewsCheck(run, schemas, classified, exposure, reader),
    functionsCheck(functions, schemas, classified, exposure, reader),
    await policiesCheck(run, schemas, classified, reader),
    await storageCheck(run, reader),
    ...statementChecks(options.statementPath, options.today ?? new Date()),
  ];
  // Numbered per check, in the order the checks run: M10-PROT-VIEW-01, M10-PROT-RPC-01, ...
  const numbered = new Map<string, number>();
  const findings = outcomes.flatMap((o) => o.findings).map((finding) => {
    const n = (numbered.get(finding.id) ?? 0) + 1;
    numbered.set(finding.id, n);
    return { ...finding, id: `${finding.id}-${String(n).padStart(2, "0")}` };
  });
  return { checks: outcomes.map((o) => o.check), findings };
}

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
 * whether that should read partial is an open operator question). not-run: a read failed or was refused, or a supplied
 * statement was refused or left the check out.
 */
type ProtectionCheckState = "examined" | "not-applicable" | "not-requested" | "not-supplied" | "not-run";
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

const VIEWS_SQL = `/* harvey-m10-views-v1 */
select n.nspname as schema, c.relname as name, c.relkind::pg_catalog.text as kind, pg_catalog.pg_get_userbyid(c.relowner) as owner,
 coalesce((select true from pg_catalog.unnest(c.reloptions) o where pg_catalog.lower(o) operator(pg_catalog.=) any (array['security_invoker=true','security_invoker=on','security_invoker=1','security_invoker=yes']) limit 1), false) as "securityInvoker",
 coalesce((select pg_catalog.jsonb_agg(r.rolname order by r.rolname) ${CLIENT_ROLES} and pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT')), '[]'::pg_catalog.jsonb) as readers,
 pg_catalog.left(coalesce(pg_catalog.pg_get_viewdef(c.oid), ''), 20000) as definition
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
const FUNCTIONS_SQL = `/* harvey-m10-functions-v2 */
select n.nspname as schema, p.proname as name, pg_catalog.pg_get_function_identity_arguments(p.oid) as arguments, p.prosecdef as definer,
 pg_catalog.pg_get_userbyid(p.proowner) as owner, l.lanname as language, pg_catalog.left(coalesce(p.prosrc, ''), 20000) as body,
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
order by 1, 2, 3`;

// The functions a policy's expressions call are read from pg_depend with their bodies, one level deep, so a predicate
// written as `tenant_id = current_tenant_id()` is judged by what current_tenant_id reads.
const POLICIES_SQL = `/* harvey-m10-policies-v1 */
select n.nspname as schema, c.relname as "table", p.polname as name, p.polcmd::pg_catalog.text as command, p.polpermissive as permissive,
 coalesce((select pg_catalog.jsonb_agg(case when role_oid operator(pg_catalog.=) 0 then 'public' else pg_catalog.pg_get_userbyid(role_oid)::pg_catalog.text end)
  from pg_catalog.unnest(p.polroles) as role_oid), '[]'::pg_catalog.jsonb) as roles,
 pg_catalog.pg_get_expr(p.polqual, p.polrelid) as "using", pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) as "check",
 coalesce((select pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object('schema', fn.nspname, 'name', f.proname, 'body', pg_catalog.left(coalesce(f.prosrc, ''), 20000)))
  from pg_catalog.pg_depend d join pg_catalog.pg_proc f on f.oid operator(pg_catalog.=) d.refobjid join pg_catalog.pg_namespace fn on fn.oid operator(pg_catalog.=) f.pronamespace
  where d.classid operator(pg_catalog.=) 'pg_catalog.pg_policy'::pg_catalog.regclass and d.objid operator(pg_catalog.=) p.oid
   and d.refclassid operator(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass and fn.nspname operator(pg_catalog.<>) 'pg_catalog'), '[]'::pg_catalog.jsonb) as functions
from pg_catalog.pg_policy p join pg_catalog.pg_class c on c.oid operator(pg_catalog.=) p.polrelid join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace
where ${IN_SCHEMAS}
order by 1, 2, 3`;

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
const KEPT_LITERAL = /^(?:request\.headers|request\.header\.[A-Za-z0-9_-]{1,64}|request\.jwt\.claims|request\.jwt\.claim\.[A-Za-z0-9_]{1,64}|sub|email|role|anon|authenticated|service_role)$/;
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

// What a predicate (or a function body, or a view definition) reads about its caller, read from the masked text so a name
// in a comment or a string literal does not count. "identity" is a comparison with the signed-in user from the verified
// token: auth.uid() or auth.email(), or the sub or email claim, compared with `=`, `<>`, `IN` or `ANY` (the `( SELECT ...
// AS x)` wrapper and a cast between are allowed). A mention that compares nothing is "identity-unbound". "role" is only a
// role: the token's role claim (auth.role(), the role claim) or the database role (current_user, session_user,
// current_role, pg_has_role, has_*_privilege): every signed-in API caller shares one database role, and inside a SECURITY
// DEFINER function current_user is the owner. "client-header" is a request header the client sends; "session-setting" is
// any other setting, which a session can set for itself. Not judged: whether a comparison isolates every row (an OR beside
// it, a column that is not the owner), which stays the review question each finding states.
type CallerDependence = "identity" | "identity-unbound" | "role" | "client-header" | "session-setting";
// An identity expression on either side of a comparison. Built when a text is read: the environment census holds a
// module's import-time code to inert data, and a RegExp built from parts is a call.
// PostgreSQL's deparser writes a literal with its cast ('sub'::text) and wraps calls in parentheses, so both are allowed.
const CAST = "(?:\\s*::\\s*\\w+)?";
const SETTING_ARG = `${CAST}(?:\\s*,\\s*(?:true|false))?\\s*\\)\\)*${CAST}\\)*`;
const IDENTITY = `(?:auth\\s*\\.\\s*(?:uid|email)\\s*\\(\\s*\\)|current_setting\\s*\\(\\s*'request\\.jwt\\.claim\\.(?:sub|email)'${SETTING_ARG}|(?:auth\\s*\\.\\s*jwt\\s*\\(\\s*\\)\\)*|current_setting\\s*\\(\\s*'request\\.jwt\\.claims'${SETTING_ARG})\\s*->>?\\s*'(?:sub|email)'${CAST})`;
const WRAP_OPEN = "(?:\\(\\s*(?:select\\s+)?)*";
const WRAP_CLOSE = "(?:\\s*(?:as\\s+\\w+\\s*)?\\))*(?:\\s*::\\s*\\w+(?:\\s*\\[\\s*\\])?)*";
function identityRule(): { compared: RegExp; mention: RegExp } {
  return {
    compared: new RegExp(`(?:=|<>|!=|\\bin\\b|\\bany\\b)\\s*${WRAP_OPEN}\\s*${IDENTITY}|${IDENTITY}${WRAP_CLOSE}\\s*(?:=|<>|!=)`, "i"),
    mention: new RegExp(IDENTITY, "i"),
  };
}
const DEPENDENCE_RULES: readonly [CallerDependence, RegExp][] = [
  ["client-header", /current_setting\s*\(\s*'request\.headers?\b/i],
  ["role", /\bauth\s*\.\s*role\s*\(|current_setting\s*\(\s*'request\.jwt\.claim\.role'|->>?\s*'role'|\b(?:current_user|session_user|current_role)\b|\bpg_has_role\s*\(|\bhas_(?:table|column|schema|function|any_column)_privilege\s*\(/i],
  ["session-setting", /current_setting\s*\(\s*(?:\[…\]|'(?!request\.)[^']*')/i],
];
/** Client SQL texts in (masked here first), the caller context they read out. */
export function callerDependence(texts: readonly (string | null | undefined)[]): CallerDependence[] {
  const text = texts.filter((t): t is string => typeof t === "string").map(maskSqlLiterals).join("\n");
  const kinds: CallerDependence[] = [];
  const identity = identityRule();
  if (identity.compared.test(text)) kinds.push("identity");
  else if (identity.mention.test(text)) kinds.push("identity-unbound");
  for (const [kind, rule] of DEPENDENCE_RULES) if (rule.test(text)) kinds.push(kind);
  return kinds;
}
const bindsCaller = (deps: readonly CallerDependence[]): boolean => deps.includes("identity");
const HEURISTIC_LIMIT = "The caller check is read from the text: a comparison with the signed-in user's id or e-mail (directly, or inside a function the text calls, one level deep) counts; the database role, the role claim, and a mention that compares nothing do not; whether the comparison isolates every row is not judged.";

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
const escapeRegExp = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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

interface FunctionRow { schema: string; name: string; arguments: string; definer: boolean; owner: string; language: string; body: string; callers: string[]; reach: string[][] }
async function readFunctions(run: EvidenceTransaction, schemas: string[]): Promise<FunctionRow[]> {
  return (await run((query) => query(FUNCTIONS_SQL, [schemas.join(",")]))).map((row) => ({
    schema: text(row, "schema"), name: text(row, "name"), arguments: text(row, "arguments"), definer: flag(row, "definer"), owner: text(row, "owner"),
    language: text(row, "language"), body: text(row, "body"), callers: stringList(row.callers), reach: [...tuples(row.returns, 2), ...tuples(row.dependsOn, 2)],
  }));
}
/** The bodies of the examined functions a text calls by name, so a check through a helper (one level) is read with it. */
function calledBodies(text: string, functions: readonly FunctionRow[]): string[] {
  const masked = maskSqlLiterals(text);
  return functions.filter((f) => new RegExp(`(?:^|[^\\w$"])(?:"?${escapeRegExp(f.schema)}"?\\s*\\.\\s*)?"?${escapeRegExp(f.name)}"?\\s*\\(`, "i").test(masked)).map((f) => f.body);
}

async function viewsCheck(run: EvidenceTransaction, schemas: string[], classified: Classified, exposure: Exposure, functions: readonly FunctionRow[] | undefined): Promise<CheckOutcome> {
  let views: { schema: string; name: string; kind: string; owner: string; invoker: boolean; readers: string[]; definition: string }[];
  let reads: { root: string; schema: string; relation: string; attribute: string; kind: string; depth: number }[];
  try {
    views = (await run((query) => query(VIEWS_SQL, [schemas.join(",")]))).map((row) => ({
      schema: text(row, "schema"), name: text(row, "name"), kind: text(row, "kind"), owner: text(row, "owner"), invoker: flag(row, "securityInvoker"),
      readers: stringList(row.readers), definition: text(row, "definition"),
    }));
    reads = (await run((query) => query(VIEW_READS_SQL, [schemas.join(",")]))).map((row) => ({
      root: tableKey(text(row, "rootSchema"), text(row, "rootName")), schema: text(row, "schema"), relation: text(row, "relation"), attribute: text(row, "attribute"), kind: text(row, "kind"), depth: count(row, "depth"),
    }));
  } catch { return notRun("views", FAILED_READ, RERUN); }
  if (views.length === 0) return { check: { id: "views", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Views: not applicable — pg_class holds no view or materialized view in the authorized schemas (${schemas.join(", ")}).` }, findings: [] };
  const findings: Finding[] = [];
  const nested = new Set<string>();
  const cut: string[] = [];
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
    const deps = callerDependence([view.definition, ...(functions ? calledBodies(view.definition, functions) : [])]);
    if (!ownerRights || view.readers.length === 0 || !exposure.schemas.has(view.schema) || bindsCaller(deps)) continue;
    if (exposed.length === 0 && !truncated) continue;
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
  return { check: { id: "views", state: "examined", source: "catalog", examined: views.length, flagged: findings.length, text: `Views: examined ${views.length} view(s)/materialized view(s) in ${schemas.join(", ")} for security mode (security_invoker), owner, client-role SELECT and the classified columns they read, following ${nested.size} nested view(s) up to ${VIEW_DEPTH} levels; ${exposureText(exposure)}; ${findings.length} owner-rights view(s) in an exposed schema reach classified columns for a client role without a caller filter.${cutText} ${HEURISTIC_LIMIT}` }, findings };
}

const DYNAMIC_SQL = /\bexecute\b/i;
function functionsCheck(functions: FunctionRow[] | undefined, schemas: string[], classified: Classified, exposure: Exposure): CheckOutcome {
  if (!functions) return notRun("functions", FAILED_READ, RERUN);
  if (functions.length === 0) return { check: { id: "functions", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Functions callable as RPCs: not applicable — pg_proc holds no function in the authorized schemas (${schemas.join(", ")}) outside installed extensions and trigger functions.` }, findings: [] };
  const findings: Finding[] = [];
  const definers = functions.filter((f) => f.definer).length;
  const exposedCount = functions.filter((f) => exposure.schemas.has(f.schema)).length;
  for (const fn of functions) {
    if (!fn.definer || fn.callers.length === 0 || !exposure.schemas.has(fn.schema)) continue;
    const body = maskSqlLiterals(fn.body);
    const named = [...classified.byTable.values()].map((columns) => columns[0]!).filter(({ schema, table }) =>
      fn.reach.some(([s, t]) => s === schema && t === table) || new RegExp(`(^|[^\\w$."])(${escapeRegExp(schema)}\\s*\\.\\s*)?"?${escapeRegExp(table)}"?(?![\\w$])`, "i").test(body),
    ).map(({ schema, table }) => tableKey(schema, table));
    const dynamic = fn.language !== "sql" && DYNAMIC_SQL.test(body) && classified.byTable.size > 0;
    const deps = callerDependence([fn.body, ...calledBodies(fn.body, functions.filter((f) => f !== fn))]);
    if ((named.length === 0 && !dynamic) || bindsCaller(deps)) continue;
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
  return { check: { id: "functions", state: "examined", source: "catalog", examined: functions.length, flagged: findings.length, text: `Functions callable as RPCs: examined ${functions.length} function(s) in ${schemas.join(", ")} (${definers} SECURITY DEFINER; trigger functions, aggregates, window functions and installed extensions left out, as none is callable as an RPC); ${exposureText(exposure)} (${exposedCount} of the functions); ${findings.length} definer function(s) in an exposed schema reach classified data for a client role with no caller check. ${HEURISTIC_LIMIT}` }, findings };
}

interface PolicyRow { schema: string; table: string; name: string; command: string; permissive: boolean; roles: string[]; using: string | null; check: string | null; functions: { schema: string; name: string; body: string }[] }
async function readPolicies(run: EvidenceTransaction, schemas: string[]): Promise<PolicyRow[]> {
  return (await run((query) => query(POLICIES_SQL, [schemas.join(",")]))).map((row) => {
    const functions = json(row.functions);
    if (!Array.isArray(functions) || !functions.every((f) => isRecord(f) && ["schema", "name", "body"].every((k) => typeof f[k] === "string"))) throw new Error("unsupported functions");
    if ((row.using !== null && typeof row.using !== "string") || (row.check !== null && typeof row.check !== "string")) throw new Error("unsupported expression");
    return { schema: text(row, "schema"), table: text(row, "table"), name: text(row, "name"), command: text(row, "command"), permissive: flag(row, "permissive"), roles: stringList(row.roles), using: row.using as string | null, check: row.check as string | null, functions: functions as PolicyRow["functions"] };
  });
}
const policyDependence = (p: PolicyRow): CallerDependence[] => callerDependence([p.using, p.check, ...p.functions.map((f) => f.body)]);
const COMMAND_NAMES: Record<string, string> = { r: "SELECT", a: "INSERT", w: "UPDATE", d: "DELETE", "*": "ALL" };
const readsRows = (p: PolicyRow): boolean => p.command === "r" || p.command === "*";
const ROLE_ONLY = new Set<CallerDependence>(["role", "identity-unbound"]);

async function policiesCheck(run: EvidenceTransaction, schemas: string[], classified: Classified): Promise<CheckOutcome> {
  let rows: PolicyRow[];
  try { rows = await readPolicies(run, schemas); } catch { return notRun("policies", FAILED_READ, RERUN); }
  const onClassified = rows.filter((p) => classified.byTable.has(tableKey(p.schema, p.table)));
  if (onClassified.length === 0) return { check: { id: "policies", state: "not-applicable", source: "catalog", examined: 0, flagged: 0, text: `Caller-dependent row policies: not applicable — pg_policy holds no row policy on the ${classified.byTable.size} classified table(s) in ${schemas.join(", ")}.` }, findings: [] };
  const tally = new Map<string, number>();
  const findings: Finding[] = [];
  for (const policy of onClassified) {
    const deps = policyDependence(policy);
    const kind = deps.length === 0 ? "no caller context" : deps.join("+");
    tally.set(kind, (tally.get(kind) ?? 0) + 1);
    const columns = classified.byTable.get(tableKey(policy.schema, policy.table))!;
    const via = policy.functions.length ? `; the predicate calls ${policy.functions.map((f) => `${f.schema}.${f.name}`).join(", ")}, read one level deep` : "";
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
  return { check: { id: "policies", state: "examined", source: "catalog", examined: onClassified.length, flagged: findings.length, text: `Caller-dependent row policies: examined ${onClassified.length} policy(ies) on ${new Set(onClassified.map((p) => tableKey(p.schema, p.table))).size} classified table(s) and classified what each predicate reads about the caller (${summary}); ${findings.length} trust a caller-controlled value or only the caller's role. Predicates with no caller context are judged by the column-access rows (M10-PII). ${HEURISTIC_LIMIT}` }, findings };
}

const BUCKET_OF = /\bbucket_id\s*=\s*'((?:[^']|'')+)'/i;
async function storageCheck(run: EvidenceTransaction): Promise<CheckOutcome> {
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
  try { policies = (await readPolicies(run, ["storage"])).filter((p) => p.table === "objects" || p.table === "buckets"); } catch { return notRun("storage", `${FAILED_READ} (storage policies)`, RERUN); }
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
  // Open to anon: no caller context at all, or only a mention of the user that compares nothing.
  for (const policy of policies.filter((p) => p.table === "objects" && p.permissive && readsRows(p) && p.roles.some((r) => r === "anon" || r === "public") && policyDependence(p).every((d) => d === "identity-unbound"))) {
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
  return { check: { id: "storage", state: "examined", source: "catalog", examined, flagged: findings.length, text: `Storage buckets: examined ${buckets.length} bucket(s) (${buckets.filter((b) => b.public).length} public) and ${policies.length} storage policy(ies); ${findings.length} open stored objects to callers who are not signed in. Object contents were not read.` }, findings };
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
/** A real calendar date written YYYY-MM-DD that is not after `today` (UTC). */
function pastDate(value: unknown, today: Date): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value && value <= today.toISOString().slice(0, 10);
}

/**
 * The statement file the operator supplies: JSON, at most 64 KiB, exactly these keys —
 * `{"schemaVersion":1,"kind":"harvey-m10-protection-statement","attestedBy":"<name, role>","attestedOn":"YYYY-MM-DD",
 *   "scope":"<deployment covered>","backups":{...},"keyManagement":{...}}`, each section
 * `{"status":"in-place"|"not-in-place"|"not-requested","statement":"<what the operator attests>","evidence":["<reference>", ...]}`.
 * `attestedOn` is a real date, not after the day of the run. A section may be left out; a file that is not exactly this shape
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
  if (!pastDate(raw.attestedOn, today)) return { refused: "attestedOn must be a real date written YYYY-MM-DD and not after the day of the run" };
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
}

/** The six protection checks, in a fixed order, each with its result and its findings. */
export async function loadProtectionEvidence(transaction: EvidenceTransaction, options: ProtectionEvidenceOptions): Promise<{ checks: ProtectionCheck[]; findings: Finding[] }> {
  const run = readOnlyTransaction(transaction);
  const schemas = [...new Set(options.schemas.map((s) => s.trim()).filter(Boolean))];
  const classified = indexClassified(options.classified);
  const exposure: Exposure = options.exposedSchemas ? { schemas: new Set(options.exposedSchemas.map((s) => s.trim()).filter(Boolean)), known: true } : { schemas: new Set(["public"]), known: false };
  let functions: FunctionRow[] | undefined;
  try { functions = await readFunctions(run, schemas); } catch { functions = undefined; }
  const outcomes = [
    await viewsCheck(run, schemas, classified, exposure, functions),
    functionsCheck(functions, schemas, classified, exposure),
    await policiesCheck(run, schemas, classified),
    await storageCheck(run),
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

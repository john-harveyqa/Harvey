// Live-query wrapper for the M1 DETECT DEEPER classifiers (definer-classifier.ts,
// grant-classifier.ts) and the connected-tier review passes (definer-review.ts,
// rls-policy-review.ts). Read-only against a CLIENT's database — never Harvey's own
// Supabase project. The classification logic itself is pure and unit-tested
// without a DB connection; this file only gathers the structured input.
//
//   SUPABASE_DB_URL=postgres://... pnpm detect-deeper [--queried-tables tables.json] [--tenant-key <column>] [--tenant-mode per-tenant|per-user] [--findings-out <file>]
//
// --tenant-key names the column that scopes a row to its tenant (the declared tenancy model);
// with it, the live pg_policies bodies are semantically reviewed against that key (#199).
// --tenant-mode per-user reviews a per-user app (ownership is auth.uid() keyed on any column, no
// single tenant key) instead of the default per-tenant model (#206).
//
// --queried-tables points at a JSON array of "schema.table" strings — a static
// grep of the client's own code for tables it queries directly (not via
// service-role). Without it, every no-policy table is treated as "not queried by
// client code" (conservative: real client reads would show up as a vestigial-
// grant flag instead of a broken-read flag — still a flag, just the wrong reason).
//
// --findings-out (#1364): writes the bare Finding[] to a file, the same shape `pnpm record-pass
// --findings <file>` reads. Before this flag the only output was the combined
// `{ definer, grants, findings }` blob on stdout, so recording the M1 live pass meant capturing
// stdout and hand-extracting `.findings` before calling record-pass — the "no hand-editing" #448
// asked for did not hold for this pass. `record-pass --module M1 --pass live --findings <file>
// --out <artifacts-dir>` is still the write step that produces M1.pass.json; this flag just removes
// the manual extraction in front of it.

import "./sync-stdio.js";
import { readFileSync, writeFileSync } from "node:fs";
import postgres from "postgres";
import type { Finding } from "../findings.js";
import {
  classifyDefinerFunctions,
  definerFindings,
  statedLanguage,
  type DefinerFunction,
  type DefinerVerdict,
} from "../definer-classifier.js";
import {
  classifyNoPolicyTables,
  grantFindings,
  type NoPolicyTable,
  type TableVerdict,
} from "../grant-classifier.js";
import { definerReviewFindings } from "../definer-review.js";
import { policyReviewFindings, policyReviewNotRunFinding, type LivePolicy, type TenancyModel } from "../rls-policy-review.js";
import { redactConnectionText } from "../scan/pg-connection-display.js";
import { endSession, openTlsSession, SessionTlsRefused, tlsRefusal } from "../scan/session-tls.js";
import { readOnlyLocalConnection } from "../scan/supabase.js";
import { isCliEntryPoint } from "../cli-entry-point.js";

// GitLab #2263 — every function, operator, type and relation below is named in pg_catalog, as the scan's own SQL is
// since GitLab #2229 (src/scan/supabase.ts): the client's database sets the session's search_path (a role or database
// default), and a public.pg_policies view, public.has_table_privilege or public.= ahead of pg_catalog's would answer in
// its place, changing the findings and running the target's code as the scanning role. Arrays come back as jsonb,
// because the session reads no type catalog (fetch_types off: the driver's own array-type query compares with an
// unqualified `=`), and so has no parser for a PostgreSQL array.
// The rule is checked over every statement this file sends (src/scan/supabase.test.ts, "the scan's own SQL names nothing
// through search_path").
const DEFINER_FUNCTIONS_QUERY = `
  select
    n.nspname as schema,
    p.proname as name,
    pg_catalog.to_jsonb(coalesce(p.proargnames, '{}')) as arg_names,
    pg_catalog.pg_get_functiondef(p.oid) as full_definition,
    pg_catalog.to_jsonb(coalesce(pg_catalog.array_agg(distinct r.rolname::pg_catalog.text) filter (where a.privilege_type operator(pg_catalog.=) 'EXECUTE'), '{}')) as exposed_to
  from pg_catalog.pg_proc p
  join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) p.pronamespace
  left join lateral pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a on true
  left join pg_catalog.pg_roles r on r.oid operator(pg_catalog.=) a.grantee
  where p.prosecdef
    and n.nspname operator(pg_catalog.<>) all (array['pg_catalog', 'information_schema'])
  group by n.nspname, p.proname, p.proargnames, p.oid
`;

const NO_POLICY_TABLES_QUERY = `
  select t.schemaname as schema, t.tablename as table
  from pg_catalog.pg_tables t
  where t.rowsecurity
    and t.schemaname operator(pg_catalog.<>) all (array['pg_catalog', 'information_schema'])
    and not exists (
      select 1 from pg_catalog.pg_policies pol
      where pol.schemaname operator(pg_catalog.=) t.schemaname and pol.tablename operator(pg_catalog.=) t.tablename
    )
`;

// Effective privileges (PUBLIC and inherited grants included, which role_table_grants omits),
// gated on schema USAGE, plus the attributes that decide whether RLS binds the role at all (#1308).
const AUTHORITY_QUERY = `
  select r.rolname as role, r.rolsuper as superuser, r.rolbypassrls as bypass_rls,
    pg_catalog.pg_has_role(r.oid, c.relowner, 'USAGE') as owner_access, c.relforcerowsecurity as forced,
    pg_catalog.has_schema_privilege(r.oid, c.relnamespace, 'USAGE') as schema_usage,
    pg_catalog.to_jsonb(pg_catalog.array_remove(array[
      case when pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT') then 'SELECT' end,
      case when pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT') then 'INSERT' end,
      case when pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE') then 'UPDATE' end,
      case when pg_catalog.has_table_privilege(r.oid, c.oid, 'DELETE') then 'DELETE' end,
      case when pg_catalog.has_table_privilege(r.oid, c.oid, 'TRUNCATE') then 'TRUNCATE' end,
      case when pg_catalog.has_table_privilege(r.oid, c.oid, 'REFERENCES') then 'REFERENCES' end
    ]::pg_catalog.text[], null)) as privileges
  from pg_catalog.pg_class c
  join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace
  cross join pg_catalog.pg_roles r
  where n.nspname operator(pg_catalog.=) $1 and c.relname operator(pg_catalog.=) $2
    and r.rolname operator(pg_catalog.=) any (array['anon', 'authenticated', 'service_role'])
`;

const POLICIES_QUERY = `
  select schemaname as schema, tablename as table, policyname as name, cmd, qual, with_check
  from pg_catalog.pg_policies
  where schemaname operator(pg_catalog.<>) all (array['pg_catalog', 'information_schema'])
`;

// pg_get_functiondef returns the full CREATE statement; the classifier only
// wants the body between the dollar-quote delimiters.
const DEFINITION_BODY = /\$(\w*)\$([\s\S]*?)\$\1\$/;
export function extractBody(fullDefinition: string): string {
  const match = DEFINITION_BODY.exec(fullDefinition);
  return match ? match[2]! : fullDefinition;
}
// GitLab #3893: the same definition's language, unknown where it holds no dollar-quoted body.
export function extractLanguage(fullDefinition: string): string | undefined {
  const match = DEFINITION_BODY.exec(fullDefinition);
  return match ? statedLanguage(fullDefinition.slice(0, match.index), fullDefinition.slice(match.index + match[0].length)) : undefined;
}

interface Sql {
  <T = Record<string, unknown>>(strings: TemplateStringsArray, ...values: unknown[]): Promise<T[]>;
  unsafe<T = Record<string, unknown>>(query: string, params?: unknown[]): Promise<T[]>;
}

async function fetchDefinerFunctions(sql: Sql): Promise<DefinerFunction[]> {
  const rows = await sql.unsafe<{
    schema: string;
    name: string;
    arg_names: string[];
    full_definition: string;
    exposed_to: string[];
  }>(DEFINER_FUNCTIONS_QUERY);
  return rows.map((r) => ({
    schema: r.schema,
    name: r.name,
    argNames: r.arg_names,
    exposedTo: r.exposed_to,
    body: extractBody(r.full_definition),
    language: extractLanguage(r.full_definition),
  }));
}

async function fetchNoPolicyTables(sql: Sql, queriedTables: Set<string>): Promise<NoPolicyTable[]> {
  const tables = await sql.unsafe<{ schema: string; table: string }>(NO_POLICY_TABLES_QUERY);
  const result: NoPolicyTable[] = [];
  for (const t of tables) {
    const roles = await sql.unsafe<{
      role: string;
      superuser: boolean;
      bypass_rls: boolean;
      owner_access: boolean;
      forced: boolean;
      schema_usage: boolean;
      privileges: string[];
    }>(AUTHORITY_QUERY, [t.schema, t.table]);
    result.push({
      schema: t.schema,
      table: t.table,
      // A table privilege is exercisable only alongside schema USAGE.
      grants: roles.filter((r) => r.schema_usage).flatMap((r) => r.privileges.map((privilege) => ({ grantee: r.role, privilege }))),
      queriedByClientCode: queriedTables.has(`${t.schema}.${t.table}`),
      forced: roles[0]?.forced,
      authority: roles.map((r) => ({ role: r.role, superuser: r.superuser, bypassRls: r.bypass_rls, ownerAccess: r.owner_access })),
    });
  }
  return result;
}

async function fetchPolicies(sql: Sql): Promise<LivePolicy[]> {
  const rows = await sql.unsafe<{
    schema: string;
    table: string;
    name: string;
    cmd: string;
    qual: string | null;
    with_check: string | null;
  }>(POLICIES_QUERY);
  return rows.map((r) => ({ schema: r.schema, table: r.table, name: r.name, cmd: r.cmd, qual: r.qual, withCheck: r.with_check }));
}

export async function runDetectDeeper(
  sql: Sql,
  queriedTables: Set<string> = new Set(),
  tenancyModel?: TenancyModel,
): Promise<{ definer: DefinerVerdict[]; grants: TableVerdict[]; findings: Finding[] }> {
  const [functions, tables] = await Promise.all([fetchDefinerFunctions(sql), fetchNoPolicyTables(sql, queriedTables)]);
  const definer = classifyDefinerFunctions(functions);
  const grants = classifyNoPolicyTables(tables);
  // Route the non-ok definer verdicts (flag/ambiguous) through the caller-authorization body-read.
  const reviewable = functions.filter((_, i) => definer[i]!.verdict !== "ok");
  const findings = [...definerFindings(definer), ...grantFindings(grants), ...definerReviewFindings(reviewable)];
  if (tenancyModel) findings.push(...policyReviewFindings(await fetchPolicies(sql), tenancyModel));
  else findings.push(policyReviewNotRunFinding());
  return { definer, grants, findings };
}

// GitLab #2263 / #1985 — the client's database is read in one read-only transaction, on a session opened with
// default_transaction_read_only=on (readOnlyLocalConnection) and fetch_types off. The transaction is the guarantee:
// it is read back as read-only before any statement runs, and once it has run a query PostgreSQL refuses to make it
// read-write (SQLSTATE 25001), so code the target runs inside a statement (an RLS policy, a SECURITY DEFINER
// function) does not turn a later statement into a write. The session default is not required to read back `on`:
// whether the Supavisor pooler forwards the `options` startup parameter is not measured (GitLab #1985), and BEGIN
// READ ONLY holds on whichever server connection a pooler gives the transaction.
const READ_ONLY_TRANSACTION_SQL = `select pg_catalog.current_setting('transaction_read_only') as "readOnly"`;

// GitLab #2344: the session is opened as the scan's own is (openTlsSession): at least as strict as the operator's
// PGSSLMODE and PGSSLROOTCERT, refused before any credential is sent when the server does not give that TLS, and ended
// with a reason when the server keeps closing the connection before sign-in.
export async function withReadOnlySession<T>(dbUrl: string, run: (sql: Sql) => Promise<T>): Promise<T> {
  let opened: Awaited<ReturnType<typeof openTlsSession>>;
  try {
    opened = await openTlsSession(postgres, readOnlyLocalConnection(dbUrl));
  } catch (e) {
    // GitLab #2359: a numeric host not in plain dotted-decimal form is refused before any socket.
    if (e instanceof SessionTlsRefused && e.stage === "host-spelling") {
      throw new Error(`Refusing to run detect-deeper: ${e.detail} in the host list (the connection string or PGHOST), which the database driver and other clients read as different addresses. Write a numeric address in ordinary dotted-decimal form, such as 127.0.0.1, and an international host name in its xn-- (punycode) form, and re-run (GitLab #2359).`);
    }
    throw e;
  }
  const { sql, tls } = opened;
  try {
    return await sql.begin("read only", async (tx) => {
      const [state] = (await tx.unsafe(READ_ONLY_TRANSACTION_SQL)) as unknown as { readOnly?: unknown }[];
      if (state?.readOnly !== "on") {
        throw new Error("Refusing to run detect-deeper: the database did not confirm a read-only transaction (transaction_read_only is not on), so a write statement would not be refused. Connect to the database directly, not through a pooler, and re-run (GitLab #2263).");
      }
      return run(tx as unknown as Sql);
    }) as T;
  } catch (e) {
    throw tlsRefusal(sql, e, tls) ?? e;
  } finally {
    await endSession(sql);
  }
}

async function main() {
  const dbUrl = process.env.SUPABASE_DB_URL;
  if (!dbUrl) {
    console.error(
      "usage: SUPABASE_DB_URL=postgres://... pnpm detect-deeper [--queried-tables tables.json] [--tenant-key <column>] [--tenant-mode per-tenant|per-user] [--findings-out <file>]",
    );
    process.exit(2);
  }

  const args = process.argv.slice(2);
  const queriedTablesIdx = args.indexOf("--queried-tables");
  const queriedTables = new Set<string>(
    queriedTablesIdx >= 0 ? (JSON.parse(readFileSync(args[queriedTablesIdx + 1]!, "utf8")) as string[]) : [],
  );
  const tenantKeyIdx = args.indexOf("--tenant-key");
  const tenantModeIdx = args.indexOf("--tenant-mode");
  const tenantMode = tenantModeIdx >= 0 ? (args[tenantModeIdx + 1] as "per-tenant" | "per-user") : undefined;
  const tenancyModel: TenancyModel | undefined =
    tenantKeyIdx >= 0 || tenantMode === "per-user"
      ? { tenantKey: tenantKeyIdx >= 0 ? args[tenantKeyIdx + 1]! : "", mode: tenantMode }
      : undefined;
  const findingsOutIdx = args.indexOf("--findings-out");
  const findingsOutPath = findingsOutIdx >= 0 ? args[findingsOutIdx + 1] : undefined;

  const { definer, grants, findings } = await withReadOnlySession(dbUrl, (sql) => runDetectDeeper(sql, queriedTables, tenancyModel));

  const okCount = definer.filter((v) => v.verdict === "ok").length + grants.filter((v) => v.verdict === "ok").length;
  const ambiguousCount =
    definer.filter((v) => v.verdict === "ambiguous").length + grants.filter((v) => v.verdict === "ambiguous").length;
  console.error(
    `M1 detect-deeper: ${findings.length} flagged, ${okCount} checked & ruled out, ${ambiguousCount} ambiguous (needs manual review)`,
  );
  console.log(JSON.stringify({ definer, grants, findings }, null, 2));
  if (findingsOutPath) {
    writeFileSync(findingsOutPath, `${JSON.stringify(findings, null, 2)}\n`);
    console.error(`${findings.length} finding(s) → ${findingsOutPath} (feed to \`pnpm record-pass --module M1 --pass live --findings ${findingsOutPath}\`)`);
  }
}

if (isCliEntryPoint(import.meta.url)) {
  // GitLab #2262: never Node's rendering of the error object, which carries the whole SUPABASE_DB_URL for an
  // "Invalid URL" (`input`); its class, SQLSTATE or system code and message, with the connection's password hidden.
  main().catch((err: unknown) => {
    const code = (err as { code?: unknown } | null)?.code;
    const text = `${err instanceof Error ? err.name : "Error"}${typeof code === "string" ? ` [${code}]` : ""}: ${err instanceof Error ? err.message : String(err)}`;
    console.error(`M1 detect-deeper failed — ${redactConnectionText(text, process.env.SUPABASE_DB_URL)}`);
    process.exit(1);
  });
}

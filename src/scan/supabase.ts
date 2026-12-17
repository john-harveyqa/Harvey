// Orchestrates the "connected" Supabase project-config pass: Advisor security lints, Storage
// bucket policy coverage, auto-exposed public-schema tables, Auth config, and dangerous
// extensions. Read-only against the CLIENT's project — parameterized by project ref, never
// hardcoded to this repo's own Supabase connections (this repo's own supabase-* MCP servers
// were used only as a reference for real advisor/extension response shapes while building
// src/scan/supabase-advisors.ts and src/scan/supabase-config.ts).
//
// CLI: `tools/harvey-tsx src/cli/scan.ts --supabase <project-ref|local> [--migrations <dir>]`
//
// #1280 — with --migrations, the pass also diffs the deployed public schema against the end state of
// the committed migration history (src/scan/supabase-drift.ts): tables on each side, RLS enablement,
// and policy identities. Read-only on both halves, and against the SAME connected project the rest
// of this pass already reads — it is not the production-probe tier declined on #904.
//
// Hosted mode uses the Supabase Management API with a personal access token
// (env SUPABASE_ACCESS_TOKEN, or the managementApiToken option). Two endpoints are confirmed
// against the published OpenAPI spec (https://api.supabase.com/api/v1-json):
//   GET  /v1/projects/{ref}/advisors/security
//   GET  /v1/projects/{ref}/config/auth
// Table/extension/storage-bucket data needs a SQL read, done via the Management API's SQL
// endpoint:
//   POST /v1/projects/{ref}/database/query   { query: "<read-only SQL>", read_only: true }
// #1265 settled that envelope, which had been assumed since the module was written. MEASURED
// 2026-07-31 against the published spec, captured to
// src/scan/__fixtures__/supabase/database-query-schema-2026-07-31.json:
//   - REQUEST — `V1RunQueryBody` requires `query` (string) and accepts optional `parameters` and
//     `read_only`. Harvey's body key was right; what it was missing is `read_only: true`, now sent.
//   - STATUS — the documented success code is 201, not 200. `res.ok` already covered it.
//   - RESPONSE — the spec documents 201 with NO content schema, so it settles nothing on its own.
//     The shape is confirmed instead against the vendor's own first-party client:
//     @supabase/mcp-server-supabase 0.9.0, src/platform/api-platform.ts `executeSql`, which returns
//     `response.data as unknown as T[]` and whose callers `.map()` straight over rows. A BARE ROW
//     ARRAY, which is what managementApiQuery below has always assumed.
// What is still not committed is a live 201 BODY from a real project; the residual reason and its
// falsifier are in src/scan/__fixtures__/supabase/PROVENANCE.md.
//
// Local mode (`--supabase local`) targets a `supabase start` stack directly over Postgres
// (default: 127.0.0.1:54322 as supabase_read_only_user, else `postgres`, in a read-only session —
// GitLab #1798, localDefaultCandidates below) using the `postgres`
// package (already a project dependency) — no Management API assumptions needed. Advisor
// lints are a hosted-dashboard feature backed by Splinter (Supabase's open-source Postgres
// linter); local mode runs the vendored copy directly (src/scan/rules/splinter.sql, via
// src/scan/supabase-splinter.ts#runSplinter) against the same connection, so local scans get
// the full Advisor lint set, not just the SQL-derived checks below. Those SQL-derived checks
// (checkAutoExposedTables/checkDangerousExtensions/checkPublicBucketsWithNoPolicies) cover
// ground Splinter doesn't (dangerous extensions, public-bucket policy coverage) and are kept;
// checkAutoExposedTables overlaps Splinter's rls_disabled_in_public lint for the same table,
// so that overlap is deduped (dedupeAutoExposed below) rather than double-emitted. The Supabase
// CLI also ships `supabase db lint`, which may cover similar ground, but its JSON output wasn't
// verified here, so it isn't wired in.
//
// Edge function secret/webhook-signature checks read source from the client repo's
// `supabase/functions/<name>/index.ts` layout (functionsDir option) rather than fetching
// deployed bundles through the Management API — the source lives in the repo either way for
// both hosted and local targets, and fetching deployed function source wasn't a verified
// Management API surface in this session.

import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { loadSources } from "../detectors/load-sources.js";
import { readEntriesSafe } from "../fs-walk.js";
import type { Finding } from "../findings.js";
import { mechanicalFinding } from "./common.js";
import { parseAdvisorFindings, type AdvisorsResponse } from "./supabase-advisors.js";
import { endSession, openTlsSession, PASSWORD_READ_AS_HOST, passwordReadAsHost, type PgClient, SessionTlsRefused, tlsRefusal } from "./session-tls.js";
import { type ResolvedPgTarget, runSplinter, SERVER_STARTED_SQL, splinterConnection, type SplinterSession } from "./supabase-splinter.js";
import { boundedFetch, MANAGEMENT_API_LIMITS, PROBE_LIMITS, ProbeLimitError, type ProbeLimits } from "./bounded-fetch.js";
import { loadEffectiveAuthorization } from "./supabase-authorization.js";
import {
  checkMigrationDrift,
  loadMigrations,
  type DriftComparisonScope,
  type DriftLivePolicy,
  type DriftLiveTable,
  type MigrationFile,
} from "./supabase-drift.js";
import { checkColumnDrift, type DriftColumnScope, type DriftLiveColumn } from "./supabase-column-drift.js";
import {
  checkAuthConfig,
  deriveAuthMethods,
  checkAutoExposedTables,
  checkColumnGrantsToClientRoles,
  checkCronJobs,
  checkDangerousExtensions,
  checkDefaultPrivilegesToClientRoles,
  checkEdgeFunctionSecrets,
  checkExposedSchemas,
  checkGotrueVersion,
  checkGraphqlIntrospection,
  checkPublicBucketsWithNoPolicies,
  checkRealtimeAuthorization,
  checkRealtimePublicationRls,
  checkUnsignedWebhookHandlers,
  type ColumnGrant,
  type CronJob,
  type DefaultAclGrant,
  type PublishedTable,
  type AuthConfig,
  type EdgeFunctionSource,
  type ExtensionInfo,
  type GotrueInfo,
  type RealtimeGrant,
  type RealtimeMessagesInfo,
  type StorageBucket,
  type TableInfo,
} from "./supabase-config.js";

const MANAGEMENT_API = "https://api.supabase.com/v1";
// GitLab #1798 — with no caller-supplied connection string, local mode signs in as Supabase's own
// read-only role, and only if the stack refuses that sign-in (an image without the role, or with
// another password) as `postgres`. MEASURED 2026-11-18 on the calibration stack (CLI 2.102.0,
// PostgreSQL 17.6 image): supabase_read_only_user signs in with the stack's default password, is a
// member of pg_read_all_data and pg_monitor with BYPASSRLS, and every statement this scan sends
// (all 34, pg_cron's job table included) returned the same rows as under `postgres`; a whole local
// scan's findings were byte-identical. With default_transaction_read_only turned off by hand it is
// still refused CREATE in public, INSERT into public.tenants and UPDATE of storage.buckets, where
// `postgres` (not a superuser on that image, but owner of the schema) created the table.
// The candidates are built from the stack's host and port (default 127.0.0.1:54322) so that
// validate-connected can run this same default path against the stack its `--db` names (CI dials the
// dind service, not 127.0.0.1) and fail when it reads differently from `--db`'s role (262-R1-1).
const READ_ONLY_ROLE = "supabase_read_only_user";
interface LocalStack { host: string; port: string }
function localDefaultCandidates({ host, port }: LocalStack = { host: "127.0.0.1", port: "54322" }): string[] {
  return [`postgresql://${READ_ONLY_ROLE}:postgres@${host}:${port}/postgres`, `postgresql://postgres:postgres@${host}:${port}/postgres`];
}
// 28P01 invalid_password, 28000 invalid_authorization_specification (also "role does not exist").
const SIGN_IN_REFUSED = new Set(["28P01", "28000"]);

// GitLab #1798 — the local path's counterpart of the hosted path's `read_only: true`. Local mode
// connects as whatever role the connection string names (`postgres` when the stack refuses the
// read-only role, or whatever a caller's string names), so "every scan statement is a SELECT" was a
// convention nothing enforced. The setting travels in the
// connection string's libpq `options` parameter, which the in-process session sends as the `options`
// startup parameter, and the psql child Splinter runs in gets the same `options` in the keyword string
// rebuilt from that session (GitLab #2207, splinterConnection), so both start with
// default_transaction_read_only=on and PostgreSQL itself refuses a write with SQLSTATE 25006. A
// caller's own `options` value is kept and the setting is appended after it, so a
// `-c default_transaction_read_only=off` earlier in it loses. Each client still confirms its own
// session: openReadOnlySession below, and the psql child before any Splinter query (GitLab #1997,
// src/scan/supabase-splinter.ts#runSplinter).
// The parameter is user-settable, so on its own it stops an accidental write, not a deliberately
// subverting one: code the target runs inside a scan statement (an RLS policy, a SECURITY DEFINER
// function with its owner's rights, and before GitLab #2229 a function or operator reached through
// search_path) can turn it off for the session. What stops that reaching a write is the transaction around the statements: the scan's
// own session runs them all in one read-only transaction (GitLab #2209, scanLocal) and so does the psql
// child (GitLab #2208, runSplinter), and PostgreSQL refuses to make a transaction read-write once it has
// run a query. What that does NOT prevent: a write to a temporary table, which PostgreSQL allows in a
// read-only transaction and drops with the session, and target code that opens a connection of its own
// (dblink, postgres_fdw) with credentials it already holds.
const READ_ONLY_OPTION = "-c default_transaction_read_only=on";

export function readOnlyLocalConnection(connectionString: string): string {
  const prefix = /^postgres(?:ql)?:\/\//.exec(connectionString)?.[0];
  if (!prefix) throw new Error("Local mode needs a postgres:// or postgresql:// connection URI, so the scan session can be opened read-only (GitLab #1798).");
  // 371-S2-1 and GitLab #2366: a string the database driver would read part of the user name or password from as a host
  // or port (passwordReadAsHost, which openTlsSession also refuses for every session) is refused here, before any host is
  // read, with a message that quotes nothing from it.
  const readAsHost = passwordReadAsHost(connectionString);
  if (readAsHost) throw new Error(`Local mode does not accept this connection string: ${PASSWORD_READ_AS_HOST[readAsHost]}, and re-run (GitLab #2359, #2366).`);
  // The query starts at the first `?` after the userinfo (libpq's reading; since GitLab #2366 a userinfo holding a `?` is
  // refused above, so libpq and the driver find the same query).
  let authority = prefix.length;
  while (authority < connectionString.length && connectionString[authority] !== "@" && connectionString[authority] !== "/") authority++;
  const queryStart = connectionString.indexOf("?", connectionString[authority] === "@" ? authority + 1 : prefix.length);
  // GitLab #2264 item 6: postgres.js 3.4.9 reads an IPv6 literal host (`[::1]`) as the host `[`, so the sign-in failed
  // with "getaddrinfo ENOTFOUND [" (MEASURED 2026-11-27). Refused before any connection, with the way round it.
  const hostsStart = connectionString[authority] === "@" ? authority + 1 : prefix.length;
  const hostsEnd = connectionString.slice(hostsStart).search(/[/?]/);
  if (connectionString.slice(hostsStart, hostsEnd === -1 ? undefined : hostsStart + hostsEnd).split(",").some((host) => host.startsWith("["))) {
    throw new Error("Local mode does not connect to an IPv6 address written in brackets in the connection URI: the database driver reads it as the host `[`, so the scan's sign-in would fail. Name the server by a host name that resolves to that address (`localhost` for ::1) and re-run (GitLab #2264).");
  }
  const base = queryStart === -1 ? connectionString : connectionString.slice(0, queryStart);
  let callerOptions = "";
  const kept: string[] = [];
  for (const pair of queryStart === -1 ? [] : connectionString.slice(queryStart + 1).split("&")) {
    if (pair === "") continue;
    const equals = pair.indexOf("=");
    let name: string;
    let value: string;
    try {
      name = decodeURIComponent(equals === -1 ? pair : pair.slice(0, equals));
      value = equals === -1 ? "" : decodeURIComponent(pair.slice(equals + 1));
    } catch {
      throw new Error("Local mode could not read the connection URI's query parameters, so the scan session cannot be opened read-only (GitLab #1798).");
    }
    // Both libpq and postgres.js keep the last of a repeated parameter; so does this.
    if (name === "options") callerOptions = value.trim();
    else kept.push(pair);
  }
  const options = callerOptions === "" ? READ_ONLY_OPTION : `${callerOptions} ${READ_ONLY_OPTION}`;
  // encodeURIComponent writes a space as %20 and `+` as %2B, which libpq (it decodes %XX only) and
  // postgres.js (WHATWG, which also reads `+` as a space) decode to the same value.
  return `${base}?${[...kept, `options=${encodeURIComponent(options)}`].join("&")}`;
}

// Read back from the server, first, on the scan's own session: a connection pooler that drops the
// `options` startup parameter, or a caller's query parameter postgres.js sends as a later startup
// setting, would leave the session writable, and the scan refuses to run rather than run writable.
// GitLab #1997: the server, database and role are read back too, so the Splinter psql child can confirm
// its own session is the one verified here. Every function is named in pg_catalog: a role whose
// search_path puts public first, beside a public.current_setting that answers 'on', otherwise passed a
// writable session (MEASURED 2026-11-23 on the calibration stack).
const READ_ONLY_SESSION_SQL = `select pg_catalog.current_setting('default_transaction_read_only') as "defaultReadOnly", pg_catalog.current_setting('transaction_read_only') as "readOnly", current_user as "role", ${SERVER_STARTED_SQL} as "serverStarted", pg_catalog.current_database() as "database", pg_catalog.current_setting('ssl') as "serverSsl";`;

// Opens the first candidate the server lets sign in, read-only, and returns it with the libpq keyword
// string the Splinter child signs in with, rebuilt from what this session's driver resolved and signed
// in with (GitLab #2207), not from the candidate's text. A refused sign-in moves to the next
// candidate only when there is one: a caller-supplied string is the only candidate, so its failure
// is the scan's failure, as before. With `noFallback` (the gate's mode) a refused sign-in as the first
// candidate fails with a plain reason instead of quietly scanning as the next one.
async function openReadOnlySession(candidates: string[], noFallback = false): Promise<{ sql: PgClient; splinterTarget: string; role: string; session: SplinterSession }> {
  const { default: postgres } = await import("postgres");
  for (const [i, candidate] of candidates.entries()) {
    const connection = readOnlyLocalConnection(candidate);
    // Any reconnect the pool makes after idle_timeout resends the same startup parameters.
    // GitLab #2229: fetch_types off, because the driver's own array-type query compares with an unqualified `=`
    // that the session's search_path resolves; no scan statement returns a PostgreSQL array (DEFAULT_ACL_SQL's
    // privileges come back as jsonb).
    const { sql, driverSsl, tls, resolved } = await openTlsSession(postgres, connection);
    // Before the first sign-in: a string the Splinter child would not reproduce is refused with no connection made.
    // `resolved` and not `sql.options`: the session's driver is given the first host alone (GitLab #2344).
    let splinterTarget: string;
    try {
      splinterTarget = splinterConnection({ ...(resolved as unknown as ResolvedPgTarget), ssl: driverSsl });
    } catch (e) {
      await sql.end();
      throw e;
    }
    let session: { defaultReadOnly?: unknown; readOnly?: unknown; role?: unknown; serverStarted?: unknown; database?: unknown; serverSsl?: unknown } | undefined;
    try {
      session = ((await sql.unsafe(READ_ONLY_SESSION_SQL)) as unknown as (typeof session)[])[0];
    } catch (e) {
      await endSession(sql);
      const refusal = tlsRefusal(sql, e, tls);
      if (refusal) throw refusal;
      const code = (e as { code?: unknown }).code;
      if (noFallback && typeof code === "string" && SIGN_IN_REFUSED.has(code)) {
        throw Object.assign(new Error(`the stack refused sign-in as ${READ_ONLY_ROLE}, the role the local scan signs in as by default (SQLSTATE ${code}); this mode does not fall back to \`postgres\` (GitLab #1798)`), { code });
      }
      if (i < candidates.length - 1 && typeof code === "string" && SIGN_IN_REFUSED.has(code)) {
        console.error(`supabase local scan: the stack refused the read-only role's sign-in (SQLSTATE ${code}); scanning as \`postgres\` with a read-only session instead (GitLab #1798).`);
        continue;
      }
      throw e;
    }
    if (session?.defaultReadOnly !== "on" || session.readOnly !== "on") {
      await sql.end();
      throw new Error(
        "Refusing to run the local Supabase scan: the database did not confirm a read-only session (default_transaction_read_only is not on), " +
          "so a write statement would not be refused. A connection pooler that drops the `options` startup parameter does this; connect to the database port directly (GitLab #1798).",
      );
    }
    const role = String(session.role);
    return { sql, splinterTarget, role, session: { serverStarted: String(session.serverStarted), database: String(session.database), role, ...(typeof session.serverSsl === "string" ? { serverSsl: session.serverSsl } : {}) } };
  }
  throw new Error("openReadOnlySession needs at least one candidate connection");
}
// validate-connected's own catalog read (the pg_graphql check of its connected venue), on a session opened as the scan
// opens its own: read-only (GitLab #1798), fetch_types off and the scan's schema-qualified statement (GitLab #2263). It
// lives here so the search_path guard collects it with the scan's statements (supabase.test.ts).
export async function readLocalExtensions(connectionString: string): Promise<ExtensionInfo[]> {
  const { default: postgres } = await import("postgres");
  const { sql, tls } = await openTlsSession(postgres, readOnlyLocalConnection(connectionString));
  try {
    return (await sql.unsafe(EXTENSIONS_SQL)) as unknown as ExtensionInfo[];
  } catch (e) {
    throw tlsRefusal(sql, e, tls) ?? e;
  } finally {
    await endSession(sql);
  }
}

// #1494 — `supabase start`'s default REST URL. Exported so a CLI caller can default `--rest-url`
// to it without hardcoding the port twice.
export const LOCAL_REST_URL = "http://127.0.0.1:54321/rest/v1";

// GitLab #2229 — every function, operator, type and relation the scan's own SQL names is in pg_catalog or
// another named schema, so the session's search_path decides none of them. The target's database sets that
// path (a role or database default, or an RLS policy calling set_config during a scan statement), and a
// public.has_table_privilege, public.= or public.pg_tables ahead of pg_catalog's answered in its place
// (MEASURED 2026-11-26 on the calibration stack: such a role turned 176 findings into 8 before this change).
// Hosted scans send the same text through the Management API and get the same protection. The rule is
// checked over every statement both scan modes send (supabase.test.ts, "names nothing through search_path").
// The path itself is not pinned: pg_get_function_identity_arguments and pg_get_expr name a type or function
// the path does not show with its schema, so a pin to pg_catalog moved the id of every SECURITY DEFINER
// finding whose arguments use a public type (MEASURED 2026-11-26: one planted definer, one id moved, from
// `...-arg%20harvey_2229_kind` to `...-arg%20public.harvey_2229_kind`, every other row byte-identical).
const TABLES_SQL = `select schemaname as schema, tablename as name, rowsecurity as "rlsEnabled" from pg_catalog.pg_tables where schemaname operator(pg_catalog.=) 'public';`;
const EXTENSIONS_SQL = `select extname as name, extnamespace::pg_catalog.regnamespace::pg_catalog.text as schema, extversion as installed_version from pg_catalog.pg_extension;`;
const BUCKETS_SQL = `select id, name, public from storage.buckets;`;
// GitLab #2260 — the two tables the scan reads that the target can put row-level security on (every other statement
// reads pg_catalog, which carries none), and which of them filter the scanning role's read: RLS is enabled there,
// row_security is on, and the role is not a superuser, has no BYPASSRLS and does not own the table (or the table forces
// RLS on its owner). PostgreSQL then returns only the rows that role's policies allow, with no error. MEASURED
// 2026-11-26 on the calibration stack: a role with pg_read_all_data and no BYPASSRLS got 0 public-bucket findings where
// `postgres` got 3. The scan still reads through RLS, as before, and discloses each filtered read (SB-RLS-READ-00):
// row_security off would turn the under-read into a refusal that ends the whole scan for such a role.
const RLS_FILTERED_READS_SQL = `select n.nspname as schema, c.relname as name from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace join pg_catalog.pg_roles r on r.rolname operator(pg_catalog.=) current_user where c.oid operator(pg_catalog.=) any (array[pg_catalog.to_regclass('storage.buckets'), pg_catalog.to_regclass('cron.job')]::pg_catalog.oid[]) and c.relrowsecurity and pg_catalog.current_setting('row_security') operator(pg_catalog.=) 'on' and not r.rolsuper and not r.rolbypassrls and (c.relforcerowsecurity or not pg_catalog.pg_has_role(current_user, c.relowner, 'USAGE')) order by 1, 2;`;
// What each of those reads feeds, for the disclosure row.
const RLS_READ_CHECKS: Record<string, string> = {
  "storage.buckets": "the public-storage-bucket checks",
  "cron.job": "the scheduled-job (pg_cron) checks",
};
const BUCKET_POLICY_COUNTS_SQL = `select (pg_catalog.regexp_match(qual, 'bucket_id = ''([^'']+)'''))[1] as bucket_id, pg_catalog.count(*) from pg_catalog.pg_policies where schemaname operator(pg_catalog.=) 'storage' and tablename operator(pg_catalog.=) 'objects' group by 1;`;
const REALTIME_MESSAGES_SQL = `select rowsecurity as "rlsEnabled" from pg_catalog.pg_tables where schemaname operator(pg_catalog.=) 'realtime' and tablename operator(pg_catalog.=) 'messages';`;
const REALTIME_GRANTS_SQL = `select r.rolname as role, pg_catalog.has_table_privilege(r.oid, 'realtime.messages', 'SELECT') as "select", pg_catalog.has_table_privilege(r.oid, 'realtime.messages', 'INSERT') as "insert" from pg_catalog.pg_roles r where r.rolname operator(pg_catalog.=) any (array['anon', 'authenticated']) and pg_catalog.to_regclass('realtime.messages') is not null;`;
// A response that is not a list of grant rows (malformed or foreign) is "not read" (undefined), never an
// empty list: an empty list would state a measured absence of grants that nothing measured.
function toRealtimeGrants(rows: unknown): RealtimeGrant[] | undefined {
  if (!Array.isArray(rows)) return undefined;
  const grants: RealtimeGrant[] = [];
  for (const row of rows as { role?: unknown; select?: unknown; insert?: unknown }[]) {
    if (typeof row?.role !== "string" || typeof row.select !== "boolean" || typeof row.insert !== "boolean") return undefined;
    grants.push({ role: row.role, select: row.select, insert: row.insert });
  }
  return grants;
}
const REALTIME_PUBLICATION_SQL = `select pt.schemaname as schema, pt.tablename as name, c.relrowsecurity as "rlsEnabled" from pg_catalog.pg_publication_tables pt join pg_catalog.pg_namespace n on n.nspname operator(pg_catalog.=) pt.schemaname join pg_catalog.pg_class c on c.relname operator(pg_catalog.=) pt.tablename and c.relnamespace operator(pg_catalog.=) n.oid where pt.pubname operator(pg_catalog.=) 'supabase_realtime';`;
const DEFAULT_ACL_SQL = `select coalesce(n.nspname, '(global)') as schema, r.rolname as role, pg_catalog.pg_get_userbyid(d.defaclrole) as owner, case when d.defaclobjtype operator(pg_catalog.=) 'r' then 'table' when d.defaclobjtype operator(pg_catalog.=) 'f' then 'function' when d.defaclobjtype operator(pg_catalog.=) 'S' then 'sequence' else d.defaclobjtype::pg_catalog.text end as "objectType", pg_catalog.to_jsonb(pg_catalog.array_agg(distinct a.privilege_type order by a.privilege_type)) as privileges from pg_catalog.pg_default_acl d left join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) d.defaclnamespace cross join lateral pg_catalog.aclexplode(d.defaclacl) a join pg_catalog.pg_roles r on (a.grantee operator(pg_catalog.=) 0 or pg_catalog.pg_has_role(r.oid, a.grantee, 'USAGE')) where r.rolname operator(pg_catalog.=) any (array['anon', 'authenticated']) group by 1, 2, 3, 4;`;
const COLUMN_GRANTS_SQL = `select distinct n.nspname as schema, c.relname as "tableName", a.attname as "columnName", r.rolname as role, x.privilege_type as "privilegeType" from pg_catalog.pg_attribute a join pg_catalog.pg_class c on c.oid operator(pg_catalog.=) a.attrelid join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace cross join lateral pg_catalog.aclexplode(a.attacl) x join pg_catalog.pg_roles r on (x.grantee operator(pg_catalog.=) 0 or pg_catalog.pg_has_role(r.oid, x.grantee, 'USAGE')) where a.attacl is not null and not a.attisdropped and n.nspname operator(pg_catalog.!~) '^pg_' and n.nspname operator(pg_catalog.<>) 'information_schema' and r.rolname operator(pg_catalog.=) any (array['anon', 'authenticated']);`;
const CRON_SCHEMA_EXISTS_SQL = `select exists (select 1 from pg_catalog.pg_namespace where nspname operator(pg_catalog.=) 'cron') as exists;`;
const CRON_JOBS_SQL = `select j.jobid, j.schedule, j.command, j.nodename, j.database, j.username, j.active, coalesce(r.rolsuper, false) as "isSuperuser" from cron.job j left join pg_catalog.pg_roles r on r.rolname operator(pg_catalog.=) j.username;`;
const DEFINER_FUNCTION_NAMES_SQL = `select p.proname as name from pg_catalog.pg_proc p where p.prosecdef;`;

// #1280 — the live half of the prod-vs-migration drift comparison (src/scan/supabase-drift.ts).
// Read from pg_class rather than reusing TABLES_SQL because the drift pass needs one extra fact:
// whether an installed extension owns the table (pg_depend deptype 'e'). An extension's own tables
// are legitimately absent from the client's migrations, and without this they read as "someone
// created a table by hand".
// GitLab #1346: relkind 'p' too. A partitioned parent (`create table ... partition by`) is relkind 'p',
// not 'r' — MEASURED 2026-10-31 on PostgreSQL 18.3 (PGlite) — so reading only 'r' reported every
// migration-created partitioned table as missing from the deployed database.
const DRIFT_RELKINDS = `c.relkind operator(pg_catalog.=) any (array['r', 'p']::pg_catalog."char"[])`;
const driftTablesSql = (schema: string): string => `select n.nspname as schema, c.relname as name, c.relrowsecurity as "rlsEnabled", exists (select 1 from pg_catalog.pg_depend d where d.objid operator(pg_catalog.=) c.oid and d.deptype operator(pg_catalog.=) 'e') as "extensionOwned" from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace where ${DRIFT_RELKINDS} and n.nspname operator(pg_catalog.=) '${schema}';`;
const driftPoliciesSql = (schema: string): string => `select schemaname as schema, tablename as "table", policyname as name from pg_catalog.pg_policies where schemaname operator(pg_catalog.=) '${schema}';`;
// GitLab #1346 — the live half of the column comparison (src/scan/supabase-column-drift.ts): every
// user column of every table in the schema, dropped columns excluded, with pg_attribute's own NOT NULL bit.
const driftColumnsSql = (schema: string): string => `select n.nspname as schema, c.relname as "table", a.attname as name, a.attnotnull as "notNull" from pg_catalog.pg_attribute a join pg_catalog.pg_class c on c.oid operator(pg_catalog.=) a.attrelid join pg_catalog.pg_namespace n on n.oid operator(pg_catalog.=) c.relnamespace where ${DRIFT_RELKINDS} and n.nspname operator(pg_catalog.=) '${schema}' and a.attnum operator(pg_catalog.>) 0 and not a.attisdropped;`;

// Catalog failure is scoped to one schema; incomplete responses must never become empty truth. The
// column read is scoped further: its failure leaves the schema's table/policy comparison standing and
// is disclosed on the column scope row (SB-DRIFT-COLUMNS-00) instead.
async function queryDriftCatalog(query: (sql: string) => Promise<unknown>, schemas: string[]): Promise<{ tables: DriftLiveTable[]; policies: DriftLivePolicy[]; columns: DriftLiveColumn[]; scope: DriftComparisonScope; columnScope: DriftColumnScope }> {
  const tables: DriftLiveTable[] = [];
  const policies: DriftLivePolicy[] = [];
  const columns: DriftLiveColumn[] = [];
  const scope: DriftComparisonScope = { schemas: [], queriesAttempted: 0, queriesCompleted: 0 };
  const columnScope: DriftColumnScope = { schemas: [], queriesAttempted: 0, queriesCompleted: 0 };
  const read = async (sql: string): Promise<unknown> => {
    scope.queriesAttempted++;
    const result = await query(sql);
    scope.queriesCompleted++;
    return result;
  };
  for (const schema of schemas) {
    try {
      const visibility = await read(`select n.nspname as schema, pg_catalog.has_schema_privilege(current_user, n.oid, 'USAGE') as "catalogAccessible" from pg_catalog.pg_namespace n where n.nspname operator(pg_catalog.=) '${schema}';`);
      if (!Array.isArray(visibility) || visibility.length !== 1 || visibility[0]?.schema !== schema || visibility[0]?.catalogAccessible !== true) {
        scope.schemas.push({ schema, status: "unassessed", reason: "schema absent or catalog access not established for the connected role" });
        columnScope.schemas.push({ schema, status: "unassessed", reason: "schema absent or catalog access not established for the connected role" });
        continue;
      }
      const foundTables = await read(driftTablesSql(schema));
      const foundPolicies = await read(driftPoliciesSql(schema));
      if (!Array.isArray(foundTables) || !foundTables.every((t) => t?.schema === schema && typeof t.name === "string" && typeof t.rlsEnabled === "boolean" && typeof t.extensionOwned === "boolean") ||
          !Array.isArray(foundPolicies) || !foundPolicies.every((p) => p?.schema === schema && typeof p.table === "string" && typeof p.name === "string")) {
        throw new Error("invalid or foreign schema catalog response");
      }
      tables.push(...foundTables as DriftLiveTable[]);
      policies.push(...foundPolicies as DriftLivePolicy[]);
      scope.schemas.push({ schema, status: "queried" });
    } catch (e) {
      // Do not echo SQL transport errors: a backend response may contain private connection data.
      // A ProbeLimitError is Harvey's own text (seconds or bytes), so it is named (GitLab #1989).
      scope.schemas.push({ schema, status: "unassessed", reason: e instanceof ProbeLimitError ? `catalog query was cut off: ${e.message}; retry the read-only catalog checks for this schema` : "catalog query failed or returned invalid metadata; retry the read-only catalog checks for this schema" });
      columnScope.schemas.push({ schema, status: "unassessed", reason: "the schema's table catalog query failed, so its columns were not read" });
      continue;
    }
    try {
      columnScope.queriesAttempted++;
      const found = await query(driftColumnsSql(schema));
      columnScope.queriesCompleted++;
      if (!Array.isArray(found) || !found.every((c) => c?.schema === schema && typeof c.table === "string" && typeof c.name === "string" && typeof c.notNull === "boolean")) {
        throw new Error("invalid or foreign column catalog response");
      }
      columns.push(...found as DriftLiveColumn[]);
      columnScope.schemas.push({ schema, status: "queried" });
    } catch (e) {
      columnScope.schemas.push({ schema, status: "unassessed", reason: e instanceof ProbeLimitError ? `column catalog query was cut off: ${e.message}; retry the read-only column read for this schema` : "column catalog query failed or returned invalid metadata; retry the read-only column read for this schema" });
    }
  }
  return { tables, policies, columns, scope, columnScope };
}

// PostgREST config exposes the schema allow-list as `db_schema` (comma-separated).
// MEASURED 2026-07-28 against a live hosted project (operator-authorized read-only Management API
// call, GET /v1/projects/<ref>/postgrest → HTTP 200): the key IS `db_schema` and its value is a
// comma-separated list, e.g. "public,graphql_public". The shape is confirmed, so a `[]` from
// parseExposedSchemas now means the allow-list is genuinely empty, not that the key was misnamed.
// #1265 re-confirmed it independently against the published spec (captured fixture): `db_schema` is
// a REQUIRED string on PostgrestConfigWithJWTSecretResponse, so an absent key at runtime is a
// response-shape change rather than a project without an allow-list.
// The response ALSO carries the project's `jwt_secret` — extract only what a check needs and never
// put the raw object into a finding's evidence or a scan artifact.
interface PostgrestConfig {
  db_schema?: string;
}

// GoTrue (Supabase Auth) exposes its running version at `{authUrl}/health` and its enabled
// providers at `{authUrl}/settings`, both reachable with only the anon `apikey` header. Shapes
// verified live 2026-07-10: health → {version:"v2.192.0",...}; settings → {external:{apple,azure,…}}.
// Hosted Supabase auto-patches GoTrue, so this probe is primarily for self-hosted targets.
interface SupabaseScanOptions {
  projectRef?: string; // required unless local
  local?: boolean;
  connectionString?: string; // local-mode override, opened read-only like the default (GitLab #1798); otherwise the standard supabase start connection
  managementApiToken?: string; // falls back to SUPABASE_ACCESS_TOKEN
  fetchImpl?: typeof fetch; // injection point for tests
  probeLimits?: ProbeLimits; // GitLab #1989: deadline and byte cap for the REST and GoTrue probes; tests shorten them
  managementApiLimits?: ProbeLimits; // GitLab #1989: deadline and byte cap for hosted Management API reads; tests shorten them
  functionsDir?: string; // path to the client repo's supabase/functions directory, if scanning it
  splinterImpl?: (connectionString: string, session: SplinterSession) => AdvisorsResponse; // injection point for tests, defaults to runSplinter
  gotrueProbe?: { authUrl: string; anonKey: string }; // self-hosted GoTrue version/provider probe
  // #1280 — the client repo's supabase/migrations (or the repo root containing it). Supplying it
  // turns on the prod-vs-migration drift comparison; omitting it emits SB-DRIFT-00 as not-assessed
  // rather than leaving the topic out of the report.
  migrationsDir?: string;
  driftSchemas?: string[]; // explicit authorized drift scope; defaults to public only
  // #1494 — local mode only. The project's OWN PostgREST surface (default local: LOCAL_REST_URL),
  // probed for its exposed-schema allow-list with no Management API credential needed. Omitting it
  // keeps the pre-#1494 behaviour (SB-SCOPE-00 names all three hosted-only checks); supplying it
  // answers two of the three from local mode and narrows SB-SCOPE-00 down to the one still held only
  // by the Management API (GoTrue auth config).
  restUrl?: string;
  // 262-R1-1 — local mode with no connectionString only. Where the default candidates dial (default
  // 127.0.0.1:54322); `requireReadOnlyRole` refuses the fallback to `postgres`; `onSignedIn` receives
  // the role the session signed in as. validate-connected uses all three to score the default path.
  localStack?: LocalStack;
  requireReadOnlyRole?: boolean;
  onSignedIn?: (role: string) => void;
}

export function parseExposedSchemas(config: PostgrestConfig): string[] {
  return (typeof config?.db_schema === "string" ? config.db_schema : "").split(",").map((s) => s.trim()).filter(Boolean);
}

// #1494 — a schema name no target will ever define, so PostgREST always answers PGRST106 with the
// full exposed-schema allow-list in its `hint`. MEASURED 2026-07-28 against the calibration stack:
// no credential is required — the identical reply comes back with no `apikey` header and with a
// bogus one — so local mode can read this from its own REST surface without the Management API
// token hosted mode needs for the same question. (#1428's validate-connected.ts scores this same
// probe against the live corpus; this is the product scan path it exists to score.)
const REST_PROBE_SCHEMA = "harvey_probe_no_such_schema";
const PGRST_SCHEMA_PHRASE = "Only the following schemas are exposed:";

// GitLab #2220: the capture `/Only the following schemas are exposed:\s*(.+)$/` takes, read without that pattern. Over
// the target's hint text it retried every split of a long blank run followed by a line terminator (MEASURED: 1.3 s at
// 40,000 blanks, quadratic). The pattern matches at the first phrase whose value, once its leading blanks are
// dropped, holds no line terminator to the end of the text; this finds the same phrase in one pass.
function exposedSchemaHint(hint: string): string | undefined {
  let lastTerminator = -1;
  for (let index = hint.length - 1; index >= 0 && lastTerminator === -1; index--) if (/[\n\r\u2028\u2029]/.test(hint[index]!)) lastTerminator = index;
  for (let at = hint.indexOf(PGRST_SCHEMA_PHRASE); at !== -1; at = hint.indexOf(PGRST_SCHEMA_PHRASE, at + PGRST_SCHEMA_PHRASE.length)) {
    let start = at + PGRST_SCHEMA_PHRASE.length;
    while (start < hint.length && /\s/.test(hint[start]!)) start++;
    if (start < hint.length) {
      if (start > lastTerminator) return hint.slice(start);
      continue;
    }
    // Blanks to the end: the pattern backs off one blank for `.+`, which it can take only if it ends the text unbroken.
    const last = hint.length - 1;
    return last >= at + PGRST_SCHEMA_PHRASE.length && last > lastTerminator ? hint[last] : undefined;
  }
  return undefined;
}

// GitLab #1780 — the response body and its headers are the target's content and can carry anything,
// and the unavailable reason is printed into SB-SCOPE-00's client-facing evidence. So a reason
// describes the response by facts Harvey measured (status, a content type only when it is a plain
// MIME token, byte length) and never quotes the body.
const MIME_TOKEN = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/i;

function responseFacts(status: number, contentType: string | null, body: string): string {
  const mime = contentType?.split(";")[0]?.trim() ?? "";
  const type = mime === "" ? "no content type" : MIME_TOKEN.test(mime) ? `content type ${mime}` : "an unrecognised content type";
  return `HTTP ${status}, ${type}, ${Buffer.byteLength(body, "utf8")} bytes`;
}

export async function probeExposedSchemas(restUrl: string, fetchImpl: typeof fetch = fetch, limits: ProbeLimits = PROBE_LIMITS): Promise<{ schemas: string[] } | { unavailable: string }> {
  let body: string;
  let facts: string;
  try {
    const res = await boundedFetch(fetchImpl, `${restUrl.replace(/\/$/, "")}/${REST_PROBE_SCHEMA}_table`, { headers: { "Accept-Profile": REST_PROBE_SCHEMA } }, limits);
    body = res.text;
    facts = responseFacts(res.status, res.contentType, body);
  } catch (e) {
    // GitLab #1989: a limit hit names which limit, so the report does not call a slow or oversized
    // REST surface "absent".
    if (e instanceof ProbeLimitError) return { unavailable: `the REST surface at ${restUrl} was not read to the end: ${e.message}` };
    return { unavailable: `no REST surface at ${restUrl} (${e instanceof Error ? e.message : String(e)})` };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    const what = body.trim() === "" ? "an empty response body" : "a response body that is not valid JSON (an HTML page, a proxy error or a truncated reply)";
    return { unavailable: `${restUrl} answered with ${what}, so no PGRST106 schema hint could be read (${facts})` };
  }
  // Valid JSON of another shape (`null`, a list, a non-string hint) is a response without the hint.
  const hintText = parsed !== null && typeof parsed === "object" && typeof (parsed as { hint?: unknown }).hint === "string" ? (parsed as { hint: string }).hint : "";
  const hint = exposedSchemaHint(hintText);
  if (!hint) return { unavailable: `${restUrl} answered without a PGRST106 schema hint (${facts})` };
  return { schemas: hint.split(",").map((s) => s.trim()).filter(Boolean) };
}

// The authoritative pg_graphql signal: it's in `pg_extension` (installed extensions only) WITH a
// non-null version. Never infer this from an HTTP status — pg_graphql returns 200 with an error
// body (`pg_graphql extension is not enabled`) when it's off, which reads as a false positive.
export function hasPgGraphql(extensions: ExtensionInfo[]): boolean {
  return extensions.some((e) => e.name === "pg_graphql" && Boolean(e.installed_version));
}

async function probeGotrue(authUrl: string, anonKey: string, fetchImpl: typeof fetch, limits: ProbeLimits): Promise<GotrueInfo | { unavailable: string }> {
  const base = authUrl.replace(/\/$/, "");
  const headers = { apikey: anonKey };
  try {
    const health = (await managementFetchJson(`${base}/health`, headers, fetchImpl, limits)) as { version?: string };
    const settings = (await managementFetchJson(`${base}/settings`, headers, fetchImpl, limits)) as { external?: Record<string, boolean> };
    return { version: health.version ?? null, appleEnabled: settings.external?.apple, azureEnabled: settings.external?.azure };
  } catch (e) {
    if (e instanceof ProbeLimitError) return { unavailable: `the GoTrue probe at ${authUrl} was not read to the end: ${e.message}` };
    throw e;
  }
}

// GitLab #1989 — the row a GoTrue probe that hit its deadline or size cap leaves, so the missing
// version check reads as "not asked" rather than as a clean result.
function gotruePartialFinding(why: string): Finding[] {
  return [
    {
      id: "SB-GOTRUE-00",
      title: "Self-hosted GoTrue version check this scan could not complete",
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — GoTrue version probe did not complete",
      // The two version checks did not run: the probe was asked for and not read to the end (GitLab#3042).
      coverageClass: "core-not-run",
      location: "(gotrue probe)",
      status: "Open",
      evidence: `The scan asked the target's GoTrue (Supabase Auth) server for its version and enabled providers, and ${why}. The two version-based GoTrue checks (OIDC issuer bypass, GHSA-v36f-qvww-8w8m; X-Forwarded-Host email-link poisoning, GHSA-3529-5m8x-rpv3) therefore did not run.`,
      impact: "The absence of a GoTrue version finding in this report means that question was never answered, not that the version is safe. Counted and named here so the gap cannot be read as a clean result.",
      fix: "Re-run the probe against a reachable, responsive auth URL (`--gotrue-url <url> --gotrue-anon-key <key>`), or read the running version directly from `GET <auth url>/health`.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// res.json() threw on a body that was not JSON; the parse is explicit now that the body is read bounded,
// and it keeps a named error rather than a bare SyntaxError.
function parseJsonBody(text: string, what: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${what} returned a body that is not valid JSON`);
  }
}

async function managementFetchJson(url: string, headers: Record<string, string>, fetchImpl: typeof fetch, limits: ProbeLimits): Promise<unknown> {
  const res = await boundedFetch(fetchImpl, url, { headers }, limits);
  if (!res.ok) throw new Error(`GET ${url} failed: ${res.status} ${res.statusText}`);
  return parseJsonBody(res.text, `GET ${url}`);
}

function readEdgeFunctionSources(functionsDir: string, targetRoot: string): EdgeFunctionSource[] {
  if (!existsSync(functionsDir)) return [];
  const sources: EdgeFunctionSource[] = [];
  for (const entry of readEntriesSafe(functionsDir).entries) {
    if (!entry.isDirectory) continue;
    const indexPath = ["index.ts", "index.js"].map((f) => join(functionsDir, entry.name, f)).find(existsSync);
    if (indexPath) sources.push({
      name: entry.name,
      path: relative(targetRoot, indexPath).split(sep).join("/"),
      content: readFileSync(indexPath, "utf8"),
    });
  }
  return sources;
}

function edgeFunctionTargetRoot(functionsDir: string): string {
  const absolute = resolve(functionsDir);
  const supabaseDir = dirname(absolute);
  return basename(absolute) === "functions" && basename(supabaseDir) === "supabase"
    ? dirname(supabaseDir)
    : absolute;
}

async function managementApiGet<T>(path: string, token: string, fetchImpl: typeof fetch, limits: ProbeLimits = MANAGEMENT_API_LIMITS): Promise<T> {
  const res = await boundedFetch(fetchImpl, `${MANAGEMENT_API}${path}`, { headers: { Authorization: `Bearer ${token}` } }, limits);
  if (!res.ok) throw new Error(`Supabase Management API GET ${path} failed: ${res.status} ${res.statusText}`);
  return parseJsonBody(res.text, `Supabase Management API GET ${path}`) as T;
}

// #1265: `read_only: true` is sent on EVERY call, and its absence was a real defect rather than a
// stylistic one. This endpoint's OAuth scope is `database:write` (spec badge, captured fixture) and
// its x-fga-permissions list both `database_read` and `database_write`, so a token that can reach it
// can also mutate the client's project — while every statement this module sends is a read. The
// vendor's own client sends `read_only` for each of its read tools, and the spec's example for the
// endpoint is `{ "query": "…", "read_only": true }`. Sending it makes a write-shaped bug in a future
// query string fail at the API rather than execute against a client's production database.
async function managementApiQuery<T>(ref: string, sql: string, token: string, fetchImpl: typeof fetch, limits: ProbeLimits = MANAGEMENT_API_LIMITS): Promise<T> {
  const res = await boundedFetch(fetchImpl, `${MANAGEMENT_API}/projects/${ref}/database/query`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query: sql, read_only: true }),
  }, limits);
  // The endpoint answers 201, not 200 (captured fixture) — `res.ok` covers both, and
  // supabase.test.ts pins that so a narrowing to `=== 200` fails rather than breaking every scan.
  if (!res.ok) throw new Error(`Supabase Management API SQL query failed: ${res.status} ${res.statusText}`);
  return parseJsonBody(res.text, "Supabase Management API SQL query") as T;
}

function bucketPolicyCounts(rows: { bucket_id: string; count: number }[]): Record<string, number> {
  return Object.fromEntries(rows.map((r) => [r.bucket_id, Number(r.count)]));
}

async function scanHosted(ref: string, token: string, fetchImpl: typeof fetch, migrations: MigrationFile[], driftReason?: string, driftSchemas: string[] = ["public"], limits: ProbeLimits = MANAGEMENT_API_LIMITS, noMigrationFiles = false): Promise<Finding[]> {
  const findings: Finding[] = [];

  // #671 — read the auth config first so its enabled-methods signal (external_email_enabled /
  // external_phone_enabled) can gate the password/OTP-specific advisor lints too: on an OAuth-only
  // project the leaked-password advisor is a not-applicable false positive, not an asserted Medium.
  const authConfig = await managementApiGet<AuthConfig>(`/projects/${ref}/config/auth`, token, fetchImpl, limits);
  const authMethods = deriveAuthMethods(authConfig);
  findings.push(...checkAuthConfig(authConfig, authMethods));

  const advisors = await managementApiGet<AdvisorsResponse>(`/projects/${ref}/advisors/security`, token, fetchImpl, limits);
  findings.push(...parseAdvisorFindings(advisors, authMethods));

  const postgrest = await managementApiGet<PostgrestConfig>(`/projects/${ref}/postgrest`, token, fetchImpl, limits);
  const exposedSchemas = parseExposedSchemas(postgrest);
  const authorization = await loadEffectiveAuthorization((sql) => managementApiQuery(ref, sql, token, fetchImpl, limits),
    typeof postgrest?.db_schema === "string" ? exposedSchemas : undefined);
  findings.push(...authorization.findings);

  const tables = await managementApiQuery<TableInfo[]>(ref, TABLES_SQL, token, fetchImpl, limits);
  findings.push(...checkAutoExposedTables(tables, authorization.tables));

  const extensions = await managementApiQuery<ExtensionInfo[]>(ref, EXTENSIONS_SQL, token, fetchImpl, limits);
  findings.push(...checkDangerousExtensions(extensions));

  const buckets = await managementApiQuery<StorageBucket[]>(ref, BUCKETS_SQL, token, fetchImpl, limits);
  const policyRows = await managementApiQuery<{ bucket_id: string; count: number }[]>(ref, BUCKET_POLICY_COUNTS_SQL, token, fetchImpl, limits);
  findings.push(...checkPublicBucketsWithNoPolicies(buckets, bucketPolicyCounts(policyRows)));

  const realtime = await managementApiQuery<{ rlsEnabled: boolean }[]>(ref, REALTIME_MESSAGES_SQL, token, fetchImpl, limits);
  const realtimeGrants = await managementApiQuery<unknown[]>(ref, REALTIME_GRANTS_SQL, token, fetchImpl, limits);
  const realtimeInfo: RealtimeMessagesInfo = { exists: realtime.length > 0, rlsEnabled: realtime[0]?.rlsEnabled ?? false, grants: toRealtimeGrants(realtimeGrants) };
  findings.push(...checkRealtimeAuthorization(realtimeInfo));

  const published = await managementApiQuery<PublishedTable[]>(ref, REALTIME_PUBLICATION_SQL, token, fetchImpl, limits);
  findings.push(...checkRealtimePublicationRls(published));

  const defaultAclGrants = await managementApiQuery<DefaultAclGrant[]>(ref, DEFAULT_ACL_SQL, token, fetchImpl, limits);
  findings.push(...checkDefaultPrivilegesToClientRoles(defaultAclGrants));

  const columnGrants = await managementApiQuery<ColumnGrant[]>(ref, COLUMN_GRANTS_SQL, token, fetchImpl, limits);
  findings.push(...checkColumnGrantsToClientRoles(columnGrants, authorization.tables));

  const cronSchemaExists = await managementApiQuery<{ exists: boolean }[]>(ref, CRON_SCHEMA_EXISTS_SQL, token, fetchImpl, limits);
  if (cronSchemaExists[0]?.exists) {
    const cronJobs = await managementApiQuery<CronJob[]>(ref, CRON_JOBS_SQL, token, fetchImpl, limits);
    const definerFunctions = await managementApiQuery<{ name: string }[]>(ref, DEFINER_FUNCTION_NAMES_SQL, token, fetchImpl, limits);
    findings.push(...checkCronJobs(cronJobs, definerFunctions.map((f) => f.name)));
  }

  const pgGraphqlInstalled = hasPgGraphql(extensions);
  findings.push(...checkExposedSchemas(exposedSchemas), ...checkGraphqlIntrospection(pgGraphqlInstalled, exposedSchemas));

  // The two drift reads are skipped entirely when there is no migration history to compare against —
  // no point spending two round trips on a client's project to feed a comparison with no expectation.
  // checkMigrationDrift is still called either way: it owns the SB-DRIFT-00 row in both cases.
  const drift = migrations.length > 0 ? await queryDriftCatalog((sql) => managementApiQuery(ref, sql, token, fetchImpl, limits), driftSchemas) : undefined;
  findings.push(...checkMigrationDrift(drift?.tables ?? [], drift?.policies ?? [], migrations, driftReason, drift?.scope, noMigrationFiles));
  findings.push(...checkColumnDrift(drift?.columns ?? [], drift?.tables ?? [], migrations, driftReason, drift?.columnScope, noMigrationFiles));

  return findings;
}

// checkAutoExposedTables and Splinter's rls_disabled_in_public lint both flag "public-schema
// table, RLS disabled" for the same table — Splinter is the ground-truth Advisor source, so
// drop the checkAutoExposedTables hit for any table Splinter already caught rather than
// double-emit the same underlying issue under two taxonomies.
export function dedupeAutoExposed(splinterFindings: Finding[], autoExposedFindings: Finding[]): Finding[] {
  const covered = new Set(splinterFindings.filter((f) => f.taxonomy === "rls_disabled_in_public").map((f) => f.location));
  return autoExposedFindings.filter((f) => !covered.has(f.location));
}

// Gate 4b (#1330). Local mode runs a strict subset of hosted mode's checks: three of them read the
// hosted platform's own configuration (PostgREST's `db-schema` setting and the Management API's
// auth config), which is not held in Postgres, so a local connection cannot answer their question.
// Returning the shorter list in silence made a locally-scanned project indistinguishable from one
// whose schema exposure and auth config were checked and found clean.
//
// #1494 — that sentence was true of a Postgres connection, not of a local-mode SCAN, which also has
// the project's REST URL: two of the three (PostgREST-exposed schemas, GraphQL introspection) are
// answerable there with no credential (probeExposedSchemas above). Only GoTrue's auth config
// genuinely needs the Management API. `restProbe` carries that result — undefined when no restUrl
// was supplied (the pre-#1494 3-omission row, unchanged) or when it was supplied but the REST
// surface didn't answer (same 3-omission row, with the reason folded in rather than a silent
// downgrade to the narrower row). The omissions are enumerated in CONDITIONAL_SCANS
// (src/conditional-scan.ts), which fails loud if a fourth one appears or if this row stops naming
// one of the classes it declares.
function localScopeFinding(restProbe?: { schemas: string[] } | { unavailable: string }): Finding[] {
  const probed = restProbe !== undefined && "schemas" in restProbe;
  const unavailableWhy = restProbe && "unavailable" in restProbe ? restProbe.unavailable : undefined;
  return [
    {
      id: "SB-SCOPE-00",
      title: probed
        ? "1 Supabase project-config check a local-mode scan could not run"
        : "3 Supabase project-config checks a local-mode scan could not run",
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — Supabase checks local mode could not run",
      // A REST probe the scan was given and that did not answer left checks it tried unrun; checks local mode has no credential for are scope this run left out (GitLab#3042).
      coverageClass: unavailableWhy !== undefined ? "core-not-run" : "optional-scope",
      location: "(supabase project config)",
      status: "Open",
      evidence: probed
        ? "This scan ran against a local `supabase start` stack over Postgres, and also probed the project's own " +
          "PostgREST surface (#1494): asking for a schema no target defines gets PGRST106 back with the whole " +
          "exposed-schema allow-list in its `hint`, no credential required. That answers two of the three checks " +
          "the hosted-mode scan runs that a bare Postgres connection cannot — PostgREST-exposed schemas and " +
          "GraphQL introspection, both scored below. One check still did not run here: GoTrue auth configuration " +
          "(auto-confirm, leaked-password protection, OTP expiry, redirect allow-list) — that is read from the " +
          "Management API, which neither Postgres nor PostgREST expose."
        : "This scan ran against a local `supabase start` stack over Postgres" +
          (unavailableWhy ? `, and its REST probe could not read a schema allow-list (${unavailableWhy})` : "") +
          ". Three checks the hosted-mode scan runs did not run here: PostgREST-exposed schemas (which " +
          "non-public schemas the REST API serves to clients), GraphQL introspection (whether pg_graphql " +
          "exposes a queryable schema over that same REST surface), and GoTrue auth configuration " +
          "(auto-confirm, leaked-password protection, OTP expiry, redirect allow-list). The first two are " +
          "answerable from the project's own REST surface when it is reachable (#1494); the third reads the " +
          "Management API's auth config — held by the hosted platform, not in the database, so no local " +
          "connection can read it.",
      impact: probed
        ? "The absence of an auth-configuration finding in this report means that question was never asked — " +
          "not that the answer is safe. Counted and named here so the gap cannot be read as a clean result."
        : "The absence of a schema-exposure, GraphQL-introspection or auth-configuration finding in this report " +
          "means those questions were never asked — not that the answers are safe. Counted and named here so the " +
          "gap cannot be read as a clean result.",
      fix: probed
        ? "Re-run the Supabase pass in hosted mode against the deployed project (`tools/harvey-tsx src/cli/scan.ts " +
          "--supabase <project-ref>`, with a read-only Management API token), or read the auth config directly " +
          "(`GET /v1/projects/<ref>/config/auth`), to cover GoTrue auth config."
        : "Supply a reachable REST URL to the local scan (`--rest-url`, defaulting to the local stack's) to cover " +
          "PostgREST-exposed schemas and GraphQL introspection with no credential, or re-run in hosted mode to " +
          "cover all three (`tools/harvey-tsx src/cli/scan.ts --supabase <project-ref>`).",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// GitLab #2260 — the scan's own reads that row-level security filtered for the role it signed in as. An N/A row renders
// its title and evidence only, so the cause and the falsifier are in the evidence.
function rlsFilteredReadFinding(role: string, tables: string[]): Finding[] {
  if (tables.length === 0) return [];
  const list = tables.join(" and ");
  const checks = tables.map((t) => RLS_READ_CHECKS[t] ?? `the checks that read ${t}`).join(" and ");
  return [
    {
      id: "SB-RLS-READ-00",
      title: `${tables.length} table(s) the local Supabase scan read through row-level security`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — Supabase local-scan reads filtered by row-level security",
      // The role's policies hid rows the checks read, so that population was only partly assessed (GitLab#3042).
      coverageClass: "core-not-run",
      location: tables.join(", "),
      status: "Open",
      evidence:
        `The scan signed in as the role ${role}, which is not a superuser, does not have the BYPASSRLS attribute and does not own ${list}, and row-level security is enabled on ${list} (MEASURED on this pass, from the database's own catalog). ` +
        `PostgreSQL returned only the rows that role's policies allow, so ${checks} covered those rows only. ` +
        "Cause class: the role the scan signed in as, not a defect in your database. " +
        "Falsifier: a re-run signed in as a role with BYPASSRLS (the scan's default role, supabase_read_only_user, has it) reports no such row.",
      impact: "A storage bucket or scheduled job that the role's policies hide was not checked, and its absence from this report is not evidence that it is safe.",
      fix: "Re-run the connected scan signed in as a role with the BYPASSRLS attribute, such as the default `supabase_read_only_user`, and confirm the SB-RLS-READ-00 row is gone.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// #1264. The Splinter lint set arrives as delimited text, so a lint whose detail/metadata/cache_key
// contains the field separator does not split back into its 10 columns. Those rows used to be
// dropped by a bare `continue` — no finding, no count, no row — which is the exact silent-omission
// shape the disclosure family exists to prevent. The separator moved to ASCII 0x1F so the collision
// should no longer occur; this row exists because "should no longer" is a claim, and a residual
// drop must be counted rather than assumed away.
//
// The counter's own bound, stated in `evidence` rather than only here (#1317's rule): a line is
// recognised as a lost lint by its third field being a Splinter level, so a separator inside `name`
// or `title` shifts the level column and evades the count. Under 0x1F that is a residual of a
// residual, but the row may not claim an invariant the counter does not enforce.
function unparsedSplinterFinding(unparsedRows: number): Finding[] {
  if (unparsedRows === 0) return [];
  return [
    {
      id: "SB-SPLINTER-00",
      title: `${unparsedRows} Supabase Advisor lint row(s) this scan could not parse`,
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — Supabase Advisor lints that could not be parsed",
      // Emitted only for a counted number of lint rows that were lost, a population not assessed (GitLab#3042).
      coverageClass: "core-not-run",
      location: "(splinter.sql output)",
      status: "Open",
      evidence:
        `${unparsedRows} row(s) of the Supabase Advisor (Splinter) lint output carried the field separator inside ` +
        "a value — a database identifier containing that character — so they could not be split back into their " +
        "ten columns and are absent from the advisor findings below. WHAT THIS COUNT CAN AND CANNOT SEE: a " +
        "malformed line is recognised as a lost lint only while its third field is still a Splinter level " +
        "(ERROR/WARN/INFO) — that is the only thing distinguishing a lint row from psql's command-tag and " +
        "warning noise. A separator landing inside the first two fields (the lint's `name` or `title`) shifts " +
        "the level out of that column, and such a row is discarded WITHOUT reaching this count.",
      impact:
        "Those lints were produced by the linter and then lost in transit: the security and performance " +
        "advisories they carried are missing from this report, and their absence is not evidence that the " +
        "underlying objects are clean. Counted and named here so the loss cannot be read as a clean result — " +
        "but read the number as a FLOOR on the lints lost, not a proven total, for the reason above.",
      fix:
        "Re-run the Supabase pass and report the count above (issue #1264) — the parser's separator needs to " +
        "move to one the affected identifiers do not contain.",
      value: 1,
      ease: 4,
      safety: 5,
      mechanical: true,
    },
  ];
}

// #1755 — same disclosure contract as SEM-00/DEP-OSV-00: a Splinter run that did not complete
// must not read as "zero advisories, clean scan" on the paid connected tier where the client
// granted DB access specifically for completeness. `unparsedSplinterFinding` above covers a
// PARTIAL loss inside an otherwise-successful parse; this covers the run never producing a
// parseable result at all.
// GitLab #1997: a "session-unconfirmed" failure is the Advisor pass refusing, not crashing, so it says
// what it measured, what produces it and what shows it gone, in the evidence: an N/A row renders its
// title and evidence only, never its fix.
const SESSION_UNCONFIRMED_EVIDENCE =
  " Cause class: the Advisor pass refused to run (MEASURED on this pass: the session it opened through the PostgreSQL command-line client, checked before any lint query was sent, was not the read-only session on the server, database and role the rest of this scan verified, for the reason stated above). The Advisor lint query never ran. " +
  "What produces this: a connection pooler that drops the read-only setting or hands the second session to another server, a host name that resolved to a different server for the second session, or a login hook on the database server that turns the read-only setting off. " +
  "Falsifier: on a re-run the Advisor session confirms read-only on the same server, database and role, and this row is absent.";
// MR !326 (326-R2-1): on this path the lint query DID run; what is missing is the session check's proof
// that it ran first, so the text says that and puts the cause on the operator's machine.
const SESSION_UNPROVEN_EVIDENCE =
  " Cause class: the audit operator's environment, not your database. The PostgreSQL command-line client exited normally and the Advisor lint query ran, but the session check's confirmation for this run was not seen before the lint results, so the session is not shown to be the verified read-only one; the results were discarded and none are reported. " +
  "What produces this: on the audit operator's machine, a PostgreSQL command-line client older than 9.6 (which keeps only the last of several script files and so skips the check), a wrapper around the client, or a changed command line. No action is needed from you. " +
  "Falsifier: a re-run with a PostgreSQL command-line client of version 9.6 or later prints the confirmation, and this row is absent.";
// GitLab #2229: the pass runs with row_security off, and the scanning role reads a table through RLS.
const ROW_SECURITY_EVIDENCE =
  " Cause class: the role the scan signed in as, not a defect in your database (MEASURED on this pass: PostgreSQL refused the Advisor's read of the table named above because row-level security applies to that role there). The Advisor pass turns row-level security off, so that no policy function from your database runs inside it and changes which functions the lint query uses; PostgreSQL refuses such a read for a role without the BYPASSRLS attribute rather than filter it. The Advisor lint query never ran. " +
  "Falsifier: a re-run signed in as a role with BYPASSRLS (the scan's default role, supabase_read_only_user, has it) completes the Advisor pass, and this row is absent.";
// GitLab #2264 item 1: the operator's PGSSLMODE asks for TLS and the server has none.
const TLS_UNAVAILABLE_EVIDENCE =
  " Cause class: the audit operator's environment, not your database (MEASURED on this pass: the scan's own session read the server's ssl setting as off, and the Advisor session's TLS mode, taken from the PGSSLMODE environment variable on the operator machine, requires TLS). The PostgreSQL command-line client was not started, and the Advisor lint query never ran. " +
  "Falsifier: a re-run with PGSSLMODE unset, or set to prefer, against this server completes the Advisor pass, and this row is absent.";
// GitLab #2229 (349-S1-1): the pass refuses a storage.buckets whose read could run your database's code inside it.
const BUCKETS_UNPROVEN_EVIDENCE =
  " Cause class: the shape of storage.buckets in your database (MEASURED on this pass, before any lint query was sent). The Advisor lint query reads storage.buckets, and a view, a child table, a column of a custom or domain type, a computed column, an index on an expression or with a WHERE clause, a statistics object on an expression, an expression partition key or a CHECK constraint there can run a function from your database inside the Advisor pass and change which functions answer the lint query, which can hide lints. The pass runs only when storage.buckets is absent, or is a plain table with none of these whose id, name and public columns have PostgreSQL's own text, text and boolean types, on PostgreSQL 14 or later. The Advisor lint query never ran." +
  " Falsifier: a re-run against a database whose storage.buckets has that shape completes the Advisor pass, and this row is absent.";

function splinterFailureFinding(reason: string, cause?: AdvisorsResponse["failureCause"]): Finding[] {
  const operatorSide = cause === "operator-environment";
  const unconfirmed = cause === "session-unconfirmed";
  const unproven = cause === "session-unproven";
  const rowSecurity = cause === "row-security";
  const bucketsUnproven = cause === "storage-buckets-unproven";
  const tlsUnavailable = cause === "tls-unavailable";
  return [
    {
      id: "SB-SPLINTER-FAIL-00",
      title: "Supabase Advisor (Splinter) lint pass did not run to completion",
      severity: "Info",
      confidence: "N/A",
      category: "Coverage",
      taxonomy: "Coverage — Supabase Advisor lints not assessed",
      // The Advisor lint pass did not run to completion (GitLab#3042).
      coverageClass: "core-not-run",
      location: "(splinter.sql)",
      status: "Open",
      evidence:
        `${unproven ? "The Splinter lint query ran, but its result was refused" : "The Splinter lint query failed to run to completion"}: ${reason}. No Supabase Advisor security/performance lint was assessed on this pass — the empty result is a disclosed coverage gap, not a finding of zero advisories.` +
        (operatorSide
          ? " Cause class: the audit operator's environment, not your database (MEASURED on this pass: starting `psql` failed with ENOENT or EACCES, so the query never reached your system). No action is needed from you: the operator installs a PostgreSQL client and re-runs the scan, and until then the Advisor lints are not assessed. Falsifier: `command -v psql` exits 0 on the operator machine and this row is absent from the re-run."
          : unconfirmed
            ? SESSION_UNCONFIRMED_EVIDENCE
            : unproven
              ? SESSION_UNPROVEN_EVIDENCE
              : rowSecurity
                ? ROW_SECURITY_EVIDENCE
                : bucketsUnproven
                  ? BUCKETS_UNPROVEN_EVIDENCE
                  : tlsUnavailable
                    ? TLS_UNAVAILABLE_EVIDENCE
                    : ""),
      impact: "Every rls_disabled_in_public, security_definer_view and other Advisor-sourced finding this pass would normally report is absent from this deliverable, and that absence is not evidence the underlying objects are clean.",
      fix: operatorSide
        ? "No action is needed from you. This is a gap in the audit operator's environment: the operator installs a PostgreSQL client (`psql`) and re-runs the connected scan, then confirms the SB-SPLINTER-FAIL-00 row is gone. Until then the Advisor lints are not assessed."
        : unconfirmed
          ? "Connect the scan to the database port directly, not through a connection pooler, by an IP address or a host name that resolves to one server, check that no login hook on the database turns `default_transaction_read_only` off, then re-run the connected scan and confirm the SB-SPLINTER-FAIL-00 row is gone."
          : unproven
            ? "No action is needed from you. This is a gap in the audit operator's environment: the operator runs the connected scan with a PostgreSQL command-line client of version 9.6 or later, unwrapped, and confirms the SB-SPLINTER-FAIL-00 row is gone. Until then the Advisor lints are not assessed."
            : rowSecurity
              ? "Re-run the connected scan signed in as a role with the BYPASSRLS attribute, such as the default `supabase_read_only_user`, and confirm the SB-SPLINTER-FAIL-00 row is gone."
              : tlsUnavailable
                ? "No action is needed from you. This is a gap in the audit operator's environment: the operator unsets PGSSLMODE, or sets it to prefer, for a database server without TLS, re-runs the connected scan and confirms the SB-SPLINTER-FAIL-00 row is gone."
              : bucketsUnproven
                ? "Restore storage.buckets to the plain table Supabase Storage creates (id text, name text, public boolean; no view, child table, custom column type, computed column, expression or partial index, expression statistics, expression partition key or CHECK constraint), then re-run the connected scan and confirm the SB-SPLINTER-FAIL-00 row is gone."
                : "Re-run the connected scan against the same database — a transient connection issue or a locked catalog table usually clears on retry — and confirm the SB-SPLINTER-FAIL-00 row is gone.",
      value: 1,
      ease: 3,
      safety: 5,
      mechanical: true,
    },
  ];
}

// GitLab #2261 (operator ruling 2026-11-27): the scan's own session honours PGSSLMODE and stops, before any password
// or query, when the server does not give it the TLS asked for. The row is how that reaches the client deliverable.
// 365-R2-2: its words say what the session was checking against, and its fix names what clears each cause.
function sessionTlsRefusedFinding(refusal: SessionTlsRefused): Finding {
  const rootFile = refusal.stage === "root-certificate";
  const several = refusal.stage === "several-hosts";
  const spelling = refusal.stage === "host-spelling";
  const asked = `(${refusal.words}; the strictest of the PGSSLMODE and PGSSLROOTCERT environment variables on the operator machine, the connection string, and a root certificate file at ~/.postgresql/root.crt where libpq would read it)`;
  const unread = "so no catalog, Advisor lint, authorization, drift, Realtime or storage check ran against the database, and the empty result is a disclosed coverage gap, not a finding that the database is clean. ";
  return mechanicalFinding({
    id: "SB-SESSION-TLS-00",
    title: spelling
      ? "Supabase local scan did not read the database: a host in its connection settings is written in a form the scan will not dial (a numeric IPv4 address not in plain dotted-decimal form, or a space, control or non-ASCII character)"
      : "Supabase local scan did not read the database: its session could not use the TLS it was set to require",
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — local Supabase database not assessed",
    // The session stopped before any catalog or lint read, so no check ran against the database (GitLab#3042).
    coverageClass: "core-not-run",
    location: "(database session)",
    precisionTier: "review",
    evidence: spelling
      ? `The local scan did not read your database. A host in its connection settings (the connection string or the PGHOST environment variable) is written in a form the scan will not dial: either a numeric IPv4 address that is not written as four plain decimal numbers from 0 to 255 without leading zeros, or a host that holds a space, a control character or a character that is not ASCII (the host is identified by its position and the reason only, never by its text): ${refusal.detail} (MEASURED on this pass: ${refusal.errorCode}). Such a host can be dialled as one address by name resolution (which folds a full-width digit or dot, an ideographic full stop or a zero-width character into ASCII before it looks the host up, and reads a leading zero or a hexadecimal, octal, short or whole-number form its own way) and checked against another by the certificate check and by PostgreSQL's own client, so the scan made no connection and sent no credential, ${unread}` +
        "Cause class: the audit operator's environment, not a defect found in your database. " +
        "Falsifier: a re-run with every numeric host written as four plain decimal numbers (for example 127.0.0.1) and every other host written in ASCII (an international name in its xn-- form), or with the host named, reads the database, and this row is absent."
      : several
      ? `The local scan did not read your database. Its own database session was set to check the server certificate ${asked}, and its connection string lists several hosts, at least one of them an IP address (MEASURED on this pass: ${refusal.errorCode}). The database driver checks a certificate offered to an IP address in a host list against the name localhost, not against the address, so the scan made no connection and sent no credential, ${unread}` +
        "Cause class: the audit operator's environment, not a defect found in your database. " +
        "Falsifier: a re-run with a connection string that names one host or lists host names only, or with no certificate check asked for (PGSSLMODE unset, prefer or require with no PGSSLROOTCERT and no ~/.postgresql/root.crt), reads the database, and this row is absent."
      : rootFile
      ? `The local scan did not read your database. Its own database session was set to check the server certificate against the root certificate file from ${refusal.tls!.file!.source} ${asked}, and that file ${refusal.detail} (MEASURED on this pass: ${refusal.errorCode}). The scan made no connection, ${unread}` +
        "Cause class: the audit operator's environment, not a defect found in your database. " +
        "Falsifier: a re-run with that file holding the PEM certificate of the authority that signed the server's certificate, or with PGSSLROOTCERT unset and no ~/.postgresql/root.crt read, reads the database, and this row is absent."
      : `The local scan did not read your database. Its own database session was set to use TLS ${asked}, and the TLS connection to the database server was not completed (MEASURED on this pass: ${refusal.errorCode}). The scan stopped before it sent a password or any query, ${unread}` +
        "Cause class: the audit operator's environment or the TLS configuration of the server, not a defect found in your database. " +
        "Falsifier: a re-run against a server whose certificate meets the check named above, or with that check no longer asked for (PGSSLMODE unset or prefer, PGSSLROOTCERT unset, no sslmode that asks for TLS in the connection string, and no ~/.postgresql/root.crt where PGSSLMODE or the string says require), reads the database, and this row is absent.",
    impact: "Every finding the local database scan would normally report is absent from this deliverable, and that absence is not evidence the database is clean.",
    fix: spelling
      ? "No action is needed from you. This is a gap in the audit operator's environment: the operator writes each numeric host in the connection string and in PGHOST as four decimal numbers from 0 to 255 without leading zeros (for example 127.0.0.1), writes every other host in ASCII with no space or control character (an international name in its xn-- form), or names the host instead, re-runs the connected scan and confirms the SB-SESSION-TLS-00 row is gone."
      : several
      ? "No action is needed from you. This is a gap in the audit operator's environment: the operator gives the connected scan a connection string that names the one host to be scanned (or lists host names, not IP addresses), re-runs it and confirms the SB-SESSION-TLS-00 row is gone."
      : rootFile
      ? "No action is needed from you. This is a gap in the audit operator's environment: the operator corrects the root certificate file named in the evidence so that it holds the PEM certificate of the authority that signed the server's certificate, or unsets PGSSLROOTCERT and removes ~/.postgresql/root.crt where the scan is meant to run without checking the certificate, re-runs the connected scan and confirms the SB-SESSION-TLS-00 row is gone."
      : "No action is needed from you. This is a gap in the audit operator's environment: the operator makes the database server present TLS with a certificate that meets the check named in the evidence, or puts the certificate of the authority that signed it in the root certificate file named there (PGSSLROOTCERT, or ~/.postgresql/root.crt), or, for a stack that is meant to be scanned without TLS, unsets PGSSLMODE and PGSSLROOTCERT, removes any sslmode that asks for TLS from the connection string and any ~/.postgresql/root.crt, re-runs the connected scan and confirms the SB-SESSION-TLS-00 row is gone.",
    bftb: { value: 1, ease: 3, safety: 5 },
  });
}

async function scanLocal(
  target: Pick<SupabaseScanOptions, "connectionString" | "localStack" | "requireReadOnlyRole" | "onSignedIn">,
  splinterImpl: (connectionString: string, session: SplinterSession) => AdvisorsResponse = runSplinter,
  migrations: MigrationFile[] = [],
  driftReason?: string,
  restUrl?: string,
  fetchImpl: typeof fetch = fetch,
  driftSchemas: string[] = ["public"],
  probeLimits: ProbeLimits = PROBE_LIMITS,
  noMigrationFiles = false,
): Promise<Finding[]> {
  // GitLab #1798 — every connection this scan opens is read-only: the postgres.js session and the Splinter
  // psql child below, which signs in where that session did (GitLab #2207) and confirms its own session
  // against `session` (GitLab #1997).
  const { sql, splinterTarget, role, session } = await openReadOnlySession(
    target.connectionString ? [target.connectionString] : localDefaultCandidates(target.localStack),
    target.requireReadOnlyRole === true,
  );
  target.onSignedIn?.(role);
  try {
    // #1494 — only attempted when a restUrl was supplied; a caller (or a unit test) that doesn't
    // pass one keeps the pre-#1494 behaviour with no network call. Read before the transaction below, so
    // the transaction holds its catalog locks for database reads only.
    const restProbe = restUrl ? await probeExposedSchemas(restUrl, fetchImpl, probeLimits) : undefined;
    const exposedSchemas = restProbe && "schemas" in restProbe ? restProbe.schemas : undefined;

    // GitLab #2209 — every statement below runs in ONE read-only transaction. As autocommit statements on
    // the same session, each opened its own transaction from the session default, and code the target runs
    // inside a scan statement (an RLS policy on storage.buckets, a function or operator reached through
    // search_path) could turn that default off for every later statement: MEASURED 2026-11-23 on PostgreSQL
    // 17 with postgres.js 3.4.9, 3332 rows written into a table the scanning role could insert into. Once a
    // transaction has run a query PostgreSQL refuses to make it read-write (SQLSTATE 25001), and refuses a
    // COMMIT from a function body (2D000). The drift and authorization reads each recover from their own
    // failure, so each of their statements runs in a savepoint, which leaves the transaction usable for the
    // next.
    const read = await sql.begin("read only", async (tx) => {
      // GitLab #2231: the pool closes the verified connection after idle_timeout, which the REST probe above can
      // outlast, and opens this transaction on a new one; with several hosts in the string that can be the next
      // host. Every statement below runs on this transaction's one connection, so it is checked first.
      const [reopened] = (await tx.unsafe(READ_ONLY_SESSION_SQL)) as unknown as { serverStarted?: unknown; database?: unknown; role?: unknown }[];
      if (String(reopened?.serverStarted) !== session.serverStarted || String(reopened?.database) !== session.database || String(reopened?.role) !== session.role) {
        throw new Error("Refusing to run the local Supabase scan: its catalog reads opened on a different server, database or role than the read-only session it verified. The database connection was re-opened after it went idle, and a connection string that lists several hosts can re-open on another one. Connect to a single host and re-run (GitLab #2231).");
      }
      const recoverable = (query: string): Promise<unknown> => tx.savepoint((savepoint) => savepoint.unsafe(query));
      const tables = (await tx.unsafe(TABLES_SQL)) as unknown as TableInfo[];
      const extensions = (await tx.unsafe(EXTENSIONS_SQL)) as unknown as ExtensionInfo[];
      const rlsFiltered = ((await tx.unsafe(RLS_FILTERED_READS_SQL)) as unknown as { schema: string; name: string }[]).map((t) => `${t.schema}.${t.name}`);
      const buckets = (await tx.unsafe(BUCKETS_SQL)) as unknown as StorageBucket[];
      const policyRows = (await tx.unsafe(BUCKET_POLICY_COUNTS_SQL)) as unknown as { bucket_id: string; count: number }[];
      const realtime = (await tx.unsafe(REALTIME_MESSAGES_SQL)) as unknown as { rlsEnabled: boolean }[];
      const realtimeGrants = (await tx.unsafe(REALTIME_GRANTS_SQL)) as unknown as unknown[];
      const published = (await tx.unsafe(REALTIME_PUBLICATION_SQL)) as unknown as PublishedTable[];
      const defaultAclGrants = (await tx.unsafe(DEFAULT_ACL_SQL)) as unknown as DefaultAclGrant[];
      const columnGrants = (await tx.unsafe(COLUMN_GRANTS_SQL)) as unknown as ColumnGrant[];

      const cronSchemaExists = ((await tx.unsafe(CRON_SCHEMA_EXISTS_SQL)) as unknown as { exists: boolean }[])[0]?.exists ?? false;
      const cronFindings = cronSchemaExists
        ? checkCronJobs(
            (await tx.unsafe(CRON_JOBS_SQL)) as unknown as CronJob[],
            ((await tx.unsafe(DEFINER_FUNCTION_NAMES_SQL)) as unknown as { name: string }[]).map((f) => f.name),
          )
        : [];

      const drift = migrations.length > 0 ? await queryDriftCatalog(recoverable, driftSchemas) : undefined;
      const authorization = await loadEffectiveAuthorization(recoverable, exposedSchemas);
      return { tables, extensions, rlsFiltered, buckets, policyRows, realtime, realtimeGrants, published, defaultAclGrants, columnGrants, cronFindings, drift, authorization };
    });
    const { tables, extensions, rlsFiltered, buckets, policyRows, realtime, realtimeGrants, published, defaultAclGrants, columnGrants, cronFindings, drift, authorization } = read;

    // After the scan's transaction has committed: the psql child runs in a session and transaction of its
    // own (GitLab #2208), and the scan's transaction holds no lock while it does.
    const splinterResponse = splinterImpl(splinterTarget, session);
    const splinterFindings = parseAdvisorFindings(splinterResponse);
    const restScopeFindings = exposedSchemas ? [...checkExposedSchemas(exposedSchemas), ...checkGraphqlIntrospection(hasPgGraphql(extensions), exposedSchemas)] : [];

    return [
      ...authorization.findings,
      ...checkMigrationDrift(drift?.tables ?? [], drift?.policies ?? [], migrations, driftReason, drift?.scope, noMigrationFiles),
      ...checkColumnDrift(drift?.columns ?? [], drift?.tables ?? [], migrations, driftReason, drift?.columnScope, noMigrationFiles),
      ...localScopeFinding(restProbe),
      ...rlsFilteredReadFinding(role, rlsFiltered),
      ...restScopeFindings,
      ...(splinterResponse.failure ? splinterFailureFinding(splinterResponse.failure, splinterResponse.failureCause) : []),
      ...unparsedSplinterFinding(splinterResponse.unparsedRows ?? 0),
      ...splinterFindings,
      ...dedupeAutoExposed(splinterFindings, checkAutoExposedTables(tables, authorization.tables)),
      ...checkDangerousExtensions(extensions),
      ...checkPublicBucketsWithNoPolicies(buckets, bucketPolicyCounts(policyRows)),
      ...checkRealtimeAuthorization({ exists: realtime.length > 0, rlsEnabled: realtime[0]?.rlsEnabled ?? false, grants: toRealtimeGrants(realtimeGrants) }),
      ...checkRealtimePublicationRls(published),
      ...checkDefaultPrivilegesToClientRoles(defaultAclGrants),
      ...checkColumnGrantsToClientRoles(columnGrants, authorization.tables),
      ...cronFindings,
    ];
  } finally {
    await endSession(sql);
  }
}

export async function runSupabaseScan(opts: SupabaseScanOptions): Promise<Finding[]> {
  if (opts.connectionString && !opts.local) throw new Error("connectionString requires local mode");
  if ((opts.localStack || opts.requireReadOnlyRole) && (!opts.local || opts.connectionString)) throw new Error("localStack and requireReadOnlyRole apply only to local mode's default connection, not to a connectionString");
  const driftSchemas = [...new Set(opts.driftSchemas ?? ["public"])];
  if (driftSchemas.length === 0 || driftSchemas.some((schema) => !/^[a-z_][a-z0-9_$]*$/.test(schema))) {
    throw new Error("driftSchemas must list authorized, unquoted lower-case PostgreSQL schema names; quoted schema names are not supported by this comparison");
  }
  // #1280 — loaded once, before either path, so the two modes compare against the same expectation.
  // With no --migrations there is no expectation to compare against, and the scan says so on its way past
  // rather than returning a finding list in which the topic simply does not appear.
  const migrations = opts.migrationsDir ? loadMigrations(opts.migrationsDir) : [];
  const driftReason = !opts.migrationsDir
    ? "No migrations directory was supplied to this scan (`--migrations <dir>`), so the deployed schema was never compared against the committed migration history."
    : migrations.length === 0
      ? `The migrations path supplied (${opts.migrationsDir}) contains no .sql files, either at it or at its supabase/migrations subdirectory, so there is no expectation to compare the deployed schema against.`
      : undefined;

  // Measured: a migrations path was supplied and holds no .sql file, so the project has no committed migration history to compare against.
  const noMigrationFiles = opts.migrationsDir !== undefined && opts.migrationsDir !== "" && migrations.length === 0;

  let findings: Finding[];
  if (opts.local) {
    try {
      findings = await scanLocal(opts, opts.splinterImpl, migrations, driftReason, opts.restUrl, opts.fetchImpl ?? fetch, driftSchemas, opts.probeLimits, noMigrationFiles);
    } catch (e) {
      if (!(e instanceof SessionTlsRefused)) throw e;
      // 365-R1-2: the checks that need no database session are still not run on this path, and SB-SCOPE-00 is the row
      // that says so (GoTrue auth configuration, and the REST-surface checks the probe would have answered).
      findings = [sessionTlsRefusedFinding(e), ...localScopeFinding({ unavailable: "the scan stopped at its database session before the probe ran" })];
    }
  } else {
    if (!opts.projectRef) throw new Error("runSupabaseScan requires projectRef unless local is set");
    const token = opts.managementApiToken ?? process.env.SUPABASE_ACCESS_TOKEN;
    if (!token) throw new Error("Supabase Management API token required (SUPABASE_ACCESS_TOKEN env var or managementApiToken option)");
    findings = await scanHosted(opts.projectRef, token, opts.fetchImpl ?? fetch, migrations, driftReason, driftSchemas, opts.managementApiLimits, noMigrationFiles);
  }

  if (opts.functionsDir) {
    const targetRoot = edgeFunctionTargetRoot(opts.functionsDir);
    const edgeFunctions = readEdgeFunctionSources(opts.functionsDir, targetRoot);
    const projectSources = loadSources(targetRoot);
    const denoConfigPath = join(opts.functionsDir, "deno.json");
    if (existsSync(denoConfigPath)) projectSources.push({
      path: relative(targetRoot, denoConfigPath).split(sep).join("/"),
      text: readFileSync(denoConfigPath, "utf8"),
    });
    findings.push(...checkEdgeFunctionSecrets(edgeFunctions), ...checkUnsignedWebhookHandlers(edgeFunctions, projectSources));
  }

  if (opts.gotrueProbe) {
    const gotrue = await probeGotrue(opts.gotrueProbe.authUrl, opts.gotrueProbe.anonKey, opts.fetchImpl ?? fetch, opts.probeLimits ?? PROBE_LIMITS);
    findings.push(...("unavailable" in gotrue ? gotruePartialFinding(gotrue.unavailable) : checkGotrueVersion(gotrue)));
  }

  return findings;
}

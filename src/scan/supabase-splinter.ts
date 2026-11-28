// Runs the vendored Splinter lint set (src/scan/rules/splinter.sql) against a connected local
// Postgres and normalizes the result into the same AdvisorLint shape hosted-mode `get_advisors`
// responses use, so src/scan/supabase-advisors.ts#parseAdvisorFindings can turn either source
// into Findings with one shared severity/precision mapping.
//
// Invocation: `psql <connectionString> -1 -t -A -F <sep> -f - -f splinter.sql`, the first file being a
// session check read from stdin (GitLab #1997, see runSplinter), both in one transaction (GitLab #2208).
// `-t` (tuples only) drops column headers/row-count footers; `-A -F <sep>` gives one delimited row per
// lint, matching the query's 10-column output (name, title, level, facing, categories, description,
// detail, remediation, metadata, cache_key). psql still echoes non-SELECT command tags (SET, DO), and
// the recorded pre-#2208 fixture (src/scan/fixtures/splinter-out.txt) also carries the WARNING that the
// leading `set local search_path` printed outside a transaction block; parseSplinterPipeText discards
// any line that doesn't split into exactly that 10-column shape, so none of that noise needs to be
// special-cased.
//
// #1264 — the separator used to be `|`, which four of the ten columns can legitimately contain:
// `detail`, `metadata` and `cache_key` are `format()`ed from live identifiers, and a Postgres
// identifier may carry any character when quoted. MEASURED 2026-07-30 against postgres:16-alpine
// with `create table public."child|B" (…, constraint "fk|pipe" foreign key …)`: the real
// splinter.sql `unindexed_foreign_keys` row split into SIXTEEN pipe fields, so the `!== 10` guard
// dropped a genuine lint with no finding, no count and no disclosure row. The same query under
// `-F <US>` (ASCII 0x1F unit separator) splits into exactly 10, identifiers intact. Text output
// from Postgres does not carry control bytes unless a value literally contains one, so the unit
// separator removes the collision rather than narrowing it. The pipe path is still parsed —
// src/scan/fixtures/splinter-out.txt is a recorded artifact of a real pre-#1264 run — and a line
// still identifiable as a lint row (its third field is a Splinter level) that does not yield 10
// fields is now COUNTED, so that residual drop reaches SB-SPLINTER-00 instead of vanishing.
// It is not every drop: see `parseSplinterPipeText` for the shape that evades the count, and
// SB-SPLINTER-00's own `evidence`, which states that bound to the reader of the report.
//
// Requires the `psql` binary (ships with the Supabase CLI / any Postgres client install) —
// same class of external-tool dependency as semgrep/gitleaks/osv-scanner elsewhere in this
// toolchain (src/scan/semgrep.ts, src/scan/secrets.ts, src/scan/mechanical.ts).

import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { accessSync, constants } from "node:fs";
import { statSafe } from "../fs-walk.js";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assertNoSecretInArgv, splitPgPassword } from "../secret-argv.js";
import type { AdvisorLint, AdvisorsResponse } from "./supabase-advisors.js";

const SPLINTER_SQL_PATH = fileURLToPath(new URL("./rules/splinter.sql", import.meta.url));
const LEVELS = new Set(["ERROR", "WARN", "INFO"]);
const FIELD_SEP = "\u001f";
const SPLINTER_COLUMNS = 10;

// A splinter.sql result row in its rawest (text-protocol) form: `categories` as a Postgres
// array literal ("{SECURITY}") and `metadata` as a JSON string, exactly as psql's pipe output
// carries them.
interface SplinterRow {
  name: string;
  title: string;
  level: string;
  facing?: string;
  categories?: string;
  description?: string;
  detail?: string;
  remediation?: string;
  metadata?: string;
  cache_key?: string;
}

// Splits `psql -t -A -F <sep> -f splinter.sql` output into one raw row per lint, discarding
// command-tag/warning noise (SET, DO, "psql:...: WARNING", blank lines) — none of that ever
// splits into the query's fixed 10-column shape.
//
// `unparsedRows` counts lines that ARE lint rows (their third field is a Splinter level) but did
// not yield 10 columns because a value contained the separator. Under FIELD_SEP that count is
// expected to stay 0; it is carried rather than assumed so a residual drop is disclosed
// (SB-SPLINTER-00) instead of silently shrinking the advisor set — #1264.
//
// The level test is what tells a lint row apart from psql's command-tag/warning noise, so it also
// bounds the count: a separator inside `name` or `title` shifts the level out of fields[2] and the
// row is dropped uncounted. That residual is disclosed in SB-SPLINTER-00's `evidence` rather than
// left to this comment — a bound nobody outside this file can read is not a disclosure (#1317).
export function parseSplinterPipeText(raw: string): { rows: SplinterRow[]; unparsedRows: number } {
  const sep = raw.includes(FIELD_SEP) ? FIELD_SEP : "|";
  const rows: SplinterRow[] = [];
  let unparsedRows = 0;
  for (const line of raw.split("\n")) {
    const fields = line.split(sep);
    if (fields.length !== SPLINTER_COLUMNS) {
      if (fields.length > SPLINTER_COLUMNS && LEVELS.has(fields[2]!)) unparsedRows++;
      continue;
    }
    const [name, title, level, facing, categories, description, detail, remediation, metadata, cache_key] = fields;
    if (!name || !title || !level || !LEVELS.has(level)) continue;
    rows.push({ name, title, level, facing, categories, description, detail, remediation, metadata, cache_key });
  }
  return { rows, unparsedRows };
}

function parsePgTextArray(v: string): string[] {
  const trimmed = v.trim().replace(/^\{/, "").replace(/\}$/, "");
  return trimmed.length === 0 ? [] : trimmed.split(",").map((s) => s.trim()).filter(Boolean);
}

// Normalizes psql's text-protocol row shape (categories as a Postgres array literal, metadata
// as a JSON string) into the strict AdvisorLint shape — a malformed/empty metadata field is
// dropped rather than thrown, since one bad row shouldn't sink the whole lint set.
export function splinterRowsToAdvisorLints(rows: SplinterRow[]): AdvisorLint[] {
  return rows
    .filter((r) => LEVELS.has(r.level))
    .map((r) => {
      let metadata: AdvisorLint["metadata"];
      try {
        metadata = r.metadata ? (JSON.parse(r.metadata) as AdvisorLint["metadata"]) : undefined;
      } catch {
        metadata = undefined;
      }
      return {
        name: r.name,
        title: r.title,
        level: r.level as AdvisorLint["level"],
        facing: r.facing,
        categories: r.categories ? parsePgTextArray(r.categories) : undefined,
        description: r.description,
        detail: r.detail,
        remediation: r.remediation,
        metadata,
        cache_key: r.cache_key,
      };
    });
}

export function parseSplinterOutput(raw: string): AdvisorsResponse {
  const { rows, unparsedRows } = parseSplinterPipeText(raw);
  return { lints: splinterRowsToAdvisorLints(rows), unparsedRows };
}

// GitLab #1610 — audit preflight: a missing or non-executable psql is the operator's to fix, and it
// is cheaper to say so before the scan starts than to ship SB-SPLINTER-FAIL-00 to the client. Looks the
// binary up on PATH without spawning it; the ENOENT/EACCES path in runSplinter stays the authoritative
// classification.
function isExecutableFile(path: string): boolean {
  try {
    if (!statSafe(path)?.isFile()) return false;
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function psqlPreflightWarning(pathEnv: string | undefined = process.env.PATH, executable: (p: string) => boolean = isExecutableFile): string | undefined {
  const found = (pathEnv ?? "").split(delimiter).some((dir) => dir !== "" && executable(join(dir, "psql")));
  return found
    ? undefined
    : "PREFLIGHT: no executable `psql` is on PATH, so the Supabase Advisor (Splinter) pass cannot run and the deliverable will carry SB-SPLINTER-FAIL-00. Install a PostgreSQL client (or fix its permissions) on this operator machine and re-run (falsifier: `command -v psql` exits 0).";
}

// #1755 — the #1664/#1752 classification (execSemgrep/runOsvScanner) applied to psql. MEASURED
// 2026-07-31 against psql 18.4 client / Postgres 16.14 server, docker-local: WITHOUT
// `-v ON_ERROR_STOP=1` (the invocation this file shipped until now), a runtime error anywhere in
// splinter.sql's single compound lint query — one `1857`-line statement, so any lint's failure
// aborts the WHOLE statement — makes psql print only the SET/DO command-tag noise (0 lint rows,
// not a partial list: Postgres does not stream rows from an aborted statement) and STILL EXIT 0.
// A fully failed lint pass therefore read as "zero advisories, clean scan" with no exception ever
// reaching this function's `catch`, on the paid tier where the client granted DB access
// specifically for completeness. `-v ON_ERROR_STOP=1` (MEASURED same setup) turns that into exit
// 3, so a script error now reaches this function as a thrown, classifiable failure instead of a
// false-clean success. A separate multi-statement probe (two independent top-level SELECTs, the
// first succeeding before the second fails) DID show a genuine partial row on stdout before the
// non-zero exit — splinter.sql itself has no such second independent SELECT, but the classification
// below refuses ANY non-zero exit's stdout regardless, so that shape is covered too if the vendored
// file ever changes shape. `psql`'s own documented meaning: 0 = success, 1 = fatal error of its
// own (bad option, failed to connect), 2 = connection to the server went bad mid-session, 3 = a script
// error under ON_ERROR_STOP. None of 1/2/3, nor a signal, is treated as complete.
//
// GitLab #1997 — the scan's postgres.js session reads back that it is read-only (src/scan/supabase.ts
// openReadOnlySession), but this child is a second client, and libpq does not resolve the same string
// the same way. MEASURED 2026-11-23 (psql 18.4, postgres.js 3.4.9, two PostgreSQL 17 servers): with
// PGHOSTADDR or PGSERVICE in the environment, or a `#` before the userinfo's `@`, postgres.js read
// back a read-only session on one server while psql opened its session on the other; a login event
// trigger there turned the read-only setting off, and a CREATE TABLE from that psql session succeeded.
// So the child confirms its own session first, in the same psql process: read-only, on the server,
// database and role the scan verified. A mismatch raises before splinter.sql is read, and ON_ERROR_STOP
// turns it into exit 3, classified below.
// GitLab #2208 — the check and splinter.sql run as ONE transaction (`psql -1`), opened read-only by the
// session's default_transaction_read_only=on. Run as autocommit statements, a hook in one statement (an
// RLS policy on storage.buckets, which splinter.sql's DO block reads, or a function or operator reached
// through search_path) turned the session default off, and the next statement opened a writable
// transaction: MEASURED 2026-11-24 at 92bf670b, 4 to 6 rows written into a client table while the scan
// reported success. Inside one transaction that has run a query, PostgreSQL refuses to make it read-write
// (SQLSTATE 25001), and refuses a COMMIT from inside a function body (2D000), so a lifted default reaches no
// later statement.
// The check therefore carries no BEGIN or COMMIT of its own (either would end -1's transaction early), and
// its `set local` expectations reach its DO block only if -1 is in force: without it each SET is its own
// transaction, the DO block reads the expectations back empty and refuses (MEASURED 2026-11-25 with -1
// removed: every real-server pass in supabase-local-read-only.pg.test.ts refused), so the pass fails
// rather than running splinter.sql outside the transaction.
// One transaction also makes splinter.sql's own `set local search_path = ''` take effect (it warned and
// did nothing under autocommit, GitLab #2206), and its transaction-local `splinter.public_buckets`
// setting now reaches lint 0025, public_bucket_allows_listing, which local scans never reported before.
// The check still pins search_path to pg_catalog before splinter.sql's own setting.
// GitLab #2229 — splinter.sql's DO block reads storage.buckets, the one table of the audited database it reads,
// and code the target attaches to that read can reset search_path before the lint query, choosing which
// function or operator answers a lint and so hiding the target's own lints (MEASURED 2026-11-25 for an RLS
// policy; MEASURED by !349's security review, 349-S1-1, for a cast from a composite `id` type and for a view).
// So the read is proven to run no such code before splinter.sql starts:
// - row_security is off for the transaction, so no RLS policy runs; PostgreSQL refuses the read for a role
//   subject to RLS (SQLSTATE 42501), reported as cause "row-security". Both default roles have BYPASSRLS.
// - a second DO block locks storage.buckets (ACCESS SHARE: no ALTER TABLE, DROP or RENAME of it lands before
//   splinter.sql reads it) and refuses, as cause "storage-buckets-unproven", unless it is a table or a
//   partitioned table with no ON SELECT rule and no child tables or partitions, whose id, name and public
//   columns are stored columns of pg_catalog's text, text and boolean. That excludes a view, a foreign table,
//   a child table read through the parent, a column of a domain or composite type (a cast function or domain
//   check), and a virtual generated column (PostgreSQL 18 computes it on read).
// - the planner runs code too when it plans that read: it simplifies index expressions and partial-index
//   predicates, extended-statistics expressions, partition-key expressions and, with constraint_exclusion on
//   (a database or role default the target sets), CHECK constraints, and an IMMUTABLE function with constant
//   arguments there is called (MEASURED by !349's security review, 349-S2-1, for the first three). So the check
//   also refuses any of them on storage.buckets, and a server older than PostgreSQL 14, whose catalog has no
//   pg_statistic_ext.stxexprs to read; Supabase runs PostgreSQL 15 and later.
//   What the read then runs is PostgreSQL's own: no cast is applied to a text column (`id::text`), `=` on
//   boolean, the text sort order of `order by id` (a collation runs no user function), plain column indexes and
//   statistics, and the table's access method and the jsonb functions, which are C code only a superuser
//   installs. Column defaults and stored generated columns run on write, not on read.
// Not closed here (GitLab #2264): ACCESS SHARE does not block CREATE INDEX, CREATE STATISTICS, ATTACH PARTITION
// or CREATE TABLE ... INHERITS, so a concurrent session can add an expression index, a statistics object or a
// child after the check passes; nor a concurrent rename of the storage schema followed by a new
// storage.buckets, since the lock holds the table, not its name.
// The check also proves it ran (326-R1-1): it prints `HARVEY-SPLINTER-SESSION-CONFIRMED <nonce>`, the
// nonce fresh per run and carried in stdin only, and an exit-0 run is accepted only when that exact line
// precedes the first lint row. A psql that skipped stdin (one older than 9.6 keeps only the last -f),
// a wrapper, or a changed argv runs splinter.sql unchecked and does not print it, and nothing in the
// target database knows the nonce.
export interface SplinterSession {
  serverStarted: string; // SERVER_STARTED_SQL as the scan's own session read it
  database: string;
  role: string;
  serverSsl?: string; // the server's `ssl` setting as the scan's own session read it (GitLab #2264 item 1)
}

// When the server process started, as UTC text: it tells two servers apart and reads the same in both
// clients whatever their TimeZone or DateStyle. Shared with the scan's read-back so the two stay identical.
export const SERVER_STARTED_SQL = `pg_catalog.to_char(pg_catalog.pg_postmaster_start_time() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')`;
const SESSION_UNCONFIRMED = "HARVEY-SPLINTER-SESSION-UNCONFIRMED";
const SESSION_CONFIRMED = "HARVEY-SPLINTER-SESSION-CONFIRMED";
const BUCKETS_UNPROVEN = "HARVEY-SPLINTER-BUCKETS-UNPROVEN";
const sessionGuardSql = (nonce: string): string => `set search_path = pg_catalog;
set local row_security = off;
set local harvey.expected_server_started = :'harvey_server_started';
set local harvey.expected_database = :'harvey_database';
set local harvey.expected_role = :'harvey_role';
do $harvey_guard$
declare
  problems text[] := '{}';
  started text := ${SERVER_STARTED_SQL};
begin
  if current_setting('default_transaction_read_only') <> 'on' or current_setting('transaction_read_only') <> 'on' then
    problems := problems || format('the session is not read-only (default_transaction_read_only is %s, transaction_read_only is %s)', current_setting('default_transaction_read_only'), current_setting('transaction_read_only'));
  end if;
  if started <> current_setting('harvey.expected_server_started') then
    problems := problems || format('it reached a different server (one started at %s UTC; the server the scan verified started at %s UTC)', started, current_setting('harvey.expected_server_started'));
  end if;
  if current_database() <> current_setting('harvey.expected_database') then
    problems := problems || format('it opened database %s, not %s', current_database(), current_setting('harvey.expected_database'));
  end if;
  if current_user <> current_setting('harvey.expected_role') then
    problems := problems || format('it signed in as %s, not %s', current_user, current_setting('harvey.expected_role'));
  end if;
  if cardinality(problems) > 0 then
    raise exception '${SESSION_UNCONFIRMED}: %', array_to_string(problems, '; ');
  end if;
end
$harvey_guard$;
do $harvey_buckets$
declare
  problems pg_catalog.text[] := '{}';
  buckets pg_catalog.oid;
  kind pg_catalog."char";
  wanted pg_catalog.text[] := array['id', 'name', 'public'];
  types pg_catalog.oid[] := array['pg_catalog.text'::pg_catalog.regtype, 'pg_catalog.text'::pg_catalog.regtype, 'pg_catalog.bool'::pg_catalog.regtype]::pg_catalog.oid[];
  i pg_catalog.int4;
begin
  if to_regclass('storage.buckets') is null then
    return;
  end if;
  if current_setting('server_version_num')::pg_catalog.int4 < 140000 then
    raise exception '${BUCKETS_UNPROVEN}: the server is older than PostgreSQL 14, so its statistics catalog does not show whether storage.buckets carries expressions';
  end if;
  lock table storage.buckets in access share mode;
  buckets := to_regclass('storage.buckets');
  select c.relkind into kind from pg_catalog.pg_class c where c.oid = buckets;
  if kind not in ('r', 'p') then
    problems := problems || format('storage.buckets is not a table (relkind %s)', kind);
  end if;
  if exists (select 1 from pg_catalog.pg_rewrite r where r.ev_class = buckets and r.ev_type = '1') then
    problems := problems || 'storage.buckets has an ON SELECT rule'::pg_catalog.text;
  end if;
  if exists (select 1 from pg_catalog.pg_inherits h where h.inhparent = buckets) then
    problems := problems || 'storage.buckets has child tables or partitions'::pg_catalog.text;
  end if;
  if exists (select 1 from pg_catalog.pg_index x where x.indrelid = buckets and (x.indexprs is not null or x.indpred is not null)) then
    problems := problems || 'storage.buckets has an index on an expression or with a WHERE clause'::pg_catalog.text;
  end if;
  if exists (select 1 from pg_catalog.pg_statistic_ext s where s.stxrelid = buckets and s.stxexprs is not null) then
    problems := problems || 'storage.buckets has an extended statistics object on an expression'::pg_catalog.text;
  end if;
  if exists (select 1 from pg_catalog.pg_partitioned_table p where p.partrelid = buckets and p.partexprs is not null) then
    problems := problems || 'storage.buckets is partitioned by an expression'::pg_catalog.text;
  end if;
  if exists (select 1 from pg_catalog.pg_constraint k where k.conrelid = buckets and k.contype = 'c') then
    problems := problems || 'storage.buckets has a CHECK constraint'::pg_catalog.text;
  end if;
  for i in 1 .. 3 loop
    if not exists (select 1 from pg_catalog.pg_attribute a where a.attrelid = buckets and a.attname = wanted[i] and not a.attisdropped and a.atttypid = types[i] and a.attgenerated = '') then
      problems := problems || format('column %s of storage.buckets is not a stored column of type %s', wanted[i], types[i]::pg_catalog.regtype);
    end if;
  end loop;
  if cardinality(problems) > 0 then
    raise exception '${BUCKETS_UNPROVEN}: %', array_to_string(problems, '; ');
  end if;
end
$harvey_buckets$;
select '${SESSION_CONFIRMED} ${nonce}';
`;

// GitLab #2207 — what the scan's own postgres.js client resolved and signs in with (its `options`). The
// psql child is handed a libpq keyword string rebuilt from these, not the caller's string: libpq and
// postgres.js read some strings differently (a `#` before the userinfo's `@` is a fragment to postgres.js
// and userinfo to libpq), so handing psql the same string could sign it in somewhere else and present
// the client's password there before the session check runs. The rebuild follows what postgres.js puts
// on the wire, not a re-reading of the string (340-R1-1, 340-S1-1):
// - its StartupMessage is Object.assign({ user, database, client_encoding }, options.connection), so a
//   `user` or `database` query parameter overrides the parsed one (src/connection.js StartupMessage);
// - it connects to options.path when set (a Unix socket, `<dir>/.s.PGSQL.<port>`), and otherwise over TCP
//   to each host in turn, where Node reads an empty host as `localhost` and libpq would read it as its
//   socket directory;
// - every other startup parameter is a server setting, which the child gets in `options` as `-c name=value`, or
//   is refused here before any connection. What is forwarded is a name with a setting's shape that libpq does not
//   read as a connection keyword, plus client_encoding and tcp_user_timeout, the two libpq keywords that are
//   also session settings (GitLab #2231). Refused: every other libpq 18 keyword (secret-valued ones such as
//   sslpassword among them, so their value never reaches argv), `replication`, `_pq_.` protocol options and any
//   name without a setting's shape. A name libpq adds later, and this list lacks, is still stopped before the
//   child runs unless the server knows it as a setting: the driver's sign-in sends it as a startup setting and
//   PostgreSQL refuses an unknown name without a dot (MEASURED 2026-11-26: `?sslpassword=` and
//   `?harvey_unknown_name=` both ended the scan's own sign-in with "unrecognized configuration parameter").
// Every value is single-quoted, so no character in it can start another keyword.
export interface ResolvedPgTarget {
  host: readonly string[];
  port: readonly number[];
  path?: unknown;
  database: string;
  user: string;
  pass?: unknown;
  ssl?: unknown;
  connection?: Readonly<Record<string, unknown>>;
  target_session_attrs?: unknown;
}

const conninfoValue = (value: string): string => `'${value.replace(/[\\']/g, (c) => `\\${c}`)}'`;
// The server splits an `options` value on unescaped whitespace and reads a backslash as an escape.
const optionsWord = (value: string): string => value.replace(/[\\\s]/g, (c) => `\\${c}`);
// A PostgreSQL setting name, as the server accepts one in `-c` (custom settings carry a dot).
const SETTING_NAME = /^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)*$/;
const SOCKET_SUFFIX = /\/\.s\.PGSQL\.(\d+)$/;

// GitLab #2231 — libpq's connection keywords are the ones splitPgPassword accepts (its PostgreSQL 18 vocabulary) and
// the ones it refuses: the four secret-valued ones and the deprecated requiressl. MEASURED 2026-11-26 against libpq
// 18.4 (Homebrew): every lower-case string in libpq.5.dylib was tried as `<name>=x` in a psql connection string, and
// exactly 51 names were not "invalid connection option", the 46 splitPgPassword accepts and these five. Before this,
// the refused five read as "not a keyword" and were forwarded, value and all, as `-c` settings.
const REFUSED_LIBPQ_KEYWORDS = new Set(["sslpassword", "oauth_client_secret", "scram_client_key", "scram_server_key", "requiressl"]);
function isLibpqKeyword(name: string): boolean {
  if (REFUSED_LIBPQ_KEYWORDS.has(name)) return true;
  if (!/^[a-z_]+$/.test(name)) return false;
  try {
    splitPgPassword(`${name}=x`);
    return true;
  } catch {
    return false;
  }
}
// GitLab #2231 — the two libpq keywords that are also session settings on the server. The driver sends them as
// startup settings and the server applies them, so the child gets them the same way (operator ruling 2026-11-26).
const SERVER_SETTING_KEYWORDS = new Set(["client_encoding", "tcp_user_timeout"]);
// libpq's sslmode values, weakest first.
const SSLMODES = ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"];
// A port as libpq writes it into a socket file name: decimal, no leading zero, 1 to 65535.
const canonicalPort = (digits: string): boolean => /^[1-9][0-9]{0,4}$/.test(digits) && Number(digits) <= 65535;

// GitLab #2359 (operator ruling 2026-11-28): a host written as digits, in any form but four plain decimal numbers, is
// read as one address by the OS resolver and the PostgreSQL client and as another by the certificate check (MEASURED: on
// this host `0177.0.0.1` is dialled as 177.0.0.1 and checked as 127.0.0.1, `0127.0.0.1` dialled as 127.0.0.1 and checked as
// 87.0.0.1). The class refused: every dot-separated label is decimal digits or `0x` hexadecimal (a trailing dot allowed),
// and the host is not four decimal octets 0-255 without a leading zero. A name with any letter in a label (db1,
// 10gen.example, 1password.internal, 0x.example.com), an empty host (localhost), a colon-bearing IPv6 literal and a
// socket path are not in it. A name whose every label is numeric is not a valid DNS name, so no legitimate host is lost.
const NUMERIC_LABEL = /^(?:[0-9]+|0[xX][0-9a-fA-F]*)$/;
const CANONICAL_IPV4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;
// 371-S1-1: the check must judge what the resolver receives, and Node maps a host through IDNA before it looks it up, so
// `０１７７．０．０．１` (full-width), `0177。0.0.1` (ideographic full stop) and `0177.0.0.1` followed by U+200B or U+00AD
// all dial 177.0.0.1 on macOS while the certificate check reads the literal string. Normalising here would read the
// full-width form as octal 127.0.0.1, which the numeric rule accepts, so the second rule is not to normalise but to refuse:
// a host (other than a socket path, which names a directory and goes to no resolver) may contain only printable ASCII,
// 0x21 to 0x7E. A space, a control character (NUL, tab, newline) and every non-ASCII character is refused; an
// international name is written in its xn-- (punycode) form.
const NON_PRINTABLE_ASCII = /[^\x21-\x7e]/;
// 371-S2-1: a refused host is named by its POSITION in the driver's host list and the REASON, never by its text. The
// driver cuts the host list from the first `@` of the connection string and the password from the last, so a password
// with an unencoded `@` can put a piece of itself in the list (readOnlyLocalConnection refuses that shape up front); a
// host's text is therefore not safe to print in a client finding or on stderr, and nothing here prints it.
const REASON_CHARACTER = "a space, control or non-ASCII character";
const REASON_NUMERIC = "a numeric IPv4 address not written as four plain decimal numbers";
// The refused hosts, as "host N of M: reason": a non-socket host with a character that is not printable ASCII, or a
// numeric IPv4 spelling that is not canonical (above).
export function refusedHosts(hosts: readonly string[]): string[] {
  const refused: string[] = [];
  hosts.forEach((host, i) => {
    const labels = (host.endsWith(".") ? host.slice(0, -1) : host).split(".");
    const reason = !host.startsWith("/") && NON_PRINTABLE_ASCII.test(host) ? REASON_CHARACTER
      : labels.every((label) => NUMERIC_LABEL.test(label)) && !CANONICAL_IPV4.test(host) ? REASON_NUMERIC
      : undefined;
    if (reason) refused.push(`host ${i + 1} of ${hosts.length}: ${reason}`);
  });
  return refused;
}

// GitLab #2261 (operator ruling 2026-11-27): PGSSLMODE is read here, once, for both of the scan's database sessions.
// A value libpq would not accept is refused, as libpq itself refused it before.
function operatorPgSslmode(env: NodeJS.ProcessEnv = process.env): string {
  const operatorSslmode = env.PGSSLMODE ?? "";
  if (operatorSslmode !== "" && !SSLMODES.includes(operatorSslmode)) {
    throw new Error("Refusing to run the local Supabase scan: the PGSSLMODE environment variable is not one of disable, allow, prefer, require, verify-ca or verify-full, so the TLS the scan's database sessions (its own and the Supabase Advisor (Splinter) session) must ask for is not known (GitLab #2230). Correct or unset PGSSLMODE and re-run.");
  }
  return operatorSslmode;
}

// GitLab #2261: the `ssl` option the scan's own session must be opened with to be at least as strict as the operator's
// PGSSLMODE, or undefined when what the connection string gave it already is. `driverSsl` is what postgres.js resolved
// from the string. libpq's `allow` and `disable` ask for nothing a session without TLS lacks, and `verify-ca` is met by
// postgres.js's `verify-full`, which is stricter. postgres.js reads `allow` as `require`, so it is never passed on.
//
// 365-S1-1, 365-R2-2, 365-S2-1: what the session checks the server certificate against follows libpq, as one rule.
//  - PGSSLROOTCERT=system: libpq verifies fully against the system store and refuses a weaker sslmode with it. The
//    session verifies fully against Node's built-in public CA list, the nearest equivalent (`trust: "system"`), whatever
//    PGSSLMODE says, and the Advisor child is given verify-full with sslrootcert=system (splinterConnection).
//  - an effective `require` with a root certificate file (PGSSLROOTCERT, or ~/.postgresql/root.crt, if it exists): libpq
//    checks the certificate chain against that file and not the host name (verify-ca), so the session does too.
//  - verify-ca / verify-full from PGSSLMODE: against the named file, or ~/.postgresql/root.crt if it exists. With no file
//    libpq refuses, and the session checks against the public list as it did (a known difference, GitLab #2337).
//  - require / prefer from PGSSLMODE with no file: no certificate check, as libpq.
// A connection string that already asks for more than PGSSLMODE is left as the driver reads it, except for the
// require-with-a-file and system rules above.
export interface SessionTls {
  mode: "prefer" | "require" | "verify-ca" | "verify-full";
  trust: "none" | "public" | "system" | "file";
  file?: { path: string; source: "PGSSLROOTCERT" | "~/.postgresql/root.crt" };
}
export function sessionTls(driverSsl: unknown, env: NodeJS.ProcessEnv = process.env): SessionTls | undefined {
  const operator = operatorPgSslmode(env);
  const rank = (mode: string): number => SSLMODES.indexOf(mode);
  const driver = !driverSsl ? -1 : rank(driverSsl === "prefer" ? "prefer" : driverSsl === "require" || driverSsl === "allow" ? "require" : "verify-full");
  const named = env.PGSSLROOTCERT ?? "";
  if (named === "system") return driver === rank("verify-full") ? undefined : { mode: "verify-full", trust: "system" };
  const file = (mustExist: boolean): SessionTls["file"] | undefined => {
    if (named !== "") return mustExist && statSafe(named) === undefined ? undefined : { path: named, source: "PGSSLROOTCERT" };
    const path = join(env.HOME ?? homedir(), ".postgresql", "root.crt");
    return statSafe(path) !== undefined ? { path, source: "~/.postgresql/root.crt" } : undefined;
  };
  if (Math.max(rank(operator), driver) === rank("require")) {
    const found = file(true);
    if (found) return { mode: "verify-ca", trust: "file", file: found };
  }
  if (operator.startsWith("verify-") && rank(operator) > driver) {
    const found = file(false);
    return found ? { mode: operator as "verify-ca" | "verify-full", trust: "file", file: found } : { mode: "verify-full", trust: "public" };
  }
  if ((operator === "require" || operator === "prefer") && rank(operator) > driver) return { mode: operator, trust: "none" };
  return undefined;
}

function refuse(why: string, remedy = "Remove it from the connection string and re-run."): never {
  throw new Error(`Refusing to run the local Supabase scan: ${why}, so the Supabase Advisor (Splinter) session would not sign in where the scan's own session does (GitLab #2207). ${remedy}`);
}

export function splinterConnection(target: ResolvedPgTarget, env: NodeJS.ProcessEnv = process.env): string {
  const sent: Record<string, unknown> = { user: target.user, database: target.database, ...target.connection };
  const named = (key: string): string => (SETTING_NAME.test(key) ? `\`${key}\`` : "a parameter whose name is not a PostgreSQL setting name");
  const settings: string[] = [];
  for (const [name, value] of Object.entries(target.connection ?? {})) {
    // postgres.js leaves a falsy value out of its startup packet.
    if (!value || name === "user" || name === "database" || name === "options" || name === "application_name") continue;
    if (name === "replication") refuse("the connection string asks for a replication connection (`replication`)");
    if (name.startsWith("_pq_.")) refuse(`the connection string carries a protocol option (${named(name)})`);
    if (isLibpqKeyword(name) && !SERVER_SETTING_KEYWORDS.has(name)) refuse(`the connection string's ${named(name)} parameter is a PostgreSQL client connection setting that the scan's database driver sends to the server as a server setting`);
    if (!SETTING_NAME.test(name)) refuse(`the connection string carries ${named(name)}`);
    settings.push(`-c ${optionsWord(`${name}=${String(value)}`)}`);
  }
  const user = typeof sent.user === "string" ? sent.user : "";
  const database = typeof sent.database === "string" ? sent.database : "";
  if (user === "" || database === "") refuse("the scan's database driver resolved no role or no database name");
  let hosts: string[];
  let ports: string[];
  if (typeof target.path === "string" && target.path !== "") {
    const socket = SOCKET_SUFFIX.exec(target.path);
    const directory = socket ? target.path.slice(0, socket.index) : "";
    if (!socket || !directory.startsWith("/") || directory.includes(",")) refuse("the scan's database driver connects to a Unix socket path that does not name one socket directory");
    // GitLab #2231: the driver names the socket file with the port text as given (PGPORT=05432 gives .s.PGSQL.05432);
    // libpq reads the number and names .s.PGSQL.5432.
    if (!canonicalPort(socket[1]!)) refuse("the port of the Unix socket the scan's database driver connects to is not written as a plain number from 1 to 65535 (a leading zero, for one), and the PostgreSQL command-line client would open a different socket file for it", "Write the port without leading zeros, in the connection string or PGPORT, and re-run.");
    hosts = [directory];
    ports = [socket[1]!];
  } else {
    const misspelt = refusedHosts(target.host);
    if (misspelt.length > 0) throw new Error(`Refusing to run the local Supabase scan: ${misspelt.join("; ")} in the host list (the connection string or PGHOST), which the database driver, its certificate check and the Advisor's PostgreSQL client can each read as a different address (GitLab #2359). Write a numeric address in ordinary dotted-decimal form, such as 127.0.0.1, and an international host name in its xn-- (punycode) form, or name the host in ASCII, and re-run.`);
    // Node's net.connect reads an empty host as localhost.
    hosts = target.host.map((host) => (host === "" ? "localhost" : host));
    // libpq would read either as a socket, where the driver connects over TCP.
    if (hosts.some((host) => host.startsWith("/") || host.startsWith("@"))) refuse("a host in the connection string names a Unix socket the scan's database driver does not connect to");
    ports = target.port.map(String);
  }
  // postgres.js (src/connection.js secure()) uses no TLS when ssl is false, falls back to plain TCP only for
  // `prefer`, skips certificate checks for require/allow/prefer, and verifies the certificate and host name
  // for anything else truthy. The child asks for at least that much: `prefer` where postgres.js used none,
  // libpq's own default and what the child used before it was handed a rebuilt string.
  const driverSslmode = target.ssl === false || target.ssl === "prefer" ? "prefer" : target.ssl === "require" || target.ssl === "allow" ? "require" : "verify-full";
  // GitLab #2230: the child drops every PG* variable (GitLab #2207), so an operator's PGSSLMODE reaches it only here,
  // and the child asks for the stricter of it and what the driver used; a weaker PGSSLMODE weakens nothing. Since
  // GitLab #2261 the scan's own session is opened with sessionSslFloor, so the driver already used at least that much. A value libpq would not accept is refused, as libpq
  // itself refused it before. Where PGSSLMODE alone asks for certificate checks, PGSSLROOTCERT, if set, names the CA.
  const operatorSslmode = operatorPgSslmode(env);
  // 365-S2-1: libpq refuses sslrootcert=system with any weaker sslmode than verify-full, so the child is given that pair.
  const systemStore = (env.PGSSLROOTCERT ?? "") === "system";
  const sslmode = systemStore ? "verify-full" : SSLMODES.indexOf(operatorSslmode) > SSLMODES.indexOf(driverSslmode) ? operatorSslmode : driverSslmode;
  // GitLab #2231: where postgres.js verified, it checked the chain against Node's built-in public CA list, not a
  // file; libpq's verify-full reads ~/.postgresql/root.crt unless told otherwise, so `?ssl=true` against a server
  // with a publicly issued certificate failed in the child alone. `sslrootcert=system` is libpq's (16 and later)
  // own public trust store, and it keeps verify-full; an older libpq reads it as a missing file and refuses.
  // The server applies startup settings after `options`; appended to it in the same order they keep that
  // precedence. application_name is left to psql's own, as before.
  const options = [String(target.connection?.options ?? ""), ...settings].filter((word) => word !== "").join(" ");
  const pairs: [string, string][] = [
    ["host", hosts.join(",")],
    ["port", ports.join(",")],
    ["dbname", database],
    ["user", user],
    ["sslmode", sslmode],
  ];
  if (driverSslmode === "verify-full" || systemStore) pairs.push(["sslrootcert", "system"]);
  else if ((sslmode.startsWith("verify-") || sslmode === "require") && (env.PGSSLROOTCERT ?? "") !== "") pairs.push(["sslrootcert", env.PGSSLROOTCERT!]);
  if (options !== "") pairs.push(["options", options]);
  if (typeof target.target_session_attrs === "string" && target.target_session_attrs !== "") pairs.push(["target_session_attrs", target.target_session_attrs]);
  // runSplinter moves the password to PGPASSWORD and refuses an argv that still carries it.
  if (typeof target.pass === "string" && target.pass !== "") pairs.push(["password", target.pass]);
  return pairs.map(([name, value]) => `${name}=${conninfoValue(value)}`).join(" ");
}

// True when `out` carries the check's confirmation line for this run before any line the parser reads as
// a lint row, counted or not.
function confirmedBeforeLints(out: string, confirmation: string): boolean {
  for (const line of out.split("\n")) {
    if (line === confirmation) return true;
    const { rows, unparsedRows } = parseSplinterPipeText(line);
    if (rows.length > 0 || unparsedRows > 0) return false;
  }
  return false;
}

// GitLab #2207 — libpq reads its connection defaults from the environment, and some of them send the
// session elsewhere or reshape it: PGHOSTADDR, PGHOST and PGPORT pick the server; PGSERVICE, PGSERVICEFILE
// and PGSYSCONFDIR name a service file that can; PGDATABASE, PGUSER and PGOPTIONS change who signs in to
// what; PGPASSFILE names where a password comes from. The scan's postgres.js session ignores most of them,
// so psql could sign in to another server and present the client's password there during authentication,
// before the session check runs (MEASURED by !326's security review, 326-S1-1: a listener on [::1]
// requesting cleartext auth received the password under PGHOSTADDR=::1). Every libpq variable starts
// with PG, so every PG-prefixed variable is dropped, including any a later libpq adds. Two are set:
// PGPASSWORD, from the connection string, and PGPASSFILE, at a path under /dev/null, which no account can
// create, so libpq finds no password file: postgres.js never reads ~/.pgpass, so a session that signed in
// without a password needs none, and the child does not hand a stored password to any server (340-S1-1).
// MEASURED 2026-11-25 (psql 18.4): PGPASSFILE=/dev/null itself prints "password file is not a plain file"
// on every run; a path under it is skipped silently. PSQLRC goes too (GitLab #1991).
const NO_PASSFILE = "/dev/null/harvey-no-pgpass";
function psqlChildEnv(env: NodeJS.ProcessEnv, password: string | undefined): NodeJS.ProcessEnv {
  const child: NodeJS.ProcessEnv = { ...Object.fromEntries(Object.entries(env).filter(([name]) => !name.startsWith("PG") && name !== "PSQLRC")), PGPASSFILE: NO_PASSFILE };
  return password !== undefined ? { ...child, PGPASSWORD: password } : child;
}

export function runSplinter(connectionString: string, session: SplinterSession): AdvisorsResponse {
  // #1297 — the connection string is the CLIENT's, so its password is a real credential of the
  // database being audited. libpq reads it from PGPASSWORD, keeping it out of the world-readable argv.
  const { conninfo, password, extractedPasswords = [] } = splitPgPassword(connectionString);
  // GitLab #1991: -X skips the operator's ~/.psqlrc and the system psqlrc, which would otherwise run
  // inside the session opened to the client's database (a `\pset` reshapes the output parsed below,
  // a statement or `\!` runs). PSQLRC is dropped too, so no inherited setting names a startup file.
  // GitLab #1997: `-f -` runs the session check from stdin first, in the same session as splinter.sql.
  // Its nonce is hex from randomUUID and goes to stdin only, never to argv.
  const nonce = randomUUID().replaceAll("-", "");
  const expected = ["-v", `harvey_server_started=${session.serverStarted}`, "-v", `harvey_database=${session.database}`, "-v", `harvey_role=${session.role}`];
  // GitLab #2208: -1 runs both files as one transaction, read-only from its BEGIN.
  // GitLab #2231: -w, so a server that asks for a password the string does not carry gets none; without it psql
  // prompts, and with no terminal reads the prompt's answer from stdin, which holds the session check.
  const argv = [conninfo, "-X", "-w", "-1", "-v", "ON_ERROR_STOP=1", ...expected, "-t", "-A", "-F", FIELD_SEP, "-f", "-", "-f", SPLINTER_SQL_PATH];
  assertNoSecretInArgv("runSplinter", argv, extractedPasswords);
  // GitLab #2264 item 1: a session that must use TLS, against a server with TLS turned off, is refused by libpq ("server
  // does not support SSL, but SSL was required", MEASURED 2026-11-26 on the calibration stack), which read as a generic
  // failure. Since GitLab #2261 the scan's own session is refused first when it does not get that TLS (SB-SESSION-TLS-00),
  // so this guards a session that read the server's ssl setting as off while the child asks for TLS. The pass is not
  // started, and the cause is named.
  const sslmode = /(?:^| )sslmode='([a-z-]+)'/.exec(conninfo)?.[1];
  // 365-R1-1: libpq ignores sslmode on a Unix socket, where a server never offers TLS, so there the child connects.
  const overSocket = (/(?:^| )host='([^']*)'/.exec(conninfo)?.[1] ?? "").startsWith("/");
  if (!overSocket && session.serverSsl === "off" && sslmode !== undefined && SSLMODES.indexOf(sslmode) >= SSLMODES.indexOf("require")) {
    return { lints: [], failure: `the Advisor pass did not start because its PostgreSQL client session must use TLS (sslmode ${sslmode}, from the PGSSLMODE environment variable on the operator machine) and the database server has TLS turned off, so the client would refuse to connect`, failureCause: "tls-unavailable" };
  }
  try {
    const out = execFileSync("psql", argv, {
      encoding: "utf8",
      input: sessionGuardSql(nonce),
      env: psqlChildEnv(process.env, password),
      maxBuffer: 1024 * 1024 * 64,
    });
    if (!confirmedBeforeLints(out, `${SESSION_CONFIRMED} ${nonce}`)) {
      return { lints: [], failure: "the Advisor pass refused its result because the PostgreSQL client exited 0 without the session check's confirmation for this run before the lint rows, so the check is not shown to have run", failureCause: "session-unproven" };
    }
    return parseSplinterOutput(out);
  } catch (err) {
    const e = err as { code?: string; status?: number | null; signal?: string | null; stderr?: unknown };
    if (e.code === "ENOENT") return { lints: [], failure: "psql not found on PATH", failureCause: "operator-environment" };
    // A psql that is on PATH but not executable is the same operator-machine class (GitLab #1610).
    if (e.code === "EACCES") return { lints: [], failure: "psql found on PATH but not executable", failureCause: "operator-environment" };
    const unconfirmed = e.status === 3 && typeof e.stderr === "string" ? new RegExp(`${SESSION_UNCONFIRMED}: ([^\\n]*)`).exec(e.stderr)?.[1] : undefined;
    if (unconfirmed !== undefined) {
      return { lints: [], failure: `the Advisor pass refused to run because its own database session did not match the read-only session the scan verified: ${unconfirmed}`, failureCause: "session-unconfirmed" };
    }
    const unprovenBuckets = e.status === 3 && typeof e.stderr === "string" ? new RegExp(`${BUCKETS_UNPROVEN}: ([^\\n]*)`).exec(e.stderr)?.[1] : undefined;
    if (unprovenBuckets !== undefined) {
      return { lints: [], failure: `the Advisor pass refused to run because storage.buckets, which its lint query reads, is not shown to run no code from the audited database: ${unprovenBuckets}`, failureCause: "storage-buckets-unproven" };
    }
    // GitLab #2229: row_security is off for the pass, and PostgreSQL refuses a read the scanning role would make through RLS.
    const filtered = e.status === 3 && typeof e.stderr === "string" ? /ERROR: {2}query would be affected by row-level security policy for table "([^"\n]*)"/.exec(e.stderr)?.[1] : undefined;
    if (filtered !== undefined) {
      return { lints: [], failure: `the Advisor pass stopped at table "${filtered}", which the scanning role reads through row-level security: the pass runs with row-level security off, so that no policy code from the audited database runs inside it, and PostgreSQL refuses that read for a role without the BYPASSRLS attribute`, failureCause: "row-security" };
    }
    const how = e.signal ? `killed by signal ${e.signal}` : `exited with code ${e.status ?? "unknown"}`;
    // Never parse the caught stdout as the advisor set — under ON_ERROR_STOP a non-zero exit means
    // the lint query did not run to completion, and #1755's own measurement shows a fully-failed
    // run's stdout reads as a legitimate-looking empty result, not an obviously-truncated one.
    return { lints: [], failure: `psql run did not complete (${how})` };
  }
}

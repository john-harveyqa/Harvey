// Static extraction of the structures the M1 detect-deeper classifiers (definer-classifier.ts,
// grant-classifier.ts) and the PII data-map (tools/pii-classify.mjs) need, read directly out of
// a client's `supabase/migrations/*.sql` text instead of a live DB connection (src/cli/detect-
// deeper.ts's normal path). Built for the dry-run harness (src/cli/dry-run.ts, issue #34): when
// there's no live Postgres to introspect, this is how far static migration SQL alone can get you.
//
// Deliberately NOT a general SQL parser — it matches the column/table/function declaration shapes
// Supabase migrations actually use (see the type keyword list and regexes below). A migration
// using an unusual formatting style (multi-statement lines, exotic types) will under-extract
// rather than mis-extract; every regex here is anchored to avoid false structural matches.
//
// One real gap this file can't paper over: GRANT/REVOKE and role membership aren't always present
// in an app's own migrations (Supabase's default anon/authenticated grants are often applied by
// the platform/CLI's own system migrations, not the app's). Callers must treat exposedTo/grants
// derived here as an explicit assumption, not a verified fact — see dry-run.ts's usage.

// Strip line comments while preserving quoted identifiers, string values and line positions.
function stripLineComments(sql: string): string {
  let quote: '\'' | '"' | undefined;
  let out = "";
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i]!;
    if (quote) {
      out += c;
      if (c === quote) {
        if (sql[i + 1] === quote) out += sql[++i];
        else quote = undefined;
      }
    } else if (c === "'" || c === '"') {
      quote = c; out += c;
    } else if (c === "-" && sql[i + 1] === "-") {
      while (i < sql.length && sql[i] !== "\n") { out += " "; i++; }
      if (i < sql.length) out += "\n";
    } else out += c;
  }
  return out;
}

interface ParsedColumn {
  table_name: string;
  column_name: string;
  data_type?: string;
}

interface ParsedDefinerFunction {
  schema: string;
  name: string;
  argNames: string[];
  /** The parameters as declared, without their defaults: what tells two overloads apart. Never printed. */
  declared: string;
  /** 1-based line of the declaration. */
  line: number;
  /** The body with `--` runs blanked, position for position: the text a check judges. */
  body: string;
  /** The same stretch of the file as written, for the step that redacts what is printed. */
  source: string;
}

interface ParsedRlsTable {
  schema: string;
  table: string;
  rlsEnabled: boolean;
  hasPolicy: boolean;
}

// #375: inet/cidr/citext/bytea/geography/geometry matter to the M10 PII feed specifically — an
// `ip_address inet` or `email citext` column that never reaches classifyColumn is an invisible
// PII column, not an under-extraction. geography/geometry are PostGIS; bytea sometimes holds
// encrypted PII blobs. Same failure shape as #307 (SERIAL).
const SQL_TYPES = [
  "uuid", "text", "timestamptz", "timestamp", "integer", "bigint", "boolean",
  "numeric", "jsonb", "json", "date", "smallint", "varchar", "real", "double precision",
  "serial", "bigserial", "smallserial",
  "inet", "cidr", "citext", "bytea", "geography", "geometry",
];
const SQL_TYPE_SET = new Set(SQL_TYPES);

// #299: Prisma-generated migrations (prisma/migrations/**/migration.sql) double-quote every
// identifier ("Account", "userId") — Postgres's standard quoting, which makes them case-sensitive
// and lets them contain characters a bare \w+ can't. IDENT matches either shape: group 1 is a
// quoted identifier's raw (still-escaped) text, group 2 is a bare one. identText below is what
// resolves a capture pair to the real name — never read group 1 or 2 directly.
const IDENT = `(?:"((?:[^"]|"")*)"|([a-zA-Z_][a-zA-Z0-9_$]*))`;
// A double `""` inside a quoted identifier is Postgres's escape for a literal `"` (SQL standard,
// same rule as '' inside a string literal) — unescape it, and never touch case: quoted identifiers
// are case-sensitive by design, unlike bare ones which Postgres folds to lowercase itself.
function identText(quoted: string | undefined, bare: string | undefined): string {
  return quoted !== undefined ? quoted.replace(/""/g, '"') : bare!.toLowerCase();
}

const COLUMN_LINE = new RegExp(`^\\s*${IDENT}\\s+(${SQL_TYPES.join("|")})\\b`, "i");
const CREATE_TABLE = new RegExp(
  `create table\\s+(?:if not exists\\s+)?(?:${IDENT}\\.)?${IDENT}\\s*\\(([\\s\\S]*?)\\n\\s*\\);`,
  "gi",
);

// `parseColumns` is the historical union view used to prove the base CREATE TABLE parser. Production
// seed derivation uses `parseLiveColumns`, because the union includes columns from a table definition
// that a later DROP + re-CREATE removed (#643) and can therefore generate an invalid INSERT column.
//
// REASON: parseColumns is test-only by design as the base CREATE TABLE union view; production two-tenant seeding calls parseLiveColumns so dropped and re-created table definitions cannot contribute stale columns to an INSERT.
// KIND: empirical
// PROVENANCE: MEASURED 2026-08-11 (#1547) — `git grep -n parseColumns -- src` names only this definition, parser tests, and explanatory comments, while src/pentest/two-tenant-seed.ts imports parseLiveColumns; the falsifier was exercised as committed (1), with a temporary production import (0), and with this file absent (127).
// FALSIFIER: test -f src/migration-sql-parse.ts || exit 127; o=$(pnpm test-only-exports --list 2>&1); case "$o" in *"test-only-exports gate (#1307)"*) ;; *) exit 127;; esac; case "$o" in *"    export src/migration-sql-parse.ts:parseColumns"*) exit 1;; *) exit 0;; esac
// TOUCHES: src/migration-sql-parse.ts src/pentest/two-tenant-seed.ts
export function parseColumns(sql: string): ParsedColumn[] {
  sql = stripLineComments(sql);
  const out: ParsedColumn[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    const body = m[5]!;
    for (const line of body.split("\n")) {
      const cm = COLUMN_LINE.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]), data_type: cm[3]!.toLowerCase() });
    }
  }
  return out;
}

// Columns declared as an ARRAY (`<type>[]`, `varchar(n)[]`, or `<type> ARRAY`). The two-tenant seed
// must seed these with an array literal (`'{}'`), not the scalar placeholder a base-type match would
// pick — a scalar aborts the INSERT with "malformed array literal" (#641). `COLUMN_LINE` records only
// the base type, so array-ness is a separate signal.
const ARRAY_COLUMN = new RegExp(`^\\s*${IDENT}\\s+(?:${SQL_TYPES.join("|")})(?:\\s*\\([^)]*\\))?\\s*(?:\\[\\s*\\]|\\barray\\b)`, "i");

export function parseArrayColumns(sql: string): { table_name: string; column_name: string }[] {
  sql = stripLineComments(sql);
  const out: { table_name: string; column_name: string }[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    for (const line of m[5]!.split("\n")) {
      const cm = ARRAY_COLUMN.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]) });
    }
  }
  return out;
}

export function parseTableNames(sql: string): { schema: string; table: string }[] {
  return [...stripLineComments(sql).matchAll(CREATE_TABLE)].map((m) => ({
    schema: m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public",
    table: identText(m[3], m[4]),
  }));
}

const DROP_TABLE = new RegExp(`\\bdrop\\s+table\\s+(?:if\\s+exists\\s+)?(?:${IDENT}\\.)?${IDENT}`, "gi");
const DROP_TABLE_STATEMENT = /\bdrop\s+table\s+(?:if\s+exists\s+)?([^;]+)(?:;|$)/gi;
const ALTER_TABLE_RENAME = new RegExp(`\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:${IDENT}\\s*\\.\\s*)?${IDENT}\\s+rename\\s+to\\s+${IDENT}`, "gi");
const ALTER_TABLE_SET_SCHEMA = new RegExp(`\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:${IDENT}\\s*\\.\\s*)?${IDENT}\\s+set\\s+schema\\s+${IDENT}`, "gi");

function qualifiedIdentity(text: string): { schema: string; table: string } | undefined {
  const match = new RegExp(`^\\s*(?:${IDENT}\\s*\\.\\s*)?${IDENT}\\s*$`, "i").exec(text);
  if (!match) return undefined;
  return { schema: match[1] !== undefined || match[2] !== undefined ? identText(match[1], match[2]) : "public", table: identText(match[3], match[4]) };
}

function commaSeparatedIdentities(text: string): { schema: string; table: string }[] {
  const parts: string[] = [];
  let start = 0; let quoted = false;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '"') {
      if (quoted && text[i + 1] === '"') i++;
      else quoted = !quoted;
    } else if (text[i] === "," && !quoted) { parts.push(text.slice(start, i)); start = i + 1; }
  }
  parts.push(text.slice(start));
  return parts.map((part) => qualifiedIdentity(part.trim().replace(/\s+(?:cascade|restrict)\s*$/i, ""))).filter((value): value is { schema: string; table: string } => value !== undefined);
}

// Drift's unmanaged-table direction needs the identity even when a column body is unreadable.
const CREATE_TABLE_NAME = new RegExp(`\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?(?:${IDENT}\\s*\\.\\s*)?${IDENT}`, "gi");
const RLS_TOGGLE = new RegExp(`\\balter\\s+table\\s+(?:only\\s+)?(?:${IDENT}\\s*\\.\\s*)?${IDENT}\\s+(enable|disable)\\s+row\\s+level\\s+security`, "gi");

function tableIdentity(m: RegExpMatchArray): { schema: string; table: string } {
  return { schema: m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public", table: identText(m[3], m[4]) };
}

export function parseMentionedTableNames(sql: string): { schema: string; table: string }[] {
  return [...stripLineComments(sql).matchAll(CREATE_TABLE_NAME)].map(tableIdentity);
}

export function parseRlsToggles(sql: string): { schema: string; table: string; enabled: boolean }[] {
  return [...stripLineComments(sql).matchAll(RLS_TOGGLE)].map(m => ({ ...tableIdentity(m), enabled: m[5]!.toLowerCase() === "enable" }));
}


// Tables that still EXIST at the end of the migration history: created and not subsequently dropped.
// The two-tenant seed must not INSERT into a table a later migration DROPped (ATC drops pending_rag_sync
// after creating it, #640) — that aborts the whole seed under `psql -v ON_ERROR_STOP=1`. Order-aware,
// not "any DROP excludes": a DROP followed by a re-CREATE leaves the table live (ATC drops+recreates
// email_log). Migrations are concatenated in filename order = chronological, so the LAST create/drop
// event per table wins.
export function parseLiveTableNames(sql: string): { schema: string; table: string }[] {
  sql = stripLineComments(sql);
  type Event = { pos: number; schema: string; table: string; op: "create" } | { pos: number; schema: string; table: string; op: "drop" } | { pos: number; schema: string; table: string; op: "rename"; next: string } | { pos: number; schema: string; table: string; op: "schema"; next: string };
  const events: Event[] = [];
  const ident = (m: RegExpMatchArray) => ({
    schema: m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public",
    table: identText(m[3], m[4]),
  });
  for (const m of sql.matchAll(CREATE_TABLE_NAME)) events.push({ pos: m.index!, ...ident(m), op: "create" });
  for (const m of sql.matchAll(DROP_TABLE_STATEMENT)) for (const identity of commaSeparatedIdentities(m[1]!)) events.push({ pos: m.index!, ...identity, op: "drop" });
  for (const m of sql.matchAll(ALTER_TABLE_RENAME)) events.push({ pos: m.index!, ...ident(m), op: "rename", next: identText(m[5], m[6]) });
  for (const m of sql.matchAll(ALTER_TABLE_SET_SCHEMA)) events.push({ pos: m.index!, ...ident(m), op: "schema", next: identText(m[5], m[6]) });
  events.sort((a, b) => a.pos - b.pos);
  const live = new Map<string, { schema: string; table: string }>();
  const key = (schema: string, table: string) => JSON.stringify([schema, table]);
  for (const e of events) {
    const old = key(e.schema, e.table);
    if (e.op === "drop") live.delete(old);
    else if (e.op === "create") live.set(old, { schema: e.schema, table: e.table });
    else if (live.has(old)) {
      live.delete(old);
      const moved = e.op === "rename" ? { schema: e.schema, table: e.next } : { schema: e.next, table: e.table };
      live.set(key(moved.schema, moved.table), moved);
    }
  }
  return [...live.values()];
}

// Final RLS state shares the table lifecycle. A toggle attached to a table that is later dropped
// must not survive a same-name re-CREATE, and renames/schema moves carry the state with the table.
export function parseLiveRlsEnabled(sql: string): { schema: string; table: string }[] {
  sql = stripLineComments(sql);
  type Event = { pos: number; op: "create"; schema: string; table: string; ifNotExists: boolean }
    | { pos: number; op: "drop"; schema: string; table: string }
    | { pos: number; op: "toggle"; schema: string; table: string; enabled: boolean }
    | { pos: number; op: "rename" | "schema"; schema: string; table: string; next: string };
  const events: Event[] = [];
  for (const m of sql.matchAll(CREATE_TABLE_NAME)) events.push({ pos: m.index!, op: "create", ...tableIdentity(m), ifNotExists: /if\s+not\s+exists/i.test(m[0]) });
  for (const m of sql.matchAll(DROP_TABLE_STATEMENT)) for (const identity of commaSeparatedIdentities(m[1]!)) events.push({ pos: m.index!, op: "drop", ...identity });
  for (const m of sql.matchAll(RLS_TOGGLE)) events.push({ pos: m.index!, op: "toggle", ...tableIdentity(m), enabled: m[5]!.toLowerCase() === "enable" });
  for (const m of sql.matchAll(ALTER_TABLE_RENAME)) events.push({ pos: m.index!, op: "rename", ...tableIdentity(m), next: identText(m[5], m[6]) });
  for (const m of sql.matchAll(ALTER_TABLE_SET_SCHEMA)) events.push({ pos: m.index!, op: "schema", ...tableIdentity(m), next: identText(m[5], m[6]) });
  events.sort((a, b) => a.pos - b.pos);
  const key = (schema: string, table: string) => JSON.stringify([schema, table]);
  const live = new Map<string, { schema: string; table: string; enabled: boolean }>();
  for (const event of events) {
    const old = key(event.schema, event.table);
    if (event.op === "drop") live.delete(old);
    else if (event.op === "create") {
      if (!(event.ifNotExists && live.has(old))) live.set(old, { schema: event.schema, table: event.table, enabled: false });
    }
    else if (event.op === "toggle") live.set(old, { schema: event.schema, table: event.table, enabled: event.enabled! });
    else if (live.has(old)) {
      const state = live.get(old)!; live.delete(old);
      if (event.op === "rename") state.table = event.next; else state.schema = event.next;
      live.set(key(state.schema, state.table), state);
    }
  }
  return [...live.values()].filter((state) => state.enabled).map(({ schema, table }) => ({ schema, table }));
}

// Columns of each live table's EFFECTIVE definition — the CREATE TABLE currently in force at the end
// of the migration history, not the union of every CREATE for that name. When a table is DROPped and
// re-CREATEd with a different shape (ATC email_log gains to_email/from_email and LOSES recipient_email,
// #643), parseColumns' union would carry stale columns from the dead definition, and the seed would
// name a column that no longer exists. Resolved by event order: a plain CREATE after a DROP replaces
// the definition; a `CREATE ... IF NOT EXISTS` on an already-live table is a no-op (keeps the first).
export function parseLiveColumns(sql: string): ParsedColumn[] {
  sql = stripLineComments(sql);
  const events: { pos: number; key: string; table: string; body?: string; ifNotExists?: boolean; op: "create" | "drop" }[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    events.push({
      pos: m.index!,
      key: `${m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public"}.${identText(m[3], m[4])}`.toLowerCase(),
      table: identText(m[3], m[4]),
      body: m[5]!,
      ifNotExists: /create\s+table\s+if\s+not\s+exists/i.test(m[0]),
      op: "create",
    });
  }
  for (const m of sql.matchAll(DROP_TABLE)) {
    events.push({ pos: m.index!, key: `${m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public"}.${identText(m[3], m[4])}`.toLowerCase(), table: identText(m[3], m[4]), op: "drop" });
  }
  events.sort((a, b) => a.pos - b.pos);
  const live = new Map<string, { table: string; body: string }>();
  for (const e of events) {
    if (e.op === "drop") live.delete(e.key);
    else if (!(e.ifNotExists && live.has(e.key))) live.set(e.key, { table: e.table, body: e.body! });
  }
  const out: ParsedColumn[] = [];
  for (const { table, body } of live.values()) {
    for (const line of body.split("\n")) {
      const cm = COLUMN_LINE.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]), data_type: cm[3]!.toLowerCase() });
    }
  }
  return out;
}

// Columns that FK to auth.users — the seed must fill these with a REAL auth user id (an id the
// live pipeline created via the admin API), not a random uuid: they're the profile/membership
// link an RLS `current_tenant_id()`-style resolver reads, and a random uuid both violates the FK
// at apply time and leaves the resolver unable to map the seeded JWT to a tenant. `references
// auth.users` on the same column line is how a Supabase migration declares this link.
const AUTH_USER_REF = new RegExp(`^\\s*${IDENT}\\s+\\w+[\\s\\S]*?references\\s+"?auth"?\\."?users"?`, "i");

export function parseAuthUserRefs(sql: string): { table_name: string; column_name: string }[] {
  sql = stripLineComments(sql);
  const out: { table_name: string; column_name: string }[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    for (const line of m[5]!.split("\n")) {
      const cm = AUTH_USER_REF.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]) });
    }
  }
  return out;
}

// Columns that carry a DEFAULT — the seed can (and should) OMIT these and let Postgres fill them,
// which is what lets a generic seed survive a `CHECK (plan IN (...))` on a defaulted enum column, a
// `UNIQUE ... DEFAULT gen_random_bytes()` token, etc.: the default value is by construction a legal
// one, whereas a generic placeholder is not. `\bdefault\b` on the column's own declaration line.
const COLUMN_DEFAULT = new RegExp(`^\\s*${IDENT}\\s+(?:${SQL_TYPES.join("|")})\\b[\\s\\S]*?\\bdefault\\b`, "i");

export function parseColumnDefaults(sql: string): { table_name: string; column_name: string }[] {
  sql = stripLineComments(sql);
  const out: { table_name: string; column_name: string }[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    for (const line of m[5]!.split("\n")) {
      const cm = COLUMN_DEFAULT.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]) });
    }
  }
  return out;
}

// Columns constrained by a CHECK, and the enum-like allow-list of literal values that satisfies it.
// The two-tenant seed uses these to pick a LEGAL value for a NOT-NULL column with no default (a
// generic placeholder like 'harvey-seed-a' would violate the CHECK and fail the INSERT — #547).
//
// `values` is the derived allow-list, or `null` when we located a CHECK on the column but could NOT
// derive a literal allow-list from it (a regex/comparison/expression check like `qty > 0` or `slug ~
// '…'`) — the seed treats `null` as a fail-loud limitation to disclose, never a value it can pick.
//
// Three CHECK shapes yield an allow-list: `col IN ('a','b',…)`, `col = 'x'`, and the same guarded by
// `col IS NULL OR …` (the IN/eq sub-expression still derives). All three are matched whether the
// CHECK is written inline on the column line, as a table-level constraint, OR added later via
// `ALTER TABLE … ADD CONSTRAINT/ADD COLUMN … CHECK (…)` — the last is the shape that drifts onto a
// column after its table is created (ATC's tenants_onboarding_stage_check, #622), which a
// CREATE-TABLE-only scan misses. Values are returned unquoted ('' collapsed to a single quote).
const STRING_LITERAL = /'((?:[^']|'')*)'/g;
const CHECK_AT = /\bcheck\s*\(/gi;
const IN_ALLOWLIST = new RegExp(`${IDENT}\\s+in\\s*\\(([^)]*)\\)`, "i");
const EQ_LITERAL = new RegExp(`${IDENT}\\s*=\\s*'((?:[^']|'')*)'`, "i");
// `alter table [only] [schema.]table` — the target a later CHECK attaches to.
const ALTER_TABLE = new RegExp(`\\balter\\s+table\\s+(?:only\\s+)?(?:${IDENT}\\.)?${IDENT}`, "gi");

interface CheckConstraint { table_name: string; column_name: string; values: string[] | null }

// Derive {column, allow-list} from a single CHECK expression's inner text: an `IN (…)` list wins,
// else a `= 'literal'` equality. Returns null when neither shape is present (an un-derivable check).
function deriveCheckAllowList(body: string): { column: string; values: string[] } | null {
  const inM = IN_ALLOWLIST.exec(body);
  if (inM) {
    const values = [...inM[3]!.matchAll(STRING_LITERAL)].map((v) => v[1]!.replace(/''/g, "'"));
    if (values.length) return { column: identText(inM[1], inM[2]), values };
  }
  const eqM = EQ_LITERAL.exec(body);
  if (eqM) return { column: identText(eqM[1], eqM[2]), values: [eqM[3]!.replace(/''/g, "'")] };
  return null;
}

// Collect every CHECK in `text` (a CREATE TABLE body or an ALTER TABLE statement) attributed to
// `table`. Derivable checks record their allow-list; an un-derivable check is recorded with a null
// allow-list ONLY when it sits on a column-definition line we can attribute it to (the common inline
// case) — an un-attributable table-level expression check is left to the seed's apply-time fail-loud.
function collectChecks(text: string, table: string, out: CheckConstraint[]): void {
  CHECK_AT.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CHECK_AT.exec(text))) {
    const open = text.indexOf("(", m.index);
    const body = readBalanced(text, open);
    if (body === null) continue;
    const derived = deriveCheckAllowList(body);
    if (derived) {
      out.push({ table_name: table, column_name: derived.column, values: derived.values });
      continue;
    }
    const lineStart = text.lastIndexOf("\n", m.index) + 1;
    const cm = COLUMN_LINE.exec(text.slice(lineStart, m.index));
    if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]), values: null });
  }
}

export function parseCheckConstraints(sql: string): CheckConstraint[] {
  sql = stripLineComments(sql);
  const out: CheckConstraint[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    collectChecks(m[5]!, identText(m[3], m[4]), out);
  }
  for (const am of sql.matchAll(ALTER_TABLE)) {
    const stmt = statementText(sql, am.index) ?? sql.slice(am.index);
    collectChecks(stmt, identText(am[3], am[4]), out);
  }
  return out;
}

// The derivable subset: enum-like allow-lists the seed can pick a legal value from (#547). This is
// a test-facing projection of the full parser. Production uses `parseCheckConstraints`, because its
// `values: null` rows are the fail-loud signal for a CHECK with no derivable legal value;
// consuming only this subset would silently omit those constraints.
//
// REASON: parseCheckInConstraints is test-only by design as the derivable subset of parseCheckConstraints; production seeding needs the full result including values-null rows so a non-derivable CHECK is disclosed instead of silently omitted.
// KIND: empirical
// PROVENANCE: MEASURED 2026-08-11 (#1547) — `git grep -n parseCheckInConstraints -- src` names only this definition and migration-sql-parse.test.ts, while src/pentest/two-tenant-seed.ts imports parseCheckConstraints and handles its null rows; the falsifier was exercised as committed (1), with a temporary production import (0), and with this file absent (127).
// FALSIFIER: test -f src/migration-sql-parse.ts || exit 127; o=$(pnpm test-only-exports --list 2>&1); case "$o" in *"test-only-exports gate (#1307)"*) ;; *) exit 127;; esac; case "$o" in *"    export src/migration-sql-parse.ts:parseCheckInConstraints"*) exit 1;; *) exit 0;; esac
// TOUCHES: src/migration-sql-parse.ts src/pentest/two-tenant-seed.ts
export function parseCheckInConstraints(sql: string): { table_name: string; column_name: string; values: string[] }[] {
  return parseCheckConstraints(sql)
    .filter((c): c is { table_name: string; column_name: string; values: string[] } => c.values !== null);
}

// Single-column PRIMARY KEY / UNIQUE columns — the arbiters an idempotent seed can target with
// `INSERT ... ON CONFLICT (col)`. Matches an inline `primary key`/`unique` on the column's own line
// and a table-level `primary key (col)` / `unique (col)` (including a named `constraint … unique
// (col)`). Multi-column keys are intentionally skipped: they are not a single-column ON CONFLICT
// arbiter. Used by the two-tenant seed to seed an auth.users-linked table (profiles) idempotently,
// so a `handle_new_user`-style signup trigger that already inserted the row doesn't dup-key (#598).
const INLINE_PK_UNIQUE = new RegExp(`^\\s*${IDENT}\\s+(?:${SQL_TYPES.join("|")})\\b[\\s\\S]*?\\b(?:primary\\s+key|unique)\\b`, "i");
const TABLE_PK_UNIQUE = new RegExp(`\\b(?:primary\\s+key|unique)\\s*\\(\\s*${IDENT}\\s*\\)`, "gi");

export function parseUniqueColumns(sql: string): { table_name: string; column_name: string }[] {
  sql = stripLineComments(sql);
  const out: { table_name: string; column_name: string }[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    const body = m[5]!;
    for (const line of body.split("\n")) {
      const cm = INLINE_PK_UNIQUE.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]) });
    }
    for (const cm of body.matchAll(TABLE_PK_UNIQUE)) {
      out.push({ table_name: table, column_name: identText(cm[1], cm[2]) });
    }
  }
  return out;
}

// Generic foreign-key columns and the parent table they REFERENCE, so the two-tenant seed can fill a
// FK with a value that resolves instead of a dangling `gen_random_uuid()` that aborts the INSERT
// (ATC `tenants.tier_id` → `tier_definitions`, #630). Covers the inline column-level `<col> <type> …
// REFERENCES [schema.]<table>[(col)]` shape, the table-level `FOREIGN KEY (col) REFERENCES
// [schema.]<table>` shape, and either added later via `ALTER TABLE … ADD [CONSTRAINT …] FOREIGN KEY`.
// `auth.users` refs are still emitted here but the seed resolves those via parseAuthUserRefs (a real
// created user id), so callers filter them out. The referenced COLUMN is not captured — the seed
// references the parent's own row identity, which for a Supabase table is its `id`.
interface ForeignKey { table_name: string; column_name: string; ref_schema: string; ref_table: string }

// A column-declaration line that ends in a REFERENCES — group 1/2 the column ident, 3/4 the optional
// ref schema, 5/6 the ref table. Guarded (in the loop) against a table-level `foreign key (…)` /
// `constraint … references` line, which starts with a keyword, not a column+type.
const INLINE_FK = new RegExp(`^\\s*${IDENT}\\s+\\w+[\\s\\S]*?\\breferences\\s+(?:${IDENT}\\.)?${IDENT}`, "i");
// `FOREIGN KEY (col) REFERENCES [schema.]table` — table-level or ALTER-added. Group 1/2 col, 3/4 ref
// schema, 5/6 ref table.
const TABLE_FK = new RegExp(`foreign\\s+key\\s*\\(\\s*${IDENT}\\s*\\)\\s*references\\s+(?:${IDENT}\\.)?${IDENT}`, "gi");
const CONSTRAINT_LEAD = /^\s*(?:foreign|constraint|primary|unique|check|references|exclude)\b/i;

export function parseForeignKeys(sql: string): ForeignKey[] {
  sql = stripLineComments(sql);
  const out: ForeignKey[] = [];
  const push = (table: string, m: RegExpExecArray | RegExpMatchArray, colA: number): void => {
    out.push({
      table_name: table,
      column_name: identText(m[colA], m[colA + 1]),
      ref_schema: m[colA + 2] !== undefined || m[colA + 3] !== undefined ? identText(m[colA + 2], m[colA + 3]) : "public",
      ref_table: identText(m[colA + 4], m[colA + 5]),
    });
  };
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    const body = m[5]!;
    for (const line of body.split("\n")) {
      if (CONSTRAINT_LEAD.test(line)) continue; // table-level constraint line — handled by TABLE_FK below
      const cm = INLINE_FK.exec(line);
      if (cm) push(table, cm, 1);
    }
    for (const cm of body.matchAll(TABLE_FK)) push(table, cm, 1);
  }
  for (const am of sql.matchAll(ALTER_TABLE)) {
    const table = identText(am[3], am[4]);
    const stmt = statementText(sql, am.index) ?? sql.slice(am.index);
    for (const cm of stmt.matchAll(TABLE_FK)) push(table, cm, 1);
  }
  return out;
}

// Columns declared NOT NULL inline on their own declaration line. The seed needs this so a generic FK
// it cannot resolve is handled correctly: a NULLABLE FK is simply OMITTED (left NULL), but a NOT NULL
// FK cannot be — it needs a real parent row (#630). A column absent from this set is nullable
// (Postgres's default), which is exactly the signal the seed reads.
const NOT_NULL_LINE = new RegExp(`^\\s*${IDENT}\\s+(?:${SQL_TYPES.join("|")})\\b[\\s\\S]*?\\bnot\\s+null\\b`, "i");

export function parseNotNullColumns(sql: string): { table_name: string; column_name: string }[] {
  sql = stripLineComments(sql);
  const out: { table_name: string; column_name: string }[] = [];
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    for (const line of m[5]!.split("\n")) {
      const cm = NOT_NULL_LINE.exec(line);
      if (cm) out.push({ table_name: table, column_name: identText(cm[1], cm[2]) });
    }
  }
  return out;
}

// Columns removed later via `ALTER TABLE [only] [schema.]table … DROP COLUMN [IF EXISTS] <col>` (one
// ALTER may drop several columns in a comma-separated clause list). The two-tenant seed must not name
// a dropped column — it no longer exists in the final schema and aborts the seed (ATC drops
// quotes.cruise_line and 10 others, #642). Column-level analog of parseLiveTableNames. Group 1/2 col.
const DROP_COLUMN = new RegExp(`\\bdrop\\s+column\\s+(?:if\\s+exists\\s+)?${IDENT}`, "gi");

export function parseDroppedColumns(sql: string): { table_name: string; column_name: string }[] {
  sql = stripLineComments(sql);
  const out: { table_name: string; column_name: string }[] = [];
  for (const am of sql.matchAll(ALTER_TABLE)) {
    const table = identText(am[3], am[4]);
    const stmt = statementText(sql, am.index) ?? sql.slice(am.index);
    for (const dm of stmt.matchAll(DROP_COLUMN)) out.push({ table_name: table, column_name: identText(dm[1], dm[2]) });
  }
  return out;
}

// #851/#854: a column-definition line whose TYPE token is NOT one of SQL_TYPES — a Postgres enum, a
// user-defined/composite type, char/money/xml, or an array of one. `parseColumns` extracts only
// recognized-type columns, so these used to vanish before classification (silent omission — the
// answer key never listed them). ANY_COLUMN_LINE captures the column ident (1/2) and its type name
// (3 = double-quoted, as Prisma-generated SQL writes custom types; 4 = bare) so the M10 classifier
// can still classify by NAME and DISCLOSE them, rather than drop them.
const ANY_COLUMN_LINE = new RegExp(`^\\s*${IDENT}\\s+(?:"([^"]+)"|(\\w+))`, "i");
// Second-word tokens that mean the line is NOT a `name type` column definition (a table-level
// clause or a modifier-led continuation) — guards the unknown-type branch against emitting a bogus
// column. The recognized-type branch is immune already: none of these is a SQL_TYPE.
const NON_TYPE_SECOND_WORD =
  /^(by|key|null|not|default|references|primary|foreign|unique|check|constraint|using|with|on|as|like|include|generated|collate|deferrable|initially|partition|inherits|tablespace)$/i;

interface ClassifiableColumns {
  columns: ParsedColumn[]; // recognized SQL type — full type-aware classification applies
  unknownType: ParsedColumn[]; // unrecognized type — NAME-only classification, surfaced as a gap
}

function extractColumnLine(line: string, table: string, out: ClassifiableColumns): void {
  if (CONSTRAINT_LEAD.test(line)) return; // table-level constraint, not a column
  const cm = COLUMN_LINE.exec(line);
  if (cm) {
    out.columns.push({ table_name: table, column_name: identText(cm[1], cm[2]), data_type: cm[3]!.toLowerCase() });
    return;
  }
  const am = ANY_COLUMN_LINE.exec(line);
  if (!am) return;
  const rawType = am[3] ?? am[4];
  if (!rawType || NON_TYPE_SECOND_WORD.test(rawType)) return;
  out.unknownType.push({ table_name: table, column_name: identText(am[1], am[2]), data_type: rawType.toLowerCase() });
}

// #852: columns added to an existing table by a later migration via `ALTER TABLE … ADD COLUMN`.
// `parseColumns` reads only CREATE TABLE bodies, so on a migrations-directory schema a PII column a
// follow-up migration adds (`ALTER TABLE users ADD COLUMN ssn text`) was invisible to M10. The
// `COLUMN` keyword is required — an under-extract guard so `ADD CONSTRAINT`/`ADD PRIMARY KEY` never
// read as a column. Group 1/2 the column ident, 3 a quoted type, 4 a bare one.
const ADD_COLUMN = new RegExp(`\\badd\\s+column\\s+(?:if\\s+not\\s+exists\\s+)?${IDENT}\\s+(?:"([^"]+)"|(\\w+))`, "gi");

function extractAddedColumns(sql: string, out: ClassifiableColumns): void {
  for (const am of sql.matchAll(ALTER_TABLE)) {
    const table = identText(am[3], am[4]);
    const stmt = statementText(sql, am.index!) ?? sql.slice(am.index!);
    for (const cm of stmt.matchAll(ADD_COLUMN)) {
      const rawType = cm[3] ?? cm[4];
      if (!rawType) continue;
      const col = { table_name: table, column_name: identText(cm[1], cm[2]), data_type: rawType.toLowerCase() };
      if (SQL_TYPE_SET.has(rawType.toLowerCase())) out.columns.push(col);
      else out.unknownType.push(col);
    }
  }
}

// The full set of columns M10 should classify from migration SQL: CREATE TABLE bodies (#250) PLUS
// `ALTER TABLE … ADD COLUMN` (#852), split by whether the declared type is recognized. A column a
// later migration DROPs is removed from both sets (it isn't in the live schema). `columns` and
// `unknownType` together are everything to classify; keeping them separate lets the caller disclose
// the NAME-only subset (the type-based signals — jsonb-container, boolean-flag — couldn't apply).
export function parseClassifiableColumns(sql: string): ClassifiableColumns {
  sql = stripLineComments(sql);
  const out: ClassifiableColumns = { columns: [], unknownType: [] };
  for (const m of sql.matchAll(CREATE_TABLE)) {
    const table = identText(m[3], m[4]);
    for (const line of m[5]!.split("\n")) extractColumnLine(line, table, out);
  }
  extractAddedColumns(sql, out);
  const dropped = new Set(parseDroppedColumns(sql).map((d) => `${d.table_name}.${d.column_name}`.toLowerCase()));
  const live = (c: ParsedColumn): boolean => !dropped.has(`${c.table_name}.${c.column_name}`.toLowerCase());
  return { columns: out.columns.filter(live), unknownType: out.unknownType.filter(live) };
}

const DEFINER_FUNCTION =
  /create\s+(?:or\s+replace\s+)?function\s+(?:(\w+)\.)?(\w+)\s*\(([^)]*)\)[\s\S]*?security\s+definer[\s\S]*?as\s+\$(\w*)\$([\s\S]*?)\$\4\$/gi;

// GitLab #3854: the parameter names go into a finding's id and location, so a default's text must never be read as one.
// The list is read by PostgreSQL's own token rules. A list that is not read cleanly to its closing bracket names nothing.
const UNREAD_PARAMETERS = "[…]";
const SQL_BLANK = /(?:[ \t\n\r\f\v]+|--[^\n\r]*)+/y;
const SQL_WORD = /[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*/y;
const SQL_NUMBER = /\.?[0-9][\w.]*/y;
const SQL_DOLLAR_TAG = /\$(?:[A-Za-z_\u0080-\uffff][A-Za-z0-9_\u0080-\uffff]*)?\$/y;
// A string goes on, under the same escape rule, where only blanks holding a line break (and line comments) part it from
// the next quote.
const SQL_STRING_CONTINUES = /[ \t\f\v]*(?:--[^\n\r]*)?[\n\r](?:[ \t\n\r\f\v]|--[^\n\r]*[\n\r])*'/y;
// The words that can stand right behind a string in an expression, and those that can follow a parameter list. Any other
// word there means a quote was opened or closed in the wrong place.
const AFTER_STRING = new Set("and as at between collate day desc else end escape for from hour ilike in is isnull like minute month not notnull operator or overlaps placing second similar then to uescape using when year".split(" "));
const AFTER_LIST = new Set("as called cost external immutable language leakproof not parallel returns rows security set stable strict support transform volatile window".split(" "));

type SqlToken = { kind: "word" | "name" | "string" | "number" | "sign"; text: string; end: number };

function matchAt(pattern: RegExp, text: string, at: number): string | undefined {
  pattern.lastIndex = at;
  return pattern.exec(text)?.[0];
}

// Where the string whose opening quote is just before `at` ends, or undefined when it does not.
function stringEnd(text: string, at: number, escapes: boolean): number | undefined {
  for (let i = at; i < text.length; i++) {
    if (escapes && text[i] === "\\") i++;
    else if (text[i] === "'") {
      if (text[i + 1] === "'") { i++; continue; }
      const gap = matchAt(SQL_STRING_CONTINUES, text, i + 1);
      if (gap === undefined) return i + 1;
      i += gap.length;
    }
  }
  return undefined;
}

// Past the blanks and comments at `at`, or undefined when a block comment does not end.
function skipBlanks(text: string, at: number): number | undefined {
  for (;;) {
    at += matchAt(SQL_BLANK, text, at)?.length ?? 0;
    if (!text.startsWith("/*", at)) return at;
    let depth = 0;
    do {
      if (at >= text.length) return undefined;
      if (text.startsWith("/*", at)) { depth++; at += 2; }
      else if (text.startsWith("*/", at)) { depth--; at += 2; }
      else at++;
    } while (depth > 0);
  }
}

// The token at `at`, or undefined for a character no parameter list holds and for a quote that does not close.
function sqlTokenAt(text: string, at: number): SqlToken | undefined {
  const token = (kind: SqlToken["kind"], end: number | undefined): SqlToken | undefined => (end === undefined ? undefined : { kind, text: text.slice(at, end), end });
  const quotedName = (from: number): number | undefined => {
    for (let i = from; i < text.length; i++) {
      if (text[i] !== '"') continue;
      if (text[i + 1] !== '"') return i + 1;
      i++;
    }
    return undefined;
  };
  const word = matchAt(SQL_WORD, text, at);
  if (word !== undefined) {
    // A dollar quote run into the word before it is part of that word, and its text is then not quoted.
    if (/\$\w*\$/.test(word)) return undefined;
    const end = at + word.length;
    if (/^u$/i.test(word) && text[end] === "&" && text[end + 1] === '"') return token("name", quotedName(end + 2));
    if (/^u$/i.test(word) && text[end] === "&" && text[end + 1] === "'") return token("string", stringEnd(text, end + 2, false));
    if (/^[ebxn]$/i.test(word) && text[end] === "'") return token("string", stringEnd(text, end + 1, /^e$/i.test(word)));
    return token("word", end);
  }
  const number = matchAt(SQL_NUMBER, text, at);
  if (number !== undefined) return token("number", at + number.length);
  if (text[at] === "'") return token("string", stringEnd(text, at + 1, false));
  if (text[at] === '"') return token("name", quotedName(at + 1));
  const tag = matchAt(SQL_DOLLAR_TAG, text, at);
  if (tag !== undefined) {
    const close = text.indexOf(tag, at + tag.length);
    return token("string", close < 0 ? undefined : close + tag.length);
  }
  return /[-()[\],.:+*/<>=~!@#%^&|`?]/.test(text[at] ?? "") ? token("sign", at + 1) : undefined;
}

// A parameter's leading identifier (or, for an unnamed one, its type name) from the tokens before its default.
function parameterName(head: readonly SqlToken[]): string | undefined {
  const isName = (token: SqlToken | undefined): boolean => token?.kind === "word" || token?.kind === "name";
  if (!isName(head[0])) return undefined;
  let name = head[0]!.text;
  let i = 1;
  for (; head[i]?.text === "." && isName(head[i + 1]); i += 2) name += `.${head[i + 1]!.text}`;
  while (head[i]?.text === "[") {
    const bound = head[i + 1]?.kind === "number" ? head[i + 1]!.text : "";
    name += `[${bound}]`;
    i += bound ? 3 : 2;
  }
  return name;
}

interface ParameterList { names: string[]; declared: string }

// The list `text` starts inside of, or undefined when any part of it is not read cleanly. Each character is read once.
function readParameterList(text: string): ParameterList | undefined {
  const heads: SqlToken[][] = [[]];
  const open: string[] = [];
  let inDefault = false;
  let closed = false;
  let last: SqlToken | undefined;
  for (let at = skipBlanks(text, 0); at !== undefined; at = skipBlanks(text, last!.end)) {
    const token = sqlTokenAt(text, at);
    if (!token) return undefined;
    const word = token.kind === "word" ? token.text.toLowerCase() : undefined;
    if (closed) {
      if (word === undefined || !AFTER_LIST.has(word)) return undefined;
      const names = heads.map(parameterName);
      const declared = heads.map((head) => head.map((t) => (t.kind === "word" ? t.text.toLowerCase() : t.text)).join(" ")).join(", ");
      return names.every((name) => name !== undefined) ? { names, declared } : undefined;
    }
    if (last?.kind === "string" && token.kind !== "sign" && (word === undefined || !AFTER_STRING.has(word))) return undefined;
    last = token;
    const sign = token.kind === "sign" ? token.text : undefined;
    if (sign === ")" && open.length === 0) {
      closed = true;
      if (heads.length === 1 && heads[0]!.length === 0 && !inDefault) heads.pop();
      continue;
    }
    if (sign === "(" || sign === "[") open.push(sign === "(" ? ")" : "]");
    else if ((sign === ")" || sign === "]") && open.pop() !== sign) return undefined;
    if (open.length === 0 && sign === ",") { heads.push([]); inDefault = false; }
    else if (open.length === 0 && !inDefault && (word === "default" || sign === "=")) inDefault = true;
    else if (!inDefault) {
      if (token.kind === "string" || (sign !== undefined && !"()[],.%".includes(sign))) return undefined;
      heads[heads.length - 1]!.push(token);
    }
  }
  return undefined;
}

type Quoting = "code" | "string" | undefined;

// How the file has written the declaration at `at`, judged from the text before it: "code" as it stands, or "string"
// inside one plain quoted string, where its quotes are doubled. Undefined when that is not told: a comment, another kind
// of quote, a second level of quoting, a quote left open. Ask in rising order; the file is then read once.
function quotingReader(sql: string): (at: number) => Quoting {
  let i = 0;
  // The dollar-quoted blocks the cursor has stepped into: a DO block's statements are read as SQL.
  const blocks: { close: number; tag: string }[] = [];
  // The token an earlier position asked for lies in, and what to answer for a position inside it.
  let held: { end: number; ask: (at: number) => Quoting } = { end: 0, ask: () => undefined };
  const lost = (): Quoting => { held = { end: Infinity, ask: () => undefined }; return undefined; };
  // Inside a plain string the statements are read again with its quotes undone: one level only when they stand as code there.
  const inString = (open: number, end: number): ((at: number) => Quoting) => {
    const content = sql.slice(open + 1, end - 1);
    const within = quotingReader(content.replaceAll("''", "'"));
    let pair = content.indexOf("''");
    let pairs = 0;
    return (at) => {
      const upTo = at - open - 1;
      for (; pair >= 0 && pair < upTo; pair = content.indexOf("''", pair + 2)) pairs++;
      return within(upTo - pairs) === "code" ? "string" : undefined;
    };
  };
  return (at) => {
    for (;;) {
      const block = blocks.at(-1);
      if (block && block.close <= at) {
        blocks.pop();
        i = block.close + block.tag.length;
        held = { end: 0, ask: () => undefined };
        continue;
      }
      if (at < held.end) return held.ask(at);
      const next = skipBlanks(sql, i);
      if (next === undefined) return lost();
      i = next;
      if (i >= at) return i === at ? "code" : undefined;
      const token = sqlTokenAt(sql, i);
      if (!token) {
        const word = matchAt(SQL_WORD, sql, i);
        if (word !== undefined && /\$\w*\$/.test(word)) i += word.length;
        else if (word !== undefined || sql[i] === "'" || sql[i] === '"' || matchAt(SQL_DOLLAR_TAG, sql, i) !== undefined) return lost();
        else i++;
        continue;
      }
      const tag = token.kind === "string" ? matchAt(SQL_DOLLAR_TAG, sql, i) : undefined;
      if (tag !== undefined && at < token.end) {
        blocks.push({ close: token.end - tag.length, tag });
        i += tag.length;
        continue;
      }
      if (at < token.end) held = { end: token.end, ask: token.kind === "string" && sql[i] === "'" ? inString(i, token.end) : () => undefined };
      i = token.end;
    }
  };
}

// The parameter list `text` starts inside of, read the one way the file has written it (GitLab #3854): never by trying
// the other reading when the first fails, which takes a default's own text for code.
function parseParameterList(text: string, quoting: () => Quoting): ParameterList | undefined {
  // Without a doubled quote both readings are the same text.
  if (!text.includes("''")) return readParameterList(text);
  const written = quoting();
  if (written === "code") return readParameterList(text);
  if (written !== "string" || (text.match(/'+/g) ?? []).some((run) => run.length % 2 === 1)) return undefined;
  return readParameterList(text.replaceAll("''", "'"));
}

export function parseDefinerFunctions(sql: string): ParsedDefinerFunction[] {
  let line = 1;
  let counted = 0;
  const quotingAt = quotingReader(sql);
  // stripLineComments keeps every position, so a match in its output addresses the file's own text.
  return [...stripLineComments(sql).matchAll(DEFINER_FUNCTION)].map((m) => {
    const body = m[5]!;
    const bodyEnd = m.index + m[0].length - `$${m[4]!}$`.length;
    const bodyStart = bodyEnd - body.length;
    const at = m.index + m[0].search(/function/i);
    line += sql.slice(counted, at).split("\n").length - 1;
    counted = at;
    const list = parseParameterList(sql.slice(m.index + m[0].indexOf("(") + 1, bodyStart), () => quotingAt(m.index));
    return {
      schema: m[1] ?? "public",
      name: m[2]!,
      argNames: list?.names ?? [UNREAD_PARAMETERS],
      declared: list?.declared ?? `not read, at ${at}`,
      line,
      body,
      source: sql.slice(bodyStart, bodyEnd),
    };
  });
}

const CREATE_POLICY = new RegExp(`\\bcreate\\s+policy\\s+${IDENT}\\s+on\\s+(?:${IDENT}\\s*\\.\\s*)?${IDENT}`, "gi");
// `drop policy [if exists] <name> on [schema.]<table>` — the statement a later migration uses to
// remove (or, paired with a fresh CREATE POLICY of the same name, replace) an earlier policy (#937).
const DROP_POLICY = new RegExp(`\\bdrop\\s+policy\\s+(?:if\\s+exists\\s+)?${IDENT}\\s+on\\s+(?:${IDENT}\\s*\\.\\s*)?${IDENT}`, "gi");
const ALTER_POLICY_RENAME = new RegExp(`\\balter\\s+policy\\s+${IDENT}\\s+on\\s+(?:${IDENT}\\s*\\.\\s*)?${IDENT}\\s+rename\\s+to\\s+${IDENT}`, "gi");

// A policy parsed out of migration SQL, shaped to feed rls-policy-review.ts's reviewPolicy()
// unchanged — that reviewer takes a policy struct and doesn't care whether the clauses came from
// live pg_policies or from this text. `cmd` defaults to ALL, matching Postgres when `FOR` is
// omitted. A null clause means genuinely absent (no USING / no WITH CHECK), which is itself a
// signal the reviewer reads — never "we failed to read it". That case is `UnparsedPolicy`.
interface ParsedPolicy {
  schema: string;
  table: string;
  name: string;
  cmd: string;
  qual: string | null;
  withCheck: string | null;
  // The `TO <role>[, …]` grantees, lower-cased and unquoted. Postgres applies a policy to PUBLIC
  // when the clause is omitted, so an absent TO parses as ["public"] — the permissive default, not
  // an empty set. #1182 reads this to tell a storage.objects policy open to anon from one that only
  // reaches authenticated callers.
  roles: string[];
}

// A `create policy` we located but could not extract clauses from — an unbalanced/unterminated
// statement, or a formatting shape these regexes don't cover. Surfaced rather than dropped: a
// failed parse and a clean policy look identical from the outside, and silently reporting
// "nothing suspicious" about a policy we never actually read is exactly the coverage failure the
// fail-loud principle exists to prevent (CLAUDE.md).
interface UnparsedPolicy {
  schema: string;
  table: string;
  name: string;
  reason: string;
}

interface ParsedPolicySet {
  policies: ParsedPolicy[];
  unparsed: UnparsedPolicy[];
}

// Reads a parenthesised expression starting at `open` (the index of its "("), tracking nesting
// and single-quoted literals so a subquery, an EXISTS join, or a string containing ")" doesn't
// truncate it. Returns the inner text, or null if the parens never balance.
function readBalanced(sql: string, open: number): string | null {
  let depth = 0;
  let quote: string | undefined;
  for (let i = open; i < sql.length; i++) {
    const c = sql[i];
    if (quote) {
      if (c === quote) {
        if (sql[i + 1] === quote) i++;
        else quote = undefined;
      }
      continue;
    }
    if (c === "'" || c === '"') quote = c;
    else if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return sql.slice(open + 1, i).trim();
    }
  }
  return null;
}

// The statement text from `start` to its terminating ";" at paren depth 0 (a ";" inside a
// function body or literal doesn't end it). Returns null if unterminated.
function statementText(sql: string, start: number): string | null {
  let depth = 0;
  let quote: string | undefined;
  let dollar: string | undefined;
  let commentDepth = 0;
  for (let i = start; i < sql.length; i++) {
    const c = sql[i];
    if (commentDepth) {
      if (sql.startsWith("/*", i)) { commentDepth++; i++; }
      else if (sql.startsWith("*/", i)) { commentDepth--; i++; }
      continue;
    }
    if (dollar) {
      if (sql.startsWith(dollar, i)) { i += dollar.length - 1; dollar = undefined; }
      continue;
    }
    if (quote) {
      if (c === quote) {
        if (sql[i + 1] === quote) i++;
        else quote = undefined;
      }
      continue;
    }
    if (sql.startsWith("/*", i)) { commentDepth++; i++; continue; }
    if (sql.startsWith("--", i)) { while (i < sql.length && sql[i] !== "\n") i++; continue; }
    if (c === "$") {
      const tag = /^\$(?:[a-zA-Z_][a-zA-Z0-9_]*)?\$/.exec(sql.slice(i))?.[0];
      if (tag) { dollar = tag; i += tag.length - 1; continue; }
    }
    if (c === "'" || c === '"') quote = c;
    else if (c === "(") depth++;
    else if (c === ")") { if (--depth < 0) return null; }
    else if (c === ";" && depth === 0) return sql.slice(start, i);
  }
  return null;
}

/** Structural bounds for the supported static identity reader, not PostgreSQL syntax validation. */
export function schemaSqlParseFailures(sql: string): { line: number; reason: string }[] {
  const clean = stripLineComments(sql);
  const failures: { line: number; reason: string }[] = [];
  let offset = 0;
  while (offset < clean.length) {
    const tail = clean.slice(offset);
    if (!tail.replace(/\/\*[\s\S]*?\*\//g, "").trim()) break;
    const line = clean.slice(0, offset).split("\n").length;
    const statement = statementText(clean, offset);
    if (statement === null) {
      failures.push({ line, reason: "Unterminated statement, quote, comment or unbalanced parentheses; static schema identity parsing is unresolved." });
      break;
    }
    const header = statement.replace(/\/\*[\s\S]*?\*\//g, " ").trim();
    if (/^create\s+(?:unlogged\s+|temporary\s+|temp\s+)?table\b/i.test(header)) {
      const match = new RegExp(`^${CREATE_TABLE_NAME.source}`, "i").exec(header);
      if (!match || !/^\s*\(/.test(header.slice(match[0].length))) failures.push({ line, reason: "CREATE TABLE is outside the supported named parenthesized declaration shape; its structure was not established." });
    }
    if (/^create\s+policy\b/i.test(header)) {
      const parsed = parsePolicies(`${header};`);
      if (!parsed.policies.length || parsed.unparsed.length) failures.push({ line, reason: parsed.unparsed[0]?.reason ?? "CREATE POLICY is outside the supported identity/clause shape." });
    }
    if (/^(?:do|execute)\b/i.test(header)) failures.push({ line, reason: "Procedural or dynamic SQL may change schema state; the static lifecycle reader does not execute it." });
    offset += statement.length + 1;
  }
  return failures;
}

const FOR_CMD = /\bfor\s+(all|select|insert|update|delete)\b/i;
const USING_AT = /\busing\s*\(/i;
const WITH_CHECK_AT = /\bwith\s+check\s*\(/i;
// `TO role[, role…]`, which Postgres's grammar places after FOR and before USING/WITH CHECK. Read
// only from that header span so a `to` inside a USING expression (a cast, a column named `to_…`)
// cannot be mistaken for the grantee list.
const TO_ROLES = /\bto\s+([a-z0-9_"\s,]+?)\s*(?:\busing\b|\bwith\s+check\b|$)/i;

function policyRoles(stmt: string): string[] {
  const header = stmt.slice(0, Math.min(...[USING_AT, WITH_CHECK_AT].map((re) => re.exec(stmt)?.index ?? stmt.length)));
  const m = TO_ROLES.exec(header);
  if (!m) return ["public"];
  return m[1]!.split(",").map((r) => r.replace(/"/g, "").trim().toLowerCase()).filter(Boolean);
}

function clauseAt(stmt: string, marker: RegExp): { value: string | null; failed: boolean } {
  const m = marker.exec(stmt);
  if (!m) return { value: null, failed: false };
  const open = stmt.indexOf("(", m.index);
  const body = readBalanced(stmt, open);
  return body === null ? { value: null, failed: true } : { value: body, failed: false };
}

// Extracts every `create policy` in the migration set with its USING / WITH CHECK bodies intact,
// so the connected-tier semantic reviewer (rls-policy-review.ts) can run against source alone.
export function parsePolicies(sql: string): ParsedPolicySet {
  const clean = stripLineComments(sql);
  const policies: ParsedPolicy[] = [];
  const unparsed: UnparsedPolicy[] = [];

  for (const m of clean.matchAll(CREATE_POLICY)) {
    const name = identText(m[1], m[2]);
    const schema = m[3] !== undefined || m[4] !== undefined ? identText(m[3], m[4]) : "public";
    const table = identText(m[5], m[6]);
    const stmt = statementText(clean, m.index);
    if (stmt === null) {
      unparsed.push({ schema, table, name, reason: "statement has no terminating ';' — could not read its clauses" });
      continue;
    }
    const qual = clauseAt(stmt, USING_AT);
    const withCheck = clauseAt(stmt, WITH_CHECK_AT);
    if (qual.failed || withCheck.failed) {
      unparsed.push({ schema, table, name, reason: `unbalanced parentheses in the ${qual.failed ? "USING" : "WITH CHECK"} clause — could not read it` });
      continue;
    }
    policies.push({
      schema,
      table,
      name,
      cmd: (FOR_CMD.exec(stmt)?.[1] ?? "ALL").toUpperCase(),
      qual: qual.value,
      withCheck: withCheck.value,
      roles: policyRoles(stmt),
    });
  }

  return { policies, unparsed };
}

// The policies LIVE at the end of migration history, with `drop policy` / re-create tracked in
// statement order (#937). parsePolicies reads a single file's text cumulatively: a broken policy
// dropped or replaced by a LATER migration is still returned, so a correctly-fixed schema looks
// byte-identical to the still-broken one it replaced. This reduces the whole set — each `create
// policy` defines (or redefines) a policy identity `schema.table.name`, each `drop policy` removes
// it, and the LAST event per identity in file-then-position order wins. Callers that judge the
// final schema (the static RLS review, the initplan lint) must use this, not per-file parsePolicies.
//
// Ordering is position-aware within a file too, so the common `drop policy X; create policy X (fixed)`
// pair in one migration resolves to the fixed create, not to an empty result. Unparsed creates go
// through the same lifecycle — an unreadable policy a later migration drops is not reported either.
interface LivePolicy extends ParsedPolicy {
  file: string;
  line: number;
}
interface LiveUnparsedPolicy extends UnparsedPolicy {
  file: string;
  line: number;
}
interface LivePolicySet {
  policies: LivePolicy[];
  unparsed: LiveUnparsedPolicy[];
}

export function parseLivePolicies(migrations: { file: string; sql: string }[]): LivePolicySet {
  const key = (schema: string, table: string, name: string): string => JSON.stringify([schema, table, name]);
  interface CreateRec { schema: string; table: string; name: string; file: string; line: number; parsed?: ParsedPolicy; unparsed?: UnparsedPolicy }
  type Event = { seq: number; op: "create"; k: string; rec: CreateRec }
    | { seq: number; op: "drop"; k: string }
    | { seq: number; op: "rename-policy"; schema: string; table: string; name: string; next: string }
    | { seq: number; op: "drop-table"; schema: string; table: string }
    | { seq: number; op: "rename-table" | "set-schema"; schema: string; table: string; next: string };
  const events: Event[] = [];
  let seq = 0;

  for (const { file, sql } of migrations) {
    const clean = stripLineComments(sql);

    type Local = { pos: number; op: "create"; schema: string; table: string; name: string }
      | { pos: number; op: "drop"; schema: string; table: string; name: string }
      | { pos: number; op: "rename-policy"; schema: string; table: string; name: string; next: string }
      | { pos: number; op: "drop-table"; schema: string; table: string }
      | { pos: number; op: "rename-table" | "set-schema"; schema: string; table: string; next: string };
    const local: Local[] = [];
    for (const m of clean.matchAll(CREATE_POLICY)) local.push({ pos: m.index!, op: "create", name: identText(m[1], m[2]), schema: m[3] !== undefined || m[4] !== undefined ? identText(m[3], m[4]) : "public", table: identText(m[5], m[6]) });
    for (const m of clean.matchAll(DROP_POLICY)) local.push({ pos: m.index!, op: "drop", name: identText(m[1], m[2]), schema: m[3] !== undefined || m[4] !== undefined ? identText(m[3], m[4]) : "public", table: identText(m[5], m[6]) });
    for (const m of clean.matchAll(ALTER_POLICY_RENAME)) local.push({ pos: m.index!, op: "rename-policy", name: identText(m[1], m[2]), schema: m[3] !== undefined || m[4] !== undefined ? identText(m[3], m[4]) : "public", table: identText(m[5], m[6]), next: identText(m[7], m[8]) });
    for (const m of clean.matchAll(DROP_TABLE_STATEMENT)) for (const identity of commaSeparatedIdentities(m[1]!)) local.push({ pos: m.index!, op: "drop-table", ...identity });
    for (const m of clean.matchAll(ALTER_TABLE_RENAME)) local.push({ pos: m.index!, op: "rename-table", schema: m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public", table: identText(m[3], m[4]), next: identText(m[5], m[6]) });
    for (const m of clean.matchAll(ALTER_TABLE_SET_SCHEMA)) local.push({ pos: m.index!, op: "set-schema", schema: m[1] !== undefined || m[2] !== undefined ? identText(m[1], m[2]) : "public", table: identText(m[3], m[4]), next: identText(m[5], m[6]) });
    local.sort((a, b) => a.pos - b.pos);

    for (const e of local) {
      if (e.op === "rename-policy") {
        events.push({ seq: seq++, ...e });
        continue;
      }
      if (!("name" in e)) { events.push({ seq: seq++, ...e }); continue; }
      const k = key(e.schema, e.table, e.name);
      if (e.op === "drop") {
        events.push({ seq: seq++, k, op: "drop" });
        continue;
      }
      const line = clean.slice(0, e.pos).split("\n").length;
      // Bind the body to this occurrence before a later rename can reuse its original name.
      const statement = statementText(clean, e.pos);
      const parsed = statement === null
        ? { policies: [], unparsed: [{ schema: e.schema, table: e.table, name: e.name, reason: "statement has no terminating ';' — could not read its clauses" }] }
        : parsePolicies(`${statement};`);
      events.push({ seq: seq++, k, op: "create", rec: { schema: e.schema, table: e.table, name: e.name, file, line, parsed: parsed.policies[0], unparsed: parsed.unparsed[0] } });
    }
  }

  const live = new Map<string, CreateRec>();
  for (const e of events) {
    if (e.op === "drop") live.delete(e.k);
    else if (e.op === "create") live.set(e.k, e.rec!);
    else if (e.op === "rename-policy") {
      const old = key(e.schema, e.table, e.name); const rec = live.get(old);
      if (rec) { live.delete(old); rec.name = e.next; if (rec.parsed) rec.parsed.name = e.next; if (rec.unparsed) rec.unparsed.name = e.next; live.set(key(e.schema, e.table, e.next), rec); }
    } else if (e.op === "drop-table") {
      for (const [k, rec] of live) if (rec.schema === e.schema && rec.table === e.table) live.delete(k);
    } else {
      for (const [k, rec] of [...live]) {
        if (rec.schema !== e.schema || rec.table !== e.table) continue;
        live.delete(k);
        if (e.op === "rename-table") rec.table = e.next; else rec.schema = e.next;
        if (rec.parsed) { rec.parsed.table = rec.table; rec.parsed.schema = rec.schema; }
        if (rec.unparsed) { rec.unparsed.table = rec.table; rec.unparsed.schema = rec.schema; }
        live.set(key(rec.schema, rec.table, rec.name), rec);
      }
    }
  }

  const out: LivePolicySet = { policies: [], unparsed: [] };
  for (const rec of live.values()) {
    if (rec.parsed) out.policies.push({ ...rec.parsed, file: rec.file, line: rec.line });
    else if (rec.unparsed) out.unparsed.push({ ...rec.unparsed, file: rec.file, line: rec.line });
  }
  return out;
}

// Combines every `create table` across the migration set with the RLS enable/policy
// statements to report, per table, whether RLS is on and whether it has >=1 policy.
// A table absent from CREATE_TABLE input (e.g. declared in a migration not passed in)
// won't appear — callers should pass the full concatenated migration set.
export function parseRlsState(schemaSql: string, rlsSql: string): ParsedRlsTable[] {
  const tables = parseTableNames(schemaSql);
  const cleanRlsSql = stripLineComments(rlsSql);
  const enabled = new Map(parseRlsToggles(cleanRlsSql).map(t => [JSON.stringify([t.schema, t.table]), t.enabled]));
  const policySet = parsePolicies(cleanRlsSql);
  const policied = new Set([...policySet.policies, ...policySet.unparsed].map(p => JSON.stringify([p.schema, p.table])));
  return tables.map(({ schema, table }) => ({
    schema,
    table,
    rlsEnabled: enabled.get(JSON.stringify([schema, table])) === true,
    hasPolicy: policied.has(JSON.stringify([schema, table])),
  }));
}

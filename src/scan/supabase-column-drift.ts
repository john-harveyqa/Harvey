// GitLab #1346 — connected-tier COLUMN drift: do the deployed columns, and whether each one accepts
// NULL, still match what the committed migrations end with? A sibling of the table / policy / RLS
// comparison in supabase-drift.ts, deliberately kept separate from it: a table can agree on identity
// and RLS while its columns do not, and "the table is there" must never be read as "its columns
// match" (the residual-scope row database-drift-deployed-column-shape exists to keep the two apart).
//
// TWO CONTRACTS, REPORTED SEPARATELY. Column IDENTITY (does a column of this name exist on each
// side) and column NULLABILITY (does each side mark it NOT NULL) each have their own findings and
// their own compared / unassessed population in SB-DRIFT-COLUMNS-00. A table whose identity the
// migrations establish but whose nullability they do not (`ADD PRIMARY KEY USING INDEX`, a dropped
// NOT NULL constraint by name) is compared for identity and disclosed for nullability, not dropped.
//
// DELIBERATELY NOT COMPARED — column TYPES, defaults, collations, generated expressions, CHECK /
// foreign-key / unique constraints, indexes, triggers and functions. Each needs canonicalisation
// before two sides can be diffed (`int` vs `integer` vs `int4`, `varchar(10)` vs `character
// varying(10)`, `serial` vs `integer DEFAULT nextval(...)`), and comparing raw text would report a
// matching column as drifted. They stay in residual-scope row database-drift-deployed-semantics.
//
// THE EXPECTATION IS A LIFECYCLE FOLD, NOT A UNION. Migrations are replayed in filename order:
// CREATE TABLE (inline NOT NULL / PRIMARY KEY / identity / serial), ADD / DROP / RENAME COLUMN,
// ALTER COLUMN SET / DROP NOT NULL, ADD PRIMARY KEY, DROP TABLE, re-CREATE, table rename and SET
// SCHEMA. Anything the fold does not read for a table — an unrecognised ALTER TABLE action, CREATE
// TABLE ... AS / LIKE / PARTITION OF / INHERITS, DDL inside a DO block — makes THAT table
// unassessed with the statement's file:line, and an unassessed table is never reported as agreeing.
//
// PRIMARY KEY DROP KEEPS NOT NULL. MEASURED 2026-10-31 on PostgreSQL 18.3 (PGlite 0.5.8) and 17.6
// (the Supabase postgres image): `ADD PRIMARY KEY (x)` then `DROP CONSTRAINT <pk>` leaves
// pg_attribute.attnotnull true on x. The fold models exactly that; supabase-column-drift.pg.test.ts
// replays it on a real engine so a server that behaved otherwise would fail the control.

import type { Finding } from "../findings.js";
import { mechanicalFinding } from "./common.js";
import type { MigrationFile } from "./supabase-drift.js";

export const COLUMN_DRIFT_SCOPE_ID = "SB-DRIFT-COLUMNS-00";

export interface DriftLiveColumn {
  schema: string;
  table: string;
  name: string;
  notNull: boolean;
}

// Per-schema outcome of the live column read, kept apart from the table/policy receipt so a failed
// column query leaves the table comparison intact and is disclosed on its own row.
export interface DriftColumnScope {
  schemas: { schema: string; status: "queried" | "unassessed"; reason?: string }[];
  queriesAttempted: number;
  queriesCompleted: number;
}

interface Unassessed { reason: string; at: string }

interface ExpectedColumn { notNull: boolean; at: string; history: string[] }

interface ExpectedTable {
  schema: string;
  table: string;
  at: string;
  columns: Map<string, ExpectedColumn>;
  identity?: Unassessed;
  nullability?: Unassessed;
}

interface ColumnExpectation {
  tables: Map<string, ExpectedTable>;
  // DDL text the fold saw but could not attribute to a table (e.g. `execute format('alter table %I ...')`).
  unattributed: string[];
}

// ---- tokenizer ------------------------------------------------------------------------------------

type Token = { kind: "word"; value: string } | { kind: "qident"; value: string } | { kind: "punct"; value: string } | { kind: "literal"; value: string };

interface Statement { tokens: Token[]; at: string }

const isIdentStart = (c: string | undefined): boolean => !!c && /[A-Za-z_\u0080-\uffff]/.test(c);
const isIdentChar = (c: string | undefined): boolean => !!c && /[A-Za-z0-9_$\u0080-\uffff]/.test(c);

// PostgreSQL stores an identifier in NAMEDATALEN-1 = 63 bytes, clipping a longer one at a character
// boundary (downcase_truncate_identifier / pg_mbcliplen), and folds only ASCII A-Z for an unquoted one
// in a UTF-8 database. The fold names identifiers the way pg_attribute does, or a long column reads as
// both missing and unmanaged.
const NAME_BYTES = 63;
function pgIdentifier(name: string): string {
  if (Buffer.byteLength(name, "utf8") <= NAME_BYTES) return name;
  let out = ""; let bytes = 0;
  for (const ch of name) {
    const size = Buffer.byteLength(ch, "utf8");
    if (bytes + size > NAME_BYTES) break;
    out += ch; bytes += size;
  }
  return out;
}
const foldBare = (raw: string): string => raw.replace(/[A-Z]/g, (c) => c.toLowerCase());

// One pass over a migration file: comments dropped, strings / quoted identifiers / dollar bodies kept
// opaque, statements split at top-level semicolons, each statement tagged with its first line.
function statements(file: string, sql: string): Statement[] {
  const out: Statement[] = [];
  let tokens: Token[] = [];
  let start = -1;
  let line = 1;
  let startLine = 1;
  const push = (token: Token, at: number) => {
    if (start < 0) { start = at; startLine = line; }
    tokens.push(token);
  };
  const flush = () => {
    if (tokens.length) out.push({ tokens, at: `${file}:${startLine}` });
    tokens = []; start = -1;
  };
  const advance = (from: number, to: number) => { for (let k = from; k < to; k++) if (sql[k] === "\n") line++; };
  let i = 0;
  while (i < sql.length) {
    const c = sql[i]!;
    if (c === "\n") { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === "-" && sql[i + 1] === "-") { while (i < sql.length && sql[i] !== "\n") i++; continue; }
    if (c === "/" && sql[i + 1] === "*") {
      let depth = 0; const from = i;
      do {
        if (sql[i] === "/" && sql[i + 1] === "*") { depth++; i += 2; }
        else if (sql[i] === "*" && sql[i + 1] === "/") { depth--; i += 2; }
        else i++;
      } while (depth > 0 && i < sql.length);
      advance(from, i); continue;
    }
    if (c === ";") { flush(); i++; continue; }
    if (c === '"') {
      let j = i + 1; let value = "";
      while (j < sql.length) {
        if (sql[j] === '"') { if (sql[j + 1] === '"') { value += '"'; j += 2; continue; } break; }
        value += sql[j]; j++;
      }
      push({ kind: "qident", value: pgIdentifier(value) }, i); advance(i, j + 1); i = j + 1; continue;
    }
    if (c === "'") {
      const escapes = /[eE]/.test(sql[i - 1] ?? "") && !isIdentChar(sql[i - 2]);
      let j = i + 1;
      while (j < sql.length) {
        if (escapes && sql[j] === "\\") { j += 2; continue; }
        if (sql[j] === "'") { if (sql[j + 1] === "'") { j += 2; continue; } break; }
        j++;
      }
      push({ kind: "literal", value: sql.slice(i + 1, j) }, i); advance(i, j + 1); i = j + 1; continue;
    }
    if (c === "$" && !isIdentChar(sql[i - 1])) {
      const tag = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (tag) {
        const close = sql.indexOf(tag[0], i + tag[0].length);
        const end = close < 0 ? sql.length : close + tag[0].length;
        push({ kind: "literal", value: sql.slice(i + tag[0].length, close < 0 ? sql.length : close) }, i); advance(i, end); i = end; continue;
      }
    }
    if (isIdentStart(c)) {
      let j = i + 1;
      while (isIdentChar(sql[j])) j++;
      const raw = sql.slice(i, j);
      // A word immediately followed by a quote is a string prefix (E'..', U&'..', B'..'): the quote is read next.
      push({ kind: "word", value: pgIdentifier(foldBare(raw)) }, i); i = j; continue;
    }
    if (/[0-9]/.test(c)) { let j = i + 1; while (/[0-9.eE]/.test(sql[j] ?? "")) j++; push({ kind: "literal", value: sql.slice(i, j) }, i); i = j; continue; }
    push({ kind: "punct", value: c }, i); i++;
  }
  flush();
  return out;
}

// ---- token helpers --------------------------------------------------------------------------------

const word = (t: Token | undefined, ...values: string[]): boolean => t?.kind === "word" && values.includes(t.value);
const isIdent = (t: Token | undefined): t is Extract<Token, { kind: "word" | "qident" }> => t?.kind === "word" || t?.kind === "qident";
const identValue = (t: Token): string => t.value;
const tkey = (schema: string, table: string): string => JSON.stringify([schema, table]);

// A [schema.]name at position i. Unqualified names resolve to public, the same search_path the
// table/policy fold in migration-sql-parse.ts assumes.
function qualifiedName(tokens: Token[], i: number): { schema: string; table: string; next: number } | undefined {
  const first = tokens[i];
  if (!isIdent(first)) return undefined;
  if (tokens[i + 1]?.kind === "punct" && tokens[i + 1]!.value === "." && isIdent(tokens[i + 2])) {
    return { schema: identValue(first), table: identValue(tokens[i + 2]!), next: i + 3 };
  }
  return { schema: "public", table: identValue(first), next: i + 1 };
}

// Split at depth-0 commas between [from, to); each part keeps its tokens.
function splitTopLevel(tokens: Token[], from: number, to: number): Token[][] {
  const parts: Token[][] = [];
  let depth = 0; let current: Token[] = [];
  for (let i = from; i < to; i++) {
    const t = tokens[i]!;
    if (t.kind === "punct" && t.value === "(") depth++;
    if (t.kind === "punct" && t.value === ")") depth--;
    if (depth === 0 && t.kind === "punct" && t.value === ",") { parts.push(current); current = []; continue; }
    current.push(t);
  }
  if (current.length) parts.push(current);
  return parts;
}

function matchingParen(tokens: Token[], open: number): number {
  let depth = 0;
  for (let i = open; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t.kind === "punct" && t.value === "(") depth++;
    if (t.kind === "punct" && t.value === ")" && --depth === 0) return i;
  }
  return -1;
}

// The depth-0 words of a column definition after its name, so a CHECK (x IS NOT NULL) or a DEFAULT
// expression can never read as the column's own NOT NULL.
function topLevelWords(tokens: Token[]): string[] {
  const out: string[] = [];
  let depth = 0;
  for (const t of tokens) {
    if (t.kind === "punct" && t.value === "(") depth++;
    else if (t.kind === "punct" && t.value === ")") depth--;
    else if (depth === 0 && t.kind === "word") out.push(t.value);
    else if (depth === 0) out.push("\u0000");
  }
  return out;
}

const hasSeq = (words: string[], ...seq: string[]): boolean => words.some((_, i) => seq.every((s, k) => words[i + k] === s));
const SERIAL = new Set(["serial", "bigserial", "smallserial", "serial2", "serial4", "serial8"]);
const TABLE_CONSTRAINT = new Set(["constraint", "primary", "unique", "check", "foreign", "exclude"]);

// NOT NULL for a column definition (name already consumed): explicit NOT NULL, inline PRIMARY KEY,
// an identity column, or a serial pseudo-type — the four shapes PostgreSQL marks attnotnull.
function columnNotNull(rest: Token[]): boolean {
  const words = topLevelWords(rest);
  return hasSeq(words, "not", "null") || hasSeq(words, "primary", "key") || (words.includes("generated") && words.includes("identity")) || SERIAL.has(words[0] ?? "");
}

function identList(tokens: Token[], open: number): string[] | undefined {
  const close = matchingParen(tokens, open);
  if (close < 0) return undefined;
  const names = splitTopLevel(tokens, open + 1, close).map(part => part.length === 1 && isIdent(part[0]) ? identValue(part[0]) : undefined);
  return names.every((n): n is string => n !== undefined) ? names : undefined;
}

// ---- the fold -------------------------------------------------------------------------------------

function expectedColumns(migrations: MigrationFile[]): ColumnExpectation {
  const tables = new Map<string, ExpectedTable>();
  const unattributed: string[] = [];
  const mark = (t: ExpectedTable, which: "identity" | "nullability" | "both", reason: string, at: string) => {
    if (which !== "nullability") t.identity ??= { reason, at };
    if (which !== "identity") t.nullability ??= { reason, at };
  };
  const unknownTable = (schema: string, table: string, reason: string, at: string): ExpectedTable => {
    const t: ExpectedTable = { schema, table, at, columns: new Map(), identity: { reason, at }, nullability: { reason, at } };
    tables.set(tkey(schema, table), t);
    return t;
  };

  for (const { file, sql } of migrations) {
    for (const stmt of statements(file, sql)) {
      const tk = stmt.tokens;
      if (word(tk[0], "create")) createTable(stmt);
      else if (word(tk[0], "alter") && word(tk[1], "table")) alterTable(stmt);
      else if (word(tk[0], "drop") && word(tk[1], "table")) {
        let i = 2;
        if (word(tk[i], "if") && word(tk[i + 1], "exists")) i += 2;
        for (const part of splitTopLevel(tk, i, tk.length)) {
          const name = qualifiedName(part, 0);
          if (name) tables.delete(tkey(name.schema, name.table));
        }
      } else if (word(tk[0], "do")) doBlock(stmt);
    }
  }
  return { tables, unattributed };

  function createTable(stmt: Statement): void {
    const tk = stmt.tokens;
    let i = 1;
    while (word(tk[i], "global", "local", "unlogged")) i++;
    if (word(tk[i], "temp", "temporary")) return;
    if (!word(tk[i], "table")) return;
    i++;
    let ifNotExists = false;
    if (word(tk[i], "if") && word(tk[i + 1], "not") && word(tk[i + 2], "exists")) { ifNotExists = true; i += 3; }
    const name = qualifiedName(tk, i);
    if (!name) return;
    const k = tkey(name.schema, name.table);
    if (ifNotExists && tables.has(k)) return;
    i = name.next;
    const open = tk[i];
    if (!(open?.kind === "punct" && open.value === "(")) {
      unknownTable(name.schema, name.table, `CREATE TABLE ${word(tk[i], "partition") ? "PARTITION OF" : word(tk[i], "of") ? "OF <type>" : word(tk[i], "as") ? "AS <query>" : "without a column list"} takes its columns from another object`, stmt.at);
      return;
    }
    const close = matchingParen(tk, i);
    const t: ExpectedTable = { schema: name.schema, table: name.table, at: stmt.at, columns: new Map() };
    tables.set(k, t);
    if (close < 0) { mark(t, "both", "CREATE TABLE column list is not closed", stmt.at); return; }
    if (tk.slice(close + 1).some(x => word(x, "inherits"))) mark(t, "both", "CREATE TABLE ... INHERITS adds the parent's columns", stmt.at);
    // Table constraints may precede the columns they name, so they are applied after every column.
    const constraints: Token[][] = [];
    for (const element of splitTopLevel(tk, i + 1, close)) {
      if (!element.length) continue;
      if (word(element[0], "like")) { mark(t, "both", "CREATE TABLE (LIKE ...) copies another table's columns", stmt.at); continue; }
      if (element[0]!.kind === "word" && TABLE_CONSTRAINT.has(element[0]!.value)) { constraints.push(element); continue; }
      if (!isIdent(element[0])) { mark(t, "both", "unreadable CREATE TABLE element", stmt.at); continue; }
      const column = identValue(element[0]);
      const rest = element.slice(1);
      t.columns.set(column, { notNull: columnNotNull(rest), at: stmt.at, history: [`created at ${stmt.at}`] });
    }
    for (const element of constraints) tableConstraint(t, element, 0, stmt);
  }

  // A table-level constraint at element[i]. Only PRIMARY KEY (and PG18's named NOT NULL) touch
  // nullability; every other constraint kind leaves both contracts unchanged.
  function tableConstraint(t: ExpectedTable, element: Token[], i: number, stmt: Statement): void {
    if (word(element[i], "constraint")) i += 2;
    if (word(element[i], "primary") && word(element[i + 1], "key")) {
      const open = element[i + 2];
      const cols = open?.kind === "punct" && open.value === "(" ? identList(element, i + 2) : undefined;
      if (!cols) { mark(t, "nullability", "PRIMARY KEY whose columns are not listed (USING INDEX or unreadable)", stmt.at); return; }
      for (const c of cols) {
        const col = t.columns.get(c);
        if (!col) { mark(t, "both", `PRIMARY KEY names column "${c}" the fold does not hold`, stmt.at); continue; }
        col.notNull = true; col.history.push(`NOT NULL via PRIMARY KEY at ${stmt.at}`);
      }
    } else if (word(element[i], "not") && word(element[i + 1], "null") && isIdent(element[i + 2])) {
      setNotNull(t, identValue(element[i + 2]!), true, stmt.at);
    }
  }

  function setNotNull(t: ExpectedTable, column: string, notNull: boolean, at: string): void {
    const col = t.columns.get(column);
    if (!col) { mark(t, "both", `${notNull ? "SET" : "DROP"} NOT NULL on column "${column}" the fold does not hold`, at); return; }
    col.notNull = notNull; col.history.push(`${notNull ? "SET" : "DROP"} NOT NULL at ${at}`);
  }

  function alterTable(stmt: Statement): void {
    const tk = stmt.tokens;
    let i = 2;
    if (word(tk[i], "all")) return;
    if (word(tk[i], "if") && word(tk[i + 1], "exists")) i += 2;
    if (word(tk[i], "only")) i++;
    const name = qualifiedName(tk, i);
    if (!name) return;
    i = name.next;
    if (tk[i]?.kind === "punct" && tk[i]!.value === "*") i++;
    let t = tables.get(tkey(name.schema, name.table));
    // ALTER on a table no parsed CREATE produced (auth.users, an extension table, an IF EXISTS no-op):
    // it is outside the expectation, and the table-level rows decide whether it is managed at all.
    if (!t) return;
    for (const action of splitTopLevel(tk, i, tk.length)) {
      if (!t) return;
      t = alterAction(t, action, stmt);
    }
  }

  // Returns the table identity after the action (a rename or SET SCHEMA moves it).
  function alterAction(t: ExpectedTable, a: Token[], stmt: Statement): ExpectedTable | undefined {
    const at = stmt.at;
    if (word(a[0], "add")) {
      let i = 1;
      const explicitColumn = word(a[i], "column");
      if (explicitColumn) i++;
      if (!explicitColumn && a[i]?.kind === "word" && TABLE_CONSTRAINT.has(a[i]!.value)) { tableConstraint(t, a, i, stmt); return t; }
      let ifNotExists = false;
      if (word(a[i], "if") && word(a[i + 1], "not") && word(a[i + 2], "exists")) { ifNotExists = true; i += 3; }
      if (!isIdent(a[i])) { mark(t, "both", "unreadable ADD COLUMN", at); return t; }
      const column = identValue(a[i]!);
      if (ifNotExists && t.columns.has(column)) return t;
      const rest = a.slice(i + 1);
      t.columns.set(column, { notNull: columnNotNull(rest), at, history: [`added at ${at}`] });
      return t;
    }
    if (word(a[0], "drop")) {
      let i = 1;
      if (word(a[i], "constraint")) {
        i++;
        if (word(a[i], "if") && word(a[i + 1], "exists")) i += 2;
        const name = isIdent(a[i]) ? identValue(a[i]!) : "";
        // MEASURED (header): dropping the primary key keeps attnotnull. A dropped constraint that
        // looks like a catalogued NOT NULL (PG18 `<table>_<col>_not_null`) is not modelled.
        if (/not_?null/i.test(name)) mark(t, "nullability", `DROP CONSTRAINT ${name} may remove a NOT NULL constraint`, at);
        return t;
      }
      if (word(a[i], "column")) i++;
      let ifExists = false;
      if (word(a[i], "if") && word(a[i + 1], "exists")) { ifExists = true; i += 2; }
      if (!isIdent(a[i])) { mark(t, "both", "unreadable DROP COLUMN", at); return t; }
      const column = identValue(a[i]!);
      if (!t.columns.delete(column) && !ifExists) mark(t, "both", `DROP COLUMN "${column}" the fold does not hold`, at);
      return t;
    }
    if (word(a[0], "alter")) {
      let i = 1;
      if (word(a[i], "constraint")) return t;
      if (word(a[i], "column")) i++;
      if (!isIdent(a[i])) { mark(t, "both", "unreadable ALTER COLUMN", at); return t; }
      const column = identValue(a[i]!);
      const words = topLevelWords(a.slice(i + 1));
      if (words[0] === "set" && words[1] === "not" && words[2] === "null") setNotNull(t, column, true, at);
      else if (words[0] === "drop" && words[1] === "not" && words[2] === "null") setNotNull(t, column, false, at);
      else if (!t.columns.has(column)) mark(t, "both", `ALTER COLUMN "${column}" the fold does not hold`, at);
      return t;
    }
    if (word(a[0], "rename")) {
      if (word(a[1], "to") && isIdent(a[2])) return move(t, t.schema, identValue(a[2]!));
      if (word(a[1], "constraint")) return t;
      const i = word(a[1], "column") ? 2 : 1;
      if (!isIdent(a[i]) || !word(a[i + 1], "to") || !isIdent(a[i + 2])) { mark(t, "both", "unreadable RENAME", at); return t; }
      const from = identValue(a[i]!); const to = identValue(a[i + 2]!);
      const col = t.columns.get(from);
      if (!col) { mark(t, "both", `RENAME COLUMN "${from}" the fold does not hold`, at); return t; }
      t.columns.delete(from);
      col.history.push(`renamed from "${from}" at ${at}`);
      t.columns.set(to, col);
      return t;
    }
    if (word(a[0], "set") && word(a[1], "schema") && isIdent(a[2])) return move(t, identValue(a[2]!), t.table);
    if (word(a[0], "attach") && word(a[1], "partition")) {
      const child = qualifiedName(a, 2);
      if (child) {
        const target = tables.get(tkey(child.schema, child.table)) ?? unknownTable(child.schema, child.table, "attached as a partition; its columns follow the parent", at);
        mark(target, "both", "attached as a partition; later parent ALTERs propagate to it", at);
      }
      return t;
    }
    if (word(a[0], "inherit", "of")) { mark(t, "both", `ALTER TABLE ... ${a[0]!.value.toUpperCase()} ties its columns to another object`, at); return t; }
    // Actions with no effect on column identity or nullability.
    if (word(a[0], "enable", "disable", "force", "no", "owner", "cluster", "replica", "validate", "reset", "detach", "set", "not")) return t;
    mark(t, "both", "unrecognised ALTER TABLE action", at);
    return t;
  }

  function move(t: ExpectedTable, schema: string, table: string): ExpectedTable {
    tables.delete(tkey(t.schema, t.table));
    const moved = { ...t, schema, table };
    tables.set(tkey(schema, table), moved);
    return moved;
  }

  // A DO block runs at migration time, usually conditionally (`if not exists (...) then alter table`)
  // or through EXECUTE. Its effect is not folded, so every table it names becomes unassessed, and
  // DDL text naming no readable table is counted as unattributed.
  function doBlock(stmt: Statement): void {
    const body = stmt.tokens.filter(t => t.kind === "literal").map(t => t.value).join("\n");
    const ddl = /\b(alter|create|drop)\s+table\s+(?:if\s+(?:not\s+)?exists\s+)?(?:only\s+)?/gi;
    for (const m of body.matchAll(ddl)) {
      const after = statements(stmt.at, body.slice(m.index + m[0].length))[0];
      const name = after ? qualifiedName(after.tokens, 0) : undefined;
      if (!name || !/^[A-Za-z_"]/.test(body.slice(m.index + m[0].length).trimStart())) { unattributed.push(stmt.at); continue; }
      const t = tables.get(tkey(name.schema, name.table)) ?? unknownTable(name.schema, name.table, "DDL inside a DO block is conditional or dynamic and is not folded", stmt.at);
      mark(t, "both", "DDL inside a DO block is conditional or dynamic and is not folded", stmt.at);
    }
  }
}

// ---- comparison -----------------------------------------------------------------------------------

const idPart = (name: string): string => name.replace(/[%.-]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const colId = (schema: string, table: string, column: string): string => `${idPart(schema)}.${idPart(table)}-${idPart(column)}`;

const FALSIFIER = "Re-run the connected scan with a role that has USAGE on every listed schema and with the listed statements rewritten as plain ALTER TABLE column actions; every table named here must move into the compared population.";

function columnScopeFinding(evidence: string, ran: boolean, unassessedUnits = 0): Finding {
  return mechanicalFinding({
    id: COLUMN_DRIFT_SCOPE_ID,
    title: ran ? "Prod-vs-migration column drift: what was compared" : "Prod-vs-migration column drift was NOT assessed on this run",
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage — prod-vs-migration column drift scope",
    // No comparison, or tables or schemas left unassessed, is a step or population not run; a full one states what the method does not see (GitLab#3042). A path with no .sql file is not read as an absent layer (see SB-DRIFT-00).
    coverageClass: ran && unassessedUnits === 0 ? "method-limit" : "core-not-run",
    location: "(supabase project schema)",
    evidence,
    // GitLab#3165: a full comparison is a method note, so its impact and fix name only what the method does not compare.
    impact: ran && unassessedUnits === 0
      ? "Every table in the compared schemas was compared for column identity and nullability. Column types, defaults, constraints, indexes, triggers and functions are not compared at all, so the absence of a column-drift finding for those means they were not compared, not that they match."
      : ran
      ? "A column that is absent, unmanaged or differently nullable on a table in the UNASSESSED population is not reported, and column types, defaults, constraints, indexes, triggers and functions are not compared at all. The absence of a column-drift finding for those means they were not compared, not that they match."
      : "The absence of column-drift findings in this report means the question was never asked — not that the deployed columns match the committed migrations.",
    fix: ran && unassessedUnits === 0
      ? "For the column properties this check does not compare, compare `supabase db dump` of the deployed project against a local `supabase db reset` rebuilt from the committed migrations."
      : ran
      ? "For unassessed tables, compare `supabase db dump` of the deployed project against a local `supabase db reset` rebuilt from the committed migrations."
      : "Re-run the connected Supabase pass with `--migrations <client repo>` and a role with catalog access to the compared schemas.",
    precisionTier: "high",
    bftb: { value: 1, ease: 4, safety: 5 },
  });
}

const COLUMN_NOT_ASSESSED_PREFIX = "No column comparison was made.";
/** Whether an SB-DRIFT-COLUMNS-00 row records a column comparison that ran. */
export function columnScopeCompared(row: { evidence?: string }): boolean {
  return typeof row.evidence === "string" && !row.evidence.startsWith(COLUMN_NOT_ASSESSED_PREFIX);
}
/** The exact compared / unassessed populations the scope row states, for the residual-scope inventory. */
export function columnScopePopulation(row: { evidence?: string }): { compared: number; unassessed: number } | undefined {
  const tables = /TABLES COMPARED FOR IDENTITY: (\d+)\. TABLES COMPARED FOR NULLABILITY: (\d+)\. UNASSESSED TABLES: (\d+) for identity, (\d+) for nullability/.exec(row.evidence ?? "");
  const schemas = /UNASSESSED SCHEMAS: (\d+)/.exec(row.evidence ?? "");
  if (!tables || !schemas) return undefined;
  // A table unassessed for only one contract is still unresolved; an unreadable schema is one more unit.
  return { compared: Number(tables[1]) + Number(tables[2]), unassessed: Math.max(Number(tables[3]), Number(tables[4])) + Number(schemas[1]) };
}

export function checkColumnDrift(
  liveColumns: DriftLiveColumn[],
  liveTables: { schema: string; name: string }[],
  migrations: MigrationFile[],
  notAssessedReason?: string,
  scope?: DriftColumnScope,
): Finding[] {
  if (migrations.length === 0 || notAssessedReason || !scope) {
    return [columnScopeFinding(`${COLUMN_NOT_ASSESSED_PREFIX} ${notAssessedReason ?? (migrations.length === 0 ? "No committed migration files were found at the path supplied." : "The live column catalog was not read on this run.")} PROVENANCE: src/scan/supabase-column-drift.ts. FALSIFIER: supply --migrations and catalog access; this row must report a compared population.`, false)];
  }
  const compared = new Set(scope.schemas.filter(s => s.status === "queried").map(s => s.schema));
  const expectation = expectedColumns(migrations);
  const liveTableKeys = new Set(liveTables.filter(t => compared.has(t.schema)).map(t => tkey(t.schema, t.name)));
  const live = new Map<string, Map<string, DriftLiveColumn>>();
  for (const c of liveColumns) {
    if (!compared.has(c.schema)) continue;
    const k = tkey(c.schema, c.table);
    const m = live.get(k) ?? new Map<string, DriftLiveColumn>();
    m.set(c.name, c); live.set(k, m);
  }

  const findings: Finding[] = [];
  const identityCompared: string[] = []; const nullabilityCompared: string[] = [];
  const identityUnassessed: string[] = []; const nullabilityUnassessed: string[] = [];
  const outOfScope: string[] = []; const absentLive: string[] = [];
  let migrationColumns = 0; let liveColumnCount = 0; let nullabilityColumns = 0;

  for (const [k, t] of [...expectation.tables.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    const display = `${t.schema}.${t.table}`;
    if (!compared.has(t.schema)) { outOfScope.push(display); continue; }
    if (!liveTableKeys.has(k)) { absentLive.push(display); continue; }
    const liveCols = live.get(k) ?? new Map<string, DriftLiveColumn>();
    if (t.identity) identityUnassessed.push(`${display} (${t.identity.reason}; ${t.identity.at})`);
    else {
      identityCompared.push(display); migrationColumns += t.columns.size; liveColumnCount += liveCols.size;
      for (const [name, col] of t.columns) {
        if (liveCols.has(name)) continue;
        findings.push(mechanicalFinding({
          id: `SB-DRIFT-COLUMN-MISSING-${colId(t.schema, t.table, name)}`,
          title: `Column "${name}" on ${display} is created by the migrations but is absent from the deployed database`,
          severity: "Medium",
          category: "Supabase config",
          taxonomy: "Prod-vs-migration drift — column migration not applied",
          location: display,
          evidence: `MIGRATIONS: the committed history ends with column "${name}" on ${display} (${col.history.join("; ")}). DEPLOYED: the complete column catalog read for ${t.schema} (pg_attribute, dropped columns excluded) has no column of that name on ${display}.`,
          impact: "Code that reads or writes this column fails against the deployed database while passing every check that reads the repo, and a rebuild from the migrations produces a different table than production has.",
          fix: `Check which migrations were applied to this project (\`supabase migration list\`) and apply the outstanding one, or find out who dropped "${name}" by hand.`,
          precisionTier: "review",
        }));
      }
      for (const [name] of liveCols) {
        if (t.columns.has(name)) continue;
        findings.push(mechanicalFinding({
          id: `SB-DRIFT-COLUMN-UNMANAGED-${colId(t.schema, t.table, name)}`,
          title: `Column "${name}" exists on the deployed ${display} but no migration creates it`,
          severity: "Medium",
          category: "Supabase config",
          taxonomy: "Prod-vs-migration drift — column not in migrations",
          location: display,
          evidence: `DEPLOYED: the column catalog for ${t.schema} lists "${name}" on ${display}. MIGRATIONS: the committed history for ${display} (created at ${t.at}) ends without it.${expectation.unattributed.length ? ` ${expectation.unattributed.length} DO-block statement(s) issue DDL the fold could not attribute to a table (${[...new Set(expectation.unattributed)].join(", ")}); check whether one of them adds this column.` : ""}`,
          impact: "The column is not reproducible: an environment rebuilt from the migrations lacks it, so code that depends on it works in production and fails everywhere else, and its grants and constraints are outside review.",
          fix: `Capture the column in a migration (\`supabase db diff\` generates one from the deployed state), or drop it if it is a leftover.`,
          precisionTier: "review",
        }));
      }
    }
    if (t.nullability || t.identity) { nullabilityUnassessed.push(`${display} (${(t.nullability ?? t.identity)!.reason}; ${(t.nullability ?? t.identity)!.at})`); continue; }
    nullabilityCompared.push(display);
    for (const [name, col] of t.columns) {
      const deployed = liveCols.get(name);
      if (!deployed) continue;
      nullabilityColumns++;
      if (deployed.notNull === col.notNull) continue;
      findings.push(mechanicalFinding({
        id: `SB-DRIFT-COLUMN-NULLABILITY-${colId(t.schema, t.table, name)}`,
        title: `Column "${name}" on ${display} is ${deployed.notNull ? "NOT NULL" : "nullable"} on the deployed database but ${col.notNull ? "NOT NULL" : "nullable"} in the migrations`,
        severity: "Medium",
        category: "Supabase config",
        taxonomy: "Prod-vs-migration drift — column nullability differs",
        location: display,
        evidence: `MIGRATIONS: "${name}" on ${display} ends ${col.notNull ? "NOT NULL" : "nullable"} (${col.history.join("; ")}). DEPLOYED: pg_attribute.attnotnull is ${deployed.notNull} for that column.`,
        impact: deployed.notNull
          ? "Writes that omit this column succeed on a database rebuilt from the migrations and fail on the deployed one, so behaviour verified locally does not hold in production."
          : "The deployed database accepts NULL where the migrations forbid it, so rows that violate the schema the code was written against can exist in production and nowhere else.",
        fix: `Bring the two into line in a migration (\`alter table ${display} alter column "${name}" ${col.notNull ? "set" : "drop"} not null\`, after cleaning any violating rows), or capture the deployed state if it is the intended one.`,
        precisionTier: "review",
      }));
    }
  }
  // Live tables no parsed CREATE produced are the table-level rows' business (SB-DRIFT-TABLE-UNMANAGED-*
  // or extension-owned); their columns have no expectation to compare against and are counted here.
  const liveOnly = [...liveTableKeys].filter(k => !expectation.tables.has(k)).length;

  const unassessedSchemas = [
    ...scope.schemas.filter(s => s.status === "unassessed").map(s => `${s.schema}: ${s.reason ?? "column catalog access not established"}`),
  ];
  const evidence = [
    `The deployed column catalog was compared against the lifecycle fold of ${migrations.length} committed migration file${migrations.length === 1 ? "" : "s"}, column IDENTITY and column NULLABILITY as two separate contracts.`,
    `COMPARED SCHEMAS: ${compared.size}/${scope.schemas.length} (${[...compared].join(", ") || "none"}). Column catalog queries completed ${scope.queriesCompleted}/${scope.queriesAttempted}.`,
    `TABLES COMPARED FOR IDENTITY: ${identityCompared.length}. TABLES COMPARED FOR NULLABILITY: ${nullabilityCompared.length}. UNASSESSED TABLES: ${identityUnassessed.length} for identity, ${nullabilityUnassessed.length} for nullability.`,
    `IDENTITY POPULATION: ${migrationColumns} migration columns and ${liveColumnCount} deployed columns on ${identityCompared.join(", ") || "no table"}. NULLABILITY POPULATION: ${nullabilityColumns} columns present on both sides.`,
    `UNASSESSED FOR IDENTITY: ${identityUnassessed.join("; ") || "none"}. UNASSESSED FOR NULLABILITY: ${nullabilityUnassessed.join("; ") || "none"}.`,
    `UNASSESSED SCHEMAS: ${unassessedSchemas.length}${unassessedSchemas.length ? ` (${unassessedSchemas.join("; ")})` : ""}; a table in an unassessed schema is never reported as missing a column. NOT COMPARED, DEPLOYED TABLE NO MIGRATION CREATES (see SB-DRIFT-TABLE-UNMANAGED-*): ${liveOnly}. NOT COMPARED, OUTSIDE THE AUTHORIZED SCHEMAS: ${outOfScope.length} migration table(s)${outOfScope.length ? ` (${outOfScope.join(", ")})` : ""}. NOT COMPARED, TABLE ABSENT FROM THE DEPLOYED DATABASE (see SB-DRIFT-TABLE-MISSING-*): ${absentLive.length}. UNATTRIBUTED DO-BLOCK DDL: ${expectation.unattributed.length}${expectation.unattributed.length ? ` (${[...new Set(expectation.unattributed)].join(", ")})` : ""}.`,
    "NOT COMPARED FOR ANY TABLE: column types, defaults, collations, generated expressions, CHECK/foreign-key/unique constraints, indexes, triggers, functions, and DDL executed through functions a migration calls.",
    "REASON: an unassessed table carries a statement the lifecycle fold cannot replay, or sits in a schema whose catalog was not readable; reporting agreement for it would be a guess. PROVENANCE: live side pg_attribute joined to pg_class/pg_namespace per authorized schema (src/scan/supabase.ts); expectation src/scan/supabase-column-drift.ts expectedColumns.",
    `FALSIFIER: ${FALSIFIER}`,
  ].join(" ");
  return [columnScopeFinding(evidence, true, identityUnassessed.length + nullabilityUnassessed.length + unassessedSchemas.length), ...findings];
}

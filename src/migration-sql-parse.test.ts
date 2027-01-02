import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseArrayColumns, parseAuthUserRefs, parseClassifiableColumns, parseDroppedColumns, parseLiveColumns, parseCheckConstraints, parseCheckInConstraints, parseColumns, parseDefinerFunctions, parseForeignKeys, parseLivePolicies, parseLiveTableNames, parseNotNullColumns, parsePolicies, parseRlsState, parseTableNames, parseUniqueColumns } from "./migration-sql-parse.js";

// Fixtures are the real calibration-target migrations (targets/calibration/supabase/migrations) —
// this test asserts the parser extracts exactly what GROUND-TRUTH.md says is there, so a change
// to either the target or the parser that breaks the dry-run harness's M1/PII feed fails loudly.
const TARGET_DIR = join(import.meta.dirname, "..", "targets", "calibration", "supabase", "migrations");
const schemaSql = readFileSync(join(TARGET_DIR, "20260708000001_schema.sql"), "utf8");
const rlsSql = readFileSync(join(TARGET_DIR, "20260708000002_rls.sql"), "utf8");

describe("PostgreSQL policy identity folding (#2129)", () => {
  it("keeps quoted names distinct and folds bare names before ordered drops", () => {
    const result = parseLivePolicies([{file: "001.sql", sql: [
      'CREATE POLICY READ$ALLOWED ON TENANT$ARCHIVE.EVENTS USING (true);',
      'CREATE POLICY "Read$Allowed" ON tenant$archive.events USING (true);',
      'DROP POLICY READ$ALLOWED ON tenant$archive.events;',
      'CREATE POLICY "escaped""policy" ON public."a.b" USING (true);',
    ].join("\n")}]);
    expect(result.unparsed).toEqual([]);
    expect(result.policies.map(({schema, table, name}) => ({schema, table, name}))).toEqual([
      {schema: "tenant$archive", table: "events", name: "Read$Allowed"},
      {schema: "public", table: "a.b", name: 'escaped"policy'},
    ]);
  });
});

describe("parseAuthUserRefs", () => {
  it("finds the columns that FK to auth.users (the two-tenant seed must fill these with real user ids)", () => {
    const refs = parseAuthUserRefs(schemaSql).map((r) => `${r.table_name}.${r.column_name}`);
    expect(refs).toContain("profiles.id"); // id uuid primary key references auth.users (id)
  });

  it("does not match a plain uuid column with no auth.users reference", () => {
    const refs = parseAuthUserRefs("create table t (\n  id uuid primary key,\n  tenant_id uuid not null\n);");
    expect(refs).toHaveLength(0);
  });
});

describe("parseTableNames", () => {
  it("finds every table in the calibration schema", () => {
    const tables = parseTableNames(schemaSql).map((t) => t.table);
    expect(tables.sort()).toEqual(
      ["audit_logs", "counters", "documents", "invoices", "notes", "profiles", "service_state", "tenants"].sort(),
    );
  });
});

describe("parseColumns", () => {
  it("extracts tenant_id on every tenant-scoped table", () => {
    const cols = parseColumns(schemaSql);
    const documentsCols = cols.filter((c) => c.table_name === "documents").map((c) => c.column_name);
    expect(documentsCols).toContain("tenant_id");
    expect(documentsCols).toContain("title");
  });

  it("extracts the profiles.email column with its type, for the PII data map", () => {
    const cols = parseColumns(schemaSql);
    const email = cols.find((c) => c.table_name === "profiles" && c.column_name === "email");
    expect(email?.data_type).toBe("text");
  });
});

describe("parseCheckInConstraints (#547 — enum-like allow-lists the seed must satisfy)", () => {
  it("reads an inline column-level CHECK (col IN (...)) allow-list", () => {
    const sql = "create table subs (\n  id uuid primary key,\n  plan text not null check (plan in ('free','pro','enterprise'))\n);";
    const checks = parseCheckInConstraints(sql);
    expect(checks).toEqual([{ table_name: "subs", column_name: "plan", values: ["free", "pro", "enterprise"] }]);
  });

  it("reads a table-level CHECK constraint the same way", () => {
    const sql = "create table orders (\n  id uuid primary key,\n  status text not null,\n  constraint status_ck check (status in ('pending','shipped'))\n);";
    expect(parseCheckInConstraints(sql)[0]).toEqual({ table_name: "orders", column_name: "status", values: ["pending", "shipped"] });
  });

  it("ignores a CHECK that is not a simple IN allow-list (stays in the seed's fail-loud path)", () => {
    const sql = "create table t (\n  id uuid primary key,\n  qty integer check (qty > 0)\n);";
    expect(parseCheckInConstraints(sql)).toEqual([]);
  });

  // #622 — the constraint that blocked M2 on ATC: the column is a plain TEXT in CREATE TABLE and its
  // allow-list arrives LATER via ALTER TABLE ADD CONSTRAINT, guarded by `IS NULL OR`. A
  // CREATE-TABLE-only scan misses it and the seed placeholders an illegal value.
  it("reads an allow-list added later via ALTER TABLE ADD CONSTRAINT (IS NULL OR col IN (...))", () => {
    const sql = [
      "create table tenants (\n  id uuid primary key,\n  onboarding_stage text\n);",
      "alter table public.tenants",
      "  add constraint tenants_onboarding_stage_check",
      "    check (onboarding_stage is null or onboarding_stage in ('signup','profile','complete'));",
    ].join("\n");
    expect(parseCheckInConstraints(sql)).toEqual([
      { table_name: "tenants", column_name: "onboarding_stage", values: ["signup", "profile", "complete"] },
    ]);
  });

  it("reads a single-value equality CHECK (col = 'x')", () => {
    const sql = "create table t (\n  id uuid primary key,\n  kind text check (kind = 'fixed')\n);";
    expect(parseCheckInConstraints(sql)).toEqual([{ table_name: "t", column_name: "kind", values: ["fixed"] }]);
  });

  it("records an un-derivable inline CHECK with a null allow-list (fail-loud disclosure, not silence)", () => {
    const sql = "create table t (\n  id uuid primary key,\n  slug text check (slug = lower(slug) and slug ~ '^[a-z]+$')\n);";
    expect(parseCheckConstraints(sql)).toEqual([{ table_name: "t", column_name: "slug", values: null }]);
    expect(parseCheckInConstraints(sql)).toEqual([]);
  });
});

describe("parseUniqueColumns (#598 — the ON CONFLICT arbiter for idempotent trigger-safe seeding)", () => {
  it("reads an inline PRIMARY KEY column (the profiles.id → auth.users arbiter)", () => {
    const sql = "create table profiles (\n  id uuid primary key references auth.users (id),\n  email text\n);";
    expect(parseUniqueColumns(sql)).toEqual([{ table_name: "profiles", column_name: "id" }]);
  });

  it("reads an inline UNIQUE column and a table-level primary key (col)", () => {
    const sql = "create table t (\n  id uuid,\n  email text unique,\n  primary key (id)\n);";
    const cols = parseUniqueColumns(sql).map((c) => c.column_name).sort();
    expect(cols).toEqual(["email", "id"]);
  });

  it("does NOT treat a plain non-unique FK column as an arbiter (many-per-user push_tokens)", () => {
    const sql = "create table push_tokens (\n  id uuid primary key default gen_random_uuid(),\n  user_id uuid not null references auth.users (id),\n  token text\n);";
    expect(parseUniqueColumns(sql)).toEqual([{ table_name: "push_tokens", column_name: "id" }]);
  });

  it("skips a multi-column key (not a single-column ON CONFLICT arbiter)", () => {
    const sql = "create table members (\n  org_id uuid,\n  user_id uuid,\n  primary key (org_id, user_id)\n);";
    expect(parseUniqueColumns(sql)).toEqual([]);
  });
});

// #299: Prisma-generated migrations (prisma/migrations/**/migration.sql, not Supabase's own
// supabase/migrations) double-quote every identifier. Verified 2026-07-15 against boxyhq's real
// prisma/migrations/20230625203909_init/migration.sql — the fixture below is that file's actual
// "Account"/"userId" CreateTable statement, not a synthetic approximation, so this test fails
// loudly if a future regex change regresses the exact shape that motivated the fix.
const QUOTED_ACCOUNT_TABLE = `
-- CreateTable
CREATE TABLE "Account" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "expires_at" INTEGER,

    CONSTRAINT "Account_pkey" PRIMARY KEY ("id")
);
`;
// The same table shape, unquoted — the regression guard the acceptance criteria asks for: the
// pre-#299 path must keep working unchanged.
const UNQUOTED_ACCOUNT_TABLE = `
create table account (
    id text not null,
    user_id text not null,
    provider text not null,
    expires_at integer
);
`;

describe("parseColumns — quoted vs unquoted identifiers (#299)", () => {
  it("reads a double-quoted Prisma table/column pair, preserving camelCase", () => {
    const cols = parseColumns(QUOTED_ACCOUNT_TABLE);
    expect(cols.map((c) => c.column_name)).toEqual(["id", "userId", "provider", "expires_at"]);
    expect(cols.find((c) => c.column_name === "userId")).toMatchObject({ table_name: "Account", data_type: "text" });
  });

  it("still reads the equivalent unquoted table — no regression to the pre-#299 path", () => {
    const cols = parseColumns(UNQUOTED_ACCOUNT_TABLE);
    expect(cols.map((c) => c.column_name)).toEqual(["id", "user_id", "provider", "expires_at"]);
    expect(cols.find((c) => c.column_name === "user_id")).toMatchObject({ table_name: "account", data_type: "text" });
  });

  it("does not lowercase a quoted identifier the way Postgres folds a bare one", () => {
    const cols = parseColumns(QUOTED_ACCOUNT_TABLE);
    expect(cols.some((c) => c.column_name === "userid")).toBe(false);
  });

  it("unescapes a doubled double-quote inside a quoted identifier (SQL's \"\" escape)", () => {
    const cols = parseColumns('create table "weird" (\n    "na""me" text not null\n);');
    expect(cols).toEqual([{ table_name: "weird", column_name: 'na"me', data_type: "text" }]);
  });

  it("reads a schema-qualified quoted table name", () => {
    const cols = parseColumns('create table "public"."Team" (\n    "id" text not null\n);');
    expect(cols).toEqual([{ table_name: "Team", column_name: "id", data_type: "text" }]);
  });

  it("parses boxyhq's real jackson_store.value column — the must-not-miss encrypted-secret case (#299/#279)", () => {
    // jackson_store is IF NOT EXISTS and lowercase/unquoted-shaped despite still being
    // double-quoted by Prisma ("jackson_store", "value") — confirms the fix isn't camelCase-only.
    const cols = parseColumns(`
CREATE TABLE IF NOT EXISTS "jackson_store" (
    "key" VARCHAR(1500) NOT NULL,
    "value" TEXT NOT NULL,
    "namespace" VARCHAR(64),

    CONSTRAINT "_jackson_store_key" PRIMARY KEY ("key")
);
`);
    expect(cols.find((c) => c.column_name === "value")).toMatchObject({ table_name: "jackson_store", data_type: "text" });
  });

  it("extracts columns with SERIAL/BIGSERIAL/SMALLSERIAL types (#307)", () => {
    const cols = parseColumns(`
create table jackson_index (
    id serial primary key,
    name text not null
);

create table audit_trail (
    entry_id bigserial,
    tenant_id uuid,
    action smallserial
);
`);
    expect(cols.filter((c) => c.table_name === "jackson_index")).toEqual([
      { table_name: "jackson_index", column_name: "id", data_type: "serial" },
      { table_name: "jackson_index", column_name: "name", data_type: "text" },
    ]);
    expect(cols.filter((c) => c.table_name === "audit_trail")).toEqual([
      { table_name: "audit_trail", column_name: "entry_id", data_type: "bigserial" },
      { table_name: "audit_trail", column_name: "tenant_id", data_type: "uuid" },
      { table_name: "audit_trail", column_name: "action", data_type: "smallserial" },
    ]);
  });

  it("extracts inet/cidr/citext/bytea/geography/geometry columns — PII-relevant types the M10 feed must see (#375)", () => {
    const cols = parseColumns(`
create table sessions (
    id uuid primary key,
    ip_address inet,
    subnet cidr,
    email citext not null,
    biometric_template bytea,
    last_location geography(point, 4326),
    service_area geometry
);
`);
    expect(cols.filter((c) => c.table_name === "sessions")).toEqual([
      { table_name: "sessions", column_name: "id", data_type: "uuid" },
      { table_name: "sessions", column_name: "ip_address", data_type: "inet" },
      { table_name: "sessions", column_name: "subnet", data_type: "cidr" },
      { table_name: "sessions", column_name: "email", data_type: "citext" },
      { table_name: "sessions", column_name: "biometric_template", data_type: "bytea" },
      { table_name: "sessions", column_name: "last_location", data_type: "geography" },
      { table_name: "sessions", column_name: "service_area", data_type: "geometry" },
    ]);
  });
});

describe("parseTableNames — quoted vs unquoted identifiers (#299)", () => {
  it("finds a double-quoted table name", () => {
    expect(parseTableNames(QUOTED_ACCOUNT_TABLE)).toEqual([{ schema: "public", table: "Account" }]);
  });

  it("still finds the equivalent unquoted table name", () => {
    expect(parseTableNames(UNQUOTED_ACCOUNT_TABLE)).toEqual([{ schema: "public", table: "account" }]);
  });

  it("resolves a quoted schema qualifier instead of defaulting to public", () => {
    expect(parseTableNames('create table "tenant_a"."widgets" (\n    id text not null\n);')).toEqual([
      { schema: "tenant_a", table: "widgets" },
    ]);
  });
});

describe("parseDefinerFunctions", () => {
  it("finds current_tenant_id as a SECURITY DEFINER function with the caller-scoping body", () => {
    const fns = parseDefinerFunctions(schemaSql);
    expect(fns).toHaveLength(1);
    expect(fns[0]).toMatchObject({ schema: "public", name: "current_tenant_id", argNames: [] });
    expect(fns[0]!.body).toContain("auth.uid()");
  });

  // GitLab #3854: the names go into a finding's id and location, so a default's text must never be read as one.
  const lists: [string, string[]][] = [
    [`p_cfg jsonb default '{"a":1,"b":"x"}', p_b uuid`, ["p_cfg", "p_b"]],
    ["p_a text default 'it''s,x', p_b uuid", ["p_a", "p_b"]],
    ["p_a text default $q$x,y$q$, p_b text default $$z,w$$", ["p_a", "p_b"]],
    ["p_a text default E'\\',x', p_b uuid", ["p_a", "p_b"]],
    ["p_a numeric(10,2) default round(1, 2), p_b int[] default array[1,2]", ["p_a", "p_b"]],
    ["p_a text default 'a)b,c', p_b uuid", ["p_a", "p_b"]],
    ["p_a text, -- the caller's id, checked\n  /* one, two */ p_b uuid", ["p_a", "p_b"]],
    [`"odd, name" text default '', p_b uuid`, [`"odd, name"`, "p_b"]],
    ["text='x,y', public.role_kind='z', text[]", ["text", "public.role_kind", "text[]"]],
    ["", []],
    // An empty default with a comment or an operator directly behind it (435-R1-2, 435-S1-1).
    ["p_note text default ''/* none */, p_owner uuid default null", ["p_note", "p_owner"]],
    ["p_note text default ''-- none\n, p_owner uuid default null", ["p_note", "p_owner"]],
    ["p_a boolean default ''='x', p_b text default 'it''s, y'", ["p_a", "p_b"]],
    ["p_a text default ''||'x', p_b text default 'it''s, y'", ["p_a", "p_b"]],
    ["p_a text default ''::text, p_b text default 'it''s, y'", ["p_a", "p_b"]],
    // A string continued on the next line keeps its escape rule, a line comment between the parts or not.
    ["p_a text default E'x'\n  'it\\'s, y', p_b uuid", ["p_a", "p_b"]],
    ["p_a text default E'x' -- more\n  -- and more\n  'it\\'s, y', p_b uuid", ["p_a", "p_b"]],
    ["p_a text default 'x'\n  'y\\', p_b uuid", ["p_a", "p_b"]],
    ["p_a text default U&'\\0061, y' uescape '!', U&\"p, b\" uuid", ["p_a", 'U&"p, b"']],
    ["p_a text default'x, y', p_b bytea default x'00'", ["p_a", "p_b"]],
    ["p_a interval default interval '1, y' day, p_b uuid", ["p_a", "p_b"]],
    ["int[3], int, numeric(10,2)", ["int[3]", "int", "numeric"]],
    // A list that is not read cleanly to its closing bracket names nothing.
    ["p_a text, p_b text default 'x,y), p_c uuid", ["[…]"]],
    ["p_a text default 'x' y, z text", ["[…]"]],
    ["p_a text default {x, y}, p_b uuid", ["[…]"]],
    ["p_a text default (x, y], p_b uuid", ["[…]"]],
    ["p_a 'x, y' text, p_b uuid", ["[…]"]],
    ["p_a text, , p_b uuid", ["[…]"]],
    ["p_a text default$q$x, y$q$", ["[…]"]],
    ["p$a text, p_b uuid", ["p$a", "p_b"]],
  ];
  for (const [list, names] of lists) {
    it(`names the parameters of (${list.replace(/\s+/g, " ")})`, () => {
      const fns = parseDefinerFunctions(`create function public.f(${list}) returns void language sql security definer as $$ select 1 $$;`);
      expect(fns.map((fn) => fn.argNames)).toEqual([names]);
    });
  }

  // 435-S2-1, 435-S3-1, 435-R3-1: names are read only for a declaration that is certainly a statement of the file. Anywhere
  // else a reader can take default text for code, or skip a parameter, so the whole list is the placeholder.
  const declaration = (list: string, name = "f"): string => `create function public.${name}(${list}) returns void language sql security definer as $$ select 1 $$`;
  const executed = (statement: string): string => `do $d$ begin execute '${statement}'; end $d$;\n`;
  const named = (sql: string): string[][] => parseDefinerFunctions(sql).map((fn) => fn.argNames);
  const operatorDefault = "p_a text default ''-a,plantQ==''";
  const dollarDefault = "p_a text default ''||$d$'',plantQ text--$d$, p_b text\n default json_object('' value '')::text";
  const inStrings: [string, string, string[]][] = [
    ["a quoted default, run by EXECUTE", executed(declaration("p_a text default ''x,y'', p_b uuid")), ["[…]"]],
    ["a default starting with an operator", executed(declaration(operatorDefault)), ["[…]"]],
    ["the same after a bracketed type", executed(declaration(`p_n numeric(10,2), ${operatorDefault}`)), ["[…]"]],
    ["a DO block that is itself a string", `do 'begin ${declaration(`p_n numeric(10,2), ${operatorDefault}`)}; end';\n`, ["[…]"]],
    ["a second level of quoting", `do 'begin execute ''${declaration("p_a text default ''''-a,plantQ==''''")}''; end';\n`, ["[…]"]],
    ["an escape string", `do $d$ begin execute E'${declaration(operatorDefault)}'; end $d$;\n`, ["[…]"]],
    ["a quote left open before it", `select 'open;\n${declaration(operatorDefault)};\n`, ["[…]"]],
    ["a value the reader does not know beside a dollar-quoted default", `${declaration(`p_n numeric(10,2), ${dollarDefault}`)};\n`, ["[…]"]],
    ["the same without the bracketed type", `${declaration(dollarDefault)};\n`, ["[…]"]],
    ["a dollar-quoted block", `do $d$ begin execute $q$ ${declaration("p_a text default ''||'x', p_b uuid")} $q$; end $d$;\n`, ["[…]"]],
    // 435-S3-1: no doubled quote in the header, yet the default's text is not code.
    ...[["", ""], [" after a bracketed type", "p_n numeric(10,2), "]].flatMap(([after, first]): [string, string, string[]][] => [
      [`a default joined with quote_literal${after}`, executed(declaration(`${first}p_a text default ' || quote_literal('-a,plantQ=') || '`)), ["[…]"]],
      [`a default joined from a dollar-quoted piece${after}`, executed(declaration(`${first}p_a text default ' || $q$'-a,plantQ='$q$ || '`)), ["[…]"]],
      [`a Unicode string with its own escape sign${after}`, `do $d$ begin execute U&'${declaration(`${first}p_a text default !0027-a,plantQ=!0027`)}' uescape '!'; end $d$;\n`, ["[…]"]],
      [`a template with a stand-in for the quote${after}`, `do $d$ begin execute replace('${declaration(`${first}p_a text default ~-a,plantQ=~`)}', '~', ''''); end $d$;\n`, ["[…]"]],
    ]),
    ["a list another statement completes", `do $d$ begin execute format($q$${declaration("p_a text %s")}$q$, ', p_b text'); end $d$;\n`, ["[…]"]],
    // 435-R3-1: text that is not SQL before an ordinary declaration.
    ["a byte order mark", `\uFEFF${declaration("p_id uuid, p_note text default ''")};\n`, ["p_id", "p_note"]],
    ...[["COPY rows", "copy public.t (a) from stdin;\nit's here\n\\.\n"], ["COPY rows under the other spelling", "COPY t FROM STDOUT;\nit's here\n\\.\n"], ["a psql command", "\\echo Don't stop\n"], ["a psql copy", "\\copy t from 'a.txt'\nit's\n"]].flatMap(([what, before]): [string, string, string[]][] => [
      [`${what} before one empty default`, `${before}${declaration("p_id uuid, p_note text default ''")};\n`, ["[…]"]],
      [`${what} before two empty defaults and a later string`, `${before}${declaration("p_id uuid, p_note text default '', p_by text default ''")};\nselect 'x';\n`, ["[…]"]],
      [`${what} before a declaration run by EXECUTE`, `${before}${executed(declaration(`p_n numeric(10,2), ${operatorDefault}`))}`, ["[…]"]],
    ]),
    ["a template sign before it", `{{ it's }}\n${declaration("p_a text default '', p_b text default ''")};\nselect 'x';\n`, ["[…]"]],
    ["backslashes that may escape a quote", `set standard_conforming_strings = off;\n${declaration("p_n numeric(10,2), p_a text default '\\'-a,plantQ=''', p_b text default '--\\''\n")};\n`, ["[…]"]],
    ...["from stdin", "FROM STDOUT"].map((rows): [string, string, string[]] => [`a later string's text after COPY ${rows}`, `copy public.t ${rows};\nit's here\n\\.\nselect '; ${declaration("p_a uuid")}';\n`, ["[…]"]]),
    ["the setting as an export writes it", `SET standard_conforming_strings = on;\n${declaration("p_a text default '', p_b uuid")};\n`, ["p_a", "p_b"]],
    ["a declaration that starts no statement", `select 1 ${declaration("p_a uuid")};\n`, ["[…]"]],
  ];
  for (const [name, sql, names] of inStrings) {
    it(`names parameters only where the declaration is certain: ${name}`, () => {
      expect(named(sql)).toEqual([names]);
    });
  }

  it("reports no function for a declaration inside a block comment", () => {
    expect(named(`/* ${declaration(operatorDefault)} */\n`)).toEqual([]);
  });

  it("tells a statement from a declaration in a string or comment when several share a file, in either order", () => {
    const plain = `${declaration("p_b text default ''||'x', p_c uuid")};\n`;
    const inside = executed(`${declaration(operatorDefault)}; ${declaration(`p_n numeric(10,2), ${operatorDefault}`, "g")}`);
    const comment = `/* ${declaration(operatorDefault)} */\n`;
    expect(named(plain + inside + comment + plain)).toEqual([["p_b", "p_c"], ["[…]"], ["[…]"], ["p_b", "p_c"]]);
    expect(named(inside + comment + plain + inside)).toEqual([["[…]"], ["[…]"], ["p_b", "p_c"], ["[…]"], ["[…]"]]);
  });

  it("names every function of an export that leaves out the semicolons, and none after a psql command", () => {
    const one = declaration("p_a text default '', p_b uuid");
    const two = declaration("p_c text default ''", "g");
    expect(named(`${one}\n\n${two}\n`)).toEqual([["p_a", "p_b"], ["p_c"]]);
    expect(named(`${one};\n\\echo it's\n${two};\n${one};\n`)).toEqual([["p_a", "p_b"], ["[…]"], ["[…]"]]);
  });

  // Counts the characters cut, compared and searched and the patterns run, not time.
  const readingCost = (sql: string): { fns: ReturnType<typeof parseDefinerFunctions>; characters: number; patterns: number } => {
    const { slice, startsWith, indexOf } = String.prototype;
    const { exec } = RegExp.prototype;
    let characters = 0;
    let patterns = 0;
    String.prototype.slice = function (this: string, from?: number, to?: number): string {
      const part = slice.call(this, from, to);
      characters += part.length;
      return part;
    };
    String.prototype.startsWith = function (this: string, needle: string, from?: number): boolean { characters++; return startsWith.call(this, needle, from); };
    String.prototype.indexOf = function (this: string, needle: string, from = 0): number {
      const found = indexOf.call(this, needle, from);
      characters += (found < 0 ? this.length : found) - from;
      return found;
    };
    RegExp.prototype.exec = function (this: RegExp, text: string): RegExpExecArray | null { patterns++; return exec.call(this, text); };
    try { return { fns: parseDefinerFunctions(sql), get characters() { return characters; }, get patterns() { return patterns; } }; } finally { Object.assign(String.prototype, { slice, startsWith, indexOf }); RegExp.prototype.exec = exec; }
  };
  const times = (make: (i: number) => string): string => Array.from({ length: 400 }, (_, i) => make(i)).join("");
  const many = times((i) => `${declaration("p text default ''", `f${i}`)};\n`);
  // 435-S3-2: a block comment left open in each block, and blocks inside blocks, were each read to the end of the file.
  const files: [string, string, number][] = [
    ["plain declarations", many, 400],
    ["declarations in one string", executed(times((i) => `${declaration("p text default ''''", `g${i}`)}; `)), 400],
    ["declarations after an open quote", `select 'open;\n${many}`, 400],
    ["an open comment in each dollar-quoted block", times((i) => `select $d$ /* ${declaration("p text default ''", `h${i}`)}; $d$;\n`), 400],
    ["nested dollar-quoted blocks", `${times((i) => `$t${i}$ `)}${declaration("p text default ''")}${times((i) => ` $t${399 - i}$`)};\n`, 1],
    ["lists that never close", times((i) => `create function f(p text default $q${i}$x) returns void security definer as $$ select 1 $$;\n`), 400],
  ];
  for (const [name, sql, count] of files) {
    it(`reads a file once whatever it holds: ${name}`, () => {
      const cost = readingCost(sql);
      expect(cost.fns).toHaveLength(count);
      expect(cost.characters).toBeLessThan(10 * sql.length);
      expect(cost.patterns).toBeLessThan(3 * sql.length);
    });
  }

  it("keeps each function's own names and written body when several share a file", () => {
    const one = (name: string, list: string, body: string): string => `create function public.${name}(${list}) returns void language sql security definer as $b$${body}$b$;\n`;
    const a = one("a", "p_a text default 'x,y'", " select 1; -- one\n");
    const b = one("b", "p_b text default 'z,w', p_c uuid", " select 2; -- two\n");
    for (const [sql, order] of [[a + b, ["a", "b"]], [b + a, ["b", "a"]]] as const) {
      const fns = parseDefinerFunctions(sql);
      expect(fns.map((fn) => fn.name)).toEqual(order);
      const byName = Object.fromEntries(fns.map((fn) => [fn.name, fn]));
      expect(fns.map((fn) => fn.line)).toEqual([1, 3]);
      expect(byName.a).toMatchObject({ argNames: ["p_a"], declared: "p_a text", body: " select 1;       \n", source: " select 1; -- one\n" });
      expect(byName.b).toMatchObject({ argNames: ["p_b", "p_c"], declared: "p_b text, p_c uuid", body: " select 2;       \n", source: " select 2; -- two\n" });
    }
  });
});

describe("parseRlsState", () => {
  it("matches GROUND-TRUTH.md: audit_logs never enables RLS (bug #3), every other table does", () => {
    const state = parseRlsState(schemaSql, rlsSql);
    const auditLogs = state.find((t) => t.table === "audit_logs");
    expect(auditLogs?.rlsEnabled).toBe(false);

    const rest = state.filter((t) => t.table !== "audit_logs");
    expect(rest.every((t) => t.rlsEnabled)).toBe(true);
  });

  it("finds exactly service_state as RLS-enabled-with-zero-policies — the deliberate deny-all negative (N-RLS-DENY-ALL)", () => {
    const state = parseRlsState(schemaSql, rlsSql);
    const noPolicyCandidates = state.filter((t) => t.rlsEnabled && !t.hasPolicy).map((t) => t.table);
    // documents/invoices have wrong policies (not missing ones); service_state is RLS-on with no
    // policy on purpose (deny-all by design), a benign true-negative the scanner must not flag.
    expect(noPolicyCandidates).toEqual(["service_state"]);
  });
});

// #220 — the clauses themselves, not just "does a policy exist". The reviewer downstream
// (rls-policy-review.ts) can only judge what this extracts, so an under-extraction here is a
// silent miss of the highest-value bug class.
describe("parsePolicies", () => {
  it("extracts USING and WITH CHECK from the real calibration policies", () => {
    const { policies } = parsePolicies(rlsSql);
    const notes = policies.find((p) => p.name === "notes_rw_own_tenant");
    expect(notes).toMatchObject({
      schema: "public",
      table: "notes",
      cmd: "ALL",
      qual: "tenant_id = public.current_tenant_id()",
      withCheck: "tenant_id = public.current_tenant_id()",
    });
  });

  it("keeps the planted USING(true) body rather than discarding it (GROUND-TRUTH bug #1)", () => {
    const { policies } = parsePolicies(rlsSql);
    expect(policies.find((p) => p.name === "documents_select_all")).toMatchObject({ cmd: "SELECT", qual: "true", withCheck: null });
  });

  it("defaults cmd to ALL when FOR is omitted, as Postgres does", () => {
    const { policies } = parsePolicies("create policy p on public.t using (tenant_id = x);");
    expect(policies[0]!.cmd).toBe("ALL");
  });

  it("distinguishes an absent WITH CHECK (null) from an empty one — the reviewer reads that", () => {
    const { policies } = parsePolicies("create policy p on public.t for insert with check (tenant_id = x);");
    expect(policies[0]).toMatchObject({ cmd: "INSERT", qual: null, withCheck: "tenant_id = x" });
  });

  it("reads a clause containing a nested subquery/EXISTS join without truncating at the first paren", () => {
    const { policies } = parsePolicies(
      "create policy p on public.docs for select using (exists (select 1 from members m where m.user_id = (select auth.uid()) and m.org_id = docs.org_id));",
    );
    expect(policies[0]!.qual).toBe("exists (select 1 from members m where m.user_id = (select auth.uid()) and m.org_id = docs.org_id)");
  });

  it("is not fooled by parens or semicolons inside a string literal", () => {
    const { policies, unparsed } = parsePolicies("create policy p on public.t for select using (role = 'a);b' and tenant_id = x);");
    expect(unparsed).toEqual([]);
    expect(policies[0]!.qual).toBe("role = 'a);b' and tenant_id = x");
  });

  it("handles a quoted policy name", () => {
    const { policies } = parsePolicies(`create policy "Users can view own" on public.t for select using (id = auth.uid());`);
    expect(policies[0]).toMatchObject({ name: "Users can view own", qual: "id = auth.uid()" });
  });

  it("SURFACES a policy it cannot parse instead of dropping it — a failed parse must not read as clean", () => {
    const { policies, unparsed } = parsePolicies("create policy broken on public.t for select using (tenant_id = x");
    expect(policies).toEqual([]);
    expect(unparsed).toHaveLength(1);
    expect(unparsed[0]).toMatchObject({ table: "t", name: "broken" });
  });
});

describe("parseLivePolicies (#937 — drop/replace tracked, only the final live policy survives)", () => {
  it("folds policy rename and table rename/schema/drop lifecycle (#2142)", () => {
    const live = parseLivePolicies([
      { file: "1.sql", sql: "create policy old on public.docs using (true);" },
      { file: "2.sql", sql: "alter policy old on public.docs rename to current; alter table public.docs rename to records; alter table public.records set schema tenant;" },
    ]);
    expect(live.policies.map((p) => [p.schema, p.table, p.name])).toEqual([["tenant", "records", "current"]]);
    expect(parseLivePolicies([{ file: "3.sql", sql: "create policy p on public.gone using (true); drop table public.gone;" }]).policies).toEqual([]);
  });
  const leak = "create policy p on public.docs for select using (true);";
  const scoped = "create policy p on public.docs for select using (tenant_id = current_tenant_id());";

  it("returns a policy that is never dropped, with its file:line", () => {
    const live = parseLivePolicies([{ file: "0001.sql", sql: `\n${leak}` }]);
    expect(live.policies).toHaveLength(1);
    expect(live.policies[0]).toMatchObject({ table: "docs", name: "p", qual: "true", file: "0001.sql", line: 2 });
  });

  it("drops a policy removed by a LATER migration", () => {
    const live = parseLivePolicies([
      { file: "0001.sql", sql: leak },
      { file: "0002.sql", sql: "drop policy p on public.docs;" },
    ]);
    expect(live.policies).toEqual([]);
  });

  it("keeps the FINAL definition when a later migration drops then re-creates the same name", () => {
    const live = parseLivePolicies([
      { file: "0001.sql", sql: leak },
      { file: "0002.sql", sql: `drop policy p on public.docs;\n${scoped}` },
    ]);
    expect(live.policies).toHaveLength(1);
    expect(live.policies[0]).toMatchObject({ name: "p", qual: "tenant_id = current_tenant_id()", file: "0002.sql" });
  });

  it("respects within-file order: drop-then-recreate in ONE migration resolves to the recreate", () => {
    const live = parseLivePolicies([{ file: "0001.sql", sql: `${leak}\ndrop policy p on public.docs;\n${scoped}` }]);
    expect(live.policies).toHaveLength(1);
    expect(live.policies[0]!.qual).toBe("tenant_id = current_tenant_id()");
  });

  it("honours `drop policy if exists` and a quoted policy name", () => {
    const live = parseLivePolicies([
      { file: "0001.sql", sql: `create policy "read all" on public.docs for select using (true);` },
      { file: "0002.sql", sql: `drop policy if exists "read all" on public.docs;` },
    ]);
    expect(live.policies).toEqual([]);
  });

  it("applies the lifecycle to an UNPARSED policy too — a dropped unreadable policy is not carried", () => {
    const live = parseLivePolicies([
      { file: "0001.sql", sql: "create policy broken on public.docs for select using (tenant_id = x" },
      { file: "0002.sql", sql: "drop policy broken on public.docs;" },
    ]);
    expect(live.policies).toEqual([]);
    expect(live.unparsed).toEqual([]);
  });

  it("keeps two DISTINCT policies on the same table independent of each other", () => {
    const live = parseLivePolicies([
      { file: "0001.sql", sql: "create policy a on public.docs for select using (true);\ncreate policy b on public.docs for insert with check (true);" },
      { file: "0002.sql", sql: "drop policy a on public.docs;" },
    ]);
    expect(live.policies.map((p) => p.name)).toEqual(["b"]);
  });
});

describe("parseForeignKeys (#630 — generic FK columns → parent table)", () => {
  it("parses an inline column-level nullable FK (ATC tenants.tier_id → tier_definitions)", () => {
    const fks = parseForeignKeys(`
      create table public.tenants (
        id uuid primary key default gen_random_uuid(),
        tier_id uuid references public.tier_definitions(id)
      );`);
    expect(fks).toEqual([{ table_name: "tenants", column_name: "tier_id", ref_schema: "public", ref_table: "tier_definitions" }]);
  });

  it("defaults the ref schema to public when the reference is unqualified", () => {
    const fks = parseForeignKeys("create table t (\n  parent_id uuid references parents\n);");
    expect(fks).toEqual([{ table_name: "t", column_name: "parent_id", ref_schema: "public", ref_table: "parents" }]);
  });

  it("parses a table-level FOREIGN KEY constraint", () => {
    const fks = parseForeignKeys("create table t (\n  pid uuid,\n  foreign key (pid) references public.parents(id)\n);");
    expect(fks).toEqual([{ table_name: "t", column_name: "pid", ref_schema: "public", ref_table: "parents" }]);
  });

  it("parses an ALTER TABLE ... ADD CONSTRAINT ... FOREIGN KEY added after the table", () => {
    const fks = parseForeignKeys("create table t (id uuid, pid uuid);\nalter table only public.t add constraint t_pid_fk foreign key (pid) references public.parents(id);");
    expect(fks).toContainEqual({ table_name: "t", column_name: "pid", ref_schema: "public", ref_table: "parents" });
  });

  it("does not treat a table-level FOREIGN KEY line as an inline column named 'foreign'", () => {
    const fks = parseForeignKeys("create table t (\n  pid uuid,\n  foreign key (pid) references parents\n);");
    expect(fks.map((f) => f.column_name)).toEqual(["pid"]);
  });
});

describe("parseNotNullColumns (#630 — nullability drives FK omission vs parent-seeding)", () => {
  it("finds an inline NOT NULL column and omits a nullable one", () => {
    const nn = parseNotNullColumns("create table t (\n  id uuid primary key,\n  a text not null,\n  b text,\n  c uuid not null references parents\n);");
    const cols = nn.map((n) => n.column_name);
    expect(cols).toContain("a");
    expect(cols).toContain("c");
    expect(cols).not.toContain("b");
  });
});

describe("parseLiveTableNames (#640 — DROPped tables excluded, re-CREATE re-includes)", () => {
  it("folds comma drops, table renames and schema moves in statement order (#2142)", () => {
    expect(parseLiveTableNames([
      "create table public.a(id uuid); create table public.b(id uuid);",
      "drop table public.a, public.b; create table public.c(id uuid);",
      "alter table public.c rename to d; alter table public.d set schema tenant;",
    ].join("\n"))).toEqual([{ schema: "tenant", table: "d" }]);
  });
  it("excludes a table that is created then dropped", () => {
    const live = parseLiveTableNames("create table public.a (\n  id uuid\n);\ncreate table public.b (\n  id uuid\n);\ndrop table if exists public.b;");
    expect(live.map((t) => t.table)).toEqual(["a"]);
  });

  it("keeps a table that is dropped then re-created (last event wins)", () => {
    const live = parseLiveTableNames("create table public.email_log (\n  id uuid\n);\ndrop table if exists public.email_log;\ncreate table public.email_log (\n  id uuid,\n  tenant_id uuid\n);");
    expect(live.map((t) => t.table)).toEqual(["email_log"]);
  });
});

describe("parseArrayColumns (#641 — array columns need an array literal, not a scalar)", () => {
  it("detects text[] and type ARRAY columns, not scalars", () => {
    const arr = parseArrayColumns("create table t (\n  id uuid,\n  tags text[] not null,\n  scores integer array,\n  name text\n);");
    const cols = arr.map((a) => a.column_name);
    expect(cols).toEqual(["tags", "scores"]);
  });
});

describe("parseDroppedColumns (#642 — columns removed via ALTER TABLE DROP COLUMN)", () => {
  it("collects every DROP COLUMN clause of a multi-column ALTER, attributed to its table", () => {
    const sql = "create table public.quotes (\n  id uuid,\n  cruise_line text,\n  ship_name text\n);\nalter table public.quotes\n  drop column if exists cruise_line,\n  drop column if exists ship_name;";
    const dropped = parseDroppedColumns(sql).map((d) => `${d.table_name}.${d.column_name}`);
    expect(dropped).toEqual(["quotes.cruise_line", "quotes.ship_name"]);
  });
});

describe("parseLiveColumns (#643 — re-CREATEd table uses its final definition, not the union)", () => {
  it("uses the last CREATE's columns after a DROP+re-CREATE, dropping stale ones", () => {
    const sql = "create table public.email_log (\n  id uuid,\n  recipient_email text\n);\ndrop table if exists public.email_log;\ncreate table public.email_log (\n  id uuid,\n  to_email text\n);";
    const cols = parseLiveColumns(sql).filter((c) => c.table_name === "email_log").map((c) => c.column_name);
    expect(cols).toContain("to_email");
    expect(cols).not.toContain("recipient_email");
  });

  it("treats CREATE IF NOT EXISTS on an already-live table as a no-op (keeps the first)", () => {
    const sql = "create table public.t (\n  id uuid,\n  a text\n);\ncreate table if not exists public.t (\n  id uuid,\n  a text,\n  b text\n);";
    const cols = parseLiveColumns(sql).filter((c) => c.table_name === "t").map((c) => c.column_name);
    expect(cols.sort()).toEqual(["a", "id"]);
  });
});

describe("parseClassifiableColumns (#851/#852 — CREATE + ALTER ADD, recognized vs unknown types)", () => {
  it("includes columns added by ALTER TABLE ADD COLUMN, then drops one removed by a later ALTER", () => {
    const sql = `
      create table public.users (
        id uuid primary key,
        email text
      );
      alter table public.users add column ssn text;
      alter table users add column if not exists nickname text;
      alter table public.users drop column nickname;
    `;
    const { columns } = parseClassifiableColumns(sql);
    const names = columns.filter((c) => c.table_name === "users").map((c) => c.column_name).sort();
    expect(names).toEqual(["email", "id", "ssn"]); // nickname added then dropped → gone
  });

  it("routes an unrecognized-type column to unknownType (name-classifiable) instead of dropping it silently", () => {
    const sql = `
      create table public.people (
        id uuid primary key,
        gender gender_enum,
        balance money
      );
      alter table public.people add column status workflow_state;
    `;
    const { columns, unknownType } = parseClassifiableColumns(sql);
    expect(columns.map((c) => c.column_name)).toEqual(["id"]); // only the recognized-type column
    expect(unknownType.map((c) => `${c.column_name}:${c.data_type}`).sort()).toEqual([
      "balance:money",
      "gender:gender_enum",
      "status:workflow_state",
    ]);
  });

  it("reads a Prisma-quoted custom (enum) type in generated SQL as an unknown-type column", () => {
    const sql = `create table "Patient" (\n  "id" text not null,\n  "gender" "Gender" not null\n);`;
    const { unknownType } = parseClassifiableColumns(sql);
    expect(unknownType).toContainEqual({ table_name: "Patient", column_name: "gender", data_type: "gender" });
  });

  it("never reads a table-level constraint line as an unknown-type column", () => {
    const sql = `
      create table public.t (
        id uuid primary key,
        email text,
        constraint t_email_key unique (email),
        foreign key (id) references other (id)
      );
    `;
    expect(parseClassifiableColumns(sql).unknownType).toHaveLength(0);
  });
});


describe("PostgreSQL migration identifier spellings (#2129)", () => {
  it("does not collapse quoted uppercase schemas into bare lower-case schemas", () => {
    expect(parseLiveTableNames('CREATE TABLE PUBLIC.same_name (\n id uuid\n);\nCREATE TABLE "PUBLIC".same_name (\n id uuid\n);')).toEqual([
      { schema: "public", table: "same_name" }, { schema: "PUBLIC", table: "same_name" },
    ]);
  });
  it("folds bare case, accepts dollars and preserves quoted case", () => {
    expect(parseLiveTableNames('CREATE TABLE PUBLIC.Missing_Table (\n id uuid\n);\nCREATE TABLE tenant$archive.maintenance_heartbeats (\n id uuid\n);\nCREATE TABLE "ExactSchema"."ExactTable" (\n id uuid\n);')).toEqual([
      { schema: "public", table: "missing_table" }, { schema: "tenant$archive", table: "maintenance_heartbeats" }, { schema: "ExactSchema", table: "ExactTable" },
    ]);
  });
});

it("binds reused policy names to each CREATE occurrence before renaming", () => {
  const parts = ["create table public.a(id uuid); create policy p on public.a using (true);", "alter policy p on public.a rename to q;", "create policy p on public.a using (false);"];
  const together = parseLivePolicies([{ file: "001.sql", sql: parts.join("\n") }]);
  const split = parseLivePolicies(parts.map((sql, i) => ({ file: `${i}.sql`, sql })));
  const bodies = (rows: typeof together) => rows.policies.map(({ schema, table, name, qual }) => ({ schema, table, name, qual })).sort((a, b) => a.name.localeCompare(b.name));
  expect(bodies(together)).toEqual(bodies(split));
  expect(bodies(together)).toEqual([{ schema: "public", table: "a", name: "p", qual: "false" }, { schema: "public", table: "a", name: "q", qual: "true" }]);
});

it("keeps punctuation in quoted policy identities out of statement boundaries", () => {
  const result = parseLivePolicies([{ file: "001.sql", sql: 'create policy "p;)" on "a;b" using ("x)y" = 1);' }]);
  expect(result.unparsed).toEqual([]); expect(result.policies[0]).toMatchObject({ name: "p;)", table: "a;b", qual: '"x)y" = 1' });
});

// GitLab #3860: each declaration is read on its own, whatever stands around it in the file.
describe("parseDefinerFunctions over several declarations in one file", () => {
  const read = (sql: string) => parseDefinerFunctions(sql).map((f) => [f.name, f.argNames.join(","), f.line]);
  // Made-up declarations; each is one unit with what a reader should report for it.
  const units: { sql: string; reported?: [string, string]; at: number }[] = [
    { sql: "create function public.helper(p_a uuid) returns void language sql as $$ select 1 $$;", at: 0 },
    { sql: "create function public.before_as(p_b uuid)\nreturns void language plpgsql security definer as $$\nbegin update t set a = 1; end $$;", reported: ["before_as", "p_b"], at: 0 },
    { sql: "create or replace function after_body()\nreturns trigger as $fn$\nbegin update t set a = 2; return new; end\n$fn$ language plpgsql security definer;", reported: ["after_body", ""], at: 0 },
    { sql: "create function public.invoker() returns trigger as $$ begin return new; end $$ language plpgsql security invoker;", at: 0 },
    { sql: 'CREATE OR REPLACE FUNCTION "public"."quoted_name"(p_c uuid) RETURNS void\n    LANGUAGE "plpgsql" SECURITY DEFINER\n    AS $$ begin delete from t; end $$;', reported: ["quoted_name", "p_c"], at: 0 },
    { sql: "-- create function public.commented() security definer as $$ x $$;\n/* create function public.blocked() security definer as $$ x $$; */", at: 0 },
    { sql: "create function public.no_semicolon() returns void language sql as $function$ select 1 $function$", at: 0 },
    { sql: "create function public.says(p_d text default 'security definer') returns void language sql as $$ select 1 $$;", at: 0 },
  ];

  it.each([["in order", units], ["reversed", [...units].reverse()], ["each twice", [...units, ...units]]])("reports each definer function under its own name, parameters and line: %s", (_, order) => {
    const expected: [string, string, number][] = [];
    let line = 1;
    for (const unit of order) {
      if (unit.reported) expected.push([...unit.reported, line]);
      line += unit.sql.split("\n").length;
    }
    expect(read(order.map((u) => u.sql).join("\n"))).toEqual(expected);
  });

  // The names go into a finding's id and location, so a default's text must never come out as one.
  it.each([
    ["a quoted default holding commas", `p_a jsonb default '{"a":1,"k":"PLANTED"}', p_b int`, ["p_a", "p_b"]],
    ["a dollar-quoted default", `p_a text default $d$x,PLANTED$d$, p_b int`, ["p_a", "p_b"]],
    ["an escape string", `p_a text default E'x\\',PLANTED', p_b int`, ["p_a", "p_b"]],
    ["an unnamed parameter whose default follows with no space", `text='PLANTED'`, ["text"]],
    ["a default cut by a closing bracket", `p_a text default 'x),PLANTED'`, ["p_a"]],
    ["a doubled quote inside an ordinary default", `p_a text default 'use ''id, PLANTED''', p_b int`, ["p_a", "p_b"]],
    ["an empty string joined to a second one", `p_a text default ''|| 'q,PLANTED', p_b int`, ["p_a", "p_b"]],
    ["empty string defaults", `p_a text default '', p_b text default ''`, ["p_a", "p_b"]],
  ])("takes no name from %s", (_, params, names) => {
    const [fn] = parseDefinerFunctions(`create function public.f(${params}) returns void as $$ select 1 $$ language sql security definer;`);
    expect(fn!.argNames).toEqual(names);
  });

  it("prints the placeholder for the parameters of a declaration that stands in a string", () => {
    const [fn] = parseDefinerFunctions("select run('create function public.f(p_a text default ''x,PLANTED'', p_b int) returns void security definer as $b$ select 1 $b$');");
    expect(fn!.argNames).toEqual(["[…]"]);
  });

  // A quote the reader believes too long hides the function it stands in, and the ones behind it.
  const lost: [string, string, string[]][] = [
    ["an escape string continued on the next line", "p_b text default E'a'\n 'it\\'s, v', p_c int", ["p_b", "p_c"]],
    ["the same with a line comment between", "p_b text default E'a' -- it's\n 'it\\'s, v'", ["p_b"]],
    ["the same with a closing bracket in the second part", "p_b text default E'a'\n 'it\\'s) v', p_c int", ["p_b", "p_c"]],
    ["a quote left open", "p_a text, p_b text default 'x,y", ["[…]"]],
    ["an escape string left open", "p_b text default E'x\\',y", ["[…]"]],
    ["a quote left open before a quoted default", "p_a text default 'x, p_b text default 'y'", ["[…]"]],
    ["a quote left open behind a call", "p_a text default g(1), p_b text default ';x", ["[…]"]],
    ["a quoted name left open", 'p_b "text, p_c int', ["[…]"]],
  ];
  it.each(lost)("reports a function whose parameter default is %s, alone and among others", (_, params, names) => {
    const one = (name: string, list: string): string => `create function public.${name}(${list}) returns void language sql security definer as $$ update t set role = 'admin' $$;\n`;
    const others = [one("before", "p uuid"), one("after", "q int -- don't\n, r int"), "create function public.plain(p uuid) returns void language sql as $$ select 'a' $$;\n"] as const;
    const odd = one("odd", params);
    const reported = (sql: string) => parseDefinerFunctions(sql).map((fn) => [fn.name, fn.source]);
    const body = " update t set role = 'admin' ";
    expect(parseDefinerFunctions(odd).map((fn) => [fn.name, fn.argNames, fn.source])).toEqual([["odd", names, body]]);
    expect(reported(others[0] + odd + others[2] + others[1])).toEqual([["before", body], ["odd", body], ["after", body]]);
    expect(reported(odd + others[1] + odd + others[0])).toEqual([["odd", body], ["after", body], ["odd", body], ["before", body]]);
  });

  it("names the definer function behind a plain one whose default is left open, and not the plain one", () => {
    const plain = "create function public.plain(p text default 'x,y) returns void language sql as $$ select 'a' $$;\n";
    expect(read(`${plain}create function public.writer(p uuid) returns void language sql security definer as $$ update t set role = 'admin' $$;\n`)).toEqual([["writer", "[…]", 2]]);
  });

  it("reports the function behind a declaration that stands in a string", () => {
    const inString = "do $d$ begin execute 'create function public.f(p_a text default ''x'') returns void language sql security definer as $x$ delete from t $x$'; end $d$;\n";
    expect(read(`${inString}create function public.g(p uuid) returns void language sql security definer as $$ update t set role = 'admin' $$;\n`)).toEqual([["f", "[…]", 1], ["g", "p", 2]]);
  });

  it("reports the function behind a dollar-quoted block that holds text reading like a declaration", () => {
    expect(read("do $$ begin raise notice 'create function helper()'; end $$;\ncreate function public.g(p uuid) returns void language sql security definer as $$ update t set role = 'admin' $$;\n")).toEqual([["g", "p", 2]]);
  });

  it("keeps a function whose default quotes another declaration behind a bracketed type", () => {
    expect(read("create function public.f(p_n numeric(10,2), p text default 'create function public.z(a int)') returns void language sql security definer as $$ delete from t $$;")).toEqual([["f", "p_n,p", 1]]);
  });

  it("judges a body with comments removed by the quoting PostgreSQL uses", () => {
    const [fn] = parseDefinerFunctions("create function public.f() returns void security definer as $$\nbegin\n  perform g($c$a--b$c$); /* it's /* nested */ */ update t set a = 1; -- auth.uid()\n  perform h($c$/*$c$, E'\\'--', \"--\"); delete from u;\nend $$ language plpgsql;");
    expect(fn!.body).not.toMatch(/auth\.uid|it's|nested/);
    expect(fn!.body).toContain("update t set a = 1;");
    expect(fn!.body).toContain("delete from u;");
    expect(fn!.body).toHaveLength(fn!.source.length);
    expect(fn!.source).toContain("-- auth.uid()");
  });

  it("keeps the statement behind a block comment that never ends", () => {
    const [fn] = parseDefinerFunctions("create function public.f() security definer as $$ /* open; update t set a = 1; $$;");
    expect(fn!.body).toContain("update t set a = 1;");
  });

  it("goes on behind a block comment that never ends, and still removes the comments after it", () => {
    const [inBody, behind] = parseDefinerFunctions("create function public.f() security definer as $$ /* open /* in */; -- auth.uid()\n update t set a = 1; /* auth.uid() */ $$;\n/* open\ncreate function public.g() security definer as $$ -- auth.uid()\n delete from t; /* auth.uid() */ $$;");
    expect(inBody!.body).toMatch(/^ \/\* open +; +\n update t set a = 1; +$/);
    expect(behind!.body).toMatch(/^ +\n delete from t; +$/);
  });

  // What stands ahead of the function, and whether the block comment it opens goes on to the closer behind the function.
  it.each([
    ["COPY to stdout", "copy public.t to stdout;\n/*\n", false],
    ["COPY from a file", "copy public.t from '/tmp/rows';\n/*\n", false],
    ["COPY of a query on a table named stdin", "copy (select a from stdin) to stdout;\n/*\n", false],
    ["a string that reads like COPY", "select 'copy t from stdin;';\n/*\n", false],
    ["a comment that reads like COPY", "-- copy t from stdin;\n/*\n", false],
    ["a backslash behind other text on its line", "select '\\' /*\n", false],
    ["rows that have ended", "copy public.t from stdin;\na\n\\.\n/*\n", false],
    ["a row like an end-of-data line", "copy public.t from stdin;\n\\.x\n\\\\.\n/*\n\\.\n", true],
    ["COPY with its words parted by comments", "copy public.t /* c */ (a, b) from -- c\n stdin;\n/*\n\\.\n", true],
    ["a second COPY behind the first one's rows", "copy a from stdin;\n'\n\\.\ncopy b from stdin;\n/*\n\\.\n", true],
  ])("tells a block comment from a line that is not SQL: %s", (_, before, reported) => {
    const end = before.includes("\\.\n") ? "" : "\\.\n";
    expect(read(`${before}create function public.f() returns void security definer as $$ delete from t $$;\n*/\n${end}`).map(([name]) => name)).toEqual(reported ? ["f"] : []);
  });

  it("reads a function that creates a function: the outer one when it is definer, else the inner", () => {
    const inner = "create function public.inner_one() returns void security definer as $b$ select 1 $b$ language sql;";
    const outer = (mode: string) => `create function public.outer_one() returns void language plpgsql ${mode} as $a$ begin ${inner} end $a$;`;
    expect(read(outer("security definer")).map(([name]) => name)).toEqual(["outer_one"]);
    expect(read(outer("security invoker")).map(([name]) => name)).toEqual(["inner_one"]);
  });

  // The bound: whatever a file leaves open, the reader steps over each character a few times at most.
  it.each([
    ["headers that never reach a body", (i: number) => `create function f${i}() `],
    ["headers inside one string that is then left open", (i: number) => (i === 0 ? "create function a() ' " : i === 1999 ? "' " : "create function a() ")],
    ["a string left open in every dollar quote", (i: number) => `$t${i}$ ' $t${i}$ `],
    ["bodies that close only at the end of the file", (i: number) => `create function f() security definer as $t${i}$ `],
    ["nested comment openers", () => "/* "],
    ["plain functions written inside each other", (i: number) => `create function f${i}() as $t${i}$ `],
    ["functions written inside each other with no `as`", (i: number) => `create function f${i}() $t${i}$ `],
    ["escape strings that end in an escaped quote", () => "create function a() E'\\' "],
    ["COPY statements with no end-of-data line, each with a comment opener", () => "copy t from stdin;\nimage/*\n"],
    ["COPY blocks that each hold a comment opener", () => "copy t from stdin;\nimage/*\n\\.\n"],
    ["psql lines that each hold a comment opener", () => "\\! ls /*\n"],
    ["a comment left open in every dollar quote", (i: number) => `$t${i}$ /* `],
    ["a comment that closes only behind the dollar quote it stands in", (i: number) => `/* $u${i}$ /* $u${i}$ */ `],
  ])("steps over a file in proportion to its size: %s", (_, part) => {
    const parts = Array.from({ length: 2000 }, (_, i) => part(i));
    const sql = parts.join("") + Array.from({ length: 2000 }, (_, i) => `$t${1999 - i}$ `).join("") + "x".repeat(20_000);
    const work = { characters: 0 };
    parseDefinerFunctions(sql, work);
    expect(work.characters).toBeGreaterThan(0);
    expect(work.characters).toBeLessThan(4 * sql.length);
  });

  // A list that is not read cleanly is read a second time, on to the next few declarations and never to the end of the file.
  it.each([
    ["lists with a quote left open, each body closing at the end of the file", (i: number) => `create function f(p text default 'x) returns void as $t${i}$ `],
    ["lists with a dollar quote in a quote left open", (i: number) => `create function f('$t${i}$x) `],
    ["escape strings that each go on into the next declaration", () => "create function f(p text default E'--'\n') "],
  ])("steps over a file in proportion to its size where no list ends: %s", (_, part) => {
    const sql = Array.from({ length: 2000 }, (_, i) => part(i)).join("") + Array.from({ length: 2000 }, (_, i) => `$t${1999 - i}$ `).join("") + "x".repeat(20_000);
    const work = { characters: 0 };
    parseDefinerFunctions(sql, work);
    expect(work.characters).toBeGreaterThan(sql.length);
    expect(work.characters).toBeLessThan(10 * sql.length);
  });
});

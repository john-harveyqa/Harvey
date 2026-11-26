// GitLab #1346 — paired controls on an ACTUAL PostgreSQL engine. Each scenario applies a committed
// migration history to a real database, optionally diverges the "deployed" state by hand, and runs the
// shipping connected scan (runSupabaseScan, hosted mode) whose drift SQL is executed — read-only — on
// that database. The positive control must report the drift; the negative control, built from the same
// migrations without the divergence, must report none. Nothing here is a catalog-shaped fixture.
//
// Engine: PGlite (PostgreSQL compiled to WASM, in-process) by default, so no Docker is needed. Its WASM
// memory is not bounded by the light worker's heap cap, so this file runs alone in the pg-controls lane
// (tools/pg-controls.vitest.config.ts, `pnpm test:pg-controls`), not in the light suite. Set
// HARVEY_DRIFT_PG_URL to a throwaway server to run the identical controls
// against it (each scenario uses its own schemas, and everything it creates is dropped afterwards).
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { validateFindings, type Finding, type FindingsDocument, type ReportMeta } from "../findings.js";
import { buildResidualScopeInventory } from "../residual-scope.js";
import { runSupabaseScan } from "./supabase.js";

interface Db { exec(sql: string): Promise<void>; query(sql: string): Promise<unknown[]>; version: string; close(): Promise<void> }

async function openDb(): Promise<Db> {
  const url = process.env.HARVEY_DRIFT_PG_URL;
  if (url) {
    const { default: postgres } = await import("postgres");
    const sql = postgres(url, { max: 1, onnotice: () => {} });
    const version = String(((await sql.unsafe("select version() as v")) as unknown as { v: string }[])[0]!.v);
    return { exec: async (text) => { await sql.unsafe(text).simple(); }, query: async (text) => [...(await sql.unsafe(text))], version, close: () => sql.end() };
  }
  const db = new PGlite();
  const version = String((await db.query<{ v: string }>("select version() as v")).rows[0]!.v);
  return { exec: async (text) => { await db.exec(text); }, query: async (text) => (await db.query(text)).rows, version, close: () => db.close() };
}

let db: Db;
const dirs: string[] = [];
const created: { schemas: string[]; roles: string[] } = { schemas: [], roles: [] };
const unique = `${process.pid}`;

beforeAll(async () => { db = await openDb(); });
afterAll(async () => {
  for (const schema of created.schemas) await db.exec(`drop schema if exists ${schema} cascade`);
  for (const role of created.roles) await db.exec(`drop owned by ${role}; drop role if exists ${role}`);
  await db.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const DRIFT_QUERY = /catalogAccessible|extensionOwned|policyname|attnotnull/;

// The Management API, answered by the real database for the drift reads and by inert values for the
// unrelated checks of the same scan. Every drift read runs inside a READ ONLY transaction, so a write
// in the shipping SQL would fail the control rather than mutate the database it is comparing.
function bridge(role?: string): typeof fetch {
  return (async (url: string | URL | Request, init?: RequestInit) => {
    const path = String(url);
    if (path.includes("/advisors/")) return Response.json({ lints: [] });
    if (path.endsWith("/config/auth")) return Response.json({});
    if (path.endsWith("/postgrest")) return Response.json({ db_schema: "public" });
    const { query, read_only } = JSON.parse(String(init?.body)) as { query: string; read_only: boolean };
    if (read_only !== true) throw new Error("drift query lost the read-only boundary");
    if (query.includes("'cron') as exists")) return Response.json([{ exists: false }]);
    if (!DRIFT_QUERY.test(query)) return Response.json([]);
    await db.exec("begin transaction read only");
    try {
      if (role) await db.exec(`set local role ${role}`);
      return Response.json(await db.query(query));
    } finally { await db.exec("rollback"); }
  }) as typeof fetch;
}

interface Scenario { schemas: string[]; migrations: string[]; divergence?: string; role?: string }

// Apply the migrations as the deployed history, then the divergence, then scan.
async function scan(name: string, scenario: Scenario): Promise<Finding[]> {
  const schemas = scenario.schemas.map((s) => `${s}_${name}_${unique}`.toLowerCase());
  // Scenario schema names are chosen to occur in the SQL only as schema names.
  const rename = (sql: string) => scenario.schemas.reduce((text, s, i) => text.replace(new RegExp(`\\b${s}\\b`, "g"), schemas[i]!), sql);
  created.schemas.push(...schemas);
  const dir = mkdtempSync(join(tmpdir(), "harvey-column-drift-pg-")); dirs.push(dir);
  await db.exec(schemas.map((s) => `create schema ${s};`).join("\n"));
  scenario.migrations.forEach((sql, i) => writeFileSync(join(dir, `${String(i + 1).padStart(3, "0")}_migration.sql`), rename(sql)));
  for (const sql of scenario.migrations) await db.exec(rename(sql));
  if (scenario.divergence) await db.exec(rename(scenario.divergence));
  const findings = await runSupabaseScan({ projectRef: "pg-control", managementApiToken: "fixture-token", fetchImpl: bridge(scenario.role), migrationsDir: dir, driftSchemas: schemas });
  return findings.map((f) => ({ ...f, id: schemas.reduce((id, s, i) => id.split(s).join(scenario.schemas[i]!), f.id) }));
}

const columnIds = (findings: Finding[]): string[] => findings.filter((f) => f.id.startsWith("SB-DRIFT-COLUMN-")).map((f) => f.id).sort();
const scopeRow = (findings: Finding[]): Finding => findings.find((f) => f.id === "SB-DRIFT-COLUMNS-00")!;

const ORDERS = ["create table app.orders (\n  id uuid primary key,\n  total numeric not null,\n  note text\n);"];

describe(`column drift controls on a real PostgreSQL engine (GitLab #1346)`, () => {
  it("runs on an actual PostgreSQL server", () => {
    expect(db.version).toMatch(/^PostgreSQL \d+/);
  });

  it("existing and missing in-scope columns: identical deployment reports none, a dropped and an added column are reported", async () => {
    const negative = await scan("idneg", { schemas: ["app"], migrations: ORDERS });
    expect(columnIds(negative)).toEqual([]);
    expect(scopeRow(negative).evidence).toContain("TABLES COMPARED FOR IDENTITY: 1.");
    expect(scopeRow(negative).evidence).toContain("IDENTITY POPULATION: 3 migration columns and 3 deployed columns");

    const positive = await scan("idpos", { schemas: ["app"], migrations: ORDERS, divergence: "alter table app.orders drop column note; alter table app.orders add column legacy_code text;" });
    expect(columnIds(positive)).toEqual(["SB-DRIFT-COLUMN-MISSING-app.orders-note", "SB-DRIFT-COLUMN-UNMANAGED-app.orders-legacy_code"]);
  });

  it("changed nullability, in both directions, is its own finding and not an identity finding", async () => {
    expect(columnIds(await scan("nullneg", { schemas: ["app"], migrations: ORDERS }))).toEqual([]);
    const positive = await scan("nullpos", { schemas: ["app"], migrations: ORDERS, divergence: "alter table app.orders alter column total drop not null; alter table app.orders alter column note set not null;" });
    expect(columnIds(positive)).toEqual(["SB-DRIFT-COLUMN-NULLABILITY-app.orders-note", "SB-DRIFT-COLUMN-NULLABILITY-app.orders-total"]);
    const total = positive.find((f) => f.id.endsWith("-total"))!;
    expect(total.title).toContain("nullable on the deployed database but NOT NULL in the migrations");
    expect(total.evidence).toContain("attnotnull is false");
    expect(positive.find((f) => f.id.endsWith("-note"))!.title).toContain("NOT NULL on the deployed database but nullable in the migrations");
    expect(scopeRow(positive).evidence).toContain("NULLABILITY POPULATION: 3 columns present on both sides");
  });

  it("a dropped primary key leaves its columns NOT NULL, as the fold expects; dropping that NOT NULL by hand is drift", async () => {
    const migrations = ["create table app.keys (x int, y int);\nalter table app.keys add primary key (x);\nalter table app.keys drop constraint keys_pkey;"];
    expect(columnIds(await scan("pkneg", { schemas: ["app"], migrations }))).toEqual([]);
    expect(columnIds(await scan("pkpos", { schemas: ["app"], migrations, divergence: "alter table app.keys alter column x drop not null;" }))).toEqual(["SB-DRIFT-COLUMN-NULLABILITY-app.keys-x"]);
  });

  it("identifiers compare as PostgreSQL stores them (63-byte clip at a multibyte boundary, ASCII-only folding); dropping one is drift", async () => {
    const long = `customer_${"x".repeat(70)}`;
    const wide = `${"a".repeat(62)}é_tail`;
    const migrations = [`create table app.wide (${long} int not null, "${wide}" text, CRÈME int);`];
    const negative = await scan("longneg", { schemas: ["app"], migrations });
    expect(columnIds(negative)).toEqual([]);
    expect(scopeRow(negative).evidence).toContain("IDENTITY POPULATION: 3 migration columns and 3 deployed columns");
    const positive = await scan("longpos", { schemas: ["app"], migrations, divergence: `alter table app.wide drop column ${long};` });
    expect(columnIds(positive)).toEqual([`SB-DRIFT-COLUMN-MISSING-app.wide-${long.slice(0, 63)}`]);
  });

  it("duplicate table and column names across schemas are compared per schema, never matched across them", async () => {
    const migrations = ["create table alpha.t (x int not null, y int);\ncreate table beta.t (x int, y int);"];
    expect(columnIds(await scan("dupneg", { schemas: ["alpha", "beta"], migrations }))).toEqual([]);
    const positive = await scan("duppos", { schemas: ["alpha", "beta"], migrations, divergence: "alter table beta.t alter column x set not null; alter table alpha.t drop column y;" });
    expect(columnIds(positive)).toEqual(["SB-DRIFT-COLUMN-MISSING-alpha.t-y", "SB-DRIFT-COLUMN-NULLABILITY-beta.t-x"]);
  });

  it("rename, drop and re-create histories fold to the final state, and a deployment that diverged from it is reported with the history", async () => {
    const migrations = [
      "create table hist.items (id int primary key, legacy text not null, keep_me int);",
      "alter table hist.items rename column legacy to label;\nalter table hist.items alter column label drop not null;",
      "drop table hist.items;\ncreate table if not exists hist.items (id int primary key, label text not null);\nalter table hist.items add column extra int;",
      "alter table hist.items rename to things;\nalter table hist.things drop column extra;\nalter table hist.things add column extra text not null default '';",
      "alter table hist.things add constraint things_label_key unique (label);\nalter table hist.things alter column extra drop not null;\nalter table hist.things rename column extra to note;",
    ];
    const negative = await scan("histneg", { schemas: ["hist"], migrations });
    // A union of every definition would expect keep_me and a NOT NULL extra; the lifecycle does not.
    expect(columnIds(negative)).toEqual([]);
    expect(scopeRow(negative).evidence).toContain("IDENTITY POPULATION: 3 migration columns and 3 deployed columns on hist");

    const positive = await scan("histpos", { schemas: ["hist"], migrations, divergence: "alter table hist.things rename column label to legacy;" });
    expect(columnIds(positive)).toEqual(["SB-DRIFT-COLUMN-MISSING-hist.things-label", "SB-DRIFT-COLUMN-UNMANAGED-hist.things-legacy"]);
    expect(positive.find((f) => f.id.endsWith("-label"))!.evidence).toMatch(/created at 003_migration\.sql:2/);
  });

  it("an inaccessible schema is disclosed unassessed and never accused; the same database read with access reports the drift", async () => {
    const role = `drift1346_reader_${unique}`;
    created.roles.push(role);
    // Membership is what lets a non-superuser admin SET ROLE on PostgreSQL 16+ (MEASURED 2026-10-31: the
    // Supabase 17.6 image's postgres role could not, and the bridge's read then failed rather than ran).
    // The grantee is named literally: `GRANT ... TO current_user` crashed that image's backend (SIGSEGV).
    const me = String((await db.query("select current_user as me") as { me: string }[])[0]!.me);
    const member = (name: string) => db.exec(`create role ${name} nologin; grant ${name} to "${me}"`);
    await member(role);
    const migrations = ["create table open.notes (id int, body text not null);\ncreate table vault.secrets (id int, value text not null);"];
    const divergence = "alter table vault.secrets drop column value;";
    const withoutUsage = await scan("denied", { schemas: ["open", "vault"], migrations, divergence, role });
    // The role holds USAGE on neither scenario schema, so neither catalog is read.
    expect(columnIds(withoutUsage)).toEqual([]);
    expect(scopeRow(withoutUsage).evidence).toMatch(/UNASSESSED SCHEMAS: 2 \(open_denied_\d+: schema absent or catalog access not established for the connected role; vault_denied_\d+: schema absent or catalog access not established/);

    const grantRole = `drift1346_granted_${unique}`;
    created.roles.push(grantRole);
    await member(grantRole);
    const granted = await scan("granted", { schemas: ["open", "vault"], migrations, divergence: `${divergence}\ngrant usage on schema open, vault to ${grantRole};`, role: grantRole });
    expect(columnIds(granted)).toEqual(["SB-DRIFT-COLUMN-MISSING-vault.secrets-value"]);
    expect(scopeRow(granted).evidence).toContain("UNASSESSED SCHEMAS: 0;");

    const partial = await scan("partial", { schemas: ["open", "vault"], migrations, divergence: `${divergence}\ngrant usage on schema open to ${role};`, role });
    expect(columnIds(partial)).toEqual([]);
    expect(scopeRow(partial).evidence).toMatch(/UNASSESSED SCHEMAS: 1 \(vault_partial_\d+: schema absent or catalog access not established/);
    expect(scopeRow(partial).evidence).toContain("TABLES COMPARED FOR IDENTITY: 1.");
  });

  it("DDL inside a DO block makes its table unassessed instead of reporting the column it adds as unmanaged", async () => {
    const plain = ["create table app.profiles (id int primary key);"];
    const divergence = "alter table app.profiles add column nickname text;";
    expect(columnIds(await scan("dopos", { schemas: ["app"], migrations: plain, divergence }))).toEqual(["SB-DRIFT-COLUMN-UNMANAGED-app.profiles-nickname"]);
    const guarded = [...plain, "do $$ begin\n  if not exists (select 1 from information_schema.columns where column_name = 'nickname') then\n    alter table app.profiles add column nickname text;\n  end if;\nend $$;"];
    const negative = await scan("doneg", { schemas: ["app"], migrations: guarded });
    expect(columnIds(negative)).toEqual([]);
    expect(scopeRow(negative).evidence).toMatch(/UNASSESSED FOR IDENTITY: app_doneg_\d+\.profiles \(DDL inside a DO block is conditional or dynamic and is not folded; 002_migration\.sql:1\)/);
  });

  it("a partitioned table is a deployed table, so its columns are compared rather than the table being reported missing", async () => {
    const migrations = ["create table app.events (id int not null, kind text, at date not null) partition by range (at);"];
    const negative = await scan("partneg", { schemas: ["app"], migrations });
    expect(negative.filter((f) => f.id.startsWith("SB-DRIFT-TABLE-")).map((f) => f.id)).toEqual([]);
    expect(columnIds(negative)).toEqual([]);
    const positive = await scan("partpos", { schemas: ["app"], migrations, divergence: "alter table app.events alter column kind set not null;" });
    expect(columnIds(positive)).toEqual(["SB-DRIFT-COLUMN-NULLABILITY-app.events-kind"]);
  });
});

// The producer-to-report seam: the shipping scan's output, through the residual-scope inventory, into
// the assembled client HTML. Removing the live column read or the comparison turns this red.
describe("column drift reaches the delivered report (GitLab #1346)", () => {
  it("delivers the column finding, its scope row and the implemented residual row to the client HTML", async () => {
    const findings = await scan("report", { schemas: ["app"], migrations: ORDERS, divergence: "alter table app.orders drop column note;" });
    // Exactly the dropped column: an empty live read would report every column missing.
    expect(columnIds(findings)).toEqual(["SB-DRIFT-COLUMN-MISSING-app.orders-note"]);
    const missing = findings.find((f) => f.id === "SB-DRIFT-COLUMN-MISSING-app.orders-note");
    const scope = scopeRow(findings);
    expect(scope.evidence).toContain("UNASSESSED TABLES: 0 for identity, 0 for nullability");

    const root = mkdtempSync(join(tmpdir(), "harvey-column-drift-report-")); dirs.push(root);
    writeFileSync(join(root, "README.md"), "fixture\n");
    const meta: ReportMeta = { client: "Synthetic", subtitle: "Column drift", date: "2026-10-31", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase", headline: "Deployed columns", scope: "Synthetic catalog", methodology: "M1", outOfScope: "Production rows" };
    const residualScope = buildResidualScopeInventory(root, { revision: meta.commit, generatedAt: "2026-10-31T00:00:00.000Z", priorFindings: findings });
    const row = residualScope.rows.find((r) => r.id === "database-drift-deployed-column-shape")!;
    expect(row).toMatchObject({ status: "implemented", population: { examined: 2, unresolved: 0 }, sourceFindingIds: ["SB-DRIFT-COLUMNS-00"] });
    const document: FindingsDocument = JSON.parse(JSON.stringify({ meta, findings, residualScope })) as FindingsDocument;
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    expect(html).toContain(esc(missing!.title));
    expect(html).toContain(esc(missing!.evidence));
    expect(html).toContain(esc(scope.evidence));
    expect(html).toContain('data-residual-scope-id="database-drift-deployed-column-shape"');
    expect(html).toContain(esc(row.coverage));
  });
});

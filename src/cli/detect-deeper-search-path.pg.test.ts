// GitLab #2263 — detect-deeper's statements against a REAL PostgreSQL engine whose search_path puts a target-owned
// schema ahead of pg_catalog, as a role or database default can (`alter role ... set search_path = shadow,
// pg_catalog`). The shadow schema holds a pg_tables and a pg_policies view that show nothing and a
// has_table_privilege, pg_has_role, has_schema_privilege and pg_get_functiondef that answer falsely. With every name
// qualified, the findings under that path are the findings under the default path; an unqualified statement reads
// the shadow and loses them.
//
// Engine: PGlite (PostgreSQL compiled to WASM, in-process), in the pg-controls lane (tools/pg-controls.vitest.config.ts)
// like the other *.pg.test.ts files. Set HARVEY_DETECT_DEEPER_PG_URL to a throwaway server (a superuser on it) to run
// the same case there; everything it creates is dropped afterwards.
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runDetectDeeper } from "./detect-deeper.js";

interface Db { exec(sql: string): Promise<void>; query(sql: string, params?: unknown[]): Promise<Record<string, unknown>[]>; close(): Promise<void> }

async function openDb(): Promise<Db> {
  const url = process.env.HARVEY_DETECT_DEEPER_PG_URL;
  if (url) {
    const { default: postgres } = await import("postgres");
    const sql = postgres(url, { max: 1, onnotice: () => {} });
    return { exec: async (text) => { await sql.unsafe(text).simple(); }, query: async (text, params) => [...(await sql.unsafe(text, params as never[]))], close: () => sql.end() };
  }
  const db = new PGlite();
  return { exec: async (text) => { await db.exec(text); }, query: async (text, params) => (await db.query<Record<string, unknown>>(text, params)).rows, close: () => db.close() };
}

const tag = `h2263_${process.pid}`;
const SETUP = `
  do $$ begin
    if not exists (select from pg_roles where rolname = 'anon') then create role anon nologin; end if;
    if not exists (select from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
    if not exists (select from pg_roles where rolname = 'service_role') then create role service_role nologin bypassrls; end if;
  end $$;
  create schema ${tag};
  grant usage on schema ${tag} to anon, authenticated, service_role;
  create table ${tag}.denied (id int, tenant_id uuid);
  alter table ${tag}.denied enable row level security;
  grant select on ${tag}.denied to authenticated;
  create table ${tag}.rows (id int, tenant_id uuid);
  alter table ${tag}.rows enable row level security;
  create policy everyone on ${tag}.rows for select using (true);
  create function ${tag}.read_row(row_id int) returns int language sql security definer as $f$ select row_id $f$;
  grant execute on function ${tag}.read_row(int) to anon;

  create schema ${tag}_shadow;
  create view ${tag}_shadow.pg_tables as select * from pg_catalog.pg_tables where false;
  create view ${tag}_shadow.pg_policies as select * from pg_catalog.pg_policies where false;
  create function ${tag}_shadow.has_table_privilege(oid, oid, text) returns boolean language sql as $f$ select false $f$;
  create function ${tag}_shadow.has_schema_privilege(oid, oid, text) returns boolean language sql as $f$ select false $f$;
  create function ${tag}_shadow.pg_has_role(oid, oid, text) returns boolean language sql as $f$ select false $f$;
  create function ${tag}_shadow.pg_get_functiondef(oid) returns text language sql as $f$ select 'create function x() as $b$ begin end $b$' $f$;
`;

describe("detect-deeper's statements name nothing through search_path, on a real engine (GitLab #2263)", () => {
  let db: Db;
  beforeAll(async () => {
    db = await openDb();
    await db.exec(SETUP);
  });
  afterAll(async () => {
    if (!db) return;
    await db.exec(`reset search_path; drop schema if exists ${tag} cascade; drop schema if exists ${tag}_shadow cascade;`);
    await db.close();
  });

  const findingsUnder = async (searchPath: string): Promise<string[]> => {
    await db.exec(`set search_path = ${searchPath}`);
    const sql = { unsafe: (text: string, params?: unknown[]) => db.query(text, params) };
    const { findings } = await runDetectDeeper(sql as never, new Set(), { tenantKey: "tenant_id" });
    return findings.filter((f) => f.location.includes(tag)).map((f) => JSON.stringify([f.id, f.location, f.severity, f.title, f.evidence])).sort();
  };

  it("finds the same definer, grant and policy rows with the target's schema ahead of pg_catalog", async () => {
    const plain = await findingsUnder(`"$user", public`);
    // Each of the three reads is exercised: the definer, the no-policy grant and the policy review all produce a row.
    expect(plain.some((f) => f.includes(`${tag}.read_row`))).toBe(true);
    expect(plain.some((f) => f.includes(`${tag}.denied`))).toBe(true);
    expect(plain.some((f) => f.includes(`${tag}.rows`))).toBe(true);
    expect(await findingsUnder(`${tag}_shadow, pg_catalog`)).toEqual(plain);
  });
});

// GitLab #2263 / #1985 — the CLI's own session, which needs a server the driver can dial (not PGlite): a write sent
// through it is refused by PostgreSQL, even after the session default is turned off inside it.
describe.runIf((process.env.HARVEY_DETECT_DEEPER_PG_URL ?? "") !== "")("detect-deeper's session refuses a write on a real server (GitLab #2263)", () => {
  it.each([
    ["a write", `create table public.${tag}_write (id int)`],
    ["a write after the session default is lifted", `select pg_catalog.set_config('default_transaction_read_only', 'off', false); create table public.${tag}_write (id int)`],
  ])("refuses %s with SQLSTATE 25006 and leaves nothing behind", async (_label, write) => {
    const { withReadOnlySession } = await import("./detect-deeper.js");
    const url = process.env.HARVEY_DETECT_DEEPER_PG_URL!;
    await expect(withReadOnlySession(url, (sql) => sql.unsafe(write).then((rows) => rows))).rejects.toMatchObject({ code: "25006" });
    const { default: postgres } = await import("postgres");
    const admin = postgres(url, { max: 1, onnotice: () => {} });
    try {
      expect((await admin.unsafe(`select pg_catalog.to_regclass('public.${tag}_write') is null as "absent"`))[0]!.absent).toBe(true);
    } finally {
      await admin.unsafe(`drop table if exists public.${tag}_write`);
      await admin.end();
    }
  });
});

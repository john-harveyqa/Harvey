// GitLab #2271 — the M10 live classifier's statements against a REAL PostgreSQL engine whose search_path puts a
// target-owned schema ahead of pg_catalog, as a role or database default can (`alter role ... set search_path = shadow,
// pg_catalog`). The shadow schema holds pg_namespace, pg_class, pg_attribute and pg_seclabel views that show nothing,
// and a `text` type the value sampler's cast would otherwise reach. With every name qualified, the M10 data map and the
// sampled values under that path are the ones under the default path; an unqualified statement reads the shadow and
// loses them.
//
// Engine: PGlite (PostgreSQL compiled to WASM, in-process), in the pg-controls lane (tools/pg-controls.vitest.config.ts)
// like the other *.pg.test.ts files. Set HARVEY_M10_SEARCH_PATH_PG_URL to a throwaway server (a superuser on it) to run
// the same case there; everything it creates is dropped afterwards.
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildDataMap, makeLiveSampler } from "../tools/pii-classify.mjs";
import { loadProtectionCatalog } from "./pii-protection-review-catalog.js";

interface Db { exec(sql: string): Promise<void>; query(sql: string, params?: unknown[]): Promise<Record<string, unknown>[]>; close(): Promise<void> }

async function openDb(): Promise<Db> {
  const url = process.env.HARVEY_M10_SEARCH_PATH_PG_URL;
  if (url) {
    const { default: postgres } = await import("postgres");
    const sql = postgres(url, { max: 1, onnotice: () => {} });
    return { exec: async (text) => { await sql.unsafe(text).simple(); }, query: async (text, params) => [...(await sql.unsafe(text, params as never[]))], close: () => sql.end() };
  }
  const db = new PGlite();
  return { exec: async (text) => { await db.exec(text); }, query: async (text, params) => (await db.query<Record<string, unknown>>(text, params)).rows, close: () => db.close() };
}

// The sampler is written as a postgres.js tagged template. This renders it as postgres.js does (an identifier quoted, a
// value sent as a parameter) and sends it to the engine.
function taggedTemplate(db: Db): (first: unknown, ...values: unknown[]) => unknown {
  return (first, ...values) => {
    if (!Array.isArray(first)) return { identifier: String(first) };
    const params: unknown[] = [];
    const text = (first as string[]).reduce((out, part, i) => {
      if (i === 0) return part;
      const value = values[i - 1] as { identifier?: string } | undefined;
      if (value && typeof value === "object" && typeof value.identifier === "string") return `${out}"${value.identifier.replaceAll('"', '""')}"${part}`;
      params.push(value);
      return `${out}$${params.length}${part}`;
    }, "");
    return db.query(text, params);
  };
}

const tag = `h2271_${process.pid}`;
const SETUP = `
  create schema ${tag};
  create table ${tag}.patients (id int, email text, ssn text, notes text);
  insert into ${tag}.patients values (1, 'made-up@example.test', '123-45-6789', 'made-up-2271 contact made-up@example.test');

  create schema ${tag}_shadow;
  create view ${tag}_shadow.pg_namespace as select * from pg_catalog.pg_namespace where false;
  create view ${tag}_shadow.pg_class as select * from pg_catalog.pg_class where false;
  create view ${tag}_shadow.pg_attribute as select * from pg_catalog.pg_attribute where false;
  create view ${tag}_shadow.pg_seclabel as select * from pg_catalog.pg_seclabel where false;
  create type ${tag}_shadow.text as (shadowed int);
`;

describe("M10's live statements name nothing through search_path, on a real engine (GitLab #2271)", () => {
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

  const m10Under = async (searchPath: string): Promise<{ dataMap: unknown; schemas: unknown; sampled: unknown }> => {
    await db.exec(`set search_path = ${searchPath}`);
    const catalog = await loadProtectionCatalog((text, params) => db.query(text, params), { schemas: [tag], schemaSource: "made-up allowlist", exposedSchemas: [] });
    const sample = makeLiveSampler(taggedTemplate(db), catalog.columns);
    const sampled = await Promise.all(["email", "notes"].map((column) => sample(`${tag}.patients`, column, 5).catch((e: unknown) => `failed: ${(e as Error).message}`)));
    return { dataMap: buildDataMap(catalog.columns), schemas: catalog.schemas.filter((s) => s.schema === tag), sampled };
  };

  it("builds the same data map and samples the same values with the target's schema ahead of pg_catalog", async () => {
    const plain = await m10Under(`"$user", public`);
    // The case is not vacuous: the table, its PII columns and its values are all read under the default path.
    expect(plain.schemas).toEqual([expect.objectContaining({ schema: tag, status: "examined", columns: 4 })]);
    expect(Object.keys(plain.dataMap as object)).toEqual([`${tag}.patients`]);
    expect(plain.sampled).toEqual([["made-up@example.test"], ["made-up-2271 contact made-up@example.test"]]);
    expect(await m10Under(`${tag}_shadow, pg_catalog`)).toEqual(plain);
  });
});

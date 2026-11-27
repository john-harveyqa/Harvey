// GitLab #2260 — the local Supabase scan's own reads of storage.buckets and cron.job, filtered by row-level security for
// a scanning role without BYPASSRLS, against a REAL PostgreSQL server. A mock can return any rows; only a server shows
// that PostgreSQL filters the read with no error, and that the scan then says so.
//
// It needs a throwaway server and a superuser on it, named by HARVEY_LOCAL_RLS_PG_URL, e.g.
//   HARVEY_LOCAL_RLS_PG_URL=postgresql://postgres:postgres@127.0.0.1:54322/postgres pnpm test:pg-controls
// It does not need a Supabase stack: it creates a storage.buckets of Supabase's shape when the server has none, and
// drops everything it created afterwards. Without the variable the block is skipped.
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type postgresType from "postgres";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import type { Finding, FindingsDocument, ReportMeta } from "../findings.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { runSupabaseScan } from "./supabase.js";

const RENDER_META: ReportMeta = {
  client: "Acme", subtitle: "Supabase pass", date: "2026-11-27", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase",
  headline: "Supabase local scan", scope: "the local stack", methodology: "M1", outOfScope: "infrastructure",
};

const url = process.env.HARVEY_LOCAL_RLS_PG_URL;
const tag = `harvey_2260_${process.pid}`;
const noLints = () => ({ lints: [] });

beforeEach(() => { vi.stubEnv("PGSSLMODE", undefined); });
afterEach(() => { vi.unstubAllEnvs(); });

describe.runIf(url !== undefined && url !== "")("the local scan discloses its reads filtered by row-level security, on a real server (GitLab #2260)", () => {
  let admin: ReturnType<typeof postgresType>;
  let createdStorage = false;
  const roleUrl = (role: string): string => {
    const u = new URL(url!);
    u.username = role;
    u.password = "probe-2260";
    return u.toString();
  };

  beforeAll(async () => {
    const { default: postgres } = await import("postgres");
    admin = postgres(url!, { max: 1, onnotice: () => {} });
    const [existing] = (await admin.unsafe(`select pg_catalog.to_regclass('storage.buckets') is not null as "present"`)) as unknown as { present: boolean }[];
    if (!existing!.present) {
      createdStorage = true;
      await admin.unsafe(`create schema if not exists storage; create table storage.buckets (id text primary key, name text not null, public boolean default false)`).simple();
    }
    await admin.unsafe(`
      insert into storage.buckets (id, name, public) values ('${tag}_a', '${tag}_a', true), ('${tag}_b', '${tag}_b', true);
      alter table storage.buckets enable row level security;
      create policy ${tag}_one on storage.buckets for select using (id = '${tag}_a');
      create role ${tag}_filtered login password 'probe-2260';
      grant pg_read_all_data to ${tag}_filtered;
      create role ${tag}_bypass login bypassrls password 'probe-2260';
      grant pg_read_all_data to ${tag}_bypass;
    `).simple();
  });

  afterAll(async () => {
    if (!admin) return;
    await admin.unsafe(`
      drop policy if exists ${tag}_one on storage.buckets;
      delete from storage.buckets where id like '${tag}_%';
      drop role if exists ${tag}_filtered;
      drop role if exists ${tag}_bypass;
    `).simple();
    if (createdStorage) await admin.unsafe(`drop schema storage cascade`);
    await admin.end();
  });

  const bucketsFound = (findings: Finding[]): string[] => findings.filter((f) => f.location.includes(tag)).map((f) => f.location).sort();

  it("a role subject to RLS sees one of the two planted buckets, and the deliverable says the read was filtered", async () => {
    const findings = await runSupabaseScan({ local: true, connectionString: roleUrl(`${tag}_filtered`), splinterImpl: noLints });
    expect(bucketsFound(findings)).toHaveLength(1);
    const row = findings.find((f) => f.id === "SB-RLS-READ-00");
    expect(row?.location).toBe("storage.buckets");
    expect(row?.evidence).toContain(`The scan signed in as the role ${tag}_filtered, which is not a superuser, does not have the BYPASSRLS attribute and does not own storage.buckets`);
    const doc = { meta: RENDER_META, findings } as FindingsDocument;
    const html = buildHtml(doc);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(html).toContain(esc("1 table(s) the local Supabase scan read through row-level security"));
    expect(html).toContain(esc("so the public-storage-bucket checks covered those rows only."));
  });

  it("a role with BYPASSRLS sees both buckets, and no such row is emitted", async () => {
    const findings = await runSupabaseScan({ local: true, connectionString: roleUrl(`${tag}_bypass`), splinterImpl: noLints });
    expect(bucketsFound(findings)).toHaveLength(2);
    expect(findings.some((f) => f.id === "SB-RLS-READ-00")).toBe(false);
  });
});

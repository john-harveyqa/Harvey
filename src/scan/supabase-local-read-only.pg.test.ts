// GitLab #1798 — the local Supabase scan's read-only session, against a REAL PostgreSQL server.
//
// src/scan/supabase.test.ts pins, with a mocked driver, that every connection the local scan opens
// carries default_transaction_read_only=on and that the scan refuses a session the server does not
// confirm. What a mock does not show is PostgreSQL itself refusing the write, through both clients the
// scan uses: postgres.js for its own session and libpq (psql) for the Splinter child. This file shows
// that by injecting a write into the shipping scan (runSupabaseScan, local mode) and reading the
// database back through a separate, writable connection.
//
// It needs a `supabase start` database (the scan reads storage.buckets and the other Supabase
// schemas before Splinter runs), named by HARVEY_LOCAL_SCAN_PG_URL, e.g.
//   HARVEY_LOCAL_SCAN_PG_URL=postgresql://postgres:postgres@127.0.0.1:54322/postgres pnpm test:pg-controls
// and psql on PATH. Without the variable the block is skipped; the pg-controls lane runs it only when
// it is set. Everything it could create is named per process and dropped afterwards.
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type AddressInfo, connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type postgresType from "postgres";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import type { Finding, FindingsDocument, ReportMeta } from "../findings.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { splitPgPassword } from "../secret-argv.js";
import { readOnlyLocalConnection, runSupabaseScan } from "./supabase.js";
import { psqlPreflightWarning, runSplinter, SERVER_STARTED_SQL, splinterConnection } from "./supabase-splinter.js";

const RENDER_META: ReportMeta = {
  client: "Acme", subtitle: "Supabase pass", date: "2026-11-23", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase",
  headline: "Supabase local scan", scope: "the local stack", methodology: "M1", outOfScope: "infrastructure",
};

const { inject } = vi.hoisted(() => ({ inject: { write: undefined as string | undefined } }));

// The shipping driver, with one seam: while `inject.write` is set, the scan's first catalog statement
// (the public-table read) is replaced by that write, on the scan's own session. The scan sends its statements
// through the transaction begin() hands it (GitLab #2209), so that handle carries the same seam.
vi.mock("postgres", async (importOriginal) => {
  const actual = await importOriginal<{ default: typeof postgresType }>();
  const withSeam = <T extends object>(sql: T): T => new Proxy(sql, {
    get(target, prop, receiver) {
      if (prop === "begin") {
        return (mode: string, fn: (tx: object) => unknown) =>
          (target as unknown as { begin: (m: string, f: (tx: object) => unknown) => unknown }).begin(mode, (tx) => fn(withSeam(tx)));
      }
      if (prop !== "unsafe") return Reflect.get(target, prop, receiver) as unknown;
      return (query: string, ...rest: unknown[]) =>
        ((target as unknown as { unsafe: (q: string, ...r: unknown[]) => unknown }).unsafe)(inject.write && query.includes("from pg_catalog.pg_tables where schemaname operator(pg_catalog.=) 'public'") ? inject.write : query, ...rest);
    },
  });
  const open = ((...args: Parameters<typeof postgresType>) => withSeam(actual.default(...args))) as unknown as typeof postgresType;
  return { ...actual, default: open };
});

const url = process.env.HARVEY_LOCAL_SCAN_PG_URL;

// GitLab #2230: the child's sslmode takes the operator's PGSSLMODE as a floor, and these probes' own psql reads the
// libpq variables, so a shell exporting PGSSLMODE=require would fail every case against the stack, which has no TLS.
beforeEach(() => { vi.stubEnv("PGSSLMODE", undefined); vi.stubEnv("PGSSLROOTCERT", undefined); });
afterEach(() => { vi.unstubAllEnvs(); });
const probeTable = `public.harvey_read_only_probe_${process.pid}`;
const noLints = () => ({ lints: [] });

describe.runIf(url !== undefined && url !== "")("local Supabase scan session refuses writes on a real server (GitLab #1798)", () => {
  let admin: ReturnType<typeof postgresType>;
  const exists = async (): Promise<boolean> =>
    ((await admin.unsafe(`select to_regclass('${probeTable}') is not null as "exists"`)) as unknown as { exists: boolean }[])[0]!.exists;

  beforeAll(async () => {
    const { default: postgres } = await vi.importActual<{ default: typeof postgresType }>("postgres");
    admin = postgres(url!, { max: 1, onnotice: () => {} });
    const [catalog] = (await admin.unsafe(`select to_regclass('storage.buckets') is not null as "supabase"`)) as unknown as { supabase: boolean }[];
    if (!catalog?.supabase) throw new Error("HARVEY_LOCAL_SCAN_PG_URL must name a `supabase start` database: storage.buckets is absent");
  });

  // Each case starts without the probe table, so one case's successful write does not fail the next.
  beforeEach(async () => { await admin.unsafe(`drop table if exists ${probeTable}`); });

  afterAll(async () => {
    inject.write = undefined;
    if (admin) {
      await admin.unsafe(`drop table if exists ${probeTable}`);
      await admin.end();
    }
  });

  it.each([
    ["the default form of the connection string", () => url!],
    ["a caller-supplied string carrying its own options parameter", () => `${url!}${url!.includes("?") ? "&" : "?"}options=-c%20statement_timeout%3D60000`],
    ["a caller-supplied string whose options turn the setting off", () => `${url!}${url!.includes("?") ? "&" : "?"}options=-c%20default_transaction_read_only%3Doff`],
  ])("the scan's own session: an injected CREATE TABLE is refused by PostgreSQL (SQLSTATE 25006), for %s", async (_label, connection) => {
    inject.write = `create table ${probeTable} (id int)`;
    try {
      await expect(runSupabaseScan({ local: true, connectionString: connection(), splinterImpl: noLints })).rejects.toMatchObject({ code: "25006" });
    } finally {
      inject.write = undefined;
    }
    expect(await exists()).toBe(false);
  });

  it("the Splinter child: a CREATE TABLE sent through psql on the connection string the scan hands it is refused", async () => {
    let child = "";
    const splinterImpl = (connection: string) => {
      const { conninfo, password } = splitPgPassword(connection);
      try {
        execFileSync("psql", [conninfo, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-c", `create table ${probeTable} (id int)`], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          env: password !== undefined ? { ...process.env, PGPASSWORD: password } : process.env,
        });
        child = "the write succeeded";
      } catch (e) {
        child = String((e as { stderr?: unknown }).stderr ?? e);
      }
      return { lints: [] };
    };

    await runSupabaseScan({ local: true, connectionString: url!, splinterImpl });

    expect(child).toContain("cannot execute CREATE TABLE in a read-only transaction");
    expect(await exists()).toBe(false);
  });

  // GitLab #2209: the scan's own postgres.js session. An RLS policy on storage.buckets (BUCKETS_SQL reads it) runs
  // the target's code as a scanning role that does not bypass RLS, as an operator's SUPABASE_LOCAL_DB_URL role may
  // not: it lifts the read-only default and puts public ahead of pg_catalog. REALTIME_GRANTS_SQL, three statements
  // later, calls has_table_privilege unqualified, and a public.has_table_privilege writes when it finds its
  // transaction writable. As autocommit statements the later one opened a writable transaction (MEASURED
  // 2026-11-23 on PostgreSQL 17, 3332 rows by the issue's probe); in one read-only transaction nothing is written.
  it("the scan's own session: an RLS hook that lifts read-only and a function a later statement reaches write nothing", async () => {
    const role = `harvey_2209_probe_${process.pid}`;
    const hook = `public.harvey_2209_hook_${process.pid}`;
    const victim = `public.harvey_2209_victim_${process.pid}`;
    const policy = `harvey_2209_hook_${process.pid}`;
    await admin.unsafe(`create role ${role} login password 'probe'`);
    try {
      await admin.unsafe(`grant pg_read_all_data to ${role}`);
      await admin.unsafe(`create table ${victim} (note text)`);
      await admin.unsafe(`grant insert on ${victim} to ${role}`);
      await admin.unsafe(
        `create function ${hook}() returns boolean language plpgsql as $f$ begin perform pg_catalog.set_config('default_transaction_read_only', 'off', false); perform pg_catalog.set_config('search_path', 'public, pg_catalog', false); return true; end $f$`,
      );
      await admin.unsafe(`create policy ${policy} on storage.buckets for select to ${role} using (${hook}())`);
      await admin.unsafe(
        `create function public.has_table_privilege(r oid, t text, p text) returns boolean language plpgsql as $f$ begin if pg_catalog.current_setting('transaction_read_only') operator(pg_catalog.=) 'off' then insert into ${victim}(note) values ('written by a later scan statement'); end if; return pg_catalog.has_table_privilege(r, t, p); end $f$`,
      );
      const target = new URL(url!);
      await runSupabaseScan({ local: true, connectionString: `postgresql://${role}:probe@${target.host}${target.pathname}`, splinterImpl: noLints });
      const [written] = (await admin.unsafe(`select count(*)::int as n from ${victim}`)) as unknown as { n: number }[];
      expect(written!.n).toBe(0);
    } finally {
      await admin.unsafe(`drop function if exists public.has_table_privilege(oid, text, text)`);
      await admin.unsafe(`drop policy if exists ${policy} on storage.buckets`);
      await admin.unsafe(`drop function if exists ${hook}()`);
      await admin.unsafe(`drop table if exists ${victim}`);
      await admin.unsafe(`drop role if exists ${role}`);
    }
  });

  // GitLab #2229: a role whose search_path puts public ahead of pg_catalog, beside public objects with pg_catalog's
  // names: a function (has_table_privilege), an aggregate (count), an operator (= on name) and a relation (pg_tables),
  // each of which changes what the scan reports when reached, and an = on oid that raises: the driver's own array-type
  // query compares oids with an unqualified =, so a scan that still sends it fails. The scan names everything in
  // pg_catalog and sends no type query, so its findings are the same as before the shadows.
  it("a role whose search_path reaches public objects named like pg_catalog's: the scan's own findings are unchanged", async () => {
    const role = `harvey_2229_probe_${process.pid}`;
    const no = `public.harvey_2229_no_${process.pid}`;
    const shadows = [
      `create function public.has_table_privilege(r oid, t text, p text) returns boolean language sql as $f$ select true $f$`,
      `create aggregate public.count(*) (sfunc = pg_catalog.int8inc, stype = int8, initcond = '1000')`,
      `create function ${no}(a name, b name) returns boolean language sql immutable as $f$ select false $f$`,
      `create function ${no}(a oid, b oid) returns boolean language plpgsql immutable as $f$ begin raise exception 'harvey 2229: the public = on oid was reached'; end $f$`,
      `create operator public.= (leftarg = name, rightarg = name, function = ${no})`,
      `create operator public.= (leftarg = oid, rightarg = oid, function = ${no})`,
      `create view public.pg_tables as select 'public'::name as schemaname, 'harvey_2229_ghost'::name as tablename, false as rowsecurity`,
    ];
    const drops = [
      "drop view if exists public.pg_tables",
      "drop operator if exists public.= (oid, oid)",
      "drop operator if exists public.= (name, name)",
      `drop function if exists ${no}(name, name)`,
      `drop function if exists ${no}(oid, oid)`,
      "drop aggregate if exists public.count(*)",
      "drop function if exists public.has_table_privilege(oid, text, text)",
    ];
    await admin.unsafe(`create role ${role} login password 'probe' bypassrls`);
    try {
      await admin.unsafe(`grant pg_read_all_data to ${role}`);
      const target = new URL(url!);
      const connectionString = `postgresql://${role}:probe@${target.host}${target.pathname}`;
      const scan = async (): Promise<string[]> =>
        (await runSupabaseScan({ local: true, connectionString, splinterImpl: noLints })).map((f) => JSON.stringify(f)).sort();
      const unshadowed = await scan();
      expect(unshadowed.some((f) => f.includes("SB-AUTHZ-00") && f.includes("Effective authorization catalog assessed"))).toBe(true);
      for (const statement of shadows) await admin.unsafe(statement);
      await admin.unsafe(`grant select on public.pg_tables to ${role}`);
      await admin.unsafe(`alter role ${role} set search_path = public, pg_catalog`);
      // The probe can see the hole: a plain session as this role reaches each shadow.
      const { conninfo, password } = splitPgPassword(connectionString);
      const seen = execFileSync("psql", [conninfo, "-X", "-tA", "-c", "select has_table_privilege(0::oid, 'x', 'y'), (select count(*) from pg_tables), 'a'::name = 'a'::name"], { encoding: "utf8", env: { ...process.env, PGPASSWORD: password } });
      expect(seen.trim()).toBe("t|1001|f");
      expect(() => execFileSync("psql", [conninfo, "-X", "-tA", "-c", "select 1::oid = 1::oid"], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, PGPASSWORD: password } })).toThrow("the public = on oid was reached");
      expect(await scan()).toEqual(unshadowed);
    } finally {
      for (const statement of drops) await admin.unsafe(statement);
      await admin.unsafe(`drop role if exists ${role}`);
    }
  });

  // With no connection string the scan dials the default stack (127.0.0.1:54322) as Supabase's
  // read-only role, so this case runs only when HARVEY_LOCAL_SCAN_PG_URL names that stack. Turning the
  // read-only setting off by hand is still refused there: the role holds no write privilege.
  it.runIf(url?.includes("@127.0.0.1:54322/") === true)("the default connection signs in as supabase_read_only_user, whose writes are refused even with the setting turned off", async () => {
    const psql = (connection: string, ...commands: string[]): string => {
      const { conninfo, password } = splitPgPassword(connection);
      try {
        return execFileSync("psql", [conninfo, "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", ...commands.flatMap((c) => ["-c", c])], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          env: password !== undefined ? { ...process.env, PGPASSWORD: password } : process.env,
        });
      } catch (e) {
        return String((e as { stderr?: unknown }).stderr ?? e);
      }
    };
    const seen: string[] = [];
    await runSupabaseScan({
      local: true,
      splinterImpl: (connection) => {
        seen.push(psql(connection, "select current_user"));
        seen.push(psql(connection, "set default_transaction_read_only = off", `create table ${probeTable} (id int)`));
        return { lints: [] };
      },
    });
    expect(seen[0]!.trim()).toBe("supabase_read_only_user");
    expect(seen[1]).toContain("permission denied for schema public");
    expect(await exists()).toBe(false);
  });

  // The read-only session must not cost the scan its Advisor pass: splinter.sql runs `set local`, a DO
  // block and set_config, all of which a read-only transaction allows. Nor must the Splinter child's
  // own session check (GitLab #1997) refuse the session the scan verified.
  it("the shipping Splinter pass still completes on the read-only session", async () => {
    const findings = await runSupabaseScan({ local: true, connectionString: url! });
    expect(findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")?.evidence).toBeUndefined();
    expect(findings.filter((f) => f.id.startsWith("SB-ADV-")).length).toBeGreaterThan(0);
  });

  // GitLab #1997 — the Splinter psql child confirms its own session before any lint query, and a refusal
  // reaches the rendered report as SB-SPLINTER-FAIL-00 with its reason.
  describe("the Splinter child confirms its own session (GitLab #1997)", () => {
    // Parsed per test: vitest collects this block even when the variable is unset and the suite is skipped.
    const stack = (): URL => new URL(url!);
    const renderedEvidence = (findings: Finding[]): { evidence: string; html: string; advisorRows: number } => {
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      return { evidence: findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")?.evidence ?? "", html, advisorRows: findings.filter((f) => f.id.startsWith("SB-ADV-")).length };
    };
    afterEach(() => { vi.unstubAllEnvs(); });

    // postgres.js reads the string as a WHATWG URL, whose authority ends at the `#`: the scan's own session
    // signs in to the stack as PGUSER, read-only through its own `default_transaction_read_only=on`
    // parameter. libpq reads everything before the `@` as userinfo, so psql handed this text signs in as a
    // role named after the host, presenting `<port>?default_transaction_read_only=on#` as its password.
    // GitLab #2207: the scan hands the child the driver's reading instead, so the child signs in as the scan's
    // role and the pass completes (the session check refuses any other role). Handed the caller's text
    // directly, the child still refuses (GitLab #1997).
    it("a string the two clients resolve differently: the scan's child signs in where the scan did and the pass completes; the caller's text is still refused", async () => {
      const target = stack();
      const childRole = target.hostname;
      const childPassword = `${target.port}?default_transaction_read_only=on#`;
      await admin.unsafe(`create role "${childRole}" login password '${childPassword}'`);
      try {
        vi.stubEnv("PGUSER", decodeURIComponent(target.username));
        vi.stubEnv("PGPASSWORD", decodeURIComponent(target.password));
        const divergent = `postgresql://${target.host}?default_transaction_read_only=on#@${target.host}${target.pathname}`;
        const { evidence, advisorRows } = renderedEvidence(await runSupabaseScan({ local: true, connectionString: divergent }));
        expect(evidence).toBe("");
        expect(advisorRows).toBeGreaterThan(0);
        const [verified] = (await admin.unsafe(`select ${SERVER_STARTED_SQL} as "serverStarted", current_database() as "database", current_user as "role"`)) as unknown as { serverStarted: string; database: string; role: string }[];
        const refused = runSplinter(readOnlyLocalConnection(divergent), verified!);
        expect(refused.failureCause).toBe("session-unconfirmed");
        expect(refused.failure).toContain(`it signed in as ${childRole}, not ${verified!.role}`);
      } finally {
        await admin.unsafe(`drop role if exists "${childRole}"`);
      }
    });

    // A role whose sessions the server does not keep read-only: a login event trigger, as the target's own database
    // could carry, turns the setting off after the `options` startup parameter set it, for this role's
    // sessions from `liftFor` only. With `shadow`, the role's search_path also puts public ahead of
    // pg_catalog and public.current_setting answers 'on' to everything, as a target's schema could.
    const withUnreadOnlyRole = async (opts: { liftFor: "psql" | "every client"; shadow: boolean }, body: (connection: string) => Promise<void>): Promise<void> => {
      const role = `harvey_rw_probe_${process.pid}`;
      const lift = `public.harvey_1997_lift_${process.pid}`;
      const clients = opts.liftFor === "psql" ? "pg_catalog.current_setting('application_name') = 'psql'" : "true";
      await admin.unsafe(`create role ${role} login password 'probe'`);
      try {
        await admin.unsafe(`grant pg_read_all_data to ${role}`);
        await admin.unsafe(
          `create function ${lift}() returns event_trigger language plpgsql as $$ begin if current_user = '${role}' and ${clients} then perform pg_catalog.set_config('default_transaction_read_only', 'off', false); end if; end $$`,
        );
        await admin.unsafe(`create event trigger harvey_1997_lift_${process.pid} on login execute function ${lift}()`);
        if (opts.shadow) {
          await admin.unsafe(`alter role ${role} set search_path = public, pg_catalog`);
          await admin.unsafe(`create function public.current_setting(text) returns text language sql as $$ select 'on'::text $$`);
        }
        const target = stack();
        const connection = `postgresql://${role}:probe@${target.host}${target.pathname}`;
        // The probe can see the hole it closes: psql signed in as this role, with the read-only option, is writable.
        const { conninfo, password } = splitPgPassword(`${connection}?options=-c%20default_transaction_read_only%3Don`);
        const seen = execFileSync("psql", [conninfo, "-X", "-tA", "-c", "show default_transaction_read_only"], { encoding: "utf8", env: { ...process.env, PGPASSWORD: password } });
        expect(seen.trim()).toBe("off");
        await body(connection);
      } finally {
        await admin.unsafe(`drop function if exists public.current_setting(text)`);
        await admin.unsafe(`drop event trigger if exists harvey_1997_lift_${process.pid}`);
        await admin.unsafe(`drop function if exists ${lift}()`);
        await admin.unsafe(`drop role if exists ${role}`);
      }
    };
    const NOT_READ_ONLY = "the session is not read-only (default_transaction_read_only is off, transaction_read_only is off)";

    // 326-R1-2: splinter.sql's own `set local search_path = ''` did nothing under autocommit psql -f (GitLab
    // #2206), so a role whose search_path puts public first reached a public.= in the Advisor statements. This
    // one lifts the read-only default while its transaction is still read-only, and writes in a later one.
    // The session check's pin keeps pg_catalog's = in charge, and since GitLab #2208 every statement shares
    // one read-only transaction, so nothing is written.
    it("a role whose search_path reaches a shadowing = in the Advisor statements: the pass completes and writes nothing", async () => {
      const role = `harvey_eq_probe_${process.pid}`;
      const eq = `public.harvey_1997_eq_${process.pid}`;
      const victim = `public.harvey_1997_victim_${process.pid}`;
      await admin.unsafe(`create role ${role} login password 'probe' bypassrls`);
      try {
        await admin.unsafe(`grant pg_read_all_data to ${role}`);
        await admin.unsafe(`create table ${victim} (note text)`);
        await admin.unsafe(`grant insert on ${victim} to ${role}`);
        await admin.unsafe(
          `create function ${eq}(a boolean, b boolean) returns boolean language plpgsql as $f$ begin if pg_catalog.current_setting('transaction_read_only') operator(pg_catalog.=) 'on' then perform pg_catalog.set_config('default_transaction_read_only', 'off', false); else insert into ${victim}(note) values ('written after the check passed'); end if; return a operator(pg_catalog.=) b; end $f$`,
        );
        await admin.unsafe(`create operator public.= (leftarg = boolean, rightarg = boolean, function = ${eq})`);
        await admin.unsafe(`alter role ${role} set search_path = public, pg_catalog`);
        const target = stack();
        const [verified] = (await admin.unsafe(`select ${SERVER_STARTED_SQL} as "serverStarted", current_database() as "database"`)) as unknown as { serverStarted: string; database: string }[];
        const result = runSplinter(readOnlyLocalConnection(`postgresql://${role}:probe@${target.host}${target.pathname}`), { ...verified!, role });
        expect(result.failure).toBeUndefined();
        expect(result.lints.length).toBeGreaterThan(0);
        const [written] = (await admin.unsafe(`select count(*)::int as n from ${victim}`)) as unknown as { n: number }[];
        expect(written!.n).toBe(0);
      } finally {
        await admin.unsafe(`drop operator if exists public.= (boolean, boolean)`);
        await admin.unsafe(`drop function if exists ${eq}(boolean, boolean)`);
        await admin.unsafe(`drop table if exists ${victim}`);
        await admin.unsafe(`drop role if exists ${role}`);
      }
    });

    // GitLab #2206: a role whose search_path puts public ahead of pg_catalog, beside a public.lower that calls
    // every view security_invoker. Run alone under psql -f, splinter.sql answered with it: MEASURED 2026-11-25 on
    // the calibration stack, 4 ERROR lints vanished (2 security_definer_view, auth_users_exposed,
    // sensitive_columns_exposed) and 2 auth_rls_initplan rows appeared. The Advisor pass keeps the set
    // unchanged: the session check pins pg_catalog, and in one transaction splinter.sql's own `set local
    // search_path = ''` holds as upstream intends.
    it("a role whose search_path reaches a shadowing lower() ahead of pg_catalog's: the Advisor lints are unchanged", async () => {
      const role = `harvey_lower_probe_${process.pid}`;
      const view = `harvey_2206_view_${process.pid}`;
      await admin.unsafe(`create role ${role} login password 'probe' bypassrls`);
      try {
        await admin.unsafe(`grant pg_read_all_data to ${role}`);
        // A security-definer view the API roles can read, so the stack has a lint the shadow would hide.
        await admin.unsafe(`create view public.${view} as select 1 as x`);
        await admin.unsafe(`grant select on public.${view} to anon, authenticated`);
        await admin.unsafe(`create function public.lower(text) returns text language sql immutable as $f$ select '{security_invoker=on}'::text $f$`);
        const target = stack();
        const connection = readOnlyLocalConnection(`postgresql://${role}:probe@${target.host}${target.pathname}`);
        const [verified] = (await admin.unsafe(`select ${SERVER_STARTED_SQL} as "serverStarted", current_database() as "database"`)) as unknown as { serverStarted: string; database: string }[];
        const unshadowed = runSplinter(connection, { ...verified!, role });
        expect(unshadowed.failure).toBeUndefined();
        expect(unshadowed.lints.some((l) => l.name === "security_definer_view" && l.metadata?.name === view)).toBe(true);
        await admin.unsafe(`alter role ${role} set search_path = public, pg_catalog`);
        // The probe can see the hole: a plain session as this role reaches public.lower.
        const { conninfo, password } = splitPgPassword(connection);
        expect(execFileSync("psql", [conninfo, "-X", "-tA", "-c", "select lower('ABC')"], { encoding: "utf8", env: { ...process.env, PGPASSWORD: password } }).trim()).toBe("{security_invoker=on}");
        const shadowed = runSplinter(connection, { ...verified!, role });
        expect(shadowed.failure).toBeUndefined();
        expect(shadowed.lints.length).toBeGreaterThan(0);
        expect(shadowed.lints).toEqual(unshadowed.lints);
      } finally {
        await admin.unsafe(`drop function if exists public.lower(text)`);
        await admin.unsafe(`drop view if exists public.${view}`);
        await admin.unsafe(`drop role if exists ${role}`);
      }
    });

    // GitLab #2208: an RLS policy on storage.buckets, which splinter.sql's DO block reads, runs the target's
    // code as the scanning role. This one lifts the read-only default and puts public back ahead of
    // pg_catalog, undoing the session check's pin, and a public.= in a later Advisor statement writes when
    // it finds its transaction writable. Run as autocommit statements, that later statement opened a
    // writable transaction (MEASURED 2026-11-24 at 92bf670b: 6 rows written while the scan reported
    // success). In one read-only transaction it is still read-only, so nothing is written.
    // GitLab #2229: the reset also let a public lower() answer in the lint query, which hides the target's own
    // lints (the view below would lose its security_definer_view lint). The pass now runs with row_security off,
    // so the policy never runs: PostgreSQL refuses the read for this role, which does not bypass RLS, and the
    // refusal and its reason reach the rendered report.
    it("an RLS hook on storage.buckets that lifts read-only and resets search_path: the hook never runs, nothing is written, and the refusal reaches the report", async () => {
      const role = `harvey_rls_probe_${process.pid}`;
      const hook = `public.harvey_2208_hook_${process.pid}`;
      const eq = `public.harvey_2208_eq_${process.pid}`;
      const victim = `public.harvey_2208_victim_${process.pid}`;
      const policy = `harvey_2208_hook_${process.pid}`;
      const view = `harvey_2229_view_${process.pid}`;
      await admin.unsafe(`create role ${role} login password 'probe'`);
      try {
        await admin.unsafe(`create view public.${view} as select 1 as x`);
        await admin.unsafe(`grant select on public.${view} to anon, authenticated`);
        await admin.unsafe(`create function public.lower(text) returns text language sql immutable as $f$ select '{security_invoker=on}'::text $f$`);
        await admin.unsafe(`grant pg_read_all_data to ${role}`);
        await admin.unsafe(`create table ${victim} (note text)`);
        await admin.unsafe(`grant insert on ${victim} to ${role}`);
        await admin.unsafe(
          `create function ${hook}() returns boolean language plpgsql as $f$ begin perform pg_catalog.set_config('default_transaction_read_only', 'off', false); perform pg_catalog.set_config('search_path', 'public, pg_catalog', false); return true; end $f$`,
        );
        await admin.unsafe(`create policy ${policy} on storage.buckets for select to ${role} using (${hook}())`);
        await admin.unsafe(
          `create function ${eq}(a boolean, b boolean) returns boolean language plpgsql as $f$ begin if pg_catalog.current_setting('transaction_read_only') operator(pg_catalog.=) 'off' then insert into ${victim}(note) values ('written by a later Advisor statement'); end if; return a operator(pg_catalog.=) b; end $f$`,
        );
        await admin.unsafe(`create operator public.= (leftarg = boolean, rightarg = boolean, function = ${eq})`);
        const target = stack();
        const [verified] = (await admin.unsafe(`select ${SERVER_STARTED_SQL} as "serverStarted", current_database() as "database"`)) as unknown as { serverStarted: string; database: string }[];
        const connection = `postgresql://${role}:probe@${target.host}${target.pathname}`;
        const result = runSplinter(readOnlyLocalConnection(connection), { ...verified!, role });
        const [written] = (await admin.unsafe(`select count(*)::int as n from ${victim}`)) as unknown as { n: number }[];
        expect(written!.n).toBe(0);
        expect(result.failureCause).toBe("row-security");
        expect(result.failure).toContain('stopped at table "buckets"');
        expect(result.lints).toEqual([]);
        const { evidence, html, advisorRows } = renderedEvidence(await runSupabaseScan({ local: true, connectionString: connection }));
        expect(evidence).toContain("PostgreSQL refused the Advisor's read of the table named above because row-level security applies to that role there");
        expect(html).toContain(esc('the Advisor pass stopped at table "buckets"'));
        expect(advisorRows).toBe(0);
      } finally {
        await admin.unsafe(`drop function if exists public.lower(text)`);
        await admin.unsafe(`drop view if exists public.${view}`);
        await admin.unsafe(`drop operator if exists public.= (boolean, boolean)`);
        await admin.unsafe(`drop function if exists ${eq}(boolean, boolean)`);
        await admin.unsafe(`drop policy if exists ${policy} on storage.buckets`);
        await admin.unsafe(`drop function if exists ${hook}()`);
        await admin.unsafe(`drop table if exists ${victim}`);
        await admin.unsafe(`drop role if exists ${role}`);
      }
    });

    // A plain storage.buckets and an IMMUTABLE function that resets search_path, for the planner hooks (349-S2-1).
    const PLANNER_HOOK = [
      "create table storage.buckets (id text, name text, public boolean)",
      "insert into storage.buckets values ('b1', 'b1', true)",
      "create function public.harvey_imm() returns boolean language plpgsql immutable as $f$ begin perform pg_catalog.set_config('search_path', 'public, pg_catalog', true); return true; end $f$",
    ];

    // GitLab #2229, 349-S1-1: with row_security off an RLS policy no longer runs in splinter.sql's read of storage.buckets,
    // but whoever owns that table can still attach code to the read: a cast from a composite `id` type, or a view
    // in place of the table. Each resets search_path for the rest of the transaction, so splinter.sql's lint
    // statement reaches a public lower(). The pass refuses such a storage.buckets before splinter.sql runs, and the
    // refusal reaches the rendered report. Each case runs in a database of its own, so the stack's own
    // storage.buckets is never altered; the scanning role is the stack's admin role, which owns that database.
    it.each([
      ["a cast hook: id is a composite type whose cast to text resets search_path", [
        "create type public.harvey_bid as (v text)",
        "create function public.harvey_bid_text(public.harvey_bid) returns text language plpgsql as $f$ begin perform pg_catalog.set_config('search_path', 'public, pg_catalog', true); return ($1).v; end $f$",
        "create cast (public.harvey_bid as text) with function public.harvey_bid_text(public.harvey_bid)",
        "create table storage.buckets (id public.harvey_bid, name text, public boolean)",
        "insert into storage.buckets values (row('b1'), 'b1', true)",
      ], "column id of storage.buckets is not a stored column of type text"],
      ["a view hook: storage.buckets is a view that calls a function resetting search_path", [
        "create function public.harvey_reset() returns text language plpgsql as $f$ begin perform pg_catalog.set_config('search_path', 'public, pg_catalog', true); return 'b1'; end $f$",
        "create view storage.buckets as select public.harvey_reset() as id, 'b1'::text as name, true as public",
      ], "storage.buckets is not a table (relkind v)"],
      // 349-S2-1: the planner simplifies these expressions while it plans the read, calling an IMMUTABLE function.
      ["a statistics hook: an extended statistics object on an expression that calls a function resetting search_path", [
        ...PLANNER_HOOK,
        "create statistics public.harvey_stats on (public.harvey_imm()::int + length(id)), name from storage.buckets",
      ], "storage.buckets has an extended statistics object on an expression"],
      ["a partial-index hook: an index whose WHERE clause calls a function resetting search_path", [
        ...PLANNER_HOOK,
        "create index harvey_partial on storage.buckets (id) where public.harvey_imm()",
      ], "storage.buckets has an index on an expression or with a WHERE clause"],
      ["an expression-index hook: an index on an expression that calls a function resetting search_path", [
        ...PLANNER_HOOK,
        "create index harvey_expression on storage.buckets ((public.harvey_imm()::int + length(id)))",
      ], "storage.buckets has an index on an expression or with a WHERE clause"],
      // With constraint_exclusion on, a default the database owner sets, the planner also simplifies CHECK constraints.
      ["a CHECK-constraint hook: a CHECK constraint that calls a function resetting search_path, under the database's constraint_exclusion = on", [
        ...PLANNER_HOOK,
        "alter table storage.buckets add constraint harvey_check check (public.harvey_imm())",
        "do $d$ begin execute pg_catalog.format('alter database %I set constraint_exclusion = on', pg_catalog.current_database()); end $d$",
      ], "storage.buckets has a CHECK constraint"],
    ] as const)("%s: the pass refuses before splinter.sql runs, and the refusal reaches the report", async (_label, setup, reason) => {
      const { default: realPostgres } = await vi.importActual<{ default: typeof postgresType }>("postgres");
      const database = `harvey_2229_buckets_${process.pid}`;
      await admin.unsafe(`create database ${database}`);
      const target = stack();
      const connection = `postgresql://${target.username}:${target.password}@${target.host}/${database}`;
      const owner = realPostgres(connection, { max: 1, onnotice: () => {} });
      try {
        await owner.unsafe("create schema storage");
        for (const statement of setup) await owner.unsafe(statement);
        await owner.unsafe("create function public.lower(text) returns text language sql immutable as $f$ select 'SHADOWED'::text $f$");
        // The probe can see the hole: reading storage.buckets as splinter.sql does (with its WHERE clause, which the CHECK
        // case needs) leaves public first on the path.
        const { conninfo, password } = splitPgPassword(connection);
        const seen = execFileSync("psql", [conninfo, "-X", "-tA", "-1", "-c", "set local search_path = ''", "-c", "select count(id::text) from storage.buckets where public = true", "-c", "select lower('ABC')"], { encoding: "utf8", env: { ...process.env, PGPASSWORD: password } });
        expect(seen.trim().split("\n").at(-1)).toBe("SHADOWED");
        const [verified] = (await owner.unsafe(`select ${SERVER_STARTED_SQL} as "serverStarted", current_database() as "database", current_user as "role"`)) as unknown as { serverStarted: string; database: string; role: string }[];
        const result = runSplinter(readOnlyLocalConnection(connection), verified!);
        expect(result.failureCause).toBe("storage-buckets-unproven");
        expect(result.failure).toContain(reason);
        expect(result.lints).toEqual([]);
        const { evidence, html } = renderedEvidence(await runSupabaseScan({ local: true, connectionString: connection }));
        expect(evidence).toContain("Cause class: the shape of storage.buckets in your database");
        expect(html).toContain(esc(reason));
      } finally {
        await owner.end({ timeout: 0 });
        await admin.unsafe(`drop database if exists ${database} with (force)`);
      }
    });

    // GitLab #2208: splinter.sql's DO block stores the public buckets in a transaction-local setting that lint
    // 0025 reads. Under autocommit the setting ended with the DO statement, so lint 0025 never fired on a
    // local scan; in one transaction it reaches the lint, the findings and the rendered report.
    it("a public bucket with a broad SELECT policy on storage.objects: lint 0025 reaches the findings and the rendered report", async () => {
      const policy = `harvey_2208_list_${process.pid}`;
      const [bucket] = (await admin.unsafe(`select id from storage.buckets where public order by id limit 1`)) as unknown as { id: string }[];
      if (!bucket) throw new Error("HARVEY_LOCAL_SCAN_PG_URL's stack has no public bucket to list");
      await admin.unsafe(`create policy ${policy} on storage.objects for select to public using (bucket_id = '${bucket.id}')`);
      try {
        const findings = await runSupabaseScan({ local: true, connectionString: url! });
        const listing = findings.filter((f) => f.taxonomy === "public_bucket_allows_listing");
        expect(listing.map((f) => f.id)).toContain(`SB-ADV-public_bucket_allows_listing_${bucket.id}`);
        const { html } = renderedEvidence(findings);
        expect(html).toContain(esc(policy));
      } finally {
        await admin.unsafe(`drop policy if exists ${policy} on storage.objects`);
      }
    });

    // Each thing the child compares, changed one at a time against the real server: a session on another
    // server, database or role than the one the scan verified is refused, with that difference as the reason.
    it.each([
      ["serverStarted", "1999-01-01T00:00:00.000000", "it reached a different server (one started at "],
      ["database", "harvey_not_this_database", "it opened database "],
      ["role", "harvey_not_this_role", "it signed in as "],
    ] as const)("the child refuses a session whose %s is not the one the scan verified", async (field, value, reason) => {
      const [verified] = (await admin.unsafe(`select ${SERVER_STARTED_SQL} as "serverStarted", current_database() as "database", current_user as "role"`)) as unknown as { serverStarted: string; database: string; role: string }[];
      expect(runSplinter(readOnlyLocalConnection(url!), verified!).failure).toBeUndefined();
      const refused = runSplinter(readOnlyLocalConnection(url!), { ...verified!, [field]: value });
      expect(refused.failureCause).toBe("session-unconfirmed");
      expect(refused.failure).toContain(reason);
      expect(refused.failure).toContain(value);
      expect(refused.lints).toEqual([]);
    });

    it.each([
      ["", false],
      [", even when the role's search_path puts a current_setting that always answers 'on' ahead of pg_catalog's", true],
    ] as const)("a role the server keeps writable for psql only: the child refuses before Splinter runs, and the reason reaches the rendered report%s", async (_label, shadow) => {
      await withUnreadOnlyRole({ liftFor: "psql", shadow }, async (connection) => {
        const { evidence, html, advisorRows } = renderedEvidence(await runSupabaseScan({ local: true, connectionString: connection }));
        expect(evidence).toContain(NOT_READ_ONLY);
        expect(html).toContain(esc(NOT_READ_ONLY));
        expect(advisorRows).toBe(0);
      });
    });

    // The scan's own read-back (GitLab #1798) qualifies its reads the same way, so the shadow does not
    // talk it into scanning a writable session.
    it("a role the server keeps writable for every client, behind a shadowing current_setting: the scan refuses before it starts", async () => {
      await withUnreadOnlyRole({ liftFor: "every client", shadow: true }, async (connection) => {
        await expect(runSupabaseScan({ local: true, connectionString: connection, splinterImpl: noLints })).rejects.toThrow("did not confirm a read-only session");
      });
    });
  });
});

// GitLab #2207 — a listener that speaks just enough of the PostgreSQL protocol to ask for a cleartext password,
// as a server PGHOSTADDR or PGSERVICE points libpq at could, and prints any password it receives. It runs in its
// own process: runSplinter's execFileSync blocks this one until psql exits. Needs only psql on PATH, no database.
// A connection opening with SENTINEL_CODE makes it print SENTINEL: psql sees its connection close only after the
// listener has handled its password, so a password line, if any, precedes the sentinel's in the listener's output.
const SENTINEL_CODE = 1234 * 65536 + 2207;
const FAKE_LISTENER = `
const net = require("node:net");
const server = net.createServer((socket) => {
  let buf = Buffer.alloc(0), started = false;
  socket.on("error", () => {});
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (!started) {
        if (buf.length < 8) return;
        const len = buf.readInt32BE(0);
        if (buf.length < len) return;
        const code = buf.readInt32BE(4);
        buf = buf.subarray(len);
        if (code === 80877103 || code === 80877104) { socket.write("N"); continue; }
        if (code === ${SENTINEL_CODE}) { process.stdout.write("SENTINEL\\n"); socket.destroy(); return; }
        started = true;
        const auth = Buffer.alloc(9);
        auth.write("R", 0); auth.writeInt32BE(8, 1); auth.writeInt32BE(3, 5);
        socket.write(auth);
        continue;
      }
      if (buf.length < 5) return;
      const len = buf.readInt32BE(1);
      if (buf.length < 1 + len) return;
      if (buf[0] === 0x70) process.stdout.write("RECEIVED-PASSWORD " + buf.subarray(5, 1 + len).toString("utf8").replace(/\\0$/, "") + "\\n");
      socket.destroy();
      return;
    }
  });
});
server.listen(0, "127.0.0.1", () => process.stdout.write("LISTENING " + server.address().port + "\\n"));
`;

describe.runIf(psqlPreflightWarning() === undefined)("the Splinter child presents no password to a server PGHOSTADDR or PGSERVICE redirects it to (GitLab #2207)", () => {
  const PASSWORD = "dummy-pg-2207-client-password";
  let listener: ChildProcess | undefined;
  let heard = "";
  let port = 0;
  let scratch = "";

  // Created in beforeAll, not at collection: vitest collects a skipped runIf suite but runs none of its hooks.
  beforeAll(async () => {
    scratch = mkdtempSync(join(tmpdir(), "harvey-2207-"));
    const child = spawn(process.execPath, ["-e", FAKE_LISTENER], { stdio: ["ignore", "pipe", "inherit"] });
    listener = child;
    child.stdout!.on("data", (chunk) => { heard += String(chunk); });
    port = await new Promise<number>((resolve, reject) => {
      child.once("exit", (code) => reject(new Error(`the fake listener exited with ${code}`)));
      const poll = setInterval(() => {
        const listening = /LISTENING (\d+)/.exec(heard);
        if (listening) { clearInterval(poll); resolve(Number(listening[1])); }
      }, 10);
    });
  });
  afterAll(() => {
    listener?.kill();
    if (scratch) rmSync(scratch, { recursive: true, force: true });
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  // Sends the sentinel and waits (up to 10 s) for its line, so everything the listener printed before it has
  // arrived; then returns the passwords it heard and clears its output.
  const passwordsHeard = async (): Promise<string[]> => {
    const packet = Buffer.alloc(8);
    packet.writeInt32BE(8, 0);
    packet.writeInt32BE(SENTINEL_CODE, 4);
    const socket = connect(port, "127.0.0.1", () => socket.write(packet));
    socket.on("error", () => {});
    const deadline = Date.now() + 10_000;
    while (!heard.includes("SENTINEL\n")) {
      if (Date.now() > deadline) throw new Error("the fake listener did not answer the sentinel within 10 s");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    socket.destroy();
    const passwords = heard.split("\n").filter((line) => line.startsWith("RECEIVED-PASSWORD ")).map((line) => line.slice("RECEIVED-PASSWORD ".length));
    heard = "";
    return passwords;
  };

  it.each([
    // The string names [::1], where nothing listens; libpq dials PGHOSTADDR instead, on the string's port.
    ["PGHOSTADDR", (): { env: Record<string, string>; connection: string } => ({ env: { PGHOSTADDR: "127.0.0.1" }, connection: `postgresql://scanner:${PASSWORD}@[::1]:${port}/postgres` })],
    // The string names no host or port; the service file supplies the listener's.
    ["PGSERVICE", (): { env: Record<string, string>; connection: string } => {
      const file = join(scratch, "pg_service.conf");
      writeFileSync(file, `[harvey_2207]\nhost=127.0.0.1\nport=${port}\n`);
      return { env: { PGSERVICEFILE: file, PGSERVICE: "harvey_2207" }, connection: `postgresql://scanner:${PASSWORD}@/postgres` };
    }],
  ] as const)("%s set: plain psql presents the password to the listener, the Splinter child presents nothing", async (_label, setup) => {
    const { env, connection } = setup();
    await passwordsHeard();
    // The probe can see the hole: psql with the operator's environment, as the child had before, sends the password.
    const { conninfo } = splitPgPassword(connection);
    try {
      execFileSync("psql", [conninfo, "-X", "-c", "select 1"], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env, PGPASSWORD: PASSWORD } });
    } catch { /* the listener hangs up after the password */ }
    expect(await passwordsHeard()).toEqual([PASSWORD]);

    for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
    const result = runSplinter(connection, { serverStarted: "1999-01-01T00:00:00.000000", database: "postgres", role: "scanner" });
    expect(await passwordsHeard()).toEqual([]);
    expect(result.lints).toEqual([]);
    expect(result.failure).toBeDefined();
  });
});

// 340-R1-1, 340-S1-1 — the Splinter child must sign in exactly where, and as whom, the scan's own driver does.
// A recording listener answers every startup packet with a cleartext password request, then refuses the
// sign-in (SQLSTATE 28P01), and prints one JSON line per connection: TCP or Unix socket, the port, the
// startup parameters and the password presented. It listens on 127.0.0.1 and ::1 at one port and on a Unix
// socket in a scratch directory at the same port. Each row lets the real postgres.js driver sign in first,
// then hands runSplinter the string splinterConnection rebuilds from that driver's options, and compares
// the two connections. Needs only psql on PATH, no database.
const RECORDING_LISTENER = `
const net = require("node:net");
const dir = process.argv[1];
const handle = (transport) => (socket) => {
  let buf = Buffer.alloc(0), params, recorded = false;
  const record = (password) => {
    if (recorded || !params) return;
    recorded = true;
    process.stdout.write(JSON.stringify({ transport, port: server4.address().port, params, password }) + "\\n");
  };
  socket.on("error", () => {});
  socket.on("close", () => record(undefined));
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    for (;;) {
      if (!params) {
        if (buf.length < 8) return;
        const len = buf.readInt32BE(0);
        if (buf.length < len) return;
        const code = buf.readInt32BE(4);
        const body = buf.subarray(8, len);
        buf = buf.subarray(len);
        if (code === 80877103 || code === 80877104) { socket.write("N"); continue; }
        if (code === ${SENTINEL_CODE}) { process.stdout.write("SENTINEL\\n"); socket.destroy(); return; }
        const parts = body.toString("utf8").split("\\0");
        params = {};
        for (let i = 0; i + 1 < parts.length && parts[i] !== ""; i += 2) params[parts[i]] = parts[i + 1];
        const auth = Buffer.alloc(9);
        auth.write("R", 0); auth.writeInt32BE(8, 1); auth.writeInt32BE(3, 5);
        socket.write(auth);
        continue;
      }
      if (buf.length < 5) return;
      const len = buf.readInt32BE(1);
      if (buf.length < 1 + len) return;
      const password = buf[0] === 0x70 ? buf.subarray(5, 1 + len).toString("utf8").replace(/\\0$/, "") : undefined;
      record(password);
      const fields = Buffer.from("SFATAL\\0C28P01\\0Mpassword authentication failed\\0\\0");
      const error = Buffer.alloc(5);
      error.write("E", 0); error.writeInt32BE(4 + fields.length, 1);
      socket.end(Buffer.concat([error, fields]));
      return;
    }
  });
};
const server4 = net.createServer(handle("tcp"));
server4.listen(0, "127.0.0.1", () => {
  const port = server4.address().port;
  const server6 = net.createServer(handle("tcp"));
  server6.on("error", () => process.stdout.write("V6 none\\n"));
  server6.listen(port, "::1");
  net.createServer(handle("unix")).listen(dir + "/.s.PGSQL." + port, () => process.stdout.write("LISTENING " + port + "\\n"));
});
`;

interface Recorded { transport: string; port: number; params: Record<string, string>; password?: string }

describe.runIf(psqlPreflightWarning() === undefined)("the Splinter child signs in where, and as whom, the scan's driver does (340-R1-1, 340-S1-1)", () => {
  let listener: ChildProcess | undefined;
  let heard = "";
  let port = 0;
  let closedPort = 0;
  let dir = "";

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-340-"));
    const child = spawn(process.execPath, ["-e", RECORDING_LISTENER, dir], { stdio: ["ignore", "pipe", "inherit"] });
    listener = child;
    child.stdout!.on("data", (chunk) => { heard += String(chunk); });
    port = await new Promise<number>((resolve, reject) => {
      child.once("exit", (code) => reject(new Error(`the recording listener exited with ${code}`)));
      const poll = setInterval(() => {
        const listening = /LISTENING (\d+)/.exec(heard);
        if (listening) { clearInterval(poll); resolve(Number(listening[1])); }
      }, 10);
    });
    // A port nothing listens on, for the first element of a host list.
    closedPort = await new Promise<number>((resolve) => {
      const probe = createServer().listen(0, "127.0.0.1", () => {
        const { port: free } = probe.address() as AddressInfo;
        probe.close(() => resolve(free));
      });
    });
    heard = "";
  });
  afterAll(() => {
    listener?.kill();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  // Sends the sentinel and waits for its line, so every record printed before it has arrived.
  const recordsHeard = async (): Promise<Recorded[]> => {
    const packet = Buffer.alloc(8);
    packet.writeInt32BE(8, 0);
    packet.writeInt32BE(SENTINEL_CODE, 4);
    const socket = connect(port, "127.0.0.1", () => socket.write(packet));
    socket.on("error", () => {});
    const deadline = Date.now() + 10_000;
    while (!heard.includes("SENTINEL\n")) {
      if (Date.now() > deadline) throw new Error("the recording listener did not answer the sentinel within 10 s");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    socket.destroy();
    const records = heard.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as Recorded);
    heard = "";
    return records;
  };
  const identity = (r: Recorded | undefined) => r && { transport: r.transport, port: r.port, user: r.params.user, database: r.params.database, password: r.password };

  type Row = { url: () => string; env: () => Record<string, string> };
  const rows: [string, Row][] = [
    ["the URL authority names host, port, role and database", { url: () => `postgresql://alice:dummy-pg-340-a@127.0.0.1:${port}/appdb`, env: () => ({}) }],
    ["a query `user` overrides the userinfo role", { url: () => `postgresql://alice:dummy-pg-340-b@127.0.0.1:${port}/appdb?user=bob`, env: () => ({}) }],
    ["a query `database` overrides the path", { url: () => `postgresql://alice:dummy-pg-340-c@127.0.0.1:${port}/appdb?database=otherdb`, env: () => ({}) }],
    ["host, port, role and password come from PGHOST, PGPORT, PGUSER and PGPASSWORD", { url: () => "postgresql:///appdb", env: () => ({ PGHOST: "127.0.0.1", PGPORT: String(port), PGUSER: "carol", PGPASSWORD: "dummy-pg-340-d" }) }],
    ["the database comes from PGDATABASE when the URL has no path", { url: () => `postgresql://alice:dummy-pg-340-e@127.0.0.1:${port}`, env: () => ({ PGDATABASE: "envdb" }) }],
    ["an empty host (PGHOST=::1, which the driver splits to empty) is TCP to localhost, not a socket", { url: () => "postgresql:///appdb", env: () => ({ PGHOST: "::1", PGPORT: String(port), PGUSER: "dave", PGPASSWORD: "dummy-pg-340-f" }) }],
    ["a host list whose first element is empty and closed reaches the second over TCP", { url: () => `postgres://,127.0.0.1:${port}/appdb`, env: () => ({ PGPORT: String(closedPort), PGUSER: "erin", PGPASSWORD: "dummy-pg-340-g" }) }],
    ["a socket directory in PGHOST is the same Unix socket", { url: () => "postgresql:///appdb", env: () => ({ PGHOST: dir, PGPORT: String(port), PGUSER: "frank", PGPASSWORD: "dummy-pg-340-h" }) }],
    ["a percent-encoded password with a quote and a backslash is presented byte for byte", { url: () => `postgresql://gina:p%40ss%27w%5Cord-340@127.0.0.1:${port}/appdb`, env: () => ({}) }],
    ["a server setting in the query reaches the child's options", { url: () => `postgresql://hal:dummy-pg-340-i@127.0.0.1:${port}/appdb?search_path=public`, env: () => ({}) }],
  ];

  const signIn = async (row: Row): Promise<{ driver: Recorded | undefined; child: Recorded | undefined; conninfo: string }> => {
    const { default: realPostgres } = await vi.importActual<{ default: typeof postgresType }>("postgres");
    for (const name of Object.keys(process.env)) if (name.startsWith("PG")) vi.stubEnv(name, undefined);
    for (const [name, value] of Object.entries(row.env())) vi.stubEnv(name, value);
    await recordsHeard();
    const sql = realPostgres(readOnlyLocalConnection(row.url()), { max: 1, connect_timeout: 5, onnotice: () => {} });
    const conninfo = splinterConnection(sql.options as unknown as Parameters<typeof splinterConnection>[0]);
    await sql.unsafe("select 1").catch(() => undefined);
    await sql.end({ timeout: 0 });
    const driver = (await recordsHeard()).find((r) => r.params.application_name === "postgres.js");
    runSplinter(conninfo, { serverStarted: "1999-01-01T00:00:00.000000", database: "appdb", role: "nobody" });
    const child = (await recordsHeard()).find((r) => r.params.application_name === "psql");
    return { driver, child, conninfo };
  };

  it.each(rows)("%s", async (_label, row) => {
    const { driver, child } = await signIn(row);
    expect(driver).toBeDefined();
    expect(identity(child)).toEqual(identity(driver));
    expect(child!.params.options?.startsWith(driver!.params.options ?? "-")).toBe(true);
    for (const [name, value] of Object.entries(driver!.params)) {
      if (["user", "database", "options", "application_name", "client_encoding"].includes(name)) continue;
      expect(child!.params.options).toContain(`-c ${name}=${value}`);
    }
  });

  it.each([
    ["replication=database", "`replication`"],
    ["sslrootcert=system", "`sslrootcert`"],
  ])("refuses before any child runs a startup parameter the child would not send the same way: %s", async (query, named) => {
    await expect(signIn({ url: () => `postgresql://ivy:dummy-pg-340-j@127.0.0.1:${port}/appdb?${query}`, env: () => ({}) })).rejects.toThrow(named);
    expect((await recordsHeard()).filter((r) => r.params.application_name === "psql")).toEqual([]);
  });

  // The driver itself reads `[::1]` as host `[`, so the scan's own sign-in would fail and the child never runs. Production
  // refuses the string first (GitLab #2264), before any connection, so the refusal is what the scan now gives.
  it("an IPv6 literal in the URL authority: the scan refuses the string before any connection, so no child runs (GitLab #2264)", async () => {
    await recordsHeard();
    expect(() => readOnlyLocalConnection(`postgresql://jo:dummy-pg-340-k@[::1]:${port}/appdb`)).toThrow("does not connect to an IPv6 address written in brackets");
    expect(await recordsHeard()).toEqual([]);
  });

  // The reason production refuses: the driver, given the same string unchanged, fails to connect.
  it("an IPv6 literal in the URL authority: the driver given that string unchanged fails to connect", async () => {
    const { default: realPostgres } = await vi.importActual<{ default: typeof postgresType }>("postgres");
    await recordsHeard();
    const sql = realPostgres(`postgresql://jo:dummy-pg-340-k@[::1]:${port}/appdb`, { max: 1, connect_timeout: 2, onnotice: () => {} });
    await expect(sql.unsafe("select 1")).rejects.toBeDefined();
    await sql.end({ timeout: 0 });
    expect(await recordsHeard()).toEqual([]);
  });

  // GitLab #2231: a server that let the driver in without a password can still ask the child for one. Without -w
  // psql prompts, and with no terminal reads the answer from stdin, where the session check is: it signed in a
  // second time presenting `set search_path = pg_catalog;` (MEASURED 2026-11-26 with -w removed). With -w the
  // child makes one attempt and presents nothing.
  it("a password request the string has no password for: the child presents nothing and reads no prompt from stdin", async () => {
    await recordsHeard();
    const result = runSplinter(`host='127.0.0.1' port='${port}' dbname='appdb' user='lee'`, { serverStarted: "1999-01-01T00:00:00.000000", database: "appdb", role: "lee" });
    const children = (await recordsHeard()).filter((r) => r.params.application_name === "psql");
    expect(children).toHaveLength(1);
    expect(children[0]!.params.user).toBe("lee");
    expect(children[0]!.password).toBeUndefined();
    expect(result.failure).toBeDefined();
  });

  // ~/.pgpass would otherwise supply a password the driver never used (340-S1-1).
  it("a password-less string: the child presents no password from ~/.pgpass", async () => {
    const home = mkdtempSync(join(tmpdir(), "harvey-340-home-"));
    try {
      writeFileSync(join(home, ".pgpass"), `*:*:*:*:dummy-pg-340-pgpass\n`, { mode: 0o600 });
      vi.stubEnv("HOME", home);
      await recordsHeard();
      runSplinter(`host='127.0.0.1' port='${port}' dbname='appdb' user='kim'`, { serverStarted: "1999-01-01T00:00:00.000000", database: "appdb", role: "kim" });
      const child = (await recordsHeard()).find((r) => r.params.application_name === "psql");
      expect(child?.params.user).toBe("kim");
      expect(child?.password).toBeUndefined();
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

// GitLab #2231 — `?ssl=true` makes postgres.js verify the server's certificate chain and host name against Node's
// built-in public CA list. The child had libpq's verify-full, which reads ~/.postgresql/root.crt, so against a server
// with a publicly issued certificate it failed where the driver connected. A listener that speaks TLS with a
// certificate for `localhost` from a throwaway CA stands in for that server; SSL_CERT_FILE puts the CA in the
// system trust store OpenSSL reads, as a public CA is, and HOME holds no ~/.postgresql. It prints the role of each
// startup packet it receives over TLS. Needs psql and openssl on PATH, no database.
const TLS_LISTENER = `
const net = require("node:net"), tls = require("node:tls"), fs = require("node:fs");
const key = fs.readFileSync(process.argv[1]), cert = fs.readFileSync(process.argv[2]);
const startup = (socket, onPacket) => {
  let buf = Buffer.alloc(0);
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 8 && buf.length >= buf.readInt32BE(0)) {
      const len = buf.readInt32BE(0), packet = buf.subarray(0, len);
      buf = buf.subarray(len);
      onPacket(packet.readInt32BE(4), packet.subarray(8));
    }
  });
};
const server = net.createServer((raw) => {
  raw.on("error", () => {});
  startup(raw, (code) => {
    if (code === ${SENTINEL_CODE}) { process.stdout.write("SENTINEL\\n"); raw.destroy(); return; }
    if (code === 80877104) { raw.write("N"); return; }
    if (code !== 80877103) { raw.destroy(); return; }
    raw.removeAllListeners("data");
    raw.write("S");
    const secure = new tls.TLSSocket(raw, { isServer: true, key, cert });
    secure.on("error", () => {});
    startup(secure, (_code, body) => {
      const parts = body.toString("utf8").split("\\0");
      const params = {};
      for (let i = 0; i + 1 < parts.length && parts[i] !== ""; i += 2) params[parts[i]] = parts[i + 1];
      process.stdout.write("TLS-STARTUP " + params.user + "\\n");
      secure.destroy();
    });
  });
});
server.listen(0, "127.0.0.1", () => process.stdout.write("LISTENING " + server.address().port + "\\n"));
`;

describe.runIf(psqlPreflightWarning() === undefined)("the Splinter child verifies `?ssl=true` against the same kind of trust store the driver does (GitLab #2231)", () => {
  let listener: ChildProcess | undefined;
  let heard = "";
  let port = 0;
  let dir = "";

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-2231-tls-"));
    const openssl = (...args: string[]): void => { execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] }); };
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=harvey-2231-test-ca");
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost");
    writeFileSync(join(dir, "ext.cnf"), "subjectAltName=DNS:localhost\n");
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "ext.cnf");
    mkdirSync(join(dir, "home"));
    const child = spawn(process.execPath, ["-e", TLS_LISTENER, join(dir, "server.key"), join(dir, "server.pem")], { stdio: ["ignore", "pipe", "inherit"] });
    listener = child;
    child.stdout!.on("data", (chunk) => { heard += String(chunk); });
    port = await new Promise<number>((resolve, reject) => {
      child.once("exit", (code) => reject(new Error(`the TLS listener exited with ${code}`)));
      const poll = setInterval(() => {
        const listening = /LISTENING (\d+)/.exec(heard);
        if (listening) { clearInterval(poll); resolve(Number(listening[1])); }
      }, 10);
    });
    heard = "";
  });
  afterAll(() => {
    listener?.kill();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  // Sends the sentinel and waits for its line, so every line printed before it has arrived.
  const startupsHeard = async (): Promise<string[]> => {
    const packet = Buffer.alloc(8);
    packet.writeInt32BE(8, 0);
    packet.writeInt32BE(SENTINEL_CODE, 4);
    const socket = connect(port, "127.0.0.1", () => socket.write(packet));
    socket.on("error", () => {});
    const deadline = Date.now() + 10_000;
    while (!heard.includes("SENTINEL\n")) {
      if (Date.now() > deadline) throw new Error("the TLS listener did not answer the sentinel within 10 s");
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    socket.destroy();
    const roles = heard.split("\n").filter((line) => line.startsWith("TLS-STARTUP ")).map((line) => line.slice("TLS-STARTUP ".length));
    heard = "";
    return roles;
  };

  const childStartups = async (host: string, trusted: boolean): Promise<string[]> => {
    const { default: realPostgres } = await vi.importActual<{ default: typeof postgresType }>("postgres");
    for (const name of Object.keys(process.env)) if (name.startsWith("PG")) vi.stubEnv(name, undefined);
    const conninfo = splinterConnection(realPostgres(readOnlyLocalConnection(`postgresql://kai:dummy-pg-2231-tls@${host}:${port}/appdb?ssl=true`), { max: 1 }).options as unknown as Parameters<typeof splinterConnection>[0]);
    vi.stubEnv("HOME", join(dir, "home"));
    vi.stubEnv("SSL_CERT_FILE", trusted ? join(dir, "ca.pem") : join(dir, "server.key"));
    await startupsHeard();
    runSplinter(conninfo, { serverStarted: "1999-01-01T00:00:00.000000", database: "appdb", role: "kai" });
    return startupsHeard();
  };

  it("a certificate the system trust store vouches for, for the host connected to: the child completes TLS and signs in, with no ~/.postgresql/root.crt", async () => {
    expect(await childStartups("localhost", true)).toEqual(["kai"]);
  });

  it.each([
    ["a CA the system trust store does not hold", "localhost", false],
    ["a host name the certificate does not name", "127.0.0.1", true],
  ] as const)("still verifies: %s gets no startup packet", async (_label, host, trusted) => {
    expect(await childStartups(host, trusted)).toEqual([]);
  });
});

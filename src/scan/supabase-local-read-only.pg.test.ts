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
import { execFileSync } from "node:child_process";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type postgresType from "postgres";
import { splitPgPassword } from "../secret-argv.js";
import { runSupabaseScan } from "./supabase.js";

const { inject } = vi.hoisted(() => ({ inject: { write: undefined as string | undefined } }));

// The shipping driver, with one seam: while `inject.write` is set, the scan's first catalog statement
// (the public-table read) is replaced by that write, on the scan's own session.
vi.mock("postgres", async (importOriginal) => {
  const actual = await importOriginal<{ default: typeof postgresType }>();
  const open = ((...args: Parameters<typeof postgresType>) => {
    const sql = actual.default(...args);
    return new Proxy(sql, {
      get(target, prop, receiver) {
        if (prop !== "unsafe") return Reflect.get(target, prop, receiver) as unknown;
        return (query: string, ...rest: unknown[]) =>
          (target.unsafe as (q: string, ...r: unknown[]) => unknown)(inject.write && query.includes("from pg_tables where schemaname = 'public'") ? inject.write : query, ...rest);
      },
    });
  }) as unknown as typeof postgresType;
  return { ...actual, default: open };
});

const url = process.env.HARVEY_LOCAL_SCAN_PG_URL;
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
  // block and set_config, all of which a read-only transaction allows.
  it("the shipping Splinter pass still completes on the read-only session", async () => {
    const findings = await runSupabaseScan({ local: true, connectionString: url! });
    expect(findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")?.evidence).toBeUndefined();
    expect(findings.length).toBeGreaterThan(0);
  });
});

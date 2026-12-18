import { execFileSync } from "node:child_process";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { readRecursiveSafe } from "../fs-walk.js";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { dedupeAutoExposed, hasPgGraphql, parseExposedSchemas, probeExposedSchemas, readLocalExtensions, runSupabaseScan } from "./supabase.js";
import { connectionTarget, redactConnectionText } from "./pg-connection-display.js";
import { runDetectDeeper, withReadOnlySession } from "../cli/detect-deeper.js";
import { collectCapacityPlans, openCapacitySqlSession } from "../capacity-postgres.js";
import { checkGraphqlIntrospection } from "./supabase-config.js";
import { mechanicalFinding } from "./common.js";
import { splitPgPassword } from "../secret-argv.js";
import type { FindingsDocument, ReportMeta } from "../findings.js";

const MOCK_SERVER_STARTED = "2026-11-23T20:58:25.658000";
// The connection strings the scan opened a session with. GitLab #2344: openTlsSession first reads the driver's resolution
// of the string from a client it never connects, so only a client given the session's socket dialler is a session.
const sessionsOpened = async (): Promise<string[]> => {
  const { default: postgres } = await import("postgres");
  return vi.mocked(postgres).mock.calls.filter((call) => typeof (call[1] as { socket?: unknown } | undefined)?.socket === "function").map((call) => call[0] as unknown as string);
};
// What the mocked read-back reports for a session signed in as `role` (GitLab #1997).
const verifiedAs = (role: string) => ({ serverStarted: MOCK_SERVER_STARTED, database: "postgres", role, serverSsl: "off" });

const RENDER_META: ReportMeta = {
  client: "Acme", subtitle: "Supabase pass", date: "2026-07-30", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase",
  headline: "Supabase local scan", scope: "the local stack", methodology: "M1", outOfScope: "infrastructure",
};

// #1494 — mutable per-test so the graphql-introspection wiring (which depends on pg_graphql being
// in pg_extension) can be exercised without a second postgres mock; reset in afterEach below.
const { mockExtensions, mockDrift, mockRealtimeLocal, mockSession } = vi.hoisted(() => ({
  // GitLab #1798: the mock answers the read-only read-back the way PostgreSQL would for the connection
  // string it was opened with: on only when the last default_transaction_read_only setting in the
  // `options` parameter (as postgres.js reads the URL) is on. `dropsOptions` models a pooler that
  // discards the startup parameter. `refusedSignIn` is the SQLSTATE a stack answers the read-only
  // role's sign-in with, if it refuses it. `queries` records every statement in order.
  // GitLab #2209: `failQuery` makes the first statement containing it fail; inside a transaction that leaves it
  // aborted, as PostgreSQL does, so every later statement fails with 25P02 until a savepoint rolls back.
  // `abortedRefusals` counts those.
  mockSession: { dropsOptions: false, refusedSignIn: undefined as string | undefined, queries: [] as string[], failQuery: undefined as string | undefined, inTransaction: false, transactionMode: "", aborted: false, abortedRefusals: 0, cronExists: false, serverStartedInTransaction: undefined as string | undefined, rlsFiltered: [] as { schema: string; name: string }[] },
  // GitLab #1609: the local-mode realtime.messages answers, per test; undefined keeps the RLS-on default.
  mockRealtimeLocal: { value: undefined as undefined | { rlsEnabled: boolean; grants: unknown } },
  mockExtensions: { value: [{ name: "pg_net", schema: "extensions", installed_version: "0.20.3" }] as unknown[] },
  // GitLab #1346: the local-mode drift catalog, per test; undefined keeps every drift read empty.
  mockDrift: { value: undefined as undefined | { tables: unknown[]; columns: unknown[] } },
}));

// GitLab #2207: `options` is what the real driver resolves from the string, as the scan reads it to rebuild
// the Splinter child's connection; the read-back reports that resolution's role and database.
vi.mock("postgres", async (importOriginal) => {
  const actual = await importOriginal<{ default: (url: string, opts?: object) => { options: { user: string; database: string; connection: Record<string, string | undefined> } } }>();
  return {
  default: vi.fn((connection: string, opts?: object) => {
    const client = {
    options: actual.default(connection, opts).options,
    // GitLab #2209: the scan's statements run inside begin(); the mock records where the transaction opens and
    // closes, and a savepoint runs its callback on the same client.
    begin: vi.fn(async (mode: string, fn: (tx: unknown) => unknown) => {
      mockSession.queries.push(`begin ${mode}`);
      mockSession.inTransaction = true;
      mockSession.transactionMode = mode;
      try {
        const result = await fn(client);
        mockSession.queries.push("commit");
        return result;
      } finally {
        mockSession.inTransaction = false;
        mockSession.aborted = false;
      }
    }),
    savepoint: vi.fn(async (fn: (savepoint: unknown) => unknown) => {
      try {
        return await fn(client);
      } catch (e) {
        mockSession.aborted = false;
        throw e;
      }
    }),
    unsafe: vi.fn(async (query: string) => {
      if (mockSession.aborted) {
        mockSession.abortedRefusals++;
        throw Object.assign(new Error("current transaction is aborted, commands ignored until end of transaction block"), { code: "25P02" });
      }
      if (mockSession.failQuery && query.includes(mockSession.failQuery)) {
        mockSession.failQuery = undefined;
        if (mockSession.inTransaction) mockSession.aborted = true;
        throw Object.assign(new Error("canceling statement due to statement timeout"), { code: "57014" });
      }
      if (mockSession.refusedSignIn && connection.includes("//supabase_read_only_user:")) {
        throw Object.assign(new Error("password authentication failed"), { code: mockSession.refusedSignIn });
      }
      mockSession.queries.push(query);
      if (query.includes("current_setting('default_transaction_read_only')")) {
        // As the server applies them: the `options` switches first, then any setting sent as its own startup parameter.
        const { user, database, connection: startup } = actual.default(connection, opts).options;
        const options = mockSession.dropsOptions ? "" : String(startup.options ?? "");
        const last = startup.default_transaction_read_only ?? [...options.matchAll(/(?:-c\s*|--)default_transaction_read_only=(\w+)/g)].map((m) => m[1]).at(-1);
        const setting = last === "on" ? "on" : "off";
        // GitLab #1997: the server, database and role the Splinter child is told to confirm.
        return [{ defaultReadOnly: setting, readOnly: setting, role: user, serverStarted: (mockSession.inTransaction ? mockSession.serverStartedInTransaction : undefined) ?? MOCK_SERVER_STARTED, database , serverSsl: "off" }];
      }
      // GitLab #2260: the tables the scan reads that row-level security filters for the signed-in role.
      if (query.includes("c.relrowsecurity and")) return mockSession.rlsFiltered;
      // GitLab #2263: detect-deeper reads its transaction back; the capacity collector reads the database name.
      if (query.includes("current_setting('transaction_read_only') as \"readOnly\"")) return [{ readOnly: mockSession.inTransaction && mockSession.transactionMode.includes("read only") ? "on" : "off" }];
      if (query.includes("current_database() as name")) return [{ name: "postgres" }];
      if (query.includes("has_table_privilege") && mockRealtimeLocal.value) return mockRealtimeLocal.value.grants as unknown[];
      if (query.includes("realtime")) return [{ rlsEnabled: mockRealtimeLocal.value?.rlsEnabled ?? true }];
      if (query.includes("catalogAccessible") && mockDrift.value) return [{ schema: "public", catalogAccessible: true }];
      if (query.includes("attnotnull")) return mockDrift.value?.columns ?? [];
      if (query.includes("extensionOwned")) return mockDrift.value?.tables ?? [];
      if (query.includes("policyname")) return [];
      if (query.includes("pg_tables")) return [{ schema: "public", name: "widgets", rlsEnabled: false }];
      if (query.includes("pg_extension")) return mockExtensions.value;
      if (query.includes("storage.buckets")) return [{ id: "b1", name: "avatars", public: true }];
      if (query.includes("pg_policies")) return [];
      if (query.includes("pg_default_acl")) return [];
      if (query.includes("pg_attribute")) return [];
      if (query.includes("'cron') as exists")) return [{ exists: mockSession.cronExists }];
      if (query.includes("cron.job")) return [];
      if (query.includes("prosecdef")) return [];
      return [];
    }),
    // GitLab #2263: the capacity collector reserves its one connection (src/capacity-postgres.ts).
    reserve: vi.fn(async () => ({ unsafe: client.unsafe, release: () => {} })),
    end: vi.fn(async () => {}),
    };
    return client;
  }),
  };
});

function mockFetch(responses: {
  advisors: unknown;
  authConfig: unknown;
  tables: unknown;
  extensions: unknown;
  buckets: unknown;
  policies: unknown;
  realtime?: unknown;
  realtimeGrants?: unknown;
  postgrest?: unknown;
  defaultAcl?: unknown;
  columnGrants?: unknown;
  cronSchemaExists?: boolean;
  cronJobs?: unknown;
  definerFunctions?: unknown;
  driftTables?: unknown;
  driftPolicies?: unknown;
}): typeof fetch {
  return vi.fn(async (url: string | URL, init?: RequestInit) => {
    const u = url.toString();
    if (u.includes("/advisors/security")) return new Response(JSON.stringify(responses.advisors));
    if (u.includes("/config/auth")) return new Response(JSON.stringify(responses.authConfig));
    if (u.includes("/postgrest")) return new Response(JSON.stringify(responses.postgrest ?? { db_schema: "public,graphql_public" }));
    if (u.includes("/database/query")) {
      const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
      if (body.query.includes("has_table_privilege")) return new Response(JSON.stringify(responses.realtimeGrants ?? []));
      if (body.query.includes("realtime")) return new Response(JSON.stringify(responses.realtime ?? [{ rlsEnabled: true }]));
      if (body.query.includes("extensionOwned")) return new Response(JSON.stringify(responses.driftTables ?? []));
      if (body.query.includes("policyname")) return new Response(JSON.stringify(responses.driftPolicies ?? []));
      if (body.query.includes("pg_tables")) return new Response(JSON.stringify(responses.tables));
      if (body.query.includes("pg_extension")) return new Response(JSON.stringify(responses.extensions));
      if (body.query.includes("storage.buckets")) return new Response(JSON.stringify(responses.buckets));
      if (body.query.includes("pg_policies")) return new Response(JSON.stringify(responses.policies));
      if (body.query.includes("pg_default_acl")) return new Response(JSON.stringify(responses.defaultAcl ?? []));
      if (body.query.includes("pg_attribute")) return new Response(JSON.stringify(responses.columnGrants ?? []));
      if (body.query.includes("'cron') as exists")) return new Response(JSON.stringify([{ exists: responses.cronSchemaExists ?? false }]));
      if (body.query.includes("cron.job")) return new Response(JSON.stringify(responses.cronJobs ?? []));
      if (body.query.includes("prosecdef")) return new Response(JSON.stringify(responses.definerFunctions ?? []));
    }
    return new Response("not found", { status: 404 });
  }) as unknown as typeof fetch;
}

// #1494 — the shape PostgREST answers with for a schema no target defines: PGRST106, with the full
// exposed-schema allow-list in `hint`. Real shape captured live 2026-07-28 against the calibration
// stack (src/cli/validate-connected.ts).
function restProbeFetch(schemas: string): typeof fetch {
  return vi.fn(async () => new Response(JSON.stringify({ code: "PGRST106", hint: `Only the following schemas are exposed: ${schemas}` }), { status: 406 })) as unknown as typeof fetch;
}

// GitLab #2230: the Splinter child's sslmode takes the operator's PGSSLMODE as a floor; a shell exporting it must
// not change what these cases expect.
beforeEach(() => { vi.stubEnv("PGSSLMODE", undefined); vi.stubEnv("PGSSLROOTCERT", undefined); });

afterEach(() => {
  vi.unstubAllEnvs();
  mockSession.dropsOptions = false;
  mockSession.refusedSignIn = undefined;
  mockSession.queries = [];
  mockSession.failQuery = undefined;
  mockSession.inTransaction = false;
  mockSession.transactionMode = "";
  mockSession.aborted = false;
  mockSession.abortedRefusals = 0;
  mockSession.cronExists = false;
  mockSession.serverStartedInTransaction = undefined;
  mockSession.rlsFiltered = [];
  mockExtensions.value = [{ name: "pg_net", schema: "extensions", installed_version: "0.20.3" }];
  mockDrift.value = undefined;
  mockRealtimeLocal.value = undefined;
});

describe("runSupabaseScan", () => {
  it("throws when neither projectRef nor local is given", async () => {
    await expect(runSupabaseScan({ managementApiToken: "t" })).rejects.toThrow(/requires projectRef/);
  });

  it("throws when no Management API token is available", async () => {
    await expect(runSupabaseScan({ projectRef: "abc", managementApiToken: "" })).rejects.toThrow(/token required/);
  });

  it("merges advisor, auth-config, table, extension, and bucket findings from a hosted scan", async () => {
    const fetchImpl = mockFetch({
      advisors: { lints: [{ name: "rls_disabled_in_public", title: "RLS Disabled in Public", level: "ERROR", metadata: { name: "orders", schema: "public" } }] },
      authConfig: { mailer_autoconfirm: true },
      tables: [{ schema: "public", name: "widgets", rlsEnabled: false }],
      extensions: [{ name: "pg_net", schema: "extensions", installed_version: "0.20.3" }],
      buckets: [{ id: "b1", name: "avatars", public: true }],
      policies: [],
    });

    const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl });
    const taxonomies = findings.map((f) => f.taxonomy);

    expect(taxonomies).toContain("rls_disabled_in_public");
    expect(taxonomies).toContain("Auth config: email confirmation disabled");
    expect(taxonomies).toContain("RLS-disabled table inventory");
    expect(taxonomies).toContain("Dangerous extension enabled");
    expect(taxonomies).toContain("Public bucket with no policies");
    expect(findings.every((f) => f.mechanical)).toBe(true);
  });

  // #1098 — the check read `otp_expiry`, the CLI config.toml key, which /config/auth never emits, so
  // the finding could not reach a real engagement no matter how green the unit test was. This asserts
  // the whole hosted seam on the API's own spelling, and that the config.toml spelling yields nothing.
  it("raises the long-OTP finding from the API's mailer_otp_exp, not the config.toml otp_expiry", async () => {
    const hosted = async (authConfig: unknown) =>
      runSupabaseScan({
        projectRef: "abc123",
        managementApiToken: "t",
        fetchImpl: mockFetch({ advisors: { lints: [] }, authConfig, tables: [], extensions: [], buckets: [], policies: [] }),
      });

    const fromApiShape = await hosted({ mailer_otp_exp: 86400, external_email_enabled: true });
    const otp = fromApiShape.find((f) => f.taxonomy === "Auth config: long OTP expiry")!;
    expect(otp.severity).toBe("Low");
    expect(otp.evidence).toContain("mailer_otp_exp=86400");

    const fromTomlShape = await hosted({ otp_expiry: 86400, external_email_enabled: true });
    expect(fromTomlShape.map((f) => f.taxonomy)).not.toContain("Auth config: long OTP expiry");
  });

  it("runs the connected-tier checks (realtime, exposed schema, pg_graphql) on a hosted scan", async () => {
    const fetchImpl = mockFetch({
      advisors: { lints: [] },
      authConfig: {},
      tables: [],
      extensions: [{ name: "pg_graphql", schema: null, installed_version: "1.5.11" }],
      buckets: [],
      policies: [],
      realtime: [{ rlsEnabled: false }],
      postgrest: { db_schema: "public,graphql_public,internal" },
    });
    const taxonomies = (await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl })).map((f) => f.taxonomy);
    expect(taxonomies).toContain("Realtime channel lacks authorization");
    expect(taxonomies).toContain("PostgREST schema exposure wider than intended");
    expect(taxonomies).toContain("pg_graphql introspection enabled in production");
  });

  // GitLab #1609: the grants the catalog reports must reach the finding through the real scan path.
  it("carries the measured realtime.messages grants into the hosted finding", async () => {
    const base = { advisors: { lints: [] }, authConfig: {}, tables: [], extensions: [], buckets: [], policies: [], realtime: [{ rlsEnabled: false }] };
    const find = async (realtimeGrants: unknown) =>
      (await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl: mockFetch({ ...base, realtimeGrants }) })).find((f) => f.id === "SB-REALTIME-NO-AUTHZ")!;
    const granted = await find([{ role: "anon", select: true, insert: true }]);
    expect(granted.evidence).toContain("anon holds SELECT/INSERT");
    expect(granted.impact).toContain("Private-channel authorization is void");
    const none = await find([{ role: "anon", select: false, insert: false }]);
    expect(none.evidence).toContain("neither anon nor authenticated holds");
  });

  // The local path has its own wiring of the grants into the check (scanLocal), so it is tested on its own.
  it("carries the measured realtime.messages grants into the local-mode finding", async () => {
    const find = async (grants: unknown) => {
      mockRealtimeLocal.value = { rlsEnabled: false, grants };
      return (await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }) })).find((f) => f.id === "SB-REALTIME-NO-AUTHZ")!;
    };
    const granted = await find([{ role: "anon", select: true, insert: true }, { role: "authenticated", select: true, insert: true }]);
    expect(granted.evidence).toContain("anon holds SELECT/INSERT");
    expect(granted.impact).toContain("any anon-key holder can join any private topic");
    expect((await find([{ role: "anon", select: false, insert: false }])).evidence).toContain("neither anon nor authenticated holds");
    expect((await find("not a list")).evidence).toContain("were not read");
  });

  it("treats a malformed hosted grants response as not read, not as a measured absence", async () => {
    const base = { advisors: { lints: [] }, authConfig: {}, tables: [], extensions: [], buckets: [], policies: [], realtime: [{ rlsEnabled: false }] };
    for (const realtimeGrants of [[{ rlsEnabled: true }], { message: "boom" }, [{ role: "anon", select: "yes", insert: true }]]) {
      const f = (await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl: mockFetch({ ...base, realtimeGrants }) })).find((x) => x.id === "SB-REALTIME-NO-AUTHZ")!;
      expect(f.evidence).toContain("were not read");
      expect(f.evidence).not.toContain("neither anon");
    }
  });

  it("probes a self-hosted GoTrue endpoint for the vulnerable-version classes", async () => {
    const fetchImpl = vi.fn(async (url: string | URL) => {
      const u = url.toString();
      if (u.endsWith("/health")) return new Response(JSON.stringify({ version: "v2.100.0" }));
      if (u.endsWith("/settings")) return new Response(JSON.stringify({ external: { apple: true, azure: false } }));
      if (u.includes("/advisors/security")) return new Response(JSON.stringify({ lints: [] }));
      if (u.includes("/config/auth")) return new Response(JSON.stringify({}));
      if (u.includes("/postgrest")) return new Response(JSON.stringify({ db_schema: "public" }));
      if (u.includes("/database/query")) return new Response(JSON.stringify([]));
      return new Response("not found", { status: 404 });
    }) as unknown as typeof fetch;
    const taxonomies = (
      await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, gotrueProbe: { authUrl: "https://self-hosted.example.com/auth/v1", anonKey: "anon" } })
    ).map((f) => f.taxonomy);
    expect(taxonomies).toContain("Self-hosted GoTrue OIDC issuer bypass"); // 2.100.0 < 2.185.0 with Apple enabled
    expect(taxonomies).toContain("Self-hosted GoTrue email-link poisoning"); // within 2.67.1–2.163.0
  });

  it("propagates a Management API error instead of swallowing it", async () => {
    const fetchImpl = vi.fn(async () => new Response("forbidden", { status: 403 })) as unknown as typeof fetch;
    await expect(runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl })).rejects.toThrow(/403/);
  });

  // #1265 — every hosted assertion above this line feeds the scan a body a test author wrote. The
  // envelope `managementApiQuery<T>` unwraps had never been seen: the endpoint's 201 is documented
  // with no content schema at all, so "a bare row array" was inference from the vendor's client
  // source. These two bodies are REAL: a 201 from `POST /database/query` carrying this module's own
  // TABLES_SQL, and a 200 from `GET /config/auth` — both from an operator-owned project, both
  // committed under __fixtures__/supabase with their provenance and their one disclosed transform.
  describe("the hosted scan against REAL Management API response bodies (#1265/#1291)", () => {
    const liveTables = JSON.parse(
      readFileSync(new URL("./__fixtures__/supabase/database-query-live-2026-07-31.json", import.meta.url), "utf8"),
    ) as { schema: string; name: string; rlsEnabled: boolean }[];
    const liveAuth = JSON.parse(
      readFileSync(new URL("./__fixtures__/supabase/config-auth-live-2026-07-31.json", import.meta.url), "utf8"),
    ) as Record<string, unknown>;

    const liveFetch = (tables: unknown): typeof fetch =>
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        const u = url.toString();
        if (u.includes("/advisors/security")) return new Response(JSON.stringify({ lints: [] }));
        if (u.includes("/config/auth")) return new Response(JSON.stringify(liveAuth));
        if (u.includes("/postgrest")) return new Response(JSON.stringify({ db_schema: "public,graphql_public" }));
        if (u.includes("/database/query")) {
          const body = JSON.parse(String(init?.body ?? "{}")) as { query: string };
          // The status the live endpoint actually answered. A narrowing to `=== 200` fails here.
          if (body.query.includes("pg_tables") && !body.query.includes("realtime")) {
            return new Response(JSON.stringify(tables), { status: 201 });
          }
          if (body.query.includes("realtime")) return new Response(JSON.stringify([{ rlsEnabled: true }]), { status: 201 });
          if (body.query.includes("'cron') as exists")) return new Response(JSON.stringify([{ exists: false }]), { status: 201 });
          return new Response(JSON.stringify([]), { status: 201 });
        }
        return new Response("not found", { status: 404 });
      }) as unknown as typeof fetch;

    it("the captured body really is the bare array the code unwraps, with a real JSON boolean", () => {
      // Without this the run below could pass over a hand-shaped fixture — which is the substitution
      // #1265 was filed about.
      expect(Array.isArray(liveTables)).toBe(true);
      expect(liveTables).toHaveLength(15);
      expect(Object.keys(liveTables[0]!).sort()).toEqual(["name", "rlsEnabled", "schema"]);
      expect(typeof liveTables[0]!.rlsEnabled).toBe("boolean");
    });

    it("consumes both live bodies end to end and grades from their values", async () => {
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl: liveFetch(liveTables) });
      // From the live auth body: HIBP off with the email provider on.
      expect(findings.map((f) => f.id)).toContain("SB-AUTH-HIBP");
      // From the live table body: all 15 rows carry rlsEnabled true, so nothing is auto-exposed.
      expect(findings.some((f) => f.taxonomy === "RLS-disabled table inventory")).toBe(false);
    });

    it("CONTROL — one row's rlsEnabled flipped to false is graded, so the pass above is not vacuous", async () => {
      const flipped = liveTables.map((r, i) => (i === 0 ? { ...r, rlsEnabled: false } : r));
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl: liveFetch(flipped) });
      expect(findings.filter((f) => f.taxonomy === "RLS-disabled table inventory")).toHaveLength(1);
    });

    it("CONTROL — a driver that stringified the boolean would go silent, which is why the capture matters", async () => {
      // "f" is truthy in JS, so a `t`/`f` wire format would make every RLS-disabled table read as
      // enabled and the check would report nothing, forever, with no error anywhere. The live 201
      // is what rules this out; this control states the cost of having assumed it.
      const stringy = liveTables.map((r, i) => (i === 0 ? { ...r, rlsEnabled: "f" as unknown as boolean } : r));
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl: liveFetch(stringy) });
      expect(findings.some((f) => f.taxonomy === "RLS-disabled table inventory")).toBe(false);
    });
  });

  describe("pg_cron wiring", () => {
    it("does not query cron.job and reports no pg_cron findings when the cron schema is absent (N/A)", async () => {
      const fetchImpl = mockFetch({
        advisors: { lints: [] },
        authConfig: {},
        tables: [],
        extensions: [],
        buckets: [],
        policies: [],
        cronSchemaExists: false,
      });
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl });
      expect(findings.some((f) => f.taxonomy.startsWith("pg_cron"))).toBe(false);
    });

    it("flags a superuser-run cron job when the cron schema is present", async () => {
      const fetchImpl = mockFetch({
        advisors: { lints: [] },
        authConfig: {},
        tables: [],
        extensions: [],
        buckets: [],
        policies: [],
        cronSchemaExists: true,
        cronJobs: [{ jobid: 1, schedule: "* * * * *", command: "select 1;", nodename: "localhost", database: "postgres", username: "postgres", active: true, isSuperuser: true }],
      });
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl });
      expect(findings.map((f) => f.taxonomy)).toContain("pg_cron job runs as a superuser role");
    });
  });

  describe("functionsDir", () => {
    let dir: string;
    afterEach(() => rmSync(dir, { recursive: true, force: true }));

    it("also runs edge-function secret/webhook checks when functionsDir is given", async () => {
      dir = mkdtempSync(join(tmpdir(), "harvey-edge-fns-"));
      mkdirSync(join(dir, "stripe-webhook"));
      writeFileSync(join(dir, "stripe-webhook", "index.ts"), `export default async (req) => { await req.json(); };`);

      const fetchImpl = mockFetch({
        advisors: { lints: [] },
        authConfig: {},
        tables: [],
        extensions: [],
        buckets: [],
        policies: [],
      });
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, functionsDir: dir });
      expect(findings.some((f) => f.taxonomy === "Unsigned/unverified webhook handler")).toBe(true);
    });

    it("resolves a repository import map and clears only a verifier that guards the effect", async () => {
      dir = mkdtempSync(join(tmpdir(), "harvey-edge-fns-imported-"));
      const functionsDir = join(dir, "supabase", "functions");
      const webhookDir = join(functionsDir, "stripe-webhook");
      mkdirSync(webhookDir, { recursive: true });
      for (const name of ["handler", "shared", "implementation"]) {
        writeFileSync(
          join(webhookDir, `${name}.ts`),
          readFileSync(new URL(`./__fixtures__/source-precision/webhook-valid/${name}.ts.txt`, import.meta.url), "utf8"),
        );
      }
      writeFileSync(join(webhookDir, "index.ts"), readFileSync(join(webhookDir, "handler.ts"), "utf8"));
      writeFileSync(join(functionsDir, "deno.json"), JSON.stringify({ imports: { "@fixture/shared/stripe": "./stripe-webhook/implementation.ts" } }));

      const fetchImpl = mockFetch({ advisors: { lints: [] }, authConfig: {}, tables: [], extensions: [], buckets: [], policies: [] });
      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, functionsDir });
      expect(findings.some((f) => f.taxonomy === "Unsigned/unverified webhook handler")).toBe(false);

      writeFileSync(join(webhookDir, "implementation.ts"), readFileSync(new URL("./__fixtures__/source-precision/webhook-no-verification/implementation.ts.txt", import.meta.url), "utf8"));
      const broken = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, functionsDir });
      expect(broken.find((f) => f.taxonomy === "Unsigned/unverified webhook handler")?.precisionTier).toBe("review");
    });

    it.each([
      ["exported class entry", "export class Unsafe { static async handle() { await database.entitlements.upsert({ userId: 'forged' }); } }", true],
      ["exported interface", "export interface PublicShape { handle: string }", false],
      ["direct unsafe export", "export async function unsafe() { await database.entitlements.upsert({ userId: 'forged' }); }", true],
      ["local unsafe alias", "async function unsafe() { await database.entitlements.upsert({ userId: 'forged' }); } export { unsafe };", true],
      ["local unsafe default alias", "async function unsafe() { await database.entitlements.upsert({ userId: 'forged' }); } export { unsafe as default };", true],
      ["named unsafe reexport", "export { unsafe } from './unsafe.ts';", true],
      ["default unsafe reexport", "export { unsafe as default } from './unsafe.ts';", true],
      ["star unsafe reexport", "export * from './unsafe.ts';", true],
      ["namespace unsafe reexport", "export * as exposed from './unsafe.ts';", true],
      ["unsafe arrow alias", "const unsafe = async () => database.entitlements.upsert({ userId: 'forged' }); export { unsafe };", true],
      ["unsafe default arrow alias", "const unsafe = async () => database.entitlements.upsert({ userId: 'forged' }); export { unsafe as default };", true],
      ["unsafe expression alias", "const unsafe = async function() { await database.entitlements.upsert({ userId: 'forged' }); }; export { unsafe as default };", true],
      ["imported unsafe alias", "import { unsafe as imported } from './unsafe.ts'; export { imported as default };", true],
      ["literal named export", "const version = 'fixture'; export { version };", false],
      ["same verified default alias", "export { handle as default };", false],
      ["same verified named alias", "export { handle as verified };", false],
      ["type-only named export", "type Entry = string; export type { Entry };", false],
      ["type-only specifier", "type Entry = string; export { type Entry };", false],
      ["type-only star export", "export type * from './unsafe.ts';", false],
    ] as const)("accounts for %s in the shipping webhook producer (#2130)", async (_name, appended, review) => {
      dir = mkdtempSync(join(tmpdir(), "harvey-edge-exports-"));
      const webhookDir = join(dir, "stripe-webhook");
      mkdirSync(webhookDir);
      const fixture = (name: string) => readFileSync(new URL(`./__fixtures__/source-precision/webhook-valid/${name}.ts.txt`, import.meta.url), "utf8");
      writeFileSync(join(webhookDir, "index.ts"), fixture("handler").replace("./shared.js", "./implementation.ts") + "\n" + appended);
      writeFileSync(join(webhookDir, "implementation.ts"), fixture("implementation"));
      writeFileSync(join(webhookDir, "unsafe.ts"), "export async function unsafe() { await database.entitlements.upsert({ userId: 'forged' }); }");
      const fetchImpl = mockFetch({ advisors: { lints: [] }, authConfig: {}, tables: [], extensions: [], buckets: [], policies: [] });
      const findings = (await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, functionsDir: dir })).filter((finding) => finding.taxonomy === "Unsigned/unverified webhook handler");
      expect(findings).toHaveLength(review ? 1 : 0);
      if (review) expect(findings[0]!.precisionTier).toBe("review");
    });

    it.each(["wrong-arguments", "conditional-verification", "caller-effect", "fake-verifier"])("delivers an unresolved %s webhook finding through the shipping producer (#2130)", async (variant) => {
      dir = mkdtempSync(join(tmpdir(), "harvey-edge-fns-proof-"));
      const functionsDir = join(dir, "supabase", "functions");
      const webhookDir = join(functionsDir, "stripe-webhook");
      mkdirSync(webhookDir, { recursive: true });
      let handler = readFileSync(new URL("./__fixtures__/source-precision/webhook-valid/handler.ts.txt", import.meta.url), "utf8").replace("./shared.js", "./implementation.ts");
      let implementation = readFileSync(new URL("./__fixtures__/source-precision/webhook-valid/implementation.ts.txt", import.meta.url), "utf8");
      if (variant === "wrong-arguments") implementation = implementation.replace("verifyStripeSignature(params.rawBody, params.signatureHeader, params.secret)", 'verifyStripeSignature("other-body", "other-header", "other-secret")');
      if (variant === "conditional-verification") implementation = implementation.replace("  const valid =", "  if (Math.random() > 0.5) {\n  const valid =").replace("  await params.grantEntitlement", "  }\n  await params.grantEntitlement");
      if (variant === "caller-effect") handler = handler.replace("  return processWebhook", '  await database.entitlements.upsert({ userId: "unverified" });\n  return processWebhook');
      if (variant === "fake-verifier") implementation = implementation.replace("  return diff === 0", "  return true");
      writeFileSync(join(webhookDir, "index.ts"), handler);
      writeFileSync(join(webhookDir, "implementation.ts"), implementation);
      const fetchImpl = mockFetch({ advisors: { lints: [] }, authConfig: {}, tables: [], extensions: [], buckets: [], policies: [] });
      const findings = (await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, functionsDir })).filter((finding) => finding.taxonomy === "Unsigned/unverified webhook handler");
      expect(findings).toHaveLength(1);
      expect(findings[0]!.precisionTier).toBe("review");
      expect(findings[0]!.evidence).toContain("does not provably guard");
    });
  });

  // #54 — local mode now runs Splinter (via the injectable splinterImpl, mirroring fetchImpl
  // above) alongside the SQL-derived checks (postgres mocked via vi.mock at the top of this file).
  describe("local mode — Splinter wiring (#54)", () => {
    // GitLab #887: the live gate dials a stack published anywhere (CI's dind service alias `docker`,
    // a second local stack on other ports). Both the SQL client and the Advisor pass must receive
    // the caller's connection string, not the default local socket, or the local venue scores
    // against the wrong database and every advisor-backed row misses.
    it("threads the caller's connection string into both the SQL client and the Splinter pass", async () => {
      const target = "postgresql://postgres:postgres@docker:54322/postgres";
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      const { default: postgres } = await import("postgres");
      vi.mocked(postgres).mockClear();

      await runSupabaseScan({ local: true, connectionString: target, splinterImpl });

      // GitLab #1798: the SQL client opens the caller's target read-only; GitLab #2207: the Splinter child gets
      // the same server, database, role and read-only option, rebuilt from what that client resolved.
      const readOnlyTarget = `${target}?options=-c%20default_transaction_read_only%3Don`;
      expect(splinterImpl).toHaveBeenCalledTimes(1);
      expect(splinterImpl).toHaveBeenCalledWith("host='docker' port='54322' dbname='postgres' user='postgres' sslmode='prefer' options='-c default_transaction_read_only=on' password='postgres'", verifiedAs("postgres"));
      expect(await sessionsOpened()).toEqual([readOnlyTarget]);
    });

    // 365-R1-3: the session is dialled with TLS when PGSSLMODE says verify-*, but the Splinter child is decided from the
    // connection string alone and the environment, so it is still given the operator's PGSSLROOTCERT, not `system`. Driven
    // through openReadOnlySession itself, which the unit tests of splinterConnection do not reach. (365-R2-2: the file is
    // read for the session too, so it has to hold a certificate.)
    it.each([["verify-full"], ["verify-ca"]])("dials its own session with TLS under PGSSLMODE=%s and still hands the child PGSSLROOTCERT", async (mode) => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-2261-ca-"));
      const ca = join(dir, "ca.pem");
      execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "k.pem"), "-out", ca, "-subj", "/CN=Fake-2261", "-days", "1"], { stdio: "ignore" });
      onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
      vi.stubEnv("PGSSLMODE", mode);
      vi.stubEnv("PGSSLROOTCERT", ca);
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      const { default: postgres } = await import("postgres");
      vi.mocked(postgres).mockClear();

      await runSupabaseScan({ local: true, connectionString: "postgresql://postgres:postgres@docker:54322/postgres", splinterImpl });

      // The session is dialled with TLS that checks against that file; the driver's own ssl is off.
      expect(vi.mocked(postgres).mock.calls.at(-1)![1]).toMatchObject({ ssl: false, socket: expect.any(Function) });
      expect(splinterImpl).toHaveBeenCalledWith(`host='docker' port='54322' dbname='postgres' user='postgres' sslmode='${mode}' sslrootcert='${ca}' options='-c default_transaction_read_only=on' password='postgres'`, verifiedAs("postgres"));
    });

    it("merges Splinter advisor findings with the SQL-derived checks Splinter doesn't cover", async () => {
      const splinterImpl = () => ({
        lints: [{ name: "unused_index", title: "Unused Index", level: "INFO" as const, metadata: { name: "widgets", schema: "public" }, cache_key: "unused_index_public_widgets_idx" }],
      });

      const findings = await runSupabaseScan({ local: true, splinterImpl });
      const taxonomies = findings.map((f) => f.taxonomy);

      expect(taxonomies).toContain("unused_index"); // from Splinter
      expect(taxonomies).toContain("Dangerous extension enabled"); // from checkDangerousExtensions
      expect(taxonomies).toContain("Public bucket with no policies"); // from checkPublicBucketsWithNoPolicies
      expect(findings.every((f) => f.mechanical)).toBe(true);
    });

    it("dedupes checkAutoExposedTables against Splinter's rls_disabled_in_public for the same table", async () => {
      const splinterImpl = () => ({
        lints: [{ name: "rls_disabled_in_public", title: "RLS Disabled in Public", level: "ERROR" as const, metadata: { name: "widgets", schema: "public" }, cache_key: "rls_disabled_in_public_public_widgets" }],
      });

      const findings = await runSupabaseScan({ local: true, splinterImpl });
      const rlsFindings = findings.filter((f) => f.location === "public.widgets");

      expect(rlsFindings).toHaveLength(1); // Splinter's hit only, not also "Auto-exposed public-schema table"
      expect(rlsFindings[0]?.taxonomy).toBe("rls_disabled_in_public");
    });
  });

  // GitLab #1798. The local path connects as the connection string's role (`postgres`, a superuser,
  // by default) where the hosted path sends `read_only: true`. These pin that every connection the
  // local scan opens is opened read-only and that the scan refuses a session the server does not
  // confirm as read-only. The write itself being refused by a real server is pinned in
  // src/scan/supabase-local-read-only.pg.test.ts, which needs a database.
  describe("local mode — every connection is opened read-only (GitLab #1798)", () => {
    const optionsOf = (connection: string): string | null => new URL(connection).searchParams.get("options");
    const opened = async (): Promise<string[]> => sessionsOpened();
    beforeEach(async () => {
      const { default: postgres } = await import("postgres");
      vi.mocked(postgres).mockClear();
    });

    it("opens the default local session and the Splinter child as the read-only role, read-only, and reads the setting back before any scan statement", async () => {
      const splinterImpl = vi.fn(() => ({ lints: [] }));

      await runSupabaseScan({ local: true, splinterImpl });

      const sessions = await opened();
      expect(sessions).toEqual(["postgresql://supabase_read_only_user:postgres@127.0.0.1:54322/postgres?options=-c%20default_transaction_read_only%3Don"]);
      expect(optionsOf(sessions[0]!)).toBe("-c default_transaction_read_only=on");
      const child = "host='127.0.0.1' port='54322' dbname='postgres' user='supabase_read_only_user' sslmode='prefer' options='-c default_transaction_read_only=on' password='postgres'";
      expect(splinterImpl).toHaveBeenCalledWith(child, verifiedAs("supabase_read_only_user"));
      expect(mockSession.queries[0]).toContain("current_setting('default_transaction_read_only')");
      // The Splinter child parses the string with libpq's grammar (splitPgPassword refuses what libpq
      // would not accept); the options parameter must survive that parse, password removed.
      expect(splitPgPassword(child)).toEqual({
        conninfo: "host='127.0.0.1' port='54322' dbname='postgres' user='supabase_read_only_user' sslmode='prefer' options='-c default_transaction_read_only=on'",
        password: "postgres",
        extractedPasswords: ["postgres"],
      });
    });

    it.each(["28P01", "28000"])("falls back to `postgres`, still read-only, only when the stack refuses the read-only role's sign-in (SQLSTATE %s)", async (code) => {
      mockSession.refusedSignIn = code;
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      const warn = vi.spyOn(console, "error").mockImplementation(() => {});
      try {
        await runSupabaseScan({ local: true, splinterImpl });
        expect(warn).toHaveBeenCalledWith(expect.stringContaining(`SQLSTATE ${code}`));
      } finally { warn.mockRestore(); }

      const fallback = "postgresql://postgres:postgres@127.0.0.1:54322/postgres?options=-c%20default_transaction_read_only%3Don";
      expect(await opened()).toEqual(["postgresql://supabase_read_only_user:postgres@127.0.0.1:54322/postgres?options=-c%20default_transaction_read_only%3Don", fallback]);
      expect(splinterImpl).toHaveBeenCalledWith("host='127.0.0.1' port='54322' dbname='postgres' user='postgres' sslmode='prefer' options='-c default_transaction_read_only=on' password='postgres'", verifiedAs("postgres"));
      expect(mockSession.queries[0]).toContain("current_setting('default_transaction_read_only')");
    });

    // 262-R1-1: the gate's options steer only the default candidates; a caller's string is never replaced.
    it("refuses localStack or requireReadOnlyRole beside a caller-supplied string, before connecting", async () => {
      const connectionString = "postgresql://postgres:postgres@docker:54322/postgres";
      await expect(runSupabaseScan({ local: true, connectionString, localStack: { host: "docker", port: "54322" } })).rejects.toThrow("apply only to local mode's default connection");
      await expect(runSupabaseScan({ local: true, connectionString, requireReadOnlyRole: true })).rejects.toThrow("apply only to local mode's default connection");
      expect(await opened()).toEqual([]);
    });

    it("does not fall back from a caller-supplied string, or on an error that is not a refused sign-in", async () => {
      mockSession.refusedSignIn = "28P01";
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      await expect(runSupabaseScan({ local: true, connectionString: "postgresql://supabase_read_only_user:postgres@docker:54322/postgres", splinterImpl })).rejects.toMatchObject({ code: "28P01" });
      expect(await opened()).toHaveLength(1);
      mockSession.refusedSignIn = "57P03";
      await expect(runSupabaseScan({ local: true, splinterImpl })).rejects.toMatchObject({ code: "57P03" });
      expect(await opened()).toHaveLength(2);
      expect(splinterImpl).not.toHaveBeenCalled();
    });

    it("keeps a caller-supplied string's own options and other parameters, and appends the setting after them", async () => {
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      const target = "postgresql://scanner:dummy-pw-1798@docker:54322/postgres?sslmode=disable&options=-c%20statement_timeout%3D5000&application_name=harvey";

      await runSupabaseScan({ local: true, connectionString: target, splinterImpl });

      const [session] = await opened();
      expect(session).toBe("postgresql://scanner:dummy-pw-1798@docker:54322/postgres?sslmode=disable&application_name=harvey&options=-c%20statement_timeout%3D5000%20-c%20default_transaction_read_only%3Don");
      expect(optionsOf(session!)).toBe("-c statement_timeout=5000 -c default_transaction_read_only=on");
      expect(splinterImpl).toHaveBeenCalledWith("host='docker' port='54322' dbname='postgres' user='scanner' sslmode='prefer' options='-c statement_timeout=5000 -c default_transaction_read_only=on' password='dummy-pw-1798'", verifiedAs("scanner"));
    });

    it("overrides a caller-supplied options value that turns the setting off", async () => {
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      const target = "postgres://postgres:postgres@127.0.0.1:54322/postgres?options=-c%20default_transaction_read_only%3Doff";

      await runSupabaseScan({ local: true, connectionString: target, splinterImpl });

      const [session] = await opened();
      expect(optionsOf(session!)).toBe("-c default_transaction_read_only=off -c default_transaction_read_only=on");
      expect(splinterImpl).toHaveBeenCalledWith("host='127.0.0.1' port='54322' dbname='postgres' user='postgres' sslmode='prefer' options='-c default_transaction_read_only=off -c default_transaction_read_only=on' password='postgres'", verifiedAs("postgres"));
    });

    // GitLab #2207: postgres.js reads a `#` as the start of a fragment, so it signs in to 127.0.0.1:54322 as PGUSER,
    // read-only through the query's own setting. libpq reads everything before the `@` as userinfo: handed this
    // text, psql would sign in as a role named `127.0.0.1` with the password `54322?default_transaction_read_only=on#`.
    // GitLab #2366: that libpq reading is a password whose first characters the driver dials as a port, so the string is
    // now refused before any session, and neither the driver nor the Splinter child reads it either way.
    it("refuses a string libpq reads differently (a `#` before the userinfo's `@`) before any session or Splinter child", async () => {
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      await expect(runSupabaseScan({ local: true, connectionString: "postgresql://127.0.0.1:54322?default_transaction_read_only=on#@127.0.0.1:54322/postgres", splinterImpl })).rejects.toThrow("holds an unencoded `@` after a `/`, `?` or `#`");
      expect(await opened()).toEqual([]);
      expect(splinterImpl).not.toHaveBeenCalled();
    });

    // 340-R1-1: a startup parameter the Splinter child would not send the same way stops the scan loudly, before
    // any sign-in, and never echoes the parameter's value.
    it("refuses a connection string carrying `replication` before signing in, naming the key", async () => {
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      await expect(runSupabaseScan({ local: true, connectionString: "postgresql://scanner:dummy-pw-340@docker:54322/postgres?replication=database", splinterImpl })).rejects.toThrow("asks for a replication connection (`replication`)");
      expect(mockSession.queries).toEqual([]);
      expect(splinterImpl).not.toHaveBeenCalled();
    });

    // GitLab #2209: a statement that lifts the session's read-only default reaches no later statement when every
    // scan statement shares one read-only transaction. The real-server effect is in supabase-local-read-only.pg.test.ts.
    // The Splinter child runs after that transaction commits, so the scan holds no lock while psql runs (340 advisory).
    it("runs every scan statement inside one read-only transaction opened after the read-back, and the Splinter child after it commits", async () => {
      let splinterRanAt = -1;
      const splinterImpl = vi.fn(() => { splinterRanAt = mockSession.queries.length; return { lints: [] }; });
      mockDrift.value = { tables: [], columns: [] };
      const dir = mkdtempSync(join(tmpdir(), "harvey-2209-"));
      try {
        writeFileSync(join(dir, "001.sql"), "create table public.widgets (id int);");
        await runSupabaseScan({ local: true, splinterImpl, migrationsDir: dir });
      } finally { rmSync(dir, { recursive: true, force: true }); }
      const begin = mockSession.queries.indexOf("begin read only");
      expect(mockSession.queries[0]).toContain("current_setting('default_transaction_read_only')");
      expect(begin).toBe(1);
      expect(mockSession.queries.at(-1)).toBe("commit");
      expect(mockSession.queries.filter((q) => q === "begin read only")).toHaveLength(1);
      for (const marker of ["from pg_catalog.pg_tables where schemaname operator(pg_catalog.=) 'public'", "from storage.buckets", "catalogAccessible", "attnotnull"]) {
        const at = mockSession.queries.findIndex((q) => q.includes(marker));
        expect(at, marker).toBeGreaterThan(begin);
      }
      expect(splinterRanAt).toBe(mockSession.queries.length);
    });

    // GitLab #2231: a transaction that opens on another server (a reconnect after idle_timeout onto the next host of
    // a multi-host string) is refused before any catalog read, and the Splinter child never runs.
    it("refuses a transaction whose connection reached another server than the one the read-back verified", async () => {
      mockSession.serverStartedInTransaction = "1999-01-01T00:00:00.000000";
      let splinterRan = false;
      await expect(runSupabaseScan({ local: true, splinterImpl: () => { splinterRan = true; return { lints: [] }; } }))
        .rejects.toThrow("its catalog reads opened on a different server, database or role than the read-only session it verified");
      expect(splinterRan).toBe(false);
      expect(mockSession.queries.some((q) => q.includes("storage.buckets"))).toBe(false);
      expect(mockSession.queries.filter((q) => q.includes("current_setting('default_transaction_read_only')"))).toHaveLength(2);
    });

    // A drift read that fails is disclosed on its own scope row and the scan goes on (GitLab #1346); inside one
    // transaction that needs a savepoint per recoverable read, or the failure aborts every later statement.
    it("keeps the transaction usable after a drift read fails: later reads run, and the failure stays on its scope row", async () => {
      mockDrift.value = { tables: [], columns: [] };
      mockSession.failQuery = "attnotnull";
      const dir = mkdtempSync(join(tmpdir(), "harvey-2209-"));
      let findings: Awaited<ReturnType<typeof runSupabaseScan>>;
      try {
        writeFileSync(join(dir, "001.sql"), "create table public.widgets (id int);");
        findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), migrationsDir: dir });
      } finally { rmSync(dir, { recursive: true, force: true }); }
      expect(mockSession.abortedRefusals).toBe(0);
      expect(mockSession.queries.some((q) => q.includes("harvey-effective-authorization"))).toBe(true);
      expect(findings.find((f) => f.id === "SB-DRIFT-COLUMNS-00")?.evidence).toContain("column catalog query failed");
    });

    it("refuses to scan, before any scan statement or the Splinter child, when the server does not confirm a read-only session", async () => {
      mockSession.dropsOptions = true;
      const splinterImpl = vi.fn(() => ({ lints: [] }));

      await expect(runSupabaseScan({ local: true, splinterImpl })).rejects.toThrow("did not confirm a read-only session");

      expect(mockSession.queries).toHaveLength(1);
      expect(splinterImpl).not.toHaveBeenCalled();
    });

    it("refuses a connection string it cannot open read-only, without opening a connection", async () => {
      const splinterImpl = vi.fn(() => ({ lints: [] }));
      await expect(runSupabaseScan({ local: true, connectionString: "host=127.0.0.1 port=54322 user=postgres", splinterImpl })).rejects.toThrow("postgres:// or postgresql://");
      await expect(runSupabaseScan({ local: true, connectionString: "postgresql://postgres@db/postgres?options=%E0%A4%A", splinterImpl })).rejects.toThrow("could not read the connection URI");
      expect(await opened()).toEqual([]);
      expect(splinterImpl).not.toHaveBeenCalled();
    });
  });

  // #1330 (gate 4b). Local mode runs a strict subset of hosted mode's checks. The subset itself is
  // fine; returning it in silence is not — a locally-scanned project would read exactly like one
  // whose schema exposure and auth config were checked and found clean.
  // GitLab #1346: scanLocal owns its own checkColumnDrift call; the hosted-mode tests do not reach it.
  describe("local mode — column drift runs and reaches its scope row (#1346)", () => {
    const splinterImpl = () => ({ lints: [] });

    it("emits the not-assessed column scope row when no migrations are supplied", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl });
      expect(findings.filter((f) => f.id === "SB-DRIFT-COLUMNS-00").map((f) => f.title)).toEqual(["Prod-vs-migration column drift was NOT assessed on this run"]);
    });

    // GitLab#3054: a path with no .sql file is not read as an absent layer; the producer does not tell it from a path that is not where the migrations live.
    it("declares core-not-run for both drift rows when the migrations path supplied holds no .sql file", async () => {
      const empty = mkdtempSync(join(tmpdir(), "harvey-no-migrations-"));
      try {
        const findings = await runSupabaseScan({ local: true, splinterImpl, migrationsDir: empty });
        expect(["SB-DRIFT-00", "SB-DRIFT-COLUMNS-00"].map((id) => findings.find((f) => f.id === id)?.coverageClass)).toEqual(["core-not-run", "core-not-run"]);
      } finally { rmSync(empty, { recursive: true, force: true }); }
    });

    it("compares the local catalog's columns against the migrations and reports the missing one", async () => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-local-column-drift-"));
      try {
        writeFileSync(join(dir, "001.sql"), "create table public.widgets (id uuid primary key, label text not null);");
        mockDrift.value = {
          tables: [{ schema: "public", name: "widgets", rlsEnabled: false, extensionOwned: false }],
          columns: [{ schema: "public", table: "widgets", name: "id", notNull: true }],
        };
        const findings = await runSupabaseScan({ local: true, splinterImpl, migrationsDir: dir });
        expect(findings.filter((f) => f.id.startsWith("SB-DRIFT-COLUMN")).map((f) => f.id)).toEqual(["SB-DRIFT-COLUMNS-00", "SB-DRIFT-COLUMN-MISSING-public.widgets-label"]);
        expect(findings.find((f) => f.id === "SB-DRIFT-COLUMNS-00")!.evidence).toContain("TABLES COMPARED FOR IDENTITY: 1.");
      } finally { rmSync(dir, { recursive: true, force: true }); }
    });
  });

  describe("local mode — the omitted checks are disclosed, not silent (#1330)", () => {
    const splinterImpl = () => ({ lints: [] });

    it("emits SB-SCOPE-00 naming all three classes local mode could not read", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl });
      const row = findings.find((f) => f.id === "SB-SCOPE-00");

      expect(row).toBeDefined();
      expect(row?.category).toBe("Coverage");
      // The three checks scanHosted runs and scanLocal does not, in the words the client reads.
      expect(row?.evidence).toContain("PostgREST-exposed schemas");
      expect(row?.evidence).toContain("GraphQL introspection");
      expect(row?.evidence).toContain("GoTrue auth configuration");
    });

    it("does not emit SB-SCOPE-00 in hosted mode, where those three checks actually run", async () => {
      const fetchImpl = mockFetch({
        advisors: { lints: [] },
        authConfig: { mailer_autoconfirm: true },
        tables: [],
        extensions: [],
        buckets: [],
        policies: [],
        postgrest: { db_schema: "public,internal" },
      });

      const findings = await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl });

      expect(findings.some((f) => f.id === "SB-SCOPE-00")).toBe(false);
      // The two classes the row stands in for locally are real findings here, which is why the row
      // must NOT be present: hosted mode asked the questions.
      expect(findings.some((f) => f.taxonomy === "PostgREST schema exposure wider than intended")).toBe(true);
      expect(findings.some((f) => f.taxonomy === "Auth config: email confirmation disabled")).toBe(true);
    });
  });

  // #1494 — local mode has the project's own REST URL even with no Management API credential;
  // probing PostgREST's schema allow-list answers two of SB-SCOPE-00's three omissions, narrowing
  // the disclosure to the one that genuinely needs the Management API.
  describe("local mode — a REST probe answers two of the three local-mode omissions (#1494)", () => {
    const splinterImpl = () => ({ lints: [] });

    it("emits the exposed-schema and graphql-introspection findings, and narrows SB-SCOPE-00 to just auth config", async () => {
      mockExtensions.value = [{ name: "pg_graphql", schema: "extensions", installed_version: "1.5.9" }];
      const fetchImpl = restProbeFetch("public, graphql_public, internal_ops");

      const findings = await runSupabaseScan({ local: true, splinterImpl, restUrl: "http://127.0.0.1:54321/rest/v1", fetchImpl });

      expect(findings.some((f) => f.id === "SB-API-SCHEMA-internal_ops")).toBe(true);
      expect(findings.some((f) => f.id === "SB-GRAPHQL-INTROSPECTION")).toBe(true);

      const row = findings.find((f) => f.id === "SB-SCOPE-00");
      expect(row).toBeDefined();
      expect(row?.title).toContain("1 Supabase project-config check");
      expect(row?.evidence).toContain("GoTrue auth configuration");
      // The two now-answered classes moved to real findings above, not to a narrower version of the
      // same silence — the row's own text must say so, not just its title's count.
      expect(row?.evidence).not.toContain("Three checks the hosted-mode scan runs did not run here");
    });

    it("falls back to the full 3-omission SB-SCOPE-00 when the REST probe is unreachable, even with a restUrl supplied", async () => {
      const fetchImpl = vi.fn(() => { throw new Error("ECONNREFUSED"); }) as unknown as typeof fetch;

      const findings = await runSupabaseScan({ local: true, splinterImpl, restUrl: "http://127.0.0.1:1/rest/v1", fetchImpl });

      const row = findings.find((f) => f.id === "SB-SCOPE-00");
      expect(row?.title).toContain("3 Supabase project-config checks");
      expect(row?.evidence).toContain("PostgREST-exposed schemas");
      expect(row?.evidence).toContain("GraphQL introspection");
      expect(row?.evidence).toContain("GoTrue auth configuration");
      expect(row?.evidence).toContain("ECONNREFUSED");
      expect(findings.some((f) => f.id.startsWith("SB-API-SCHEMA-"))).toBe(false);
      expect(findings.some((f) => f.id === "SB-GRAPHQL-INTROSPECTION")).toBe(false);
    });

    it("keeps the pre-#1494 3-omission SB-SCOPE-00 with no network call when no restUrl is supplied", async () => {
      const fetchImpl = vi.fn(() => { throw new Error("must not be called"); }) as unknown as typeof fetch;
      const findings = await runSupabaseScan({ local: true, splinterImpl, fetchImpl });

      expect(fetchImpl).not.toHaveBeenCalled();
      const row = findings.find((f) => f.id === "SB-SCOPE-00");
      expect(row?.title).toContain("3 Supabase project-config checks");
    });
  });

  describe("probeExposedSchemas (#1494)", () => {
    it("parses PostgREST's PGRST106 hint into the exposed-schema allow-list", async () => {
      const fetchImpl = restProbeFetch("public, graphql_public, internal_ops");
      const probe = await probeExposedSchemas("http://127.0.0.1:54321/rest/v1", fetchImpl);
      expect(probe).toEqual({ schemas: ["public", "graphql_public", "internal_ops"] });
    });

    it("reports unavailable when the REST surface cannot be reached", async () => {
      const fetchImpl = vi.fn(() => { throw new Error("ECONNREFUSED"); }) as unknown as typeof fetch;
      const probe = await probeExposedSchemas("http://127.0.0.1:1/rest/v1", fetchImpl);
      expect(probe).toEqual({ unavailable: expect.stringContaining("ECONNREFUSED") });
    });

    it("reports unavailable when the response carries no PGRST106 hint", async () => {
      const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ message: "ok" }))) as unknown as typeof fetch;
      const probe = await probeExposedSchemas("http://127.0.0.1:54321/rest/v1", fetchImpl);
      expect(probe).toEqual({ unavailable: expect.stringContaining("without a PGRST106 schema hint") });
    });

    // GitLab #1780: a REST surface that answers with something other than JSON (a proxy's HTML error
    // page, an empty body, a reply cut off mid-stream) used to throw a SyntaxError out of the probe and
    // so out of the whole local scan. It is the same "no allow-list read" outcome as the other arms.
    const canary = "HARVEY-1780-CANARY";
    const bodies: [string, string, string | undefined, string][] = [
      ["an HTML page", `<html><body>502 Bad Gateway ${canary}</body></html>`, "text/html; charset=utf-8", "not valid JSON"],
      ["an empty body", "", undefined, "an empty response body"],
      ["a truncated JSON body", `{"code":"PGRST106","hint":"Only the following schemas are exposed: ${canary}`, "application/json", "not valid JSON"],
    ];
    it.each(bodies)("reports unavailable, naming the body without quoting it, for %s", async (_label, body, contentType, named) => {
      const fetchImpl = vi.fn(async () => new Response(body === "" ? null : body, { status: 502, headers: contentType ? { "content-type": contentType } : {} })) as unknown as typeof fetch;
      const probe = await probeExposedSchemas("http://127.0.0.1:54321/rest/v1", fetchImpl);
      expect(probe).toEqual({ unavailable: expect.stringContaining(named) });
      const reason = (probe as { unavailable: string }).unavailable;
      expect(reason).toContain(`HTTP 502, ${contentType ? `content type ${contentType.split(";")[0]}` : "no content type"}, ${Buffer.byteLength(body)} bytes`);
      expect(reason).not.toContain(canary);
    });

    // JSON.parse("null") succeeds and the old `.hint` read on its result threw a TypeError.
    it.each([["null", "null"], ["a list", "[1,2]"], ["a number", "42"], ["a non-string hint", JSON.stringify({ hint: ["Only the following schemas are exposed: public"] })]])(
      "reports unavailable for valid JSON of the wrong shape: %s", async (_label, body) => {
        const fetchImpl = vi.fn(async () => new Response(body, { status: 200, headers: { "content-type": "application/json" } })) as unknown as typeof fetch;
        const probe = await probeExposedSchemas("http://127.0.0.1:54321/rest/v1", fetchImpl);
        expect(probe).toEqual({ unavailable: expect.stringContaining("without a PGRST106 schema hint") });
      });

    // The no-hint arm used to append the first 200 characters of the body; a content type is a header
    // the target chooses, so only a plain MIME token is repeated.
    it("does not repeat target text from a JSON body or a malformed content type", async () => {
      const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ message: canary }), { status: 404, headers: { "content-type": `text/${canary} x` } })) as unknown as typeof fetch;
      const probe = await probeExposedSchemas("http://127.0.0.1:54321/rest/v1", fetchImpl);
      expect(probe).toEqual({ unavailable: expect.stringContaining("an unrecognised content type") });
      expect((probe as { unavailable: string }).unavailable).not.toContain(canary);
    });
  });

  // GitLab #1780, followed to the deliverable: the unavailable reason is what SB-SCOPE-00 carries to
  // the client, so a non-JSON REST reply must produce the full 3-omission row with that reason, not an
  // exception that ends the scan with no row at all.
  it("carries a non-JSON REST probe reply to SB-SCOPE-00 in the rendered report", async () => {
    const fetchImpl = vi.fn(async () => new Response("<html>gateway error</html>", { status: 502, headers: { "content-type": "text/html" } })) as unknown as typeof fetch;
    const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), restUrl: "http://127.0.0.1:54321/rest/v1", fetchImpl });
    const row = findings.find((f) => f.id === "SB-SCOPE-00")!;
    expect(row.title).toContain("3 Supabase project-config checks");
    expect(row.evidence).toContain("not valid JSON");
    expect(row.evidence).not.toContain("gateway error");

    const doc = { meta: RENDER_META, findings } as FindingsDocument;
    const html = buildHtml(doc);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(html).toContain(esc("its REST probe could not read a schema allow-list (http://127.0.0.1:54321/rest/v1 answered with a response body that is not valid JSON"));
    expect(html).toContain(esc("HTTP 502, content type text/html, 26 bytes"));
  });

  // GitLab #1989, fix round 2 (321-R1-1): a hosted catalog read that hits the deadline or size cap used
  // to be absorbed by the catch-alls around the authorization and drift reads, which then reported a
  // generic failure. The limit is now named in the row each of them already emits. A read with no
  // coverage row of its own still ends the run with the named error (pinned below).
  describe("hosted mode — a Management API read that hits its limit is named in the row that read feeds (GitLab #1989)", () => {
    const CAP = { timeoutMs: 10_000, maxBytes: 1024 };
    const DEADLINE = { timeoutMs: 500, maxBytes: 1024 * 1024 };
    type Target = "none" | "authz" | "drift-tables" | "drift-columns" | "tables";
    let migrationsDir: string;
    beforeEach(() => {
      migrationsDir = mkdtempSync(join(tmpdir(), "harvey-hosted-limit-"));
      writeFileSync(join(migrationsDir, "20260101000000_init.sql"), "create table public.t (id int);\n");
    });
    afterEach(() => rmSync(migrationsDir, { recursive: true, force: true }));

    function limitFetch(target: Target, mode: "cap" | "deadline"): typeof fetch {
      const bad = () => (mode === "cap" ? new Response("[" + "0,".repeat(4096) + "0]", { status: 201 }) : new Promise<Response>(() => undefined));
      return (async (url: string, init?: RequestInit) => {
        const q = String(init?.body ?? "");
        if (init?.method === "POST") {
          if (target === "authz" && q.includes("harvey-effective-authorization-v1")) return bad();
          if (q.includes("has_schema_privilege(current_user")) return new Response(JSON.stringify([{ schema: "public", catalogAccessible: true }]), { status: 201 });
          if (target === "drift-tables" && q.includes("extensionOwned")) return bad();
          if (target === "drift-columns" && q.includes("attnotnull as")) return bad();
          if (target === "tables" && q.includes("pg_tables")) return bad();
          if (q.includes("'cron') as exists")) return new Response('[{"exists":false}]', { status: 201 });
          return new Response("[]", { status: 201 });
        }
        if (url.endsWith("/advisors/security")) return new Response('{"lints":[]}');
        if (url.endsWith("/postgrest")) return new Response('{"db_schema":"public"}');
        return new Response("{}");
      }) as unknown as typeof fetch;
    }
    const scan = (target: Target, mode: "cap" | "deadline") =>
      runSupabaseScan({ projectRef: "abc", managementApiToken: "t", fetchImpl: limitFetch(target, mode), migrationsDir, managementApiLimits: mode === "cap" ? CAP : DEADLINE });

    it("names the size cap in SB-AUTHZ-00 when the authorization read passes it", async () => {
      const row = (await scan("authz", "cap")).find((f) => f.id === "SB-AUTHZ-00")!;
      expect(row.evidence).toContain("cut off");
      expect(row.evidence).toContain("1024-byte size cap");
    });

    it("names the deadline in SB-AUTHZ-00 when the authorization read never answers", async () => {
      const row = (await scan("authz", "deadline")).find((f) => f.id === "SB-AUTHZ-00")!;
      expect(row.evidence).toContain("the 0.5 s deadline passed");
    });

    it("keeps the catalog-visibility text for an authorization read that fails for another reason", async () => {
      const row = (await scan("none", "cap")).find((f) => f.id === "SB-AUTHZ-00")!;
      expect(row.evidence).toContain("failed or returned incomplete");
    });

    it("names the size cap in SB-DRIFT-00 when a schema's table catalog read passes it", async () => {
      const row = (await scan("drift-tables", "cap")).find((f) => f.id === "SB-DRIFT-00")!;
      expect(row.evidence).toContain("1024-byte size cap");
    });

    it("names the size cap in SB-DRIFT-COLUMNS-00 when the column read passes it", async () => {
      const row = (await scan("drift-columns", "cap")).find((f) => f.id === "SB-DRIFT-COLUMNS-00")!;
      expect(row.evidence).toContain("1024-byte size cap");
    });

    // A pin, not a regression test: it passes before and after. A hosted read with no coverage row of
    // its own ends the run with the named error, which is what the MR description states.
    it("pin: ends the run naming the limit when the tables read hits the cap", async () => {
      await expect(scan("tables", "cap")).rejects.toThrow(/size cap/);
    });
  });

  // GitLab #1989, fix round 2 (321-R1-2): res.json() decoded a leading BOM away; the bounded read must too.
  it("reads a BOM-prefixed PGRST106 reply as res.json() did", async () => {
    const body = "\uFEFF" + JSON.stringify({ code: "PGRST106", hint: "Only the following schemas are exposed: public, graphql_public" });
    const fetchImpl = vi.fn(async () => new Response(body, { status: 406 })) as unknown as typeof fetch;
    expect(await probeExposedSchemas("http://127.0.0.1:54321/rest/v1", fetchImpl)).toEqual({ schemas: ["public", "graphql_public"] });
  });

  // GitLab #1989 — a target controls how long it takes to answer and how much it sends. Each case
  // starts a real local HTTP server and goes through the shipping entry point, runSupabaseScan, with
  // the real fetch. The clocks start at the server's first sign of life (the request arriving, or the
  // first body chunk written), not at spawn, so a slow start under load does not read as the limit.
  describe("local mode — a target that never answers or never stops is disclosed, not waited on (GitLab #1989)", () => {
    const LIMITS = { timeoutMs: 1500, maxBytes: 64 * 1024 };
    const open: Server[] = [];
    afterEach(async () => {
      for (const s of open.splice(0)) { s.closeAllConnections(); await new Promise((r) => s.close(r)); }
    });

    async function serve(onRequest: (req: IncomingMessage, res: ServerResponse, mark: () => void) => void) {
      let firstSign = 0;
      const mark = () => { if (firstSign === 0) firstSign = Date.now(); };
      const server = createServer((req, res) => onRequest(req, res, mark));
      open.push(server);
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
      const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
      return { url, sinceFirstSign: () => Date.now() - firstSign };
    }

    const neverAnswers = (_req: IncomingMessage, _res: ServerResponse, mark: () => void) => mark();
    const streamsForever = (_req: IncomingMessage, res: ServerResponse, mark: () => void) => {
      res.writeHead(200, { "content-type": "application/json" });
      const timer = setInterval(() => { mark(); res.write("x".repeat(16 * 1024)); }, 5);
      res.on("close", () => clearInterval(timer));
    };

    it("returns SB-SCOPE-00 naming the deadline when the REST surface accepts the connection and never answers", async () => {
      const target = await serve(neverAnswers);
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), restUrl: `${target.url}/rest/v1`, probeLimits: LIMITS });
      const row = findings.find((f) => f.id === "SB-SCOPE-00")!;
      expect(row.title).toContain("3 Supabase project-config checks");
      expect(row.evidence).toContain("was not read to the end");
      expect(row.evidence).toContain("the 1.5 s deadline passed");
      expect(target.sinceFirstSign()).toBeLessThan(LIMITS.timeoutMs + 3000);
    });

    it("returns SB-SCOPE-00 naming the size cap when the REST surface streams without end", async () => {
      const target = await serve(streamsForever);
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), restUrl: `${target.url}/rest/v1`, probeLimits: { timeoutMs: 10_000, maxBytes: LIMITS.maxBytes } });
      const row = findings.find((f) => f.id === "SB-SCOPE-00")!;
      expect(row.evidence).toContain("was not read to the end");
      expect(row.evidence).toContain("size cap");
      expect(row.evidence).toContain(String(LIMITS.maxBytes));
      expect(target.sinceFirstSign()).toBeLessThan(5000);
    });

    it("carries the deadline reason to the rendered report", async () => {
      const target = await serve(neverAnswers);
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), restUrl: `${target.url}/rest/v1`, probeLimits: LIMITS });
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc("was not read to the end: the 1.5 s deadline passed before the response was complete"));
    });

    it("returns SB-GOTRUE-00 naming the deadline when the auth server never answers, and renders it", async () => {
      const target = await serve(neverAnswers);
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), gotrueProbe: { authUrl: `${target.url}/auth/v1`, anonKey: "anon" }, probeLimits: LIMITS });
      const row = findings.find((f) => f.id === "SB-GOTRUE-00")!;
      expect(row.category).toBe("Coverage");
      expect(row.evidence).toContain("the 1.5 s deadline passed");
      expect(row.evidence).toContain("did not run");
      expect(row.coverageClass).toBe("core-not-run");
      expect(target.sinceFirstSign()).toBeLessThan(LIMITS.timeoutMs + 3000);
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc("the 1.5 s deadline passed before the response was complete"));
    });

    it("returns SB-GOTRUE-00 naming the size cap when the auth server streams without end", async () => {
      const target = await serve(streamsForever);
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), gotrueProbe: { authUrl: `${target.url}/auth/v1`, anonKey: "anon" }, probeLimits: { timeoutMs: 10_000, maxBytes: LIMITS.maxBytes } });
      const row = findings.find((f) => f.id === "SB-GOTRUE-00")!;
      expect(row.evidence).toContain("size cap");
      expect(target.sinceFirstSign()).toBeLessThan(5000);
    });

    it("leaves no GoTrue gap row when the auth server answers normally", async () => {
      const target = await serve((_req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ version: "v2.190.0", external: {} })); });
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }), gotrueProbe: { authUrl: `${target.url}/auth/v1`, anonKey: "anon" }, probeLimits: LIMITS });
      expect(findings.some((f) => f.id === "SB-GOTRUE-00")).toBe(false);
    });
  });

  // #1264. A lint the parser could not split back into its 10 columns is missing from the advisor
  // set. It used to leave no trace at all; it now has to reach the report as a counted row.
  describe("local mode — an unparseable Splinter row is counted, not swallowed (#1264)", () => {
    it("emits SB-SPLINTER-00 naming the number of lints lost in transit", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], unparsedRows: 2 }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-00");

      expect(row).toBeDefined();
      expect(row?.category).toBe("Coverage");
      expect(row?.title).toContain("2");
      expect(row?.evidence).toContain("field separator");
      expect(row?.coverageClass).toBe("core-not-run");
    });

    // #1323. The row used to assert the never-silent invariant in full generality, which is broader
    // than the counter: `unparsedRows` only increments while fields[2] is still a Splinter level, so
    // a separator inside `name` or `title` shifts the level column and the row is dropped uncounted.
    // A disclosure row that overstates its own completeness is the defect the family exists to
    // prevent, so the bound has to be IN the row, not only in the parser's comments.
    it("states the shape that evades its own counter, rather than claiming a proven total", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], unparsedRows: 2 }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-00");

      expect(row?.evidence).toContain("third field is still a Splinter level");
      expect(row?.evidence).toContain("`name` or `title`");
      expect(row?.evidence).toContain("WITHOUT reaching this count");
      expect(row?.impact).toContain("FLOOR");
    });

    it("stays silent when every row parsed, so the row means something when it appears", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], unparsedRows: 0 }) });
      expect(findings.some((f) => f.id === "SB-SPLINTER-00")).toBe(false);
    });

    // Accounted-for is not delivered (#1433/#1435). SB-SPLINTER-00 is a confidence:"N/A" row, and
    // the whole disclosure family once reached the client PDF with its reason replaced by a stock
    // sentence. So follow this one to the rendered report rather than to a passing producer.
    it("reaches the rendered report carrying its own count and reason", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], unparsedRows: 3 }) });
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);

      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc("3 Supabase Advisor lint row(s) this scan could not parse"));
      expect(html).toContain(esc("could not be split back into their ten columns"));
    });

    // #1755's sibling row: a splinter pass that CRASHED returns an empty lint list, which is
    // byte-identical to a database with no advisories. Same #1433/#1435 exposure — it is another
    // confidence:"N/A" row, so it is followed to the rendered report rather than to a passing
    // producer, and the assertion is that its OWN reason survives the trip, not the stock
    // "Not applicable in context." substitution.
    it("a crashed Splinter run reaches the rendered report carrying its own reason", async () => {
      const findings = await runSupabaseScan({
        local: true,
        splinterImpl: () => ({ lints: [], failure: "psql run did not complete (exited with code 3)" }),
      });
      const row = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00");
      expect(row).toBeDefined();
      expect(row?.confidence).toBe("N/A");
      expect(row?.coverageClass).toBe("core-not-run");

      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);

      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc("psql run did not complete (exited with code 3)"));
      expect(html).toContain(esc("not a finding of zero advisories"));
      expect(html).not.toContain(esc("Not applicable in context."));
    });

    // GitLab #1610: a missing psql is the operator's to fix, so the client text must not say retry.
    it("a missing psql tells the client no action is needed; a connection failure keeps the retry advice", async () => {
      const render = async (failure: string, failureCause?: "operator-environment") => {
        const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], failure, failureCause }) });
        const doc = { meta: RENDER_META, findings } as FindingsDocument;
        return { row: findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")!, html: buildHtml(doc) };
      };
      const missing = await render("psql not found on PATH", "operator-environment");
      expect(missing.row.fix).not.toMatch(/retry/);
      expect(missing.row.evidence).toContain("command -v psql");
      expect(missing.html).toContain(esc("No action is needed from you"));
      expect(missing.html).toContain(esc("Cause class: the audit operator's environment, not your database"));
      expect(missing.html).not.toContain(esc("usually clears on retry"));

      const transient = await render("psql run did not complete (exited with code 2)");
      expect(transient.row.fix).toContain("usually clears on retry");
      expect(transient.html).not.toContain(esc("Cause class: the audit operator's environment"));
      // A confidence:"N/A" row renders as title + evidence only, so `fix` never reaches the client
      // document; the cause class therefore has to live in the evidence, which is asserted above.
      expect(transient.html).not.toContain(esc("No action is needed from you"));
    });

    // GitLab #1997: the child refusing on its own session check is neither the operator's missing psql
    // nor a transient failure, so it carries its own cause class, provenance and falsifier to the client.
    it("a Splinter session check refusal reaches the rendered report with its cause class and falsifier, not the retry advice", async () => {
      const failure = "the Advisor pass refused to run because its own database session did not match the read-only session the scan verified: the session is not read-only (default_transaction_read_only is off, transaction_read_only is off)";
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], failure, failureCause: "session-unconfirmed" }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")!;
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc(failure));
      expect(html).toContain(esc("Cause class: the Advisor pass refused to run (MEASURED on this pass"));
      expect(html).toContain(esc("Falsifier: on a re-run the Advisor session confirms read-only on the same server, database and role, and this row is absent."));
      expect(html).not.toContain(esc("Cause class: the audit operator's environment, not your database"));
      expect(html).toContain(esc("The Advisor lint query never ran."));
      expect(row.fix).not.toMatch(/retry/);
      expect(row.fix).toContain("not through a connection pooler");
      // GitLab #2207: the child no longer reads PG* variables or the caller's string, so neither is named as a cause.
      expect(html).not.toContain("PGHOSTADDR");
      expect(row.fix).not.toContain("PGHOSTADDR");
    });

    // MR !326 (326-R2-1): an exit-0 run without the check's confirmation DID run the lint query, and its
    // cause is on the operator's machine, so it must not borrow the refusal's "never ran" or its
    // client-side advice.
    it("a Splinter run whose session check is not shown to have run reaches the rendered report as an operator-side gap, without the refusal's claims or advice", async () => {
      const failure = "the Advisor pass refused its result because the PostgreSQL client exited 0 without the session check's confirmation for this run before the lint rows, so the check is not shown to have run";
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], failure, failureCause: "session-unproven" }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")!;
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc(failure));
      expect(html).toContain(esc("The Splinter lint query ran, but its result was refused"));
      expect(html).toContain(esc("the Advisor lint query ran, but the session check's confirmation for this run was not seen before the lint results"));
      expect(html).toContain(esc("No action is needed from you."));
      expect(html).toContain(esc("Falsifier: a re-run with a PostgreSQL command-line client of version 9.6 or later prints the confirmation, and this row is absent."));
      expect(html).not.toContain(esc("never ran"));
      expect(html).not.toContain(esc("failed to run to completion"));
      expect(html).not.toContain("PGHOSTADDR");
      expect(row.fix).toContain("No action is needed from you.");
      expect(row.fix).not.toContain("PGHOSTADDR");
      expect(row.fix).not.toMatch(/retry/);
    });

    // GitLab #2229: a role subject to RLS on a table the pass reads is refused that read, because the pass runs with
    // row_security off; the row names the role as the cause and the role to scan as, not a retry.
    it("a Splinter pass stopped by row-level security reaches the rendered report with its cause class and falsifier, not the retry advice", async () => {
      const failure = "the Advisor pass stopped at table \"buckets\", which the scanning role reads through row-level security: the pass runs with row-level security off, so that no policy code from the audited database runs inside it, and PostgreSQL refuses that read for a role without the BYPASSRLS attribute";
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], failure, failureCause: "row-security" }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")!;
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc(failure));
      expect(html).toContain(esc("Cause class: the role the scan signed in as, not a defect in your database"));
      expect(html).toContain(esc("Falsifier: a re-run signed in as a role with BYPASSRLS (the scan's default role, supabase_read_only_user, has it) completes the Advisor pass, and this row is absent."));
      expect(html).not.toContain(esc("Cause class: the audit operator's environment"));
      expect(row.fix).toContain("BYPASSRLS");
      expect(row.fix).not.toMatch(/retry/);
    });

    // GitLab #2229 (349-S1-1): the refusal names the table's shape as the cause and how to restore it.
    it("a Splinter pass refused for the shape of storage.buckets reaches the rendered report with its cause class and falsifier", async () => {
      const failure = "the Advisor pass refused to run because storage.buckets, which its lint query reads, is not shown to run no code from the audited database: storage.buckets is not a table (relkind v)";
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], failure, failureCause: "storage-buckets-unproven" }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")!;
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc(failure));
      expect(html).toContain(esc("Cause class: the shape of storage.buckets in your database"));
      expect(html).toContain(esc("Falsifier: a re-run against a database whose storage.buckets has that shape completes the Advisor pass, and this row is absent."));
      // GitLab #2264 (round-3 defect review, item 12): the two sentences used to run together as "never ran.Falsifier:".
      expect(html).toContain(esc("The Advisor lint query never ran. Falsifier: a re-run against a database whose storage.buckets"));
      expect(row.fix).toContain("Restore storage.buckets");
      expect(row.fix).not.toMatch(/retry/);
    });

    // GitLab #2264 item 1: the operator's PGSSLMODE asks for TLS and the server has it off; the row names that cause.
    it("a Splinter pass that did not start for want of TLS reaches the rendered report as an operator-side gap with its falsifier", async () => {
      const failure = "the Advisor pass did not start because its PostgreSQL client session must use TLS (sslmode require, from the PGSSLMODE environment variable on the operator machine) and the database server has TLS turned off, so the client would refuse to connect";
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [], failure, failureCause: "tls-unavailable" }) });
      const row = findings.find((f) => f.id === "SB-SPLINTER-FAIL-00")!;
      const doc = { meta: RENDER_META, findings } as FindingsDocument;
      const html = buildHtml(doc);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(html).toContain(esc(failure));
      expect(html).toContain(esc("Cause class: the audit operator's environment, not your database (MEASURED on this pass: the scan's own session read the server's ssl setting as off"));
      expect(html).toContain(esc("Falsifier: a re-run with PGSSLMODE unset, or set to prefer, against this server completes the Advisor pass, and this row is absent."));
      expect(row.fix).toContain("unsets PGSSLMODE");
      expect(row.fix).not.toMatch(/retry/);
    });

    it("hands the Advisor pass the server's ssl setting as the scan's own session read it", async () => {
      let seen: unknown;
      await runSupabaseScan({ local: true, splinterImpl: (_c, session) => { seen = session.serverSsl; return { lints: [] }; } });
      expect(mockSession.queries.some((q) => q.includes("pg_catalog.current_setting('ssl') as \"serverSsl\""))).toBe(true);
      expect(seen).toBe("off");
    });

    it("stays silent when the Splinter pass completed, so the row means something when it appears", async () => {
      const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }) });
      expect(findings.some((f) => f.id === "SB-SPLINTER-FAIL-00")).toBe(false);
    });
  });
});

// GitLab #2229 — which parts of a statement the session's search_path can answer. What is safe here is a
// closed set: a name qualified with pg_catalog (calls, casts) or with any schema (relations), an operator
// spelled operator(pg_catalog.X), a common table expression named in the same statement, and SQL syntax
// that resolves nothing by name. Anything else is reported. OPERATOR_KEYWORDS is the syntax PostgreSQL's parser
// turns into an operator looked up by name (its A_Expr kinds IN, LIKE, ILIKE, SIMILAR, BETWEEN, DISTINCT, NULLIF,
// and ORDER BY ... USING), and a simple `case x when` is its `=`; every other operator is written with operator
// characters, which are reported unless spelled operator(pg_catalog.X). Two forms name an object inside a string:
// a typed literal (`text 'x'`) and a literal cast to a reg* type, which must carry its schema. What is not read:
// a function that takes an object name as text (has_table_privilege(oid, text, text), to_regclass), whose text
// arguments in the scan's SQL are all schema-qualified ('realtime.messages').
// GitLab #2263: `all` (`x operator(pg_catalog.<>) all (array[...])`) and `explain` (its option list) are syntax too.
const SYNTAX_BEFORE_PARENTHESIS = new Set(["as", "and", "or", "not", "on", "where", "select", "from", "join", "exists", "coalesce", "any", "all", "when", "then", "else", "lateral", "over", "filter", "values", "array", "explain"]);
// A utility statement names a setting or nothing, and the `=` of a SET is syntax, not an operator (GitLab #2263: the
// capacity collector's BEGIN, SET LOCAL, SHOW and ROLLBACK).
const UTILITY_STATEMENT = /^\s*(set|show|begin|start|rollback|commit|reset)\b/i;
const OPERATOR_KEYWORDS = new Set(["in", "between", "like", "ilike", "similar", "using", "nullif"]);
// Words a string literal may follow without being a typed literal.
const BEFORE_LITERAL = new Set(["then", "else", "when", "zone", "select"]);
// GitLab #2264 item 2: a FROM list runs from its `from` to the first of these at the same parenthesis depth, and each
// relation after a comma in it is looked up like the first. A collation name (`collate "C"`) is looked up too.
const FROM_LIST_END = new Set(["where", "group", "order", "limit", "having", "union", "except", "intersect", "window", "returning", "offset", "fetch", "for"]);
function searchPathNames(sql: string): string[] {
  if (UTILITY_STATEMENT.test(sql)) return [];
  const tokens = (sql
    .match(/\/\*[\s\S]*?\*\/|--[^\n]*|'(?:[^']|'')*'|"(?:[^"]|"")*"|::|[A-Za-z_][A-Za-z0-9_$]*|[0-9]+|[+\-*/<>=~!@#%^&|`?]+|\S/g) ?? []).filter((t) => !t.startsWith("/*") && !t.startsWith("--"));
  const word = (i: number): string => (tokens[i] ?? "").toLowerCase();
  const ctes = new Set(tokens.flatMap((t, i) => (/^[a-z_]/i.test(t) && word(i + 1) === "as" && tokens[i + 2] === "(" ? [t.toLowerCase()] : [])));
  const found: string[] = [];
  let depth = 0;
  const fromLists: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    const w = word(i);
    if (t === "(") depth++;
    else if (t === ")") {
      depth--;
      while (fromLists.length > 0 && fromLists.at(-1)! > depth) fromLists.pop();
    } else if (fromLists.at(-1) === depth && (FROM_LIST_END.has(w) || t === ";")) fromLists.pop();
    else if (t === "," && fromLists.at(-1) === depth && /^[a-z_]/i.test(tokens[i + 1] ?? "") && word(i + 1) !== "lateral" && tokens[i + 2] !== "." && !ctes.has(word(i + 1))) found.push(`, ${tokens[i + 1]}`);
    if (w === "from" && word(i - 1) !== "distinct") fromLists.push(depth);
    if (w === "collate" && (word(i + 1) !== "pg_catalog" || tokens[i + 2] !== ".")) found.push(`collate ${tokens[i + 1] ?? ""}`);
    if (w === "operator" && tokens[i + 1] === "(") {
      if (word(i + 2) !== "pg_catalog" || tokens[i + 3] !== "." || tokens[i + 5] !== ")") found.push(`operator(${tokens.slice(i + 2, i + 5).join("")})`);
      i += 5;
    } else if (t === "::") {
      if (word(i + 1) !== "pg_catalog" || tokens[i + 2] !== ".") found.push(`::${tokens[i + 1] ?? ""}`);
      else if (/^reg/.test(word(i + 3)) && tokens[i - 1]?.startsWith("'") && !tokens[i - 1]!.includes(".")) found.push(`${tokens[i - 1]}::${word(i + 3)}`);
    } else if (t.startsWith("'")) {
      if (/^[a-z_]/i.test(tokens[i - 1] ?? "") && !BEFORE_LITERAL.has(word(i - 1)) && !OPERATOR_KEYWORDS.has(word(i - 1))) found.push(`${tokens[i - 1]} ${t}`);
    } else if (/^[+\-*/<>=~!@#%^&|`?]+$/.test(t)) {
      if (!(t === "*" && (tokens[i - 1] === "." || (tokens[i - 1] === "(" && tokens[i + 1] === ")")))) found.push(t);
    } else if (/^[a-z_]/i.test(t) && !t.startsWith("'") && !t.startsWith('"')) {
      if (OPERATOR_KEYWORDS.has(w) || (w === "distinct" && (word(i - 1) === "is" || (word(i - 1) === "not" && word(i - 2) === "is"))) || (w === "case" && word(i + 1) !== "when")) found.push(w);
      else if (tokens[i + 1] === "(" && tokens[i - 1] !== "." && !SYNTAX_BEFORE_PARENTHESIS.has(w) && !ctes.has(w)) found.push(`${t}(`);
      else if (tokens[i + 1] === "(" && tokens[i - 1] === "." && word(i - 2) !== "pg_catalog") found.push(`${tokens[i - 2]}.${t}(`);
      else if ((w === "from" || w === "join") && /^[a-z_]/i.test(tokens[i + 1] ?? "") && word(i + 1) !== "lateral" && word(i - 1) !== "distinct" && tokens[i + 2] !== "." && !ctes.has(word(i + 1))) found.push(`${w} ${tokens[i + 1]}`);
    }
  }
  return found;
}

describe("the scan's own SQL names nothing through search_path (GitLab #2229)", () => {
  it.each([
    ["select pg_catalog.count(*) from pg_catalog.pg_tables t where t.schemaname operator(pg_catalog.=) 'public'", []],
    ["with r as (select c.* from pg_catalog.pg_class c) select x::pg_catalog.\"char\"[] from r cross join lateral pg_catalog.unnest(r.a) u", []],
    ["select 'a = b, lower(x)' as \"in (\" /* count(*) */", []],
    ["select count(*) from pg_tables", ["count(", "from pg_tables"]],
    ["select 1 where a = b and c <> d and e !~ 'f'", ["=", "<>", "!~"]],
    ["select x::text, y::public.t", ["::text", "::public"]],
    ["select 1 where r.rolname in ('anon')", ["in"]],
    ["select case k when 'r' then 1 end, nullif(a, b), a is distinct from b, x between 1 and 2, y like 'z'", ["case", "nullif", "distinct", "between", "like"]],
    ["select public.f(1), operator(public.=)", ["public.f(", "operator(public.=)"]],
    ["select 'pg_proc'::pg_catalog.regclass, 'pg_catalog.pg_class'::pg_catalog.regclass, date '2026-11-26', x at time zone 'UTC'", ["'pg_proc'::regclass", "date '2026-11-26'"]],
    ["SET LOCAL statement_timeout = 1500", []],
    ["select 1 from pg_catalog.pg_class c, pg_namespace n, pg_catalog.pg_proc p where c.relname operator(pg_catalog.=) 'x'", [", pg_namespace"]],
    ["select 1 from pg_catalog.pg_class c, lateral pg_catalog.unnest(c.a, c.b) u, (select 1) s, pg_catalog.pg_proc p", []],
    ["select pg_catalog.substring(x from 1 for 2), y from pg_catalog.pg_class c where c.a operator(pg_catalog.=) any (array[1, 2])", []],
    ["select x collate \"C\", y collate pg_catalog.\"C\" from pg_catalog.pg_class", ["collate \"C\""]],
    ["EXPLAIN (FORMAT JSON)", []],
    ["select 1 where n.nspname operator(pg_catalog.<>) all (array['pg_catalog']) and m.nspname <> all (array['x'])", ["<>"]],
    ["select set_config('a', 'b', true)", ["set_config("]],
  ] as const)("reads %s", (sql, names) => {
    expect(searchPathNames(sql)).toEqual(names);
  });

  // Every statement both scan modes send, collected from the scan itself rather than listed, with the branches
  // that add statements turned on: pg_cron present and a migration history to compare.
  it("holds for every statement the local and the hosted scan send", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-2229-"));
    try {
      writeFileSync(join(dir, "001.sql"), "create table public.widgets (id uuid primary key);");
      mockSession.cronExists = true;
      mockDrift.value = { tables: [], columns: [] };
      await runSupabaseScan({ local: true, migrationsDir: dir, splinterImpl: () => ({ lints: [] }) });
      const local = mockSession.queries.filter((q) => !/^(begin |commit$)/.test(q));
      const hosted: string[] = [];
      const answers = mockFetch({ advisors: { lints: [] }, authConfig: {}, tables: [], extensions: [], buckets: [], policies: [], cronSchemaExists: true });
      const fetchImpl = (async (url: string | URL, init?: RequestInit) => {
        const query = init?.body === undefined ? undefined : (JSON.parse(String(init.body)) as { query: string }).query;
        if (query !== undefined) hosted.push(query);
        if (query?.includes("catalogAccessible")) return new Response(JSON.stringify([{ schema: "public", catalogAccessible: true }]));
        return answers(url, init);
      }) as typeof fetch;
      await runSupabaseScan({ projectRef: "abc123", managementApiToken: "t", fetchImpl, migrationsDir: dir });
      for (const sent of [local, hosted]) {
        for (const marker of ["pg_tables", "storage.buckets", "cron.job", "prosecdef", "catalogAccessible", "policyname", "attnotnull", "harvey-effective-authorization-v1"]) {
          expect(sent.some((q) => q.includes(marker)), marker).toBe(true);
        }
      }
      expect(local.some((q) => q.includes("transaction_read_only"))).toBe(true);
      expect([...local, ...hosted].map((q) => ({ q, names: searchPathNames(q) })).filter(({ names }) => names.length > 0)).toEqual([]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // GitLab #2263 — every other postgres.js client in src/, and since GitLab #2271 in tools/ too (pii-classify loads the
  // driver there and sends SQL written in src/). The files that load the driver are discovered, not listed, so a new
  // client fails here until its statements are collected below. The client's own query in a capacity EXPLAIN is the
  // client's SQL, resolved as its application resolves it, so only the EXPLAIN's own words are read.
  it("holds for every statement every other postgres.js client in src/ and tools/ sends", async () => {
    const repo = join(import.meta.dirname, "..", "..");
    const importers = ["src", "tools"]
      .flatMap((dir) => readRecursiveSafe(join(repo, dir)).map((file) => `${dir}/${file.split("\\").join("/")}`))
      .filter((file) => /\.(m?ts|mjs|js)$/.test(file) && !/\.test\.(m?ts|mjs)$/.test(file) && !file.endsWith(".d.ts") && !file.includes("/__fixtures__/"))
      .filter((file) => /from "postgres"|import\("postgres"\)|require\("postgres"\)/.test(readFileSync(join(repo, file), "utf8")))
      .sort();
    expect(importers, "a new postgres.js client: collect its statements in this test").toEqual(["src/capacity-postgres.ts", "src/cli/detect-deeper.ts", "src/scan/pg-connection-display.ts", "src/scan/session-tls.ts", "src/scan/supabase.ts", "tools/pii-classify.mjs"]);

    const sent = (run: () => Promise<unknown>) => async (): Promise<string[]> => {
      mockSession.queries = [];
      await run();
      return mockSession.queries.filter((q) => !/^(begin |commit$)/.test(q));
    };
    // scan/session-tls.ts opens the clients the scan and validate-connected send through and sends nothing itself.
    // scan/supabase.ts: the scan's statements are collected by the test above; this is validate-connected's own read.
    const extensions = await sent(() => readLocalExtensions("postgresql://postgres:postgres@127.0.0.1:54322/postgres"))();
    expect(extensions.some((q) => q.includes("pg_extension"))).toBe(true);
    // cli/detect-deeper.ts: its whole session, with the tenant review on so the policy read is sent too.
    const detectDeeper = await sent(() => withReadOnlySession("postgresql://postgres:postgres@127.0.0.1:54322/postgres", (sql) => runDetectDeeper(sql, new Set(), { tenantKey: "tenant_id" })))();
    for (const marker of ["transaction_read_only", "prosecdef", "pg_tables", "has_table_privilege", "pg_policies"]) expect(detectDeeper.some((q) => q.includes(marker)), marker).toBe(true);
    // scan/pg-connection-display.ts parses a connection string and sends nothing.
    const display = await sent(async () => {
      connectionTarget("postgresql://postgres:secret@127.0.0.1:54322/postgres");
      redactConnectionText("x", "postgresql://postgres:secret@127.0.0.1:54322/postgres");
    })();
    expect(display).toEqual([]);
    // capacity-postgres.ts: the session's opening statements, then one plan with EXPLAIN ANALYZE authorized.
    const database = { host: "127.0.0.1", port: 54322, name: "postgres" };
    const opening = await sent(async () => { await (await openCapacitySqlSession("postgresql://postgres:postgres@127.0.0.1:54322/postgres", database)).close(); })();
    expect(opening.some((q) => q.includes("current_database"))).toBe(true);
    const planned: string[] = [];
    await collectCapacityPlans({
      query: async (text) => {
        planned.push(text);
        if (text === "SHOW transaction_read_only") return [{ transaction_read_only: "on" }];
        return text.startsWith("EXPLAIN") ? [{ "QUERY PLAN": [{ Plan: { "Node Type": "Seq Scan", "Total Cost": 1, "Plan Rows": 1 }, "Execution Time": 1 }] }] : [];
      },
      close: async () => {},
    }, { database, statementTimeoutMs: 1_500, analyzeAuthorization: "made-up-approval", hotQueries: [{ id: "q", sql: "select id from made_up_orders", maxTotalCost: null, analyze: { maxExecutionMs: null } }] });
    expect(planned.filter((q) => q.startsWith("EXPLAIN"))).toHaveLength(2);
    const capacity = [...opening, ...planned.map((q) => (q.startsWith("EXPLAIN") ? q.slice(0, q.indexOf(")") + 1) : q))];

    // tools/pii-classify.mjs (GitLab #2271): its live run's first statement, every statement loadProtectionCatalog
    // sends (src/pii-protection-review-catalog.ts, the API-schema read included: no --exposed-schemas), and the value
    // sampler's, rendered as postgres.js renders a tagged template: an identifier quoted, a value as a parameter.
    const pii = await import("../../tools/pii-classify.mjs");
    const catalog: string[] = [];
    await pii.gatherProtectionFacts({
      unsafe: async (text: string) => {
        catalog.push(text);
        if (text.includes("harvey-m10-schemas")) return [{ schema: "public", relations: 1, columns: 1 }];
        if (text.includes("harvey-m10-columns")) return [{ table_schema: "public", table_name: "users", column_name: "email", data_type: "text", relation_kind: "r" }];
        return [];
      },
    }, { schemas: ["public"], schemaSource: "made-up allowlist" });
    for (const marker of ["harvey-m10-schemas", "harvey-m10-columns", "harvey-m10-api-config", "harvey-effective-authorization-v1", "harvey-m10-encryption-config"]) expect(catalog.some((q) => q.includes(marker)), marker).toBe(true);
    const sampled: string[] = [];
    const identifier = (value: unknown): string | undefined => (value as { identifier?: string } | null)?.identifier;
    const tag = (first: unknown, ...values: unknown[]): unknown => {
      if (!Array.isArray(first)) return { identifier: String(first) };
      let parameter = 0;
      sampled.push(first.reduce((text: string, part: string, i: number) => {
        const value = values[i - 1];
        return `${text}${i === 0 ? "" : identifier(value) !== undefined ? `"${identifier(value)!.replaceAll('"', '""')}"` : `$${++parameter}`}${part}`;
      }, ""));
      return Promise.resolve([]);
    };
    await pii.makeLiveSampler(tag, [{ table_schema: "public", table_name: "users", column_name: "email" }])("public.users", "email", 5);
    // Sent once, for the column asked for; what it names is judged below with the rest.
    expect(sampled).toHaveLength(1);
    expect(sampled[0]).toMatch(/^SELECT "email"::.* FROM "public"\."users" WHERE "email" IS NOT NULL LIMIT \$1$/);
    // GitLab #3099: the protection checks, sent through the client's begin() as pii-classify sends them, each read in its own
    // read-only transaction; the answers make every check read its population, so every statement is sent.
    const evidence: string[] = [];
    const answer = (text: string): Record<string, unknown>[] => {
      if (text.includes("harvey-m10-evidence-read-only")) return [{ readOnly: "on" }];
      if (text.includes("harvey-m10-storage-presence")) return [{ schemaPresent: true, bucketsPresent: true }];
      if (text.includes("harvey-m10-storage-shape")) return [{ kind: "r", rules: false, children: false, isPartition: false, plainColumns: 2, expressionIndexes: 0, expressionStatistics: 0, checkConstraints: 0, constraintExclusion: "partition" }];
      if (text.includes("harvey-m10-storage-buckets")) return [{ id: "made-up-bucket", public: false }];
      // A policy naming one function by oid, so the called-function read (harvey-m10-callees) is sent too.
      if (text.includes("harvey-m10-policies")) return [{ schema: "public", table: "users", name: "made_up_policy", command: "r", permissive: true, roles: ["anon"], using: "made_up_check()", check: null, functions: ["1"] }];
      if (text.includes("harvey-m10-callees")) return [{ oid: "1", schema: "public", name: "made_up_check", arguments: "", body: "select true", atomic: false }];
      // A definer function calling a qualified helper, so the qualified-call read (harvey-m10-qualified-callees) is sent too.
      if (text.includes("harvey-m10-functions")) return [{ oid: "2", schema: "public", name: "made_up_rpc", arguments: "", definer: true, owner: "made_up_owner", language: "sql", body: "select made_up.helper()", atomic: false, callers: ["anon"], returns: [], dependsOn: [] }];
      return [];
    };
    const unsafe = async (text: string) => { evidence.push(text); return answer(text); };
    const checked = await pii.gatherProtectionEvidence({ begin: async (body) => body({ unsafe }) }, { schemas: ["public"], classified: [{ schema: "public", table: "users", column: "email", category: "PII", infotype: "EMAIL", encrypted: false }] });
    expect(checked.checks.find((c) => c.id === "storage")!.state).toBe("examined");
    for (const marker of ["harvey-m10-views", "harvey-m10-view-reads", "harvey-m10-functions", "harvey-m10-policies", "harvey-m10-callees", "harvey-m10-qualified-callees", "harvey-m10-storage-shape", "harvey-m10-storage-buckets", "row_security"]) expect(evidence.some((q) => q.includes(marker)), marker).toBe(true);
    const piiClassify = [pii.CONNECT_CHECK_SQL, ...catalog, ...sampled, ...evidence];

    expect([...extensions, ...detectDeeper, ...capacity, ...piiClassify].map((q) => ({ q, names: searchPathNames(q) })).filter(({ names }) => names.length > 0)).toEqual([]);
  });
});

// GitLab #2264 item 6 — postgres.js 3.4.9 reads an IPv6 literal host as the host `[`; the scan refuses it before connecting.
describe("local mode refuses an IPv6 literal host before connecting (GitLab #2264)", () => {
  it.each([
    "postgresql://postgres:pw@[::1]:54322/postgres",
    "postgresql://[::1]/postgres",
    "postgresql://postgres:pw@127.0.0.1:54322,[::1]:54322/postgres",
  ])("%s", async (connectionString) => {
    const postgres = (await import("postgres")).default as unknown as ReturnType<typeof vi.fn>;
    postgres.mockClear();
    await expect(runSupabaseScan({ local: true, connectionString, splinterImpl: () => ({ lints: [] }) })).rejects.toThrow("Local mode does not connect to an IPv6 address written in brackets in the connection URI: the database driver reads it as the host `[`");
    expect(postgres).not.toHaveBeenCalled();
  });

  it("still connects to a host name, a bracket-free address and a query parameter holding a bracket", async () => {
    for (const connectionString of ["postgresql://postgres:pw@localhost:54322/postgres", "postgresql://postgres:pw@127.0.0.1:54322/postgres?application_name=%5Bx%5D", "postgresql://postgres:p%5Bw@127.0.0.1/postgres"]) {
      await expect(runSupabaseScan({ local: true, connectionString, splinterImpl: () => ({ lints: [] }) })).resolves.toBeInstanceOf(Array);
    }
  });
});

// GitLab #2260 — a scanning role without BYPASSRLS reads storage.buckets and cron.job through the target's row-level
// security policies, and PostgreSQL filters the rows with no error. The scan says so in the deliverable.
describe("local mode discloses its reads filtered by row-level security (GitLab #2260)", () => {
  it("names each filtered table, the role and the checks it feeds, and the row reaches the rendered report", async () => {
    mockSession.rlsFiltered = [{ schema: "cron", name: "job" }, { schema: "storage", name: "buckets" }];
    const findings = await runSupabaseScan({ local: true, connectionString: "postgresql://auditor:pw@127.0.0.1:54322/postgres", splinterImpl: () => ({ lints: [] }) });
    const row = findings.find((f) => f.id === "SB-RLS-READ-00")!;
    expect(row).toMatchObject({ severity: "Info", confidence: "N/A", location: "cron.job, storage.buckets" });
    const doc = { meta: RENDER_META, findings } as FindingsDocument;
    const html = buildHtml(doc);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(html).toContain(esc("2 table(s) the local Supabase scan read through row-level security"));
    expect(html).toContain(esc("The scan signed in as the role auditor, which is not a superuser, does not have the BYPASSRLS attribute and does not own cron.job and storage.buckets"));
    expect(html).toContain(esc("so the scheduled-job (pg_cron) checks and the public-storage-bucket checks covered those rows only."));
    expect(html).toContain(esc("Falsifier: a re-run signed in as a role with BYPASSRLS (the scan's default role, supabase_read_only_user, has it) reports no such row."));
    // Read inside the scan's one read-only transaction, before the reads it qualifies.
    const reads = mockSession.queries;
    expect(reads.findIndex((q) => q.includes("c.relrowsecurity and"))).toBeGreaterThan(reads.findIndex((q) => q.startsWith("begin read only")));
    expect(reads.findIndex((q) => q.includes("c.relrowsecurity and"))).toBeLessThan(reads.findIndex((q) => q === "select id, name, public from storage.buckets;"));
  });

  it("stays silent when no read is filtered", async () => {
    const findings = await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }) });
    expect(findings.some((f) => f.id === "SB-RLS-READ-00")).toBe(false);
  });

  // The check covers the tables it names; this keeps that list the whole set. Every relation a local-scan statement
  // reads outside pg_catalog is one the check asks about, so a new read of a target table fails here until it is added.
  it("asks about every non-catalog relation the local scan reads", async () => {
    mockSession.cronExists = true;
    await runSupabaseScan({ local: true, splinterImpl: () => ({ lints: [] }) });
    const rlsQuery = mockSession.queries.find((q) => q.includes("c.relrowsecurity and"))!;
    const checked = [...rlsQuery.matchAll(/to_regclass\('([a-z_]+\.[a-z_]+)'\)/g)].map((m) => m[1]);
    const read = [...new Set(mockSession.queries.filter((q) => q !== rlsQuery).flatMap((q) => [...q.matchAll(/\b(?:from|join) ([a-z_]+)\.([a-z_]+)/g)].filter((m) => m[1] !== "pg_catalog").map((m) => `${m[1]}.${m[2]}`)))].sort();
    expect(read).toEqual(["cron.job", "storage.buckets"]);
    expect(read.every((r) => checked.includes(r))).toBe(true);
  });
});

describe("dedupeAutoExposed", () => {
  const splinterHit = mechanicalFinding({
    id: "SB-ADV-1", title: "RLS Disabled in Public", severity: "Critical", category: "Supabase advisor",
    taxonomy: "rls_disabled_in_public", location: "public.orders", evidence: "e", impact: "i", fix: "f", precisionTier: "high",
  });
  const autoExposedHit = mechanicalFinding({
    id: "SB-EXPOSED-public-orders", title: "public.orders has RLS disabled", severity: "Critical", category: "Supabase config",
    taxonomy: "Auto-exposed public-schema table", location: "public.orders", evidence: "e", impact: "i", fix: "f", precisionTier: "high",
  });
  const autoExposedOther = mechanicalFinding({
    id: "SB-EXPOSED-public-widgets", title: "public.widgets has RLS disabled", severity: "Critical", category: "Supabase config",
    taxonomy: "Auto-exposed public-schema table", location: "public.widgets", evidence: "e", impact: "i", fix: "f", precisionTier: "high",
  });

  it("drops an auto-exposed finding whose location Splinter already flagged as rls_disabled_in_public", () => {
    expect(dedupeAutoExposed([splinterHit], [autoExposedHit])).toEqual([]);
  });

  it("keeps an auto-exposed finding for a table Splinter didn't flag", () => {
    expect(dedupeAutoExposed([splinterHit], [autoExposedOther])).toEqual([autoExposedOther]);
  });

  it("keeps auto-exposed findings untouched when Splinter found nothing", () => {
    expect(dedupeAutoExposed([], [autoExposedHit, autoExposedOther])).toEqual([autoExposedHit, autoExposedOther]);
  });
});

describe("hasPgGraphql (FP-safe pg_graphql derivation)", () => {
  it("is false when pg_graphql is not among the installed extensions (the ATC case)", () => {
    // pg_extension lists installed extensions only — pg_graphql absent = not enabled.
    expect(hasPgGraphql([{ name: "pgcrypto", schema: "extensions", installed_version: "1.3" }])).toBe(false);
    expect(hasPgGraphql([])).toBe(false);
  });

  it("is false when pg_graphql is listed but has no installed_version", () => {
    // available-but-not-installed must NOT count as enabled.
    expect(hasPgGraphql([{ name: "pg_graphql", schema: "graphql", installed_version: null as unknown as string }])).toBe(false);
    expect(hasPgGraphql([{ name: "pg_graphql", schema: "graphql", installed_version: "" }])).toBe(false);
  });

  it("is true only when pg_graphql is installed with a version", () => {
    expect(hasPgGraphql([{ name: "pg_graphql", schema: "graphql", installed_version: "1.5.9" }])).toBe(true);
  });

  it("end-to-end: the ATC scenario (graphql_public exposed but pg_graphql off) is CLEAN", () => {
    // This is the exact false positive from the 2026-07-11 live run: graphql_public is in the
    // exposed schema list, but pg_graphql isn't installed, so introspection must NOT be flagged.
    const exposed = parseExposedSchemas({ db_schema: "public, graphql_public" });
    const installed = hasPgGraphql([{ name: "pgcrypto", schema: "extensions", installed_version: "1.3" }]);
    expect(exposed).toEqual(["public", "graphql_public"]);
    expect(installed).toBe(false);
    expect(checkGraphqlIntrospection(installed, exposed)).toEqual([]);
  });

  it("still fires when pg_graphql IS installed and graphql_public is exposed", () => {
    const exposed = parseExposedSchemas({ db_schema: "public, graphql_public" });
    const installed = hasPgGraphql([{ name: "pg_graphql", schema: "graphql", installed_version: "1.5.9" }]);
    expect(checkGraphqlIntrospection(installed, exposed)).toHaveLength(1);
  });
});

describe("parseExposedSchemas", () => {
  it("splits, trims, and drops empties from the PostgREST db_schema config", () => {
    expect(parseExposedSchemas({ db_schema: "public,  graphql_public , internal " })).toEqual(["public", "graphql_public", "internal"]);
    expect(parseExposedSchemas({ db_schema: "" })).toEqual([]);
    expect(parseExposedSchemas({})).toEqual([]);
  });
});

// #1265 — the Management API SQL envelope, assumed since this module was written and never
// checked. These read the CAPTURED vendor spec
// (src/scan/__fixtures__/supabase/database-query-schema-2026-07-31.json), so what they guard is the
// agreement between Harvey's request and Supabase's published contract: re-capture the fixture and
// a contract change fails here instead of at the first hosted run against a client's project.
describe("Management API /database/query envelope (#1265, against the captured vendor spec)", () => {
  const spec = JSON.parse(
    readFileSync(new URL("./__fixtures__/supabase/database-query-schema-2026-07-31.json", import.meta.url), "utf8"),
  ) as {
    paths: Record<string, { post?: { responses: Record<string, unknown>; "x-oauth-scope"?: string } }>;
    components: { schemas: Record<string, { properties: Record<string, unknown>; required: string[] }> };
  };

  async function capturedRequestBody(): Promise<{ body: Record<string, unknown>; status: number }> {
    let body: Record<string, unknown> = {};
    let status = 0;
    const fetchImpl = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const u = url.toString();
      if (u.includes("/database/query")) {
        body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        // The documented success code, not 200 — a scan that only accepted 200 would break on
        // every hosted project while passing every test that mocked 200.
        status = 201;
        return new Response(JSON.stringify([]), { status: 201 });
      }
      if (u.includes("/advisors/security")) return new Response(JSON.stringify({ lints: [] }));
      if (u.includes("/config/auth")) return new Response(JSON.stringify({}));
      if (u.includes("/postgrest")) return new Response(JSON.stringify({ db_schema: "public" }));
      return new Response("not found", { status: 404 });
    }) as unknown as typeof fetch;
    await runSupabaseScan({ projectRef: "abcdefghijklmnopqrst", managementApiToken: "t", fetchImpl });
    return { body, status };
  }

  it("sends every key the spec requires, and nothing the spec does not declare", async () => {
    const { body } = await capturedRequestBody();
    const schema = spec.components.schemas.V1RunQueryBody!;
    expect(schema.required).toEqual(["query"]);
    for (const key of schema.required) expect(Object.keys(body)).toContain(key);
    for (const key of Object.keys(body)) expect(Object.keys(schema.properties)).toContain(key);
  });

  it("opts into read_only on every SQL call — the endpoint's own scope is database:write", async () => {
    const { body } = await capturedRequestBody();
    expect(body.read_only, "a read-only pass must not reach a write-scoped endpoint without it").toBe(true);
    expect(spec.paths["/v1/projects/{ref}/database/query"]?.post?.["x-oauth-scope"]).toBe("database:write");
  });

  it("accepts the documented 201, which is not 200", async () => {
    const { status } = await capturedRequestBody();
    expect(status).toBe(201);
    expect(Object.keys(spec.paths["/v1/projects/{ref}/database/query"]?.post?.responses ?? {})).toContain("201");
  });

  // The half the spec does NOT settle, pinned so the gap stays visible: the 201 carries no content
  // schema, which is why the bare-row-array shape is evidenced from the vendor's own client instead
  // (see this module's header) and why PROVENANCE.md still carries a reason for the live capture.
  it("records that the spec documents no response schema for the 201", () => {
    expect(spec.paths["/v1/projects/{ref}/database/query"]?.post?.responses["201"]).toEqual({ description: "" });
  });

  it("pins db_schema as a REQUIRED string on the PostgREST config response", () => {
    const schema = spec.components.schemas.PostgrestConfigWithJWTSecretResponse!;
    expect(schema.required).toContain("db_schema");
    expect(schema.properties.db_schema).toEqual({ type: "string" });
  });
});

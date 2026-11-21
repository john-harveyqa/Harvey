// GitLab #1150 — the plan collector against an ACTUAL PostgreSQL engine.
//
// src/capacity-postgres.test.ts pins, with a scripted session, which statements the collector sends
// and what it keeps. What a script does not show is PostgreSQL itself: the plans a real planner
// returns for a healthy and an unhealthy query, the server refusing a write inside the read-only
// transaction when the classifier is taken out of the way, and the protocol refusing a second
// statement. This file shows those, and then runs one whole evidence run (load, pool, resources,
// query trace and plans) and checks the artifact family it writes.
//
// Engine: PGlite (PostgreSQL compiled to WASM, in-process), so no Docker is needed. Its WASM memory is
// not bounded by the light worker's heap cap, so this file runs in the pg-controls lane
// (tools/pg-controls.vitest.config.ts, `pnpm test:pg-controls`), not in the light suite.
//
// PGlite has no timers, so a statement timeout never fires in it, and it is not the driver the CLI
// ships. Set HARVEY_CAPACITY_PG_URL to a throwaway server to run the last block: the shipping
// postgres.js session (openCapacitySqlSession) against it, e.g.
//   HARVEY_CAPACITY_PG_URL=postgresql://postgres@127.0.0.1:55432/postgres pnpm test:pg-controls
// It creates one table, named per process, and drops it afterwards.
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { writeCapacityArtifacts } from "./capacity-artifact.js";
import { collectCapacityEvidence } from "./capacity-evidence.js";
import { collectCapacityPlans, openCapacitySqlSession, type CapacityPlanResult, type CapacitySqlSession } from "./capacity-postgres.js";
import { capacityFixtureContract, startCapacityFixture } from "./cli/capacity-fixture-test-support.js";
import { readNamesSafe } from "./fs-walk.js";

const TABLE = `capacity_fixture_orders_${process.pid}`;
const SEED = `create table ${TABLE} (id int primary key, tenant_id int not null, note text not null);
insert into ${TABLE} select g, g % 10, 'made-up-note-' || g from generate_series(1, 5000) g;
analyze ${TABLE};`;
// Healthy: a primary-key lookup. Vulnerable: a filter on an unindexed column, which reads the whole table.
const HEALTHY = `select id from ${TABLE} where id = 42`;
const VULNERABLE = `select count(*) from ${TABLE} where note = 'made-up-note-17'`;
const DATABASE = { host: "127.0.0.1", port: 5432, name: "postgres" };

type Collected = Extract<CapacityPlanResult, { status: "collected" }>;
type HotQuery = { id: string; sql: string; maxTotalCost: number | null; analyze: { maxExecutionMs: number | null } | null };

const terms = (hotQueries: HotQuery[], statementTimeoutMs = 5_000) => ({ database: DATABASE, statementTimeoutMs, analyzeAuthorization: "made-up-analyze-approval-31", hotQueries });
const nodeTypes = (plan: Collected["explain"]["plan"]): string[] => [String(plan["Node Type"]), ...((plan.Plans as Collected["explain"]["plan"][] | undefined) ?? []).flatMap(nodeTypes)];

function expectCollected(result: CapacityPlanResult | undefined): Collected {
  if (result?.status !== "collected") throw new Error(`expected a collected plan, got ${JSON.stringify(result)}`);
  return result;
}

describe("capacity plan collector on a real PostgreSQL engine (PGlite)", () => {
  let db: PGlite;
  let session: CapacitySqlSession;
  const rows = async (): Promise<number> => Number((await db.query<{ n: number }>(`select count(*)::int as n from ${TABLE}`)).rows[0]!.n);

  beforeAll(async () => {
    db = new PGlite();
    await db.exec(SEED);
    // db.query is the extended query protocol, as the shipping session is.
    session = { query: async (text) => (await db.query<Record<string, unknown>>(text)).rows, close: async () => {} };
  });
  afterAll(async () => { await db.close(); });

  it("returns an index plan for the healthy query and a full-table plan for the vulnerable one, with their literals withheld", async () => {
    const [healthy, vulnerable] = (await collectCapacityPlans(session, terms([
      { id: "healthy", sql: HEALTHY, maxTotalCost: 20, analyze: null },
      { id: "vulnerable", sql: VULNERABLE, maxTotalCost: 20, analyze: null },
    ]))).map(expectCollected);

    expect(nodeTypes(healthy!.explain.plan).join()).toMatch(/^Index (Only )?Scan$/);
    expect(nodeTypes(vulnerable!.explain.plan)).toContain("Seq Scan");
    expect(healthy!.explain.totalCost).toBeLessThan(20);
    expect(vulnerable!.explain.totalCost).toBeGreaterThan(20);
    expect(healthy!.readOnly).toEqual({ transactionReadOnly: "on", statementTimeoutMs: 5_000, ended: "rollback" });

    const kept = JSON.stringify([healthy, vulnerable]);
    expect(kept).not.toContain("made-up-note-17");
    expect(kept).not.toContain("id = 42");
    expect(kept).toContain('"Withheld Keys":["Filter"]');
    expect(vulnerable!.redactedSql).toBe(`select count ( * ) from ${TABLE} where note = '?'`);
  });

  it("executes an authorized, proven read-only statement under EXPLAIN ANALYZE, and the table is unchanged", async () => {
    const before = await rows();
    const [result] = (await collectCapacityPlans(session, terms([{ id: "vulnerable", sql: VULNERABLE, maxTotalCost: null, analyze: { maxExecutionMs: 5_000 } }]))).map(expectCollected);

    if (result!.analyze.status !== "collected") throw new Error(`expected an executed plan, got ${JSON.stringify(result!.analyze)}`);
    expect(result!.analyze.capture.executionMs).toBeGreaterThan(0);
    expect(result!.analyze.capture.plan["Actual Rows"]).toBe(1);
    expect(result!.statements).toEqual([
      "BEGIN TRANSACTION READ ONLY",
      "SET LOCAL statement_timeout = 5000",
      "SET LOCAL lock_timeout = 1000",
      "SHOW transaction_read_only",
      expect.stringMatching(/^EXPLAIN \(FORMAT JSON\) <statement sha256:[0-9a-f]{16}>$/),
      expect.stringMatching(/^EXPLAIN \(ANALYZE, FORMAT JSON\) <statement sha256:[0-9a-f]{16}>$/),
      "ROLLBACK",
    ]);
    expect(await rows()).toBe(before);
  });

  it.each([
    ["an INSERT", `insert into ${TABLE} values (99999, 1, 'made-up-write')`],
    ["a DELETE", `delete from ${TABLE}`],
    ["a SELECT ... FOR UPDATE", `select id from ${TABLE} where id = 42 for update`],
  ])("PostgreSQL itself refuses %s inside the collector's transaction, with the classifier taken out of the way", async (_label, write) => {
    const before = await rows();
    // The seam: the statement the classifier approved is swapped for a write just before it is executed.
    const subverted: CapacitySqlSession = { ...session, query: (text) => session.query(text.startsWith("EXPLAIN (ANALYZE") ? `EXPLAIN (ANALYZE, FORMAT JSON) ${write}` : text) };
    const [result] = (await collectCapacityPlans(subverted, terms([{ id: "healthy", sql: HEALTHY, maxTotalCost: null, analyze: { maxExecutionMs: 5_000 } }]))).map(expectCollected);

    expect(result!.analyze).toMatchObject({ status: "not-assessed", reason: "The server did not return a plan (SQLSTATE 25006: the statement tried to write, and the read-only transaction refused it)." });
    expect(await rows()).toBe(before);
  });

  it("the extended query protocol refuses a second statement in one message", async () => {
    const before = await rows();
    await expect(session.query(`select 1; delete from ${TABLE}`)).rejects.toMatchObject({ code: "42601" });
    expect(await rows()).toBe(before);
  });

  it("refuses a mutation, a second statement and a placeholder before sending anything", async () => {
    const before = await rows();
    const sent: string[] = [];
    const recording: CapacitySqlSession = { ...session, query: (text) => { sent.push(text); return session.query(text); } };
    const results = await collectCapacityPlans(recording, terms([
      { id: "mutation", sql: `delete from ${TABLE}`, maxTotalCost: null, analyze: { maxExecutionMs: 10 } },
      { id: "second", sql: `${HEALTHY}; drop table ${TABLE}`, maxTotalCost: null, analyze: { maxExecutionMs: 10 } },
      { id: "placeholder", sql: `select id from ${TABLE} where note = $1`, maxTotalCost: null, analyze: null },
    ]));

    expect(results.map((result) => (result.status === "refused" ? result.refusal : result.status))).toEqual(["mutation", "multi-statement", "unsupported"]);
    expect(sent).toEqual([]);
    expect(await rows()).toBe(before);
  });

  it("one evidence run preserves the raw sample, pool, resource, query and plan artifacts, and judges each plan against the contract", async () => {
    const fixture = await startCapacityFixture();
    const outDir = mkdtempSync(join(tmpdir(), "harvey-capacity-pg-"));
    try {
      const contract = capacityFixtureContract(fixture.origin);
      contract.evidence.plans = terms([
        { id: "healthy", sql: HEALTHY, maxTotalCost: 20, analyze: { maxExecutionMs: 5_000 } },
        { id: "vulnerable", sql: VULNERABLE, maxTotalCost: 20, analyze: null },
        { id: "mutation", sql: `delete from ${TABLE}`, maxTotalCost: 20, analyze: null },
      ]);
      const evidence = await collectCapacityEvidence(contract, { openSqlSession: async () => session });
      const files = writeCapacityArtifacts(outDir, evidence.raw, evidence.normalized);

      const plansOf = (metric: string) => evidence.normalized.verdicts.filter((row) => row.metric === metric).map((row) => `${row.subject}: ${row.verdict}`);
      expect(plansOf("plan.totalCost")).toEqual(["hot query healthy: within-budget", "hot query vulnerable: over-budget", "hot query mutation: not-assessed"]);
      expect(plansOf("plan.executionMs")).toEqual(["hot query healthy: within-budget", "hot query vulnerable: not-assessed", "hot query mutation: not-assessed"]);
      expect(evidence.normalized.verdicts.find((row) => row.subject === "hot query mutation")?.reason).toBe("The statement was not sent: it begins with DELETE; only SELECT, or WITH followed by SELECT, is collected.");
      // The load, pool and query evidence of the same run are judged beside the plans.
      expect(evidence.normalized.verdicts.find((row) => row.metric === "queries.maxPerRequest")).toMatchObject({ verdict: "within-budget", observed: 2 });
      expect(evidence.normalized.verdicts.find((row) => row.metric === "pool.saturation")?.verdict).toBe("within-budget");

      expect(files.map((file) => file.name)).toEqual(["samples.json", "resources.json", "pool.json", "queries.json", "plans.json", "evidence.json"]);
      const plans = JSON.parse(readFileSync(join(outDir, "plans.json"), "utf8")) as { plans: { results: { id: string; status: string }[] } };
      expect(plans.plans.results.map((result) => `${result.id} ${result.status}`)).toEqual(["healthy collected", "vulnerable collected", "mutation refused"]);
      for (const name of readNamesSafe(outDir)) {
        const text = readFileSync(join(outDir, name), "utf8");
        expect(text.length).toBeGreaterThan(20);
        expect(text).not.toContain("made-up-note-17");
        expect(text).not.toContain("made-up-analyze-approval-31");
      }
    } finally {
      await fixture.close();
      rmSync(outDir, { recursive: true, force: true });
    }
  });
});

const serverUrl = process.env.HARVEY_CAPACITY_PG_URL;

describe.runIf(serverUrl !== undefined && serverUrl !== "")("the shipping postgres.js session on a real server (HARVEY_CAPACITY_PG_URL)", () => {
  const url = new URL(serverUrl ?? "postgresql://unset@127.0.0.1/unset");
  const database = { host: url.hostname, port: url.port === "" ? 5432 : Number(url.port), name: decodeURIComponent(url.pathname.slice(1)) };
  let admin: ReturnType<typeof import("postgres")>;
  let session: CapacitySqlSession;
  const rows = async (): Promise<number> => Number((await admin.unsafe(`select count(*)::int as n from ${TABLE}`))[0]!.n);

  beforeAll(async () => {
    const { default: postgres } = await import("postgres");
    admin = postgres(serverUrl!, { max: 1, onnotice: () => {} });
    await admin.unsafe(`drop table if exists ${TABLE}; ${SEED}`).simple();
    session = await openCapacitySqlSession(serverUrl!, database);
  });
  afterAll(async () => {
    await session.close();
    await admin.unsafe(`drop table if exists ${TABLE}`);
    await admin.end();
  });

  it("opens a session that is read-only by default, and names itself", async () => {
    expect(await session.query("show default_transaction_read_only")).toEqual([{ default_transaction_read_only: "on" }]);
    expect(await session.query("show application_name")).toEqual([{ application_name: "harvey-capacity-scan" }]);
    await expect(session.query(`insert into ${TABLE} values (99999, 1, 'made-up-write')`)).rejects.toMatchObject({ code: "25006" });
    await expect(session.query(`select 1; delete from ${TABLE}`)).rejects.toMatchObject({ code: "42601" });
    expect(await rows()).toBe(5_000);
  });

  it("collects plans through the shipping driver, and the server enforces the contract's statement timeout on an executed statement", async () => {
    const started = Date.now();
    const [healthy, slow] = (await collectCapacityPlans(session, terms([
      { id: "healthy", sql: HEALTHY, maxTotalCost: 20, analyze: { maxExecutionMs: 5_000 } },
      // 5,000 x 5,000 x 5,000 rows: far longer than 200 ms on any machine.
      { id: "slow", sql: `select count(*) from ${TABLE} a, ${TABLE} b, ${TABLE} c`, maxTotalCost: null, analyze: { maxExecutionMs: 10 } },
    ], 200))).map(expectCollected);

    expect(healthy!.analyze).toMatchObject({ status: "collected", authorization: "recorded" });
    expect(healthy!.explain.totalCost).toBeLessThan(20);
    expect(slow!.analyze).toMatchObject({ status: "not-assessed", reason: "The server did not return a plan (SQLSTATE 57014: the statement timeout the contract sets elapsed)." });
    // The slow statement's EXPLAIN is kept even though its execution was cut off.
    expect(slow!.explain.totalCost).toBeGreaterThan(1_000_000);
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(await rows()).toBe(5_000);
  });

  it("gives up on a lock it would have to wait for after about a second, not after the 30 s statement timeout", async () => {
    // Another session holds the lock a schema change takes, as an ALTER TABLE in progress would.
    const { default: postgres } = await import("postgres");
    const schemaChange = postgres(serverUrl!, { max: 1, onnotice: () => {} });
    await schemaChange.unsafe(`begin; lock table ${TABLE} in access exclusive mode`).simple();
    try {
      const started = Date.now();
      const [result] = await collectCapacityPlans(session, terms([{ id: "healthy", sql: HEALTHY, maxTotalCost: null, analyze: null }], 30_000));
      const waitedMs = Date.now() - started;

      expect(result).toMatchObject({
        status: "not-assessed",
        reason: "The server did not return a plan (SQLSTATE 55P03: it would have had to wait for a lock, held by a schema change or another session, longer than the collector waits).",
      });
      expect(waitedMs).toBeGreaterThanOrEqual(900);
      expect(waitedMs).toBeLessThan(15_000);
    } finally {
      await schemaChange.unsafe("rollback");
      await schemaChange.end();
    }
    // The session is usable again: the same query is planned once the lock is gone.
    expect((await collectCapacityPlans(session, terms([{ id: "healthy", sql: HEALTHY, maxTotalCost: null, analyze: null }])))[0]?.status).toBe("collected");
  });

  it("refuses a connection string that names another database than the contract, before dialing", async () => {
    await expect(openCapacitySqlSession(serverUrl!, { ...database, name: `${database.name}_other` })).rejects.toThrow(/^the connection string does not name the host, port and database the contract authorizes; /);
  });

  it("fails closed when the server ends the session mid-transaction: the next statement is refused, not sent on a new connection", async () => {
    const doomed = await openCapacitySqlSession(serverUrl!, database);
    await doomed.query("BEGIN TRANSACTION READ ONLY");
    const [backend] = await doomed.query("select pg_backend_pid() as pid");
    await admin.unsafe(`select pg_terminate_backend(${Number(backend!.pid)})`);
    // Give the socket's close event a turn; the session refuses from the moment it has seen it.
    await new Promise((resolve) => setTimeout(resolve, 300));

    await expect(doomed.query("show transaction_read_only")).rejects.toMatchObject({ code: "CONNECTION_CLOSED" });
    const [result] = await collectCapacityPlans(doomed, terms([{ id: "healthy", sql: HEALTHY, maxTotalCost: null, analyze: null }]));
    expect(result).toMatchObject({ status: "not-assessed", reason: "The plan statement did not complete (CONNECTION_CLOSED)." });
    await doomed.close();
  });
});

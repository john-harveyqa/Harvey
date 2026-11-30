import { createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { describe, expect, it } from "vitest";
import {
  CapacityDatabaseRefusal,
  capacityDatabaseOptions,
  classifyCapacityStatement,
  collectCapacityPlans,
  openCapacitySqlSession,
  type CapacityPlanResult,
  type CapacitySqlSession,
} from "./capacity-postgres.js";

// GitLab #1150, criterion 4: EXPLAIN for allowlisted hot queries, EXPLAIN ANALYZE only when separately
// authorized and proven read-only, and no execution at all for a mutation, a second statement or
// output that is not a plan. Every value here is made up. The real-engine half of these controls is
// src/capacity-postgres.pg.test.ts.
const HOT_QUERY = "select id from made_up_orders where note = 'made-up-note-17'";
const DATABASE = { host: "127.0.0.1", port: 54322, name: "postgres" };

const PLAN_ROWS = [{
  "QUERY PLAN": [{
    Plan: {
      "Node Type": "Seq Scan",
      "Relation Name": "made_up_orders",
      "Startup Cost": 0,
      "Total Cost": 99.5,
      "Plan Rows": 1,
      Filter: "(note = 'made-up-note-17'::text)",
      "Made Up Future Key": "made-up-value-55",
      Plans: [{ "Node Type": "Index Scan", "Index Name": "made_up_orders_pkey", "Total Cost": 8.3, "Index Cond": "(id = 42)" }],
    },
    "Planning Time": 0.25,
    "Execution Time": 1.5,
    Triggers: [],
  }],
}];

interface Script {
  readOnly?: string;
  explain?: () => readonly Record<string, unknown>[];
  analyze?: () => readonly Record<string, unknown>[];
}

/** A session that records every statement it is sent and answers from a script. */
function scriptedSession(script: Script = {}): { session: CapacitySqlSession; sent: string[] } {
  const sent: string[] = [];
  return {
    sent,
    session: {
      query: async (text) => {
        sent.push(text);
        if (text === "SHOW transaction_read_only") return [{ transaction_read_only: script.readOnly ?? "on" }];
        if (text.startsWith("EXPLAIN (ANALYZE")) return (script.analyze ?? (() => PLAN_ROWS))();
        if (text.startsWith("EXPLAIN (FORMAT JSON)")) return (script.explain ?? (() => PLAN_ROWS))();
        return [];
      },
      close: async () => {},
    },
  };
}

const terms = (overrides: { sql?: string; analyze?: { maxExecutionMs: number | null } | null; analyzeAuthorization?: string | null } = {}) => ({
  database: DATABASE,
  statementTimeoutMs: 1_500,
  analyzeAuthorization: overrides.analyzeAuthorization === undefined ? "made-up-analyze-approval-31" : overrides.analyzeAuthorization,
  hotQueries: [{ id: "orders-by-note", sql: overrides.sql ?? HOT_QUERY, maxTotalCost: 150, analyze: overrides.analyze === undefined ? null : overrides.analyze }],
});

async function collectOne(script: Script, overrides: Parameters<typeof terms>[0] = {}): Promise<{ result: CapacityPlanResult; sent: string[] }> {
  const { session, sent } = scriptedSession(script);
  const [result] = await collectCapacityPlans(session, terms(overrides));
  return { result: result!, sent };
}

describe("capacity statement classifier", () => {
  it.each([
    ["a plain SELECT", "select id from made_up_orders where id = 42", "select id from made_up_orders where id = ?"],
    ["a read-only CTE", "with recent as (select id from made_up_orders) select count(*) from recent", "with recent as ( select id from made_up_orders ) select count ( * ) from recent"],
    ["a quoted identifier that spells a write keyword", 'select "update", "into" from made_up_orders', 'select "update" , "into" from made_up_orders'],
    ["decimal and exponent numbers", "select id from made_up_orders where price > 1.5 and weight < 2e3 limit 10", "select id from made_up_orders where price > ? and weight < ? limit ?"],
    ["a literal holding a semicolon and comment markers", "select id from made_up_orders where note = 'a; drop -- /* x */'", "select id from made_up_orders where note = '?'"],
    ["a literal holding a doubled quote", "select id from made_up_orders where note = 'it''s made up'", "select id from made_up_orders where note = '?'"],
  ])("accepts %s, and redacts its literals", (_label, sql, redacted) => {
    expect(classifyCapacityStatement(sql)).toMatchObject({ accepted: true, redactedSql: redacted, sha256: expect.stringMatching(/^[0-9a-f]{64}$/) });
  });

  it.each([
    ["a second statement", "select 1; drop table made_up_orders", "multi-statement"],
    ["a trailing semicolon", "select 1;", "multi-statement"],
    ["INSERT", "insert into made_up_orders values (1)", "mutation"],
    ["UPDATE", "update made_up_orders set note = 'x'", "mutation"],
    ["DELETE", "delete from made_up_orders", "mutation"],
    ["TRUNCATE", "truncate made_up_orders", "mutation"],
    ["DROP", "drop table made_up_orders", "mutation"],
    ["a transaction statement", "commit", "mutation"],
    ["a data-modifying CTE", "with gone as (delete from made_up_orders returning id) select count(*) from gone", "mutation"],
    ["SELECT ... INTO", "select id into made_up_copy from made_up_orders", "mutation"],
    ["FOR UPDATE", "select id from made_up_orders for update", "mutation"],
    ["FOR SHARE", "select id from made_up_orders for share", "mutation"],
    ["FOR NO KEY UPDATE", "select id from made_up_orders for no key update", "mutation"],
    ["VALUES", "values (1), (2)", "data-bearing"],
    ["TABLE", "table made_up_orders", "data-bearing"],
    ["SHOW", "show all", "data-bearing"],
    ["an EXPLAIN of its own", "explain analyze select 1", "unsupported"],
    ["a line comment", "select 1 -- made-up comment", "unsupported"],
    ["a block comment", "select /* made-up comment */ 1", "unsupported"],
    ["dollar-quoted text", "select $tag$made up$tag$", "unsupported"],
    ["an escape string", "select E'made\\nup'", "unsupported"],
    ["a backslash in a literal", "select 'made\\'up'", "unsupported"],
    ["an unterminated literal", "select 'made up", "unsupported"],
    ["a write keyword hidden behind a number", "select 1into made_up_copy from made_up_orders", "unsupported"],
    ["a hexadecimal number", "select 0x1F", "unsupported"],
    ["a placeholder", "select id from made_up_orders where note = $1", "unsupported"],
    ["a character outside the supported set", "select id from made_up_orders where note = ‘x’", "unsupported"],
    ["a NUL byte", "select 1\u0000", "unsupported"],
    ["a parenthesized start", "(select 1)", "unsupported"],
    ["nothing", " ", "unsupported"],
  ])("refuses %s as %s", (_label, sql, refusal) => {
    expect(classifyCapacityStatement(sql)).toMatchObject({ accepted: false, refusal, reason: expect.stringMatching(/^it /) });
  });

  it.each([
    ["built-in aggregates and syntax forms", "select count(*), coalesce(max(id), 0) from made_up_orders where id in (1, 2) and exists (select 1)", []],
    ["a function outside the list", "select pg_sleep(30)", ["pg_sleep"]],
    ["a user function", "select made_up_side_effect(id) from made_up_orders", ["made_up_side_effect"]],
    ["a schema-qualified name, even one that spells a built-in", "select made_up_schema.count(id) from made_up_orders", ["made_up_schema.count"]],
    ["a quoted function name", 'select "count"(id) from made_up_orders', ['"count"']],
  ])("finds what keeps a statement out of EXPLAIN ANALYZE: %s", (_label, sql, blockers) => {
    expect(classifyCapacityStatement(sql)).toMatchObject({ accepted: true, analyzeBlockers: blockers });
  });
});

describe("capacity plan collector", () => {
  it("sends EXPLAIN inside a read-only transaction it has read back from the server, and always rolls back", async () => {
    const { result, sent } = await collectOne({});

    expect(sent).toEqual(["BEGIN TRANSACTION READ ONLY", "SET LOCAL statement_timeout = 1500", "SET LOCAL lock_timeout = 1000", "SHOW transaction_read_only", `EXPLAIN (FORMAT JSON) ${HOT_QUERY}`, "ROLLBACK"]);
    expect(result).toMatchObject({
      id: "orders-by-note",
      status: "collected",
      redactedSql: "select id from made_up_orders where note = '?'",
      readOnly: { transactionReadOnly: "on", statementTimeoutMs: 1_500, ended: "rollback" },
      analyze: { status: "not-requested" },
    });
  });

  it.each([
    ["a mutation", "delete from made_up_orders where note = 'made-up-note-17'", "mutation"],
    ["a second statement", `${HOT_QUERY}; update made_up_orders set note = 'made-up-note-18'`, "multi-statement"],
    ["a row-returning statement", "table made_up_orders", "data-bearing"],
    ["a data-modifying CTE", "with gone as (delete from made_up_orders returning *) select * from gone", "mutation"],
  ])("sends nothing at all for %s", async (_label, sql, refusal) => {
    const { result, sent } = await collectOne({}, { sql, analyze: { maxExecutionMs: 10 } });

    expect(sent).toEqual([]);
    expect(result).toMatchObject({ id: "orders-by-note", status: "refused", refusal, statementsSent: 0 });
  });

  it("sets a lock wait of one second before any plan statement, or the contract's statement timeout when that is shorter", async () => {
    const lockWaitFor = async (statementTimeoutMs: number): Promise<string | undefined> => {
      const { session, sent } = scriptedSession();
      await collectCapacityPlans(session, { ...terms(), statementTimeoutMs });
      // Set inside the transaction and before the first EXPLAIN.
      expect(sent.findIndex((statement) => statement.startsWith("SET LOCAL lock_timeout"))).toBe(2);
      return sent[2];
    };
    expect(await lockWaitFor(60_000)).toBe("SET LOCAL lock_timeout = 1000");
    expect(await lockWaitFor(400)).toBe("SET LOCAL lock_timeout = 400");

    // A statement that gave up on a lock is a not-assessed plan that says so.
    const gaveUp = await collectOne({ explain: () => { throw Object.assign(new Error("canceling statement due to lock timeout"), { code: "55P03" }); } });
    expect(gaveUp.result).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("SQLSTATE 55P03: it would have had to wait for a lock") });
    expect(gaveUp.sent.at(-1)).toBe("ROLLBACK");
  });

  it("stops before EXPLAIN when the server does not confirm the transaction is read-only", async () => {
    const { result, sent } = await collectOne({ readOnly: "off" }, { analyze: { maxExecutionMs: 10 } });

    expect(sent).toEqual(["BEGIN TRANSACTION READ ONLY", "SET LOCAL statement_timeout = 1500", "SET LOCAL lock_timeout = 1000", "SHOW transaction_read_only", "ROLLBACK"]);
    expect(result).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("did not confirm a read-only transaction") });
  });

  it("executes the statement only with the per-query request, the separate approval and nothing that could have an effect", async () => {
    const analyzeStatement = `EXPLAIN (ANALYZE, FORMAT JSON) ${HOT_QUERY}`;

    const authorized = await collectOne({}, { analyze: { maxExecutionMs: 10 } });
    expect(authorized.sent).toEqual(["BEGIN TRANSACTION READ ONLY", "SET LOCAL statement_timeout = 1500", "SET LOCAL lock_timeout = 1000", "SHOW transaction_read_only", `EXPLAIN (FORMAT JSON) ${HOT_QUERY}`, analyzeStatement, "ROLLBACK"]);
    expect(authorized.result).toMatchObject({ analyze: { status: "collected", authorization: "recorded", capture: { executionMs: 1.5 } } });

    const notRequested = await collectOne({}, { analyze: null });
    expect(notRequested.sent).not.toContain(analyzeStatement);

    // The contract parser refuses this combination; the collector does not rely on that.
    const unapproved = await collectOne({}, { analyze: { maxExecutionMs: 10 }, analyzeAuthorization: null });
    expect(unapproved.sent).not.toContain(analyzeStatement);
    expect(unapproved.result).toMatchObject({ status: "collected", analyze: { status: "refused", reason: expect.stringContaining("no separate written approval") } });

    const sideEffect = "select made_up_side_effect(id) from made_up_orders";
    const unproven = await collectOne({}, { sql: sideEffect, analyze: { maxExecutionMs: 10 } });
    expect(unproven.sent).toEqual(["BEGIN TRANSACTION READ ONLY", "SET LOCAL statement_timeout = 1500", "SET LOCAL lock_timeout = 1000", "SHOW transaction_read_only", `EXPLAIN (FORMAT JSON) ${sideEffect}`, "ROLLBACK"]);
    expect(unproven.result).toMatchObject({ status: "collected", analyze: { status: "refused", reason: expect.stringContaining("made_up_side_effect") } });
  });

  it("keeps the plan's shape and withholds every key that quotes a value or that it does not know", async () => {
    const { result } = await collectOne({}, { analyze: { maxExecutionMs: 10 } });
    if (result.status !== "collected") throw new Error(`expected a collected plan, got ${result.status}`);

    expect(result.explain).toEqual({
      rawSha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      totalCost: 99.5,
      planningMs: 0.25,
      executionMs: 1.5,
      withheldKeys: ["Triggers"],
      plan: {
        "Node Type": "Seq Scan",
        "Relation Name": "made_up_orders",
        "Startup Cost": 0,
        "Total Cost": 99.5,
        "Plan Rows": 1,
        Plans: [{ "Node Type": "Index Scan", "Index Name": "made_up_orders_pkey", "Total Cost": 8.3, "Withheld Keys": ["Index Cond"] }],
        "Withheld Keys": ["Filter", "Made Up Future Key"],
      },
    });
    const kept = JSON.stringify(result);
    for (const value of ["made-up-note-17", "made-up-value-55", "id = 42", HOT_QUERY]) expect(kept).not.toContain(value);
    expect(result.statements).toContain(`EXPLAIN (FORMAT JSON) <statement sha256:${result.sqlSha256.slice(0, 16)}>`);
  });

  it.each([
    ["rows of data", () => [{ id: 1, email: "made-up-person@example.invalid" }]],
    ["two rows", () => [...PLAN_ROWS, ...PLAN_ROWS]],
    ["a second column beside the plan", () => [{ ...PLAN_ROWS[0], email: "made-up-person@example.invalid" }]],
    ["a plan column that is not JSON", () => [{ "QUERY PLAN": "made-up-person@example.invalid" }]],
    ["two plan documents", () => [{ "QUERY PLAN": [{ Plan: {} }, { Plan: {} }] }]],
  ])("discards an answer that is %s instead of a plan, and keeps nothing from it", async (_label, explain) => {
    const { result, sent } = await collectOne({ explain });

    expect(result).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("not a single plan document") });
    expect(JSON.stringify(result)).not.toContain("made-up-person");
    expect(sent.at(-1)).toBe("ROLLBACK");
  });

  it("keeps a server error's SQLSTATE and none of its text, which quotes statement values", async () => {
    const rejected = (code: string) => (): never => {
      throw Object.assign(new Error('invalid input syntax for type integer: "made-up-note-17"'), { code });
    };

    const failed = await collectOne({ explain: rejected("22P02") });
    expect(failed.result).toMatchObject({ status: "not-assessed", reason: "The server did not return a plan (SQLSTATE 22P02)." });
    expect(JSON.stringify(failed.result)).not.toContain("made-up-note-17");
    expect(failed.sent.at(-1)).toBe("ROLLBACK");

    // A failed execution does not discard the plan EXPLAIN already returned.
    const timedOut = await collectOne({ analyze: rejected("57014") }, { analyze: { maxExecutionMs: 10 } });
    expect(timedOut.result).toMatchObject({ status: "collected", explain: { totalCost: 99.5 }, analyze: { status: "not-assessed", reason: expect.stringContaining("SQLSTATE 57014: the statement timeout the contract sets elapsed") } });
    expect(timedOut.sent.at(-1)).toBe("ROLLBACK");
  });

  it("collects each allowlisted query on its own, so one refusal does not cost the others their plan", async () => {
    const { session, sent } = scriptedSession();
    const results = await collectCapacityPlans(session, {
      ...terms(),
      hotQueries: [
        { id: "refused", sql: "delete from made_up_orders", maxTotalCost: null, analyze: null },
        { id: "collected", sql: HOT_QUERY, maxTotalCost: null, analyze: null },
      ],
    });

    expect(results.map((result) => `${result.id} ${result.status}`)).toEqual(["refused refused", "collected collected"]);
    expect(sent.filter((statement) => statement === "BEGIN TRANSACTION READ ONLY")).toHaveLength(1);
  });
});

describe("capacity database identity", () => {
  const SECRET = "made-up-password-88213";

  it("reads the contract's own database out of the connection string", () => {
    expect(capacityDatabaseOptions(`postgresql://made_up_role:${SECRET}@127.0.0.1:54322/postgres?sslmode=require`, DATABASE)).toEqual({
      host: "127.0.0.1",
      port: 54322,
      database: "postgres",
      username: "made_up_role",
      password: SECRET,
      ssl: "require",
    });
    // The driver gets the host as the contract spells it, whatever case the connection string used.
    expect(capacityDatabaseOptions("postgres://made_up_role@localhost/made%20up", { host: "LOCALHOST", port: 5432, name: "made up" })).toMatchObject({ host: "LOCALHOST", port: 5432, database: "made up", password: "", ssl: false });
  });

  // 288-S1-1. Each refusal is a fixed sentence and then the CONTRACT's database, compared here in full:
  // a message that equals one of these has no room for anything read from the connection string.
  const AUTHORIZED = "; the contract authorizes 127.0.0.1:54322/postgres";
  const OTHER_DATABASE = `the connection string does not name the host, port and database the contract authorizes${AUTHORIZED}`;
  const PARAMETER = `the connection string carries a query parameter other than sslmode, or an sslmode outside disable, allow, prefer, require, verify-full${AUTHORIZED}`;
  const refusalOf = (connection: string): string => {
    try {
      capacityDatabaseOptions(connection, DATABASE);
    } catch (error) {
      expect(error).toBeInstanceOf(CapacityDatabaseRefusal);
      return (error as Error).message;
    }
    throw new Error("the connection string was accepted");
  };

  it.each([
    ["another host", `postgresql://made_up_role:${SECRET}@db.capacity.invalid:54322/postgres`, OTHER_DATABASE],
    ["another port", `postgresql://made_up_role:${SECRET}@127.0.0.1:5432/postgres`, OTHER_DATABASE],
    ["another database", `postgresql://made_up_role:${SECRET}@127.0.0.1:54322/production`, OTHER_DATABASE],
    ["a session option that would lift the read-only default", `postgresql://made_up_role:${SECRET}@127.0.0.1:54322/postgres?options=-c%20default_transaction_read_only%3Doff`, PARAMETER],
    ["a host override in the query string", `postgresql://made_up_role:${SECRET}@127.0.0.1:54322/postgres?host=db.capacity.invalid`, PARAMETER],
    ["an sslmode it does not know", `postgresql://made_up_role:${SECRET}@127.0.0.1:54322/postgres?sslmode=made-up`, PARAMETER],
    ["no role", "postgresql://127.0.0.1:54322/postgres", `the connection string names no role, and the collector does not fall back to an ambient one${AUTHORIZED}`],
    ["a percent sign that encodes nothing", "postgresql://made_up_role:made%zzup@127.0.0.1:54322/postgres", `the connection string is not validly percent-encoded${AUTHORIZED}`],
    ["another scheme", `https://made_up_role:${SECRET}@127.0.0.1:54322/postgres`, `the connection string is not a postgres:// or postgresql:// URI${AUTHORIZED}`],
    ["text that is not a URI", `made_up_role ${SECRET}`, `the connection string is not a URI${AUTHORIZED}`],
  ])("refuses a connection string naming %s, in words that hold nothing from it", (_label, connection, message) => {
    expect(refusalOf(connection)).toBe(message);
  });

  // The reviewers' reproductions: an unencoded `@` in the password moves the rest of it into what the
  // URL parser calls the host, the path or a query parameter's name.
  it.each([
    ["an @ and then a slash", "Xq7@kLm9/Zt3wPa", OTHER_DATABASE],
    ["an @ and then a question mark", "Xq7@kLm9?Zt3wPa", PARAMETER],
    ["an @ and then a hash", "Xq7@kLm9#Zt3wPa", OTHER_DATABASE],
    ["digits and then a question mark", "12?s3cr3t=x", PARAMETER],
  ])("quotes no fragment of a password holding %s", (_label, password, message) => {
    const refusal = refusalOf(`postgres://made_up_role:${password}@127.0.0.1:54322/postgres`);
    expect(refusal).toBe(message);
    for (let start = 0; start + 4 <= password.length; start += 1) expect(refusal).not.toContain(password.slice(start, start + 4));
  });

  // 288-S1-2: the contract check and the dial must be about the same host. Read back from the driver, not assumed.
  it("hands the driver a host it dials as written, and refuses one it would read differently", async () => {
    const { default: postgres } = await import("postgres");
    for (const host of ["127.0.0.1", "localhost", "db.capacity.invalid"]) {
      const sql = postgres({ ...capacityDatabaseOptions(`postgresql://made_up_role@${host}:54322/postgres`, { ...DATABASE, host }), max: 1 });
      expect({ host: sql.options.host, port: sql.options.port }).toEqual({ host: [host], port: [54322] });
      await sql.end({ timeout: 0 });
    }

    // What the driver does with a colon, which is why such a host never gets this far: it dials `fd00`.
    const misread = postgres({ host: "fd00::5", port: 54322, max: 1 });
    expect(misread.options.host).toEqual(["fd00"]);
    await misread.end({ timeout: 0 });

    for (const host of ["fd00::5", "::1", "db.capacity.invalid,other.capacity.invalid", "/var/run/postgresql"]) {
      const identity = { ...DATABASE, host };
      expect(() => capacityDatabaseOptions("postgresql://made_up_role@[fd00::5]:54322/postgres", identity)).toThrow(CapacityDatabaseRefusal);
      expect(() => capacityDatabaseOptions("postgresql://made_up_role@[fd00::5]:54322/postgres", identity)).toThrow(/^the contract's database host holds a colon, comma or slash/);
    }
  });

  // GitLab #2344 (the #2359 host check): a postgres:// URL's host is compared as written, so a contract and a string that
  // both spell 0177.0.0.1 matched, and the resolver dialled 127.0.0.1 or 177.0.0.1 (MEASURED on macOS for #2359).
  it.each(["0177.0.0.1", "127.1", "0x7f.0.0.1", "１２７.0.0.1"])("refuses the contract host %s before anything is dialled", (host) => {
    expect(() => capacityDatabaseOptions(`postgresql://made_up_role@${host}:54322/postgres`, { ...DATABASE, host })).toThrow(/^the contract's database host is a numeric IPv4 address not written as four plain decimal numbers, or holds a space, control or non-ASCII character/);
  });
});

// 288-S2-1. The database host is a client's, often production, and the contract bounds what Harvey
// sends to it. postgres.js redials with no delay and no limit while its first login is pending, so an
// endpoint that accepts and then closes (a proxy with no healthy backend) used to take hundreds of
// connections a second until the process was killed. Both listeners here are local and speak only
// what the case needs.
describe("opening the capacity database session", () => {
  const sockets = new Set<Socket>();
  async function listen(onConnection: (socket: Socket) => void): Promise<{ server: Server; port: number; accepted: () => number }> {
    let accepted = 0;
    const server = createServer((socket) => {
      accepted += 1;
      sockets.add(socket);
      socket.on("error", () => undefined);
      onConnection(socket);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    return { server, port: (server.address() as AddressInfo).port, accepted: () => accepted };
  }
  // A connection the session left open would keep the listener from closing, so a failing case ends here and does not hang.
  const close = (server: Server): Promise<void> =>
    new Promise((resolve) => {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
      server.close(() => resolve());
    });
  const settled = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 100));

  it("stops after three connections when the endpoint accepts and then closes before login, and dials nothing afterwards", async () => {
    const { server, port, accepted } = await listen((socket) => socket.once("data", () => socket.destroy()));
    try {
      await expect(openCapacitySqlSession(`postgresql://made_up_role:made-up-password@127.0.0.1:${port}/app`, { host: "127.0.0.1", port, name: "app" })).rejects.toMatchObject({ code: "CONNECT_ATTEMPT_LIMIT" });
      expect(accepted()).toBe(3);
      await settled();
      expect(accepted()).toBe(3);
    } finally {
      await close(server);
    }
  });

  it("gives up at its deadline when the server logs in and then stops answering, and closes the one connection it opened", async () => {
    // AuthenticationOk and ReadyForQuery, then silence: the per-attempt connect timeout is satisfied, so only the deadline ends this.
    const loggedIn = Buffer.concat([Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 0]), Buffer.from([0x5a, 0, 0, 0, 5, 0x49])]);
    let closed = 0;
    const { server, port, accepted } = await listen((socket) => {
      socket.once("data", () => socket.write(loggedIn));
      socket.once("close", () => { closed += 1; });
    });
    try {
      await expect(openCapacitySqlSession(`postgresql://made_up_role:made-up-password@127.0.0.1:${port}/app`, { host: "127.0.0.1", port, name: "app" }, 300)).rejects.toMatchObject({ code: "CONNECT_DEADLINE" });
      await settled();
      expect({ accepted: accepted(), closed }).toEqual({ accepted: 1, closed: 1 });
    } finally {
      await close(server);
    }
  });
});

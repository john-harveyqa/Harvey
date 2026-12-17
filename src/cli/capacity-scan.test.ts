import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { CAPACITY_FIXTURE_PATHS, capacityFixtureContract, startCapacityFixture, type CapacityFixture } from "./capacity-fixture-test-support.js";

// GitLab #1150 — the production seam: the real capacity-scan CLI, as a child process, against the
// local fixture. The library tests show what the collectors compute; these show what an operator
// who runs the command gets on disk, on stdout and as an exit status.
const CLI = fileURLToPath(new URL("./capacity-scan.ts", import.meta.url));
const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const MADE_UP_PASSWORD = "made-up-password-88213";
// The oracle of a fixture nothing reached. Compared exactly: an observer request would add a key a subset match ignores.
const UNTOUCHED = { load: { total: 0, maxActive: 0, byPath: {} }, observerRequests: {}, queriesByToken: {}, pool: { maxInUse: 0, maxWaiting: 0 } };

const fixtures: CapacityFixture[] = [];
const scratch: string[] = [];
afterEach(async () => {
  for (const fixture of fixtures.splice(0)) await fixture.close();
  for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Run {
  code: number | null;
  stdout: string;
  stderr: string;
  fixture: CapacityFixture;
  outDir: string;
}

/**
 * Starts a fixture, writes its contract (after `adjust`), and runs the CLI with `--contract` plus
 * `args(outDir)`. `during` is called once the child is started, for a case that acts while it runs.
 */
async function scan(
  adjust: (contract: ReturnType<typeof capacityFixtureContract>) => unknown,
  args: (outDir: string) => string[],
  databaseUrl?: string,
  during?: (fixture: CapacityFixture, outDir: string) => void,
): Promise<Run> {
  const fixture = await startCapacityFixture();
  fixtures.push(fixture);
  const dir = mkdtempSync(join(tmpdir(), "harvey-capacity-cli-"));
  scratch.push(dir);
  const contract = capacityFixtureContract(fixture.origin);
  const contractPath = join(dir, "contract.json");
  writeFileSync(contractPath, JSON.stringify(adjust(contract) ?? contract));
  const outDir = join(dir, "out");

  // The child's database variable is exactly what the case states, whatever the developer's shell holds.
  const env = { ...process.env };
  delete env.HARVEY_CAPACITY_DB_URL;
  if (databaseUrl !== undefined) env.HARVEY_CAPACITY_DB_URL = databaseUrl;

  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", CLI, "--contract", contractPath, ...args(outDir)], { cwd: REPO_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString(); });
    child.on("close", (code) => resolve({ code, stdout, stderr, fixture, outDir }));
    during?.(fixture, outDir);
  });
}

/** A PostgreSQL ErrorResponse message: what a server sends instead of accepting a login. */
function errorResponse(code: string, message: string): Buffer {
  const fields = Buffer.from(`SFATAL\0VFATAL\0C${code}\0M${message}\0\0`, "utf8");
  const header = Buffer.alloc(5);
  header.write("E", 0);
  header.writeInt32BE(fields.length + 4, 1);
  return Buffer.concat([header, fields]);
}

const withPlans = (contract: ReturnType<typeof capacityFixtureContract>): void => {
  contract.evidence.plans = {
    database: { host: "127.0.0.1", port: 54322, name: "postgres" },
    statementTimeoutMs: 1_000,
    analyzeAuthorization: null,
    hotQueries: [{ id: "orders-by-note", sql: "select id from made_up_orders where note = 'made-up-note-17'", maxTotalCost: 20, analyze: null }],
  };
};
const loadOnly = (contract: ReturnType<typeof capacityFixtureContract>): unknown => {
  const { evidence: _terms, ...rest } = contract;
  void _terms;
  return { ...rest, version: 1 };
};

interface Summary {
  out: string;
  files: { name: string; bytes: number; sha256: string }[];
  counts: { withinBudget: number; overBudget: number; notAssessed: number };
  verdicts: { subject: string; metric: string; verdict: string; reason: string | null }[];
  notAssessed: { subject: string; reason: string; provenance: string; falsifier: string }[];
}

describe("capacity-scan CLI", () => {
  it("still prints the load receipt for a version 1 contract with no --out", async () => {
    const { code, stdout, fixture } = await scan(loadOnly, () => []);

    expect(code).toBe(0);
    expect(JSON.parse(stdout)).toMatchObject({ receiptVersion: 1, parse: { version: 1 }, scheduler: { attempted: 16, stopReason: "request-cap" } });
    expect(fixture.oracle().load.total).toBe(16);
  });

  it("refuses a version 2 contract with no --out, before any request: a bare receipt would read as evidence collected", async () => {
    const { code, stdout, stderr, fixture } = await scan(() => undefined, () => []);

    expect({ code, stdout }).toEqual({ code: 2, stdout: "" });
    expect(stderr).toContain("capacity scan refused:");
    expect(stderr).toContain("pass --out <empty-directory>");
    expect(fixture.oracle()).toEqual(UNTOUCHED);
  });

  it("writes the artifact family, prints the verdict table, and reports plans as not assessed when no database is given", async () => {
    const { code, stdout, stderr, fixture, outDir } = await scan(withPlans, (out) => ["--out", out]);

    expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
    const summary = JSON.parse(stdout) as Summary;
    expect(summary.out).toBe(outDir);
    expect(readNamesSafe(outDir).sort()).toEqual(["evidence.json", "plans.json", "pool.json", "queries.json", "resources.json", "samples.json"]);
    expect(summary.files.map((file) => file.name).sort()).toEqual(readNamesSafe(outDir).sort());

    // What the operator sees is what is on disk.
    const onDisk = JSON.parse(readFileSync(join(outDir, "evidence.json"), "utf8")) as Summary & { schema: string; conservation: unknown };
    expect(onDisk).toMatchObject({ schema: "harvey-capacity-evidence/1", conservation: { attempted: 16, samples: 16, inRows: 16 } });
    expect(onDisk.verdicts).toEqual(summary.verdicts);
    expect(summary.counts.overBudget).toBe(0);
    expect(summary.counts.withinBudget).toBe(14);

    expect(summary.verdicts.filter((row) => row.subject === "hot query orders-by-note")).toEqual([
      expect.objectContaining({ metric: "plan.totalCost", verdict: "not-assessed", reason: "No database connection was given, so no query plan was collected." }),
      expect.objectContaining({ metric: "plan.executionMs", verdict: "not-assessed" }),
    ]);
    expect(summary.notAssessed).toEqual([{
      subject: "query plans",
      status: "not-assessed",
      reason: "No database connection was given, so no query plan was collected.",
      provenance: "MEASURED: the environment variable HARVEY_CAPACITY_DB_URL is unset.",
      falsifier: "Set HARVEY_CAPACITY_DB_URL to a connection URI for 127.0.0.1:54322/postgres, the database the contract names, and rerun.",
      cause: "not-observed",
    }]);
    expect(fixture.oracle().load).toMatchObject({ total: 16, byPath: { [CAPACITY_FIXTURE_PATHS.fast]: 8, [CAPACITY_FIXTURE_PATHS.orders]: 8 } });
  });

  it("refuses a database other than the one the contract names, without dialing it, in words that name only the contract's database", async () => {
    const { code, stdout, stderr, outDir } = await scan(withPlans, (out) => ["--out", out], `postgresql://made_up_role:${MADE_UP_PASSWORD}@db.capacity.invalid:5432/production`);

    expect(code).toBe(0);
    const summary = JSON.parse(stdout) as Summary;
    expect(summary.notAssessed).toMatchObject([{
      subject: "query plans",
      reason: "The plan collector refused the database connection: the connection string does not name the host, port and database the contract authorizes; the contract authorizes 127.0.0.1:54322/postgres.",
    }]);
    // Neither the password nor the host and database the string named reach any output.
    for (const text of [stdout, stderr, ...readNamesSafe(outDir).map((name) => readFileSync(join(outDir, name), "utf8"))]) {
      for (const piece of [MADE_UP_PASSWORD, "db.capacity.invalid", "production"]) expect(text).not.toContain(piece);
    }
  });

  // 288-S1-1. An unencoded `@` in a password ends the userinfo early, so the rest of the password is
  // what the URL parser calls the host, the path or a query parameter. The third password parses as
  // meant and is dialed, at a loopback port that was closed a moment before, so the driver's own
  // error (whose text names the address) is on the path too.
  it.each([
    ["an unencoded @ and slash", "Xq7@kLm9/Zt3wPa", ["Xq7@kLm9/Zt3wPa"], "The plan collector refused the database connection: the connection string does not name the host, port and database the contract authorizes; the contract authorizes 127.0.0.1:PORT/app."],
    ["an unencoded @ and question mark", "Xq7@kLm9?Zt3wPa", ["Xq7@kLm9?Zt3wPa"], "The plan collector refused the database connection: the connection string carries a query parameter other than sslmode, or an sslmode outside disable, allow, prefer, require, verify-full; the contract authorizes 127.0.0.1:PORT/app."],
    ["percent-encoded reserved characters", "Vb8%40nQe2%2FLs6yTd", ["Vb8%40nQe2%2FLs6yTd", "Vb8@nQe2/Ls6yTd"], "The database could not be reached, so no query plan was collected."],
  ])("prints and writes no run of four characters of a password holding %s", async (_label, password, forms, reason) => {
    const listener = createServer();
    await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
    const { port } = listener.address() as AddressInfo;
    await new Promise<void>((resolve) => listener.close(() => resolve()));

    const { code, stdout, stderr, outDir } = await scan(
      (contract) => {
        withPlans(contract);
        Object.assign(contract.evidence.plans as object, { database: { host: "127.0.0.1", port, name: "app" } });
      },
      (out) => ["--out", out],
      `postgresql://made_up_role:${password}@127.0.0.1:${port}/app`,
    );

    expect(code).toBe(0);
    expect((JSON.parse(stdout) as Summary).notAssessed).toMatchObject([{ subject: "query plans", reason: reason.replace("PORT", String(port)) }]);
    const outputs = [stdout, stderr, ...readNamesSafe(outDir).map((name) => readFileSync(join(outDir, name), "utf8"))];
    // stdout, stderr and the six artifacts.
    expect(outputs).toHaveLength(8);
    for (const form of forms) {
      for (let start = 0; start + 4 <= form.length; start += 1) {
        const piece = form.slice(start, start + 4);
        expect(outputs.filter((text) => text.includes(piece)), `"${piece}" of the password`).toEqual([]);
      }
    }
  });

  // 288-S1-1. A server's error text is whatever the server chooses to send, and a driver's can quote
  // what it was given, so neither is printed or written: the record keeps a code, and only when the
  // code has the shape of one. The listener here answers the login with an error, as a server does
  // for a wrong password.
  it.each([
    ["a code and its own text", "28P01", `password authentication failed, made-up-server-text-51 ${MADE_UP_PASSWORD}`, "TRIED: connecting with HARVEY_CAPACITY_DB_URL failed (28P01)."],
    ["its own text where the code belongs", "made-up-server-text-51", "made-up-server-text-51", "TRIED: connecting with HARVEY_CAPACITY_DB_URL failed (no error code)."],
  ])("keeps only a well-formed code when the database server answers the login with %s", async (_label, serverCode, serverText, provenance) => {
    const listener = createServer((socket) => {
      socket.on("error", () => undefined);
      socket.once("data", () => socket.end(errorResponse(serverCode, serverText)));
    });
    await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
    const { port } = listener.address() as AddressInfo;
    try {
      const { code, stdout, stderr, outDir } = await scan(
        (contract) => {
          withPlans(contract);
          Object.assign(contract.evidence.plans as object, { database: { host: "127.0.0.1", port, name: "app" } });
        },
        (out) => ["--out", out],
        `postgresql://made_up_role:${MADE_UP_PASSWORD}@127.0.0.1:${port}/app`,
      );

      expect(code).toBe(0);
      expect((JSON.parse(stdout) as Summary).notAssessed).toMatchObject([{ subject: "query plans", reason: "The database could not be reached, so no query plan was collected.", provenance }]);
      const outputs = [stdout, stderr, ...readNamesSafe(outDir).map((name) => readFileSync(join(outDir, name), "utf8"))];
      expect(outputs).toHaveLength(8);
      for (const piece of ["made-up-server-text-51", "authentication failed", MADE_UP_PASSWORD]) {
        expect(outputs.filter((text) => text.includes(piece)), piece).toEqual([]);
      }
    } finally {
      await new Promise<void>((resolve) => listener.close(() => resolve()));
    }
  });

  // GitLab #2344. PGSSLMODE=require and no sslmode in the string: before, the collector signed in without TLS, password
  // included. The listener is a server without TLS (`N` to the SSL request) that would ask for the password in the clear;
  // what it received is read from the wire, and the refusal's reason is read from the plans record the run writes.
  it("under PGSSLMODE=require sends a server without TLS nothing but the SSL request, and the plans record says why", async () => {
    const received: Buffer[] = [];
    const listener = createServer((socket) => {
      socket.on("error", () => undefined);
      socket.on("data", (chunk: Buffer) => {
        received.push(Buffer.from(chunk));
        socket.write(chunk.length === 8 && chunk.readUInt32BE(4) === 80877103 ? "N" : Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3]));
      });
    });
    await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
    const { port } = listener.address() as AddressInfo;
    const previous = process.env.PGSSLMODE;
    process.env.PGSSLMODE = "require";
    try {
      const { code, stdout, stderr, outDir } = await scan(
        (contract) => {
          withPlans(contract);
          Object.assign(contract.evidence.plans as object, { database: { host: "127.0.0.1", port, name: "app" } });
        },
        (out) => ["--out", out],
        `postgresql://made_up_role:${MADE_UP_PASSWORD}@127.0.0.1:${port}/app`,
      );

      expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
      const [row] = (JSON.parse(stdout) as Summary).notAssessed;
      expect(row).toMatchObject({ subject: "query plans", reason: expect.stringMatching(/^The plan collector stopped before signing in, so no query plan was collected and no password was sent: the scan's database session must use TLS \(sslmode (require|verify-ca)[^)]*\) and the TLS connection to the server was not completed \(SERVER_HAS_NO_TLS\)\.$/) });
      // The record on disk, which the capacity findings are built from, carries the same reason.
      const plans = readFileSync(join(outDir, "plans.json"), "utf8");
      expect(plans).toContain("The plan collector stopped before signing in");
      expect(plans).toContain("SERVER_HAS_NO_TLS");
      expect(plans).not.toContain(MADE_UP_PASSWORD);
      expect(Buffer.concat(received)).toEqual(Buffer.from([0, 0, 0, 8, 4, 210, 22, 47]));
    } finally {
      if (previous === undefined) delete process.env.PGSSLMODE;
      else process.env.PGSSLMODE = previous;
      await new Promise<void>((resolve) => listener.close(() => resolve()));
    }
  });

  // 288-S2-1. A database endpoint that accepts and then closes before login (a proxy with no healthy
  // backend) made the driver redial without limit: the run never wrote the evidence of the load it had
  // already sent, and kept connecting to the client's database host. Three connections is the limit
  // capacity-postgres.ts holds; the time bound is loose on purpose, it is the open's 30 s deadline.
  it("stops after at most three connections to a database endpoint that accepts and then closes, writes the evidence and exits", async () => {
    let connections = 0;
    const listener = createServer((socket) => {
      connections += 1;
      socket.on("error", () => undefined);
      socket.once("data", () => socket.destroy());
    });
    await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
    const { port } = listener.address() as AddressInfo;
    const started = performance.now();
    try {
      const { code, stdout, stderr, outDir } = await scan(
        (contract) => {
          withPlans(contract);
          Object.assign(contract.evidence.plans as object, { database: { host: "127.0.0.1", port, name: "app" } });
        },
        (out) => ["--out", out],
        `postgresql://made_up_role:${MADE_UP_PASSWORD}@127.0.0.1:${port}/app`,
      );

      expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
      expect(performance.now() - started).toBeLessThan(30_000);
      expect(connections).toBeGreaterThan(0);
      expect(connections).toBeLessThanOrEqual(3);
      expect((JSON.parse(stdout) as Summary).notAssessed).toEqual([{
        subject: "query plans",
        status: "not-assessed",
        reason: "The database could not be reached, so no query plan was collected.",
        provenance: "TRIED: connecting with HARVEY_CAPACITY_DB_URL failed (CONNECT_ATTEMPT_LIMIT).",
        falsifier: `Set HARVEY_CAPACITY_DB_URL to a connection URI for 127.0.0.1:${port}/app, the database the contract names, and rerun.`,
        cause: "not-observed",
      }]);
      expect(readNamesSafe(outDir).sort()).toEqual(["evidence.json", "plans.json", "pool.json", "queries.json", "resources.json", "samples.json"]);
    } finally {
      await new Promise<void>((resolve) => listener.close(() => resolve()));
    }
  });

  // 288-S1-1. The connection string is in scope from the moment the run starts, so a failure Harvey
  // did not write prints its name and code and never its text. The failure here is the writer's
  // mkdir (EEXIST, whose text quotes a path): the output directory is swapped for a file once the
  // load is under way.
  it("prints a name and a code, not the error's text, for a failure after the run started that is not Harvey's own", async () => {
    let swap: ReturnType<typeof setInterval> | undefined;
    const { code, stdout, stderr, fixture } = await scan(() => undefined, (out) => ["--out", out], undefined, (running, outDir) => {
      swap = setInterval(() => {
        if (running.oracle().load.total === 0) return;
        clearInterval(swap);
        rmSync(outDir, { recursive: true });
        writeFileSync(outDir, "");
      }, 1);
    });
    clearInterval(swap);

    expect(fixture.oracle().load.total).toBe(16);
    expect({ code, stdout, stderr }).toEqual({ code: 1, stdout: "", stderr: "capacity scan failed after it started: Error (EEXIST)\n" });
  });

  it("refuses an output directory that already holds something, before any request", async () => {
    // The scratch directory already holds contract.json.
    const run = await scan(() => undefined, (out) => ["--out", dirname(out)]);

    expect(run.code).toBe(2);
    expect(run.stderr).toContain("is not empty");
    expect(run.fixture.oracle()).toEqual(UNTOUCHED);
  });

  it("refuses a contract that is not admitted, creating no output directory and sending nothing", async () => {
    const { code, stderr, fixture, outDir } = await scan((contract) => { contract.authorization.dynamicOptIn = false; }, (out) => ["--out", out]);

    expect(code).toBe(2);
    expect(stderr).toContain("capacity scan refused: CapacityAdmissionError");
    expect(existsSync(outDir)).toBe(false);
    expect(fixture.oracle()).toEqual(UNTOUCHED);
  });
});

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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

/** Starts a fixture, writes its contract (after `adjust`), and runs the CLI with `--contract` plus `args(outDir)`. */
async function scan(adjust: (contract: ReturnType<typeof capacityFixtureContract>) => unknown, args: (outDir: string) => string[], databaseUrl?: string): Promise<Run> {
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
  });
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
    }]);
    expect(fixture.oracle().load).toMatchObject({ total: 16, byPath: { [CAPACITY_FIXTURE_PATHS.fast]: 8, [CAPACITY_FIXTURE_PATHS.orders]: 8 } });
  });

  it("refuses a database other than the one the contract names, without dialing it and without repeating its password", async () => {
    const { code, stdout, stderr, outDir } = await scan(withPlans, (out) => ["--out", out], `postgresql://made_up_role:${MADE_UP_PASSWORD}@db.capacity.invalid:5432/production`);

    expect(code).toBe(0);
    const summary = JSON.parse(stdout) as Summary;
    expect(summary.notAssessed).toMatchObject([{
      subject: "query plans",
      reason: "The plan collector refused the database connection: the connection string names db.capacity.invalid:5432/production, and the contract authorizes 127.0.0.1:54322/postgres.",
    }]);
    for (const text of [stdout, stderr, ...readNamesSafe(outDir).map((name) => readFileSync(join(outDir, name), "utf8"))]) expect(text).not.toContain(MADE_UP_PASSWORD);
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

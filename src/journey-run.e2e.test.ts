// Real-framework directions for M8 Journey Coverage execution (GitLab #1159).
//
// Each case materializes a Harvey-owned Playwright project from src/__fixtures__/journey-run, runs
// the production run-journeys seam in-process (the same `main` the CLI binary calls), and reads the
// artifact it wrote. The child processes are real `npm run … -- --reporter=json` invocations of the
// repository's own playwright 1.61.1; every spec is browser-free except the two that must fail to
// reach a browser or a web server, so no Chromium install is needed. Children are awaited, so the
// worker's event loop stays free (the constraint vitest.config.ts records for the light suite), and
// every case runs under the suite's single central timeout: the child deadline handed to the CLI is
// kept below that budget so a hung fixture is terminated by Harvey, not by vitest.
import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { main } from "./cli/run-journeys.js";
import { readEntriesSafe, readNamesSafe } from "./fs-walk.js";
import { checkoutDrift, checkoutSnapshot } from "./cli/journey-run-checkout-test-support.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { sha256Text, validateJourneyRunArtifactV1, type JourneyRunArtifactV1 } from "./journey-run-schema.js";
import { serializeJourneyInventoryV1 } from "./journey-schema.js";
import { assertCommandExecutionReceipt, verifyCommandExecutionReceiptArtifacts } from "./producer-execution-receipt.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = join(REPO_ROOT, "src", "__fixtures__", "journey-run");
const CLI = join(REPO_ROOT, "src", "cli", "run-journeys.ts");
const CANARY = "fixture-canary-7f3a9c2e-9d41-4c1b";
const PIN_CANARY = "73915824";
const CHILD_DEADLINE_MS = 20_000;
const temporary: string[] = [];

// A case below leaves a folder its owner cannot empty (450-R1-1); every folder is made writable again before removal.
function makeWritable(directory: string): void {
  for (const entry of readEntriesSafe(directory).entries) {
    if (!entry.isDirectory || entry.name === "node_modules") continue;
    chmodSync(entry.path, 0o755);
    makeWritable(entry.path);
  }
}

afterEach(() => {
  for (const dir of temporary.splice(0)) {
    makeWritable(dir);
    rmSync(dir, { recursive: true, force: true });
  }
});

function materialize(fixture: string): string {
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-e2e-${fixture}-`));
  temporary.push(dir);
  cpSync(join(FIXTURES, fixture), dir, { recursive: true });
  const walk = (directory: string): void => {
    for (const entry of readEntriesSafe(directory).entries) {
      if (entry.isDirectory) walk(entry.path);
      else if (entry.name.endsWith(".txt")) renameSync(entry.path, entry.path.slice(0, -4));
    }
  };
  walk(dir);
  symlinkSync(join(REPO_ROOT, "node_modules"), join(dir, "node_modules"), "dir");
  // Workspace members resolve the framework from their own directory, as an installed monorepo would.
  if (existsSync(join(dir, "apps"))) for (const entry of readEntriesSafe(join(dir, "apps")).entries) if (entry.isDirectory) symlinkSync(join(REPO_ROOT, "node_modules"), join(entry.path, "node_modules"), "dir");
  return dir;
}

interface RunOptions { prepare?: (target: string) => void; authorize?: boolean; approvedEnvNames?: string[]; env?: Record<string, string>; repeatEach?: number; timeoutMs?: number }

async function run(fixture: string, options: RunOptions = {}) {
  const target = materialize(fixture);
  options.prepare?.(target);
  const out = mkdtempSync(join(tmpdir(), "harvey-journey-e2e-out-"));
  temporary.push(out);
  const inventory = discoverJourneyInventory(target);
  const inventoryText = serializeJourneyInventoryV1(inventory);
  const inventoryPath = join(out, "journeys.json");
  writeFileSync(inventoryPath, inventoryText);
  const argv = ["node", CLI, "--target", target, "--inventory", inventoryPath, "--out", join(out, "run"), "--timeout-ms", String(options.timeoutMs ?? CHILD_DEADLINE_MS)];
  if (options.authorize !== false) {
    const authorizationPath = join(out, "authorization.json");
    writeFileSync(authorizationPath, JSON.stringify({
      schemaVersion: 1, inventorySha256: sha256Text(inventoryText),
      taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run", source: "Harvey-owned fixture under src/__fixtures__/journey-run", reason: "browser-free or deliberately unprovisioned fixture; loopback only", falsifier: "the fixture declares a non-loopback origin" })),
      admittedOrigins: [], approvedEnvNames: options.approvedEnvNames ?? [],
    }));
    argv.push("--authorization", authorizationPath);
  }
  if (options.repeatEach) argv.push("--repeat-each", String(options.repeatEach));
  const environment: Record<string, string | undefined> = { PATH: process.env.PATH, HOME: process.env.HOME, ...(process.env.PLAYWRIGHT_BROWSERS_PATH ? { PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH } : {}), ...options.env };
  // GitLab #2497: every run is held to leaving the checkout unchanged.
  const before = checkoutSnapshot(target);
  const stderr: string[] = [];
  const original = console.error;
  console.error = (...args: unknown[]) => { stderr.push(args.map(String).join(" ")); };
  try { await main(argv, environment); }
  finally { console.error = original; }
  const artifactPath = join(out, "run", "journey-run.json");
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as JourneyRunArtifactV1;
  expect(validateJourneyRunArtifactV1(artifact, inventory), `artifact for ${fixture} must validate against its inventory`).toEqual([]);
  expect(checkoutDrift(before, target), `the ${fixture} run must leave the checkout unchanged`).toEqual([]);
  return { target, out, inventory, artifact, stderr: stderr.join("\n"), task: artifact.tasks[0]! };
}

function noProcessWasStarted(result: Awaited<ReturnType<typeof run>>): void {
  expect(result.task.execution).toBeNull();
  expect(result.artifact.summary.tasks.executed).toBe(0);
  expect(existsSync(join(result.target, "test-results")), "Playwright never ran, so it wrote no output directory").toBe(false);
  expect(readNamesSafe(join(result.out, "run", "tasks"))).toEqual([]);
}

describe("journey run — real Playwright directions (#1159)", () => {
  it("passing: binds every discovered test, retains a verified receipt, and redacts an approved value from every retained file", async () => {
    const result = await run("passing", { approvedEnvNames: ["HARVEY_FIXTURE_PIN", "HARVEY_FIXTURE_TOKEN"], env: { HARVEY_FIXTURE_TOKEN: CANARY, HARVEY_FIXTURE_PIN: PIN_CANARY } });
    expect(result.task).toMatchObject({ status: "planned", admission: { decision: "admitted" }, health: "passing", argv: ["npm", "run", "test:e2e", "--", "--reporter=json", "--output=<task-output-dir>"] });
    expect(result.task.execution).toMatchObject({ state: "exited", exitCode: 0, report: { status: "parsed" }, classification: { evidence: "machine-report" } });
    expect(result.artifact.summary.tests).toMatchObject({ passing: 2 });
    expect(result.artifact.conservation).toMatchObject({ ok: true, tests: { inventory: 2, rows: 2, bound: 2 } });
    assertCommandExecutionReceipt(result.task.execution!.receipt);
    verifyCommandExecutionReceiptArtifacts(result.task.execution!.receipt);
    expect(result.task.execution!.receipt.artifacts.map((artifact) => artifact.role).sort()).toEqual(["report", "stderr", "stdout"]);
    const taskDir = join(result.out, "run", "tasks", readNamesSafe(join(result.out, "run", "tasks"))[0]!);
    const retained = [readFileSync(join(result.out, "run", "journey-run.json"), "utf8"), readFileSync(join(taskDir, "report.json"), "utf8"), readFileSync(join(taskDir, "stdout.log"), "utf8"), readFileSync(join(taskDir, "stderr.log"), "utf8")];
    expect(readFileSync(join(taskDir, "report.json"), "utf8")).toContain("fixture token: [REDACTED]");
    // The fixture config's metadata puts the approved values into the report as a key and a number (GitLab #1732).
    expect(JSON.parse(readFileSync(join(taskDir, "report.json"), "utf8")).config.metadata).toMatchObject({ "tenant-[REDACTED]": true, pin: "[REDACTED]" });
    for (const text of retained) { expect(text).not.toContain(CANARY); expect(text).not.toContain(PIN_CANARY); }
    expect(result.artifact.environment.approvedNames).toEqual(["HARVEY_FIXTURE_PIN", "HARVEY_FIXTURE_TOKEN"]);
  });

  it("failing: distinguishes the failing test from the passing one and keeps the framework's error text", async () => {
    const result = await run("failing");
    expect(result.task.health).toBe("failing");
    expect(result.task.execution).toMatchObject({ exitCode: 1, report: { status: "parsed" } });
    expect(result.artifact.summary.tests).toMatchObject({ passing: 1, failing: 1 });
    const failing = result.artifact.tests.find((row) => row.health === "failing")!;
    expect(failing.evidence).toMatchObject({ denominator: 1, failed: 1, mechanism: "single-run" });
    expect(failing.diagnostics[0]).toMatch(/^Error: expect\(received\)\.toBe\(expected\)/);
    expect(failing.diagnostics.join("\n")).not.toContain(String.fromCharCode(0x1b));
    expect(result.task.execution!.artifacts.files.some((file) => file.path.endsWith("error-context.md") && file.copied)).toBe(true);
    // GitLab #2497: Playwright wrote its output to Harvey's task folder, which keeps only the redacted copies.
    const taskDir = join(result.out, "run", "tasks", readNamesSafe(join(result.out, "run", "tasks"))[0]!);
    expect(result.task.execution!.artifacts.outputDirs).toEqual([join(taskDir, "test-results")]);
    expect(result.task.execution!.artifacts.files.every((file) => file.path.startsWith("artifacts/test-results/"))).toBe(true);
    expect(existsSync(join(taskDir, "test-results")), "the raw output folder is removed once its redacted copies are made").toBe(false);
  });

  it("flaky: --repeat-each 2 yields a flaky verdict with a two-run denominator and the repeat-each mechanism", async () => {
    const result = await run("flaky", { repeatEach: 2 });
    expect(result.task.argv).toEqual(["npm", "run", "test:e2e", "--", "--reporter=json", "--output=<task-output-dir>", "--repeat-each", "2"]);
    expect(result.task.repetition).toEqual({ requested: 2, mechanism: "repeat-each", applied: 2 });
    expect(result.task.health).toBe("flaky");
    expect(result.artifact.tests[0]).toMatchObject({ health: "flaky", evidence: { denominator: 2, passed: 1, failed: 1, mechanism: "repeat-each" } });
    expect(result.artifact.summary.suites.flaky).toBe(1);
  });

  it("timeout: Harvey's deadline terminates the process group, reports timed-out (not failing) and leaves no orphan", async () => {
    const result = await run("timeout", { timeoutMs: 3_000 });
    expect(result.task.health).toBe("timed-out");
    expect(result.task.healthReason).toMatchObject({ reasonCode: "run-timed-out", reason: expect.stringContaining("3000 ms") });
    expect(result.task.execution).toMatchObject({ state: "timed-out", exitCode: null, report: { status: "absent" }, termination: { reason: "deadline" } });
    expect(result.task.execution!.termination.attempts[0]).toMatchObject({ signal: "SIGTERM", status: "signalled" });
    expect(result.task.execution!.durationMs).toBeGreaterThanOrEqual(3_000);
    expect(result.task.execution!.receipt.outcome).toMatchObject({ state: "timed-out", errorCode: "ETIMEDOUT" });
    expect(result.artifact.summary.tests["timed-out"]).toBe(1);
    const probe = spawnSync("pgrep", ["-V"], { encoding: "utf8" });
    if (probe.error) console.warn("pgrep unavailable; orphan check skipped on this host");
    else expect(spawnSync("pgrep", ["-f", basename(result.target)], { encoding: "utf8" }).status, "no process from the terminated group survives").toBe(1);
  });

  it("missing-browser: a browser launch failure is present-unrun missing-browser, never a failing test", async () => {
    const result = await run("missing-browser");
    expect(result.task.health).toBe("present-unrun");
    expect(result.task.healthReason).toMatchObject({ reasonCode: "missing-browser" });
    expect(result.artifact.tests[0]).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-browser" }, diagnostics: [expect.stringContaining("browserType.launch")] });
    expect(result.artifact.projects[0]).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-browser" } });
    expect(result.artifact.summary.tests.failing).toBe(0);
  });

  it("missing-service: a web server that cannot start is present-unrun missing-service with zero executed tests", async () => {
    const result = await run("missing-service");
    expect(result.task.health).toBe("present-unrun");
    expect(result.task.healthReason).toMatchObject({ reasonCode: "missing-service", reason: expect.stringContaining("config.webServer") });
    expect(result.task.execution!.classification.matched).toEqual(["Process from config\\.webServer was not able to start"]);
    expect(result.task.origins.every((origin) => origin.classification === "loopback" && origin.decision === "admitted")).toBe(true);
    expect(result.artifact.tests[0]).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-service" }, evidence: { denominator: 0 } });
  });

  it("unresponsive-service: a web server that starts but never answers is present-unrun missing-service, not a framework crash (#1434 6b)", async () => {
    const result = await run("unresponsive-service");
    expect(result.task.execution!.state).toBe("exited");
    expect(result.task.execution!.exitCode).not.toBe(0);
    expect(result.task.health).toBe("present-unrun");
    expect(result.task.healthReason).toMatchObject({ reasonCode: "missing-service", reason: expect.stringContaining("config.webServer") });
    expect(result.task.execution!.classification.matched).toEqual(["Timed out waiting \\d+ms from config\\.webServer"]);
    expect(result.artifact.tests[0]).toMatchObject({ health: "present-unrun", reason: { reasonCode: "missing-service" }, evidence: { denominator: 0 } });
  });

  it("unauthorized-target: a production-class base URL is refused before the first request", async () => {
    const result = await run("unauthorized-target");
    expect(result.task.admission).toMatchObject({ decision: "refused", reasonCode: "origin-production-class" });
    expect(result.task.origins).toEqual([expect.objectContaining({ origin: "https://app.example.com", classification: "public", decision: "refused" })]);
    expect(result.task.health).toBe("not-assessed");
    noProcessWasStarted(result);
  });

  it("truncated-artifact: a damaged report is not-assessed report-unreadable even though the command exited 0", async () => {
    const result = await run("truncated-artifact");
    expect(result.task.execution).toMatchObject({ state: "exited", exitCode: 0, report: { status: "unreadable", problem: expect.stringContaining("not valid JSON") } });
    expect(result.task.health).toBe("not-assessed");
    expect(result.task.healthReason).toMatchObject({ reasonCode: "report-unreadable" });
    expect(result.artifact.summary.tests).toMatchObject({ "not-assessed": 2, passing: 0 });
  });

  it("multi-project: binds each discovered project separately and sums the suite denominator", async () => {
    const result = await run("multi-project");
    expect(result.artifact.projects).toHaveLength(2);
    expect(result.artifact.projects.every((row) => row.health === "passing" && row.evidence.denominator === 2)).toBe(true);
    expect(result.artifact.suites[0]!.evidence).toMatchObject({ denominator: 4, passed: 4 });
    expect(result.artifact.tests.every((row) => row.evidence.denominator === 2)).toBe(true);
  });

  it("no-declared-command: records the invented default and rejects it without spawning", async () => {
    const result = await run("no-declared-command");
    expect(result.task).toMatchObject({ status: "rejected", rejection: { reasonCode: "no-declared-command", inventedDefault: { bin: "npx", args: ["playwright", "test"] } }, health: "not-assessed" });
    noProcessWasStarted(result);
  });

  it("plan-only: without an authorization every row is not-assessed authority-missing and the grant digest is printed", async () => {
    const result = await run("passing", { authorize: false });
    expect(result.artifact.authorization).toMatchObject({ status: "absent" });
    expect(result.task.admission).toMatchObject({ decision: "refused", reasonCode: "authority-missing" });
    expect(result.artifact.tests.every((row) => row.health === "not-assessed" && row.reason?.reasonCode === "authority-missing")).toBe(true);
    expect(result.stderr).toContain(`Inventory sha256 for the grant: ${result.artifact.inventory.sha256}`);
    noProcessWasStarted(result);
  });
  it('sibling isolation: a crash in the FIRST task does not cancel the later task, which still gets its own verdict', async () => {
    const result = await run('sibling-isolation');
    expect(result.inventory.suites).toHaveLength(2);
    expect(result.artifact.tasks.map((task) => task.cwd), 'the crashing task runs first: a break after its catch would drop the sibling').toEqual(['apps/broken-report', 'apps/zz-healthy']);
    expect(result.artifact.tasks).toHaveLength(2);
    expect(result.artifact.summary.tasks).toMatchObject({ planned: 2, admitted: 2, refused: 0 });
    const crashed = result.artifact.tasks.find((task) => task.health === 'crashed')!;
    const healthy = result.artifact.tasks.find((task) => task.health === 'passing')!;
    expect(crashed).toMatchObject({ cwd: 'apps/broken-report', execution: null, healthReason: { reasonCode: 'runner-error', reason: expect.stringContaining('EISDIR') } });
    expect(healthy).toMatchObject({ cwd: 'apps/zz-healthy', execution: { state: 'exited', exitCode: 0, report: { status: 'parsed' } } });
    expect(result.artifact.summary.suites).toMatchObject({ passing: 1, crashed: 1 });
    expect(result.artifact.summary.tests).toMatchObject({ passing: 1, crashed: 1 });
    expect(result.artifact.conservation).toMatchObject({ ok: true, suites: { inventory: 2, rows: 2 }, tests: { inventory: 2, rows: 2, bound: 1 } });
  });

  // 450-R1-1: Harvey removes Playwright's raw output folder after each task. A suite can leave a folder there its owner
  // cannot empty (read-only), which makes the removal fail; that is recorded on the task, and the run still writes every
  // task's verdict. The locking spec goes into one workspace or the other, so the task that cannot be cleaned up runs
  // first in one case and second in the other (task order follows a hash of the task identity: beta's task runs first,
  // asserted below, so renaming a workspace can swap the two cases). Root removes a read-only folder's entries anyway, so the case needs a
  // user without that privilege (as the repository's other permission cases do).
  it.skipIf(process.getuid?.() === 0).each([["beta", 0], ["alpha", 1]] as const)("a raw output folder Harvey cannot remove is recorded on its task, and every verdict is still written: locked in %s, the task at position %i (450-R1-1)", async (app, position) => {
    const lockingSpec = [
      "import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';",
      "import { join } from 'node:path';",
      "import { test, expect } from 'playwright/test';",
      "",
      "test('passes and leaves a folder its owner cannot empty', () => {",
      "  const locked = join(test.info().outputDir, 'locked');",
      "  mkdirSync(locked, { recursive: true });",
      "  writeFileSync(join(locked, 'kept.txt'), 'raw output');",
      "  chmodSync(locked, 0o555);",
      "  expect(1 + 1).toBe(2);",
      "});",
      "",
    ].join("\n");
    {
      const result = await run("raw-output-left", { prepare: (target) => writeFileSync(join(target, "apps", app, "e2e", "passing.spec.ts"), lockingSpec) });
      const tasks = result.artifact.tasks;
      expect(tasks.map((task) => task.cwd).sort()).toEqual(["apps/alpha", "apps/beta"]);
      expect(tasks.every((task) => task.health === "passing" && task.execution?.report.status === "parsed"), "both tasks keep their verdict").toBe(true);
      const left = tasks.filter((task) => task.rawOutputLeft !== undefined);
      expect(left.map((task) => task.cwd)).toEqual([`apps/${app}`]);
      expect(left[0]!.rawOutputLeft!.reason).toMatch(/could not remove the framework's raw output folder \(E[A-Z]+\).*may hold unredacted test output/);
      expect(readNamesSafe(left[0]!.rawOutputLeft!.path).length, "the folder named is the one left behind, not empty").toBeGreaterThan(0);
      expect(result.stderr).toContain(`journey task ${left[0]!.id}: Harvey could not remove`);
      expect(tasks.map((task) => task.cwd), "beta's task runs first").toEqual(["apps/beta", "apps/alpha"]);
      expect(tasks.indexOf(left[0]!)).toBe(position);
    }
  });
});

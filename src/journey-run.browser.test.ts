// Browser-backed directions for M8 Journey Coverage execution (GitLab #1434, remainder of #1159).
//
// The light suite's src/journey-run.e2e.test.ts keeps every fixture browser-free so it needs no
// Chromium. These cases launch a REAL Chromium (Playwright's, and Vitest Browser's playwright
// provider), so they run in `pnpm test:journey-browser` (tools/journey-browser.vitest.config.ts),
// the CI browser step beside test:site-forms, after `pnpm exec playwright install chromium`. They are
// not in the heavy:cli shard registry because that registry demands a hosted weight observation per
// workload. A missing browser fails these cases loudly; it is never a skip, because a skipped
// browser test would make the directions unobserved.
import { copyFileSync, cpSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { readEntriesSafe, readNamesSafe } from "./fs-walk.js";
import { checkoutDrift, checkoutSnapshot } from "./cli/journey-run-checkout-test-support.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { executeJourneyRun } from "./journey-run.js";
import { parseJourneyRunAuthorizationV1, sha256Text, validateJourneyRunArtifactV1 } from "./journey-run-schema.js";
import { serializeJourneyInventoryV2 } from "./journey-schema.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = join(REPO_ROOT, "src", "__fixtures__", "journey-run");
const CHILD_DEADLINE_MS = 60_000;
const temporary: string[] = [];

afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function materialize(fixture: string): string {
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-browser-${fixture}-`));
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
  return dir;
}

interface BrowserRunOptions { shuffleSeed?: number; artifactBudgets?: { bytes?: number; files?: number }; env?: Record<string, string>; prepare?: (target: string) => void }

async function runFixture(fixture: string, options: BrowserRunOptions = {}) {
  const target = materialize(fixture);
  options.prepare?.(target);
  const out = mkdtempSync(join(tmpdir(), "harvey-journey-browser-out-"));
  temporary.push(out);
  const inventory = discoverJourneyInventory(target);
  const inventoryText = serializeJourneyInventoryV2(inventory);
  const authorization = parseJourneyRunAuthorizationV1({
    schemaVersion: 1, inventorySha256: sha256Text(inventoryText),
    taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run", source: "Harvey-owned fixture under src/__fixtures__/journey-run", reason: "loopback-only fixture; no network origin is contacted", falsifier: "the fixture declares a non-loopback origin" })),
    admittedOrigins: [], approvedEnvNames: [],
  });
  if (!authorization.ok) throw new Error(`fixture authorization is invalid: ${authorization.problems.join("; ")}`);
  const environment = { PATH: process.env.PATH, HOME: process.env.HOME, ...(process.env.PLAYWRIGHT_BROWSERS_PATH ? { PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH } : {}), ...options.env };
  // GitLab #2497: every run is held to leaving the checkout unchanged (Vitest's failure screenshots, Playwright's output folder).
  const before = checkoutSnapshot(target);
  const result = await executeJourneyRun({
    inventory, inventoryText, root: target, outDir: join(out, "run"),
    authorization: { status: "bound", value: authorization.authorization, sha256: sha256Text(inventoryText) },
    environment, repeatEach: 1, timeoutMs: CHILD_DEADLINE_MS,
    ...(options.shuffleSeed !== undefined ? { shuffleSeed: options.shuffleSeed } : {}),
    ...(options.artifactBudgets ? { artifactBudgets: options.artifactBudgets } : {}),
  });
  expect(validateJourneyRunArtifactV1(result.artifact, inventory), `artifact for ${fixture} must validate against its inventory`).toEqual([]);
  expect(checkoutDrift(before, target), `the ${fixture} run must leave the checkout unchanged`).toEqual([]);
  return { target, out: join(out, "run"), inventory, artifact: result.artifact, task: result.artifact.tasks[0]! };
}

const digest = (path: string): string => createHash("sha256").update(readFileSync(path)).digest("hex");

describe("journey run — Vitest Browser against a real Chromium (#1434 5a, 5b)", () => {
  it("5a: binds per-test passing, failing and flaky verdicts from the Vitest JSON report, with no report-parser-unavailable row", async () => {
    const result = await runFixture("vitest-browser");
    expect(result.inventory.suites.map((suite) => suite.adapterId)).toEqual(["vitest-browser"]);
    expect(result.task.report).toEqual({ kind: "vitest-json", parser: "implemented" });
    expect(result.task.execution).toMatchObject({ state: "exited", exitCode: 1, report: { status: "parsed" }, classification: { evidence: "machine-report" } });
    expect(result.artifact.summary.tests).toMatchObject({ passing: 2, failing: 1, flaky: 1, "not-assessed": 0 });
    const byTitle = new Map(result.inventory.tests.map((test) => [test.titlePath.join(" > "), result.artifact.tests.find((row) => row.id === test.id)!]));
    expect(byTitle.get("checkout > renders the page body")).toMatchObject({ health: "passing", evidence: { denominator: 1, passed: 1 } });
    expect(byTitle.get("checkout > rejects an expired coupon")).toMatchObject({ health: "failing", evidence: { denominator: 3, failed: 3, mechanism: "retries" } });
    expect(byTitle.get("checkout > rejects an expired coupon")!.diagnostics[0]).toContain("expected 2 to be 3");
    expect(byTitle.get("checkout > recovers on retry")).toMatchObject({ health: "flaky", evidence: { denominator: 2, passed: 1, failed: 1, mechanism: "retries" } });
    expect(result.artifact.tests.some((row) => row.reason?.reasonCode === "report-parser-unavailable")).toBe(false);
    expect(result.artifact.projects.map((row) => row.health)).toEqual(["failing"]);
    expect(result.artifact.conservation).toMatchObject({ ok: true, tests: { inventory: 4, rows: 4, bound: 4 } });
    const taskDir = join(result.out, "tasks", readNamesSafe(join(result.out, "tasks"))[0]!);
    expect(readFileSync(join(taskDir, "stdout.log"), "utf8"), "the retained stdout keeps Vitest's human-readable summary beside the JSON report").toMatch(/Test Files\s+1 failed/);
  });

  it("5b: a --shuffle-seed run records sequence-shuffle with its seed and the order the run actually used, and the order follows the seed", async () => {
    const first = await runFixture("vitest-browser", { shuffleSeed: 7 });
    expect(first.task.shuffle).toEqual({ requested: true, mechanism: "sequence-shuffle", seed: 7 });
    expect(first.task.argv.slice(-4)).toEqual(["--reporter=verbose", "--sequence.shuffle", "--sequence.seed", "7"]);
    const order = first.task.execution!.order;
    expect(order, "the shuffled run must record the order it used").toBeDefined();
    expect(order!.source).toBe("verbose-reporter-stdout");
    expect([...order!.tests].sort()).toEqual(first.inventory.tests.map((test) => `${test.location.path}::${test.titlePath.join(" > ")}`).sort());
    const again = await runFixture("vitest-browser", { shuffleSeed: 7 });
    expect(again.task.execution!.order!.tests, "the same seed reproduces the same order").toEqual(order!.tests);
    const other = await runFixture("vitest-browser", { shuffleSeed: 11 });
    expect(other.task.execution!.order!.tests, "a different seed changes the order").not.toEqual(order!.tests);
    const unshuffled = await runFixture("vitest-browser");
    expect(unshuffled.task.shuffle).toEqual({ requested: false, mechanism: "not-requested" });
    expect(unshuffled.task.execution!.order, "no shuffle was requested, so no order claim is made").toBeUndefined();
  });

  // GitLab #1918: the framework reports one result per generated title, and each belongs to the one
  // inventory row of the call that generated it. The spec holds a loop, `it.each`, `test.each` with
  // `$key` placeholders, a tagged table under `test.concurrent`, `it.skipIf` and `describe.each`.
  it("binds every title a real run generates from a loop and from table calls to its source call, and leaves none report-only", async () => {
    const spec = "e2e/parametrised.browser.test.ts";
    const result = await runFixture("vitest-browser", { prepare: (target) => copyFileSync(join(REPO_ROOT, "src", "__fixtures__", "journey-parametrised", "vitest-browser.browser.test.ts.txt"), join(target, spec)) });
    expect(result.task.execution).toMatchObject({ state: "exited", report: { status: "parsed" } });
    const rows = result.inventory.tests.filter((test) => test.location.path === spec).map((test) => ({ test, row: result.artifact.tests.find((entry) => entry.id === test.id)! }));
    expect(Object.fromEntries(rows.map(({ test, row }) => [test.titlePath.join(" > "), row.generatedCases?.map((entry) => entry.titlePath.join(" > ")) ?? "literal"]))).toEqual({
      "checkout > literal title": "literal", "checkout > runs under a condition": "literal",
      "checkout > adds ${n}": ["checkout > adds 1", "checkout > adds 2"],
      "checkout > doubles %i": ["checkout > doubles 1", "checkout > doubles 2"],
      "checkout > row $a sums to $sum": ["checkout > row 1 sums to 2", "checkout > row 2 sums to 4"],
      "checkout > tagged $a then $b": ["checkout > tagged 1 then 2", "checkout > tagged 3 then 4"],
      "as %s > opens the dashboard": ["as guest > opens the dashboard", "as owner > opens the dashboard"],
    });
    for (const { test, row } of rows) expect(row, test.titlePath.join(" > ")).toMatchObject({ health: "passing", reason: null, evidence: { denominator: test.parametrised ? 2 : 1 } });
    expect(result.artifact.reportOnlyTests).toEqual([]);
    expect(result.artifact.conservation).toMatchObject({ ok: true, tests: { inventory: 11, rows: 11, bound: 11, notObserved: 0, reportOnly: 0 } });
  });

  it("a missing browser is present-unrun missing-browser, never a pass: the report lists the file with zero assertions", async () => {
    const result = await runFixture("vitest-browser", { env: { PLAYWRIGHT_BROWSERS_PATH: join(tmpdir(), "harvey-no-browsers-here") } });
    expect(result.task.health).toBe("present-unrun");
    expect(result.task.healthReason).toMatchObject({ reasonCode: "missing-browser" });
    expect(result.artifact.summary.tests).toMatchObject({ "present-unrun": 4, passing: 0 });
  });
});

describe("journey run — Playwright browser artifacts (#1434 6a)", () => {
  it("copies the real trace, screenshot and video into tasks/<n>/artifacts with digests of the retained bytes", async () => {
    const result = await runFixture("browser-artifacts");
    expect(result.task.health).toBe("passing");
    const artifacts = result.task.execution!.artifacts;
    const names = artifacts.files.map((file) => file.path.split("/").pop());
    expect(names).toEqual(expect.arrayContaining(["trace.zip", "test-finished-1.png", "video.webm"]));
    expect(artifacts.truncated).toBe(false);
    const taskDir = join(result.out, "tasks", readEntriesSafe(join(result.out, "tasks")).entries[0]!.name);
    for (const file of artifacts.files) {
      expect(file.copied, `${file.path} must be copied under the default budget`).toBe(true);
      expect(file.path.startsWith("artifacts/")).toBe(true);
      expect(existsSync(join(taskDir, file.path))).toBe(true);
      expect(file.sha256, `${file.path} digest is of the retained copy`).toBe(digest(join(taskDir, file.path)));
      expect(file.bytes).toBeGreaterThan(0);
    }
    expect(artifacts.files.find((file) => file.path.endsWith("trace.zip"))!.bytes).toBeGreaterThan(1_000);
  });

  it("byte budget: a budget the trace exceeds leaves it listed with its digest but not copied, and marks the set truncated", async () => {
    // MEASURED 2026-11-04 (playwright 1.64.1, chromium headless shell): the screenshot is ~8 KB, the
    // trace ~16 KB and the video ~4 KB, so a 12 000 byte budget admits the screenshot and refuses the trace.
    const budget = 12_000;
    const limited = await runFixture("browser-artifacts", { artifactBudgets: { bytes: budget } });
    const artifacts = limited.task.execution!.artifacts;
    expect(limited.artifact.limits.artifactByteBudget).toBe(budget);
    expect(artifacts.truncated).toBe(true);
    expect(artifacts.totalBytes).toBeLessThanOrEqual(budget);
    const trace = artifacts.files.find((file) => file.path.endsWith("trace.zip"))!;
    expect(trace.copied, "the trace alone exceeds the remaining budget").toBe(false);
    expect(trace.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(trace.bytes).toBeGreaterThan(budget - 9_000);
    expect(artifacts.files.some((file) => file.copied), "files that fit are still copied").toBe(true);
  });

  it("file budget: a one-file budget stops collection after one file and says so", async () => {
    const limited = await runFixture("browser-artifacts", { artifactBudgets: { files: 1 } });
    const artifacts = limited.task.execution!.artifacts;
    expect(artifacts.files).toHaveLength(1);
    expect(artifacts.truncated).toBe(true);
    expect(limited.artifact.limits.artifactFileBudget).toBe(1);
  });
});

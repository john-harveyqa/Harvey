// Real-framework directions for M8 Journey Coverage execution: Cypress and WebdriverIO per-test
// report binding (GitLab #1727, remainder of #1434 criterion 5a).
//
// These cases run the REAL frameworks. Cypress drives its Electron binary and WebdriverIO drives a
// Chrome for Testing that it downloads, so neither belongs in the light suite or in
// test:journey-browser (whose CI gate installs only Playwright's Chromium). They run in
// `pnpm test:journey-runners` (tools/journey-runners.vitest.config.ts). The fixtures declare their own
// dependencies, so the first run installs them from each fixture's package-lock.json into a cache
// directory keyed by that lock's hash and, for Cypress, fetches its binary into the Cypress cache; a
// missing network fails these cases loudly, never a skip, because a skipped framework would make the
// bound-row directions unobserved. The light-suite src/journey-run.e2e.test.ts drives the same
// seam with stand-in framework binaries that need none of this.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { readEntriesSafe } from "./fs-walk.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { executeJourneyRun } from "./journey-run.js";
import { parseJourneyRunAuthorizationV1, sha256Text, validateJourneyRunArtifactV1, type JourneyRunArtifactV1 } from "./journey-run-schema.js";
import { serializeJourneyInventoryV2 } from "./journey-schema.js";
import { throwawayInstallHome } from "./own-install.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES = join(REPO_ROOT, "src", "__fixtures__", "journey-run");
// Under HOME, not tmpdir(): the hosted job points HOME at a cached directory, and the frameworks inherit it
// for their own caches (Cypress binary, npm), so every download lives in one place (GitLab #1867).
const SHARED = join(process.env.HOME ?? tmpdir(), ".cache", "harvey-journey-runners");
const CHILD_DEADLINE_MS = 120_000;
const INSTALL_DEADLINE_MS = 540_000;
const temporary: string[] = [];

afterEach(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function run(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: process.env.HOME }): void {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", timeout: INSTALL_DEADLINE_MS, env });
  if (result.status !== 0) throw new Error(`${command} ${args.join(" ")} exited ${result.status}: ${(result.stderr || result.stdout || String(result.error)).slice(-600)}`);
}

/** node_modules installed from the fixture's own lock; reused while the lock bytes are unchanged. */
function installedModules(fixture: string): string {
  const lock = readFileSync(join(FIXTURES, fixture, "package-lock.json"));
  const dir = join(SHARED, `${fixture}-${createHash("sha256").update(lock).digest("hex").slice(0, 16)}`);
  if (!existsSync(join(dir, "node_modules", ".package-lock.json"))) {
    mkdirSync(dir, { recursive: true });
    cpSync(join(FIXTURES, fixture, "package.json"), join(dir, "package.json"));
    cpSync(join(FIXTURES, fixture, "package-lock.json"), join(dir, "package-lock.json"));
    // GitLab #2805: scripts off and a throwaway HOME (src/own-install.ts); npm's download cache is kept beside the
    // installed fixtures, in a directory this file owns. No fixture needs an install script to have run: Cypress's
    // only fetches its binary, which runFixture does in a named step; WebdriverIO fetches its Chrome itself when a run
    // starts (into `.browser-cache`), and the driver packages of browsers these fixtures do not use (edgedriver,
    // geckodriver) are left without their downloads; esbuild and fsevents ship their binary as a package.
    const install = throwawayInstallHome({ cache: join(SHARED, "npm-cache") });
    try {
      run("npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"], dir, install.env);
    } finally {
      install.remove();
    }
  }
  return join(dir, "node_modules");
}

function materialize(fixture: string): string {
  const modules = installedModules(fixture);
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-runners-${fixture}-`));
  temporary.push(dir);
  cpSync(join(FIXTURES, fixture), dir, { recursive: true });
  const walk = (directory: string): void => {
    for (const entry of readEntriesSafe(directory).entries) {
      if (entry.isDirectory) walk(entry.path);
      else if (entry.name.endsWith(".txt")) renameSync(entry.path, entry.path.slice(0, -4));
    }
  };
  walk(dir);
  symlinkSync(modules, join(dir, "node_modules"), "dir");
  // WebdriverIO downloads its Chrome for Testing into `cacheDir`; the run's TMPDIR is per task, so a shared directory keeps it to one download.
  mkdirSync(join(SHARED, "browser-cache"), { recursive: true });
  symlinkSync(join(SHARED, "browser-cache"), join(dir, ".browser-cache"), "dir");
  return dir;
}

async function runFixture(fixture: string) {
  const target = materialize(fixture);
  // GitLab #2805: the one download an install script would have done, as a named step: Cypress's own CLI fetches the
  // Cypress binary. HOME is the real one here, and the reason is this: the binary goes into Cypress's cache under HOME,
  // which is where the run below (handed the same HOME) looks for it and what the hosted job keeps between runs.
  if (fixture === "cypress") run(join(target, "node_modules", ".bin", "cypress"), ["install"], target);
  // A short prefix on purpose: each task's TMPDIR is <out>/run/tasks/<id>/tmp, and on Linux Chrome fails to
  // start a session ("Chrome instance exited") once that path passes about 60 characters, because it puts
  // unix sockets under it (MEASURED 2026-11-10 on bookworm aarch64: 60 characters passed, 67 failed).
  const out = mkdtempSync(join(tmpdir(), "hjr-out-"));
  temporary.push(out);
  const inventory = discoverJourneyInventory(target);
  const inventoryText = serializeJourneyInventoryV2(inventory);
  const authorization = parseJourneyRunAuthorizationV1({
    schemaVersion: 1, inventorySha256: sha256Text(inventoryText),
    taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run", source: "Harvey-owned fixture under src/__fixtures__/journey-run", reason: "loopback-only fixture; no network origin is contacted", falsifier: "the fixture declares a non-loopback origin" })),
    admittedOrigins: [], approvedEnvNames: [],
  });
  if (!authorization.ok) throw new Error(`fixture authorization is invalid: ${authorization.problems.join("; ")}`);
  const result = await executeJourneyRun({
    inventory, inventoryText, root: target, outDir: join(out, "run"),
    authorization: { status: "bound", value: authorization.authorization, sha256: sha256Text(inventoryText) },
    environment: { PATH: process.env.PATH, HOME: process.env.HOME }, repeatEach: 1, timeoutMs: CHILD_DEADLINE_MS,
  });
  expect(validateJourneyRunArtifactV1(result.artifact, inventory), `artifact for ${fixture} must validate against its inventory`).toEqual([]);
  // The artifact on disk is the delivered document; read it back rather than trusting the in-memory copy.
  const delivered = JSON.parse(readFileSync(result.artifactPath, "utf8")) as JourneyRunArtifactV1;
  expect(delivered).toEqual(JSON.parse(JSON.stringify(result.artifact)));
  return { target, out: join(out, "run"), inventory, artifact: delivered, task: delivered.tasks[0]! };
}

describe("journey run — real frameworks bind per-test rows through Harvey's own reporter (#1727, #1434 5a)", () => {
  const cases = [
    { fixture: "cypress", adapterId: "cypress", kind: "cypress-harvey-reporter", spec: "cypress/e2e/checkout.cy.js", title: ["checkout"] },
    { fixture: "webdriverio", adapterId: "webdriverio", kind: "webdriverio-harvey-reporter", spec: "e2e/checkout.e2e.js", title: ["checkout"] },
  ] as const;

  it.each(cases)("$adapterId: passing, failing, flaky and skipped tests each land on their own inventory row, with no report-parser-unavailable row", async ({ fixture, adapterId, kind, spec, title }) => {
    const result = await runFixture(fixture);
    expect(result.inventory.suites.map((suite) => suite.adapterId)).toEqual([adapterId]);
    expect(result.task.report).toMatchObject({ kind, parser: "implemented", envName: "HARVEY_JOURNEY_REPORT_PATH" });
    expect(result.task.execution).toMatchObject({ state: "exited", exitCode: 1, report: { status: "parsed" }, classification: { evidence: "machine-report" } });
    const rowFor = (...path: string[]) => {
      const test = result.inventory.tests.find((candidate) => candidate.titlePath.join(" > ") === path.join(" > "))!;
      expect(test, `${path.join(" > ")} is in the inventory`).toBeDefined();
      return result.artifact.tests.find((row) => row.id === test.id)!;
    };
    expect(rowFor(...title, "renders the cart total")).toMatchObject({ health: "passing", evidence: { denominator: 1, passed: 1 } });
    expect(rowFor(...title, "rejects an expired coupon")).toMatchObject({ health: "failing", evidence: { denominator: 3, failed: 3, mechanism: "retries" } });
    expect(rowFor(...title, "rejects an expired coupon").diagnostics[0]).toMatch(/2 (!==|to equal) 3|expected 2 to equal 3/);
    expect(rowFor(...title, "recovers on retry")).toMatchObject({ health: "flaky", evidence: { denominator: 2, passed: 1, failed: 1, mechanism: "retries" } });
    expect(rowFor(...title, "is skipped by the suite")).toMatchObject({ health: "present-unrun", reason: { reasonCode: "skipped" }, evidence: { denominator: 1, skipped: 1 } });
    expect(rowFor("account", "profile", "shows the name")).toMatchObject({ health: "passing", evidence: { denominator: 1, passed: 1 } });
    expect(result.inventory.tests.some((test) => test.location.path === spec), `${spec} is the discovered spec path the report rows bind to`).toBe(true);
    expect(result.artifact.tests.some((row) => row.reason?.reasonCode === "report-parser-unavailable")).toBe(false);
    expect(result.artifact.summary.tests["not-assessed"]).toBe(0);
    expect(result.artifact.conservation).toMatchObject({ ok: true });
    expect(result.artifact.conservation.tests.bound).toBe(result.artifact.summary.tests.passing + result.artifact.summary.tests.failing + result.artifact.summary.tests.flaky);
    expect(result.artifact.conservation.tests.reportOnly, "every reported test matched a discovered one").toBe(0);
  });
});

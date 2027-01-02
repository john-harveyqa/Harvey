// M8 Journey Coverage grading (GitLab #1160): the converter and its controls, the tier verdict and
// its effect on the real M8 probe, and the delivery seam from the probe to the rendered report.
//
// Every artifact here starts from the production seams: real discovery over a Harvey-owned fixture
// and the real runner in its plan-only mode, which starts no target process. `withVerdicts` then
// rewrites named test rows to an executed state and recomputes the artifact's own arithmetic, so a
// status mapping can be driven row by row; journey-grade.e2e.test.ts covers the same path from a
// run that executed.
import { execFileSync } from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { journeyCoverageSection, reconcileJourneyCoverageHtml } from "../report-template/sections.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { detectM8VacuousAssertionFindings, M8_VACUOUS_ASSERTION_PATH_SCOPE_CLASSES } from "./detectors/m8-vacuous-assertion.js";
import { detectTestIntentFindings, TEST_INTENT_PATH_SCOPE_CLASSES } from "./detectors/test-intent.js";
import { VITEST_INTENT_PATH_SCOPE_CLASSES } from "./detectors/vitest-intent.js";
import { validateFindings, type Finding, type FindingsDocument, type ReportMeta } from "./findings.js";
import { readEntriesSafe } from "./fs-walk.js";
import { JOURNEY_CANDIDATE_ROW_CAP, JOURNEY_COVERAGE_POPULATIONS, journeyCoverageAssemblyLedger, journeyCoverageJson, journeyCoverageLedger, journeyCoveragePopulations, journeyCoverageUnit, planJourneyCoverageDelivery } from "./journey-coverage-delivery.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { JOURNEY_GRADE_STATUSES, JOURNEY_QUALITY_DIMENSIONS, JOURNEY_QUALITY_OWNERSHIP, JOURNEY_TEST_INTENT_CLASSES, WEAK_ASSERTION_TAXONOMIES, journeyCoverageNotAssessed, validateJourneyCoverageV1, type JourneyCoverageV1, type JourneyGradeV1 } from "./journey-grade-schema.js";
import { JourneyGradeInputError, gradeJourneys, journeyTierVerdict, linkTestIntentFindings } from "./journey-grade.js";
import { executeJourneyRun } from "./journey-run.js";
import { buildHealthRows, type FlattenedSpec } from "./journey-run-report.js";
import { emptyEvidence, emptyHealthCounts, sha256Text, validateJourneyRunArtifactV1, type JourneyHealthEvidence, type JourneyHealthState, type JourneyRunArtifactV1, type JourneyRunReason } from "./journey-run-schema.js";
import { serializeJourneyInventoryV2, type JourneyInventoryV2, type JourneyNotAssessedReason, type JourneyObservation } from "./journey-schema.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const temporary: string[] = [];

function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-grade-${prefix}-`));
  temporary.push(dir);
  return dir;
}

/** Copy a fixture and restore its real file names; the tree keeps `.txt` suffixes so this repo's own tooling ignores it. */
function materialize(fixture: string): string {
  const dir = scratch(fixture);
  cpSync(join(REPO_ROOT, "src", "__fixtures__", "journey-run", fixture), dir, { recursive: true });
  const walk = (directory: string): void => {
    for (const entry of readEntriesSafe(directory).entries) {
      if (entry.isDirectory) walk(entry.path);
      else if (entry.name.endsWith(".txt")) renameSync(entry.path, entry.path.slice(0, -4));
    }
  };
  walk(dir);
  return dir;
}

interface RunFixture { target: string; inventory: JourneyInventoryV2; inventoryText: string; run: JourneyRunArtifactV1; runText: string }

/** Real discovery plus the real runner with no authorization: every suite is planned and none is started. */
async function planOnly(target: string, inventory: JourneyInventoryV2 = discoverJourneyInventory(target)): Promise<RunFixture> {
  const inventoryText = serializeJourneyInventoryV2(inventory);
  const { artifact } = await executeJourneyRun({ inventory, inventoryText, root: target, outDir: scratch("run"), authorization: { status: "absent" }, environment: {}, repeatEach: 1, timeoutMs: 5_000 });
  return { target, inventory, inventoryText, run: artifact, runText: `${JSON.stringify(artifact, null, 2)}\n` };
}

/** The target's files as they are now, which is how the M8 probe hands test source to the linker. */
const sourceOf = (fixture: RunFixture) => (path: string): string | undefined => {
  try { return readFileSync(join(fixture.target, path), "utf8"); } catch { return undefined; }
};

interface Verdict { health: JourneyHealthState; evidence?: Partial<JourneyHealthEvidence>; reason?: JourneyRunReason }

/** Rewrite the named test rows, recompute the summary and conservation blocks, and hold the result to the runner's own validator. */
function withVerdicts(fixture: RunFixture, verdicts: Readonly<Record<string, Verdict>>): RunFixture {
  const run = structuredClone(fixture.run);
  for (const row of run.tests) {
    const verdict = verdicts[row.id];
    if (!verdict) continue;
    const executed = verdict.health === "passing" || verdict.health === "failing" || verdict.health === "flaky";
    row.health = verdict.health;
    row.reason = executed ? null : verdict.reason ?? row.reason;
    row.evidence = executed
      ? { ...emptyEvidence(), denominator: 1, passed: verdict.health === "passing" ? 1 : 0, failed: verdict.health === "failing" ? 1 : 0, mechanism: "single-run", ...verdict.evidence }
      : { ...emptyEvidence(), ...verdict.evidence };
  }
  const counts = emptyHealthCounts();
  for (const row of run.tests) counts[row.health] += 1;
  run.summary.tests = counts;
  run.conservation.tests.bound = run.tests.filter((row) => row.taskId !== null && row.reason?.reasonCode !== "not-observed" && (row.health === "passing" || row.health === "failing" || row.health === "flaky")).length;
  run.conservation.tests.notObserved = run.tests.filter((row) => row.reason?.reasonCode === "not-observed").length;
  const problems = validateJourneyRunArtifactV1(run, fixture.inventory);
  if (problems.length > 0) throw new Error(`withVerdicts produced an artifact the runner's validator refuses:\n${problems.join("\n")}`);
  return { ...fixture, run, runText: `${JSON.stringify(run, null, 2)}\n` };
}

/** The run a real execution leaves behind when every test reached a verdict: the grant bound and the task settled. */
function settled(fixture: RunFixture): RunFixture {
  const run = structuredClone(fixture.run);
  run.authorization = { status: "bound", sha256: "c".repeat(64), taskAuthorizations: 1, admittedOrigins: 0, approvedEnvNames: [] };
  run.tasks[0]!.healthReason = null;
  run.tasks[0]!.health = "failing";
  return { ...fixture, run, runText: JSON.stringify(run) };
}

const grade = (fixture: RunFixture, extra: { confirmationText?: string; testIntentText?: string; readSource?: (path: string) => string | undefined } = {}): JourneyGradeV1 =>
  gradeJourneys({ inventoryText: fixture.inventoryText, runText: fixture.runText, readSource: sourceOf(fixture), ...extra });

const refusal = (run: () => unknown): string[] => {
  try { run(); } catch (error) {
    if (error instanceof JourneyGradeInputError) return error.problems;
    throw error;
  }
  return [];
};

const confirmation = (fixture: RunFixture, journeys: { id: string; title: string; testIds: string[] }[], over: Record<string, unknown> = {}): string =>
  JSON.stringify({ schemaVersion: 1, kind: "harvey-journey-confirmation", inventorySha256: sha256Text(fixture.inventoryText), confirmedBy: "Dana Ortiz, Head of Product", confirmedAt: "2026-11-09T15:00:00.000Z", source: "signed journey worksheet, engagement kickoff", journeys, ...over });

const weakFinding = (location: string, taxonomy = "M8 — Snapshot-only test", id = "M8-07"): Finding =>
  ({ id, title: "weak", severity: "Medium", confidence: "Likely", category: "Test quality", taxonomy, location, status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 4, safety: 5 });

const meta: ReportMeta = {
  client: "Acme", subtitle: "Q4 audit", date: "2026-11-10", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 7,
  tenantIsolation: "Verified", authModel: "Supabase", headline: "Partial audit", scope: "the app repo at abc1234", methodology: "ten modules", outOfScope: "infrastructure",
};
const env = { connected: false, dynamic: false, llm: false };
const recorded: ModuleCoverage[] = [{ module: "M8", status: "partial", detail: "pnpm mutation-scan /target [examined 42 source files]", reason: "journey tier partial" }];
const assemble = (coverage?: JourneyCoverageV1): FindingsDocument =>
  assembleEngagementDocument(recorded, env, [], meta, undefined, undefined, undefined, undefined, undefined, undefined, coverage);
const section = (html: string): string => /<section class="journey-coverage"[\s\S]*?<\/section>/.exec(html)![0];
const reconcile = (coverage: JourneyCoverageV1 | undefined, html: string) => reconcileJourneyCoverageHtml(coverage, assemble(coverage).coverage, html);
const escaped = (text: string): string => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

let failing: RunFixture;
let multi: RunFixture;
let empty: RunFixture;
/** Two client-confirmed journeys over the failing fixture: one mapped to a failing test, one mapped to nothing. */
let confirmed: JourneyGradeV1;
/** Thirty unconfirmed candidates, three of them failing: more than the report lists row by row. */
let many: JourneyGradeV1;
/** Three passing Playwright tests in one file; the real detectors report a finding inside the first and the third. */
let inBody: { fixture: RunFixture; path: string; findings: Finding[] };

beforeAll(async () => {
  failing = await planOnly(materialize("failing"));
  multi = await planOnly(materialize("multi-project"));
  const bare = scratch("no-suite");
  writeFileSync(join(bare, "package.json"), `${JSON.stringify({ name: "no-e2e", private: true })}\n`);
  empty = await planOnly(bare);

  const [first, second] = failing.inventory.tests;
  const executed = withVerdicts(failing, { [first!.id]: { health: "failing" }, [second!.id]: { health: "passing" } });
  confirmed = grade(executed, { testIntentText: "[]", confirmationText: confirmation(executed, [{ id: "checkout", title: "Checkout", testIds: [first!.id] }, { id: "refund", title: "Refund an order", testIds: [] }]) });

  const wideTarget = scratch("many");
  mkdirSync(join(wideTarget, "e2e"), { recursive: true });
  writeFileSync(join(wideTarget, "package.json"), `${JSON.stringify({ name: "many", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { "@playwright/test": "1.61.1" } })}\n`);
  writeFileSync(join(wideTarget, "package-lock.json"), `${JSON.stringify({ name: "many", lockfileVersion: 3, requires: true, packages: {} })}\n`);
  writeFileSync(join(wideTarget, "playwright.config.ts"), "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
  writeFileSync(join(wideTarget, "e2e", "many.spec.ts"), `import { test, expect } from '@playwright/test';\n${Array.from({ length: 30 }, (_, index) => `test('case ${String(index).padStart(2, "0")}', () => { expect(${index}).toBe(${index}); });`).join("\n")}\n`);
  const wide = await planOnly(wideTarget);
  many = grade(withVerdicts(wide, Object.fromEntries(wide.inventory.tests.slice(-3).map((test) => [test.id, { health: "failing" as const }]))));

  const bodyTarget = scratch("in-body");
  const path = "e2e/checkout.spec.ts";
  mkdirSync(join(bodyTarget, "e2e"), { recursive: true });
  writeFileSync(join(bodyTarget, "package.json"), `${JSON.stringify({ name: "in-body", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { "@playwright/test": "1.61.1" } })}\n`);
  writeFileSync(join(bodyTarget, "package-lock.json"), `${JSON.stringify({ name: "in-body", lockfileVersion: 3, requires: true, packages: {} })}\n`);
  writeFileSync(join(bodyTarget, "playwright.config.ts"), "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
  writeFileSync(join(bodyTarget, path), [
    "import { test, expect } from '@playwright/test';", // 1
    "",
    "test('url is stable', async ({ page }) => {", // 3
    "  const url = page.url();",
    "  expect(url).toBe(url);", // 5: the tautology the test-intent tier reports
    "});",
    "",
    "test('title is shown', async ({ page }) => {", // 8
    "  await expect(page).toHaveTitle('Checkout');",
    "});",
    "",
    "test('always true', async () => {", // 12
    "  expect(true).toBe(true);", // 13: an assertion that observes no production behaviour
    "});",
    "",
  ].join("\n"));
  const planned = await planOnly(bodyTarget);
  const file = [{ path, text: readFileSync(join(bodyTarget, path), "utf8") }];
  inBody = {
    path, findings: [...detectTestIntentFindings(file), ...detectM8VacuousAssertionFindings(file)],
    fixture: withVerdicts(planned, Object.fromEntries(planned.inventory.tests.map((test) => [test.id, { health: "passing" as const }]))),
  };
});
afterAll(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

describe("conversion conserves the discovery and run populations (#1160 criterion 1)", () => {
  it("closes every inventory suite, project and test, every run task and every blocker on exactly one graded row", () => {
    for (const fixture of [failing, multi, empty]) {
      const graded = grade(fixture);
      expect(graded.suites.map((row) => row.id)).toEqual(fixture.inventory.suites.map((row) => row.id));
      expect(graded.projects.map((row) => row.id)).toEqual(fixture.inventory.projects.map((row) => row.id));
      expect(graded.tests.map((row) => row.id)).toEqual(fixture.inventory.tests.map((row) => row.id));
      expect(graded.repetitions.map((row) => row.taskId)).toEqual(fixture.run.tasks.map((row) => row.id));
      expect(graded.ledger).toMatchObject({ ok: true, problems: [], suites: { input: fixture.inventory.suites.length, graded: fixture.inventory.suites.length }, tests: { input: fixture.inventory.tests.length, graded: fixture.inventory.tests.length } });
      expect(graded.inputs).toMatchObject({ inventorySha256: sha256Text(fixture.inventoryText), runSha256: sha256Text(fixture.runText), run: { startedAt: fixture.run.startedAt, endedAt: fixture.run.endedAt } });
    }
    expect(multi.inventory.projects.length, "the multi-project fixture exercises more than one project per suite").toBeGreaterThan(1);
    expect(failing.inventory.tests.length).toBe(2);
  });

  it("carries every discovery not-assessed observation, every blocked task and the missing authorization as its own blocker", () => {
    const graded = grade(failing);
    const observations = failing.inventory.observations.filter((row) => row.status === "not-assessed");
    const blockedTasks = failing.run.tasks.filter((task) => task.healthReason !== null);
    expect(blockedTasks.length).toBeGreaterThan(0);
    expect(graded.blockers.filter((row) => row.source === "discovery").length).toBe(observations.length);
    expect(graded.blockers.filter((row) => row.source === "authorization")).toHaveLength(1);
    expect(graded.ledger.blockers).toEqual({ input: observations.length + blockedTasks.length + 1, graded: graded.blockers.length });
    // The blocker keeps the producer's own words: the task's reason and falsifier are not reworded.
    const task = blockedTasks[0]!;
    expect(graded.blockers.find((row) => row.subject.includes(task.id))).toMatchObject({ reasonCode: task.healthReason!.reasonCode, reason: task.healthReason!.reason, falsifier: task.healthReason!.falsifier });
  });

  it("the delivered artifact names the bytes it was graded from and when that run happened", () => {
    const graded = grade(failing);
    const undated = structuredClone(graded) as unknown as { inputs: { run?: unknown } };
    delete undated.inputs.run;
    expect(validateJourneyCoverageV1(undated)).toEqual(expect.arrayContaining(["journeyCoverage.inputs.run.startedAt: expected the run's own ISO timestamp", "journeyCoverage.inputs.run.endedAt: expected the run's own ISO timestamp"]));
    const unbound = structuredClone(graded) as unknown as { inputs: { runSha256: string } };
    unbound.inputs.runSha256 = "unknown";
    expect(validateJourneyCoverageV1(unbound)).toContain("journeyCoverage.inputs.runSha256: expected sha256");
  });

  it("every discovery blocker's reason is a sentence a client can read, never a bare path or '.', with the producer's scope kept beside it", async () => {
    // One observation per discovery reason code on top of a real inventory, in the repository root and
    // in a workspace, so every sentence is exercised. The record makes a new code a compile error here.
    const scopes = {
      "absent-suite": "packages/web", "ambiguous-test-owner": "e2e/checkout.spec.ts (matched by Playwright, Vitest Browser)", "dynamic-config": "playwright.config.ts", "generated-config": "generated/playwright.config.ts",
      "malformed-config": "cypress.config.js", "missing-script": "wdio.conf.js", "package-manager-unresolved": "repository package-manager evidence (conflicting-evidence)", "special-file": "e2e/pipe.spec.ts",
      "unreadable-config": "vitest.config.ts", "unowned-test-file": "tests/sum.test.ts (not assigned to any end-to-end suite)", "unsupported-framework": "karma.conf.js", "workspace-inventory-incomplete": "packages/*", "zero-tests": "playwright.config.ts",
    } satisfies Record<JourneyNotAssessedReason, string>;
    const adapters: Partial<Record<JourneyNotAssessedReason, "cypress" | "playwright" | "vitest-browser" | "webdriverio">> = {
      "absent-suite": "cypress", "dynamic-config": "playwright", "generated-config": "playwright", "malformed-config": "cypress", "missing-script": "webdriverio", "unreadable-config": "vitest-browser", "zero-tests": "playwright",
    };
    const inventory = structuredClone(empty.inventory);
    inventory.workspaceIds = [...inventory.workspaceIds, "workspace:packages/web" as const].sort();
    const added = (Object.keys(scopes) as JourneyNotAssessedReason[]).map((reason): JourneyObservation => ({
      status: "not-assessed", subject: reason === "workspace-inventory-incomplete" ? "workspace" : "suite", reason, populationCount: 1, unitsExamined: 0, scope: scopes[reason],
      ...(reason === "workspace-inventory-incomplete" || reason === "package-manager-unresolved" ? {} : { workspaceId: reason === "absent-suite" ? "workspace:packages/web" as const : "workspace:root" as const }),
      ...(adapters[reason] ? { adapterId: adapters[reason] } : {}),
      provenance: [{ kind: reason === "workspace-inventory-incomplete" ? "workspace-manifest" as const : "config" as const, path: "package.json" }],
      falsifier: `Resolve the ${reason} observation, then rerun discovery.`,
    }));
    inventory.observations = [...inventory.observations.filter((row) => row.status !== "not-assessed" || row.reason !== "package-manager-unresolved"), ...added].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    inventory.summary = { ...inventory.summary, workspaces: inventory.workspaceIds.length, notAssessedRows: inventory.observations.filter((row) => row.status === "not-assessed").length };
    const graded = grade(await planOnly(empty.target, inventory));
    const discovered = graded.blockers.filter((row) => row.source === "discovery");
    expect([...new Set(discovered.map((row) => row.reasonCode))].sort()).toEqual(Object.keys(scopes).sort());
    // The scope each observation stated is carried verbatim, and only discovery rows have one.
    expect(discovered.map((row) => row.discoveryScope).sort()).toEqual(inventory.observations.flatMap((row) => (row.status === "not-assessed" ? [row.scope] : [])).sort());
    expect(graded.blockers.filter((row) => row.source !== "discovery").every((row) => !("discoveryScope" in row))).toBe(true);
    for (const row of discovered) {
      expect(row.reason, `${row.reasonCode}: a sentence, not a path`).toMatch(/^[A-Z][^\n]* [^\n]* [^\n]* [^\n]*\.$/);
      expect(row.reason, row.reasonCode).not.toBe(row.discoveryScope);
      expect(typeof row.discoveryScope === "string" && row.discoveryScope.length > 0, `${row.reasonCode}: the producer's scope is kept`).toBe(true);
    }
    const reasonOf = (code: JourneyNotAssessedReason, scope: string) => discovered.find((row) => row.reasonCode === code && row.discoveryScope === scope)?.reason;
    // The repository root is named as such; a workspace is named by its directory.
    expect(reasonOf("absent-suite", ".")).toBe("Discovery looked for a Cypress end-to-end suite in the repository root and found none.");
    expect(reasonOf("absent-suite", "packages/web")).toBe("Discovery looked for a Cypress end-to-end suite in the workspace packages/web and found none.");
    expect(reasonOf("unsupported-framework", "karma.conf.js")).toBe("Discovery found karma.conf.js in the repository root, a config for a test framework Harvey has no end-to-end adapter for, so no suite was read from it.");
    expect(reasonOf("workspace-inventory-incomplete", "packages/*")).toBe("The workspace pattern packages/* declared in package.json matched no package in the repository, so discovery could not list the workspaces it names.");
    // The artifact itself refuses a reason that is only a scope.
    const bare = structuredClone(graded);
    bare.blockers.find((row) => row.source === "discovery")!.reason = ".";
    expect(validateJourneyCoverageV1(bare).join("\n")).toMatch(/journeyCoverage\.blockers\[\d+\]\.reason: expected a sentence a reader can act on, not a bare path or code/);
  });

  it("carries each run task's repetition and shuffle request verbatim", () => {
    const graded = grade(failing);
    expect(graded.repetitions[0]).toMatchObject({ executed: false, repetition: failing.run.tasks[0]!.repetition, shuffle: failing.run.tasks[0]!.shuffle });
  });
});

describe("a drifted, duplicated, lost or unsupported input is refused, never recounted (#1160 criterion 6)", () => {
  const rewritten = (mutate: (run: Record<string, unknown>) => void): string => {
    const run = JSON.parse(failing.runText) as Record<string, unknown>;
    mutate(run);
    return JSON.stringify(run);
  };
  const tests = (run: Record<string, unknown>): Record<string, unknown>[] => run.tests as Record<string, unknown>[];

  it("refuses a run artifact with a lost test identity", () => {
    const problems = refusal(() => gradeJourneys({ inventoryText: failing.inventoryText, runText: rewritten((run) => { tests(run).pop(); }) }));
    expect(problems.join("\n")).toMatch(/artifact\.tests: rows do not close exactly once over the inventory ids \(2 expected, 1 distinct\)/);
  });

  it("refuses a run artifact with a duplicated test identity", () => {
    const problems = refusal(() => gradeJourneys({ inventoryText: failing.inventoryText, runText: rewritten((run) => { tests(run)[1] = structuredClone(tests(run)[0]!); }) }));
    expect(problems.join("\n")).toMatch(/artifact\.tests\[1\]\.id: duplicate journey-test:/);
  });

  it("refuses a run artifact of another schema version and one carrying an undeclared field", () => {
    expect(refusal(() => gradeJourneys({ inventoryText: failing.inventoryText, runText: rewritten((run) => { run.schemaVersion = 2; }) }))).toContain("artifact.schemaVersion: expected 1");
    expect(refusal(() => gradeJourneys({ inventoryText: failing.inventoryText, runText: rewritten((run) => { run.grades = []; }) }))).toContain("artifact: unexpected field grades");
  });

  it("refuses an inventory of another schema version", () => {
    const inventory = JSON.parse(failing.inventoryText) as Record<string, unknown>;
    // Version 1 is the inventory as it was before parametrised tests had rows (GitLab #1918); it is refused, not upgraded.
    for (const version of [1, 3]) {
      inventory.schemaVersion = version;
      expect(refusal(() => gradeJourneys({ inventoryText: JSON.stringify(inventory), runText: failing.runText })).join("\n")).toMatch(/inventory\.schemaVersion: expected 2/);
    }
  });

  it("refuses a run bound to a different inventory than the one supplied", () => {
    const problems = refusal(() => gradeJourneys({ inventoryText: `${failing.inventoryText}\n`, runText: failing.runText }));
    expect(problems).toEqual(["run artifact: bound to a different inventory than the one supplied"]);
  });

  it("refuses a run task of an adapter the registry does not support", () => {
    const problems = refusal(() => gradeJourneys({ inventoryText: failing.inventoryText, runText: rewritten((run) => { (run.tasks as Record<string, unknown>[])[0]!.adapterId = "nightwatch"; }) }));
    expect(problems).toContain("artifact.tasks[0].adapterId: unsupported adapter");
  });

  it("refuses text that is not JSON, and a test-intent file that is not a findings array", () => {
    expect(refusal(() => gradeJourneys({ inventoryText: failing.inventoryText, runText: "{" }))).toEqual(["run artifact: not valid JSON"]);
    expect(refusal(() => grade(failing, { testIntentText: JSON.stringify({ findings: [] }) }))).toEqual(["test-intent findings: expected the Finding[] array detect-static writes"]);
  });

  it("the unmodified artifacts are accepted, so each refusal above is caused by its one change", () => {
    expect(refusal(() => grade(failing))).toEqual([]);
  });
});

describe("statuses come from the run and the client's mapping only (#1160 criterion 2)", () => {
  it("with no client confirmation every discovered test is an unconfirmed candidate and nothing is absent", () => {
    const graded = grade(failing);
    expect(graded.confirmation).toMatchObject({ state: "absent" });
    expect(graded.journeys).toEqual([]);
    expect(graded.tests.every((row) => row.criticality === "unconfirmed" && row.journeyIds.length === 0)).toBe(true);
    expect(JSON.stringify(graded)).not.toContain('"status":"absent"');
  });

  it("maps a confirmed journey to passing, failing, flaky, weakly-asserted, present-unrun, not-assessed or absent", () => {
    const [first, second] = failing.inventory.tests;
    const journeys = (state: Parameters<typeof withVerdicts>[1], extra: { testIntentText?: string } = {}): Record<string, string> => {
      const fixture = withVerdicts(failing, state);
      const graded = grade(fixture, { ...extra, confirmationText: confirmation(fixture, [{ id: "checkout", title: "Checkout", testIds: [first!.id] }, { id: "refund", title: "Refund an order", testIds: [] }]) });
      expect(graded.tests.find((row) => row.id === first!.id)).toMatchObject({ criticality: "client-confirmed", journeyIds: ["checkout"] });
      expect(graded.tests.find((row) => row.id === second!.id)).toMatchObject({ criticality: "unconfirmed", journeyIds: [] });
      return Object.fromEntries(graded.journeys.map((row) => [row.id, row.status]));
    };
    expect(journeys({ [first!.id]: { health: "passing" } })).toEqual({ checkout: "passing", refund: "absent" });
    expect(journeys({ [first!.id]: { health: "failing" } })).toEqual({ checkout: "failing", refund: "absent" });
    expect(journeys({ [first!.id]: { health: "flaky", evidence: { denominator: 2, passed: 1, failed: 1, mechanism: "repeat-each" } } })).toEqual({ checkout: "flaky", refund: "absent" });
    expect(journeys({ [first!.id]: { health: "passing" } }, { testIntentText: JSON.stringify([weakFinding(`${first!.location.path}:${first!.location.line}`)]) })).toEqual({ checkout: "weakly-asserted", refund: "absent" });
    expect(journeys({ [first!.id]: { health: "present-unrun", reason: { reasonCode: "skipped", reason: "Every result for this test was skipped by the suite itself.", falsifier: "Remove the skip annotation, then rerun." } } })).toEqual({ checkout: "present-unrun", refund: "absent" });
    expect(journeys({})).toEqual({ checkout: failing.run.tests.find((row) => row.id === first!.id)!.health === "present-unrun" ? "present-unrun" : "not-assessed", refund: "absent" });
    expect(new Set(JOURNEY_GRADE_STATUSES)).toEqual(new Set(["absent", "present-unrun", "passing", "failing", "flaky", "weakly-asserted", "not-assessed"]));
  });

  it("a journey is as strong as its weakest mapped test, and says which test decided it", () => {
    const [first, second] = failing.inventory.tests;
    const fixture = withVerdicts(failing, { [first!.id]: { health: "passing" }, [second!.id]: { health: "failing" } });
    const [journey] = grade(fixture, { confirmationText: confirmation(fixture, [{ id: "checkout", title: "Checkout", testIds: [first!.id, second!.id] }]) }).journeys;
    expect(journey).toMatchObject({ status: "failing", testStatuses: { passing: 1, failing: 1 }, reason: { reasonCode: "mapped-test-failing", reason: "1 of 2 mapped test(s) are failing." } });
    const unrun = withVerdicts(failing, { [first!.id]: { health: "passing" } });
    const [partial] = grade(unrun, { confirmationText: confirmation(unrun, [{ id: "checkout", title: "Checkout", testIds: [first!.id, second!.id] }]) }).journeys;
    const original = unrun.run.tests.find((row) => row.id === second!.id)!.reason!;
    expect(partial!.status, "one passing test does not carry a journey whose other test has no verdict").not.toBe("passing");
    expect(partial!.reason).toMatchObject({ reasonCode: original.reasonCode, falsifier: original.falsifier });
    expect(partial!.reason!.reason).toContain(original.reason);
  });

  it("a crashed or timed-out run is not-assessed with the runner's own state and reason kept, never failing or passing", () => {
    const [first] = failing.inventory.tests;
    for (const health of ["crashed", "timed-out"] as const) {
      const reason = { reasonCode: health === "crashed" ? "suite-load-error" : "run-timed-out", reason: `the suite ${health}`, falsifier: "Rerun the declared command directly." };
      const row = grade(withVerdicts(failing, { [first!.id]: { health, reason } })).tests.find((test) => test.id === first!.id)!;
      expect(row).toMatchObject({ status: "not-assessed", runHealth: health, reason });
    }
  });

  it("refuses a confirmation that names an unknown test or another inventory, and grades no journey from it", () => {
    for (const text of [
      confirmation(failing, [{ id: "checkout", title: "Checkout", testIds: ["journey-test:000000000000000000000000"] }]),
      confirmation(failing, [{ id: "checkout", title: "Checkout", testIds: [] }], { inventorySha256: "0".repeat(64) }),
      "not json",
    ]) {
      const graded = grade(failing, { confirmationText: text });
      expect(graded.confirmation.state).toBe("invalid");
      expect(graded.journeys).toEqual([]);
      expect(graded.tests.every((row) => row.criticality === "unconfirmed")).toBe(true);
      expect(graded.tier.reasons.map((row) => row.reasonCode)).toContain("confirmation-invalid");
    }
  });

  it("the delivered artifact cannot state criticality the client did not confirm", () => {
    const graded = grade(failing);
    const promoted = structuredClone(graded);
    promoted.tests[0]!.criticality = "client-confirmed";
    expect(validateJourneyCoverageV1(promoted)).toContain("journeyCoverage.tests[0].criticality: only a test the client mapped to a journey is client-confirmed");
    const absent = structuredClone(graded) as unknown as { tests: { status: string }[] };
    absent.tests[0]!.status = "absent";
    expect(validateJourneyCoverageV1(absent)).toContain("journeyCoverage.tests[0].status: a discovered test is never absent");
    const invented = structuredClone(graded);
    invented.journeys.push({ id: "checkout", title: "Checkout", criticality: "client-confirmed", status: "absent", reason: { reasonCode: "x", reason: "y", falsifier: "z" }, testIds: [], testStatuses: { "present-unrun": 0, passing: 0, failing: 0, flaky: 0, "weakly-asserted": 0, "not-assessed": 0 } });
    expect(validateJourneyCoverageV1(invented)).toContain("journeyCoverage.journeys: a journey row requires a bound client confirmation");
    expect(validateJourneyCoverageV1(graded)).toEqual([]);
  });
});

describe("journey evidence links to the owning producer instead of redefining it (#1160 criterion 3)", () => {
  it("every test row carries all ten dimensions, each examined or not-assessed with a reason and falsifier", () => {
    const [first] = failing.inventory.tests;
    const row = grade(withVerdicts(failing, { [first!.id]: { health: "passing" } }), { testIntentText: "[]" }).tests.find((test) => test.id === first!.id)!;
    expect(Object.keys(row.quality).sort()).toEqual([...JOURNEY_QUALITY_DIMENSIONS].sort());
    expect(row.quality.retries).toEqual({ status: "examined", observation: "1 result(s) by single-run: 1 passed, 0 failed, 0 timed out, 0 skipped, 0 interrupted.", refs: [] });
    expect(row.quality.assertions.status).toBe("examined");
    expect(row.quality.personas.status).toBe("examined");
    expect(row.quality["ci-invocation"].status).toBe("examined");
    // The fixture run was planned and not started, so nothing about order or artifacts was observed.
    expect(row.quality["state-isolation"]).toMatchObject({ status: "not-assessed", reason: "No shuffled-order run was requested, so order dependence was not observed." });
    expect(row.quality.artifacts.status).toBe("not-assessed");
    const unowned = JOURNEY_QUALITY_DIMENSIONS.filter((dimension) => JOURNEY_QUALITY_OWNERSHIP[dimension].owner === "unowned");
    expect(unowned).toEqual(["selectors", "fixed-waits", "seed-cleanup", "error-paths"]);
    for (const dimension of unowned) expect(row.quality[dimension]).toMatchObject({ status: "not-assessed", reason: `Not examined: ${JOURNEY_QUALITY_OWNERSHIP[dimension].source}.` });
  });

  it("without the test-intent findings the assertion dimension is not-assessed, and a passing run stays passing", () => {
    const [first] = failing.inventory.tests;
    const graded = grade(withVerdicts(failing, { [first!.id]: { health: "passing" } }));
    expect(graded.inputs.testIntent.state).toBe("absent");
    expect(graded.tests.find((test) => test.id === first!.id)).toMatchObject({ status: "passing", quality: { assertions: { status: "not-assessed" } } });
  });

  it("binds a weak-assertion finding to the one test at its exact path and line, and to nothing else", () => {
    const [first, second] = failing.inventory.tests;
    const fixture = withVerdicts(failing, { [first!.id]: { health: "passing" }, [second!.id]: { health: "failing" } });
    const at = (test: typeof first, offset = 0): string => `${test!.location.path}:${test!.location.line + offset}`;
    const findings = [weakFinding(at(first)), weakFinding(at(second), "M8 — Call-count-only test", "M8-08"), weakFinding(at(first, 40), "M8 — Snapshot-only test", "M8-09"), weakFinding(at(first), "M8 — Happy-path-only tests on security-critical code", "M8-10")];
    const graded = grade(fixture, { testIntentText: JSON.stringify(findings) });
    expect(graded.inputs.testIntent).toEqual({ state: "consumed", sha256: sha256Text(JSON.stringify(findings)), findings: 4, linked: 2 });
    const passed = graded.tests.find((test) => test.id === first!.id)!;
    expect(passed.status).toBe("weakly-asserted");
    expect(passed.reason).toMatchObject({ reasonCode: "weak-assertion-finding" });
    expect(passed.quality.assertions).toMatchObject({ status: "examined", refs: [`M8-07 (M8 — Snapshot-only test) at ${at(first)}`] });
    // A failing run stays failing: the finding is linked as evidence and does not soften the verdict.
    const failed = graded.tests.find((test) => test.id === second!.id)!;
    expect(failed).toMatchObject({ status: "failing", reason: null });
    expect(failed.quality.assertions).toMatchObject({ refs: [`M8-08 (M8 — Call-count-only test) at ${at(second)}`] });
  });

  it("linking is idempotent and reversible: relinking with no findings returns the test to passing", () => {
    const [first] = failing.inventory.tests;
    const base = grade(withVerdicts(failing, { [first!.id]: { health: "passing" } }));
    const linked = linkTestIntentFindings(base, [weakFinding(`${first!.location.path}:${first!.location.line}`)], "a".repeat(64));
    expect(linked.tests.find((test) => test.id === first!.id)!.status).toBe("weakly-asserted");
    const cleared = linkTestIntentFindings(linked, [], "b".repeat(64));
    expect(cleared.tests.find((test) => test.id === first!.id)).toMatchObject({ status: "passing", reason: null });
  });

  it("links the real test-intent detector's output for a real discovered test, and the detector stays silent where the grader says it does", async () => {
    const target = scratch("weak");
    const spec = (importLine: string): string => `${importLine}\n\ntest('checkout completes', async ({ page }) => {\n  await page.goto('/checkout');\n});\n`;
    mkdirSync(join(target, "e2e"), { recursive: true });
    writeFileSync(join(target, "package.json"), `${JSON.stringify({ name: "weak", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { "@playwright/test": "1.61.1" } })}\n`);
    writeFileSync(join(target, "playwright.config.ts"), "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
    // The spec takes `test` from a local fixtures module, the shape the assertion-free class does evaluate.
    writeFileSync(join(target, "e2e", "fixtures.ts"), "export { test, expect } from '@playwright/test';\n");
    writeFileSync(join(target, "e2e", "checkout.spec.ts"), spec("import { test } from './fixtures';"));
    const fixture = await planOnly(target);
    const [test] = fixture.inventory.tests;
    expect(test, "discovery lists the spec's one test").toBeDefined();
    const path = "e2e/checkout.spec.ts";
    const findings = detectTestIntentFindings([{ path, text: readFileSync(join(target, path), "utf8") }]);
    expect(findings.map((finding) => [finding.taxonomy, finding.location])).toEqual([["M8 — Assertion-free test", `${test!.location.path}:${test!.location.line}`]]);
    expect(WEAK_ASSERTION_TAXONOMIES).toContain(findings[0]!.taxonomy);
    const graded = grade(withVerdicts(fixture, { [test!.id]: { health: "passing" } }), { testIntentText: JSON.stringify(findings) });
    expect(graded.tests[0]).toMatchObject({ status: "weakly-asserted", quality: { assertions: { refs: [`${findings[0]!.id} (M8 — Assertion-free test) at ${path}:${test!.location.line}`] } } });
    expect(graded.tests[0]!.quality.assertions).toMatchObject({ observation: expect.stringContaining("stays silent on a file that imports the Playwright test module directly") });
    // This target has a suite and no lockfile: the unresolved package manager blocks running it.
    expect(graded.blockers.find((row) => row.reasonCode === "package-manager-unresolved")).toMatchObject({ degradesTier: true });
    // The same body importing the Playwright test module directly: the class declines to evaluate it.
    expect(detectTestIntentFindings([{ path, text: spec("import { test } from '@playwright/test';") }])).toEqual([]);
  });

  it("links a finding located anywhere inside the test's body, and never one that belongs to another test in the same file", () => {
    const { fixture, path, findings } = inBody;
    const at = (line: number) => fixture.inventory.tests.find((test) => test.location.line === line)!;
    expect([at(3), at(8), at(12)].every(Boolean), "discovery lists the three tests at their declaration lines").toBe(true);
    // The detectors' own output: both findings sit inside a body, not on a declaration line.
    expect(findings.map((finding) => [finding.taxonomy, finding.location]).sort()).toEqual([
      ["M8 — Production-independent assertion", `${path}:13`],
      ["M8 — Tautological assertion", `${path}:5`],
    ]);
    const graded = grade(fixture, { testIntentText: JSON.stringify(findings) });
    const row = (line: number) => graded.tests.find((test) => test.id === at(line).id)!;
    expect(row(3)).toMatchObject({ status: "weakly-asserted", quality: { assertions: { status: "examined", refs: [expect.stringContaining(`(M8 — Tautological assertion) at ${path}:5`)] } } });
    expect(row(12)).toMatchObject({ status: "weakly-asserted", quality: { assertions: { status: "examined", refs: [expect.stringContaining(`(M8 — Production-independent assertion) at ${path}:13`)] } } });
    // The test between them has neither finding: a finding inside another test's body is not its own.
    expect(row(8)).toMatchObject({ status: "passing", reason: null, quality: { assertions: { status: "examined", observation: expect.stringContaining("No test-intent finding is located inside this test."), refs: [] } } });
    expect(graded.inputs.testIntent).toMatchObject({ state: "consumed", findings: 2, linked: 2 });
  });

  it("reads the body of every discovered test for each of the four adapters, so body linking is not Playwright-only", async () => {
    for (const [name, adapter] of [["failing", "playwright"], ["cypress", "cypress"], ["webdriverio", "webdriverio"], ["vitest-browser", "vitest-browser"]] as const) {
      const fixture = await planOnly(materialize(name));
      expect(fixture.inventory.suites.map((suite) => suite.adapterId), name).toContain(adapter);
      expect(fixture.inventory.tests.length, name).toBeGreaterThan(0);
      // "inside this test" is the wording of a body that was read; an unread body is not-assessed.
      for (const test of grade(fixture, { testIntentText: "[]" }).tests) {
        expect(test.quality.assertions, `${name}: ${test.titlePath.join(" › ")}`).toMatchObject({ status: "examined", observation: expect.stringContaining("No test-intent finding is located inside this test.") });
      }
    }
  });

  it("a finding on a stale declaration line is not linked: the line now belongs to another test's body", () => {
    const { fixture, path } = inBody;
    // After discovery, three lines were added inside the first test. It still starts at line 3, but its
    // tautology now sits on line 8, which is where the inventory says the SECOND test starts.
    const edited = readFileSync(join(fixture.target, path), "utf8").replace("  const url = page.url();\n", "  const url = page.url();\n  // one\n  // two\n  // three\n");
    const file = [{ path, text: edited }];
    const findings = [...detectTestIntentFindings(file), ...detectM8VacuousAssertionFindings(file)];
    expect(findings.map((finding) => [finding.taxonomy, finding.location]).sort()).toEqual([
      ["M8 — Production-independent assertion", `${path}:16`],
      ["M8 — Tautological assertion", `${path}:8`],
    ]);
    const graded = grade(fixture, { testIntentText: JSON.stringify(findings), readSource: (name) => (name === path ? edited : undefined) });
    const row = (line: number) => graded.tests.find((test) => test.location.line === line)!;
    // The first test is still where discovery found it, so its body is read and the tautology is its own.
    expect(row(3)).toMatchObject({ status: "weakly-asserted", quality: { assertions: { status: "examined", refs: [expect.stringContaining(`(M8 — Tautological assertion) at ${path}:8`)] } } });
    // The second test moved. Line 8 is no longer its declaration, so the finding there is not its evidence.
    expect(row(8)).toMatchObject({ status: "passing", reason: null, quality: { assertions: { status: "not-assessed", reason: expect.stringContaining(`the discovered test no longer starts at ${path}:8:1`) } } });
    expect(row(12)).toMatchObject({ status: "passing", quality: { assertions: { status: "not-assessed" } } });
    expect(graded.inputs.testIntent).toMatchObject({ findings: 2, linked: 1 });
  });

  it("a test whose call is no longer at the discovered position is not read as clean", () => {
    const { fixture, path, findings } = inBody;
    // The file gained two lines above the tests after discovery, so no test call starts where the inventory says.
    const moved = (file: string) => (file === path ? `// edited after discovery\n\n${readFileSync(join(fixture.target, path), "utf8")}` : undefined);
    const graded = grade(fixture, { testIntentText: JSON.stringify(findings), readSource: moved });
    const first = graded.tests.find((test) => test.location.line === 3)!;
    expect(first.status).toBe("passing");
    expect(first.quality.assertions).toMatchObject({ status: "not-assessed", reason: expect.stringContaining(`the discovered test no longer starts at ${path}:3:1`) });
    // Same position, another test: a call is there, but it is not the one discovery recorded.
    const renamed = (file: string) => (file === path ? readFileSync(join(fixture.target, path), "utf8").replace("'url is stable'", "'renamed after discovery'") : undefined);
    const regraded = grade(fixture, { testIntentText: JSON.stringify(findings), readSource: renamed });
    expect(regraded.tests.find((test) => test.location.line === 3)).toMatchObject({ status: "passing", quality: { assertions: { status: "not-assessed" } } });
    expect(regraded.tests.find((test) => test.location.line === 12)).toMatchObject({ status: "weakly-asserted" });
  });

  it("when the test's source is not readable the cell says the body was not read, and still links a declaration-line finding", () => {
    const [first, second] = failing.inventory.tests;
    const executed = withVerdicts(failing, { [first!.id]: { health: "passing" }, [second!.id]: { health: "passing" } });
    const graded = grade(executed, { testIntentText: JSON.stringify([weakFinding(`${first!.location.path}:${first!.location.line}`)]), readSource: () => undefined });
    const linked = graded.tests.find((test) => test.id === first!.id)!;
    expect(linked.status).toBe("weakly-asserted");
    expect(linked.quality.assertions).toMatchObject({ status: "examined", observation: expect.stringContaining("The test's body could not be read (e2e/failing.spec.ts is not readable from the graded target)"), refs: [`M8-07 (M8 — Snapshot-only test) at ${first!.location.path}:${first!.location.line}`] });
    // No finding at the declaration line and no body to read: the cell is not a clean "nothing found".
    const unread = graded.tests.find((test) => test.id === second!.id)!;
    expect(unread.status).toBe("passing");
    expect(unread.quality.assertions).toMatchObject({ status: "not-assessed", reason: expect.stringContaining("could not be read") });
  });

  it("classifies every static M8 test-intent class the detectors can emit as linked inside a test body or not attributable to one test", () => {
    const emitted = [...TEST_INTENT_PATH_SCOPE_CLASSES, ...VITEST_INTENT_PATH_SCOPE_CLASSES, ...M8_VACUOUS_ASSERTION_PATH_SCOPE_CLASSES].map((entry) => entry.classId).sort();
    expect(emitted.every((taxonomy) => taxonomy.startsWith("M8 — "))).toBe(true);
    expect(Object.keys(JOURNEY_TEST_INTENT_CLASSES).sort()).toEqual(emitted);
    expect([...WEAK_ASSERTION_TAXONOMIES].sort()).toEqual(Object.entries(JOURNEY_TEST_INTENT_CLASSES).filter(([, entry]) => entry.link === "in-test-body").map(([taxonomy]) => taxonomy).sort());
    expect(WEAK_ASSERTION_TAXONOMIES).toEqual(expect.arrayContaining(["M8 — Tautological assertion", "M8 — Production-independent assertion"]));
    for (const entry of Object.values(JOURNEY_TEST_INTENT_CLASSES)) if (entry.link === "none") expect(entry.why.length).toBeGreaterThan(20);
  });

  it("an unowned dimension's falsifier exits 1 while it is unowned, 0 once a producer owns it, and 127 when it cannot look", () => {
    const [first] = failing.inventory.tests;
    const cell = grade(failing).tests.find((test) => test.id === first!.id)!.quality["fixed-waits"];
    if (cell.status !== "not-assessed") throw new Error("fixed-waits is expected to be unowned");
    const exit = (cwd: string): number => {
      try { execFileSync("sh", ["-c", cell.falsifier], { cwd, stdio: "ignore" }); return 0; }
      catch (error) { return (error as { status: number }).status; }
    };
    expect(exit(REPO_ROOT)).toBe(1);
    const owned = scratch("owned");
    mkdirSync(join(owned, "src"));
    writeFileSync(join(owned, "src", "journey-grade-schema.ts"), readFileSync(join(REPO_ROOT, "src", "journey-grade-schema.ts"), "utf8").replace('"fixed-waits": { owner: "unowned"', '"fixed-waits": { owner: "journey source reader"'));
    expect(exit(owned)).toBe(0);
    const unchanged = scratch("unchanged");
    mkdirSync(join(unchanged, "src"));
    copyFileSync(join(REPO_ROOT, "src", "journey-grade-schema.ts"), join(unchanged, "src", "journey-grade-schema.ts"));
    expect(exit(unchanged)).toBe(1);
    expect(exit(scratch("missing"))).toBe(127);
  });
});

// GitLab #1918. Operator ruling 2026-11-18: one inventory row per parametrised source call. The run
// rows here come from the production binder over the results a framework reports for such a file,
// so the grade is followed from discovery through binding to the rendered row.
describe("a parametrised test is graded as the one row of its source call (GitLab #1918)", () => {
  const SPEC = "e2e/failing.spec.ts";
  const passed = { status: "passed" as const, retry: 0 };
  const failed = { status: "failed" as const, retry: 0, error: { message: "Error: expect(received).not.toBe(expected)" } };
  const result = (titlePath: string[], outcome: typeof passed | typeof failed): FlattenedSpec => ({ path: SPEC, titlePath, projectName: "", results: [outcome] });
  const REPORTED = [
    result(["literal title"], passed), result(["adds 1"], passed), result(["adds 2"], passed),
    result(["as owner", "opens the dashboard"], passed), result(["as guest", "opens the dashboard"], failed),
    result(["annotations are not tests", "runs once"], passed),
  ];
  let planned: RunFixture;
  let executed: RunFixture;

  /** The run a framework report with these results leaves behind, bound by the runner's own binder and held to its validator. */
  function bound(fixture: RunFixture, specs: FlattenedSpec[]): RunFixture {
    const run = structuredClone(fixture.run);
    const task = run.tasks[0]!;
    const rows = buildHealthRows(fixture.inventory, run.tasks, new Map([[task.id, { taskId: task.id, specs, repeatEach: 1, retries: 0 }]]), (text) => text);
    Object.assign(run, { suites: rows.suites, projects: rows.projects, tests: rows.tests, reportOnlyTests: rows.reportOnlyTests, conservation: rows.conservation, summary: { ...rows.summary, tasks: run.summary.tasks } });
    const problems = validateJourneyRunArtifactV1(run, fixture.inventory);
    if (problems.length > 0) throw new Error(`bound produced an artifact the runner's validator refuses:\n${problems.join("\n")}`);
    return { ...fixture, run, runText: `${JSON.stringify(run, null, 2)}\n` };
  }
  const at = (fixture: RunFixture, line: number) => fixture.inventory.tests.find((test) => test.location.line === line)!;
  const row = (graded: JourneyGradeV1, fixture: RunFixture, line: number) => graded.tests.find((test) => test.id === at(fixture, line).id)!;

  beforeAll(async () => {
    const target = materialize("failing");
    copyFileSync(join(REPO_ROOT, "src", "__fixtures__", "journey-parametrised", "playwright.spec.ts.txt"), join(target, SPEC));
    planned = await planOnly(target);
    executed = bound(planned, REPORTED);
  });

  it("the fixture holds a literal test at line 3, a computed title at 6, a test under a computed suite title at 13 and a literal at 22", () => {
    expect(planned.inventory.tests.map((test) => [test.location.line, test.titlePath.join(" › "), test.parametrised?.form ?? "literal"]).sort((a, b) => Number(a[0]) - Number(b[0]))).toEqual([
      [3, "literal title", "literal"], [6, "adds ${n}", "computed-title"], [13, "as ${role} › opens the dashboard", "computed-title"], [22, "annotations are not tests › runs once", "literal"],
    ]);
  });

  it("says each parametrised test's status and all ten evidence cells, with the generated tests it was read from, and lists none as report-only", () => {
    const graded = grade(executed);
    expect(graded.reportOnlyTests).toEqual([]);
    expect(graded.ledger).toMatchObject({ ok: true, tests: { input: 4, graded: 4 }, reportOnlyTests: { input: 0, graded: 0 } });
    expect(row(graded, executed, 6)).toMatchObject({
      titlePath: ["adds ${n}"], status: "passing", runHealth: "passing", reason: null, evidence: { denominator: 2, passed: 2 },
      parametrised: { form: "computed-title", generatedCases: [{ titlePath: ["adds 1"], projectName: "", runHealth: "passing" }, { titlePath: ["adds 2"], projectName: "", runHealth: "passing" }] },
    });
    // One generated test passed and one failed: the call is failing, and the row shows which.
    expect(row(graded, executed, 13)).toMatchObject({
      titlePath: ["as ${role}", "opens the dashboard"], status: "failing", runHealth: "failing", evidence: { denominator: 2, passed: 1, failed: 1 },
      diagnostics: ["Error: expect(received).not.toBe(expected)"],
      parametrised: { form: "computed-title", generatedCases: [{ titlePath: ["as guest", "opens the dashboard"], runHealth: "failing" }, { titlePath: ["as owner", "opens the dashboard"], runHealth: "passing" }] },
    });
    for (const line of [6, 13]) {
      const test = row(graded, executed, line);
      expect(Object.keys(test.quality).sort()).toEqual([...JOURNEY_QUALITY_DIMENSIONS].sort());
      for (const cell of Object.values(test.quality)) expect(cell.status === "examined" ? cell.observation : `${cell.reason}${cell.falsifier}`).toBeTruthy();
      expect(test.quality.retries).toMatchObject({ status: "examined", observation: expect.stringContaining("2 result(s) across 2 generated test(s) of this parametrised call by single-run") });
    }
    // A literal test is graded as before and carries no parametrised field.
    expect(row(graded, executed, 3)).toMatchObject({ status: "passing", quality: { retries: { observation: expect.stringMatching(/^1 result\(s\) by single-run/) } } });
    expect(row(graded, executed, 3)).not.toHaveProperty("parametrised");
    expect(graded.tier.examinedUnits).toEqual(expect.arrayContaining([{ subject: "tests", count: 4 }, { subject: "tests-with-verdict", count: 4 }]));
  });

  it("a client confirmation maps a parametrised test to a journey by its id", () => {
    const graded = grade(executed, { confirmationText: confirmation(executed, [{ id: "dashboard", title: "Open the dashboard", testIds: [at(executed, 13).id] }, { id: "cart", title: "Add to cart", testIds: [at(executed, 6).id] }]) });
    expect(graded.confirmation.state).toBe("bound");
    expect(Object.fromEntries(graded.journeys.map((journey) => [journey.id, journey.status]))).toEqual({ cart: "passing", dashboard: "failing" });
    expect(row(graded, executed, 13)).toMatchObject({ criticality: "client-confirmed", journeyIds: ["dashboard"] });
  });

  it("links a test-intent finding inside a parametrised test's body to its row, and to no other", () => {
    // Line 7 is inside the loop's test body; line 14 is inside the test under the computed suite title.
    const findings = [weakFinding(`${SPEC}:7`, "M8 — Tautological assertion", "M8-03"), weakFinding(`${SPEC}:14`, "M8 — Production-independent assertion", "M8-09")];
    const graded = grade(executed, { testIntentText: JSON.stringify(findings) });
    expect(row(graded, executed, 6)).toMatchObject({
      status: "weakly-asserted", runHealth: "passing", reason: { reasonCode: "weak-assertion-finding" },
      quality: { assertions: { status: "examined", observation: expect.stringContaining("1 test-intent finding(s) are located inside this test"), refs: [`M8-03 (M8 — Tautological assertion) at ${SPEC}:7`] } },
    });
    // A failing run stays failing; the finding is still its evidence.
    expect(row(graded, executed, 13)).toMatchObject({ status: "failing", quality: { assertions: { status: "examined", refs: [`M8-09 (M8 — Production-independent assertion) at ${SPEC}:14`] } } });
    for (const line of [3, 22]) expect(row(graded, executed, line)).toMatchObject({ status: "passing", quality: { assertions: { status: "examined", observation: expect.stringContaining("No test-intent finding is located inside this test."), refs: [] } } });
    expect(graded.inputs.testIntent).toMatchObject({ state: "consumed", findings: 2, linked: 2 });
  });

  it("when the call was edited after discovery, or its source is not readable, the row says its body was not attributed", () => {
    const findings = JSON.stringify([weakFinding(`${SPEC}:7`, "M8 — Tautological assertion", "M8-03")]);
    const source = readFileSync(join(executed.target, SPEC), "utf8");
    // Same position, another title template: the call there is not the one discovery recorded.
    const retitled = grade(executed, { testIntentText: findings, readSource: (path) => (path === SPEC ? source.replace("`adds ${n}`", "`sums ${n}`") : undefined) });
    expect(row(retitled, executed, 6)).toMatchObject({ status: "passing", quality: { assertions: { status: "not-assessed", reason: expect.stringContaining(`the discovered test no longer starts at ${SPEC}:6:3`) } } });
    const unread = grade(executed, { testIntentText: findings, readSource: () => undefined });
    expect(row(unread, executed, 6)).toMatchObject({ status: "passing", quality: { assertions: { status: "not-assessed", reason: expect.stringContaining(`${SPEC} is not readable from the graded target`) } } });
  });

  it("a parametrised test with no generated result in the report says it was not observed and why, and the tier is not complete", () => {
    const partial = bound(planned, REPORTED.filter((spec) => !spec.titlePath[0]!.startsWith("adds ")));
    const graded = grade(partial);
    expect(row(graded, partial, 6)).toMatchObject({
      status: "present-unrun", runHealth: "present-unrun", parametrised: { form: "computed-title", generatedCases: [] },
      reason: { reasonCode: "not-observed", reason: expect.stringContaining("No result in the framework report has a title this parametrised test can generate"), falsifier: expect.stringContaining("list mode") },
      quality: { retries: { status: "not-assessed", reason: expect.stringContaining("no executed result (not-observed)") } },
    });
    expect(graded.tier.execution).not.toBe("complete");
    expect(graded.tier.reasons).toEqual(expect.arrayContaining([expect.objectContaining({ reasonCode: "not-observed", population: 1 })]));
  });

  it("the rendered report shows the row under the title its source writes, with each generated test, and reconciles", () => {
    const graded = grade(executed, { testIntentText: "[]", confirmationText: confirmation(executed, [{ id: "dashboard", title: "Open the dashboard", testIds: [at(executed, 13).id] }]) });
    const html = buildHtml(assemble(graded));
    const body = section(html);
    expect(body).toContain("as ${role} › opens the dashboard [parametrised: 2 generated test(s) in this run]: Failing (client-confirmed)");
    expect(body).toContain("adds ${n} [parametrised: 2 generated test(s) in this run]: Passing (unconfirmed candidate)");
    expect(body).toContain("literal title: Passing (unconfirmed candidate)");
    const loopRow = new RegExp(`<article data-journey-population="tests" data-journey-id="${row(graded, executed, 6).id}">[\\s\\S]*?</article>`).exec(body)![0];
    expect(loopRow).toContain("<dt>parametrised / form</dt>");
    expect(loopRow).toContain(">computed-title</span>");
    for (const title of ["adds 1", "adds 2"]) expect(loopRow).toContain(`>${title}</span>`);
    expect(loopRow).toContain("<dt>parametrised / generated Cases / [2] / run Health</dt>");
    // Nothing the framework reported is left outside a discovered row.
    expect(body.slice(body.indexOf("<h3>Tests the framework reported that discovery did not list</h3>"), body.indexOf("<h3>Who owns each evidence dimension</h3>"))).toContain("<p data-journey-empty>None in this run.</p>");
    expect(reconcile(graded, html).errors).toEqual([]);
    // Seeded loss: a generated test dropped from the rendered row fails the reconciliation by the row's identity.
    const dropped = html.replace(loopRow, loopRow.replace(/<div class="readiness-field"><dt>parametrised \/ generated Cases \/ \[2\] \/ run Health<\/dt>[\s\S]*?<\/div>/, ""));
    expect(dropped).not.toBe(html);
    expect(reconcile(graded, dropped).errors.join("\n")).toContain(row(graded, executed, 6).id);
  });

  it("the grade validator holds the parametrised field to its shape and to the run state it explains", () => {
    const graded = grade(executed);
    const index = graded.tests.findIndex((test) => test.id === at(executed, 6).id);
    const mutated = (change: (test: Record<string, unknown>) => void): string => {
      const copy = structuredClone(graded);
      change(copy.tests[index] as unknown as Record<string, unknown>);
      return validateJourneyCoverageV1(copy).join("\n");
    };
    expect(validateJourneyCoverageV1(graded)).toEqual([]);
    expect(mutated((test) => { test.parametrised = { form: "loop", generatedCases: [] }; })).toMatch(/parametrised\.form: expected each or computed-title[\s\S]*a passing parametrised test requires a generated test in that state/);
    expect(mutated((test) => { test.parametrised = { form: "each", generatedCases: [{ titlePath: ["adds 1"], projectName: "", runHealth: "passing", line: 6 }] }; })).toMatch(/generatedCases\[0\]: unexpected field line/);
    expect(mutated((test) => { test.parametrised = { form: "each", generatedCases: [{ titlePath: [], projectName: "", runHealth: "green" }] }; })).toMatch(/titlePath: expected non-empty string array[\s\S]*runHealth: unsupported run state/);
    expect(mutated((test) => { test.generatedCases = []; })).toMatch(/unexpected field generatedCases/);
  });
});

describe("the journey tier's verdict feeds M8's degradation (#1160 criterion 4)", () => {
  it("a planned, unstarted run is not-run with the reason and falsifier, and says how many tests have no verdict", () => {
    const graded = grade(failing);
    expect(graded.tier.execution).toBe("not-run");
    expect(graded.tier.examinedUnits).toEqual([
      { subject: "workspaces", count: failing.inventory.summary.workspaces }, { subject: "suites", count: 1 }, { subject: "projects", count: failing.inventory.summary.projects },
      { subject: "tests", count: 2 }, { subject: "tests-with-verdict", count: 0 }, { subject: "confirmed-journeys", count: 0 },
    ]);
    const verdict = journeyTierVerdict(graded);
    expect(verdict.scope).toBe("journey tier graded 2 discovered end-to-end test(s) in 1 suite(s), 0 with a run verdict");
    expect(verdict.note).toMatch(/^journey tier not run: 2 of 2 discovered end-to-end test\(s\) have no run verdict; /);
    expect(verdict.note).toContain("[falsifier: ");
  });

  it("a run where every test reached a verdict is complete and adds nothing to M8, failing tests included", () => {
    const [first, second] = failing.inventory.tests;
    const graded = grade(settled(withVerdicts(failing, { [first!.id]: { health: "passing" }, [second!.id]: { health: "failing" } })));
    expect(graded.blockers.filter((row) => row.degradesTier)).toEqual([]);
    expect(graded.tier).toMatchObject({ execution: "complete", reasons: [] });
    expect(journeyTierVerdict(graded)).toEqual({ scope: "journey tier graded 2 discovered end-to-end test(s) in 1 suite(s), 2 with a run verdict" });
  });

  it("one test without a verdict keeps the tier short of complete even when the other passed", () => {
    const [first] = failing.inventory.tests;
    const graded = grade(withVerdicts(failing, { [first!.id]: { health: "passing" } }));
    expect(graded.tier.execution).not.toBe("complete");
    expect(graded.tier.reasons.length).toBeGreaterThan(0);
    expect(journeyTierVerdict(graded).note).toMatch(/1 of 2 discovered end-to-end test\(s\) have no run verdict/);
  });

  it("a target with no end-to-end suite is a complete answer, not a degraded tier", () => {
    const graded = grade(empty);
    expect(graded.tests).toEqual([]);
    expect(graded.tier).toMatchObject({ execution: "no-suites", reasons: [] });
    // No lockfile here, so discovery could not resolve a package manager. That blocks running a
    // suite and there is none; with a suite present the same observation does degrade the tier.
    expect(graded.blockers.find((row) => row.reasonCode === "package-manager-unresolved")).toMatchObject({ degradesTier: false });
    expect(graded.blockers.every((row) => !row.degradesTier)).toBe(true);
    expect(journeyTierVerdict(graded)).toEqual({ scope: `journey tier examined ${empty.inventory.summary.workspaces} workspace(s) and discovered no end-to-end suite` });
  });

  it("when nothing was discovered because discovery was blocked, the reason names what blocked it, not a count of zero tests", async () => {
    const karma = scratch("karma");
    writeFileSync(join(karma, "package.json"), `${JSON.stringify({ name: "karma-only", private: true })}\n`);
    writeFileSync(join(karma, "package-lock.json"), `${JSON.stringify({ name: "karma-only", lockfileVersion: 3, requires: true, packages: {} })}\n`);
    writeFileSync(join(karma, "karma.conf.js"), "module.exports = (config) => config.set({ frameworks: ['jasmine'] });\n");
    const unsupported = grade(await planOnly(karma));
    expect(unsupported.tests).toEqual([]);
    expect(unsupported.tier).toMatchObject({ execution: "discovery-blocked", reasons: [{ reasonCode: "unsupported-framework", reason: "Discovery found karma.conf.js in the repository root, a config for a test framework Harvey has no end-to-end adapter for, so no suite was read from it.", falsifier: "Register a production adapter for this config family and rerun discovery." }] });
    const note = journeyTierVerdict(unsupported).note!;
    expect(note).toBe("journey tier blocked at discovery: no end-to-end test was discovered. Discovery found karma.conf.js in the repository root, a config for a test framework Harvey has no end-to-end adapter for, so no suite was read from it. [unsupported-framework; falsifier: Register a production adapter for this config family and rerun discovery.]");
    expect(note).not.toContain("0 of 0");

    const broken = scratch("broken-workspace");
    mkdirSync(join(broken, "packages", "app"), { recursive: true });
    writeFileSync(join(broken, "package.json"), `${JSON.stringify({ name: "mono", private: true, workspaces: ["packages/*"] })}\n`);
    writeFileSync(join(broken, "package-lock.json"), `${JSON.stringify({ name: "mono", lockfileVersion: 3, requires: true, packages: {} })}\n`);
    writeFileSync(join(broken, "packages", "app", "package.json"), "{ not json");
    const unreadable = grade(await planOnly(broken));
    expect(unreadable.tests).toEqual([]);
    expect(unreadable.tier.execution).toBe("discovery-blocked");
    expect(unreadable.tier.reasons.map((row) => row.reasonCode)).toContain("workspace-inventory-incomplete");
    expect(journeyTierVerdict(unreadable).note).toMatch(/^journey tier blocked at discovery: no end-to-end test was discovered\. The workspace manifest packages\/app\/package\.json could not be read, so discovery could not list that workspace's end-to-end suites\. \[workspace-inventory-incomplete; falsifier: Restore a readable JSON manifest at this path, then rerun discovery\.\]/);
    expect(journeyTierVerdict(unreadable).note).not.toContain("0 of 0");
  });

  it("the committed clean-run grade other probe doubles read is what the grader produces for an empty package", () => {
    const committed = JSON.parse(readFileSync(join(REPO_ROOT, "src", "__fixtures__", "journey-grade", "no-suite.grade.json"), "utf8")) as JourneyGradeV1;
    const fresh = grade(empty);
    // The run artifact carries its own timestamps, so they and its digest are what two runs differ in.
    expect({ ...committed, inputs: { ...committed.inputs, runSha256: fresh.inputs.runSha256, run: fresh.inputs.run } }).toEqual(fresh);
  });

  it("a tier that produced no grade always degrades M8, with its reason, provenance and falsifier", () => {
    const verdict = journeyTierVerdict(journeyCoverageNotAssessed("journey-grader-failed", "The journey grader exited non-zero (exit code 1)", "MEASURED", "pnpm grade-journeys --target /t"));
    expect(verdict.note).toBe("journey tier not assessed (journey-grader-failed): The journey grader exited non-zero (exit code 1) [MEASURED; falsifier: pnpm grade-journeys --target /t]");
  });

  it("the artifact cannot claim a complete tier over a test with no verdict", () => {
    const graded = structuredClone(grade(failing));
    graded.tier = { ...graded.tier, execution: "complete", reasons: [] };
    expect(validateJourneyCoverageV1(graded)).toContain("journeyCoverage.tier.execution: complete while a test, blocker or confirmation is unresolved");
  });
});

// The real M8 probe inside the real runAudit; the other nine modules are stubs, so every M8 status
// below is the probe's own. A no-suite mutation verdict is M8's one unconditional `ran` (#754), so
// any partial is the journey tier's doing.
describe("M8's journey tier degrades the module and always delivers its record (#1160 criterion 4)", () => {
  type Child = { ok: boolean; output: string };
  const mutationRan = { finding: { id: "M8-00" }, moduleRecord: { status: "partial" as const, noSuite: true, note: "No automated test suite found." } };
  const staticRan: Child = { ok: true, output: "loaded 42 source files (30 product source, 2 config, 10 test/story) from /target\nidentified 40 source files across the polyglot inventory" };
  const others: ModuleRunner[] = AUDIT_MODULES.filter((module) => module !== "M8").map((module) => ({ module, producers: [], run: () => ({ status: "ran" as const, detail: `stub ${module}` }) }));
  const m8Runner = AUDIT_RUNNERS.find((runner) => runner.module === "M8")!;
  const noSuite = (): Child => ({ ok: true, output: JSON.stringify(grade(empty)) });
  const m8Ctx = (journey: Child, over: Partial<RunContext> = {}): RunContext => {
    const written = new Map<string, string>();
    const exec: RunContext["exec"] = over.exec ?? (async (_command, argv) => (argv.includes("grade-journeys") ? journey : argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(mutationRan) } : staticRan));
    return {
      targetDir: "/target", env, exists: () => true, captureDir: "/capture", readFindings: () => [], ...over,
      // grade-journeys writes its grade to --out; the double keeps it in memory under that path.
      exec: async (command, argv, options) => {
        const result = await exec(command, argv, options);
        const at = argv.indexOf("--out");
        if (!argv.includes("grade-journeys") || !result.ok || !result.output || at < 0) return result;
        written.set(argv[at + 1]!, result.output);
        return { ...result, output: "" };
      },
      readArtifact: (path) => (written.has(path) ? JSON.parse(written.get(path)!) : path.endsWith("M8.json") ? mutationRan : undefined),
    };
  };
  const m8Of = async (context: RunContext) => {
    const result = await runAudit([...others, m8Runner], context);
    return { m8: result.recorded.find((row) => row.module === "M8")!, coverage: result.journeyCoverage, result };
  };

  it("no end-to-end suite: M8 reads ran and the journey record says nothing was there to run", async () => {
    const { m8, coverage } = await m8Of(m8Ctx(noSuite()));
    expect(m8.status).toBe("ran");
    expect(coverage).toMatchObject({ state: "graded", tier: { execution: "no-suites", reasons: [] } });
  });

  it("suites discovered and not run: M8 is partial, never ran, with the count, the reason and the falsifier", async () => {
    const unrun = grade(failing);
    const { m8, coverage } = await m8Of(m8Ctx({ ok: true, output: JSON.stringify(unrun) }));
    expect(m8.status).toBe("partial");
    expect(m8.reason).toContain("journey tier not run: 2 of 2 discovered end-to-end test(s) have no run verdict");
    expect(m8.reason).toContain(`[falsifier: ${unrun.tier.reasons[0]!.falsifier}]`);
    // This run captured the test-intent tier's findings (none), so the record says they were consumed.
    expect(coverage).toMatchObject({
      state: "graded", tier: unrun.tier, ledger: unrun.ledger, blockers: unrun.blockers, inputs: { testIntent: { state: "consumed", findings: 0, linked: 0 } },
      tests: unrun.tests.map((row) => ({ id: row.id, status: row.status, runHealth: row.runHealth, reason: row.reason })),
    });
  });

  it("every discovered test reached a verdict: the journey tier adds nothing, failing tests included", async () => {
    const [first, second] = failing.inventory.tests;
    const complete = grade(settled(withVerdicts(failing, { [first!.id]: { health: "failing" }, [second!.id]: { health: "passing" } })));
    const { m8, coverage } = await m8Of(m8Ctx({ ok: true, output: JSON.stringify(complete) }));
    expect(m8.status).toBe("ran");
    expect(coverage).toMatchObject({ tier: { execution: "complete" }, tests: [{ status: "failing" }, { status: "passing" }] });
  });

  it("a grader that failed: M8 is partial and a not-assessed record carries how it failed", async () => {
    const { m8, coverage } = await m8Of(m8Ctx({ ok: false, output: "Journey grading failed: Journey grade inputs refused:\nartifact.schemaVersion: expected 1" }));
    expect(m8.status).toBe("partial");
    // GitLab #2195: the client's row names the target `<target>`, not the operator's absolute path.
    expect(m8.reason).toMatch(/journey tier not assessed \(journey-grader-failed\): The journey grader exited non-zero: .*artifact\.schemaVersion: expected 1 \[MEASURED; falsifier: pnpm grade-journeys --target <target> --run-out \/capture\/M8-journey-run --out \/capture\/M8-journeys\.json\]/s);
    expect(coverage).toMatchObject({ state: "not-assessed", reasonCode: "journey-grader-failed", provenance: "MEASURED" });
  });

  it("a grader that exited 0 and left no valid grade: M8 is partial, never clean", async () => {
    for (const output of ["", JSON.stringify({ schemaVersion: 1, kind: "harvey-journey-grade", state: "graded" }), JSON.stringify({ schemaVersion: 1, kind: "harvey-journey-grade", state: "not-assessed", reasonCode: "x", reason: "y", provenance: "MEASURED", falsifier: "z" })]) {
      const { m8, coverage } = await m8Of(m8Ctx({ ok: true, output }));
      expect(m8.status, output.slice(0, 40)).toBe("partial");
      expect(m8.reason).toContain("journey tier not assessed (journey-grade-unreadable)");
      expect(coverage).toMatchObject({ state: "not-assessed", reasonCode: "journey-grade-unreadable" });
    }
  });

  it("the other two tiers blocked: the journey record is still delivered, and graded tests make M8 partial rather than unassessed", async () => {
    const blocked = (journey: Child): RunContext => m8Ctx(journey, { exec: async (_command, argv) => (argv.includes("grade-journeys") ? journey : { ok: false, output: "crash" }) });
    const none = await m8Of(blocked(noSuite()));
    expect(none.m8.status).toBe("requires-live-run");
    expect(none.coverage).toMatchObject({ state: "graded", tier: { execution: "no-suites" } });
    const unrun = grade(failing);
    const some = await m8Of(blocked({ ok: true, output: JSON.stringify(unrun) }));
    expect(some.m8.status).toBe("partial");
    expect(some.m8.detail).toBe("pnpm grade-journeys (journey tier) [examined 2 discovered end-to-end tests (journey tier)]");
    expect(some.m8.reason).toContain("mutation tier blocked and the test-intent tier could not scan either");
    expect(some.m8.reason).toContain("journey tier not run: 2 of 2");
    expect(some.coverage).toEqual(unrun);
  });

  it("starts a target process only under a grant: the default is a plan-only run, and each input is passed only when named", async () => {
    const seen: string[][] = [];
    const record = (over: Partial<RunContext>) => m8Ctx(noSuite(), {
      exec: async (_command, argv) => { if (argv.includes("grade-journeys")) seen.push(argv); return argv.includes("grade-journeys") ? noSuite() : argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(mutationRan) } : staticRan; },
      ...over,
    });
    await m8Of(record({}));
    await m8Of(record({ journey: { authorizationPath: "/grants/journeys.json", confirmationPath: "/client/journeys.json" } }));
    await m8Of(record({ journey: { runDir: "/runs/2026-11-10" } }));
    expect(seen).toEqual([
      ["grade-journeys", "--target", "/target", "--run-out", "/capture/M8-journey-run", "--out", "/capture/M8-journeys.json"],
      ["grade-journeys", "--target", "/target", "--run-out", "/capture/M8-journey-run", "--authorization", "/grants/journeys.json", "--confirmation", "/client/journeys.json", "--out", "/capture/M8-journeys.json"],
      ["grade-journeys", "--run", "/runs/2026-11-10", "--out", "/capture/M8-journeys.json"],
    ]);
  });

  it("reads the target's test source, so a finding inside a test body is linked to that test and to no other", async () => {
    const { fixture, path, findings } = inBody;
    const ungraded = grade(fixture);
    const { m8, coverage, result } = await m8Of(m8Ctx({ ok: true, output: JSON.stringify(ungraded) }, { targetDir: fixture.target, readFindings: (file) => (file.endsWith("M8-static.json") ? findings : []) }));
    if (coverage?.state !== "graded") throw new Error("expected a grade");
    const statusAt = (line: number) => coverage.tests.find((test) => test.location.line === line)!.status;
    expect([statusAt(3), statusAt(8), statusAt(12)]).toEqual(["weakly-asserted", "passing", "weakly-asserted"]);
    expect(coverage.inputs.testIntent).toMatchObject({ state: "consumed", findings: 2, linked: 2 });
    expect(coverage.tests.find((test) => test.location.line === 3)!.quality.assertions).toMatchObject({ refs: [expect.stringContaining(`(M8 — Tautological assertion) at ${path}:5`)] });
    // The tautology is delivered once as an M8 finding and named once on the journey row.
    expect(result.findingsByModule.M8?.filter((row) => row.taxonomy === "M8 — Tautological assertion")).toHaveLength(1);
    // The plan-only fixture has unresolved blockers, so M8 stays partial for the journey tier's own reason.
    expect(m8.status).toBe("partial");
  });

  it("links the test-intent tier's own captured findings: a passing test with a weak-assertion finding at its line is weakly asserted", async () => {
    const [first, second] = failing.inventory.tests;
    const passed = grade(withVerdicts(failing, { [first!.id]: { health: "passing" }, [second!.id]: { health: "passing" } }));
    const finding = weakFinding(`${first!.location.path}:${first!.location.line}`);
    const { coverage, result } = await m8Of(m8Ctx({ ok: true, output: JSON.stringify(passed) }, { readFindings: (path) => (path.endsWith("M8-static.json") ? [finding] : []) }));
    if (coverage?.state !== "graded") throw new Error("expected a grade");
    expect(coverage.inputs.testIntent).toMatchObject({ state: "consumed", findings: 1, linked: 1 });
    expect(coverage.tests.find((row) => row.id === first!.id)).toMatchObject({ status: "weakly-asserted", quality: { assertions: { refs: [`M8-07 (M8 — Snapshot-only test) at ${finding.location}`] } } });
    expect(coverage.tests.find((row) => row.id === second!.id)).toMatchObject({ status: "passing" });
    // The linked finding is the same row M8 delivers as a finding: one signal, one definition.
    expect(result.findingsByModule.M8?.filter((row) => row.id === "M8-07")).toHaveLength(1);
  });
});

describe("a journey grade is not Functional Proof (#1160 criterion 7)", () => {
  it("states what it assesses and refuses to be an independent proof", () => {
    const graded = grade(failing);
    expect(graded.subject).toEqual({ assesses: "client-existing-tests", independentProof: false });
    const claimed = structuredClone(graded) as unknown as { subject: { independentProof: boolean } };
    claimed.subject.independentProof = true;
    expect(validateJourneyCoverageV1(claimed)).toContain("journeyCoverage.subject: a journey grade assesses the client's existing tests and is never an independent proof");
  });

  it("carries no Functional Proof contract field and no finding severity or taxonomy", () => {
    const keys = new Set<string>();
    const walk = (value: unknown): void => {
      if (Array.isArray(value)) value.forEach(walk);
      else if (value && typeof value === "object") for (const [key, nested] of Object.entries(value)) { keys.add(key); walk(nested); }
    };
    walk(confirmed);
    // `assertions` is also a quality dimension name here, so it is the one Functional Proof field name not checked.
    for (const key of ["severity", "taxonomy", "approval", "businessIntent", "mutationAuthority", "steps"]) expect(keys.has(key), `journey grade carries ${key}`).toBe(false);
    expect(JSON.stringify(confirmed)).not.toContain("FunctionalJourneyV1");
  });

  it("the grader and its delivery modules import nothing from the Functional Proof tree, and the reverse", () => {
    for (const file of ["src/journey-grade.ts", "src/journey-grade-schema.ts", "src/journey-coverage-delivery.ts", "src/cli/grade-journeys.ts"]) {
      expect(readFileSync(join(REPO_ROOT, file), "utf8"), file).not.toMatch(/from "[^"]*functional-proof/);
    }
    for (const file of ["src/functional-proof/journey-schema.ts", "src/cli/functional-proof-plan.ts"]) {
      expect(readFileSync(join(REPO_ROOT, file), "utf8"), file).not.toMatch(/from "[^"]*journey-(?:grade|coverage)/);
    }
  });

  it("the report says so, and the reconciliation fails without that statement", () => {
    const html = buildHtml(assemble(confirmed));
    expect(section(html)).toContain("It is not Functional Proof: a passing row says the client's test passed in this run, and does not say Harvey independently proved that the application journey works.");
    const stripped = html.replace(/<p data-journey-subject>[\s\S]*?<\/p>/, "");
    expect(reconcile(confirmed, stripped).errors).toContain("journey coverage: the statement that this assesses the client's tests and is not an independent proof did not reach the section");
  });
});

describe("probe -> assembled document (#1160 criterion 5)", () => {
  it("the assembler carries the journey record unchanged and admission accepts the document", () => {
    const doc = assemble(confirmed);
    expect(doc.journeyCoverage).toEqual(confirmed);
    expect(validateFindings(doc)).toEqual({ ok: true, errors: [] });
    const ledger = journeyCoverageAssemblyLedger(confirmed, doc.journeyCoverage);
    expect(ledger).toMatchObject({ ok: true, errors: [], populations: { journeys: { produced: 2, delivered: 2, accountedFor: 0 }, tests: { produced: 2, delivered: 2, accountedFor: 0 } } });
    expect(JSON.parse(JSON.stringify(doc)).journeyCoverage, "the JSON export keeps the record").toEqual(confirmed);
  });

  it("dropped-at-assembly control: the real assembler's document balances the ledger, and one assembled without the record fails it naming every lost row", () => {
    // Direction 1 is the production seam: this line fails when the assembler stops carrying the record.
    expect(journeyCoverageAssemblyLedger(confirmed, assemble(confirmed).journeyCoverage)).toMatchObject({ ok: true, errors: [] });
    // Direction 2 is the seeded loss: the ledger itself notices a record that did not arrive.
    const ledger = journeyCoverageAssemblyLedger(confirmed, assemble().journeyCoverage);
    expect(ledger.ok).toBe(false);
    expect(ledger.errors).toContain("journey coverage: produced by the M8 probe and absent from the assembled document");
    for (const row of [...confirmed.journeys, ...confirmed.tests, ...confirmed.suites, ...confirmed.blockers]) expect(ledger.errors.join("\n")).toContain(`missing ${row.id}`);
    expect(ledger.populations.tests).toEqual({ produced: 2, delivered: 0, accountedFor: 0 });
  });

  it("seeded loss: one dropped row, one changed reason and one invented row each fail by identity", () => {
    const dropped = structuredClone(confirmed);
    const [lost] = dropped.blockers.splice(0, 1);
    expect(journeyCoverageAssemblyLedger(confirmed, dropped).errors).toContain(`blockers: missing ${lost!.id}`);
    const reworded = structuredClone(confirmed);
    reworded.journeys.find((row) => row.id === "refund")!.reason!.reason = "No test covers this.";
    expect(journeyCoverageAssemblyLedger(confirmed, reworded).errors).toContain("journeys: changed delivered content refund");
    const invented = structuredClone(confirmed);
    invented.reportOnlyTests.push({ id: "journey-report-only:ffff", taskId: confirmed.repetitions[0]!.taskId, path: "e2e/x.spec.ts", titlePath: ["x"], projectName: "", runHealth: "passing" });
    expect(journeyCoverageAssemblyLedger(confirmed, invented).errors).toContain("reportOnlyTests: invented journey-report-only:ffff");
  });

  it("seeded loss: a not-assessed disclosure that fails to arrive is a loss too", () => {
    const gap = journeyCoverageNotAssessed("journey-grader-failed", "The journey grader exited non-zero (exit code 1)", "MEASURED", "pnpm grade-journeys --target /t");
    expect(journeyCoverageAssemblyLedger(gap, assemble(gap).journeyCoverage).ok).toBe(true);
    expect(journeyCoverageAssemblyLedger(gap, undefined).errors).toEqual(["journey coverage: produced by the M8 probe and absent from the assembled document"]);
  });

  it("the assembler and admission refuse a malformed record instead of rendering a blank section", () => {
    const broken = structuredClone(confirmed) as unknown as { ledger: { ok: boolean } };
    broken.ledger.ok = false;
    expect(() => assemble(broken as unknown as JourneyCoverageV1)).toThrow(/journeyCoverage\.ledger\.ok: a grade whose populations do not conserve is refused/);
    expect(validateFindings({ ...assemble(confirmed), journeyCoverage: broken }).errors).toContain("journeyCoverage.ledger.ok: a grade whose populations do not conserve is refused");
    expect(() => buildHtml({ ...assemble(confirmed), journeyCoverage: broken as unknown as JourneyCoverageV1 })).toThrow(/Invalid journey coverage/);
  });
});

describe("assembled document -> rendered report (#1160 criterion 5)", () => {
  it("renders every status with its original reason and falsifier, and the rendered rows reconcile with the record", () => {
    const html = buildHtml(assemble(confirmed));
    const body = section(html);
    const failed = confirmed.tests.find((row) => row.status === "failing")!;
    expect(body).toContain("Checkout: Failing (client-confirmed)");
    expect(body).toContain("Refund an order: Absent (client-confirmed)");
    expect(body).toContain(`${failed.titlePath.join(" › ")}: Failing (client-confirmed)`);
    expect(body).toContain("The client confirmed this journey and mapped no discovered test to it.");
    for (const blocker of confirmed.blockers) { expect(body).toContain(blocker.reasonCode); expect(body).toContain(escaped(blocker.falsifier)); }
    // "No Cypress suite here" blocked nothing, so it is not listed as a reason a test has no verdict.
    const blocked = body.slice(body.indexOf("<h3>Blockers</h3>"), body.indexOf("<h3>Where there was nothing to run</h3>"));
    const nothing = body.slice(body.indexOf("<h3>Where there was nothing to run</h3>"), body.indexOf("<h3>Repetitions and order</h3>"));
    expect(blocked).toContain("Blocker from authorization: authorization-absent");
    expect(blocked).not.toContain("absent-suite");
    expect(nothing).toContain("Nothing to run (discovery): absent-suite");
    expect(nothing).not.toContain("Blocker from");
    // The reason a reader sees is a sentence; discovery's raw scope is kept beside it under its own label.
    expect(nothing).toContain("Discovery looked for a Cypress end-to-end suite in the repository root and found none.");
    expect(nothing).toContain("<dt>discovery Scope</dt>");
    expect(nothing).not.toMatch(/<dt>reason<\/dt><dd><span[^>]*>\.<\/span>/);
    // A group with no rows states it: this record has no test the framework reported outside discovery.
    expect(body.slice(body.indexOf("<h3>Tests the framework reported that discovery did not list</h3>"), body.indexOf("<h3>Who owns each evidence dimension</h3>"))).toContain("<p data-journey-empty>None in this run.</p>");
    expect(blocked).not.toContain("data-journey-empty");
    const check = reconcile(confirmed, html);
    expect(check.errors).toEqual([]);
    expect(check.ledger?.populations).toEqual(Object.fromEntries(Object.entries(journeyCoveragePopulations(confirmed)).map(([name, units]) => [name, { produced: units.length, delivered: units.length, accountedFor: 0 }])));
  });

  it("keeps unconfirmed candidates visibly apart from client-confirmed journeys", () => {
    const body = section(buildHtml(assemble(confirmed)));
    const candidate = confirmed.tests.find((row) => row.criticality === "unconfirmed")!;
    expect(body).toContain(`${candidate.titlePath.join(" › ")}: Passing (unconfirmed candidate)`);
    const candidates = body.slice(body.indexOf("<h3>Unconfirmed candidate journeys</h3>"), body.indexOf("<h3>Suites and projects</h3>"));
    expect(candidates).toContain(`data-journey-id="${candidate.id}"`);
    expect(candidates).toContain("Their criticality is not confirmed.");
    expect(candidates).not.toContain("(client-confirmed)");
    expect(candidates).not.toMatch(/: Absent/);
    const mapped = body.slice(body.indexOf("<h3>Tests mapped to a client-confirmed journey</h3>"), body.indexOf("<h3>Unconfirmed candidate journeys</h3>"));
    expect(mapped).not.toContain(`data-journey-id="${candidate.id}"`);
  });

  it("seeded loss: removing one rendered row fails the reconciliation by identity and breaks the accounting", () => {
    const html = buildHtml(assemble(confirmed));
    const failed = confirmed.tests.find((row) => row.status === "failing")!;
    const without = html.replace(new RegExp(`<article data-journey-population="tests" data-journey-id="${failed.id}">[\\s\\S]*?</article>`), "");
    expect(without).not.toBe(html);
    const check = reconcile(confirmed, without);
    expect(check.ok).toBe(false);
    expect(check.errors).toContain(`tests: missing ${failed.id}`);
    expect(check.errors).toContain("journey accounting: declared totals differ from the actual rendered rows");
  });

  it("seeded loss: the renderer refuses to return a report whose journey section is short one row of the record", () => {
    // buildHtml reads the record twice for the machine-path pass (GitLab #3536), once to render and once to reconcile.
    // Handing it a record short one blocker for the render stands in for a section that dropped that row.
    const short = structuredClone(confirmed);
    const [lost] = short.blockers.splice(0, 1);
    short.ledger.blockers = { input: short.blockers.length, graded: short.blockers.length };
    let reads = 0;
    const doc = { ...assemble(confirmed) };
    Object.defineProperty(doc, "journeyCoverage", { enumerable: true, get: () => (reads++ === 2 ? short : confirmed) });
    expect(() => buildHtml(doc)).toThrow(new RegExp(`Invalid rendered journey coverage: .*blockers: missing ${lost!.id}`));
    expect(reads).toBe(4);
  });

  it("seeded loss: a reworded reason, a softened heading, a duplicated row and a dropped summary each fail", () => {
    const html = buildHtml(assemble(confirmed));
    const absent = confirmed.journeys.find((row) => row.id === "refund")!;
    expect(reconcile(confirmed, html.replace(absent.reason!.reason, "No test covers this.")).errors).toContain("journeys: changed delivered content refund");
    expect(reconcile(confirmed, html.replace("Checkout: Failing (client-confirmed)", "Checkout: Passing (client-confirmed)")).errors).toContain("journeys checkout: the visible status heading differs from the row");
    const row = new RegExp(`<article data-journey-population="journeys" data-journey-id="refund">[\\s\\S]*?</article>`).exec(html)![0];
    expect(reconcile(confirmed, html.replace(row, row + row)).errors).toContain("delivered.journeys: duplicate refund");
    expect(reconcile(confirmed, html.replace(/<article data-journey-summary>[\s\S]*?<\/article>/, "")).errors).toContain("journey summary: missing or duplicated region");
  });

  it("groups unconfirmed candidates beyond the cap, worst state first, and accounts for every grouped row", () => {
    const plan = planJourneyCoverageDelivery(many);
    expect(many.tests).toHaveLength(30);
    expect(plan.candidates).toHaveLength(JOURNEY_CANDIDATE_ROW_CAP);
    expect(plan.candidates.slice(0, 3).map((row) => row.status), "the three failing candidates are rows, never grouped").toEqual(["failing", "failing", "failing"]);
    expect(plan.rollups.map((row) => row.count)).toEqual([5]);
    expect(plan.dispositions).toHaveLength(5);
    const html = buildHtml(assemble(many));
    const check = reconcile(many, html);
    expect(check.errors).toEqual([]);
    expect(check.ledger?.populations.tests).toEqual({ produced: 30, delivered: 25, accountedFor: 5 });
    const [group] = plan.rollups;
    expect(section(html)).toContain(`5 further unconfirmed candidate(s): ${group!.status === "present-unrun" ? "Present, not run" : "Not assessed"}`);
    expect(section(html)).toContain(escaped(group!.reason!));
    // Without its group, a grouped row is in neither column.
    const ungrouped = reconcile(many, html.replace(/<article data-journey-rollup="[^"]*">[\s\S]*?<\/article>/, ""));
    expect(ungrouped.errors).toContain(`tests: missing ${plan.dispositions[0]!.id}`);
    expect(ungrouped.errors).toContain("journey coverage: missing, invented or out-of-section rollup group");
  });

  it("a tier that produced no grade renders its reason, provenance and falsifier, and claims no rows", () => {
    const gap = journeyCoverageNotAssessed("journey-grader-failed", "The journey grader exited non-zero (exit code 1): Journey grading failed", "MEASURED", "pnpm grade-journeys --target /t --run-out /c/M8-journey-run --out /c/M8-journeys.json");
    const html = buildHtml(assemble(gap));
    const body = section(html);
    expect(body).toContain("Journey Coverage was not assessed. The journey grader exited non-zero (exit code 1): Journey grading failed (journey-grader-failed) Provenance: MEASURED. What would change this: pnpm grade-journeys --target /t --run-out /c/M8-journey-run --out /c/M8-journeys.json");
    expect(body).not.toContain("data-journey-population");
    expect(reconcile(gap, html)).toEqual({ ok: true, ledger: null, errors: [] });
    expect(reconcile(gap, html.replace("exited non-zero (exit code 1)", "ran")).errors).toContain("journey coverage: the not-assessed reason, provenance or falsifier did not reach the section");
  });

  it("a document with an M8 row and no record says the journey evidence was not assessed; one with no ledger renders nothing", () => {
    const legacy = assemble();
    expect(legacy.journeyCoverage).toBeUndefined();
    expect(section(buildHtml(legacy))).toContain("This document carries no Journey Coverage record, so the client's end-to-end journey evidence was not assessed for it. (journey-coverage-field-absent)");
    expect(journeyCoverageSection(undefined, undefined)).toBe("");
    expect(buildHtml({ meta, findings: [] })).not.toContain('journey-coverage" data-journey-version');
    expect(reconcileJourneyCoverageHtml(undefined, undefined, "<html></html>")).toEqual({ ok: true, ledger: null, errors: [] });
  });
});

describe("the delivery ledger's arithmetic (#1160 criterion 5)", () => {
  it("covers every row population the grade carries, so a new population cannot ship outside the ledger", () => {
    const rowFields = Object.entries(confirmed).filter(([, value]) => Array.isArray(value)).map(([name]) => name).sort();
    expect(rowFields).toEqual([...JOURNEY_COVERAGE_POPULATIONS].sort());
    expect(Object.keys(journeyCoveragePopulations(confirmed)).sort()).toEqual(rowFields);
  });

  it("a row's digest is its content, whatever order its keys are written in", () => {
    expect(journeyCoverageJson({ b: 1, a: [{ d: 2, c: 3 }] })).toBe('{"a":[{"c":3,"d":2}],"b":1}');
    expect(journeyCoverageUnit("x", { b: 1, a: 2 })).toEqual(journeyCoverageUnit("x", { a: 2, b: 1 }));
    expect(journeyCoverageUnit("x", { a: 2, b: 1 }).sha256).not.toBe(journeyCoverageUnit("x", { a: 2, b: 2 }).sha256);
  });

  it("a grouped row counts exactly once: delivered and grouped, grouped but never produced, and grouped with other content all fail", () => {
    const produced = journeyCoveragePopulations(many);
    const plan = planJourneyCoverageDelivery(many);
    const grouped = new Set(plan.dispositions.map((row) => row.id));
    const delivered = { ...produced, tests: produced.tests.filter((unit) => !grouped.has(unit.id)) };
    expect(journeyCoverageLedger(produced, delivered, plan.dispositions)).toMatchObject({ ok: true, populations: { tests: { produced: 30, delivered: 25, accountedFor: 5 } } });
    const [first] = plan.dispositions;
    expect(journeyCoverageLedger(produced, produced, plan.dispositions).errors).toContain(`tests: multiply accounted for ${first!.id}`);
    expect(journeyCoverageLedger(produced, delivered, [...plan.dispositions, { ...first!, id: "journey-test:never-produced" }]).errors).toContain("tests: unproduced disposition journey-test:never-produced");
    expect(journeyCoverageLedger(produced, delivered, [{ ...first!, sha256: "0".repeat(64) }, ...plan.dispositions.slice(1)]).errors).toContain(`tests: changed rolled-up content ${first!.id}`);
  });
});

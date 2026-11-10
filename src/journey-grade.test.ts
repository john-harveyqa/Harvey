// M8 Journey Coverage grading (GitLab #1160): the converter, its controls and its tier verdict.
// The delivery seam (document, report, conservation) is journey-coverage-delivery.test.ts; the
// executed-run receipt is journey-grade.e2e.test.ts.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { journeyScratch, materializeJourneyFixture, planOnlyJourneyRun, removeJourneyScratch, withVerdicts, type JourneyRunFixture } from "./__tests__/journey-grade-fixtures.js";
import { detectTestIntentFindings } from "./detectors/test-intent.js";
import type { Finding } from "./findings.js";
import { JOURNEY_GRADE_STATUSES, JOURNEY_QUALITY_DIMENSIONS, JOURNEY_QUALITY_OWNERSHIP, WEAK_ASSERTION_TAXONOMIES, journeyCoverageNotAssessed, validateJourneyCoverageV1, type JourneyGradeV1 } from "./journey-grade-schema.js";
import { JourneyGradeInputError, gradeJourneys, journeyTierVerdict, linkTestIntentFindings } from "./journey-grade.js";
import { sha256Text } from "./journey-run-schema.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

let failing: JourneyRunFixture;
let multi: JourneyRunFixture;
let empty: JourneyRunFixture;

beforeAll(async () => {
  failing = await planOnlyJourneyRun(materializeJourneyFixture("failing"));
  multi = await planOnlyJourneyRun(materializeJourneyFixture("multi-project"));
  const bare = journeyScratch("no-suite");
  writeFileSync(join(bare, "package.json"), `${JSON.stringify({ name: "no-e2e", private: true })}\n`);
  empty = await planOnlyJourneyRun(bare);
});
afterAll(removeJourneyScratch);

const grade = (fixture: JourneyRunFixture, extra: { confirmationText?: string; testIntentText?: string } = {}): JourneyGradeV1 =>
  gradeJourneys({ inventoryText: fixture.inventoryText, runText: fixture.runText, ...extra });

const refusal = (run: () => unknown): string[] => {
  try { run(); } catch (error) {
    if (error instanceof JourneyGradeInputError) return error.problems;
    throw error;
  }
  return [];
};

const confirmation = (fixture: JourneyRunFixture, journeys: { id: string; title: string; testIds: string[] }[], over: Record<string, unknown> = {}): string =>
  JSON.stringify({ schemaVersion: 1, kind: "harvey-journey-confirmation", inventorySha256: sha256Text(fixture.inventoryText), confirmedBy: "Dana Ortiz, Head of Product", confirmedAt: "2026-11-09T15:00:00.000Z", source: "signed journey worksheet, engagement kickoff", journeys, ...over });

const weakFinding = (location: string, taxonomy = "M8 — Snapshot-only test", id = "M8-07"): Finding =>
  ({ id, title: "weak", severity: "Medium", confidence: "Likely", category: "Test quality", taxonomy, location, status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 4, safety: 5 });

describe("conversion conserves the discovery and run populations (#1160 criterion 1)", () => {
  it("closes every inventory suite, project and test, every run task and every blocker on exactly one graded row", () => {
    for (const fixture of [failing, multi, empty]) {
      const graded = grade(fixture);
      expect(graded.suites.map((row) => row.id)).toEqual(fixture.inventory.suites.map((row) => row.id));
      expect(graded.projects.map((row) => row.id)).toEqual(fixture.inventory.projects.map((row) => row.id));
      expect(graded.tests.map((row) => row.id)).toEqual(fixture.inventory.tests.map((row) => row.id));
      expect(graded.repetitions.map((row) => row.taskId)).toEqual(fixture.run.tasks.map((row) => row.id));
      expect(graded.ledger).toMatchObject({ ok: true, problems: [], suites: { input: fixture.inventory.suites.length, graded: fixture.inventory.suites.length }, tests: { input: fixture.inventory.tests.length, graded: fixture.inventory.tests.length } });
      expect(graded.inputs).toMatchObject({ inventorySha256: sha256Text(fixture.inventoryText), runSha256: sha256Text(fixture.runText) });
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
    inventory.schemaVersion = 2;
    expect(refusal(() => gradeJourneys({ inventoryText: JSON.stringify(inventory), runText: failing.runText })).join("\n")).toMatch(/inventory\.schemaVersion: expected 1/);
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
    const target = journeyScratch("weak");
    const spec = (importLine: string): string => `${importLine}\n\ntest('checkout completes', async ({ page }) => {\n  await page.goto('/checkout');\n});\n`;
    mkdirSync(join(target, "e2e"), { recursive: true });
    writeFileSync(join(target, "package.json"), `${JSON.stringify({ name: "weak", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { "@playwright/test": "1.61.1" } })}\n`);
    writeFileSync(join(target, "playwright.config.ts"), "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
    // The spec takes `test` from a local fixtures module, the shape the assertion-free class does evaluate.
    writeFileSync(join(target, "e2e", "fixtures.ts"), "export { test, expect } from '@playwright/test';\n");
    writeFileSync(join(target, "e2e", "checkout.spec.ts"), spec("import { test } from './fixtures';"));
    const fixture = await planOnlyJourneyRun(target);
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

  it("an unowned dimension's falsifier exits 1 while it is unowned, 0 once a producer owns it, and 127 when it cannot look", () => {
    const [first] = failing.inventory.tests;
    const cell = grade(failing).tests.find((test) => test.id === first!.id)!.quality["fixed-waits"];
    if (cell.status !== "not-assessed") throw new Error("fixed-waits is expected to be unowned");
    const exit = (cwd: string): number => {
      try { execFileSync("sh", ["-c", cell.falsifier], { cwd, stdio: "ignore" }); return 0; }
      catch (error) { return (error as { status: number }).status; }
    };
    expect(exit(REPO_ROOT)).toBe(1);
    const owned = journeyScratch("owned");
    mkdirSync(join(owned, "src"));
    writeFileSync(join(owned, "src", "journey-grade-schema.ts"), readFileSync(join(REPO_ROOT, "src", "journey-grade-schema.ts"), "utf8").replace('"fixed-waits": { owner: "unowned"', '"fixed-waits": { owner: "journey source reader"'));
    expect(exit(owned)).toBe(0);
    const unchanged = journeyScratch("unchanged");
    mkdirSync(join(unchanged, "src"));
    copyFileSync(join(REPO_ROOT, "src", "journey-grade-schema.ts"), join(unchanged, "src", "journey-grade-schema.ts"));
    expect(exit(unchanged)).toBe(1);
    expect(exit(journeyScratch("missing"))).toBe(127);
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
    const fixture = withVerdicts(failing, { [first!.id]: { health: "passing" }, [second!.id]: { health: "failing" } });
    // Bind the authorization and settle the task, as a run that executed would: the blockers are the plan-only run's.
    const run = structuredClone(fixture.run);
    run.authorization = { status: "bound", sha256: "c".repeat(64), taskAuthorizations: 1, admittedOrigins: 0, approvedEnvNames: [] };
    run.tasks[0]!.healthReason = null;
    run.tasks[0]!.health = "failing";
    const graded = gradeJourneys({ inventoryText: fixture.inventoryText, runText: JSON.stringify(run) });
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

describe("a journey grade is not Functional Proof (#1160 criterion 7)", () => {
  it("states what it assesses and refuses to be an independent proof", () => {
    const graded = grade(failing);
    expect(graded.subject).toEqual({ assesses: "client-existing-tests", independentProof: false });
    const claimed = structuredClone(graded) as unknown as { subject: { independentProof: boolean } };
    claimed.subject.independentProof = true;
    expect(validateJourneyCoverageV1(claimed)).toContain("journeyCoverage.subject: a journey grade assesses the client's existing tests and is never an independent proof");
  });

  it("carries no Functional Proof contract field and no finding severity or taxonomy", () => {
    const [first] = failing.inventory.tests;
    const fixture = withVerdicts(failing, { [first!.id]: { health: "failing" } });
    const graded = grade(fixture, { confirmationText: confirmation(fixture, [{ id: "checkout", title: "Checkout", testIds: [first!.id] }]), testIntentText: "[]" });
    const keys = new Set<string>();
    const walk = (value: unknown): void => {
      if (Array.isArray(value)) value.forEach(walk);
      else if (value && typeof value === "object") for (const [key, nested] of Object.entries(value)) { keys.add(key); walk(nested); }
    };
    walk(graded);
    for (const key of ["severity", "taxonomy", "approval", "businessIntent", "mutationAuthority", "steps", "assertions"]) {
      // `assertions` is a quality dimension name here, the one overlap; every other Functional Proof field must be absent.
      if (key === "assertions") continue;
      expect(keys.has(key), `journey grade carries ${key}`).toBe(false);
    }
    expect(JSON.stringify(graded)).not.toContain("FunctionalJourneyV1");
  });

  it("the grader and its delivery modules import nothing from the Functional Proof tree, and the reverse", () => {
    for (const file of ["src/journey-grade.ts", "src/journey-grade-schema.ts", "src/journey-coverage-delivery.ts", "src/cli/grade-journeys.ts"]) {
      expect(readFileSync(join(REPO_ROOT, file), "utf8"), file).not.toMatch(/from "[^"]*functional-proof/);
    }
    for (const file of ["src/functional-proof/journey-schema.ts", "src/cli/functional-proof-plan.ts"]) {
      expect(readFileSync(join(REPO_ROOT, file), "utf8"), file).not.toMatch(/from "[^"]*journey-(?:grade|coverage)/);
    }
  });
});

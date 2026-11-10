// M8 Journey Coverage delivery (GitLab #1160): the record the M8 probe produces must reach the
// assembled document and the rendered report row for row, with its status and original reason.
// Each loss below is seeded on the real assembler or the real rendered HTML.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { journeyCoverageSection, reconcileJourneyCoverageHtml } from "../report-template/sections.mjs";
import { journeyScratch, materializeJourneyFixture, planOnlyJourneyRun, removeJourneyScratch, withVerdicts, type JourneyRunFixture } from "./__tests__/journey-grade-fixtures.js";
import type { ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { validateFindings, type FindingsDocument, type ReportMeta } from "./findings.js";
import { JOURNEY_CANDIDATE_ROW_CAP, journeyCoverageAssemblyLedger, journeyCoveragePopulations, planJourneyCoverageDelivery } from "./journey-coverage-delivery.js";
import { journeyCoverageNotAssessed, type JourneyCoverageV1, type JourneyGradeV1 } from "./journey-grade-schema.js";
import { gradeJourneys } from "./journey-grade.js";
import { sha256Text } from "./journey-run-schema.js";

const meta: ReportMeta = {
  client: "Acme", subtitle: "Q4 audit", date: "2026-11-10", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 7,
  tenantIsolation: "Verified", authModel: "Supabase", headline: "Partial audit", scope: "the app repo at abc1234", methodology: "ten modules", outOfScope: "infrastructure",
};
const env = { connected: false, dynamic: false, llm: false };
const recorded: ModuleCoverage[] = [{ module: "M8", status: "partial", detail: "pnpm mutation-scan /target [examined 42 source files]", reason: "journey tier partial" }];

let failing: JourneyRunFixture;
let confirmed: JourneyGradeV1;
let many: JourneyGradeV1;

const assemble = (coverage?: JourneyCoverageV1): FindingsDocument =>
  assembleEngagementDocument(recorded, env, [], meta, undefined, undefined, undefined, undefined, undefined, undefined, coverage);

beforeAll(async () => {
  failing = await planOnlyJourneyRun(materializeJourneyFixture("failing"));
  const [first, second] = failing.inventory.tests;
  const executed = withVerdicts(failing, { [first!.id]: { health: "failing" }, [second!.id]: { health: "passing" } });
  confirmed = gradeJourneys({
    inventoryText: executed.inventoryText, runText: executed.runText, testIntentText: "[]",
    confirmationText: JSON.stringify({
      schemaVersion: 1, kind: "harvey-journey-confirmation", inventorySha256: sha256Text(executed.inventoryText), confirmedBy: "Dana Ortiz, Head of Product",
      confirmedAt: "2026-11-09T15:00:00.000Z", source: "signed journey worksheet", journeys: [{ id: "checkout", title: "Checkout", testIds: [first!.id] }, { id: "refund", title: "Refund an order", testIds: [] }],
    }),
  });
  const target = journeyScratch("many");
  mkdirSync(join(target, "e2e"), { recursive: true });
  writeFileSync(join(target, "package.json"), `${JSON.stringify({ name: "many", private: true, scripts: { "test:e2e": "playwright test" }, devDependencies: { "@playwright/test": "1.61.1" } })}\n`);
  writeFileSync(join(target, "package-lock.json"), `${JSON.stringify({ name: "many", lockfileVersion: 3, requires: true, packages: {} })}\n`);
  writeFileSync(join(target, "playwright.config.ts"), "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n");
  writeFileSync(join(target, "e2e", "many.spec.ts"), `import { test, expect } from '@playwright/test';\n${Array.from({ length: 30 }, (_, index) => `test('case ${String(index).padStart(2, "0")}', () => { expect(${index}).toBe(${index}); });`).join("\n")}\n`);
  const wide = await planOnlyJourneyRun(target);
  const failed = wide.inventory.tests.slice(-3);
  const wideRun = withVerdicts(wide, Object.fromEntries(failed.map((test) => [test.id, { health: "failing" as const }])));
  many = gradeJourneys({ inventoryText: wideRun.inventoryText, runText: wideRun.runText });
});
afterAll(removeJourneyScratch);

const section = (html: string): string => /<section class="journey-coverage"[\s\S]*?<\/section>/.exec(html)![0];
const reconcile = (coverage: JourneyCoverageV1 | undefined, html: string, rows = assemble(coverage).coverage) => reconcileJourneyCoverageHtml(coverage, rows, html);

describe("probe -> assembled document (#1160 criterion 5)", () => {
  it("the assembler carries the journey record unchanged and admission accepts the document", () => {
    const doc = assemble(confirmed);
    expect(doc.journeyCoverage).toEqual(confirmed);
    expect(validateFindings(doc)).toEqual({ ok: true, errors: [] });
    const ledger = journeyCoverageAssemblyLedger(confirmed, doc.journeyCoverage);
    expect(ledger).toMatchObject({ ok: true, errors: [], populations: { journeys: { produced: 2, delivered: 2, accountedFor: 0 }, tests: { produced: 2, delivered: 2, accountedFor: 0 } } });
    expect(JSON.parse(JSON.stringify(doc)).journeyCoverage, "the JSON export keeps the record").toEqual(confirmed);
  });

  it("seeded loss: a document assembled without the record fails the ledger, naming every lost row", () => {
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
    for (const blocker of confirmed.blockers) { expect(body).toContain(blocker.reasonCode); expect(body).toContain(blocker.falsifier.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")); }
    // "No Cypress suite here" blocked nothing, so it is not listed as a reason a test has no verdict.
    const blocked = body.slice(body.indexOf("<h3>Blockers</h3>"), body.indexOf("<h3>Where there was nothing to run</h3>"));
    const nothing = body.slice(body.indexOf("<h3>Where there was nothing to run</h3>"), body.indexOf("<h3>Repetitions and order</h3>"));
    expect(blocked).toContain("Blocker from authorization: authorization-absent");
    expect(blocked).not.toContain("absent-suite");
    expect(nothing).toContain("Nothing to run (discovery): absent-suite");
    expect(nothing).not.toContain("Blocker from");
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

  it("states that the section assesses the client's tests and is not an independent proof, and fails without that statement", () => {
    const html = buildHtml(assemble(confirmed));
    expect(section(html)).toContain("It is not Functional Proof: a passing row says the client's test passed in this run, and does not say Harvey independently proved that the application journey works.");
    const stripped = html.replace(/<p data-journey-subject>[\s\S]*?<\/p>/, "");
    expect(reconcile(confirmed, stripped).errors).toContain("journey coverage: the statement that this assesses the client's tests and is not an independent proof did not reach the section");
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
    // buildHtml reads the record once to render and once to reconcile. Handing it a record short one
    // blocker for the render stands in for a section that dropped that row.
    const short = structuredClone(confirmed);
    const [lost] = short.blockers.splice(0, 1);
    short.ledger.blockers = { input: short.blockers.length, graded: short.blockers.length };
    let reads = 0;
    const doc = { ...assemble(confirmed) };
    Object.defineProperty(doc, "journeyCoverage", { enumerable: true, get: () => (reads++ === 0 ? short : confirmed) });
    expect(() => buildHtml(doc)).toThrow(new RegExp(`Invalid rendered journey coverage: .*blockers: missing ${lost!.id}`));
    expect(reads).toBe(2);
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
    expect(section(html)).toContain(group!.reason!.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"));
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
    const html = buildHtml(legacy);
    expect(section(html)).toContain("This document carries no Journey Coverage record, so the client's end-to-end journey evidence was not assessed for it. (journey-coverage-field-absent)");
    expect(journeyCoverageSection(undefined, undefined)).toBe("");
    expect(buildHtml({ meta, findings: [] })).not.toContain("journey-coverage\" data-journey-version");
    expect(reconcileJourneyCoverageHtml(undefined, undefined, "<html></html>")).toEqual({ ok: true, ledger: null, errors: [] });
  });
});

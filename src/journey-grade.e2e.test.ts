// The runner-to-report receipt for M8 Journey Coverage (GitLab #1160).
//
// One real path, no doubles: the production run-journeys entry point executes a Harvey-owned
// Playwright fixture as real child processes (browser-free, as in journey-run.e2e.test.ts), the
// production grade-journeys entry point converts the bytes that run wrote, the real M8 probe reads
// that grade through runAudit, the assembler builds the engagement document and the renderer builds
// the report. The receipt is the conservation ledger at each of the two delivery seams.
//
// Verification commands (retained here per #1160 criterion 8):
//   focused   pnpm exec vitest run src/journey-grade.test.ts src/journey-grade.e2e.test.ts
//   full      pnpm verify:changed
//   real CLI  tools/harvey-tsx src/cli/discover-journeys.ts <target> --out journeys.json
//             tools/harvey-tsx src/cli/run-journeys.ts --target <target> --inventory journeys.json --out run --authorization authorization.json
//             tools/harvey-tsx src/cli/run-audit.ts <target> --findings-out engagement.json --journey-run run --journey-confirmation confirmation.json
//             node report-template/render.mjs engagement.json out
//   The audit prints `JOURNEY LEDGER PASS` with produced/delivered per population, and
//   out/report.html carries the Journey Coverage section the renderer reconciled before writing it.
import { copyFileSync, cpSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { reconcileJourneyCoverageHtml } from "../report-template/sections.mjs";
import { withholdReportMachinePaths } from "./machine-paths.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { main as gradeJourneysCli } from "./cli/grade-journeys.js";
import { main as runJourneys } from "./cli/run-journeys.js";
import { validateFindings, type ReportMeta } from "./findings.js";
import { readEntriesSafe } from "./fs-walk.js";
import { journeyCoverageAssemblyLedger } from "./journey-coverage-delivery.js";
import { parseJourneyCoverageV1, type JourneyGradeV1 } from "./journey-grade-schema.js";
import { discoverJourneyInventory } from "./journey-discovery.js";
import { sha256Text, validateJourneyRunArtifactV1 } from "./journey-run-schema.js";
import { serializeJourneyInventoryV2 } from "./journey-schema.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CHILD_DEADLINE_MS = 20_000;
const meta: ReportMeta = {
  client: "Acme", subtitle: "Q4 audit", date: "2026-11-10", commit: "abc1234", auditor: "Harvey", confidential: true, overallHealth: 7,
  tenantIsolation: "Verified", authModel: "Supabase", headline: "Partial audit", scope: "the app repo at abc1234", methodology: "ten modules", outOfScope: "infrastructure",
};

const temporary: string[] = [];
afterAll(() => { for (const dir of temporary.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function scratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), `harvey-journey-grade-e2e-${prefix}-`));
  temporary.push(dir);
  return dir;
}

/** Copy a fixture, restore its real file names and give it this repository's installed Playwright. */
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
  symlinkSync(join(REPO_ROOT, "node_modules"), join(dir, "node_modules"), "dir");
  return dir;
}

async function quietly<T>(run: () => Promise<T>): Promise<T> {
  const original = console.error;
  console.error = () => {};
  try { return await run(); } finally { console.error = original; }
}

describe("journey grade — real runner to rendered report (GitLab #1160 criterion 8)", () => {
  it("failing fixture: the executed run's verdicts reach the report with their status, reason and evidence, and both ledgers balance", async () => {
    const target = materialize("failing");
    const work = scratch("receipt");
    const runDir = join(work, "run");
    const gradePath = join(work, "journey-grade.json");

    // The operator's grant and the client's confirmation both bind to the exact inventory bytes.
    const inventory = discoverJourneyInventory(target);
    const inventoryText = serializeJourneyInventoryV2(inventory);
    const inventoryPath = join(work, "journeys.json");
    writeFileSync(inventoryPath, inventoryText);
    const failingTest = inventory.tests.find((test) => test.title === "fails on purpose")!;
    const passingTest = inventory.tests.find((test) => test.title === "still passes")!;
    const authorizationPath = join(work, "authorization.json");
    writeFileSync(authorizationPath, JSON.stringify({
      schemaVersion: 1, inventorySha256: sha256Text(inventoryText),
      taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run", source: "Harvey-owned fixture under src/__fixtures__/journey-run", reason: "browser-free fixture; loopback only", falsifier: "the fixture declares a non-loopback origin" })),
      admittedOrigins: [], approvedEnvNames: [],
    }));
    const confirmationPath = join(work, "confirmation.json");
    writeFileSync(confirmationPath, JSON.stringify({
      schemaVersion: 1, kind: "harvey-journey-confirmation", inventorySha256: sha256Text(inventoryText), confirmedBy: "Dana Ortiz, Head of Product",
      confirmedAt: "2026-11-09T15:00:00.000Z", source: "signed journey worksheet, engagement kickoff",
      journeys: [{ id: "checkout", title: "Checkout", testIds: [failingTest.id] }, { id: "refund", title: "Refund an order", testIds: [] }],
    }));

    // 1. Real runner: Playwright child processes under the grant, artifacts written to runDir.
    const environment = { PATH: process.env.PATH, HOME: process.env.HOME };
    await quietly(() => runJourneys(["node", "run-journeys", "--target", target, "--inventory", inventoryPath, "--out", runDir, "--authorization", authorizationPath, "--timeout-ms", String(CHILD_DEADLINE_MS)], environment));
    const runText = readFileSync(join(runDir, "journey-run.json"), "utf8");
    const run = JSON.parse(runText);
    expect(validateJourneyRunArtifactV1(run, inventory)).toEqual([]);
    expect(run.summary.tasks.executed, "the suite really ran").toBe(1);
    expect(run.summary.tests).toMatchObject({ passing: 1, failing: 1 });

    // 2. Real grader: converts the bytes the runner wrote.
    await quietly(() => gradeJourneysCli(["node", "grade-journeys", "--run", runDir, "--confirmation", confirmationPath, "--out", gradePath], environment));
    const grade = parseJourneyCoverageV1(JSON.parse(readFileSync(gradePath, "utf8"))) as JourneyGradeV1;
    expect(grade.inputs).toMatchObject({ inventorySha256: sha256Text(inventoryText), runSha256: sha256Text(runText), run: { startedAt: run.startedAt, endedAt: run.endedAt } });
    expect(grade.ledger).toMatchObject({ ok: true, suites: { input: 1, graded: 1 }, tests: { input: 2, graded: 2 }, repetitions: { input: 1, graded: 1 } });
    expect(grade.tier).toMatchObject({ execution: "complete", reasons: [] });
    expect(Object.fromEntries(grade.journeys.map((row) => [row.id, row.status]))).toEqual({ checkout: "failing", refund: "absent" });
    const failed = grade.tests.find((row) => row.id === failingTest.id)!;
    expect(failed).toMatchObject({ status: "failing", runHealth: "failing", criticality: "client-confirmed", journeyIds: ["checkout"], evidence: { denominator: 1, failed: 1, mechanism: "single-run" } });
    expect(failed.diagnostics[0]).toMatch(/^Error: expect\(received\)\.toBe\(expected\)/);
    expect(failed.quality.artifacts).toMatchObject({ status: "examined", observation: expect.stringContaining("machine report parsed") });
    expect(grade.tests.find((row) => row.id === passingTest.id)).toMatchObject({ status: "passing", criticality: "unconfirmed", journeyIds: [] });
    expect(grade.repetitions[0]).toMatchObject({ executed: true, repetition: { requested: 1, applied: 1 } });

    // 3. Real M8 probe: the grade is read back through runAudit. The other children are stood in for,
    //    so this run measures the journey tier's own contribution to M8.
    const mutationRan = { finding: { id: "M8-00", title: "No automated test suite", severity: "High", confidence: "Confirmed", category: "Test quality", taxonomy: "M8 — No automated test suite", location: "package.json", status: "Open", evidence: "e", impact: "i", fix: "f", value: 4, ease: 3, safety: 5 }, moduleRecord: { status: "partial", noSuite: true, note: "No automated test suite found." } };
    const ctx: RunContext = {
      targetDir: target, env: { connected: false, dynamic: false, llm: false }, exists: existsSync, captureDir: work, journey: { runDir, confirmationPath },
      readFindings: () => [],
      readArtifact: (path) => (path.endsWith("M8.json") ? mutationRan : path.endsWith("M8-journeys.json") && existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined),
      exec: async (_command, argv) => {
        if (argv[0] === "grade-journeys") {
          try { await quietly(() => gradeJourneysCli(["node", ...argv], environment)); return { ok: true, output: "" }; }
          catch (error) { return { ok: false, output: error instanceof Error ? error.message : String(error) }; }
        }
        if (argv.includes("mutation-scan")) return { ok: true, output: JSON.stringify(mutationRan) };
        if (argv.includes("detect-static")) return { ok: true, output: "loaded 3 source files (1 product source, 1 config, 1 test/story) from target\n\n0 findings across 0 classes:" };
        return { ok: false, output: "not part of this receipt" };
      },
    };
    const audit = await runAudit(AUDIT_RUNNERS, ctx);
    const m8 = audit.recorded.find((row) => row.module === "M8")!;
    expect(m8.status, "every discovered test reached a verdict, so the journey tier does not degrade M8").toBe("ran");
    expect(audit.journeyCoverage).toMatchObject({ state: "graded", tier: { execution: "complete" }, journeys: [{ id: "checkout", status: "failing" }, { id: "refund", status: "absent" }] });

    // 4. Assembly and admission.
    const doc = assembleEngagementDocument(audit.recorded, ctx.env, audit.findings, meta, audit.hotspots, audit.dataMap, audit.testQuality, undefined, undefined, undefined, audit.journeyCoverage);
    expect(validateFindings(doc).errors).toEqual([]);
    const assembly = journeyCoverageAssemblyLedger(audit.journeyCoverage, doc.journeyCoverage);
    expect(assembly).toMatchObject({ ok: true, populations: { journeys: { produced: 2, delivered: 2 }, tests: { produced: 2, delivered: 2 }, suites: { produced: 1, delivered: 1 }, repetitions: { produced: 1, delivered: 1 } } });

    // 5. Render and reconcile: what a reader sees, compared row for row with what the probe produced.
    const html = buildHtml(doc);
    // The runner's diagnostics name folders of this machine, which the report withholds (GitLab #3536).
    const rendered = reconcileJourneyCoverageHtml(withholdReportMachinePaths(doc).document.journeyCoverage, doc.coverage, html);
    expect(rendered.errors).toEqual([]);
    expect(rendered.ledger?.populations).toEqual(assembly.populations);
    expect(html).toContain("Checkout: Failing (client-confirmed)");
    expect(html).toContain("Refund an order: Absent (client-confirmed)");
    expect(html).toContain("fails on purpose: Failing (client-confirmed)");
    expect(html).toContain("still passes: Passing (unconfirmed candidate)");
    expect(html).toContain("Error: expect(received).toBe(expected)");
  });

  // GitLab #1918, measured 2026-11-11 on this same fixture with a loop in its spec: discovery listed
  // only the literal test, the run kept both generated tests as report-only rows, and the grade gave
  // them a bare run state. Operator ruling 2026-11-18: one inventory row per parametrised source call.
  it("parametrised spec: real Playwright results for generated titles are graded on the row of their source call and reach the report", async () => {
    const target = materialize("failing");
    const spec = "e2e/failing.spec.ts";
    copyFileSync(join(REPO_ROOT, "src", "__fixtures__", "journey-parametrised", "playwright.spec.ts.txt"), join(target, spec));
    const work = scratch("parametrised");
    const runDir = join(work, "run");
    const gradePath = join(work, "journey-grade.json");

    const inventory = discoverJourneyInventory(target);
    const inventoryText = serializeJourneyInventoryV2(inventory);
    const inventoryPath = join(work, "journeys.json");
    writeFileSync(inventoryPath, inventoryText);
    const at = (line: number) => inventory.tests.find((test) => test.location.line === line)!;
    expect(inventory.tests.map((test) => [test.location.line, test.titlePath.join(" › ")]).sort((a, b) => Number(a[0]) - Number(b[0]))).toEqual([
      [3, "literal title"], [6, "adds ${n}"], [13, "as ${role} › opens the dashboard"], [22, "annotations are not tests › runs once"],
    ]);
    const authorizationPath = join(work, "authorization.json");
    writeFileSync(authorizationPath, JSON.stringify({
      schemaVersion: 1, inventorySha256: sha256Text(inventoryText),
      taskAuthorizations: inventory.suites.map((suite) => ({ suiteId: suite.id, effect: "local-browser-run", source: "Harvey-owned fixture under src/__fixtures__/journey-run", reason: "browser-free fixture; loopback only", falsifier: "the fixture declares a non-loopback origin" })),
      admittedOrigins: [], approvedEnvNames: [],
    }));
    const confirmationPath = join(work, "confirmation.json");
    writeFileSync(confirmationPath, JSON.stringify({
      schemaVersion: 1, kind: "harvey-journey-confirmation", inventorySha256: sha256Text(inventoryText), confirmedBy: "Dana Ortiz, Head of Product",
      confirmedAt: "2026-11-09T15:00:00.000Z", source: "signed journey worksheet, engagement kickoff",
      journeys: [{ id: "dashboard", title: "Open the dashboard", testIds: [at(13).id] }],
    }));
    // The test-intent tier's file as detect-static writes it: one weak-assertion finding inside the loop test's body.
    const findingsPath = join(work, "findings.json");
    writeFileSync(findingsPath, JSON.stringify([{ id: "M8-03", title: "Tautological assertion", severity: "Medium", confidence: "Likely", category: "Test quality", taxonomy: "M8 — Tautological assertion", location: `${spec}:7`, status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 4, safety: 5 }]));

    // 1. Real runner. Playwright reports one result per generated title; each is bound to its source call.
    const environment = { PATH: process.env.PATH, HOME: process.env.HOME };
    await quietly(() => runJourneys(["node", "run-journeys", "--target", target, "--inventory", inventoryPath, "--out", runDir, "--authorization", authorizationPath, "--timeout-ms", String(CHILD_DEADLINE_MS)], environment));
    const run = JSON.parse(readFileSync(join(runDir, "journey-run.json"), "utf8"));
    expect(validateJourneyRunArtifactV1(run, inventory)).toEqual([]);
    expect(run.summary.tasks.executed, "the suite really ran").toBe(1);
    expect(run.reportOnlyTests, "no generated test is left as a report-only row").toEqual([]);
    expect(run.conservation.tests).toEqual({ inventory: 4, rows: 4, bound: 4, notObserved: 0, reportOnly: 0 });
    expect(run.summary.tests).toMatchObject({ passing: 3, failing: 1, flaky: 0 });
    const ran = (line: number) => run.tests.find((row: { id: string }) => row.id === at(line).id);
    expect(ran(6)).toMatchObject({ health: "passing", evidence: { denominator: 2, passed: 2 }, generatedCases: [{ titlePath: ["adds 1"], health: "passing" }, { titlePath: ["adds 2"], health: "passing" }] });
    expect(ran(13)).toMatchObject({ health: "failing", evidence: { denominator: 2, passed: 1, failed: 1 }, generatedCases: [{ titlePath: ["as guest", "opens the dashboard"], health: "failing" }, { titlePath: ["as owner", "opens the dashboard"], health: "passing" }] });

    // 2. Real grader, reading the target's source so a finding inside a parametrised body is attributed.
    await quietly(() => gradeJourneysCli(["node", "grade-journeys", "--run", runDir, "--confirmation", confirmationPath, "--test-intent", findingsPath, "--out", gradePath], environment));
    const grade = parseJourneyCoverageV1(JSON.parse(readFileSync(gradePath, "utf8"))) as JourneyGradeV1;
    expect(grade.ledger).toMatchObject({ ok: true, tests: { input: 4, graded: 4 }, reportOnlyTests: { input: 0, graded: 0 } });
    expect(grade.tier).toMatchObject({ execution: "complete", reasons: [] });
    const graded = (line: number) => grade.tests.find((row) => row.id === at(line).id)!;
    expect(graded(6)).toMatchObject({
      status: "weakly-asserted", runHealth: "passing", parametrised: { form: "computed-title", generatedCases: [{ titlePath: ["adds 1"], runHealth: "passing" }, { titlePath: ["adds 2"], runHealth: "passing" }] },
      quality: { assertions: { status: "examined", refs: [`M8-03 (M8 — Tautological assertion) at ${spec}:7`] }, retries: { status: "examined" }, artifacts: { status: "examined" } },
    });
    expect(graded(13)).toMatchObject({ status: "failing", criticality: "client-confirmed", journeyIds: ["dashboard"], parametrised: { form: "computed-title" } });
    expect(graded(13).diagnostics[0]).toMatch(/^Error: expect\(received\)\.not\.toBe\(expected\)/);
    expect(grade.journeys).toMatchObject([{ id: "dashboard", status: "failing" }]);
    expect(grade.inputs.testIntent).toMatchObject({ state: "consumed", findings: 1, linked: 1 });

    // 3. Assembly, admission, render and reconcile.
    const recorded = [{ module: "M8" as const, status: "ran" as const, detail: "pnpm mutation-scan /target [examined 1 source file]" }];
    const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, [], meta, undefined, undefined, undefined, undefined, undefined, undefined, grade);
    expect(validateFindings(doc).errors).toEqual([]);
    expect(journeyCoverageAssemblyLedger(grade, doc.journeyCoverage)).toMatchObject({ ok: true, populations: { tests: { produced: 4, delivered: 4 }, reportOnlyTests: { produced: 0, delivered: 0 } } });
    const html = buildHtml(doc);
    expect(reconcileJourneyCoverageHtml(withholdReportMachinePaths(doc).document.journeyCoverage, doc.coverage, html).errors).toEqual([]);
    expect(html).toContain("adds ${n} [parametrised: 2 generated test(s) in this run]: Weakly asserted (unconfirmed candidate)");
    expect(html).toContain("as ${role} › opens the dashboard [parametrised: 2 generated test(s) in this run]: Failing (client-confirmed)");
    expect(html).toContain("Open the dashboard: Failing (client-confirmed)");
    for (const title of ["adds 1", "adds 2", "as guest", "as owner"]) expect(html).toContain(`>${title}</span>`);
  });
});

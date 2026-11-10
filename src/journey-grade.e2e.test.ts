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
import { cpSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { reconcileJourneyCoverageHtml } from "../report-template/sections.mjs";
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
import { serializeJourneyInventoryV1 } from "./journey-schema.js";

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
    const inventoryText = serializeJourneyInventoryV1(inventory);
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
    const rendered = reconcileJourneyCoverageHtml(doc.journeyCoverage, doc.coverage, html);
    expect(rendered.errors).toEqual([]);
    expect(rendered.ledger?.populations).toEqual(assembly.populations);
    expect(html).toContain("Checkout: Failing (client-confirmed)");
    expect(html).toContain("Refund an order: Absent (client-confirmed)");
    expect(html).toContain("fails on purpose: Failing (client-confirmed)");
    expect(html).toContain("still passes: Passing (unconfirmed candidate)");
    expect(html).toContain("Error: expect(received).toBe(expected)");
  });
});

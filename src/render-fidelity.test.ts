// #1435 — the gate that was missing. `notApplicableSection` now has unit tests; a unit test on one
// section does not reach the NEXT seam that drops content, which is the whole shape of this defect
// class (#1040/#1062): the producer is right, the ledger is clean, the run exits 0, and the client's
// report is wrong.
//
// So this runs the REAL path end to end — real disclosure-row producers → the real assembler
// (`assembleEngagementDocument`) → the real renderer (`buildHtml`, which is what writes report.html)
// → an assertion on the rendered HTML. `report.html` is written before `chromium.launch()`, so no
// browser is involved and this rides inside `pnpm verify`.
//
// The controls matter more than the pass. Each reproduces one way the last seam can lose content —
// including the exact defect that shipped, reconstructed verbatim — and asserts this gate goes red.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { readNamesSafe } from "./fs-walk.js";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { esc, notApplicableSection, reconcileReadinessDiffHtml, reconcileReadinessHtml } from "../report-template/sections.mjs";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { enrichFindingsCwe } from "./cwe-map.js";
import { checkAuthConfig } from "./scan/supabase-config.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { conservationLedger } from "./conservation-ledger.js";
import {
  detectM1HardcodedTenantFindings,
  detectM5HardcodedDeploymentFindings,
  M1_HARDCODED_TENANT_TAXONOMY,
  M5_HARDCODED_SOURCE_COVERAGE_ID,
} from "./detectors/m5-hardcoded-deployment.js";
import { osvUnavailableFinding } from "./scan/dependencies.js";
import { truffleHogUnavailableFinding } from "./scan/secrets.js";
import { checkUnreadSourceExtensions } from "./scan/ext-coverage.js";
import { checkUnreadablePaths } from "./scan/path-identity-coverage.js";
import { crossFilePathBuilderUncheckedFinding, parseSemgrepFindings, runCrossFilePathBuilderPass, semgrepPinnedRuleExclusionFindings, semgrepUnavailableFinding } from "./scan/semgrep.js";
import { toSarif } from "./sarif.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./scan/mechanical-dependency-registry.js";
import { runRegisteredConfigurationDetectors } from "./scan/mechanical-configuration-registry.js";
import { renderFidelityBreaches, sarifNotAssessedCweBreaches, seedRenderLoss } from "./render-fidelity.js";
import type { RunContext } from "./audit-runner.js";
import type { EngagementEnv, ModuleCoverage } from "./audit-coverage.js";
import { validateFindings, type CoverageRow, type Finding, type FindingsDocument, type ReportMeta } from "./findings.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessReceiptContext } from "./audit-readiness-receipts.js";
import { assembleReadinessDelivery, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import { applyBaseline } from "./audit-diff.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));
// The #1417 wording (operator ruling 2026-10-17) every row but a method note keeps (GitLab #3157, src/coverage-presentation.mjs).
const NOT_ASSESSED_CWE_LABEL = "Weakness class, named for reference only — NOT assessed on this target";

const META: ReportMeta = {
  client: "Acme", subtitle: "Full audit", date: "2026-07-28", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 6, tenantIsolation: "Not verified", authModel: "Supabase",
  headline: "Ten-module audit", scope: "the app repo at abc1234", methodology: "M1–M10",
  outOfScope: "infrastructure",
};

const ENV: EngagementEnv = { connected: false, dynamic: false, llm: false };

async function privateReadinessPdfFixture(testCommand?: string): Promise<ReadinessEvidenceDeliveryV1> {
  const root = mkdtempSync(join(tmpdir(), "harvey-readiness-pdf-source-"));
  try {
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "private-pdf-fixture", packageManager: "npm@10.9.2", ...(testCommand ? { scripts: { test: testCommand } } : {}) }));
    writeFileSync(join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
    const plan = discoverReadinessPlan(root);
    const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
    const context = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
    const receipts = plan.stages.map((stage) => createReadinessNotAssessedReceipt(context, stage.id, {
      reasonCode: "private-pdf-fixture", reason: `PRIVATE_PDF_REASON_${stage.kind}: ${stage.id} was deliberately not executed.`,
      provenance: [`PRIVATE_PDF_PROVENANCE_${stage.kind}`], falsifier: `PRIVATE_PDF_FALSIFIER_${stage.kind}: supply the authorized receipt.`,
      assessedAt: "2026-09-26T00:00:00.000Z", blockedByStageIds: stage.prerequisiteStageIds,
    }));
    const execution = closeReadinessExecutionV1(context, { binding, receipts, cleanup: { status: "not-required", root: null, reason: "PRIVATE_PDF_CLEANUP: no target process was started by this synthetic fixture." } });
    const pair = createReadinessArtifactsV1(context, { binding, execution });
    return assembleReadinessDelivery({ artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson }, bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 } });
  } finally { rmSync(root, { recursive: true, force: true }); }
}

// GitLab #1660: a document that carries neither readiness nor built-bundle evidence discloses both
// as legible not-assessed paragraphs, and that disclosure is what the last-seam reconcilers check.
describe("absent readiness and built-bundle evidence render legibly (#1660)", () => {
  const html = buildHtml({ meta: META, findings: [] });
  const paragraph = (attribute: string) => new RegExp(`<p ${attribute}>([^<]*)</p>`).exec(html)?.[1];

  it("states each tier was not assessed, with reason, provenance and falsifier, and no machine dump", () => {
    const readiness = paragraph("data-readiness-not-assessed");
    const bundle = paragraph("data-built-bundle-not-assessed");
    expect(readiness).toMatch(/^Audit Readiness was not assessed\. .*carries no Audit Readiness evidence.* Provenance: .* What would change this: /);
    expect(bundle).toMatch(/^Built client asset evidence was not assessed\. .* Provenance: .* What would change this: /);
    for (const claim of ["imported historical evidence", "fresh audit", "run-audit fresh invocation"]) expect(html).not.toContain(claim);
    for (const machine of ["harvey-audit-readiness-delivery", "legacy-evidence-unavailable", "readiness-field-absent", "candidate Occurrences", "data-readiness-field", "data-built-bundle-field"]) expect(html).not.toContain(machine);
  });

  it("the reconcilers fail when the disclosure is removed from the HTML", () => {
    expect(reconcileReadinessHtml(undefined, html).ok).toBe(true);
    const readiness = paragraph("data-readiness-not-assessed")!;
    expect(reconcileReadinessHtml(undefined, html.replace(readiness, "")).ok).toBe(false);
  });
});

describe("readiness reaches the shipping HTML/PDF consumer (#1898)", () => {
  it("checks a reason in its own workspace edge and catches generic replacement and missing rows", async () => {
    const readiness = await privateReadinessPdfFixture();
    const html = buildHtml({ meta: META, findings: [], readiness });
    const edge = [...html.matchAll(/<article data-readiness-population="workspaceStageEdges"[^>]*>[\s\S]*?<\/article>/g)].map((match) => match[0]).find((row) => row.includes("PRIVATE_PDF_REASON_test"))!;
    expect(edge).toContain("workspace:root / test: Not assessed");
    expect(edge).toContain("PRIVATE_PDF_FALSIFIER_test");
    expect(edge).toContain("PRIVATE_PDF_PROVENANCE_test");
    expect(reconcileReadinessHtml(readiness, html).ok).toBe(true);
    const dropped = html.replace(edge, "");
    expect(dropped).toContain("PRIVATE_PDF_REASON_test");
    expect(reconcileReadinessHtml(readiness, dropped).ok).toBe(false);
    const generic = html.replace(edge, edge.replace(/PRIVATE_PDF_REASON_test[^<]*/, "Not applicable in context."));
    expect(generic).not.toBe(html);
    expect(reconcileReadinessHtml(readiness, generic).ok).toBe(false);
  });

  it.skipIf(process.env.HARVEY_READINESS_RENDER_PDF_TESTS !== "1")("plain Node writes the exact HTML and PDF with readiness comparison, real reasons and visible regions", async () => {
    const previous = await privateReadinessPdfFixture();
    const readiness = await privateReadinessPdfFixture("node private-current-test.cjs");
    const evidenceRoot = process.env.HARVEY_READINESS_RENDER_EVIDENCE_DIR;
    const out = mkdtempSync(join(evidenceRoot ?? tmpdir(), "readiness-native-render-"));
    try {
      const context = (revision: string) => ({ engagementId: revision, kind: "client-audit" as const, target: { id: "private-pdf-target", revision }, producerVersions: { scanner: "1" }, schemaVersion: "1", assessedScope: ["source"], scopeComplete: true });
      const input = applyBaseline({ meta: { ...META, client: "PRIVATE SYNTHETIC READINESS FIXTURE" }, findings: [], readiness, auditContext: context("current") }, { meta: META, findings: [], readiness: previous, auditContext: context("prior") }, "PRIVATE_PDF_PRIOR.json");
      const inputPath = join(out, "findings.json");
      writeFileSync(inputPath, JSON.stringify(input, null, 2) + "\n");
      const argv = [fileURLToPath(new URL("../report-template/render.mjs", import.meta.url)), inputPath, out];
      const result = spawnSync(process.execPath, argv, { encoding: "utf8", timeout: 15_000 });
      writeFileSync(join(out, "renderer.stdout.log"), result.stdout ?? "");
      writeFileSync(join(out, "renderer.stderr.log"), result.stderr ?? "");
      writeFileSync(join(out, "renderer.invocation.json"), JSON.stringify({ argv: [process.execPath, ...argv], status: result.status, signal: result.signal, error: result.error?.message }, null, 2) + "\n");
      expect(result.status, result.stderr || result.error?.message).toBe(0);
      const html = readFileSync(join(out, "report.html"), "utf8");
      expect(html).toBe(buildHtml(input));
      expect(reconcileReadinessHtml(readiness, html).ok).toBe(true);
      expect(JSON.parse(readFileSync(join(out, "findings.report.json"), "utf8")).readiness).toEqual(readiness);
      expect(JSON.parse(readFileSync(join(out, "findings.report.json"), "utf8")).readinessDiff).toEqual(input.readinessDiff);
      expect(reconcileReadinessDiffHtml(input.readinessDiff, readiness, html).ok).toBe(true);
      const extracted = spawnSync("pdftotext", ["-layout", join(out, "report.pdf"), join(out, "report.txt")], { encoding: "utf8", timeout: 5_000 });
      expect(extracted.status, extracted.stderr || extracted.error?.message).toBe(0);
      const pdfText = readFileSync(join(out, "report.txt"), "utf8");
      const compact = (value: string) => value.replace(/\s+/g, "");
      for (const receipt of readiness.execution.stages) {
        if (receipt.status === "passed") throw new Error("synthetic fixture did not execute target work");
        for (const text of [receipt.diagnostic.reason, receipt.diagnostic.falsifier, ...receipt.diagnostic.provenance]) expect(compact(pdfText)).toContain(compact(text));
      }
      expect(pdfText).toContain("PRIVATE_PDF_CLEANUP");
      expect(pdfText).toContain("Audit Readiness comparison");
      expect(pdfText).toContain("PRIVATE_PDF_PRIOR.json");
      expect(compact(pdfText)).toContain(compact(input.readinessDiff!.continuity.reason));
      expect(compact(pdfText)).toContain(compact("not quality gain or remediation"));
      for (const carrier of [previous, readiness]) for (const pin of Object.values(carrier.bindings)) expect(compact(pdfText)).toContain(pin);
      for (const row of input.readinessDiff!.entries) {
        const heading = `${row.population === "workspaces" ? "Workspace" : "Stage"}: ${row.id} — ${row.status}`;
        expect(compact(pdfText)).toContain(compact(heading));
        expect(compact(pdfText)).toContain(compact(row.reason));
        for (const pin of [row.previousConfigurationSha256, row.currentConfigurationSha256]) if (pin) expect(compact(pdfText)).toContain(pin);
      }
      const pages = pdfText.split("\f");
      const pageNumber = pages.findIndex((page) => page.includes("PRIVATE_PDF_REASON_test") && page.includes("workspace:root / test: Not assessed")) + 1;
      expect(pageNumber).toBeGreaterThan(0);
      const rendered = spawnSync("pdftoppm", ["-f", String(pageNumber), "-l", String(pageNumber), "-singlefile", "-scale-to", "1400", "-png", join(out, "report.pdf"), join(out, "readiness-pdf-region")], { encoding: "utf8", timeout: 5_000 });
      expect(rendered.status, rendered.stderr || rendered.error?.message).toBe(0);
      expect(readFileSync(join(out, "readiness-pdf-region.png")).subarray(0, 8)).toEqual(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
      const comparisonPage = pages.findIndex((page) => page.includes("Stage: stage:workspace:root:test — changed")) + 1;
      expect(comparisonPage).toBeGreaterThan(0);
      const comparisonImage = spawnSync("pdftoppm", ["-f", String(comparisonPage), "-l", String(comparisonPage), "-singlefile", "-scale-to", "1400", "-png", join(out, "report.pdf"), join(out, "readiness-diff-pdf-region")], { encoding: "utf8", timeout: 5_000 });
      expect(comparisonImage.status, comparisonImage.stderr || comparisonImage.error?.message).toBe(0);
      expect(readFileSync(join(out, "readiness-diff-pdf-region.png")).subarray(0, 8)).toEqual(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));

      const { chromium } = await import("playwright");
      const browser = await chromium.launch();
      try {
        const context = await browser.newContext({ javaScriptEnabled: false, offline: true, serviceWorkers: "block", viewport: { width: 880, height: 1100 } });
        await context.route("**/*", (route) => route.abort());
        const page = await context.newPage();
        await page.setContent(html, { waitUntil: "load" });
        const region = page.locator('[data-readiness-population="workspaceStageEdges"]').filter({ hasText: "PRIVATE_PDF_REASON_test" });
        expect(await region.count()).toBe(1);
        expect(await region.isVisible()).toBe(true);
        const bounds = await region.boundingBox();
        expect(bounds).not.toBeNull();
        expect(bounds!.x).toBeGreaterThanOrEqual(0);
        expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(880);
        const text = await region.innerText();
        expect(text).toContain("workspace:root / test: Not assessed");
        expect(text).toContain("PRIVATE_PDF_REASON_test");
        expect(text).toContain("PRIVATE_PDF_FALSIFIER_test");
        await region.screenshot({ path: join(out, "readiness-html-region.png") });
        const comparisonRegion = page.locator('[data-readiness-diff-id="stage:workspace:root:test"]');
        expect(await comparisonRegion.count()).toBe(1);
        expect(await comparisonRegion.isVisible()).toBe(true);
        const comparisonBounds = await comparisonRegion.boundingBox();
        expect(comparisonBounds).not.toBeNull();
        expect(comparisonBounds!.x).toBeGreaterThanOrEqual(0);
        expect(comparisonBounds!.x + comparisonBounds!.width).toBeLessThanOrEqual(880);
        const comparisonText = await comparisonRegion.innerText();
        expect(comparisonText).toContain("Stage: stage:workspace:root:test — changed");
        expect(comparisonText).toContain("configuration Drift");
        expect(comparisonText).toContain("outcome Drift");
        const comparisonRow = input.readinessDiff!.entries.find((row) => row.id === "stage:workspace:root:test")!;
        expect(comparisonText).toContain(comparisonRow.reason);
        expect(comparisonText).toContain(comparisonRow.previousConfigurationSha256);
        expect(comparisonText).toContain(comparisonRow.currentConfigurationSha256);
        await comparisonRegion.screenshot({ path: join(out, "readiness-diff-html-region.png") });
      } finally { await browser.close(); }
    } finally { if (!evidenceRoot) rmSync(out, { recursive: true, force: true }); }
  });
});

// #1555 — the ledger is produced by the REAL ten-module orchestrator, not hand-written, for the same
// reason the N/A rows below are: a hand-typed `detail` proves the renderer copies a string I chose,
// while the thing that actually went missing was a string M1's own probe writes. The context drives
// M1 down its semantic-pass branch with no hotspot focus recorded, which is the shape #1553 made
// ordinary — `partial`, carrying BOTH the #502 warning in `detail` and the un-run tiers in `reason`.
const mechanicalFixtureOutput = JSON.stringify({
  m1SourcePopulation: {
    schema: 1, namespace: "mechanical-context/target-relative-posix-paths/v1",
    admitted: { files: 400, pathsSha256: createHash("sha256").update(JSON.stringify(Array.from({ length: 400 }, (_, i) => `src/${i}.ts`))).digest("hex") },
    productJsTs: { files: 400, pathsSha256: createHash("sha256").update(JSON.stringify(Array.from({ length: 400 }, (_, i) => `src/${i}.ts`))).digest("hex") },
    provenance: "Explicit fixture receipt for admitted product source; command execution is doubled.",
    falsifier: "Run quick-scan on the fixture target and compare its admitted product population.",
  },
});

const NOW = Date.parse("2026-07-30T12:00:00Z");
const LEDGER_CTX: RunContext = {
  targetDir: "/target",
  env: { connected: false, dynamic: false, llm: false },
  // #1593: quick-scan's report is the file it writes to --out (served by readArtifact below), not
  // its stdout, which the real CLI leaves empty.
  exec: async () => ({ ok: true, output: "", stderr: "" }),
  exists: () => true,
  isGitRepoRoot: () => true,
  // #1556: "/target" is not a real directory, so the architecture probe is doubled like `exists` is.
  // "unknown" keeps every M1 tier applicable, which is the row shape the assertions below rely on.
  detectOrm: () => "unknown",
  // GitLab#3249: and, for the same reason, a Supabase project may be in it.
  mayHoldSupabase: () => true,
  artifactsDir: "/artifacts",
  now: NOW,
  readArtifact: (p) =>
    p.endsWith("M1.pass.json")
      ? { module: "M1", target: "/target", pass: "semantic", generatedAt: new Date(NOW - 3_600_000).toISOString(), findings: [] }
      : p.endsWith("M1.quick-scan-report.json") ? JSON.parse(mechanicalFixtureOutput) : undefined,
};
const RECORDED: ModuleCoverage[] = (await runAudit(AUDIT_RUNNERS, LEDGER_CTX)).recorded;

const finding = (over: Partial<Finding> & Pick<Finding, "id">): Finding => ({
  title: "Tenant-scope check missing", severity: "High", confidence: "Confirmed", category: "Security",
  taxonomy: "M1 — Tenant scope", location: "app/api/docs/route.ts:12", status: "Open",
  evidence: `evidence for ${over.id}: the query reaches the documents table with no org_id predicate`,
  impact: "cross-tenant read", fix: "add the predicate", value: 5, ease: 4, safety: 5, ...over,
});

/**
 * A real M1-EXT-00: produced by the shipping detector, not hand-written. It reports files LOADED vs
 * source-like files PRESENT, so a directory of unread extensions is enough to make it fire. Uses no
 * filesystem walk of its own — the detector does the walking.
 */
function realExtCoverageRow(): Finding {
  const dir = fileURLToPath(new URL("./scan/", import.meta.url));
  const rows = checkUnreadSourceExtensions(dir, []);
  // A zero here would make every assertion below vacuous — exactly the "a fixture the scanner never
  // read reports zero, just like one it scanned and missed" trap.
  expect(rows.length, "checkUnreadSourceExtensions produced no row — the fixture proves nothing").toBe(1);
  return rows[0] as Finding;
}

// #825 — a paid-tier finding carrying a diff that src/fix/attach.ts verified green. Its own unique
// taxonomy+severity so it never joins the rollup and always renders as an individual card, which is
// the case this invariant is scoped to.
const VERIFIED_DIFF = [
  "--- a/src/dead/consumer.ts",
  "+++ b/src/dead/consumer.ts",
  "@@ -3,5 +3,5 @@",
  "-export function wrap(x: string) { return inner(x); }",
  "+// removed: single-call wrapper (M5)",
  "",
].join("\n");

const fixedFinding = (): Finding =>
  finding({
    id: "M5-FIX-01", title: "Single-call wrapper", severity: "Low", confidence: "Confirmed",
    category: "Quality", taxonomy: "M5 — Dead code", location: "src/dead/consumer.ts:3",
    evidence: "wrap() has exactly one caller and adds no behaviour",
    fix: "inline the wrapper at its single call site",
    suggestedFix: {
      diff: VERIFIED_DIFF, verified: true,
      verification: "applies cleanly to the pinned baseline; the detector that found it (M5 — Single-call wrapper) no longer fires; your own check `npm run test` passes.",
    },
  });

/** The document under test: the disclosure family, an Info row, and a shape above the rollup threshold. */
function deliverable(): FindingsDocument {
  const rolled = Array.from({ length: 14 }, (_, i) =>
    finding({ id: `M4-${i}`, title: "Duplicated block", severity: "Medium", taxonomy: "M4 — Duplication", category: "Quality", location: `src/dup/${i}.ts:3`, value: 1, ease: 1, safety: 1 }),
  );
  const findings: Finding[] = [
    finding({ id: "M1-01" }),
    // The Info row in the MAIN BODY (not N/A) — the severity most of the disclosure family carries
    // and the easiest thing in a report to compress away.
    finding({ id: "M9-INFO-01", severity: "Info", confidence: "Likely", category: "Architecture", taxonomy: "M9 — App Router boundary", evidence: "an Info row whose body text must survive the main findings list, not just its title" }),
    realExtCoverageRow(),
    // #1664: the incomplete-semgrep disclosure, produced by the real producer with the exit/signal-
    // naming reason runSemgrep now returns — the "not-assessed row's OWN reason reaches the HTML"
    // assertion below is what proves a crashed scan reaches the client as a named gap, not silence.
    semgrepUnavailableFinding("semgrep run did not complete (killed by signal SIGBUS)"),
    // #1752: the incomplete-osv-scanner disclosure, produced by the real producer with the
    // exit/signal-naming reason runOsvScanner now returns — same seam, same proof as SEM-00 above.
    osvUnavailableFinding("osv-scanner run did not complete (killed by signal SIGKILL)"),
    // #1754: the incomplete-trufflehog disclosure. Same seam again, and the one where a lost reason
    // costs the most — the row it replaces is a secret scan, so silence here reads as "no
    // credentials committed" rather than "the scan stopped after 116 of them".
    truffleHogUnavailableFinding("trufflehog run did not complete (killed by signal SIGKILL)"),
    // #1398: the excluded-pinned-rule disclosure, from its real producer. Its evidence carries the
    // admitted and observed hashes — the only way a client can tell which rule did not run.
    ...semgrepPinnedRuleExclusionFindings([{
      ruleId: "javascript.express.security.audit.xss.direct-response-write.direct-response-write",
      family: "registry-singleton-direct-response-write",
      packs: ["p/typescript", "p/owasp-top-ten"],
      admittedSemanticSha256: ["2720a80865498f7a782b59d616a91789fee17aaa852102bc1430316a25c9f49f"],
      observedSemanticSha256: "0".repeat(64),
    }]),
    fixedFinding(),
    ...rolled,
  ];
  // No dataMap ⇒ the assembler appends the real M10-ESCALATION-00 not-assessed row (#1049).
  return assembleEngagementDocument(RECORDED, ENV, findings, META);
}

describe("fresh audit context delivery (#2136)", () => {
  const sha = (character: string): string => character.repeat(64);
  const context: NonNullable<FindingsDocument["auditContext"]> = {
    engagementId: "engagement-fresh-001",
    kind: "client-audit",
    target: { id: "customer-app", revision: "release-2026-09-25" },
    producerVersions: { harvey: "2.4.0" },
    schemaVersion: "1",
    assessedScope: ["application source", "committed dependency manifests"],
    scopeComplete: false,
    limitations: ["Dynamic authorization checks were unavailable <during capture> & require a connected rerun."],
    provenance: {
      schema: 1,
      kind: "fresh-execution",
      target: { contentSha256: sha("a"), gitRevision: sha("b"), complete: true, stable: true },
      engine: { contentSha256: sha("c"), complete: true, stable: false },
      configurationSha256: sha("d"),
      inputBindings: [
        { role: "source", identity: "customer-app@release", sha256: sha("e"), complete: true },
        { role: "runtime", identity: "connected probes", sha256: sha("f"), complete: false },
      ],
      moduleObservations: [
        { module: "M1", instance: "source", status: "examined", unitsExamined: 12, scope: "tenant access paths" },
        { module: "M7", instance: "dynamic", status: "not-assessed", unitsExamined: 0, scope: "authorization behavior", reason: "No connected test account was available." },
      ],
      commandReceiptSha256: [sha("1")],
      producerIdentityComplete: false,
      retainedBindingSha256: sha("2"),
    },
  };

  it("renders fresh provenance and concrete limitations without requiring a baseline", () => {
    const document = { ...deliverable(), auditContext: context };
    const retainedJson = JSON.stringify(document);
    const html = buildHtml(document);
    expect(JSON.stringify(document)).toBe(retainedJson);
    expect(html).toContain("Audit evidence context");
    expect(html).toContain("Partial for the stated scope");
    expect(html).toContain("Dynamic authorization checks were unavailable &lt;during capture&gt; &amp; require a connected rerun.");
    expect(html).toContain("No connected test account was available.");
    expect(html).toContain("Complete at capture; source was changing");
    expect(html).toContain("Producer identity</b><br>Incomplete");
    expect(html).toContain("customer-app@release");
    expect(html).toContain("does not claim that unexamined areas have no issues");
    expect(html).not.toContain("<during capture>");
  });

  it("keeps legacy reports without audit context compatible", () => {
    expect(buildHtml(deliverable())).not.toContain("Audit evidence context");
  });
});

// GitLab #1498 — the runtime-interpreter rows, from the committed calibration fixtures through the
// real configuration registry, the real assembler and the real renderer. The no-pin row is the one
// most at risk: an Info / N/A disclosure is exactly what the last seam used to reduce to a title.
describe("runtime interpreter rows reach the rendered report (#1498)", () => {
  const produce = (fixture: string): Finding[] => {
    const dir = fileURLToPath(new URL(`../targets/calibration/fixtures/${fixture}`, import.meta.url));
    const context = new MechanicalScanContext(dir);
    try {
      return runRegisteredConfigurationDetectors({ context }).findings.filter((finding) => finding.id.startsWith("RUNTIME-"));
    } finally {
      context.dispose();
    }
  };

  it.each([
    ["b28-runtime-no-pin", "RUNTIME-VERSION-00", "No PHP or Node.js runtime pin was found"],
    ["b28-php-vulnerable-pin", "RUNTIME-PHP-CVE#.php-version", ".php-version pins PHP 8.4.20"],
    ["b28-node-eol-pin", "RUNTIME-NODE-EOL#.nvmrc", ".nvmrc pins Node.js 20.11.1"],
  ])("%s: %s and its own evidence are in the HTML", (fixture, id, words) => {
    const rows = produce(fixture);
    expect(rows.map((row) => row.id)).toEqual([id]);
    expect(rows[0]!.evidence).toContain(words);
    const doc = assembleEngagementDocument(RECORDED, ENV, rows, META);
    expect(doc.findings.map((finding) => finding.id)).toContain(id);
    const html = buildHtml(doc);
    expect(html).toContain(esc(rows[0]!.evidence));
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    // Control: the gate goes red when this row's words are dropped from the page.
    expect(renderFidelityBreaches(doc, html.split(esc(rows[0]!.evidence)).join("Not applicable in context."))).not.toEqual([]);
  });
});

describe("dependency URL delivery (#1774)", () => {
  const spellings = [
    ["valid", "https://canary-user:canary-password@example.invalid/repo?token=canary-query"],
    ["leading whitespace malformed", "  https://canary-user:canary-password?token=canary-query@example.invalid/repo"],
    ["leading tab malformed", "\thttps://canary-user:canary-password?token=canary-query@example.invalid/repo"],
    ["leading newline malformed", "\nhttps://canary-user:canary-password?token=canary-query@example.invalid/repo"],
    ["embedded tab scheme", "https:\t//canary-user:canary-password@example.invalid/repo"],
    ["embedded tab git scheme", "git+ht\ttps://canary-user:canary-password@example.invalid/repo"],
    ["backslashes", "https:\\canary-user:canary-password@example.invalid/repo"],
    ["four slashes", "https:////canary-user:canary-password@example.invalid/repo"],
    ["scheme relative", "//canary-user:canary-password@example.invalid/repo"],
    ["malformed scp", "git@canary-user:canary-password@example.invalid:repo"],
    ["scp", "git@example.invalid:repo?token=canary-query"],
    ["uppercase", "GIT+HTTPS://canary-user:canary-password@example.invalid/repo?token=canary-query"],
    ["ssh", "ssh://canary-user:canary-password@example.invalid/repo"],
    ["encoded userinfo", "https://canary%2duser:canary%2dpassword@example.invalid/repo"],
    ["URL-in-path", "https://safe.invalid/path/https://canary-user:canary-password@example.invalid/repo"],
    ["URL-in-fragment", "https://safe.invalid/repo#https://canary-user:canary-password@example.invalid/repo"],
    ["URL-in-query", "https://safe.invalid/repo?redirect=https://canary-user:canary-password@example.invalid/repo"],
    ["prefixed malformed URL", "repository https://canary-user:canary-password?token=canary-query@example.invalid/repo", false],
    ["embedded URL with tabs", "repository ht\ttps://canary-user:canary-password@example.invalid/repo", false],
    ["leading C0", "\u0001https://canary-user:canary-password@example.invalid/repo\u001f"],
    ["embedded CR scheme", "ht\rtps://canary-user:canary-password@example.invalid/repo"],
    ["scheme relative backslashes", "\\\\canary-user:canary-password@example.invalid/repo"],
    ["five slashes", "https://///canary-user:canary-password@example.invalid/repo"],
    ["text-prefixed URL", "repository https://canary-user:canary-password@example.invalid/repo", false],
    ["quoted URL", '"https://canary-user:canary-password@example.invalid/repo"', false],
    ["embedded NUL scheme", "ht\u0000tps://canary-user:canary-password@example.invalid/repo", false],
    ["hosted git shorthand", "github:canary-user:canary-password@example.invalid/repo"],
    ...["github", "gitlab", "bitbucket"].flatMap((provider) =>
      ["git+", "GIT+", "git+git+"].map((modifier) =>
        [`hosted ${modifier}${provider} shorthand`, `${modifier}${provider}:canary-user:canary-password@example.invalid/repo`] as const)),
    ["hosted text-prefixed shorthand", "repository git+github:canary-user:canary-password@example.invalid/repo", false],
    ["hosted quoted shorthand", '"git+github:canary-user:canary-password@example.invalid/repo"', false],
    ["hosted shorthand in URL path", "https://safe.invalid/path/git+github:canary-user:canary-password@example.invalid/repo"],
    ["hosted shorthand in URL fragment", "https://safe.invalid/repo#git+github:canary-user:canary-password@example.invalid/repo"],
    ["credential-free URL-in-path", "https://safe.invalid/path/https://example.invalid/repo"],
    ["credential-free URL-in-fragment", "https://safe.invalid/repo#https://example.invalid/repo", true, false],
    ["credential-free text-prefixed URL", "repository https://example.invalid/repo", false, false],
    ["credential-free quoted URL", '"https://example.invalid/repo"', false, false],
    ["credential-free hosted git shorthand", "github:owner/repo#abcdef", true, false],
  ] as const;
  const venues = ["tree-range", "direct-range", "owner-version", "owner-name"] as const;
  const cases = spellings.flatMap(([spelling, value, rangeSelected = true, redacted = true]) => venues.map((venue) => ({ spelling, value, venue, rangeSelected, redacted })));

  it.each(cases)("preserves selection and protects $spelling in $venue through parser, registry, assembly, JSON and HTML", async ({ value, venue, rangeSelected, redacted }) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-range-url-report-"));
    const pkg: { name: string; dependencies: Record<string, string> } = {
      name: venue === "owner-name" ? value : "range-report",
      dependencies: venue === "direct-range" ? { remote: value } : venue === "owner-name" ? { child: "^1.0.0" } : {},
    };
    const direct = venue === "direct-range" || venue === "owner-name";
    const field = venue === "owner-name" ? "ownerName" : venue === "owner-version" ? "ownerVersion" : "range";
    let context: MechanicalScanContext | undefined;
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
        "node_modules/parent": {
          version: venue === "owner-version" ? value : "1.0.0",
          dependencies: venue === "tree-range" ? { remote: value } : venue === "owner-version" ? { child: "^1.0.0" } : {},
        },
      } }));
      context = new MechanicalScanContext(dir);
      const result = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "offline dependency URL fixture" }, skipNetworkChecks: true }, "supply");
      const findings = result.findings.filter((finding) => /^SUP-(UNPINNED|NON-REGISTRY)(-TREE)?$/.test(finding.id));
      // Invalid range prefixes stay outside the detector; the same untrusted text in owner
      // metadata still reaches a selected, unrelated semver edge and must be protected there.
      if (field === "range" && !rangeSelected) {
        expect(findings).toEqual([]);
        return;
      }
      const id = `SUP-${field === "range" ? "NON-REGISTRY" : "UNPINNED"}${direct ? "" : "-TREE"}`;
      expect(findings.map((finding) => finding.id)).toEqual([id]);
      const doc = assembleEngagementDocument(RECORDED, ENV, findings, META);
      const html = buildHtml(doc);
      const filename = join(dir, "findings.json");
      writeFileSync(filename, JSON.stringify(doc));
      const serialized = readFileSync(filename, "utf8");
      for (const secret of ["canary-user", "canary-password", "canary-query", "canary%2duser", "canary%2dpassword"]) {
        expect(serialized).not.toContain(secret);
        expect(html).not.toContain(secret);
      }
      const delivered = JSON.parse(serialized) as FindingsDocument;
      expect(validateFindings(delivered).errors).toEqual([]);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      const artifact = delivered.findings.find((finding) => finding.id === id)!.dependencyRangeEvidence!;
      expect(delivered.coverage).toBeDefined();
      const sarif = JSON.stringify(toSarif(delivered.findings, { coverage: delivered.coverage! }));
      const parsedSarif = JSON.parse(sarif) as { runs: { results: { properties: { harveyId: string; dependencyRangeEvidence?: unknown } }[] }[] };
      expect(parsedSarif.runs[0]!.results.find((result) => result.properties.harveyId === id)?.properties.dependencyRangeEvidence).toEqual(artifact);
      for (const secret of ["canary-user", "canary-password", "canary-query", "canary%2duser", "canary%2dpassword"]) expect(sarif).not.toContain(secret);
      expect(artifact).toMatchObject({ examined: 1, matched: 1, distinctSpecifications: 1, displayedSpecifications: 1, edges: [{
        source: direct ? "package.json" : "package-lock.json", format: direct ? "package-json" : "package-lock", sourceVersion: direct ? "unversioned" : "3",
        ownerPath: direct ? "package.json" : "node_modules/parent", section: "dependencies", direct, redacted,
        name: field === "range" ? "remote" : "child",
      }] });
      expect(artifact.edges[0]?.identity).toMatch(/^[a-f0-9]{64}$/);
      if (field !== "range") expect(artifact.edges[0]?.range).toBe("^1.0.0");
      if (field !== "ownerName") expect(artifact.edges[0]?.ownerName).toBe(direct ? "range-report" : "parent");
      if (field !== "ownerVersion") expect(artifact.edges[0]?.ownerVersion).toBe(direct ? undefined : "1.0.0");
      if (redacted) {
        // The real validator must also refuse an unsafe nested field restored after projection.
        artifact.edges[0]![field] = value;
        expect(validateFindings(delivered).errors).toContainEqual(expect.stringContaining(`dependencyRangeEvidence.edges[0].${field}`));
      } else {
        expect(artifact.edges[0]![field]).toBe(value);
      }
    } finally { context?.dispose(); rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("pnpm range disclosure delivery (#1774)", () => {
  it.each([
    ["malformed importer map", "importers: 'malformed'", 0, 1],
    ["malformed dependency map", "importers:\n  .:\n    dependencies: 'malformed'", 0, 1],
    ["restored specifier", "importers:\n  .:\n    dependencies:\n      child:\n        specifier: ^1.0.0\n        version: 1.0.1", 1, 0],
    ["empty dependency map", "importers:\n  .:\n    dependencies: {}", 0, 0],
  ] as const)("delivers the actual %s population without inventing range edges", async (_label, fields, specifiers, boundaries) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-pnpm-range-report-"));
    const pkg = { name: "pnpm-report", dependencies: { direct: "1.0.0" } };
    let context: MechanicalScanContext | undefined;
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'\n${fields}\npackages:\n  parent@1.0.0:\n    resolution: {integrity: dummy}\n`);
      context = new MechanicalScanContext(dir);
      const result = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "offline pnpm boundary fixture" }, skipNetworkChecks: true }, "supply");
      const scope = result.findings.find((finding) => finding.id === "SUP-SCOPE-00")!;
      expect(scope.evidence).toContain(`${specifiers} admitted third-party range edges`);
      expect(scope.evidence).toContain(`${specifiers + boundaries} input unit(s) examined, ${boundaries} present/unread unit(s)`);
      expect(scope.evidence).toContain(`${specifiers} importer/root specifier value(s)`);
      expect(scope.evidence).toContain(`${boundaries} malformed map boundar`);
      const doc = assembleEngagementDocument(RECORDED, ENV, [scope], META);
      const html = buildHtml(doc);
      const filename = join(dir, "findings.json");
      writeFileSync(filename, JSON.stringify(doc));
      const delivered = JSON.parse(readFileSync(filename, "utf8")) as FindingsDocument;
      expect(delivered.findings.find((finding) => finding.id === scope.id)?.evidence).toBe(scope.evidence);
      expect(html).toContain(esc(scope.evidence));
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
    } finally { context?.dispose(); rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("dependency metadata delivery (#2141)", () => {
  it("preserves the complete per-package receipt through assembly, JSON validation, and rendered evidence", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-metadata-report-"));
    const child = `metadata-delivery-child-${process.pid}-${Date.now()}`;
    const pkg = { name: "metadata-report", dependencies: { [child]: "1.0.0" } };
    let context: MechanicalScanContext | undefined;
    const originalFetch = globalThis.fetch;
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ${child}: {specifier: 1.0.0, version: 1.0.0}\npackages:\n  ${child}@1.0.0: {}\n`);
      globalThis.fetch = (async (_input, init) => init?.method === "HEAD" ? new Response(null, { status: 200 }) : Response.json({ name: child, version: "1.0.0", license: "MIT", scripts: {} })) as typeof fetch;
      context = new MechanicalScanContext(dir);
      const result = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "bounded metadata fixture" }, skipNetworkChecks: false }, "supply");
      const receipt = result.findings.find((finding) => finding.id === "SUP-METADATA-00")!;
      const scopeFinding = result.findings.find((finding) => finding.id === "SUP-SCOPE-00")!;
      expect(receipt.dependencyMetadataEvidence).toMatchObject({ population: 1, processed: 1, complete: true, outcomes: [{ coordinate: `${child}@1.0.0`, status: "registry", provenance: `https://registry.npmjs.org/${child}/1.0.0`, license: "MIT", installScriptAssessment: "absent" }] });
      expect(scopeFinding.evidence).toContain("registry/local metadata separately assessed 1 of 1 packages");
      const doc = assembleEngagementDocument(RECORDED, ENV, result.findings, META);
      const filename = join(dir, "findings.json");
      writeFileSync(filename, JSON.stringify(doc));
      const delivered = JSON.parse(readFileSync(filename, "utf8")) as FindingsDocument;
      expect(validateFindings(delivered).errors).toEqual([]);
      expect(delivered.findings.find((finding) => finding.id === receipt.id)?.dependencyMetadataEvidence).toEqual(receipt.dependencyMetadataEvidence);
      expect(delivered.coverage).toBeDefined();
      const sarif = JSON.stringify(toSarif(delivered.findings, { coverage: delivered.coverage! }));
      const parsedSarif = JSON.parse(sarif) as { runs: { results: { properties: { harveyId: string; dependencyMetadataEvidence?: unknown } }[] }[] };
      expect(parsedSarif.runs[0]!.results.find((result) => result.properties.harveyId === receipt.id)?.properties.dependencyMetadataEvidence).toEqual(receipt.dependencyMetadataEvidence);
      expect(delivered.findings.find((finding) => finding.id === scopeFinding.id)?.evidence).toBe(scopeFinding.evidence);
      const html = buildHtml(doc);
      expect(html).toContain("Dependency metadata outcomes");
      expect(html).toContain("Package identity");
      expect(html).toContain(`${child}@1.0.0`);
      expect(html).toContain(`https://registry.npmjs.org/${child}/1.0.0`);
      expect(html).toContain("absent");
      expect(html).toContain(esc(scopeFinding.evidence));
      expect(html).not.toContain("Complete per-package outcomes are attached");
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
    } finally { globalThis.fetch = originalFetch; context?.dispose(); rmSync(dir, { recursive: true, force: true }); }
  });

  it("renders distinct local manifests with the same package name as separate proved identities", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-local-metadata-report-"));
    const pkg = { name: "metadata-report", workspaces: ["packages/*"], dependencies: { "@local/shared": "file:packages/first" } };
    let context: MechanicalScanContext | undefined;
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
      for (const path of ["packages/first", "packages/second", "packages/consumer"]) mkdirSync(join(dir, path), { recursive: true });
      writeFileSync(join(dir, "packages/first/package.json"), JSON.stringify({ name: "@local/shared", private: true, license: "MIT" }));
      writeFileSync(join(dir, "packages/second/package.json"), JSON.stringify({ name: "@local/shared", private: true, license: "GPL-3.0", scripts: { install: "node install.js" } }));
      writeFileSync(join(dir, "packages/consumer/package.json"), JSON.stringify({ name: "consumer", dependencies: { "@local/shared": "file:../second" } }));
      context = new MechanicalScanContext(dir);
      const result = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "bounded local identity fixture" }, skipNetworkChecks: true }, "supply");
      const doc = assembleEngagementDocument(RECORDED, ENV, result.findings, META);
      expect(validateFindings(doc).errors).toEqual([]);
      const html = buildHtml(doc);
      for (const coordinate of [
        "@local/shared@local:packages/first/package.json",
        "@local/shared@local:packages/second/package.json",
      ]) expect(html).toContain(coordinate);
      expect(html).toContain("packages/second/package.json#license/scripts");
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
    } finally { context?.dispose(); rmSync(dir, { recursive: true, force: true }); }
  });
});

// GitLab #1593 criterion 1 — the coverage reason that shipped on 2026-10-28, rebuilt from the raw
// log: a failed quick-scan's stderr, beginning with gitleaks's ASCII-art banner, every log line in
// ANSI colour codes. The real M1 probe → the real assembler → the real renderer.
describe("a child's terminal output never reaches report.html as a coverage reason (GitLab #1593)", () => {
  const GITLEAKS_STDERR = [
    "",
    "    ○",
    "    │╲",
    "    │ ○",
    "    ○ ░",
    "    ░    gitleaks",
    "",
    "\x1b[90m12:21AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1mscanned ~922407 bytes (922.41 KB) in 758ms\x1b[0m",
    "\x1b[90m12:21AM\x1b[0m \x1b[33mWRN\x1b[0m \x1b[1mleaks found: 85\x1b[0m",
    "Starting filesystem walk",
  ].join("\n");
  const residue = (text: string) => ["\x1b", "[32m", "[90m", "│╲", "○ ░", "░    gitleaks"].filter((mark) => text.includes(mark));

  it("strips the banner and escapes from a failed probe's reason, and keeps the words", async () => {
    const recorded = (await runAudit(AUDIT_RUNNERS, {
      ...LEDGER_CTX,
      exec: async (_command, argv) => (argv.includes("quick-scan") ? { ok: false, output: GITLEAKS_STDERR, stderr: GITLEAKS_STDERR } : { ok: true, output: "", stderr: "" }),
    })).recorded;
    const doc = assembleEngagementDocument(recorded, ENV, [], META);
    const m1 = (doc.coverage as CoverageRow[]).find((row) => row.module === "M1")!;
    expect(m1.reason).toContain("leaks found: 85");
    expect(m1.reason).toContain("Starting filesystem walk");
    const html = buildHtml(doc);
    expect(html).toContain(esc("leaks found: 85"));
    expect(residue(m1.reason ?? "")).toEqual([]);
    expect(residue(html)).toEqual([]);
  });

  it("the assembler strips escapes from ANY coverage reason or detail, not only a probe excerpt", () => {
    const recorded: ModuleCoverage[] = RECORDED.map((row) => row.module === "M4"
      ? { module: "M4", status: "partial", detail: "\x1b[1mjscpd\x1b[0m", reason: "\x1b[31mjscpd stopped\x1b[0m\r at 40%" }
      : row);
    const doc = assembleEngagementDocument(recorded, ENV, [], META);
    const m4 = (doc.coverage as CoverageRow[]).find((row) => row.module === "M4")!;
    expect(m4).toMatchObject({ detail: "jscpd", reason: "jscpd stopped at 40%" });
    expect(buildHtml(doc)).not.toContain("\x1b");
  });
});

describe("#1435 a finding's own words survive the render seam", () => {
  it("delivers npm range provenance and corrected scope through the real registry, assembly, JSON and N/A evidence fallback (#1774)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-range-report-"));
    const pkg = { name: "range-report", dependencies: {} };
    let context: MechanicalScanContext | undefined;
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
      writeFileSync(join(dir, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: {
        "node_modules/parent": { version: "1.0.0", license: "MIT", dependencies: {
          child: "^2.0.0", remote: "https://report-user:report-password@example.invalid/pkg.tgz?token=report-token",
        }, peerDependencies: { compatible: "*" } },
      } }));
      context = new MechanicalScanContext(dir);
      const { findings } = await runRegisteredDependencyDetectors({ context, pkg, osv: { failure: "offline report fixture" }, skipNetworkChecks: true }, "supply");
      const scope = findings.find((finding) => finding.id === "SUP-SCOPE-00")!;
      expect(scope.evidence).toContain("2 admitted third-party range edges");
      const doc = assembleEngagementDocument(RECORDED, ENV, findings, META);
      const html = buildHtml(doc);
      expect(html).toContain(esc(scope.evidence));
      expect(html).not.toMatch(/tree cannot answer|range, which only a manifest carries/);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      const filename = join(dir, "findings.json");
      writeFileSync(filename, JSON.stringify(doc));
      const serialized = readFileSync(filename, "utf8");
      for (const secret of ["report-user", "report-password", "report-token"]) {
        expect(serialized).not.toContain(secret);
        expect(html).not.toContain(secret);
      }
      const delivered = JSON.parse(serialized) as FindingsDocument;
      const artifact = delivered.findings.find((finding) => finding.id === "SUP-NON-REGISTRY-TREE")?.dependencyRangeEvidence;
      expect(artifact).toMatchObject({ examined: 2, matched: 1, edges: [{ source: "package-lock.json", ownerPath: "node_modules/parent", name: "remote", direct: false, redacted: true }] });
      expect(renderFidelityBreaches(doc, html.replace(esc(scope.evidence), "Not applicable in context."))).not.toEqual([]);
    } finally { context?.dispose(); rmSync(dir, { recursive: true, force: true }); }
  });

  const doc = deliverable();
  const html = buildHtml(doc);

  it("the fixture actually exercises all three places content can be lost", () => {
    expect(doc.findings.filter((f) => f.confidence === "N/A").map((f) => f.id).sort()).toEqual(["DEP-OSV-00", "M1-EXT-00", "M10-ESCALATION-00", "SEC-TH-00", "SEM-00", "SEM-PIN-00"]);
    expect(doc.findings.some((f) => f.severity === "Info" && f.confidence !== "N/A")).toBe(true);
    expect(html).toMatch(/not individually rendered/);
  });

  it("the real deliverable renders with no breach", () => {
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
  });

  it("every not-assessed row's OWN reason reaches the HTML — its id and title are not enough", () => {
    for (const f of doc.findings.filter((x) => x.confidence === "N/A")) {
      expect(html, f.id).toContain(esc(f.evidence));
    }
  });

  it("CONTROL — THE SHIPPED DEFECT: the pre-#1433 N/A section, reconstructed verbatim", () => {
    // `${esc(x.note ?? "Not applicable in context.")}` with no `evidence` fallback. No disclosure row
    // sets `note`, so every one of them rendered as its title plus that one sentence.
    const na = doc.findings.filter((x) => x.confidence === "N/A");
    const broken = na.reduce(
      (acc, x) => acc.replace(esc(x.evidence), "Not applicable in context."),
      html,
    );
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.map((b) => b.id).sort()).toEqual(["DEP-OSV-00", "M1-EXT-00", "M10-ESCALATION-00", "SEC-TH-00", "SEM-00", "SEM-PIN-00"]);
    expect(breaches.every((b) => b.kind === "reason-dropped")).toBe(true);
  });

  it("CONTROL — an Info row compressed out of the main body is caught", () => {
    const info = doc.findings.find((f) => f.id === "M9-INFO-01") as Finding;
    const breaches = renderFidelityBreaches(doc, html.replace(esc(info.evidence), ""));
    expect(breaches.map((b) => b.id)).toContain("M9-INFO-01");
  });

  it("CONTROL — a rolled-up group that drops members without listing them is caught", () => {
    const dropped = doc.findings.filter((f) => f.taxonomy === "M4 — Duplication").slice(-3);
    const broken = dropped.reduce((acc, f) => acc.replace(esc(f.evidence), "").replaceAll(esc(f.location), ""), html);
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.some((b) => b.kind === "undisclosed-omission")).toBe(true);
  });

  // #1407's lesson, applied here rather than repeated: proving the round-trip at the LIBRARY level
  // leaves the CLI wiring — argv parsing, the writeFileSync — unguarded, and that is the layer a
  // delivered report actually comes out of. This spawns the real renderer script and reads the file
  // it wrote. The PDF pass runs after report.html is written, so the exit code is deliberately NOT
  // asserted: on a checkout with no `playwright install chromium` the script throws there, and the
  // HTML this gate is about is already on disk.
  it("the reason survives the real CLI to report.html on disk, not only buildHtml's return value", () => {
    const out = mkdtempSync(join(tmpdir(), "harvey-render-fidelity-"));
    const findingsPath = join(out, "findings.json");
    writeFileSync(findingsPath, JSON.stringify(doc));
    spawnSync(process.execPath, [fileURLToPath(new URL("../report-template/render.mjs", import.meta.url)), findingsPath, out], { encoding: "utf8", timeout: 60_000 });
    const written = readFileSync(join(out, "report.html"), "utf8");
    rmSync(out, { recursive: true, force: true });
    expect(written).toBe(html);
    // #1555: the #502 warning, asserted on the file the PDF pass is rendered FROM — not on a string
    // buildHtml handed back. This is the artifact end of "accounted for is not delivered".
    expect(written).toContain(esc("no M3 hotspot focus"));
    expect(renderFidelityBreaches(doc, written)).toEqual([]);
    // This assertion spawns the real renderer in a child process and its wall time straddled
    // vitest's old 5s default (MEASURED 2026-07-31 on `origin/main`, no local changes: 6153ms in one
    // of three consecutive runs of the file alone). #1715 moved the whole light suite to one
    // measured 30s budget in vitest.config.ts, so this file no longer carries its own literal; the
    // spawnSync timeout above is still shorter, so a genuinely hung renderer surfaces as itself.
  });

  // GitLab #1469 (GitLab #1156 criterion 5): the CLI rendered without admission, so `auditEvidence: {}` died in a stack
  // trace from buildHtml. A refused document leaves no output (a stale one from an earlier run included)
  // and the final stderr line names the document and the refusal.
  it("the real CLI refuses an inadmissible document: exit 1, no output files, refusal on the last line", () => {
    const out = mkdtempSync(join(tmpdir(), "harvey-render-refusal-"));
    const findingsPath = join(out, "findings.json");
    writeFileSync(findingsPath, JSON.stringify({ ...doc, auditEvidence: {} }));
    writeFileSync(join(out, "report.html"), "stale report from an earlier run");
    const run = spawnSync(process.execPath, [fileURLToPath(new URL("../report-template/render.mjs", import.meta.url)), findingsPath, out], { encoding: "utf8", timeout: 60_000 });
    const left = readNamesSafe(out).sort();
    rmSync(out, { recursive: true, force: true });
    expect(run.status, run.stderr).toBe(1);
    expect(left).toEqual(["findings.json"]);
    expect(run.stdout).toBe("");
    const lines = run.stderr.trim().split("\n");
    expect(lines).toContain("✗ auditEvidence.current: expected an array");
    expect(lines.at(-1)).toBe(`REFUSED: ${findingsPath} is not an admissible findings document; nothing was rendered to ${out}.`);
  });

  // #825 — the seam one step past the ticket body. `attachSuggestedFix` decides paid + green + above
  // the filing floor; by the time a diff is on a Finding, the report's only job is not to lose it.
  it("a VERIFIED suggested fix reaches the rendered report, diff and verification sentence both", () => {
    expect(html).toContain(esc(VERIFIED_DIFF.replace(/\n+$/, "")));
    expect(html).toContain(esc("the detector that found it (M5 — Single-call wrapper) no longer fires"));
    expect(html).toMatch(/inert, for review/);
  });

  it("CONTROL — the shipped state before this change: the report renders the prose fix and drops the diff", () => {
    const f = doc.findings.find((x) => x.id === "M5-FIX-01") as Finding;
    const broken = html.replace(esc(VERIFIED_DIFF.replace(/\n+$/, "")), "");
    expect(broken, "the control must actually remove the diff").not.toBe(html);
    expect(broken).toContain(esc(f.fix)); // the prose survives — which is exactly why nothing noticed
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.map((b) => b.id)).toContain("M5-FIX-01");
    expect(breaches.find((b) => b.id === "M5-FIX-01")?.kind).toBe("fix-diff-dropped");
  });

  it("an UNVERIFIED fix is neither rendered nor demanded — the same fail-closed gate the ticket filer applies", () => {
    const unverified = { ...fixedFinding(), id: "M5-FIX-02", suggestedFix: { diff: "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", verified: false } };
    const d = assembleEngagementDocument(RECORDED, ENV, [finding({ id: "M1-02" }), unverified], META);
    const h = buildHtml(d);
    expect(h).not.toContain(esc("-a\n+b"));
    expect(renderFidelityBreaches(d, h)).toEqual([]);
  });

  // ---- #1555: the coverage ledger, the one table that says what each module reached ----
  //
  // `coverageSection` rendered ONE of a row's two free-text fields, chosen by status: `detail` on a
  // `ran` row, `reason` otherwise. #1553 made M1 correctly read `partial` in a realistic engagement,
  // and the #502 "no M3 hotspot focus" warning — which lives in `detail` — stopped reaching the
  // client while staying in findings.json. Same seam as the N/A rows above, opposite direction.

  const m1 = (doc.coverage as CoverageRow[]).find((r) => r.module === "M1") as CoverageRow;

  it("the fixture's ledger really is a partial M1 row carrying the #502 warning", () => {
    // Without this the assertions below pass over a row that was never at risk.
    expect(m1.status).toBe("partial");
    expect(m1.detail).toMatch(/no M3 hotspot focus/);
    expect(m1.reason).toMatch(/out-of-orchestrator tiers/);
    expect((doc.coverage as CoverageRow[]).filter((r) => r.status === "requires-live-run" && r.reason).length).toBeGreaterThan(0);
  });

  it("a partial M1 row renders BOTH what ran and why it fell short — #502's warning included", () => {
    expect(html).toContain(esc(m1.detail as string));
    expect(html).toContain(esc(m1.reason as string));
    expect(html).toContain(esc("no M3 hotspot focus"));
  });

  it("CONTROL — the shipped branch reconstructed: a partial row rendering only its reason", () => {
    // Exactly what `r.status === "ran" ? detail : reason` produced — the reason survives, which is
    // why nothing noticed, and the detail is gone.
    const broken = html.replace(`${esc(m1.detail as string)}<br>`, "");
    expect(broken, "the control must actually remove the detail").not.toBe(html);
    expect(broken).toContain(esc(m1.reason as string));
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.map((b) => b.id)).toContain("M1");
    expect(breaches.find((b) => b.id === "M1")?.kind).toBe("coverage-text-dropped");
  });

  // ---- #1556: "this tier does not apply here" has to reach the client, not just the ledger ----
  //
  // The row it replaces read `partial` forever on a Prisma/Drizzle target over a tier that could
  // never become `ran` there. The fix moves that sentence from `reason` to `detail`, which is the
  // field #1555 had just proven the report was dropping — so the produce→deliver leg is asserted
  // here rather than inferred from the ledger, on the same real orchestrator → assembler → renderer
  // path as everything else in this file.
  it("a Prisma target's N/A-by-architecture tier reaches the rendered report (#1556)", async () => {
    const prismaDoc = assembleEngagementDocument(
      (await runAudit(AUDIT_RUNNERS, { ...LEDGER_CTX, detectOrm: () => "prisma", mayHoldSupabase: () => false })).recorded,
      ENV,
      [finding({ id: "M1-03" })],
      META,
    );
    const row = (prismaDoc.coverage as CoverageRow[]).find((r) => r.module === "M1") as CoverageRow;
    // Without this the assertion below could pass over a row that never carried the sentence.
    expect(row.detail).toMatch(/Not applicable to this target's architecture/);
    const prismaHtml = buildHtml(prismaDoc);
    expect(prismaHtml).toContain(esc("connected Supabase"));
    expect(prismaHtml).toContain(esc("N/A by architecture"));
    expect(prismaHtml).toContain(esc("M1-ARCH-PRISMA"));
    expect(renderFidelityBreaches(prismaDoc, prismaHtml)).toEqual([]);
    // CONTROL: strip the sentence out of the rendered HTML and the fidelity gate must go red — the
    // disclosure is guarded by the same mechanism as every other coverage-row text, not by hope.
    const stripped = prismaHtml.replace(esc(row.detail as string), "");
    expect(stripped, "the control must actually remove the sentence").not.toBe(prismaHtml);
    expect(renderFidelityBreaches(prismaDoc, stripped).map((b) => b.id)).toContain("M1");
  });

  it("CONTROL — the mirror image: a not-assessed row that loses its reason is caught too", () => {
    // #1555 criterion 4 — the branch is generic, so the guard is checked on the other row type as
    // well. A `requires-live-run` row with no reason on screen is the "unstated limitation reads as
    // a clean bill of health" failure at its purest. The draft legal block re-states these reasons
    // further down the report, which is exactly why this check reads the coverage table alone: the
    // first occurrence is the table's, and removing it must still be caught.
    const live = (doc.coverage as CoverageRow[]).find((r) => r.status === "requires-live-run" && r.reason) as CoverageRow;
    const broken = html.replace(esc(live.reason as string), "");
    expect(broken, "the report still states this reason elsewhere — a whole-document check would pass").toContain(esc(live.reason as string));
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.map((b) => b.id)).toContain(live.module);
    expect(breaches.find((b) => b.id === live.module)?.kind).toBe("coverage-text-dropped");
  });

  // #1555 criterion 4. Under the orchestrator the population of these two shapes is ZERO —
  // src/audit-runner.ts attaches `reason` only on `partial` and `detail` only on `ran`/`partial`, so
  // `partial`.detail was the one field actually being lost. But the CALLER-supplied ledger path
  // (`buildAuditCoverage`, `rows.push({ ...entry, name })`) passes any combination straight through,
  // and the branch that dropped text was keyed on STATUS, not on which fields a row carries. So the
  // fix is field-driven and this is the check that keeps it that way.
  it("every status renders whatever free text its row carries, not the one field its status implies", () => {
    const mixed: ModuleCoverage[] = (["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"] as const).map((module) => {
      if (module === "M3") return { module, status: "ran" as const, detail: "M3 ran the hotspot table", reason: "M3 ran but the clone was shallow, so the churn signal is thin" };
      if (module === "M2") return { module, status: "requires-live-run" as const, detail: "M2 got as far as provisioning the stack", reason: "M2 could not seed a second tenant" };
      return { module, status: "ran" as const, detail: `${module} ran` };
    });
    const d = assembleEngagementDocument(mixed, ENV, [finding({ id: "M1-03" })], META);
    expect(renderFidelityBreaches(d, buildHtml(d))).toEqual([]);
    const h = buildHtml(d);
    expect(h).toContain(esc("M3 ran but the clone was shallow"));
    expect(h).toContain(esc("M2 got as far as provisioning the stack"));
  });

  // GitLab #1041: the CI venue's seeded failing direction, on the same real deliverable. It must
  // remove exactly one row's text, the check must name that row, and the intact report must not
  // trip it — a seed that fires on a clean report proves nothing about the venue.
  it("the seeded loss drops one coverage row's own words and the check reports exactly that row (#1041)", () => {
    const seeded = seedRenderLoss(doc, html);
    expect(seeded, "the real deliverable must carry coverage text to seed").toBeDefined();
    const { html: lost, module, dropped } = seeded as NonNullable<typeof seeded>;
    expect(lost).not.toBe(html);
    expect(html).toContain(esc(dropped));
    expect(lost).not.toContain(esc(dropped));
    const caught = renderFidelityBreaches(doc, lost).filter((b) => b.kind === "coverage-text-dropped");
    expect(caught.map((b) => b.id)).toEqual([module]);
    expect(renderFidelityBreaches(doc, html).filter((b) => b.kind === "coverage-text-dropped")).toEqual([]);
    expect(seedRenderLoss({ ...doc, coverage: [] }, html)).toBeUndefined();
  });

  // GitLab #2983: a `ran` row's notes are sentences that left the reason; losing one from the report is a breach.
  it("a ran row's note removed from the report is a breach, and the seeded loss can pick a note (#2983)", () => {
    const note = "METHOD_NOTE_2983 what this kind of assessment does not establish";
    const withNote = { ...doc, coverage: (doc.coverage as CoverageRow[]).map((r, i) => (i === 0 ? { module: r.module, name: r.name, status: "ran" as const, notes: [note] } : r)) } as typeof doc;
    const h = buildHtml(withNote);
    expect(h).toContain(esc(note));
    expect(renderFidelityBreaches(withNote, h).filter((b) => b.kind === "coverage-text-dropped")).toEqual([]);
    const lost = h.replaceAll(esc(note), "");
    const caught = renderFidelityBreaches(withNote, lost).filter((b) => b.kind === "coverage-text-dropped");
    expect(caught.map((b) => b.id)).toEqual([withNote.coverage![0]!.module]);
    expect(caught[0]!.detail).toContain("its note");
    const onlyNote = { ...withNote, coverage: [withNote.coverage![0]!] } as typeof doc;
    expect(seedRenderLoss(onlyNote, buildHtml(onlyNote))?.dropped).toBe(note);
  });

  it("CONTROL — a report with no Module coverage table at all fails on every row", () => {
    const broken = html.replace(/<h2>Module coverage<\/h2>[\s\S]*?<\/table>/, "");
    expect(broken, "the control must actually remove the table").not.toBe(html);
    const breaches = renderFidelityBreaches(doc, broken).filter((b) => b.kind === "coverage-text-dropped");
    expect(breaches.map((b) => b.id).sort()).toEqual((doc.coverage as CoverageRow[]).map((r) => r.module).sort());
  });

  it("CONTROL — a withheld COUNT that understates what was withheld is caught", () => {
    // The renderer keeps disclosing "9 more ..." while ten are actually missing: the silent cap
    // wearing a number. Arithmetic, not a magic string, is what catches it.
    const extra = doc.findings.filter((f) => f.taxonomy === "M4 — Duplication")[0] as Finding;
    const broken = html.replace(esc(extra.evidence), "");
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.some((b) => b.kind === "miscounted-rollup")).toBe(true);
  });
});

describe("#1929 hardcoded tenant/source-coverage rows survive production, assembly, and render", () => {
  const m1 = detectM1HardcodedTenantFindings([{
    path: "src/server/tenant-request.ts",
    text: `export const run = () => fetch("/api/data", { headers: { "X-Tenant-ID": "tenant_acme-prod-4821" } });`,
  }])[0]!;
  const m5 = detectM5HardcodedDeploymentFindings([], {
    productSourceInventory: [{ path: "src/service.py", text: "def run():\n    return 1\n" }],
  })[0]!;
  const produced = [m1, m5];
  const doc = assembleEngagementDocument(RECORDED, ENV, produced, META);
  const html = buildHtml(doc);

  it("uses the frozen disjoint identities and renders each real producer's client-legible evidence", () => {
    expect(m1).toMatchObject({
      id: expect.stringMatching(/^M1-HARDCODED-TENANT-/),
      taxonomy: M1_HARDCODED_TENANT_TAXONOMY,
    });
    expect(m5.id).toBe(M5_HARDCODED_SOURCE_COVERAGE_ID);
    expect(html).toContain(esc(m1.evidence));
    expect(html).toContain(esc(m5.evidence));
    expect(html).toContain(esc("authenticated/session context"));
    expect(html).toContain(esc("It read 0 such file(s) in this run. The product source also holds 1 file(s) of other languages, outside the files it reads (Python 1)."));
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
  });

  it("conserves both rows through assembly and fails when the M5 NotAssessed row is removed", () => {
    const byModule = { M1: [m1], M5: [m5] };
    expect(conservationLedger(produced, doc.findings, byModule)).toMatchObject({
      produced: 2,
      deliveredFromProduced: 2,
      unaccounted: 0,
      ok: true,
    });
    const dropped = conservationLedger(
      produced,
      doc.findings.filter((finding) => finding.id !== M5_HARDCODED_SOURCE_COVERAGE_ID),
      byModule,
    );
    expect(dropped).toMatchObject({ unaccounted: 1, ok: false });
    expect(dropped.rows).toContainEqual(expect.objectContaining({
      id: M5_HARDCODED_SOURCE_COVERAGE_ID,
      disposition: "unaccounted",
      modules: ["M5"],
    }));
  });

  it("CONTROL — dropping the M5 NotAssessed reason from HTML is a fidelity breach", () => {
    const broken = html.replace(esc(m5.evidence), "");
    expect(broken).not.toBe(html);
    expect(renderFidelityBreaches(doc, broken)).toContainEqual(expect.objectContaining({
      id: M5_HARDCODED_SOURCE_COVERAGE_ID,
      kind: "reason-dropped",
    }));
  });
});

// #1627 — the check's IDENTITY MODEL, which every fixture above happens not to exercise. `finding()`
// gives each row `evidence for ${id}: …`, so no two findings in the fixtures above share an evidence
// string and the collision below has a population of ZERO there. It is not rare in the field: a
// finding's text is a template over its SHAPE, so two permissive-RLS-policy rows on two different
// tables are byte-identical, and the same is true of the M4 duplication and M7 index families.
//
// MEASURED 2026-07-31 on a real ten-module deliverable over targets/calibration — shape
// `M1 — Multi-tenant security High`, 11 members — the checker scored 5 absent against the renderer's
// correct 6 and reported a MISCOUNTED-ROLLUP that did not exist. The renderer was right throughout.
describe("#1627 rendered-ness is decided per FINDING, not per evidence string", () => {
  // The real shape, reproduced: ONE rolled-up group in which most members carry their own text and
  // exactly one PAIR is byte-identical — a representative and a withheld row. That pair is the whole
  // defect, and a fixture where every member collides would not show it (the checker then finds no
  // absentees at all and reports nothing, which is a different failure).
  const TWIN_EVIDENCE = "the policy is `using (true)`, so every row is readable by every tenant";
  const twin = (i: number): Finding =>
    finding({
      id: `SB-RLS-POLICY-public.t${i}.t${i}_read`,
      title: "Permissive RLS policy",
      assessment: { disposition: "confirmed", evidenceKind: "runtime", reviewStatus: "reviewed", sourceScope: "current", reason: "Synthetic independently reproduced policy failure", review: { reviewer: "fixture-reviewer", evidence: ["fixture/policy-reproduction"] } },
      taxonomy: "M1 — Multi-tenant security",
      severity: "High",
      location: `supabase/policies/t${i}.sql:1`,
      evidence: i === 0 || i === 46 ? TWIN_EVIDENCE : `the policy on t${i} restricts to auth.uid() but not to the tenant`,
    });
  const members = Array.from({ length: 47 }, (_, i) => twin(i));
  const doc = assembleEngagementDocument(RECORDED, ENV, [...members], META);
  const html = buildHtml(doc);
  const withheldBlock = /<div class="group-rest">[\s\S]*?<\/details>/.exec(html)?.[0] ?? "";

  it("the fixture actually collides — one evidence string across a rendered row AND a withheld one", () => {
    expect(doc.findings.filter((f) => f.taxonomy === "M1 — Multi-tenant security")).toHaveLength(47);
    // 47 members, 40 linked action details rendered in full ⇒ 7 withheld. The count is the renderer's, and it is correct.
    expect(html).toContain("7 more High finding(s) of this shape are not individually rendered");
    // t0 renders a full card; t46 is withheld — and they share one evidence string, so a text search
    // over the whole document reads t46 as rendered, because t0's card carries the same words.
    expect(withheldBlock).toContain("SB-RLS-POLICY-public.t46.t46_read");
    expect(withheldBlock).not.toContain("SB-RLS-POLICY-public.t0.t0_read");
    expect(members[0]?.evidence).toBe(members[46]?.evidence);
  });

  it("scores no breach when the renderer discloses the right count", () => {
    // Pre-#1627 this reported MISCOUNTED-ROLLUP: t46 counted as rendered because t0's card carries
    // its words, so six absentees were scored against a correctly-disclosed seven.
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
  });

  it("still catches a withheld count that understates what was withheld", () => {
    // The failing direction, so the line above is not vacuous. Seven ARE withheld; the report says three.
    const broken = html.replace("7 more High finding(s)", "3 more High finding(s)");
    expect(broken, "the control must actually change the disclosed count").not.toBe(html);
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.map((b) => b.kind)).toEqual(["miscounted-rollup"]);
    expect(breaches[0]?.detail).toContain("7 finding(s) of shape \"M1 — Multi-tenant security High confirmed\"");
    expect(breaches[0]?.detail).toContain("the report discloses 3");
  });

  it("CONTROL — the shared evidence string does not save a twin dropped from the withheld list", () => {
    // Identity by region must not become a way to LOSE a finding. t46's row is removed from the
    // <details> list; its words are still in the document, on t0's card. Nothing is attributed to
    // t46, so it is an undisclosed omission — and a text search over the whole document reports none.
    const broken = html.replace(/<div><span class="fid">SB-RLS-POLICY-public\.t46\.t46_read<\/span>[\s\S]*?<\/div>/, "");
    expect(broken, "the control must actually remove the row").not.toBe(html);
    expect(broken).toContain(esc(TWIN_EVIDENCE));
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.some((b) => b.kind === "undisclosed-omission" && b.id.includes("SB-RLS-POLICY-public.t46.t46_read"))).toBe(true);
  });
});

// #1730 — `reviewFlagSection` (report-template/render.mjs) used to emit a plain `<tr>` with no
// `<span class="fid">`, so `renderFidelityBreaches`'s reviewFlagOnly loop had no per-finding region
// to read and scored against the WHOLE document instead — the #1062 masking shape #1627 closed
// everywhere else a finding's own words render. Two nested-PII rows sharing a location and a
// column set covered for each other under that scoring.
describe("#1730 the nested-PII review table is scored per row, not against the whole document", () => {
  const reviewRow = (id: string): Finding =>
    finding({
      id,
      title: "JSON column may hold nested PII",
      confidence: "Review",
      taxonomy: "M10 — Nested PII review",
      category: "Data",
      location: "supabase/tables/orders.sql:1",
      reviewFlagOnly: true,
      reviewFlagColumns: ["metadata"],
      evidence: `evidence for ${id}: metadata is a JSON/JSONB column whose name suggests it may hold nested PII`,
    });
  // Twins: same location, same reviewFlagColumns — the exact collision shape #377/#459 name.
  const twinA = reviewRow("M10-PII-01");
  const twinB = reviewRow("M10-PII-02");
  const doc = assembleEngagementDocument(RECORDED, ENV, [twinA, twinB], META);
  const html = buildHtml(doc);

  it("the fixture actually collides — two review-flag rows share BOTH location and columns", () => {
    expect(twinA.location).toBe(twinB.location);
    expect(twinA.reviewFlagColumns).toEqual(twinB.reviewFlagColumns);
    expect(html.match(/supabase\/tables\/orders\.sql:1/g)?.length).toBe(2); // one per row, not deduped
  });

  it("both rows carry their own <span class=\"fid\"> marker", () => {
    expect(html).toContain('<span class="fid">M10-PII-01</span>');
    expect(html).toContain('<span class="fid">M10-PII-02</span>');
  });

  it("no breach when both rows render", () => {
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
  });

  it("CONTROL — removing ONE row is caught, even though its location and columns still appear (on the surviving twin's row)", () => {
    const broken = html.replace(/<tr[^>]*><td class="b"><span class="fid">M10-PII-02<\/span>[\s\S]*?<\/tr>/, "");
    expect(broken, "the control must actually remove a row").not.toBe(html);
    // The words are still IN the document (twinA's row), which is exactly why the old whole-
    // document scoring missed this — proving the fixture is a real collision, not just an absence.
    expect(broken).toContain("supabase/tables/orders.sql:1");
    expect(broken).toContain("metadata");
    const breaches = renderFidelityBreaches(doc, broken);
    expect(breaches.some((b) => b.kind === "reason-dropped" && b.id === "M10-PII-02")).toBe(true);
  });
});

// #1661 — `Finding.cwe` is a list, and until now nothing followed a SECOND entry past the parser.
// `harvey-cookie-insecure`'s `(?s)^[^;]*$` proves the cookie carries no attribute at all, which
// determines CWE-614, CWE-1004 and CWE-1275 identically, and CWE-1275's OWASP category (A01) is not
// the other two's (A05). This runs the REAL chain — the rule file's own metadata, through the real
// semgrep→Finding mapper, the real assembler, the real renderer and the real SARIF export — because
// the issue's own criterion is that the check has to read the assembled document, not the parser.
describe("#1661 every CWE a rule declares reaches the assembled deliverable", () => {
  const RULES = join(fileURLToPath(new URL("./scan/rules/semgrep/", import.meta.url)), "headers.yml");

  // Read the LIVE metadata out of headers.yml rather than restating it: a test that hard-codes the
  // three ids passes after somebody deletes two of them from the rule.
  const block = readFileSync(RULES, "utf8").split(/^ {2}- id: /m).find((b) => b.startsWith("harvey-cookie-insecure\n"))!;
  const flowList = (key: string): string[] => JSON.parse(new RegExp(String.raw`^\s+${key}:\s*(\[.*\])\s*$`, "m").exec(block)![1]!) as string[];
  const declaredCwe = flowList("cwe");
  const declaredOwasp = flowList("owasp");

  const produced = parseSemgrepFindings({
    results: [
      {
        check_id: "harvey-cookie-insecure",
        path: "app/api/login/route.ts",
        start: { line: 12 },
        extra: {
          message: "Set-Cookie is written with no Secure/HttpOnly/SameSite attributes.",
          severity: "ERROR",
          metadata: { cwe: declaredCwe, owasp: declaredOwasp, confidence: "HIGH", harveySeverity: "High" },
        },
      },
    ],
  });

  it("the rule really declares more than one CWE, so the rest of this block is not vacuous", () => {
    expect(declaredCwe.length).toBeGreaterThan(1);
    expect(declaredCwe.map((c) => c.match(/^CWE-\d+/)![0])).toEqual(["CWE-614", "CWE-1004", "CWE-1275"]);
    // The two categories are the point: reading cwe[0] alone silently dropped A01.
    expect(new Set(declaredOwasp).size).toBe(2);
  });

  it("the producer keeps every entry, not just the first", () => {
    expect(produced[0]!.cwe).toEqual(declaredCwe);
    expect(produced[0]!.owasp).toEqual(declaredOwasp);
  });

  it("all three CWEs and both OWASP categories reach the RENDERED report", () => {
    const html = buildHtml(assembleEngagementDocument(RECORDED, ENV, produced, META));
    for (const id of declaredCwe) expect(html, id).toContain(esc(id));
    for (const cat of declaredOwasp) expect(html, cat).toContain(esc(cat));
  });

  it("CONTROL — a renderer that emits only the first CWE loses two of them and one whole category", () => {
    // The pre-#1661 shape reconstructed: `cweOwaspLine` narrowed to `f.cwe[0]` / `f.owasp[0]`.
    const doc = assembleEngagementDocument(RECORDED, ENV, produced, META);
    const html = buildHtml({ ...doc, findings: doc.findings.map((f) => (f.id === produced[0]!.id ? { ...f, cwe: f.cwe?.slice(0, 1), owasp: f.owasp?.slice(0, 1) } : f)) });
    expect(html).toContain(esc(declaredCwe[0]!));
    expect(html).not.toContain(esc(declaredCwe[1]!));
    expect(html).not.toContain(esc(declaredCwe[2]!));
    expect(html).not.toContain(esc(declaredOwasp[1]!));
  });

  it("all three reach SARIF, as human strings AND as the machine external/cwe tags", () => {
    const sarif = toSarif(produced, { coverageAbsent: "#1661 fixture: this block measures CWE threading, not the ledger." }) as { runs: { tool: { driver: { rules: { properties: { tags: string[] } }[] } } }[] };
    const tags = sarif.runs[0]!.tool.driver.rules[0]!.properties.tags;
    for (const id of declaredCwe) expect(tags, id).toContain(id);
    for (const cat of declaredOwasp) expect(tags, cat).toContain(cat);
    expect(tags).toContain("external/cwe/cwe-614");
    expect(tags).toContain("external/cwe/cwe-1004");
    expect(tags).toContain("external/cwe/cwe-1275");
  });

  it("CONTROL — dropping the tail of `cwe` costs SARIF both its human strings and its machine tags", () => {
    const narrowed = produced.map((f) => ({ ...f, cwe: f.cwe?.slice(0, 1) }));
    const sarif = toSarif(narrowed, { coverageAbsent: "#1661 fixture: this block measures CWE threading, not the ledger." }) as { runs: { tool: { driver: { rules: { properties: { tags: string[] } }[] } } }[] };
    const tags = sarif.runs[0]!.tool.driver.rules[0]!.properties.tags;
    expect(tags).not.toContain("external/cwe/cwe-1004");
    expect(tags).not.toContain(declaredCwe[2]);
  });
});

// #1417 — operator ruling 2026-10-17, option (b): a not-assessed row KEEPS its CWE, rendered in a
// form that does not read as an assessed weakness — in the report AND in SARIF, which a consumer reads
// with no notion of Harvey's `confidence`. The rows come from their real producer (the auth-config
// gate) through the real CWE enrichment run-audit applies and the real assembler. MEASURED
// 2026-10-20: with every auth method confirmed off OR unconfirmed, 6 of the 8 auth rows are
// confidence N/A and carry a CWE (SB-AUTH-AUTOCONFIRM, -HIBP, -OTP-EXPIRY-EMAIL, -OTP-EXPIRY-SMS,
// SB-ADV-auth_leaked_password_protection, SB-ADV-auth_otp_long_expiry); the targets/calibration
// dry-run has 31 N/A rows and none carries a CWE.
describe("#1417 a not-assessed row's CWE is kept but cannot read as an assessment — report and SARIF", () => {
  type SarifShape = { runs: Array<{ results: Array<{ ruleId: string; properties: Record<string, unknown> }>; tool: { driver: { rules: Array<{ id: string; properties: { tags: string[] } & Record<string, unknown> }> } } }> };
  // Email off, phone on: SB-AUTH-OTP-EXPIRY-EMAIL is not assessed while -SMS, SAME taxonomy, is
  // asserted — the case where a rule shared by taxonomy would lend the N/A row its machine CWE tag.
  const findings = enrichFindingsCwe(checkAuthConfig(
    { password_hibp_enabled: false, mailer_otp_exp: 86_400, sms_otp_exp: 86_400, external_email_enabled: false, external_phone_enabled: true },
    { email: false, phone: true },
  ));
  const doc = assembleEngagementDocument(RECORDED, ENV, findings, META);
  const html = buildHtml(doc);
  const sarif = toSarif(doc.findings, { coverage: doc.coverage! }) as SarifShape;
  const result = (id: string) => sarif.runs[0]!.results.find((r) => r.properties.harveyId === id)!;
  const rule = (id: string) => sarif.runs[0]!.tool.driver.rules.find((r) => r.id === result(id).ruleId)!;

  it("the fixture holds not-assessed rows with a CWE beside an asserted row of the same taxonomy", () => {
    const na = doc.findings.filter((f) => f.confidence === "N/A" && f.cwe?.length).map((f) => f.id).sort();
    expect(na).toEqual(["SB-AUTH-HIBP", "SB-AUTH-OTP-EXPIRY-EMAIL"]);
    const sms = doc.findings.find((f) => f.id === "SB-AUTH-OTP-EXPIRY-SMS")!;
    expect(sms.confidence).not.toBe("N/A");
    expect(sms.taxonomy).toBe(doc.findings.find((f) => f.id === "SB-AUTH-OTP-EXPIRY-EMAIL")!.taxonomy);
    expect(sms.cwe).toEqual(["CWE-613: Insufficient Session Expiration"]);
  });

  it("report: the CWE renders under the not-assessed label in the row's own region, never as CWE/OWASP", () => {
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    const naSection = html.slice(html.indexOf("<h2 data-coverage-group="));
    const row = /<div class="na" id="[^"]*" data-finding-id="SB-AUTH-HIBP"[\s\S]*?<div class="na-cwe"[^>]*>([^<]*)<\/div><\/div>/.exec(naSection);
    expect(row?.[1]).toBe(`${esc(NOT_ASSESSED_CWE_LABEL)}: CWE-521: Weak Password Requirements · ${esc("A07:2021 - Identification and Authentication Failures")}`);
    // The asserted twin keeps the assessed form.
    const smsCard = html.slice(html.indexOf('data-finding-id="SB-AUTH-OTP-EXPIRY-SMS"'));
    expect(smsCard.slice(0, smsCard.indexOf("</article>"))).toContain("<b>CWE/OWASP</b> CWE-613: Insufficient Session Expiration");
  });

  it("SARIF: own rule, no external/cwe tag, identifiers kept under harveyNotAssessedCwe with harveyCweStatus", () => {
    expect(sarifNotAssessedCweBreaches(doc, sarif)).toEqual([]);
    expect(result("SB-AUTH-OTP-EXPIRY-EMAIL").ruleId).toBe("Auth config: long OTP expiry [not assessed]");
    expect(result("SB-AUTH-OTP-EXPIRY-SMS").ruleId).toBe("Auth config: long OTP expiry");
    expect(result("SB-AUTH-OTP-EXPIRY-EMAIL").properties).toMatchObject({ harveyCweStatus: "not-assessed", harveyNotAssessedCwe: ["CWE-613: Insufficient Session Expiration"], confidence: "N/A" });
    expect(rule("SB-AUTH-OTP-EXPIRY-EMAIL").properties.tags).toEqual(expect.arrayContaining(["harvey/not-assessed", "harvey/not-assessed-cwe/cwe-613", "Not assessed — CWE-613: Insufficient Session Expiration"]));
    expect(rule("SB-AUTH-OTP-EXPIRY-EMAIL").properties.tags.filter((tag) => tag.startsWith("external/cwe/") || tag.startsWith("CWE-"))).toEqual([]);
    expect(rule("SB-AUTH-OTP-EXPIRY-SMS").properties.tags).toContain("external/cwe/cwe-613");
    expect(result("SB-AUTH-OTP-EXPIRY-SMS").properties.harveyCweStatus).toBeUndefined();
  });

  it("SARIF: a shared not-assessed rule carries the union of its members' identifiers (GitLab #1453)", () => {
    const base = doc.findings.find((f) => f.id === "SB-AUTH-HIBP")!;
    const other = { ...base, id: "SB-AUTH-HIBP-2", location: "auth config (second project)", cwe: ["CWE-307: Improper Restriction of Excessive Authentication Attempts"], owasp: ["A04:2021 - Insecure Design"] };
    const out = toSarif([base, other], { coverage: doc.coverage! }) as SarifShape;
    const rules = out.runs[0]!.tool.driver.rules.filter((r) => r.id.endsWith(" [not assessed]"));
    expect(rules).toHaveLength(1);
    expect(rules[0]!.properties).toMatchObject({
      harveyNotAssessedCwe: ["CWE-521: Weak Password Requirements", "CWE-307: Improper Restriction of Excessive Authentication Attempts"],
      harveyNotAssessedOwasp: ["A07:2021 - Identification and Authentication Failures", "A04:2021 - Insecure Design"],
    });
    expect(rules[0]!.properties.tags).toEqual(expect.arrayContaining(["harvey/not-assessed-cwe/cwe-521", "harvey/not-assessed-cwe/cwe-307", "Not assessed — A04:2021 - Insecure Design"]));
    expect(rules[0]!.properties.tags.filter((tag) => tag.startsWith("external/cwe/") || tag.startsWith("CWE-"))).toEqual([]);
  });

  it("CONTROL report: the assessed CWE/OWASP form on a not-assessed row goes red", () => {
    const assessedForm = html.replaceAll(`${esc(NOT_ASSESSED_CWE_LABEL)}: `, "<b>CWE/OWASP</b> ");
    expect(assessedForm).not.toBe(html);
    const breaches = renderFidelityBreaches(doc, assessedForm).filter((b) => b.kind === "not-assessed-cwe-unmarked");
    expect(breaches.map((b) => b.id).sort()).toEqual(["SB-AUTH-HIBP", "SB-AUTH-OTP-EXPIRY-EMAIL"]);
  });

  it("CONTROL SARIF: the pre-#1417 shape — shared taxonomy rule carrying external/cwe — goes red", () => {
    const shared = JSON.parse(JSON.stringify(sarif)) as SarifShape;
    for (const r of shared.runs[0]!.results) {
      r.ruleId = r.ruleId.replace(" [not assessed]", "");
      delete r.properties.harveyCweStatus;
    }
    const breaches = sarifNotAssessedCweBreaches(doc, shared);
    expect(breaches.map((b) => b.id).sort()).toEqual(["SB-AUTH-HIBP", "SB-AUTH-OTP-EXPIRY-EMAIL"]);
    expect(breaches.find((b) => b.id === "SB-AUTH-OTP-EXPIRY-EMAIL")!.detail).toContain('assessed-form tag "external/cwe/cwe-613"');
  });

  it("survives every branch of the note ?? evidence ?? \"Not applicable in context.\" fallback", () => {
    const base = doc.findings.find((f) => f.id === "SB-AUTH-HIBP")!;
    const rows = prepareFindings([
      { ...base, id: "NA-NOTE", note: "hand-authored applicability note" },
      { ...base, id: "NA-EVIDENCE", note: undefined },
      { ...base, id: "NA-NEITHER", note: undefined, evidence: undefined as unknown as string },
    ]);
    const section = notApplicableSection(rows);
    const line = `${esc(NOT_ASSESSED_CWE_LABEL)}: CWE-521: Weak Password Requirements`;
    for (const [id, reason] of [["NA-NOTE", "hand-authored applicability note"], ["NA-EVIDENCE", esc(base.evidence)], ["NA-NEITHER", "Not applicable in context."]] as const) {
      const row = section.slice(section.indexOf(`data-finding-id="${id}"`)).split('<div class="na" ')[0]!;
      expect(row, id).toContain(reason);
      expect(row, id).toContain(line);
    }
  });
});

// GitLab #2483: the cross-file open-redirect re-check, refused, leaves the findings reported. The row saying so is
// produced by the real pass (a tree with HEAD, objects and refs at its root is refused by the scanner path refusal,
// no mock), assembled, and rendered; its reason, provenance and falsifier must be in the client's HTML.
describe("#2483 a refused cross-file open-redirect re-check reaches the rendered document", () => {
  it("renders the not-assessed row's reason, provenance and falsifier", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-recheck-render-"));
    try {
      writeFileSync(join(dir, "paths.ts"), "export const path = { to: { a: (id: string) => `/x/${id}` } };\n");
      writeFileSync(join(dir, "use.ts"), 'import { path } from "./paths";\nexport const go = (v: string) => path.to.a(v);\n');
      writeFileSync(join(dir, "HEAD"), "ref: refs/heads/main\n");
      mkdirSync(join(dir, "objects"));
      mkdirSync(join(dir, "refs"));
      const reported = { check_id: "src.scan.rules.semgrep.harvey-open-redirect", path: join(dir, "use.ts"), start: { line: 2, col: 9 }, end: { line: 2, col: 30 } };
      const pass = runCrossFilePathBuilderPass(dir, { results: [reported] }, []);
      const [row] = crossFilePathBuilderUncheckedFinding(pass.unchecked);
      expect(row?.id).toBe("SEM-SCOPE-02");
      const doc = assembleEngagementDocument(RECORDED, ENV, [row!], META);
      const html = buildHtml(doc);
      expect(html).toContain(esc(row!.evidence));
      expect(html).toContain("Reason: semgrep was not started");
      expect(html).toContain("Provenance:");
      expect(row!.okWhen).toBeTruthy();
      expect(row!.notOkWhen).toBeTruthy();
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
      expect(renderFidelityBreaches(doc, html.replace(esc(row!.evidence), ""))).not.toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// GitLab #2175 (operator ruling 2026-12-10): a not-assessed row renders its `impact` in the HTML and PDF, because that
// is where the row states the limit a client must read. M1-UNREAD-00 comes from its real producer through the real
// assembler and renderer. The gated auth row is the section's other population: its "only applies when ... is
// enabled" reason is written in its impact, so the section renders impact on every row it holds.
describe("GitLab #2175 a not-assessed row's impact reaches the rendered document", () => {
  const unread = checkUnreadablePaths(["db/schema.sql", "locked/"]);
  const gated = checkAuthConfig({ password_hibp_enabled: false, external_email_enabled: false }, { email: false, phone: false }).filter((f) => f.id === "SB-AUTH-HIBP");
  const doc = assembleEngagementDocument(RECORDED, ENV, [...unread, ...gated], META);
  const html = buildHtml(doc);
  const naSection = html.slice(html.indexOf("<h2 data-coverage-group="));
  const ownRow = (id: string): string => naSection.slice(naSection.indexOf(`data-finding-id="${id}"`)).split('<div class="na" ')[0]!;

  it("renders M1-UNREAD-00's limit sentence in that row of the not-assessed section", () => {
    expect(unread.map((f) => [f.id, f.confidence])).toEqual([["M1-UNREAD-00", "N/A"]]);
    const limit = "No M1-M11 module read these paths, so an absence of findings in them is not assessed, not clean.";
    expect(unread[0]!.impact).toContain(limit);
    expect(html).toContain(limit);
    expect(ownRow("M1-UNREAD-00")).toContain(`<b>Impact</b> ${esc(unread[0]!.impact)}`);
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
  });

  it("renders an applicability-gated row's impact, which is where its gate reason is written", () => {
    expect(gated.map((f) => f.confidence)).toEqual(["N/A"]);
    expect(gated[0]!.impact).toContain("so this is not currently applicable");
    expect(ownRow("SB-AUTH-HIBP")).toContain(esc(gated[0]!.impact));
  });

  it("CONTROL: the gate goes red, naming each row, when the impact lines are dropped from the page", () => {
    const dropped = html.replace(/<div class="na-impact"[^>]*><b>Impact<\/b>[^<]*<\/div>/g, "");
    expect(dropped).not.toBe(html);
    // The assembler adds its own not-assessed rows (M10-ESCALATION-00), and each of them is named too.
    const withImpact = doc.findings.filter((f) => f.confidence === "N/A" && f.impact.trim()).map((f) => f.id).sort();
    expect(withImpact).toEqual(expect.arrayContaining(["M1-UNREAD-00", "SB-AUTH-HIBP"]));
    expect(renderFidelityBreaches(doc, dropped).filter((b) => b.kind === "not-assessed-impact-dropped").map((b) => b.id).sort()).toEqual(withImpact);
  });
});

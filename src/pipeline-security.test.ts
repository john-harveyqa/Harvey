// M11 — Delivery pipeline security (GitLab #3499): which rows are the module's, what its probe reports, and whether a
// pipeline finding reaches the rendered client report under M11. The probe rows drive the real M1 and M11 runners over
// one doubled mechanical scan, because the two share that scan and the defect this guards is a row both deliver, or
// neither.

import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildHtml, limitationsSection } from "../report-template/render.mjs";
import { assessmentFor, findingModule, PIPELINE_CATEGORY } from "../report-template/dispositions.mjs";
import { AUDIT_MODULES, type AuditModule, MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { Finding, ReportMeta } from "./findings.js";
import { buildHealthScorecard } from "./health-scorecard.js";
import {
  isPipelineFinding, PIPELINE_CHAIN_LIMITS, PIPELINE_NO_WORKFLOWS, PIPELINE_SCOPE, PIPELINE_SETTINGS_NOT_ASSESSED, PIPELINE_SETTINGS_NOT_READ, PIPELINE_UNGRADED_REASON,
  pipelineSemgrepGap, pipelineWorkflowPopulation, readPipelineWorkflowPopulation, SEMGREP_NOT_RUN_ID, WORKFLOW_PRODUCER,
} from "./pipeline-security.js";
import { conservationLedger } from "./conservation-ledger.js";
import { checkUnreadWorkflows, checkWorkflowPermissions } from "./scan/gha-permissions.js";
import { runRegisteredConfigurationDetectors } from "./scan/mechanical-configuration-registry.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { runRegisteredNormalizationEngines } from "./scan/mechanical-normalization-registry.js";
import { redactSecrets } from "./secret-redact.js";
import { CI_PIPELINE_CATEGORY, parseSemgrepFindings, semgrepApplicabilityFindings, semgrepErrorFinding, type SemgrepOutput, semgrepUnavailableFinding } from "./scan/semgrep.js";
import { mergeSemgrepFamilyOutputs, semgrepDiagnosticEvidence } from "./scan/semgrep-family-cache.js";
import { renderScorecard } from "./cli/quick-scan.js";
import { buildQuickScanReport } from "./quick-scan.js";

const meta: ReportMeta = {
  client: "Example Co", subtitle: "Codebase audit", date: "2026-12-24", commit: "0".repeat(40), auditor: "Harvey", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};

const digest = (paths: string[]): string => createHash("sha256").update(JSON.stringify([...paths].sort())).digest("hex");

// The rows the real token-permission pass writes for two workflow files, so the ids, category and taxonomy under test
// are the producer's own and not a copy typed here.
const WORKFLOWS = [
  { path: ".github/workflows/release.yml", content: "name: release\non: push\npermissions: write-all\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ship\n" },
  { path: ".github/workflows/test.yml", content: "name: test\non: pull_request\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo test\n" },
];
const pipelineRows = (): Finding[] => {
  const target = mkdtempSync(join(tmpdir(), "harvey-m11-"));
  try {
    mkdirSync(join(target, ".github", "workflows"), { recursive: true });
    for (const workflow of WORKFLOWS) writeFileSync(join(target, workflow.path), workflow.content);
    return checkWorkflowPermissions(target);
  } finally { rmSync(target, { recursive: true, force: true }); }
};
const tenantRow = { id: "ISO-1", title: "Tenant filter missing", severity: "High", confidence: "high", category: "Tenant isolation", taxonomy: "Broken tenant isolation", location: "src/app/api/orders/route.ts:4", evidence: "select without a tenant filter", impact: "One tenant reads another's orders.", remediation: "Filter by the caller's tenant." } as unknown as Finding;

const sourceFiles = Array.from({ length: 40 }, (_, index) => `src/file-${index}.ts`);
const population = { files: sourceFiles.length, pathsSha256: digest(sourceFiles) };
const quickScanReport = (workflowFiles: number | undefined, semgrepGap: string | null = null): Record<string, unknown> => ({
  size: { files: 46, loc: 4778 },
  m1SourcePopulation: {
    schema: 1, namespace: "mechanical-context/target-relative-posix-paths/v1", admitted: population, productJsTs: population,
    provenance: "Measured mechanical context input fixture", falsifier: "Admit authored product source and rerun quick-scan.",
  },
  ...(workflowFiles === undefined ? {} : { m11WorkflowPopulation: { schema: 1, workflowFiles: { files: workflowFiles, pathsSha256: digest(WORKFLOWS.slice(0, workflowFiles).map((w) => w.path)) }, semgrepGap } }),
});

interface Scan { workflowFiles?: number; rows?: Finding[]; semgrepGap?: string | null; ok?: boolean; connected?: boolean; capture?: boolean }

// One mechanical scan, doubled where the real one starts its child: the report is what quick-scan writes to --out and
// the rows are what it writes to --findings-out. `calls` counts the children started, which is how a second scan shows.
const scanContext = ({ workflowFiles = WORKFLOWS.length, rows = [tenantRow, ...pipelineRows()], semgrepGap = null, ok = true, connected = false, capture = true }: Scan = {}, noWorkflowReceipt = false) => {
  const calls: string[][] = [];
  const context: RunContext = {
    targetDir: "/target",
    env: { connected, dynamic: false, llm: false },
    exec: async (_command, argv) => {
      if (argv.includes("quick-scan")) calls.push(argv);
      return ok ? { ok: true, output: "", stderr: "" } : { ok: false, output: "quick-scan stopped: out of memory", stderr: "" };
    },
    exists: () => true,
    isGitRepoRoot: () => true,
    detectOrm: () => "unknown",
    mayHoldSupabase: () => true,
    ...(capture ? { captureDir: "/capture" } : {}),
    readFindings: (path) => (path.endsWith("M1.json") ? rows : []),
    readArtifact: (path) => (path.endsWith("M1.quick-scan-report.json") ? quickScanReport(noWorkflowReceipt ? undefined : workflowFiles, semgrepGap) : undefined),
  };
  return { context, calls };
};

// The real M1 and M11 probes, with every other module answered by a stand-in: those two are the ones that share a scan.
const stub = (module: AuditModule): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran", detail: `ran ${module}` }) });
const registry = (order: readonly AuditModule[] = AUDIT_MODULES): ModuleRunner[] =>
  order.map((module) => (module === "M1" || module === "M11" ? AUDIT_RUNNERS.find((runner) => runner.module === module)! : stub(module)));

const ids = (findings: readonly Finding[] | undefined): string[] => (findings ?? []).map((finding) => finding.id).sort();
const PIPELINE_IDS = ["CI-GHA-NO-PERMISSIONS-test.yml", "CI-GHA-WRITE-ALL-release.yml"];
// M1 adds coverage rows of its own to what the scan captured, so its share is stated as: the tenant row, and no pipeline row.
const expectM1Share = (findings: readonly Finding[] | undefined): void => {
  expect(ids(findings)).toContain("ISO-1");
  expect((findings ?? []).filter(isPipelineFinding)).toEqual([]);
};

describe("which rows are M11's", () => {
  it("is every row of the pipeline category, under the ids the token-permission pass has always written", () => {
    const rows = pipelineRows();
    expect(ids(rows)).toEqual(PIPELINE_IDS);
    expect(rows.every(isPipelineFinding)).toBe(true);
    expect(isPipelineFinding(tenantRow)).toBe(false);
  });

  it("holds the renderer and the scanner to one category string", () => {
    expect(PIPELINE_CATEGORY).toBe(CI_PIPELINE_CATEGORY);
  });

  // The rows carry no module field and no M-prefixed taxonomy, so the renderer attributes them by category. Before
  // GitLab #3499 the renderer named no module for them, and each caller that needed one fell back to M1.
  it("attributes a pipeline row to M11 in the report, and no other unprefixed row", () => {
    for (const row of pipelineRows()) expect(findingModule(row), row.id).toBe("M11");
    expect(findingModule(tenantRow)).toBeUndefined();
    expect(findingModule({ ...tenantRow, category: "Security" })).toBe("M1");
    expect(findingModule({ ...tenantRow, taxonomy: "M11 — Delivery pipeline security" })).toBe("M11");
    expect(findingModule({ ...tenantRow, module: "M11" })).toBe("M11");
  });

  // An "actionable" row is counted in the report's current health findings; M11 is ungraded, so its rows wait for review.
  it("keeps a pipeline row out of the report's counted health findings", () => {
    const row = pipelineRows()[0]!;
    expect(findingModule(row)).toBe("M11");
    expect(assessmentFor(row).disposition).toBe("pending-review");
  });
  // The audit context passes every reason through the plain redactor, which reads some ordinary phrasings as a held value.
  it("words its fixed sentences so the report's redactor leaves them whole", () => {
    for (const said of [PIPELINE_SCOPE, PIPELINE_CHAIN_LIMITS, PIPELINE_UNGRADED_REASON, PIPELINE_SETTINGS_NOT_READ, PIPELINE_NO_WORKFLOWS]) expect(redactSecrets(said, [])).toBe(said);
  });
  it("counts the workflow files the producer's own receipt names, and only files directly inside .github/workflows", () => {
    const receipt = [{ detector: WORKFLOW_PRODUCER, examinedUnitIdentities: [
      { identity: ".github/workflows/release.yml" }, { identity: ".github/workflows/test.yaml" }, { identity: ".github/workflows/release.yml" },
      { identity: ".github/workflows/nested/ignored.yml" }, { identity: ".github/dependabot.yml" },
    ] }];
    const scanOf = (producers: typeof receipt) => ({ phases: [{}, { producers }], findings: [], semgrepDiagnostics: { errors: [], skipped: [] } });
    expect(pipelineWorkflowPopulation(scanOf(receipt))).toEqual({ schema: 1, semgrepGap: null, workflowFiles: { files: 2, pathsSha256: digest([".github/workflows/release.yml", ".github/workflows/test.yaml"]) } });
    expect(pipelineWorkflowPopulation(scanOf([{ detector: WORKFLOW_PRODUCER, examinedUnitIdentities: [] }]))?.workflowFiles.files).toBe(0);
    // No receipt is not a count of zero: the probe reports that it does not know.
    expect(pipelineWorkflowPopulation(scanOf([{ detector: "another-producer", examinedUnitIdentities: [{ identity: ".github/workflows/release.yml" }] }]))).toBeUndefined();
  });

  it("reads the receipt back from a report, and treats a malformed one as no receipt", () => {
    expect(readPipelineWorkflowPopulation(quickScanReport(2))?.workflowFiles.files).toBe(2);
    for (const malformed of [undefined, {}, { m11WorkflowPopulation: { schema: 2, workflowFiles: { files: 2, pathsSha256: "a".repeat(64) } } }, { m11WorkflowPopulation: { schema: 1, workflowFiles: { files: -1, pathsSha256: "a".repeat(64) } } }, { m11WorkflowPopulation: { schema: 1, workflowFiles: { files: 2, pathsSha256: "short" } } }, { m11WorkflowPopulation: { schema: 1, workflowFiles: { files: 2, pathsSha256: "a".repeat(64) } } }, { m11WorkflowPopulation: { schema: 1, workflowFiles: { files: 2, pathsSha256: "a".repeat(64) }, semgrepGap: "" } }]) {
      expect(readPipelineWorkflowPopulation(malformed), JSON.stringify(malformed)).toBeUndefined();
    }
  });
});

describe("M11 is registered as a module", () => {
  it("has a probe in the real registry and its own metadata row", () => {
    expect(AUDIT_RUNNERS.map((runner) => runner.module)).toEqual([...AUDIT_MODULES]);
    expect(AUDIT_MODULES).toContain("M11");
    expect(MODULES.M11.name).toBe("Delivery pipeline security");
  });

  // The fail-loud direction: a registry without the module's probe stops before any module runs.
  it("fails loud when its probe is dropped from the registry", async () => {
    await expect(runAudit(registry().filter((runner) => runner.module !== "M11"), scanContext().context)).rejects.toThrow(/registry is incomplete[^]*M11 \(Delivery pipeline security\)/);
  });
});

// A hard-coded list of ten was how a module could be left out of the scorecard unnoticed. The list is now the audit's
// own, and the check at module load still fails in both directions: a module with no row, and a row with no module.
describe("the health scorecard's module list fails loud", () => {
  afterEach(() => { vi.doUnmock("./audit-coverage.js"); vi.resetModules(); });
  const loadWith = async (modules: (real: readonly string[]) => string[]) => {
    vi.resetModules();
    vi.doMock("./audit-coverage.js", async (original) => {
      const real = await original<typeof import("./audit-coverage.js")>();
      return { ...real, AUDIT_MODULES: modules(real.AUDIT_MODULES) };
    });
    return import("./health-scorecard.js");
  };

  it("loads with the real list", async () => {
    await expect(loadWith((real) => [...real])).resolves.toBeDefined();
  });
  it("throws when the audit gains a module the scorecard has no row for", async () => {
    await expect(loadWith((real) => [...real, "M12"])).rejects.toThrow(/DIMENSIONS must be exhaustive over M1–M12 exactly\. Missing: M12\./);
  });
  it("throws when a module is dropped from the audit and its row remains", async () => {
    await expect(loadWith((real) => real.filter((module) => module !== "M11"))).rejects.toThrow(/Unexpected: M11\./);
  });
});

describe("the M11 probe", () => {
  it("examines the workflow files the scan read and delivers the pipeline rows; M1 delivers the rest", async () => {
    const { context } = scanContext();
    const { recorded, findingsByModule, findings } = await runAudit(registry(), context);
    const m11 = recorded.find((row) => row.module === "M11")!;
    expect(m11.status).toBe("ran");
    expect(m11.detail).toContain("[examined 2 GitHub Actions workflow files]");
    expect(m11.notes).toEqual(expect.arrayContaining([PIPELINE_UNGRADED_REASON, PIPELINE_SETTINGS_NOT_READ]));
    expect(ids(findingsByModule.M11)).toEqual(PIPELINE_IDS);
    expectM1Share(findingsByModule.M1);
    // Each row is delivered once: a row both modules returned would be a duplicate in the client's findings.
    expect(ids(findings.filter(isPipelineFinding))).toEqual(PIPELINE_IDS);
  });

  // Rows where the two probes share one run, in both orders: the scan is started once and the split is the same
  // whichever probe asks first.
  it.each([
    ["M1 before M11", [...AUDIT_MODULES]],
    ["M11 before M1", [...AUDIT_MODULES].reverse()],
  ] as const)("starts one mechanical scan for both modules (%s)", async (_label, order) => {
    const { context, calls } = scanContext();
    const { findingsByModule } = await runAudit(registry(order), context);
    expect(calls).toHaveLength(1);
    expect(ids(findingsByModule.M11)).toEqual(PIPELINE_IDS);
    expectM1Share(findingsByModule.M1);
  });

  it("does not carry one target's scan into another run", async () => {
    const first = scanContext();
    const second = scanContext({ rows: [tenantRow] });
    await runAudit(registry(), first.context);
    const { findingsByModule } = await runAudit(registry(), second.context);
    expect(second.calls).toHaveLength(1);
    expect(ids(findingsByModule.M11)).toEqual([]);
  });

  it("records a target with no workflow file as not assessed with the stated reason, never as zero files examined", async () => {
    const { context } = scanContext({ workflowFiles: 0, rows: [tenantRow] });
    const m11 = (await runAudit(registry(), context)).recorded.find((row) => row.module === "M11")!;
    expect(m11.status).toBe("requires-live-run");
    expect(m11.reason).toContain(PIPELINE_NO_WORKFLOWS);
    expect(m11.detail ?? "").not.toMatch(/examined 0/);
  });

  it("records a scan with no workflow receipt as not assessed and keeps the rows it captured", async () => {
    const { context } = scanContext({}, true);
    const { recorded, findingsByModule } = await runAudit(registry(), context);
    const m11 = recorded.find((row) => row.module === "M11")!;
    expect(m11.status).toBe("requires-live-run");
    expect(m11.reason).toMatch(/no valid workflow-file receipt/);
    expect(ids(findingsByModule.M11)).toEqual(PIPELINE_IDS);
  });

  it("records a scan that did not complete as not assessed, with the scan's own failure", async () => {
    const { context } = scanContext({ ok: false });
    const m11 = (await runAudit(registry(), context)).recorded.find((row) => row.module === "M11")!;
    expect(m11.status).toBe("requires-live-run");
    expect(m11.reason).toMatch(/mechanical scan that reads workflow files did not complete/);
  });

  it("is partial on a coverage-only run, which collects no rows", async () => {
    const { context } = scanContext({ capture: false });
    const m11 = (await runAudit(registry(), context)).recorded.find((row) => row.module === "M11")!;
    expect(m11.status).toBe("partial");
    expect(m11.reason).toMatch(/captured no findings/);
  });

  it("on a connected run records the repository settings as their own not-assessed row, with provenance and falsifier", async () => {
    const { context } = scanContext({ connected: true });
    const result = await AUDIT_RUNNERS.find((runner) => runner.module === "M11")!.run(context);
    const rows = Array.isArray(result) ? result : [result];
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({ kind: "examined", unitsExamined: 2 });
    expect(rows[1]).toEqual({ kind: "not-assessed", ...PIPELINE_SETTINGS_NOT_ASSESSED });
    expect(PIPELINE_SETTINGS_NOT_ASSESSED.provenance).toBe("MEASURED");
    expect(PIPELINE_SETTINGS_NOT_ASSESSED.falsifier).toMatch(/exits 0 once/);
    // The module row a client reads is partial, and names the settings; the source-only run above read `ran`.
    const m11 = (await runAudit(registry(), scanContext({ connected: true }).context)).recorded.filter((row) => row.module === "M11");
    expect(m11.map((row) => row.status)).toContain("requires-live-run");
    expect(m11.map((row) => row.reason ?? "").join(" ")).toContain(PIPELINE_SETTINGS_NOT_READ);
  });
});

// Half of M11's rows come from Semgrep's workflow rules, and what that pass left unread is disclosed by rows of M1. Each
// shape goes through the scan's own producers to the two outputs a client reads: the probe's row in the rendered full
// report, and the free scan's scorecard row.
describe("what Semgrep left unread in the workflow files reaches M11 at both outputs (GitLab #3499, #3542)", () => {
  const TARGET = "/scan/copy";
  const at = (path: string): string => `${TARGET}/${path}`;
  const RELEASE = ".github/workflows/release.yml";
  const syntaxError = (path?: string) => ({ type: "Syntax error", message: "m", ...(path === undefined ? {} : { path: at(path) }) });
  const appErrors = (count: number) => Array.from({ length: count }, (_, index) => syntaxError(`.app/file-${String(index).padStart(3, "0")}.ts`));
  type Diagnostics = { errors?: NonNullable<SemgrepOutput["errors"]>; skipped?: { path: string; reason: string }[] };
  type Family = Record<string, unknown>;
  const family = (id: string, over: { candidatePaths?: string[]; unresolvedLanguages?: string[]; loaded?: boolean } = {}): Family => ({
    id, status: "not-assessed", verification: "single", loadedRuleIds: over.loaded ? ["r1"] : [], attempts: [], taintCoverage: "no-timeout-observed",
    applicability: { status: "not-assessed", evidence: over.loaded ? "selection-semantics-unresolved" : "owned-rules-not-loaded", reason: "r", falsifier: "f", provenance: ["p"],
      population: { candidatePaths: over.candidatePaths ?? [], unresolvedLanguages: over.unresolvedLanguages ?? [], ownedRuleIds: ["r1"], policy: "p", sha256: "0".repeat(64), configSha256: "1".repeat(64) } },
  });
  const taintTimeout = (path: string): Family => ({ id: "local-auth", status: "succeeded", taintCoverage: "not-assessed", loadedTaintRuleIds: ["r1"],
    attempts: [{ attempt: 1, scanned: [], diagnosticCensus: { fixpointTimeoutRecords: [{}], fixpointTimeoutPaths: [`<SEMGREP_TARGET_ROOT>/${path}`] } }] });
  // One scan as quick-scan holds it: the merged Semgrep output, the M1 rows made from it, and the structured evidence.
  const semgrepScan = ({ errors = [], skipped = [], families = [], notRun = false }: Diagnostics & { families?: Family[]; notRun?: boolean }) => {
    const output = mergeSemgrepFamilyOutputs([{ family: "a", cache: "miss", key: "a", unitsExamined: 1, output: { results: [], errors, paths: { scanned: [at(RELEASE), at("app/a.ts")], skipped }, time: { rules: ["r1"], fixpoint_timeouts: [] } } }], TARGET);
    const outcome = { families } as unknown as NonNullable<Parameters<typeof pipelineSemgrepGap>[0]["semgrepOutcome"]>;
    return {
      findings: [...(notRun ? [semgrepUnavailableFinding("semgrep is not installed")] : semgrepErrorFinding(TARGET, output)), ...semgrepApplicabilityFindings({ families: families.filter((row) => row.status !== "succeeded") } as never, 120)],
      semgrepDiagnostics: semgrepDiagnosticEvidence(output, TARGET),
      semgrepOutcome: outcome,
    };
  };
  const outputs = async (scan: ReturnType<typeof semgrepScan>) => {
    const rows = [tenantRow, ...scan.findings, ...pipelineRows()];
    // What quick-scan writes to its JSON report, and the scorecard it builds from the same receipt.
    const receipt = pipelineWorkflowPopulation({ ...scan, phases: [{ producers: [{ detector: WORKFLOW_PRODUCER, examinedUnitIdentities: WORKFLOWS.map((w) => ({ identity: w.path })) }] }] })!;
    const { context } = scanContext({ rows, semgrepGap: receipt.semgrepGap });
    const run = await runAudit(registry(), context);
    const document = assembleEngagementDocument(run.recorded, context.env, run.findings, meta);
    const scorecard = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 0, indicatorCount: 0 }, sources: [{ path: "src/a.ts", text: "export const a = 1;\n" }], kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
      pipeline: { workflowFiles: receipt.workflowFiles.files, semgrepGap: receipt.semgrepGap, findings: rows.filter(isPipelineFinding) },
    });
    const card = scorecard.dimensions.find((row) => row.module === "M11")!;
    return {
      probe: document.coverage!.find((row) => row.module === "M11")!, run, html: buildHtml(document), card,
      text: renderScorecard({ ...scorecard, dimensions: [card] }).join("\n").replace(/\s+/g, " "),
    };
  };

  // Each row: what the scan met, the words M11 says of it, and the M1 row it points at.
  const GAPS: [string, Parameters<typeof semgrepScan>[0], string[], string][] = [
    ["the pass did not run", { notRun: true }, ["Semgrep rules that read workflow files did not run"], SEMGREP_NOT_RUN_ID],
    ["an error on a workflow file", { errors: [syntaxError(RELEASE), syntaxError("app/a.ts")] }, ["1 path(s) that are or hold workflow files", RELEASE], "SEM-ERR-00"],
    ["a skipped workflow file", { skipped: [{ path: at(".github/workflows/test.yml"), reason: "too_big" }] }, [".github/workflows/test.yml"], "SEM-ERR-00"],
    ["a skipped .github folder", { skipped: [{ path: at(".github"), reason: "excluded" }] }, ["1 path(s) that are or hold workflow files", ".github."], "SEM-ERR-00"],
    ["a workflow file past the 25 identities SEM-ERR-00 prints", { errors: [...appErrors(30), syntaxError(RELEASE)] }, ["1 path(s) that are or hold workflow files", RELEASE], "SEM-ERR-00"],
    ["an error record that names no file", { errors: [syntaxError()] }, ["1 Semgrep error or skip record(s) name no file, so a workflow file may be among"], "SEM-ERR-00"],
    ["a rule family for workflow files that did not load", { families: [family("registry-5-p-security-audit", { candidatePaths: ["app/a.ts", RELEASE] })] }, ["family registry-5-p-security-audit, whose rules apply to workflow files, has no completed run"], "SEM-APPLICABILITY-UNRESOLVED-REGISTRY-5-P-SECURITY-AUDIT-"],
    ["a family that did not run and whose languages are not resolved", { families: [family("local-x", { unresolvedLanguages: ["hcl"] })] }, ["whose rules may apply to workflow files (language selector(s) hcl are not resolved)"], "SEM-APPLICABILITY-UNRESOLVED-LOCAL-X-"],
    ["a data-flow rule that did not finish on a workflow file", { families: [taintTimeout(RELEASE)] }, ["family local-auth did not finish on .github/workflows/release.yml"], "SEM-TAINT-NA-local-auth"],
  ];

  it.each(GAPS)("full audit: %s makes M11 partial, says which files, and points at the M1 row", async (_label, scan, words, m1Row) => {
    const { probe, html } = await outputs(semgrepScan(scan));
    expect(probe.status).toBe("partial");
    for (const said of [...words, m1Row, "listed under M1", "is not assessed, not clean"]) expect(probe.reason).toContain(said);
    expect(probe.detail).toContain("only as far as the reason states");
    expect(html).toContain(words[0]!);
  });

  it.each(GAPS)("free scan: %s marks the M11 row partial, says which files, and points at the M1 row", async (_label, scan, words, m1Row) => {
    const { card, text } = await outputs(semgrepScan(scan));
    expect(card).toMatchObject({ status: "indicator-only", partial: true, count: 2, measure: "2 finding(s) across 2 GitHub Actions workflow file(s) read, not every one by every check" });
    for (const said of [...words, m1Row, "listed under M1", PIPELINE_SETTINGS_NOT_READ]) expect(card.reason).toContain(said);
    expect(text).toContain("indicators only — not graded (partial)");
    expect(text).toContain(words[0]!);
  });

  it("does not depend on the truncated SEM-ERR-00 text: that row leaves the workflow file out", () => {
    const scan = semgrepScan({ errors: [...appErrors(30), syntaxError(RELEASE)] });
    expect(scan.findings.find((row) => row.id === "SEM-ERR-00")!.evidence).toContain("and 6 more identities");
    expect(scan.findings.find((row) => row.id === "SEM-ERR-00")!.evidence).not.toContain(RELEASE);
  });

  it("says how many files are left when more than 25 workflow files were not read", () => {
    const gap = pipelineSemgrepGap(semgrepScan({ errors: Array.from({ length: 27 }, (_, index) => syntaxError(`.github/workflows/w${10 + index}.yml`)) }))!;
    expect(gap).toContain("27 path(s)");
    expect(gap).toContain(".github/workflows/w34.yml, and 2 more.");
  });

  // Several gaps in one scan, in both orders: each is stated once.
  it.each([false, true])("states every gap of one scan, whatever their order (reversed: %s)", async (reversed) => {
    const order = <T>(rows: T[]): T[] => (reversed ? [...rows].reverse() : rows);
    const { probe, card } = await outputs(semgrepScan({
      errors: order([syntaxError("app/a.ts"), syntaxError(RELEASE), syntaxError()]), skipped: [{ path: at(".github/workflows/test.yml"), reason: "too_big" }],
      families: order([family("ran", { candidatePaths: [RELEASE], unresolvedLanguages: ["hcl"], loaded: true }), family("lost", { candidatePaths: [RELEASE] }), taintTimeout(RELEASE)]),
    }));
    for (const reason of [probe.reason!, card.reason!]) {
      for (const said of ["2 path(s)", `${RELEASE}, .github/workflows/test.yml.`, "record(s) name no file", "family lost, whose", "family local-auth did not finish"]) expect(reason.split(said), said).toHaveLength(2);
      expect(reason).not.toContain("family ran");
    }
  });

  // The other direction: a gap that touches no workflow file, or a method note, leaves M11 as it was.
  const CLEAN: [string, Parameters<typeof semgrepScan>[0]][] = [
    ["a scan with no gap", {}],
    ["errors and skips on other files alone, past the printed limit", { errors: appErrors(30), skipped: [{ path: at(".github/dependabot.yml"), reason: "too_big" }] }],
    ["a family that ran with an unresolved language selector, which every scan has", { families: [family("registry-3-p-owasp-top-ten", { candidatePaths: [RELEASE], unresolvedLanguages: ["hcl"], loaded: true })] }],
    ["a family that did not run and has no workflow file among its candidates", { families: [family("local-ts", { candidatePaths: ["app/a.ts"] })] }],
    ["a data-flow rule that did not finish on another file", { families: [taintTimeout("app/a.ts")] }],
  ];
  it.each(CLEAN)("%s leaves both M11 rows complete", async (_label, scan) => {
    const { probe, card, text } = await outputs(semgrepScan(scan));
    expect(probe.status).toBe("ran");
    expect(probe.reason).toBeUndefined();
    expect(card).toMatchObject({ measure: "2 finding(s) across 2 GitHub Actions workflow file(s) read", reason: PIPELINE_SETTINGS_NOT_READ });
    expect(card.partial).toBeUndefined();
    expect(text).not.toContain("(partial)");
  });

  it("delivers the M1 row once, under M1, and gives M11 the reference to it only", async () => {
    const { run } = await outputs(semgrepScan({ errors: [syntaxError(RELEASE)] }));
    expect(run.findings.filter((row) => row.id === "SEM-ERR-00")).toHaveLength(1);
    expect(ids(run.findingsByModule.M1)).toContain("SEM-ERR-00");
    expect(ids(run.findingsByModule.M11)).toEqual(PIPELINE_IDS);
  });

  // M11 owns a Semgrep row by its path, so a file whose match would be M11's is a file whose loss must be stated.
  it.each([[RELEASE, true], ["packages/web/.github/workflows/ci.yml", true], [".github/workflows/nested/a.yml", true], [".github/dependabot.yml", false], ["docs/.github-workflows/a.yml", false]])("states a loss on %s exactly when a Semgrep match there is a pipeline row (%s)", (path, owned) => {
    const [row] = parseSemgrepFindings({ results: [{ check_id: "yaml.github-actions.security.run-shell-injection.run-shell-injection", path, start: { line: 1, col: 1 }, end: { line: 1, col: 2 }, extra: { severity: "ERROR", message: "m", metadata: {} } }] } as never);
    expect(isPipelineFinding(row!)).toBe(owned);
    expect(pipelineSemgrepGap(semgrepScan({ errors: [syntaxError(path)] })) !== null).toBe(owned);
  });
});

describe("a pipeline finding in the rendered client report (GitLab #3499)", () => {
  const rendered = async (scan: Scan = {}) => {
    const { context } = scanContext(scan);
    const run = await runAudit(registry(), context);
    const document = assembleEngagementDocument(run.recorded, context.env, run.findings, meta);
    return { document, html: buildHtml(document) };
  };

  it("is delivered in the assembled document and attributed to M11", async () => {
    const { document, html } = await rendered();
    const delivered = document.findings.filter((finding) => PIPELINE_IDS.includes(finding.id));
    expect(ids(delivered)).toEqual(PIPELINE_IDS);
    for (const finding of delivered) expect(findingModule(finding), finding.id).toBe("M11");
    for (const id of PIPELINE_IDS) expect(html).toContain(id);
    expect(html).toContain("release.yml grants GITHUB_TOKEN write-all");
  });

  it("shows M11 in module coverage as assessed, with the workflow files read and why its findings are ungraded", async () => {
    const { document, html } = await rendered();
    const row = document.coverage!.find((entry) => entry.module === "M11")!;
    expect(row.status).toBe("ran");
    expect(row.name).toBe("Delivery pipeline security");
    expect(html).toContain('<td class="b">M11</td><td>Delivery pipeline security</td>');
    expect(html).toContain("examined 2 GitHub Actions workflow files");
    expect(html).toContain(PIPELINE_UNGRADED_REASON);
  });

  it("states the ungraded reason under Confidence & limitations", () => {
    const limitations = limitationsSection([{ module: "M11", name: "Delivery pipeline security", status: "ran" }]);
    expect(limitationsSection([{ module: "M1", name: "Multi-tenant security", status: "ran" }])).not.toContain("M11");
    expect(limitations).toContain("M11");
    expect(limitations).toContain(PIPELINE_UNGRADED_REASON);
  });

  // GitLab #3520: the rows the pass writes for workflow files it did not read, through the same delivery path.
  it("names a workflow file it did not read, and shows M11 as partial", async () => {
    const unread = checkUnreadWorkflows({ paths: [], readAdmittedText: () => undefined, admittedFileSize: () => undefined, unadmittedPaths: [".github/workflows/a\nb.yml"], unreadablePaths: [], unassessedAliases: [], wideDirectories: [] });
    const { document, html } = await rendered({ rows: [tenantRow, ...pipelineRows(), ...unread] });
    const row = document.coverage!.find((entry) => entry.module === "M11")!;
    expect(row.status).toBe("partial");
    expect(row.notices?.map((notice) => notice.id)).toEqual(["M11-WORKFLOW-UNREAD-00"]);
    expect(document.coverage!.find((entry) => entry.module === "M1")!.notices?.map((notice) => notice.id)).not.toContain("M11-WORKFLOW-UNREAD-00");
    expect(html).toContain(".github/workflows/a%0Ab.yml");
    // With no workflow file read at all, the row still reaches the report beside the not-assessed reason.
    const none = await rendered({ workflowFiles: 0, rows: [tenantRow, ...unread] });
    expect(none.html).toContain(".github/workflows/a%0Ab.yml");
  });

  // Both unread shapes and a Semgrep gap in one scan, in both orders, at the two outputs a client reads.
  it.each([false, true])("states both workflow-file rows beside a Semgrep gap, and counts neither (reversed: %s)", async (reversed) => {
    const unread = checkUnreadWorkflows({ paths: [".github/workflows/sub/deep.yml"], readAdmittedText: () => "", admittedFileSize: () => 1, unadmittedPaths: [".github/workflows/a\nb.yml"], unreadablePaths: [], unassessedAliases: [], wideDirectories: [] });
    const gap = "Semgrep did not read one workflow file.";
    const all = [...pipelineRows(), ...unread];
    const rows = reversed ? [...all].reverse() : all;
    const { document, html } = await rendered({ rows: [tenantRow, ...rows], semgrepGap: gap });
    expect(document.coverage!.find((entry) => entry.module === "M11")!.status).toBe("partial");
    for (const row of unread) expect(html).toContain(row.title);
    const scorecard = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 0, indicatorCount: 0 }, sources: [{ path: "src/a.ts", text: "export const a = 1;\n" }], kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
      pipeline: { workflowFiles: WORKFLOWS.length, semgrepGap: gap, findings: rows },
    });
    const card = scorecard.dimensions.find((row) => row.module === "M11")!;
    expect(card).toMatchObject({ count: PIPELINE_IDS.length, notAssessedRows: 1, partial: true });
    expect(card.partialReasons).toEqual([gap, expect.stringContaining("found and NOT read")]);
    const text = renderScorecard({ ...scorecard, dimensions: [card] }).join("\n").replace(/\s+/g, " ");
    expect(text).toContain("1 coverage row(s) inside this dimension state what it could not read");
    expect(text).toContain("M11-WORKFLOW-NESTED-00");
    expect(buildQuickScanReport(rows).findings).toEqual([]);
  });

  it("shows a repository with no workflow file as not assessed, with the reason, and no M11 finding", async () => {
    const { document, html } = await rendered({ workflowFiles: 0, rows: [tenantRow] });
    expect(document.coverage!.find((entry) => entry.module === "M11")!.status).toBe("requires-live-run");
    expect(html).toContain("No GitHub Actions workflow file was found directly inside .github/workflows");
    expect(document.findings.some((finding) => findingModule(finding) === "M11")).toBe(false);
  });
});

// GitLab #3500: the joined-up finding goes through the scan's own registries, the M11 probe, the assembler and the
// renderer, beside the rows that report one of its links alone.
describe("the outsider chain in the rendered client report (GitLab #3500)", () => {
  const CHAIN_ID = "CI-GHA-OUTSIDER-CHAIN-preview.yml-build";
  const chainWorkflow = (last: string): string => `name: preview
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - run: npm ci && npm publish
        env:
          NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}
${last}`;
  const THIRD_PARTY_JOB = `  comment:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/comment-on-pr@v1
`;
  const semgrepRow = parseSemgrepFindings({ results: [{ check_id: "yaml.github-actions.security.pull-request-target-code-checkout.pull-request-target-code-checkout", path: ".github/workflows/preview.yml", start: { line: 8, col: 9 }, end: { line: 11, col: 1 }, extra: { severity: "ERROR", message: "m", metadata: {} } }] } as never)[0]!;

  const scanRows = (workflow: string): Finding[] => {
    const target = mkdtempSync(join(tmpdir(), "harvey-m11-chain-"));
    mkdirSync(join(target, ".github", "workflows"), { recursive: true });
    writeFileSync(join(target, ".github", "workflows", "preview.yml"), workflow);
    const context = new MechanicalScanContext(target);
    try {
      const configuration = runRegisteredConfigurationDetectors({ context }).findings.filter(isPipelineFinding);
      return runRegisteredNormalizationEngines({ findings: [semgrepRow, ...configuration], readLockfile: () => undefined, sources: [], directDeps: new Set() }).findings;
    } finally {
      context.dispose();
      rmSync(target, { recursive: true, force: true });
    }
  };
  const report = async (rows: Finding[]) => {
    const { context } = scanContext({ workflowFiles: 1, rows: [tenantRow, ...rows] });
    const run = await runAudit(registry(), context);
    const document = assembleEngagementDocument(run.recorded, context.env, run.findings, meta);
    const card = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 0, indicatorCount: 0 }, sources: [{ path: "src/a.ts", text: "export const a = 1;\n" }], kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
      pipeline: { workflowFiles: 1, semgrepGap: null, findings: rows.filter(isPipelineFinding) },
    }).dimensions.find((row) => row.module === "M11")!;
    return { run, document, html: buildHtml(document), m11: document.coverage!.find((row) => row.module === "M11")!, card };
  };

  it("is printed as M11's, with its links, its secret, the setting that decides it and the rows it joins", async () => {
    const { document, html, m11, run } = await report(scanRows(chainWorkflow("")));
    const chain = document.findings.find(({ id }) => id === CHAIN_ID)!;
    expect(findingModule(chain)).toBe("M11");
    expect(chain).toMatchObject({ severity: "High", confidence: "Review", precisionTier: "review" });
    expect(ids(run.findingsByModule.M11)).toEqual([CHAIN_ID, "CI-GHA-WRITE-ALL-preview.yml", "SEM-1"]);
    for (const said of [CHAIN_ID, "An outside pull request may run with write access in job", ".github/workflows/preview.yml:10", "NPM_TOKEN", "Actions event policy", "Also reported as rows of their own: CI-GHA-WRITE-ALL-preview.yml (the token's permission, .github/workflows/preview.yml:3) and SEM-1 (the checkout, .github/workflows/preview.yml:8)"]) {
      expect(html).toContain(said);
    }
    expect(html).toContain(PIPELINE_CHAIN_LIMITS);
    expect(m11.status).toBe("ran");
  });

  it("leaves nothing of the scan unaccounted for: the chain and each row it names are all delivered", async () => {
    const { document, run } = await report(scanRows(chainWorkflow(THIRD_PARTY_JOB)));
    const produced = run.findingsByModule.M11!;
    expect(produced).toHaveLength(4);
    const ledger = conservationLedger(produced, document.findings.filter(({ id }) => produced.some((row) => row.id === id)), { M11: produced });
    expect(ledger).toMatchObject({ ok: true, produced: 4, delivered: 4, deduped: 0, suppressed: 0, unaccounted: 0 });
  });

  it("makes M11 partial in the report and in the free scan when a job was not resolved, and never counts that row as a finding", async () => {
    const { html, m11, card } = await report(scanRows(chainWorkflow(THIRD_PARTY_JOB)));
    expect(m11.status).toBe("partial");
    expect(m11.reason).toContain("CI-GHA-OUTSIDER-00");
    expect(html).toContain("acme/comment-on-pr@v1");
    expect(html).toContain("Core steps that did not run");
    expect(card).toMatchObject({ count: 3, partial: true, measure: "3 finding(s) across 1 GitHub Actions workflow file(s) read, not every one by every check" });
    expect(card.reason).toContain("acme/comment-on-pr@v1");
    const resolved = (await report(scanRows(chainWorkflow("")))).card;
    expect(resolved).toMatchObject({ count: 3, reason: PIPELINE_SETTINGS_NOT_READ });
    expect(resolved.partial).toBeUndefined();
  });
});

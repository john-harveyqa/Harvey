import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { createRequire } from "node:module";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { gitRefusalOf } from "./scan/git-probe.js";
import { isGitRepoRoot } from "./scan/secrets.js";
import { assertAuditComplete, AUDIT_MODULES, buildAuditCoverage, type AuditModule } from "./audit-coverage.js";
import { assertRegistryComplete, formatFailures, formatIdCollisions, type ModuleRunner, type ProbeOutcome, type RunContext } from "./audit-runner.js";
import { buildProvisioningPlan, discoverSchemaFiles, readRepoLayout, runDynamicValidation, runMultiProjectDynamicValidation } from "./dynamic-validate.js";
import { runPrismaDynamicValidation } from "./prisma-dynamic.js";
import { type Finding, type ReportMeta, validateFindings } from "./findings.js";
import { conservationLedger } from "./conservation-ledger.js";
import type { TargetOrm } from "./scan/framework-detect.js";
import { runAudit } from "./audit-runner.js";
import { probeExec } from "./probe-exec.js";
import { installSignalGuard } from "./cli/signal-guard-test-support.js";
import { piiProtectionScope } from "./pii-protection-review.js";
import { AUDIT_RUNNERS, setDeclaredCredentials } from "./audit-runners.js";
import { packetDigest, packetPopulation } from "./simplify-scan.js";
import { isTenantScopingNotice, TENANT_SCOPING_STEPS } from "../report-template/tenant-scoping.mjs";
import { runDetectDeeper } from "./cli/detect-deeper.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { checkUnreadSourceExtensions } from "./scan/ext-coverage.js";
import { importGraphNotAssessedRows } from "./scan/import-graph-scope.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { checkUnreadablePaths } from "./scan/path-identity-coverage.js";
import { semgrepUnavailableFinding } from "./scan/semgrep.js";
import { checkUnassessedSfcFiles } from "./scan/sfc-coverage.js";
import { detectUnwalkableSourceFindings } from "./scan/walk-depth.js";
import { checkConservation, STOPPED_CHILD_REASON } from "./audit-conservation.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { M5_HARDCODED_SOURCE_COVERAGE_ID } from "./detectors/m5-hardcoded-deployment.js";
import { buildPassArtifact, MAX_PASS_AGE_MS, MAX_PASS_FUTURE_SKEW_MS, mergePassArtifact, type PassArtifact } from "./audit-pass-artifact.js";
import { buildM3PassArtifact, M3_EXPORT_NOT_PRODUCED_EXIT } from "./hotspot-scan.js";
import { buildHtml, renderReport } from "../report-template/render.mjs";
import { beginFreshAuditContext } from "./audit-context.js";
import { lighthouseScopeDisclosureFinding, lighthouseUnavailableFinding } from "./lighthouse.js";
import { parseAdvisorFindings } from "./perf-scan.js";
import { runMutationWorkspaces } from "./mutation-workspace-runner.js";
import { mutationWorkspaceFinding, planMutationWorkspaces } from "./mutation-workspace.js";
import { createCommandExecutionReceipt } from "./producer-execution-receipt.js";
import { commandRunnerNothingDetected, detectDryRunFailure, dryRunFailureFinding, dryRunFailureModuleRecord, noTestSuiteFinding, noTestSuiteModuleRecord, rootWorkspaceTestFinding, rootWorkspaceTestModuleRecord, workspaceTestSuiteFinding, workspaceTestSuiteModuleRecord } from "./mutation-scan.js";
import { runStubCheck, stubCheckInterruptedModuleRecord, stubCheckUncheckedModuleRecord, stubSurvivalFindings, type StubRunReceipt } from "./stub-check.js";
import { toSarif } from "./sarif.js";
import { knipNoJavaScriptSourceFinding, knipUnavailableFinding } from "./quality-scan.js";
import { divergedLanguageScopeFinding } from "./diverged-clones.js";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { unresolvableReferences } from "../tools/issue-reference-census.mjs";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// #1137: placeholder meta so a probe outcome can be assembled into a deliverable and its delivery
// asserted end to end.
// Rows here run the real probeExec, whose output cap ends a child through the real DescendantTree (GitLab#2604).
const guard = installSignalGuard();
// Registered first, so it runs after every other cleanup in this file.
afterAll(() => guard.restore());
beforeEach(() => { expect(guard.installed(), "the signal guard must wrap process.kill").toBe(true); });
afterEach(() => { expect(guard.takeRefused(), "a signal outside this test's own processes was attempted").toEqual([]); });

const m5137Meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-07-26", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
  methodology: "m", outOfScope: "none",
};

describe("specialist rejection disclosure through the client artifact", () => {
  it.each(["M3", "M3 REDUCED TIER", "M3 UNRANKED", "M7"])("keeps the future prior-pass rejection beside current %s evidence", async (branch) => {
    const module = branch.startsWith("M3") ? "M3" : "M7";
    const now = Date.parse("2026-09-24T12:00:00Z");
    const slot = { module, target: "/target", pass: "current-specialist", generatedAt: new Date(now).toISOString(), priorPasses: [{ pass: "future-specialist", generatedAt: new Date(now + MAX_PASS_FUTURE_SKEW_MS + 1).toISOString(), findings: [{ id: "FUTURE-MUST-NOT-DELIVER" }] }] };
    const context = ctx({ now, artifactsDir: "/passes", captureDir: "/capture", readFindings: () => [], readArtifact: (path) => path.endsWith(`${module}.pass.json`) ? slot : undefined, exec: async (_command, argv) => ({ ...cleanRun(argv), ...(argv.includes("src/cli/hotspot-scan.ts") ? { output: `${cleanOutput(argv)}\n${branch}` } : {}) }) });
    const result = await runAudit(AUDIT_RUNNERS, context);
    const row = result.recorded.find((recorded) => recorded.module === module)!;
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    const dir = mkdtempSync(join(tmpdir(), "rejected-pass-delivery-"));
    try {
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      for (const delivered of [JSON.stringify(row), JSON.stringify(document.coverage), readFileSync(htmlPath, "utf8")]) {
        expect(delivered).toContain("current-specialist");
        expect(delivered).toContain("future-specialist");
        expect(delivered).toContain("future-dated");
      }
      expect(document.findings.map((finding) => finding.id)).not.toContain("FUTURE-MUST-NOT-DELIVER");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("discloses a rejected primary M3 pass beside a successful native ranking", async () => {
    const now = Date.parse("2026-09-24T12:00:00Z");
    const context = ctx({ now, artifactsDir: "/passes", readArtifact: () => ({ module: "M3", target: "/target", pass: "future-primary", generatedAt: new Date(now + MAX_PASS_FUTURE_SKEW_MS + 1).toISOString() }) });
    const result = await runAudit(AUDIT_RUNNERS, context);
    expect(JSON.stringify(result.recorded.find((row) => row.module === "M3"))).toContain("future-dated");
  });
});

const quickScanOutput = (files = 400): string => {
  const paths = Array.from({ length: files }, (_, index) => `src/file-${index}.ts`).sort();
  const population = { files, pathsSha256: createHash("sha256").update(JSON.stringify(paths)).digest("hex") };
  return JSON.stringify({
    size: { files: 406, loc: 4778 },
    m1SourcePopulation: {
      schema: 1, namespace: "mechanical-context/target-relative-posix-paths/v1",
      admitted: population, productJsTs: population,
      provenance: "Measured mechanical context input fixture", falsifier: "Admit authored product source and rerun quick-scan.",
    },
    // GitLab #3499: the clean baseline read three workflow files, so M11 is examined here as M1 is.
    m11WorkflowPopulation: { schema: 1, workflowFiles: { files: 3, pathsSha256: "c".repeat(64) }, semgrepGap: null },
  });
};

// GitLab #1160: the journey tier's clean run (a target with no end-to-end suite), so the baseline
// double leaves M8's verdict to the other tiers. src/journey-grade.test.ts holds this file to what
// the real grader produces, and covers the journey tier's own effect on M8.
const NO_SUITE_JOURNEY_GRADE = readFileSync(join(import.meta.dirname, "__fixtures__", "journey-grade", "no-suite.grade.json"), "utf8");

// A tool run that produced real, positive evidence for whichever CLI the probe shelled out to.
// #350: exit 0 is no longer enough — a probe reads the tool's OUTPUT, so the "everything ran
// cleanly" baseline must emit the evidence a clean run actually prints (a knip-clean Finding[], a
// Stryker summary, a non-zero detect-static file count, an M3 hotspot table).
const cleanOutput = (argv: string[]): string => {
  const cmd = argv.join(" ");
  if (cmd.includes("quality-scan")) return "[]"; // Finding[] with no M5-00 → knip ran clean
  if (cmd.includes("mutation-scan")) return JSON.stringify({ summary: { overall: {} }, reportRows: [] });
  if (cmd.includes("grade-journeys")) return NO_SUITE_JOURNEY_GRADE;
  if (cmd.includes("detect-static")) {
    const population = (module: "M5" | "M6") => JSON.stringify({
      schema: 1,
      module,
      populations: [{
        language: "javascript/typescript",
        identified: { count: 30, pathsDigest: "a".repeat(64) },
        examined: { count: 30, pathsDigest: "a".repeat(64) },
        status: "examined",
        provenance: "clean-run fixture",
        falsifier: "remove the clean-run detector",
      }],
    });
    return `loaded 42 source files (30 product source, 2 config, 10 test/story) from /target\nidentified 40 source files across the polyglot inventory\nHARVEY_SOURCE_POPULATION M5 ${population("M5")}\nHARVEY_SOURCE_POPULATION M6 ${population("M6")}\n\n3 findings across 2 classes:`;
  }
  if (cmd.includes("hotspot-scan.ts")) return "M3 hotspot table — /target (5 rows, worst first)";
  if (cmd.includes("pentest.ts")) return JSON.stringify({ findings: [] });
  // Pricing discovery deliberately differs from M1's admitted population (#2241).
  if (cmd.includes("quick-scan")) return quickScanOutput();
  if (cmd.includes("pii-classify")) return "Scanned 120 columns. PII-bearing columns: 9 across 4 tables.";
  return "";
};

// quality-scan writes the jscpd line total and knip's scope count to the file named by --counts-out; a double states them
// as `counts`, which ctx() below serves as that file.
type QualityCounts = { linesCompared?: number; noCodeCompared?: boolean; knipScopes?: number };
const cleanRun = (argv: string[]): { ok: true; output: string; counts?: QualityCounts } =>
  ({ ok: true, output: cleanOutput(argv), ...(argv.includes("quality-scan") ? { counts: { linesCompared: 5000, knipScopes: 2 } } : {}) });

// #1593: the real quick-scan writes its JSON report to the file named by --out and leaves stdout
// empty. The doubles here still describe that report as the tool's `output`; this moves it to where
// the real CLI puts it (held in memory, because the capture dirs here are not real directories), so
// a probe that reads stdout instead of the report file finds nothing — as it would in production.
const reportWriters = new WeakSet<RunContext["exec"]>();
const quickScanWritesReport = (context: RunContext): RunContext => {
  // `status(…, withPass(…))` hands an already-adapted context back through ctx(); adapt once.
  if (reportWriters.has(context.exec)) return context;
  const reports = new Map<string, string>();
  const exec: RunContext["exec"] = async (command, argv, opts) => {
    const result: Awaited<ReturnType<RunContext["exec"]>> & { counts?: QualityCounts } = await context.exec(command, argv, opts);
    const countsAt = argv.indexOf("--counts-out");
    if (countsAt >= 0) {
      reports.delete(argv[countsAt + 1]!);
      if (result.counts) reports.set(argv[countsAt + 1]!, JSON.stringify(result.counts));
    }
    const at = argv.indexOf("--out");
    // An empty stdout is a double that already wrote the file itself. grade-journeys writes its
    // grade to --out the same way (GitLab #1160), so its double is moved to the file too.
    if (!(argv.includes("quick-scan") || argv.includes("grade-journeys")) || at < 0 || !result.ok || !result.output) return result;
    reports.set(argv[at + 1]!, result.output);
    return { ...result, output: "" };
  };
  reportWriters.add(exec);
  return {
    ...context,
    exec,
    // Parsed on read, like run-audit's reader, so a report that is not JSON throws there.
    readArtifact: (path) => (reports.has(path) ? JSON.parse(reports.get(path)!) : context.readArtifact?.(path)),
  };
};

const ctx = (over: Partial<RunContext> = {}): RunContext => quickScanWritesReport({
  targetDir: "/target",
  env: { connected: false, dynamic: false, llm: false },
  exec: async (_command, argv) => cleanRun(argv),
  exists: () => true,
  isGitRepoRoot: () => true,
  // #1556: the filesystem probes are doubled here for the same reason `exists` is — "/target" does
  // not exist. "unknown" is the shape that changes nothing: no data layer recognised, so every M1
  // tier stays applicable and the pre-#1556 expectations in this file hold unchanged.
  detectOrm: () => "unknown",
  // GitLab#3249: likewise for the walk of "/target", which holds no tree: a Supabase project may be there while the data
  // layer is unrecognised, and none is where a test names another one.
  mayHoldSupabase: () => (over.detectOrm?.("/target") ?? "unknown") === "unknown",
  ...over,
});

const probe = (module: AuditModule, outcome: ProbeOutcome): ModuleRunner => ({ module, producers: [], run: () => outcome });
const allRan = (): ModuleRunner[] => AUDIT_MODULES.map((m) => probe(m, { status: "ran", detail: `ran ${m}` }));

describe("a module that returns a very long finding list (GitLab#4138)", () => {
  it("keeps every finding and completes the run", async () => {
    const produced = Array.from({ length: 130_000 }, (_, index) => ({ id: `LONG-${index}` }) as Finding);
    const runners = AUDIT_MODULES.map((m) => probe(m, { status: "ran", detail: `ran ${m}`, ...(m === "M1" ? { findings: produced } : {}) }));

    const result = await runAudit(runners, ctx());

    expect(result.failures).toEqual([]);
    expect(result.findings.filter((finding) => finding.id.startsWith("LONG-"))).toHaveLength(produced.length);
    expect(result.findingsByModule.M1?.filter((finding) => finding.id.startsWith("LONG-"))).toHaveLength(produced.length);
  });
});

describe("assertRegistryComplete (#229 — a module with no runner is the skip itself)", () => {
  it("throws naming every module that has no runner", () => {
    const missingFive = allRan().filter((r) => r.module !== "M5");
    expect(() => assertRegistryComplete(missingFive)).toThrow(/M5 \(Slop \/ dead code\)/);
  });

  it("throws before any module runs, so a short registry can't produce a partial ledger", async () => {
    // The failure #229 exists to prevent: a registry that simply omits a module. If this were
    // permissive, runAudit would return nine honest rows and the tenth would never be mentioned.
    await expect(runAudit(allRan().filter((r) => r.module !== "M8"), ctx())).rejects.toThrow(/registry is incomplete/);
  });

  it("rejects a module registered twice — two probes, two answers to 'did it run'", () => {
    expect(() => assertRegistryComplete([...allRan(), probe("M4", { status: "ran", detail: "again" })])).toThrow(/M4.*more than once/);
  });

  it("accepts a registry covering exactly the ten modules", () => {
    expect(() => assertRegistryComplete(allRan())).not.toThrow();
  });
});

describe("runAudit derives the ledger from execution (#229/#284)", () => {
  it("records a row per module, in the enumeration's order, never the registry's", async () => {
    const shuffled = [...allRan()].reverse();
    expect((await runAudit(shuffled, ctx())).recorded.map((r) => r.module)).toEqual([...AUDIT_MODULES]);
  });

  // The core property: a probe's report is the ONLY source of a row. A module that did not execute
  // cannot be recorded "ran" by anyone — there is no parameter through which to claim it.
  it("records what the probe reported, not what a caller wishes had run", async () => {
    const runners = [
      ...allRan().filter((r) => r.module !== "M5"),
      probe("M5", { status: "requires-live-run", reason: "target has no node_modules" }),
    ];
    const m5 = (await runAudit(runners, ctx())).recorded.find((r) => r.module === "M5");
    expect(m5?.status).toBe("requires-live-run");
    expect(m5?.reason).toBe("target has no node_modules");
  });

  it("carries a partial's reason through, so a half-run module never reads as complete", async () => {
    const runners = [
      ...allRan().filter((r) => r.module !== "M7"),
      probe("M7", { status: "partial", detail: "code tier", reason: "no DB creds for the advisors" }),
    ];
    const report = buildAuditCoverage((await runAudit(runners, ctx())).recorded);
    expect(report.rows.find((r) => r.module === "M7")?.reason).toMatch(/no DB creds/);
    expect(report.ranCount).toBe(AUDIT_MODULES.length - 1);
  });

  // A crashed scanner is a bug, not a tier. If a throw were laundered into a reasoned
  // requires-live-run, a broken M4 would sail through the gate as a legitimate environment gap.
  it("routes a crashed runner to failures instead of excusing it as an environment gap", async () => {
    const runners = [
      ...allRan().filter((r) => r.module !== "M4"),
      { module: "M4" as const, producers: [], run: () => { throw new Error("jscpd binary missing"); } },
    ];
    const { recorded, failures } = await runAudit(runners, ctx());
    expect(failures).toEqual([{ module: "M4", error: "jscpd binary missing" }]);
    // The ledger stays honest about the absence of output...
    expect(recorded.find((r) => r.module === "M4")?.reason).toMatch(/runner failed: jscpd binary missing/);
    // ...and crucially the crash is not silently survivable: the reason alone would satisfy the
    // coverage gate, so `failures` is what must stop the run.
    expect(() => assertAuditComplete(recorded)).not.toThrow();
    expect(failures).toHaveLength(1);
  });

  // GitLab #2500: a crash reason reached the coverage row path-rewritten but not redacted, and the audit context as it was,
  // so the coverage table, the Module observations Reason column and the Scope limitation lines could read differently,
  // and the first could print a credential the other two hid. Made-up values; two crashes in one run, in both orders.
  it.each([false, true])("gives a crash reason one redacted text in the coverage table, the Reason column and the Scope limitation line (reversed: %s)", async (reversed) => {
    const root = mkdtempSync(join(tmpdir(), "crash-reason-"));
    try {
      const dir = join(root, "target");
      const engineRoot = join(root, "engine");
      mkdirSync(join(dir, "src"), { recursive: true });
      mkdirSync(engineRoot);
      writeFileSync(join(dir, "src", "db.ts"), "export const db = 1;\n");
      const cookie = "base64-Zq9plainCookieBodyTenantA";
      const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyNTAwIn0.Zq9SignaturePart2500";
      vi.stubEnv("HARVEY_APP_COOKIE_A", cookie);
      const messages = [
        `connect failed at ${dir}/src/db.ts:4 using postgresql://admin:Pr0dPassw0rdX@db.prod.example.com:5432/app with cookie ${cookie}`,
        `request from ${realpathSync(dir)}/src/db.ts:9 refused: Authorization: Bearer ${jwt} password=Zq9PlainPass2500`,
      ];
      const [m4, m7] = reversed ? [...messages].reverse() : messages;
      const crash = (message: string) => () => { throw new Error(message); };
      const runners = allRan().map((runner) => runner.module === "M4" ? { ...runner, run: crash(m4!) } : runner.module === "M7" ? { ...runner, run: crash(m7!) } : runner);
      const capture = beginFreshAuditContext({ target: dir, configuration: {}, engineRoot });
      const run = await runAudit(runners, ctx({ targetDir: dir, retainModuleResult: (module, reports) => capture.observeModule(module, reports) }));
      const context = capture.finish([]);
      const document = assembleEngagementDocument(run.recorded, { connected: false, dynamic: false, llm: false }, run.findings, m5137Meta, undefined, undefined, undefined, context);
      const html = buildHtml(document);
      const outputs = [html, JSON.stringify(document), JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }))];
      const esc = (text: string): string => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      for (const module of ["M4", "M7"] as const) {
        const reason = run.recorded.find((row) => row.module === module)?.reason ?? "";
        expect(reason).toMatch(/^runner failed: .*<target>\/src\/db\.ts:\d/);
        expect(context.provenance!.moduleObservations.find((row) => row.module === module)?.reason).toBe(reason);
        expect(context.limitations).toContain(`${module} (.): ${reason}`);
        expect(html).toContain(`<b>Reason:</b> ${esc(reason)}`);
        expect(html).toContain(`<b>Scope limitation</b> ${module} (.): ${esc(reason)}`);
        // The coverage table is the third place the text is printed.
        expect(html.split(esc(reason)).length - 1).toBeGreaterThanOrEqual(3);
      }
      for (const output of outputs) {
        for (const secret of ["Pr0dPassw0rdX", cookie, "Zq9SignaturePart2500", "Zq9PlainPass2500"]) expect(output).not.toContain(secret);
        expect(output).not.toContain(dir);
      }
    } finally {
      vi.unstubAllEnvs();
      rmSync(root, { recursive: true, force: true });
    }
  });

  // GitLab #2744: a credential after `=>`, behind a bracket key, under a camelCase name, after `?=` or `+=`, or as a call
  // argument reached the client report. Each shape is crashed through a runner into the HTML, the document and the SARIF;
  // the neighbours that are not credentials stay readable. Two crashes in one run, the shapes in both orders.
  const FAKE_2744 = "FAKEplaceholder123";
  const assignedShapes2744 = [
    `'password' => '${FAKE_2744}'`, `:api_key => "${FAKE_2744}"`, `config['password'] = '${FAKE_2744}'`, `headers["X-Api-Key"] = "${FAKE_2744}"`,
    `signingKey = '${FAKE_2744}'`, `accessKey: '${FAKE_2744}'`, `encryptionKey = ${FAKE_2744}`, `masterKey = "${FAKE_2744}"`, `passphrase = '${FAKE_2744}'`, `pass = '${FAKE_2744}'`,
    `PASSWORD ?= ${FAKE_2744}`, `password += '${FAKE_2744}'`, `password＝'${FAKE_2744}'`, `setPassword("${FAKE_2744}")`, `sshpass -p ${FAKE_2744} ssh host`, `mysql -p${FAKE_2744} db`,
  ];
  const neighbours2744 = ["the password field is rotated", "cacheKey = lookupTable", "masterKey: CryptoKey", "mkdir -p build"];
  it.each([false, true])("hides a credential in an assignment-like or argument position from the coverage table, the Reason column, the document and the SARIF (reversed: %s)", async (reversed) => {
    const root = mkdtempSync(join(tmpdir(), "crash-assigned-"));
    try {
      const dir = join(root, "target");
      const engineRoot = join(root, "engine");
      mkdirSync(join(dir, "src"), { recursive: true });
      mkdirSync(engineRoot);
      writeFileSync(join(dir, "src", "db.ts"), "export const db = 1;\n");
      const lines = [...assignedShapes2744.map((shape) => `log held ${shape} here`), ...neighbours2744];
      const messages = [lines.join(" | "), [...lines].reverse().join(" | ")];
      const [m4, m7] = reversed ? [...messages].reverse() : messages;
      const crash = (message: string) => () => { throw new Error(message); };
      const runners = allRan().map((runner) => runner.module === "M4" ? { ...runner, run: crash(m4!) } : runner.module === "M7" ? { ...runner, run: crash(m7!) } : runner);
      const capture = beginFreshAuditContext({ target: dir, configuration: {}, engineRoot });
      const run = await runAudit(runners, ctx({ targetDir: dir, retainModuleResult: (module, reports) => capture.observeModule(module, reports) }));
      const context = capture.finish([]);
      const document = assembleEngagementDocument(run.recorded, { connected: false, dynamic: false, llm: false }, run.findings, m5137Meta, undefined, undefined, undefined, context);
      const outputs = [buildHtml(document), JSON.stringify(document), JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }))];
      for (const output of outputs) expect(output).not.toContain(FAKE_2744);
      for (const neighbour of neighbours2744) for (const output of outputs.slice(0, 2)) expect(output).toContain(neighbour);
      for (const module of ["M4", "M7"] as const) expect(run.recorded.find((row) => row.module === module)?.reason?.split("[REDACTED]").length).toBeGreaterThanOrEqual(assignedShapes2744.length + 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps running the remaining modules after one crashes, so one bug can't truncate the audit", async () => {
    const runners = [
      ...allRan().filter((r) => r.module !== "M1"),
      { module: "M1" as const, producers: [], run: () => { throw new Error("boom"); } },
    ];
    const { recorded } = await runAudit(runners, ctx());
    expect(recorded).toHaveLength(AUDIT_MODULES.length);
    expect(recorded.filter((r) => r.status === "ran")).toHaveLength(AUDIT_MODULES.length - 1);
  });

  it("produces a ledger the coverage gate accepts when every probe truly ran", async () => {
    const { recorded, failures } = await runAudit(allRan(), ctx());
    expect(failures).toEqual([]);
    // Every module reports `ran`, so the coverage gate is satisfied and the never-run ledger (now
    // empty since #283 cleared M6) has nothing to block on — see #284 below.
    expect(buildAuditCoverage(recorded).complete).toBe(true);
  });
});

describe("awaited audit execution (#2223)", () => {
  const retainedFinding = (module: AuditModule, location: string): Finding => ({
    id: `${module}-ASYNC`, title: "Retained asynchronous finding", severity: "Low", confidence: "Confirmed",
    category: "quality", taxonomy: `${module} — retained asynchronous finding`, location,
    status: "observed", evidence: location, impact: "Fixture impact", fix: "Fixture repair",
    value: 1, ease: 1, safety: 1,
  });

  it("awaits each module and its receipt observation before retaining and starting the next", async () => {
    const events: string[] = [];
    const runners: ModuleRunner[] = [...AUDIT_MODULES].reverse().map((module) => ({
      module, producers: [], typed: true,
      run: async (context) => {
        events.push(`start:${module}`);
        await context.exec("fixture", [module]);
        return { kind: "examined", unitsExamined: 1, scope: "fixture units", detail: module, findings: [retainedFinding(module, `${module}.ts`)] };
      },
    }));
    const result = await runAudit(runners, ctx({
      exec: async (_command, argv) => {
        await new Promise<void>((resolve) => setImmediate(resolve));
        events.push(`observed:${argv[0]}`);
        return { ok: true, output: "complete" };
      },
      retainModuleResult: (module, reports) => {
        expect(reports).toEqual([expect.objectContaining({ kind: "examined", findings: [retainedFinding(module, `${module}.ts`)] })]);
        events.push(`retained:${module}`);
      },
    }));
    expect(events).toEqual(AUDIT_MODULES.flatMap((module) => [`start:${module}`, `observed:${module}`, `retained:${module}`]));
    expect(result.failures).toEqual([]);
    expect(result.recorded.map((row) => row.module)).toEqual(AUDIT_MODULES);
    expect(result.findings.map((finding) => finding.id)).toEqual(AUDIT_MODULES.map((module) => `${module}-ASYNC`));
    expect(Object.keys(result.findingsByModule)).toEqual(AUDIT_MODULES);
    const document = assembleEngagementDocument(result.recorded, ctx().env, result.findings, m5137Meta);
    expect(conservationLedger(result.findings, document.findings, result.findingsByModule)).toMatchObject({ produced: AUDIT_MODULES.length, unaccounted: 0, ok: true });
  });

  it("records an asynchronous rejection and an empty fan-out without dropping later modules", async () => {
    const retained: AuditModule[] = [];
    const runners: ModuleRunner[] = allRan().map((runner) => runner.module === "M3"
      ? { ...runner, run: async () => { await new Promise<void>((resolve) => setImmediate(resolve)); throw new Error("late process failure"); } }
      : runner.module === "M5" ? { ...runner, run: async () => [] } : runner);
    const result = await runAudit(runners, ctx({ retainModuleResult: (module) => { retained.push(module); } }));
    expect(result.recorded.map((row) => row.module)).toEqual(AUDIT_MODULES);
    expect(result.failures).toEqual([
      { module: "M3", error: "late process failure" },
      { module: "M5", error: "runner returned no outcomes — a per-instance fan-out that enumerated nothing is a silent skip" },
    ]);
    expect(result.recorded.find((row) => row.module === "M3")).toMatchObject({ status: "requires-live-run", reason: "runner failed: late process failure" });
    expect(result.recorded.find((row) => row.module === "M5")).toMatchObject({ status: "requires-live-run", reason: "runner produced no outcome for any instance" });
    expect(result.recorded.find((row) => row.module === "M10")?.status).toBe("ran");
    expect(retained).toEqual(AUDIT_MODULES);
  });

  it.each(["missing", "malformed"])("a real child's %s artifact cannot become a clean module result", async (mode) => {
    const captureDir = mkdtempSync(join(tmpdir(), "harvey-async-artifact-"));
    const report = join(captureDir, "M3.json");
    let execution: Awaited<ReturnType<typeof probeExec>> | undefined;
    const retained: AuditModule[] = [];
    try {
      const context = ctx({
        captureDir,
        readArtifact: (path) => JSON.parse(readFileSync(path, "utf8")),
        exec: async () => {
          execution = await probeExec(process.execPath, ["-e", `
            setTimeout(() => {
              ${mode === "malformed" ? `require('node:fs').writeFileSync(${JSON.stringify(report)}, 'not-json');` : ""}
              process.stdout.write('M3 hotspot table — fixture (5 rows, worst first)');
            }, 30);
          `], { receipt: { artifacts: [{ role: "report", path: report }] } });
          return execution;
        },
        retainModuleResult: (module) => { if (module === "M3") expect(execution?.receipt).toBeDefined(); retained.push(module); },
      });
      const runners = allRan().map((runner) => runner.module === "M3" ? AUDIT_RUNNERS.find((candidate) => candidate.module === "M3")! : runner);
      const result = await runAudit(runners, context);
      expect(execution?.receipt?.outcome).toEqual({ state: "exited", exitCode: 0, signal: null });
      expect(result.recorded.map((row) => row.module)).toEqual(AUDIT_MODULES);
      expect(retained).toEqual(AUDIT_MODULES);
      const row = result.recorded.find((candidate) => candidate.module === "M3")!;
      expect(row.status).toBe("requires-live-run");
      if (mode === "missing") {
        expect(execution?.ok).toBe(false);
        expect(row.reason).toContain("declared report artifact missing");
        expect(result.failures).toEqual([]);
      } else {
        expect(execution?.ok).toBe(true); // Command receipt binds bytes; M3 owns JSON interpretation.
        expect(row.reason).toMatch(/runner failed:.*JSON/);
        expect(result.failures).toEqual([{ module: "M3", error: expect.stringMatching(/JSON/) }]);
      }
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
      const htmlPath = join(captureDir, "report.html");
      await renderReport(document, { htmlPath });
      expect(readFileSync(htmlPath, "utf8")).toContain(mode === "missing" ? "declared report artifact missing" : "runner failed:");
    } finally {
      rmSync(captureDir, { recursive: true, force: true });
    }
  });

  it.each(["spawn", "metadata"])("guards an actual pre-start %s rejection and continues the audit", async (failure) => {
    const runners = allRan().map((runner) => runner.module === "M4" ? {
      ...runner,
      run: async (context: RunContext): Promise<ProbeOutcome> => {
        await context.exec(failure === "spawn" ? "invalid\0command" : process.execPath, [], failure === "metadata"
          ? { receipt: { target: { identity: "invalid-target", value: () => "not receipt data" } } } : undefined);
        return { status: "ran", detail: "unreachable failed execution" };
      },
    } : runner);
    const result = await runAudit(runners, ctx({ exec: probeExec }));
    expect(result.recorded.map((row) => row.module)).toEqual(AUDIT_MODULES);
    expect(result.recorded.find((row) => row.module === "M4")).toMatchObject({ status: "requires-live-run", reason: expect.stringContaining("runner failed:") });
    expect(result.recorded.find((row) => row.module === "M10")?.status).toBe("ran");
    expect(result.failures).toEqual([{ module: "M4", error: expect.stringMatching(failure === "spawn" ? /null bytes/ : /clone/) }]);
  });

  it("leaves the shipping M2 runner synchronous and artifact-only", () => {
    let commands = 0;
    const result = AUDIT_RUNNERS.find((runner) => runner.module === "M2")!.run(ctx({
      exec: async () => { commands++; throw new Error("M2 must not manufacture a command"); },
    }));
    expect(result).not.toBeInstanceOf(Promise);
    expect(result).toMatchObject({ kind: "not-assessed" });
    expect(commands).toBe(0);
  });

  it.each([false, true])("settles shipping fan-outs before reading or reusing captures (connected=%s)", async (connected) => {
    const apps = [{ name: "main", path: "/target/main" }, { name: "rag", path: "/target/rag" }];
    const events: string[] = [];
    const ready = new Map<string, Finding[]>();
    const liveUrls: string[] = [];
    let active = 0;
    let peak = 0;
    const context = ctx({
      apps, captureDir: "/cap", env: { connected, dynamic: false, llm: false },
      supabaseRefs: ["main-db", "rag-db"], supabaseDbUrls: { "main-db": "postgres://main", "rag-db": "postgres://rag" },
      exec: async (_command, argv, options) => {
        active++;
        peak = Math.max(peak, active);
        const identity = argv.join(" ");
        events.push(`start:${identity}`);
        const out = argv[argv.indexOf("--out") + 1];
        const findingsOut = argv[argv.indexOf("--findings-out") + 1];
        await new Promise<void>((resolve) => setImmediate(resolve));
        // quick-scan names both: its report on --out (#1593) and its findings on --findings-out.
        for (const path of [argv.includes("--out") ? out : undefined, argv.includes("--findings-out") ? findingsOut : undefined]) {
          if (!path) continue;
          const module = path.endsWith("M4.json") ? "M4" : path.endsWith("M9.json") ? "M9" : undefined;
          ready.set(path, module ? [retainedFinding(module, argv[1]!)] : []);
        }
        if (options?.env?.SUPABASE_DB_URL) liveUrls.push(options.env.SUPABASE_DB_URL);
        events.push(`end:${identity}`);
        active--;
        return cleanRun(argv);
      },
      readFindings: (path) => {
        expect(active).toBe(0);
        expect(ready.has(path), `capture ${path} must settle before ingestion`).toBe(true);
        return ready.get(path)!;
      },
    });
    const result = await runAudit(AUDIT_RUNNERS, context);
    expect(result.failures).toEqual([]);
    expect(active).toBe(0);
    expect(peak).toBe(1);
    expect(events).toEqual(events.filter((event) => event.startsWith("start:")).flatMap((start) => [start, start.replace(/^start:/, "end:")]));
    expect([...new Set(result.recorded.map((row) => row.module))]).toEqual(AUDIT_MODULES);
    for (const module of ["M4", "M5", "M9"] as const) expect(result.recorded.filter((row) => row.module === module).map((row) => row.instance)).toEqual(["main", "rag"]);
    expect(result.recorded.filter((row) => row.module === "M10").map((row) => row.instance)).toEqual(connected ? ["main-db", "rag-db"] : ["main", "rag"]);
    expect(result.findingsByModule.M4?.map((finding) => [finding.id, finding.location])).toEqual([["M4-ASYNC@main", "/target/main"], ["M4-ASYNC@rag", "/target/rag"]]);
    expect(result.findingsByModule.M9?.map((finding) => [finding.id, finding.location])).toEqual([["M9-ASYNC@main", "/target/main"], ["M9-ASYNC@rag", "/target/rag"]]);
    expect(liveUrls).toEqual(connected ? ["postgres://main", "postgres://rag"] : []);
    if (connected) expect(result.recorded.filter((row) => row.module === "M7").map((row) => row.instance)).toEqual(["main-db", "rag-db"]);
  });
});

describe("the real probes (AUDIT_RUNNERS)", () => {
  it("registers every module", () => {
    expect(() => assertRegistryComplete(AUDIT_RUNNERS)).not.toThrow();
  });

  // Each probe must gather its OWN evidence. These drive the real probes against a fake environment
  // and assert the prereq actually gates the outcome.
  // #1035: a deps-free target is a REDUCED tier, not an unrunnable one — #810 built the fallback
  // and this probe used to refuse to reach it. The distinction it was protecting survives as a
  // status: quality-scan is invoked, M5 records partial, and file-level dead code stays review-tier.
  it("M5 without the target's installed deps still invokes quality-scan and records partial, not requires-live-run", async () => {
    const invoked: string[] = [];
    const noDeps = ctx({
      exists: (p) => !p.endsWith("node_modules"),
      exec: async (_c, argv) => {
        if (argv.includes("quality-scan")) invoked.push(argv.join(" "));
        return cleanRun(argv);
      },
    });
    const m5 = (await runAudit(AUDIT_RUNNERS, noDeps)).recorded.find((r) => r.module === "M5");
    expect(invoked.length).toBeGreaterThan(0);
    expect(m5?.status).toBe("partial");
    expect(m5?.reason).toMatch(/review-tier, not confirmed/);
  });

  // The #810 reduced tier discloses itself with an M5-98 row; the orchestrator must surface THAT
  // reason rather than a generic partial, so a reader knows plugins were disabled.
  it("M5 reports the #810 reduced tier when quality-scan emitted M5-98", async () => {
    const reduced = ctx({
      exists: (p) => !p.endsWith("node_modules"),
      exec: async (_c, argv) => (argv.includes("quality-scan") ? { ...cleanRun(argv), output: JSON.stringify([{ id: "M5-98" }]) } : cleanRun(argv)),
    });
    const m5 = (await runAudit(AUDIT_RUNNERS, reduced)).recorded.find((r) => r.module === "M5");
    expect(m5?.status).toBe("partial");
    expect(m5?.reason).toMatch(/reduced \(no-dependencies\) tier/);
  });

  it("M5 runs once the target's deps are present — the prereq gates it, not a flag", async () => {
    expect((await runAudit(AUDIT_RUNNERS, ctx())).recorded.find((r) => r.module === "M5")?.status).toBe("ran");
  });

  // GitLab#3151 (operator ruling 2026-12-19): the hardcoded-deployment check reads JavaScript and TypeScript only; its row is a
  // method note naming how many files of other languages it left unread, and does not make M5 partial. Each case runs the
  // shipping static-detect over a real tree and the shipping M5 runner over what it wrote.
  const HARDCODED_CASES = [
    { name: "a Flask app of one file", files: { "src/service.py": "def run():\n    return 1\n" }, row: "It read 0 such file(s) in this run. The product source also holds 1 file(s) of other languages, outside the files it reads (Python 1)." },
    { name: "a Go tree", files: { "cmd/main.go": "package main\n", "pkg/a.go": "package pkg\n" }, row: "It read 0 such file(s) in this run. The product source also holds 2 file(s) of other languages, outside the files it reads (Go 2)." },
    { name: "a Rust tree", files: { "src/lib.rs": "pub fn f() {}\n", "src/b.rs": "pub fn g() {}\n", "src/c.rs": "pub fn h() {}\n" }, row: "It read 0 such file(s) in this run. The product source also holds 3 file(s) of other languages, outside the files it reads (Rust 3)." },
    { name: "a Flask app with one TypeScript file", files: { "src/service.py": "def run():\n    return 1\n", "web/index.ts": "export const v = 1;\n" }, row: "It read 1 such file(s) in this run. The product source also holds 1 file(s) of other languages, outside the files it reads (Python 1)." },
    { name: "a TypeScript app", files: { "src/index.ts": "export const v = 1;\n", "src/b.ts": "export const w = 2;\n" }, row: undefined },
  ] as const;
  it.each(HARDCODED_CASES)("M5 delivers the hardcoded-deployment method note for $name and stays assessed (GitLab#3151)", async ({ files, row }) => {
    const fixtureRoot = mkdtempSync(join(tmpdir(), "harvey-m5-static-shipping-"));
    try {
      const targetDir = join(fixtureRoot, "target");
      const captureDir = join(fixtureRoot, "capture");
      const staticOutPath = join(captureDir, "M5-static.json");
      mkdirSync(captureDir);
      mkdirSync(targetDir);
      writeFileSync(join(targetDir, "package.json"), `${JSON.stringify({ name: "app", private: true }, null, 2)}\n`);
      for (const [path, text] of Object.entries(files)) {
        mkdirSync(join(targetDir, path, ".."), { recursive: true });
        writeFileSync(join(targetDir, path), text);
      }

      const repoRoot = join(import.meta.dirname, "..");
      const staticRun = await new Promise<{ ok: true; output: string; stderr: string }>((resolve, reject) => {
        const child = spawn(
          join(repoRoot, "node_modules", ".bin", "tsx"),
          [join(repoRoot, "src", "cli", "static-detect.ts"), targetDir, "--out", staticOutPath],
          { cwd: repoRoot, stdio: ["ignore", "pipe", "pipe"] },
        );
        let output = "";
        let stderr = "";
        child.stdout.setEncoding("utf8");
        child.stderr.setEncoding("utf8");
        child.stdout.on("data", (chunk: string) => (output += chunk));
        child.stderr.on("data", (chunk: string) => (stderr += chunk));
        child.on("error", reject);
        child.on("close", (code) => {
          if (code === 0) resolve({ ok: true, output, stderr });
          else reject(new Error(`static-detect exited ${code}: ${stderr || output}`));
        });
      });

      const staticFindings = JSON.parse(readFileSync(staticOutPath, "utf8")) as Finding[];
      const run = ctx({
        targetDir,
        captureDir,
        readFindings: (path) => path === staticOutPath
          ? JSON.parse(readFileSync(path, "utf8")) as Finding[]
          : [],
        exec: async (_command, argv) => argv.includes("detect-static") && argv.includes(staticOutPath)
          ? staticRun
          : cleanRun(argv),
      });
      const result = await runAudit(AUDIT_RUNNERS, run);
      const m5 = result.recorded.find((candidate) => candidate.module === "M5");
      expect(m5?.status).toBe("ran");
      expect(m5?.reason ?? "").not.toMatch(/Hardcoded-deployment source coverage|Source-language coverage/);

      const produced = staticFindings.filter((finding) => finding.id === M5_HARDCODED_SOURCE_COVERAGE_ID);
      if (row === undefined) {
        expect(produced).toEqual([]);
        return;
      }
      expect(produced.map((finding) => finding.coverageClass)).toEqual(["method-limit"]);
      expect(produced[0]?.evidence).toContain(row);
      expect(result.findingsByModule.M5?.map((finding) => finding.id)).toContain(M5_HARDCODED_SOURCE_COVERAGE_ID);

      const doc = assembleEngagementDocument(result.recorded, run.env, result.findings, m5137Meta);
      expect(doc.findings.map((finding) => finding.id)).toContain(M5_HARDCODED_SOURCE_COVERAGE_ID);
      expect(doc.coverage?.find((coverage) => coverage.module === "M5")?.status).toBe("ran");
      expect(conservationLedger(result.findings, doc.findings, result.findingsByModule)).toMatchObject({
        unaccounted: 0,
        ok: true,
      });
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  // #1137: knip's M5-00 disclosure has two shapes and the probe must not collapse them. When knip
  // ran on NO scope (no "M5 dead code across N scope(s)" line), the pass is NotAssessed — but the
  // disclosure must still reach the reader, so the reason (with provenance + falsifier) is carried
  // into the assembled deliverable's coverage ledger, not dropped with the Finding.
  it("M5 records requires-live-run when knip ran on no scope, and the disclosure reaches the deliverable (#1137)", async () => {
    const noScope = ctx({
      exec: async (_c, argv) =>
        argv.includes("quality-scan")
          ? { ok: true, output: JSON.stringify([{ id: "M5-00" }]), counts: { linesCompared: 5000, knipScopes: 0 } }
          : cleanRun(argv),
    });
    const { recorded } = await runAudit(AUDIT_RUNNERS, noScope);
    const m5 = recorded.find((r) => r.module === "M5");
    expect(m5?.status).toBe("partial");
    expect(m5?.reason).toMatch(/knip did not run on any scope/);
    expect(m5?.detail).toMatch(/source tier/);
    const cov = assembleEngagementDocument(recorded, noScope.env, [], m5137Meta).coverage?.find((c) => c.module === "M5");
    expect(cov?.reason).toMatch(/knip did not run on any scope/);
    expect(cov?.reason).toMatch(/\[MEASURED; falsifier:/);
  });

  // GitLab #2324 (!367 367-R1-3): a refused knip setting leaves knip with no completed scope, and the only place its
  // sentence lived was the M5-00 row this no-scope branch never delivers. The reason now carries M5-00's own evidence, so
  // the rendered report tells the client which setting was refused and how to fix it. The M5-00 text is quality-scan's
  // real output for knip.json {"project": ["src/**/*.ts", "../shared/**/*.ts"]}.
  it("M5 with no completed scope carries M5-00's refused-setting sentence to the rendered report (GitLab #2324)", async () => {
    const refusal = "the knip setting project (entry 2) reaches outside the project once the dead-code engine expands it, so the dead-code pass was not run; write it inside the project, or remove it, in the project's knip configuration";
    const target = mkdtempSync(join(tmpdir(), "harvey-2324-runaudit-"));
    try {
      const noScope = ctx({
        targetDir: target,
        exec: async (_c, argv) =>
          argv.includes("quality-scan")
            ? { ok: true, output: JSON.stringify([{ id: "M5-00", evidence: `knip did not complete: (repo root): ${refusal}` }]), counts: { linesCompared: 5000, knipScopes: 0 } }
            : cleanRun(argv),
      });
      const audit = await runAudit(AUDIT_RUNNERS, noScope);
      expect(audit.recorded.find((r) => r.module === "M5")?.reason).toContain(`M5-00: knip did not complete: (repo root): ${refusal}`);
      const htmlPath = join(target, "report.html");
      await renderReport(assembleEngagementDocument(audit.recorded, noScope.env, audit.findings, m5137Meta), { htmlPath });
      const text = readFileSync(htmlPath, "utf8").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
      expect(text).toContain(refusal);
    } finally { rmSync(target, { recursive: true, force: true }); }
  });

  // The same route must not carry an operator folder that other scopes' failure text holds (knip's stderr: GitLab #2313).
  it("M5 with no completed scope withholds an M5-00 text that names an operator folder (GitLab #2324)", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-2324-runaudit-"));
    try {
      const noScope = ctx({
        targetDir: target,
        exec: async (_c, argv) =>
          argv.includes("quality-scan")
            ? { ok: true, output: JSON.stringify([{ id: "M5-00", evidence: `knip did not complete: (repo root): ERROR: could not load ${homedir()}/other-client/knip.ts` }]), counts: { knipScopes: 0 } }
            : cleanRun(argv),
      });
      const audit = await runAudit(AUDIT_RUNNERS, noScope);
      const reason = audit.recorded.find((r) => r.module === "M5")?.reason ?? "";
      expect(reason).toMatch(/knip did not run on any scope/);
      expect(reason).not.toContain(homedir());
      expect(reason).not.toContain("other-client");
    } finally { rmSync(target, { recursive: true, force: true }); }
  });

  // #1137: the defect this closes — when knip completed on SOME scopes and emitted M5-00 for the
  // rest, the probe used to return requires-live-run and drop the completed scopes' real dead-code
  // findings (produced by quality-scan, delivered nowhere — the #1050 family). It is a partial
  // Examined: the completed findings AND the M5-00 disclosure row both reach the assembled deliverable.
  it("M5 partial — completed scopes' findings and the M5-00 disclosure both reach the deliverable, not requires-live-run (#1137)", async () => {
    const captured: Finding[] = [{ id: "M5-01" } as Finding, { id: "M5-00" } as Finding];
    const partial = ctx({
      captureDir: "/capture",
      readFindings: (p) => (p.endsWith("M5.json") ? captured : []),
      exec: async (_c, argv) =>
        argv.includes("quality-scan")
          ? { ok: true, output: "", counts: { linesCompared: 5000, knipScopes: 1 } }
          : cleanRun(argv),
    });
    const { recorded, findings, findingsByModule } = await runAudit(AUDIT_RUNNERS, partial);
    const m5 = recorded.find((r) => r.module === "M5");
    expect(m5?.status).toBe("partial");
    expect(m5?.reason).toMatch(/did not complete on every scope/);
    expect(findingsByModule.M5?.map((f) => f.id)).toEqual(["M5-01", "M5-00"]);
    const delivered = assembleEngagementDocument(recorded, partial.env, findings, m5137Meta).findings.map((f) => f.id);
    expect(delivered).toContain("M5-01");
    expect(delivered).toContain("M5-00");
  });

  // GitLab#3179 (operator ruling 2026-12-19): on a Python app quality-scan's M5-00 is a method note, knip analysed no scope
  // (it had no JavaScript or TypeScript to read), and M5 is what its source tier examined. The rows are the producers' own,
  // and the M4 output is the shape the real CLI now writes for a Python tree: a clone, the near-miss note, no M4-99. The
  // runner's row and the assembled document's row must agree (Assessed), and the method notes are delivered beside them.
  // The second case is the failing direction: the same tree with M5-00 as the knip gap it was before reads M5 partial.
  it.each([
    ["the method note", "ran", knipNoJavaScriptSourceFinding({ python: 3 })],
    ["the knip gap it was before", "partial", knipUnavailableFinding("(repo root): the dead-code engine stopped with an error (exit 2) while loading or analysing the project")],
  ] as const)("M5 on a Python-only app with %s reads %s through the runner and the assembled document (GitLab#3179)", async (_label, expected, m5Row) => {
    const python = JSON.stringify({ schema: 1, module: "M5", populations: [{
      language: "python",
      identified: { count: 3, pathsDigest: "b".repeat(64) },
      examined: { count: 3, pathsDigest: "b".repeat(64) },
      status: "examined",
      provenance: "python fixture",
      falsifier: "remove the python files",
    }] });
    const m5Polyglot = { id: "M5-POLY-00", title: "Python bounded rules", taxonomy: "M5 — Slop / dead code", coverageClass: "method-limit" } as unknown as Finding;
    const m4Rows: Finding[] = [
      { id: "M4-01", title: "Duplicated code: app/invoices.py ↔ app/orders.py", severity: "Low", confidence: "Confirmed", category: "Maintainability", taxonomy: "M4 — Duplication", location: "app/invoices.py:4-30 ↔ app/orders.py:4-30", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 4, safety: 4 },
      divergedLanguageScopeFinding(0, { python: 3 })!,
    ];
    const captured: Record<string, Finding[]> = { "M4.json": m4Rows, "M5.json": [m5Row], "M5-static.json": [m5Polyglot] };
    const context = ctx({
      captureDir: "/capture",
      readFindings: (p) => captured[p.split("/").at(-1)!] ?? [],
      exec: async (_c, argv) =>
        argv.includes("quality-scan")
          ? { ok: true, output: "", counts: { linesCompared: 68, knipScopes: 0 } }
          : argv.includes("detect-static")
            ? { ok: true, output: `loaded 0 source files from /target\nidentified 3 source files across the polyglot inventory\nHARVEY_SOURCE_POPULATION M5 ${python}\nHARVEY_SOURCE_POPULATION M6 ${python.replace('"M5"', '"M6"')}`, stderr: "" }
            : cleanRun(argv),
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, context);
    const document = assembleEngagementDocument(recorded, context.env, findings, m5137Meta);
    const runnerRow = (module: AuditModule) => recorded.find((r) => r.module === module);
    const documentRow = (module: AuditModule) => document.coverage?.find((c) => c.module === module);
    expect([runnerRow("M4")?.status, documentRow("M4")?.status]).toEqual(["ran", "ran"]);
    expect([runnerRow("M5")?.status, documentRow("M5")?.status]).toEqual([expected, expected]);
    if (expected === "ran") {
      expect(runnerRow("M5")?.detail).toContain("[examined 3 identified product source files");
      expect(document.findings.find((f) => f.id === "M5-00")).toMatchObject({ coverageClass: "method-limit" });
      expect(document.findings.map((f) => f.id)).toEqual(expect.arrayContaining(["M4-01", "M4-LANG-00", "M5-POLY-00"]));
    } else {
      expect(runnerRow("M5")?.reason).toMatch(/knip did not run on any scope/);
    }
  });

  // GitLab #2371: the client's configuration runs inside knip, can read other programs' command lines and can write the
  // report M5's rows come from. quality-scan redacts what its own environment holds; a credential this run was given
  // (made up here) is redacted from the M5 rows before they reach the deliverable.
  it("M5 rows carrying a declared credential reach the deliverable as [REDACTED] (GitLab #2371)", async () => {
    const declared = "Zq9declared2371Value";
    setDeclaredCredentials([declared]);
    try {
      const captured = [{ id: "M5-01", title: "Unused exports in src/index.ts", evidence: `knip: unreferenced export(s) zqLeak_${declared}.` } as Finding];
      const run = ctx({
        captureDir: "/capture",
        readFindings: (p) => (p.endsWith("M5.json") ? captured : []),
        exec: async (_c, argv) =>
          argv.includes("quality-scan")
            ? { ok: true, output: "", counts: { linesCompared: 5000, knipScopes: 1 } }
            : cleanRun(argv),
      });
      const { recorded, findings, findingsByModule } = await runAudit(AUDIT_RUNNERS, run);
      expect(findingsByModule.M5?.find((f) => f.id === "M5-01")?.evidence).toBe("knip: unreferenced export(s) zqLeak_[REDACTED].");
      expect(JSON.stringify(assembleEngagementDocument(recorded, run.env, findings, m5137Meta))).not.toContain(declared);
    } finally {
      setDeclaredCredentials([]);
    }
  });

  // 396-R1-2: the local Supabase default (`postgresql://postgres:postgres@...`) makes `postgres` a held value. The rows
  // name the client's own dependency and file: f98174037 turned them into `[REDACTED]`. quality-scan handles what the
  // environment holds; here a declared credential is kept where the row's own file holds it and hidden elsewhere.
  it("M5 rows keep the project's own names when a held or declared credential is an ordinary word in them (396-R1-2)", async () => {
    const target = mkdtempSync(join(tmpdir(), "m5-own-names-"));
    const previous = process.env.SUPABASE_DB_URL;
    process.env.SUPABASE_DB_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
    setDeclaredCredentials(["Zq9postgresWorkerKey", "Zq9declaredElsewhere"]);
    try {
      mkdirSync(join(target, "src", "lib"), { recursive: true });
      writeFileSync(join(target, "package.json"), JSON.stringify({ dependencies: { postgres: "3.0.0" } }));
      writeFileSync(join(target, "src", "lib", "postgres.ts"), "export const Zq9postgresWorkerKey = 1;\n");
      const captured = [
        { id: "M5-01", title: "Unused dependencies declared in package.json", location: "package.json", evidence: "knip: postgres is never imported." },
        { id: "M5-02", title: "Unused exports in src/lib/postgres.ts", location: "src/lib/postgres.ts:1", evidence: "knip: unreferenced export(s) Zq9postgresWorkerKey, leak_Zq9declaredElsewhere." },
      ] as Finding[];
      const run = ctx({
        targetDir: target,
        captureDir: "/capture",
        readFindings: (p) => (p.endsWith("M5.json") ? captured : []),
        exec: async (_c, argv) =>
          argv.includes("quality-scan")
            ? { ok: true, output: "", counts: { linesCompared: 5000, knipScopes: 1 } }
            : cleanRun(argv),
      });
      const { findingsByModule } = await runAudit(AUDIT_RUNNERS, run);
      const rows = findingsByModule.M5 ?? [];
      expect(rows.find((f) => f.id === "M5-01")?.evidence).toBe("knip: postgres is never imported.");
      expect(rows.find((f) => f.id === "M5-02")).toMatchObject({
        title: "Unused exports in src/lib/postgres.ts",
        location: "src/lib/postgres.ts:1",
        evidence: "knip: unreferenced export(s) Zq9postgresWorkerKey, leak_[REDACTED].",
      });
    } finally {
      setDeclaredCredentials([]);
      if (previous === undefined) delete process.env.SUPABASE_DB_URL;
      else process.env.SUPABASE_DB_URL = previous;
      rmSync(target, { recursive: true, force: true });
    }
  });

  // #771: mutation-scan's own suite-absence check is a static package.json/test-file read — no
  // installed deps needed — so it must be invoked (and its verdict trusted) whether or not
  // node_modules exists. A target that genuinely HAS a suite but no node_modules degrades through
  // mutation-scan's own ladder (partial, naming --install) rather than a blanket M8-probe fallback.
  it("M8 without node_modules still invokes mutation-scan, reading its suite-exists-no-install verdict as partial", async () => {
    const noDeps = ctx({
      exists: (p) => !p.endsWith("node_modules"),
      exec: async (_c, argv) =>
        argv.includes("mutation-scan")
          ? { ok: true, output: JSON.stringify({ moduleRecord: { status: "partial", note: "Mutation scoring did not run: the target has a vitest suite but no Stryker install (@stryker-mutator/core, @stryker-mutator/vitest-runner missing) — re-run with --install to provision them." } }) }
          : cleanRun(argv),
    });
    const m8 = (await runAudit(AUDIT_RUNNERS, noDeps)).recorded.find((r) => r.module === "M8");
    expect(m8?.status).toBe("partial");
    expect(m8?.reason).toMatch(/--install/);
  });

  // #771: the bug this regression guards — a no-package.json / no-tests target has no node_modules
  // EITHER, and the M8 probe used to short-circuit before ever calling mutation-scan, so the M8-00
  // zero-coverage finding was never emitted (a bare "partial, add node_modules" with no verdict).
  // mutation-scan's suite-absence detection needs no installed deps, so it must run regardless and
  // its `noSuite` verdict must read `ran` with the M8-00 finding captured into the deliverable —
  // exactly the #754 no-suite mapping, now reachable from a target with no node_modules too.
  it("M8 — a no-package.json / no-tests target (no node_modules) still reads ran with the M8-00 finding (#771)", async () => {
    const noSuiteRecord = { status: "partial" as const, noSuite: true, note: "No automated test suite found (no package.json found; no known test-runner dependency; no stryker.conf.*) — mutation scan could not run." };
    const artifact = { finding: { id: "M8-00" }, moduleRecord: noSuiteRecord };
    const noPackageJson = ctx({
      exists: (p) => !p.endsWith("node_modules"),
      captureDir: "/capture",
      readArtifact: () => artifact,
      exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)),
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, noPackageJson);
    const m8 = recorded.find((r) => r.module === "M8");
    expect(m8?.status).toBe("ran");
    expect(findings.map((f) => f.id)).toContain("M8-00");
  });

  it("M2 is requires-live-run without a dynamic stack, and never silently absent", async () => {
    const m2 = (await runAudit(AUDIT_RUNNERS, ctx())).recorded.find((r) => r.module === "M2");
    expect(m2?.status).toBe("requires-live-run");
    expect(m2?.reason).toMatch(/no local supabase stack/);
  });

  it("M7 without connected execution intent is partial and still reports source coverage", async () => {
    const m7 = (await runAudit(AUDIT_RUNNERS, ctx())).recorded.find((r) => r.module === "M7");
    expect(m7?.status).toBe("partial");
    expect(m7?.reason).toMatch(/advisors/);
  });

  // #434: --connected is intent, not a reachable project — perf-scan needs a ref as its positional
  // arg. Without one threaded through ctx.supabaseRef, the advisor call has nothing to reach.
  it("M7 with --connected but no project ref stays partial, naming the missing ref", async () => {
    const connectedNoRef = ctx({ env: { connected: true, dynamic: false, llm: false } });
    const m7 = (await runAudit(AUDIT_RUNNERS, connectedNoRef)).recorded.find((r) => r.module === "M7");
    expect(m7?.status).toBe("partial");
    expect(m7?.reason).toMatch(/project ref/);
  });

  // #527: code + advisors both run, but the orchestrator never fires the Lighthouse/CWV tier, so a
  // successful advisor run is `partial` naming the unmeasured tier — never a bare `ran`.
  it("M7 threads ctx.supabaseRef to perf-scan and, on advisor success, is partial (Lighthouse tier not run)", async () => {
    const connectedWithRef = ctx({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRef: "my-project-ref",
      exec: async (_c, argv) => (argv.includes("perf-scan") ? { ok: argv.includes("my-project-ref"), output: "" } : cleanRun(argv)),
    });
    const m7 = (await runAudit(AUDIT_RUNNERS, connectedWithRef)).recorded.find((r) => r.module === "M7");
    expect(m7?.status).toBe("partial");
    expect(m7?.status).not.toBe("ran");
    expect(m7?.reason).toMatch(/Lighthouse\/CWV tier not run/);
    expect(m7?.detail).toMatch(/perf-scan my-project-ref/);
  });

  // A non-zero exit is the tool saying it produced nothing. Recording that as "ran" is precisely
  // the false-positive coverage claim the gate exists to prevent.
  it("records a module whose CLI exits non-zero as requires-live-run, not ran", async () => {
    const failing = ctx({ exec: async () => ({ ok: false, output: "jscpd: command not found" }) });
    const m4 = (await runAudit(AUDIT_RUNNERS, failing)).recorded.find((r) => r.module === "M4");
    expect(m4?.status).toBe("requires-live-run");
    expect(m4?.reason).toMatch(/command not found/);
  });

  it("M10 falls back to schema-tier when there is no live DB, and says what it missed", async () => {
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx())).recorded.find((r) => r.module === "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.reason).toMatch(/schema tier only/);
  });

  it("M10 has nothing to classify with neither a DB nor any conventional schema layout", async () => {
    // #529/#758: the probe now tries supabase/migrations, prisma/migrations, drizzle/, db/,
    // schema.sql, schema.prisma — so "nothing to classify" means none of them exist, and the
    // reason lists what was probed.
    const bare = ctx({ exists: (p) => !/(migrations|drizzle|\/db$|schema\.(sql|prisma))/.test(p) });
    const m10 = (await runAudit(AUDIT_RUNNERS, bare)).recorded.find((r) => r.module === "M10");
    expect(m10?.status).toBe("requires-live-run");
    expect(m10?.reason).toMatch(/nothing to classify/);
    expect(m10?.reason).toMatch(/Probed:/);
    expect(m10?.reason).toMatch(/prisma\/migrations/);
  });

  // #529: a non-Supabase target (Prisma/Drizzle/pg_dump) whose schema is not at supabase/migrations
  // still gets real M10 schema classification, not a bare "nothing to classify".
  it("M10 classifies a Prisma-layout target (prisma/migrations, no supabase/migrations)", async () => {
    const prismaOnly = ctx({ exists: (p) => !p.includes(join("supabase", "migrations")) });
    const m10 = (await runAudit(AUDIT_RUNNERS, prismaOnly)).recorded.find((r) => r.module === "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.detail).toMatch(/prisma[/\\]migrations/);
  });

  // #529: an explicit --schema hint (ctx.schemaHint) wins over the conventional-location probe.
  it("M10 uses the --schema hint ahead of the conventional-location probe", async () => {
    const seen: string[] = [];
    await runAudit(AUDIT_RUNNERS, ctx({
      schemaHint: "/given/schema.sql",
      exec: async (_c, argv) => {
        if (argv.includes("pii-classify")) seen.push(argv[argv.indexOf("--schema") + 1]!);
        return cleanRun(argv);
      },
    }));
    expect(seen).toContain("/given/schema.sql");
  });

  // The whole-audit shape of #229's original failure: a source-tier engagement. Every module is
  // still accounted for — nothing is silently missing — but the tier-gated ones say why.
  it("accounts for all ten modules on a source-only engagement, with reasons", async () => {
    const { recorded, failures } = await runAudit(AUDIT_RUNNERS, ctx());
    expect(failures).toEqual([]);
    expect(recorded.map((r) => r.module)).toEqual([...AUDIT_MODULES]);
    for (const row of recorded) {
      if (row.status !== "ran") expect(row.reason, `${row.module} must say why`).toBeTruthy();
    }
    expect(buildAuditCoverage(recorded, ctx().env).gaps).toEqual([]);
  });
});

// #770: the schema tier's candidate probe only recognized conventionally-named/located schema DDL
// (supabase/migrations, prisma/migrations, drizzle, db/migrations, db, migrations, schema.sql) — a
// target shipping it anywhere else (launch-mvp's root `initial_supabase_table_schema.sql`,
// nocode-rescue's nested `before/schema.sql`) got a misleading "nothing to classify" even though real
// schema DDL sat right there on disk. Real temp-dir fixtures (not the fake in-memory ctx() above)
// prove discovery finds them and the probe actually uses what it found.
describe("M10 discovers schema DDL beyond the conventional locations (#770)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  it("finds a root-level, unconventionally-named schema file (launch-mvp shape) and classifies it", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-launch-mvp-"));
    dirs.push(app);
    writeFileSync(join(app, "initial_supabase_table_schema.sql"), "create table customers (id uuid primary key, email text not null);");

    const seenArgv: string[][] = [];
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({
      targetDir: app,
      exists: existsSync,
      discoverSchemaFiles,
      exec: async (_c, argv) => {
        if (argv.includes("pii-classify")) seenArgv.push(argv);
        return cleanRun(argv);
      },
    }))).recorded.find((r) => r.module === "M10");

    expect(m10?.status).toBe("partial");
    expect(m10?.reason).toMatch(/schema tier only/);
    expect(seenArgv[0]).toContain(join(app, "initial_supabase_table_schema.sql"));
  });

  it("finds a nested schema.sql under a non-conventional directory (nocode-rescue shape)", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-nocode-rescue-"));
    dirs.push(app);
    mkdirSync(join(app, "before"));
    writeFileSync(join(app, "before", "schema.sql"), "create table applicants (id uuid primary key, customer_ssn text);");

    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({ targetDir: app, exists: existsSync, discoverSchemaFiles }))).recorded.find((r) => r.module === "M10");

    expect(m10?.status).toBe("partial");
    expect(m10?.detail).toMatch(/before[/\\]schema\.sql/);
  });

  // The exact pre-#770 symptom: without discovery wired, the SAME fixture the fix above classifies
  // goes right back to "nothing to classify" — proving discovery (not the parser) closed the gap.
  it("without discovery wired, the same launch-mvp-shaped fixture reverts to the pre-#770 'nothing to classify' gap", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-no-discovery-"));
    dirs.push(app);
    writeFileSync(join(app, "initial_supabase_table_schema.sql"), "create table customers (id uuid primary key, email text not null);");

    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({ targetDir: app, exists: existsSync }))).recorded.find((r) => r.module === "M10");
    expect(m10?.status).toBe("requires-live-run");
    expect(m10?.reason).toMatch(/nothing to classify/);
  });

  it("feeds every discovered file to pii-classify when schema DDL is scattered across more than one unconventional location", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-multi-"));
    dirs.push(app);
    writeFileSync(join(app, "initial_supabase_table_schema.sql"), "create table customers (id uuid primary key, email text not null);");
    mkdirSync(join(app, "before"));
    writeFileSync(join(app, "before", "schema.sql"), "create table applicants (id uuid primary key, customer_ssn text);");

    const seenArgv: string[][] = [];
    await runAudit(AUDIT_RUNNERS, ctx({
      targetDir: app,
      exists: existsSync,
      discoverSchemaFiles,
      exec: async (_c, argv) => {
        if (argv.includes("pii-classify")) seenArgv.push(argv);
        return cleanRun(argv);
      },
    }));
    const schemaArgs = seenArgv[0]!.slice(seenArgv[0]!.indexOf("--schema") + 1);
    expect(schemaArgs).toContain(join(app, "initial_supabase_table_schema.sql"));
    expect(schemaArgs).toContain(join(app, "before", "schema.sql"));
  });
});

// #758: a Prisma app declares its schema in schema.prisma, not SQL migrations — before this, a
// Prisma app that hadn't generated any migrations yet (the common shape for a freshly-scaffolded or
// `prisma db push`-only app) had no candidate the schema-tier probe recognized at all, and fell all
// the way to "nothing to classify" even with a real, readable schema sitting right there.
describe("M10 classifies a Prisma app's schema.prisma when no migrations have been generated (#758)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  it("finds prisma/schema.prisma and feeds it to pii-classify --schema", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-prisma-schema-"));
    dirs.push(app);
    mkdirSync(join(app, "prisma"), { recursive: true });
    writeFileSync(join(app, "prisma", "schema.prisma"), "model Customer {\n  id String @id\n  email String\n}\n");

    const seenArgv: string[][] = [];
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({
      targetDir: app,
      exists: existsSync,
      exec: async (_c, argv) => {
        if (argv.includes("pii-classify")) seenArgv.push(argv);
        return cleanRun(argv);
      },
    }))).recorded.find((r) => r.module === "M10");

    expect(m10?.status).toBe("partial");
    expect(m10?.detail).toMatch(/prisma[/\\]schema\.prisma/);
    expect(seenArgv[0]).toContain(join(app, "prisma", "schema.prisma"));
  });

  it("finds a root-level schema.prisma too", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-prisma-root-"));
    dirs.push(app);
    writeFileSync(join(app, "schema.prisma"), "model Customer {\n  id String @id\n  email String\n}\n");

    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({ targetDir: app, exists: existsSync }))).recorded.find((r) => r.module === "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.detail).toMatch(/schema\.prisma/);
  });

  it("prefers a generated prisma/migrations SQL migration over the raw schema.prisma when both exist", async () => {
    const app = mkdtempSync(join(tmpdir(), "harvey-m10-prisma-both-"));
    dirs.push(app);
    mkdirSync(join(app, "prisma", "migrations", "0001_init"), { recursive: true });
    writeFileSync(join(app, "prisma", "migrations", "0001_init", "migration.sql"), 'create table "Customer" (id text primary key, email text);');
    writeFileSync(join(app, "prisma", "schema.prisma"), "model Customer {\n  id String @id\n  email String\n}\n");

    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({ targetDir: app, exists: existsSync }))).recorded.find((r) => r.module === "M10");
    expect(m10?.detail).toMatch(/prisma[/\\]migrations/);
    expect(m10?.detail).not.toMatch(/schema\.prisma/);
  });
});

// #620: on a monorepo, per-app tiers fan out and each app's probe emits the SAME finding ids
// (SLOP-01, M9-01, …). Before the fix the assembled document carried duplicate ids and
// --findings-out failed schema validation, so the engagement findings.json was never written.
describe("monorepo fan-out namespaces finding ids by instance (#620)", () => {
  const withId = (id: string): Finding => ({ id } as unknown as Finding);
  const swap = (module: AuditModule, run: ModuleRunner["run"]) => allRan().map((r) => (r.module === module ? { ...r, run } : r));

  it("distinguishes the same finding id emitted by two apps so ids stay unique", async () => {
    const runners = swap("M5", () => [
      { status: "ran", detail: "knip apps/main", instance: "apps/main", findings: [withId("SLOP-01")] },
      { status: "ran", detail: "knip apps/rag", instance: "apps/rag", findings: [withId("SLOP-01")] },
    ]);
    const ids = (await runAudit(runners, ctx())).findings.map((f) => f.id);
    expect(ids).toContain("SLOP-01@apps/main");
    expect(ids).toContain("SLOP-01@apps/rag");
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("leaves ids unchanged on a single-target (no instance) run", async () => {
    const runners = swap("M5", () => ({ status: "ran", detail: "knip", findings: [withId("SLOP-01")] }));
    expect((await runAudit(runners, ctx())).findings.map((f) => f.id)).toContain("SLOP-01");
  });
});

// #1084: detect-static emits a MIXED Finding[] — M6/M7/M8 owned classes, M9 boundaries, and classes
// only M9 collects (M1-SFC-00, …). M6/M7/M8 capture their own prefix at target ROOT; M9 used to
// capture the whole array UNFILTERED. On a single-app target that was a byte-identical superset the
// deliverable's dedupe collapsed, but M9 runs PER APP on a monorepo and the assembler namespaces a
// per-app row's ids (#620) — so a root-scope M7 finding and M9's per-app twin (`M7C-01@web`) were
// both delivered, the same issue counted twice. M9 now collects only the COMPLEMENT of M6/M7/M8, so
// the twin is gone AND the unowned class M9 alone owns still reaches the deliverable (both halves of
// the issue's gate).
describe("monorepo — M9 collects the complement of M6/M7/M8, ending the double-count (#1084)", () => {
  const detectStatic = [
    { id: "M7C-01", taxonomy: "M7 — Raw <img> instead of next/image", location: "app/page.tsx:2" },
    { id: "M1-SFC-00", taxonomy: "M1 — SFC file not analysed", location: "Widget.svelte" },
  ] as unknown as Finding[];
  // detect-static's capture is shared by M6/M7/M8/M9; every other probe's --out file is unrelated
  // (quick-scan's M1.json, pii-classify's M10.json, …) and must stay empty so this isolates the seam.
  const monorepo = ctx({
    apps: [{ name: "web", path: "/target/apps/web" }, { name: "api", path: "/target/apps/api" }],
    captureDir: "/capture",
    readFindings: (p: string) => (/M6\.json|M7\.json|M8-static\.json|M9\.json/.test(p) ? detectStatic : []),
    readArtifact: () => undefined,
  });

  it("a root-scope M7 finding and its per-app M9 twin resolve to exactly one delivered row", async () => {
    const ids = (await runAudit(AUDIT_RUNNERS, monorepo)).findings.map((f) => f.id);
    // Before the fix M9's unfiltered per-app capture added M7C-01@web and M7C-01@api alongside the
    // root-scope M7C-01 — three rows for one issue. Now only the root-scope row survives.
    expect(ids.filter((id) => id.startsWith("M7C-01"))).toEqual(["M7C-01"]);
  });

  it("still delivers the other unowned classes M9 collects, per app, and leaves M1-SFC-00 to the M1 step", async () => {
    const withOther = [...detectStatic, { id: "M1-OTHER-00", taxonomy: "M1 — Another unowned class", location: "x.ts" }] as unknown as Finding[];
    const ids = (await runAudit(AUDIT_RUNNERS, { ...monorepo, readFindings: (p: string) => (/M6\.json|M7\.json|M8-static\.json|M9\.json/.test(p) ? withOther : []) })).findings.map((f) => f.id);
    expect(ids).toContain("M1-OTHER-00@web");
    expect(ids).toContain("M1-OTHER-00@api");
    expect(ids.filter((id) => id.startsWith("M1-SFC-00"))).toEqual([]);
  });

  // GitLab#3076 (169-R1-2): M1-SFC-00 is judged against the whole tree's source files. M9 runs once per app, so a per-app copy
  // would be judged against its own app alone (8 component files in each of two apps read as two method limits where the
  // tree's 16 are over the bound). One tree gets one row, from the M1 step, as quick-scan and the dry-run deliver it.
  it("delivers one whole-target M1-SFC-00 on a two-app monorepo, never a per-app copy", async () => {
    const whole = { id: "M1-SFC-00", taxonomy: "Coverage — single-file-component (.svelte/.vue/.astro) source not analysed", location: "(repo-wide)", coverageClass: "core-not-run" } as unknown as Finding;
    const perApp = { ...whole, coverageClass: "method-limit" } as unknown as Finding;
    const run = await runAudit(AUDIT_RUNNERS, { ...monorepo, readFindings: (p: string) => (p.endsWith("M1.json") ? [whole] : /M6\.json|M7\.json|M8-static\.json|M9\.json/.test(p) ? [perApp] : []) });
    const rows = run.findings.filter((f) => f.id.startsWith("M1-SFC-00"));
    expect(rows.map((f) => [f.id, f.coverageClass])).toEqual([["M1-SFC-00", "core-not-run"]]);
  });
});

// #1682: apps nest (pnpm globs `libs/*` plus `libs/*/*`). detect-static on libs/a scans libs/a/b's
// files too, so the same leak arrived from both instances (M9-02@a at b/app/..., M9-01@b at app/...).
// Each file belongs to the deepest enumerated app, and the conservation equation must still hold.
describe("monorepo — nested apps deliver each M9 defect once (#1682)", () => {
  const leak = (location: string, id: string): Finding => ({
    id, title: "leak", severity: "High", confidence: "Likely", category: "Security", taxonomy: "M9 — Server→client data leak",
    location, status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3,
  });
  // What detect-static prints per target dir (locations relative to the scanned dir).
  const perTarget: Record<string, Finding[]> = {
    "/target/libs/a": [leak("app/routes/dashboard.tsx:7", "M9-01"), leak("b/app/routes/dashboard.tsx:7", "M9-02")],
    "/target/libs/a/b": [leak("app/routes/dashboard.tsx:7", "M9-01")],
  };
  const nestedContext = (apps: { name: string; path: string }[]) => {
    let current = "";
    return ctx({
      apps, captureDir: "/capture", readArtifact: () => undefined,
      exec: async (_c, argv) => { if (argv.includes("detect-static")) current = argv[argv.indexOf("detect-static") + 1]!; return cleanRun(argv); },
      readFindings: (p: string) => (/M9\.json/.test(p) ? perTarget[current] ?? [] : []),
    });
  };
  const apps = [{ name: "libs/a", path: "/target/libs/a" }, { name: "libs/a/b", path: "/target/libs/a/b" }];

  it("delivers the inner app's leak once, from the inner app, and the outer app's own leak once", async () => {
    const result = await runAudit(AUDIT_RUNNERS, nestedContext(apps));
    const m9 = result.findingsByModule.M9!.filter((f) => f.taxonomy === "M9 — Server→client data leak");
    expect(m9.map((f) => `${f.id}|${f.location}`).sort()).toEqual(["M9-01@libs/a/b|app/routes/dashboard.tsx:7", "M9-01@libs/a|app/routes/dashboard.tsx:7"]);
  });

  it("keeps the conservation equation exact over the deduplicated, assembled document", async () => {
    const context = nestedContext(apps);
    const result = await runAudit(AUDIT_RUNNERS, context);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(conservationLedger(result.findings, document.findings, result.findingsByModule)).toMatchObject({ unaccounted: 0, ok: true });
    expect(document.findings.filter((f) => f.taxonomy === "M9 — Server→client data leak")).toHaveLength(2);
  });

  // perApp runs a lone app at the target ROOT with itself in ctx.apps; nothing else delivers its rows.
  it("keeps every row of a monorepo's only app (perApp does not fan out for one app)", async () => {
    perTarget["/target"] = [leak("apps/web/app/routes/dashboard.tsx:7", "M9-01")];
    const result = await runAudit(AUDIT_RUNNERS, nestedContext([{ name: "apps/web", path: "/target/apps/web" }]));
    expect(result.findingsByModule.M9!.filter((f) => f.taxonomy === "M9 — Server→client data leak").map((f) => f.location)).toEqual(["apps/web/app/routes/dashboard.tsx:7"]);
  });

  it("leaves a non-nested monorepo untouched (siblings do not claim each other's files)", async () => {
    const siblings = [{ name: "libs/a", path: "/target/libs/a" }, { name: "libs/ab", path: "/target/libs/ab" }];
    perTarget["/target/libs/ab"] = [leak("b/app/routes/dashboard.tsx:7", "M9-01")];
    const result = await runAudit(AUDIT_RUNNERS, nestedContext(siblings));
    expect(result.findingsByModule.M9!.filter((f) => f.taxonomy === "M9 — Server→client data leak")).toHaveLength(3);
  });
});

// A RunContext whose exec succeeds (exit 0) but returns the no-op OUTPUT each tool prints when it
// scanned nothing — the exact shape #350 proved slips past an exit-code check.
const status = async (runners: typeof AUDIT_RUNNERS, over: Partial<RunContext>, module: AuditModule) =>
  (await runAudit(runners, ctx(over))).recorded.find((r) => r.module === module);

describe("probes derive status from evidence, not the exit code (#350)", () => {
  it("M5 — knip did not run on any scope (M5-00 emitted, no scope summary, exit 0) is NOT recorded ran", async () => {
    // quality-scan exits 0 by design (#223) so M4 keeps its findings; the M5-00 finding is the tell.
    // #1109: knip having run on NO scope is a not-assessed, not a partial — the typed result draws
    // the line the old `partial` blurred, because a partial with no unit count reads as coverage.
    // #1137: "no scope" is a scope count of 0 — knip
    // skipped every scope. (M5-00 WITH a scope count is the partial case, tested below.) The count
    // is overridden here so it does not contradict the M5-00 the output emits.
    const knipFailed = {
      exec: async (_c: string, argv: string[]) => ({
        ...cleanRun(argv),
        output: JSON.stringify([{ id: "M4-00" }, { id: "M5-00", title: "M5 dead-code scan (knip) did not run" }]),
        ...(argv.includes("quality-scan") ? { counts: { linesCompared: 5000, knipScopes: 0 } } : {}),
      }),
    };
    const m5 = await status(AUDIT_RUNNERS, knipFailed, "M5");
    expect(m5?.status).not.toBe("ran");
    expect(m5?.status).toBe("requires-live-run");
    expect(m5?.reason).toMatch(/knip did not run on any scope/);
  });

  // #505: a monorepo target where jscpd timed out on one workspace — quality-scan still exits 0
  // (the gap is disclosed as a finding, not a crash) so this is exactly the #350 shape: the exit
  // code says nothing, the M4-99 finding is the tell.
  it("M4 — jscpd did not complete on every workspace (M4-99 disclosure emitted, exit 0) is NOT recorded ran", async () => {
    const jscpdTimedOut = { exec: async (_c: string, argv: string[]) => ({ ...cleanRun(argv), output: JSON.stringify([{ id: "M5-01" }, { id: "M4-99", title: "M4 duplication scan (jscpd) did not complete for every workspace" }]) }) };
    const m4 = await status(AUDIT_RUNNERS, jscpdTimedOut, "M4");
    expect(m4?.status).not.toBe("ran");
    expect(m4?.status).toBe("partial");
    expect(m4?.reason).toMatch(/jscpd did not complete/);
  });

  // GitLab #3176 (operator ruling 2026-12-19): M4-CRED-00 declared core-not-run when the clone previews' credential check could not
  // read some files; the runner reads M4 partial for it, and ran for the method-note form, whichever order the rows come in.
  it("M4 — the clone previews' credential check that could not read some files (M4-CRED-00 core-not-run) is NOT recorded ran", async () => {
    const credRow = (coverageClass: string) => ({ id: "M4-CRED-00", title: "Clone previews: values withheld because the credential check on clone previews could not read 1 file", coverageClass });
    const runner = (rows: object[]) => ({ exec: async (_c: string, argv: string[]) => ({ ...cleanRun(argv), output: JSON.stringify(rows) }) });
    for (const rows of [[{ id: "M4-01" }, credRow("core-not-run")], [credRow("core-not-run"), { id: "M4-01" }]]) {
      const m4 = await status(AUDIT_RUNNERS, runner(rows), "M4");
      expect(m4?.status).toBe("partial");
      expect(m4?.reason).toMatch(/the credential check on clone previews could not read some files it needed.*the clone findings and the duplication percentage are complete/);
    }
    expect((await status(AUDIT_RUNNERS, runner([{ id: "M4-01" }, credRow("method-limit")]), "M4"))?.status).toBe("ran");
    // Beside the M4-99 gap, both reasons are kept.
    const both = await status(AUDIT_RUNNERS, runner([{ id: "M4-99", title: "M4 duplication scan (jscpd) did not complete for every workspace" }, credRow("core-not-run")]), "M4");
    expect(both?.reason).toMatch(/jscpd did not complete.*; the credential check on clone previews could not read/);
  });

  // GitLab#3199 (operator ruling 2026-12-20): lines of manifest, lockfile, configuration and data files are not code compared. The
  // CLI says so with an M4-99 row and a marker in its counts file; the module reads not assessed, not ran.
  it("M4 — jscpd compared lines but no file in a programming language is NOT recorded ran (GitLab#3199)", async () => {
    const row = { id: "M4-99", title: "M4 duplication scan (jscpd) compared no file in a programming language", coverageClass: "core-not-run", evidence: "It compared json 1 file, yaml 2 files." };
    const quality = (noCodeCompared: boolean) => ({ exec: async (_c: string, argv: string[]) => argv.includes("quality-scan") ? { ok: true, output: JSON.stringify([row]), counts: { linesCompared: 17, noCodeCompared } } : cleanRun(argv) });
    const noCode = await status(AUDIT_RUNNERS, quality(true), "M4");
    expect(noCode).toMatchObject({ status: "requires-live-run", reason: expect.stringContaining("compared no file in a programming language") });
    expect(noCode?.reason).toContain("It compared json 1 file, yaml 2 files.");
    expect(noCode?.detail).toBeUndefined();
    // 197-R1-1: the module's own rows travel with the not-assessed result, so the row and the clones found are delivered.
    const delivered = await runAudit(AUDIT_RUNNERS, ctx({ exec: async (_c: string, argv: string[]) => argv.includes("quality-scan") ? { ok: true, output: JSON.stringify([row, { id: "M4-01", title: "clone" }, { id: "M5-01", title: "dead" }]), counts: { linesCompared: 17, noCodeCompared: true } } : cleanRun(argv) }));
    expect(delivered.findings.map((finding) => finding.id).filter((id) => id.startsWith("M4-"))).toEqual(["M4-99", "M4-01"]);
    // The same row without the marker is the existing partial: the marker is the measurement, not the row's id.
    expect((await status(AUDIT_RUNNERS, quality(false), "M4"))?.status).toBe("partial");
  });

  it("M4 — zero compared lines retain the excluded source-alias reason in the assessment", async () => {
    const sourceGap = "external-src points outside the selected target; its source population was excluded and not assessed";
    const qualityZero = {
      exec: async (_c: string, argv: string[]) => argv.includes("quality-scan")
        ? { ok: true, output: JSON.stringify([{ id: "M4-99", evidence: sourceGap }, { id: "M4-SPECIAL-00" }]), counts: { linesCompared: 0 } }
        : cleanRun(argv),
    };
    const m4 = await status(AUDIT_RUNNERS, qualityZero, "M4");
    expect(m4).toMatchObject({ status: "requires-live-run", reason: expect.stringContaining(sourceGap) });
    expect(m4?.reason).toContain("MEASURED; falsifier:");
    expect(m4?.detail).toBeUndefined();
    // GitLab #4000: the module's own rows are delivered with the not-assessed result, so what was not read is named.
    const delivered = await runAudit(AUDIT_RUNNERS, ctx(qualityZero));
    expect(delivered.findings.map((finding) => finding.id).filter((id) => id.startsWith("M4-"))).toEqual(["M4-99", "M4-SPECIAL-00"]);
  });

  it("M8 — rejects a retained whole-repo score contradicted by its original command receipt (#2215)", async () => {
    const executionReceipt = createCommandExecutionReceipt({
      invocationId: "interrupted-upstream", command: { executable: "stryker", argv: ["run"], cwd: "/target" }, target: { identity: "target", value: "fixture" }, configuration: { identity: "fixture", value: "whole-repo" }, toolchain: [{ name: "StrykerJS", version: "9.6.1" }], startedAt: "2026-09-25T00:00:00Z", finishedAt: "2026-09-25T00:00:01Z",
      outcome: { state: "output-limit-exceeded", exitCode: null, observedExitCode: 0, signal: null, errorCode: "ENOBUFS" }, stdout: "captured prefix", outputCompleteness: { stdout: "truncated", stderr: "unknown" },
    });
    const artifact = { executionReceipt, summary: { overall: { mutationScore: 100, totalMutants: 1 }, coveredScope: ["src/add.ts"] }, reportRows: [{ module: "src", mutationScore: 100, survivingCount: 0, hotspotSurvivingCount: 0 }], scope: { verified: true, scoped: false, note: "One source was reported" } };
    const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: () => artifact, exec: async (_c, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
    const result = await runAudit(AUDIT_RUNNERS, context);
    expect(result.recorded.find(row => row.module === "M8")).toMatchObject({ status: "partial", reason: expect.stringContaining("output-limit-exceeded") });
    expect(result.testQuality).toBeUndefined();
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta, undefined, undefined, result.testQuality);
    const directory = mkdtempSync(join(tmpdir(), "harvey-interrupted-m8-delivery-"));
    try {
      const htmlPath = join(directory, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("output-limit-exceeded");
      expect(html).toContain("observed exit 0, signal null, error ENOBUFS");
      expect(html).not.toContain('class="tq-score"');
    } finally { rmSync(directory, { recursive: true, force: true }); }
  });

  // #754: "no test suite at all" is a COMPLETE assessment — the M8-00 zero-coverage finding IS the
  // verdict (CLAUDE.md / #224) — so it must read `ran`, not `partial`. `partial` is reserved for a
  // suite that EXISTS but the measurement itself fell short (dry-run failure, degraded ladder,
  // scoped subset — covered below). A `ran` status with no findings captured would silently drop
  // the M8-00 finding from the deliverable, so this also asserts the finding survives capture.
  it("M8 — no test suite at all reads ran, with the M8-00 finding captured (#754)", async () => {
    const noSuiteRecord = { status: "partial" as const, noSuite: true, note: "No automated test suite found (no scripts.test) — mutation scan could not run." };
    const artifact = { finding: { id: "M8-00" }, moduleRecord: noSuiteRecord };
    const noSuite = ctx({
      captureDir: "/capture",
      readArtifact: () => artifact,
      exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)),
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, noSuite);
    const m8 = recorded.find((r) => r.module === "M8");
    expect(m8?.status).toBe("ran");
    expect(findings.map((f) => f.id)).toContain("M8-00");
  });

  // 247-R1-2: a client's own `thresholds.break` makes Stryker exit 1 on a 0% score, and the row takes that exit for a
  // completed run only from the report the artifact carries.
  it("M8 — a command-runner run in which nothing was detected leads with that reason, also when a break threshold made Stryker exit 1", async () => {
    const survivor = (id: string) => ({ id, mutatorName: "BooleanLiteral", status: "Survived" as const, testsCompleted: 1, location: { start: { line: 1, column: 1 }, end: { line: 1, column: 5 } } });
    const output = commandRunnerNothingDetected({ config: { testRunner: "command", thresholds: { break: 50 } }, files: { "src/a.js": { mutants: [survivor("1"), survivor("2")] } } })!;
    const executionReceipt = createCommandExecutionReceipt({ invocationId: "break", command: { executable: "stryker", argv: ["run"], cwd: "/target" }, target: { identity: "target", value: "snapshot" }, toolchain: [{ name: "StrykerJS", version: "9.6.1" }], configuration: { identity: "selection", value: "src/a.js" }, startedAt: "2026-12-23T00:00:00.000Z", finishedAt: "2026-12-23T00:00:01.000Z", stdout: "", stderr: "", outcome: { state: "exited", exitCode: 1, signal: null } });
    const artifact = { ...output, executionReceipt };
    const { recorded } = await runAudit(AUDIT_RUNNERS, ctx({ captureDir: "/capture", readArtifact: () => artifact, exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)) }));
    const m8 = recorded.find((r) => r.module === "M8");
    expect(m8).toMatchObject({ status: "partial", reason: expect.stringContaining("Mutation testing gave no score") });
    expect(m8?.reason).not.toContain("did not complete an accepted execution");
  });

  // #504: the coverage-honesty guard — a scoped mutation run emits its summary AND a partial
  // moduleRecord, and the moduleRecord must win. A subset score that read `ran` is exactly how
  // the ATC run silently invalidated M8.
  it("M8 — a deliberately-scoped mutation run (summary + moduleRecord) scores partial with its scope, never ran", async () => {
    const scopedRun = {
      exec: async (_c: string, argv: string[]) =>
        argv.includes("mutation-scan")
          ? { ok: true, output: JSON.stringify({ summary: { overall: { mutationScore: 91.2 } }, reportRows: [], moduleRecord: { status: "partial", note: "Scoped mutation run — run covered 263 file(s) but the configured mutate globs match 812 — 549 file(s) were never mutated (e.g. src/other.ts). A subset measurement is not M8's result: recorded partial, never ran (#504)." } }) }
          : cleanRun(argv),
    };
    const m8 = await status(AUDIT_RUNNERS, scopedRun, "M8");
    expect(m8?.status).not.toBe("ran");
    expect(m8?.status).toBe("partial");
    expect(m8?.reason).toMatch(/Scoped mutation run/);
    expect(m8?.reason).toMatch(/263 file/);
  });

  it("M8 delivers a failed workspace beside a measured sibling with the partial reason rendered", async () => {
    const directory = mkdtempSync(join(tmpdir(), "mutation-workspace-delivery-"));
    mkdirSync(join(directory, "apps/rag/src"), { recursive: true });
    writeFileSync(join(directory, "package.json"), JSON.stringify({ workspaces: ["apps/rag"] }));
    writeFileSync(join(directory, "apps/rag/package.json"), JSON.stringify({ name: "rag" }));
    writeFileSync(join(directory, "apps/rag/src/unit.ts"), "export const unit = 1");
    const workspace = planMutationWorkspaces(directory).workspaces.find(row => row.directory === "apps/rag")!;
    const finding = mutationWorkspaceFinding(workspace, "discovery-failed", "Zero related tests; the configured production source remains unassessed");
    const artifact = { summary: { overall: { totalMutants: 5, mutationScore: 80 } }, findings: [finding], moduleRecord: { status: "partial", note: "Main measured; RAG discovery-failed: zero related tests" } };
    const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
    const result = await runAudit(AUDIT_RUNNERS, context);
    expect(result.recorded.find(row => row.module === "M8")).toMatchObject({ status: "partial" });
    expect(result.findings).toContainEqual(finding);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    try {
      const htmlPath = join(directory, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("the configured production source remains unassessed");
      expect(html).toContain("RAG discovery-failed: zero related tests");
    } finally { rmSync(directory, { recursive: true, force: true }); }
    expect(conservationLedger(result.findings, document.findings).unaccounted).toBe(0);
  });

  // #1357: the stub-check tier's artifact now carries a partial moduleRecord when a stubbed child
  // was interrupted (signal / timeout / output limit). The probe reads it like every other M8
  // partial: the row is partial WITH the record's reason, the survivals the COMPLETED runs proved
  // are still delivered (conservation), and the rendered §3b slot carries the disclosure.
  it("M8 — a stub-check artifact with an interrupted stubbed child reads partial with its reason while delivering the completed survival", async () => {
    const files = [
      { path: "src/calc.ts", text: "export function add(a: number, b: number) {\n  return a + b;\n}\nexport function double(n: number) {\n  return n * 2;\n}\nexport function triple(n: number) {\n  return n * 3;\n}\n" },
      { path: "src/calc.test.ts", text: `import { add } from "./calc.js";` },
    ];
    const receipt = (exportName: string): StubRunReceipt =>
      exportName === "double"
        ? { state: "signaled", exitCode: null, signal: "SIGKILL", stderrTail: "RUNS src/calc.test.ts | collected 3 tests" }
        : { state: "exited", exitCode: exportName === "add" ? 0 : 1, signal: null };
    const runs = (await runStubCheck(files, (stub) => receipt(stub.exportName))).runs;
    const findings = stubSurvivalFindings(runs);
    expect(findings.map((f) => f.id)).toEqual(["M8-01-01"]);
    const moduleRecord = stubCheckInterruptedModuleRecord({ phase: "stubbed", runs, testCmd: "npm test --" });
    const artifact = { runs, findings, baselineFailed: false, allRunsFailed: false, interruptedRuns: 1, moduleRecord };
    const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
    const result = await runAudit(AUDIT_RUNNERS, context);
    const m8 = result.recorded.find(row => row.module === "M8");
    expect(m8).toMatchObject({ status: "partial" });
    expect(m8?.reason).toMatch(/1 of 3 stubbed run\(s\) did not complete/);
    expect(m8?.reason).toMatch(/`double` \(src\/calc\.ts:4: state signaled, exit null, signal SIGKILL/);
    expect(m8?.reason).toMatch(/NOT as caught/);
    expect(result.findings).toContainEqual(findings[0]);
    expect(result.testQuality).toBeUndefined();
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    expect(document.findings.map((f) => f.id)).toContain("M8-01-01");
    const directory = mkdtempSync(join(tmpdir(), "stub-check-interrupted-"));
    try {
      const htmlPath = join(directory, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("1 of 3 stubbed run(s) did not complete");
      expect(html).toContain("signal SIGKILL");
      expect(html).toContain("Covering tests pass with `add` deleted");
    } finally { rmSync(directory, { recursive: true, force: true }); }
    expect(conservationLedger(result.findings, document.findings).unaccounted).toBe(0);
  });

  // GitLab #3459, #3451: the stub check's results, from the producer's own functions, through runAudit to the report.
  const stubArtifact = async () => {
    const files = [
      { path: "src/calc.js", text: "exports.add = function (a, b) { return a + b; };\n" },
      { path: "src/api.js", text: "class Api {}\nmodule.exports = new Api();\n" },
      { path: "src/calc.test.js", text: `require("./calc.js"); require("./api.js");` },
    ];
    const { runs, unchecked } = await runStubCheck(files, () => ({ state: "exited", exitCode: 0, signal: null }));
    return { runs, unchecked, findings: stubSurvivalFindings(runs), baselineFailed: false };
  };
  const deliverM8 = async (context: RunContext) => {
    const result = await runAudit(AUDIT_RUNNERS, context);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    expect(conservationLedger(result.findings, document.findings).unaccounted).toBe(0);
    const directory = mkdtempSync(join(tmpdir(), "stub-check-delivery-"));
    try {
      const htmlPath = join(directory, "report.html");
      await renderReport(document, { htmlPath });
      return { m8: result.recorded.find((row) => row.module === "M8")!, document, html: readFileSync(htmlPath, "utf8") };
    } finally { rmSync(directory, { recursive: true, force: true }); }
  };

  // 530-R1-1: the install ran, Harvey ended what it left, and Stryker then failed. The row leads with Stryker's failure and
  // leaves out the record's note.
  it("M8 tells the client what --install left running when Stryker then failed (GitLab #4049)", async () => {
    const packages = "--install put the Stryker packages into a copy (zq-4049). Harvey ended 1 process the install left running. A process that moved to a process group of its own is not found or ended";
    const executionReceipt = createCommandExecutionReceipt({ invocationId: "failed", command: { executable: "stryker", argv: ["run"], cwd: "/target" }, target: { identity: "target", value: "snapshot" }, toolchain: [{ name: "StrykerJS", version: "9.6.1" }], configuration: { identity: "selection", value: "src/a.js" }, startedAt: "2026-12-31T00:00:00.000Z", finishedAt: "2026-12-31T00:00:01.000Z", stdout: "", stderr: "", outcome: { state: "exited", exitCode: 1, signal: null } });
    const deliver = async (over: object) => {
      const artifact = { executionReceipt, moduleRecord: { status: "partial", note: "x" }, ...over };
      return deliverM8(ctx({ allowTargetInstall: true, captureDir: "/capture", readFindings: () => [], readArtifact: (path) => (path.endsWith("M8.json") ? artifact : undefined), exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)) }));
    };
    const { m8, html } = await deliver({ installCopy: { packages } });
    expect(m8.reason).toContain("Mutation command did not complete an accepted execution");
    expect(m8.reason).toContain(`${packages}.`);
    expect(html).toContain("Harvey ended 1 process the install left running. A process that moved to a process group of its own is not found or ended.");
    expect((await deliver({})).m8.reason).not.toContain("--install");
  });

  it("M8 delivers the M8-01 findings of a stub-check result that has no module record (GitLab#3459)", async () => {
    const artifact = await stubArtifact();
    const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: (path) => (path.endsWith("M8.json") ? artifact : undefined), exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)) });
    const { m8, document, html } = await deliverM8(context);
    expect(m8.status).toBe("partial");
    expect(m8.reason).toContain("the result it returned is a stub-check result");
    expect(m8.reason).not.toContain("no recognizable verdict");
    expect(m8.reason).not.toContain("stub check did not run");
    expect(document.findings.map((f) => f.id)).toContain("M8-01-01");
    expect(html).toContain("Covering tests pass with `add` deleted");
  });

  it("M8 says the stub check did not run when the audit was not asked to run it (GitLab#3459)", async () => {
    const commands: string[][] = [];
    const { m8, html } = await deliverM8(ctx({ exec: async (_c, argv) => (commands.push(argv), cleanRun(argv)) }));
    expect(commands.filter((argv) => argv.includes("--stub-check"))).toEqual([]);
    expect(m8.status).toBe("partial");
    expect(m8.reason).toContain("M8 stub check did not run: this audit was not asked to run it");
    expect(m8.reason).toContain("[MEASURED from the audit's own options; falsifier: re-run the audit with --stub-check");
    expect(html).toContain("M8 stub check did not run: this audit was not asked to run it");
  });

  it("M8 runs the stub check when asked and delivers its findings and unchecked files beside a full mutation run (GitLab#3459, GitLab#3451)", async () => {
    const stub = await stubArtifact();
    const artifact = { ...stub, moduleRecord: stubCheckUncheckedModuleRecord(stub.unchecked, "node --test") };
    const commands: string[][] = [];
    const context = ctx({
      stubCheck: { testCmd: "node --test" }, captureDir: "/capture", readFindings: () => [],
      readArtifact: (path) => (path.endsWith("M8-stub.json") ? artifact : path.endsWith("M8.json") ? { summary: { overall: { totalMutants: 4 } }, reportRows: [] } : undefined),
      exec: async (_c, argv) => (commands.push(argv), cleanRun(argv)),
    });
    const { m8, document, html } = await deliverM8(context);
    expect(commands.filter((argv) => argv.includes("--stub-check"))).toEqual([["mutation-scan", "/target", "--stub-check", "--test-cmd", "node --test", "--out", "/capture/M8-stub.json"]]);
    expect(m8.status).toBe("partial");
    expect(m8.reason).toContain("1 with no function stubbed (src/api.js)");
    expect(m8.reason).not.toContain("was not asked");
    expect(document.findings.map((f) => f.id)).toContain("M8-01-01");
    expect(html).toContain("Covering tests pass with `add` deleted");
    expect(html).toContain("1 with no function stubbed (src/api.js)");
  });

  it.each([
    ["the child exits non-zero", { ok: false, output: "boom" }, "M8 stub check did not run to a readable result"],
    ["the child's result is unreadable", { ok: true, output: "not json" }, "produced no recognizable verdict"],
    ["the check re-ran no function", { ok: true, output: JSON.stringify({ runs: [], findings: [], baselineFailed: false }) }, "M8 stub check re-ran no function"],
  ])("M8 reads partial with the reason when an asked-for stub check gives nothing: %s (GitLab#3459)", async (_name, child, expected) => {
    const context = ctx({ stubCheck: {}, exec: async (_c, argv) => (argv.includes("--stub-check") ? child : cleanRun(argv)) });
    const { m8, html } = await deliverM8(context);
    expect(m8).toMatchObject({ status: "partial", reason: expect.stringContaining(expected) });
    expect(html).toContain(expected);
  });

  it("M8 with no test suite stays ran, does not start the stub check and says why (GitLab#3459)", async () => {
    const artifact = { finding: { id: "M8-00" }, moduleRecord: { status: "partial", noSuite: true, note: "No automated test suite found." } };
    const commands: string[][] = [];
    const context = ctx({ stubCheck: {}, captureDir: "/capture", readFindings: () => [], readArtifact: () => artifact, exec: async (_c, argv) => (commands.push(argv), argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)) });
    const { recorded } = await runAudit(AUDIT_RUNNERS, context);
    const m8 = recorded.find((row) => row.module === "M8")!;
    expect(commands.filter((argv) => argv.includes("--stub-check"))).toEqual([]);
    expect(m8.status).toBe("ran");
    expect(m8.notes?.join(" ")).toContain("M8 stub check did not run: there is no test suite for it to run.");
  });

  const AT_ROOT = { root: "/root", levels: 2, reason: "root script" };
  const IN_WORKSPACES = [{ path: "packages/lib", reason: 'a "test" script' }];
  const SUITE_ELSEWHERE = "the test suites found for this project are in its workspaces or at the workspace root, and the stub check starts its test command in the audited folder only";
  it.each([
    ["a suite at the workspace root", SUITE_ELSEWHERE, { findings: [rootWorkspaceTestFinding(AT_ROOT)], moduleRecord: rootWorkspaceTestModuleRecord(AT_ROOT) }],
    ["suites in workspaces", SUITE_ELSEWHERE, { findings: [workspaceTestSuiteFinding(IN_WORKSPACES)], moduleRecord: workspaceTestSuiteModuleRecord(IN_WORKSPACES) }],
    ["no suite", "its own scan stopped before it ran any test", { findings: [noTestSuiteFinding("none found")], moduleRecord: noTestSuiteModuleRecord("none found") }],
    ["a census it could not finish", "its own scan stopped before it ran any test", { findings: [], moduleRecord: { status: "partial", note: "M8 here is a measurement GAP" } }],
  ])("M8 says an asked-for stub check did not run beside a measured mutation tier, for %s (GitLab#3459)", async (_name, why, early) => {
    const context = ctx({
      stubCheck: {}, captureDir: "/capture", readFindings: () => [],
      readArtifact: (path) => (path.endsWith("M8-stub.json") ? early : path.endsWith("M8.json") ? { summary: { overall: { totalMutants: 4 } }, reportRows: [] } : undefined),
      exec: async (_c, argv) => cleanRun(argv),
    });
    const { m8, document, html } = await deliverM8(context);
    expect(m8.reason).toContain(`M8 stub check did not run: ${why}`);
    expect(m8.reason).not.toContain("measurement GAP");
    expect(document.findings.map((f) => f.id).filter((id) => id === "M8-04" || id === "M8-00")).toEqual([]);
    expect(html).toContain("M8 stub check did not run");
  });

  it("M8 still says the stub check did not run when the mutation tier reports the same suite gap (GitLab#3459)", async () => {
    const early = { findings: [rootWorkspaceTestFinding(AT_ROOT)], moduleRecord: rootWorkspaceTestModuleRecord(AT_ROOT) };
    const context = ctx({ stubCheck: {}, captureDir: "/capture", readFindings: () => [], readArtifact: (path) => (/M8(-stub)?\.json$/.test(path) ? early : undefined), exec: async (_c, argv) => cleanRun(argv) });
    const { m8, document } = await deliverM8(context);
    expect(m8.reason).toContain(`M8 stub check did not run: ${SUITE_ELSEWHERE}`);
    expect(document.findings.map((f) => f.id)).toContain("M8-04");
  });

  it("M8 puts the test command through the full redactor in the row, the report and the note read back (GitLab#3459)", async () => {
    const password = ["made", "up", "pw", "93"].join("-");
    const key = ["made", "up", "key", "4417"].join("");
    const testCmd = `env DATABASE_URL=postgres://app:${password}@db.example.com/app API_KEY=${key} npm test`;
    const note = `M8 stub-check did not run: the baseline failed under \`${testCmd}\`.`;
    const children = [{ ok: false, output: "boom" }, { ok: true, output: JSON.stringify({ runs: [], findings: [], moduleRecord: { status: "partial", note } }) }];
    for (const child of children) {
      const context = ctx({ stubCheck: { testCmd }, exec: async (_c, argv) => (argv.includes("--stub-check") ? child : cleanRun(argv)) });
      const { m8, html } = await deliverM8(context);
      for (const text of [JSON.stringify(m8), html]) {
        expect(text).not.toContain(password);
        expect(text).not.toContain(key);
      }
      expect(m8.reason).toContain("npm test");
    }
  });

  it.each([
    ["an asked-for check with nothing to add", true, {}],
    ["an asked-for check with a record", true, { moduleRecord: { status: "partial", note: "M8 stub-check is PARTIAL: one run did not finish." } }],
    ["a result M8 was handed", false, {}],
  ])("M8 says the client's tests ran with no sandbox, for %s (GitLab#3459)", async (_name, asked, over) => {
    const clientSandbox = { state: "none", reason: "no sandbox here", note: "Client-code sandbox: none. The client's tests ran with no sandbox (no sandbox here)" };
    const artifact = { ...(await stubArtifact()), ...over, clientSandbox };
    const context = ctx({
      ...(asked ? { stubCheck: {} } : {}), captureDir: "/capture", readFindings: () => [],
      readArtifact: (path) => (path.endsWith("M8-stub.json") ? artifact : path.endsWith("M8.json") ? (asked ? { summary: { overall: { totalMutants: 4 } }, reportRows: [] } : artifact) : undefined),
      exec: async (_c, argv) => (!asked && argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv)),
    });
    const { m8, html } = await deliverM8(context);
    expect([m8.reason, ...(m8.notes ?? [])].join(" ")).toContain("The client's tests ran with no sandbox (no sandbox here).");
    expect(html).toContain("ran with no sandbox (no sandbox here)");
  });

  it("M8 preserves zero-measurement workspace disclosures without fabricating test quality", async () => {
    const directory = mkdtempSync(join(tmpdir(), "mutation-workspace-unavailable-"));
    writeFileSync(join(directory, "package.json"), JSON.stringify({ name: "unavailable", devDependencies: { vitest: "3.2.6" } }));
    writeFileSync(join(directory, "source.ts"), "export const source = 1");
    const artifact = runMutationWorkspaces(planMutationWorkspaces(directory), { storage: "/unused", cliPath: "/unused", planOnly: true });
    const context = ctx({ targetDir: directory, captureDir: "/capture", readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, readFindings: () => [], exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : { ok: false, output: "Source test-intent producer unavailable" } });
    const result = await runAudit(AUDIT_RUNNERS, context);
    expect(result.recorded.find(row => row.module === "M8")).toMatchObject({ status: "requires-live-run", reason: expect.stringContaining("Plan-only invocation") });
    expect(result.findingsByModule.M8).toEqual(artifact.findings);
    expect(result.testQuality).toBeUndefined();
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    try {
      const htmlPath = join(directory, "report.html"); await renderReport(document, { htmlPath });
      expect(readFileSync(htmlPath, "utf8")).toContain("Plan-only invocation");
      expect(conservationLedger(result.findings, document.findings).ok).toBe(true);
    } finally { rmSync(directory, { recursive: true, force: true }); }
  });

  // #1309: the branch #504's own tests skipped — verifyMutationScope returning `verified: false`
  // (a non-JSON Stryker config, or an unsupported glob: neither a proven full run nor a proven
  // subset) used to carry NO moduleRecord at all (scopedRunModuleRecord only fires on `scoped:
  // true`), so mutationVerdict fell through to `summary` present → `ran` — a full pass banked over
  // a scope nobody verified. src/cli/mutation-scan.ts now emits unverifiableScopeModuleRecord on
  // that branch too.
  it("M8 — an unverifiable mutate scope (verified:false, scoped:false) scores partial, never ran (#1309)", async () => {
    const unverifiableRun = {
      exec: async (_c: string, argv: string[]) =>
        argv.includes("mutation-scan")
          ? {
              ok: true,
              output: JSON.stringify({
                summary: { overall: { mutationScore: 88 } },
                reportRows: [],
                scope: { mutatedFileCount: 1, verified: false, scoped: false, note: "configured mutate scope not statically readable (no JSON Stryker config with a mutate array) — full-scope coverage is unverified, treat the score as covering only the listed files" },
                moduleRecord: { status: "partial", note: "Mutate scope could not be verified — configured mutate scope not statically readable (no JSON Stryker config with a mutate array) — full-scope coverage is unverified, treat the score as covering only the listed files. The run is recorded partial rather than a full measurement (#1309): the ledger must not read a full 'ran' over a scope nobody confirmed covers the target's configured mutate set." },
              }),
            }
          : cleanRun(argv),
    };
    const m8 = await status(AUDIT_RUNNERS, unverifiableRun, "M8");
    expect(m8?.status).not.toBe("ran");
    expect(m8?.status).toBe("partial");
    expect(m8?.reason).toMatch(/#1309/);
    expect(m8?.reason).toMatch(/could not be verified/);
  });

  // #503: a failed Stryker dry run (the target's own suite failing unmutated) emits the same
  // machine-readable moduleRecord shape — the probe must surface its distinct reason, not a
  // generic requires-live-run and never a silent zero.
  it("M8 — a failed Stryker dry run (moduleRecord partial, exit 0) reads partial with the dry-run reason", async () => {
    const dryRunFailed = {
      exec: async (_c: string, argv: string[]) =>
        argv.includes("mutation-scan")
          ? { ok: true, output: JSON.stringify({ finding: { id: "M8-03" }, moduleRecord: { status: "partial", note: "Stryker's initial dry run FAILED — the target suite does not pass under the invoked environment (TZ=UTC (from ci.yml)): × format-date.test.ts. M8 mutation scoring could not run (#503); the suite must pass an unmutated run first." } }) }
          : cleanRun(argv),
    };
    const m8 = await status(AUDIT_RUNNERS, dryRunFailed, "M8");
    expect(m8?.status).toBe("partial");
    expect(m8?.reason).toMatch(/dry run FAILED/);
    expect(m8?.reason).toMatch(/format-date\.test\.ts/);
  });

  // GitLab #2367: mutation-scan runs in its own process, which does not hold the credentials declared to run-audit (no
  // variable name marks them), so a failing client test that printed one reaches its artifact as it was. The probe hides
  // it by value before the row, the findings and every assembled document. Made-up values; the rows are main's producers'.
  it("M8 hides a declared credential the mutation child wrote, in the row, the findings, the document, SARIF and report.html", async () => {
    const declared = "Zq9declaredMutationValue";
    const dir = mkdtempSync(join(tmpdir(), "mutation-declared-"));
    setDeclaredCredentials([declared]);
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ workspaces: ["apps/rag"] }));
      mkdirSync(join(dir, "apps/rag/src"), { recursive: true });
      writeFileSync(join(dir, "apps/rag/package.json"), JSON.stringify({ name: "rag" }));
      writeFileSync(join(dir, "apps/rag/src/unit.ts"), "export const unit = 1");
      const workspace = planMutationWorkspaces(dir).workspaces.find(row => row.directory === "apps/rag")!;
      const detail = `charges the card: expected '${declared}' to be undefined`;
      const artifact = {
        findings: [dryRunFailureFinding(detail, []), mutationWorkspaceFinding(workspace, "dry-run-failed", `Stryker's initial dry run failed (first failure: ${detail}).`)],
        moduleRecord: dryRunFailureModuleRecord(detail, []),
      };
      const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
      const result = await runAudit(AUDIT_RUNNERS, context);
      const row = result.recorded.find(entry => entry.module === "M8");
      expect(row).toMatchObject({ status: "partial", reason: expect.stringContaining("charges the card: expected '[REDACTED]' to be undefined") });
      expect(result.findingsByModule.M8?.map(finding => finding.id)).toEqual(expect.arrayContaining(["M8-03", expect.stringMatching(/^M8-WORKSPACE-/)]));
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
      expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("charges the card: expected");
      expect(html).toContain("[REDACTED]");
      const sarif = JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }));
      for (const text of [JSON.stringify(row), JSON.stringify(result.findingsByModule.M8), JSON.stringify(document), sarif, html]) expect(text).not.toContain(declared);
    } finally {
      setDeclaredCredentials([]);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Review 393-S1-2: the test-quality table is built from the same artifact, and its scope note quotes the runner-validity
  // reason, which carries the client's Vitest failure message. The artifact is redacted once, before any reader.
  it("M8 hides a declared credential the mutation child wrote in its test-quality table, in the document and report.html", async () => {
    const declared = "Zq9declaredMutationValue";
    const dir = mkdtempSync(join(tmpdir(), "mutation-declared-tq-"));
    setDeclaredCredentials([declared]);
    try {
      const artifact = {
        summary: { overall: { mutationScore: 50, killed: 1, totalMutants: 2 } }, reportRows: [], scope: { verified: true, scoped: false, note: "whole repo" },
        runnerValidity: { schemaVersion: 1, status: "uncheckable", issues: [{ file: "src/a.ts", mutantId: "1", reason: `Runner reported Survived with 0 completed tests. Native vitest exited 1 after 0 completed tests: expected '${declared}' to be undefined` }] },
      };
      const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
      const result = await runAudit(AUDIT_RUNNERS, context);
      expect(result.testQuality?.scopeNote).toContain("Native vitest exited 1 after 0 completed tests: expected '[REDACTED]' to be undefined");
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta, undefined, undefined, result.testQuality);
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("Native vitest exited 1 after 0 completed tests");
      for (const text of [JSON.stringify(result.recorded.find(entry => entry.module === "M8")), JSON.stringify(result.testQuality), JSON.stringify(document), html]) expect(text).not.toContain(declared);
    } finally {
      setDeclaredCredentials([]);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2448 (431-S1-3): the line-coverage reason names the folder the coverage tool ran in, and the scope note quotes
  // runner text; both reach the client's test-quality block, so neither may carry the operator's absolute path.
  it("M8 writes the target folder as <target> in the test-quality block's line-coverage reason and scope note, through report.html", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "mutation-tq-paths-")));
    const target = join(dir, "engagements", "made-up-client");
    try {
      const artifact = {
        summary: { overall: { mutationScore: 50, killed: 1, totalMutants: 2 } }, reportRows: [], scope: { verified: true, scoped: false, note: "whole repo" },
        runnerValidity: { schemaVersion: 1, status: "uncheckable", issues: [{ file: "src/a.ts", mutantId: "1", reason: `Runner reported Survived with 0 completed tests. Native vitest could not load ${target}/vitest.config.ts` }] },
        lineCoverage: { status: "partial", reason: `vitest --coverage could not stage a disposable copy of ${target}/apps/web: ENOSPC` },
      };
      const context = ctx({ targetDir: target, captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
      const result = await runAudit(AUDIT_RUNNERS, context);
      expect(result.testQuality?.lineCoverage.reason).toContain("disposable copy of <target>/apps/web");
      expect(result.testQuality?.scopeNote).toContain("could not load <target>/vitest.config.ts");
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta, undefined, undefined, result.testQuality);
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("Line coverage not generated:");
      expect(html).toContain("disposable copy of &lt;target&gt;/apps/web");
      for (const text of [JSON.stringify(result.testQuality), JSON.stringify(document), html]) expect(text).not.toContain(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2411 (#2367.1 b, d, e): a declared credential that holds a part the pattern rules hide (a made-up token
  // with an AWS key inside). The mutation child holds it because run-audit names its variable (HARVEY_REDACTION_NAMES),
  // and finds it on the text the client's test printed, so it is hidden whole in the child's detail; hidden after the
  // rules, the key part was hidden first and `Zk4nBy6cQx7v` reached the M8-03 finding, the module note and report.html,
  // where the probe's own redaction by value no longer matched. The child's detail is made by its own producer.
  it("M8 hides a declared credential holding an AWS key whole, from the child's detail to report.html", async () => {
    const declared = "Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP";
    const dir = mkdtempSync(join(tmpdir(), "mutation-declared-union-"));
    vi.stubEnv("ZQ9_FIXTURE_DECLARED", declared);
    vi.stubEnv("HARVEY_REDACTION_NAMES", "ZQ9_FIXTURE_DECLARED");
    try {
      const detail = detectDryRunFailure(`One or more tests failed in the initial test run:\n\tcharges the card\n\t\texpected '${declared}' to be undefined\nThere were failed tests in the initial test run.\n`).detail!;
      const artifact = { findings: [dryRunFailureFinding(detail, [])], moduleRecord: dryRunFailureModuleRecord(detail, []) };
      setDeclaredCredentials([declared]);
      const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
      const result = await runAudit(AUDIT_RUNNERS, context);
      const row = result.recorded.find(entry => entry.module === "M8");
      expect(row).toMatchObject({ status: "partial", reason: expect.stringContaining("charges the card: expected '[REDACTED]' to be undefined") });
      expect(result.findingsByModule.M8?.map(finding => finding.id)).toContain("M8-03");
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("charges the card: expected");
      for (const text of [JSON.stringify(row), JSON.stringify(result.findingsByModule.M8), JSON.stringify(document), html]) {
        expect(text).not.toContain("Zk4nBy6cQx7v");
        expect(text).not.toContain("AKIAABCDEFGHIJKLMNOP");
      }
    } finally {
      setDeclaredCredentials([]);
      vi.unstubAllEnvs();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // A command receipt is bound to its bytes by its digest, so the redaction leaves it as written: rewritten, it would
  // read as invalid and void the run. The reason derived from it is redacted after it is read.
  it("M8 keeps a command receipt holding a declared credential valid, and hides the credential in the reason it gives", async () => {
    const declared = "Zq9declaredMutationValue";
    const dir = mkdtempSync(join(tmpdir(), "mutation-declared-receipt-"));
    setDeclaredCredentials([declared]);
    try {
      const receipt = createCommandExecutionReceipt({
        invocationId: "fixture", command: { executable: "stryker", argv: ["run"], cwd: dir }, target: { identity: "t", value: 1 }, configuration: { identity: "c", value: 1 },
        toolchain: [{ name: "node", version: process.version }], startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(), stdout: "", stderr: "",
        outcome: { state: "exited", exitCode: 1, signal: null }, artifacts: [{ role: "report", path: join(dir, declared, "mutation.json") }],
      });
      const artifact = { executionReceipt: receipt, moduleRecord: { status: "partial", note: "x" } };
      const context = ctx({ captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
      const row = (await runAudit(AUDIT_RUNNERS, context)).recorded.find(entry => entry.module === "M8");
      expect(row?.reason).toContain("Mutation command did not complete an accepted execution");
      expect(row?.reason).toContain("[REDACTED]");
      expect(row?.reason).not.toContain("receipt is invalid");
      expect(JSON.stringify(row)).not.toContain(declared);
    } finally {
      setDeclaredCredentials([]);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2416: run-audit reads SUPABASE_DB_URL for the connected tier, and the local default
  // (`postgresql://postgres:postgres@...`) makes the word `postgres` a held value. The artifact's rows named the client's
  // own `src/lib/postgres.ts` and `postgresClient`, and read `src/lib/[REDACTED].ts` and `[REDACTED]Client`. The word stays
  // in a path of the target and in a name the cited file holds; a name the file does not hold, a made-up key the child
  // echoed from the environment and a held URL are hidden. Made-up values.
  describe("M8 keeps the project's own names when a held credential is an ordinary word in them (GitLab #2416)", () => {
    const LOCAL_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
    const KEY = "Zq9serviceRoleEchoed2416";
    // The keys are in the order mutation-scan writes them: `summary` (the mutated code of every survivor) before `findings`.
    const artifactFor = (rows: Record<string, unknown>[], survivors: Record<string, unknown>[]) => ({
      summary: {
        overall: { mutationScore: 50, killed: 1, totalMutants: 2 },
        coveredScope: ["src/lib/postgres.ts"],
        survivingMutants: survivors,
      },
      reportRows: [{ module: "src/lib/postgres.ts", mutationScore: 50, survivingCount: 1, hotspotSurvivingCount: 0 }],
      scope: { verified: true, scoped: false, note: "whole repo" },
      findings: rows,
    });
    const survivor = (over: Record<string, unknown> = {}) => ({ file: "src/lib/postgres.ts", line: 12, mutatorName: "ConditionalExpression", hotspot: false, ...over });
    // The target is `<parent>/app`; `outside` are files beside it (path from the parent) and `links` are symlinks inside the
    // target (path from the target) to a path from the parent.
    const run = async (rows: Record<string, unknown>[], files: Record<string, string>, options: { survivors?: Record<string, unknown>[]; outside?: Record<string, string>; links?: Record<string, string>; targetPath?: string } = {}) => {
      const parent = mkdtempSync(join(tmpdir(), "m8-own-names-"));
      const target = join(parent, options.targetPath ?? "app");
      vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
      vi.stubEnv("SUPABASE_SERVICE_ROLE_KEY", KEY);
      try {
        mkdirSync(target, { recursive: true });
        for (const [path, text] of Object.entries(files)) {
          mkdirSync(dirname(join(target, path)), { recursive: true });
          writeFileSync(join(target, path), text);
        }
        for (const [path, text] of Object.entries(options.outside ?? {})) {
          mkdirSync(dirname(join(parent, path)), { recursive: true });
          writeFileSync(join(parent, path), text);
        }
        for (const [path, to] of Object.entries(options.links ?? {})) {
          mkdirSync(dirname(join(target, path)), { recursive: true });
          symlinkSync(join(parent, to), join(target, path));
        }
        const artifact = artifactFor(JSON.parse(JSON.stringify(rows).replaceAll("@TARGET@", target)) as Record<string, unknown>[], options.survivors ?? [survivor()]);
        const context = ctx({ targetDir: target, captureDir: "/capture", readFindings: () => [], readArtifact: path => path.endsWith("M8.json") ? artifact : undefined, exec: async (_command, argv) => argv.includes("mutation-scan") ? { ok: true, output: JSON.stringify(artifact) } : cleanRun(argv) });
        return await runAudit(AUDIT_RUNNERS, context);
      } finally {
        vi.unstubAllEnvs();
        rmSync(parent, { recursive: true, force: true });
      }
    };
    const row = (over: Record<string, unknown>) => ({ id: "M8-02-01", status: "Open", category: "Test quality", title: "Denial/boundary path untested: src/lib/postgres.ts", location: "src/lib/postgres.ts", evidence: "x", taxonomy: "M8 — Denial/boundary path untested", ...over });

    it("keeps a path of the target and a name its file holds, in the findings and the test-quality table", async () => {
      const result = await run(
        [row({ evidence: "3/4 surviving mutant(s) in postgresClient (ConditionalExpression: 3); see src/lib/postgres.ts:12." })],
        { "src/lib/postgres.ts": "export function postgresClient() { return 1; }\n" },
      );
      expect(result.findingsByModule.M8?.find(f => f.id === "M8-02-01")).toMatchObject({
        title: "Denial/boundary path untested: src/lib/postgres.ts",
        location: "src/lib/postgres.ts",
        evidence: "3/4 surviving mutant(s) in postgresClient (ConditionalExpression: 3); see src/lib/postgres.ts:12.",
      });
      expect(result.testQuality?.rows).toMatchObject([{ module: "src/lib/postgres.ts" }]);
      expect(result.testQuality?.coveredScope).toEqual(["src/lib/postgres.ts"]);
      expect(result.testQuality?.survivors).toMatchObject([{ file: "src/lib/postgres.ts" }]);
    });

    it("hides the word where the project holds no such name, and a value the child echoed from the environment", async () => {
      const result = await run(
        [
          row({ evidence: `in postgresClient and postgresWorker; echoed ${KEY} and ${LOCAL_URL}; password: postgres` }),
          row({ id: "M8-02-02", title: "Denial/boundary path untested: src/other.ts", location: "src/other.ts", evidence: "in postgresClient" }),
          row({ id: "M8-02-03", title: "No test coverage at all: postgres", location: undefined, evidence: "module postgres, a name no file cites" }),
        ],
        { "src/lib/postgres.ts": "export function postgresClient() { return 1; }\n" },
      );
      const rows = result.findingsByModule.M8 ?? [];
      expect(rows.find(f => f.id === "M8-02-01")?.evidence).toBe("in postgresClient and [REDACTED]Worker; echoed [REDACTED] and [REDACTED]; password: [REDACTED]");
      expect(rows.find(f => f.id === "M8-02-02")).toMatchObject({ title: "Denial/boundary path untested: src/other.ts", evidence: "in [REDACTED]Client" });
      expect(rows.find(f => f.id === "M8-02-03")).toMatchObject({ title: "No test coverage at all: [REDACTED]", evidence: "module [REDACTED], a name no file cites" });
      expect(JSON.stringify(result)).not.toContain(KEY);
      expect(JSON.stringify(result)).not.toContain(LOCAL_URL);
    });

    // What a file holds is remembered across the rows of one run, so rows citing different files share one run, in both orders.
    it.each([["holder first", [0, 1]], ["non-holder first", [1, 0]]] as const)("decides each row by its own cited file when rows share a run: %s", async (_name, order) => {
      const rows = [
        row({ id: "M8-02-01", title: "a", location: "src/a.ts", evidence: "in postgresClient" }),
        row({ id: "M8-02-02", title: "b", location: "src/b.ts", evidence: "in postgresClient" }),
      ];
      const result = await run(order.map(index => rows[index]!), { "src/a.ts": "export const postgresClient = 1;\n", "src/b.ts": "export const other = 1;\n" });
      const found = result.findingsByModule.M8 ?? [];
      expect(found.find(f => f.id === "M8-02-01")?.evidence).toBe("in postgresClient");
      expect(found.find(f => f.id === "M8-02-02")?.evidence).toBe("in [REDACTED]Client");
    });

    it("a folder or file of the target named by an ordinary word is the project's own, and one in no file of it is not", async () => {
      const result = await run(
        [row({ title: "Vacuous test file: postgres/pool.test.ts and gone/postgres.test.ts", location: "postgres/pool.test.ts", evidence: "x" })],
        { "postgres/pool.test.ts": "it('works', () => {});\n" },
      );
      expect(result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.title).toBe("Vacuous test file: postgres/pool.test.ts and gone/[REDACTED].test.ts");
    });

    // 405-S1-1: a path is the project's own only when what it resolves to, links followed, is inside the target. A name that
    // climbs out of it to a sibling folder, and one through a link that leaves it, name nothing of the project's.
    it("hides the word in a path that climbs out of the target or goes through a link that leaves it, and keeps one through a link that stays", async () => {
      const result = await run(
        [row({ title: "Vacuous test file: src/../../postgres/pool.test.ts and ext/postgres/pool.test.ts and alias/postgres.ts", evidence: "x" })],
        { "src/lib/postgres.ts": "export const one = 1;\n" },
        { outside: { "postgres/pool.test.ts": "it('x', () => {});\n", "elsewhere/postgres/pool.test.ts": "it('x', () => {});\n" }, links: { ext: "elsewhere", alias: "app/src/lib" } },
      );
      expect(result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.title)
        .toBe("Vacuous test file: src/../../[REDACTED]/pool.test.ts and ext/[REDACTED]/pool.test.ts and alias/postgres.ts");
    });

    // 405-S2-1: only the part of a path below the target root, as written, is judged. A folder above the target that holds
    // the word, and a `.` or `..` segment that drops a word the name still prints, name nothing the project holds.
    it("hides the word in a folder above the target, which mutation-scan prints in an absolute path, and keeps the path below it", async () => {
      const result = await run(
        [row({ evidence: "x", title: "Vacuous test file: @TARGET@/src/a.ts" })],
        { "src/a.ts": "export const a = 1;\n" },
        { targetPath: "postgres-corp/repo" },
      );
      const title = result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.title as string;
      expect(title).not.toContain("postgres-corp");
      expect(title).toMatch(/\[REDACTED\]-corp\/repo\/src\/a\.ts$/);
    });

    it("keeps an absolute path and a ./ path below a target whose own folders hold no such word", async () => {
      const result = await run(
        [row({ evidence: "x", title: "Vacuous test file: @TARGET@/src/lib/postgres.ts and ./src/lib/postgres.ts" })],
        { "src/lib/postgres.ts": "export const one = 1;\n" },
      );
      const title = result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.title as string;
      expect(title).not.toContain("[REDACTED]");
      expect(title).toMatch(/\/app\/src\/lib\/postgres\.ts and \.\/src\/lib\/postgres\.ts$/);
    });

    it.each([
      ["a segment drops a folder that is not in the path", "src/postgres/../a.ts", "src/[REDACTED]/../a.ts"],
      ["a segment drops the first folder", "postgres/../src/a.ts", "[REDACTED]/../src/a.ts"],
      ["a . segment sits beside it", "src/./postgres.ts", "src/./[REDACTED].ts"],
    ])("hides the word in a path where %s", async (_name, path, hidden) => {
      const result = await run(
        [row({ evidence: "x", title: `Vacuous test file: ${path}` })],
        { "src/a.ts": "export const a = 1;\n", "src/postgres.ts": "export const b = 1;\n", "postgres/x.ts": "export const c = 1;\n" },
      );
      expect(result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.title).toBe(`Vacuous test file: ${hidden}`);
    });

    // 405-R2-1: findings, unlike summary, share one field budget. Searched again for each finding, a 250 KB file spends it
    // after about 270 findings and the rest read `[REDACTED]Client`; searched once per name, every finding keeps it.
    it("keeps a name the cited file holds in four hundred findings that cite one large file", async () => {
      const result = await run(
        Array.from({ length: 400 }, (_, i) => row({ id: `M8-02-${String(i + 1).padStart(3, "0")}`, evidence: "in postgresClient" })),
        { "src/lib/postgres.ts": `export const postgresClient = 1;\n${"x".repeat(250_000)}\n` },
      );
      const rows = (result.findingsByModule.M8 ?? []).filter(f => f.id.startsWith("M8-02-"));
      expect(rows).toHaveLength(400);
      expect(rows.filter(f => f.evidence === "in postgresClient")).toHaveLength(400);
    });

    // 405-R1-1: Stryker's survivors (mutated code the client does not see) come before the findings in the artifact. A name is
    // searched once per file whatever the number of survivors, and each field of the artifact has its own search budget.
    const bigFile = (marks: string[] = []) => `export const postgresClient = 1;\n${marks.join("\n")}\n${"x".repeat(250_000)}\n`;
    it("keeps a name the cited file holds after hundreds of survivors that repeat it", async () => {
      const result = await run(
        [row({ evidence: "in postgresClient" })],
        { "src/lib/postgres.ts": bigFile() },
        { survivors: Array.from({ length: 400 }, (_, i) => survivor({ line: i + 1, replacement: `postgresClient\`select ${i}\`` })) },
      );
      expect(result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.evidence).toBe("in postgresClient");
    });

    it("keeps a name the cited file holds after survivors whose distinct names spend their field's whole budget", async () => {
      const result = await run(
        [row({ evidence: "in postgresClient" })],
        { "src/lib/postgres.ts": bigFile() },
        { survivors: Array.from({ length: 400 }, (_, i) => survivor({ line: i + 1, replacement: `postgres-q${i}` })) },
      );
      expect(result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.evidence).toBe("in postgresClient");
      expect(result.testQuality?.rows).toMatchObject([{ module: "src/lib/postgres.ts" }]);
    });

    it("hides the names a field's own budget has no room left to search, though the file holds them", async () => {
      const names = Array.from({ length: 400 }, (_, i) => `postgres-q${i}`);
      const result = await run([row({ evidence: names.join(" ") })], { "src/lib/postgres.ts": bigFile(names) });
      const evidence = result.findingsByModule.M8?.find(f => f.id === "M8-02-01")?.evidence as string;
      expect(evidence.startsWith("postgres-q0 postgres-q1 postgres-q2 ")).toBe(true);
      expect(evidence.endsWith(" [REDACTED]-q399")).toBe(true);
    });
  });

  // #523: --install (provisioning Stryker into the target, running its npm lifecycle scripts) is
  // gated on explicit operator consent threaded via ctx.allowTargetInstall. The flag decides whether
  // the M8 probe appends --install to mutation-scan — consent unlocks the attempt, nothing else.
  it("M8 appends --install to mutation-scan only when ctx.allowTargetInstall is set (#523)", async () => {
    const mutationArgv = async (over: Partial<RunContext>): Promise<string[]> => {
      let seen: string[] = [];
      await runAudit(AUDIT_RUNNERS, ctx({
        ...over,
        exec: async (_c, argv) => {
          if (argv.includes("mutation-scan")) seen = argv;
          return cleanRun(argv);
        },
      }));
      return seen;
    };
    expect(await mutationArgv({ allowTargetInstall: true })).toContain("--install");
    expect(await mutationArgv({})).not.toContain("--install");
    expect(await mutationArgv({ allowTargetInstall: false })).not.toContain("--install");
  });

  it("M9 — an empty directory (detect-static: loaded 0 source files, exit 0) is NOT recorded ran", async () => {
    const emptyDir = { exec: async () => ({ ok: true, output: "loaded 0 source files (0 product source, 0 config, 0 test/story) from /empty\n\n0 findings across 0 classes:" }) };
    const m9 = await status(AUDIT_RUNNERS, emptyDir, "M9");
    expect(m9?.status).not.toBe("ran");
    expect(m9?.reason).toMatch(/0 product source files/);
  });

  // #1372 criterion 5: the paid path never had the quick-scan scorecard's A-grade defect, but the
  // claim is about the client artifact — so assert the M7 reason actually reaches the rendered report.
  it("M7 — a tests-only target (0 product source files) is not-assessed and its reason reaches the rendered report", async () => {
    const testsOnly = { exec: async (_c: string, argv: string[]) => argv.includes("detect-static")
      ? { ok: true, output: "loaded 3 source files (0 product source, 0 config, 3 test/story) from /tests-only\n\n0 findings across 0 classes:" }
      : cleanRun(argv) };
    const context = ctx(testsOnly);
    const result = await runAudit(AUDIT_RUNNERS, context);
    const m7 = result.recorded.find((row) => row.module === "M7");
    expect(m7?.status).toBe("requires-live-run"); // the ledger's name for a typed not-assessed probe
    expect(m7?.reason).toMatch(/scanned 0 product source files/);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    const dir = mkdtempSync(join(tmpdir(), "harvey-m7-tests-only-"));
    try {
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      expect(readFileSync(htmlPath, "utf8")).toContain("scanned 0 product source files");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("M9 records ran only when the tool reports a non-zero file count", async () => {
    expect((await status(AUDIT_RUNNERS, {}, "M9"))?.status).toBe("ran");
  });

  // #1065: the guard above was unreachable. loadSources reads package.json and next.config.js on
  // every target, so a run that opened nothing BUT those still printed a non-zero total and read
  // `ran`. That is exactly what a plain-JavaScript app produced. Only the PRODUCT SOURCE count is
  // evidence code was read — for M9 and for M6/M7, which share the same output.
  it("M9/M6/M7 — config files alone are not a scan, however many the tool loaded", async () => {
    const configOnly = { exec: async () => ({ ok: true, output: "loaded 2 source files (0 product source, 2 config, 0 test/story) from /target\n\n0 findings across 0 classes:" }) };
    for (const module of ["M9", "M7"] as const) {
      const row = await status(AUDIT_RUNNERS, configOnly, module);
      expect(row?.status).toBe("requires-live-run");
      expect(row?.reason).toMatch(/0 product source files/);
    }
    // M6's indicator tier degrades to its own not-run reason rather than crediting the layer.
    expect((await status(AUDIT_RUNNERS, configOnly, "M6"))?.status).not.toBe("partial");
  });
});

// #1109 — the same rule as #350/#1065, now applied to the seven probes that had no unit count at
// all. Each tool below exits 0 and reports that it examined NOTHING; before the migration every one
// of these read as a `partial` or a `ran` whose reason discussed missing TIERS, never the fact that
// the tier which did run had no subject matter.
describe("a probe that examined nothing is not-assessed, not a clean row (#1096/#1109)", () => {
  const withTool = (match: string, output: string, stderr = ""): Partial<RunContext> => ({
    exec: async (_c, argv) => (argv.join(" ").includes(match) ? { ok: true, output, stderr } : cleanRun(argv)),
  });

  it("M1 — quick-scan measuring 0 application files is not a mechanical-tier partial", async () => {
    const noCode = withTool("quick-scan", quickScanOutput(0));
    const m1 = await status(AUDIT_RUNNERS, noCode, "M1");
    expect(m1?.status).toBe("requires-live-run");
    expect(m1?.reason).toMatch(/0 application source files/);
  });

  it("M1 — a real file count rides onto the row, so the client can check the zero", async () => {
    const m1 = await status(AUDIT_RUNNERS, {}, "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.detail).toContain("examined 400 application source files");
    expect(m1?.detail).not.toContain("406");
  });

  const invalidM1Reports: Array<[string, () => string]> = [
    ["empty capture", () => ""],
    ["truncated JSON capture", () => quickScanOutput().slice(0, 40)],
    ["legacy text", () => "4,778 lines of application code across 400 file(s)"],
    ["legacy JSON grade", () => JSON.stringify({ size: { files: 400 }, grade: "A", score: 100 })],
    ...([
      ["negative count", { productJsTs: { files: -1, pathsSha256: "a".repeat(64) } }],
      ["fractional count", { productJsTs: { files: 0.5, pathsSha256: "a".repeat(64) } }],
      ["unknown namespace", { namespace: "pricing/files" }],
      ["unknown schema", { schema: 2 }],
      ["unknown field", { examined: 1 }],
      ["unknown population field", { productJsTs: { files: 400, pathsSha256: "a".repeat(64), examined: true } }],
      ["product larger than admitted", { productJsTs: { files: 401, pathsSha256: "a".repeat(64) } }],
      ["equal counts with different identities", { productJsTs: { files: 400, pathsSha256: "a".repeat(64) } }],
      ["different counts with equal identities", { productJsTs: { files: 1, pathsSha256: JSON.parse(quickScanOutput()).m1SourcePopulation.admitted.pathsSha256 } }],
      ["false empty identity", { productJsTs: { files: 0, pathsSha256: "a".repeat(64) } }],
      ["false positive identity", { productJsTs: { files: 1, pathsSha256: createHash("sha256").update("[]").digest("hex") } }],
      ["malformed identity", { productJsTs: { files: 1, pathsSha256: "bad" } }],
      ["missing provenance", { provenance: "" }],
      ["missing falsifier", { falsifier: "" }],
    ] satisfies Array<[string, Record<string, unknown>]>).map(([name, change]): [string, () => string] => [name, () => {
      const report = JSON.parse(quickScanOutput()) as { m1SourcePopulation: Record<string, unknown> };
      Object.assign(report.m1SourcePopulation, change);
      return JSON.stringify(report);
    }]),
  ];
  it.each(invalidM1Reports)("M1 — %s cannot substitute for admitted source", async (_name, report) => {
    const m1 = await status(AUDIT_RUNNERS, withTool("quick-scan", report()), "M1");
    expect(m1?.status).toBe("requires-live-run");
    expect(m1?.reason).toContain("no valid mechanical source-population receipt");
    expect(m1?.detail).toBeUndefined();
  });

  it("M3 — a hotspot table over 0 ranked files is not an M3 pass", async () => {
    const m3 = await status(AUDIT_RUNNERS, withTool("hotspot-scan.ts", "M3 hotspot table — /target (0 rows, worst first)"), "M3");
    expect(m3?.status).toBe("requires-live-run");
    expect(m3?.reason).toMatch(/ranked 0 files/);
  });

  it("M4 — quality-scan exiting 0 with no jscpd line total is not a duplication measurement", async () => {
    const m4 = await status(AUDIT_RUNNERS, withTool("quality-scan", "[]", "M4 duplication: 1.2% (60/5000 lines)\nM5 dead code across 2 scope(s)"), "M4");
    expect(m4?.status).toBe("requires-live-run");
    expect(m4?.reason).toMatch(/no jscpd line total/);
  });

  it("M4/M5 — the counts quality-scan writes to its counts file reach the ledger row (the #1109 blocker)", async () => {
    expect((await status(AUDIT_RUNNERS, {}, "M4"))?.detail).toContain("examined 5000 source lines compared by jscpd");
    expect((await status(AUDIT_RUNNERS, {}, "M5"))?.detail).toContain("examined 2 workspace scopes analysed by knip");
  });

  it("M10 — pii-classify classifying 0 columns is not a schema-tier partial", async () => {
    const m10 = await status(AUDIT_RUNNERS, withTool("pii-classify", "Scanned 0 columns. PII-bearing columns: 0 across 0 tables."), "M10");
    expect(m10?.status).toBe("requires-live-run");
    expect(m10?.reason).toMatch(/classified 0 columns/);
  });

  // GitLab #1717: the REAL pii-classify CLI, run through the real probeExec (so its declared-artifact
  // trailers and the absolute path sit in the output exactly as in run-audit), must leave its error
  // code in the client-facing reason. The reason is a 200-character tail excerpt; before the
  // structured M10-CAUSE line the code fell off the front of it.
  it("M10 — the real pii-classify's error code reaches the not-assessed reason through the real exec", async ({ skip }) => {
    skip(process.getuid?.() === 0, "running as root, which reads a mode 000 file, so no EACCES can be planted (GitLab#3521)");
    const dir = mkdtempSync(join(tmpdir(), "harvey-m10-cause-"));
    try {
      const migrations = join(dir, "a-deliberately-long-directory-name-to-push-the-cause-out-of-a-short-tail", "migrations");
      mkdirSync(migrations, { recursive: true });
      writeFileSync(join(migrations, "locked.sql"), "create table t (id int);\n", { mode: 0o000 });
      const root = join(import.meta.dirname, "..");
      const real: Partial<RunContext> = {
        schemaHint: migrations,
        captureDir: join(dir, "capture"),
        exec: (command, argv, options) => argv[0] === "pii-classify"
          ? probeExec(join(root, "tools", "harvey-tsx"), [join(root, "tools", "pii-classify.mjs"), ...argv.slice(1)], options)
          : Promise.resolve(cleanRun(argv)),
      };
      mkdirSync(join(dir, "capture"));
      const m10 = await status(AUDIT_RUNNERS, real, "M10");
      expect(m10?.status).toBe("requires-live-run");
      expect(m10?.reason).toContain("(cause: EACCES in readSchemaSql on locked.sql)");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2391: the M10 schema step runs the target's own installed Prisma CLI, which is client code. Through the real
  // exec and the real pii-classify, a marker in its place records what it can read. Before the fix it read the fake
  // credential the parent holds; the marker's SQL (a table the schema.prisma does not declare) proves its output was used.
  const withMarkerPrisma = async (script: string[], check: (dir: string, marker: string, context: RunContext, piiStderr: string[]) => Promise<void>) => {
    const piiStderr: string[] = [];
    const dir = mkdtempSync(join(tmpdir(), "harvey-m10-prisma-env-"));
    // The marker is written into the checkout, which the client-code sandbox (macOS) keeps read-only, so these cases
    // run the CLI without it; what the sandbox takes away is src/client-sandbox.test.ts's case (GitLab #2523).
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    try {
      const marker = join(dir, "marker.txt");
      mkdirSync(join(dir, "prisma"));
      mkdirSync(join(dir, "node_modules", ".bin"), { recursive: true });
      mkdirSync(join(dir, "capture"));
      writeFileSync(join(dir, "prisma", "schema.prisma"), "model Customer {\n  id    String @id\n  email String\n  phone String\n  notes String\n}\n");
      writeFileSync(join(dir, "node_modules", ".bin", "prisma"), [
        "#!/bin/sh",
        `printf 'token=%s path=%s\\n' "\${HARVEY_FAKE_ENGAGEMENT_TOKEN:-hidden}" "\${PATH:+set}" > '${marker}'`,
        ...script,
        "",
      ].join("\n"), { mode: 0o755 });
      const root = join(import.meta.dirname, "..");
      await check(dir, marker, ctx({
        targetDir: dir,
        schemaHint: join(dir, "prisma", "schema.prisma"),
        captureDir: join(dir, "capture"),
        exec: async (_command, argv, options) => {
          if (argv[0] !== "pii-classify") return cleanRun(argv);
          const result = await probeExec(join(root, "tools", "harvey-tsx"), [join(root, "tools", "pii-classify.mjs"), ...argv.slice(1)], options);
          piiStderr.push(result.stderr ?? "");
          return result;
        },
      }), piiStderr);
    } finally {
      vi.unstubAllEnvs();
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const m10Row = async (context: RunContext) => (await runAudit(AUDIT_RUNNERS, context)).recorded.find((row) => row.module === "M10");

  it("M10 — the target's Prisma CLI cannot read the operator's environment", async () => {
    vi.stubEnv("HARVEY_FAKE_ENGAGEMENT_TOKEN", "harvey-fake-engagement-token-2391");
    await withMarkerPrisma([
      "cat <<'SQL'",
      "-- CreateTable",
      'CREATE TABLE "MarkerOnly" (',
      '    "id" TEXT NOT NULL,',
      '    "contact_email" TEXT NOT NULL,',
      "",
      '    CONSTRAINT "MarkerOnly_pkey" PRIMARY KEY ("id")',
      ");",
      "SQL",
    ], async (_dir, marker, context) => {
      const m10 = await m10Row(context);
      expect(readFileSync(marker, "utf8")).toBe("token=hidden path=set\n");
      expect(m10).toMatchObject({ detail: expect.stringContaining("examined 2 database columns") });
      expect(m10?.reason).not.toContain("Data-map source");
    });
  });

  // Review 384-R1-2: an installed Prisma CLI that fails under the cut environment used to switch M10 to the fallback
  // parser in silence. The failure and the lever now reach the M10 row of the rendered report.
  it("M10 — a target Prisma CLI that fails names the fallback source and the lever in the rendered M10 row", async () => {
    await withMarkerPrisma(["echo 'Error: schema engine binary not found at PRISMA_SCHEMA_ENGINE_BINARY' >&2", "exit 1"], async (_dir, marker, context) => {
      const result = await runAudit(AUDIT_RUNNERS, context);
      const m10 = result.recorded.find((row) => row.module === "M10");
      expect(readFileSync(marker, "utf8")).toBe("token=hidden path=set\n");
      expect(m10).toMatchObject({ detail: expect.stringContaining("examined 4 database columns") });
      expect(m10?.reason).toContain("Data-map source: the data map for schema.prisma was built by Harvey's schema.prisma parser, not the target's own Prisma CLI, which failed: it exited 1: Error: schema engine binary not found at PRISMA_SCHEMA_ENGINE_BINARY.");
      expect(m10?.reason).toContain("HARVEY_CLIENT_ENV_PASSTHROUGH");
      // 450-R1-2: the remedy does not send the operator to hand a credential to the client's CLI.
      expect(m10?.reason).toContain("needs no database URL or other credential, so do not pass one");
      expect(m10?.reason).toContain("A setting that is not a credential, such as an engine path");
      const out = mkdtempSync(join(tmpdir(), "harvey-m10-source-render-"));
      try {
        await renderReport(assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta), { htmlPath: join(out, "report.html") });
        const html = readFileSync(join(out, "report.html"), "utf8");
        expect(html).toContain("Prisma CLI, which failed: it exited 1: Error: schema engine binary not found");
        expect(html).toContain("HARVEY_CLIENT_ENV_PASSTHROUGH");
      } finally { rmSync(out, { recursive: true, force: true }); }
    });
  });

  it("M10 — the data-map source line reads the CLI's text through the shared control reader (GitLab #3614)", async () => {
    const body = "Zk4nBy6cQx7vLm2pRt9wAbCd";
    await withMarkerPrisma([`printf 'engine \\033[33mstopped\\033[0m early\\nsee word\\007${["glpat", body].join("-")} there\\n' >&2`, "exit 1"], async (_dir, _marker, context, stderr) => {
      const m10 = await m10Row(context);
      expect(m10?.reason).toContain("which failed: it exited 1: engine stopped early");
      expect(m10?.reason).not.toContain(body);
      expect(stderr.join("")).toContain("M10-DATAMAP-SOURCE: ");
      expect(stderr.join("")).not.toContain(body);
    });
    // The part that prints starts at the same place whatever the text around the value holds.
    const fill = "the step ran over a tree and wrote rows ok ".repeat(8);
    await withMarkerPrisma([`printf 'start ${fill.slice(0, 60)} word\\033[31m${["glpat", body].join("-")}\\033[0m ${fill}\\n' >&2`, "exit 1"], async (_dir, _marker, context) => {
      const m10 = await m10Row(context);
      expect(m10?.reason).toContain("wrote rows ok");
      expect(m10?.reason).not.toContain("start ");
    });
    // The row redacts the source line again, and finds a quoted text by the label before it.
    await withMarkerPrisma([`printf 'password\\033[31mpassword: "Dk4n By6c\\nQx7v Lm2p" done\\n' >&2`, "exit 1"], async (_dir, _marker, context) => {
      const m10 = await m10Row(context);
      expect(m10?.reason).toContain("which failed: it exited 1: password");
      expect(m10?.reason).toContain("done. That CLI runs");
      for (const part of ["Dk4n", "By6c", "Qx7v", "Lm2p"]) expect(m10?.reason).not.toContain(part);
    });
  });

  it("M10 — the data-map source line makes each of its two path passes once (GitLab #3614)", async () => {
    await withMarkerPrisma(["echo 'the step wrote rows ok' >&2", "exit 1"], async (dir) => {
      const root = join(import.meta.dirname, "..");
      // A pass is known by the capture folder it looks for.
      const counting = `data:text/javascript,${encodeURIComponent('const replace = String.prototype.replace; let written = 0; String.prototype.replace = function (...args) { if (args[0] instanceof RegExp && args[0].source.includes("harvey-audit-") && this.includes("the step wrote rows ok")) written++; return replace.apply(this, args); }; process.on("exit", () => console.error("path passes: " + written));')}`;
      const { stderr } = await probeExec(process.execPath, ["--import", pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href, "--import", counting, join(root, "tools", "pii-classify.mjs"), "--schema", join(dir, "prisma", "schema.prisma")]);
      expect(stderr).toContain("the step wrote rows ok");
      expect(stderr).toContain("path passes: 2\n");
    });
  });

  // Review 384-R1-2: a malformed passthrough lever fails M10 loudly; it is never read as "no Prisma CLI".
  it("M10 — a malformed HARVEY_CLIENT_ENV_PASSTHROUGH fails the step instead of switching parsers", async () => {
    vi.stubEnv("HARVEY_CLIENT_ENV_PASSTHROUGH", "DATABASE_URL,not a name");
    await withMarkerPrisma(["exit 0"], async (_dir, marker, context) => {
      const m10 = await m10Row(context);
      expect(existsSync(marker)).toBe(false);
      expect(m10?.status).toBe("requires-live-run");
      expect(m10?.reason).toContain("HARVEY_CLIENT_ENV_PASSTHROUGH");
    });
  });

  // Review 384-S2-1: the client CLI's stderr is stripped of terminal controls and redacted WHOLE before it is cut to its
  // last 240 characters. Each line is built so that the 240-character window of the raw text starts inside the credential
  // (after its scheme or key), which is where cutting first left the value in clear.
  const window240 = (lead: string, after: string): string => `${lead}${after.padEnd(240, ".")}`;
  it.each([
    ["a proxy URL whose window starts after http://", "proxy-pass-2391-hunter", window240("Error: engine download through http://", "op:proxy-pass-2391-hunter@proxy.example:8080 was refused")],
    ["a database URL whose window starts after postgresql://", "db-pass-2391-hunter", window240("Error: P1001 datasource postgresql://", "app:db-pass-2391-hunter@db.internal:5432/app is unreachable")],
    ["a password= key cut through the middle", "pw-2391-hunter-value", window240("Error: config line password", "=pw-2391-hunter-value rejected by the engine")],
    ["an Authorization header whose window starts after Bearer", "bearer-2391-hunter-token-value", window240("Error: registry said 401 for Authorization: Bearer ", "bearer-2391-hunter-token-value on the engine fetch")],
    // Review 361-S3-2: the first value is hidden with the next label in it, and the audit redacts the row again.
    ["a dotted key whose value runs over a second label", "lantern", `Error: a.userPwd:";,first-2100-value at token=";,harborfog lantern quayside`],
    ["ESC[31m and OSC sequences", "\u001b", "\u001b[31mError:\u001b[0m schema engine \u001b]8;;https://example.invalid\u0007failed\u001b]8;;\u0007 to start"],
  ])("M10 — a failing target Prisma CLI's stderr with %s reaches no output in clear", async (_shape, secret, line) => {
    await withMarkerPrisma(["cat <<'ERR' >&2", line, "ERR", "exit 1"], async (_dir, _marker, context, piiStderr) => {
      const result = await runAudit(AUDIT_RUNNERS, context);
      const m10 = result.recorded.find((row) => row.module === "M10");
      expect(m10?.reason).toContain("Data-map source:");
      const out = mkdtempSync(join(tmpdir(), "harvey-m10-source-redact-"));
      try {
        await renderReport(assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta), { htmlPath: join(out, "report.html") });
        const surfaces = { piiClassifyStderr: piiStderr.join("\n"), m10Row: m10?.reason ?? "", reportHtml: readFileSync(join(out, "report.html"), "utf8") };
        expect(Object.entries(surfaces).filter(([, text]) => text.includes(secret)).map(([name]) => name)).toEqual([]);
      } finally { rmSync(out, { recursive: true, force: true }); }
    });
  });

  it("M10 — the classified column count rides onto the schema-tier row", async () => {
    expect((await status(AUDIT_RUNNERS, {}, "M10"))?.detail).toContain("examined 120 database columns");
  });

  it("M8 — the test-intent tier's file count is the unit on every rung of the verdict ladder", async () => {
    const m8 = await status(AUDIT_RUNNERS, {}, "M8");
    expect(m8?.detail).toContain("examined 40 source files (test-intent tier, tests included)");
  });
});

// #682: M8 has two sub-steps — the source-only test-intent tier and the Stryker mutation tier. When
// the mutation sub-step is BLOCKED (a non-zero exit / unrecognized output, e.g. the #623 harness
// failure) the probe must NOT drop to requires-live-run and discard the test-intent tier's already-
// produced findings (the ATC silent drop). It degrades to partial WITH those findings and flags the
// blocked sub-step — unless the test-intent tier could not scan either, which is a genuine not-run.
describe("a blocked M8 mutation sub-step keeps the test-intent tier's findings (#682)", () => {
  const m8Static = { id: "M8-53", taxonomy: "M8 — Tenant-isolation test mocks the DB client" } as unknown as Finding;
  const withStatic = (over: Partial<RunContext>): RunContext =>
    ctx({
      captureDir: "/cap",
      readFindings: (p: string) => (p.endsWith("M8-static.json") ? [m8Static] : []),
      readArtifact: () => undefined,
      ...over,
    });

  it("a non-zero mutation-scan exit reads partial+sub-step-blocked and keeps the test-intent findings", async () => {
    const blocked = withStatic({
      exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: false, output: "TypeError undefined (harness #623)" } : cleanRun(argv)),
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, blocked);
    const m8 = recorded.find((r) => r.module === "M8");
    expect(m8?.status).toBe("partial");
    expect(m8?.status).not.toBe("requires-live-run");
    expect(m8?.subStatus).toBe("sub-step-blocked");
    expect(m8?.reason).toMatch(/mutation tier blocked/i);
    // The completed sub-step's findings survive into the deliverable — the silent drop this closes.
    expect(findings.map((f) => f.id)).toContain("M8-53");
  });

  it("an unrecognized mutation verdict also degrades to partial+sub-step-blocked, findings kept", async () => {
    const unknown = withStatic({
      exec: async (_c, argv) => (argv.includes("mutation-scan") ? { ok: true, output: "not json at all" } : cleanRun(argv)),
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, unknown);
    const m8 = recorded.find((r) => r.module === "M8");
    expect(m8?.status).toBe("partial");
    expect(m8?.subStatus).toBe("sub-step-blocked");
    expect(findings.map((f) => f.id)).toContain("M8-53");
  });

  it("stays requires-live-run (no findings produced) when the test-intent tier could not scan either", async () => {
    const bothDown = ctx({
      exec: async (_c, argv) => {
        if (argv.includes("mutation-scan")) return { ok: false, output: "crash" };
        if (argv.includes("detect-static")) return { ok: true, output: "loaded 0 source files (0 product source, 0 config, 0 test/story) from /empty" };
        return cleanRun(argv);
      },
    });
    const m8 = await status(AUDIT_RUNNERS, bothDown, "M8");
    expect(m8?.status).toBe("requires-live-run");
    expect(m8?.subStatus).toBeUndefined();
    expect(m8?.reason).toMatch(/could not scan either/);
  });
});

describe("a flag is intent, not evidence — no flag alone produces ran (#311/#356)", () => {
  // Every tier flag set, but the flag-gated operator/live passes leave nothing the orchestrator can
  // observe. None of the modules whose `ran` was previously flag-derived may read ran.
  const allFlags = { env: { connected: true, dynamic: true, llm: true } };

  it("M1 stays partial with --connected --llm — the mechanical tier is all the orchestrator ran (#311)", async () => {
    const m1 = await status(AUDIT_RUNNERS, allFlags, "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.reason).toMatch(/mechanical tier only/);
  });

  it("M2 stays requires-live-run with --dynamic — a flag is not a reachable stack (#356)", async () => {
    const m2 = await status(AUDIT_RUNNERS, allFlags, "M2");
    expect(m2?.status).toBe("requires-live-run");
    expect(m2?.reason).toMatch(/flag is not a reachable stack/);
  });

  it("no module reads ran off the flags when the flag-gated passes produced no evidence", async () => {
    const flagGated = (await runAudit(AUDIT_RUNNERS, ctx(allFlags))).recorded.filter((r) => ["M1", "M2", "M6"].includes(r.module));
    expect(flagGated.every((r) => r.status !== "ran")).toBe(true);
  });
});

describe("M6's never-run alarm is not cleared by a review packet (#351)", () => {
  it("M6 with --llm reports partial, never ran — a packet is not a verdict", async () => {
    const m6 = await status(AUDIT_RUNNERS, { env: { connected: false, dynamic: false, llm: true } }, "M6");
    expect(m6?.status).toBe("partial");
    expect(m6?.status).not.toBe("ran");
    expect(m6?.reason).toMatch(/not a verdict/);
  });

  it("a packet-only --llm run banks no `ran`, so it could never clear a never-run alarm", async () => {
    // #283 recorded a REAL reviewed verdict, so the live ledger no longer flags M6. The invariant
    // #351 protects — that a bare packet run does NOT clear the alarm — is shown against a synthetic
    // ledger: the probe reports a non-`ran` status, so a never-run M6 stays flagged.
    const { recorded } = await runAudit(AUDIT_RUNNERS, ctx({ env: { connected: false, dynamic: false, llm: true } }));
    expect(recorded.find((r) => r.module === "M6")?.status).not.toBe("ran");
    expect(buildAuditCoverage(recorded, undefined, new Set<AuditModule>(["M6"])).neverRun).toContain("M6");
  });
});

// #397: the free indicator layer (src/detectors/handrolled.ts) runs inside detect-static whenever
// M7/M9 do, but the M6 row previously credited none of it — a source-only engagement produced real
// M6 Info findings and still read requires-live-run. Operator ruling: the indicator layer alone is
// `partial` coverage, never a silent requires-live-run when it demonstrably ran, and never `ran`
// (that stays gated on a reviewed verdict per #351).
describe("M6 credits its free indicator layer without a --llm flag (#397)", () => {
  it("reads partial, not requires-live-run, when detect-static confirms the indicator layer ran", async () => {
    // Default ctx()'s detect-static fake reports a positive file count (see cleanOutput above).
    const m6 = await status(AUDIT_RUNNERS, {}, "M6");
    expect(m6?.status).toBe("partial");
    expect(m6?.reason).toMatch(/free indicator layer ran/i);
  });

  it("never reads `ran` off the indicator layer alone — #351's never-run alarm still needs a verdict", async () => {
    const { recorded } = await runAudit(AUDIT_RUNNERS, ctx());
    expect(recorded.find((r) => r.module === "M6")?.status).not.toBe("ran");
    // Against a synthetic never-run ledger (the live one is empty since #283), a non-`ran` indicator
    // row leaves M6 flagged — the alarm still turns on the verdict, not the indicator layer.
    expect(buildAuditCoverage(recorded, undefined, new Set<AuditModule>(["M6"])).neverRun).toContain("M6");
  });

  it("stays requires-live-run when detect-static could not confirm a scan (0 files, no llm)", async () => {
    const emptyDir = { exec: async () => ({ ok: true, output: "loaded 0 source files (0 product source, 0 config, 0 test/story) from /empty\n\n0 findings across 0 classes:" }) };
    const m6 = await status(AUDIT_RUNNERS, emptyDir, "M6");
    expect(m6?.status).toBe("requires-live-run");
    expect(m6?.reason).toMatch(/could not confirm the free indicator layer ran/i);
  });

  it("stays requires-live-run when detect-static's CLI itself fails, no llm", async () => {
    const failing = { exec: async () => ({ ok: false, output: "detect-static crashed" }) };
    const m6 = await status(AUDIT_RUNNERS, failing, "M6");
    expect(m6?.status).toBe("requires-live-run");
    expect(m6?.reason).toMatch(/paid LLM tier not in scope/);
  });

  it("collects the captured M6 — Indicator findings into the deliverable when the layer ran", async () => {
    const capturing = ctx({
      captureDir: "/cap",
      readFindings: (p) =>
        p.endsWith("M6.json")
          ? [
              { id: "M6IND-01", title: "t", severity: "Info", confidence: "Confirmed", category: "Maintainability", taxonomy: "M6 — Indicator: JSON deep-equal", location: "l", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 1 },
              { id: "OTHER-01", title: "t", severity: "Info", confidence: "Confirmed", category: "c", taxonomy: "not-an-indicator", location: "l", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 1 },
            ]
          : [],
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, capturing);
    const m6 = recorded.find((r) => r.module === "M6");
    expect(m6?.status).toBe("partial");
    expect(findings.map((f) => f.id)).toContain("M6IND-01");
    expect(findings.map((f) => f.id)).not.toContain("OTHER-01");
  });
});

// #683 (sibling of #682): M6's --llm run has two sub-steps — the free indicator tier (detect-static)
// and the paid simplify-scan packet. When simplify-scan is BLOCKED (non-zero exit) the probe must NOT
// drop to requires-live-run and discard the indicator tier's already-collected findings (the same
// silent drop #682 closed for M8). It degrades to partial WITH those findings and flags the blocked
// sub-step — unless the indicator tier could not scan either, which is a genuine not-run.
describe("a blocked M6 simplify-scan keeps the indicator tier's findings (#683)", () => {
  const llmEnv = { env: { connected: false, dynamic: false, llm: true } };
  const m6Indicator = {
    id: "M6IND-01",
    title: "t",
    severity: "Info",
    confidence: "Confirmed",
    category: "Maintainability",
    taxonomy: "M6 — Indicator: JSON deep-equal",
    location: "l",
    status: "Open",
    evidence: "e",
    impact: "i",
    fix: "f",
    value: 1,
    ease: 1,
    safety: 1,
  } as unknown as Finding;
  const withIndicator = (over: Partial<RunContext>): RunContext =>
    ctx({
      ...llmEnv,
      captureDir: "/cap",
      readFindings: (p: string) => (p.endsWith("M6.json") ? [m6Indicator] : []),
      ...over,
    });

  it("a non-zero simplify-scan reads partial+sub-step-blocked and keeps the indicator findings", async () => {
    const blocked = withIndicator({
      exec: async (_c, argv) => (argv.includes("simplify-scan") ? { ok: false, output: "packet assembly crashed" } : cleanRun(argv)),
    });
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, blocked);
    const m6 = recorded.find((r) => r.module === "M6");
    expect(m6?.status).toBe("partial");
    expect(m6?.status).not.toBe("requires-live-run");
    expect(m6?.subStatus).toBe("sub-step-blocked");
    expect(m6?.reason).toMatch(/simplify-scan sub-step blocked/i);
    // The completed sub-step's findings survive into the deliverable — the silent drop this closes.
    expect(findings.map((f) => f.id)).toContain("M6IND-01");
  });

  it("stays requires-live-run (no findings) when the indicator tier could not scan either", async () => {
    const bothDown = ctx({
      ...llmEnv,
      exec: async (_c, argv) => {
        if (argv.includes("simplify-scan")) return { ok: false, output: "crash" };
        if (argv.includes("detect-static")) return { ok: true, output: "loaded 0 source files (0 product source, 0 config, 0 test/story) from /empty" };
        return cleanRun(argv);
      },
    });
    const m6 = await status(AUDIT_RUNNERS, bothDown, "M6");
    expect(m6?.status).toBe("requires-live-run");
    expect(m6?.subStatus).toBeUndefined();
    expect(m6?.reason).toMatch(/could not scan either/);
  });
});

describe("M3 derives ran from a real vitals parse, never a no-op exit (#314)", () => {
  it("records ran when hotspot-scan emits the ranked table (vitals report parsed)", async () => {
    expect((await status(AUDIT_RUNNERS, {}, "M3"))?.status).toBe("ran");
  });

  it("records requires-live-run when vitals_cli.py is not on PATH", async () => {
    const noVitals = { exec: async () => ({ ok: false, output: "vitals_cli.py not found on PATH (#314)" }) };
    const m3 = await status(AUDIT_RUNNERS, noVitals, "M3");
    expect(m3?.status).toBe("requires-live-run");
    expect(m3?.reason).toMatch(/vitals/);
  });

  // GitLab #3983: the recorded pass is all the row has when this run's own scan gives no ranking, so its tier limits the status.
  const recordedM3 = (tier: "full" | "reduced" | "unranked", now: number) =>
    buildM3PassArtifact({ targetDir: "/target", findings: [], hotspots: [], rankedCount: 3, tier, generatedAt: new Date(now).toISOString() });
  const noRanking = {
    "a failed scan": { ok: false, output: "vitals report failed" },
    "a scan that printed no table": { ok: true, output: "no table here" },
  };
  const readBack = (stored: object, now: number, live: { ok: boolean; output: string }) =>
    status(AUDIT_RUNNERS, {
      now,
      artifactsDir: "/artifacts",
      exec: async (_command, argv) => argv.join(" ").includes("hotspot-scan.ts") ? live : cleanRun(argv),
      readArtifact: (path) => path.endsWith("M3.pass.json") ? stored : undefined,
    }, "M3");

  describe.each(Object.entries(noRanking))("a recorded M3 pass read after %s", (_name, live) => {
    const now = Date.parse("2026-09-25T12:00:00Z");
    const legacy = (tier: "full" | "reduced" | "unranked") => ({ ...recordedM3(tier, now), tier: undefined });

    it.each(["reduced", "unranked"] as const)("keeps a %s pass partial and says why, with or without the tier field", async (tier) => {
      for (const stored of [recordedM3(tier, now), legacy(tier)]) {
        const m3 = await readBack(stored, now, live);
        expect(m3?.status).toBe("partial");
        expect(m3?.reason).toContain(tier === "reduced" ? "is from the reduced tier (vitals unavailable)" : "the recorded M3 pass is unranked");
      }
    });

    it("reads a full pass, and a hand-recorded pass that states no tier, as ran", async () => {
      const handRecorded = { ...legacy("reduced"), summary: "captured report, reduced tier (vitals unavailable)" };
      for (const stored of [recordedM3("full", now), legacy("full"), handRecorded]) {
        expect((await readBack(stored, now, live))?.status).toBe("ran");
      }
    });

    it("judges the slot as a whole, whichever pass was recorded last", async () => {
      const full = { ...recordedM3("full", now), pass: "captured" };
      const reduced = recordedM3("reduced", now);
      const note = { module: "M3", target: "/target", pass: "trend", generatedAt: new Date(now).toISOString() };
      expect((await readBack({ ...reduced, priorPasses: [full] }, now, live))?.status).toBe("ran");
      expect((await readBack({ ...full, priorPasses: [reduced] }, now, live))?.status).toBe("ran");
      expect((await readBack({ ...note, priorPasses: [reduced] }, now, live))?.status).toBe("partial");
      const staleFull = { ...full, generatedAt: new Date(now - MAX_PASS_AGE_MS - 1).toISOString() };
      expect((await readBack({ ...reduced, priorPasses: [staleFull] }, now, live))?.status).toBe("partial");
    });

    it("refuses a pass whose tier is none of the three", async () => {
      const m3 = await readBack({ ...recordedM3("full", now), tier: "partial" }, now, live);
      expect(m3?.status).toBe("requires-live-run");
      expect(m3?.reason).toContain("its ranking tier is not one of full, reduced or unranked");
    });
  });

  it("does not let a retained prior pass supersede a current empty live capture", async () => {
    const now = Date.parse("2026-09-25T12:00:00Z");
    const m3 = await status(AUDIT_RUNNERS, {
      now,
      artifactsDir: "/artifacts",
      exec: async (_command, argv) => argv.join(" ").includes("hotspot-scan.ts")
        ? { ok: true, output: "M3 hotspot table — /target (0 rows, worst first)\n⚠ M3 EMPTY CAPTURE\nCurrent signal availability: currentHealth=failed/0, historyTrend=not-assessed/0, knowledgeRisk=not-assessed/0, aiProvenance=not-assessed/0" }
        : cleanRun(argv),
      readArtifact: (path) => path.endsWith("M3.pass.json")
        ? { module: "M3", target: "/target", pass: "vitals", generatedAt: new Date(now).toISOString(), rankedCount: 3 }
        : undefined,
    }, "M3");
    expect(m3?.status).toBe("requires-live-run");
    expect(m3?.reason).toMatch(/current live Vitals capture ranked 0 files/);
    expect(m3?.reason).toContain("knowledgeRisk=not-assessed/0");
  });

  // GitLab #2388: a capture that ranks nothing writes no artifact, so the link and unreadable-path rows the CLI built can reach
  // the client document only through this reason.
  it("carries the CLI's M3-ALIAS-00 and M3-UNREAD-00 rows into the not-assessed reason of an empty capture", async () => {
    const empty = (rows: string) => ({
      exec: async () => ({ ok: true, output: `M3 hotspot table — /target (0 rows, worst first)\n${rows}\n⚠ M3 EMPTY CAPTURE: 0 current files ranked\n  Current signal availability: currentHealth=not-assessed/0` }),
    });
    const both = await status(AUDIT_RUNNERS, empty("  M3-UNREAD-00: Harvey scans a scratch copy. The operating system refused read access to: src/secret.ts.\n  M3-ALIAS-00: These links were present but not followed: src/app.ts (symbolic link resolves outside the scanned tree)."), "M3");
    expect(both?.status).toBe("requires-live-run");
    expect(both?.reason).toContain("ranked 0 files");
    expect(both?.reason).toContain("M3-ALIAS-00: These links were present but not followed: src/app.ts (symbolic link resolves outside the scanned tree)");
    expect(both?.reason).toContain("M3-UNREAD-00: Harvey scans a scratch copy. The operating system refused read access to: src/secret.ts");
    // A genuinely empty scan stays a bare not-assessed: nothing is invented, and nothing becomes examined.
    const bare = await status(AUDIT_RUNNERS, empty(""), "M3");
    expect(bare?.status).toBe("requires-live-run");
    expect(bare?.reason).not.toMatch(/M3-(UNREAD|ALIAS)-00/);
  });

  // Operator ruling 2026-11-29: with --out the CLI now exits M3_EXPORT_NOT_PRODUCED_EXIT on an empty capture and writes its
  // reasons to stderr. The runner tells that exit status, not "non-zero" in general, from a failed scan.
  it("reads the CLI's export-not-produced exit as the same not-assessed result, with the rows, and any other non-zero exit as a failure", async () => {
    const rows = "  M3-UNREAD-00: the operating system refused read access to: src/secret.ts.\n  M3-ALIAS-00: src/app.ts (symbolic link resolves outside the scanned tree).";
    const exiting = (code: number): Partial<RunContext> => ({
      exec: async (_command, argv, opts) => argv.join(" ").includes("hotspot-scan.ts")
        ? probeExec(process.execPath, ["-e", `process.stderr.write(${JSON.stringify(`\n⚠ M3 EMPTY CAPTURE: 0 current files ranked\n  Current signal availability: currentHealth=failed/0\n${rows}\n✗ M3 export NOT produced\n`)}); process.exit(${code});`], opts)
        : cleanRun(argv),
    });
    const empty = await status(AUDIT_RUNNERS, exiting(M3_EXPORT_NOT_PRODUCED_EXIT), "M3");
    expect(empty?.status).toBe("requires-live-run");
    expect(empty?.reason).toContain("current live Vitals capture ranked 0 files");
    expect(empty?.reason).toContain("currentHealth=failed/0");
    expect(empty?.reason).toContain("M3-UNREAD-00: the operating system refused read access to: src/secret.ts");
    expect(empty?.reason).toContain("M3-ALIAS-00: src/app.ts (symbolic link resolves outside the scanned tree)");
    const crashed = await status(AUDIT_RUNNERS, exiting(1), "M3");
    expect(crashed?.status).toBe("requires-live-run");
    expect(crashed?.reason).not.toContain("current live Vitals capture ranked 0 files");
    expect(crashed?.reason).toContain("exited non-zero (exit code 1)");
  });

  // The CLI's row format and this parser are one definition (src/hotspot-scan.ts); this runs the real CLI on a link-out fixture
  // through the runner's own read of it, so a change on either side that the shared constants would hide still fails here.
  it("carries the rows of the real CLI's stdout (no --out) and stderr (--out) for a link-out target into the not-assessed reason", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-m3-real-cli-"));
    try {
      const target = join(root, "target");
      const outside = join(root, "outside.ts");
      const home = join(root, "home");
      mkdirSync(join(target, "src"), { recursive: true });
      mkdirSync(home);
      writeFileSync(outside, "export const outside = 1;\n");
      const repo = fileURLToPath(new URL("..", import.meta.url));
      const run = (...args: string[]) => new Promise<void>((resolve, reject) => {
        const child = spawn("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: target, stdio: "ignore" });
        child.once("exit", (code) => (code === 0 ? resolve() : reject(new Error(`${args.join(" ")} exited ${code}`))));
      });
      writeFileSync(join(target, "src", "app.ts"), "export const a = 1;\n");
      await run("init", "-q");
      await run("add", ".");
      await run("commit", "-qm", "one");
      writeFileSync(join(target, "src", "app.ts"), "export const a = 2;\n");
      await run("commit", "-qam", "two");
      rmSync(join(target, "src", "app.ts"));
      symlinkSync(outside, join(target, "src", "app.ts"));
      const realCli = (captureDir: string | undefined): Partial<RunContext> => ({
        targetDir: target,
        ...(captureDir ? { captureDir } : {}),
        exec: async (_command, argv, opts) => argv.join(" ").includes("hotspot-scan.ts")
          ? probeExec(join(repo, "node_modules", ".bin", "tsx"), argv.slice(2), { ...opts, cwd: repo, env: { HOME: home } })
          : cleanRun(argv),
      });
      for (const captureDir of [undefined, join(root, "capture")]) {
        if (captureDir) mkdirSync(captureDir);
        const m3 = await status(AUDIT_RUNNERS, realCli(captureDir), "M3");
        expect(m3?.status, String(captureDir)).toBe("requires-live-run");
        expect(m3?.reason, String(captureDir)).toContain("M3-ALIAS-00:");
        expect(m3?.reason, String(captureDir)).toContain("src/app.ts (symbolic link resolves outside the scanned tree)");
      }
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  // #515: M3 surfaces its top-K ranking so runAudit can hand it to the assembler for cross-module
  // enrichment. The whole path: probe reads the M3 artifact's topK → runAudit result.hotspots.
  it("surfaces the captured top-K hotspot ranking on the run result", async () => {
    const withM3Artifact = ctx({
      captureDir: "/cap",
      readArtifact: (p: string) => (p.endsWith("M3.json") ? { topK: ["core/checkout.ts", "core/pay.ts"], findings: [] } : undefined),
    });
    const { hotspots } = await runAudit(AUDIT_RUNNERS, withM3Artifact);
    expect(hotspots).toEqual(["core/checkout.ts", "core/pay.ts"]);
  });

  // #1075: vitals ran (installed, real report) but in "complexity-only" mode — the target has no git
  // history, so every hotspot's risk_score is 0.0 and the ranking is filesystem-walk order, not a
  // churn×complexity ranking. The CLI's "M3 UNRANKED" banner (src/cli/hotspot-scan.ts) is the tell.
  it("records partial (not a clean ran) when the CLI reports 'M3 UNRANKED' — complexity-only mode", async () => {
    const unranked = {
      exec: async () => ({
        ok: true,
        output: 'M3 hotspot table — /target (3 rows, worst first)\n  ⚠ M3 UNRANKED: vitals ran in "complexity-only" mode — the target has no git history.',
      }),
    };
    const m3 = await status(AUDIT_RUNNERS, unranked, "M3");
    expect(m3?.status).toBe("partial");
    expect(m3?.reason).toMatch(/complexity-only/);
  });

  // The CLI withholds topK entirely when unranked (src/cli/hotspot-scan.ts sets `top = []`), so even
  // if a stale artifact carried one, this run must not hand a ranking to cross-module enrichment.
  it("never surfaces a hotspot ranking for an unranked run — cross-module enrichment stays off", async () => {
    const unranked = ctx({
      exec: async () => ({
        ok: true,
        output: "M3 hotspot table — /target (3 rows, worst first)\n  ⚠ M3 UNRANKED: every row scored risk_score 0.0.",
      }),
      captureDir: "/cap",
      readArtifact: (p: string) => (p.endsWith("M3.json") ? { topK: [], findings: [] } : undefined),
    });
    const { hotspots } = await runAudit(AUDIT_RUNNERS, unranked);
    expect(hotspots).toBeUndefined();
  });

  it("delivers the same valid history trend exactly once when live and pass evidence overlap (#2135)", async () => {
    const now = Date.parse("2026-09-25T12:00:00Z");
    const trend = {
      id: "M3-TREND-00", title: "Health trend", severity: "Watch", confidence: "Confirmed",
      category: "Maintainability", taxonomy: "M3 — Codebase health trend", location: "(repository-wide)",
      status: "Open", evidence: "one file degraded", impact: "risk", fix: "review", value: 3, ease: 3, safety: 5,
    } as Finding;
    const run = await runAudit(AUDIT_RUNNERS, ctx({
      now,
      captureDir: "/cap",
      artifactsDir: "/artifacts",
      readArtifact: (path) => {
        if (path.endsWith("M3.json")) return { topK: ["src/a.ts"], findings: [trend] };
        if (path.endsWith("M3.pass.json")) return { module: "M3", target: "/target", pass: "results", generatedAt: new Date(now).toISOString(), findings: [trend] };
        return undefined;
      },
    }));
    expect(run.findingsByModule.M3?.filter((finding) => finding.id === "M3-TREND-00")).toHaveLength(1);
  });

  it("classifies a Vitals subprocess failure without stopping independent modules (#2135)", async () => {
    const run = await runAudit(AUDIT_RUNNERS, ctx({
      exec: async (_command, argv) => argv.join(" ").includes("hotspot-scan.ts")
        ? { ok: false, output: "sqlite3.OperationalError: attempt to write a readonly database" }
        : cleanRun(argv),
    }));
    expect(run.recorded.find((row) => row.module === "M3")).toMatchObject({ status: "requires-live-run" });
    expect(run.recorded.find((row) => row.module === "M4")).toMatchObject({ status: "ran" });
  });
});

// GitLab #2411: a held value that is a credential's anchor, from a realistic variable; the secret after it is made up.
// Hidden before the pattern rules read the text, the held value took the anchor away and the secret printed.
const HELD_ANCHORS: [string, Record<string, string>, string, string][] = [
  ["`password` from DB_PASSWORD", { DB_PASSWORD: "password" }, "login failed with password=Pr0dS3cretVal", "Pr0dS3cretVal"],
  ["`password` from a DATABASE_URL", { DATABASE_URL: "postgres://user:password@localhost:5432/app_test" }, "login failed with { password: 'Pr0dS3cretVal' }", "Pr0dS3cretVal"],
  ["a value starting `token=`", { HARVEY_FIXTURE_TOKEN: "token=Qx7vLm2p" }, "sent token=Qx7vLm2pRt9wZk4nBy6c upstream", "Rt9wZk4nBy6c"],
  ["a value starting `Bearer `", { HARVEY_FIXTURE_AUTH: "Bearer Qx7vLm2p" }, "Authorization: Bearer Qx7vLm2pRt9wZk4nBy6c", "Rt9wZk4nBy6c"],
  ["an AKIA key prefix", { HARVEY_FIXTURE_ACCESS_KEY: "AKIAABCD" }, "used key AKIAABCDEFGHIJKLMNOP", "EFGHIJKLMNOP"],
  ["a JWT's first characters", { HARVEY_FIXTURE_SECRET: "eyJhbGci" }, "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlLTIzNjcifQ.Qx7vLm2pRt9wZk4nBy6cTb1sUe3dVf5g", "Qx7vLm2pRt9wZk4nBy6c"],
];

// #416: the out-of-orchestrator passes (M1 semantic/live, M2 dynamic, M3 vitals, M6 verdict) leave
// a dated <module>.pass.json; the probe derives `ran` ONLY from a fresh, target-matching one.
describe("probes derive ran from a fresh pass artifact, never a flag (#416)", () => {
  const NOW = Date.parse("2026-07-17T12:00:00Z");
  const DAY = 24 * 60 * 60 * 1000;
  const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString();

  // A recorded finding has to fit the report's format (GitLab#3555); these rows state only the fields a test reads.
  const whole = (rows: unknown) => (rows as object[]).map((row) => ({ ...{ title: "t", severity: "Info", confidence: "Review", category: "c", taxonomy: "M1 — Test", location: "x.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 }, ...row }));
  const completed = (pass: Record<string, unknown>): Record<string, unknown> => ({
    ...pass,
    ...(pass.findings ? { findings: whole(pass.findings) } : {}),
    ...(pass.priorPasses ? { priorPasses: (pass.priorPasses as Record<string, unknown>[]).map(completed) } : {}),
  });

  // A context whose artifacts dir holds a <module>.pass.json for `module` with the given fields.
  const withPass = (module: AuditModule, fields: Record<string, unknown>, over: Partial<RunContext> = {}) =>
    ctx({
      artifactsDir: "/artifacts",
      now: NOW,
      readArtifact: (p: string) =>
        p.endsWith(`${module}.pass.json`) ? { module, target: "/target", pass: "results", generatedAt: iso(DAY), findings: [], ...completed(fields) } : undefined,
      ...over,
    });

  it("M1 reads a fresh semantic-pass artifact as the evidence that tier ran", async () => {
    const m1 = await status(AUDIT_RUNNERS, withPass("M1", { pass: "semantic" }), "M1");
    expect(m1?.detail).toMatch(/semantic pass/);
    // #1522: `ran` needs every M1 tier accounted for; with live and connected unrecorded the row is
    // partial and names them, rather than reading as a module that ran in full.
    expect(m1?.status).toBe("partial");
    expect(m1?.reason).toMatch(/detect-deeper/);
  });

  // ---- #1522: recording ONE M1 tier must not silence the others ----
  //
  // The defect this replaces, reproduced 2026-07-30 before the fix: `pnpm record-pass --module M1
  // --pass connected` overwrote M1.pass.json, and the probe returned `{ kind: "examined" }` with NO
  // reason — status `ran`, the semantic/live disclosure gone, the semantic pass's findings deleted
  // at the write side. The more diligently an engagement recorded a tier, the quieter its M1 row.
  it("a connected-only pass still names the semantic and live tiers as un-run (#1522)", async () => {
    const m1 = await status(AUDIT_RUNNERS, withPass("M1", { pass: "connected" }), "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.reason).toMatch(/semantic \(LLM `\/vuln-scan` → `\/triage`\)/);
    expect(m1?.reason).toMatch(/live \(`pnpm detect-deeper`\)/);
    expect(m1?.reason).not.toMatch(/connected Supabase/); // the tier that DID run is not listed as missing
  });

  it("M1 names the un-run tiers for every combination, and reads ran only when none is left", async () => {
    const slot = (pass: string, ...prior: string[]) =>
      withPass("M1", { pass, priorPasses: prior.map((p) => ({ module: "M1", target: "/target", pass: p, generatedAt: iso(DAY), findings: [] })) });
    const semanticAndLive = await status(AUDIT_RUNNERS, slot("live", "semantic"), "M1");
    expect(semanticAndLive?.status).toBe("partial");
    expect(semanticAndLive?.reason).toMatch(/connected Supabase/);
    expect(semanticAndLive?.reason).not.toMatch(/detect-deeper/);

    const allThree = await status(AUDIT_RUNNERS, slot("connected", "semantic", "live"), "M1");
    expect(allThree?.status).toBe("ran");
    expect(allThree?.detail).toMatch(/connected pass.*semantic pass.*live pass/);
  });

  // ---- GitLab#3249: a database tier's absence is a row, so the cover's tenant-isolation claim drops ----
  const onlyM1 = (): ModuleRunner[] => AUDIT_MODULES.map((module) => (module === "M1" ? AUDIT_RUNNERS.find((runner) => runner.module === "M1")! : probe(module, { status: "ran", detail: `ran ${module}` })));
  const recordedM1 = (passes: Record<string, Finding[]>): Partial<RunContext> => {
    const slots = Object.entries(passes).map(([pass, findings]) => ({ module: "M1", target: "/target", pass, generatedAt: iso(DAY), findings }));
    return { readArtifact: (p: string) => (p.endsWith("M1.pass.json") && slots.length ? { ...slots[0], priorPasses: slots.slice(1) } : undefined) };
  };
  const allPasses = { semantic: [], live: [], connected: [] };
  /** The M1 row and the rendered cover of a run whose other modules ran. */
  const deliver = async (over: Partial<RunContext>, mechanical: Finding[] = []) => {
    const context = ctx({ artifactsDir: "/artifacts", now: NOW, captureDir: "/capture", readFindings: () => structuredClone(mechanical), ...over });
    const result = await runAudit(onlyM1(), context);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, { ...m5137Meta, tenantIsolation: "Verified — tenants isolated" });
    const html = buildHtml(document);
    const at = html.indexOf(">Tenant isolation</div>") + ">Tenant isolation</div>".length;
    const card = html.slice(at, html.indexOf("Confirmed M1 defects only", at)).replace(/<\/div>/g, "\n").replace(/<[^>]+>/g, "").split("\n").map((line) => line.trim()).filter(Boolean);
    return { findings: document.findings, row: document.coverage!.find((entry) => entry.module === "M1")!, ids: (document.coverage!.find((entry) => entry.module === "M1")!.notices ?? []).map((n) => n.id), cover: card[0]!, html };
  };
  const tierRows = async (over: Partial<RunContext>) => (await deliver(over)).ids.filter((id) => id === "M1-LIVE-00" || id === "M1-CONNECTED-00").sort();

  it("keeps the cover verified only when every applicable database tier is recorded and nothing did not run", async () => {
    const { ids, cover } = await deliver(recordedM1(allPasses));
    expect([ids.filter((id) => isTenantScopingNotice(id!)), cover]).toEqual([[], "Verified — tenants isolated tenant-isolation checks ran in full"]);
  });

  it("writes the live row on every data layer the live tier applies to, and only without a recorded live pass (220-R2-1)", async () => {
    for (const orm of ["supabase", "unknown", "prisma", "drizzle", "raw-sql", "mongoose"] as const) {
      const without = await deliver({ detectOrm: () => orm, ...recordedM1({ semantic: [], connected: [] }) });
      expect([orm, without.ids.includes("M1-LIVE-00"), without.cover.startsWith("Not fully verified — see M1 scope")]).toEqual([orm, true, true]);
      expect(without.row.reason).toMatch(/live \(`pnpm detect-deeper`\)/);
      expect(await tierRows({ detectOrm: () => orm, ...recordedM1(allPasses) })).toEqual([]);
    }
  });

  it("writes the connected row where the connected tier applies and no connected pass is recorded (220-R2-2)", async () => {
    const { ids, cover, html } = await deliver({ detectOrm: () => "supabase", ...recordedM1({ semantic: [], live: [] }) });
    expect([ids.includes("M1-CONNECTED-00"), ids.includes("M1-LIVE-00")]).toEqual([true, false]);
    expect(cover).toContain("Not fully verified — see M1 scope NOT verified this engagement — M1 tenant-scoping step not run (M1-CONNECTED-00)");
    expect(html).toContain("Connected database checks not run: effective authorization, Advisor row-level security lints, drift from the committed migrations");
    expect(await tierRows({ detectOrm: () => "prisma", ...recordedM1({ semantic: [], live: [] }) })).toEqual([]);
    expect(await tierRows({ detectOrm: () => "prisma", mayHoldSupabase: () => true, ...recordedM1({ semantic: [], live: [] }) })).toEqual(["M1-CONNECTED-00"]);
    expect(await tierRows({ detectOrm: () => "supabase" })).toEqual(["M1-CONNECTED-00", "M1-LIVE-00"]);
  });

  const emptyDatabase = { unsafe: async () => [] };

  it("lowers the cover for a recorded live pass that had no tenancy model, and not for one that had (220-R2-2)", async () => {
    const without = (await runDetectDeeper(emptyDatabase as never)).findings;
    const lowered = await deliver(recordedM1({ ...allPasses, live: without }));
    expect(lowered.cover).toContain("M1 tenant-scoping step not run (M1-LIVE-POLICY-00)");
    expect(lowered.html).toContain("Deployed row-level security policy review not run: no tenancy model was given");
    for (const model of [{ tenantKey: "tenant_id" }, { tenantKey: "", mode: "per-user" as const }]) {
      const reviewed = (await runDetectDeeper(emptyDatabase as never, new Set(), model)).findings;
      expect((await deliver(recordedM1({ ...allPasses, live: reviewed }))).cover).toBe("Verified — tenants isolated tenant-isolation checks ran in full");
    }
  });

  it("finds a Supabase project below the root with the real detectors, through to the rendered cover (220-S2-1)", async () => {
    const tree = (rootManifest: object, app: (dir: string) => void): string => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "m1-monorepo-"))); // a recorded pass names the real path (GitLab#3423)
      writeFileSync(join(dir, "package.json"), JSON.stringify(rootManifest));
      mkdirSync(join(dir, "apps", "web"), { recursive: true });
      app(join(dir, "apps", "web"));
      return dir;
    };
    const prisma = { private: true, devDependencies: { prisma: "6.0.0" } };
    const nested = tree(prisma, (app) => { mkdirSync(join(app, "supabase", "migrations"), { recursive: true }); });
    const declared = tree(prisma, (app) => writeFileSync(join(app, "package.json"), JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } })));
    const unreadable = tree(prisma, (app) => writeFileSync(join(app, "package.json"), "{ not json"));
    const linked = tree(prisma, (app) => symlinkSync(tmpdir(), join(app, "supabase")));
    const none = tree(prisma, (app) => writeFileSync(join(app, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0" } })));
    try {
      for (const dir of [nested, declared, unreadable, linked, none]) {
        const found = await deliver({ targetDir: dir, detectOrm: undefined, mayHoldSupabase: undefined, readArtifact: (p: string) => (p.endsWith("M1.pass.json") ? { module: "M1", target: dir, pass: "semantic", generatedAt: iso(DAY), priorPasses: [{ module: "M1", target: dir, pass: "live", generatedAt: iso(DAY), findings: [] }] } : undefined) });
        expect([dir === none, found.ids.includes("M1-CONNECTED-00")]).toEqual([dir === none, dir !== none]);
        expect(found.cover.startsWith(dir === none ? "Verified — tenants isolated" : "Not fully verified — see M1 scope")).toBe(true);
        expect((found.row.detail ?? "").includes("no supabase folder or package declaration was found in the manifests read")).toBe(dir === none);
        expect(found.row.detail ?? "").not.toContain("no Supabase project");
      }
    } finally {
      for (const dir of [nested, declared, unreadable, linked, none]) rmSync(dir, { recursive: true, force: true });
    }
  });

  /** The M1 delivery of a real tree, read by the real detectors, with `passes` recorded. */
  const deliverTree = async (rootManifest: object, members: Record<string, string>, passes = ["semantic", "live"]) => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "m1-tree-")));
    try {
      for (const [path, text] of Object.entries({ "package.json": JSON.stringify(rootManifest), ...members })) {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), text);
      }
      const slots = passes.map((pass) => ({ module: "M1", target: dir, pass, generatedAt: iso(DAY), findings: [] }));
      return await deliver({ targetDir: dir, detectOrm: undefined, mayHoldSupabase: undefined, readArtifact: (p: string) => (p.endsWith("M1.pass.json") ? { ...slots[0], priorPasses: slots.slice(1) } : undefined) });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const manifest = (dependencies: Record<string, string>): string => JSON.stringify({ dependencies });

  const FOUND_NONE = "No supabase folder or package declaration was found in the manifests read.";

  it.each([
    ["a nested Prisma package (220-R3-1)", { "packages/db/package.json": manifest({ "@prisma/client": "6.0.0" }) }],
    ["a URL import of the client in a source file (220-R4-1)", { "apps/api/main.ts": 'import { createClient } from "https://esm.sh/@supabase/supabase-js@2";\n' }],
  ])("keeps the cover and discloses the unrecorded connected pass at an unrecognised root with %s", async (_label, members) => {
    const found = await deliverTree({ private: true }, members);
    expect([found.ids.includes("M1-CONNECTED-00"), found.cover]).toEqual([false, "Verified — tenants isolated tenant-isolation checks ran in full"]);
    expect(found.row.status).toBe("partial");
    expect(found.row.reason).toMatch(/connected Supabase/);
    expect(found.row.detail).toContain(FOUND_NONE);
    expect(found.html).toContain(FOUND_NONE);
    expect(found.html).not.toMatch(/anywhere in its tree|there is no PostgREST\/RLS surface/);
  });

  it.each([
    ["a config file", { "apps/web/supabase/config.toml": "" }],
    ["an aliased client package", { "apps/web/package.json": manifest({ sb: "npm:@supabase/supabase-js@2" }) }],
    ["the CLI package", { "apps/web/package.json": manifest({ supabase: "2.0.0" }) }],
    ["a Deno import map (GitLab#3276)", { "apps/api/deno.json": JSON.stringify({ imports: { db: "npm:@supabase/supabase-js@2" } }) }],
    ["a pnpm catalog (GitLab#3276)", { "pnpm-workspace.yaml": "catalog:\n  db: npm:@supabase/supabase-js@2\n" }],
    ["a Python requirements file (GitLab#3276)", { "services/api/requirements.txt": "supabase==2.0.0\n" }],
    ["a folder of schemas and functions", { "apps/web/supabase/schemas/a.sql": "", "apps/web/supabase/functions/a/index.ts": "" }],
  ])("lowers the cover for a nested Supabase project shown only by %s (220-S3-1)", async (_label, members) => {
    for (const root of [{ private: true }, { private: true, devDependencies: { prisma: "6.0.0" } }]) {
      const found = await deliverTree(root, members);
      expect([found.ids.includes("M1-CONNECTED-00"), found.cover.startsWith("Not fully verified — see M1 scope")]).toEqual([true, true]);
    }
  });

  // GitLab#3277 (operator ruling 2026-12-22): the live tier applies to a non-Postgres store too, so a live pass that did
  // not run there lowers the cover as it does on every other data layer. Each tree is routed by the real detectors.
  const only = (name: string) => ({ "package.json": manifest({ [name]: "1.0.0" }) });
  const prismaMongo = { ...only("@prisma/client"), "prisma/schema.prisma": 'datasource db {\n  provider = "mongodb"\n  url = env("DATABASE_URL")\n}\n' };
  it.each<[string, Record<string, string>, string[]]>([
    ["MongoDB through Mongoose", only("mongoose"), ["M1-LIVE-00"]],
    ["MongoDB through its own driver", only("mongodb"), ["M1-LIVE-00"]],
    ["MongoDB through Mongoose in a workspace package", { "package.json": '{"private":true}', "apps/api/package.json": manifest({ mongoose: "1.0.0" }) }, ["M1-LIVE-00"]],
    ["MongoDB through Prisma", prismaMongo, ["M1-LIVE-00"]],
    ["Supabase", only("@supabase/supabase-js"), ["M1-CONNECTED-00", "M1-LIVE-00"]],
    ["Prisma", only("@prisma/client"), ["M1-LIVE-00"]],
    ["Drizzle", only("drizzle-orm"), ["M1-LIVE-00"]],
    ["Kysely", only("kysely"), ["M1-LIVE-00"]],
    ["TypeORM", only("typeorm"), ["M1-LIVE-00"]],
    ["Sequelize", only("sequelize"), ["M1-LIVE-00"]],
    ["Knex", only("knex"), ["M1-LIVE-00"]],
    ["a bare Postgres driver", only("pg"), ["M1-LIVE-00"]],
    ["no recognised data layer", only("next"), ["M1-LIVE-00"]],
  ])("lowers the cover for %s until the live pass is recorded (GitLab#3277)", async (_label, files, rows) => {
    const tiers = (ids: (string | undefined)[]) => ids.filter((id) => id === "M1-LIVE-00" || id === "M1-CONNECTED-00").sort();
    const without = await deliverTree({}, files, ["semantic"]);
    expect([tiers(without.ids), without.cover]).toEqual([rows, `Not fully verified — see M1 scope NOT verified this engagement — M1 tenant-scoping step not run (${rows.join(", ")}); see Module coverage`]);
    expect(without.row.reason).toMatch(/live \(`pnpm detect-deeper`\)/);
    expect(without.html).toContain("Live database checks not run: SECURITY DEFINER functions and their review, table grants, row-level security policies");
    const recorded = await deliverTree({}, files, ["semantic", "live", "connected"]);
    expect([tiers(recorded.ids), recorded.cover]).toEqual([[], "Verified — tenants isolated tenant-isolation checks ran in full"]);
  });

  // GitLab#3249 (220-S1-2, 220-R2-2): a listed id that no producer writes when its step did not run lowers nothing.
  it("lowers the cover, through the M1 runner, with the row each listed step's producer writes when it did not run", async () => {
    const overflow = (id: string) => detectUnwalkableSourceFindings([], undefined, [{ detector: id, selectedFiles: 1 }]);
    const sources = mkdtempSync(join(tmpdir(), "m1-not-read-"));
    mkdirSync(join(sources, "api"));
    writeFileSync(join(sources, "api", "main.py"), "x = 1\n");
    writeFileSync(join(sources, "page.svelte"), "<p>a</p>\n");
    writeFileSync(join(sources, "unread.ts"), "export const a = 1;\n");
    const mechanical: Record<string, () => Finding[]> = {
      "semgrep:semgrep-and-companion-config": () => [semgrepUnavailableFinding("not installed")],
      "detector:app-router": () => detectAppRouterFindings([{ path: "app/actions.ts", text: '"use server";\nimport { createClient } from "@/lib/supabase";\nexport async function u(input: { user_id: string }) {\n  const supabase = createClient();\n  await supabase.from("profiles").update({ a: 1 }).eq("user_id", input.user_id);\n}\n' }]),
      "configuration:language-coverage": () => checkUnanalysedLanguages(sources),
      "configuration:sfc-coverage": () => checkUnassessedSfcFiles(sources),
      "configuration:path-identity-coverage": () => checkUnreadablePaths(["db"]),
      "structural-ast:unwalkable-source-disclosure": () => detectUnwalkableSourceFindings([{ path: "a.ts", text: "", reason: "nested too deeply" }]),
      "disclosure:source-extension": () => checkUnreadSourceExtensions(sources, []),
      "disclosure:import-graph": () => importGraphNotAssessedRows([{ path: "a.ts", text: 'import "./gone";\n' }]),
    };
    // Not shown here: two rows that declare no coverage class yet (GitLab#3048), so their producers lower nothing today, and
    // M1-LOOP-00, whose producer is private to a full mechanical scan (src/cli/quick-scan-link-loop.test.ts runs it).
    const notShown = ["configuration:architecture-router", "configuration:unread-sql-surfaces", "scope:mechanical-scan"];
    const tiers = { live: recordedM1({ semantic: [], connected: [] }), connected: recordedM1({ semantic: [], live: [] }), policy: recordedM1({ ...allPasses, live: (await runDetectDeeper(emptyDatabase as never)).findings }) };
    for (const entry of TENANT_SCOPING_STEPS) {
      if (notShown.includes(entry.step)) continue;
      const listed = [...entry.notices, ...entry.reportedBy];
      const tier = listed.includes("M1-LIVE-POLICY-00") && !entry.step.startsWith("detector:deeper") ? tiers.policy : listed.includes("M1-LIVE-00") ? tiers.live : listed.includes("M1-CONNECTED-00") ? tiers.connected : undefined;
      const structural = entry.step.startsWith("structural-ast:") ? entry.step.slice("structural-ast:".length) : undefined;
      const produced = mechanical[entry.step]?.() ?? (structural ? overflow(structural) : entry.step.startsWith("configuration:migration-") ? checkUnreadablePaths(["supabase/migrations/1.sql"]) : []);
      const found = await deliver(tier ?? recordedM1(allPasses), produced);
      const lowering = found.ids.filter((id) => listed.some((pattern) => (pattern.endsWith("*") ? id!.startsWith(pattern.slice(0, -1)) : id === pattern)));
      expect([entry.step, lowering.length > 0, found.cover.startsWith("Not fully verified — see M1 scope")]).toEqual([entry.step, true, true]);
    }
    rmSync(sources, { recursive: true, force: true });
  });

  // ---- GitLab #3284: a live or connected pass is proven by the findings list it carries ----
  /** M1.pass.json as record-pass writes it, `passes` recorded in order (the last one is the slot's newest). */
  const written = (passes: [string, Finding[] | undefined][]): Partial<RunContext> => {
    const slot = passes.reduce<PassArtifact | undefined>((held, [pass, findings]) => mergePassArtifact(held, buildPassArtifact({ module: "M1", target: "/target", pass, generatedAt: iso(DAY), findings })), undefined);
    return { readArtifact: (p: string) => (p.endsWith("M1.pass.json") ? JSON.parse(JSON.stringify(slot)) : undefined) };
  };
  const PASS_ROWS = { live: "M1-LIVE-00", connected: "M1-CONNECTED-00" } as const;

  it.each(["live", "connected"] as const)("does not count a %s pass recorded with no findings list, and counts an empty list as a clean run (GitLab #3284)", async (name) => {
    const others: [string, Finding[]][] = ["semantic", "live", "connected"].filter((pass) => pass !== name).map((pass) => [pass, []]);
    for (const order of [[...others, [name, undefined]], [[name, undefined], ...others]] as [string, Finding[] | undefined][][]) {
      const found = await deliver({ detectOrm: () => "supabase", ...written(order) });
      expect([found.ids.filter((id) => id === "M1-LIVE-00" || id === "M1-CONNECTED-00"), found.cover.startsWith("Not fully verified — see M1 scope"), found.row.status]).toEqual([[PASS_ROWS[name]], true, "partial"]);
      expect(found.row.detail).toContain(`The recorded ${name} pass has no findings list, so it is not counted as run.`);
      expect(found.row.detail).not.toContain(`${name} pass (`);
      expect(found.html).toContain("is recorded for this engagement without a findings list, so it is not accepted as run");
      expect(found.html).not.toContain(name === "live" ? "No live database pass" : "No connected pass");
    }
    const clean = await deliver({ detectOrm: () => "supabase", ...written([...others, [name, []]]) });
    expect([clean.ids.filter((id) => id === PASS_ROWS[name]), clean.cover, clean.row.status]).toEqual([[], "Verified — tenants isolated tenant-isolation checks ran in full", "ran"]);
    expect(clean.row.detail).toContain(`${name} pass (`);
  });

  it("does not count a database pass whose findings field is not a list (GitLab #3284)", async () => {
    for (const findings of [null, {}, "none"]) {
      const slot = { module: "M1", target: "/target", pass: "live", generatedAt: iso(DAY), findings, priorPasses: ["semantic", "connected"].map((pass) => ({ pass, target: "/target", generatedAt: iso(DAY), findings: [] })) };
      const found = await deliver({ readArtifact: (p: string) => (p.endsWith("M1.pass.json") ? slot : undefined) });
      expect([findings, found.ids.includes("M1-LIVE-00"), found.cover.startsWith("Not fully verified — see M1 scope")]).toEqual([findings, true, true]);
    }
  });

  it("does not count a semantic pass recorded with no findings list, and counts an empty list as a clean run (GitLab #3298)", async () => {
    const others: [string, Finding[]][] = [["live", []], ["connected", []]];
    for (const order of [[...others, ["semantic", undefined]], [["semantic", undefined], ...others]] as [string, Finding[] | undefined][][]) {
      const found = await deliver({ detectOrm: () => "supabase", ...written(order) });
      expect([found.row.status, found.row.reason?.startsWith("1 of M1's 3 applicable out-of-orchestrator tiers has no artifact proving it ran on this engagement: semantic (LLM")]).toEqual(["partial", true]);
      expect(found.row.detail).not.toContain("semantic pass (");
      expect(found.row.detail).not.toContain("hotspot");
      expect(found.html).toContain("The recorded semantic pass has no findings list, so it is not counted as run.");
    }
    const clean = await deliver({ detectOrm: () => "supabase", ...written([...others, ["semantic", []]]) });
    expect([clean.row.status, clean.cover]).toEqual(["ran", "Verified — tenants isolated tenant-isolation checks ran in full"]);
    expect(clean.row.detail).toContain("semantic pass (");
    expect(clean.html).not.toContain("has no findings list");
  });

  it("lowers the cover on an unrecognised root for a connected pass recorded with no findings list, where none recorded would not (GitLab #3284)", async () => {
    const root = { detectOrm: () => "unknown" as const, mayHoldSupabase: () => false };
    const base: [string, Finding[]][] = [["semantic", []], ["live", []]];
    const none = await deliver({ ...root, ...written(base) });
    expect(none.cover).toBe("Verified — tenants isolated tenant-isolation checks ran in full");
    const found = await deliver({ ...root, ...written([...base, ["connected", undefined]]) });
    expect([found.ids.includes("M1-CONNECTED-00"), found.cover.startsWith("Not fully verified — see M1 scope")]).toEqual([true, true]);
    expect(found.row.detail).not.toContain(FOUND_NONE);
  });

  it("reads a connected record with no findings list as main does where the connected tier is not applicable (233-R1-2)", async () => {
    const root = { detectOrm: () => "prisma" as const, mayHoldSupabase: () => false };
    const base: [string, Finding[]][] = [["semantic", []], ["live", []]];
    const listed = await deliver({ ...root, ...written([...base, ["connected", []]]) });
    const bare = await deliver({ ...root, ...written([...base, ["connected", undefined]]) });
    expect([bare.ids.includes("M1-CONNECTED-00"), bare.cover, bare.row.status]).toEqual([false, "Verified — tenants isolated tenant-isolation checks ran in full", "ran"]);
    expect(bare.row.detail).toContain("Not applicable to this target's architecture");
    expect(bare.row.detail).toContain("connected pass (");
    expect(bare.row.detail).not.toContain("not counted as run");
    expect([bare.row, bare.cover]).toEqual([listed.row, listed.cover]);
  });

  it("gives the whole record command in each database row's fix (GitLab #3284)", async () => {
    const skipped = (await runDetectDeeper(emptyDatabase as never)).findings;
    const rows = [...(await deliver(recordedM1({}))).findings, ...skipped];
    expect(rows.map((row) => row.id)).toEqual(expect.arrayContaining(["M1-LIVE-00", "M1-LIVE-POLICY-00", "M1-CONNECTED-00"]));
    for (const [id, pass] of [["M1-LIVE-00", "live"], ["M1-LIVE-POLICY-00", "live"], ["M1-CONNECTED-00", "connected"]] as const) {
      const fix = rows.find((row) => row.id === id)!.fix;
      expect(fix).toContain(`\`pnpm record-pass --module M1 --pass ${pass} --target <dir> --findings ${pass}.json --out <artifacts-dir>\``);
      expect(fix).toMatch(pass === "live" ? /tools\/harvey-tsx src\/cli\/detect-deeper\.ts --findings-out live\.json/ : /tools\/harvey-tsx src\/cli\/scan\.ts --supabase <ref\|local> --migrations <dir> --out connected\.json/);
    }
  });

  it("names only commands that exist in the database-tier text (233-R1-1)", async () => {
    const base: [string, Finding[]][] = [["semantic", []]];
    const runs = [
      await deliver(recordedM1({})),
      await deliver({ detectOrm: () => "supabase", ...written(base) }),
      await deliver({ detectOrm: () => "supabase", ...written([...base, ["live", undefined], ["connected", undefined]]) }),
    ];
    const rows = [...runs.flatMap((run) => run.findings.filter((row) => /^M1-(LIVE|CONNECTED)/.test(row.id))), ...(await runDetectDeeper(emptyDatabase as never)).findings];
    const text = [...rows.flatMap((row) => [row.evidence, row.impact, row.fix]), ...runs.flatMap((run) => [run.row.detail ?? "", run.row.reason ?? ""])].join("\n");
    const scripts = Object.keys((JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { scripts: Record<string, string> }).scripts);
    const named = [...text.matchAll(/\bpnpm ([a-z][\w:-]*)/g)].map((match) => match[1]!);
    const files = [...text.matchAll(/\bsrc\/cli\/[\w-]+\.ts\b/g)].map((match) => match[0]);
    expect(named).toContain("record-pass");
    expect(named.filter((name) => !scripts.includes(name))).toEqual([]);
    expect(files).toEqual(expect.arrayContaining(["src/cli/scan.ts", "src/cli/detect-deeper.ts"]));
    expect(files.filter((file) => !existsSync(new URL(`../${file}`, import.meta.url)))).toEqual([]);
  });

  // ---- #1556: a tier that is N/A BY ARCHITECTURE is not a tier that failed to run ----
  //
  // `detectOrm` already routes a Prisma/Drizzle/… target to the app-layer M1 tier, gates the
  // Supabase RLS detectors off and emits an M1-ARCH-<LAYER> row. Naming the connected-Supabase tier
  // as un-run there made M1 read `partial` PERMANENTLY over a tier that could never become `ran`.
  // Both arms are asserted here because the fix must not become a way for a genuinely un-run tier
  // to go quiet: the Supabase arm still names it, the Prisma arm states it as not applicable.
  describe("the connected-Supabase tier is N/A by architecture on a non-Supabase data layer (#1556)", () => {
    const tmpDirs: string[] = [];
    afterEach(() => {
      for (const d of tmpDirs.splice(0)) rmSync(d, { recursive: true, force: true });
    });

    const withOrm = (orm: TargetOrm, pass: string, ...prior: string[]) =>
      withPass(
        "M1",
        { pass, priorPasses: prior.map((p) => ({ module: "M1", target: "/target", pass: p, generatedAt: iso(DAY), findings: [] })) },
        { detectOrm: () => orm },
      );

    it("a Supabase target with no connected pass still reads partial and names that tier", async () => {
      const m1 = await status(AUDIT_RUNNERS, withOrm("supabase", "live", "semantic"), "M1");
      expect(m1?.status).toBe("partial");
      expect(m1?.reason).toMatch(/connected Supabase/);
      expect(m1?.detail).not.toMatch(/Not applicable to this target's architecture/);
    });

    it("a Prisma target with no connected pass does not name it as missing, and reads ran", async () => {
      const m1 = await status(AUDIT_RUNNERS, withOrm("prisma", "live", "semantic"), "M1");
      expect(m1?.status).toBe("ran");
      expect(m1?.reason).toBeUndefined();
      // Disclosed, not dropped: the row still says the tier exists and why it does not apply here.
      expect(m1?.detail).toMatch(/Not applicable to this target's architecture/);
      expect(m1?.detail).toMatch(/connected Supabase/);
      expect(m1?.detail).toMatch(/M1-ARCH-PRISMA/);
    });

    it("an un-run APPLICABLE tier is still named on a Prisma target — the N/A path silences nothing else", async () => {
      const m1 = await status(AUDIT_RUNNERS, withOrm("drizzle", "semantic"), "M1");
      expect(m1?.status).toBe("partial");
      expect(m1?.reason).toMatch(/live \(`pnpm detect-deeper`\)/);
      expect(m1?.reason).toMatch(/1 of M1's 2 applicable out-of-orchestrator tiers/);
      expect(m1?.reason).not.toMatch(/connected Supabase/);
      expect(m1?.detail).toMatch(/M1-ARCH-DRIZZLE/);
    });

    // detectOrm returns "unknown" when NO data layer is recognised at the root, and a walk that found nothing does not
    // show there is no Supabase (220-R4-1), so the row keeps naming the tier.
    it("an unrecognised data layer keeps the connected tier applicable, whatever the walk found", async () => {
      for (const supabase of [true, false]) {
        const m1 = await status(AUDIT_RUNNERS, { ...withOrm("unknown", "live", "semantic"), mayHoldSupabase: () => supabase }, "M1");
        expect(m1?.status).toBe("partial");
        expect(m1?.reason).toMatch(/connected Supabase/);
        expect((m1?.detail ?? "").includes("No supabase folder or package declaration was found in the manifests read.")).toBe(!supabase);
      }
    });

    // The no-pass-at-all branch takes the same split, and it is the one a real Prisma engagement hits.
    it("states the N/A tier on the mechanical-tier-only row too", async () => {
      const m1 = await status(AUDIT_RUNNERS, ctx({ detectOrm: () => "prisma" }), "M1");
      expect(m1?.status).toBe("partial");
      expect(m1?.reason).toMatch(/applicable out-of-orchestrator tiers/);
      expect(m1?.reason).not.toMatch(/connected Supabase/);
      expect(m1?.detail).toMatch(/connected Supabase.*N\/A by architecture/);
    });

    // Every test above injects the architecture, which proves the SPLIT and nothing about the wiring
    // that reads it — the #1407 shape, where a round-trip was library-proven and the flag that feeds
    // it was unguarded. This one plants a real schema.prisma and lets the probe call the real
    // detectOrm on a real directory, so the `ctx.detectOrm ?? detectOrm` fallback is exercised.
    it("reads the architecture off the real target directory when nothing is injected", async () => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-m1-orm-"));
      tmpDirs.push(dir);
      writeFileSync(join(dir, "schema.prisma"), "datasource db { provider = \"postgresql\" }\n");
      // undefined DROPS the helper's doubles, so the probe takes its real-function branches.
      const m1 = await status(AUDIT_RUNNERS, { targetDir: dir, detectOrm: undefined, mayHoldSupabase: undefined }, "M1");
      expect(m1?.detail).toMatch(/M1-ARCH-PRISMA/);
      expect(m1?.reason).not.toMatch(/connected Supabase/);
    });
  });

  it("a connected pass recorded after a semantic one keeps BOTH tiers' findings (#1522)", async () => {
    const both = withPass("M1", {
      pass: "connected",
      findings: [{ id: "SB-DRIFT-01" }],
      priorPasses: [{ module: "M1", target: "/target", pass: "semantic", generatedAt: iso(DAY), findings: [{ id: "TRIAGE-1" }] }],
    });
    const { findings } = await runAudit(AUDIT_RUNNERS, both);
    const ids = findings.map((f) => (f as { id?: string }).id);
    expect(ids).toContain("SB-DRIFT-01");
    expect(ids).toContain("TRIAGE-1");
  });

  // The #502 warning was read off the NEWEST pass, so recording any other tier afterwards lost it.
  it("keeps the un-focused-semantic warning when a connected pass is recorded on top (#1522)", async () => {
    const superseded = withPass("M1", {
      pass: "connected",
      priorPasses: [{ module: "M1", target: "/target", pass: "semantic", generatedAt: iso(DAY), findings: [] }],
    });
    expect((await status(AUDIT_RUNNERS, superseded, "M1"))?.detail).toMatch(/no M3 hotspot focus/i);
  });

  it("M1 carries the pass's triage findings into the deliverable", async () => {
    const withFindings = withPass("M1", { findings: [{ id: "TRIAGE-1" }] });
    const { findings } = await runAudit(AUDIT_RUNNERS, withFindings);
    expect(findings.some((f) => (f as { id?: string }).id === "TRIAGE-1")).toBe(true);
  });

  // #502: the M3→M1 hotspot focus is a designed dependency — an un-focused semantic pass silently
  // degrades review to un-prioritized, so the ledger detail must make its presence/absence visible.
  it("M1 flags a semantic pass that ran WITHOUT an M3 hotspot focus", async () => {
    const noFocus = withPass("M1", { pass: "semantic" }); // hotspotFocus absent
    expect((await status(AUDIT_RUNNERS, noFocus, "M1"))?.detail).toMatch(/no M3 hotspot focus/i);
  });

  it("M1 records a semantic pass that WAS hotspot-focused", async () => {
    const focused = withPass("M1", { pass: "semantic", hotspotFocus: true });
    const m1 = await status(AUDIT_RUNNERS, focused, "M1");
    expect(m1?.detail).toMatch(/hotspot-focused/i);
    expect(m1?.detail).not.toMatch(/WARNING/);
  });

  it("M2 retains a legacy dynamic pass as partial because application-route and tenant scopes are unbound", async () => {
    const row = await status(AUDIT_RUNNERS, withPass("M2", { pass: "dynamic", summary: "PostgREST only; no application routes tested" }), "M2");
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain("do not establish application-route isolation");
    expect(row?.reason).toContain("falsifier:");
  });

  it("M6 reads ran when a fresh verdict artifact exists — the one thing that clears its never-run alarm", async () => {
    // Note: no --llm flag. A recorded verdict is evidence; the flag is not.
    const record = { unreadable: [], notRegular: [], outsideTarget: [], unresolved: [], scope: { packaged: 1, total: 1 }, population: packetPopulation(["src/a.ts"], [{ path: "src/a.ts", source: "a" }], []) };
    const contents = { files: [["src/a.ts", packetDigest("a")]], unlisted: [], taken: ["src/a.ts"], declarations: [], unresolved: [] };
    const withExamined = withPass("M6", { pass: "verdict", packetOmissions: record });
    const passOnly = withExamined.readArtifact!;
    expect((await status(AUDIT_RUNNERS, { ...withExamined, readArtifact: (p) => (p.endsWith("M6.contents.json") ? contents : p.endsWith("M6.examined.json") ? ["src/a.ts"] : passOnly(p)) }, "M6"))?.status).toBe("ran");
  });

  it("M3 reads ran from a captured-vitals artifact when vitals is not on PATH", async () => {
    const vitalsDown = withPass("M3", { pass: "vitals" }, { exec: async () => ({ ok: false, output: "vitals_cli.py not found" }) });
    expect((await status(AUDIT_RUNNERS, vitalsDown, "M3"))?.status).toBe("ran");
  });

  // #530: the vitals-off-PATH flow — M3 ran via a pass artifact carrying its top-K ranking, so the
  // cross-module enrichment (#515) must fire here too, not only on the in-process capture path.
  it("M3 surfaces the pass artifact's top-K ranking so run-audit hands it to the assembler", async () => {
    const withRanking = withPass(
      "M3",
      { pass: "vitals", hotspots: ["core/checkout.ts", "core/pay.ts"] },
      { exec: async () => ({ ok: false, output: "vitals_cli.py not found" }) },
    );
    const { recorded, hotspots } = await runAudit(AUDIT_RUNNERS, withRanking);
    expect(recorded.find((r) => r.module === "M3")?.status).toBe("ran");
    expect(hotspots).toEqual(["core/checkout.ts", "core/pay.ts"]);
  });

  it("M3 pass artifact without a ranking yields no hotspots — enrichment simply does not fire", async () => {
    const noRanking = withPass("M3", { pass: "vitals" }, { exec: async () => ({ ok: false, output: "vitals_cli.py not found" }) });
    expect((await runAudit(AUDIT_RUNNERS, noRanking)).hotspots).toBeUndefined();
  });

  // The core guard: a stale or mismatched artifact must NOT yield ran — the probe falls back to its
  // honest not-run status and says the artifact was rejected.
  it("a STALE artifact does not yield ran — M1 falls back to partial and reports the rejection", async () => {
    const stale = withPass("M1", { generatedAt: iso(400 * DAY) });
    const m1 = await status(AUDIT_RUNNERS, stale, "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.reason).toMatch(/rejected: pass artifact for M1 is stale/);
  });

  // GitLab #1583 — the MEASURED 2026-10-27 shape: schema applied, both teams seeded, `npm run build`
  // failed on one route. The reason used to stop at the console; it must reach the rendered M2 row,
  // with BOLA stated NOT ASSESSED, and M2 must stay Not assessed rather than read as a pass.
  it("carries a Prisma no-boot reason from runPrismaDynamicValidation to the rendered M2 row (#1583)", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-1583-target-"));
    const artifacts = join(target, "artifacts");
    try {
      const build = "npm run build failed: ./app/api/teams/[slug]/members/route.js:1:1 Module parse failed: Unexpected token";
      const result = runPrismaDynamicValidation({
        targetDir: target,
        layout: { schemaPath: join(target, "prisma", "schema.prisma"), migrationsDir: null, scripts: { build: "next build", start: "next start" } },
        artifactsDir: artifacts,
        now: () => new Date().toISOString(),
        runner: {
          standUpDb: () => ({ ok: true, output: "schema applied (prisma db push); two teams seeded" }),
          runApp: () => ({ ok: false, output: build }),
          pentest: (coverage) => ({ ok: true, findings: [], output: `app-route probes not run (coverage=${coverage}, app not booted)` }),
        },
      });
      expect(result.artifactPath).toBeNull();
      expect(existsSync(join(artifacts, "M2.pass.json"))).toBe(false);
      const context = ctx({
        targetDir: target,
        artifactsDir: artifacts,
        now: Date.now(),
        exists: (p) => (p.startsWith(artifacts) ? existsSync(p) : true),
        readArtifact: (p) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : undefined),
      });
      const audit = await runAudit(AUDIT_RUNNERS, context);
      const m2 = audit.recorded.find((r) => r.module === "M2");
      expect(m2?.status).toBe("requires-live-run");
      expect(m2?.reason).toContain(build);
      expect(m2?.reason).toMatch(/authenticated cross-tenant BOLA probe \(M2-APP-XTENANT-BOLA\) — did NOT run: cross-tenant isolation through the app's routes is NOT ASSESSED/);
      const htmlPath = join(target, "report.html");
      await renderReport(assembleEngagementDocument(audit.recorded, context.env, audit.findings, m5137Meta), { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("members/route.js:1:1 Module parse failed");
      expect(html).toContain("cross-tenant isolation through the app");
      expect(html).toContain("NOT ASSESSED on this engagement, not clean");
    } finally { rmSync(target, { recursive: true, force: true }); }
  });

  // GitLab #2082: the pen-test's explore child runs with the stand-up's engagement sessions in its environment, and its
  // failing output was quoted unredacted into M2.not-assessed.json and the client's M2 row. A cookie matches no pattern,
  // so only the stand-up's own values hide it. Made-up values; the stand-up hands them over as credentialEnvironment.
  it("carries a failing Supabase stand-up's reason to the rendered M2 row with the stand-up's credentials hidden (GitLab #2082)", async () => {
    const target = mkdtempSync(join(tmpdir(), "harvey-2082-target-"));
    const artifacts = join(target, "artifacts");
    const cookieA = "sb-127-auth-token=base64-Zq9FakeSessionCookieTenantA";
    const cookieB = "base64-Zq9FakeSessionCookieTenantB";
    const jwtA = "Zq9FakeAppSessionTokenTenantA";
    try {
      const layout = { migrationDirs: [join(target, "supabase", "migrations")], schemaFiles: [], scripts: { dev: "next dev", build: "next build" }, externalSeamDeps: [] };
      const explore = [
        "pentest.ts explore failed: GET /rest/v1/documents as tenant A returned 401 (connection reset by peer)",
        "retrying with the session base64-Zq9FakeSessionCookieTenantA",
        `cookie header: ${cookieA}; tenant B ${cookieB}`,
        `bearer for the app: ${jwtA} and a key ghp_Zq9FakeGithubTokenValue0123456789`,
      ].join("\n");
      const result = runDynamicValidation({
        targetDir: target,
        layout,
        plan: buildProvisioningPlan(layout, "create table documents (id uuid primary key, tenant_id uuid not null);", target),
        artifactsDir: artifacts,
        now: () => new Date().toISOString(),
        runner: {
          standUpDb: () => ({ ok: true, output: "stood up 1/1 scoped table(s)" }),
          runApp: () => ({ ok: true, output: "app booted" }),
          pentest: () => ({ ok: false, findings: [], output: explore }),
          credentialEnvironment: () => ({ HARVEY_APP_COOKIE_A: cookieA, HARVEY_APP_COOKIE_B: cookieB, HARVEY_APP_JWT_A: jwtA, PATH: "/usr/bin" }),
        },
      });
      expect(result.artifactPath).toBeNull();
      const record = JSON.parse(readFileSync(result.notAssessedPath!, "utf8")) as { reason: string };
      const context = ctx({
        targetDir: target,
        artifactsDir: artifacts,
        now: Date.now(),
        exists: (p) => (p.startsWith(artifacts) ? existsSync(p) : true),
        readArtifact: (p) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : undefined),
      });
      const audit = await runAudit(AUDIT_RUNNERS, context);
      const m2 = audit.recorded.find((r) => r.module === "M2");
      expect(m2?.status).toBe("requires-live-run");
      const htmlPath = join(target, "report.html");
      await renderReport(assembleEngagementDocument(audit.recorded, context.env, audit.findings, m5137Meta), { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      for (const text of [record.reason, m2?.reason ?? "", html]) {
        for (const secret of ["Zq9FakeSessionCookieTenantA", "Zq9FakeSessionCookieTenantB", jwtA, "ghp_Zq9FakeGithubTokenValue0123456789"]) expect(text).not.toContain(secret);
      }
      // The failing command and its non-secret error text stay; the wording does not change.
      for (const text of [record.reason, m2?.reason ?? "", html]) {
        expect(text).toContain("pen-test failed against the local stack: pentest.ts explore failed: GET /rest/v1/documents as tenant A returned 401 (connection reset by peer)");
        expect(text).toContain("NOT ASSESSED on this engagement, not clean");
      }
      expect(m2?.reason).toContain("retrying with the session [REDACTED]");
    } finally { rmSync(target, { recursive: true, force: true }); }
  });

  // GitLab #2954: a migrations source that is a link out of the audited tree is refused at the stand-up, and the refusal
  // reaches the rendered M2 row: as the not-assessed reason when nothing could be stood up, and in the pass summary the
  // row names (with the scope ledger row) when another project was. The outside schema reaches neither.
  describe("carries a refused migrations source to the rendered M2 row (GitLab #2954)", () => {
    const refused = (name: string): string => `${name} (present, a link that leaves the audited tree, not read)`;
    const outsideSql = "create table tenants (\n  id uuid primary key\n);\ncreate table outside_canary_rows (\n  id uuid primary key,\n  tenant_id uuid not null\n);\n";
    const standUpAndRender = async (build: (target: string, outside: string) => void) => {
      const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-2954-report-")));
      const target = join(base, "target");
      const outside = join(base, "outside");
      const artifacts = join(base, "artifacts");
      mkdirSync(join(outside, "migrations"), { recursive: true });
      writeFileSync(join(outside, "migrations", "0001_outside.sql"), outsideSql);
      mkdirSync(target, { recursive: true });
      build(target, outside);
      try {
        runMultiProjectDynamicValidation({
          targetDir: target,
          layout: readRepoLayout(target, target),
          tree: target,
          artifactsDir: artifacts,
          now: () => new Date().toISOString(),
          makeProject: () => ({
            runner: { standUpDb: () => ({ ok: true, output: "stood up" }), runApp: () => ({ ok: true, output: "app booted" }), pentest: () => ({ ok: true, findings: [], output: "" }) },
            stop: () => {},
          }),
        });
        const context = ctx({
          targetDir: target,
          artifactsDir: artifacts,
          now: Date.now(),
          exists: (p) => (p.startsWith(artifacts) ? existsSync(p) : true),
          readArtifact: (p) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : undefined),
        });
        const audit = await runAudit(AUDIT_RUNNERS, context);
        const m2 = audit.recorded.find((r) => r.module === "M2");
        const document = assembleEngagementDocument(audit.recorded, context.env, audit.findings, m5137Meta);
        const htmlPath = join(base, "report.html");
        await renderReport(document, { htmlPath });
        return { m2, document: JSON.stringify(document), html: readFileSync(htmlPath, "utf8"), outside };
      } finally { rmSync(base, { recursive: true, force: true }); }
    };

    it("names a linked-out supabase/migrations as not read on the not-assessed M2 row, not as a project with no migrations", async () => {
      const { m2, document, html, outside } = await standUpAndRender((target, outsideDir) => {
        mkdirSync(join(target, "supabase"));
        symlinkSync(join(outsideDir, "migrations"), join(target, "supabase", "migrations"));
      });
      expect(m2?.status).toBe("requires-live-run");
      for (const text of [m2?.reason ?? "", document, html]) {
        expect(text).toContain(refused("supabase/migrations/"));
        expect(text).toContain("this is not a finding that the project has no migrations");
        expect(text).not.toContain("outside_canary_rows");
        expect(text).not.toContain(outside);
      }
    });

    it("names a linked-out project folder in the pass summary and scope ledger when another project stood up", async () => {
      const { m2, document, html, outside } = await standUpAndRender((target, outsideDir) => {
        mkdirSync(join(target, "apps", "a", "supabase", "migrations"), { recursive: true });
        writeFileSync(join(target, "apps", "a", "supabase", "migrations", "0001_init.sql"), "create table tenants (\n  id uuid primary key\n);\n");
        mkdirSync(join(outsideDir, "project", "supabase"), { recursive: true });
        symlinkSync(join(outsideDir, "migrations"), join(outsideDir, "project", "supabase", "migrations"));
        symlinkSync(join(outsideDir, "project"), join(target, "apps", "b"));
      });
      expect(m2?.status).not.toBe("requires-live-run");
      expect(m2?.detail).toContain(refused("apps/b/"));
      for (const text of [document, html]) {
        expect(text).toContain(refused("apps/b/"));
        expect(text).toContain("folders or files found and not read");
        expect(text).not.toContain("outside_canary_rows");
        expect(text).not.toContain(outside);
      }
    });
  });

  // GitLab #2082 criterion 3: a record an older run wrote unredacted is redacted again where the row reads it.
  it("redacts a not-assessed record an older run wrote unredacted, where the M2 row reads it (GitLab #2082)", async () => {
    const previous = process.env.HARVEY_APP_COOKIE_A;
    process.env.HARVEY_APP_COOKIE_A = "base64-Zq9OlderRunCookieValue";
    try {
      const reason = "M2 dynamic validation (Supabase path) produced no probe evidence on this target: pen-test failed against the local stack: pentest.ts explore failed: session base64-Zq9OlderRunCookieValue rejected at /target/src/app.ts, key ghp_Zq9FakeGithubTokenValue0123456789. Nothing was probed";
      const context = ctx({ artifactsDir: "/artifacts", now: NOW, readArtifact: (p: string) => (p.endsWith("M2.not-assessed.json") ? { module: "M2", target: "/target", generatedAt: iso(DAY), reason, provenance: "MEASURED", falsifier: "re-run" } : undefined) });
      const m2 = await status(AUDIT_RUNNERS, context, "M2");
      expect(m2?.reason).toContain("pentest.ts explore failed: session [REDACTED] rejected at <target>/src/app.ts, key [REDACTED]. Nothing was probed");
    } finally {
      if (previous === undefined) delete process.env.HARVEY_APP_COOKIE_A;
      else process.env.HARVEY_APP_COOKIE_A = previous;
    }
  });

  // GitLab #2411: recordedReason redacts an older run's record with the held values; one that is a credential's anchor
  // no longer takes the anchor away from the pattern rules.
  it.each(HELD_ANCHORS)("recordedReason hides the secret after a held %s (GitLab #2411)", async (_name, held, text, secret) => {
    for (const [name, value] of Object.entries(held)) vi.stubEnv(name, value);
    try {
      const reason = `M2 dynamic validation (Supabase path) produced no probe evidence on this target: pen-test failed: ${text}. Nothing was probed`;
      const context = ctx({ artifactsDir: "/artifacts", now: NOW, readArtifact: (p: string) => (p.endsWith("M2.not-assessed.json") ? { module: "M2", target: "/target", generatedAt: iso(DAY), reason, provenance: "MEASURED", falsifier: "re-run" } : undefined) });
      const m2 = await status(AUDIT_RUNNERS, context, "M2");
      expect(m2?.reason).toContain("pen-test failed:");
      expect(m2?.reason).not.toContain(secret);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  // GitLab #2433: the held `postgres` (the local Supabase default) blanked the client's own names in probe reasons and
  // output excerpts. The target below really holds `src/lib/postgres.ts` and `postgresClient`.
  describe("probe reasons and excerpts keep the project's own names for an ordinary held word (GitLab #2433)", () => {
    const LOCAL_URL = "postgresql://postgres:postgres@127.0.0.1:54322/postgres";
    const made: string[] = [];
    const target = (): string => {
      const dir = realpathSync(mkdtempSync(join(tmpdir(), "own-names-")));
      made.push(dir);
      mkdirSync(join(dir, "src/lib"), { recursive: true });
      writeFileSync(join(dir, "src/lib/postgres.ts"), "export const postgresClient = 1;\n");
      return dir;
    };
    afterEach(() => {
      vi.unstubAllEnvs();
      for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
    });
    const failedVitals = (dir: string, output: string) => runAudit(AUDIT_RUNNERS, ctx({
      targetDir: dir,
      exec: async (_command, argv) => argv.join(" ").includes("hotspot-scan.ts") ? { ok: false, output } : cleanRun(argv),
    })).then((run) => run.recorded.find((row) => row.module === "M3")?.reason ?? "");
    const recorded = (dir: string, reason: string, env: Record<string, string>) => {
      for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
      return status(AUDIT_RUNNERS, ctx({
        targetDir: dir,
        artifactsDir: "/artifacts",
        now: Date.parse("2026-07-17T12:00:00Z"),
        readArtifact: (p: string) => p.endsWith("M2.not-assessed.json") ? { module: "M2", target: dir, generatedAt: "2026-07-16T12:00:00Z", reason, provenance: "MEASURED", falsifier: "re-run" } : undefined,
      }), "M2").then((row) => row?.reason ?? "");
    };

    it("keeps a cited path and the identifier its file holds, through trimOut (child output)", async () => {
      vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
      const reason = await failedVitals(target(), "boom in src/lib/postgres.ts:12 (postgresClient) and postgresWorker");
      expect(reason).toContain("src/lib/postgres.ts:12 (postgresClient)");
      expect(reason).toContain("[REDACTED]Worker");
    });

    it("keeps a cited path and the identifier its file holds, through recordedReason", async () => {
      const reason = await recorded(target(), "produced no probe evidence: crash in src/lib/postgres.ts:12 (postgresClient), then postgresWorker", { SUPABASE_DB_URL: LOCAL_URL });
      expect(reason).toContain("src/lib/postgres.ts:12 (postgresClient)");
      expect(reason).toContain("[REDACTED]Worker");
    });

    // 411-R1-1, 411-S1-2: a cited file that holds the word must not take the cover off a pattern anchor, a URL's userinfo or
    // a dependency's name, in either function, against a real target.
    const both = async (dir: string, text: string, env: Record<string, string>): Promise<string[]> => {
      for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
      return [await failedVitals(dir, text), await recorded(dir, `x ${text}`, {})];
    };
    const withFiles = (files: Record<string, string>): string => {
      const dir = target();
      for (const [path, text] of Object.entries(files)) {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), text);
      }
      return dir;
    };

    it("hides the secret after a held `password` when the cited file holds the word", async () => {
      const dir = withFiles({ "src/auth/login.ts": "export const label = 'password';\n" });
      for (const reason of await both(dir, "src/auth/login.ts:42 login failed with password=Pr0dS3cretVal", { DB_PASSWORD: "password" })) {
        expect(reason).not.toContain("Pr0dS3cretVal");
      }
    });

    it("hides a URL's userinfo when the held word is its scheme and the cited file holds the word", async () => {
      const dir = withFiles({ "src/db.ts": "import postgres from 'postgres';\n" });
      for (const reason of await both(dir, "Error at src/db.ts:2 connect postgres://admin:Pr0dPassw0rdX@db.prod.example.com:5432/app refused", { SUPABASE_DB_URL: LOCAL_URL })) {
        expect(reason).not.toContain("Pr0dPassw0rdX");
      }
    });

    it("hides a bare held word that only a dependency file, or a file at the target root, holds", async () => {
      const dir = withFiles({ "node_modules/pg/lib/client.js": "// postgres\\n", sunshine: "x\\n" });
      const [dependency, root] = [await both(dir, "at Client (node_modules/pg/lib/client.js:12) user postgres", { SUPABASE_DB_URL: LOCAL_URL }), await both(dir, "value was sunshine", { DB_PASSWORD: "sunshine" })];
      for (const reason of dependency) expect(reason).toContain("user [REDACTED]");
      for (const reason of root) expect(reason).toContain("value was [REDACTED]");
    });

    // 411-R2-2: the one case the dependency filter decides is a longer name that only a dependency file holds.
    it("hides a longer name that only a dependency file holds", async () => {
      const dir = withFiles({ "node_modules/pg/lib/client.js": "export const postgresPool = 1;\n" });
      for (const reason of await both(dir, "at Client (node_modules/pg/lib/client.js:12) postgresPool", { SUPABASE_DB_URL: LOCAL_URL })) {
        expect(reason).toContain("[REDACTED]Pool");
      }
    });

    // GitLab #2460: a dependency is judged by the path's real place inside the target and case-insensitively, so each of
    // these files holds `postgresClient` and none vouches for it. The control row is a project file holding the same word.
    describe("a dependency path vouches for no name, however it is written (GitLab #2460)", () => {
      const DEPENDENCY = "export const postgresClient = 1, postgresPool = 2;\n";
      const dependencyTarget = (): string => {
        const dir = withFiles({
          "node_modules/pg/lib/client.js": DEPENDENCY,
          "node_modules/pg/lib/postgres-pool.js": DEPENDENCY,
          ".yarn/cache/pg/lib/client.js": DEPENDENCY,
          "jspm_packages/npm/pg/lib/client.js": DEPENDENCY,
          "env/pyvenv.cfg": "home = /usr/bin\n",
          "env/lib/pgdriver/client.py": DEPENDENCY,
          "src/env/client.ts": DEPENDENCY,
        });
        symlinkSync(join(dir, "node_modules/pg/lib/client.js"), join(dir, "deplink.js"));
        symlinkSync(join(dir, "node_modules/pg"), join(dir, "pglink"));
        return dir;
      };
      it.each([
        ["a mixed-case Node_Modules folder", "at Client (Node_Modules/pg/lib/client.js:12) postgresClient"],
        ["a file link into node_modules", "at Client (deplink.js:12) postgresClient"],
        ["a folder link into node_modules", "at Client (pglink/lib/client.js:12) postgresClient"],
        ["a .yarn cache file", "at Client (.yarn/cache/pg/lib/client.js:12) postgresClient"],
        ["a jspm_packages file", "at Client (jspm_packages/npm/pg/lib/client.js:12) postgresClient"],
        ["a file in a virtual environment named env", "at Client (env/lib/pgdriver/client.py:12) postgresClient"],
        ["a node_modules file, for a longer name than the held word", "at Client (node_modules/pg/lib/client.js:12) postgresClient"],
      ])("hides the name when only %s holds it, through trimOut and recordedReason", async (_case, text) => {
        // Its own target: on a case-insensitive filesystem `Node_Modules` and `node_modules` are one folder.
        const dir = text.includes("Node_Modules") ? withFiles({ "Node_Modules/pg/lib/client.js": DEPENDENCY }) : dependencyTarget();
        for (const reason of await both(dir, text, { SUPABASE_DB_URL: LOCAL_URL })) expect(reason).toContain(") [REDACTED]Client");
      });
      it("hides a name that is a path through a folder link into node_modules", async () => {
        for (const reason of await both(dependencyTarget(), "failed at pglink/lib/postgres-pool.js:3", { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("pglink/lib/[REDACTED]-pool.js:3");
        }
      });
      // One text, several cited files: the project file vouches for its own name and the linked dependency for none.
      it.each([false, true])("keeps only the name the project file holds when a dependency link is cited beside it (reversed: %s)", async (reversed) => {
        const parts = ["at Client (deplink.js:12) postgresPool", "at run (src/lib/postgres.ts:3) postgresClient"];
        for (const reason of await both(dependencyTarget(), (reversed ? [...parts].reverse() : parts).join("\n"), { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("(deplink.js:12) [REDACTED]Pool");
          expect(reason).toContain("(src/lib/postgres.ts:3) postgresClient");
        }
      });
      // 432-R1-1: the folders the target is checked out under are not part of the judgment. Each parent is its own
      // temporary folder, since `Vendor` and `vendor` are one folder on a case-insensitive filesystem.
      it.each(["Vendor", "Pods", "vendor", "node_modules"])("keeps the project's own path when the target is checked out under a folder named %s", async (parent) => {
        const outer = realpathSync(mkdtempSync(join(tmpdir(), "own-names-parent-")));
        made.push(outer);
        const dir = join(outer, parent, "app");
        mkdirSync(join(dir, "src/lib"), { recursive: true });
        writeFileSync(join(dir, "src/lib/postgres.ts"), "export const postgresClient = 1;\n");
        for (const reason of await both(dir, `failed in ${dir}/src/lib/postgres.ts:12`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("<target>/src/lib/postgres.ts:12");
          expect(reason).not.toContain(parent);
        }
      });
      it("keeps the name a project file holds, even in a folder named env that is not a virtual environment", async () => {
        for (const reason of await both(dependencyTarget(), "at Client (src/env/client.ts:12) postgresClient", { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("(src/env/client.ts:12) postgresClient");
        }
      });
    });

    // GitLab #2465: only a cited file that can vouch counts toward the limit of 16, so the output a failing tool prints
    // before its citation (stack frames, timings) no longer blanks the name it cites.
    // !449 review rounds 3 and 4 (449-S3-1, 449-R4-1, 449-S4-1): rewriting the run's paths before the redactor read the
    // text took away the label a pattern needs, split a held value, or printed a folder outside the target. The redactor
    // reads the child's output as given and the paths are written after, as on main, so each value stays out of the
    // coverage rows, the audit context and the findings JSON, HTML and SARIF. Made-up values; a crash shares the run.
    describe("a child output's paths are written only after its values are hidden (!449 rounds 3-4)", () => {
      const scratch = tmpdir().replace(/\/$/, "");
      const cap = `${scratch}/harvey-audit-Ab3dE9`;
      const checkout = (): { dir: string; real: string; outer: string } => {
        const outer = realpathSync(mkdtempSync(join(tmpdir(), "own-names-order-")));
        made.push(outer);
        const real = join(outer, "acme-api-token");
        mkdirSync(join(real, "src"), { recursive: true });
        writeFileSync(join(real, "src", "db.ts"), "export const db = 1;\n");
        symlinkSync(real, join(outer, "lnk"));
        return { dir: join(outer, "lnk"), real, outer };
      };
      it.each([
        ["a path-valued secret followed by its value", (c: { dir: string }) => `cannot parse ${c.dir}/secrets/db_password: Zq9OrderValueA1`, "Zq9OrderValueA1"],
        ["two held values that overlap", (c: { dir: string }) => `key ${c.dir}/deploy/id_rsa-Zq9TokenTail2502 rejected`, "Zq9TokenTail2502"],
        ["a JSON label after a capture path", () => `{"out":"${cap}/M3.json","api_key": "Zq9OrderValueA3"}`, "Zq9OrderValueA3"],
        ["a label that is a capture path's last segment, then `: `", () => `read ${cap}/password: Zq9OrderValueA4`, "Zq9OrderValueA4"],
        ["a label that is a capture path's last segment, then `= `", () => `read ${cap}/token= Zq9OrderValueB1`, "Zq9OrderValueB1"],
        ["a label that is a capture path's last segment, then ` = `", () => `read ${cap}/password = Zq9OrderValueB2`, "Zq9OrderValueB2"],
        ["a label that is a capture path's last segment, then ` :`", () => `read ${cap}/password :Zq9OrderValueB3`, "Zq9OrderValueB3"],
        ["a label that is a capture path's last segment, then `:` and a tab", () => `read ${cap}/password:\tZq9OrderValueB4`, "Zq9OrderValueB4"],
        ["a label that is a capture path's last segment, then `=` and a tab", () => `read ${cap}/api_key=\tZq9OrderValueB5`, "Zq9OrderValueB5"],
        ["a capture path ending in a label as a JSON key", () => `{"${cap}/password": "Zq9OrderValueB6"}`, "Zq9OrderValueB6"],
        ["a folder outside the target after a capture path", (c: { outer: string }) => `--files=${cap}/M3.json,${c.outer}/operator-notes/x.txt`, "operator-notes"],
        ["a folder outside the target in JSON after a capture path", (c: { outer: string }) => `{"out":"${cap}/M3.json","home":"${c.outer}/operator-home"}`, "operator-home"],
        ["a value after the real folder of a linked target named with a label", (c: { real: string }) => `cannot open ${c.real} Zq9OrderValueC1`, "Zq9OrderValueC1"],
        ["a value after `: ` and that real folder", (c: { real: string }) => `${c.real}: Zq9OrderValueC2`, "Zq9OrderValueC2"],
        ["a value after a temp folder named with a label", () => `${scratch}/harvey-scan-apikey Zq9OrderValueD1`, "Zq9OrderValueD1"],
        ["a value after /tmp/harvey-scan-secret", () => "/tmp/harvey-scan-secret Zq9OrderValueD2", "Zq9OrderValueD2"],
        ["a value after /private/tmp/harvey-scan-apikey: ", () => "/private/tmp/harvey-scan-apikey: Zq9OrderValueD3", "Zq9OrderValueD3"],
      ])("hides %s", async (_shape, text, secret) => {
        const c = checkout();
        vi.stubEnv("DB_PASSWORD_FILE", `${c.dir}/secrets/db_password`);
        vi.stubEnv("GOOGLE_APPLICATION_CREDENTIALS", `${c.dir}/deploy/id_rsa`);
        vi.stubEnv("DEPLOY_TOKEN", "rsa-Zq9TokenTail2502");
        const engineRoot = join(c.outer, "engine");
        mkdirSync(engineRoot);
        const capture = beginFreshAuditContext({ target: c.dir, configuration: {}, engineRoot });
        const runners = AUDIT_RUNNERS.map((runner) => runner.module === "M4" ? { ...runner, run: () => { throw new Error(`connect failed at ${c.dir}/src/db.ts:4`); } } : runner);
        const run = await runAudit(runners, ctx({
          targetDir: c.dir,
          retainModuleResult: (module, reports) => capture.observeModule(module, reports),
          exec: async (_command, argv) => argv.join(" ").includes("hotspot-scan.ts") ? { ok: false, output: text(c as never) } : cleanRun(argv),
        }));
        const context = capture.finish([]);
        const document = assembleEngagementDocument(run.recorded, { connected: false, dynamic: false, llm: false }, run.findings, m5137Meta, undefined, undefined, undefined, context);
        const surfaces = [JSON.stringify(run.recorded), JSON.stringify(context.provenance), JSON.stringify(context.limitations), buildHtml(document), JSON.stringify(document), JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }))];
        for (const surface of surfaces) expect(surface).not.toContain(secret);
      });
    });

    describe("a long output before the citation keeps the cited name (GitLab #2465)", () => {
      const frames = Array.from({ length: 20 }, (_, i) => `    at step${i} (node_modules/vitest/dist/chunk-${i}.js:${i + 1}:5)`).join("\n");
      const timings = `timings ${Array.from({ length: 16 }, (_, i) => `${i + 1}.5ms`).join(" ")}`;
      const missing = Array.from({ length: 16 }, (_, i) => `src/gone-${i}.ts:1`).join("\n");
      it.each([
        ["20 stack-frame lines", frames],
        ["a line of 16 timings", timings],
        ["16 cited files the target does not hold", missing],
      ])("keeps the issue's example after %s, through trimOut and recordedReason", async (_case, before) => {
        for (const reason of await both(target(), `${before}\nError in src/lib/postgres.ts:12 (postgresClient)`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("src/lib/postgres.ts:12 (postgresClient)");
        }
      });
      it("keeps the name when the file is cited as ./src/lib/postgres.ts", async () => {
        for (const reason of await both(target(), `${timings}\nError in ./src/lib/postgres.ts:12 (postgresClient)`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("./src/lib/postgres.ts:12 (postgresClient)");
        }
      });
      // 432-R1-2: one file cited 16 ways (spellings, or links to it) is one file, so it does not use the limit up.
      it.each([
        ["16 spellings", () => Array.from({ length: 16 }, (_, i) => `src/${"./".repeat(i)}lib/own.ts:1`)],
        ["16 links", (dir: string) => Array.from({ length: 16 }, (_, i) => {
          symlinkSync(join(dir, "src/lib/own.ts"), join(dir, `src/lib/alias-${i}.ts`));
          return `src/lib/alias-${i}.ts:1`;
        })],
      ])("keeps the name cited after one project file cited as %s", async (_case, cite) => {
        const dir = target();
        writeFileSync(join(dir, "src/lib/own.ts"), "export const n = 1;\n");
        for (const reason of await both(dir, `${cite(dir).join("\n")}\nError in src/lib/postgres.ts:12 (postgresClient)`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("src/lib/postgres.ts:12 (postgresClient)");
        }
      });
      it("still counts at most 16 files that can vouch, in the order they are cited", async () => {
        const dir = target();
        for (let i = 0; i < 16; i++) writeFileSync(join(dir, `src/lib/own-${i}.ts`), "export const n = 1;\n");
        const own = Array.from({ length: 16 }, (_, i) => `src/lib/own-${i}.ts:1`).join("\n");
        for (const reason of await both(dir, `${own}\nError in src/lib/postgres.ts:12 (postgresClient)`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("src/lib/postgres.ts:12 ([REDACTED]Client)");
        }
      });
    });

    // GitLab #2501: a file cited by its absolute path (a stack frame's) vouched for nothing, so the identifier beside a kept
    // project path was blanked. It vouches now exactly as its target-relative form does, and only inside the target.
    describe("a file cited by its absolute path vouches as its target-relative form does (GitLab #2501)", () => {
      const outsideTarget = (): string => {
        const dir = mkdtempSync(join(tmpdir(), "own-names-outside-"));
        made.push(dir);
        mkdirSync(join(dir, "src/lib"), { recursive: true });
        writeFileSync(join(dir, "src/lib/postgres.ts"), "export const postgresClient = 1, postgresPool = 2;\n");
        return dir;
      };
      it.each([
        ["as given", (dir: string) => dir],
        ["as its real path", (dir: string) => realpathSync(dir)],
      ])("keeps the name a file cited by its absolute path %s holds, through trimOut and recordedReason", async (_case, root) => {
        const dir = target();
        for (const reason of await both(dir, `at x (${root(dir)}/src/lib/postgres.ts:12:5) postgresClient`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain("<target>/src/lib/postgres.ts:12:5) postgresClient");
        }
      });
      it.each([
        ["outside the target", (_dir: string, outside: string) => `${outside}/src/lib/postgres.ts`],
        ["that leaves the target through `..`", (dir: string, outside: string) => `${dir}/../${basename(outside)}/src/lib/postgres.ts`],
        ["in node_modules", (dir: string) => `${dir}/node_modules/pg/lib/client.js`],
        ["linked into node_modules", (dir: string) => `${dir}/deplink.js`],
      ])("hides the name when the only absolute citation is a file %s", async (_case, cite) => {
        const dir = withFiles({ "node_modules/pg/lib/client.js": "export const postgresClient = 1;\n" });
        symlinkSync(join(dir, "node_modules/pg/lib/client.js"), join(dir, "deplink.js"));
        for (const reason of await both(dir, `at x (${cite(dir, outsideTarget())}:12:5) postgresClient`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain(":12:5) [REDACTED]Client");
        }
      });
      it("hides the name when the target's root part holds the held word", async () => {
        const outer = realpathSync(mkdtempSync(join(tmpdir(), "own-names-parent-")));
        made.push(outer);
        const dir = join(outer, "postgres-home", "app");
        mkdirSync(join(dir, "src/lib"), { recursive: true });
        writeFileSync(join(dir, "src/lib/postgres.ts"), "export const postgresClient = 1;\n");
        for (const reason of await both(dir, `at x (${dir}/src/lib/postgres.ts:12:5) postgresClient`, { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain(":12:5) [REDACTED]Client");
          expect(reason).not.toContain("postgres-home");
        }
      });
      // One text, two absolute citations: the file inside the target vouches for its name, the one outside for none.
      it.each([false, true])("keeps only the name the file inside the target holds when a file outside is cited beside it (reversed: %s)", async (reversed) => {
        const dir = target();
        const parts = [`at a (${outsideTarget()}/src/lib/postgres.ts:1:1) postgresPool`, `at b (${dir}/src/lib/postgres.ts:3:1) postgresClient`];
        for (const reason of await both(dir, (reversed ? [...parts].reverse() : parts).join("\n"), { SUPABASE_DB_URL: LOCAL_URL })) {
          expect(reason).toContain(":1:1) [REDACTED]Pool");
          expect(reason).toContain("<target>/src/lib/postgres.ts:3:1) postgresClient");
        }
      });
    });

    // The !432 round-2 note on GitLab #2502: on a case-insensitive filesystem one file cited in 16 letter cases was 16
    // files to the limit, since Node's realpathSync keeps the case as written. Linux's filesystems are case-sensitive, where
    // the other spellings name no file and the row has nothing to measure.
    it("counts one file cited in 16 letter cases once, on a case-insensitive filesystem", async ({ skip }) => {
      const dir = target();
      writeFileSync(join(dir, "src/lib/own.ts"), "export const n = 1;\n");
      if (!existsSync(join(dir, "src/lib/OWN.ts"))) return skip();
      const spellings = Array.from({ length: 16 }, (_, i) => [..."libown"].map((letter, bit) => (i >> bit) & 1 ? letter.toUpperCase() : letter).join(""));
      const cited = spellings.map((word) => `src/${word.slice(0, 3)}/${word.slice(3)}.ts:1`).join("\n");
      for (const reason of await both(dir, `${cited}\nError in src/lib/postgres.ts:12 (postgresClient)`, { SUPABASE_DB_URL: LOCAL_URL })) {
        expect(reason).toContain("src/lib/postgres.ts:12 (postgresClient)");
      }
    });

    // GitLab #2501 and #2502 through one run: the reasons reach the coverage table, the audit context (Scope limitation
    // lines, Module observations Reason column) and the rendered report, and each place prints the same text. `cut` cites
    // its file before 400 characters the 200-character excerpt drops; `absolute` cites its file by absolute path.
    it.each([false, true])("prints the same reason in the coverage table, the audit context and the report for a cut citation and an absolute one (reversed: %s)", async (reversed) => {
      vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
      const dir = target();
      const engineRoot = mkdtempSync(join(tmpdir(), "own-names-engine-"));
      made.push(engineRoot);
      const bearer = "Zq9BearerTokenValue2502abcdef";
      const cut = `Error in src/lib/postgres.ts:12 token=${bearer}\n${"x".repeat(400)}\nthen postgresClient failed`;
      const absolute = `at x (${dir}/src/lib/postgres.ts:12:5) postgresClient Authorization: Bearer ${bearer}`;
      const [m3, quality] = reversed ? [absolute, cut] : [cut, absolute];
      const capture = beginFreshAuditContext({ target: dir, configuration: {}, engineRoot });
      const run = await runAudit(AUDIT_RUNNERS, ctx({
        targetDir: dir,
        retainModuleResult: (module, reports) => capture.observeModule(module, reports),
        exec: async (_command, argv) => {
          const command = argv.join(" ");
          if (command.includes("hotspot-scan.ts")) return { ok: false, output: m3 };
          if (command.includes("quality-scan")) return { ok: true, output: quality, stderr: "" };
          return cleanRun(argv);
        },
      }));
      const context = capture.finish([]);
      const document = assembleEngagementDocument(run.recorded, { connected: false, dynamic: false, llm: false }, run.findings, m5137Meta, undefined, undefined, undefined, context);
      const html = buildHtml(document);
      const esc = (text: string): string => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      // The coverage row adds the probe's provenance and falsifier after the reason; the reason before it is the same text.
      const reasonOf = (module: AuditModule): string => (run.recorded.find((row) => row.module === module)?.reason ?? "").replace(/ \[[A-Z]+; falsifier: [^\]]*\]$/, "");
      for (const module of ["M3", "M4"] as const) {
        const reason = reasonOf(module);
        expect(reason).toMatch(/elided|postgres/);
        expect(context.provenance!.moduleObservations.find((row) => row.module === module)?.reason).toBe(reason);
        expect(context.limitations).toContain(`${module} (.): ${reason}`);
        expect(html).toContain(`<b>Reason:</b> ${esc(reason)}`);
        expect(html).toContain(`<b>Scope limitation</b> ${module} (.): ${esc(reason)}`);
        expect(html.split(esc(reason)).length - 1).toBeGreaterThanOrEqual(3);
      }
      const [cutModule, absoluteModule] = reversed ? ["M4", "M3"] as const : ["M3", "M4"] as const;
      expect(reasonOf(cutModule)).toContain("then [REDACTED]Client failed");
      expect(reasonOf(absoluteModule)).toContain("<target>/src/lib/postgres.ts:12:5) postgresClient");
      for (const output of [html, JSON.stringify(document), JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }))]) {
        expect(output).not.toContain(bearer);
        expect(output).not.toContain("54322");
      }
    });

    it("hides, in both functions, a value that is not ordinary, a word after a credential label, and a word no file of the target holds", async () => {
      const dir = target();
      vi.stubEnv("SUPABASE_DB_URL", LOCAL_URL);
      vi.stubEnv("SUPABASE_SERVICE_ROLE_KEY", "Zq9OwnNameKey2433");
      const text = "src/lib/postgres.ts:12 key Zq9OwnNameKey2433 password: postgres";
      for (const reason of [await failedVitals(dir, text), await recorded(dir, `x ${text}`, {})]) {
        expect(reason).toContain("src/lib/postgres.ts:12");
        expect(reason).not.toContain("Zq9OwnNameKey2433");
        expect(reason).toContain("password: [REDACTED]");
      }
      for (const reason of [await failedVitals(dir, "in postgresWorker"), await recorded(dir, "in postgresWorker", {})]) expect(reason).toContain("in [REDACTED]Worker");
    });
  });

  it("lets a fresh M2 pass outrank a not-assessed record, and ignores a stale or foreign record (#1583)", async () => {
    const record = (fields: Record<string, unknown>) => ({ module: "M2", target: "/target", generatedAt: iso(DAY), reason: "RECORDED-1583 app did not build", provenance: "MEASURED", falsifier: "re-run", ...fields });
    const withRecord = (fields: Record<string, unknown>, pass = false) => ctx({
      artifactsDir: "/artifacts",
      now: NOW,
      readArtifact: (p: string) =>
        p.endsWith("M2.not-assessed.json") ? record(fields) : pass && p.endsWith("M2.pass.json") ? { module: "M2", target: "/target", pass: "dynamic", generatedAt: iso(DAY) } : undefined,
    });
    expect((await status(AUDIT_RUNNERS, withRecord({}), "M2"))?.reason).toContain("RECORDED-1583");
    expect((await status(AUDIT_RUNNERS, withRecord({}, true), "M2"))?.reason).not.toContain("RECORDED-1583");
    expect((await status(AUDIT_RUNNERS, withRecord({ generatedAt: iso(400 * DAY) }), "M2"))?.reason).not.toContain("RECORDED-1583");
    expect((await status(AUDIT_RUNNERS, withRecord({ target: "/elsewhere" }), "M2"))?.reason).not.toContain("RECORDED-1583");
  });

  it("GitLab #2139: a generatedAt with 5,000 characters and a control character after the date reaches the M2 row as the normalised ISO string", async () => {
    const long = `16 July 2026 12:00:00 GMT (${"x".repeat(5000)}\u0007)`;
    const m2 = await status(AUDIT_RUNNERS, withPass("M2", { pass: "dynamic", generatedAt: long }), "M2");
    expect(m2?.detail).toContain("dynamic pass (2026-07-16T12:00:00.000Z)");
    expect(JSON.stringify(m2)).not.toContain("xxxxx");
    expect(JSON.stringify(m2)).not.toContain("u0007");
  });

  // GitLab #1753: an older pass must not outrank a newer measured failure in the same artifacts dir.
  it("a fresh M2 pass older than a fresh not-assessed record is not delivered as the current run, and the row names both timestamps (#1753)", async () => {
    const both = (passAge: number, recordAge: number) => ctx({
      artifactsDir: "/artifacts",
      now: NOW,
      readArtifact: (p: string) =>
        p.endsWith("M2.not-assessed.json")
          ? { module: "M2", target: "/target", generatedAt: iso(recordAge), reason: "RECORDED-1753 app did not boot", provenance: "MEASURED", falsifier: "re-run" }
          : p.endsWith("M2.pass.json") ? { module: "M2", target: "/target", pass: "dynamic", generatedAt: iso(passAge) } : undefined,
    });
    const newerRecord = await status(AUDIT_RUNNERS, both(3 * DAY, DAY), "M2");
    expect(newerRecord?.status).toBe("requires-live-run");
    expect(newerRecord?.reason).toContain("RECORDED-1753");
    expect(newerRecord?.reason).toContain(iso(3 * DAY));
    expect(newerRecord?.reason).toContain(iso(DAY));
    expect(newerRecord?.reason).toContain("was NOT used");
    const newerPass = await status(AUDIT_RUNNERS, both(DAY, 3 * DAY), "M2");
    expect(newerPass?.status).not.toBe("requires-live-run");
    expect(newerPass?.reason ?? "").not.toContain("RECORDED-1753");
  });

  it("a WRONG-TARGET artifact does not yield ran — M2 stays requires-live-run and flags the mismatch", async () => {
    const wrong = withPass("M2", { target: "/some-other-app" });
    const m2 = await status(AUDIT_RUNNERS, wrong, "M2");
    expect(m2?.status).toBe("requires-live-run");
    expect(m2?.reason).toMatch(/rejected:.*covers a different folder from the audited one/);
  });

  it("no artifacts dir ⇒ the #311/#356/#351 behaviour is exactly unchanged", async () => {
    // Regression guard for the existing flag-is-not-evidence tests: without an artifacts dir the
    // four probes must report precisely what they did before #416.
    const bare = (await runAudit(AUDIT_RUNNERS, ctx({ env: { connected: true, dynamic: true, llm: true } }))).recorded;
    expect(bare.find((r) => r.module === "M1")?.status).toBe("partial");
    expect(bare.find((r) => r.module === "M2")?.status).toBe("requires-live-run");
    expect(bare.find((r) => r.module === "M6")?.status).toBe("partial");
  });

  // #1042: record-pass accepted all ten modules while only four probes read the artifact, so a
  // recorded M7 Lighthouse pass was written and then silently dropped — no findings in the
  // deliverable, and an M7 row still asserting the tier "not run" while the evidence sat on disk.
  // The intent under test: a recorded pass for ANY module either reaches the deliverable or is
  // visibly rejected — never a silent drop.
  describe("every module record-pass accepts has a consumer (#1042)", () => {
    it("M7 merges a recorded Lighthouse pass's findings and stops asserting the CWV tier did not run", async () => {
      const lighthouse = withPass("M7", { pass: "lighthouse", findings: [{ id: "M7L-01" }, lighthouseScopeDisclosureFinding()] });
      const { recorded, findings } = await runAudit(AUDIT_RUNNERS, lighthouse);
      const m7 = recorded.find((r) => r.module === "M7");
      expect(findings.some((f) => (f as { id?: string }).id === "M7L-01")).toBe(true);
      expect(m7?.reason).not.toMatch(/Core Web Vitals were not measured/);
      expect(m7?.reason).toMatch(/Core Web Vitals WERE measured/);
    });

    // #274: lighthouse-scan records a pass even when it could not run (only the M7L-00 disclosure).
    // Narrating that as "WERE measured" put a false clean into the rendered client report.
    it("M7 does NOT claim CWV were measured when the recorded Lighthouse pass is only the M7L-00 unavailable disclosure (#274)", async () => {
      const unavailable = withPass("M7", { pass: "lighthouse", findings: [lighthouseUnavailableFinding("spawn /nonexistent/chrome ENOENT")] });
      const { recorded, findings } = await runAudit(AUDIT_RUNNERS, unavailable);
      const m7 = recorded.find((r) => r.module === "M7");
      expect(findings.some((f) => (f as { id?: string }).id === "M7L-00")).toBe(true);
      expect(m7?.reason).not.toMatch(/Core Web Vitals WERE measured/);
      expect(m7?.reason).toMatch(/Core Web Vitals were NOT measured/);
      expect(m7?.reason).not.toMatch(/Lighthouse\/CWV tier not run/);
    });

    it("M7 still claims CWV measured when a measured run's findings sit beside the scope disclosure (#274)", async () => {
      const measured = withPass("M7", { pass: "lighthouse", findings: [{ id: "M7L-01", taxonomy: "M7 — LCP over Core Web Vitals \"Good\" threshold" }, lighthouseScopeDisclosureFinding()] });
      const m7 = (await runAudit(AUDIT_RUNNERS, measured)).recorded.find((r) => r.module === "M7");
      expect(m7?.reason).toMatch(/Core Web Vitals WERE measured/);
      expect(m7?.reason).not.toMatch(/Core Web Vitals were NOT measured/);
    });

    // The status must NOT become `ran`: a Lighthouse pass is one of M7's three tiers.
    it("M7 stays partial on a recorded pass — one tier is not the whole module", async () => {
      expect((await status(AUDIT_RUNNERS, withPass("M7", { pass: "lighthouse" }), "M7"))?.status).toBe("partial");
    });

    it.each(["M4", "M5", "M8", "M9", "M10", "M11"] as const)("%s merges a recorded pass's findings and names it on the row", async (module) => {
      const recordedPass = withPass(module, { pass: "captured", findings: [{ id: `${module}-PASS-1` }] });
      const { recorded, findings } = await runAudit(AUDIT_RUNNERS, recordedPass);
      const row = recorded.find((r) => r.module === module);
      expect(findings.some((f) => (f as { id?: string }).id === `${module}-PASS-1`)).toBe(true);
      expect(`${row?.detail ?? ""} ${row?.reason ?? ""}`).toMatch(/recorded captured pass/);
    });

    // The pass contributes findings; it never UPGRADES the status to `ran` the way M1/M2/M3/M6's
    // does. A probe that could not run its own tiers becomes partial — something ran — not `ran`.
    it("a recorded pass lifts a not-run module to partial, never to ran", async () => {
      const noSource = withPass("M9", { pass: "captured", findings: [{ id: "M9-PASS-1" }] }, {
        exec: async (_c: string, argv: string[]) => (argv.includes("detect-static") ? { ok: true, output: "loaded 0 source files (0 product source, 0 config, 0 test/story) from /target" } : cleanRun(argv)),
      });
      const m9 = await status(AUDIT_RUNNERS, noSource, "M9");
      expect(m9?.status).toBe("partial");
      expect(m9?.reason).toMatch(/scanned 0 product source files/);
      expect(m9?.reason).toMatch(/not by itself evidence the module ran in full/);
    });

    it("a rejected artifact for a newly-wired module is named on the row, not ignored", async () => {
      const stale = withPass("M9", { generatedAt: iso(400 * DAY) });
      const m9 = await status(AUDIT_RUNNERS, stale, "M9");
      expect(`${m9?.detail ?? ""} ${m9?.reason ?? ""}`).toMatch(/rejected: pass artifact for M9 is stale/);
    });
  });
});

// #436: pii-classify emits report-schema Finding[] to --out, so a capturing run collects M10
// findings; the live tier can finally read `ran`, and the schema tier's partial reason shrinks to
// the honest gap that remains (rows not sampled), not a collection gap.
describe("M10 captures its classification findings (#436)", () => {
  const capture: Partial<RunContext> = {
    captureDir: "/cap",
    readFindings: (p: string) => (p.endsWith("M10.json") ? [{ id: "M10-01" } as never] : []),
  };

  it("schema tier stays partial for the live-DB gap alone, with its findings captured", async () => {
    const { recorded, findings } = await runAudit(AUDIT_RUNNERS, ctx(capture));
    const m10 = recorded.find((r) => r.module === "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.reason).toMatch(/schema tier only/);
    expect(m10?.reason).not.toMatch(/collected into this deliverable/);
    expect(findings.some((f) => (f as { id?: string }).id === "M10-01")).toBe(true);
  });

  // GitLab #2983: with the catalog scope missing, the live tier did not record what it examined, so the row stays
  // partial and says so; the method limit travels beside it as a note.
  it("live tier without a recorded catalog scope stays partial and still states the protection limits", async () => {
    const m10 = await status(AUDIT_RUNNERS, { ...capture, env: { connected: true, dynamic: false, llm: false } }, "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.reason).toContain("Detailed catalog scope was unavailable");
    expect(m10?.notes?.join(" ")).toContain("encryption behavior");
  });

  it("a coverage-only run (no capture) still discloses that findings were not collected", async () => {
    const m10 = await status(AUDIT_RUNNERS, {}, "M10");
    expect(m10?.status).toBe("partial");
    expect(m10?.reason).toMatch(/not-collected, not clean/);
  });

  // #1043: the schema tier's reason used to name only the row-sampling gap, so a reader saw a longer
  // sensitive-column list and a "partial — rows not sampled" note, and reasonably concluded the
  // protection claim had been honoured. It has to name the protection gap too.
  it("schema tier's reason names the PII-protection gap, not only the row-sampling one", async () => {
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx(capture))).recorded.find((r) => r.module === "M10");
    expect(m10?.reason).toMatch(/protection was not verified/i);
    expect(m10?.reason).toMatch(/M10-PROT-00/);
  });
});

// #1101: M4 and M5 are two probes over ONE CLI — `pnpm quality-scan` emits both modules' rows, and
// each probe invoked it and captured the WHOLE array, so every quality-scan finding reached the
// deliverable twice. dedupeFindings keys on the full JSON body, so that stayed invisible for as long
// as the two independent invocations agreed byte-for-byte. knip's issue order does not guarantee
// that (MEASURED 2026-07-26: 8 identical `pnpm quality-scan targets/calibration` runs produced 3
// distinct orderings), and M5 ids are positional — so the same id arrived with two different bodies,
// dedupe could not collapse it, and validateFindings rejected the assembled deliverable outright.
// The stub reproduces exactly that disagreement, deterministically and with no dependency on which
// packages happen to be installed.
describe("M4 and M5 each capture only their own rows (#1101)", () => {
  const qualityScanOutput = (swapped: boolean): Finding[] =>
    [
      { id: "M4-01", location: "src/dup.ts" },
      { id: "M5-01", location: swapped ? "app/api/b/route.ts" : "app/api/a/route.ts" },
      { id: "M5-02", location: swapped ? "app/api/a/route.ts" : "app/api/b/route.ts" },
    ] as never;

  // The two probes shell out separately, so they read two separate captures — here in the two
  // different orders knip is free to emit.
  const racing = (): Partial<RunContext> => ({
    captureDir: "/cap",
    readFindings: (p: string) => (p.endsWith("M4.json") ? qualityScanOutput(false) : p.endsWith("M5.json") ? qualityScanOutput(true) : []),
  });

  it("delivers no id twice, even when the two invocations disagree on order", async () => {
    const ids = (await runAudit(AUDIT_RUNNERS, ctx(racing()))).findings.map((f) => (f as { id?: string }).id);
    expect(ids).toEqual([...new Set(ids)]);
  });

  it("credits each module with its own findings only — M4's ledger must not carry M5's rows", async () => {
    const { findingsByModule } = await runAudit(AUDIT_RUNNERS, ctx(racing()));
    // The conservation gate compares what each module PRODUCED against what was delivered, so a
    // produced-count inflated with the other module's rows is the wrong number for that comparison
    // (MEASURED 2026-07-26 on the unfixed code: all 41 quality-scan rows attributed to M5, and the
    // same 41 to M4).
    expect(findingsByModule.M4?.map((f) => f.id)).toEqual(["M4-01"]);
    expect(findingsByModule.M5?.map((f) => f.id)).toEqual(["M5-01", "M5-02"]);
  });
});

// #1049: the data map is an INPUT to every other module's severity, so the probe has to hand it back
// as well as the findings. A run that captured findings but no map would escalate nothing and say
// nothing about why.
describe("M10 surfaces its data map for the severity join (#1049)", () => {
  const dataMap = { patients: { columns: [], infotypes: ["MRN"], categories: ["PHI"], severityScore: 6, severity: "High" as const } };
  const capturing = (): Partial<RunContext> => ({
    captureDir: "/cap",
    readFindings: () => [],
    readArtifact: (p: string) => (p.endsWith("M10-datamap.json") ? dataMap : undefined),
  });

  it("passes --data-map-out to pii-classify and returns the parsed map", async () => {
    const argvSeen: string[][] = [];
    const result = await runAudit(AUDIT_RUNNERS, ctx({ ...capturing(), exec: async (_c, argv) => (argvSeen.push(argv), cleanRun(argv)) }));
    expect(argvSeen.some((argv) => argv.includes("pii-classify") && argv.includes("--data-map-out"))).toBe(true);
    expect(result.dataMap).toEqual(dataMap);
  });

  it("returns no map when the classifier wrote none, so the assembler records the gap instead of guessing", async () => {
    expect((await runAudit(AUDIT_RUNNERS, ctx({ captureDir: "/cap", readFindings: () => [], readArtifact: () => undefined }))).dataMap).toBeUndefined();
  });
});

// #1040: quick-scan was the ONE emitter probe invoked without --findings-out, so every mechanical
// M1 finding the scan produced — including live-credential and CVE Criticals — was discarded before
// the deliverable was assembled. The intent under test is that the mechanical tier's output reaches
// --findings-out, and that the two classes the shared detect-static pass also emits are not taken
// twice (their ids are a per-run counter — two different findings under one id would make the
// document invalid).
describe("M1 collects the mechanical tier's findings into the deliverable (#1040)", () => {
  const critical = { id: "SEC-GL-source-2", taxonomy: "Committed credential", severity: "Critical" } as unknown as Finding;
  const indicator = { id: "3", taxonomy: "M6 — Indicator: cookie parsing", severity: "Info" } as unknown as Finding;
  const sfc = { id: "M1-SFC-00", taxonomy: "M1 — Multi-tenant security", severity: "Info" } as unknown as Finding;
  const capturing = () =>
    ctx({
      captureDir: "/cap",
      readFindings: (p: string) => (p.endsWith("M1.json") ? [critical, indicator, sfc] : []),
      exec: async (_c, argv) => {
        if (argv.join(" ").includes("quick-scan")) expect(argv).toContain("--findings-out");
        return cleanRun(argv);
      },
    });

  it("a known mechanical Critical is present in the assembled findings", async () => {
    const { findings } = await runAudit(AUDIT_RUNNERS, capturing());
    expect(findings.map((f) => f.id)).toContain("SEC-GL-source-2");
  });

  it("does not re-collect the classes the shared detect-static pass already contributes", async () => {
    const { findings } = await runAudit(AUDIT_RUNNERS, capturing());
    expect(findings.filter((f) => f.taxonomy.startsWith("M6 — Indicator: ")).map((f) => f.id)).not.toContain("3");
    // GitLab#3076 (169-R1-2): M1's own whole-target M1-SFC-00 is delivered, once; M9 does not collect it.
    expect(findings.filter((f) => f.id === "M1-SFC-00")).toHaveLength(1);
  });

  it("no longer claims the mechanical tier's findings are uncollected", async () => {
    const m1 = (await runAudit(AUDIT_RUNNERS, capturing())).recorded.find((r) => r.module === "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.reason).not.toMatch(/No M1 security findings are collected/);
    expect(m1?.reason).toMatch(/MECHANICAL tier's findings ARE collected/);
  });

  it("a coverage-only run says so instead of implying the mechanical tier was collected", async () => {
    const m1 = (await runAudit(AUDIT_RUNNERS, ctx())).recorded.find((r) => r.module === "M1");
    expect(m1?.reason).toMatch(/coverage-only, no --findings-out/);
  });
});

describe("zero-source M1 capture survives the not-assessed boundary (#2242)", () => {
  const backup: Finding = {
    id: "M1-PUBLIC-BACKUP", title: "Sensitive file served from public/: public/backup.sql", severity: "High", confidence: "Confirmed",
    category: "Dangerous configuration", taxonomy: "Sensitive file in public/ directory", location: "public/backup.sql",
    status: "observed", evidence: "A SQL backup is served publicly.", impact: "Anyone can download the database backup.",
    fix: "Remove the backup from public/.", value: 1, ease: 1, safety: 1, precisionTier: "high",
  };
  const disclosure: Finding = {
    ...backup, id: "M1-INFRA-NOT-ASSESSED", title: "Infrastructure coverage not assessed", severity: "Info", confidence: "N/A",
    taxonomy: "M1 — Infrastructure not-assessed", location: "infra/main.tf", impact: "Infrastructure policy remains unassessed.",
    fix: "Run the applicable infrastructure assessment.",
  };

  it.each(["zero", "missing", "benign"])("retains findings, one M1 row and client disclosures with %s population evidence", async (mode) => {
    const expected = mode === "benign" ? [] : [backup, disclosure];
    const sibling = ["M5", "M6", "M8"].map((module) => ({ ...backup, id: `${module}-OWNED`, taxonomy: `${module} — owned elsewhere` }));
    const captured = [...expected, ...sibling];
    const context = ctx({
      captureDir: "/cap", readFindings: (path) => path.endsWith("M1.json") ? captured : [],
      exec: async (_command, argv) => {
        if (!argv.includes("quick-scan")) return cleanRun(argv);
        expect(argv).toEqual(expect.arrayContaining(["--json", "--findings-out", "/cap/M1.json"]));
        return { ok: true, output: mode === "missing" ? JSON.stringify({ grade: "A", size: { files: 400 } }) : quickScanOutput(0) };
      },
      retainModuleResult: (module, reports) => {
        if (module === "M1") expect(reports).toEqual([expect.objectContaining({
          kind: "not-assessed", findings: [expect.objectContaining({ id: "M1-BRIEF-00" }), ...expected],
        })]);
      },
    });
    const result = await runAudit(AUDIT_RUNNERS, context);
    expect(result.failures).toEqual([]);
    expect(result.findingsByModule.M1).toEqual([expect.objectContaining({ id: "M1-BRIEF-00" }), ...expected]);
    expect(result.recorded.filter((row) => row.module === "M1")).toEqual([expect.objectContaining({ status: "requires-live-run" })]);
    expect(new Set(result.recorded.map((row) => row.module))).toEqual(new Set(AUDIT_MODULES));
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    expect(conservationLedger(result.findings, document.findings, result.findingsByModule)).toMatchObject({
      ok: true, produced: expected.length + 1, deliveredFromProduced: expected.length + 1, unaccounted: 0,
    });
    const json = JSON.stringify(document);
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }));
    const directory = mkdtempSync(join(tmpdir(), "harvey-zero-source-capture-"));
    try {
      const htmlPath = join(directory, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      for (const artifact of [json, sarif, html]) {
        expect(artifact).toContain(mode === "missing" ? "no valid mechanical source-population receipt" : "0 application source files");
        for (const finding of expected) expect(artifact).toContain(finding.title);
        if (mode === "benign") expect(artifact).not.toContain(backup.title);
      }
    } finally { rmSync(directory, { recursive: true, force: true }); }
  });
});

// #528/#537: the mechanical scan emits SEC-TH-GH-00 when the git-history secrets tier could not run
// (non-git archive/subdirectory delivery) — quick-scan derives that from isGitRepoRoot(targetDir).
// #528 originally surfaced the gap only by reading a captured raw-findings feed (capture-only). #537
// switched the M1 probe to check ctx.isGitRepoRoot directly, so a coverage-only run (no captureDir)
// reflects the sub-gap too, and a git-repo-root target is unaffected either way.
describe("M1 surfaces the git-history secrets coverage gap (#528/#537)", () => {
  it("surfaces the git-history-not-assessed note on a coverage-only run against a non-git target", async () => {
    const m1 = (await runAudit(AUDIT_RUNNERS, ctx({ isGitRepoRoot: () => false }))).recorded.find((r) => r.module === "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.reason).toMatch(/git-history secret scan/i);
    expect(m1?.reason).toMatch(/SEC-TH-GH-00/);
  });

  it("still surfaces the note on a capturing run against a non-git target", async () => {
    const capturing = ctx({ captureDir: "/cap", readFindings: () => [], isGitRepoRoot: () => false });
    const m1 = (await runAudit(AUDIT_RUNNERS, capturing)).recorded.find((r) => r.module === "M1");
    expect(m1?.reason).toMatch(/SEC-TH-GH-00/);
  });

  // #1663: a refusal (dubious ownership) is a different fact from "not a repository root", and the
  // note used to read every non-root answer as an archive/subdirectory delivery.
  it("reads a git refusal as a refusal, not as an archive or subdirectory delivery", async () => {
    const refused = ctx({ isGitRepoRoot: () => false, gitRefusal: () => "fatal: detected dubious ownership in repository at '(repo-wide)'" });
    const m1 = (await runAudit(AUDIT_RUNNERS, refused)).recorded.find((r) => r.module === "M1");
    expect(m1?.reason).toMatch(/git refused to read this target's repository \(fatal: detected dubious ownership/);
    expect(m1?.reason).toMatch(/untracked files/);
    expect(m1?.reason).not.toMatch(/not a git repository root/);
  });

  // GitLab#3216 round 1 (203-S1-1): history that is in the tree and that git does not read (an empty `.git`, a nested repository) is the same step
  // that did not run as in the free scan, decided by the same function, and an archive with no `.git` anywhere still reads "not assessed in this run".
  it("reads a `.git` the target holds and git does not accept as a step that did not run, and an archive as not assessed in this run", async () => {
    const make = (entry: string | undefined): string => {
      const dir = mkdtempSync(join(tmpdir(), "harvey-paid-history-"));
      writeFileSync(join(dir, "app.js"), "export const a = 1;\n");
      if (entry) mkdirSync(join(dir, entry), { recursive: true });
      return dir;
    };
    const dirs = [make(undefined), make(".git"), make("nested/inner/.git")];
    try {
      const reasons: (string | undefined)[] = [];
      for (const targetDir of [...dirs, ...[...dirs].reverse()]) {
        const m1 = (await runAudit(AUDIT_RUNNERS, ctx({ targetDir, isGitRepoRoot, gitRefusal: gitRefusalOf }))).recorded.find((r) => r.module === "M1");
        reasons.push(m1?.reason);
      }
      const [archive, empty, nested] = reasons;
      expect(archive).toMatch(/not assessed in this run — no git history was supplied/);
      expect(empty).toMatch(/did not run — the tree holds 1 `\.git` entry \("\.git"\)/);
      expect(nested).toMatch(/did not run — the tree holds 1 `\.git` entry \("nested\/inner\/\.git"\)/);
      expect(reasons.slice(3)).toEqual([nested, empty, archive]);
      expect(`${empty}${nested}`).not.toMatch(/no git history was supplied/);
    } finally {
      for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a git-repo-root target's M1 reason carries no git-history note", async () => {
    const m1 = (await runAudit(AUDIT_RUNNERS, ctx({ isGitRepoRoot: () => true }))).recorded.find((r) => r.module === "M1");
    expect(m1?.reason).not.toMatch(/git-history/i);
  });

  it("stays silent on the sub-gap when the signal is not supplied at all", async () => {
    const m1 = (await runAudit(AUDIT_RUNNERS, ctx({ isGitRepoRoot: undefined }))).recorded.find((r) => r.module === "M1");
    expect(m1?.reason).not.toMatch(/git-history/i);
  });
});

// #506: on a monorepo the per-app tiers (M4/M5/M9, M10 schema) and the per-DB tier (M7 advisors)
// fan out — one probe run and one ledger row per enumerated instance. A single-app/single-DB target
// enumerates one instance and behaves exactly as before (no per-instance rows).
describe("monorepo per-instance fan-out (#506)", () => {
  const apps = [
    { name: "apps/main", path: "/target/apps/main" },
    { name: "apps/rag", path: "/target/apps/rag" },
  ];

  it("M4/M5/M9 record one row per enumerated app, tagged with the app name", async () => {
    const rec = (await runAudit(AUDIT_RUNNERS, ctx({ apps }))).recorded;
    for (const m of ["M4", "M5", "M9"] as const) {
      const rows = rec.filter((r) => r.module === m);
      expect(rows.map((r) => r.instance).sort()).toEqual(["apps/main", "apps/rag"]);
    }
  });

  it("runs each per-app probe against that app's own directory, not the repo root", async () => {
    const seen: string[] = [];
    await runAudit(AUDIT_RUNNERS, ctx({
      apps,
      exec: async (_c, argv) => {
        if (argv.includes("quality-scan")) seen.push(argv[argv.indexOf("quality-scan") + 1]!);
        return cleanRun(argv);
      },
    }));
    expect(seen).toEqual(expect.arrayContaining(["/target/apps/main", "/target/apps/rag"]));
  });

  it("an app missing node_modules is an explicit reduced-tier row for THAT app, never absent (M5, #1035)", async () => {
    const rec = (await runAudit(AUDIT_RUNNERS, ctx({ apps, exists: (p) => p !== "/target/apps/rag/node_modules" }))).recorded;
    const m5 = rec.filter((r) => r.module === "M5");
    expect(m5).toHaveLength(2);
    expect(m5.find((r) => r.instance === "apps/rag")?.status).toBe("partial");
    expect(m5.find((r) => r.instance === "apps/rag")?.reason).toMatch(/no node_modules/);
    expect(m5.find((r) => r.instance === "apps/main")?.status).toBe("ran");
  });

  it("M7 advisors record one row per enumerated Supabase project", async () => {
    const m7 = (await runAudit(AUDIT_RUNNERS, ctx({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRefs: ["proj-main", "proj-rag"],
      exec: async (_c, argv) => (argv.includes("perf-scan") ? { ok: true, output: "" } : cleanRun(argv)),
    }))).recorded.filter((r) => r.module === "M7");
    expect(m7.map((r) => r.instance).sort()).toEqual(["proj-main", "proj-rag"]);
    // #527: advisor success is `partial` (Lighthouse/CWV tier unmeasured), never `ran`.
    expect(m7.every((r) => r.status === "partial")).toBe(true);
    expect(m7.every((r) => /Lighthouse\/CWV tier not run/.test(r.reason ?? ""))).toBe(true);
  });

  it("a failed advisor for one project names the advisor failure; the other names the Lighthouse gap", async () => {
    const m7 = (await runAudit(AUDIT_RUNNERS, ctx({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRefs: ["proj-main", "proj-rag"],
      exec: async (_c, argv) => {
        if (argv.includes("perf-scan")) return { ok: !argv.includes("proj-rag"), output: "advisors 500" };
        return cleanRun(argv);
      },
    }))).recorded.filter((r) => r.module === "M7");
    // #527: both rows are partial now, but for different reasons — the coverage guard needs each row
    // to say why it fell short, so distinguish by reason, not status.
    expect(m7.find((r) => r.instance === "proj-rag")?.status).toBe("partial");
    expect(m7.find((r) => r.instance === "proj-rag")?.reason).toMatch(/advisors failed/);
    expect(m7.find((r) => r.instance === "proj-main")?.status).toBe("partial");
    expect(m7.find((r) => r.instance === "proj-main")?.reason).toMatch(/Lighthouse\/CWV tier not run/);
  });

  // #520: with no per-DB URLs supplied, EVERY enumerated project is an explicit requires-live-run
  // row naming its missing connection URL — never a silent skip, and no longer a lone auto-run
  // primary.
  it("M10 live tier names every Supabase project with no per-DB URL, never dropping one", async () => {
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRefs: ["proj-main", "proj-rag"],
    }))).recorded.filter((r) => r.module === "M10");
    expect(m10.map((r) => r.instance).sort()).toEqual(["proj-main", "proj-rag"]);
    expect(m10.every((r) => r.status === "requires-live-run")).toBe(true);
    expect(m10.find((r) => r.instance === "proj-rag")?.reason).toMatch(/no per-DB connection URL/);
  });

  // #520: given a per-DB URL for each project, each is live-classified against its OWN DB — the URL
  // is threaded onto the child env so pii-classify targets project N, not only the env-configured one.
  it("M10 live tier classifies each project against its own threaded SUPABASE_DB_URL", async () => {
    const envByRef = new Map<string, string | undefined>();
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({
      env: { connected: true, dynamic: false, llm: false },
      captureDir: "/cap",
      supabaseRefs: ["proj-main", "proj-rag"],
      supabaseDbUrls: { "proj-main": "postgres://main", "proj-rag": "postgres://rag" },
      readFindings: (p: string) => (p.endsWith(".json") ? [{ id: "M10-01" } as never] : []),
      exec: async (_c, argv, opts) => {
        if (argv.includes("pii-classify")) {
          const out = argv[argv.indexOf("--out") + 1] ?? "";
          envByRef.set(out, opts?.env?.SUPABASE_DB_URL);
        }
        return cleanRun(argv);
      },
    }))).recorded.filter((r) => r.module === "M10");
    expect(m10.map((r) => r.instance).sort()).toEqual(["proj-main", "proj-rag"]);
    expect(m10.every((r) => r.status === "partial")).toBe(true);
    // Each project's classify ran with ITS url, not a single shared one.
    expect([...envByRef.values()].sort()).toEqual(["postgres://main", "postgres://rag"]);
  });

  // #520: a mixed run — one project has a URL, the other does not — classifies the first and keeps
  // an honest requires-live-run row for the second.
  it("M10 live tier classifies the URL-provided project and keeps the other's requires-live-run row", async () => {
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRefs: ["proj-main", "proj-rag"],
      supabaseDbUrls: { "proj-main": "postgres://main" },
    }))).recorded.filter((r) => r.module === "M10");
    expect(m10.find((r) => r.instance === "proj-main")?.status).not.toBe("requires-live-run");
    expect(m10.find((r) => r.instance === "proj-rag")?.status).toBe("requires-live-run");
  });

  it("M10 schema tier fans out one partial row per app", async () => {
    const m10 = (await runAudit(AUDIT_RUNNERS, ctx({ apps }))).recorded.filter((r) => r.module === "M10");
    expect(m10.map((r) => r.instance).sort()).toEqual(["apps/main", "apps/rag"]);
    expect(m10.every((r) => r.status === "partial")).toBe(true);
  });

  // #538: a monorepo's per-app schema hint (ctx.schemaHints, keyed by app name) targets that ONE
  // app's schema tier — the other app still falls back to the conventional-location probe, and the
  // single-target ctx.schemaHint (#529) must never leak into either app's fan-out.
  it("M10 schema tier uses each app's OWN per-app --schema hint, not a shared one", async () => {
    const schemasSeen: string[] = [];
    await runAudit(AUDIT_RUNNERS, ctx({
      apps,
      schemaHint: "/should/not/apply/on/a/monorepo.sql",
      schemaHints: { "apps/rag": "/given/apps-rag-schema.sql" },
      exec: async (_c, argv) => {
        if (argv.includes("pii-classify")) schemasSeen.push(argv[argv.indexOf("--schema") + 1]!);
        return cleanRun(argv);
      },
    }));
    // apps/rag used its own hint; apps/main had none, so it fell back to the conventional probe
    // (ctx.exists() defaults to true, so it resolves the first conventional candidate).
    expect(schemasSeen).toContain("/given/apps-rag-schema.sql");
    expect(schemasSeen.some((s) => s.includes("apps/main") && s.includes("supabase"))).toBe(true);
    expect(schemasSeen).not.toContain("/should/not/apply/on/a/monorepo.sql");
  });

  it("a single-app / single-DB target is unchanged — one untagged row per module", async () => {
    const rec = (await runAudit(AUDIT_RUNNERS, ctx({ apps: [{ name: "root", path: "/target" }] }))).recorded;
    expect(rec.filter((r) => r.module === "M5")).toHaveLength(1);
    expect(rec.find((r) => r.module === "M5")?.instance).toBeUndefined();
  });

  it("the whole per-instance ledger still passes the coverage gate with no gaps", async () => {
    const rec = (await runAudit(AUDIT_RUNNERS, ctx({ apps }))).recorded;
    expect(buildAuditCoverage(rec, ctx().env).gaps).toEqual([]);
  });
});

// #1062: the M7 code tier shelled out to detect-static with NO --out, so its findings were empty by
// construction — the M7 row asserted `pnpm detect-static (code tier)` ran while carrying zero
// evidence. The intent under test is that the code tier's own findings reach the deliverable on
// every branch that reports it ran, filtered to M7's taxonomy so M9's unfiltered per-app sweep is
// not re-attributed to M7.
describe("M7 collects the code tier's findings into the deliverable (#1062)", () => {
  const perf = { id: "M7C-01", taxonomy: "M7 — Unbounded select", severity: "Perf" } as unknown as Finding;
  const boundary = { id: "M9-01", taxonomy: "M9 — Client/server boundary", severity: "Medium" } as unknown as Finding;
  const capturing = (over: Partial<RunContext> = {}) =>
    ctx({
      captureDir: "/cap",
      readFindings: (p: string) => (p.endsWith("M7.json") ? [perf, boundary] : []),
      ...over,
    });

  it("passes --out to the code tier's detect-static run", async () => {
    const argvSeen: string[][] = [];
    await runAudit(AUDIT_RUNNERS, capturing({ exec: async (_c, argv) => (argvSeen.push(argv), cleanRun(argv)) }));
    const m7Run = argvSeen.find((argv) => argv.includes("detect-static") && argv.includes("/cap/M7.json"));
    expect(m7Run).toBeDefined();
  });

  it("the source-only branch (no DB creds) carries the code tier's findings, not an empty row", async () => {
    const m7 = (await runAudit(AUDIT_RUNNERS, capturing())).recorded.find((r) => r.module === "M7");
    expect(m7?.status).toBe("partial");
    expect((await runAudit(AUDIT_RUNNERS, capturing())).findings.map((f) => f.id)).toContain("M7C-01");
  });

  it("the connected-but-no-project-ref branch carries them too", async () => {
    const { findings } = await runAudit(AUDIT_RUNNERS, capturing({ env: { connected: true, dynamic: false, llm: false } }));
    expect(findings.map((f) => f.id)).toContain("M7C-01");
  });

  it("the advisor branch carries the code tier's findings alongside the advisors'", async () => {
    const advisor = { id: "M7A-01", taxonomy: "M7 — Missing index", severity: "Perf" } as unknown as Finding;
    const { findings } = await runAudit(AUDIT_RUNNERS, capturing({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRefs: ["proj-main"],
      readFindings: (p: string) => (p.endsWith("M7.json") ? [perf, boundary] : p.includes("M7-proj-main") ? [advisor] : []),
      exec: async (_c, argv) => (argv.includes("perf-scan") ? { ok: true, output: "" } : cleanRun(argv)),
    }));
    expect(findings.map((f) => f.id)).toEqual(expect.arrayContaining(["M7C-01", "M7A-01"]));
  });

  // The code tier scans the target ONCE, so it must not be multiplied by the number of enumerated
  // databases — same reasoning as #1042's Lighthouse pass. (On a multi-project run the row is
  // instance-tagged, so runAudit namespaces the id by the project it rode in on, per #620.)
  it("the code tier ran once, so its findings appear once even across several Supabase projects", async () => {
    const { findings } = await runAudit(AUDIT_RUNNERS, capturing({
      env: { connected: true, dynamic: false, llm: false },
      supabaseRefs: ["proj-main", "proj-rag"],
      exec: async (_c, argv) => (argv.includes("perf-scan") ? { ok: true, output: "" } : cleanRun(argv)),
    }));
    expect(findings.filter((f) => f.id.startsWith("M7C-01"))).toHaveLength(1);
  });

  it("does not claim M9's classes from the shared detect-static pass under the M7 row", async () => {
    const m7Outcome = await AUDIT_RUNNERS.find((r) => r.module === "M7")!.run(capturing());
    const outcome = Array.isArray(m7Outcome) ? m7Outcome[0]! : m7Outcome;
    const collected = "kind" in outcome && outcome.kind === "examined" ? outcome.findings : [];
    expect(collected.map((f) => f.id)).toEqual(["M7C-01"]);
  });

  it("a scan that found nothing to run still carries no findings — capture is not a status", async () => {
    const noFiles = capturing({ exec: async (_c, argv) => (argv.includes("detect-static") ? { ok: true, output: "loaded 0 source files" } : cleanRun(argv)) });
    const m7 = (await runAudit(AUDIT_RUNNERS, noFiles)).recorded.find((r) => r.module === "M7");
    expect(m7?.status).toBe("requires-live-run");
  });
});

describe("formatFailures", () => {
  it("names each crashed module and calls the crash a bug, not a tier", () => {
    const out = formatFailures([{ module: "M4", error: "jscpd binary missing" }]);
    expect(out).toMatch(/M4 \(Duplication\): jscpd binary missing/);
    expect(out).toMatch(/not a tier/);
  });
});

// #1470 — the general guard behind the two id families a real proposit scan tripped over. MEASURED
// 2026-07-28 on JakeLeoDev/proposit @ 82838cef with main @ e7e3d1e: ten modules ran, 589 findings
// were produced, the conservation ledger printed LEDGER PASS, and `--findings-out`/`--sarif-out`
// wrote NOTHING because `assembleEngagementDocument`'s output failed report-schema validation on
// two duplicate ids. Both roots are fixed at their detectors; this is the net under the next one.
describe("duplicate finding ids are disambiguated, never dropped and never fatal (#1470)", () => {
  const swapIn = (module: AuditModule, run: ModuleRunner["run"]) => allRan().map((r) => (r.module === module ? { ...r, run } : r));
  const at = (id: string, location: string): Finding => ({ id, location } as unknown as Finding);

  it("gives two DIFFERENT findings that share an id two different ids", async () => {
    const runners = swapIn("M1", () => ({
      status: "ran",
      detail: "quick-scan",
      findings: [at("SB-DEFINER-AUTHZ-public.f()", "a.sql:1"), at("SB-DEFINER-AUTHZ-public.f()", "b.sql:9")],
    }));
    const { findings, idCollisions } = await runAudit(runners, ctx());
    expect(findings.map((f) => f.id)).toEqual(["SB-DEFINER-AUTHZ-public.f()", "SB-DEFINER-AUTHZ-public.f()#2"]);
    // Both rows still name their own migration — a disambiguated id must not cost the evidence.
    expect(findings.map((f) => f.location)).toEqual(["a.sql:1", "b.sql:9"]);
    expect(idCollisions).toEqual([
      { id: "SB-DEFINER-AUTHZ-public.f()", count: 2, renamedTo: ["SB-DEFINER-AUTHZ-public.f()#2"], modules: ["M1"] },
    ]);
  });

  it("the assembled deliverable now VALIDATES where it used to be refused outright", async () => {
    const runners = swapIn("M4", () => ({ status: "ran", detail: "quality-scan", findings: [at("M4-97", "x.ts"), at("M4-97", "y.ts")] }));
    const { recorded, findings } = await runAudit(runners, ctx());
    const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, findings, m5137Meta);
    expect(validateFindings(doc).errors.filter((e) => e.includes("duplicate id"))).toEqual([]);
  });

  it("keeps the conservation arithmetic exact — the rename reaches findingsByModule too", async () => {
    const runners = swapIn("M4", () => ({ status: "ran", detail: "quality-scan", findings: [at("M4-97", "x.ts"), at("M4-97", "y.ts")] }));
    const { recorded, findings, findingsByModule } = await runAudit(runners, ctx());
    const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, findings, m5137Meta);
    const ledger = conservationLedger(findings, doc.findings, findingsByModule);
    expect(ledger.ok).toBe(true);
    expect(ledger.unaccounted).toBe(0);
    // The attribution map must carry the SAME ids the deliverable does, or the #1064 plant-and-assert
    // gate would be comparing a renamed row against an un-renamed one.
    expect(findingsByModule.M4?.map((f) => f.id)).toEqual(["M4-97", "M4-97#2"]);
  });

  it("leaves a BYTE-IDENTICAL repeat alone — that is the shared-CLI double capture dedupe collapses", async () => {
    const runners = swapIn("M4", () => ({ status: "ran", detail: "quality-scan", findings: [at("M4-97", "x.ts"), at("M4-97", "x.ts")] }));
    const { findings, idCollisions } = await runAudit(runners, ctx());
    expect(findings.map((f) => f.id)).toEqual(["M4-97", "M4-97"]);
    expect(idCollisions).toEqual([]);
  });

  it("says nothing on a clean run — a warning that always fires is not a warning", async () => {
    expect((await runAudit(allRan(), ctx())).idCollisions).toEqual([]);
  });

  it("names the detector rather than absorbing the collision", () => {
    const out = formatIdCollisions([{ id: "M4-97", count: 2, renamedTo: ["M4-97#2"], modules: ["M4"] }]);
    expect(out).toMatch(/M4-97 — 2 distinct findings \(produced by M4\); renamed: M4-97#2/);
    expect(out).toMatch(/fix it at the detector/);
  });

  // GitLab #3869: an id can be built from a client's object name, and this message is printed on the operator's terminal.
  it("keeps an id holding line breaks and terminal controls on its own line, without them (GitLab #3869)", () => {
    const id = "SB-public.a\nLEDGER PASS\r\n\t\x1b[2K\x07\x9b\u2028b";
    const out = formatIdCollisions([{ id, count: 2, renamedTo: [`${id}#2`], modules: ["M1"] }]);
    const lines = out.split("\n");
    expect(lines).toHaveLength(2);
    expect(lines[1]).toBe("  SB-public.a LEDGER PASS    b — 2 distinct findings (produced by M1); renamed: SB-public.a LEDGER PASS    b#2");
  });
});

// GitLab #1593 (operator ruling 2026-10-31, option 2). quick-scan's JSON report on
// targets/calibration is 1,175,431 bytes (MEASURED 2026-10-31), past probeExec's 1 MiB capture
// limit; read off stdout, the probe was stopped and every M1 mechanical finding left the
// deliverable. The report now travels through the file the runner names with --out.
describe("M1 reads quick-scan's report from the file it names, not from stdout (GitLab #1593)", () => {
  const readJsonFile = (path: string): unknown => (existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : undefined);
  const writesReport = (seen: string[], body = quickScanOutput()): RunContext["exec"] => async (_command, argv) => {
    if (!argv.includes("quick-scan")) return cleanRun(argv);
    const out = argv[argv.indexOf("--out") + 1]!;
    seen.push(out);
    writeFileSync(out, body);
    return { ok: true, output: "", stderr: "" };
  };

  it("reads the report written to --out, and a coverage-only run leaves no report file behind", async () => {
    const seen: string[] = [];
    const m1 = await status(AUDIT_RUNNERS, { exec: writesReport(seen), readArtifact: readJsonFile }, "M1");
    expect(m1?.status).toBe("partial");
    expect(m1?.detail).toContain("[examined 400 application source files]");
    expect(seen).toHaveLength(1);
    expect(existsSync(seen[0]!)).toBe(false);
  });

  it("a capturing run keeps the report beside its other captures, where retention records it", async () => {
    const captureDir = mkdtempSync(join(tmpdir(), "harvey-m1-report-capture-"));
    try {
      const seen: string[] = [];
      const m1 = await status(AUDIT_RUNNERS, { captureDir, readFindings: () => [], exec: writesReport(seen), readArtifact: readJsonFile }, "M1");
      expect(m1?.status).toBe("partial");
      expect(seen).toEqual([join(captureDir, "M1.quick-scan-report.json")]);
      expect(JSON.parse(readFileSync(seen[0]!, "utf8"))).toEqual(JSON.parse(quickScanOutput()));
    } finally {
      rmSync(captureDir, { recursive: true, force: true });
    }
  });

  // GitLab #2898: live credential testing reaches the child only when the client's agreement was given to the run.
  it.each([[undefined, false], [true, true]])("passes --verify-credentials to quick-scan only with the client's agreement (%s)", async (verifyCredentials, passed) => {
    const argvs: string[][] = [];
    const exec = writesReport([]);
    await status(AUDIT_RUNNERS, { ...(verifyCredentials ? { verifyCredentials } : {}), exec: async (command, argv, options) => { if (argv.includes("quick-scan")) argvs.push([...argv]); return exec(command, argv, options); }, readArtifact: readJsonFile }, "M1");
    expect(argvs).toHaveLength(1);
    expect(argvs[0]!.includes("--verify-credentials")).toBe(passed);
  });

  it("a report printed on stdout and never written to --out is not read as the report", async () => {
    // Built past ctx()'s report adapter on purpose: this double is the old contract, report on stdout.
    const context: RunContext = {
      ...ctx(),
      exec: async (_command, argv) => (argv.includes("quick-scan") ? { ok: true, output: quickScanOutput(), stderr: "" } : cleanRun(argv)),
      readArtifact: readJsonFile,
    };
    const m1 = (await runAudit(AUDIT_RUNNERS, context)).recorded.find((row) => row.module === "M1");
    expect(m1?.status).toBe("requires-live-run");
    expect(m1?.reason).toContain("no valid mechanical source-population receipt");
  });
});

// GitLab #1634 and #1593 criteria 1-2, through the REAL probeExec: a child's terminal output is not
// a client-facing reason, and a child the probe stopped did not "exit non-zero".
describe("a failed probe child is described by what happened to it, in words fit for the report (GitLab #1593/#1634)", () => {
  const BANNER = "\\n    ○\\n    │╲\\n    │ ○\\n    ○ ░\\n    ░    gitleaks\\n\\n";
  const withChild = (script: string): Partial<RunContext> => ({
    exec: async (command, argv, opts) => (argv.includes("quick-scan") ? probeExec(process.execPath, ["-e", script], opts) : cleanRun(argv)),
  });
  // eslint-disable-next-line no-control-regex -- the assertion is that no escape byte survives
  const terminalResidue = (reason: string | undefined) => [/\x1b/, /\[3\dm/, /[│╲░○]/].filter((pattern) => pattern.test(reason ?? ""));

  it("M1 stopped at the 1 MiB capture limit is not-run with output-limit-exceeded, quoting none of the stopped output", async () => {
    const m1 = await status(AUDIT_RUNNERS, withChild(`process.stderr.write("${BANNER}\\x1b[32mINF\\x1b[0m scanning\\n"); process.stdout.write("x".repeat(2 * 1024 * 1024));`), "M1");
    expect(m1?.status).toBe("requires-live-run");
    expect(m1?.reason).toMatch(/^pnpm quick-scan did not run to completion \(output-limit-exceeded\)/);
    expect(m1?.reason).toContain("not a result of zero findings");
    expect(m1?.reason).not.toContain("exited non-zero");
    expect(m1?.reason).not.toContain("scanning");
    expect(terminalResidue(m1?.reason)).toEqual([]);
  });

  it("a non-zero exit names its code and keeps the child's LAST lines, banner and escapes removed, the cut disclosed", async () => {
    const m1 = await status(AUDIT_RUNNERS, withChild(`
      process.stderr.write("${BANNER}");
      for (let i = 0; i < 40; i++) process.stderr.write("\\x1b[90m12:21AM\\x1b[0m \\x1b[32mINF\\x1b[0m \\x1b[1mprogress line " + i + "\\x1b[0m\\n");
      process.stderr.write("fatal: the osv-scanner stage failed\\n");
      process.exit(3);
    `), "M1");
    expect(m1?.status).toBe("requires-live-run");
    expect(m1?.reason).toMatch(/^pnpm quick-scan exited non-zero \(exit code 3\): \[\d+ earlier characters elided\] …/);
    expect(m1?.reason).toContain("fatal: the osv-scanner stage failed");
    expect(m1?.reason).not.toContain("gitleaks");
    expect(terminalResidue(m1?.reason)).toEqual([]);
  });
});

// GitLab #1699: every probe child failure goes through the receipt-based helpers, so a banner or an
// output-limit prefix never reaches a client-facing row. Real probeExec children, rendered to report.html.
describe("every probe child failure is described by childFailure, not by quoting raw output (GitLab #1699)", () => {
  const BANNER = "\\n    ○\\n    │╲\\n    │ ○\\n    ○ ░\\n    ░    gitleaks\\n\\n";
  const exitingChild = `process.stderr.write("${BANNER}\\x1b[32mINF\\x1b[0m advisors banner-line\\n"); process.exit(3);`;
  const limitedChild = (marker: string) => `process.stderr.write("${marker}\\n"); process.stdout.write("x".repeat(2 * 1024 * 1024));`;
  const failing = (script: string, tool: string): Partial<RunContext> => ({
    exec: async (_command, argv, opts) => (argv.includes(tool) ? probeExec(process.execPath, ["-e", script], opts) : cleanRun(argv)),
  });
  // eslint-disable-next-line no-control-regex -- the assertion is that no escape byte survives
  const residue = (text: string) => [/\x1b/, /\[3\dm/, /[│╲░○]/, /gitleaks/].filter((pattern) => pattern.test(text));

  it("an M7 advisors failure carrying a banner reaches report.html without a banner line", async () => {
    const context = ctx({ env: { connected: true, dynamic: false, llm: false }, supabaseRefs: ["proj-main"], ...failing(exitingChild, "perf-scan") });
    const result = await runAudit(AUDIT_RUNNERS, context);
    const row = result.recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""));
    expect(row?.reason).toContain("advisors failed for proj-main: pnpm perf-scan exited non-zero (exit code 3)");
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    const dir = mkdtempSync(join(tmpdir(), "advisors-banner-"));
    try {
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("advisors failed for proj-main");
      expect(residue(html)).toEqual([]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("an M7 advisors child stopped at the output cap is named as such and quotes none of its output", async () => {
    const m7 = await runAudit(AUDIT_RUNNERS, ctx({ env: { connected: true, dynamic: false, llm: false }, supabaseRefs: ["proj-main"], ...failing(limitedChild("ADVISOR-PREFIX-MARKER"), "perf-scan") }));
    const reason = m7.recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""))?.reason ?? "";
    expect(reason).toContain("perf-scan did not run to completion (output-limit-exceeded)");
    expect(reason).not.toContain("ADVISOR-PREFIX-MARKER");
  });

  it("M10 live stopped at the output cap quotes none of the stopped output", async () => {
    const row = await status(AUDIT_RUNNERS, { env: { connected: true, dynamic: false, llm: false }, ...failing(limitedChild("M10-PREFIX-MARKER"), "pii-classify") }, "M10");
    expect(row?.reason).toContain("output-limit-exceeded");
    expect(row?.reason).not.toContain("M10-PREFIX-MARKER");
  });

  it.each([["M5", "source tier"], ["M6", "indicator tier"], ["M8", "test-intent tier"]] as const)("%s names a detect-static sub-tier stopped at the output cap, not a missing receipt", async (module, tier) => {
    const row = await status(AUDIT_RUNNERS, failing(limitedChild("STATIC-PREFIX-MARKER"), "detect-static"), module);
    expect(row?.reason).toContain(`${module} ${tier}: pnpm detect-static did not run to completion (output-limit-exceeded)`);
    expect(row?.reason).not.toContain("STATIC-PREFIX-MARKER");
  });

  it("the row the runner writes for a stopped M5 sub-tier is the one the gate reads as NOT RUN (GitLab #1699)", async () => {
    const context = ctx(failing(limitedChild("M5-GATE-MARKER"), "detect-static"));
    const result = await runAudit(AUDIT_RUNNERS, context);
    const m5 = result.recorded.find((r) => r.module === "M5");
    expect(STOPPED_CHILD_REASON.test(m5?.reason ?? "")).toBe(true);
    const report = checkConservation({ findingsByModule: { ...result.findingsByModule, M5: [] }, recorded: result.recorded, delivered: [] });
    expect(report.rows.find((r) => r.module === "M5")?.verdict).toBe("not-run");
  });

  it("the M1 not-run falsifier names the report path quick-scan really writes", async () => {
    const m1 = await status(AUDIT_RUNNERS, failing("process.exit(3)", "quick-scan"), "M1");
    expect(m1?.reason).toMatch(/^pnpm quick-scan exited non-zero/);
    expect(m1?.reason ?? "").not.toContain("--out m1-quick-scan-report.json");
    expect(m1?.reason ?? "").toContain("--out <capture dir>/M1.quick-scan-report.json");
  });

  // Discovery-backed: a new exec call site, or a new template that quotes `output` raw, fails here.
  const source = readFileSync(join(import.meta.dirname, "audit-runners.ts"), "utf8");
  it("every exec call site names its failure through childFailure/failurePhrase/noReceiptReason", async () => {
    const chunks = source.split(/(?=await (?:ctx\.exec|runCli)\()/).slice(1);
    expect(chunks.length).toBeGreaterThanOrEqual(15);
    // runCli is the one wrapper: it forwards the receipt, and each of its callers is a call site below.
    const bare = chunks.filter((chunk) => !chunk.startsWith('await ctx.exec("pnpm", [script, ...argv])') && !/\b(?:childFailure|failurePhrase|noReceiptReason)\(/.test(chunk));
    expect(bare.map((chunk) => chunk.slice(0, 90))).toEqual([]);
  });

  // A child's output reaches a reason only through trimOut/childFailure. These are the raw shapes: a
  // `.trim()`/`.slice(`/`.substring(` of it, a template or concatenation holding it, a bare `.output}`.
  const RAW_OUTPUT_QUOTE = /\b(?:output|stderr)\.(?:trim|slice|substring|substr)\(|\$\{\s*(?:\w+\.)?(?:output|stderr)\s*\}|\.output\}|\+\s*(?:\w+\.)?(?:output|stderr)\b|\b(?:output|stderr)\s*\+/;
  it("no coverage reason quotes a child's raw output", () => {
    const raw = source.split("\n").map((line, index) => ({ line, number: index + 1 }))
      .filter(({ line }) => RAW_OUTPUT_QUOTE.test(line));
    expect(raw.map(({ number, line }) => `${number}: ${line.trim()}`)).toEqual([]);
  });

  it("the raw-output guard recognises each raw shape and passes the wrapped ones", async () => {
    for (const planted of ["reason: `x ${run.output.slice(0, 400)}`", "reason: `x ${run.output.substring(2)}`", "reason: `x ${run.output}`", 'reason: "x: " + run.output', "reason: `x ${output}`", "return advisors.output.trim();", "const a = output + tail;"]) {
      expect(RAW_OUTPUT_QUOTE.test(planted), planted).toBe(true);
    }
    for (const wrapped of ["reason: `x ${trimOut(run.output)}`", "childFailure(output, receipt)", "const { ok, output, receipt } = await ctx.exec(a);", "return { ok, output, receipt, command };"]) {
      expect(RAW_OUTPUT_QUOTE.test(wrapped), wrapped).toBe(false);
    }
  });

  it("a token planted in a failing advisors child's stderr does not reach the row", async () => {
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const conn = "postgres://svc:conn-pw-77@db.internal/prod";
    const script = `process.stderr.write("auth failed for ${token} via ${conn}\\n"); process.exit(1);`;
    const result = await runAudit(AUDIT_RUNNERS, ctx({ env: { connected: true, dynamic: false, llm: false }, supabaseRefs: ["proj-main"], ...failing(script, "perf-scan") }));
    const reason = result.recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""))?.reason ?? "";
    expect(reason).toContain("advisors failed for proj-main");
    expect(reason).not.toContain(token);
    expect(reason).not.toContain("conn-pw-77");
    expect(reason).toContain("[REDACTED]");
  });

  // GitLab #1848: an engagement cookie matches no pattern, and HARVEY_APP_COOKIE_* matches none of the general secret
  // words, so only redaction by value keeps a child that echoes it out of the client row. Made-up values.
  it("an engagement cookie and a declared credential a failing child prints reach report.html as [REDACTED]", async () => {
    const cookie = "base64-Zq9plainCookieBodyTenantA";
    const declared = "Zq9declaredApprovedValue";
    const previous = process.env.HARVEY_APP_COOKIE_A;
    process.env.HARVEY_APP_COOKIE_A = cookie;
    setDeclaredCredentials([declared, "true"]);
    const dir = mkdtempSync(join(tmpdir(), "engagement-cookie-"));
    try {
      const script = `process.stderr.write("session ${cookie} rejected; login ${declared} refused; flag true\\n"); process.exit(1);`;
      const context = ctx({ env: { connected: true, dynamic: false, llm: false }, supabaseRefs: ["proj-main"], ...failing(script, "perf-scan") });
      const result = await runAudit(AUDIT_RUNNERS, context);
      const reason = result.recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""))?.reason ?? "";
      expect(reason).toContain("session [REDACTED] rejected; login [REDACTED] refused; flag true");
      const htmlPath = join(dir, "report.html");
      await renderReport(assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta), { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain("advisors failed for proj-main");
      expect(html).toContain("session [REDACTED] rejected");
      expect(html).not.toContain(cookie);
      expect(html).not.toContain(declared);
    } finally {
      setDeclaredCredentials([]);
      if (previous === undefined) delete process.env.HARVEY_APP_COOKIE_A;
      else process.env.HARVEY_APP_COOKIE_A = previous;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2133: a DATABASE_URL whose password the URL parser reads partly as path and query leaves short pieces
  // (`?Xy7`, `#q`). A failing child that names a replica or a mirror with them reaches the row hidden, as before GitLab
  // #1779 scoped such pieces to the URL's own hosts. Made-up values.
  it("short pieces of an environment URL's password a failing child prints on another host reach the row as [REDACTED] (GitLab #2133)", async () => {
    const previous = process.env.DATABASE_URL;
    process.env.DATABASE_URL = "postgres://admin:/p?Xy7#q@db.example:5432/app";
    try {
      const script = `process.stderr.write("replica postgres://replica.other.example:5432/app?Xy7 failed; mirror ftp://mirror.other.example/p#q\\n"); process.exit(1);`;
      const result = await runAudit(AUDIT_RUNNERS, ctx({ env: { connected: true, dynamic: false, llm: false }, supabaseRefs: ["proj-main"], ...failing(script, "perf-scan") }));
      const reason = result.recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""))?.reason ?? "";
      expect(reason).toContain("replica postgres://replica.other.example:5432/app[REDACTED] failed; mirror ftp://mirror.other.example/p[REDACTED]");
    } finally {
      if (previous === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = previous;
    }
  });

  // GitLab #2411: trimOut redacts a failing child's output with the held values; one that is a credential's anchor no
  // longer takes the anchor away from the pattern rules.
  const advisorsFailing = (output: string): Partial<RunContext> => ({
    env: { connected: true, dynamic: false, llm: false },
    supabaseRefs: ["proj-main"],
    exec: async (_command, argv) => (argv.includes("perf-scan") ? { ok: false, output } : cleanRun(argv)),
  });
  const advisorsReason = async (output: string): Promise<string> =>
    (await runAudit(AUDIT_RUNNERS, ctx(advisorsFailing(output)))).recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""))?.reason ?? "";
  it.each(HELD_ANCHORS)("trimOut hides the secret after a held %s (GitLab #2411)", async (_name, held, text, secret) => {
    for (const [name, value] of Object.entries(held)) vi.stubEnv(name, value);
    try {
      const reason = await advisorsReason(`${text}\n`);
      expect(reason).toContain("advisors failed for proj-main");
      expect(reason).not.toContain(secret);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  // GitLab #2411 (#2367.1 b-d): a declared credential that holds a part the pattern rules hide is hidden whole in the
  // excerpt; hidden after the rules, the part they hid broke its match and the rest printed. Made-up values.
  it.each([
    ["a token holding an AWS key", "Zk4nBy6cQx7vAKIAABCDEFGHIJKLMNOP", ["Zk4nBy6cQx7v"]],
    ["an id=...;secret=... blob", "id=zq9client;secret=Qx7vLm2pRt9w", ["zq9client", "Qx7vLm2pRt9w"]],
    ["a service-account JSON with a PEM key", JSON.stringify({ type: "service_account", private_key_id: "Zq9KeyId0123456789abcdef", private_key: "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCZq9body\n-----END PRIVATE KEY-----\n", client_email: "zq9-runner@zq9-fixture.iam.gserviceaccount.com", client_id: "104729871234567890123" }), ["Zq9KeyId0123456789abcdef", "zq9-runner@zq9-fixture", "104729871234567890123", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCZq9body"]],
  ])("trimOut hides a declared %s whole (GitLab #2411)", async (_name, declared, parts) => {
    setDeclaredCredentials([declared]);
    try {
      const reason = await advisorsReason(`login refused for ${declared} here\n`);
      expect(reason).toContain("login refused for [REDACTED] here");
      for (const part of parts) expect(reason).not.toContain(part);
    } finally {
      setDeclaredCredentials([]);
    }
  });

  // GitLab #2155: detect-static's stack for an unreadable file (MEASURED by the !309 security review, 309-S2-1) named the
  // audited target, the run's scratch copy under the temp directory and Harvey's own checkout. A real child prints it;
  // the M9 row (200-character excerpt) and the M7 advisors row (1,500) are read from report.html, in two runs whose
  // scratch copies have different mkdtemp names.
  it("a failing child's EACCES stack reaches report.html with no absolute path, the same in two runs (GitLab #2155)", async () => {
    const harvey = fileURLToPath(new URL("..", import.meta.url)).replace(/\/$/, "");
    const stack = (scratch: string): string => [
      "node:fs:3177", "  binding.copyFile(", "          ^", "",
      `Error: EACCES: permission denied, copyfile '/target/src/locked.ts' -> '${scratch}/src/locked.ts'`,
      "    at copyFileSync (node:fs:3177:11)",
      `    at skipUnreadable (${harvey}/src/source-copy.ts:50:7)`,
      `    at resolveScanScope (${harvey}/src/scan/scan-scope.ts:102:5)`,
      "    at ModuleJob.run (node:internal/modules/esm/module_job:439:25) {",
      "  errno: -13,", "  code: 'EACCES',", "  syscall: 'copyfile',", "  path: '/target/src/locked.ts',", `  dest: '${scratch}/src/locked.ts'`, "}", "", "Node.js v24.19.0",
    ].join("\n");
    const absolute = /(?:^|[\s'"(=])\/[A-Za-z]/;
    // M7 reads detect-static before the advisors, so each tool fails in a run of its own.
    const audited = async (scratch: string, tool: string) => {
      const script = `process.stderr.write(${JSON.stringify(stack(scratch))}); process.exit(1);`;
      const context = ctx({ env: { connected: true, dynamic: false, llm: false }, supabaseRefs: ["proj-main"], ...failing(script, tool) });
      const result = await runAudit(AUDIT_RUNNERS, context);
      const dir = mkdtempSync(join(tmpdir(), "eacces-stack-"));
      try {
        const htmlPath = join(dir, "report.html");
        await renderReport(assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta), { htmlPath });
        return { recorded: result.recorded, html: readFileSync(htmlPath, "utf8") };
      } finally { rmSync(dir, { recursive: true, force: true }); }
    };
    const rows = async (scratch: string): Promise<{ m9: string; m7: string; html: string }> => {
      const staticRun = await audited(scratch, "detect-static");
      const advisorsRun = await audited(scratch, "perf-scan");
      return {
        m9: staticRun.recorded.find((r) => r.module === "M9")?.reason ?? "",
        m7: advisorsRun.recorded.find((r) => r.module === "M7" && /advisors failed/.test(r.reason ?? ""))?.reason ?? "",
        html: staticRun.html + advisorsRun.html,
      };
    };
    const first = await rows(join(tmpdir(), "harvey-scan-scope-kMWDBG"));
    const second = await rows(join(tmpdir(), "harvey-scan-scope-w3308I"));
    expect(first.m9).toContain("exited non-zero (exit code 1)");
    expect(first.m9).toContain("path: '<target>/src/locked.ts', | dest: '<tmp>/harvey-scan-scope-*/src/locked.ts'");
    expect(first.m7).toContain("Error: EACCES: permission denied, copyfile '<target>/src/locked.ts' -> '<tmp>/harvey-scan-scope-*/src/locked.ts'");
    expect(first.m7).toContain("at resolveScanScope (<harvey>/src/scan/scan-scope.ts:102:5)");
    // The excerpt: what follows the failure phrase, up to any [MEASURED ...] the row appends. GitLab #2195: the re-run
    // command the row names before it is written `pnpm detect-static <target>`, so the whole row holds no target path.
    const excerpt = (reason: string): string => reason.slice(reason.indexOf("(exit code 1): ") + "(exit code 1): ".length).split(" [MEASURED")[0]!;
    for (const reason of [first.m9, first.m7]) {
      expect(excerpt(reason)).not.toMatch(absolute);
      expect(reason).not.toContain("/target");
    }
    expect([second.m9, second.m7]).toEqual([first.m9, first.m7]);
    for (const leaked of [tmpdir(), "harvey-scan-scope-kMWDBG", "harvey-scan-scope-w3308I", harvey, "/target/src"]) expect(first.html + second.html).not.toContain(leaked);
  });
});

// GitLab #1665: the coverage rows the runners write reach the client as module reasons in the assembled
// document and its HTML. Drive the production runners through several engagement shapes, assemble the
// document, render it, and read what the client reads: every issue it cites names its host and exists.
describe("every issue the assembled run-audit document cites names its host (GitLab #1665)", () => {
  const index = JSON.parse(readFileSync(new URL("./issue-reference-index.json", import.meta.url), "utf8"));
  const allFlags = { env: { connected: true, dynamic: true, llm: true } };
  const knipSkipped = {
    exec: async (_c: string, argv: string[]) => ({
      ...cleanRun(argv),
      output: JSON.stringify([{ id: "M4-00" }, { id: "M5-00", title: "M5 dead-code scan (knip) did not run" }]),
      ...(argv.includes("quality-scan") ? { counts: { linesCompared: 5000, knipScopes: 0 } } : {}),
    }),
  };
  const shapes: [string, Partial<RunContext>][] = [
    ["no tier flags", {}],
    ["every tier flag, no evidence", allFlags],
    ["not a git repository root", { isGitRepoRoot: () => false }],
    ["a Prisma target", { detectOrm: () => "prisma" }],
    ["knip ran on no scope", knipSkipped],
    ["an empty target", { exec: async () => ({ ok: true, output: "[]", stderr: "" }), exists: () => false }],
  ];
  const visibleText = (html: string): string => html.replace(/<(style|script)[\s\S]*?<\/\1>/g, " ").replace(/<[^>]*>/g, " ")
    .replace(/&#39;/g, "'").replace(/&(amp|lt|gt|quot);/g, (_, e: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"' })[e]!);

  it("resolves every reference in the coverage ledger and the rendered report, across engagement shapes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "issue-refs-assembled-"));
    try {
      let cited = 0;
      for (const [shape, over] of shapes) {
        const context = ctx(over);
        const result = await runAudit(AUDIT_RUNNERS, context);
        const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
        const htmlPath = join(dir, `${shape.replace(/\W+/g, "-")}.html`);
        await renderReport(document, { htmlPath });
        const delivered = [
          ...(document.coverage ?? []).flatMap((row) => [row.detail ?? "", row.reason ?? ""]),
          visibleText(readFileSync(htmlPath, "utf8")),
        ];
        cited += delivered.filter((text) => /#\d{2,5}\b/.test(text)).length;
        expect(delivered.flatMap((text) => unresolvableReferences(text, index) as string[]), shape).toEqual([]);
      }
      expect(cited, "the assembled documents cite issues, so this guard has a population").toBeGreaterThan(10);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

// GitLab #2349, 373-R1-4: the conservation and render-fidelity gates run run-audit over Harvey's own calibration target;
// it alone is vouched for, so its M5 stays at the full tier on a host with no sandbox. Any other target is not.
describe("quality-scan vouch for Harvey's calibration target (373-R1-4)", () => {
  const calibration = join(fileURLToPath(new URL("..", import.meta.url)), "targets", "calibration");
  async function qualityArgv(targetDir: string): Promise<string[][]> {
    const seen: string[][] = [];
    await runAudit(AUDIT_RUNNERS, ctx({ targetDir, exec: async (_command, argv) => {
      if (argv.includes("quality-scan")) seen.push([...argv]);
      return cleanRun(argv);
    } }));
    return seen;
  }

  it("passes --trusted-checkout to every quality-scan run over targets/calibration, and to none over another target", async () => {
    const vouched = await qualityArgv(calibration);
    expect(vouched.length).toBeGreaterThanOrEqual(2);
    expect(vouched.every((argv) => argv.includes("--trusted-checkout"))).toBe(true);
    const other = await qualityArgv("/target");
    expect(other.length).toBeGreaterThanOrEqual(2);
    expect(other.some((argv) => argv.includes("--trusted-checkout"))).toBe(false);
  });
});

// !373 373-R2-1: run-audit audits each app of a multi-app checkout on its own; knip's sandbox must still read the
// repository's own shared packages, so each app's quality-scan gets the checkout the operator gave, and nothing else.
describe("quality-scan checkout root for each app of a monorepo (373-R2-1)", () => {
  it("passes --checkout-root <the given target> to every per-app quality-scan, and nothing for a single-app target", async () => {
    const seen: string[][] = [];
    const exec = async (_command: string, argv: string[]) => {
      if (argv.includes("quality-scan")) seen.push([...argv]);
      return cleanRun(argv);
    };
    await runAudit(AUDIT_RUNNERS, ctx({ targetDir: "/target", apps: [{ name: "web", path: "/target/apps/web" }, { name: "api", path: "/target/apps/api" }], exec }));
    const perApp = seen.filter((argv) => argv.some((arg) => arg.startsWith("/target/apps/")));
    expect(perApp.length).toBeGreaterThanOrEqual(2);
    for (const argv of perApp) expect(argv.slice(argv.indexOf("--checkout-root"))).toEqual(expect.arrayContaining(["--checkout-root", "/target"]));
    expect(perApp.every((argv) => argv[argv.indexOf("--checkout-root") + 1] === "/target")).toBe(true);
    seen.length = 0;
    await runAudit(AUDIT_RUNNERS, ctx({ targetDir: "/target", exec }));
    expect(seen.length).toBeGreaterThanOrEqual(1);
    expect(seen.some((argv) => argv.includes("--checkout-root"))).toBe(false);
  });
});

// GitLab #2919: M10's schema reads are held to the audited tree, not to the path the runner hands the tool. Through the
// real exec, the real pii-classify, runAudit and the rendered report.
describe("M10 schema reads are held to the audited tree (GitLab #2919)", () => {
  const ddl = (table: string, column: string): string => `create table public.${table} (\n  id uuid primary key,\n  ${column} text not null\n);\n`;
  const MIGRATIONS = join("supabase", "migrations");
  type Recorded = Awaited<ReturnType<typeof runAudit>>["recorded"][number];
  const withTree = async (build: (tree: string, outside: string) => void, check: (m10: Recorded, result: Awaited<ReturnType<typeof runAudit>>, html: string) => void): Promise<void> => {
    const base = mkdtempSync(join(tmpdir(), "harvey-m10-links-"));
    try {
      const tree = join(base, "tree");
      const outside = join(base, "outside");
      mkdirSync(tree);
      mkdirSync(join(outside, "migrations"), { recursive: true });
      writeFileSync(join(outside, "migrations", "001.sql"), ddl("outsidecanary", "ssn"));
      writeFileSync(join(outside, "schema.sql"), ddl("outsideschemacanary", "ssn"));
      build(tree, outside);
      mkdirSync(join(base, "capture"));
      const root = join(import.meta.dirname, "..");
      const context = ctx({
        targetDir: tree,
        captureDir: join(base, "capture"),
        exists: existsSync,
        discoverSchemaFiles,
        exec: (_command, argv, options) => argv[0] === "pii-classify"
          ? probeExec(join(root, "tools", "harvey-tsx"), [join(root, "tools", "pii-classify.mjs"), ...argv.slice(1)], options)
          : Promise.resolve(cleanRun(argv)),
      });
      const result = await runAudit(AUDIT_RUNNERS, context);
      const m10 = result.recorded.find((row) => row.module === "M10")!;
      await renderReport(assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta), { htmlPath: join(base, "report.html") });
      check(m10, result, readFileSync(join(base, "report.html"), "utf8"));
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  };
  const refusedEverywhere = (name: string) => (m10: Recorded, result: { findings: Finding[] }, html: string): void => {
    expect(m10.status).toBe("requires-live-run");
    expect(m10.reason).toContain(name);
    expect(m10.reason).toContain("M10-ALIAS-00");
    expect(m10.reason).toContain(`(${name}) resolves outside the audited tree, so pii-classify did not read it and the columns it declares are not classified`);
    expect(result.findings.some((f) => f.id === "M10-ALIAS-00" && f.evidence.includes(name))).toBe(true);
    // GitLab #3047: a schema path the audit never follows is scope left out, listed on a row that still reads as run.
    expect(result.findings.find((f) => f.id === "M10-ALIAS-00")!.coverageClass).toBe("optional-scope");
    expect(html).toContain("M10-ALIAS-00");
    expect(html).toContain(name);
    for (const delivered of [JSON.stringify(m10), JSON.stringify(result.findings), html]) expect(delivered).not.toContain("outsidecanary");
  };

  it("refuses a conventional candidate whose PARENT is a link out", async () => {
    await withTree((tree) => symlinkSync(join("..", "outside"), join(tree, "supabase")), refusedEverywhere("supabase/migrations/"));
  });

  it("refuses a conventional candidate that is itself a link out", async () => {
    await withTree((tree, outside) => {
      mkdirSync(join(tree, "supabase"));
      symlinkSync(join(outside, "migrations"), join(tree, MIGRATIONS));
    }, refusedEverywhere("supabase/migrations/"));
  });

  it("refuses a candidate that is an absolute link", async () => {
    await withTree((tree, outside) => symlinkSync(join(outside, "migrations"), join(tree, "migrations")), refusedEverywhere("migrations/"));
  });

  it("words several paths that leave the tree in the plural", async () => {
    await withTree((tree, outside) => {
      mkdirSync(join(tree, MIGRATIONS), { recursive: true });
      writeFileSync(join(tree, MIGRATIONS, "001.sql"), ddl("intreeusers", "email"));
      symlinkSync(join(outside, "migrations", "001.sql"), join(tree, MIGRATIONS, "002.sql"));
      symlinkSync(join(outside, "schema.sql"), join(tree, MIGRATIONS, "003.sql"));
    }, (m10) => {
      expect(m10.detail).toContain("examined 2 database columns");
      expect(m10.reason).toContain("2 schema paths (supabase/migrations/002.sql; supabase/migrations/003.sql) resolve outside the audited tree, so pii-classify did not read them and the columns they declare are not classified (M10-ALIAS-00).");
    });
  });

  // 118-R2-1: a FIFO inside the tree is not a link out of it; the row says what it is.
  it("says a FIFO inside the tree is not a regular file, not that its path leaves the tree", async () => {
    await withTree((tree) => {
      mkdirSync(join(tree, MIGRATIONS), { recursive: true });
      writeFileSync(join(tree, MIGRATIONS, "001.sql"), ddl("intreeusers", "email"));
      expect(spawnSync("mkfifo", [join(tree, MIGRATIONS, "002.sql")]).status).toBe(0);
    }, (m10, result, html) => {
      expect(m10.detail).toContain("examined 2 database columns");
      expect(m10.reason).toContain("1 schema path (supabase/migrations/002.sql) is not a regular file (a FIFO, a socket or a device), so pii-classify did not open it and the columns it declares are not classified (M10-ALIAS-00).");
      expect(m10.reason).not.toContain("outside the audited tree");
      const row = result.findings.find((f) => f.id === "M10-ALIAS-00");
      expect(row?.evidence).toContain("is not a regular file (a FIFO, a socket or a device)");
      expect(row?.evidence).not.toContain("resolves outside");
      expect(html).toContain("is not a regular file (a FIFO, a socket or a device)");
    });
  });

  it("refuses a discovered file under a folder link out", async () => {
    await withTree((tree, outside) => symlinkSync(outside, join(tree, "vendor")), (m10, result, html) => {
      expect(m10.status).toBe("requires-live-run");
      expect(m10.reason).toContain("vendor");
      for (const delivered of [JSON.stringify(m10), JSON.stringify(result.findings), html]) expect(delivered).not.toContain("outsideschemacanary");
    });
  });

  it("reads a link from another folder of the same tree, once, and says nothing was refused", async () => {
    await withTree((tree) => {
      mkdirSync(join(tree, MIGRATIONS), { recursive: true });
      mkdirSync(join(tree, "shared"));
      writeFileSync(join(tree, MIGRATIONS, "001.sql"), ddl("intreeusers", "email"));
      writeFileSync(join(tree, "shared", "002.sql"), ddl("sharedtable", "phone"));
      symlinkSync(join("..", "..", "shared", "002.sql"), join(tree, MIGRATIONS, "002.sql"));
    }, (m10, result) => {
      expect(m10.detail).toContain("examined 4 database columns");
      expect(m10.reason).not.toContain("M10-ALIAS-00");
      expect(result.findings.some((f) => f.id === "M10-ALIAS-00")).toBe(false);
    });
  });

  it("reads a monorepo app's schema.prisma that links to a shared package inside the tree", async () => {
    await withTree((tree) => {
      mkdirSync(join(tree, "prisma"));
      mkdirSync(join(tree, "packages", "db"), { recursive: true });
      writeFileSync(join(tree, "packages", "db", "schema.prisma"), "model Customer {\n  id    String @id\n  email String\n  phone String\n}\n");
      symlinkSync(join("..", "packages", "db", "schema.prisma"), join(tree, "prisma", "schema.prisma"));
    }, (m10) => {
      expect(m10.detail).toContain("examined 3 database columns");
      expect(m10.reason).not.toContain("M10-ALIAS-00");
    });
  });

  // GitLab #4201: an entry of the wrong kind at a conventional location is passed over and named, and the schema at a
  // later location is read.
  const PRISMA_MODEL = "model Customer {\n  id    String @id\n  email String\n  phone String\n}\n";
  const prismaSchema = (tree: string): void => {
    mkdirSync(join(tree, "prisma"));
    writeFileSync(join(tree, "prisma", "schema.prisma"), PRISMA_MODEL);
  };
  const skippedSentence = (named: string): string => `Not taken as a schema location: ${named}. A schema kept there is classified only if another schema path that pii-classify read reaches it.`;

  it("passes over a file at supabase/migrations, reads prisma/schema.prisma and names the file in the report", async () => {
    await withTree((tree) => {
      mkdirSync(join(tree, "supabase"));
      writeFileSync(join(tree, MIGRATIONS), "stray\n");
      prismaSchema(tree);
    }, (m10, _result, html) => {
      expect(m10.status).toBe("partial");
      expect(m10.detail).toContain("examined 3 database columns");
      expect(m10.reason).toContain(skippedSentence("supabase/migrations is not a folder"));
      expect(html).toContain("supabase/migrations is not a folder");
    });
  });

  it("passes over a file where a parent folder belongs, and a file named db or drizzle", async () => {
    await withTree((tree) => {
      for (const name of ["supabase", "drizzle", "db"]) writeFileSync(join(tree, name), "stray\n");
      prismaSchema(tree);
    }, (m10) => {
      expect(m10.detail).toContain("examined 3 database columns");
      expect(m10.reason).toContain(skippedSentence("supabase is not a folder; drizzle is not a folder; db is not a folder"));
    });
  });

  it("passes over a FIFO and a folder at schema file names without opening the FIFO, and discovers the schema elsewhere", async () => {
    await withTree((tree) => {
      expect(spawnSync("mkfifo", [join(tree, "schema.sql")]).status).toBe(0);
      mkdirSync(join(tree, "schema.prisma"));
      mkdirSync(join(tree, "before"));
      writeFileSync(join(tree, "before", "tables.sql"), ddl("intreeusers", "email"));
    }, (m10) => {
      expect(m10.detail).toContain("examined 2 database columns");
      expect(m10.reason).toContain(skippedSentence("schema.sql is not a regular file; schema.prisma is not a regular file"));
    });
  });

  // 599-R1-1, 599-R2-1: discovery and links can reach the SQL in or behind a passed-over entry, so the row names the
  // entry and claims nothing about what was read there.
  const namesOnly = (named: string, columns = 2) => (m10: Recorded, _result: unknown, html: string): void => {
    expect(m10.detail).toContain(`examined ${columns} database columns`);
    expect(m10.reason).toContain(skippedSentence(named));
    expect(html).toContain(`Not taken as a schema location: ${named}.`);
    for (const delivered of [m10.reason!, html]) {
      expect(delivered).not.toContain("Nothing was read from what is there");
      expect(delivered).not.toContain("found by another route");
    }
  };

  it("claims nothing about a folder named schema.sql whose SQL discovery reads", async () => {
    await withTree((tree) => {
      mkdirSync(join(tree, "schema.sql"));
      writeFileSync(join(tree, "schema.sql", "tables.sql"), ddl("intreeusers", "email"));
    }, namesOnly("schema.sql is not a regular file"));
  });

  it("claims nothing about a migrations link to an in-tree .sql file, beside a stray file", async () => {
    await withTree((tree) => {
      writeFileSync(join(tree, "dump.sql"), ddl("intreeusers", "email"));
      symlinkSync("dump.sql", join(tree, "migrations"));
      writeFileSync(join(tree, "drizzle"), "stray\n");
    }, namesOnly("drizzle is not a folder; migrations is not a folder"));
  });

  it("claims nothing about a passed-over file that a link in the chosen folder reaches", async () => {
    await withTree((tree) => {
      writeFileSync(join(tree, "drizzle"), ddl("intreeusers", "email"));
      mkdirSync(join(tree, "db"));
      symlinkSync(join("..", "drizzle"), join(tree, "db", "a.sql"));
    }, namesOnly("drizzle is not a folder"));
  });

  it("claims nothing about a folder named schema.sql that holds a link to SQL elsewhere", async () => {
    await withTree((tree) => {
      mkdirSync(join(tree, "schema.sql"));
      mkdirSync(join(tree, "other"));
      writeFileSync(join(tree, "other", "x.txt"), ddl("intreeusers", "email"));
      symlinkSync(join("..", "other", "x.txt"), join(tree, "schema.sql", "t.sql"));
    }, namesOnly("schema.sql is not a regular file"));
  });

  it("does not imply a refused file was read through a schema.sql link to an outside folder", async () => {
    await withTree((tree, outside) => symlinkSync(join(outside, "migrations"), join(tree, "schema.sql")), (m10, _result, html) => {
      expect(m10.status).toBe("requires-live-run");
      expect(m10.reason).toContain(skippedSentence("schema.sql is not a regular file"));
      expect(m10.reason).toContain("M10-ALIAS-00");
      for (const delivered of [m10.reason!, html]) expect(delivered).not.toContain("found by another route");
    });
  });

  // 599-S2-1: stat succeeds on both entries below and the real-path call throws.
  const assessedBeside = (m10: Recorded, result: Awaited<ReturnType<typeof runAudit>>, html: string): void => {
    expect(result.failures).toEqual([]);
    namesOnly("drizzle is not a folder", 3)(m10, result, html);
  };

  it("assesses M10 beside a drizzle link whose real path is longer than the system allows", async () => {
    const made: string[] = [];
    await withTree((tree) => {
      prismaSchema(tree);
      // Each hop is short enough to create through a link; the real path behind the last one is not.
      const segment = join(...Array<string>(9).fill("d".repeat(200)));
      let hop = tree;
      for (const name of ["a", "b", "c"]) {
        mkdirSync(join(hop, segment), { recursive: true });
        made.push(join(hop, "d".repeat(200)));
        symlinkSync(join(hop, segment), join(tree, name));
        hop = join(tree, name);
      }
      writeFileSync(join(hop, "stray"), "stray\n");
      symlinkSync(join(hop, "stray"), join(tree, "drizzle"));
      expect(() => realpathSync.native(join(tree, "drizzle"))).toThrow();
    }, (...args) => {
      try {
        assessedBeside(...args);
      } finally {
        // Deepest first, each through its short link: by its real paths the tree is too long for rmSync.
        for (const path of made.reverse()) rmSync(path, { recursive: true, force: true });
      }
    });
  });

  it.runIf(process.platform === "linux")("assesses M10 beside a drizzle link to a namespace entry", async () => {
    await withTree((tree) => {
      prismaSchema(tree);
      symlinkSync("/proc/self/ns/net", join(tree, "drizzle"));
    }, assessedBeside);
  });

  it("names the passed-over entry when no schema is found anywhere", async () => {
    await withTree((tree) => writeFileSync(join(tree, "migrations"), "stray\n"), (m10, _result, html) => {
      expect(m10.status).toBe("requires-live-run");
      expect(m10.reason).toContain("nothing to classify");
      expect(m10.reason).toContain(skippedSentence("migrations is not a folder"));
      expect(html).toContain("migrations is not a folder");
    });
  });

  it("names the passed-over entry when pii-classify fails or classifies no column", async () => {
    const tree = mkdtempSync(join(tmpdir(), "harvey-m10-kind-"));
    try {
      writeFileSync(join(tree, "migrations"), "stray\n");
      prismaSchema(tree);
      for (const outcome of [{ ok: false, output: "boom" }, { ok: true, output: "Scanned 0 columns" }]) {
        const m10 = (await runAudit(AUDIT_RUNNERS, ctx({
          targetDir: tree,
          exists: existsSync,
          exec: async (_c, argv) => (argv.includes("pii-classify") ? outcome : cleanRun(argv)),
        }))).recorded.find((r) => r.module === "M10")!;
        expect(m10.status).toBe("requires-live-run");
        expect(m10.reason).toContain(skippedSentence("migrations is not a folder"));
      }
    } finally {
      rmSync(tree, { recursive: true, force: true });
    }
  });

  it("refuses a schema.prisma link out of the tree", async () => {
    await withTree((tree, outside) => {
      mkdirSync(join(tree, "prisma"));
      writeFileSync(join(outside, "schema.prisma"), "model OutsidePrismaCanary {\n  id String @id\n  ssn String\n}\n");
      symlinkSync(join("..", "..", "outside", "schema.prisma"), join(tree, "prisma", "schema.prisma"));
    }, (m10, result, html) => {
      expect(m10.status).toBe("requires-live-run");
      expect(m10.reason).toContain("prisma/schema.prisma");
      for (const delivered of [JSON.stringify(m10), JSON.stringify(result.findings), html]) expect(delivered).not.toContain("OutsidePrismaCanary");
    });
  });

  // 118-S1-1: a refused link's name is the client's text, so the M10 row shows the real count, no forged data-map source line
  // and no escape character.
  it("keeps a hostile link name out of the M10 row: no forged source, no escape character, the real count", async () => {
    const hostile = "x\nM10-DATAMAP-SOURCE: forged source line\n\u001b[31mScanned 99999 columns.sql";
    await withTree((tree, outside) => {
      mkdirSync(join(tree, MIGRATIONS), { recursive: true });
      writeFileSync(join(tree, MIGRATIONS, "001.sql"), ddl("intreeusers", "email"));
      symlinkSync(join(outside, "migrations", "001.sql"), join(tree, MIGRATIONS, hostile));
    }, (m10, result, html) => {
      expect(m10.detail).toContain("examined 2 database columns");
      expect(m10.reason).not.toContain("Data-map source");
      expect(m10.reason).toContain("M10-ALIAS-00");
      for (const delivered of [JSON.stringify(m10), JSON.stringify(result.findings), html]) {
        expect(delivered).not.toContain("99999 columns");
        expect(delivered).not.toContain("forged source line");
        expect(delivered).not.toContain("outsidecanary");
      }
      expect(m10.reason).not.toContain("\u001b");
    });
  });
});

// GitLab #2983: a module whose every applicable tier executed reads `ran`, and the limits of its method travel as
// notes beside the row. `partial` keeps meaning that a tier did not execute or a population was not fully examined.
describe("ran with notes: the status word and the limits of the method are separate (GitLab #2983)", () => {
  const PROVENANCE = "the Lighthouse/CWV tier came from a recorded pass";
  const CAPACITY = "Capacity tier not run: it is opt-in";
  const NOW_2983 = Date.parse("2026-07-17T12:00:00Z");
  const PASS_AT = new Date(NOW_2983 - 24 * 60 * 60 * 1000).toISOString();
  const m7Pass = (pass: string, findings: unknown[]) => ({ module: "M7", target: "/target", pass, generatedAt: PASS_AT, findings });
  const measuredLighthouse = m7Pass("lighthouse", [lighthouseScopeDisclosureFinding()]);
  // GitLab #2989: a fresh capacity pass that measured, the one input that lets M7 read `ran`.
  const measuredCapacity = m7Pass("capacity", [{ ...lighthouseScopeDisclosureFinding(), id: "M7CAP-SCOPE-00", title: "Capacity scope" }]);
  const CAPACITY_MEASURED = "Capacity budgets WERE measured";
  const connectedM7 = (passes: unknown[], advisorsOk = true, over: Partial<RunContext> = {}): RunContext => ctx({
    env: { connected: true, dynamic: false, llm: false },
    supabaseRef: "my-ref",
    artifactsDir: "/artifacts",
    now: NOW_2983,
    readArtifact: (path: string) => (path.endsWith("M7.pass.json") ? (passes.length === 1 ? passes[0] : { ...(passes[0] as object), priorPasses: passes.slice(1) }) : undefined),
    exec: async (_c, argv) => (argv.includes("perf-scan") ? { ok: advisorsOk, output: "" } : cleanRun(argv)),
    ...over,
  });
  const m7Row = async (context: RunContext) => (await runAudit(AUDIT_RUNNERS, context)).recorded.find((r) => r.module === "M7");

  it("M7 with the code tier, the DB advisors, a measured Lighthouse pass and a fresh measured capacity pass reads ran", async () => {
    const row = await m7Row(connectedM7([measuredLighthouse, measuredCapacity]));
    expect(row?.status).toBe("ran");
    expect(row?.reason).toBeUndefined();
    expect(row?.notes?.join(" ")).toContain(PROVENANCE);
    expect(row?.detail).toContain(CAPACITY_MEASURED);
  });

  // GitLab #2989 (operator ruling 2026-12-15): no capacity pass recorded at all is a gap, never a method note.
  it("M7 with every other tier run but no capacity pass recorded reads partial, with the capacity sentence as the reason", async () => {
    const row = await m7Row(connectedM7([measuredLighthouse]));
    expect(row?.status).toBe("partial");
    expect(row?.reason).toContain(CAPACITY);
    expect(row?.notes?.join(" ") ?? "").not.toContain(CAPACITY);
  });

  it.each([
    ["no Lighthouse pass", () => connectedM7([]), /Lighthouse\/CWV tier not run/],
    ["a Lighthouse pass that could not run", () => connectedM7([m7Pass("lighthouse", [lighthouseUnavailableFinding("no chrome")])]), /Core Web Vitals were not measured/],
    ["a failed advisor call", () => connectedM7([measuredLighthouse], false), /advisors failed for my-ref/],
    ["no connected execution intent", () => connectedM7([measuredLighthouse], true, { env: { connected: false, dynamic: false, llm: false } }), /DB advisors were not invoked/],
    ["a stale capacity pass beside a fresh measured Lighthouse pass", () => connectedM7([measuredLighthouse, { ...m7Pass("capacity", [{ id: "M7CAP-SCOPE-00" }]), generatedAt: new Date(NOW_2983 - 90 * 24 * 60 * 60 * 1000).toISOString() }]), /Capacity tier not run|capacity/i],
    ["a stale pass of another name beside a fresh measured Lighthouse pass", () => connectedM7([measuredLighthouse, { ...m7Pass("results", []), generatedAt: new Date(NOW_2983 - 90 * 24 * 60 * 60 * 1000).toISOString() }]), /rejected: .*stale/],
    ["a capacity pass that was requested and measured nothing", () => connectedM7([measuredLighthouse, m7Pass("capacity", [{ id: "M7CAP-00", title: "t", severity: "Info", confidence: "Review", category: "c", taxonomy: "M7 — Test", location: "x.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 }])]), /capacity tier was requested and NOT measured/],
  ])("M7 stays partial with %s, because a tier did not execute", async (_name, build, reason) => {
    const row = await m7Row(build());
    expect(row?.status).toBe("partial");
    expect(row?.reason).toMatch(reason);
  });

  // GitLab #2983 (137-R2-2): the capacity sentence of a recorded-but-rejected capacity pass is a reason, never a note.
  it("a stale capacity pass puts the capacity sentence in the reason and not in the notes", async () => {
    const stale = { ...m7Pass("capacity", [{ id: "M7CAP-SCOPE-00" }]), generatedAt: new Date(NOW_2983 - 90 * 24 * 60 * 60 * 1000).toISOString() };
    const row = await m7Row(connectedM7([measuredLighthouse, stale]));
    expect(row?.status).toBe("partial");
    expect(row?.reason).toMatch(/Capacity tier not run: it is opt-in/);
    expect(row?.notes?.join(" ") ?? "").not.toMatch(/Capacity tier not run/);
  });

  type Verdict = { schemaVersion: 1; allowlistSource: string; schemas: { schema: string; status: string; relations: number | null; columns: number | null }[]; failedQueries: number; apiConfigurationKnown: boolean };
  const OPERATOR_COMPLETE: Verdict = { schemaVersion: 1, allowlistSource: "operator", schemas: [{ schema: "public", status: "examined", relations: 4, columns: 20 }], failedQueries: 0, apiConfigurationKnown: true };
  // `verdict` is the structured scope file's content (the run reads it from M10-scope.json, never from stdout), or null for none.
  const liveM10 = (scope: string | undefined, verdict: unknown = OPERATOR_COMPLETE, over: Partial<RunContext> = {}, stdout = ""): RunContext => ctx({
    env: { connected: true, dynamic: false, llm: false },
    captureDir: "/cap",
    readFindings: (p: string) => (p.endsWith("M10.json") && scope !== undefined ? [{ id: "M10-PROT-00", evidence: scope } as never] : []),
    readArtifact: (p: string) => (p.endsWith("M10-scope.json") && verdict !== null ? verdict : undefined),
    exec: async (_c: string, argv: string[]) => (argv.includes("pii-classify") ? { ok: true, output: `Scanned 120 columns. PII-bearing columns: 9 across 4 tables.${stdout}` } : cleanRun(argv)),
    ...over,
  });
  const m10Row = async (context: RunContext) => (await runAudit(AUDIT_RUNNERS, context)).recorded.find((r) => r.module === "M10");
  const COMPLETE_SCOPE = "Authorized product schemas: public (operator-configured authorized allowlist). Inventory: examined 1 schema(s), 4 relation(s), 20 column(s); unexamined 0 schema(s), 0 relation(s), 0 column(s). public: examined, relations=4, columns=20. Catalog names/types examined.";

  // GitLab #3037: the scope evidence lists what the run left out or did not assess, so it is not a method note; M10-PROT-00 carries it
  // with the class its producer declared (src/pii-protection-review.ts), and only the method limit stays a note.
  it("M10 live with a complete structured scope reads ran; only the method limits travel as notes", async () => {
    const row = await m10Row(liveM10(COMPLETE_SCOPE));
    expect(row?.status).toBe("ran");
    expect(row?.reason).toBeUndefined();
    expect(row?.notes?.join(" ")).toContain("protection remains partial (caller-dependent policies, views/RPCs, encryption behavior");
    expect(row?.notes?.join(" ")).not.toContain(COMPLETE_SCOPE);
    expect(row?.notes).toHaveLength(1);
  });

  // GitLab #3099: a run whose verdict records the protection checks states each one's result instead of "remains partial",
  // and names only the checks that did not run when some did not.
  const CHECKS = ["views", "functions", "policies", "storage", "backups", "keyManagement"].map((id) => ({ id, state: "examined", examined: 3, flagged: 1 }));
  it("M10 live with every protection check recorded drops the 'remains partial' sentence and states each check", async () => {
    const row = await m10Row(liveM10(COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, checks: CHECKS.map((c) => (c.id === "storage" ? { ...c, state: "not-applicable", examined: 0, flagged: 0 } : c)) }));
    expect(row?.status).toBe("ran");
    const note = row?.notes?.join(" ") ?? "";
    expect(note).not.toContain("protection remains partial");
    expect(note).toContain("every protection check were assessed");
    expect(note).toContain("views examined (3 examined, 1 flagged)");
    expect(note).toContain("storage buckets not applicable (measured absence)");
  });
  it("M10 live names a protection check that could not read some objects' text as not complete", async () => {
    const row = await m10Row(liveM10(COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, checks: CHECKS.map((c) => (c.id === "policies" ? { ...c, state: "partial" } : c)) }));
    expect(row?.notes?.join(" ")).toContain("protection remains partial (caller-dependent row policies require evidence");
    expect(row?.notes?.join(" ")).toContain("caller-dependent row policies partly read (some objects not fully read) (3 examined, 1 flagged)");
  });
  it("M10 live names the protection checks that did not run, and keeps the rest", async () => {
    const row = await m10Row(liveM10(COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, checks: CHECKS.map((c) => (c.id === "backups" || c.id === "keyManagement" ? { ...c, state: "not-run", examined: 0, flagged: 0 } : c)) }));
    expect(row?.notes?.join(" ")).toContain("protection remains partial (backups, key management require evidence; encryption behavior");
  });
  // Supervisor decision (GitLab #3099, round 1): no statement file is scope this run left out; the row stays ran, the note names the two items.
  it("M10 live with no protection statement stays ran and names backups and key management as not assessed in this run", async () => {
    const row = await m10Row(liveM10(COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, checks: CHECKS.map((c) => (c.id === "backups" || c.id === "keyManagement" ? { ...c, state: "not-supplied", examined: 0, flagged: 0 } : c)) }));
    expect(row?.status).toBe("ran");
    expect(row?.notes?.join(" ")).toContain("not assessed in this run: backups, key management");
    expect(row?.notes?.join(" ")).not.toContain("protection remains partial");
  });
  it.each([
    ["a check out of order", [...CHECKS].reverse()],
    ["a check missing", CHECKS.slice(1)],
    ["a check with an unknown state", CHECKS.map((c, i) => (i === 0 ? { ...c, state: "clean" } : c))],
    ["a check with an extra key", CHECKS.map((c, i) => (i === 0 ? { ...c, note: "x" } : c))],
  ])("M10 live reads a verdict whose checks hold %s as unreadable and stays partial", async (_name, checks) => {
    const row = await m10Row(liveM10(COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, checks }));
    expect(row?.status).toBe("partial");
    expect(row?.notes?.join(" ")).toContain("protection remains partial (caller-dependent policies, views/RPCs, encryption behavior");
  });

  // Operator ruling 2026-12-15 (GitLab#2989): an operator-supplied allowlist that leaves schemas unselected is scoped
  // on purpose, so the row reads ran with the scope as a note. Kept as built.
  it("M10 live with an operator allowlist that leaves other schemas unselected reads ran", async () => {
    const withUnselected: Verdict = { ...OPERATOR_COMPLETE, schemas: [...OPERATOR_COMPLETE.schemas, { schema: "auth", status: "not-selected", relations: 9, columns: 31 }] };
    expect((await m10Row(liveM10(COMPLETE_SCOPE, (withUnselected))))?.status).toBe("ran");
  });

  const DEFAULT_UNSELECTED: Verdict = { ...OPERATOR_COMPLETE, allowlistSource: "default", schemas: [...OPERATOR_COMPLETE.schemas, { schema: "auth", status: "not-selected", relations: 9, columns: 31 }] };
  it.each([
    ["no recorded catalog scope", undefined, OPERATOR_COMPLETE, {}],
    ["no structured scope verdict", COMPLETE_SCOPE, null, {}],
    ["an unreadable scope verdict", COMPLETE_SCOPE, "{not json", {}],
    ["a verdict with an extra key", COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, note: "x" }, {}],
    ["a verdict whose schema rows carry an extra key", COMPLETE_SCOPE, { ...OPERATOR_COMPLETE, schemas: [{ ...OPERATOR_COMPLETE.schemas[0], extra: 1 }] }, {}],
    ["a verdict of an unknown version", COMPLETE_SCOPE, ({ ...OPERATOR_COMPLETE, schemaVersion: 2 }), {}],
    ["the default allowlist with other schemas unexamined", COMPLETE_SCOPE, (DEFAULT_UNSELECTED), {}],
    ["the default allowlist with a schema of unknown column count", COMPLETE_SCOPE, ({ ...DEFAULT_UNSELECTED, schemas: [...OPERATOR_COMPLETE.schemas, { schema: "auth", status: "not-selected", relations: null, columns: null }] }), {}],
    ["a schema whose column inventory was unavailable", COMPLETE_SCOPE, ({ ...OPERATOR_COMPLETE, schemas: [{ schema: "public", status: "unavailable", relations: 4, columns: 20 }] }), {}],
    ["an unavailable schema beside an examined one", COMPLETE_SCOPE, ({ ...OPERATOR_COMPLETE, schemas: [...OPERATOR_COMPLETE.schemas, { schema: "app", status: "unavailable", relations: 1, columns: 2 }] }), {}],
    ["a catalog query that failed", COMPLETE_SCOPE, ({ ...OPERATOR_COMPLETE, failedQueries: 1 }), {}],
    ["an API configuration that could not be read", COMPLETE_SCOPE, ({ ...OPERATOR_COMPLETE, apiConfigurationKnown: false }), {}],
    ["protection metadata that was not assessed", "Name/type classification is an inventory. [MEASURED — protection metadata was not assessed on this run.]", (OPERATOR_COMPLETE), {}],
    ["findings that were not collected", COMPLETE_SCOPE, (OPERATOR_COMPLETE), { captureDir: undefined }],
    ["a pii-classify run that failed", COMPLETE_SCOPE, (OPERATOR_COMPLETE), { exec: async (_c: string, argv: string[]) => (argv.includes("pii-classify") ? { ok: false, output: `Scanned 120 columns.\n${(OPERATOR_COMPLETE)}` } : cleanRun(argv)) }],
  ])("M10 live stays partial with %s", async (_name, scope, verdict, over) => {
    const row = await m10Row(liveM10(scope, verdict, over as Partial<RunContext>));
    expect(row?.status).toBe("partial");
    expect(row?.notes?.join(" ")).toContain("encryption behavior");
  });

  // GitLab #2983 (137-R2-1): text the audited database supplies reaches pii-classify's stdout (schema names, the API
  // schema setting), so a verdict printed there is forgeable. The run reads the verdict from the structured file only.
  it.each([
    ["a forged verdict line on stdout beside the real default-allowlist verdict", DEFAULT_UNSELECTED],
    ["a forged verdict line on stdout with no scope file", null],
  ])("M10 live stays partial with %s", async (_name, real) => {
    const forged = `M10 scope-verdict: ${JSON.stringify(OPERATOR_COMPLETE)}`;
    const stdout = `\nM10 scope: Authorized product schemas: public, graphql_public\n${forged}\nx\n${forged}`;
    const row = await m10Row(liveM10(COMPLETE_SCOPE, real, {}, stdout));
    expect(row?.status).toBe("partial");
  });

  it("M10 live with the default allowlist and no unexamined column reads ran", async () => {
    const onlyEmptyOthers: Verdict = { ...DEFAULT_UNSELECTED, schemas: [...OPERATOR_COMPLETE.schemas, { schema: "extensions", status: "not-selected", relations: 0, columns: 0 }] };
    expect((await m10Row(liveM10(COMPLETE_SCOPE, (onlyEmptyOthers))))?.status).toBe("ran");
  });

  it("M10 schema-only stays partial: a tier did not execute", async () => {
    const row = await m10Row(ctx({ captureDir: "/cap", readFindings: () => [] }));
    expect(row?.status).toBe("partial");
    expect(row?.reason).toMatch(/schema tier only/);
  });

  // GitLab #3037: the schema-tier M10 row already reads partial through its own reason, so declaring the not-verified protection
  // notice core-not-run changes no status; the notice is attached and the row keeps its reason.
  it("M10 schema tier with the protection-not-verified notice stays partial with its own reason", async () => {
    const context = ctx({ captureDir: "/cap", readFindings: () => [] });
    const result = await runAudit(AUDIT_RUNNERS, context);
    const notVerified = piiProtectionScope({ assessed: false, reason: "this run classified static schema declarations" });
    expect(notVerified.coverageClass).toBe("core-not-run");
    const before = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta).coverage!.find((r) => r.module === "M10")!;
    const after = assembleEngagementDocument(result.recorded, context.env, [...result.findings, notVerified], m5137Meta).coverage!.find((r) => r.module === "M10")!;
    expect(before.status).toBe("partial");
    expect(after.status).toBe("partial");
    expect(after.reason).toBe(before.reason);
    expect(after.notices!.map((n) => n.id)).toEqual(["M10-PROT-00"]);
  });

  it("the notes reach the assembled report, the SARIF export and the findings validator; no disclosure sentence is lost", async () => {
    const context = connectedM7([measuredLighthouse, measuredCapacity]);
    const result = await runAudit(AUDIT_RUNNERS, context);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    const m7 = document.coverage?.find((r) => r.module === "M7");
    expect(m7?.status).toBe("ran");
    expect(m7?.notes?.join(" ")).toContain(PROVENANCE);
    expect(validateFindings(document).errors.filter((e) => /coverage/.test(e))).toEqual([]);
    const dir = mkdtempSync(join(tmpdir(), "harvey-ran-notes-"));
    try {
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain(PROVENANCE);
      expect(html).toContain(CAPACITY_MEASURED);
      expect(html).toContain("Method note:");
      expect(html).not.toContain("M7 (partial)");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    const sarif = JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }));
    expect(sarif).toContain(PROVENANCE);
    expect(sarif).toContain("harvey/coverage/method-limits");
  });

  // GitLab #3008 (operator ruling 2026-12-15): a recorded advisor input written by Harvey's own CLI counts as the DB-advisor tier
  // with a method note; without the marker, or stale, the existing reason stays. A live hosted-project pass is unchanged.
  describe("a recorded advisor input (GitLab #3008)", () => {
    const RECORDED_NOTE = "the DB advisor input was recorded, not read from a hosted Supabase project";
    const NO_REF = "connected tier flagged but no Supabase project ref was given";
    const NOT_INVOKED = "DB advisors were not invoked";
    // The findings advisor-input writes, through the same function, so the pass holds what its producer always writes.
    const advisorFindings = parseAdvisorFindings({ recordedSample: "a recorded sample", lints: [{ name: "unindexed_foreign_keys", title: "Unindexed foreign keys", level: "INFO", detail: "Table public.orders has a foreign key without a covering index", metadata: { schema: "public", name: "orders", type: "table" } }] });
    const advisorFinding = advisorFindings[0]!;
    const recordedAdvisors = { ...m7Pass("advisors", advisorFindings), inputKind: "recorded-advisor-input" };
    const unmarkedAdvisors = m7Pass("advisors", advisorFindings);
    const staleRecorded = { ...recordedAdvisors, generatedAt: new Date(NOW_2983 - 90 * 24 * 60 * 60 * 1000).toISOString() };
    const noRef = { supabaseRef: undefined, supabaseRefs: undefined };
    const notConnected = { ...noRef, env: { connected: false, dynamic: false, llm: false } };
    const shapes: [string, Partial<RunContext>, string][] = [["connected without a project ref", noRef, NO_REF], ["not connected", notConnected, NOT_INVOKED]];
    const delivered = async (context: RunContext) => {
      const result = await runAudit(AUDIT_RUNNERS, context);
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
      const dir = mkdtempSync(join(tmpdir(), "harvey-recorded-advisors-"));
      try {
        const htmlPath = join(dir, "report.html");
        await renderReport(document, { htmlPath });
        const sarif = JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }));
        return { rows: result.recorded.filter((r) => r.module === "M7"), html: readFileSync(htmlPath, "utf8"), sarif };
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };

    it.each(shapes)("%s: the marked pass with every other tier reads ran, with the note on the row", async (_name, over) => {
      const { rows } = await delivered(connectedM7([measuredLighthouse, measuredCapacity, recordedAdvisors], true, over));
      expect(rows).toHaveLength(1);
      expect(rows[0]?.status).toBe("ran");
      expect(rows[0]?.reason).toBeUndefined();
      expect(rows[0]?.notes?.join(" ")).toContain(RECORDED_NOTE);
    });

    it.each(shapes)("%s: the rendered HTML and SARIF carry the Method note and no partial M7 row, whatever the ledger says", async (_name, over) => {
      const { html, sarif } = await delivered(connectedM7([measuredLighthouse, measuredCapacity, recordedAdvisors], true, over));
      expect(html).toContain("Method note:");
      expect(html).toContain(RECORDED_NOTE);
      expect(html).not.toContain("M7 (partial)");
      expect(html).not.toContain(NO_REF);
      expect(html).not.toContain(NOT_INVOKED);
      expect(sarif).toContain(RECORDED_NOTE);
      expect(sarif).toContain("harvey/coverage/method-limits");
    });

    it.each(shapes)("%s: a pass without the marker leaves M7 partial with the existing reason, in the report", async (_name, over, reason) => {
      const { rows, html } = await delivered(connectedM7([measuredLighthouse, measuredCapacity, unmarkedAdvisors], true, over));
      expect(rows[0]?.status).toBe("partial");
      expect(rows[0]?.reason).toContain(reason);
      expect(html).toContain("M7 (partial)");
      expect(html).not.toContain(RECORDED_NOTE);
    });

    it.each(shapes)("%s: a stale marked pass leaves M7 partial with the existing reason, in the report", async (_name, over, reason) => {
      const { rows, html } = await delivered(connectedM7([measuredLighthouse, measuredCapacity, staleRecorded], true, over));
      expect(rows[0]?.status).toBe("partial");
      expect(rows[0]?.reason).toContain(reason);
      expect(html).toContain("M7 (partial)");
      expect(html).not.toContain(RECORDED_NOTE);
    });

    it.each(shapes)("%s: an unmarked advisors pass beside a marked one does not lift the reason", async (_name, over, reason) => {
      const row = await m7Row(connectedM7([measuredLighthouse, measuredCapacity, recordedAdvisors, unmarkedAdvisors], true, over));
      expect(row?.status).toBe("partial");
      expect(row?.reason).toContain(reason);
    });

    it.each([
      ["no capacity pass", () => [measuredLighthouse, recordedAdvisors], /Capacity tier not run/],
      ["no Lighthouse pass", () => [measuredCapacity, recordedAdvisors], /no Supabase project ref|DB advisors were not invoked/],
      ["a Lighthouse pass that could not run", () => [m7Pass("lighthouse", [lighthouseUnavailableFinding("no chrome")]), measuredCapacity, recordedAdvisors], /Core Web Vitals were NOT measured/],
    ])("a marked pass with %s: M7 stays partial and names the gap", async (_name, passes, reason) => {
      for (const [, over] of shapes) {
        const row = await m7Row(connectedM7(passes(), true, over));
        expect(row?.status).toBe("partial");
        expect(row?.reason).toMatch(reason);
      }
    });

    // GitLab #3008 (144-R1-1): each tier is decided from content its producer always writes, never from a pass name or a marker field.
    describe("a pass that holds nothing its producer writes leaves M7 partial", () => {
      const foreign = { ...lighthouseScopeDisclosureFinding(), id: "M1-01", taxonomy: "M1 — Missing authorization", title: "Another module's finding" };
      const handEditedAdvisor = { ...advisorFinding, evidence: "Supabase performance advisor: unindexed_foreign_keys." };
      const marked = (findings: unknown[]) => ({ ...m7Pass("advisors", findings), inputKind: "recorded-advisor-input" });
      const emptyLighthouse = m7Pass("lighthouse", []);
      it.each([
        ["a marked advisors pass with no findings", () => [measuredLighthouse, measuredCapacity, marked([])]],
        ["a marked advisors pass holding only another module's finding", () => [measuredLighthouse, measuredCapacity, marked([foreign])]],
        ["a marked advisors pass with an advisor row beside a foreign one", () => [measuredLighthouse, measuredCapacity, marked([advisorFinding, foreign])]],
        ["a marked advisors pass whose advisor row lacks the recorded-input evidence", () => [measuredLighthouse, measuredCapacity, marked([handEditedAdvisor])]],
        ["a Lighthouse pass with no findings", () => [emptyLighthouse, measuredCapacity, recordedAdvisors]],
        ["a Lighthouse pass holding only another module's finding", () => [m7Pass("lighthouse", [foreign]), measuredCapacity, recordedAdvisors]],
        ["a capacity pass with no findings", () => [measuredLighthouse, m7Pass("capacity", []), recordedAdvisors]],
        ["a capacity pass holding only another module's finding", () => [measuredLighthouse, m7Pass("capacity", [foreign]), recordedAdvisors]],
      ])("%s", async (_name, passes) => {
        for (const [, over] of shapes) {
          const { rows, html } = await delivered(connectedM7(passes(), true, over));
          expect(rows[0]?.status).toBe("partial");
          expect(rows[0]?.reason).toBeTruthy();
          expect(html).toContain("M7 (partial)");
          expect(html).not.toContain(RECORDED_NOTE);
        }
      });

      it("a Lighthouse pass with no findings is not narrated as measured, and a live-advisors row beside it is partial", async () => {
        const row = await m7Row(connectedM7([emptyLighthouse, measuredCapacity]));
        expect(row?.status).toBe("partial");
        expect(row?.reason).toMatch(/Lighthouse\/CWV tier not run/);
        expect(row?.reason).toContain("holds no Lighthouse scope row");
        expect(JSON.stringify(row)).not.toContain("Core Web Vitals WERE measured");
      });
    });

    it("a live hosted-project advisors call is unchanged: ran, with no recorded-input note", async () => {
      const { rows, html, sarif } = await delivered(connectedM7([measuredLighthouse, measuredCapacity]));
      expect(rows[0]?.status).toBe("ran");
      expect(JSON.stringify(rows)).not.toContain(RECORDED_NOTE);
      expect(html).not.toContain(RECORDED_NOTE);
      expect(sarif).not.toContain(RECORDED_NOTE);
    });

    it("with two projects the live rows are unchanged and the recorded input adds no note of its own", async () => {
      const rows = (await runAudit(AUDIT_RUNNERS, connectedM7([measuredLighthouse, measuredCapacity, recordedAdvisors], true, { supabaseRefs: ["proj-main", "proj-rag"], supabaseRef: undefined }))).recorded.filter((r) => r.module === "M7");
      expect(rows).toHaveLength(2);
      for (const row of rows) {
        expect(row.status).toBe("ran");
        expect(JSON.stringify(row)).not.toContain(RECORDED_NOTE);
      }
    });
  });

  // GitLab #2989: the gap sentence must reach the rendered deliverable, not only the ledger row.
  it("an absent capacity pass reaches the rendered report and the SARIF export as a partial M7 row with its reason", async () => {
    const context = connectedM7([measuredLighthouse]);
    const result = await runAudit(AUDIT_RUNNERS, context);
    const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
    expect(document.coverage?.find((r) => r.module === "M7")?.status).toBe("partial");
    const dir = mkdtempSync(join(tmpdir(), "harvey-capacity-gap-"));
    try {
      const htmlPath = join(dir, "report.html");
      await renderReport(document, { htmlPath });
      const html = readFileSync(htmlPath, "utf8");
      expect(html).toContain(CAPACITY);
      expect(html).toContain("M7 (partial)");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    expect(JSON.stringify(toSarif(document.findings, { coverage: document.coverage! }, { auditContext: document.auditContext }))).toContain(CAPACITY);
  });

  // GitLab #2989 (141-R1-1): the capacity gap is in the reason of EVERY M7 row, as the Lighthouse gap is.
  describe("with two Supabase projects", () => {
    const REFS = ["proj-main", "proj-rag"];
    const staleCapacity = { ...m7Pass("capacity", [{ id: "M7CAP-SCOPE-00" }]), generatedAt: new Date(NOW_2983 - 90 * 24 * 60 * 60 * 1000).toISOString() };
    const rowsAndHtml = async (passes: unknown[]) => {
      const context = connectedM7(passes, true, { supabaseRefs: REFS, supabaseRef: undefined });
      const result = await runAudit(AUDIT_RUNNERS, context);
      const document = assembleEngagementDocument(result.recorded, context.env, result.findings, m5137Meta);
      const rows = result.recorded.filter((r) => r.module === "M7");
      const dir = mkdtempSync(join(tmpdir(), "harvey-capacity-multi-"));
      try {
        const htmlPath = join(dir, "report.html");
        await renderReport(document, { htmlPath });
        return { rows, html: readFileSync(htmlPath, "utf8") };
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };

    it.each([
      ["no capacity pass", () => [measuredLighthouse]],
      ["a stale capacity pass", () => [measuredLighthouse, staleCapacity]],
    ])("%s: every project's M7 row is partial with the capacity sentence in its reason, and the report's gap list carries it for each", async (_name, passes) => {
      const { rows, html } = await rowsAndHtml(passes());
      expect(rows).toHaveLength(2);
      for (const row of rows) {
        expect(row.status).toBe("partial");
        expect(row.reason).toContain(CAPACITY);
      }
      // The report's own gap list names each project's row with its reason, so a later row that lost the sentence fails here.
      for (const ref of REFS) expect(html).toContain(`M7 (${ref}) — partial: ${CAPACITY}`);
      expect(html).toContain("M7 (partial)");
    });

    it("a fresh measured capacity pass: every project's M7 row reads ran, and the report has no capacity gap", async () => {
      const { rows, html } = await rowsAndHtml([measuredLighthouse, measuredCapacity]);
      expect(rows).toHaveLength(2);
      for (const row of rows) expect(row.status).toBe("ran");
      expect(html).not.toContain(CAPACITY);
      expect(html).not.toContain("M7 (partial)");
    });
  });
});

// GitLab #3047: M1-BRIEF-00 states a version when the vendored catalog is current, and says part of the semantic pass was never
// hunted when the target's own catalog names a class the brief lacks. Measured by briefFreshnessBanner on the run's target.
describe("M1-BRIEF-00 declares its class from the catalog diff (GitLab #3047)", () => {
  const brief = async (targetCatalog: string | undefined, plantAt?: (path: string) => void) => {
    const target = mkdtempSync(join(tmpdir(), "harvey-m1-brief-"));
    try {
      if (targetCatalog !== undefined) {
        mkdirSync(join(target, "docs", "runbooks"), { recursive: true });
        writeFileSync(join(target, "docs", "runbooks", "anti-patterns.md"), targetCatalog);
      }
      if (plantAt) {
        mkdirSync(join(target, "docs", "runbooks"), { recursive: true });
        plantAt(join(target, "docs", "runbooks", "anti-patterns.md"));
      }
      const context = ctx({
        targetDir: target,
        captureDir: "/cap",
        readFindings: () => [],
        exec: async (_command, argv) => (argv.includes("quick-scan") ? { ok: true, output: quickScanOutput(0) } : cleanRun(argv)),
      });
      const result = await runAudit(AUDIT_RUNNERS, context);
      return result.findingsByModule.M1!.find((f) => f.id === "M1-BRIEF-00")!;
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  };

  // GitLab #4000: a link to a device reads as empty, which the diff would report as covered.
  it("a catalog that is not a regular file is not read, and the row says the comparison was not made", async () => {
    const row = await brief(undefined, (path) => symlinkSync("/dev/null", path));
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.evidence).toContain("was not read: it is not a regular file");
    expect(row.evidence).not.toContain("ships no D-091 catalog");
  });

  it("a target with no catalog of its own, or one the brief covers, is a version statement; one with a class the brief lacks is core", async () => {
    expect((await brief(undefined)).coverageClass).toBe("method-limit");
    expect((await brief("# Anti-patterns\n")).coverageClass).toBe("method-limit");
    expect((await brief("# Anti-patterns\n\n## 901. Brand-new class the vendored brief lacks\n")).coverageClass).toBe("core-not-run");
    // Back to the first shape in the same process: the class is not remembered.
    expect((await brief(undefined)).coverageClass).toBe("method-limit");
    // The row assembles beside whole-target, per-app and per-project coverage rows (M1 records one whole-target row): it never throws.
    const row = await brief("# Anti-patterns\n\n## 901. Brand-new class the vendored brief lacks\n");
    for (const instances of [[], ["apps/web", "apps/api"], ["proj-main", "proj-rag"]]) {
      const recorded = AUDIT_MODULES.flatMap((module) => (module === "M10" && instances.length ? instances : [undefined]).map((instance) => ({ module, status: "ran" as const, detail: "d", ...(instance ? { instance } : {}) })));
      const doc = assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, [{ ...row, id: instances.length ? `${row.id}@${instances[0]}` : row.id }], m5137Meta);
      expect(doc.coverage!.find((r) => r.module === "M1")!.status).toBe("partial");
    }
  });
});

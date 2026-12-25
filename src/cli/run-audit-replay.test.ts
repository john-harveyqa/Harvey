import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "../audit-coverage.js";
import { createAuditReplayBinding, writeAuditReplayBundle, type AuditEvidenceInput } from "../audit-replay.js";
import type { Finding, FindingsDocument, ReportMeta } from "../findings.js";
import { runGuardCommand, type GuardCommandResult } from "../guard-mutation-process.js";
import { contentIdentity } from "../../report-template/dispositions.mjs";

const repo = resolve(import.meta.dirname, "../..");
let root: string, target: string, bundle: string, preload: string;
let delivery: { code: number | null; stdout: string; stderr: string };
const children: Promise<GuardCommandResult>[] = [];
const teardown = new AbortController();
const meta: ReportMeta = { client: "CLI replay", subtitle: "evidence", date: "2026-09-24", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 5, tenantIsolation: "Unverified", authModel: "fixture", headline: "Scoped receipts", scope: "ten modules", methodology: "replay", outOfScope: "missing surfaces" };
// #1408: a fixed 20 s wall deadline on each run-audit child measured the host, not the CLI. MEASURED
// 2026-10-31 (load ~3): one child is ~4 s of mostly module-loading CPU, and on the CI VM at 2.4x cores
// the same child reached the deadline with `firstByteAt: null` (~/.cache/claude-raw-logs/Harvey/
// 2026-10-21-main-light-verify-17336618977.log). The bound is the child group's own CPU: 60 s of CPU is
// ~15x one run's use, and 15 s without a CPU tick is a child blocked on something that never answers.
// A starved child keeps ticking, so it is not cut off for the host's load.
const CHILD_CPU_BOUND = { budgetMs: 60_000, stallMs: 15_000 };
const tripwirePreload = `
const cp = require('node:child_process');
const trip = (kind) => () => { throw new Error('REPLAY TRIPWIRE: ' + kind); };
for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) cp[name] = trip('child process ' + name);
for (const module of ['node:http', 'node:https']) for (const name of ['request', 'get']) require(module)[name] = trip('network ' + name);
for (const name of ['connect', 'createConnection']) require('node:net')[name] = trip('network ' + name);
require('node:tls').connect = trip('TLS');
globalThis.fetch = trip('model/network fetch');
require('node:module').syncBuiltinESMExports();
if (process.env.REPLAY_TRIP_CHILD) cp.spawnSync('mutation-scan', []);
if (process.env.REPLAY_TRIP_NETWORK) globalThis.fetch('https://example.invalid/model');
if (process.env.REPLAY_HANG) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
`;

async function run(extra: string[], env: Record<string, string> = {}, assemble = true, assemblyBundle = bundle, bound = CHILD_CPU_BOUND): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const child = runGuardCommand({
    command: ["/usr/bin/env", ...Object.entries(env).map(([key, value]) => `${key}=${value}`), process.execPath, "--require", preload, "--import", "tsx", "src/cli/run-audit.ts", target, ...(assemble ? ["--assemble", assemblyBundle] : []), ...extra],
    cwd: repo, bundleDir: root, outputPrefix: `child-${children.length}`, cpuBound: bound,
    killGraceMs: 1_000, signal: teardown.signal,
  });
  children.push(child);
  const receipt = await child;
  expect(receipt.state, JSON.stringify(receipt)).toBe("exited");
  expect(receipt.terminationAcknowledged).toBe(true);
  return { code: receipt.exitCode, stdout: readFileSync(join(root, receipt.stdout.path), "utf8"), stderr: readFileSync(join(root, receipt.stderr.path), "utf8") };
}

beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "harvey-replay-cli-")); target = join(root, "source"); bundle = join(root, "bundle"); preload = join(root, "tripwire.cjs");
  mkdirSync(target); writeFileSync(join(target, "sample.ts"), "export const value = 1;\n");
  writeFileSync(preload, tripwirePreload);
  const raw = join(root, "raw.json"); writeFileSync(raw, '{"owningRun":"unchanged"}\n');
  const sbom = join(root, "sbom.json"); writeFileSync(sbom, '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}\n');
  const passes: AuditEvidenceInput[] = AUDIT_MODULES.map((module) => {
    const finding: Finding = { id: `${module}-CLI`, title: `${module} actual delivery`, severity: "Medium", confidence: "Confirmed", category: "Maintainability", taxonomy: `${module} — replay`, location: "sample.ts:1", status: "Open", evidence: "Retained producer evidence", impact: "Measured issue", fix: "Repair", value: 2, ease: 2, safety: 2 };
    return { scope: { module, workspace: ".", tier: "source", surface: "module", wholeModule: true }, generatedAt: new Date().toISOString(), producer: { name: module, version: "fixture" }, rawArtifacts: [raw], result: { kind: "examined", unitsExamined: 3, scope: "files", detail: "Actual retained scope", findings: [finding], ...(module === "M7" ? { reason: "HTTP 403: project.read denied [TRIED; falsifier: rerun permitted advisor command]" } : {}), ...(module === "M8" ? { reason: "15 configured files missing [MEASURED; falsifier: rerun full scope]", testQuality: { mutationScore: 39.7, mutationScoreBasedOnCoveredCode: 58.6, coveredScope: ["apps/main"], wholeRepo: false, scopeNote: "724 configured; 709 reported; 15 missing", rows: [], lineCoverage: { status: "partial", reason: "No summary" }, survivors: [], survivorTotal: 0 } } : {}), ...(module === "M10" ? { dataMap: {} } : {}) } };
  });
  const m3 = structuredClone(passes[2]!);
  m3.scope = { ...m3.scope, tier: "trend", surface: "history-window", wholeModule: false };
  if ("kind" in m3.result && m3.result.kind === "examined") m3.result.findings[0]!.id = "M3-TREND-00";
  passes.push(m3);
  for (const index of [6, 7]) {
    const prior = structuredClone(passes[index]!);
    prior.generatedAt = new Date(Date.now() - 5000).toISOString();
    if ("kind" in prior.result && prior.result.kind === "examined") {
      prior.result.reason = index === 6 ? "STALE_NO_CREDENTIALS" : "STALE_MUTATION_FAILED";
      if (prior.result.testQuality) prior.result.testQuality.mutationScore = 29.4;
    }
    passes.push(prior);
  }
  const m2 = passes[1]!;
  if ("kind" in m2.result && m2.result.kind === "examined") {
    const first = m2.result.findings[0]!;
    first.taxonomy = "M2 — Business logic / workflow state-machine bypass";
    first.impact = "A successful response persists an unauthorized state transition.";
    first.fix = "Validate every transition before persisting it.";
    m2.result.findings.push({
      ...structuredClone(first),
      id: "M2-CLI-500",
      title: "M2 failed response persists transition",
      location: "sample.ts:2",
      evidence: "Retained producer evidence for failed response",
      impact: "A failed response still persists an unauthorized state transition.",
      fix: "Rollback the transition when the downstream response fails.",
    });
  }
  writeAuditReplayBundle(bundle, { binding: createAuditReplayBinding(target, { network: false, model: false }), scopes: passes.slice(0, AUDIT_MODULES.length + 1).map((pass) => pass.scope), passes, meta, sbomPath: sbom });
  delivery = await run(["--findings-out", join(root, "findings.json"), "--sarif-out", join(root, "findings.sarif"), "--sbom-out", join(root, "inventory.json"), "--out", join(root, "coverage.json"), "--html-out", join(root, "report.html"), "--conservation-out", join(root, "ledger.json")]);
});
afterAll(async () => {
  teardown.abort();
  const receipts = await Promise.allSettled(children);
  expect(receipts.every((receipt) => receipt.status === "fulfilled" && receipt.value.terminationAcknowledged), "Every owned child must close before fixtures are removed").toBe(true);
  if (root) rmSync(root, { recursive: true, force: true });
});

type ScopeMatrixMode = "same" | "expanded" | "reversed" | "new-version" | "two-versions" | "swapped" | "two-reversed" | "partial";

function createScopeMatrixFixture() {
  const caseRoot = mkdtempSync(join(tmpdir(), "harvey-replay-scope-"));
  const caseTarget = join(caseRoot, "source");
  const casePreload = join(caseRoot, "tripwire.cjs");
  const raw = join(caseRoot, "raw.json");
  const caseChildren: Promise<GuardCommandResult>[] = [];
  const caseTeardown = new AbortController();
  const initial = JSON.parse(readFileSync(join(root, "findings.json"), "utf8")) as FindingsDocument;
  mkdirSync(caseTarget);
  writeFileSync(join(caseTarget, "sample.ts"), "export const value = 1;\n");
  writeFileSync(casePreload, tripwirePreload);
  writeFileSync(raw, '{"owningRun":"scope-matrix"}\n');

  async function capture(name: string, mode: ScopeMatrixMode, prior?: string) {
    const passes: AuditEvidenceInput[] = AUDIT_MODULES.map((module) => ({
      scope: { module, workspace: ".", tier: "source", surface: "module", wholeModule: true },
      generatedAt: new Date().toISOString(), producer: { name: module, version: (mode === "new-version" || mode === "swapped") && module === "M7" ? "2" : "1" },
      rawArtifacts: [raw],
      result: { kind: "examined", unitsExamined: 1, scope: "owned files", detail: "Bound source scope",
        findings: [structuredClone(initial.findings.find((finding) => finding.id === `${module}-CLI`)!)],
        ...(module === "M10" ? { dataMap: {} } : {}),
      },
    }));
    if (mode === "expanded" || mode === "reversed" || mode === "two-versions" || mode === "swapped" || mode === "two-reversed") {
      const additional = structuredClone(passes[6]!);
      additional.scope.workspace = "another-workspace";
      if (mode === "two-versions" || mode === "two-reversed") additional.producer.version = "2";
      if (mode === "swapped") additional.producer.version = "1";
      if ("kind" in additional.result && additional.result.kind === "examined") {
        additional.result.findings[0]!.id = "M7-ANOTHER";
        additional.result.findings[0]!.location = "another-workspace/sample.ts:1";
      }
      passes.push(additional);
    }
    if (mode === "reversed" || mode === "two-reversed") passes.reverse();
    if (mode === "partial") passes[7]!.result = {
      kind: "not-assessed", reason: "Native mutation evidence unavailable", provenance: "TRIED",
      falsifier: "Run the native mutation producer", findings: [],
    };
    const retained = join(caseRoot, `${name}-bundle`);
    writeAuditReplayBundle(retained, {
      binding: createAuditReplayBinding(caseTarget, { fixture: "scope-classification" }),
      scopes: passes.map((pass) => pass.scope), passes,
      meta: { ...meta, auditContext: { ...initial.auditContext!, engagementId: name, kind: "client-audit" } },
    });
    const path = join(caseRoot, `${name}.json`), html = join(caseRoot, `${name}.html`), sarif = join(caseRoot, `${name}.sarif`);
    const child = runGuardCommand({
      command: ["/usr/bin/env", process.execPath, "--require", casePreload, "--import", "tsx", "src/cli/run-audit.ts", caseTarget, "--assemble", retained,
        "--findings-out", path, "--html-out", html, "--sarif-out", sarif, ...(prior ? ["--baseline", prior] : [])],
      cwd: repo, bundleDir: caseRoot, outputPrefix: `child-${caseChildren.length}`, cpuBound: CHILD_CPU_BOUND,
      killGraceMs: 1_000, signal: caseTeardown.signal,
    });
    caseChildren.push(child);
    const receipt = await child;
    expect(receipt.state, JSON.stringify(receipt)).toBe("exited");
    expect(receipt.terminationAcknowledged).toBe(true);
    const stderr = readFileSync(join(caseRoot, receipt.stderr.path), "utf8");
    expect(receipt.exitCode, stderr).toBe(0);
    const document = JSON.parse(readFileSync(path, "utf8")) as FindingsDocument;
    const exported = JSON.parse(readFileSync(sarif, "utf8"));
    expect(exported.runs[0].properties.harveyAuditContext).toEqual(document.auditContext);
    if (prior) {
      expect(exported.runs[0].properties.harveyBaseline).toEqual(document.baseline);
      for (const reason of document.baseline!.comparison!.limitations) expect(readFileSync(html, "utf8")).toContain(reason);
    }
    return { document, path };
  }

  async function close(): Promise<void> {
    caseTeardown.abort();
    const receipts = await Promise.allSettled(caseChildren);
    try {
      expect(receipts.every((receipt) => receipt.status === "fulfilled" && receipt.value.terminationAcknowledged), "Every scope-matrix child must close before its fixture is removed").toBe(true);
    } finally {
      rmSync(caseRoot, { recursive: true, force: true });
    }
  }

  return { capture, close, target: caseTarget };
}

describe("run-audit assembly capability boundary", () => {
  // #1408: each capture is a ~4 s run-audit child, and vitest's per-test budget is wall time, so a test
  // that chained three of them sat at 14 s idle and past 30 s at 2.4x load. The tests that each
  // re-captured the same "same" prior now share one (and the two that build the same two-version prior
  // share that), and the captures a test makes independently of each other run side by side. The
  // longest test is now two sequential children. The source-change test keeps a fixture of its own
  // because it edits the target the shared fixture's captures are bound to.
  let shared: ReturnType<typeof createScopeMatrixFixture>;
  const memo = <T,>(make: () => Promise<T>): (() => Promise<T>) => { let once: Promise<T> | undefined; return () => (once ??= make()); };
  let samePrior: () => ReturnType<typeof shared.capture>;
  let twoVersionPrior: () => ReturnType<typeof shared.capture>;
  beforeAll(() => {
    shared = createScopeMatrixFixture();
    samePrior = memo(() => shared.capture("scope-prior", "same"));
    twoVersionPrior = memo(() => shared.capture("assignment-prior", "two-versions"));
  });
  afterAll(() => shared.close());

  it("keeps identical source and producer receipts comparable in every export", async () => {
    const prior = await samePrior();
    const same = await shared.capture("scope-same", "same", prior.path);
    expect(same.document.baseline?.comparison?.kind).toBe("same-source");
  });

  it("classifies scope expansion independently of receipt order in every export", async () => {
    const prior = await samePrior();
    const [expanded, reversed] = await Promise.all([shared.capture("scope-expanded", "expanded", prior.path), shared.capture("scope-reversed", "reversed", prior.path)]);
    expect(expanded.document.baseline?.comparison?.kind).toBe("scope-change");
    expect(expanded.document.auditContext?.producerVersions).toEqual(prior.document.auditContext?.producerVersions);
    expect(expanded.document.auditContext!.assessedScope).toHaveLength(prior.document.auditContext!.assessedScope.length + 1);
    expect(expanded.document.baseline?.counts).toMatchObject({ new: 0, resolved: 0 });
    expect(JSON.stringify(reversed.document.auditContext?.producerVersions)).toBe(JSON.stringify(expanded.document.auditContext?.producerVersions));
    expect(reversed.document.baseline?.comparison?.kind).toBe("scope-change");
  });

  it("classifies one or two changed producer versions in every export", async () => {
    const prior = await samePrior();
    const modes = ["new-version", "two-versions"] as const;
    const captured = await Promise.all(modes.map((mode) => shared.capture(`scope-${mode}`, mode, prior.path)));
    modes.forEach((mode, index) => {
      const changed = captured[index]!;
      expect(changed.document.baseline?.comparison?.kind).toBe("tool-change");
      expect(changed.document.auditContext?.producerVersions[JSON.stringify(["M7", "2"])]).toBe("2");
      if (mode === "two-versions") expect(changed.document.auditContext?.producerVersions[JSON.stringify(["M7", "1"])]).toBe("1");
    });
  });

  it("binds producer assignments independently of assignment and receipt order", async () => {
    const two = await twoVersionPrior();
    const [swapped, reversed] = await Promise.all([shared.capture("assignment-swapped", "swapped", two.path), shared.capture("assignment-reversed", "two-reversed", two.path)]);
    expect(swapped.document.auditContext?.producerVersions).toEqual(two.document.auditContext?.producerVersions);
    expect(swapped.document.auditContext?.assessedScope).toEqual(two.document.auditContext?.assessedScope);
    expect(swapped.document.baseline?.comparison?.kind).toBe("tool-change");
    expect(reversed.document.baseline?.comparison?.kind).toBe("same-source");
    expect(reversed.document.auditContext?.producerAssignments).toEqual(two.document.auditContext?.producerAssignments);
  });

  it("rejects a baseline without producer assignments in every export", async () => {
    const two = await twoVersionPrior();
    const legacy = structuredClone(two.document);
    delete legacy.auditContext!.producerAssignments;
    const legacyPath = join(two.path, "..", "assignment-unknown.json");
    writeFileSync(legacyPath, JSON.stringify(legacy));
    expect((await shared.capture("assignment-unknown-current", "two-versions", legacyPath)).document.baseline?.comparison?.kind).toBe("incompatible");
  });

  it("distinguishes partial current scope and unbound prior scope in every export", async () => {
    const prior = await samePrior();
    const unknown = structuredClone(prior.document);
    delete unknown.auditContext;
    const unknownPath = join(prior.path, "..", "scope-unknown.json");
    writeFileSync(unknownPath, JSON.stringify(unknown));
    const [partial, unbound] = await Promise.all([shared.capture("scope-partial", "partial", prior.path), shared.capture("scope-unknown-current", "same", unknownPath)]);
    expect(partial.document.baseline?.comparison?.kind).toBe("scope-change");
    expect(partial.document.auditContext?.scopeComplete).toBe(false);
    expect(unbound.document.baseline?.comparison?.kind).toBe("incompatible");
  });

  it("binds source changes to an isolated target in every export", async () => {
    const fixture = createScopeMatrixFixture();
    try {
      const prior = await fixture.capture("scope-prior", "same");
      const source = join(fixture.target, "sample.ts");
      writeFileSync(source, `${readFileSync(source, "utf8")}export const changed = true;\n`);
      expect((await fixture.capture("scope-source-change", "same", prior.path)).document.baseline?.comparison?.kind).toBe("source-change");
    } finally { await fixture.close(); }
  });
  it("refuses to re-sign unbound legacy passes as fresh retained execution before invoking scanners", async () => {
    const result = await run(["--retain-artifacts", join(root, "laundered"), "--artifacts-dir", join(root, "legacy")], {}, false);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("legacy pass files lack original target tree/configuration/engine bindings");
    expect(result.stderr).not.toContain("REPLAY TRIPWIRE");
  });
  it("writes JSON/SARIF/SBOM/coverage/HTML and conservation with every external capability trapped", () => {
    expect(delivery, delivery.stderr).toMatchObject({ code: 0 });
    expect(delivery.stdout).toContain("ASSEMBLY PASS");
    const document = JSON.parse(readFileSync(join(root, "findings.json"), "utf8")) as FindingsDocument;
    const sarif = JSON.parse(readFileSync(join(root, "findings.sarif"), "utf8"));
    const html = readFileSync(join(root, "report.html"), "utf8");
    expect(document.findings.map((finding) => finding.id)).toContain("M3-TREND-00");
    expect(sarif.runs[0].results).toHaveLength(document.findings.length);
    expect(sarif.runs[0].results.find((row: { properties: { harveyId: string } }) => row.properties.harveyId === "M1-CLI")).toMatchObject({ kind: "review", level: "none", properties: { severity: "Medium", assessment: { disposition: "pending-review" } } });
    expect(sarif.runs[0].results.find((row: { properties: { harveyId: string } }) => row.properties.harveyId === "M4-CLI")).toMatchObject({ kind: "fail", level: "warning" });
    const workflowResults = sarif.runs[0].results.filter((row: { ruleId: string }) => row.ruleId === "M2 — Business logic / workflow state-machine bypass");
    expect(workflowResults).toHaveLength(2);
    expect(workflowResults.map((row: { properties: { harveyId: string; impact?: string; fix?: string } }) => ({
      id: row.properties.harveyId, impact: row.properties.impact, fix: row.properties.fix,
    }))).toEqual([
      { id: "M2-CLI", impact: "A successful response persists an unauthorized state transition.", fix: "Validate every transition before persisting it." },
      { id: "M2-CLI-500", impact: "A failed response still persists an unauthorized state transition.", fix: "Rollback the transition when the downstream response fails." },
    ]);
    expect(sarif.runs[0].properties.harveyPopulations).toEqual(document.populations);
    expect(document.testQuality?.mutationScore).toBe(39.7);
    expect(html).toContain("M3-TREND-00"); expect(html).toContain("39.7"); expect(html).toContain("58.6");
    expect(html).toContain("724 configured; 709 reported; 15 missing");
    expect(html).toContain("HTTP 403: project.read denied"); expect(html).toContain("rerun permitted advisor command");
    expect(JSON.parse(readFileSync(join(root, "coverage.json"), "utf8"))).toHaveLength(AUDIT_MODULES.length);
    expect(JSON.parse(readFileSync(join(root, "inventory.json"), "utf8")).bomFormat).toBe("CycloneDX");
    expect(JSON.parse(readFileSync(join(root, "ledger.json"), "utf8")).unaccounted).toBe(0);
  });
  it("M3 specialist survives beside a successful base pass in JSON and rendered HTML", () => {
    const document = JSON.parse(readFileSync(join(root, "findings.json"), "utf8")) as FindingsDocument;
    expect(document.findings.filter((row) => row.id === "M3-TREND-00")).toHaveLength(1);
    expect(document.findings.find((row) => row.id === "M3-CLI")).toBeDefined();
    expect(readFileSync(join(root, "report.html"), "utf8")).toContain("M3-TREND-00");
  });
  it("binds comparisons to verified receipts and keeps same-run checkpoints out of remediation counts", async () => {
    const prior = join(root, "findings.json");
    const output = join(root, "checkpoint-comparison.json");
    const htmlPath = join(root, "checkpoint-comparison.html");
    const sarifPath = join(root, "checkpoint-comparison.sarif");
    const result = await run(["--findings-out", output, "--baseline", prior, "--html-out", htmlPath, "--sarif-out", sarifPath]);
    expect(result.code, result.stderr).toBe(0);
    const doc = JSON.parse(readFileSync(output, "utf8")) as FindingsDocument;
    expect(doc.auditContext?.kind).toBe("same-run-checkpoint");
    expect(doc.auditContext?.target.revision).toMatch(/^unversioned:[a-f0-9]{64}$/);
    expect(doc.auditContext?.producerVersions.engine).toMatch(/^[a-f0-9]{64}$/);
    expect(doc.baseline?.counts).toMatchObject({ new: 0, resolved: 0 });
    expect(doc.baseline?.comparison?.kind).toBe("same-run-checkpoint");
    expect(doc.baseline?.comparison?.denominators.current).toBe(doc.findings.length);
    expect(readFileSync(htmlPath, "utf8")).toContain("not a prior client audit");
    const sarif = JSON.parse(readFileSync(sarifPath, "utf8"));
    expect(sarif.runs[0].properties.harveyBaseline).toEqual(doc.baseline);
    expect(sarif.runs[0].properties.harveyAuditContext).toEqual(doc.auditContext);
    expect(doc.findings.find((f) => f.id === "M1-CLI")?.assessment?.disposition).toBe("pending-review");
  });
  it("discloses an unbound legacy baseline and protects the baseline input from export overwrite", async () => {
    const prior = join(root, "legacy-baseline.json");
    const old = JSON.parse(readFileSync(join(root, "findings.json"), "utf8"));
    delete old.auditContext;
    writeFileSync(prior, JSON.stringify(old));
    const original = readFileSync(prior, "utf8");
    const output = join(root, "legacy-comparison.json");
    const result = await run(["--findings-out", output, "--baseline", prior]);
    expect(result.code, result.stderr).toBe(0);
    const doc = JSON.parse(readFileSync(output, "utf8")) as FindingsDocument;
    expect(doc.baseline?.comparison?.kind).toBe("incompatible");
    expect(doc.baseline?.counts).toMatchObject({ new: 0, resolved: 0 });
    const rejected = await run(["--findings-out", prior, "--baseline", prior]);
    expect(rejected.code).not.toBe(0);
    expect(rejected.stderr).toContain("must not overwrite");
    expect(readFileSync(prior, "utf8")).toBe(original);
  });
  it("consumes reviewed migration input without letting metadata replace measured producer/source provenance", async () => {
    const current = JSON.parse(readFileSync(join(root, "findings.json"), "utf8")) as FindingsDocument;
    const row = current.findings[0]!;
    const moved = { ...row, id: "historical-id", location: "renamed/prior.ts", evidence: "Prior wording requiring explicit reconciliation" };
    const baseline = join(root, "migration-prior.json");
    writeFileSync(baseline, JSON.stringify({ ...current, findings: [moved] }));
    const metadata = join(root, "migration-meta.json");
    writeFileSync(metadata, JSON.stringify({ ...meta, auditContext: { ...current.auditContext, target: { id: "forged", revision: "forged" }, producerVersions: { forged: "fake" }, scopeComplete: true }, identityMigrations: [{ priorContentKey: contentIdentity(moved), currentContentKey: contentIdentity(row), reason: "Reviewed source rename", reviewedBy: "fixture-reviewer" }] }));
    const output = join(root, "migration.json");
    const result = await run(["--findings-out", output, "--baseline", baseline, "--meta", metadata]);
    expect(result.code, result.stderr).toBe(0);
    const doc = JSON.parse(readFileSync(output, "utf8")) as FindingsDocument;
    expect(doc.auditContext?.target).toEqual(current.auditContext?.target);
    expect(doc.auditContext?.producerVersions).toEqual(current.auditContext?.producerVersions);
    expect(doc.auditContext?.scopeComplete).toBe(false);
    expect(doc.baseline?.comparison?.migrations).toHaveLength(1);
    expect(doc.baseline?.counts).toEqual({ persistent: 1, new: 0, resolved: 0 });
    expect(doc.findings[0]?.baselineReason).toContain("Reviewed source rename");
  });
  it("M8 current scores and complete missing-file denominator replace stale measurements", () => {
    const document = JSON.parse(readFileSync(join(root, "findings.json"), "utf8")) as FindingsDocument;
    expect(document.testQuality?.mutationScore).toBe(39.7);
    const html = readFileSync(join(root, "report.html"), "utf8");
    expect(html).toContain("39.7"); expect(html).toContain("58.6"); expect(html).toContain("724 configured; 709 reported; 15 missing");
  });
  it("contradictory credential and mutation reasons remain history only", () => {
    const document = JSON.parse(readFileSync(join(root, "findings.json"), "utf8"));
    expect(document.auditEvidence.history).toHaveLength(2);
    const current = JSON.stringify(document.coverage);
    const html = readFileSync(join(root, "report.html"), "utf8");
    for (const stale of ["STALE_NO_CREDENTIALS", "STALE_MUTATION_FAILED"]) { expect(current).not.toContain(stale); expect(html).not.toContain(stale); }
  });
  it("connected permission failure detail and rerun falsifier survive JSON and HTML", () => {
    const document = JSON.parse(readFileSync(join(root, "findings.json"), "utf8")) as FindingsDocument;
    const reason = document.coverage!.find((row) => row.module === "M7")!.reason;
    expect(reason).toContain("HTTP 403: project.read denied"); expect(reason).toContain("rerun permitted advisor command");
    const html = readFileSync(join(root, "report.html"), "utf8");
    expect(html).toContain("HTTP 403: project.read denied"); expect(html).toContain("rerun permitted advisor command");
  });
  it.each(["--llm", "--dynamic", "--connected", "--allow-target-install"])("rejects fresh execution intent %s", async (flag) => {
    const result = await run([flag, "--findings-out", join(root, "refused.json")]);
    expect(result.code).toBe(2); expect(result.stderr).toContain("execution/discovery flags");
  });
  // #1408: dropping the wall deadline must not leave a child that is genuinely stuck unbounded. This one
  // blocks in its preload without using CPU, which is what a child waiting on a FIFO or a socket does.
  it("still stops a run-audit child that makes no CPU progress, and says why", async () => {
    const before = children.length;
    await expect(run(["--findings-out", join(root, "hung.json")], { REPLAY_HANG: "1" }, true, bundle, { budgetMs: 60_000, stallMs: 1_500 })).rejects.toThrow('"state":"timed-out"');
    const receipt = await children[before]!;
    expect(receipt).toMatchObject({ state: "timed-out", terminationAcknowledged: true });
    expect(receipt.error).toContain("made no CPU progress");
  });
  it.each(["REPLAY_TRIP_CHILD", "REPLAY_TRIP_NETWORK"])("negative control proves %s fails before execution", async (variable) => {
    const result = await run(["--findings-out", join(root, "refused.json")], { [variable]: "1" });
    expect(result.code).not.toBe(0); expect(result.stderr).toContain("REPLAY TRIPWIRE");
  });
});

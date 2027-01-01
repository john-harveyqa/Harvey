import { journeyCoverageNotAssessed } from "./journey-grade-schema.js";
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { createAuditReplayBinding, readAuditReplayBundle, replayAuditBundle, replayClientPaths, writeAuditReplayBundle, type AuditEvidenceInput, type AuditEvidenceScope } from "./audit-replay.js";
import { deliverAuditReplay } from "./audit-replay-delivery.js";
import { runAudit, type Examined, type ModuleRunner } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { piiProtectionScope } from "./pii-protection-review.js";
import type { Finding, FindingsDocument, ReportMeta, TestQuality } from "./findings.js";
import { createCommandExecutionReceipt } from "./producer-execution-receipt.js";
import { planMutationWorkspaces } from "./mutation-workspace.js";
import { runMutationWorkspaces } from "./mutation-workspace-runner.js";
import { probeExec } from "./probe-exec.js";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { captureSourceSentinel } from "./disposable-target.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessNotAssessedReceipt, createReadinessReceiptContext, prepareReadinessPlanExportV1 } from "./audit-readiness-receipts.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1 } from "./audit-readiness-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import { assembleReadinessBuiltBundleCatalogV1 } from "./audit-built-bundle-catalog.js";

const scratch: string[] = [];
afterEach(() => { for (const dir of scratch.splice(0)) rmSync(dir, { recursive: true, force: true }); vi.restoreAllMocks(); });
const meta: ReportMeta = { client: "Replay specimen", subtitle: "ten module evidence", date: "2026-09-24", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 5, tenantIsolation: "PostgREST reconstruction only", authModel: "two local identities", headline: "Measured scopes", scope: "fixture", methodology: "retained passes", outOfScope: "application routes" };
const finding = (id: string, module: AuditModule): Finding => ({ id, title: id, severity: "Medium", confidence: "Confirmed", category: "Maintainability", taxonomy: `${module} — replay plant`, location: "src/a.ts:1", status: "Open", evidence: id, impact: "Measured defect", fix: "Repair the defect", value: 3, ease: 3, safety: 3 });
const quality = (mutationScore: number): TestQuality => ({ mutationScore, mutationScoreBasedOnCoveredCode: 58.6, coveredScope: ["apps/main/src/**/*.ts"], wholeRepo: false, scopeNote: "724 configured files; 709 reported; 15 missing. Falsifier: report all configured files.", rows: [], lineCoverage: { status: "partial", reason: "No coverage-summary.json produced" }, survivors: [], survivorTotal: 12 });

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "harvey-replay-test-")); scratch.push(root);
  const target = join(root, "target"); mkdirSync(target);
  writeFileSync(join(target, "source.ts"), "export const measured = 1;\n");
  const raw = join(root, "owning-run.json"); writeFileSync(raw, JSON.stringify({ producer: "fixture", result: "original bytes" }));
  const sbom = join(root, "sbom.json"); writeFileSync(sbom, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components: [] }));
  const now = Date.now();
  const scopes: AuditEvidenceScope[] = AUDIT_MODULES.map((module) => ({ module, workspace: ".", tier: "source", surface: "module", wholeModule: true }));
  const passes: AuditEvidenceInput[] = scopes.map((scope) => ({ scope, generatedAt: new Date(now - 2000).toISOString(), producer: { name: scope.module, version: "test-v1" }, result: { kind: "examined", unitsExamined: 4, scope: "source files", detail: `original ${scope.module} command`, findings: [finding(`${scope.module}-BASE`, scope.module)], ...(scope.module === "M10" ? { dataMap: {} } : {}) }, rawArtifacts: [raw] }));
  const bundle = join(root, "bundle");
  const binding = createAuditReplayBinding(target, { consent: { model: false, network: false }, mutate: ["src/**/*.ts"] });
  const write = (readiness?: Parameters<typeof writeAuditReplayBundle>[1]["readiness"]) => writeAuditReplayBundle(bundle, { binding, scopes, passes, sbomPath: sbom, meta, now, ...(readiness === undefined ? {} : { readiness }) });
  return { root, target, raw, bundle, binding, scopes, passes, now, write };
}

describe("bound audit replay", () => {
  const bindCommand = (f: ReturnType<typeof fixture>, report: string, invocationId = "run-1") => createCommandExecutionReceipt({
    invocationId,
    command: { executable: "pnpm", argv: ["exec", "tsx", "src/cli/quality-scan.ts", "--out", report], cwd: f.target },
    target: { identity: "audit-target", value: f.binding.target },
    toolchain: [{ name: "quality-scan", version: f.binding.engine.sha256 }],
    configuration: { identity: "effective-config", value: f.binding.effectiveConfig },
    startedAt: new Date(f.now - 3_000).toISOString(),
    finishedAt: new Date(f.now - 2_500).toISOString(),
    outcome: { state: "exited", exitCode: 0, signal: null },
    stdout: "measured output",
    stderr: "",
    artifacts: [{ role: "report", path: report }],
  });

  const installOwningRun = (f: ReturnType<typeof fixture>, report: string, receipts: unknown[]): void => {
    const legacy = join(f.root, "legacy-owning-run.json");
    writeFileSync(legacy, JSON.stringify({ producer: "fixture", result: "legacy bytes" }));
    for (const pass of f.passes) pass.rawArtifacts = [legacy];
    writeFileSync(f.raw, JSON.stringify({ module: "M1", reports: [f.passes[0]!.result], commandExecutionReceipts: receipts }));
    f.passes[0]!.rawArtifacts = [f.raw, report];
  };

  it("keeps every finding of a very long retained list (GitLab#4138)", async () => {
    const f = fixture();
    const produced = Array.from({ length: 130_000 }, (_, index) => finding(`LONG-${index}`, "M1"));
    f.passes[0]!.result = { ...(f.passes[0]!.result as Examined), findings: produced };
    f.write();

    const { result } = await replayAuditBundle(f.bundle, f.target, { now: f.now });

    expect(result.failures).toEqual([]);
    expect(result.findings.filter((entry) => entry.id.startsWith("LONG-"))).toHaveLength(produced.length);
  });

  it("rejects a substituted derived result and missing command catalogs from real process evidence", async () => {
    for (const defect of ["result", "missing-catalog", "empty-catalog"] as const) {
      const f = fixture();
      const report = join(f.root, "M1-command.json");
      const actual = await probeExec(process.execPath, ["-e", "require('node:fs').writeFileSync(process.argv[1], JSON.stringify({ observed: 'run-a' }))", report], { receipt: { artifacts: [{ role: "report", path: report }] } });
      expect(actual.ok).toBe(true);
      installOwningRun(f, report, [actual.receipt]);
      f.passes[0]!.producer.name = "audit-runner:M1";
      f.passes[0]!.scope.tier = "orchestrated";
      if (defect === "result") f.passes[0]!.result = { ...(f.passes[0]!.result as Examined), detail: "unrelated run B" };
      if (defect === "missing-catalog") f.passes[0]!.rawArtifacts = [report];
      if (defect === "empty-catalog") writeFileSync(f.raw, JSON.stringify({ module: "M1", reports: [f.passes[0]!.result], commandExecutionReceipts: [] }));
      expect(() => f.write(), defect).toThrow(/derived report|missing.*catalog|Empty command receipt catalog/);
    }
  });

  it("checks derived-result ownership again during replay even when bundle checksums are consistent", async () => {
    const f = fixture();
    const report = join(f.root, "M1-command.json");
    const actual = await probeExec(process.execPath, ["-e", "require('node:fs').writeFileSync(process.argv[1], 'actual report')", report], { receipt: { artifacts: [{ role: "report", path: report }] } });
    installOwningRun(f, report, [actual.receipt]);
    f.write();
    const manifestPath = join(f.bundle, "audit-replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const receiptPath = join(f.bundle, manifest.receipts[0].path);
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    receipt.result.detail = "unrelated measured result";
    const canonical = (value: unknown): string => Array.isArray(value) ? `[${value.map(canonical).join(",")}]` : value && typeof value === "object" ? `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(",")}}` : JSON.stringify(value);
    const digest = (value: string) => createHash("sha256").update(value).digest("hex");
    delete receipt.id;
    receipt.id = digest(canonical(receipt));
    const receiptBytes = JSON.stringify(receipt);
    writeFileSync(receiptPath, receiptBytes);
    manifest.receipts[0].sha256 = digest(receiptBytes);
    delete manifest.sha256;
    manifest.sha256 = digest(canonical(manifest));
    writeFileSync(manifestPath, JSON.stringify(manifest));
    await expect(replayAuditBundle(f.bundle, f.target, { now: f.now })).rejects.toThrow(/owning-run derived report/);
  });

  it("retains explicit in-process module evidence without inventing child command attempts", async () => {
    const f = fixture();
    const pass = f.passes[0]!;
    pass.producer.name = "audit-runner:M1";
    pass.scope.tier = "orchestrated";
    const raw = join(f.root, "M1-in-process.json");
    writeFileSync(raw, JSON.stringify({ module: "M1", reports: [pass.result], commandExecution: { kind: "in-process", reason: "Module examined source directly." }, commandExecutionReceipts: [] }));
    pass.rawArtifacts = [raw];
    f.write();
    await expect(replayAuditBundle(f.bundle, f.target, { now: f.now })).resolves.toBeDefined();
  });

  it("distinguishes byte-identical reports by their original artifact identity", async () => {
    const f = fixture();
    const reports = [join(f.root, "first.json"), join(f.root, "second.json")];
    const receipts = (await Promise.all(reports.map((report) => probeExec(process.execPath, ["-e", "require('node:fs').writeFileSync(process.argv[1], '[]')", report], { receipt: { artifacts: [{ role: "report", path: report }] } })))).map((result) => result.receipt);
    installOwningRun(f, reports[0]!, receipts);
    f.passes[0]!.rawArtifacts.push(reports[1]!);
    f.write();
    await expect(replayAuditBundle(f.bundle, f.target, { now: f.now })).resolves.toBeDefined();
  });

  it.each(["executionReceipt", "nativeComparison"])("validates nested %s outputs against the original command", async (kind) => {
    const f = fixture();
    const nestedReport = join(f.root, "native.json");
    const nested = (await probeExec(process.execPath, ["-e", "require('node:fs').writeFileSync(process.argv[1], 'actual')", nestedReport], { receipt: { artifacts: [{ role: "report", path: nestedReport }] } })).receipt;
    const report = join(f.root, "M1-report.json");
    writeFileSync(report, JSON.stringify(kind === "executionReceipt" ? { executionReceipt: nested } : { runnerValidity: { issues: [{ nativeComparison: { receipt: nested } }] } }));
    const parent = bindCommand(f, report);
    installOwningRun(f, report, [parent]);
    f.passes[0]!.rawArtifacts.push(nestedReport);
    writeFileSync(nestedReport, "unrelated run");
    expect(() => f.write()).toThrow(/missing or mixed with another run/);
  });

  it("binds an accepted report to one exact invocation and rejects regeneration, mixed runs and duplicate invocation IDs", async () => {
    const accepted = fixture();
    const report = join(accepted.root, "M1-report.json");
    writeFileSync(report, JSON.stringify({ run: "accepted" }));
    const command = bindCommand(accepted, report);
    installOwningRun(accepted, report, [command]);
    accepted.write();
    await expect(replayAuditBundle(accepted.bundle, accepted.target, { now: accepted.now })).resolves.toBeDefined();

    const regenerated = fixture();
    const regeneratedReport = join(regenerated.root, "M1-report.json");
    writeFileSync(regeneratedReport, JSON.stringify({ run: "before" }));
    const staleReceipt = bindCommand(regenerated, regeneratedReport);
    writeFileSync(regeneratedReport, JSON.stringify({ run: "after" }));
    installOwningRun(regenerated, regeneratedReport, [staleReceipt]);
    expect(() => regenerated.write()).toThrow(/missing or mixed with another run/);

    const mixed = fixture();
    const first = join(mixed.root, "first.json"), second = join(mixed.root, "second.json");
    writeFileSync(first, JSON.stringify({ run: 1 })); writeFileSync(second, JSON.stringify({ run: 2 }));
    const secondRun = bindCommand(mixed, second, "run-2");
    installOwningRun(mixed, first, [secondRun]);
    expect(() => mixed.write()).toThrow(/missing or mixed with another run/);

    const duplicate = fixture();
    const duplicateReport = join(duplicate.root, "duplicate.json");
    writeFileSync(duplicateReport, JSON.stringify({ run: "duplicate" }));
    const duplicateReceipt = bindCommand(duplicate, duplicateReport, "same-id");
    installOwningRun(duplicate, duplicateReport, [duplicateReceipt, duplicateReceipt]);
    expect(() => duplicate.write()).toThrow(/repeats command invocation same-id/);
  });

  // GitLab#3545: Date.parse accepts a bracketed remark and control characters beside a date; neither may reach a client.
  it("delivers only the parsed time of a stored receipt, never the text beside it", async () => {
    const f = fixture();
    const stored = (at: number) => `${new Date(at).toUTCString()} (/srv/clients/zq-private\u0007)`;
    const iso = (at: number) => new Date(Date.parse(stored(at))).toISOString();
    for (const pass of f.passes) pass.generatedAt = stored(f.now - 2000);
    const older = { ...f.passes[0]!, generatedAt: stored(f.now - 60_000) };
    f.passes[0]!.supersedes = [{ producer: older.producer.name, generatedAt: older.generatedAt }];
    f.passes.push(older);
    // A single-surface receipt is rebuilt into a row that names the receipt and its time.
    f.scopes[1]!.wholeModule = false;
    f.write();
    const out = (name: string) => join(f.root, name);
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: out("d.json"), sarifOut: out("d.sarif"), htmlOut: out("d.html"), conservationOut: out("d.ledger.json") });
    for (const name of ["d.json", "d.sarif", "d.html", "d.ledger.json"]) expect(readFileSync(out(name), "utf8"), name).not.toContain("zq-private");
    const doc = JSON.parse(readFileSync(out("d.json"), "utf8"));
    expect(JSON.stringify(doc.coverage)).toContain(`producer M2@test-v1; ${iso(f.now - 2000)}]`);
    expect(doc.auditEvidence.current[0].generatedAt).toBe(iso(f.now - 2000));
    expect(doc.auditEvidence.current[0].supersedes).toEqual([{ producer: "M1", generatedAt: iso(f.now - 60_000) }]);
    expect(doc.auditEvidence.history[0].receipt.generatedAt).toBe(iso(f.now - 60_000));
    expect(readFileSync(out("d.html"), "utf8")).toContain(`${iso(f.now - 2000)}<br>M2@test-v1`);
  });

  // GitLab#3616: a scope's names are stored text. Two keys that hide to one marker must still be two scopes everywhere.
  it("prints a receipt's workspace, tier and surface redacted, and keeps scopes that differ only in a hidden part apart", async () => {
    const f = fixture();
    const [one, two, folder] = ["QZ7XPL3MNV9KWT2R", "HB4DYC8FJS6GQE5U", "MW2NVT5RKA9XJC7D"].map((tail) => ["AK", "IA", tail].join("")) as [string, string, string];
    const scope = (workspace: string, tier: string, surface: string): AuditEvidenceScope => ({ module: "M2", workspace, tier, surface, wholeModule: false });
    f.scopes.splice(1, 1, scope(".", "source", `routes ${one}\u0007`), scope(".", "source", `routes ${two}\u0007`), scope(`apps/${folder}`, `tier-${two}`, `gone ${one}`));
    const pass = f.passes[1]!;
    const examined = pass.result as Examined;
    const m8 = f.scopes.find((row) => row.module === "M8")!;
    Object.assign(m8, { surface: `mutation ${one}`, wholeModule: false });
    const m8Pass = f.passes.find((row) => row.scope.module === "M8")!;
    m8Pass.result = { ...(m8Pass.result as Examined), testQuality: quality(41.2) };
    f.passes.splice(1, 1,
      { ...pass, scope: f.scopes[1]!, result: { ...examined, findings: [] }, generatedAt: new Date(f.now - 60_000).toISOString() },
      { ...pass, scope: f.scopes[1]! },
      { ...pass, scope: f.scopes[2]!, result: { ...examined, findings: [] } });
    f.write();
    const out = (name: string) => join(f.root, name);
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: out("d.json"), coverageOut: out("d.coverage.json"), sarifOut: out("d.sarif"), htmlOut: out("d.html"), conservationOut: out("d.ledger.json") });
    for (const name of ["d.json", "d.coverage.json", "d.sarif", "d.html", "d.ledger.json"]) {
      // The --out coverage ledger keeps a row's raw app folder on purpose: audit-coverage matches rows by it (GitLab#3405).
      for (const hidden of [one, two, ...(name === "d.coverage.json" ? [] : [folder]), "\u0007", "\\u0007"]) expect(readFileSync(out(name), "utf8"), name).not.toContain(hidden);
    }
    const doc = JSON.parse(readFileSync(out("d.json"), "utf8")) as FindingsDocument & { auditEvidence: { current: { scope: AuditEvidenceScope }[]; history: { receipt: { scope: AuditEvidenceScope } }[]; missing: AuditEvidenceScope[] } };
    const surfaces = doc.auditEvidence.current.map((receipt) => receipt.scope).filter((row) => row.module === "M2").map((row) => row.surface).sort();
    expect(surfaces).toEqual(["routes [REDACTED]", "routes [REDACTED] (2)"]);
    expect((doc.auditEvidence as unknown as { testQualityByScope: { scope: AuditEvidenceScope }[] }).testQualityByScope.map((row) => row.scope.surface)).toEqual(["mutation [REDACTED]"]);
    expect(doc.auditEvidence.history.map((row) => row.receipt.scope.surface)).toEqual([expect.stringMatching(/^routes \[REDACTED\]/)]);
    expect(doc.auditEvidence.missing.find((row) => row.module === "M2")).toMatchObject({ workspace: "apps/[REDACTED]", tier: "tier-[REDACTED]", surface: "gone [REDACTED]" });
    expect(doc.auditContext!.assessedScope.filter((row) => row.startsWith('["M2"'))).toHaveLength(2);
    expect(new Set(doc.auditContext!.assessedScope).size).toBe(doc.auditContext!.assessedScope.length);
    expect(Object.keys(doc.auditContext!.producerAssignments!).filter((row) => row.startsWith('["M2"'))).toHaveLength(2);
    expect(readFileSync(out("d.html"), "utf8")).toContain("source / routes [REDACTED] (2)");
    expect(JSON.stringify(doc.coverage)).toContain("tier-[REDACTED]/gone [REDACTED]: no retained evidence");
    // The bundle itself keeps the raw names, which its identity and digests are computed from.
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.evidence.missing.find((row) => row.module === "M2")?.surface).toBe(`gone ${one}`);
  });

  it.each([["after", "routes ", "\u0007"], ["before", "routes\u0007", ""]])("refuses simultaneous receipts without quoting the scope's hidden text, a control %s it", (_where, before, after) => {
    const f = fixture();
    const key = ["glpat", "Zk4nBy6cQx7vLm2pRt9w"].join("-");
    f.scopes[1]!.surface = `${before}${key}${after}`;
    f.passes.push({ ...f.passes[1]!, producer: { name: "second", version: "test-v1" } });
    let message = "";
    try { f.write(); } catch (error) { message = (error as Error).message; }
    expect(message).toMatch(/^Ambiguous simultaneous receipts for \["M2","\.","source","routes ?\[REDACTED\]"\]$/);
  });

  it("names only the parsed time when a stored receipt time is out of the freshness window", () => {
    const f = fixture();
    const stored = `${new Date(f.now - 31 * 24 * 60 * 60 * 1000).toUTCString()} (/srv/clients/zq-private)`;
    f.passes[0]!.generatedAt = stored;
    expect(f.write).toThrow(`Stale or invalid evidence timestamp ${new Date(Date.parse(stored)).toISOString()}; record a fresh pass`);
  });

  it("conserves fresh producer findings and explicit scopes without invoking any runner", async () => {
    const f = fixture();
    const env = { connected: false, dynamic: false, llm: false };
    const fresh = await runAudit(f.passes.map((pass): ModuleRunner => ({ module: pass.scope.module, producers: [], typed: true, run: () => pass.result })), { targetDir: f.target, env, exists: () => true, exec: async () => { throw new Error("fixture has no external capability"); } });
    f.write();
    const spies = AUDIT_RUNNERS.map((runner) => vi.spyOn(runner, "run").mockImplementation(() => { throw new Error("SCANNER TRIPWIRE"); }));
    const fetch = vi.spyOn(globalThis, "fetch").mockImplementation(() => { throw new Error("NETWORK/MODEL TRIPWIRE"); });
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.findings).toEqual(fresh.findings);
    expect(replay.result.recorded.map(({ module, status, instance }) => ({ module, status, instance }))).toEqual(fresh.recorded.map(({ module, status, instance }) => ({ module, status, instance })));
    expect(replay.evidence.current.map((row) => row.scope)).toEqual(f.scopes);
    expect(replay.result.recorded.every((row) => row.detail?.includes("examined 4 source files"))).toBe(true);
    expect(spies.every((spy) => spy.mock.calls.length === 0)).toBe(true); expect(fetch).not.toHaveBeenCalled();
  });

  it.each([true, false])("preserves unavailable M8 findings and their original owner (wholeModule=%s)", async (wholeModule) => {
    const f = fixture();
    writeFileSync(join(f.target, "package.json"), JSON.stringify({ name: "unavailable" }));
    const artifact = runMutationWorkspaces(planMutationWorkspaces(f.target), { storage: "/unused", cliPath: "/unused", planOnly: true });
    const rows = artifact.findings as Finding[];
    expect(rows).toHaveLength(1);
    f.scopes[7]!.wholeModule = wholeModule;
    const result = { kind: "not-assessed" as const, reason: "zero mutation units; Plan-only invocation", provenance: "MEASURED" as const, falsifier: "execute native related tests and mutation reports", findings: rows };
    f.passes[7]!.result = result;
    writeAuditReplayBundle(f.bundle, { binding: createAuditReplayBinding(f.target, f.binding.effectiveConfig), scopes: f.scopes, passes: f.passes, meta, now: f.now });
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.recorded.find(row => row.module === "M8")).toMatchObject({ status: "requires-live-run" });
    expect(replay.result.findingsByModule.M8).toEqual(rows);
    expect(replay.result.testQuality).toBeUndefined();
    const receipt = replay.evidence.current.find(row => row.scope.module === "M8")!;
    expect(receipt.result).toEqual(result);
    expect(replay.evidence.findingOwners.find(row => row.id === rows[0]!.id)).toMatchObject({ receipts: [receipt.id], rawArtifacts: receipt.rawArtifacts });
    const findingsOut = join(f.root, "unavailable-m8.json"), htmlOut = join(f.root, "unavailable-m8.html"), conservationOut = join(f.root, "unavailable-m8-conservation.json");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, htmlOut, conservationOut });
    expect(readFileSync(htmlOut, "utf8")).toContain("Plan-only invocation");
    expect(JSON.parse(readFileSync(conservationOut, "utf8"))).toMatchObject({ ok: true, produced: AUDIT_MODULES.length, delivered: AUDIT_MODULES.length, deliveredFromProduced: AUDIT_MODULES.length, unaccounted: 0 });
  });

  // GitLab #1626: a file appearing under the engine tree between the write and the read changes the
  // engine digest, and the production refusal must fire. The producing engine's digest is simulated
  // (a bundle written under a different engine digest, with a manifest hash that is itself valid), so
  // the test never writes into the real src/ tree, which is the hazard #1626 removed from the suite.
  it("refuses a bundle whose engine tree differs from the reader's, and accepts the producing engine", () => {
    const f = fixture();
    f.write();
    expect(() => readAuditReplayBundle(f.bundle, f.target, { now: f.now })).not.toThrow();
    const otherEngine = "0".repeat(64);
    expect(otherEngine).not.toBe(f.binding.engine.sha256);
    const foreign = join(f.root, "foreign-engine-bundle");
    writeAuditReplayBundle(foreign, { binding: { ...f.binding, engine: { ...f.binding.engine, sha256: otherEngine } }, scopes: f.scopes, passes: f.passes, sbomPath: join(f.root, "sbom.json"), meta, now: f.now });
    expect(() => readAuditReplayBundle(foreign, f.target, { now: f.now })).toThrow("Replay engine/producer version mismatch");
  });

  it.each([null, {}, "not an array"])("rejects malformed unavailable M8 findings: %j", findings => {
    const f = fixture();
    f.passes[7]!.result = { kind: "not-assessed", reason: "no mutation measurements", provenance: "MEASURED", falsifier: "rerun", findings } as never;
    expect(f.write).toThrow(/findings must be an array/);
  });

  it.each([true, false])("conserves unavailable M10 scope findings and original ownership (wholeModule=%s)", async (wholeModule) => {
    const f = fixture();
    f.scopes[9]!.wholeModule = wholeModule;
    const scopeFinding = piiProtectionScope({ assessed: false, reason: "catalog permission denied; examined no columns" });
    const result = { kind: "not-assessed" as const, reason: "catalog query failed", provenance: "MEASURED" as const, falsifier: "grant catalog visibility and rerun", findings: [scopeFinding] };
    f.passes[9]!.result = result;
    f.write();
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.recorded.find((r) => r.module === "M10")).toMatchObject({ status: "requires-live-run" });
    expect(replay.result.findingsByModule.M10).toEqual([scopeFinding]);
    const receipt = replay.evidence.current.find((r) => r.scope.module === "M10")!;
    expect(receipt.result).toEqual(result);
    expect(replay.evidence.findingOwners.find((r) => r.id === "M10-PROT-00")).toMatchObject({ receipts: [receipt.id], rawArtifacts: receipt.rawArtifacts });
    const findingsOut = join(f.root, "unavailable.json"), htmlOut = join(f.root, "unavailable.html"), conservationOut = join(f.root, "unavailable-conservation.json");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, htmlOut, conservationOut });
    expect(readFileSync(htmlOut, "utf8")).toContain("catalog permission denied; examined no columns");
    const ledger = JSON.parse(readFileSync(conservationOut, "utf8"));
    expect(ledger).toMatchObject({ ok: true, produced: AUDIT_MODULES.length, delivered: AUDIT_MODULES.length + 1, deliveredFromProduced: AUDIT_MODULES.length, synthesized: 1, unaccounted: 0 });
  });

  it.each([null, {}, "not an array"])("rejects malformed unavailable findings: %j", (findings) => {
    const f = fixture();
    f.passes[9]!.result = { kind: "not-assessed", reason: "catalog query failed", provenance: "MEASURED", falsifier: "rerun", findings } as never;
    expect(f.write).toThrow(/findings must be an array/);
  });

  it.each(["target", "configuration", "raw", "missing", "manifest", "future", "stale"])("rejects %s evidence before delivery", async (kind) => {
    const f = fixture(); f.write();
    if (kind === "target") writeFileSync(join(f.target, "source.ts"), "changed");
    const manifest = JSON.parse(readFileSync(join(f.bundle, "audit-replay.json"), "utf8"));
    if (kind === "raw" || kind === "missing") {
      const receipt = JSON.parse(readFileSync(join(f.bundle, manifest.receipts[0].path), "utf8"));
      const raw = join(f.bundle, receipt.rawArtifacts[0].path);
      if (kind === "raw") writeFileSync(raw, "tampered"); else rmSync(raw);
    }
    if (kind === "manifest") { manifest.scopes.pop(); writeFileSync(join(f.bundle, "audit-replay.json"), JSON.stringify(manifest)); }
    const now = kind === "future" ? f.now - 60 * 60_000 : kind === "stale" ? f.now + 31 * 24 * 60 * 60_000 : f.now;
    await expect(replayAuditBundle(f.bundle, f.target, { now, ...(kind === "configuration" ? { effectiveConfig: { mutate: ["unrelated.ts"] } } : {}) })).rejects.toThrow(/mismatch|Tampered|tampered|Missing|Stale/);
  });

  it("keeps missing modules and application routes partial after a PostgREST-only pass", async () => {
    const f = fixture();
    f.scopes[1] = { module: "M2", workspace: ".", tier: "dynamic", surface: "postgrest", wholeModule: false };
    f.passes[1]!.scope = f.scopes[1]!;
    f.scopes.push({ module: "M2", workspace: ".", tier: "dynamic", surface: "application-routes", wholeModule: false });
    f.passes.splice(4, 1); f.write();
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.recorded.find((row) => row.module === "M2")).toMatchObject({ status: "partial", reason: expect.stringContaining("application-routes: no retained evidence") });
    expect(replay.result.recorded.find((row) => row.module === "M5")).toMatchObject({ status: "requires-live-run" });
    expect(replay.evidence.missing.map((scope) => scope.module)).toEqual(expect.arrayContaining(["M2", "M5"]));
  });

  // GitLab #2983: a retained module the replay rebuilds from receipts keeps the notes of the receipts that ran, so a
  // method limit that left the status word is still on the replayed row.
  it("carries a retained examined result's notes through the rebuilt-from-receipts path", async () => {
    const f = fixture();
    f.scopes[7]!.wholeModule = false;
    f.passes[7]!.result = { kind: "examined", unitsExamined: 12, scope: "source files", detail: "pnpm mutation-scan /fixture", findings: [], notes: ["METHOD_LIMIT_2983 a limit of the method"] };
    writeAuditReplayBundle(f.bundle, { binding: createAuditReplayBinding(f.target, f.binding.effectiveConfig), scopes: f.scopes, passes: f.passes, meta, now: f.now });
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.recorded.find((row) => row.module === "M8")?.notes).toEqual(["METHOD_LIMIT_2983 a limit of the method"]);
  });

  // GitLab #1160: a retained M8 result that is not a whole-module assessment is rebuilt from its
  // receipts rather than returned as-is, and the journey tier's record has to survive that rebuild.
  it.each(["examined", "not-assessed"] as const)("carries M8's journey record through the rebuilt-from-receipts path for a retained %s result", async (kind) => {
    const f = fixture();
    const journeyGap = journeyCoverageNotAssessed("journey-grader-failed", "MERGED_JOURNEY_GAP the journey grader exited non-zero", "MEASURED", "pnpm grade-journeys --target /fixture");
    f.scopes[7]!.wholeModule = false;
    f.passes[7]!.result = kind === "examined"
      ? { kind: "examined", unitsExamined: 12, scope: "source files", detail: "pnpm mutation-scan /fixture", findings: [], journeyCoverage: journeyGap }
      : { kind: "not-assessed", reason: "mutation tier blocked", provenance: "MEASURED", falsifier: "pnpm mutation-scan /fixture", journeyCoverage: journeyGap };
    writeAuditReplayBundle(f.bundle, { binding: createAuditReplayBinding(f.target, f.binding.effectiveConfig), scopes: f.scopes, passes: f.passes, meta, now: f.now });
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.recorded.find((row) => row.module === "M8")?.status).toBe(kind === "examined" ? "partial" : "requires-live-run");
    expect(replay.result.journeyCoverage).toEqual(journeyGap);
  });

  it("reconciles M3, current M8 scores, credential history and 403 detail through JSON to HTML", async () => {
    const f = fixture();
    // GitLab #1160: the current M8 receipt also carries the journey tier's record; replay must deliver it.
    const journeyGap = journeyCoverageNotAssessed("journey-grader-failed", "REPLAYED_JOURNEY_GAP the journey grader exited non-zero", "MEASURED", "pnpm grade-journeys --target /fixture --run-out /capture/M8-journey-run");
    const m3 = { module: "M3" as const, workspace: ".", tier: "trend", surface: "history-window", wholeModule: false };
    f.scopes.push(m3);
    f.passes.push({ ...f.passes[2]!, scope: m3, result: { kind: "examined", unitsExamined: 26, scope: "degraded files", detail: "52-day trend window", findings: [finding("M3-TREND-00", "M3")] } });
    f.passes[6]!.result = { ...(f.passes[6]!.result as Examined), reason: "STALE_NO_CREDENTIALS" };
    f.passes.push({ ...f.passes[6]!, generatedAt: new Date(f.now - 1000).toISOString(), result: { kind: "examined", unitsExamined: 2, scope: "connected projects", detail: "Credentials supplied; authenticated advisor call attempted", reason: "HTTP 403 project abc permission denied [TRIED; raw receipt advisor.stderr; falsifier: rerun advisors with project.read permission]", findings: [finding("M7-CONNECTED-FAILURE", "M7")] } });
    f.passes[7]!.result = { ...(f.passes[7]!.result as Examined), testQuality: quality(29.4), reason: "STALE_MUTATION_FAILED" };
    f.passes.push({ ...f.passes[7]!, generatedAt: new Date(f.now - 1000).toISOString(), result: { kind: "examined", unitsExamined: 54022, scope: "valid mutants", detail: "Current mutation receipt", reason: "15 configured files missing; line coverage unavailable [MEASURED; falsifier: rerun complete configured scope]", findings: [finding("M8-CURRENT", "M8")], testQuality: quality(39.7), journeyCoverage: journeyGap } });
    f.write();
    const json = join(f.root, "findings.json"), html = join(f.root, "report.html"), ledger = join(f.root, "conservation.json");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: json, htmlOut: html, conservationOut: ledger });
    const doc = JSON.parse(readFileSync(json, "utf8")) as FindingsDocument & { auditEvidence: { history: unknown[] } };
    const rendered = readFileSync(html, "utf8");
    expect(doc.findings.filter((row) => row.id === "M3-TREND-00")).toHaveLength(1);
    expect(rendered).toContain("M3-TREND-00");
    expect(doc.testQuality?.mutationScore).toBe(39.7);
    expect(doc.journeyCoverage).toEqual(journeyGap);
    expect(rendered).toContain("Journey Coverage was not assessed. REPLAYED_JOURNEY_GAP the journey grader exited non-zero (journey-grader-failed)");
    expect(rendered).toContain("39.7"); expect(rendered).toContain("58.6"); expect(rendered).toContain("724 configured files; 709 reported; 15 missing");
    expect(rendered).not.toContain("STALE_NO_CREDENTIALS"); expect(rendered).not.toContain("STALE_MUTATION_FAILED");
    expect(rendered).toContain("HTTP 403 project abc permission denied"); expect(rendered).toContain("rerun advisors with project.read permission");
    expect(doc.auditEvidence.history).toHaveLength(2);
    const conservation = JSON.parse(readFileSync(ledger, "utf8"));
    expect(conservation.ok).toBe(true); expect(conservation.produced).toBe(AUDIT_MODULES.length + 1); expect(conservation.delivered).toBe(AUDIT_MODULES.length + 1);
    expect(conservation.findingOwners.find((row: { id: string }) => row.id === "M3-TREND-00").rawArtifacts.length).toBeGreaterThan(0);
  });

  it.each(["", "\nM3 REDUCED TIER", "\nM3 UNRANKED"])("retains recorded M3 trend evidence when the base hotspot probe also succeeds (%s)", async (banner) => {
    const planted = finding("M3-TREND-00", "M3");
    const result = await AUDIT_RUNNERS.find((runner) => runner.module === "M3")!.run({ targetDir: "/fixture", env: { connected: false, dynamic: false, llm: false }, captureDir: "/capture", artifactsDir: "/passes", exists: () => true, exec: async () => ({ ok: true, output: `M3 hotspot table — /fixture (4 rows, worst first)${banner}` }), readArtifact: (path) => path.includes(".pass.") ? { module: "M3", target: "/fixture", pass: "trend", generatedAt: new Date().toISOString(), findings: [planted] } : { findings: [finding("M3-BASE", "M3")], topK: [] } });
    expect((result as Examined).unitsExamined).toBe(4);
    expect((result as Examined).findings.map((row) => row.id)).toContain("M3-BASE");
    expect((result as Examined).findings.map((row) => row.id)).toContain("M3-TREND-00");
    if (banner.includes("REDUCED")) expect((result as Examined).reason).toContain("reduced M3 tier");
    if (banner.includes("UNRANKED")) expect((result as Examined).reason).toContain("complexity-only");
  });

  it.each([[75.1, 29.4], [29.4, 75.1]])("keeps native M8 score %s over older recorded score %s, including its own scope", async (nativeScore, recordedScore) => {
    const now = Date.now();
    const artifact = { summary: { overall: { mutationScore: nativeScore, mutationScoreBasedOnCoveredCode: 80.4 }, coveredScope: ["native/**/*.ts"] }, reportRows: [], scope: { verified: true, scoped: true, note: "Native current configured scope" }, moduleRecord: { status: "partial", note: "Native current configured scope" } };
    const result = await AUDIT_RUNNERS.find((runner) => runner.module === "M8")!.run({ targetDir: "/fixture", env: { connected: false, dynamic: false, llm: false }, captureDir: "/capture", artifactsDir: "/passes", now, exists: () => true, exec: async (_command, args) => ({ ok: true, output: args.includes("mutation-scan") ? JSON.stringify(artifact) : "loaded 4 source files (4 product source, 0 config, 0 test/story) from /fixture" }), readFindings: () => [], readArtifact: (path) => path.includes(".pass.") ? { module: "M8", target: "/fixture", pass: "mutation", generatedAt: new Date(now - 60_000).toISOString(), findings: [], testQuality: quality(recordedScore) } : artifact });
    const measured = (Array.isArray(result) ? result[0] : result) as Examined;
    expect(measured.testQuality?.mutationScore).toBe(nativeScore);
    expect(measured.testQuality?.mutationScoreBasedOnCoveredCode).toBe(80.4);
    expect(measured.testQuality?.coveredScope).toEqual(["native/**/*.ts"]);
    expect(measured.testQuality?.scopeNote).toBe("Native current configured scope");
  });

  it.each([false, true])("uses the newest recorded M8 table when the native invocation has no measurement (reverse order=%s)", async (reverse) => {
    const now = Date.now();
    const old = { module: "M8", target: "/fixture", pass: "old", generatedAt: new Date(now - 60_000).toISOString(), findings: [], testQuality: quality(75.1) };
    const latest = { ...old, pass: "latest", generatedAt: new Date(now - 1_000).toISOString(), testQuality: quality(29.4) };
    const result = await AUDIT_RUNNERS.find((runner) => runner.module === "M8")!.run({ targetDir: "/fixture", env: { connected: false, dynamic: false, llm: false }, captureDir: "/capture", artifactsDir: "/passes", now, exists: () => true, exec: async (_command, args) => ({ ok: !args.includes("mutation-scan"), output: args.includes("mutation-scan") ? "blocked" : "loaded 4 source files (4 product source, 0 config, 0 test/story) from /fixture" }), readFindings: () => [], readArtifact: () => reverse ? { ...old, priorPasses: [latest] } : { ...latest, priorPasses: [old] } });
    const measured = (Array.isArray(result) ? result[0] : result) as Examined;
    expect(measured.testQuality?.mutationScore).toBe(29.4);
    expect(measured.reason).toContain("mutation tier blocked");
  });

  it("keeps advisor-only M7 findings without inventing Lighthouse measurements or absent credentials", async () => {
    const result = await AUDIT_RUNNERS.find((runner) => runner.module === "M7")!.run({ targetDir: "/fixture", env: { connected: false, dynamic: false, llm: false }, captureDir: "/capture", artifactsDir: "/passes", exists: () => true, exec: async () => ({ ok: true, output: "loaded 4 source files (4 product source, 0 config, 0 test/story) from /fixture" }), readFindings: () => [], readArtifact: () => ({ module: "M7", target: "/fixture", pass: "advisors", generatedAt: new Date().toISOString(), summary: "Authenticated advisors completed", findings: [finding("M7-ADVISOR", "M7")] }) }) as Examined;
    expect(result.findings.map((row) => row.id)).toContain("M7-ADVISOR");
    expect(result.reason).not.toContain("Core Web Vitals WERE measured");
    expect(result.reason).not.toContain("no DB creds");
    expect(result.reason).toContain("credential availability was not assessed");
    expect(result.reason).toContain("Core Web Vitals were not measured");
  });

  it("keeps the full connected permission failure and executable repair instruction", async () => {
    const detail = `${"response preamble ".repeat(20)}HTTP 403: project.read permission denied`;
    const result = await AUDIT_RUNNERS.find((runner) => runner.module === "M7")!.run({ targetDir: "/fixture", env: { connected: true, dynamic: false, llm: false }, supabaseRef: "project", exists: () => true, exec: async (_command, args) => args.includes("perf-scan") ? { ok: false, output: detail } : { ok: true, output: "loaded 4 source files (4 product source, 0 config, 0 test/story) from /fixture" } });
    const row = (Array.isArray(result) ? result[0] : result) as Examined;
    expect(row.reason).toContain(detail);
    expect(row.reason).toContain("falsifier: rerun pnpm perf-scan project");
  });

  it("links each final disambiguated finding ID to its exact owning receipts through delivery", async () => {
    const f = fixture();
    const scope = { ...f.scopes[2]!, tier: "trend", surface: "history", wholeModule: false };
    const different = { ...finding("M3-BASE", "M3"), evidence: "Different specialist body" };
    f.scopes.push(scope);
    f.passes.push({ ...f.passes[2]!, scope, result: { kind: "examined", unitsExamined: 4, scope: "trend files", detail: "Trend", findings: [different, different] } });
    f.write();
    const json = join(f.root, "collision.json");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: json });
    const doc = JSON.parse(readFileSync(json, "utf8"));
    for (const id of ["M3-BASE", "M3-BASE#2"]) expect(doc.findings.filter((row: Finding) => row.id === id)).toHaveLength(1);
    // GitLab #1404: the serialized body, not arrival order, decides which finding keeps the bare id.
    // The trend pass's "Different specialist body" sorts before the source pass's "M3-BASE" evidence.
    const ownerTier = (id: string): string => {
      const owner = doc.auditEvidence.findingOwners.find((row: { id: string }) => row.id === id);
      expect(owner.receipts, id).toHaveLength(1);
      expect(owner.rawArtifacts, id).toHaveLength(1);
      return doc.auditEvidence.current.find((row: { id: string }) => row.id === owner.receipts[0]).scope.tier;
    };
    expect(doc.findings.find((row: Finding) => row.id === "M3-BASE").evidence).toBe(different.evidence);
    expect(ownerTier("M3-BASE")).toBe("trend");
    expect(ownerTier("M3-BASE#2")).toBe("source");
    expect(doc.conservation.ok).toBe(true); expect(doc.conservation.deduped).toBe(1);
  });
});

async function retainedReadinessFixture(f: ReturnType<typeof fixture>) {
  writeFileSync(join(f.target, "package.json"), JSON.stringify({ name: "retained-readiness", packageManager: "npm@10.9.2", scripts: { test: "node test.cjs # replay-known-value-1898" } }));
  writeFileSync(join(f.target, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
  Object.assign(f.binding, createAuditReplayBinding(f.target, f.binding.effectiveConfig));
  const plan = discoverReadinessPlan(f.target);
  const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(f.target));
  const ctx = createReadinessReceiptContext(plan, { approvedEnvNames: ["READINESS_TOKEN"], environment: { READINESS_TOKEN: "replay-known-value-1898" } });
  const receipts = plan.stages.map((stage) => createReadinessNotAssessedReceipt(ctx, stage.id, { reasonCode: "retained-source-fixture", reason: `Original retained reason for ${stage.id}; replay-known-value-1898`, provenance: [`retained ${stage.id} provenance`], falsifier: `Authorize and retain ${stage.id}`, assessedAt: "2026-09-26T00:00:00.000Z", blockedByStageIds: stage.prerequisiteStageIds }));
  const execution = closeReadinessExecutionV1(ctx, { binding, receipts, cleanup: { status: "not-required", root: null, reason: "Retained contract fixture created no target processes" } });
  const pair = createReadinessArtifactsV1(ctx, { binding, execution });
  const exported = prepareReadinessPlanExportV1(ctx);
  const delivery = assembleReadinessDelivery({ artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson }, bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 }, rawPlanExport: exported.status === "ready" ? { status: "ready" } : exported });
  const carrierJson = `${JSON.stringify(delivery, null, 2)}\n`;
  return { delivery, carrierJson, bindings: delivery.bindings };
}

function rewriteReadinessManifest(f: ReturnType<typeof fixture>, mutate: (manifest: Record<string, unknown>) => void) {
  const path = join(f.bundle, "audit-replay.json");
  const manifest = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  mutate(manifest); delete manifest.sha256;
  const canonical = (value: unknown): string => Array.isArray(value) ? `[${value.map(canonical).join(",")}]` : value && typeof value === "object" ? `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(",")}}` : JSON.stringify(value);
  manifest.sha256 = createHash("sha256").update(canonical(manifest)).digest("hex");
  writeFileSync(path, JSON.stringify(manifest));
}

describe("whole readiness carrier retention and shipping replay (#1898)", () => {
  it("retains the exact whole carrier and independent producer pins through JSON, SARIF and HTML without execution", async () => {
    const f = fixture(); const input = await retainedReadinessFixture(f); f.write(input);
    const manifestPath = join(f.bundle, "audit-replay.json");
    const manifestSha256 = createHash("sha256").update(readFileSync(manifestPath)).digest("hex");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    expect(readFileSync(join(f.bundle, manifest.readiness.artifact.path), "utf8")).toBe(input.carrierJson);
    expect(manifest.readiness.bindings).toEqual(input.bindings);
    const spies = AUDIT_RUNNERS.map((runner) => vi.spyOn(runner, "run").mockImplementation(() => { throw new Error("REPLAY SCANNER TRIPWIRE"); }));
    const network = vi.spyOn(globalThis, "fetch").mockImplementation(() => { throw new Error("REPLAY NETWORK TRIPWIRE"); });
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now, expectedManifestSha256: manifestSha256 });
    expect(replay.readiness).toEqual(input.delivery);
    expect(replay.retentionIntegrity).toEqual({ manifestSha256, callerPinned: true, executionAuthenticity: "not-established" });
    const findingsOut = join(f.root, "delivered.json"), sarifOut = join(f.root, "delivered.sarif"), htmlOut = join(f.root, "delivered.html");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, manifestSha256, findingsOut, sarifOut, htmlOut });
    const doc = JSON.parse(readFileSync(findingsOut, "utf8"));
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8"));
    const html = readFileSync(htmlOut, "utf8");
    expect(doc.readiness).toEqual(input.delivery);
    expect(doc.auditEvidence.retentionIntegrity).toEqual(replay.retentionIntegrity);
    expect(sarif.runs[0].properties.harveyReadiness).toEqual(input.delivery);
    for (const stage of input.delivery.execution.stages) {
      expect(html).toContain(stage.stageId);
      if (stage.status !== "passed") {
        expect(html).toContain(stage.diagnostic.reason);
        expect(html).toContain(stage.diagnostic.falsifier);
        for (const provenance of stage.diagnostic.provenance) expect(html).toContain(provenance);
      }
    }
    expect(html).not.toContain("replay-known-value-1898");
    expect(spies.every((spy) => spy.mock.calls.length === 0)).toBe(true); expect(network).not.toHaveBeenCalled();
  });

  it("distinguishes legacy absence from explicitly retained fresh not-requested evidence", async () => {
    const legacy = fixture(); legacy.write();
    expect((await replayAuditBundle(legacy.bundle, legacy.target, { now: legacy.now })).readiness).toMatchObject({ state: "not-assessed", reasonCode: "legacy-evidence-unavailable" });
    const fresh = fixture(); const carrier = createReadinessDisclosureV1("not-requested"); fresh.write({ carrierJson: JSON.stringify(carrier) });
    expect((await replayAuditBundle(fresh.bundle, fresh.target, { now: fresh.now })).readiness).toEqual(carrier);
  });

  it("refuses a declared missing, malformed or corrupted retained member instead of disguising it as legacy absence", async () => {
    for (const defect of ["missing", "corrupt", "null", "count", "bindings"] as const) {
      const f = fixture(); const input = await retainedReadinessFixture(f); f.write(input);
      const manifest = JSON.parse(readFileSync(join(f.bundle, "audit-replay.json"), "utf8"));
      if (defect === "missing") rmSync(join(f.bundle, manifest.readiness.artifact.path));
      if (defect === "corrupt") writeFileSync(join(f.bundle, manifest.readiness.artifact.path), `${input.carrierJson} `);
      if (defect === "null") rewriteReadinessManifest(f, (row) => { row.readiness = null; });
      if (defect === "count") rewriteReadinessManifest(f, (row) => { (row.readiness as { artifact: { bytes: number } }).artifact.bytes += 1; });
      if (defect === "bindings") rewriteReadinessManifest(f, (row) => { (row.readiness as { bindings: { executionSha256: string } }).bindings.executionSha256 = "f".repeat(64); });
      await expect(replayAuditBundle(f.bundle, f.target, { now: f.now })).rejects.toThrow();
    }
  });

  it("refuses internally rehashed whole-carrier replacement against the independent original manifest pin", async () => {
    const f = fixture(); const input = await retainedReadinessFixture(f); f.write(input);
    expect(input.delivery.rawPlanExport.status).toBe("withheld");
    const originalPin = createHash("sha256").update(readFileSync(join(f.bundle, "audit-replay.json"))).digest("hex");
    const altered = { ...input.delivery, rawPlanExport: { status: "ready" } };
    const bytes = JSON.stringify(altered); const sha256 = createHash("sha256").update(bytes).digest("hex");
    writeFileSync(join(f.bundle, "raw", sha256), bytes);
    rewriteReadinessManifest(f, (row) => { (row.readiness as { artifact: unknown }).artifact = { path: `raw/${sha256}`, sha256, bytes: Buffer.byteLength(bytes) }; });
    await expect(replayAuditBundle(f.bundle, f.target, { now: f.now, expectedManifestSha256: originalPin })).rejects.toThrow(/independently retained byte pin/);
  });

  it("requires independent producer expectations and rejects unsafe carriers before creating reusable evidence", async () => {
    const f = fixture(); const input = await retainedReadinessFixture(f);
    expect(() => f.write({ carrierJson: input.carrierJson })).toThrow(/independent producer bindings/);
    const refused = fixture();
    expect(() => refused.write({ carrierJson: JSON.stringify(createReadinessDisclosureV1("integrity-refused")) })).toThrow(/Integrity-refused/);
    const lost = fixture(); const lostInput = await retainedReadinessFixture(lost);
    const damagedCarrier = structuredClone(lostInput.delivery); damagedCarrier.execution.stages.pop();
    expect(() => lost.write({ carrierJson: JSON.stringify(damagedCarrier), bindings: lostInput.bindings })).toThrow(/readiness/);
  });
});

describe("versioned built-bundle replay compatibility", () => {
  it("keeps known v1 absence explicit and refuses unknown/null/half versioned members", () => {
    const legacy = fixture(); legacy.write();
    const original = readAuditReplayBundle(legacy.bundle, legacy.target, { now: legacy.now });
    expect(original.manifest.schemaVersion).toBe(1);
    expect(original.builtBundle.source).toEqual({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "companion-absent" });
    expect(original.retainedBuiltBundle).toBeUndefined();
    for (const defect of ["unknown-key", "v1-member", "v2-missing", "v2-null", "v2-half", "unknown-version"] as const) {
      const f = fixture(); f.write();
      rewriteReadinessManifest(f, (row) => {
        if (defect === "unknown-key") row.unknown = true;
        else if (defect === "v1-member") row.builtBundle = null;
        else if (defect === "unknown-version") row.schemaVersion = 3;
        else { row.schemaVersion = 2; if (defect !== "v2-missing") row.builtBundle = defect === "v2-null" ? null : { schemaVersion: 1, kind: "harvey-replay-built-bundle" }; }
      });
      expect(() => readAuditReplayBundle(f.bundle, f.target, { now: f.now }), defect).toThrow();
    }
  });

  it.each(["source-only", "companion-absent", "companion-withheld"] as const)("retains explicit %s with zero bundle candidates and actual M1 report ownership", async (reasonCode) => {
    const f = fixture();
    const original = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode });
    const pass = f.passes[0]!;
    pass.scope.tier = "orchestrated"; pass.producer.name = "audit-runner:M1";
    const ownerPath = join(f.root, "M1-owning-run.json");
    const catalog = assembleReadinessBuiltBundleCatalogV1({ module: "M1", original, reports: [pass.result] });
    writeFileSync(ownerPath, JSON.stringify({ module: "M1", reports: [pass.result], builtBundleEvidence: catalog, commandExecution: { kind: "in-process", reason: "Original source fixture" }, commandExecutionReceipts: [] }));
    pass.rawArtifacts = [ownerPath];
    writeAuditReplayBundle(f.bundle, { binding: f.binding, scopes: f.scopes, passes: f.passes, now: f.now, meta, builtBundle: { original, carrierJson: JSON.stringify(original.delivery) } });
    const retained = readAuditReplayBundle(f.bundle, f.target, { now: f.now });
    expect(retained.manifest.schemaVersion).toBe(2);
    expect(retained.manifest.builtBundle?.source).toEqual({ availability: "not-assessed", reasonCode });
    expect(retained.builtBundle).toEqual(original);
    expect(retained.builtBundleOwnership?.ownerReceiptIds).toEqual([retained.receipts[0]!.id]);
    const replay = await replayAuditBundle(f.bundle, f.target, { now: f.now });
    expect(replay.result.findings).toHaveLength(f.passes.length);
    expect(replay.result.recorded.find((row) => row.module === "M1")?.status).toBe("ran");
    expect(replay.builtBundle.delivery).toMatchObject({ availability: "not-assessed", populations: { candidateOccurrences: [] }, proof: { qualityUpgrade: "none" } });
    expect(retained.builtBundleOwnership?.wholeModule).toBe(false);
  });
});

// GitLab #2538, review 20-R1-1 and 20-R1-2: the seam test that needs no real scan. A bundle is retained for a target reached
// through a symlink, in a checkout whose name holds a space, a comma and parentheses, under a folder with a distinctive name;
// it is assembled, and the document, SARIF, HTML and conservation file hold neither the name nor any spelling of the paths.
describe("client paths in an assembled document (GitLab #2538)", () => {
  const CANARY = "opco-private-ZQCANARY";
  function retained(record: boolean) {
    const root = mkdtempSync(join(tmpdir(), "harvey-replay-paths-")); scratch.push(root);
    const checkout = join(root, `${CANARY} Client Work, Inc (x)`);
    const real = join(checkout, "acme");
    mkdirSync(real, { recursive: true });
    writeFileSync(join(real, "source.ts"), "export const measured = 1;\n");
    symlinkSync(checkout, join(root, "link"));
    const typedCheckout = join(root, "link"), typed = join(typedCheckout, "acme");
    const raw = join(root, "owning-run.json"); writeFileSync(raw, JSON.stringify({ producer: "fixture", result: "original bytes" }));
    const sbom = join(root, "sbom.json"); writeFileSync(sbom, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components: [] }));
    const now = Date.now();
    const scopes: AuditEvidenceScope[] = AUDIT_MODULES.map((module) => ({ module, workspace: ".", tier: "source", surface: "module", wholeModule: true }));
    const passes: AuditEvidenceInput[] = scopes.map((scope) => ({ scope, generatedAt: new Date(now - 2000).toISOString(), producer: { name: scope.module, version: "test-v1" }, result: { kind: "examined", unitsExamined: 4, scope: "source files", detail: scope.module === "M8" ? `pnpm mutation-scan ${typed} --checkout-root ${typedCheckout} [examined 4 source files]` : `pnpm quality-scan ${typed}; real path ${realpathSync(real)}`, findings: [finding(`${scope.module}-BASE`, scope.module)], ...(scope.module === "M10" ? { dataMap: {} } : {}) }, rawArtifacts: [raw] }));
    const bundle = join(checkout, "retained-bundle");
    const binding = createAuditReplayBinding(typed, { consent: { model: false, network: false }, mutate: ["src/**/*.ts"], ...(record ? { clientPaths: replayClientPaths(typed, typedCheckout) } : {}) });
    writeAuditReplayBundle(bundle, { binding, scopes, passes, sbomPath: sbom, meta, now });
    return { root, typed, bundle };
  }

  it.each([true, false])("holds neither the folder names nor any spelling of the target or the checkout (checkout recorded: %s)", async (record) => {
    const f = retained(record);
    const out = (name: string) => join(f.root, name);
    await deliverAuditReplay({ target: f.typed, bundle: f.bundle, findingsOut: out("d.json"), sarifOut: out("d.sarif"), htmlOut: out("d.html"), conservationOut: out("d.ledger.json") });
    const document = readFileSync(out("d.json"), "utf8");
    for (const name of ["d.json", "d.sarif", "d.html", "d.ledger.json"]) {
      const text = readFileSync(out(name), "utf8");
      expect(text, name).not.toContain(CANARY);
      expect(text, name).not.toContain("Client Work");
    }
    const coverage = JSON.stringify((JSON.parse(document) as FindingsDocument).coverage);
    expect(coverage).toContain(record ? "--checkout-root <checkout> [examined 4 source files]" : "--checkout-root <checkout, path withheld: the bundle predates the checkout record> [examined 4 source files]");
    // The record is read from the bundle, not delivered with the document.
    expect(document).not.toContain("clientPaths");
    // The fallback engagement id names the bundle by a digest, never by its path.
    expect((JSON.parse(document) as FindingsDocument).auditContext?.engagementId).toMatch(/^retained:[0-9a-f]{16}$/);
  });

  // GitLab#3249, GitLab#3254: the replay (`run-audit --assemble`) reads the same M1 notice list and M9 evidence as a fresh run.
  it.each([["a listed M1 notice", false, "Not fully verified — see M1 scope"], ["a listed M1 notice beside an M9 cache bleed", true, "Gaps found — not fully verified (see M1 scope)"]])("lowers the replayed cover for %s", async (_label, withBleed, sentence) => {
    const f = fixture();
    const planted = (module: AuditModule, over: Partial<Finding>) => {
      const pass = f.passes.find((entry) => entry.scope.module === module)!;
      (pass.result as Examined).findings!.push({ ...finding(over.id!, module), ...over });
    };
    planted("M1", { id: "SEM-00", title: "Semgrep did not run", severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: "Coverage — not assessed", coverageClass: "core-not-run" });
    if (withBleed) planted("M9", { id: "M9-01", category: "Security", confidence: "Likely", taxonomy: "M9 — Cross-user cache bleed" });
    writeAuditReplayBundle(f.bundle, { binding: f.binding, scopes: f.scopes, passes: f.passes, meta: { ...meta, tenantIsolation: "Verified — tenants isolated" }, now: f.now });
    const findingsOut = join(f.root, "isolation.json"), htmlOut = join(f.root, "isolation.html");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, htmlOut });
    expect((JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument).meta.tenantIsolation).toBe(sentence);
    const html = readFileSync(htmlOut, "utf8");
    expect(html).toContain(`${sentence} <span class="pill pill-unverified">`);
    expect(html).toContain("M1 tenant-scoping step not run (SEM-00)");
    expect(html).toContain("Auditor's own statement, not verified by this report: “<bdi>Verified — tenants isolated</bdi>”");
    expect(html.indexOf(sentence)).toBeLessThan(html.indexOf("Auditor's own statement"));
  });
});

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { bundleAuditEvidenceRecipe, importLegacyAuditEvidence } from "./audit-evidence-import.js";
import { createAuditReplayBinding, readAuditReplayBundle, replayAuditBundle, writeAuditReplayBundle, type AuditEvidenceInput, type AuditEvidenceScope } from "./audit-replay.js";
import { deliverAuditReplay } from "./audit-replay-delivery.js";
import { probeExec } from "./probe-exec.js";
import type { FindingsDocument } from "./findings.js";
import { assembleReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";
import { assembleReadinessBuiltBundleCatalogV1 } from "./audit-built-bundle-catalog.js";
import type { ProbeReport } from "./audit-runner.js";

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

function inputs() {
  const root = mkdtempSync(join(tmpdir(), "harvey-historical-test-")); roots.push(root);
  const revision = "a".repeat(40), engine = "b".repeat(40), tree = "c".repeat(40);
  const accepted = new Date(Date.now() - 1000).toISOString(), reconciled = new Date(Date.now() - 2000).toISOString();
  const document: FindingsDocument = {
    meta: { client: "Historical fixture", subtitle: "legacy", date: accepted.slice(0, 10), commit: revision, auditor: "Harvey", confidential: false, overallHealth: 5, tenantIsolation: "Holds", authModel: "fixture", headline: "Retained evidence", scope: "two workspaces", methodology: "legacy run", outOfScope: "unknown" },
    findings: ["apps/one", "apps/two"].map((workspace) => ({ id: `M4-CLONE@${workspace}`, title: "Duplication", severity: "Medium", confidence: "Confirmed", category: "Maintainability", taxonomy: "M4 — duplication", location: `${workspace}/file.ts:1`, status: "Open", evidence: "measured clone", impact: "drift", fix: "extract", value: 2, ease: 2, safety: 2 })),
    coverage: [
      { module: "M4", name: "Duplication", instance: "apps/one", status: "ran", detail: "10 compared lines" },
      { module: "M4", name: "Duplication", instance: "apps/two", status: "ran", detail: "20 compared lines" },
      { module: "M7", name: "Performance", status: "partial", detail: "source pass", reason: "OLD_NO_CREDENTIALS" },
    ],
  };
  const files: Record<string, unknown> = {
    document, snapshot: { captured_at: reconciled, target: { path: "/historical/original", head: revision, tree }, engine: { head: engine } },
    validation: { validated_at: accepted, target: { expected_head: revision, actual_head: revision, expected_tree: tree, actual_tree: tree }, engine: { expected_head: engine, actual_head: engine }, exports: { finding_count: 2 } },
    reconciliation: { generated_at: reconciled, target_commit: revision, reconciliations: [{ module: "M7", final_status: "partial", observed: ["Authenticated connected advisors ran"], superseded_base_probe_text: "OLD_NO_CREDENTIALS", unassessed: ["additional authenticated routes"] }] },
    sbom: { bomFormat: "CycloneDX", specVersion: "1.5", components: [] },
  };
  for (const [name, body] of Object.entries(files)) writeFileSync(join(root, `${name}.json`), JSON.stringify(body));
  return { root, revision, engine, accepted, reconciled, options: { document: join(root, "document.json"), snapshot: join(root, "snapshot.json"), validation: join(root, "validation.json"), reconciliation: join(root, "reconciliation.json"), sbom: join(root, "sbom.json"), out: join(root, "bundle") } };
}

it("keeps original snapshot/engine/timestamps, per-workspace rows and explicit legacy partials", async () => {
  const f = inputs();
  const imported = importLegacyAuditEvidence(f.options);
  const replay = await replayAuditBundle(f.options.out, imported.target);
  expect(replay.result.findings.map((finding) => finding.id)).toEqual(["M4-CLONE@apps/one", "M4-CLONE@apps/two"]);
  expect(replay.result.recorded.filter((row) => row.module === "M4").map((row) => row.instance)).toEqual(["apps/one", "apps/two"]);
  expect(replay.result.recorded.every((row) => row.status !== "ran")).toBe(true);
  expect(replay.evidence.current.every((receipt) => receipt.historicalOrigin?.revision === f.revision && receipt.historicalOrigin.engine === f.engine)).toBe(true);
  expect(replay.evidence.current.find((receipt) => receipt.scope.module === "M7")?.generatedAt).toBe(f.reconciled);
  expect(replay.evidence.history[0]?.receipt.generatedAt).toBe(f.accepted);
  const html = join(f.root, "report.html");
  await deliverAuditReplay({ target: imported.target, bundle: f.options.out, htmlOut: html });
  const rendered = readFileSync(html, "utf8");
  expect(rendered).not.toContain("OLD_NO_CREDENTIALS");
  expect(rendered).toContain("additional authenticated routes");
  expect(rendered).toContain("not a new run or current target state");
  expect(rendered).toContain(f.revision); expect(rendered).toContain(f.engine);
});

it("refuses a historical acceptance receipt for another revision", () => {
  const f = inputs();
  const validation = JSON.parse(readFileSync(f.options.validation, "utf8")); validation.target.actual_head = "d".repeat(40);
  writeFileSync(f.options.validation, JSON.stringify(validation));
  expect(() => importLegacyAuditEvidence(f.options)).toThrow(/identities disagree/);
});

it.each(["valid", "valid-without-source", "unbound", "tree", "configuration", "raw"])("recipe preserves original execution provenance (%s)", async (kind) => {
  const f = inputs();
  const target = join(f.root, "source"); mkdirSync(target);
  const source = join(target, "source.ts"); writeFileSync(source, "original source");
  const raw = join(f.root, "producer.json"); writeFileSync(raw, "original output");
  const effectiveConfig = { mutate: ["src/**/*.ts"] };
  const binding = createAuditReplayBinding(target, effectiveConfig);
  const pass: AuditEvidenceInput = { scope: { module: "M3", workspace: ".", tier: "source", surface: "ranked-files", wholeModule: false }, generatedAt: new Date().toISOString(), producer: { name: "original", version: "1" }, rawArtifacts: [raw], result: { kind: "examined", unitsExamined: 4, scope: "ranked files", detail: "Original command", findings: [] } };
  if (kind === "valid-without-source") pass.rawArtifacts = [{ path: raw, sha256: createHash("sha256").update(readFileSync(raw)).digest("hex") }];
  const original = join(f.root, "original");
  writeAuditReplayBundle(original, { binding, scopes: [pass.scope], passes: [pass] });
  const originalReplay = await replayAuditBundle(original, target);
  if (kind === "valid-without-source") expect(originalReplay.evidence.current[0]!.rawArtifacts[0]!.sourcePath).toBeUndefined();
  const recipe = { target, expectedRevision: binding.target.revision, effectiveConfig, scopes: [pass.scope], passes: [kind === "unbound" ? { ...pass, resultFile: raw } : { bundle: original, receiptId: originalReplay.evidence.current[0]!.id }] };
  if (kind === "tree") writeFileSync(source, "changed source at the same revision");
  if (kind === "configuration") recipe.effectiveConfig = { mutate: ["different/**/*.ts"] };
  if (kind === "raw") writeFileSync(join(original, originalReplay.evidence.current[0]!.rawArtifacts[0]!.path), "tampered output");
  const path = join(f.root, "recipe.json"); writeFileSync(path, JSON.stringify(recipe));
  if (!kind.startsWith("valid")) await expect(bundleAuditEvidenceRecipe(path, join(f.root, "combined"))).rejects.toThrow(/original bound|mismatch|Tampered/);
  else {
    const combined = join(f.root, "combined"); await bundleAuditEvidenceRecipe(path, combined);
    const replay = await replayAuditBundle(combined, target);
    expect(replay.evidence.current[0]!.id).toBe(originalReplay.evidence.current[0]!.id);
    expect(replay.evidence.current[0]!.generatedAt).toBe(pass.generatedAt);
    expect(replay.evidence.binding.target).toEqual(binding.target);
  }
});


it("repackages command receipts twice without losing distinct identical-byte source identities", async () => {
  const f = inputs();
  const target = join(f.root, "source"); mkdirSync(target);
  writeFileSync(join(target, "source.ts"), "export const value = 1;");
  const reports = [join(f.root, "first.json"), join(f.root, "second.json")];
  const executions = await Promise.all(reports.map((report) => probeExec(process.execPath, ["-e", "require('node:fs').writeFileSync(process.argv[1], '{}')", report], { receipt: { artifacts: [{ role: "report", path: report }] } })));
  expect(executions.every((execution) => execution.ok)).toBe(true);
  const result = { kind: "examined" as const, unitsExamined: 2, scope: "files", detail: "Two actual child commands", findings: [] };
  const scope = { module: "M8" as const, workspace: ".", tier: "orchestrated", surface: "module", wholeModule: true };
  const owner = join(f.root, "owner.json");
  writeFileSync(owner, JSON.stringify({ module: "M8", reports: [result], commandExecutionReceipts: executions.map((execution) => execution.receipt) }));
  const binding = createAuditReplayBinding(target, {});
  let bundle = join(f.root, "commands");
  writeAuditReplayBundle(bundle, { binding, scopes: [scope], passes: [{ scope, generatedAt: new Date().toISOString(), producer: { name: "audit-runner:M8", version: "fixture" }, result, rawArtifacts: [owner, ...reports] }] });
  const original = (await replayAuditBundle(bundle, target)).evidence.current[0]!;
  for (let round = 0; round < 2; round++) {
    const recipe = join(f.root, `command-recipe-${round}.json`);
    writeFileSync(recipe, JSON.stringify({ target, expectedRevision: binding.target.revision, effectiveConfig: {}, scopes: [scope], passes: [{ bundle, receiptId: original.id }] }));
    const next = join(f.root, `repacked-${round}`);
    await bundleAuditEvidenceRecipe(recipe, next);
    const replay = await replayAuditBundle(next, target);
    expect(replay.evidence.current[0]).toEqual(original);
    expect(replay.evidence.current[0]!.rawArtifacts.map((raw) => raw.sourcePath)).toEqual([owner, ...reports]);
    bundle = next;
  }
});

it("retains nested historical execution receipts without claiming current execution", async () => {
  const f = inputs();
  const execution = await probeExec(process.execPath, ["-e", "process.exit(0)"]);
  expect(execution.ok).toBe(true);
  const mutation = join(f.root, "mutation.json");
  writeFileSync(mutation, JSON.stringify({ summary: { overall: { mutationScore: 25, mutationScoreBasedOnCoveredCode: 50 }, coveredScope: ["a.ts"] }, reportRows: [], scope: { verified: true, scoped: true, note: "Historical bounded fixture" }, executionReceipt: execution.receipt }));
  const imported = importLegacyAuditEvidence({ ...f.options, mutation });
  const replay = await replayAuditBundle(f.options.out, imported.target);
  const receipt = replay.evidence.current.find((row) => row.scope.module === "M8" && row.producer.name === "mutation-scan");
  expect(receipt?.legacyReason).toContain("Historical acceptance");
  expect(replay.result.recorded.filter((row) => row.module === "M8").every((row) => row.status !== "ran")).toBe(true);
  const html = join(f.root, "historical-mutation.html");
  await deliverAuditReplay({ target: imported.target, bundle: f.options.out, htmlOut: html });
  expect(readFileSync(html, "utf8")).toContain("not a new run or current target state");
});

// GitLab#3545: the historical reason is printed on every replayed row, so it takes the parsed time and not the stored text.
it("writes only the parsed acceptance time into the historical reason of each replayed row", async () => {
  const f = inputs();
  const stored = `${new Date(f.accepted).toUTCString()} (/srv/clients/zq-private\u0007)`;
  const validation = JSON.parse(readFileSync(f.options.validation, "utf8"));
  writeFileSync(f.options.validation, JSON.stringify({ ...validation, validated_at: stored }));
  const imported = importLegacyAuditEvidence(f.options);
  const out = join(f.root, "d.json");
  await deliverAuditReplay({ target: imported.target, bundle: f.options.out, findingsOut: out });
  const delivered = readFileSync(out, "utf8");
  expect(delivered).not.toContain("zq-private");
  expect(delivered).toContain(`Historical acceptance at ${new Date(Date.parse(stored)).toISOString()} covers`);
});

function sourceOnlyImports() {
  const root = mkdtempSync(join(tmpdir(), "harvey-associated-import-")); roots.push(root);
  const target = join(root, "target"); mkdirSync(target); writeFileSync(join(target, "source.ts"), "export const unchanged = true;\n");
  const binding = createAuditReplayBinding(target, {});
  const start = Date.now() - 5000;
  const scope: AuditEvidenceScope = { module: "M1", workspace: ".", tier: "orchestrated", surface: "module", wholeModule: false };
  function make(name: string, reasonCode: "source-only" | "companion-withheld", corrected = false, imports?: Record<string, unknown>[]) {
    const original = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode });
    const report: ProbeReport = { kind: "not-assessed", reason: `Original ${name} source scope`, provenance: "TRIED", falsifier: "Retain an assessed source input population.", findings: [] };
    const m1Raw = join(root, `${name}-M1.json`);
    writeFileSync(m1Raw, JSON.stringify({ module: "M1", reports: [report], commandExecution: { kind: "in-process", reason: "Source-only declaration" }, commandExecutionReceipts: [],
      builtBundleEvidence: assembleReadinessBuiltBundleCatalogV1({ module: "M1", original, reports: [report] }) }));
    const first: AuditEvidenceInput = { scope, generatedAt: new Date(start).toISOString(), producer: { name: "audit-runner:M1", version: name }, result: report, rawArtifacts: [m1Raw] };
    const m2Scope: AuditEvidenceScope = { module: "M2", workspace: ".", tier: "orchestrated", surface: "module", wholeModule: false };
    const m2: ProbeReport = { kind: "not-assessed", reason: `Original ${name} M2 scope`, provenance: "TRIED", falsifier: "Run the declared M2 pass.", findings: [] };
    const m2Raw = join(root, `${name}-M2.json`); writeFileSync(m2Raw, JSON.stringify({ module: "M2", reports: [m2], commandExecution: { kind: "in-process", reason: "Schema-only declaration" }, commandExecutionReceipts: [] }));
    const passes: AuditEvidenceInput[] = [first, { scope: m2Scope, generatedAt: new Date(start).toISOString(), producer: { name: "audit-runner:M2", version: name }, result: m2, rawArtifacts: [m2Raw] }];
    if (corrected) {
      const latest: ProbeReport = { ...report, reason: "Newer source-only report with no relation to the original companion" };
      const raw = join(root, `${name}-latest.json`); writeFileSync(raw, JSON.stringify({ module: "M1", reports: [latest], commandExecution: { kind: "in-process", reason: "Later independent observation" }, commandExecutionReceipts: [] }));
      passes.push({ ...first, generatedAt: new Date(start + 1000).toISOString(), producer: { name: "audit-runner:M1", version: `${name}-later` }, result: latest, rawArtifacts: [raw] });
    }
    const bundle = join(root, name);
    writeAuditReplayBundle(bundle, { binding, scopes: [scope, m2Scope], passes, builtBundle: { original, carrierJson: JSON.stringify(original.delivery), ...(imports ? { imports: imports as never } : {}) } });
    return { bundle, original, loaded: readAuditReplayBundle(bundle, target) };
  }
  const writeRecipe = (name: string, passes: { bundle: string; receiptId: string; expectedManifestSha256?: string }[], scopes: AuditEvidenceScope[]) => {
    const recipe = join(root, `${name}.json`);
    writeFileSync(recipe, JSON.stringify({ target, expectedRevision: binding.target.revision, effectiveConfig: binding.effectiveConfig, scopes, passes }));
    return recipe;
  };
  return { root, target, binding, make, writeRecipe };
}

it("selects the historical original owner without adopting a newer unrelated report or freshening its time", async () => {
  const f = sourceOnlyImports(); const source = f.make("original", "source-only", true);
  const first = source.loaded.receipts[0]!;
  await expect(replayAuditBundle(source.bundle, f.target)).rejects.toThrow(/does not select every retained built-bundle owner/);
  const pin = source.loaded.retentionIntegrity.manifestSha256;
  const recipe = f.writeRecipe("historical-selection", [{ bundle: source.bundle, receiptId: first.id, expectedManifestSha256: pin }], [first.scope]);
  const out = join(f.root, "selected-original");
  await bundleAuditEvidenceRecipe(recipe, out);
  const selected = readAuditReplayBundle(out, f.target);
  expect(selected.builtBundle).toEqual(source.original);
  expect(selected.receipts).toHaveLength(1);
  expect(selected.receipts[0]!.generatedAt).toBe(first.generatedAt);
  expect(selected.receipts[0]!.producer).toEqual(first.producer);
  expect(selected.retainedBuiltBundle?.imports?.[0]).toMatchObject({ manifestSha256: pin, callerPinned: true, manifestGeneratedAt: source.loaded.manifest.generatedAt, bindingSha256: first.bindingSha256,
    ownerReceipts: [{ id: first.id, generatedAt: first.generatedAt, producer: first.producer }], executionAuthenticity: "not-established" });
  expect(selected.retainedBuiltBundle?.imports?.[0]).not.toHaveProperty("companionSha256");
  expect((await replayAuditBundle(out, f.target)).builtBundle).toEqual(source.original);
});

it("does not adopt the newest unrelated bundle sideband and records an unpinned source honestly", async () => {
  const f = sourceOnlyImports(); const older = f.make("older", "source-only"), newer = f.make("newer", "companion-withheld");
  const m1 = older.loaded.receipts[0]!, m2 = newer.loaded.receipts[1]!;
  const out = join(f.root, "associated-only");
  await bundleAuditEvidenceRecipe(f.writeRecipe("associated", [{ bundle: older.bundle, receiptId: m1.id }, { bundle: newer.bundle, receiptId: m2.id }], [m1.scope, m2.scope]), out);
  const copied = readAuditReplayBundle(out, f.target);
  expect(copied.builtBundle.source).toEqual(older.original.source);
  expect(copied.retainedBuiltBundle?.imports).toHaveLength(1);
  expect(copied.retainedBuiltBundle?.imports?.[0]).toMatchObject({ manifestSha256: older.loaded.retentionIntegrity.manifestSha256, callerPinned: false });
  const unrelated = join(f.root, "unrelated-only");
  await bundleAuditEvidenceRecipe(f.writeRecipe("only-m2", [{ bundle: newer.bundle, receiptId: m2.id }], [m2.scope]), unrelated);
  const absence = readAuditReplayBundle(unrelated, f.target);
  expect(absence.manifest.schemaVersion).toBe(1);
  expect(absence.builtBundle.source).toMatchObject({ availability: "not-assessed", reasonCode: "companion-absent" });
  expect(absence.retainedBuiltBundle).toBeUndefined();
});

it("reads the times of a retained import lineage as parsed values", () => {
  const f = sourceOnlyImports(); const first = f.make("original", "source-only");
  const owner = first.loaded.receipts[0]!;
  const stored = `${new Date(owner.generatedAt).toUTCString()} (/srv/clients/zq-private)`;
  const second = f.make("second", "source-only", false, [{ schemaVersion: 1, kind: "harvey-replay-built-bundle-import", manifestSha256: first.loaded.retentionIntegrity.manifestSha256, callerPinned: false,
    manifestGeneratedAt: stored, bindingSha256: owner.bindingSha256, carrierSha256: first.loaded.manifest.builtBundle!.carrier.sha256,
    ownerReceipts: [{ id: owner.id, generatedAt: stored, producer: owner.producer }], executionAuthenticity: "not-established" }]);
  const iso = new Date(Date.parse(stored)).toISOString();
  expect(second.loaded.retainedBuiltBundle?.imports?.[0]).toMatchObject({ manifestGeneratedAt: iso, ownerReceipts: [{ generatedAt: iso }] });
});

it("refuses mixed source companions and an incorrect caller-supplied original manifest pin", async () => {
  const f = sourceOnlyImports(); const first = f.make("one", "source-only"), second = f.make("two", "companion-withheld");
  const owner = first.loaded.receipts[0]!, other = second.loaded.receipts[0]!;
  await expect(bundleAuditEvidenceRecipe(f.writeRecipe("mixed", [{ bundle: first.bundle, receiptId: owner.id }, { bundle: second.bundle, receiptId: other.id }], [owner.scope]), join(f.root, "mixed-out"))).rejects.toThrow(/incompatible original/);
  await expect(bundleAuditEvidenceRecipe(f.writeRecipe("wrong-pin", [{ bundle: first.bundle, receiptId: owner.id, expectedManifestSha256: "f".repeat(64) }], [owner.scope]), join(f.root, "wrong-pin-out"))).rejects.toThrow(/independently retained byte pin/);
});

it("preserves older import lineage across a second rebundle without upgrading pin status", async () => {
  const f = sourceOnlyImports(); const first = f.make("original", "source-only");
  const owner = first.loaded.receipts[0]!;
  const secondPath = join(f.root, "second");
  await bundleAuditEvidenceRecipe(f.writeRecipe("to-second", [{ bundle: first.bundle, receiptId: owner.id }], [owner.scope]), secondPath);
  const second = readAuditReplayBundle(secondPath, f.target);
  const thirdPath = join(f.root, "third");
  await bundleAuditEvidenceRecipe(f.writeRecipe("to-third", [{ bundle: secondPath, receiptId: second.receipts[0]!.id, expectedManifestSha256: second.retentionIntegrity.manifestSha256 }], [owner.scope]), thirdPath);
  const third = readAuditReplayBundle(thirdPath, f.target);
  expect(third.retainedBuiltBundle?.imports?.map((row) => [row.manifestSha256, row.callerPinned])).toEqual([[first.loaded.retentionIntegrity.manifestSha256, false], [second.retentionIntegrity.manifestSha256, true]]);
  expect(third.receipts[0]!.generatedAt).toBe(owner.generatedAt);
  expect(third.retentionIntegrity.executionAuthenticity).toBe("not-established");
});

// #1374: a correction names the receipt it retires, so the original belongs to the correction's
// history. The correction is OLDER here on purpose: if the original were imported without its
// supersession being honoured, the newer original would wrongly become current.
function correctionImports() {
  const root = mkdtempSync(join(tmpdir(), "harvey-correction-import-")); roots.push(root);
  const target = join(root, "target"); mkdirSync(target); writeFileSync(join(target, "source.ts"), "export const corrected = true;\n");
  const binding = createAuditReplayBinding(target, {});
  const start = Date.now() - 5000;
  const scope: AuditEvidenceScope = { module: "M3", workspace: ".", tier: "source", surface: "ranked-files", wholeModule: false };
  const unrelatedScope: AuditEvidenceScope = { module: "M4", workspace: ".", tier: "source", surface: "clones", wholeModule: false };
  const pass = (name: string, at: number, passScope: AuditEvidenceScope, extra: Partial<AuditEvidenceInput> = {}): AuditEvidenceInput => {
    const raw = join(root, `${name}.txt`); writeFileSync(raw, `${name} output`);
    return { scope: passScope, generatedAt: new Date(at).toISOString(), producer: { name: `producer:${passScope.module}`, version: name }, rawArtifacts: [raw],
      result: { kind: "examined", unitsExamined: 1, scope: "ranked files", detail: `${name} observation`, findings: [] }, ...extra };
  };
  const original = pass("original", start + 1000, scope);
  const correction = pass("correction", start, scope, { supersedes: [{ producer: original.producer.name, generatedAt: original.generatedAt }] });
  const unrelated = pass("unrelated", start + 2000, unrelatedScope);
  const bundle = join(root, "source-bundle");
  writeAuditReplayBundle(bundle, { binding, scopes: [scope, unrelatedScope], passes: [original, correction, unrelated] });
  const loaded = readAuditReplayBundle(bundle, target);
  const receipt = (version: string) => loaded.receipts.find((row) => row.producer.version === version)!;
  const recipe = (name: string, versions: readonly string[], scopes: AuditEvidenceScope[]) => {
    const path = join(root, `${name}.json`);
    writeFileSync(path, JSON.stringify({ target, expectedRevision: binding.target.revision, effectiveConfig: binding.effectiveConfig, scopes, passes: versions.map((version) => ({ bundle, receiptId: receipt(version).id })) }));
    return path;
  };
  return { root, target, binding, scope, unrelatedScope, correction, receipt, recipe };
}

it("imports the superseded original with a correction-only selection and reopens with the correction current (#1374)", async () => {
  const f = correctionImports();
  const original = f.receipt("original"), correction = f.receipt("correction");
  for (const [name, versions] of [["correction-only", ["correction"]], ["both-selected", ["original", "correction"]]] as const) {
    const out = join(f.root, name);
    await bundleAuditEvidenceRecipe(f.recipe(name, versions, [f.scope]), out);
    const replay = await replayAuditBundle(out, f.target);
    expect(replay.evidence.current.map((row) => row.id)).toEqual([correction.id]);
    expect(replay.evidence.history.map((row) => [row.receipt.id, row.supersededBy, row.reason])).toEqual([[original.id, correction.id, "Explicit correction for exactly the same module/workspace/tier/surface"]]);
    const reopened = readAuditReplayBundle(out, f.target);
    expect(reopened.receipts.map((row) => [row.id, row.generatedAt, row.producer.version]).sort()).toEqual([
      [correction.id, correction.generatedAt, "correction"], [original.id, original.generatedAt, "original"]].sort());
  }
});

it("imports only the selected unrelated receipt and none of another scope's correction history (#1374)", async () => {
  const f = correctionImports();
  const out = join(f.root, "unrelated-only");
  await bundleAuditEvidenceRecipe(f.recipe("unrelated-only", ["unrelated"], [f.unrelatedScope]), out);
  const replay = await replayAuditBundle(out, f.target);
  expect(replay.evidence.current.map((row) => row.id)).toEqual([f.receipt("unrelated").id]);
  expect(replay.evidence.history).toEqual([]);
  expect(readAuditReplayBundle(out, f.target).receipts.map((row) => row.producer.version)).toEqual(["unrelated"]);
});

it("refuses a dangling supersession before writing any bundle (#1374)", () => {
  const f = correctionImports();
  const out = join(f.root, "dangling");
  expect(() => writeAuditReplayBundle(out, { binding: f.binding, scopes: [f.scope], passes: [f.correction] })).toThrow(/Supersession must name exactly one receipt/);
  expect(existsSync(out)).toBe(false);
});

it("still refuses ambiguous simultaneous and cyclic receipts in the shared selection (#1374)", () => {
  const f = correctionImports();
  const plain: AuditEvidenceInput = { ...f.correction, supersedes: undefined };
  const twin = { ...plain, producer: { name: "producer:other", version: "twin" } };
  expect(() => writeAuditReplayBundle(join(f.root, "ambiguous"), { binding: f.binding, scopes: [f.scope], passes: [plain, twin] })).toThrow(/Ambiguous simultaneous receipts/);
  const later = { ...plain, generatedAt: new Date(Date.parse(plain.generatedAt) + 1).toISOString() };
  const cycle = [{ ...plain, supersedes: [{ producer: later.producer.name, generatedAt: later.generatedAt }] }, { ...later, supersedes: [{ producer: plain.producer.name, generatedAt: plain.generatedAt }] }];
  expect(() => writeAuditReplayBundle(join(f.root, "cyclic"), { binding: f.binding, scopes: [f.scope], passes: cycle })).toThrow(/Cyclic evidence supersession/);
  expect(existsSync(join(f.root, "ambiguous")) || existsSync(join(f.root, "cyclic"))).toBe(false);
});

function plainBundleInputs() {
  const root = mkdtempSync(join(tmpdir(), "harvey-refusal-test-")); roots.push(root);
  const target = join(root, "source"); mkdirSync(target);
  writeFileSync(join(target, "source.ts"), "export const a = 1;");
  const raw = join(root, "producer.json"); writeFileSync(raw, "original output");
  const binding = createAuditReplayBinding(target, {});
  const scope: AuditEvidenceScope = { module: "M3", workspace: ".", tier: "source", surface: "ranked-files", wholeModule: false };
  const pass: AuditEvidenceInput = { scope, generatedAt: new Date().toISOString(), producer: { name: "original", version: "1" }, rawArtifacts: [raw], result: { kind: "examined", unitsExamined: 4, scope: "ranked files", detail: "Original command", findings: [] } };
  return { root, raw, binding, scope, pass, out: join(root, "out") };
}

// One row per refusal class in writeAuditReplayBundle. Each refuses with a distinct message and none may
// leave the output path behind: a half-written directory looks like a bundle (#1438).
it.each<[string, (f: ReturnType<typeof plainBundleInputs>) => { scopes?: AuditEvidenceScope[]; passes: AuditEvidenceInput[]; sbomPath?: string }, RegExp]>([
  ["a stale pass", (f) => ({ passes: [{ ...f.pass, generatedAt: "2001-01-01T00:00:00Z" }] }), /Stale or invalid evidence timestamp/],
  ["a scope outside the plan", (f) => ({ scopes: [{ ...f.scope, workspace: "other" }], passes: [f.pass] }), /Pass scope is not in the bound evidence plan/],
  ["a pass with no producer version", (f) => ({ passes: [{ ...f.pass, producer: { name: "original", version: "" } }] }), /Pass needs a producer version/],
  ["a pass with no raw artifacts", (f) => ({ passes: [{ ...f.pass, rawArtifacts: [] }] }), /raw owning-run artifacts/],
  ["a tampered raw artifact", (f) => ({ passes: [{ ...f.pass, rawArtifacts: [{ path: f.raw, sha256: "0".repeat(64) }] }] }), /Tampered retained raw artifact/],
  ["a relative raw source identity", (f) => ({ passes: [{ ...f.pass, rawArtifacts: [{ path: f.raw, sha256: createHash("sha256").update(readFileSync(f.raw)).digest("hex"), sourcePath: "relative.json" }] }] }), /absolute original identity/],
  ["an unreadable SBOM after every pass validated", (f) => ({ passes: [f.pass], sbomPath: join(f.root, "missing-sbom.json") }), /ENOENT/],
])("refuses %s before writing any bundle file (#1438)", (_name, build, message) => {
  const f = plainBundleInputs();
  const { scopes, ...rest } = build(f);
  expect(() => writeAuditReplayBundle(f.out, { binding: f.binding, scopes: scopes ?? [f.scope], ...rest })).toThrow(message);
  expect(existsSync(f.out)).toBe(false);
});

it("refuses an invalid readiness member before writing any bundle file (#1438)", () => {
  const f = plainBundleInputs();
  expect(() => writeAuditReplayBundle(f.out, { binding: f.binding, scopes: [f.scope], passes: [f.pass], readiness: { carrierJson: "{not json" } })).toThrow();
  expect(existsSync(f.out)).toBe(false);
});

it("refuses a later invalid pass without leaving the earlier valid pass's raw files behind (#1438)", () => {
  const f = plainBundleInputs();
  const otherScope = { ...f.scope, workspace: "other" };
  const bad = { ...f.pass, scope: otherScope, producer: { name: "second", version: "" } };
  expect(() => writeAuditReplayBundle(f.out, { binding: f.binding, scopes: [f.scope, otherScope], passes: [f.pass, bad] })).toThrow(/Pass needs a producer version/);
  expect(existsSync(f.out)).toBe(false);
  expect(writeAuditReplayBundle(f.out, { binding: f.binding, scopes: [f.scope], passes: [f.pass] })).toBe(join(f.out, "audit-replay.json"));
});

// GitLab#3369: a document prints a row's app label and keeps the raw name in its finding ids.
it("gives each app its own findings when the labels are printed encoded or redacted", async () => {
  const f = inputs();
  const token = (last: string): string => ["ghp", "_", "a1B2c3D4".repeat(5).slice(0, -1), last].join("");
  const apps = [["packages/@acme/my web", "packages/@acme/my%20web"], [`apps/${token("x")}`, "apps/[REDACTED]"], [`apps/${token("y")}`, "apps/[REDACTED]"]] as const;
  const document = JSON.parse(readFileSync(f.options.document, "utf8")) as FindingsDocument;
  document.findings = apps.map(([name]) => ({ ...document.findings[0]!, id: `M4-CLONE@${name}` }));
  document.coverage = apps.map(([, label]) => ({ module: "M4", name: "Duplication", instance: label, status: "ran" as const, detail: "compared" }));
  writeFileSync(f.options.document, JSON.stringify(document));
  const validation = JSON.parse(readFileSync(f.options.validation, "utf8")); validation.exports.finding_count = apps.length;
  writeFileSync(f.options.validation, JSON.stringify(validation));
  const imported = importLegacyAuditEvidence(f.options);
  const replay = await replayAuditBundle(f.options.out, imported.target);
  expect(replay.result.findings.map((finding) => finding.id).sort()).toEqual(apps.map(([name]) => `M4-CLONE@${name}`).sort());
  expect(replay.result.recorded.filter((row) => row.module === "M4").map((row) => row.instance).sort()).toEqual(apps.map(([name]) => name).sort());
});

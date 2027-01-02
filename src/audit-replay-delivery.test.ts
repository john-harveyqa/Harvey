import { buildHtml, reconcileBuiltBundleFindingsHtml } from "../report-template/render.mjs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { cpSync, linkSync, mkdirSync, readFileSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { admitReadinessStage, bindReadinessPlanV1, createReadinessAdmission } from "./audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { createReadinessBuiltBundleSession, READINESS_BUNDLE_LIMITS, readinessBuiltBundleSelectionSha256, type ReadinessBuiltBundleExpectationsV1, type ReadinessBuiltBundleSelectionV1 } from "./audit-readiness-bundles.js";
import { closeReadinessExecutionV1, createReadinessImplicitReceipt, createReadinessNotAssessedReceipt, createReadinessProcessReceipt, createReadinessReceiptContext, prepareReadinessSpawn, readinessStageConfigurationSha256, type ReadinessProcessEvidenceV1, type ReadinessProcessLimitsV1, type StageReceiptV1 } from "./audit-readiness-receipts.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { BUILT_BUNDLE_SCAN_LIMITS, type BuiltBundleScanInput, type BuiltBundleScanResult } from "./scan/built-bundle-secrets.js";
import { assembleReadinessDelivery } from "./audit-readiness-delivery.js";
import { BUILT_BUNDLE_POPULATION_NAMES } from "./audit-built-bundle-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleRetainedSourceV1 } from "./audit-built-bundle-evidence.js";
import { assembleReadinessBuiltBundleCatalogV1 } from "./audit-built-bundle-catalog.js";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { createAuditReplayBinding, readAuditReplayBundle, replayAuditBundle, writeAuditReplayBundle, type AuditEvidenceInput, type AuditEvidenceScope } from "./audit-replay.js";
import { bundleAuditEvidenceRecipe } from "./audit-evidence-import.js";
import { assembleDeliveredDocument, deliverAuditReplay } from "./audit-replay-delivery.js";
import { plantSteppingLink } from "./__tests__/client-links.js";
import { reconcileBuiltBundleSarif } from "./sarif.js";
import { reconcileBuiltBundleHtml } from "../report-template/sections.mjs";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { setDeclaredCredentials } from "./secret-redact.js";
import { recordMaskedNames, treeSecretNames } from "./scan/evidence-label.js";
import type { Finding, FindingsDocument, ReportMeta } from "./findings.js";
import type { ProbeReport } from "./audit-runner.js";

const sabotage = vi.hoisted(() => ({ afterRender: undefined as undefined | (() => void) }));
vi.mock("../report-template/render.mjs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../report-template/render.mjs")>();
  return { ...actual, renderReport: async (...args: Parameters<typeof actual.renderReport>) => {
    await actual.renderReport(...args);
    sabotage.afterRender?.();
  } };
});
afterEach(() => { sabotage.afterRender = undefined; });

// Schema-only source fixture copied from the committed document-owner tests.
// No target command, scanner binary or container runs; original pins precede assembly.
const hash = (value: string | Uint8Array): string => createHash("sha256").update(value).digest("hex");
const roots: string[] = [];
const contexts: MechanicalScanContext[] = [];
const targets: DisposableTarget[] = [];
const limits: ReadinessProcessLimitsV1 = {
  timeoutMs: 3_000,
  killGraceMs: 100,
  closeGraceMs: 100,
  headBytes: 256,
  tailBytes: 256,
};

afterAll(async () => {
  for (const context of contexts.splice(0)) context.dispose();
  for (const target of targets.splice(0)) await cleanupDisposableTarget(target);
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

function schemaOnlyContainedProcess(): ReadinessProcessEvidenceV1 {
  const at = new Date().toISOString();
  const stream = (head: string) => ({
    bytes: Buffer.byteLength(head),
    sha256: hash(head),
    head,
    tail: "",
    headBytes: Buffer.byteLength(head),
    tailBytes: 0,
    omittedBytes: 0,
    truncated: false,
    redactionTruncated: false,
    complete: true,
  });
  return {
    state: "exited",
    succeeded: true,
    pid: 2,
    queuedAt: at,
    startedAt: at,
    spawnedAt: at,
    firstByteAt: at,
    endedAt: at,
    queueDurationMs: 0,
    durationMs: 0,
    fromFirstByteMs: 0,
    exit: { at, code: 0, signal: null },
    close: { at, code: 0, signal: null },
    errors: [],
    termination: { reason: null, attempts: [], tree: "absent", stdioForcedClosed: false },
    stdout: stream("schema-only output"),
    stderr: stream("schema-only stderr"),
    containment: {
      kind: "docker-pid-namespace",
      imageId: `sha256:${"a".repeat(64)}`,
      containerId: "b".repeat(64),
      leaseName: `harvey-readiness-${"c".repeat(32)}`,
      runtimeVersion: "28.5.1",
      apiVersion: "1.51",
      namespace: "terminated",
      targetWork: "begun",
      terminalObservation: { at, running: false, pid: 0 },
      metadata: "verified",
      cleanup: "removed",
      isolationVerified: true,
      isolation: {
        privatePidNamespace: true,
        network: "none",
        noNewPrivileges: true,
        capDrop: "ALL",
        observerCapabilities: ["SETUID", "SETGID"],
        targetUid: 1000,
        targetGid: 1000,
        mountScope: "disposable-root-only",
        rootfs: "private-writable-overlay",
      },
      targetIdentity: { uid: 1000, gid: 1000, capEff: "0000000000000000", noNewPrivileges: true },
      observerNodeVersion: "v24.13.0",
    },
  };
}

function candidateFinding(id: string, path: string, line: number, ruleId: string) {
  return {
    id,
    title: `Client asset contains a secret candidate (${ruleId})`,
    severity: "High" as const,
    confidence: "Review" as const,
    category: "Secret exposure",
    taxonomy: "Client-inlined secret — pattern candidate",
    location: `[built-client-assets] ${path}:${line}`,
    status: "Open" as const,
    evidence: `Pinned Gitleaks rule "${ruleId}" matched the exact captured client asset. Match values and snippets are withheld. No provider verification was performed.`,
    impact: "The selected client output may expose a credential to browsers. A pattern match does not establish that the credential is active or that this output was deployed.",
    fix: "Review the candidate privately. If it is a real credential, rotate it, move its use to server-only code, and rebuild the selected client output.",
    value: 4,
    ease: 3,
    safety: 4,
    mechanical: true,
    precisionTier: "review" as const,
  };
}

function partialScan(input: BuiltBundleScanInput): Promise<BuiltBundleScanResult> {
  const supported = input.manifest.filter((file) => file.assessment === "supported");
  const first = supported[0]!;
  const second = supported[1]!;
  const report = "[]\n";
  const ruleId = "fixture-bundle-rule";
  const candidate = { path: first.path, line: 1, ruleId };
  const id = `SEC-BUILT-${hash(JSON.stringify([input.binding.captureId, candidate.path, candidate.line, candidate.ruleId, 0])).slice(0, 24)}`;
  const attempts = [
    {
      path: first.path,
      inputSha256: first.sha256,
      inputBytes: first.bytes,
      submittedBytes: first.bytes,
      examinedBytes: first.bytes,
      status: "succeeded" as const,
      reasonCode: null,
      exitCode: 0,
      signal: null,
      durationMs: 1,
      stdoutBytes: Buffer.byteLength(report),
      stderrBytes: 1,
      reportBytes: Buffer.byteLength(report),
      reportSha256: hash(report),
      reportComplete: true,
      candidateCount: 1,
      correlationMarkerCount: 0,
    },
    {
      path: second.path,
      inputSha256: second.sha256,
      inputBytes: second.bytes,
      submittedBytes: 0,
      examinedBytes: 0,
      status: "failed" as const,
      reasonCode: "scanner-timeout" as const,
      exitCode: null,
      signal: "SIGKILL",
      durationMs: 1,
      stdoutBytes: 0,
      stderrBytes: 0,
      reportBytes: 0,
      reportSha256: null,
      reportComplete: false,
      candidateCount: 0,
      correlationMarkerCount: 0,
    },
  ];
  const scannerOptions = {
    mode: "stdin",
    rules: "repository-gitleaks-supabase",
    ignore: "private-empty-file",
    ignoreGitleaksAllow: true,
    maxDecodeDepth: 2,
    maxArchiveDepth: 0,
    maxTargetMegabytes: 0,
    exitCode: 0,
    reportFormat: "json",
    reportPath: "stdout",
    verbose: false,
    limits: BUILT_BUNDLE_SCAN_LIMITS,
  };
  return Promise.resolve({
    schemaVersion: 1,
    kind: "harvey-built-bundle-secret-scan",
    binding: input.binding,
    scanner: {
      name: "gitleaks",
      requiredVersion: "8.30.1",
      binaryVersion: "8.30.1",
      binarySha256: hash("fixture-binary"),
      rulesSha256: hash("fixture-rules"),
      optionsSha256: hash(JSON.stringify(scannerOptions)),
      execution: "per-file-stdin",
      cwd: "private-empty-directory",
      environment: "scrubbed",
      cleanup: "removed",
    },
    counts: {
      selected: input.manifest.length,
      supported: supported.length,
      unsupported: input.manifest.length - supported.length,
      attempted: 2,
      succeeded: 1,
      failed: 1,
      notAttempted: 0,
    },
    attempts,
    candidates: [{ id, ...candidate }],
    findings: [candidateFinding(id, candidate.path, candidate.line, candidate.ruleId)],
    assessment: {
      kind: "not-assessed",
      unitsExamined: 1,
      scope: "built-client-assets",
      reasonCode: "scanner-timeout",
      reason: "Built-client-asset coverage is incomplete (scanner-timeout); completed file results remain separately accounted for.",
      provenance: `Captured manifest SHA-256 ${input.binding.manifestSha256}; exact per-file input identities and process/report completion are retained. Build authority and deployment equivalence are not established by this scanner.`,
      falsifier: "Repeat the authorized build/capture and pinned scanner with every selected asset supported and every input/report fully completed; retain the exact manifest and per-file receipts.",
    },
    proof: {
      executionAuthority: "none",
      executionAuthenticity: "not-established",
      passedBuildAuthority: "none",
      providerVerification: "not-performed",
      cache: "disabled",
    },
  } satisfies BuiltBundleScanResult);
}

async function passedReceipts(state: {
  plan: ReturnType<typeof discoverReadinessPlan>;
  context: ReturnType<typeof createReadinessReceiptContext>;
  admission: ReturnType<typeof createReadinessAdmission>;
  target: DisposableTarget;
}): Promise<StageReceiptV1[]> {
  const receipts: StageReceiptV1[] = [];
  for (const stage of state.plan.stages.filter((candidate) => candidate.assessment === "planned")) {
    const admission = await admitReadinessStage(state.admission, stage.id, state.target);
    if (admission.status !== "admitted") throw new Error("Schema fixture admission missing.");
    prepareReadinessSpawn(state.context, admission);
    receipts.push(createReadinessProcessReceipt(state.context, admission, schemaOnlyContainedProcess(), limits));
  }
  for (const stage of state.plan.stages.filter((candidate) => candidate.assessment !== "planned")) {
    if (stage.assessment === "implicit") {
      const parent = receipts.find((receipt) => receipt.stageId === stage.fulfilledByStageId);
      if (parent === undefined) throw new Error("Schema fixture implicit parent missing.");
      receipts.push(createReadinessImplicitReceipt(state.context, stage.id, parent));
    } else {
      receipts.push(createReadinessNotAssessedReceipt(state.context, stage.id, {
        reasonCode: "fixture-not-configured",
        reason: "The schema fixture does not configure this stage.",
        provenance: ["bundle delivery schema fixture"],
        falsifier: "Configure and authorize the stage in the fixture.",
      }));
    }
  }
  return receipts;
}

async function fixture(options: { allGap?: boolean; failedCleanup?: boolean; outputDir?: string } = {}) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "harvey-bundle-delivery-")));
  roots.push(root);
  const source = join(root, "source");
  const scratch = join(root, "scratch");
  await Promise.all([
    mkdir(join(source, "apps", "one"), { recursive: true }),
    mkdir(join(source, "apps", "two"), { recursive: true }),
    mkdir(scratch),
  ]);
  const pkg = {
    name: "delivery-fixture",
    version: "1.0.0",
    private: true,
    packageManager: "npm@10.9.2",
    workspaces: ["apps/*"],
    scripts: { build: "node builder.cjs" },
  };
  await writeFile(join(source, "package.json"), JSON.stringify(pkg));
  await writeFile(join(source, "apps", "one", "package.json"), JSON.stringify({ name: "bundle-one", private: true }));
  await writeFile(join(source, "apps", "two", "package.json"), JSON.stringify({ name: "bundle-two", private: true }));
  await writeFile(join(source, "builder.cjs"), "throw new Error('schema-only fixture must not execute');\n");
  await writeFile(join(source, "package-lock.json"), JSON.stringify({
    name: pkg.name,
    version: pkg.version,
    lockfileVersion: 3,
    packages: {
      "": pkg,
      "apps/one": { name: "bundle-one" },
      "apps/two": { name: "bundle-two" },
      "node_modules/bundle-one": { resolved: "apps/one", link: true },
      "node_modules/bundle-two": { resolved: "apps/two", link: true },
    },
  }));

  const sentinel = await captureSourceSentinel(source);
  const plan = discoverReadinessPlan(source);
  const binding = bindReadinessPlanV1(plan, sentinel);
  const context = new MechanicalScanContext(source);
  contexts.push(context);
  const evidence = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
  const build = plan.stages.find((stage) => stage.kind === "build" && stage.workspaceId === "workspace:root")!;
  const requestedWorkspaceIds = ["workspace:apps/one", "workspace:apps/two"];
  const selection: ReadinessBuiltBundleSelectionV1 = {
    schemaVersion: 1,
    kind: "harvey-readiness-built-bundle-selection",
    originalPlanSha256: binding.planSha256,
    requestedWorkspaceIds,
    outputPolicy: { sourceMaps: "include", archives: "not-assessed", freshness: "absent-before-build" },
    limits: { ...READINESS_BUNDLE_LIMITS },
    entries: requestedWorkspaceIds.map((workspaceId) => ({
      status: "selected",
      workspaceId,
      buildStageId: build.id,
      stageConfigurationSha256: readinessStageConfigurationSha256(plan, build),
      outputRoots: ["dist"],
      productionMode: "operator-declared-production-build",
    })),
  };
  const contextSha256 = context.identity.contentDigest;
  const selectionSha256 = readinessBuiltBundleSelectionSha256(selection);
  const session = await createReadinessBuiltBundleSession({ selection, plan, binding, context, evidence, scan: partialScan });
  const created = await createDisposableTarget(source, { tempParent: scratch });
  if (created.status !== "ready") throw new Error("Schema fixture target unavailable.");
  targets.push(created.target);
  await session.beforeBuild(created.target, build.id);
  const output = join(created.target.targetRoot, "dist", options.outputDir ?? "");
  await mkdir(output, { recursive: true });
  await writeFile(join(output, "client.js"), "globalThis.fixture='public';\n");
  await writeFile(join(output, "client.wasm"), Buffer.from([0, 97, 115, 109]));
  await writeFile(join(output, "style.css"), "body{color:black}\n");

  const admission = createReadinessAdmission(plan, binding, {
    allowTargetInstall: true,
    stageAuthorizations: plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
      stageId: stage.id,
      effect: stage.kind === "install" ? "target-install" as const : "disposable-local" as const,
      source: "bundle delivery schema fixture",
      reason: "The schema fixture writes only inside its owned disposable target.",
      falsifier: "The fixture touches an external service or original source.",
    })),
    approvedEnvNames: [],
    environment: {},
    registerSecret: evidence.registerSecret,
  });
  const receipts = await passedReceipts({ plan, context: evidence, admission, target: created.target });
  const buildReceipt = receipts.find((receipt) => receipt.stageId === build.id)!;
  if (!options.allGap) await session.afterBuild(created.target, buildReceipt, true);
  const cleanup = await cleanupDisposableTarget(created.target);
  // Cleanup was performed above; this explicitly synthetic receipt tests declared failure retention.
  const reportedCleanup = options.failedCleanup && "removal" in cleanup ? {
    ...cleanup, status: "failed" as const,
    removal: { status: "failed" as const, reasonCode: "schema-cleanup-failure", reason: "Synthetic failure receipt.", falsifier: "Retain verified cleanup." },
  } : cleanup;
  const execution = closeReadinessExecutionV1(evidence, { binding, receipts, cleanup: reportedCleanup });
  const readiness = createReadinessArtifactsV1(evidence, { binding, execution });
  const companion = session.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.executionJson });
  if (companion.status !== "ready") throw new Error("Expected a ready schema fixture companion.");
  const expected: ReadinessBuiltBundleExpectationsV1 = {
    companionSha256: companion.sha256,
    descriptorSha256: readiness.descriptorSha256,
    executionSha256: readiness.executionSha256,
    originalPlanSha256: binding.planSha256,
    sourceContentSha256: binding.source.contentSha256,
    sourceGitHead: binding.source.git.status === "present" ? binding.source.git.head : null,
    mechanicalContextSha256: contextSha256,
    selectionSha256,
    requestedWorkspaceIds: [...requestedWorkspaceIds],
  };
  const retainedSource: ReadinessBuiltBundleRetainedSourceV1 = {
    schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "available",
    companionJson: companion.json, expected,
  };
  const paired = assembleReadinessDelivery({
    artifacts: { descriptorJson: readiness.descriptorJson, executionJson: readiness.executionJson },
    bindings: { descriptorSha256: readiness.descriptorSha256, executionSha256: readiness.executionSha256,
      originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256,
      ...(binding.source.git.status === "present" ? { sourceGitHead: binding.source.git.head } : {}) },
  });
  const member = assembleReadinessBuiltBundleDocumentV1(retainedSource, paired);
  return { root, target: source, source: retainedSource, readiness: paired, member, findings: structuredClone(member.delivery.populations.candidateOccurrences.map((candidate) => candidate.finding)) };
}

const meta: ReportMeta = { client: "Retained bundle", subtitle: "schema fixture", date: "2026-09-26", commit: "fixture", auditor: "Harvey", confidential: false, overallHealth: 5, tenantIsolation: "Not fully verified", authModel: "fixture", headline: "Original observations", scope: "retained module reports", methodology: "schema-only local evidence", outOfScope: "live services" };
const otherFinding = (module: AuditModule): Finding => ({ id: `${module}-OTHER`, title: `${module} retained observation`, severity: "Medium", confidence: "Confirmed", category: "Maintainability", taxonomy: `${module} — replay plant`, location: "source.ts:1", status: "Open", evidence: `${module} original observation`, impact: "Measured scope", fix: "Review the original scope", value: 2, ease: 2, safety: 2 });
let serial = 0;
function retention(state: Awaited<ReturnType<typeof fixture>>, planted: Partial<Record<AuditModule, Partial<Finding> | Partial<Finding>[]>> = {}) {
  const root = join(state.root, `retention-${++serial}`); mkdirSync(root);
  const bundle = join(root, "bundle");
  const binding = createAuditReplayBinding(state.target, { mode: "retained-bundle-schema-fixture" });
  const generatedAt = new Date(Date.now() - 1000).toISOString();
  const scopes: AuditEvidenceScope[] = AUDIT_MODULES.map((module) => ({ module, workspace: ".", tier: "orchestrated", surface: "module", wholeModule: true }));
  const reports: ProbeReport[] = scopes.map(({ module }) => module === "M1"
    ? { kind: "not-assessed", reason: "Source and semantic scope remain unassessed; retained bundle candidates are separate.", provenance: "TRIED", falsifier: "Complete the original M1 source and semantic assessment.", findings: structuredClone(prepareFindings(state.findings)) }
    : { kind: "examined", unitsExamined: 1, scope: "schema fixture observation", detail: `${module} retained fixture`, findings: [planted[module]].flat().map((over) => ({ ...otherFinding(module), ...over })), ...(module === "M10" ? { dataMap: {} } : {}) });
  const passes: AuditEvidenceInput[] = scopes.map((scope, index) => {
    const raw = join(root, `${scope.module}-owning-run.json`);
    writeFileSync(raw, JSON.stringify({ module: scope.module, reports: [reports[index]!], commandExecution: { kind: "in-process", reason: "Schema fixture declares no child command." }, commandExecutionReceipts: [],
      ...(scope.module === "M1" ? { builtBundleEvidence: assembleReadinessBuiltBundleCatalogV1({ module: "M1", original: state.member, readiness: state.readiness, reports: [reports[index]!] }) } : {}) }));
    return { scope, generatedAt, producer: { name: `audit-runner:${scope.module}`, version: "schema-fixture" }, result: reports[index]!, rawArtifacts: [raw] };
  });
  const readiness = { carrierJson: `${JSON.stringify(state.readiness, null, 2)}\n`, bindings: state.readiness.bindings };
  const builtBundle = { original: state.member, carrierJson: `${JSON.stringify(state.member.delivery, null, 2)}\n` };
  const input = { binding, scopes, passes, readiness, builtBundle, meta };
  return { root, bundle, target: state.target, input, write: () => writeAuditReplayBundle(bundle, input) };
}

function rewriteManifest(bundle: string, mutate: (row: Record<string, unknown>) => void) {
  const path = join(bundle, "audit-replay.json");
  const row = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  mutate(row); delete row.sha256;
  const canonical = (value: unknown): string => Array.isArray(value) ? `[${value.map(canonical).join(",")}]` : value && typeof value === "object"
    ? `{${Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(",")}}` : JSON.stringify(value);
  row.sha256 = hash(canonical(row)); writeFileSync(path, JSON.stringify(row));
}

describe("source-bound built-bundle retention and actual replay delivery", () => {
  let state: Awaited<ReturnType<typeof fixture>>;
  beforeAll(async () => { state = await fixture(); });

  it("retains exact v2 bytes, all nine independent pins and genuine in-process M1 ownership", async () => {
    const f = retention(state); f.write();
    const manifestBytes = readFileSync(join(f.bundle, "audit-replay.json"));
    const manifest = JSON.parse(manifestBytes.toString("utf8"));
    expect(manifest.schemaVersion).toBe(2);
    expect(readFileSync(join(f.bundle, manifest.builtBundle.carrier.path), "utf8")).toBe(f.input.builtBundle.carrierJson);
    expect(readFileSync(join(f.bundle, manifest.builtBundle.source.companion.path), "utf8")).toBe(state.source.companionJson);
    expect(manifest.builtBundle.source.expected).toEqual(state.source.expected);
    expect(Object.keys(manifest.builtBundle.source.expected)).toHaveLength(9);
    expect(readFileSync(join(f.bundle, manifest.readiness.artifact.path), "utf8")).toBe(f.input.readiness.carrierJson);
    const original = readAuditReplayBundle(f.bundle, f.target, { expectedManifestSha256: hash(manifestBytes) });
    const owner = original.receipts.find((receipt) => receipt.scope.module === "M1")!;
    expect(original.builtBundleOwnership).toEqual({ module: "M1", surface: "built-client-assets", wholeModule: false, ownerReceiptIds: [owner.id] });
    expect(owner.rawArtifacts).toHaveLength(1);
    const catalog = JSON.parse(readFileSync(join(f.bundle, owner.rawArtifacts[0]!.path), "utf8"));
    expect(catalog.commandExecutionReceipts).toEqual([]);
    expect(catalog.builtBundleEvidence.candidates).toEqual([{ captureId: state.member.delivery.populations.candidateOccurrences[0]!.captureId, candidateId: state.findings[0]!.id, occurrence: 0, reportIndex: 0, findingIndex: 0 }]);
    expect(catalog).not.toHaveProperty("manifestSha256");
    expect(original.retainedBuiltBundle?.original).toEqual(state.member);
    const replay = await replayAuditBundle(f.bundle, f.target);
    expect(replay.builtBundle).toEqual(state.member);
    expect(replay.result.findings.filter((row) => row.origin?.producerId === state.findings[0]!.id)).toHaveLength(1);
    expect(replay.result.recorded.filter((row) => row.module === "M1")).toHaveLength(1);
    expect(replay.result.recorded.find((row) => row.module === "M1")?.status).not.toBe("ran");
    expect(replay.retentionIntegrity).toMatchObject({ callerPinned: false, executionAuthenticity: "not-established" });
  });

  // GitLab #3378: the export's folder is judged by its real path.
  it("refuses an export whose folder leads into the audited target", async () => {
    const f = retention(state); f.write();
    const spelled = join(f.root, "spelled");
    mkdirSync(join(spelled, "exports"), { recursive: true });
    mkdirSync(join(state.target, "exports"), { recursive: true });
    const findingsOut = join(plantSteppingLink(spelled, state.target, "exports"), "findings.json");
    await expect(deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut })).rejects.toThrow("Replay exports must not overwrite retained evidence, source or configuration inputs");
  });

  // GitLab #3536: a retained finding that needs cleaning is delivered, and matches itself on a re-audit.
  it("delivers a retained finding that holds this machine's home folder, and matches it again", async () => {
    const f = retention(state, { M2: { evidence: "dial unix:///Users/zz-operator/run/a.sock failed", location: `${state.target}/source.ts:1` } }); f.write();
    const first = join(f.root, "first.json"), again = join(f.root, "again.json"), sarifOut = join(f.root, "again.sarif"), htmlOut = join(f.root, "again.html");
    vi.stubEnv("HOME", "/Users/zz-operator");
    try {
      await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: first });
      await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: again, sarifOut, htmlOut, baselinePath: first });
    } finally { vi.unstubAllEnvs(); }
    for (const path of [first, again, sarifOut, htmlOut]) expect(readFileSync(path, "utf8")).not.toContain("zz-operator");
    const doc = JSON.parse(readFileSync(again, "utf8")) as FindingsDocument;
    const planted = doc.findings.find((row) => row.origin?.producerId === "M2-OTHER")!;
    expect(planted.evidence).toBe("dial unix://[machine path withheld] failed");
    // Both assemblies read one retained run, so a matched pair is a checkpoint; an unmatched one would be unresolved.
    expect(planted.baselineStatus).toBe("checkpoint");
    expect(doc.baseline!.unresolved!.filter((row) => row.origin?.producerId === "M2-OTHER")).toEqual([]);
  });

  it("writes a ledger row and its finding owner under one id", async () => {
    const planted = { id: "M2-/Users/zz-operator/acme/.env", evidence: "stored" };
    const f = retention(state, { M2: [planted, planted] }); f.write();
    const conservationOut = join(f.root, "conservation.json");
    vi.stubEnv("HOME", "/Users/zz-operator");
    try { await deliverAuditReplay({ target: f.target, bundle: f.bundle, conservationOut }); } finally { vi.unstubAllEnvs(); }
    const written = readFileSync(conservationOut, "utf8");
    expect(written).not.toContain("zz-operator");
    const ledger = JSON.parse(written) as { rows: { id: string }[]; findingOwners: { id: string }[] };
    const rows = ledger.rows.filter((row) => row.id.startsWith("M2-"));
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) expect(ledger.findingOwners.map((owner) => owner.id)).toContain(row.id);
  });

  it("delivers every population and one normal candidate through written JSON, SARIF-only and HTML", async () => {
    const f = retention(state); f.write();
    const findingsOut = join(f.root, "findings.json"), sarifOut = join(f.root, "results.sarif"), htmlOut = join(f.root, "report.html");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, sarifOut, htmlOut });
    const doc = JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument;
    // GitLab #3536: the replay replaces its own machine folders before it writes, and says it did.
    expect(doc.machinePathPass).toBe("exact-machine-folders/v1");
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8"));
    const html = readFileSync(htmlOut, "utf8");
    expect(doc.builtBundle).toEqual(state.member);
    expect(doc.readiness).toEqual(state.readiness);
    expect(doc.findings).toHaveLength(AUDIT_MODULES.length);
    expect(doc.findings.filter((row) => row.origin?.producerId === state.findings[0]!.id)).toHaveLength(1);
    for (const module of AUDIT_MODULES.slice(1)) expect(doc.findings.some((row) => row.origin?.producerId === `${module}-OTHER`)).toBe(true);
    expect(sarif.runs[0].properties.harveyBuiltBundle).toEqual(state.member.delivery);
    expect(sarif.runs[0].properties.harveyBuiltBundleSource).toEqual(state.source);
    expect(sarif.runs[0].results.filter((row: { properties: Record<string, unknown> }) => row.properties.harveyBuiltBundleCandidate)).toHaveLength(1);
    for (const population of Object.keys(state.member.delivery.populations)) expect(html).toContain(`data-built-bundle-group="${population}"`);
    expect(html).toContain("scanner-timeout"); expect(html).toContain("Configured bounds (not examined counts)");
    expect(reconcileBuiltBundleHtml(state.member, state.readiness, html).ok).toBe(true);
    const standalone = join(f.root, "standalone.html");
    const renderer = pathToFileURL(resolve("report-template/render.mjs")).href;
    execFileSync(process.execPath, ["--input-type=module", "-e", `import fs from 'node:fs'; import {buildHtml} from ${JSON.stringify(renderer)}; const data=JSON.parse(fs.readFileSync(process.argv[1],'utf8')); fs.writeFileSync(process.argv[2],buildHtml(data));`, findingsOut, standalone], { timeout: 15_000, maxBuffer: 1024 * 1024 });
    expect(reconcileBuiltBundleHtml(state.member, state.readiness, readFileSync(standalone, "utf8")).ok).toBe(true);
    const only = join(f.root, "only.sarif");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, sarifOut: only });
    expect(reconcileBuiltBundleSarif(state.member, state.readiness, doc.findings, JSON.parse(readFileSync(only, "utf8")), { baseUri: f.target }).ok).toBe(true);
  });

  // GitLab#4095: the bundle section prints client text of its own, so it takes the recorded names, and its check reads them.
  it("masks a recorded name in the bundle section, and checks the written page with it", async () => {
    const f = retention(state); f.write();
    const findingsOut = join(f.root, "findings.json");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut });
    const maskedNames = [{ name: "client.wasm", shown: "[REDACTED].wasm" }];
    const html = buildHtml({ ...(JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument), maskedNames });
    expect(html).not.toContain("client.wasm");
    expect(html).toContain("[REDACTED].wasm");
    expect(reconcileBuiltBundleHtml(state.member, state.readiness, html, maskedNames).errors).toEqual([]);
    expect(reconcileBuiltBundleHtml(state.member, state.readiness, html).ok).toBe(false);
  });

  // GitLab#4095: the section prints its population names in attributes without the name step.
  it.each(["candidateOccurrences", "requestedWorkspaces", "selectedRoots"])("renders when a held value is also the population name %s and a folder has that name", async (population) => {
    const root = await mkdtemp(join(tmpdir(), "harvey-bundle-held-"));
    roots.push(root);
    await mkdir(join(root, population));
    const document: FindingsDocument = { meta, findings: [...structuredClone(state.findings), { ...otherFinding("M1"), location: `${population}/a.ts:3`, evidence: `Reads ${population} here` }], builtBundle: state.member, readiness: state.readiness };
    let html: string;
    setDeclaredCredentials([population]);
    try {
      recordMaskedNames(document, treeSecretNames([root]).names);
      html = buildHtml(document);
    } finally {
      setDeclaredCredentials([]);
    }
    expect(document.maskedNames?.map((entry) => entry.name)).toEqual([population]);
    expect(html).toMatch(/<code>\[REDACTED\](~\d+)?\/a\.ts:3<\/code>/);
    expect(html).toMatch(/Reads \[REDACTED\](~\d+)? here/);
    expect(html).toContain(`data-built-bundle-group="${population}"`);
  });

  // GitLab#4371: a decided name form is written over the report's rows. A built-bundle candidate is held to the record
  // its bundle sealed, which a rewritten row would no longer match.
  it("leaves a built-bundle candidate as its sealed record holds it when a name it spells is written over", async () => {
    const value = ["Zq9hunter", "Two7xLm4"].join("");
    const folder = "password=[REDACTED]";
    const sealed = await fixture({ outputDir: folder });
    const root = await mkdtemp(join(tmpdir(), "harvey-bundle-sealed-"));
    roots.push(root);
    await mkdir(join(root, "dist", `password=${value}`), { recursive: true });
    expect(sealed.findings[0]!.location).toContain(`dist/${folder}/`);
    const beside = { ...otherFinding("M1"), location: `dist/${folder}/a.ts:3` };
    const prior: FindingsDocument = { meta, findings: [], maskedNames: [{ name: `password=${value}`, shown: "[REDACTED]" }] };
    const assembled = assembleDeliveredDocument(
      { recorded: [], env: { connected: false, dynamic: false, llm: false }, findings: [...structuredClone(sealed.findings), beside], findingsByModule: {}, meta, readiness: sealed.readiness, builtBundle: sealed.member },
      { treeRoots: [root], baselineRoot: root, baseline: { prior, withheld: new Set() }, validationContext: { expectedBuiltBundle: sealed.member } },
    );
    expect(assembled.errors).toEqual([]);
    const location = (id: string) => assembled.document.findings.find((finding) => finding.origin?.producerId === id)!.location;
    expect(location(sealed.findings[0]!.id)).toBe(sealed.findings[0]!.location);
    // The same spelling in a row nothing sealed takes the decided form.
    expect(location(beside.id)).toMatch(/^dist\/\[REDACTED\](~\d+)?\/a\.ts:3$/);
    // The written page's own checks against the sealed record pass on the rewritten report.
    const { document } = assembled;
    const html = buildHtml(document);
    expect(reconcileBuiltBundleHtml(sealed.member, sealed.readiness, html, document.maskedNames).errors).toEqual([]);
    expect(reconcileBuiltBundleFindingsHtml(sealed.member, sealed.readiness, document.findings, html, { treeRoots: [root], baseline: document.baseline, maskedNames: document.maskedNames }).errors).toEqual([]);
  });

  // GitLab #3416: the renderer withholds a prior audit's label that names a machine path, so the written page is checked
  // against the document the renderer read.
  it("delivers HTML against a baseline whose commit names a machine path", async () => {
    const f = retention(state); f.write();
    const baselinePath = join(f.root, "prior.json"), htmlOut = join(f.root, "report.html");
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut: baselinePath });
    const prior = JSON.parse(readFileSync(baselinePath, "utf8")) as FindingsDocument;
    prior.meta.commit = "/Users/operator-marker/checkout";
    writeFileSync(baselinePath, JSON.stringify(prior));
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, baselinePath, htmlOut });
    const html = readFileSync(htmlOut, "utf8");
    expect(html).toContain("[withheld: this text holds what reads as a machine file path]");
    expect(html).not.toContain("operator-marker");
  });

  // GitLab #3222: the replay assembly wrote its --out ledger, and chose the M2 tenant-isolation wording, from the raw
  // recorded statuses while its own document carried the derived ones.
  // GitLab #3238: with M2 short the cover is derived from the document (an M2 cross-tenant row the probe graded Confirmed is
  // added beside the notice), whatever the operator wrote.
  // GitLab#3249: this retention's M1 did not run, so no listed tenant-scoping step did and the cover is derived either way.
  it.each([["M5", "an M5 notice", false, "Verified — tenants isolated"], ["M2", "an M2 notice", true, "Verified — tenants isolated"], ["M2", "an M2 notice", true, "GAPS FOUND IN SOURCE AND IN LIVE PROBES"], ["M5", "an M5 notice", false, "GAPS FOUND IN SOURCE AND IN LIVE PROBES"]] as const)("reads %s as Partial in --out and the metadata when %s is core-not-run (M2 wording rule %s, operator wrote %j)", async (module, _label, wording, written) => {
    const notice = { coverageClass: "core-not-run" as const };
    const crossTenant = { id: "M2-APP-XTENANT-BOLA", title: "Tenant A reads tenant B", category: "Dynamic pen-test (M2)", taxonomy: "M2 — App-route / cross-tenant (BOLA)", confidence: "Confirmed" as const, severity: "High" as const };
    const planted = { [module]: module === "M2" ? [notice, crossTenant] : notice };
    const f = retention(state, planted); f.write();
    const findingsOut = join(f.root, "findings.json"), coverageOut = join(f.root, "ledger.json"), metaPath = join(f.root, "verified-meta.json");
    // GitLab #3238: the operator's own sentence claims verification; the assembler keeps it unless M2 reads short.
    writeFileSync(metaPath, JSON.stringify({ ...meta, tenantIsolation: written }));
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, coverageOut, metaPath });
    const doc = JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument;
    const ledger = JSON.parse(readFileSync(coverageOut, "utf8")) as { module: string; status: string }[];
    expect(doc.coverage!.find((row) => row.module === module)!.status).toBe("partial");
    expect(ledger.find((row) => row.module === module)!.status).toBe("partial");
    for (const row of doc.coverage!) expect(ledger.find((entry) => entry.module === row.module)!.status).toBe(row.status);
    expect(doc.meta.tenantIsolation).toBe(wording ? "Gaps found — not fully verified (see M1 and M2 scope)" : "Not fully verified — see M1 scope");
  });

  // GitLab #3238 (214-R3-1): an M2 notice with no cross-tenant row beside it is not an isolation gap, whatever the operator wrote.
  it("reads not fully verified when the only M2 row is the core-not-run notice (operator wrote a gaps sentence)", async () => {
    const f = retention(state, { M2: { coverageClass: "core-not-run" } }); f.write();
    const findingsOut = join(f.root, "findings.json"), metaPath = join(f.root, "gaps-meta.json");
    writeFileSync(metaPath, JSON.stringify({ ...meta, tenantIsolation: "GAPS FOUND IN SOURCE AND IN LIVE PROBES" }));
    await deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, metaPath });
    const doc = JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument;
    expect(doc.coverage!.find((row) => row.module === "M2")!.status).toBe("partial");
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 and M2 scope");
  });

  it.each(["all-gap", "failed-cleanup"])("preserves available %s evidence without inventing full M1 credit", async (kind) => {
    const current = await fixture({ allGap: kind === "all-gap", failedCleanup: kind === "failed-cleanup" });
    const f = retention(current); f.write();
    const replay = await replayAuditBundle(f.bundle, f.target);
    expect(replay.builtBundle.source.availability).toBe("available");
    expect(replay.builtBundle).toEqual(current.member);
    expect(replay.result.recorded.find((row) => row.module === "M1")?.status).not.toBe("ran");
    if (kind === "all-gap") expect(replay.builtBundle.delivery).toMatchObject({ availability: "available", coverage: { status: "not-assessed", unitsExamined: 0 }, populations: { candidateOccurrences: [] } });
    else expect(replay.readiness).toMatchObject({ state: "available", execution: { cleanup: { status: "failed" } } });
  });

  it("refuses typed sidebands without the exact original M1 owning catalog and keeps the raw-artifact guard", () => {
    for (const defect of ["missing-reference", "wrong-module", "coordinate", "observation", "extra-raw", "missing-sideband"] as const) {
      const f = retention(state);
      const pass = f.input.passes[0]!;
      const path = pass.rawArtifacts[0] as string;
      const owner = JSON.parse(readFileSync(path, "utf8"));
      if (defect === "missing-reference") delete owner.builtBundleEvidence;
      if (defect === "wrong-module") owner.builtBundleEvidence.module = "M2";
      if (defect === "coordinate") owner.builtBundleEvidence.candidates[0].findingIndex = 1;
      if (defect === "observation") { owner.reports[0].findings[0].evidence = "Different original observation"; pass.result = owner.reports[0]; }
      writeFileSync(path, JSON.stringify(owner));
      if (defect === "extra-raw") { const extra = join(f.root, "unowned-companion.json"); writeFileSync(extra, state.source.companionJson); pass.rawArtifacts.push(extra); }
      if (defect === "missing-sideband") {
        const { builtBundle, ...input } = f.input;
        expect(builtBundle).toBeDefined();
        expect(() => writeAuditReplayBundle(f.bundle, input)).toThrow(/original source/);
      } else expect(() => f.write(), defect).toThrow();
    }
  });

  it("rechecks exact ownership, source pins and paired bytes after an internally rehashed import", () => {
    const defects = ["null", "unknown", "version", "availability", "source", "carrier", "pair", "owner", "duplicate-owner", ...Object.keys(state.source.expected)] as const;
    // MEASURED 2026-10-28 by running readAuditReplayBundle over each defect on main (5d71a508c); each line names the
    // production check that refuses it. A defect added to the list without a line here fails as `undefined`.
    const expectedRefusal: Record<string, string> = {
      null: "Malformed retained bundle object",
      unknown: "Malformed retained bundle fields",
      version: "Unsupported retained built-bundle member",
      availability: "Malformed retained bundle fields",
      source: "Malformed retained bundle fields",
      carrier: "Malformed retained bundle fields",
      pair: "Invalid built-bundle document: available source requires available readiness.",
      owner: "Retained built-bundle ownership differs from its original M1 reports",
      "duplicate-owner": "Retained built-bundle ownership differs from its original M1 reports",
      companionSha256: "Invalid built-bundle evidence: companion byte binding.",
      descriptorSha256: "Invalid built-bundle document: readiness descriptorSha256 cross-join.",
      executionSha256: "Invalid built-bundle document: readiness executionSha256 cross-join.",
      originalPlanSha256: "Invalid built-bundle document: readiness originalPlanSha256 cross-join.",
      sourceContentSha256: "Invalid built-bundle document: readiness sourceContentSha256 cross-join.",
      sourceGitHead: "Invalid built-bundle document: readiness Git cross-join.",
      mechanicalContextSha256: "Invalid built-bundle evidence: companion source/plan binding.",
      selectionSha256: "Invalid built-bundle evidence: selection digest/population binding.",
      requestedWorkspaceIds: "Invalid built-bundle evidence: selection digest/population binding.",
    };
    // The written bundle is identical for every defect; write it once and corrupt a byte-for-byte copy,
    // so each case pays one rewrite and one read instead of a full fixture build and write (#1561).
    const pristine = retention(state); pristine.write();
    for (const defect of defects) {
      const f = { ...pristine, bundle: join(pristine.root, `defect-${defect}`) };
      cpSync(pristine.bundle, f.bundle, { recursive: true });
      rewriteManifest(f.bundle, (manifest) => {
        const member = manifest.builtBundle as Record<string, unknown>;
        const source = member.source as Record<string, unknown>;
        const owner = member.ownership as { ownerReceiptIds: string[] };
        if (defect === "null") manifest.builtBundle = null;
        else if (defect === "unknown") member.unknown = true;
        else if (defect === "version") member.schemaVersion = 2;
        else if (defect === "availability") source.availability = "invented";
        else if (defect === "source") delete member.source;
        else if (defect === "carrier") delete member.carrier;
        else if (defect === "pair") delete manifest.readiness;
        else if (defect === "owner") owner.ownerReceiptIds = ["f".repeat(64)];
        else if (defect === "duplicate-owner") owner.ownerReceiptIds.push(owner.ownerReceiptIds[0]!);
        else (source.expected as Record<string, unknown>)[defect] = defect === "sourceGitHead" ? "f".repeat(40) : defect === "requestedWorkspaceIds" ? ["workspace:forged"] : "f".repeat(64);
      });
      // Name the check that refused, not just that something did: another layer still throws when one
      // check is removed, and a crash (TypeError) from a skipped check must not count as a refusal (#1563).
      let refusal: unknown;
      try { readAuditReplayBundle(f.bundle, f.target); } catch (error) { refusal = error; }
      expect(refusal, `${defect} was not refused`).toBeInstanceOf(Error);
      expect(refusal, `${defect} crashed instead of being refused`).not.toBeInstanceOf(TypeError);
      expect((refusal as Error).message, defect).toBe(expectedRefusal[defect]);
    }
  });

  // The written bundle is identical for every population; write it once, lazily, and corrupt a
  // byte-for-byte copy, so each case pays one copy and one read. One test per population yields to the
  // worker's RPC channel between cases: a single loop held the event loop ~14 s on a busy host (#1646).
  let lossBundle: ReturnType<typeof retention> | undefined;
  const pristine = () => lossBundle ??= (() => { const f = retention(state); f.write(); return f; })();

  it("covers every population the delivery names", () => {
    expect(Object.keys(state.member.delivery.populations).sort()).toEqual([...BUILT_BUNDLE_POPULATION_NAMES].sort());
  });

  it.each(BUILT_BUNDLE_POPULATION_NAMES)("rejects loss of the %s population even after carrier byte refs and its ledger are resealed", (population) => {
    const base = pristine();
    const f = { ...base, bundle: join(base.root, `loss-${population}`) };
    cpSync(base.bundle, f.bundle, { recursive: true });
    const carrier = JSON.parse(f.input.builtBundle.carrierJson);
    expect(carrier.populations[population].length, population).toBeGreaterThan(0);
    carrier.populations[population].pop();
    const ledger = carrier.ledger.find((row: { population: string }) => row.population === population);
    ledger.produced = carrier.populations[population].length; ledger.delivered = ledger.produced;
    const bytes = JSON.stringify(carrier), sha256 = hash(bytes);
    writeFileSync(join(f.bundle, "raw", sha256), bytes);
    rewriteManifest(f.bundle, (row) => { (row.builtBundle as { carrier: unknown }).carrier = { path: `raw/${sha256}`, sha256, bytes: Buffer.byteLength(bytes) }; });
    // Name the layer: with the projection check removed another built-bundle check still throws (#1563).
    expect(() => readAuditReplayBundle(f.bundle, f.target), population).toThrow("Invalid built-bundle delivery: projection mismatch.");
  });

  it("rejects a resealed carrier whose examined-unit count was raised", () => {
    const fresh = retention(state);
    const carrier = JSON.parse(fresh.input.builtBundle.carrierJson); carrier.coverage.unitsExamined += 1;
    fresh.input.builtBundle.carrierJson = JSON.stringify(carrier);
    expect(() => fresh.write()).toThrow(/built-bundle/i);
  });

  it("rejects new typed byte references to symlinks, hardlinks, oversized files and escaping paths", () => {
    for (const defect of ["symlink", "hardlink", "oversized", "escaping", "length"] as const) {
      const f = retention(state); f.write();
      const manifest = JSON.parse(readFileSync(join(f.bundle, "audit-replay.json"), "utf8"));
      const ref = manifest.builtBundle.source.companion;
      const path = join(f.bundle, ref.path);
      if (defect === "symlink") { const copy = join(f.root, "companion-copy"); writeFileSync(copy, readFileSync(path)); rmSync(path); symlinkSync(copy, path); }
      if (defect === "hardlink") linkSync(path, join(f.root, "companion-hardlink"));
      if (defect === "oversized") truncateSync(path, 64 * 1024 ** 2 + 1);
      if (defect === "escaping" || defect === "length") rewriteManifest(f.bundle, (row) => {
        const member = row.builtBundle as { source: { companion: { path: string; bytes: number } } };
        if (defect === "escaping") member.source.companion.path = "../outside";
        else member.source.companion.bytes += 1;
      });
      expect(() => readAuditReplayBundle(f.bundle, f.target), defect).toThrow();
    }
  });

  it.each(["carrier", "companion", "readiness"])("requires fatal UTF-8 decoding for retained %s bytes", (role) => {
    const f = retention(state); f.write();
    const bytes = Buffer.from([0xff]); const sha256 = hash(bytes);
    writeFileSync(join(f.bundle, "raw", sha256), bytes);
    rewriteManifest(f.bundle, (row) => {
      const reference = { path: `raw/${sha256}`, sha256, bytes: bytes.length };
      const member = row.builtBundle as { carrier: unknown; source: { companion: unknown } };
      if (role === "carrier") member.carrier = reference;
      else if (role === "companion") member.source.companion = reference;
      else (row.readiness as { artifact: unknown }).artifact = reference;
    });
    expect(() => readAuditReplayBundle(f.bundle, f.target)).toThrow(/encoded data|UTF-8|encoding/i);
  });

  it("preserves an external original manifest pin against internally consistent carrier-byte resealing", () => {
    const f = retention(state); f.write();
    const pin = hash(readFileSync(join(f.bundle, "audit-replay.json")));
    const bytes = f.input.builtBundle.carrierJson + "\n"; const sha256 = hash(bytes);
    writeFileSync(join(f.bundle, "raw", sha256), bytes);
    rewriteManifest(f.bundle, (row) => { (row.builtBundle as { carrier: unknown }).carrier = { path: `raw/${sha256}`, sha256, bytes: Buffer.byteLength(bytes) }; });
    expect(readAuditReplayBundle(f.bundle, f.target).builtBundle).toEqual(state.member);
    expect(() => readAuditReplayBundle(f.bundle, f.target, { expectedManifestSha256: pin })).toThrow(/independently retained byte pin/);
  });

  it.each(["json-source", "json-candidate", "sarif-carrier", "sarif-result", "html-population", "html-reason"])("rejects %s corruption in the actual just-written artifact", async (kind) => {
    const f = retention(state); f.write();
    const findingsOut = join(f.root, "tampered.json"), sarifOut = join(f.root, "tampered.sarif"), htmlOut = join(f.root, "tampered.html");
    sabotage.afterRender = () => {
      if (kind.startsWith("json-")) {
        const doc = JSON.parse(readFileSync(findingsOut, "utf8"));
        if (kind === "json-source") delete doc.builtBundle.source;
        else doc.findings = doc.findings.filter((finding: Finding) => finding.origin?.producerId !== state.findings[0]!.id);
        writeFileSync(findingsOut, JSON.stringify(doc));
      } else if (kind.startsWith("sarif-")) {
        const log = JSON.parse(readFileSync(sarifOut, "utf8"));
        if (kind === "sarif-carrier") delete log.runs[0].properties.harveyBuiltBundle;
        else log.runs[0].results = log.runs[0].results.filter((row: { properties: Record<string, unknown> }) => !row.properties.harveyBuiltBundleCandidate);
        writeFileSync(sarifOut, JSON.stringify(log));
      } else {
        const html = readFileSync(htmlOut, "utf8");
        const altered = kind === "html-population"
          ? html.replace(/<article data-built-bundle-population="candidateOccurrences"[^>]*>[\s\S]*?<\/article>/, "")
          : html.replace(/(<span data-built-bundle-field="[^"]*&quot;reason&quot;[^"]*" data-built-bundle-type="string">)[^<]*/, "$1Changed visible reason");
        expect(altered).not.toBe(html); writeFileSync(htmlOut, altered);
      }
    };
    await expect(deliverAuditReplay({ target: f.target, bundle: f.bundle, findingsOut, sarifOut, htmlOut })).rejects.toThrow(/Written replay/);
  });

  it("rebundles the selected original member, exact pair and original pin/time lineage", async () => {
    const f = retention(state); f.write();
    const sourcePin = hash(readFileSync(join(f.bundle, "audit-replay.json")));
    const original = readAuditReplayBundle(f.bundle, f.target, { expectedManifestSha256: sourcePin });
    const recipe = join(f.root, "recipe.json"), out = join(f.root, "repacked");
    writeFileSync(recipe, JSON.stringify({ target: f.target, expectedRevision: original.manifest.binding.target.revision, effectiveConfig: original.manifest.binding.effectiveConfig, scopes: original.manifest.scopes,
      passes: original.receipts.map((receipt) => ({ bundle: f.bundle, receiptId: receipt.id, expectedManifestSha256: sourcePin })) }));
    await bundleAuditEvidenceRecipe(recipe, out);
    const copied = readAuditReplayBundle(out, f.target);
    expect(copied.retainedBuiltBundle?.carrierJson).toBe(f.input.builtBundle.carrierJson);
    expect(copied.builtBundle.source).toEqual(state.source);
    expect(copied.retainedReadiness).toEqual(f.input.readiness);
    expect(copied.retainedBuiltBundle?.imports).toEqual([{ schemaVersion: 1, kind: "harvey-replay-built-bundle-import", manifestSha256: sourcePin, callerPinned: true,
      manifestGeneratedAt: original.manifest.generatedAt, bindingSha256: original.receipts[0]!.bindingSha256, carrierSha256: original.manifest.builtBundle!.carrier.sha256,
      companionSha256: state.source.expected.companionSha256, ownerReceipts: [{ id: original.receipts[0]!.id, generatedAt: original.receipts[0]!.generatedAt, producer: original.receipts[0]!.producer }], executionAuthenticity: "not-established" }]);
    expect(copied.retentionIntegrity).toMatchObject({ callerPinned: false, executionAuthenticity: "not-established" });
    expect(copied.receipts.map((receipt) => receipt.generatedAt)).toEqual(original.receipts.map((receipt) => receipt.generatedAt));
  });

  it("keeps unmatched prior bundle candidates unresolved through a source-only baseline replay", async () => {
    const prior = retention(state); prior.write();
    const baselinePath = join(prior.root, "baseline.json");
    await deliverAuditReplay({ target: prior.target, bundle: prior.bundle, findingsOut: baselinePath });
    const current = retention(state);
    const original = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
    const report = current.input.passes[0]!.result;
    report.findings = [];
    const ownerPath = current.input.passes[0]!.rawArtifacts[0] as string;
    writeFileSync(ownerPath, JSON.stringify({ module: "M1", reports: [report], commandExecution: { kind: "in-process", reason: "Source-only baseline fixture" }, commandExecutionReceipts: [],
      builtBundleEvidence: assembleReadinessBuiltBundleCatalogV1({ module: "M1", original, reports: [report] }) }));
    current.input.builtBundle = { original, carrierJson: JSON.stringify(original.delivery) };
    current.write();
    const findingsOut = join(current.root, "compared.json");
    await deliverAuditReplay({ target: current.target, bundle: current.bundle, findingsOut, baselinePath });
    const doc = JSON.parse(readFileSync(findingsOut, "utf8")) as FindingsDocument;
    expect(doc.builtBundle).toEqual(original);
    expect(doc.baseline?.resolved).not.toContainEqual(expect.objectContaining({ origin: expect.objectContaining({ producerId: state.findings[0]!.id }) }));
    expect(doc.baseline?.unresolved).toContainEqual(expect.objectContaining({ origin: expect.objectContaining({ producerId: state.findings[0]!.id }), baselineReason: expect.stringContaining("absence is not remediation") }));
  });
});

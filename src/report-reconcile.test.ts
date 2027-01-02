// #1158: the last two seams before the client's eyes — dedup and the JSON→report renderer.
//
//   1. dedupeFindings (src/audit-report.ts) DROPS byte-identical duplicates. If it collapsed
//      DISTINCT near-duplicates (same rule, different location/tenant/occurrence — the #935/#1081
//      shape) it would silently remove real findings while the conservation ledger счита them
//      legitimately "deduped". These tests pin that it collapses only byte-identical rows and never
//      over-collapses a distinct set.
//   2. buildHtml (report-template/render.mjs) partitions every finding into exactly one rendered
//      section (live / N/A / review-flagged) — #1083. A finding in findings.json that lands in no
//      section is a silent client-facing drop. reconcileRender walks the document and asserts each
//      finding reaches the rendered HTML; the negative controls prove it FAILS LOUD when one doesn't.
//
// Deterministic (no Chromium): buildHtml produces the HTML the PDF is printed from, so a finding
// present in the HTML is present in the deliverable. The real end-to-end PDF render was exercised
// manually against a 22-finding synthetic fixture during #1158; this pins the invariant in CI.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { dedupeFindings } from "./audit-report.js";
import { validateFindings } from "./findings.js";
import type { Finding, FindingsDocument } from "./findings.js";
import { admitStoredReport, buildHtml, reconcileBuiltBundleFindingsHtml } from "../report-template/render.mjs";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { importGraphNotAssessedRows } from "./scan/import-graph-scope.js";
import { builtBundleSection, readinessSection, reconcileBuiltBundleHtml, reconcileReadinessDiffHtml, reconcileReadinessHtml, esc } from "../report-template/sections.mjs";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { admitReadinessStage, bindReadinessPlanV1, createReadinessAdmission } from "./audit-readiness-authority.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { closeReadinessExecutionV1, createReadinessFailureReceipt, createReadinessImplicitReceipt, createReadinessNotAssessedReceipt, createReadinessProcessReceipt, createReadinessReceiptContext, prepareReadinessSpawn, readinessStageConfigurationSha256, type ReadinessProcessEvidenceV1, type ReadinessProcessLimitsV1, type StageReceiptV1 } from "./audit-readiness-receipts.js";
import { assembleReadinessDelivery, type ReadinessEvidenceDeliveryV1 } from "./audit-readiness-delivery.js";
import { READINESS_POPULATIONS } from "./readiness-conservation.js";
import { applyBaseline, type ReadinessDiff } from "./audit-diff.js";
import { createReadinessBuiltBundleSession, READINESS_BUNDLE_LIMITS, readinessBuiltBundleSelectionSha256, type ReadinessBuiltBundleExpectationsV1, type ReadinessBuiltBundleSelectionV1 } from "./audit-readiness-bundles.js";
import { BUILT_BUNDLE_POPULATION_NAMES } from "./audit-built-bundle-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleRetainedSourceV1 } from "./audit-built-bundle-evidence.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { BUILT_BUNDLE_SCAN_LIMITS, type BuiltBundleScanInput, type BuiltBundleScanResult } from "./scan/built-bundle-secrets.js";
import { reconcileBuiltBundleSarif, toSarif } from "./sarif.js";
import { setDeclaredCredentials } from "./secret-redact.js";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { capturePublicProblems, NEUTRAL_ROOT, pathRulesOf, pdfProblems, sampleKeyEvidence, sampleOutputs, sampleEvidence, sampleProblems, SAMPLE_FILES, type SampleCapture, type SampleManifest } from "./sample-report.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));
// The #1417 wording (operator ruling 2026-10-17) every row but a method note keeps (GitLab #3157, src/coverage-presentation.mjs).
const NOT_ASSESSED_CWE_LABEL = "Weakness class, named for reference only — NOT assessed on this target";

// GitLab #1453: the shipping CWE map records the built-bundle candidate taxonomy as no-CWE, so a candidate
// carries no CWE today. This switch maps it (off by default, so every other test sees the real map) to
// render the state a future CWE decision for that taxonomy would produce.
const cweMap = vi.hoisted(() => ({ mapCandidateTaxonomy: false }));
vi.mock("./cwe-map.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./cwe-map.js")>();
  return {
    ...actual,
    classifyFindingCwe: (finding: Parameters<typeof actual.classifyFindingCwe>[0]) => cweMap.mapCandidateTaxonomy && finding.taxonomy === "Client-inlined secret — pattern candidate"
      ? { kind: "cwe" as const, cwe: ["CWE-798: Use of Hard-coded Credentials"], owasp: ["A07:2021 - Identification and Authentication Failures"] }
      : actual.classifyFindingCwe(finding),
  };
});

// Schema-only companion fixture: no target command, scanner binary or container runs.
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

async function fixture(options: { allGap?: boolean; failedCleanup?: boolean; toolchainUnderRoot?: boolean } = {}) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "harvey-bundle-delivery-")));
  roots.push(root);
  const source = join(root, "source");
  const scratch = join(root, "scratch");
  await Promise.all([
    mkdir(join(source, "apps", "one"), { recursive: true }),
    mkdir(join(source, "apps", "two"), { recursive: true }),
    mkdir(scratch),
    ...(options.toolchainUnderRoot ? [mkdir(join(root, "toolchain"))] : []),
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
    limits: { ...READINESS_BUNDLE_LIMITS, maxFiles: 16, maxDepth: 6, maxFileBytes: 4096, maxTotalBytes: 8192 },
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
  await mkdir(join(created.target.targetRoot, "dist"));
  await writeFile(join(created.target.targetRoot, "dist", "client<&>.js"), "globalThis.fixture='public';\n");
  await writeFile(join(created.target.targetRoot, "dist", "client.wasm"), Buffer.from([0, 97, 115, 109]));
  await writeFile(join(created.target.targetRoot, "dist", "style.css"), "body{color:black}\n");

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
    ...(options.toolchainUnderRoot ? { toolchainPath: join(root, "toolchain") } : {}),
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
  return { root, source: retainedSource, readiness: paired, member, findings: structuredClone(member.delivery.populations.candidateOccurrences.map((candidate) => candidate.finding)) };
}

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "F-1", title: "A finding", severity: "High", confidence: "Confirmed",
  category: "Security", taxonomy: "M1-RULE", location: "src/a.ts:1", status: "Open",
  evidence: "ev", impact: "imp", fix: "fix", value: 3, ease: 3, safety: 3, ...over,
});

const doc = (findings: Finding[], over: Partial<FindingsDocument> = {}): FindingsDocument => ({
  meta: {
    client: "SYNTHETIC", subtitle: "reconcile", date: "2026-07-26", commit: "abc1234", auditor: "Harvey",
    confidential: false, overallHealth: 6, tenantIsolation: "Verified", authModel: "Supabase",
    headline: "test", scope: "synthetic", methodology: "ten modules", outOfScope: "infra",
  },
  findings,
  ...over,
});

// The renderer's own partition (report-template/render.mjs buildHtml): a live/N/A finding renders by
// id; a reviewFlagOnly finding renders by location (the review-for-nested-PII table has no id cell).
// Returns the findings whose identifying token is absent from the HTML — i.e. silently dropped.
function reconcileRender(document: FindingsDocument, html: string): string[] {
  return document.findings
    .filter((f) => !html.includes(f.reviewFlagOnly ? f.location : f.id))
    .map((f) => f.id);
}

/** Schema fixture only. It performs no target command or installation. */
async function readinessRenderFixture(members = ["a", "b"], failed = true, testCommand = "node test.cjs"): Promise<ReadinessEvidenceDeliveryV1> {
  const root = mkdtempSync(join(tmpdir(), "harvey-readiness-render-"));
  try {
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "Private <readiness> & fixture", packageManager: "npm@10.9.2", workspaces: ["apps/*"], scripts: { postinstall: "prisma generate", build: "node build.cjs", test: "node test.cjs" } }));
    writeFileSync(join(root, "package-lock.json"), '{"lockfileVersion":3,"packages":{}}');
    for (const name of members) {
      mkdirSync(join(root, "apps", name), { recursive: true });
      writeFileSync(join(root, "apps", name, "package.json"), JSON.stringify({ name, scripts: { build: "node build.cjs", test: name === "a" ? testCommand : "node test.cjs" } }));
    }
    const plan = discoverReadinessPlan(root);
    const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(root));
    const context = createReadinessReceiptContext(plan, { approvedEnvNames: [], environment: {} });
    const receipts = plan.stages.map((stage) => {
      const diagnostic = { reasonCode: "private-render-fixture", reason: `PRIVATE_REASON<${stage.id}>& held at the producer.`, provenance: [`PRIVATE_PROVENANCE ${stage.id}`], falsifier: `PRIVATE_FALSIFIER ${stage.id}: retain the authorized observation.`, assessedAt: "2026-09-26T00:00:00.000Z" };
      return failed && stage.kind === "test" && stage.workspaceId === "workspace:apps/a"
        ? createReadinessFailureReceipt(context, stage.id, diagnostic)
        : createReadinessNotAssessedReceipt(context, stage.id, { ...diagnostic, blockedByStageIds: stage.prerequisiteStageIds });
    });
    const execution = closeReadinessExecutionV1(context, { binding, receipts, cleanup: { status: "not-required", root: null, reason: "PRIVATE_CLEANUP: this schema fixture executed no target command." } });
    const pair = createReadinessArtifactsV1(context, { binding, execution });
    return assembleReadinessDelivery({
      artifacts: { descriptorJson: pair.descriptorJson, executionJson: pair.executionJson },
      bindings: { descriptorSha256: pair.descriptorSha256, executionSha256: pair.executionSha256, originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 },
      rawPlanExport: { status: "not-assessed", reasonCode: "private-declared-decision", reason: "PRIVATE_RAW_PLAN: declared by the fixture caller, not attested by the paired artifacts.", provenance: ["private fixture producer declaration"], falsifier: "Retain a complete producer decision with an independently pinned carrier." },
    });
  } finally { rmSync(root, { recursive: true, force: true }); }
}

describe("readiness JSON to actual rendered populations (#1898)", () => {
  let readiness: ReadinessEvidenceDeliveryV1;
  let html: string;
  beforeAll(async () => {
    readiness = await readinessRenderFixture();
    html = buildHtml({ ...doc([finding()]), readiness });
  });

  it("conserves all five populations and shows each shared-stage reference without multiplying receipts", () => {
    const reconciled = reconcileReadinessHtml(readiness, html);
    expect(reconciled.ok, reconciled.errors.join("\n")).toBe(true);
    expect(readiness.unitsExamined).toMatchObject({ workspaces: 3, uniqueStages: 16, workspaceStageEdges: 18, receiptOccurrences: 16, artifactReferences: 2 });
    for (const name of READINESS_POPULATIONS) {
      expect(reconciled.ledger?.populations[name]).toEqual({ produced: readiness.populations[name].length, delivered: readiness.populations[name].length, accountedFor: 0 });
    }
    expect(html.match(/data-readiness-id="receipt:stage:workspace:root:install:1"/g)).toHaveLength(1);
    expect(html).toContain("workspace:apps/a / test: Failed");
    expect(html).toContain("workspace:apps/b / install: Not assessed");
    for (const receipt of readiness.execution.stages) {
      if (receipt.status === "passed") throw new Error("fixture does not claim target execution");
      expect(html).toContain(esc(receipt.diagnostic.reason));
      expect(html).toContain(esc(receipt.diagnostic.falsifier));
      expect(html).toContain(esc(receipt.diagnostic.provenance[0]));
    }
    expect(html).toContain("PRIVATE_CLEANUP");
    expect(html).toContain("PRIVATE_RAW_PLAN");
    expect(html).not.toContain("<readiness>");
    expect(reconcileRender(doc([finding()]), html)).toEqual([]);
  });

  for (const population of READINESS_POPULATIONS) {
    it(`${population}: rejects loss, duplication, gain and content replacement in emitted rows`, () => {
      const pattern = new RegExp(`<article data-readiness-population="${population}"[^>]*>[\\s\\S]*?<\\/article>`);
      const original = pattern.exec(html)?.[0];
      expect(original).toBeDefined();
      const changed = original!.replace(/(data-readiness-type="string">)[^<]*/, "$1PRIVATE_SWAPPED_CONTENT");
      expect(changed).not.toBe(original);
      for (const broken of [
        html.replace(original!, ""),
        html.replace(original!, original! + original!),
        html.replace(original!, original! + original!.replace(/data-readiness-id="[^"]*"/, 'data-readiness-id="invented-private-unit"')),
        html.replace(original!, changed),
      ]) {
        const result = reconcileReadinessHtml(readiness, broken);
        expect(result.ok).toBe(false);
        expect(result.errors.some((error) => error.includes(population))).toBe(true);
      }
    });
  }

  it("detects reason replacement in one edge even while its original reason survives elsewhere", () => {
    const row = readiness.execution.stages.find((receipt) => receipt.workspaceId === "workspace:apps/a" && receipt.kind === "test")!;
    if (row.status === "passed") throw new Error("expected fixture failure");
    const reason = esc(row.diagnostic.reason);
    const broken = html.replace(reason, "Not applicable in context.");
    expect(broken).not.toBe(html);
    expect(broken).toContain(reason);
    const result = reconcileReadinessHtml(readiness, broken);
    expect(result.errors).toContainEqual(expect.stringContaining("workspaceStageEdges"));
    expect(result.ok).toBe(false);
  });

  it("rejects a false passed heading even when the detailed failed receipt remains intact", () => {
    const broken = html.replace("workspace:apps/a / test: Failed", "workspace:apps/a / test: Passed");
    expect(broken).not.toBe(html);
    expect(reconcileReadinessHtml(readiness, broken).errors).toContainEqual(expect.stringContaining("status heading changed"));
  });

  it("rejects original reason swaps even when counts and whole-document text remain unchanged", () => {
    const rows = readiness.execution.stages.filter((receipt) => receipt.status !== "passed").slice(0, 2);
    const [a, b] = rows.map((receipt) => esc(receipt.diagnostic.reason));
    const broken = html.replace(a!, "PRIVATE_SWAP_HOLDER").replace(b!, a!).replace("PRIVATE_SWAP_HOLDER", b!);
    expect(broken).not.toBe(html);
    expect(broken).toContain(a);
    expect(broken).toContain(b);
    expect(reconcileReadinessHtml(readiness, broken).ok).toBe(false);
  });

  it("checks rendered cleanup, original source, bounds and declared accounting independently", () => {
    for (const attribute of ["data-readiness-metadata", "data-readiness-accounting"]) {
      const pattern = new RegExp(`<article ${attribute}>[\\s\\S]*?<\\/article>`);
      const original = pattern.exec(html)?.[0];
      expect(original).toBeDefined();
      const broken = html.replace(original!, "");
      expect(reconcileReadinessHtml(readiness, broken).ok).toBe(false);
    }
    const broken = html.replace("PRIVATE_CLEANUP: this schema fixture executed no target command.", "Cleanup passed");
    expect(reconcileReadinessHtml(readiness, broken).ok).toBe(false);
  });

  it("the shipping consumer refuses incomplete, replaced and unknown carrier content before producing HTML", () => {
    const mutations: ((value: ReadinessEvidenceDeliveryV1) => void)[] = [
      (value) => { (value as unknown as { schemaVersion: number }).schemaVersion = 999; },
      (value) => { value.descriptor.workspaces.pop(); },
      (value) => { value.descriptor.stages.pop(); },
      (value) => { value.execution.stages.pop(); },
      (value) => { value.execution.stages.push(value.execution.stages[0]!); },
      (value) => { value.artifactReferences.pop(); },
      (value) => { const row = value.execution.stages[0]!; if (row.status !== "passed") row.diagnostic.reason = "Not applicable in context."; },
    ];
    for (const mutate of mutations) {
      const altered = structuredClone(readiness); mutate(altered);
      expect(() => buildHtml({ ...doc([]), readiness: altered })).toThrow(/readiness/);
    }
  });
});

/** Change one displayed field while leaving its row identity and all other evidence intact. */
function replaceReadinessVisibleField(html: string, path: (string | number)[], value: string, prefix = "readiness"): string {
  const marker = `data-${prefix}-field="${JSON.stringify(path).replace(/"/g, "&quot;")}"`;
  const at = html.indexOf(marker);
  if (at < 0) throw new Error(`Missing fixture field ${marker}`);
  const start = html.indexOf(">", at) + 1;
  const end = html.indexOf("</span>", start);
  return html.slice(0, start) + esc(value) + html.slice(end);
}

describe("built-bundle JSON to actual client outputs (#2140)", () => {
  let state: Awaited<ReturnType<typeof fixture>>;
  let document: FindingsDocument;
  let html: string;
  let sarif: object;
  beforeAll(async () => {
    state = await fixture();
    document = JSON.parse(JSON.stringify(doc([...state.findings, finding({ id: "M10-data", category: "Data classification", taxonomy: "M10 — Data classification", severity: "Info" })], { readiness: state.readiness, builtBundle: state.member })));
    html = buildHtml(document, { expectedBuiltBundle: state.member });
    sarif = JSON.parse(JSON.stringify(toSarif(document.findings, { coverageAbsent: "Presentation schema fixture only" }, { readiness: document.readiness, builtBundle: document.builtBundle, validationContext: { expectedBuiltBundle: state.member } })));
  });

  it("conserves all twelve populations, shared references, limits and one normal candidate", () => {
    const check = reconcileBuiltBundleHtml(state.member, state.readiness, html);
    expect(check.ok, check.errors.join("\n")).toBe(true);
    expect(check.ledger).toEqual(state.member.delivery.ledger);
    expect(check.ledger.map((row) => row.delivered)).toEqual([1, 2, 2, 1, 1, 3, 2, 2, 2, 6, 1, 3]);
    expect(state.member.delivery).toMatchObject({ availability: "available", coverage: { status: "partial", unitsExamined: 1 } });
    expect(html).toContain("scanner-timeout");
    expect(html).toContain("unsupported-format");
    expect(html).toContain("client&lt;&amp;&gt;.js");
    expect(html).not.toContain("client<&>.js");
    expect(html).toContain("M10-data");
    expect(document.meta.overallHealth).toBe(6);
    expect(html).toContain("no assertion, quality score or whole-M1 coverage upgrade");
    expect(reconcileBuiltBundleFindingsHtml(state.member, state.readiness, document.findings, html)).toEqual({ ok: true, errors: [] });
    expect(reconcileBuiltBundleSarif(state.member, state.readiness, document.findings, sarif)).toEqual({ ok: true, errors: [] });
    const output = JSON.parse(JSON.stringify(sarif)).runs[0];
    expect(output.properties.harveyBuiltBundle).toEqual(state.member.delivery);
    expect(output.properties.harveyBuiltBundleSource).toEqual(state.member.source);
    expect(output.properties.harveyBuiltBundleConfiguredBounds).toMatchObject({
      availability: "available", capture: { outputPolicy: { sourceMaps: "include", archives: "not-assessed", freshness: "absent-before-build" }, limits: { maxFiles: 16, maxDepth: 6, maxFileBytes: 4096, maxTotalBytes: 8192 } },
      scanner: { availability: "available", limits: BUILT_BUNDLE_SCAN_LIMITS },
    });
    expect(html).toContain("Configured bounds (not examined counts)");
    expect(html).toContain("this does not prove the scanner ran");
    expect(output.results).toHaveLength(2);
    expect(output.results.filter((result: { properties: { harveyBuiltBundleCandidate?: unknown } }) => result.properties.harveyBuiltBundleCandidate)).toHaveLength(1);
    expect(output.results[0]).toMatchObject({ kind: "review", level: "none" });
    for (const notification of output.invocations[0].toolExecutionNotifications.filter((row: { descriptor: { id: string } }) => row.descriptor.id.startsWith("harvey/built-bundle/"))) {
      expect(notification.message.text).toContain("Provenance:");
      expect(notification.message.text).toContain("Falsifier:");
    }
  });

  for (const population of BUILT_BUNDLE_POPULATION_NAMES) {
    it(`${population}: rejects loss, duplication, content replacement and out-of-section rows`, () => {
      const pattern = new RegExp(`<article data-built-bundle-population="${population}"[^>]*>[\\s\\S]*?<\\/article>`);
      const row = pattern.exec(html)?.[0];
      expect(row).toBeDefined();
      const changed = row!.replace(/(data-built-bundle-type="string">)[^<]*/, "$1SWAPPED_VISIBLE_VALUE");
      expect(changed).not.toBe(row);
      // A preserved hidden carrier and all other rows must not substitute for the changed leaf.
      const hidden = `<script type="application/json">${JSON.stringify(state.member.delivery).replace(/</g, "\\u003c")}</script>`;
      for (const broken of [html.replace(row!, ""), html.replace(row!, row! + row!), html.replace(row!, changed) + hidden, html.replace(row!, "") + row!]) {
        expect(reconcileBuiltBundleHtml(state.member, state.readiness, broken).ok).toBe(false);
      }
      const output = JSON.parse(JSON.stringify(sarif));
      output.runs[0].properties.harveyBuiltBundle.populations[population].reverse();
      output.runs[0].properties.harveyBuiltBundle.populations[population][0].invented = "count-preserving mutation";
      expect(reconcileBuiltBundleSarif(state.member, state.readiness, document.findings, output).ok).toBe(false);
    });
  }

  it("refuses changed reason, status, bounds, visible counts, unknown tags and hidden evidence", () => {
    for (const [path, replacement] of [
      [["coverage", "status"], "assessed"], [["proof", "qualityUpgrade"], "full"], [["reason"], "No limitation"], [["provenance", 0], "Replaced provenance"], [["falsifier"], "Nothing could falsify this"],
    ] as [(string | number)[], string][]) {
      const broken = replaceReadinessVisibleField(html, path, replacement, "built-bundle");
      expect(broken).not.toBe(html);
      expect(reconcileBuiltBundleHtml(state.member, state.readiness, broken).ok).toBe(false);
    }
    for (const broken of [
      html.replace('<span data-built-bundle-count>1</span>', '<span data-built-bundle-count>2</span>'),
      html.replace('data-built-bundle-group="files"', 'data-built-bundle-group="unknown"'),
      html.replace("no assertion, quality score or whole-M1 coverage upgrade", "full M1 quality credit"),
      html.replace('<dl data-built-bundle-unit>', '<dl data-built-bundle-unit hidden>'),
      html + '<div data-built-bundle-unknown="forged">Unknown outside section</div>',
    ]) expect(reconcileBuiltBundleHtml(state.member, state.readiness, broken).ok).toBe(false);
  });

  it("reconciles configured bounds separately against original source rather than displayed defaults", () => {
    const bounds = /<article data-built-bundle-bounds>[\s\S]*?<\/article>/.exec(html)![0];
    for (const broken of [html.replace(bounds, ""), html.replace(bounds, bounds + bounds), html.replace(bounds, "") + bounds,
      replaceReadinessVisibleField(html, ["capture", "limits", "maxFiles"], "4096", "built-bundle"),
      replaceReadinessVisibleField(html, ["capture", "outputPolicy", "sourceMaps"], "exclude", "built-bundle"),
      replaceReadinessVisibleField(html, ["scanner", "limits", "fileTimeoutMs"], "0", "built-bundle"),
    ]) expect(reconcileBuiltBundleHtml(state.member, state.readiness, broken).ok).toBe(false);
    const missing = JSON.parse(JSON.stringify(sarif));
    delete missing.runs[0].properties.harveyBuiltBundleConfiguredBounds;
    expect(reconcileBuiltBundleSarif(state.member, state.readiness, document.findings, missing).ok).toBe(false);
    const changed = JSON.parse(JSON.stringify(sarif));
    changed.runs[0].properties.harveyBuiltBundleConfiguredBounds.capture.limits.maxFiles = 4096;
    expect(reconcileBuiltBundleSarif(state.member, state.readiness, document.findings, changed).ok).toBe(false);
  });

  it("checks actual ordinary candidate rows even when complete companion evidence survives", () => {
    const candidate = document.findings[0]!;
    const card = [...html.matchAll(/<article class="finding"[^>]*>[\s\S]*?<\/article>/g)].find((entry) => entry[0].includes(`>${esc(candidate.id)}</span>`))![0];
    for (const broken of [html.replace(card, ""), html.replace(card, card + card), html.replace(card, card.replace(esc(candidate.evidence), "Changed normal evidence")), html.replace(card, card.replace(esc(candidate.title), "Changed title"))]) {
      expect(broken).toContain('data-built-bundle-population="candidateOccurrences"');
      expect(reconcileBuiltBundleFindingsHtml(state.member, state.readiness, document.findings, broken).ok).toBe(false);
    }
    const mutations = [
      (value: Record<string, unknown>) => { value.results = []; },
      (value: Record<string, unknown>) => { const results = value.results as object[]; results.push(results[0]!); },
      (value: Record<string, unknown>) => { const results = value.results as { message: { text: string } }[]; results[0]!.message.text = "Replaced candidate"; },
      (value: Record<string, unknown>) => { const results = value.results as { properties: { harveyBuiltBundleCandidate?: unknown } }[]; delete results[0]!.properties.harveyBuiltBundleCandidate; },
      (value: Record<string, unknown>) => { const invocations = value.invocations as { toolExecutionNotifications: object[] }[]; invocations[0]!.toolExecutionNotifications.pop(); },
    ];
    for (const mutate of mutations) {
      const broken = JSON.parse(JSON.stringify(sarif)); mutate(broken.runs[0]);
      expect(reconcileBuiltBundleSarif(state.member, state.readiness, document.findings, broken).ok).toBe(false);
    }
    for (const findings of [document.findings.slice(1), [...document.findings, document.findings[0]!], document.findings.map((finding, index) => index === 0 ? { ...finding, evidence: "Changed upstream observation" } : finding)]) {
      expect(() => buildHtml({ ...document, findings })).toThrow();
      expect(() => toSarif(findings, { coverageAbsent: "fixture" }, { readiness: document.readiness, builtBundle: document.builtBundle })).toThrow();
    }
  });

  // GitLab #1453 criterion 1 (MEASURED here): the real producer's candidate can be annotated not-applicable
  // and then renders through findingCard in the built-bundle tail, but a CWE on it is refused, because
  // its taxonomy maps to no CWE.
  const notApplicable = { disposition: "not-applicable" as const, evidenceKind: "scope" as const, reviewStatus: "unreviewed" as const, sourceScope: "unknown" as const, reason: "Candidate asset is not shipped to browsers on this target." };
  const withCandidate = (over: Partial<Finding>): FindingsDocument => ({ ...document, findings: document.findings.map((finding) => finding.id === state.findings[0]!.id ? { ...finding, ...over } : finding) });
  const candidateCard = (rendered: string): string => [...rendered.matchAll(/<article class="finding"[^>]*>[\s\S]*?<\/article>/g)].find((entry) => entry[0].includes(`>${esc(state.findings[0]!.id)}</span>`))![0];

  it("a built-bundle candidate can be not-applicable, but the shipping CWE map refuses it a CWE (GitLab #1453)", () => {
    const rendered = buildHtml(withCandidate({ assessment: notApplicable }), { expectedBuiltBundle: state.member });
    // GitLab #3157: the population is labelled for every row it holds, method notes on steps that ran among them.
    expect(candidateCard(rendered)).toContain("Coverage and scope statements");
    expect(() => buildHtml(withCandidate({ assessment: notApplicable, cwe: ["CWE-798: Use of Hard-coded Credentials"] }), { expectedBuiltBundle: state.member })).toThrow(/candidate cwe enrichment/);
  });

  it("a not-applicable built-bundle candidate carrying a CWE renders it as NOT assessed, never as CWE/OWASP (GitLab #1453)", () => {
    cweMap.mapCandidateTaxonomy = true;
    try {
      const data = withCandidate({ assessment: notApplicable, cwe: ["CWE-798: Use of Hard-coded Credentials"], owasp: ["A07:2021 - Identification and Authentication Failures"] });
      const rendered = buildHtml(data, { expectedBuiltBundle: state.member });
      const card = candidateCard(rendered);
      expect(card).toContain(`${esc(NOT_ASSESSED_CWE_LABEL)}: CWE-798: Use of Hard-coded Credentials · ${esc("A07:2021 - Identification and Authentication Failures")}`);
      expect(card).not.toContain("<b>CWE/OWASP</b>");
      expect(reconcileBuiltBundleFindingsHtml(state.member, state.readiness, data.findings, rendered)).toEqual({ ok: true, errors: [] });
    } finally { cweMap.mapCandidateTaxonomy = false; }
  });

  // GitLab #4065: the candidate's id holds a value that only a baseline row's location gives the name step.
  it("checks the candidate card with the name step the page used, baseline rows included", () => {
    const value = state.findings[0]!.id.slice("SEC-BUILT-".length);
    setDeclaredCredentials([value]);
    try {
      const unresolved = [{ ...finding({ id: "PRIOR-1", location: `cfg/${value}/a.ts:1` }), baselineReason: "not compared" }];
      const data = doc([...state.findings], { readiness: state.readiness, builtBundle: state.member, baseline: { priorLabel: "prior", counts: { new: 0, persistent: 0, resolved: 0 }, resolved: [], unresolved } });
      const rendered = buildHtml(data, { expectedBuiltBundle: state.member });
      expect(rendered).toContain('<span class="fid">SEC-BUILT-[REDACTED]');
      expect(reconcileBuiltBundleFindingsHtml(state.member, state.readiness, data.findings, rendered, { baseline: data.baseline })).toEqual({ ok: true, errors: [] });
    } finally { setDeclaredCredentials([]); }
  });

  it("retains candidate details through normal large-group rollups", () => {
    const candidate = state.findings[0]!;
    const others = Array.from({ length: 30 }, (_, index) => ({ ...candidate, id: `other-${index}`, evidence: `Distinct ordinary observation ${index}`, location: `src/other-${index}.js:1` }));
    const data = doc(prepareFindings([...others, candidate]).map((finding) => ({ ...finding, id: "colliding-display-id" })), { readiness: state.readiness, builtBundle: state.member });
    const rendered = buildHtml(data);
    expect(rendered).toContain('class="group"');
    expect(reconcileBuiltBundleFindingsHtml(state.member, state.readiness, data.findings, rendered).ok).toBe(true);
  });

  it("rejects all nine pin mutations and exact C/D/E byte changes before emission", () => {
    for (const key of Object.keys(state.source.expected) as (keyof ReadinessBuiltBundleExpectationsV1)[]) {
      const member = structuredClone(state.member);
      if (member.source.availability !== "available") throw new Error("fixture must be available");
      const expected = member.source.expected as unknown as Record<string, unknown>;
      expected[key] = key === "requestedWorkspaceIds" ? ["workspace:forged"] : key === "sourceGitHead" ? "f".repeat(40) : "f".repeat(64);
      const data = { ...document, builtBundle: member };
      expect(() => buildHtml(data)).toThrow();
      expect(() => toSarif(data.findings, { coverageAbsent: "fixture" }, { readiness: data.readiness, builtBundle: member })).toThrow();
    }
    for (const part of ["companionJson", "descriptorJson", "executionJson"] as const) {
      const data = structuredClone(document);
      if (part === "companionJson") {
        const source = data.builtBundle!.source;
        if (source.availability !== "available") throw new Error("fixture must be available");
        (source as { companionJson: string }).companionJson += "\n";
      } else {
        if (data.readiness?.state !== "available") throw new Error("fixture readiness must be available");
        data.readiness.artifacts[part] += "\n";
      }
      expect(() => buildHtml(data)).toThrow();
      expect(() => toSarif(data.findings, { coverageAbsent: "fixture" }, { readiness: data.readiness, builtBundle: data.builtBundle })).toThrow();
    }
  });

  it("independently held originals refuse disappearance and a self-consistent carrier replacement", () => {
    const source = structuredClone(state.source);
    const companionJson = source.companionJson + "\n";
    const replacement = assembleReadinessBuiltBundleDocumentV1({ ...source, companionJson, expected: { ...source.expected, companionSha256: hash(companionJson) } }, state.readiness);
    expect(() => builtBundleSection(replacement, state.readiness)).not.toThrow();
    for (const data of [{ ...document, builtBundle: replacement }, doc(document.findings, { readiness: document.readiness })]) {
      expect(() => buildHtml(data, { expectedBuiltBundle: state.member })).toThrow();
      expect(() => toSarif(data.findings, { coverageAbsent: "fixture" }, { readiness: data.readiness, ...(Object.hasOwn(data, "builtBundle") ? { builtBundle: data.builtBundle } : {}), validationContext: { expectedBuiltBundle: state.member } })).toThrow();
    }
    expect(reconcileBuiltBundleHtml(state.member, state.readiness, builtBundleSection(replacement, state.readiness)).ok).toBe(false);
    for (const builtBundle of [null, {}, { delivery: state.member.delivery }, { source: state.source }]) {
      expect(() => buildHtml({ ...document, builtBundle: builtBundle as unknown as ReadinessBuiltBundleDocumentV1 })).toThrow();
    }
    expect(() => buildHtml({ ...document, readiness: undefined })).toThrow();
  });

  it.each([{ allGap: true }, { failedCleanup: true }])("retains available evidence through %j without an all-passed gate", async (options) => {
    const retained = await fixture(options);
    const data = doc(retained.findings, { readiness: retained.readiness, builtBundle: retained.member });
    const rendered = buildHtml(data);
    expect(retained.member.delivery.availability).toBe("available");
    expect(reconcileBuiltBundleHtml(retained.member, retained.readiness, rendered).ok).toBe(true);
    if (options.allGap) {
      expect(retained.member.delivery).toMatchObject({ coverage: { status: "not-assessed", unitsExamined: 0 } });
      expect(retained.member.delivery.populations.captures).toEqual([]);
      expect(rendered).toContain('data-built-bundle-group="captures"><summary>captures (<span data-built-bundle-count>0</span>)');
      expect(rendered).toContain("No retained scanner options receipt establishes configured scanner bounds.");
    } else {
      expect(retained.readiness.execution.cleanup.status).toBe("failed");
      expect(retained.findings).toHaveLength(1);
    }
    expect(() => toSarif(data.findings, { coverageAbsent: "fixture" }, { readiness: data.readiness, builtBundle: data.builtBundle })).not.toThrow();
  });

  it("ordinary Node reloads JSON and writes reconciled HTML using the installed TS owner loader", () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-bundle-plain-node-"));
    roots.push(root);
    const input = join(root, "findings.json");
    const output = join(root, "report.html");
    writeFileSync(input, JSON.stringify(document));
    execFileSync(process.execPath, ["--input-type=module", "-e", "import fs from 'node:fs'; const {renderReport}=await import(process.argv[1]); await renderReport(JSON.parse(fs.readFileSync(process.argv[2],'utf8')), {htmlPath:process.argv[3]});", new URL("../report-template/render.mjs", import.meta.url).href, input, output], { timeout: 30_000, stdio: "pipe" });
    const actual = readFileSync(output, "utf8");
    expect(reconcileBuiltBundleHtml(state.member, state.readiness, actual).ok).toBe(true);
    expect(reconcileBuiltBundleFindingsHtml(state.member, state.readiness, document.findings, actual).ok).toBe(true);
  });
});

const readinessBaselineContext = (revision: string) => ({ engagementId: revision, kind: "client-audit" as const, target: { id: "private-render-target", revision }, producerVersions: { scanner: "1" }, schemaVersion: "1", assessedScope: ["source"], scopeComplete: true });

describe("actual baseline document to visible readiness comparison (#1898)", () => {
  let previous: ReadinessEvidenceDeliveryV1;
  let current: ReadinessEvidenceDeliveryV1;
  let document: FindingsDocument;
  let diff: ReadinessDiff;
  let html: string;
  beforeAll(async () => {
    previous = await readinessRenderFixture();
    current = await readinessRenderFixture(["a", "c"], false, "node changed-test.cjs");
    document = applyBaseline(doc([], { readiness: current, auditContext: readinessBaselineContext("current") }), doc([], { readiness: previous, auditContext: readinessBaselineContext("prior") }), "PRIVATE_PRIOR_SOURCE.json");
    diff = document.readinessDiff!;
    html = buildHtml(document);
  });

  it("delivers the actual producer's stable identity union, all change states and both evidence bindings", () => {
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const result = reconcileReadinessDiffHtml(diff, current, html);
    expect(result.ok, result.errors.join("\n")).toBe(true);
    expect(new Set(diff.entries.map((row) => row.status))).toEqual(new Set(["new", "changed", "unchanged", "resolved"]));
    for (const population of ["workspaces", "stages"] as const) {
      const upstreamIds = new Set([...previous.descriptor[population], ...current.descriptor[population]].map((row) => row.id));
      const rendered = [...html.matchAll(new RegExp(`<article data-readiness-diff-population="${population}" data-readiness-diff-id="([^"]*)">`, "g"))].map((match) => match[1]);
      expect(new Set(rendered)).toEqual(upstreamIds);
      expect(result.counts?.[population]).toEqual({ produced: upstreamIds.size, delivered: upstreamIds.size });
    }
    for (const row of diff.entries) {
      expect(html).toContain(esc(`${row.population === "workspaces" ? "Workspace" : "Stage"}: ${row.id} — ${row.status}`));
      expect(html).toContain(esc(row.reason));
    }
    const metadata = /<article data-readiness-diff-metadata>[\s\S]*?<\/article>/.exec(html)![0];
    for (const carrier of [previous, current]) for (const pin of Object.values(carrier.bindings)) expect(metadata).toContain(pin);
    expect(metadata).toContain("PRIVATE_PRIOR_SOURCE.json");
    expect(metadata).toContain(esc(diff.continuity.reason));
    expect(html).toContain("not quality gain or remediation");
    expect(html).toContain("does not establish target test assertion counts");
    expect(html).toContain(readinessSection(current));
    expect(reconcileReadinessHtml(current, html).ok).toBe(true);
  });

  for (const population of ["workspaces", "stages"] as const) {
    it(`${population}: independently rejects row loss, duplication, gain and wrong identity`, () => {
      const original = new RegExp(`<article data-readiness-diff-population="${population}"[^>]*>[\\s\\S]*?<\\/article>`).exec(html)![0];
      const invented = original.replace(/data-readiness-diff-id="[^"]*"/, 'data-readiness-diff-id="invented-private-identity"');
      for (const broken of [html.replace(original, ""), html.replace(original, original + original), html.replace(original, original + invented), html.replace(original, invented), html + original]) {
        const result = reconcileReadinessDiffHtml(diff, current, broken);
        expect(result.ok).toBe(false);
        expect(result.errors.some((error) => error.includes(population) || error.includes("out-of-section"))).toBe(true);
      }
    });
  }

  it("rejects every altered status, presence, configuration, outcome, pin and original reason in its own row", () => {
    const original = [...html.matchAll(/<article data-readiness-diff-population="stages"[^>]*>[\s\S]*?<\/article>/g)].map((match) => match[0]).find((row) => row.includes('data-readiness-diff-id="stage:workspace:apps/a:test"'))!;
    expect(original).toBeDefined();
    const changes: [(string | number)[], string][] = [
      [["status"], "unknown"], [["configurationDrift"], "unchanged"], [["outcomeDrift"], "unchanged"], [["receiptChanged"], "false"],
      [["presence", "previous"], "false"], [["presence", "current"], "false"], [["previousStatus"], "passed"], [["currentStatus"], "passed"],
      [["previousConfigurationSha256"], "forged-prior-pin"], [["currentConfigurationSha256"], "forged-current-pin"],
      [["qualityChange"], "improved"], [["reason"], "Not applicable in context."],
    ];
    for (const [path, value] of changes) {
      const changed = replaceReadinessVisibleField(original, path, value);
      expect(changed, `control ${JSON.stringify(path)} must change source`).not.toBe(original);
      const result = reconcileReadinessDiffHtml(diff, current, html.replace(original, changed));
      expect(result.ok).toBe(false);
      expect(result.errors).toContainEqual(expect.stringContaining("original presence, configuration, outcome, status, evidence pin or reason changed"));
    }
    const falseHeading = original.replace("— changed</h4>", "— resolved</h4>");
    expect(falseHeading).not.toBe(original);
    expect(reconcileReadinessDiffHtml(diff, current, html.replace(original, falseHeading)).errors).toContainEqual(expect.stringContaining("identity/status heading changed"));
  });

  it("reconstructs visible context, continuity provenance and limits instead of trusting a row count", () => {
    const metadata = /<article data-readiness-diff-metadata>[\s\S]*?<\/article>/.exec(html)![0];
    const changes: [(string | number)[], string][] = [
      [["previous", "sourceContentSha256"], "forged-prior-source"], [["current", "executionSha256"], "forged-current-receipt"],
      [["previous", "status"], "passed"], [["current", "cleanupStatus"], "passed"],
      [["continuity", "status"], "authenticated"], [["continuity", "reason"], "Same target proven"],
      [["continuity", "provenance", 1], "invented-prior.json"], [["interpretation", "qualityChange"], "improved"],
    ];
    for (const [path, value] of changes) {
      const changed = replaceReadinessVisibleField(metadata, path, value);
      expect(changed).not.toBe(metadata);
      expect(reconcileReadinessDiffHtml(diff, current, html.replace(metadata, changed)).ok).toBe(false);
    }
    for (const broken of [html.replace(metadata, ""), html.replace(metadata, metadata + metadata), html.replace("not quality gain or remediation", "verified remediation")]) expect(reconcileReadinessDiffHtml(diff, current, broken).ok).toBe(false);
    const section = /<section class="readiness readiness-diff"[^>]*>[\s\S]*?<\/section>/.exec(html)![0];
    expect(reconcileReadinessDiffHtml(diff, current, html.replace(section, "")).ok).toBe(false);
    expect(reconcileReadinessDiffHtml(undefined, current, html).ok).toBe(false);
  });

  it("keeps real prior populations with unknown drift when actual document target contexts are missing or incompatible", () => {
    for (const priorContext of [undefined, { ...readinessBaselineContext("prior"), target: { id: "other-target", revision: "prior" } }]) {
      const compared = applyBaseline(doc([], { readiness: current, auditContext: readinessBaselineContext("current") }), doc([], { readiness: previous, auditContext: priorContext }), "PRIVATE_INCOMPATIBLE_PRIOR.json");
      const output = buildHtml(compared);
      const comparison = compared.readinessDiff!;
      expect(comparison.previousDelivery).toEqual(previous);
      expect(comparison.previous.state).toBe("available");
      expect(comparison.continuity.status).toBe("not-established");
      expect(comparison.entries.every((row) => row.status === "unknown" && row.configurationDrift === "unknown" && row.outcomeDrift === "unknown")).toBe(true);
      expect(output).toContain("Workspace: workspace:apps/b — unknown");
      expect(output).toContain(esc(comparison.continuity.reason));
      expect(output).toContain("PRIVATE_INCOMPATIBLE_PRIOR.json");
      expect(output).not.toContain("legacy-evidence-unavailable");
      expect(reconcileReadinessDiffHtml(comparison, current, output).ok).toBe(true);
    }
  });

  it("refuses forged serialized comparisons and stale current evidence at the actual buildHtml entry point", () => {
    const mutations: ((value: ReadinessDiff) => void)[] = [
      (value) => { value.entries.pop(); },
      (value) => { value.entries.push({ ...value.entries[0]!, id: "invented" }); },
      (value) => { value.entries[0]!.reason = "Clean"; },
      (value) => { value.entries[0]!.configurationDrift = "unknown"; },
      (value) => { if (value.previous.state === "available") value.previous.executionSha256 = "0".repeat(64); },
      (value) => { if (value.previousDelivery.state === "available") value.previousDelivery.descriptor.workspaces.pop(); },
      (value) => { delete (value as Partial<ReadinessDiff>).previousDelivery; },
    ];
    for (const mutate of mutations) {
      const changed = structuredClone(diff); mutate(changed);
      expect(() => buildHtml({ ...document, readinessDiff: changed })).toThrow(/readiness|Readiness/);
    }
    expect(() => buildHtml({ ...document, readiness: previous })).toThrow(/Readiness diff/);
  });
});

describe("dedupeFindings — collapses only byte-identical rows (#1158)", () => {
  it("keeps distinct near-duplicates: same rule/taxonomy/severity, DIFFERENT location (#935/#1081)", () => {
    const input = [
      finding({ id: "F-1", taxonomy: "M1-SECRET", location: "src/a.ts:1" }),
      finding({ id: "F-2", taxonomy: "M1-SECRET", location: "src/b.ts:2" }),
      finding({ id: "F-3", taxonomy: "M1-SECRET", location: "src/c.ts:3" }),
    ];
    const out = dedupeFindings(input);
    expect(out).toHaveLength(3);
    expect(out.map((f) => f.id).sort()).toEqual(["F-1", "F-2", "F-3"]);
  });

  it("keeps findings that differ only by a single field (tenant/occurrence), never over-collapsing", () => {
    const input = [
      finding({ id: "F-1", location: "app/route.ts:10", evidence: "tenant A" }),
      finding({ id: "F-2", location: "app/route.ts:10", evidence: "tenant B" }),
    ];
    expect(dedupeFindings(input)).toHaveLength(2);
  });

  it("collapses TRUE byte-identical duplicates (the shared-CLI double-capture case)", () => {
    const dup = finding({ id: "F-DUP", taxonomy: "M6-X", location: "src/x.ts:9" });
    const out = dedupeFindings([dup, { ...dup }, { ...dup }]);
    expect(out).toHaveLength(1);
    expect(out[0]?.id).toBe("F-DUP");
  });

  it("preserves every DISTINCT finding while collapsing an interleaved identical dup", () => {
    const a = finding({ id: "F-A", location: "1" });
    const b = finding({ id: "F-B", location: "2" });
    const c = finding({ id: "F-C", location: "3" });
    const out = dedupeFindings([a, b, { ...a }, c, { ...b }]);
    // 3 distinct survive; 2 byte-identical repeats collapse — no distinct finding lost.
    expect(out.map((f) => f.id)).toEqual(["F-A", "F-B", "F-C"]);
  });
});

describe("findings.json → rendered report delivers every finding (#1158)", () => {
  // A synthetic document exercising all three render partitions plus a #935 rollup group.
  const live = [
    finding({ id: "F-CRIT", severity: "Critical", taxonomy: "M1-SQLI", location: "src/a.ts:1" }),
    finding({ id: "F-MED", severity: "Medium", confidence: "Review", taxonomy: "M7-N1", location: "src/c.ts:3", category: "Performance" }),
    finding({ id: "F-LOW", severity: "Low", confidence: "Likely", taxonomy: "M5-DEAD", location: "src/d.ts:4", category: "Maintainability" }),
  ];
  const nearDupes = [1, 2, 3].map((i) =>
    finding({ id: `F-DUP-${i}`, taxonomy: "M1-SECRET", location: `src/dup${i}.ts:${i}` }),
  );
  const rollup = Array.from({ length: 12 }, (_, i) =>
    finding({ id: `F-CLONE-${i + 1}`, severity: "Low", confidence: "Likely", taxonomy: "M4-CLONE", location: `src/clone${i + 1}.ts:${i + 1}`, category: "Maintainability" }),
  );
  const na = finding({ id: "F-NA", severity: "Info", confidence: "N/A", taxonomy: "M1-RLS", location: "n/a", note: "N/A by architecture" });
  const reviewFlag = finding({ id: "F-RF", severity: "Low", confidence: "Review", taxonomy: "M10-OPAQUE", location: "public.events", category: "Data", reviewFlagOnly: true, reviewFlagColumns: ["payload"] });
  const all = [...live, ...nearDupes, ...rollup, na, reviewFlag];
  const document = doc(all);

  it("the fixture is a valid findings document (so the render invariant is tested on real input)", () => {
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
  });

  it("renders EVERY finding — count in == count reconciled, no silent drop", () => {
    const html = buildHtml(document);
    expect(reconcileRender(document, html)).toEqual([]);
  });

  it("a rolled-up group's withheld findings are still present in the HTML (disclosed, not dropped)", () => {
    const html = buildHtml(document);
    // 12 M4-CLONE findings roll up to 5 cards + 7 withheld; every withheld id is in the <details>.
    for (const f of rollup) expect(html).toContain(f.id);
    expect(html).toContain("7 more Low finding(s) of this shape are not individually rendered");
  });

  it("NEGATIVE CONTROL: reconcile FAILS LOUD when a finding renders in no section", () => {
    // The pre-#1083 drop shape: reviewFlagOnly with no columns and confidence !== "N/A" matches none
    // of the three render partitions, so buildHtml emits it nowhere. reconcileRender must catch it.
    const ghost = finding({ id: "F-GHOST", confidence: "Review", taxonomy: "M10-X", location: "ghost.loc", reviewFlagOnly: true });
    const withGhost = doc([...live, ghost]);
    const html = buildHtml(withGhost);
    expect(reconcileRender(withGhost, html)).toEqual(["F-GHOST"]);
  });

  it("validateFindings is the guard: it rejects the no-section finding at the door", () => {
    const ghost = finding({ id: "F-GHOST", confidence: "Review", location: "ghost.loc", reviewFlagOnly: true });
    const result = validateFindings(doc([ghost]));
    expect(result.ok).toBe(false);
    expect(result.errors.some((e) => e.includes("renders in no report section"))).toBe(true);
  });
});

// #1441 criterion 4. The row is emitted by the real detector, carried through validateFindings, and
// asserted in the HTML the PDF is printed from — not in the assembled JSON. #1433 found that every
// `confidence: "N/A"` row was having its reason replaced by "Not applicable in context." at render,
// so "the detector emits it" is not evidence the client ever sees it (#1435 tracks the general
// gate; this pins the one row #1441 exists to deliver).
describe("the M9 waterfall scope row reaches the RENDERED report, population intact (#1441)", () => {
  // A real suppressed pair: an early return on the first result between two queries.
  const SUPPRESSED_PAIR = `export default async function Page() {
  const { data: team } = await supabase.from("teams").select("id").single();
  if (!team) return null;
  const { data: settings } = await supabase.from("settings").select("theme").single();
  return null;
}
`;
  const scopeRow = detectAppRouterFindings([{ path: "app/dashboard/page.tsx", text: SUPPRESSED_PAIR }]).find(
    (f) => f.taxonomy === "M9 — Data-fetching waterfall — scope",
  );

  it("the detector really emits it (so the render assertion below is about a live row)", () => {
    expect(scopeRow).toBeDefined();
    expect(scopeRow?.title).toContain("1 of 1 adjacent query pair excluded by policy");
  });

  it("it is a valid finding — nothing rejects it before the renderer sees it", () => {
    expect(validateFindings(doc([finding(), scopeRow!]))).toEqual({ ok: true, errors: [] });
  });

  it("its population survives into the HTML, and is NOT replaced by 'Not applicable in context.'", () => {
    const document = doc([finding(), scopeRow!]);
    const html = buildHtml(document);
    expect(reconcileRender(document, html)).toEqual([]);
    expect(html).toContain("1 adjacent awaited-query pair was examined for parallelisability");
    expect(html).toContain("EXCLUDED BY POLICY");
    expect(html).not.toContain("Not applicable in context.");
  });
});

// #1262 criterion 2, the sibling of the block above. That criterion — "confirm it appears in a
// rendered report" — was met once, by hand, through a real render and `pdftotext`. A one-time proof
// is not a gate: the row's reason could go back to "Not applicable in context." tomorrow and the
// whole suite would stay green, which is the #1435 shape the block above exists to stop for the
// waterfall row. Same three assertions, this time over the retry row.
describe("the M9 uncapped-retry scope row reaches the RENDERED report, sub-shape counts intact (#1262)", () => {
  const UNCAPPED_RETRY = `export async function GET() {
  let done = false;
  while (!done) {
    try { await fetch("https://example.com"); done = true; } catch (e) {}
  }
  return new Response("ok");
}
`;
  const scopeRow = detectAppRouterFindings([{ path: "app/api/sync/route.ts", text: UNCAPPED_RETRY }]).find(
    (f) => f.taxonomy === "M9 — Uncapped retry/fan-out — scope",
  );

  it("the detector really emits it (so the render assertion below is about a live row)", () => {
    expect(scopeRow).toBeDefined();
    expect(scopeRow?.confidence).toBe("N/A");
  });

  it("it is a valid finding — nothing rejects it before the renderer sees it", () => {
    expect(validateFindings(doc([finding(), scopeRow!]))).toEqual({ ok: true, errors: [] });
  });

  it("its sub-shape list survives into the HTML, and is NOT replaced by 'Not applicable in context.'", () => {
    const document = doc([finding(), scopeRow!]);
    const html = buildHtml(document);
    expect(reconcileRender(document, html)).toEqual([]);
    expect(html).toContain("route/edge handler");
    // #1440's requirement that the sub-shape list be EXHAUSTIVE is what the client actually reads.
    // This target holds no retry library and no unscoped fan-out, so the row is a method limit and says so (GitLab #3104).
    expect(html).toContain("FOUR sub-shapes are limits of this pass");
    expect(html).not.toContain("Not applicable in context.");
  });
});

// #1652 criterion 3, which names this file and these two blocks by construction. The row discloses
// that the client-owner-id check set N of M sites aside by policy; if its population is replaced at
// render by "Not applicable in context." the client reads a class that was never judged as one that
// was judged clean, which is the whole failure #1433 found.
describe("the M1 client-owner-id scope row reaches the RENDERED report, population intact (#1652)", () => {
  // An OWNERSHIP_COLUMN write on the plain RLS client with no auth call — exclusion (2).
  const scopeRow = detectAppRouterFindings([
    {
      path: "app/actions.ts",
      text: `"use server";\nimport { createClient } from "@/lib/supabase";\n\nexport async function updateOrganisationLogo(input: { user_id: string; logo: string }) {\n  const supabase = createClient();\n  await supabase.from("profiles").update({ logo: input.logo }).eq("user_id", input.user_id);\n}\n`,
    },
  ]).find((f) => f.taxonomy === "M1 — Client-supplied owner id — scope");

  it("the detector really emits it (so the render assertion below is about a live row)", () => {
    expect(scopeRow).toBeDefined();
    expect(scopeRow?.confidence).toBe("N/A");
    expect(scopeRow?.title).toContain("1 of 1 site excluded by policy");
  });

  it("it is a valid finding — nothing rejects it before the renderer sees it", () => {
    expect(validateFindings(doc([finding(), scopeRow!]))).toEqual({ ok: true, errors: [] });
  });

  it("its per-class population survives into the HTML, and is NOT replaced by 'Not applicable in context.'", () => {
    const document = doc([finding(), scopeRow!]);
    const html = buildHtml(document);
    expect(reconcileRender(document, html)).toEqual([]);
    expect(html).toContain("row-level security still gates the write");
    expect(html).toContain("EXCLUDED BY POLICY");
    expect(html).not.toContain("Not applicable in context.");
  });
});

// GitLab #2361: the row that counts the next-safe-action actions a check set aside.
describe("the next-safe-action scope row reaches the RENDERED report, with its count and reason (GitLab #2361)", () => {
  const scopeRow = detectAppRouterFindings([
    { path: "lib/c.ts", text: 'import { createSafeActionClient } from "next-safe-action";\nexport const c = createSafeActionClient().use(elsewhere);\n' },
    { path: "app/a.ts", text: '"use server";\nimport { c } from "@/lib/c";\nexport const go = c.action(async ({ parsedInput: { id } }) => { await db.post.delete({ where: { id } }); });\n' },
  ]).find((f) => f.taxonomy === "M1 — next-safe-action Server Actions — scope");

  it("is a valid finding that survives into the HTML and is not replaced by 'Not applicable in context.'", () => {
    const document = doc([finding(), scopeRow!]);
    expect(validateFindings(document)).toEqual({ ok: true, errors: [] });
    const html = buildHtml(document);
    expect(reconcileRender(document, html)).toEqual([]);
    expect(html).toContain("1 with no deciding caller check in the action itself");
    expect(html).toContain("may stop a caller in a way this pass cannot confirm");
    expect(html).not.toContain("Not applicable in context.");
  });
});

// #1503 criterion 1, same three assertions as the two blocks above. The row this issue exists for
// reports that the cross-file IMPORT GRAPH was partial — the condition that, undisclosed, let a
// disconnected graph on ghostfolio read as a clean M7/M9 result and then get recorded as the
// baseline. "Accounted for is not delivered": the row is emitted from src/cli/static-detect.ts, so
// a green unit test on the emitter says nothing about whether the client ever reads the REASON.
describe("the import-graph scope row reaches the RENDERED report, counts intact (#1503)", () => {
  const scopeRow: Finding = importGraphNotAssessedRows([
    { path: "tsconfig.json", text: JSON.stringify({ compilerOptions: { baseUrl: ".", paths: { "@/*": ["./src/*"] } } }) },
    { path: "src/lib/db.ts", text: "export const db = 1;" },
    { path: "src/app/page.tsx", text: 'import { db } from "@/lib/db";\nimport { gen } from "@/generated/prisma/enums";\n' },
  ])[0]!;

  it("the detector really emits it (so the render assertion below is about a live row)", () => {
    expect(scopeRow).toBeDefined();
    expect(scopeRow.id).toBe("M1-IMPORTGRAPH-00");
    expect(scopeRow.confidence).toBe("N/A");
  });

  it("it is a valid finding — nothing rejects it before the renderer sees it", () => {
    expect(validateFindings(doc([finding(), scopeRow]))).toEqual({ ok: true, errors: [] });
  });

  it("its dropped-edge count survives into the HTML, and is NOT replaced by 'Not applicable in context.'", () => {
    const document = doc([finding(), scopeRow]);
    const html = buildHtml(document);
    expect(reconcileRender(document, html)).toEqual([]);
    expect(html).toContain("1 import specifier(s) resolved to nothing");
    expect(html).toContain("@/generated/prisma/enums");
    expect(html).not.toContain("Not applicable in context.");
  });
});

// GitLab #3100: the sample's PDF check binds what the renderer prints from an available readiness block and an assessed built bundle.
describe("the public sample carries a measured readiness block and built bundle, and its PDF check binds their values (GitLab #3100)", () => {
  const repo = fileURLToPath(new URL("..", import.meta.url));
  const stored = <T>(path: string): T => JSON.parse(readFileSync(join(repo, path), "utf8")) as T;
  let measured: SampleCapture;
  let generated: FindingsDocument;
  let rendered: string;
  /** What a PDF of a document says, as the checks' own tests read a render: the renderer's HTML with its tags removed. */
  const textOf = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;/g, "'").replace(/&quot;/g, '"');
  const binding = (text: string, document = generated) => pdfProblems(text, document).filter((p) => /values the (?:Audit Readiness|built client assets) section prints/.test(p));
  const only = (text: string, needle: string, replacement: string, nth = 0) => {
    let at = -1;
    for (let i = 0; i <= nth; i += 1) at = text.indexOf(needle, at + 1);
    expect(at, `${needle} occurs ${nth + 1} time(s)`).toBeGreaterThanOrEqual(0);
    return `${text.slice(0, at)}${replacement}${text.slice(at + needle.length)}`;
  };

  beforeAll(async () => {
    const state = await fixture();
    // The committed capture, which holds every kind and notice, with the blocks of a run that measured them. Its source run's ledger is not
    // among them: the committed capture predates the field.
    measured = { ...stored<SampleCapture>(SAMPLE_FILES.capture), readiness: state.readiness, builtBundle: state.member } as unknown as SampleCapture;
    generated = JSON.parse(sampleOutputs(stored<SampleManifest>(SAMPLE_FILES.manifest), measured, sampleKeyEvidence(repo).key).findings) as FindingsDocument;
    const admitted = await admitStoredReport(structuredClone(generated));
    expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
    rendered = textOf(buildHtml(admitted.data!, {}, { publicSample: true }));
  });

  it("lists the companion's candidate beside the one per kind, and the generated document is admitted by the validators and the renderer", () => {
    const candidate = (generated.builtBundle as ReadinessBuiltBundleDocumentV1).delivery.populations.candidateOccurrences;
    expect(candidate).toHaveLength(1);
    expect(generated.findings.filter((f) => f.id === candidate[0]!.candidateId)).toHaveLength(1);
    expect(generated.findings).toHaveLength(measured.rows.length + 1);
    expect(validateFindings(generated).errors).toEqual([]);
    expect(generated.meta.methodology).toContain("It also lists 1 further built-client-asset candidate,");
    expect(rendered).toContain("Built client assets");
    expect(rendered).toContain("candidate Occurrences ( 1 )");
  });

  it("refuses both blocks of a capture that records no neutral root, as main did, and names the machine paths a real block holds, on any host", () => {
    const found = sampleProblems(stored<SampleManifest>(SAMPLE_FILES.manifest), measured, sampleEvidence(repo));
    // A capture that records no root may not carry a measured block (168-R1-1, 168-S1-1): both are refused whatever their paths.
    expect(found).toEqual(expect.arrayContaining([expect.stringContaining("capture: the run's Audit Readiness block is available, and the capture does not record the neutral root"), expect.stringContaining("capture: the run's built-bundle evidence is assessed, and the capture does not record the neutral root")]));
    // The block's own paths (its source root and working directories) are refused too, whether they sit under a temporary directory on Linux or on macOS.
    expect(found.some((p) => p.startsWith("capture.readiness.descriptor.source.sourceRoot: the capture carries a local filesystem path"))).toBe(true);
    expect(found.some((p) => /^capture\.readiness\.execution\.stages\[\d+\]\.command\.actualCwd: the capture carries a local filesystem path/.test(p))).toBe(true);
    expect(measured.readiness?.state).toBe("available");
    expect((measured.builtBundle?.delivery as { availability?: string }).availability).toBe("available");
  });

  it("passes blocks whose every path lies under the fixed root in a capture that records it, and refuses each path of the same blocks made elsewhere", async () => {
    // A run made with its toolchain under the same directory as its source and disposable copy, then read as if that directory were the fixed root.
    const neutral = await fixture({ toolchainUnderRoot: true });
    const manifest = stored<SampleManifest>(SAMPLE_FILES.manifest);
    const rules = pathRulesOf(manifest, { neutralRoot: NEUTRAL_ROOT });
    const moved = (value: unknown): unknown => JSON.parse(JSON.stringify(value).split(neutral.root).join(`${NEUTRAL_ROOT}work`));
    const strings = JSON.stringify(neutral.readiness);
    expect(strings).toContain(`"sourceRoot":${JSON.stringify(join(neutral.root, "source"))}`);
    expect(strings).toContain(JSON.stringify(join(neutral.root, "toolchain")).slice(1, -1));
    // Public text only: moving the paths breaks the seal, which generation checks separately (src/sample-report.test.ts holds a real sealed block).
    const under = { ...measured, neutralRoot: NEUTRAL_ROOT, readiness: moved(neutral.readiness), builtBundle: moved(neutral.member) } as unknown as SampleCapture;
    // The blocks pass; the committed rows hold one scanner wording that names a system file, which the stricter rule refuses on its own (GitLab#3134).
    const sealedAt = (p: string) => /^capture\.(?:readiness|builtBundle)\b/.test(p);
    expect(capturePublicProblems(under, [], rules).filter(sealedAt)).toEqual([]);
    // The same blocks where they were made: every path the block seals is refused.
    const made = capturePublicProblems({ ...under, readiness: neutral.readiness, builtBundle: neutral.member } as unknown as SampleCapture, [], rules).filter(sealedAt);
    for (const field of [/readiness\.descriptor\.source\.sourceRoot:/, /readiness\.execution\.stages\[\d+\]\.command\.actualCwd:/, /readiness\.execution\.stages\[\d+\]\.toolchain\.searchPath\[0\]:/, /readiness\.artifacts\.executionJson:/]) {
      expect(made.some((p) => field.test(p)), String(field)).toBe(true);
    }
  });

  it("accepts the render of the same document, and refuses one whose single status, count or heading differs", () => {
    expect(binding(rendered)).toEqual([]);
    // A status in a workspace-edge heading (workspace and stage, then Passed or Not assessed).
    const headings = [...rendered.matchAll(/(workspace:[^\s/]+(?:\/[^\s/]+)* \/ \w+): (Passed|Not assessed|Failed)/g)];
    expect(headings.length).toBeGreaterThan(6);
    const statuses = new Set(headings.map((h) => h[2]));
    expect(statuses.size).toBeGreaterThan(1);
    const first = headings[0]![0];
    const last = headings.at(-1)![0];
    for (const heading of [first, headings[Math.floor(headings.length / 2)]![0], last]) {
      const flipped = heading.replace(/: (Passed|Not assessed|Failed)$/, (_m, status: string) => `: ${status === "Passed" ? "Failed" : "Passed"}`);
      const found = binding(only(rendered, heading, flipped));
      expect(found, heading).toHaveLength(1);
      expect(found[0]).toContain("Audit Readiness section prints");
    }
    // Two edges that trade statuses leave every status total as it was, and each edge's own heading is still refused.
    const [a, b] = [headings.find((h) => h[2] === "Passed")!, headings.find((h) => h[2] === "Not assessed")!];
    expect(a).toBeDefined();
    const traded = only(only(rendered, a[0], `${a[1]}: Not assessed`), b[0], `${b[1]}: Passed`);
    expect(binding(traded)).toHaveLength(1);
    // A count: the heading of a built-bundle population, which prints how many units the run examined.
    const count = /(candidate Occurrences|files|file Attempts|captures) \( (\d+) \)/.exec(rendered)!;
    expect(count).not.toBeNull();
    const countFound = binding(only(rendered, count[0], `${count[1]} ( ${Number(count[2]) + 1} )`));
    expect(countFound).toHaveLength(1);
    expect(countFound[0]).toContain("built client assets section prints");
    // The old check, the lead paragraph of each section, would have let every one of these through.
    expect(pdfProblems(only(rendered, first, first.replace(/: \w+(?: assessed)?$/, ": Failed")), generated).filter((p) => p.includes("the lead of"))).toEqual([]);
  });

  it("binds each population count and each stage status to the label the section prints it under (GitLab#3118)", () => {
    // Each count of the readiness accounting and each status field of a receipt, as the render prints it: the label, then its value.
    const counts = [...rendered.matchAll(/(populations \/ (workspaces|stages|workspace Stage Edges|receipt Occurrences|artifact References) \/ (produced|delivered|accounted For))\s+(\d+)/g)];
    expect(new Set(counts.map((c) => c[2]))).toEqual(new Set(["workspaces", "stages", "workspace Stage Edges", "receipt Occurrences", "artifact References"]));
    for (const [whole, label, , , value] of counts.filter((c) => c[3] === "produced")) {
      const found = binding(only(rendered, whole, `${label} ${Number(value) + 1}`));
      expect(found, whole).toHaveLength(1);
      expect(found[0]).toContain("Audit Readiness section prints");
    }
    // A stale render whose count is the document's with more digits after it (6 printed as 60 or 67) is refused, and the same count passes (168-R1-2).
    for (const [whole, label, , , value] of counts.filter((c) => c[3] === "produced").slice(0, 2)) {
      for (const longer of [`${value}0`, `${value}7`]) expect(binding(only(rendered, whole, `${label} ${longer}`)), `${whole} -> ${longer}`).toHaveLength(1);
      expect(binding(only(rendered, whole, `${label} ${value}`)), whole).toEqual([]);
    }
    // A count of two digits or more, read the same way (a stream's byte count): 31 printed as 310 or 317 is refused.
    const wide = [...rendered.matchAll(/(\bbytes)\s+(\d{2,})\b/g)];
    expect(wide.length).toBeGreaterThan(0);
    for (const [whole, label, value] of wide.slice(0, 1)) {
      for (const longer of [`${value}0`, `${value}7`]) expect(binding(only(rendered, whole, `${label} ${longer}`)).length, `${whole} -> ${longer}`).toBeGreaterThan(0);
    }
    // Each count of the bundle's accounting ledger, by its row's label.
    const ledger = [...rendered.matchAll(/(\[(\d+)\] \/ (produced|delivered|unaccounted))\s+(\d+)/g)];
    expect(ledger.length).toBeGreaterThan(3);
    for (const [whole, label, , , value] of ledger.slice(0, 3)) {
      const found = binding(only(rendered, whole, `${label} ${Number(value) + 1}`));
      expect(found, whole).toHaveLength(1);
      expect(found[0]).toContain("built client assets section prints");
    }
    // A receipt's status field, flipped while every heading stays: the field still names the value the render lacks.
    const statuses = [...rendered.matchAll(/\bstatus\s+(passed|failed|not-assessed)\b/g)];
    expect(statuses.length).toBeGreaterThan(2);
    for (const nth of [0, statuses.length - 1]) {
      const [whole, status] = statuses[nth]!;
      const found = binding(only(rendered, whole, `status ${status === "passed" ? "failed" : "passed"}`, statuses.slice(0, nth).filter((s) => s[0] === whole).length));
      expect(found.length, whole).toBeGreaterThan(0);
    }
  });

  it("refuses a render of a document with other values, whichever order the checks run, and the matching pair passes", async () => {
    // The same sample document with a readiness block of a different shape (two more workspaces), rendered by the same renderer.
    const other = await readinessRenderFixture(["a", "b", "c", "d"], false);
    const otherDocument = { ...generated, readiness: other } as FindingsDocument;
    delete otherDocument.builtBundle;
    const admitted = await admitStoredReport(structuredClone(otherDocument));
    expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
    const otherText = textOf(buildHtml(admitted.data!, {}, { publicSample: true }));
    // Each render against the other's document is refused, in both orders; each against its own passes.
    expect(binding(otherText, otherDocument)).toEqual([]);
    expect(binding(otherText, generated).length).toBeGreaterThan(0);
    expect(binding(rendered, otherDocument).length).toBeGreaterThan(0);
    expect(binding(rendered, generated)).toEqual([]);
  });
});

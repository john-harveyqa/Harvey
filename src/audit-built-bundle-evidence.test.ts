import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { admitReadinessStage, bindReadinessPlanV1, createReadinessAdmission } from "./audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { createReadinessBuiltBundleSession, READINESS_BUNDLE_LIMITS, readinessBuiltBundleSelectionSha256, type ReadinessBuiltBundleExpectationsV1, type ReadinessBuiltBundleSelectionV1 } from "./audit-readiness-bundles.js";
import { BUILT_BUNDLE_POPULATION_NAMES, type ReadinessBuiltBundleAvailableDeliveryV1 } from "./audit-built-bundle-delivery.js";
import { closeReadinessExecutionV1, createReadinessImplicitReceipt, createReadinessNotAssessedReceipt, createReadinessProcessReceipt, createReadinessReceiptContext, prepareReadinessSpawn, readinessStageConfigurationSha256, type ReadinessProcessEvidenceV1, type ReadinessProcessLimitsV1, type StageReceiptV1 } from "./audit-readiness-receipts.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { BUILT_BUNDLE_SCAN_LIMITS, type BuiltBundleScanInput, type BuiltBundleScanResult } from "./scan/built-bundle-secrets.js";
import { assembleReadinessDelivery, createReadinessDisclosureV1 } from "./audit-readiness-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1, assertReadinessBuiltBundlePreservedV1, parseReadinessBuiltBundleRetainedSourceV1, reconcileReadinessBuiltBundleFindingsV1, resolveReadinessBuiltBundleSourceV1, validateReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleRetainedSourceV1 } from "./audit-built-bundle-evidence.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { applyBaseline } from "./audit-diff.js";
import { validateFindings, type AuditContext, type Finding, type ReportMeta } from "./findings.js";
import { enrichFindingsCwe } from "./cwe-map.js";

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

afterEach(async () => {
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

async function fixture(options: { allGap?: boolean; failedCleanup?: boolean } = {}) {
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
  await mkdir(join(created.target.targetRoot, "dist"));
  await writeFile(join(created.target.targetRoot, "dist", "client.js"), "globalThis.fixture='public';\n");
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
  return { source: retainedSource, readiness: paired, member, findings: structuredClone(member.delivery.populations.candidateOccurrences.map((candidate) => candidate.finding)) };
}

const meta: ReportMeta = {
  client: "Bundle fixture", subtitle: "Declared source binding", date: "2026-09-26", commit: "fixture", auditor: "schema fixture",
  confidential: true, overallHealth: 5, tenantIsolation: "Unknown", authModel: "Unknown", headline: "Partial audit",
  scope: "Schema fixtures only", methodology: "No target or scanner executable ran", outOfScope: "Execution authenticity",
};
const sourceOnly = (): ReadinessBuiltBundleRetainedSourceV1 => ({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
const context = (revision: string): AuditContext => ({ engagementId: revision, kind: "client-audit", target: { id: "fixture", revision }, producerVersions: { scanner: "1" }, schemaVersion: "1", assessedScope: ["source"], scopeComplete: true });

describe("source-bound built-bundle documents", () => {
  it.each(["source-only", "companion-absent", "companion-withheld"] as const)("keeps %s explicit and immutable", (reasonCode) => {
    const source = { ...sourceOnly(), reasonCode };
    const member = assembleReadinessBuiltBundleDocumentV1(source);
    expect(Object.keys(member)).toEqual(["delivery", "source"]);
    expect(member.delivery).toMatchObject({ availability: "not-assessed", reasonCode });
    expect(member.delivery.ledger).toHaveLength(12);
    expect(member.delivery.ledger.every((row) => row.produced === 0 && row.delivered === 0)).toBe(true);
    expect(validateReadinessBuiltBundleDocumentV1(JSON.parse(JSON.stringify(member)))).toEqual(member);
    expect(Object.isFrozen(member.source)).toBe(true);
    expect(Object.isFrozen(member.delivery.populations)).toBe(true);
  });

  it("refuses incomplete, unknown and null atomic members without treating them as absence", () => {
    const member = assembleReadinessBuiltBundleDocumentV1(sourceOnly());
    for (const value of [null, undefined, [], {}, { delivery: member.delivery }, { source: member.source }, { ...member, extra: true }, { ...member, source: null }, { ...member, delivery: null }]) {
      expect(() => validateReadinessBuiltBundleDocumentV1(value)).toThrow();
    }
    for (const source of [null, {}, { ...sourceOnly(), schemaVersion: 2 }, { ...sourceOnly(), kind: "other" }, { ...sourceOnly(), availability: "unknown" }, { ...sourceOnly(), reasonCode: "unknown" }, { ...sourceOnly(), expected: {} }, { ...sourceOnly(), companionJson: "{}" }]) {
      expect(() => parseReadinessBuiltBundleRetainedSourceV1(source)).toThrow();
    }
  });

  it("reuses the exact readiness strings and preserves all twelve partial populations", async () => {
    const state = await fixture();
    const resolved = resolveReadinessBuiltBundleSourceV1(state.source, state.readiness);
    if (resolved.availability !== "available" || state.member.delivery.availability !== "available") throw new Error("Expected available fixture");
    expect(resolved.artifacts).toEqual({ companionJson: state.source.companionJson, ...state.readiness.artifacts });
    expect(resolved.expected).toEqual(state.source.expected);
    expect(state.member.delivery.coverage).toEqual({ status: "partial", unitsExamined: 1, scope: "built-client-assets" });
    expect(Object.fromEntries(BUILT_BUNDLE_POPULATION_NAMES.map((name) => [name, state.member.delivery.populations[name].length]))).toEqual({
      candidateOccurrences: 1, requestedWorkspaces: 2, selectedRoots: 2, builds: 1, captures: 1, files: 3,
      fileAttempts: 2, unsupportedOrUnassessed: 2, workspaceBuildOutputEdges: 2, fileWorkspaceEdges: 6, scannerAssessments: 1, artifactReferences: 3,
    });
    expect(state.member.delivery.populations.scannerAssessments[0]?.assessment).toMatchObject({ kind: "not-assessed", unitsExamined: 1 });
    expect(state.member.delivery.proof).toEqual({ executionAuthority: "none", executionAuthenticity: "not-established", providerVerification: "not-performed", deploymentEquivalence: "not-established", qualityUpgrade: "none" });
    expect(validateFindings({ meta, findings: state.findings, readiness: state.readiness, builtBundle: state.member }, { expectedBuiltBundle: state.member })).toEqual({ ok: true, errors: [] });
  });

  it("retains available all-gap evidence and surviving capture evidence after declared cleanup failure", async () => {
    const allGap = await fixture({ allGap: true });
    expect(allGap.member.delivery).toMatchObject({ availability: "available", coverage: { status: "not-assessed", unitsExamined: 0 } });
    expect(allGap.member.delivery.populations.requestedWorkspaces).toHaveLength(2);
    expect(allGap.member.delivery.populations.unsupportedOrUnassessed).toHaveLength(2);
    expect(allGap.member.delivery.populations.candidateOccurrences).toEqual([]);
    expect(validateReadinessBuiltBundleDocumentV1(allGap.member, allGap.readiness)).toEqual(allGap.member);
    const failed = await fixture({ failedCleanup: true });
    expect(failed.readiness).toMatchObject({ status: "failed", execution: { cleanup: { status: "failed" } } });
    expect(failed.member.delivery).toMatchObject({ availability: "available", coverage: { status: "partial", unitsExamined: 1 } });
    expect(failed.findings).toHaveLength(1);
    expect(validateReadinessBuiltBundleDocumentV1(failed.member, failed.readiness)).toEqual(failed.member);
  });

  it("requires all nine independently retained pins, including null Git and workspace order", async () => {
    const state = await fixture();
    const original = state.source;
    for (const key of Object.keys(original.expected)) {
      const missing = { ...original, expected: { ...original.expected } as Record<string, unknown> };
      delete missing.expected[key];
      expect(() => parseReadinessBuiltBundleRetainedSourceV1(missing), key).toThrow();
      const changed = { ...original, expected: { ...original.expected, [key]: key === "sourceGitHead" ? "0".repeat(40) : key === "requestedWorkspaceIds" ? [original.expected.requestedWorkspaceIds[0]] : "0".repeat(64) } };
      expect(() => resolveReadinessBuiltBundleSourceV1(changed as typeof original, state.readiness), key).toThrow();
      expect(() => assembleReadinessBuiltBundleDocumentV1(changed as typeof original, state.readiness), key).toThrow();
    }
    for (const ids of [[], [...original.expected.requestedWorkspaceIds].reverse(), [...original.expected.requestedWorkspaceIds, original.expected.requestedWorkspaceIds[0]], ["workspace:../escape"], ["workspace:\ud800"]]) {
      expect(() => parseReadinessBuiltBundleRetainedSourceV1({ ...original, expected: { ...original.expected, requestedWorkspaceIds: ids } })).toThrow();
    }
    expect(original.expected.sourceGitHead).toBeNull();
    expect(() => parseReadinessBuiltBundleRetainedSourceV1({ ...original, expected: { ...original.expected, extra: true } })).toThrow();
    for (const companionJson of ["", "{", `${original.companionJson}\ud800`]) expect(() => parseReadinessBuiltBundleRetainedSourceV1({ ...original, companionJson })).toThrow();
  });

  it("refuses changed C/D/E bytes, missing readiness and a separately valid but different readiness pair", async () => {
    const state = await fixture();
    expect(() => resolveReadinessBuiltBundleSourceV1({ ...state.source, companionJson: state.source.companionJson + " " }, state.readiness)).toThrow();
    expect(() => assembleReadinessBuiltBundleDocumentV1({ ...state.source, companionJson: state.source.companionJson + " " }, state.readiness)).toThrow();
    for (const key of ["descriptorJson", "executionJson"] as const) {
      const readiness = structuredClone(state.readiness);
      readiness.artifacts[key] += " ";
      expect(() => validateReadinessBuiltBundleDocumentV1(state.member, readiness)).toThrow();
    }
    expect(() => validateReadinessBuiltBundleDocumentV1(state.member)).toThrow();
    expect(() => validateReadinessBuiltBundleDocumentV1(state.member, createReadinessDisclosureV1("not-requested"))).toThrow();
    const other = await fixture();
    expect(() => validateReadinessBuiltBundleDocumentV1(state.member, other.readiness)).toThrow();
  });

  it("rejects every missing, duplicated or type-substituted population and altered factual counts", async () => {
    const state = await fixture();
    for (const name of BUILT_BUNDLE_POPULATION_NAMES) {
      for (const kind of ["remove", "duplicate", "numeric-object"] as const) {
        const delivery = structuredClone(state.member.delivery) as ReadinessBuiltBundleAvailableDeliveryV1;
        const population = [...delivery.populations[name]];
        const populations = delivery.populations as unknown as Record<string, unknown>;
        populations[name] = kind === "remove" ? population.slice(1) : kind === "duplicate" ? [...population, population[0]] : { ...population };
        expect(() => validateReadinessBuiltBundleDocumentV1({ ...state.member, delivery }, state.readiness), `${name}/${kind}`).toThrow();
      }
    }
    for (const unitsExamined of [0, -1, NaN, Infinity, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      const delivery = state.member.delivery as ReadinessBuiltBundleAvailableDeliveryV1;
      expect(() => validateReadinessBuiltBundleDocumentV1({ ...state.member, delivery: { ...delivery, coverage: { ...delivery.coverage, unitsExamined } } }, state.readiness)).toThrow();
    }
  });

  it("uses the externally held original to reject internally consistent replacement or total member removal", async () => {
    const state = await fixture();
    const companionJson = state.source.companionJson + "\n";
    const replacement = assembleReadinessBuiltBundleDocumentV1({ ...state.source, companionJson, expected: { ...state.source.expected, companionSha256: hash(companionJson) } }, state.readiness);
    expect(validateReadinessBuiltBundleDocumentV1(replacement, state.readiness)).toEqual(replacement);
    expect(() => assertReadinessBuiltBundlePreservedV1(state.member, replacement, state.readiness)).toThrow(/not preserved/);
    expect(() => assertReadinessBuiltBundlePreservedV1(state.member, undefined, state.readiness)).toThrow();
    const document = { meta, findings: state.findings, readiness: state.readiness, builtBundle: replacement };
    expect(validateFindings(document).ok).toBe(true);
    expect(validateFindings(document, { expectedBuiltBundle: state.member }).ok).toBe(false);
    expect(validateFindings({ meta, findings: [] }, { expectedBuiltBundle: assembleReadinessBuiltBundleDocumentV1(sourceOnly()) }).ok).toBe(false);
  });

  it("joins candidate identity once through namespacing and known owner enrichment", async () => {
    const state = await fixture();
    const [candidate] = state.member.delivery.populations.candidateOccurrences;
    const prepared = prepareFindings(enrichFindingsCwe(state.findings.map((finding) => ({ ...finding, module: "M1", onHotspot: true, hotspotRank: 1 }))));
    const findings = prepared.map((finding) => ({ ...finding, id: `${finding.id}@workspace:root` }));
    expect(reconcileReadinessBuiltBundleFindingsV1(state.member, findings, state.readiness)).toEqual([{ captureId: candidate!.captureId, occurrence: 0, candidateId: candidate!.candidateId, findingIndex: 0 }]);
    const escalated = prepareFindings(findings.map((finding) => ({ ...finding, severity: "Critical" as const, dataClass: { table: "public.fixture", categories: ["PHI"], infotypes: ["MRN"], escalatedFrom: "High" as const, reason: "Owner-declared escalation fixture." } })));
    expect(reconcileReadinessBuiltBundleFindingsV1(state.member, escalated, state.readiness)).toHaveLength(1);
    const annotated = prepareFindings(findings.map((finding) => ({ ...finding, baselineStatus: "persistent" as const, baselineReason: "Prior observation.", assessment: { disposition: "confirmed" as const, evidenceKind: "source-review" as const, reviewStatus: "reviewed" as const, sourceScope: "current" as const, reason: "Independent review", review: { reviewer: "fixture", evidence: ["fixture://source"] } } })));
    expect(reconcileReadinessBuiltBundleFindingsV1(state.member, annotated, state.readiness)).toHaveLength(1);
    for (const invalid of [[], [...findings, { ...findings[0]!, id: "other-display" }], [{ ...state.findings[0]!, id: `${candidate!.candidateId}@workspace:root` }], [{ ...findings[0]!, evidence: "Substituted evidence" }], [{ ...findings[0]!, module: "M4" }], [{ ...findings[0]!, cwe: ["invented-cwe"] }], [...findings, { ...state.findings[0]!, id: "renamed-duplicate" }]]) {
      expect(() => reconcileReadinessBuiltBundleFindingsV1(state.member, invalid, state.readiness)).toThrow();
    }
  });

  it("protects the real assembly and baseline seams without appending a candidate or ran row", async () => {
    const state = await fixture();
    const recorded = [{ module: "M1" as const, status: "partial" as const, reason: "Semantic/source coverage remains incomplete." }];
    const assemble = (findings: Finding[]) => assembleEngagementDocument(recorded, { connected: false, dynamic: false, llm: false }, findings, meta, undefined, {}, undefined, context("current"), state.readiness, state.member);
    const document = assemble(state.findings);
    expect(document.findings).toHaveLength(1);
    expect(document.builtBundle).toEqual(state.member);
    expect(document.coverage?.filter((row) => row.module === "M1")).toMatchObject([{ status: "partial" }]);
    expect(validateFindings(JSON.parse(JSON.stringify(document)), { expectedBuiltBundle: state.member })).toEqual({ ok: true, errors: [] });
    expect(() => assemble([])).toThrow(/exactly one/);
    expect(() => assemble([...state.findings, ...state.findings])).toThrow(/exactly one/);
    const prior = { ...document, auditContext: context("prior") };
    const compared = applyBaseline(document, prior);
    expect(compared.builtBundle).toEqual(state.member);
    expect(compared.findings).toHaveLength(1);
    expect(compared.findings[0]?.baselineStatus).toBe("persistent");
    expect(validateFindings(compared, { expectedBuiltBundle: state.member }).ok).toBe(true);
  });

  it("does not report a reviewed prior bundle candidate as remediated after source-only or all-gap runs", async () => {
    const state = await fixture();
    const prior = { meta, auditContext: context("prior"), readiness: state.readiness, builtBundle: state.member, findings: prepareFindings(state.findings.map((finding) => ({ ...finding, module: "M1", assessment: { disposition: "confirmed" as const, evidenceKind: "source-review" as const, reviewStatus: "reviewed" as const, sourceScope: "current" as const, reason: "Independent review", review: { reviewer: "fixture", evidence: ["fixture://source"] } } }))) };
    const gap = await fixture({ allGap: true });
    for (const current of [
      { meta, findings: [], auditContext: context("current") },
      { meta, findings: [], auditContext: context("current"), builtBundle: assembleReadinessBuiltBundleDocumentV1(sourceOnly()) },
      { meta, findings: [], auditContext: context("current"), readiness: gap.readiness, builtBundle: gap.member },
    ]) {
      const result = applyBaseline(current, prior);
      expect(result.baseline?.counts).toEqual({ persistent: 0, new: 0, resolved: 0 });
      expect(result.baseline?.unresolved).toHaveLength(1);
      expect(result.baseline?.unresolved?.[0]?.baselineReason).toContain("absence is not remediation");
      expect(result.baseline?.comparison?.denominators.comparablePrior).toBe(0);
    }
  });
});

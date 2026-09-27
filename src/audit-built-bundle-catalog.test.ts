import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { prepareFindings } from "../report-template/dispositions.mjs";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { admitReadinessStage, bindReadinessPlanV1, createReadinessAdmission } from "./audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { createReadinessBuiltBundleSession, READINESS_BUNDLE_LIMITS, readinessBuiltBundleSelectionSha256, type ReadinessBuiltBundleExpectationsV1, type ReadinessBuiltBundleSelectionV1 } from "./audit-readiness-bundles.js";
import { closeReadinessExecutionV1, createReadinessImplicitReceipt, createReadinessNotAssessedReceipt, createReadinessProcessReceipt, createReadinessReceiptContext, prepareReadinessSpawn, readinessStageConfigurationSha256, type ReadinessProcessEvidenceV1, type ReadinessProcessLimitsV1, type StageReceiptV1 } from "./audit-readiness-receipts.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { BUILT_BUNDLE_SCAN_LIMITS, type BuiltBundleScanInput, type BuiltBundleScanResult } from "./scan/built-bundle-secrets.js";
import { assembleReadinessDelivery } from "./audit-readiness-delivery.js";
import { assembleReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleRetainedSourceV1 } from "./audit-built-bundle-evidence.js";
import type { Finding } from "./findings.js";
import type { ProbeReport } from "./audit-runner.js";
import { assembleReadinessBuiltBundleCatalogV1, validateReadinessBuiltBundleCatalogV1, type ReadinessBuiltBundleCatalogInputV1 } from "./audit-built-bundle-catalog.js";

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

const notAssessed = (findings?: Finding[]): ProbeReport => ({ kind: "not-assessed", reason: "Source scope is not assessed.", provenance: "TRIED", falsifier: "Retain a completed source-input receipt.", ...(findings === undefined ? {} : { findings }) });
const freeze = <T>(value: T): T => {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
};

describe("owning M1 built-bundle catalog", () => {
  let state: Awaited<ReturnType<typeof fixture>>;
  let candidate: Finding;
  let input: ReadinessBuiltBundleCatalogInputV1;
  beforeAll(async () => {
    state = await fixture();
    candidate = { ...prepareFindings(state.findings)[0]!, id: "arbitrary-display-identity", module: "M1" };
    const unrelated = { ...candidate, id: "unrelated", origin: undefined, evidence: "Distinct source observation." };
    input = freeze({ module: "M1", original: state.member, readiness: state.readiness, reports: [
      { kind: "examined", unitsExamined: 2, scope: "source files", detail: "Separate source population", findings: [unrelated], instance: "apps/one", hotspots: [], producerExecutionReceipts: [] },
      notAssessed(),
      notAssessed([{ ...unrelated, id: "another-source", evidence: "Another distinct source observation." }, candidate]),
      { status: "partial", detail: "Legacy report", reason: "Legacy scope limitation", findings: [], instance: "apps/two" },
    ] });
  });

  it("binds an original candidate to actual report/finding coordinates without changing reports", () => {
    const before = structuredClone(input);
    const catalog = assembleReadinessBuiltBundleCatalogV1(input);
    const produced = state.member.delivery.populations.candidateOccurrences[0]!;
    expect(catalog).toMatchObject({ schemaVersion: 1, kind: "harvey-m1-built-bundle-reference", module: "M1", surface: "built-client-assets", wholeModule: false, availability: "available", companionSha256: state.source.expected.companionSha256 });
    expect(catalog.candidates).toEqual([{ captureId: produced.captureId, occurrence: 0, candidateId: produced.candidateId, reportIndex: 2, findingIndex: 1 }]);
    // Field order is explicit here, independent of the production canonicalizer.
    const pins = state.source.expected;
    const expectedHash = hash(JSON.stringify({ companionSha256: pins.companionSha256, descriptorSha256: pins.descriptorSha256, executionSha256: pins.executionSha256,
      mechanicalContextSha256: pins.mechanicalContextSha256, originalPlanSha256: pins.originalPlanSha256, requestedWorkspaceIds: pins.requestedWorkspaceIds,
      selectionSha256: pins.selectionSha256, sourceContentSha256: pins.sourceContentSha256, sourceGitHead: pins.sourceGitHead }));
    expect(catalog).toHaveProperty("expectationsSha256", expectedHash);
    expect(input).toEqual(before);
    expect(Object.isFrozen(catalog)).toBe(true);
    expect(Object.isFrozen(catalog.candidates)).toBe(true);
    expect(Object.isFrozen(catalog.candidates[0])).toBe(true);
    expect(catalog).not.toHaveProperty("unitsExamined");
    expect(catalog).not.toHaveProperty("commandExecutionReceipts");
    expect(catalog).not.toHaveProperty("status");
    expect(validateReadinessBuiltBundleCatalogV1(JSON.parse(JSON.stringify(catalog)), input)).toEqual(catalog);
  });

  it.each(["examined", "not-assessed", "ran", "partial", "requires-live-run"] as const)("preserves %s report semantics and legitimate metadata", (kind) => {
    const report: ProbeReport = kind === "examined"
      ? { kind, unitsExamined: 1, scope: "selected client file", detail: "Partial bundle scan", reason: "Other selected files were not assessed", findings: [candidate], instance: "apps/one", hotspots: [], producerExecutionReceipts: [] }
      : kind === "not-assessed" ? notAssessed([candidate])
        : kind === "ran" ? { status: kind, detail: "Legacy M1 observation", findings: [candidate] }
          : kind === "partial" ? { status: kind, detail: "Legacy M1 observation", reason: "Incomplete scope", findings: [candidate] }
            : { status: kind, reason: "Legacy unavailable source with retained candidate", findings: [candidate] };
    const current = { ...input, reports: freeze([report]) };
    const before = structuredClone(current.reports);
    const catalog = assembleReadinessBuiltBundleCatalogV1(current);
    expect(catalog.candidates[0]).toMatchObject({ reportIndex: 0, findingIndex: 0 });
    expect(current.reports).toEqual(before);
    expect(catalog.wholeModule).toBe(false);
    expect(validateReadinessBuiltBundleCatalogV1(JSON.parse(JSON.stringify(catalog)), current)).toEqual(catalog);
  });

  it("has explicit empty candidates for available all-gap and actual not-assessed sources", async () => {
    const gap = await fixture({ allGap: true });
    const gapInput = { module: "M1" as const, original: gap.member, readiness: gap.readiness, reports: [notAssessed([])] };
    const catalog = assembleReadinessBuiltBundleCatalogV1(gapInput);
    expect(gap.member.delivery).toMatchObject({ availability: "available", coverage: { status: "not-assessed", unitsExamined: 0 } });
    expect(catalog).toMatchObject({ availability: "available", companionSha256: gap.source.expected.companionSha256, expectationsSha256: expect.stringMatching(/^[a-f0-9]{64}$/), candidates: [] });
    expect(validateReadinessBuiltBundleCatalogV1(JSON.parse(JSON.stringify(catalog)), gapInput)).toEqual(catalog);
    for (const reasonCode of ["source-only", "companion-absent", "companion-withheld"] as const) {
      const original = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode });
      const absent = { module: "M1" as const, original, reports: [notAssessed()] };
      const empty = assembleReadinessBuiltBundleCatalogV1(absent);
      expect(empty).toEqual({ schemaVersion: 1, kind: "harvey-m1-built-bundle-reference", module: "M1", surface: "built-client-assets", wholeModule: false, availability: "not-assessed", reasonCode, candidates: [] });
      expect(empty).not.toHaveProperty("companionSha256");
      expect(empty).not.toHaveProperty("expectationsSha256");
      expect(validateReadinessBuiltBundleCatalogV1(JSON.parse(JSON.stringify(empty)), absent)).toEqual(empty);
      for (const altered of [
        { ...empty, companionSha256: "f".repeat(64) },
        { ...empty, expectationsSha256: "f".repeat(64) },
        { ...empty, reasonCode: "invented" },
        { ...empty, candidates: [{ captureId: "invented", occurrence: 0, candidateId: "invented", reportIndex: 0, findingIndex: 0 }] },
      ]) expect(() => validateReadinessBuiltBundleCatalogV1(altered, absent)).toThrow();
    }
  });

  it("retains candidate associations with failed cleanup without promoting scope", async () => {
    const failed = await fixture({ failedCleanup: true });
    const source = { module: "M1" as const, original: failed.member, readiness: failed.readiness, reports: [notAssessed(failed.findings)] };
    expect(failed.readiness.execution.cleanup.status).toBe("failed");
    expect(assembleReadinessBuiltBundleCatalogV1(source)).toMatchObject({ availability: "available", wholeModule: false, candidates: [{ reportIndex: 0, findingIndex: 0 }] });
  });

  it("rejects wrong owner modules and candidate module annotations", () => {
    expect(() => assembleReadinessBuiltBundleCatalogV1({ ...input, module: "M2" })).toThrow(/module/);
    expect(() => assembleReadinessBuiltBundleCatalogV1({ ...input, reports: [notAssessed([{ ...candidate, module: "M8" }])] })).toThrow(/module/);
    expect(() => validateReadinessBuiltBundleCatalogV1({ ...assembleReadinessBuiltBundleCatalogV1(input), module: "M2" }, input)).toThrow();
  });

  it("refuses absent, duplicated, ambiguous, changed and display-id-impostor candidate observations", () => {
    const changed = { ...candidate, evidence: "Replaced safe observation." };
    const impostor = { ...candidate, id: state.findings[0]!.id, origin: { ...candidate.origin!, producerId: "unrelated-producer" } };
    const duplicateObservation = { ...candidate, id: "separate-display", origin: { ...candidate.origin!, producerId: "unrelated-producer" } };
    for (const reports of [
      [notAssessed([])], [notAssessed([candidate, candidate])], [notAssessed([candidate]), notAssessed([candidate])],
      [notAssessed([changed])], [notAssessed([impostor])], [notAssessed([candidate, duplicateObservation])],
    ]) expect(() => assembleReadinessBuiltBundleCatalogV1({ ...input, reports })).toThrow();
    const catalog = assembleReadinessBuiltBundleCatalogV1(input);
    expect(() => validateReadinessBuiltBundleCatalogV1(catalog, { ...input, reports: [notAssessed([changed])] })).toThrow();
  });

  it("revalidates actual coordinates when the original reports change", () => {
    const catalog = assembleReadinessBuiltBundleCatalogV1(input);
    const reordered = [...input.reports].reverse();
    expect(() => validateReadinessBuiltBundleCatalogV1(catalog, { ...input, reports: reordered })).toThrow(/coordinates/);
    const shifted = structuredClone(input.reports);
    shifted[2]!.findings!.unshift({ ...candidate, id: "new-non-candidate", origin: undefined, evidence: "Another source observation." });
    expect(() => validateReadinessBuiltBundleCatalogV1(catalog, { ...input, reports: shifted })).toThrow(/coordinates/);
  });

  it("rejects count-preserving coordinate/identity tampering, duplicate rows and unknown keys", () => {
    const catalog = assembleReadinessBuiltBundleCatalogV1(input);
    const row = catalog.candidates[0]!;
    const mutations = [
      { ...catalog, schemaVersion: 2 }, { ...catalog, kind: "other" }, { ...catalog, surface: "source" }, { ...catalog, wholeModule: true },
      { ...catalog, extra: true }, { ...catalog, availability: "not-assessed" }, { ...catalog, candidates: [] },
      { ...catalog, candidates: [row, row] }, { ...catalog, candidates: [{ ...row, unknown: "field" }] },
      ...["captureId", "candidateId"].map((key) => ({ ...catalog, candidates: [{ ...row, [key]: "changed" }] })),
      ...["occurrence", "reportIndex", "findingIndex"].flatMap((key) => [-1, 0.5, 99, "2", null].map((value) => ({ ...catalog, candidates: [{ ...row, [key]: value }] }))),
      { ...catalog, companionSha256: "f".repeat(64) }, { ...catalog, expectationsSha256: "f".repeat(64) },
    ];
    for (const value of [null, undefined, [], {}, ...mutations]) expect(() => validateReadinessBuiltBundleCatalogV1(value, input)).toThrow();
    // Equal finding counts and an unchanged source digest do not establish a coordinate.
    expect(() => validateReadinessBuiltBundleCatalogV1({ ...catalog, candidates: [{ ...row, reportIndex: 0, findingIndex: 0 }] }, input)).toThrow();
  });

  it("validates every independently retained source pin and paired artifact before trusting a catalog", () => {
    const catalog = assembleReadinessBuiltBundleCatalogV1(input);
    for (const key of Object.keys(state.source.expected)) {
      const original = structuredClone(state.member);
      if (original.source.availability !== "available") throw new Error("available fixture required");
      const expected = original.source.expected as unknown as Record<string, unknown>;
      expected[key] = key === "requestedWorkspaceIds" ? ["workspace:forged"] : key === "sourceGitHead" ? "f".repeat(40) : "f".repeat(64);
      expect(() => validateReadinessBuiltBundleCatalogV1(catalog, { ...input, original })).toThrow();
    }
    for (const part of ["descriptorJson", "executionJson"] as const) {
      const readiness = structuredClone(state.readiness);
      readiness.artifacts[part] += "\n";
      expect(() => validateReadinessBuiltBundleCatalogV1(catalog, { ...input, readiness })).toThrow();
    }
    expect(() => validateReadinessBuiltBundleCatalogV1(catalog, { ...input, readiness: undefined })).toThrow();
    const source = { ...state.source, companionJson: state.source.companionJson + "\n" };
    const replaced = assembleReadinessBuiltBundleDocumentV1({ ...source, expected: { ...source.expected, companionSha256: hash(source.companionJson) } }, state.readiness);
    const replacementCatalog = assembleReadinessBuiltBundleCatalogV1({ ...input, original: replaced });
    expect(() => validateReadinessBuiltBundleCatalogV1(replacementCatalog, input)).toThrow();
  });

  it("canonicalizes object keys but never repairs or recomputes original expectation values", () => {
    const expected = Object.fromEntries(Object.entries(state.source.expected).reverse()) as unknown as ReadinessBuiltBundleExpectationsV1;
    const reordered = assembleReadinessBuiltBundleDocumentV1({ ...state.source, expected }, state.readiness);
    expect(assembleReadinessBuiltBundleCatalogV1({ ...input, original: reordered })).toEqual(assembleReadinessBuiltBundleCatalogV1(input));
  });

  it("refuses malformed typed and legacy reports without interpreting them as examined", () => {
    const malformed: unknown[] = [null, [], {}, { kind: "unknown" },
      { kind: "examined", unitsExamined: 0, scope: "source", detail: "zero", findings: [] },
      { kind: "examined", unitsExamined: Number.NaN, scope: "source", detail: "invalid", findings: [] },
      { kind: "examined", unitsExamined: 1, scope: "", detail: "missing scope", findings: [] },
      { kind: "examined", unitsExamined: 1, scope: "source", detail: "", findings: [] },
      { kind: "examined", unitsExamined: 1, scope: "source", detail: "missing findings" },
      { kind: "not-assessed", reason: "", provenance: "TRIED", falsifier: "retry" },
      { kind: "not-assessed", reason: "gap", provenance: "invented", falsifier: "retry" },
      { kind: "not-assessed", reason: "gap", provenance: "TRIED", falsifier: "" },
      { status: "unknown", detail: "invalid status" }, { status: "ran", detail: "" },
      { status: "partial", detail: "work", reason: "" }, { status: "requires-live-run", reason: "" },
      { status: "ran", detail: "work", findings: {} }, { status: "ran", detail: "work", findings: [null] },
    ];
    for (const report of malformed) expect(() => assembleReadinessBuiltBundleCatalogV1({ ...input, reports: [report as ProbeReport] })).toThrow();
    expect(() => assembleReadinessBuiltBundleCatalogV1({ ...input, reports: new Array<ProbeReport>(1) })).toThrow();
  });
});

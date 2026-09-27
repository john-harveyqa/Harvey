import { createHash } from "node:crypto";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverReadinessPlan } from "./audit-readiness.js";
import {
  admitReadinessStage,
  bindReadinessPlanV1,
  createReadinessAdmission,
} from "./audit-readiness-authority.js";
import { createReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import {
  createReadinessBuiltBundleSession,
  READINESS_BUNDLE_LIMITS,
  readinessBuiltBundleSelectionSha256,
  type ReadinessBuiltBundleExpectationsV1,
  type ReadinessBuiltBundleSelectionV1,
} from "./audit-readiness-bundles.js";
import {
  assembleReadinessBuiltBundleDelivery,
  assembleReadinessBuiltBundleNotAssessedDelivery,
  builtBundleCandidateFindings,
  builtBundlePopulations,
  validateReadinessBuiltBundleDeliveryV1,
  type BuiltBundlePopulationNameV1,
  type ReadinessBuiltBundleAvailableDeliveryV1,
} from "./audit-built-bundle-delivery.js";
import {
  closeReadinessExecutionV1,
  createReadinessImplicitReceipt,
  createReadinessNotAssessedReceipt,
  createReadinessProcessReceipt,
  createReadinessReceiptContext,
  prepareReadinessSpawn,
  readinessStageConfigurationSha256,
  type ReadinessProcessEvidenceV1,
  type ReadinessProcessLimitsV1,
  type StageReceiptV1,
} from "./audit-readiness-receipts.js";
import {
  captureSourceSentinel,
  cleanupDisposableTarget,
  createDisposableTarget,
  type DisposableTarget,
} from "./disposable-target.js";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import {
  BUILT_BUNDLE_SCAN_LIMITS,
  type BuiltBundleScanInput,
  type BuiltBundleScanResult,
} from "./scan/built-bundle-secrets.js";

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

async function fixture(): Promise<{
  artifacts: { companionJson: string; descriptorJson: string; executionJson: string };
  expected: ReadinessBuiltBundleExpectationsV1;
}> {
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
  await session.afterBuild(created.target, buildReceipt, true);
  const cleanup = await cleanupDisposableTarget(created.target);
  const execution = closeReadinessExecutionV1(evidence, { binding, receipts, cleanup });
  const readiness = createReadinessArtifactsV1(evidence, { binding, execution });
  const companion = session.finish({ descriptorJson: readiness.descriptorJson, executionJson: readiness.executionJson });
  if (companion.status !== "ready") throw new Error("Expected a ready schema fixture companion.");
  const expected: ReadinessBuiltBundleExpectationsV1 = {
    companionSha256: companion.sha256,
    descriptorSha256: readiness.descriptorSha256,
    executionSha256: readiness.executionSha256,
    originalPlanSha256: companion.assessment.originalPlanSha256,
    sourceContentSha256: companion.assessment.source.contentSha256,
    sourceGitHead: companion.assessment.source.gitHead,
    mechanicalContextSha256: companion.assessment.source.mechanicalContextSha256,
    selectionSha256: readinessBuiltBundleSelectionSha256(selection),
    requestedWorkspaceIds,
  };
  return {
    artifacts: {
      companionJson: companion.json,
      descriptorJson: readiness.descriptorJson,
      executionJson: readiness.executionJson,
    },
    expected,
  };
}

function row(delivery: ReadinessBuiltBundleAvailableDeliveryV1, population: BuiltBundlePopulationNameV1) {
  return delivery.ledger.find((entry) => entry.population === population)!;
}

describe("readiness built-bundle delivery adapter", () => {
  it("conserves one candidate occurrence while retaining both workspace edges and partial gaps", async () => {
    const pair = await fixture();
    const delivery = assembleReadinessBuiltBundleDelivery(pair.artifacts, pair.expected);
    const populations = builtBundlePopulations(delivery);

    expect(delivery.coverage).toEqual({ status: "partial", unitsExamined: 1, scope: "built-client-assets" });
    expect(populations.requestedWorkspaces).toHaveLength(2);
    expect(populations.selectedRoots).toHaveLength(2);
    expect(populations.builds).toEqual([expect.objectContaining({ status: "captured" })]);
    expect(populations.captures).toHaveLength(1);
    expect(populations.files).toHaveLength(3);
    expect(populations.fileAttempts).toHaveLength(2);
    expect(populations.candidateOccurrences).toHaveLength(1);
    expect(populations.workspaceBuildOutputEdges).toHaveLength(2);
    expect(populations.fileWorkspaceEdges).toHaveLength(6);
    expect(populations.unsupportedOrUnassessed.map((gap) => gap.kind)).toEqual(["unsupported-file", "scanner"]);
    expect(populations.scannerAssessments).toEqual([expect.objectContaining({ assessment: expect.objectContaining({ kind: "not-assessed", unitsExamined: 1 }) })]);
    expect(populations.artifactReferences.map((artifact) => artifact.role)).toEqual(["companion", "readiness-descriptor", "readiness-execution"]);
    expect(row(delivery, "candidateOccurrences")).toEqual(expect.objectContaining({ produced: 1, delivered: 1, unaccounted: 0 }));
    expect(row(delivery, "fileWorkspaceEdges")).toEqual(expect.objectContaining({ produced: 6, delivered: 6, unaccounted: 0 }));
    expect(builtBundleCandidateFindings(delivery)).toHaveLength(1);
    expect(JSON.stringify(delivery)).not.toContain("companionJson");
    expect(JSON.stringify(delivery)).not.toContain("globalThis.fixture");
    expect(delivery.proof).toEqual({
      executionAuthority: "none",
      executionAuthenticity: "not-established",
      providerVerification: "not-performed",
      deploymentEquivalence: "not-established",
      qualityUpgrade: "none",
    });
    expect(Object.isFrozen(populations.candidateOccurrences[0])).toBe(true);
  });

  it("requires all three raw strings, all nine independent pins and an unchanged projection", async () => {
    const pair = await fixture();
    const delivery = assembleReadinessBuiltBundleDelivery(pair.artifacts, pair.expected);
    expect(validateReadinessBuiltBundleDeliveryV1(delivery, {
      availability: "available",
      artifacts: pair.artifacts,
      expected: pair.expected,
    })).toEqual(delivery);

    for (const key of [
      "companionSha256",
      "descriptorSha256",
      "executionSha256",
      "originalPlanSha256",
      "sourceContentSha256",
      "mechanicalContextSha256",
      "selectionSha256",
    ] as const) {
      expect(() => assembleReadinessBuiltBundleDelivery(pair.artifacts, { ...pair.expected, [key]: "0".repeat(64) })).toThrow();
    }
    expect(() => assembleReadinessBuiltBundleDelivery(pair.artifacts, {
      ...pair.expected,
      sourceGitHead: "0".repeat(40),
    })).toThrow();
    expect(() => assembleReadinessBuiltBundleDelivery(pair.artifacts, {
      ...pair.expected,
      requestedWorkspaceIds: [pair.expected.requestedWorkspaceIds[0]!],
    })).toThrow();
    for (const key of ["companionJson", "descriptorJson", "executionJson"] as const) {
      expect(() => assembleReadinessBuiltBundleDelivery({ ...pair.artifacts, [key]: `${pair.artifacts[key]} ` }, pair.expected)).toThrow();
    }
    const altered = structuredClone(delivery) as unknown as {
      populations: { candidateOccurrences: unknown[] };
    };
    altered.populations.candidateOccurrences.pop();
    expect(() => validateReadinessBuiltBundleDeliveryV1(altered, {
      availability: "available",
      artifacts: pair.artifacts,
      expected: pair.expected,
    })).toThrow(/projection mismatch/);
  });

  it.each(["companion-absent", "companion-withheld", "source-only"] as const)(
    "delivers %s as an explicit empty not-assessed population",
    (reasonCode) => {
      const delivery = assembleReadinessBuiltBundleNotAssessedDelivery(reasonCode);
      expect(delivery).toMatchObject({ availability: "not-assessed", reasonCode });
      expect(delivery.reason).toMatch(reasonCode === "companion-withheld"
        ? /withheld.*public identity collided.*not delivered as assessed/i
        : /not assessed|source inputs only/i);
      expect(delivery.provenance).not.toEqual([]);
      expect(delivery.falsifier).not.toBe("");
      expect(delivery.ledger).toHaveLength(12);
      expect(delivery.ledger.every((entry) => entry.produced === 0 && entry.delivered === 0 && entry.unaccounted === 0)).toBe(true);
      expect(Object.values(delivery.populations).every((population) => population.length === 0)).toBe(true);
      expect(validateReadinessBuiltBundleDeliveryV1(delivery, { availability: "not-assessed", reasonCode })).toEqual(delivery);
    },
  );
});

import type { Finding } from "./findings.js";
import {
  parseReadinessBuiltBundleAssessmentV1,
  type ReadinessBuiltBundleExpectationsV1,
} from "./audit-readiness-bundles.js";
import type {
  BuiltBundleNotAssessedCode,
  BuiltBundleScanAttempt,
} from "./scan/built-bundle-secrets.js";

const AUTHORITY = Object.freeze({
  executionAuthority: "none",
  executionAuthenticity: "not-established",
  providerVerification: "not-performed",
  deploymentEquivalence: "not-established",
  qualityUpgrade: "none",
} as const);

export interface ReadinessBuiltBundleDeliveryArtifactsV1 {
  readonly companionJson: string;
  readonly descriptorJson: string;
  readonly executionJson: string;
}

export type ReadinessBuiltBundleNotAssessedCodeV1 =
  | "companion-absent"
  | "companion-withheld"
  | "source-only";

interface BuiltBundleArtifactReferenceV1 {
  readonly role: "companion" | "readiness-descriptor" | "readiness-execution";
  readonly encoding: "utf8";
  readonly sha256: string;
  readonly bytes: number;
}

interface BuiltBundleRequestedWorkspaceV1 {
  readonly workspaceId: string;
  readonly selectionStatus: "selected" | "not-assessed";
  readonly reasonCode: "output-selection-unresolved" | "build-stage-unavailable" | null;
}

interface BuiltBundleSelectedRootV1 {
  readonly workspaceId: string;
  readonly buildStageId: string;
  readonly stageConfigurationSha256: string;
  readonly targetRelativeOutputRoot: string;
  readonly productionMode: "operator-declared-production-build";
}

interface BuiltBundleBuildV1 {
  readonly buildStageId: string;
  readonly stageConfigurationSha256: string;
  readonly status: "captured" | "partial" | "not-assessed";
  readonly captureId: string | null;
}

interface BuiltBundleCaptureV1 {
  readonly captureId: string;
  readonly buildStageId: string;
  readonly stageConfigurationSha256: string;
  readonly manifestSha256: string;
  readonly captureWindow: "after-owned-build-termination-before-stage-release";
  readonly files: number;
  readonly bytes: number;
  readonly entriesVisited: number;
  readonly maximumDepth: number;
  readonly snapshotCleanup: {
    readonly kind: "owned-memory-buffers";
    readonly status: "zeroed";
    readonly files: number;
    readonly bytes: number;
  };
}

interface BuiltBundleFileV1 {
  readonly captureId: string;
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly assessment: "supported" | "not-assessed";
  readonly reasonCode: BuiltBundleNotAssessedCode | null;
}

interface BuiltBundleFileAttemptV1 extends BuiltBundleScanAttempt {
  readonly captureId: string;
}

interface BuiltBundleCandidateOccurrenceV1 {
  readonly captureId: string;
  readonly occurrence: number;
  readonly candidateId: string;
  readonly path: string;
  readonly line: number;
  readonly ruleId: string;
  readonly finding: Finding;
}

interface BuiltBundleWorkspaceBuildOutputEdgeV1 {
  readonly workspaceId: string;
  readonly buildStageId: string;
  readonly targetRelativeOutputRoot: string;
  readonly status: "captured" | "not-assessed";
  readonly captureId: string | null;
  readonly reasonCode: string | null;
}

interface BuiltBundleFileWorkspaceEdgeV1 {
  readonly captureId: string;
  readonly path: string;
  readonly workspaceId: string;
  readonly targetRelativeOutputRoot: string;
}

interface BuiltBundleScannerAssessmentV1 {
  readonly captureId: string;
  readonly scanner: null | {
    readonly name: "gitleaks";
    readonly requiredVersion: "8.30.1";
    readonly binaryVersion: "8.30.1" | null;
    readonly binarySha256: string | null;
    readonly rulesSha256: string | null;
    readonly optionsSha256: string;
    readonly execution: "per-file-stdin";
    readonly cwd: "private-empty-directory";
    readonly environment: "scrubbed";
    readonly cleanup: "removed" | "not-created" | "failed";
  };
  readonly assessment: {
    readonly kind: "examined" | "not-assessed";
    readonly unitsExamined: number;
    readonly scope: "built-client-assets";
    readonly reasonCode: BuiltBundleNotAssessedCode | "scanner-result-unavailable" | null;
    readonly reason: string;
    readonly provenance: string;
    readonly falsifier: string;
  };
}

type BuiltBundleUnassessedV1 =
  | {
    readonly kind: "workspace-output";
    readonly workspaceId: string;
    readonly targetRelativeOutputRoot: string | null;
    readonly buildStageId: string | null;
    readonly reasonCode: string;
    readonly reason: string;
    readonly provenance: readonly string[];
    readonly falsifier: string;
  }
  | {
    readonly kind: "unsupported-file";
    readonly captureId: string;
    readonly path: string;
    readonly reasonCode: BuiltBundleNotAssessedCode;
    readonly reason: string;
    readonly provenance: readonly string[];
    readonly falsifier: string;
  }
  | {
    readonly kind: "scanner";
    readonly captureId: string;
    readonly reasonCode: BuiltBundleNotAssessedCode | "scanner-result-unavailable";
    readonly reason: string;
    readonly provenance: readonly string[];
    readonly falsifier: string;
  };

export const BUILT_BUNDLE_POPULATION_NAMES = [
  "candidateOccurrences",
  "requestedWorkspaces",
  "selectedRoots",
  "builds",
  "captures",
  "files",
  "fileAttempts",
  "unsupportedOrUnassessed",
  "workspaceBuildOutputEdges",
  "fileWorkspaceEdges",
  "scannerAssessments",
  "artifactReferences",
] as const;

export type BuiltBundlePopulationNameV1 = (typeof BUILT_BUNDLE_POPULATION_NAMES)[number];

export interface BuiltBundlePopulationLedgerRowV1 {
  readonly population: BuiltBundlePopulationNameV1;
  readonly produced: number;
  readonly delivered: number;
  readonly unaccounted: 0;
}

export interface ReadinessBuiltBundlePopulationsV1 {
  readonly candidateOccurrences: readonly BuiltBundleCandidateOccurrenceV1[];
  readonly requestedWorkspaces: readonly BuiltBundleRequestedWorkspaceV1[];
  readonly selectedRoots: readonly BuiltBundleSelectedRootV1[];
  readonly builds: readonly BuiltBundleBuildV1[];
  readonly captures: readonly BuiltBundleCaptureV1[];
  readonly files: readonly BuiltBundleFileV1[];
  readonly fileAttempts: readonly BuiltBundleFileAttemptV1[];
  readonly unsupportedOrUnassessed: readonly BuiltBundleUnassessedV1[];
  readonly workspaceBuildOutputEdges: readonly BuiltBundleWorkspaceBuildOutputEdgeV1[];
  readonly fileWorkspaceEdges: readonly BuiltBundleFileWorkspaceEdgeV1[];
  readonly scannerAssessments: readonly BuiltBundleScannerAssessmentV1[];
  readonly artifactReferences: readonly BuiltBundleArtifactReferenceV1[];
}

interface ReadinessBuiltBundleDeliveryCommonV1 {
  readonly schemaVersion: 1;
  readonly kind: "harvey-readiness-built-bundle-delivery";
  readonly proof: typeof AUTHORITY;
}

export interface ReadinessBuiltBundleAvailableDeliveryV1 extends ReadinessBuiltBundleDeliveryCommonV1 {
  readonly availability: "available";
  readonly bindings: {
    readonly originalPlanSha256: string;
    readonly sourceContentSha256: string;
    readonly sourceGitHead: string | null;
    readonly mechanicalContextSha256: string;
    readonly selectionSha256: string;
    readonly requestedWorkspaceIds: readonly string[];
  };
  readonly coverage: {
    readonly status: "assessed" | "partial" | "not-assessed";
    readonly unitsExamined: number;
    readonly scope: "built-client-assets";
  };
  readonly populations: ReadinessBuiltBundlePopulationsV1;
  readonly ledger: readonly BuiltBundlePopulationLedgerRowV1[];
}

export interface ReadinessBuiltBundleNotAssessedDeliveryV1 extends ReadinessBuiltBundleDeliveryCommonV1 {
  readonly availability: "not-assessed";
  readonly reasonCode: ReadinessBuiltBundleNotAssessedCodeV1;
  readonly reason: string;
  readonly provenance: readonly string[];
  readonly falsifier: string;
  readonly populations: ReadinessBuiltBundlePopulationsV1;
  readonly ledger: readonly BuiltBundlePopulationLedgerRowV1[];
}

export type ReadinessBuiltBundleDeliveryV1 =
  | ReadinessBuiltBundleAvailableDeliveryV1
  | ReadinessBuiltBundleNotAssessedDeliveryV1;

export type ReadinessBuiltBundleDeliverySourceV1 =
  | {
    readonly availability: "available";
    readonly artifacts: ReadinessBuiltBundleDeliveryArtifactsV1;
    readonly expected: ReadinessBuiltBundleExpectationsV1;
  }
  | {
    readonly availability: "not-assessed";
    readonly reasonCode: ReadinessBuiltBundleNotAssessedCodeV1;
  };

const EMPTY_POPULATIONS: ReadinessBuiltBundlePopulationsV1 = Object.freeze({
  candidateOccurrences: Object.freeze([]),
  requestedWorkspaces: Object.freeze([]),
  selectedRoots: Object.freeze([]),
  builds: Object.freeze([]),
  captures: Object.freeze([]),
  files: Object.freeze([]),
  fileAttempts: Object.freeze([]),
  unsupportedOrUnassessed: Object.freeze([]),
  workspaceBuildOutputEdges: Object.freeze([]),
  fileWorkspaceEdges: Object.freeze([]),
  scannerAssessments: Object.freeze([]),
  artifactReferences: Object.freeze([]),
});

const NOT_ASSESSED = Object.freeze({
  "companion-absent": {
    reason: "No built-bundle companion was retained for this audit; client assets were not assessed.",
    provenance: ["built-bundle delivery adapter"],
    falsifier: "Retain the exact companion, readiness descriptor and readiness execution strings with all independent binding pins, then validate them together.",
  },
  "companion-withheld": {
    reason: "The built-bundle companion was withheld because its public identity collided; client assets were not delivered as assessed.",
    provenance: ["readiness built-bundle public-identity collision guard"],
    falsifier: "Repeat the authorized capture with collision-free public candidate identities and retain the exact validated artifact set.",
  },
  "source-only": {
    reason: "This audit assessed source inputs only; no reviewed built-client-output selection was executed.",
    provenance: ["source-only audit scope"],
    falsifier: "Select and authorize exact production build outputs, capture them within the owned readiness lease, and retain the validated built-bundle artifact set.",
  },
} as const satisfies Record<ReadinessBuiltBundleNotAssessedCodeV1, {
  reason: string;
  provenance: readonly string[];
  falsifier: string;
}>);

function utf8Bytes(value: string): number {
  return Buffer.byteLength(value, "utf8");
}

function sameValue(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) && Array.isArray(right)) {
    return left.length === right.length && left.every((value, index) => sameValue(value, right[index]));
  }
  if (left !== null && right !== null && typeof left === "object" && typeof right === "object") {
    const leftKeys = Object.keys(left).sort();
    const rightKeys = Object.keys(right).sort();
    return sameValue(leftKeys, rightKeys)
      && leftKeys.every((key) => sameValue(
        (left as Record<string, unknown>)[key],
        (right as Record<string, unknown>)[key],
      ));
  }
  return left === right;
}

function immutable<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value as Record<string, unknown>)) immutable(child);
    Object.freeze(value);
  }
  return value;
}

function ledger(
  populations: ReadinessBuiltBundlePopulationsV1,
  produced: Readonly<Record<BuiltBundlePopulationNameV1, number>>,
): BuiltBundlePopulationLedgerRowV1[] {
  return BUILT_BUNDLE_POPULATION_NAMES.map((population) => {
    const delivered = populations[population].length;
    if (produced[population] !== delivered) {
      throw new Error(`Invalid built-bundle delivery: ${population} conservation.`);
    }
    return { population, produced: produced[population], delivered, unaccounted: 0 };
  });
}

function zeroPopulationCounts(): Record<BuiltBundlePopulationNameV1, number> {
  return Object.fromEntries(BUILT_BUNDLE_POPULATION_NAMES.map((population) => [population, 0])) as Record<
    BuiltBundlePopulationNameV1,
    number
  >;
}

function unsupportedReason(code: BuiltBundleNotAssessedCode): string {
  return `The captured client asset was not examined (${code}).`;
}

function scannerUnavailable(captureId: string): BuiltBundleScannerAssessmentV1 {
  return {
    captureId,
    scanner: null,
    assessment: {
      kind: "not-assessed",
      unitsExamined: 0,
      scope: "built-client-assets",
      reasonCode: "scanner-result-unavailable",
      reason: "The scanner returned no valid complete result for this captured population; no file examination is credited.",
      provenance: "Private captured client assets and the expected built-bundle scanner result contract.",
      falsifier: "Repeat the bounded scan and retain a valid per-file result with confirmed scanner cleanup.",
    },
  };
}

/**
 * Projects a validated companion into a value-free public carrier. The raw JSON strings are used
 * only for strict binding validation and never appear in the returned object.
 */
export function assembleReadinessBuiltBundleDelivery(
  artifacts: ReadinessBuiltBundleDeliveryArtifactsV1,
  expected: ReadinessBuiltBundleExpectationsV1,
): ReadinessBuiltBundleAvailableDeliveryV1 {
  const assessment = parseReadinessBuiltBundleAssessmentV1(artifacts, expected);

  const requestedWorkspaces: BuiltBundleRequestedWorkspaceV1[] = assessment.selection.entries.map((entry) => ({
    workspaceId: entry.workspaceId,
    selectionStatus: entry.status,
    reasonCode: entry.status === "not-assessed" ? entry.reasonCode : null,
  }));
  const selectedRoots: BuiltBundleSelectedRootV1[] = assessment.selection.entries.flatMap((entry) => entry.status === "selected"
    ? entry.outputRoots.map((targetRelativeOutputRoot) => ({
      workspaceId: entry.workspaceId,
      buildStageId: entry.buildStageId,
      stageConfigurationSha256: entry.stageConfigurationSha256,
      targetRelativeOutputRoot,
      productionMode: entry.productionMode,
    }))
    : []);

  const captureByEdge = new Map<string, { captureId: string }>();
  for (const capture of assessment.captures) {
    for (const edge of capture.binding.workspaceReferences) {
      captureByEdge.set(JSON.stringify([edge.workspaceId, capture.binding.buildStageId, edge.targetRelativeOutputRoot]), {
        captureId: capture.binding.captureId,
      });
    }
  }
  const gapByEdge = new Map(assessment.gaps.map((gap) => [
    JSON.stringify([gap.workspaceId, gap.buildStageId, gap.targetRelativeOutputRoot]),
    gap,
  ]));
  const workspaceBuildOutputEdges: BuiltBundleWorkspaceBuildOutputEdgeV1[] = selectedRoots.map((root) => {
    const key = JSON.stringify([root.workspaceId, root.buildStageId, root.targetRelativeOutputRoot]);
    const capture = captureByEdge.get(key);
    const gap = gapByEdge.get(key);
    if ((capture === undefined) === (gap === undefined)) throw new Error("Invalid built-bundle delivery: selected root accounting.");
    return {
      workspaceId: root.workspaceId,
      buildStageId: root.buildStageId,
      targetRelativeOutputRoot: root.targetRelativeOutputRoot,
      status: capture === undefined ? "not-assessed" : "captured",
      captureId: capture?.captureId ?? null,
      reasonCode: gap?.reasonCode ?? null,
    };
  });

  const buildEntries = new Map<string, { configurationSha256: string; roots: BuiltBundleWorkspaceBuildOutputEdgeV1[] }>();
  for (const root of selectedRoots) {
    const current = buildEntries.get(root.buildStageId);
    if (current !== undefined && current.configurationSha256 !== root.stageConfigurationSha256) {
      throw new Error("Invalid built-bundle delivery: build configuration identity.");
    }
    if (current === undefined) {
      buildEntries.set(root.buildStageId, {
        configurationSha256: root.stageConfigurationSha256,
        roots: workspaceBuildOutputEdges.filter((edge) => edge.buildStageId === root.buildStageId),
      });
    }
  }
  const builds: BuiltBundleBuildV1[] = [...buildEntries].map(([buildStageId, build]) => {
    const captures = [...new Set(build.roots.flatMap((root) => root.captureId === null ? [] : [root.captureId]))];
    if (captures.length > 1) throw new Error("Invalid built-bundle delivery: multiple captures for one build.");
    const captured = build.roots.filter((root) => root.status === "captured").length;
    return {
      buildStageId,
      stageConfigurationSha256: build.configurationSha256,
      status: captured === build.roots.length ? "captured" : captured > 0 ? "partial" : "not-assessed",
      captureId: captures[0] ?? null,
    };
  });

  const captures: BuiltBundleCaptureV1[] = assessment.captures.map((capture) => ({
    captureId: capture.binding.captureId,
    buildStageId: capture.binding.buildStageId,
    stageConfigurationSha256: capture.binding.stageConfigurationSha256,
    manifestSha256: capture.binding.manifestSha256,
    captureWindow: capture.captureWindow,
    files: capture.totalFiles,
    bytes: capture.totalBytes,
    entriesVisited: capture.entriesVisited,
    maximumDepth: capture.maximumDepth,
    snapshotCleanup: capture.snapshotCleanup,
  }));
  const files: BuiltBundleFileV1[] = assessment.captures.flatMap((capture) => capture.manifest.map((file) => ({
    captureId: capture.binding.captureId,
    path: file.path,
    sha256: file.sha256,
    bytes: file.bytes,
    assessment: file.assessment,
    reasonCode: file.reasonCode,
  })));
  const fileWorkspaceEdges: BuiltBundleFileWorkspaceEdgeV1[] = assessment.captures.flatMap((capture) => capture.manifest.flatMap((file) =>
    file.workspaceReferences.map((edge) => ({
      captureId: capture.binding.captureId,
      path: file.path,
      workspaceId: edge.workspaceId,
      targetRelativeOutputRoot: edge.targetRelativeOutputRoot,
    }))));
  const fileAttempts: BuiltBundleFileAttemptV1[] = assessment.captures.flatMap((capture) => capture.scan?.attempts.map((attempt) => ({
    captureId: capture.binding.captureId,
    ...attempt,
  })) ?? []);
  const candidateOccurrences: BuiltBundleCandidateOccurrenceV1[] = assessment.captures.flatMap((capture) => capture.scan?.candidates.map((candidate, occurrence) => ({
    captureId: capture.binding.captureId,
    occurrence,
    candidateId: candidate.id,
    path: candidate.path,
    line: candidate.line,
    ruleId: candidate.ruleId,
    finding: capture.scan!.findings[occurrence]!,
  })) ?? []);
  const scannerAssessments: BuiltBundleScannerAssessmentV1[] = assessment.captures.map((capture) => capture.scan === null
    ? scannerUnavailable(capture.binding.captureId)
    : {
      captureId: capture.binding.captureId,
      scanner: capture.scan.scanner,
      assessment: capture.scan.assessment,
    });
  const unsupportedOrUnassessed: BuiltBundleUnassessedV1[] = [
    ...assessment.gaps.map((gap) => ({ kind: "workspace-output" as const, ...gap })),
    ...assessment.captures.flatMap((capture) => capture.manifest.flatMap((file) => file.assessment === "not-assessed"
      ? [{
        kind: "unsupported-file" as const,
        captureId: capture.binding.captureId,
        path: file.path,
        reasonCode: file.reasonCode!,
        reason: unsupportedReason(file.reasonCode!),
        provenance: [`Captured manifest ${capture.binding.manifestSha256}`],
        falsifier: "Provide a nonempty supported UTF-8 client asset within the bounded file policy and complete the pinned scan.",
      }]
      : [])),
    ...scannerAssessments.flatMap((scanner) => scanner.assessment.kind === "not-assessed"
      ? [{
        kind: "scanner" as const,
        captureId: scanner.captureId,
        reasonCode: scanner.assessment.reasonCode!,
        reason: scanner.assessment.reason,
        provenance: [scanner.assessment.provenance],
        falsifier: scanner.assessment.falsifier,
      }]
      : []),
  ];
  const artifactReferences: BuiltBundleArtifactReferenceV1[] = [
    { role: "companion", encoding: "utf8", sha256: expected.companionSha256, bytes: utf8Bytes(artifacts.companionJson) },
    { role: "readiness-descriptor", encoding: "utf8", sha256: expected.descriptorSha256, bytes: utf8Bytes(artifacts.descriptorJson) },
    { role: "readiness-execution", encoding: "utf8", sha256: expected.executionSha256, bytes: utf8Bytes(artifacts.executionJson) },
  ];

  const populations: ReadinessBuiltBundlePopulationsV1 = {
    candidateOccurrences,
    requestedWorkspaces,
    selectedRoots,
    builds,
    captures,
    files,
    fileAttempts,
    unsupportedOrUnassessed,
    workspaceBuildOutputEdges,
    fileWorkspaceEdges,
    scannerAssessments,
    artifactReferences,
  };
  const produced: Record<BuiltBundlePopulationNameV1, number> = {
    candidateOccurrences: assessment.captures.reduce((sum, capture) => sum + (capture.scan?.candidates.length ?? 0), 0),
    requestedWorkspaces: assessment.selection.requestedWorkspaceIds.length,
    selectedRoots: assessment.selection.entries.reduce((sum, entry) => sum + (entry.status === "selected" ? entry.outputRoots.length : 0), 0),
    builds: new Set(assessment.selection.entries.flatMap((entry) => entry.status === "selected" ? [entry.buildStageId] : [])).size,
    captures: assessment.captures.length,
    files: assessment.captures.reduce((sum, capture) => sum + capture.manifest.length, 0),
    fileAttempts: assessment.captures.reduce((sum, capture) => sum + (capture.scan?.attempts.length ?? 0), 0),
    unsupportedOrUnassessed: assessment.gaps.length
      + assessment.captures.reduce((sum, capture) => sum + capture.manifest.filter((file) => file.assessment === "not-assessed").length, 0)
      + assessment.captures.filter((capture) => capture.scan === null || capture.scan.assessment.kind === "not-assessed").length,
    workspaceBuildOutputEdges: assessment.selection.entries.reduce((sum, entry) => sum + (entry.status === "selected" ? entry.outputRoots.length : 0), 0),
    fileWorkspaceEdges: assessment.captures.reduce((sum, capture) => sum + capture.manifest.reduce((fileSum, file) => fileSum + file.workspaceReferences.length, 0), 0),
    scannerAssessments: assessment.captures.length,
    artifactReferences: 3,
  };
  return immutable({
    schemaVersion: 1,
    kind: "harvey-readiness-built-bundle-delivery",
    availability: "available",
    bindings: {
      originalPlanSha256: expected.originalPlanSha256,
      sourceContentSha256: expected.sourceContentSha256,
      sourceGitHead: expected.sourceGitHead,
      mechanicalContextSha256: expected.mechanicalContextSha256,
      selectionSha256: expected.selectionSha256,
      requestedWorkspaceIds: [...expected.requestedWorkspaceIds],
    },
    coverage: {
      status: assessment.summary.status,
      unitsExamined: assessment.summary.examinedFiles,
      scope: "built-client-assets",
    },
    populations,
    ledger: ledger(populations, produced),
    proof: AUTHORITY,
  });
}

export function assembleReadinessBuiltBundleNotAssessedDelivery(
  reasonCode: ReadinessBuiltBundleNotAssessedCodeV1,
): ReadinessBuiltBundleNotAssessedDeliveryV1 {
  const detail = NOT_ASSESSED[reasonCode];
  if (detail === undefined) throw new Error("Invalid built-bundle delivery: not-assessed reason.");
  return immutable({
    schemaVersion: 1,
    kind: "harvey-readiness-built-bundle-delivery",
    availability: "not-assessed",
    reasonCode,
    ...detail,
    populations: EMPTY_POPULATIONS,
    ledger: ledger(EMPTY_POPULATIONS, zeroPopulationCounts()),
    proof: AUTHORITY,
  });
}

/** Strict validation replays the trusted projection from the three raw strings and nine pins. */
export function validateReadinessBuiltBundleDeliveryV1(
  value: unknown,
  source: ReadinessBuiltBundleDeliverySourceV1,
): ReadinessBuiltBundleDeliveryV1 {
  const expected = source.availability === "available"
    ? assembleReadinessBuiltBundleDelivery(source.artifacts, source.expected)
    : assembleReadinessBuiltBundleNotAssessedDelivery(source.reasonCode);
  if (!sameValue(value, expected)) throw new Error("Invalid built-bundle delivery: projection mismatch.");
  return expected;
}

// REASON: builtBundlePopulations and builtBundleCandidateFindings remain optional extraction APIs with test callers; adding their shipping build consumer is outside the current finish-only scope.
// KIND: decisional
// PROVENANCE: TRIED 2026-09-27 — the production-reachability gate identifies both exports as uncalled; retained delivery uses its existing validated assembly path.
// OWNER: primary supervisor
// DECISION: #2140 — retain component evidence and leave the shipping build-to-M1 criterion open under the operator's finish-only instruction.
export function builtBundlePopulations(
  delivery: ReadinessBuiltBundleDeliveryV1,
): ReadinessBuiltBundlePopulationsV1 {
  return delivery.populations;
}

export function builtBundleCandidateFindings(
  delivery: ReadinessBuiltBundleDeliveryV1,
): readonly Finding[] {
  return Object.freeze(delivery.populations.candidateOccurrences.map((candidate) => candidate.finding));
}

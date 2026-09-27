import type { Finding } from "./findings.js";
import { assessmentErrors } from "../report-template/dispositions.mjs";
import { classifyTaxonomyCwe } from "./cwe-map.js";
import { parseReadinessBuiltBundleAssessmentV1, type ReadinessBuiltBundleExpectationsV1 } from "./audit-readiness-bundles.js";
import {
  assembleReadinessBuiltBundleDelivery,
  assembleReadinessBuiltBundleNotAssessedDelivery,
  validateReadinessBuiltBundleDeliveryV1,
  type ReadinessBuiltBundleDeliverySourceV1,
  type ReadinessBuiltBundleDeliveryV1,
  type ReadinessBuiltBundleNotAssessedCodeV1,
} from "./audit-built-bundle-delivery.js";
import { validateReadinessDeliveryV1, type ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";

/** Expectations are retained from the producer's independent observations, never the carrier. */
export type ReadinessBuiltBundleRetainedSourceV1 = {
  readonly schemaVersion: 1;
  readonly kind: "harvey-readiness-built-bundle-retained-source";
} & (
  | {
    readonly availability: "available";
    readonly companionJson: string;
    readonly expected: ReadinessBuiltBundleExpectationsV1;
  }
  | {
    readonly availability: "not-assessed";
    readonly reasonCode: ReadinessBuiltBundleNotAssessedCodeV1;
  }
);

export interface ReadinessBuiltBundleDocumentV1 {
  readonly delivery: ReadinessBuiltBundleDeliveryV1;
  readonly source: ReadinessBuiltBundleRetainedSourceV1;
}

/** The caller adds its owning report index before sealing the M1 catalog. */
interface ReadinessBuiltBundleFindingAssociationV1 {
  readonly captureId: string;
  readonly occurrence: number;
  readonly candidateId: string;
  readonly findingIndex: number;
}

const EXPECTATION_KEYS = [
  "companionSha256", "descriptorSha256", "executionSha256", "originalPlanSha256",
  "sourceContentSha256", "sourceGitHead", "mechanicalContextSha256", "selectionSha256",
  "requestedWorkspaceIds",
] as const;
const REASON_CODES = ["companion-absent", "companion-withheld", "source-only"] as const;

function invalid(part: string): never { throw new Error(`Invalid built-bundle document: ${part}.`); }
function object(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("object shape");
  const row = value as Record<string, unknown>;
  if (keys.some((key) => !Object.hasOwn(row, key)) || Object.keys(row).some((key) => !keys.includes(key))) invalid("object fields");
  return row;
}
function utf8(value: unknown): asserts value is string {
  if (typeof value !== "string" || !value.length || Buffer.from(value, "utf8").toString("utf8") !== value) invalid("UTF-8 text");
}
function same(left: unknown, right: unknown): boolean {
  if (Array.isArray(left) || Array.isArray(right)) return Array.isArray(left) && Array.isArray(right) && left.length === right.length && left.every((value, index) => same(value, right[index]));
  if (left && right && typeof left === "object" && typeof right === "object") {
    const keys = Object.keys(left).sort();
    return same(keys, Object.keys(right).sort()) && keys.every((key) => same((left as Record<string, unknown>)[key], (right as Record<string, unknown>)[key]));
  }
  return left === right;
}
function immutable<T>(value: T): T {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) immutable(child);
    Object.freeze(value);
  }
  return value;
}

/** Parse the transport record before resolving the separately retained readiness pair. */
export function parseReadinessBuiltBundleRetainedSourceV1(value: unknown): ReadinessBuiltBundleRetainedSourceV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("source shape");
  const availability = (value as Record<string, unknown>).availability;
  if (availability !== "available" && availability !== "not-assessed") invalid("source availability");
  const row = object(value, availability === "available"
    ? ["schemaVersion", "kind", "availability", "companionJson", "expected"]
    : ["schemaVersion", "kind", "availability", "reasonCode"]);
  if (row.schemaVersion !== 1 || row.kind !== "harvey-readiness-built-bundle-retained-source") invalid("source version/kind");
  if (availability === "not-assessed") {
    if (!REASON_CODES.includes(row.reasonCode as ReadinessBuiltBundleNotAssessedCodeV1)) invalid("source reason");
  } else {
    utf8(row.companionJson);
    try { JSON.parse(row.companionJson); } catch { invalid("companion JSON"); }
    const expected = object(row.expected, EXPECTATION_KEYS);
    for (const key of EXPECTATION_KEYS) {
      if (key === "sourceGitHead" || key === "requestedWorkspaceIds") continue;
      if (typeof expected[key] !== "string" || !/^[a-f0-9]{64}$/.test(expected[key])) invalid(`expected ${key}`);
    }
    if (expected.sourceGitHead !== null && (typeof expected.sourceGitHead !== "string" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(expected.sourceGitHead))) invalid("expected nullable Git head");
    const ids = expected.requestedWorkspaceIds;
    if (!Array.isArray(ids) || !ids.length) invalid("expected requested workspaces");
    for (const id of ids) {
      utf8(id);
      const path = id.slice("workspace:".length);
      if (!id.startsWith("workspace:") || id.length > 4096 || /\p{Cc}/u.test(id)
        || /^[a-z]:/i.test(path) || path.includes("\\") || path.split("/").some((part) => !part || part === "." || part === "..")) invalid("expected workspace identity");
    }
    if (new Set(ids).size !== ids.length || !same(ids, [...ids].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))))) invalid("expected workspace order/duplicates");
  }
  return immutable(structuredClone(row)) as ReadinessBuiltBundleRetainedSourceV1;
}

/** Declared consistency only. No imported sideband authenticates its own execution. */
export function resolveReadinessBuiltBundleSourceV1(
  input: ReadinessBuiltBundleRetainedSourceV1,
  readiness?: ReadinessDeliveryV1,
): ReadinessBuiltBundleDeliverySourceV1 {
  const source = parseReadinessBuiltBundleRetainedSourceV1(input);
  if (source.availability === "not-assessed") return immutable({ availability: "not-assessed", reasonCode: source.reasonCode });
  const paired = validateReadinessDeliveryV1(readiness);
  if (paired.state !== "available") invalid("available source requires available readiness");
  for (const key of ["descriptorSha256", "executionSha256", "originalPlanSha256", "sourceContentSha256"] as const) {
    if (source.expected[key] !== paired.bindings[key]) invalid(`readiness ${key} cross-join`);
  }
  const head = paired.descriptor.source.git.status === "present" ? paired.descriptor.source.git.head : null;
  if (source.expected.sourceGitHead !== head || (Object.hasOwn(paired.bindings, "sourceGitHead") && paired.bindings.sourceGitHead !== head)) invalid("readiness Git cross-join");
  utf8(paired.artifacts.descriptorJson);
  utf8(paired.artifacts.executionJson);
  const resolved = {
    availability: "available" as const,
    artifacts: { companionJson: source.companionJson, descriptorJson: paired.artifacts.descriptorJson, executionJson: paired.artifacts.executionJson },
    expected: source.expected,
  };
  parseReadinessBuiltBundleAssessmentV1(resolved.artifacts, resolved.expected);
  return immutable(resolved);
}

export function assembleReadinessBuiltBundleDocumentV1(
  input: ReadinessBuiltBundleRetainedSourceV1,
  readiness?: ReadinessDeliveryV1,
): ReadinessBuiltBundleDocumentV1 {
  const source = parseReadinessBuiltBundleRetainedSourceV1(input);
  const resolved = resolveReadinessBuiltBundleSourceV1(source, readiness);
  const delivery = resolved.availability === "available"
    ? assembleReadinessBuiltBundleDelivery(resolved.artifacts, resolved.expected)
    : assembleReadinessBuiltBundleNotAssessedDelivery(resolved.reasonCode);
  return immutable({ delivery, source });
}

export function validateReadinessBuiltBundleDocumentV1(value: unknown, readiness?: ReadinessDeliveryV1): ReadinessBuiltBundleDocumentV1 {
  const row = object(value, ["delivery", "source"]);
  const source = parseReadinessBuiltBundleRetainedSourceV1(row.source);
  const delivery = validateReadinessBuiltBundleDeliveryV1(row.delivery, resolveReadinessBuiltBundleSourceV1(source, readiness));
  if (!same(row.delivery, delivery)) invalid("delivery population shape");
  return immutable({ delivery, source });
}

/** Original must be held by the producer/import caller, not read back from candidate. */
export function assertReadinessBuiltBundlePreservedV1(
  original: ReadinessBuiltBundleDocumentV1,
  candidate: unknown,
  readiness?: ReadinessDeliveryV1,
): ReadinessBuiltBundleDocumentV1 {
  const expected = validateReadinessBuiltBundleDocumentV1(original, readiness);
  const actual = validateReadinessBuiltBundleDocumentV1(candidate, readiness);
  if (!same(expected, actual)) invalid("original source/delivery was not preserved");
  return actual;
}

const ANNOTATIONS = new Set([
  "id", "origin", "module", "cwe", "owasp", "assessment", "onHotspot", "hotspotRank", "dataClass",
  "baselineStatus", "baselineReason", "lowConfidenceMatch", "_bftb", "_linked",
]);

function originalObservation(finding: Finding): Record<string, unknown> {
  return Object.fromEntries(Object.entries({ ...finding, severity: finding.dataClass?.escalatedFrom ?? finding.severity }).filter(([key]) => !ANNOTATIONS.has(key)));
}

function validateCandidateAnnotations(original: Finding, finding: Finding): void {
  if (finding.module !== undefined && finding.module !== "M1") invalid("candidate module owner");
  // prepareFindings owns content keys and refreshes them after normalization/enrichment. This
  // earlier join preserves producer identity even while those known annotations are being added.
  if (finding.origin !== undefined && (!/^[a-f0-9]{64}:[1-9]\d*$/.test(finding.origin.occurrenceKey)
    || !finding.origin.occurrenceKey.startsWith(`${finding.origin.contentKey}:`))) invalid("candidate occurrence origin");
  const taxonomy = classifyTaxonomyCwe(original.taxonomy);
  for (const field of ["cwe", "owasp"] as const) {
    if (finding[field] !== undefined && !same(finding[field], original[field] ?? (taxonomy?.kind === "cwe" ? taxonomy[field] : undefined))) invalid(`candidate ${field} enrichment`);
  }
  if (finding.assessment !== undefined && assessmentErrors(finding.assessment).length) invalid("candidate assessment annotation");
  if (finding.onHotspot !== undefined && typeof finding.onHotspot !== "boolean") invalid("candidate hotspot annotation");
  if (finding.hotspotRank !== undefined && (!Number.isSafeInteger(finding.hotspotRank) || finding.hotspotRank < 1)) invalid("candidate hotspot rank");
  if (finding.dataClass !== undefined) {
    const data = finding.dataClass;
    if (!data || typeof data.table !== "string" || !data.table || typeof data.reason !== "string" || !data.reason.trim()
      || !Array.isArray(data.categories) || !data.categories.every((item) => typeof item === "string")
      || !Array.isArray(data.infotypes) || !data.infotypes.every((item) => typeof item === "string")) invalid("candidate data-class annotation");
    if (data.escalatedFrom !== undefined) {
      const ladder = ["Low", "Medium", "High", "Critical"];
      if (data.escalatedFrom !== original.severity || ladder.indexOf(finding.severity) <= ladder.indexOf(original.severity)) invalid("candidate severity enrichment");
    }
  }
}

/** Join by the producer identity established before namespacing, never a display-id pattern. */
export function reconcileReadinessBuiltBundleFindingsV1(
  input: ReadinessBuiltBundleDocumentV1,
  findings: readonly Finding[],
  readiness?: ReadinessDeliveryV1,
): readonly ReadinessBuiltBundleFindingAssociationV1[] {
  const member = validateReadinessBuiltBundleDocumentV1(input, readiness);
  const candidates = member.delivery.populations.candidateOccurrences;
  const candidateIds = new Set<string>();
  const associations: ReadinessBuiltBundleFindingAssociationV1[] = [];
  for (const candidate of candidates) {
    if (candidateIds.has(candidate.candidateId)) invalid("ambiguous candidate producer identity");
    candidateIds.add(candidate.candidateId);
    const matches = findings.flatMap((finding, findingIndex) => (finding.origin === undefined ? finding.id : finding.origin.producerId) === candidate.candidateId ? [findingIndex] : []);
    if (matches.length !== 1) invalid("candidate must have exactly one normal finding occurrence");
    const findingIndex = matches[0]!;
    const finding = findings[findingIndex]!;
    if (!same(originalObservation(candidate.finding), originalObservation(finding))) invalid("candidate original observation changed");
    validateCandidateAnnotations(candidate.finding, finding);
    associations.push({ captureId: candidate.captureId, occurrence: candidate.occurrence, candidateId: candidate.candidateId, findingIndex });
  }
  const associated = new Set(associations.map((association) => association.findingIndex));
  if (findings.some((finding, index) => !associated.has(index) && candidates.some((candidate) => same(originalObservation(candidate.finding), originalObservation(finding))))) invalid("duplicate unassociated candidate observation");
  return immutable(associations);
}

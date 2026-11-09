import { createHash } from "node:crypto";
import { parseReadinessArtifactsV1, type ReadinessValidationDescriptorV1 } from "./audit-readiness-artifacts.js";
import type { ReadinessExecutionV1, prepareReadinessPlanExportV1 } from "./audit-readiness-receipts.js";
import { READINESS_POPULATIONS, readinessConservationLedger, type ReadinessConservationLedger, type ReadinessPopulations, type ReadinessUnit } from "./readiness-conservation.js";

/** These expectations come from the caller's producer/retention record, not the imported pair. */
export interface ReadinessDeliveryBindingsV1 {
  descriptorSha256: string;
  executionSha256: string;
  originalPlanSha256: string;
  sourceContentSha256: string;
  sourceGitHead?: string | null;
}

interface Diagnostic {
  reasonCode: string;
  reason: string;
  provenance: string[];
  falsifier: string;
}

export type ReadinessRawPlanExportV1 =
  | { status: "ready" }
  | Extract<ReturnType<typeof prepareReadinessPlanExportV1>, { status: "withheld" }>
  | ({ status: "not-assessed" } & Diagnostic);

export interface ReadinessArtifactReferenceV1 {
  id: "readiness-validation" | "readiness-execution";
  kind: "harvey-audit-readiness-validation" | "harvey-audit-readiness-execution";
  schemaVersion: 1;
  encoding: "utf8";
  sha256: string;
  bytes: number;
  location: "artifacts.descriptorJson" | "artifacts.executionJson";
}

const INTERPRETATION = {
  executionAuthenticity: "not-established",
  executionAuthority: "none",
  qualityScore: "not-defined",
  targetTestAssertions: "not-measured",
} as const;

interface DeliveryBaseV1 {
  schemaVersion: 1;
  kind: "harvey-audit-readiness-delivery";
  interpretation: typeof INTERPRETATION;
}

export interface ReadinessEvidenceDeliveryV1 extends DeliveryBaseV1 {
  state: "available";
  status: ReadinessExecutionV1["status"];
  artifacts: { descriptorJson: string; executionJson: string };
  bindings: ReadinessDeliveryBindingsV1;
  /** Redacted producer expectations, never an executable plan. */
  descriptor: ReadinessValidationDescriptorV1;
  execution: ReadinessExecutionV1;
  rawPlanExport: ReadinessRawPlanExportV1;
  artifactReferences: ReadinessArtifactReferenceV1[];
  unitsExamined: {
    workspaces: number;
    uniqueStages: number;
    workspaceStageEdges: number;
    receiptOccurrences: number;
    artifactReferences: number;
    processReceipts: number;
    installLifecycleReceipts: number;
    notRunReceipts: number;
    unverifiedReceipts: number;
  };
  populations: ReadinessPopulations;
  conservation: ReadinessConservationLedger;
}

type ReadinessDisclosureCode = "not-requested" | "readiness-field-absent" | "legacy-evidence-unavailable" | "execution-evidence-unavailable" | "integrity-refused";
export interface ReadinessDisclosureV1 extends DeliveryBaseV1, Diagnostic {
  state: "not-assessed";
  status: "not-assessed";
  reasonCode: ReadinessDisclosureCode;
}
export type ReadinessDeliveryV1 = ReadinessEvidenceDeliveryV1 | ReadinessDisclosureV1;

export interface ReadinessDeliveryAssemblyV1 {
  artifacts: ReadinessEvidenceDeliveryV1["artifacts"];
  bindings: ReadinessDeliveryBindingsV1;
  rawPlanExport?: ReadinessRawPlanExportV1;
}

const DISCLOSURES: Record<ReadinessDisclosureCode, Diagnostic> = {
  "not-requested": {
    reasonCode: "not-requested", reason: "Audit Readiness discovery and execution were not requested for this fresh audit. No workspace or stage population was examined.",
    provenance: ["run-audit fresh invocation without readiness flags"],
    falsifier: "Request a readiness plan or explicitly authorized readiness execution and retain its validated evidence.",
  },
  "readiness-field-absent": {
    reasonCode: "readiness-field-absent", reason: "This findings document carries no Audit Readiness evidence. Whether readiness was requested or executed is unknown. No workspace or stage population was examined.",
    provenance: ["findings document without a readiness field"],
    falsifier: "Regenerate the findings document with run-audit, which records its readiness delivery in the document, or supply the retained readiness delivery for this engagement.",
  },
  "legacy-evidence-unavailable": {
    reasonCode: "legacy-evidence-unavailable", reason: "The imported historical evidence contains no Audit Readiness delivery. Whether readiness was requested or executed is unknown.",
    provenance: ["legacy engagement or retained evidence without readiness"],
    falsifier: "Supply the original source-bound readiness descriptor and execution artifacts with independently retained bindings.",
  },
  "execution-evidence-unavailable": {
    reasonCode: "execution-evidence-unavailable", reason: "Audit Readiness was requested, but its producer did not supply a complete, safely exportable descriptor and execution pair. Stage outcomes and completed cleanup cannot be inferred.",
    provenance: ["run-audit requested readiness producer boundary"],
    falsifier: "Repair the source, authorization, execution or redaction failure and retain a complete validated pair from a new run.",
  },
  "integrity-refused": {
    reasonCode: "integrity-refused", reason: "The requested Audit Readiness delivery failed its source, artifact or population integrity check. The supplied readiness evidence was withheld.",
    provenance: ["run-audit readiness delivery integrity boundary"],
    falsifier: "Restore the exact producer artifacts and caller-pinned bindings, then pass the delivery integrity checks.",
  },
};
const RAW_PLAN_UNOBSERVED: ReadinessRawPlanExportV1 = {
  status: "not-assessed", reasonCode: "raw-plan-export-unobserved",
  reason: "The raw executable plan's exportability was not supplied. Delivery retains only the redacted descriptor and execution artifacts.",
  provenance: ["readiness delivery input"],
  falsifier: "Supply the producer's raw-plan export decision without copying unsafe raw plan text into this delivery.",
};

function invalid(part: string): never { throw new Error(`Invalid readiness delivery: ${part}.`); }
function object(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid("object shape");
  const row = value as Record<string, unknown>;
  if (required.some((key) => !Object.hasOwn(row, key)) || Object.keys(row).some((key) => !required.includes(key) && !optional.includes(key))) invalid("object fields");
  return row;
}
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b, "en")).map(([key, nested]) => [key, canonical(nested)]));
  return value;
}
function equal(a: unknown, b: unknown): boolean { return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b)); }
function hash(value: string): string { return createHash("sha256").update(value, "utf8").digest("hex"); }
function immutable<T>(value: T): T {
  if (value && typeof value === "object") { for (const nested of Object.values(value)) immutable(nested); Object.freeze(value); }
  return value;
}
function validateBindings(input: unknown): asserts input is ReadinessDeliveryBindingsV1 {
  const row = object(input, ["descriptorSha256", "executionSha256", "originalPlanSha256", "sourceContentSha256"], ["sourceGitHead"]);
  for (const key of ["descriptorSha256", "executionSha256", "originalPlanSha256", "sourceContentSha256"]) {
    if (typeof row[key] !== "string" || !/^[a-f0-9]{64}$/.test(row[key])) invalid("caller-pinned digest/source/plan bindings");
  }
  if (Object.hasOwn(row, "sourceGitHead") && row.sourceGitHead !== null && (typeof row.sourceGitHead !== "string" || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(row.sourceGitHead))) invalid("caller-pinned Git head");
}
function validateRawPlan(input: unknown): asserts input is ReadinessRawPlanExportV1 {
  const status = (input as Record<string, unknown> | null)?.status;
  const row = object(input, status === "ready" ? ["status"] : ["status", "reasonCode", "reason", "provenance", "falsifier"]);
  if (status === "ready") return;
  const text = (value: unknown): boolean => typeof value === "string" && value.trim() !== "" && !value.includes("\0");
  if (!["withheld", "not-assessed"].includes(status as string) || ![row.reasonCode, row.reason, row.falsifier].every(text)
    || !Array.isArray(row.provenance) || !row.provenance.length || !row.provenance.every(text)) invalid("raw plan export disclosure");
}
function unit(id: string, value: unknown): ReadinessUnit { return { id, sha256: hash(JSON.stringify(canonical(value))) }; }

/** Pure assembly. All imported evidence is checked by the upstream V1 paired-artifact parser. */
export function assembleReadinessDelivery(input: ReadinessDeliveryAssemblyV1): ReadinessEvidenceDeliveryV1 {
  object(input, ["artifacts", "bindings"], ["rawPlanExport"]);
  validateBindings(input.bindings);
  const { descriptor, execution } = parseReadinessArtifactsV1(input.artifacts, input.bindings);
  if (descriptor.source.git.status === "present" && !Object.hasOwn(input.bindings, "sourceGitHead")) invalid("missing caller-pinned Git head");
  const rawPlanExport = input.rawPlanExport ?? RAW_PLAN_UNOBSERVED;
  validateRawPlan(rawPlanExport);
  const artifactReferences: ReadinessArtifactReferenceV1[] = [
    { id: "readiness-validation", kind: descriptor.kind, schemaVersion: 1, encoding: "utf8", sha256: input.bindings.descriptorSha256, bytes: Buffer.byteLength(input.artifacts.descriptorJson, "utf8"), location: "artifacts.descriptorJson" },
    { id: "readiness-execution", kind: execution.kind, schemaVersion: 1, encoding: "utf8", sha256: input.bindings.executionSha256, bytes: Buffer.byteLength(input.artifacts.executionJson, "utf8"), location: "artifacts.executionJson" },
  ];
  const populations: ReadinessPopulations = {
    workspaces: descriptor.workspaces.map((row) => unit(row.id, row)),
    stages: descriptor.stages.map((row) => unit(row.id, row)),
    workspaceStageEdges: descriptor.workspaces.flatMap((row) => row.stageIds.map((stageId) => unit(JSON.stringify([row.id, stageId]), { workspaceId: row.id, stageId }))),
    receiptOccurrences: execution.stages.map((row) => unit(`receipt:${row.stageId}:1`, row)),
    artifactReferences: artifactReferences.map((row) => unit(row.id, row)),
  };
  for (const name of READINESS_POPULATIONS) populations[name].sort((a, b) => a.id.localeCompare(b.id, "en"));
  const conservation = readinessConservationLedger(populations, populations);
  if (!conservation.ok) invalid("produced population conservation");
  return immutable({
    schemaVersion: 1, kind: "harvey-audit-readiness-delivery", state: "available", status: execution.status,
    interpretation: { ...INTERPRETATION }, artifacts: { ...input.artifacts }, bindings: { ...input.bindings },
    descriptor, execution, rawPlanExport: structuredClone(rawPlanExport), artifactReferences,
    unitsExamined: {
      workspaces: populations.workspaces.length, uniqueStages: populations.stages.length,
      workspaceStageEdges: populations.workspaceStageEdges.length, receiptOccurrences: populations.receiptOccurrences.length,
      artifactReferences: populations.artifactReferences.length,
      processReceipts: execution.stages.filter((row) => row.execution.kind === "process").length,
      installLifecycleReceipts: execution.stages.filter((row) => row.execution.kind === "install-lifecycle").length,
      notRunReceipts: execution.stages.filter((row) => row.execution.kind === "not-run").length,
      unverifiedReceipts: execution.stages.filter((row) => row.execution.kind === "unverified").length,
    }, populations, conservation,
  });
}

/** Only an explicit fresh-invocation record may assert not-requested; a document that merely lacks the field uses readiness-field-absent, and replayed history uses legacy-evidence-unavailable. */
export function createReadinessDisclosureV1(reasonCode: ReadinessDisclosureCode): ReadinessDisclosureV1 {
  if (!Object.hasOwn(DISCLOSURES, reasonCode)) invalid("disclosure code");
  return immutable({ schemaVersion: 1, kind: "harvey-audit-readiness-delivery", state: "not-assessed", status: "not-assessed", interpretation: { ...INTERPRETATION }, ...structuredClone(DISCLOSURES[reasonCode]), reasonCode });
}

/** Validate serialized delivery against exact artifact bytes and, when supplied, external pins. */
export function validateReadinessDeliveryV1(input: unknown, expected?: ReadinessDeliveryBindingsV1): ReadinessDeliveryV1 {
  const row = input as Record<string, unknown> | null;
  if (!row || row.schemaVersion !== 1 || row.kind !== "harvey-audit-readiness-delivery") invalid("version/kind");
  let rebuilt: ReadinessDeliveryV1;
  if (row.state === "available") {
    object(row, ["schemaVersion", "kind", "state", "status", "interpretation", "artifacts", "bindings", "descriptor", "execution", "rawPlanExport", "artifactReferences", "unitsExamined", "populations", "conservation"]);
    validateBindings(row.bindings);
    if (expected !== undefined) {
      validateBindings(expected);
      if (!equal(row.bindings, expected)) invalid("external caller bindings");
    }
    rebuilt = assembleReadinessDelivery({ artifacts: row.artifacts as ReadinessEvidenceDeliveryV1["artifacts"], bindings: row.bindings, rawPlanExport: row.rawPlanExport as ReadinessRawPlanExportV1 });
  } else if (row.state === "not-assessed") {
    object(row, ["schemaVersion", "kind", "state", "status", "interpretation", "reasonCode", "reason", "provenance", "falsifier"]);
    if (expected !== undefined) invalid("expected evidence is unavailable");
    rebuilt = createReadinessDisclosureV1(row.reasonCode as ReadinessDisclosureCode);
  } else return invalid("state");
  if (!equal(input, rebuilt)) invalid("derived fields, population, original reason or conservation changed");
  return rebuilt;
}

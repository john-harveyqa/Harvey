import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { AuditModule } from "./audit-coverage.js";
import { toOutcome, type ProbeReport } from "./audit-runner.js";
import type { Finding } from "./findings.js";
import type { ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import type { ReadinessBuiltBundleNotAssessedCodeV1 } from "./audit-built-bundle-delivery.js";
import {
  reconcileReadinessBuiltBundleFindingsV1,
  validateReadinessBuiltBundleDocumentV1,
  type ReadinessBuiltBundleDocumentV1,
} from "./audit-built-bundle-evidence.js";

export interface ReadinessBuiltBundleCatalogInputV1 {
  /** The owning caller declares the module; the catalog does not authenticate it. */
  readonly module: AuditModule;
  /** Hold this independently of the catalog being imported. */
  readonly original: ReadinessBuiltBundleDocumentV1;
  readonly readiness?: ReadinessDeliveryV1;
  readonly reports: readonly ProbeReport[];
}

interface ReadinessBuiltBundleCatalogCandidateV1 {
  readonly captureId: string;
  readonly occurrence: number;
  readonly candidateId: string;
  readonly reportIndex: number;
  readonly findingIndex: number;
}

interface ReadinessBuiltBundleCatalogCommonV1 {
  readonly schemaVersion: 1;
  readonly kind: "harvey-m1-built-bundle-reference";
  readonly module: "M1";
  readonly surface: "built-client-assets";
  readonly wholeModule: false;
}

type ReadinessBuiltBundleCatalogV1 = ReadinessBuiltBundleCatalogCommonV1 & (
  | {
    readonly availability: "available";
    readonly companionSha256: string;
    /** Consistency link over the original closed nine-field record, not authenticity. */
    readonly expectationsSha256: string;
    readonly candidates: readonly ReadinessBuiltBundleCatalogCandidateV1[];
  }
  | {
    readonly availability: "not-assessed";
    readonly reasonCode: ReadinessBuiltBundleNotAssessedCodeV1;
    readonly candidates: readonly [];
  }
);

function invalid(detail: string): never { throw new Error(`Invalid built-bundle owning catalog: ${detail}.`); }
const text = (value: unknown): value is string => typeof value === "string" && value.trim().length > 0;
const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

/** Probe metadata remains owned by its existing schema; no assessment claim is inferred here. */
function assertReport(report: ProbeReport): void {
  if (!report || typeof report !== "object" || Array.isArray(report)) invalid("report shape");
  if ("kind" in report) {
    if (report.kind !== "examined" && report.kind !== "not-assessed") invalid("typed report kind");
    if (report.kind === "examined" && (!Number.isFinite(report.unitsExamined) || report.unitsExamined <= 0 || !text(report.scope) || !text(report.detail) || !Array.isArray(report.findings))) invalid("examined report needs positive units, scope, detail and findings");
    if (report.kind === "not-assessed" && (!text(report.reason) || !text(report.falsifier) || !["MEASURED", "TRIED", "ASSUMED"].includes(report.provenance))) invalid("not-assessed report needs reason, provenance and falsifier");
  }
  const outcome = "kind" in report ? toOutcome(report) : report;
  if (!["ran", "partial", "requires-live-run"].includes(outcome.status)) invalid("report status");
  if (outcome.status !== "ran" && !text(outcome.reason)) invalid("report limitation");
  if (outcome.status !== "requires-live-run" && !text(outcome.detail)) invalid("report detail");
  if (outcome.findings !== undefined && (!Array.isArray(outcome.findings) || Array.from(outcome.findings).some((finding) => !record(finding)))) invalid("report findings array");
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (record(value)) return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  return value;
}

function immutable<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) immutable(child);
    Object.freeze(value);
  }
  return value;
}

/** Pure source/report association. Does not run a probe, amend a report or create a receipt. */
export function assembleReadinessBuiltBundleCatalogV1(input: ReadinessBuiltBundleCatalogInputV1): ReadinessBuiltBundleCatalogV1 {
  if (!input || input.module !== "M1") invalid("owning module must be M1");
  const member = validateReadinessBuiltBundleDocumentV1(input.original, input.readiness);
  if (!Array.isArray(input.reports)) invalid("reports array");
  const findings: Finding[] = [];
  const coordinates: { reportIndex: number; findingIndex: number }[] = [];
  for (let reportIndex = 0; reportIndex < input.reports.length; reportIndex++) {
    const report = input.reports[reportIndex]!;
    assertReport(report);
    for (const [findingIndex, finding] of (report.findings ?? []).entries()) {
      findings.push(finding);
      coordinates.push({ reportIndex, findingIndex });
    }
  }
  // The owning reconciler compares the complete safe original observation and its
  // stable producer identity, including ambiguous and unassociated duplicates.
  const candidates = reconcileReadinessBuiltBundleFindingsV1(member, findings, input.readiness).map(({ findingIndex, ...association }) => ({
    ...association, ...coordinates[findingIndex]!,
  }));
  const common = { schemaVersion: 1, kind: "harvey-m1-built-bundle-reference", module: "M1", surface: "built-client-assets", wholeModule: false } as const;
  if (member.source.availability === "not-assessed") return immutable({ ...common, availability: "not-assessed", reasonCode: member.source.reasonCode, candidates: [] });
  return immutable({
    ...common, availability: "available", companionSha256: member.source.expected.companionSha256,
    expectationsSha256: createHash("sha256").update(JSON.stringify(canonical(member.source.expected)), "utf8").digest("hex"),
    candidates,
  });
}

/** Rebuild from separately retained originals; imported coordinates and hashes are not authority. */
export function validateReadinessBuiltBundleCatalogV1(value: unknown, originalInput: ReadinessBuiltBundleCatalogInputV1): ReadinessBuiltBundleCatalogV1 {
  const expected = assembleReadinessBuiltBundleCatalogV1(originalInput);
  if (!isDeepStrictEqual(value, expected)) invalid("closed catalog differs from the original source or report coordinates");
  return expected;
}

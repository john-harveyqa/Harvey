// Minimal ambient types for sections.mjs's exported surface, so TS callers (src/report-sections.test.ts)
// can import it under strict mode. Keep in sync with sections.mjs — this file has no runtime effect.
// Same pattern, and the same reason, as rollup.d.mts.

import type { CoverageRow, Finding, FindingsDocument, TestQuality, TestQualityRow } from "../src/findings.js";
import type { ReadinessDeliveryV1 } from "../src/audit-readiness-delivery.js";
import type { ReadinessConservationLedger } from "../src/readiness-conservation.js";
import type { ReadinessBuiltBundleDocumentV1 } from "../src/audit-built-bundle-evidence.js";
import type { BuiltBundlePopulationNameV1 } from "../src/audit-built-bundle-delivery.js";
import type { JourneyCoverageV1 } from "../src/journey-grade-schema.js";
import type { journeyCoverageLedger } from "../src/journey-coverage-delivery.js";
import type { EffectivenessSectionV1, effectivenessLedger } from "../src/effectiveness-report.js";

export declare const DRAFT_NOTICE: string;
export declare const DRAFT_TERMS: [string, string][];

export declare function esc(s: unknown): string;
export declare function escAttr(s: unknown): string;
export declare function printingNames<T>(maskedNames: import("../src/findings.js").FindingsDocument["maskedNames"], render: () => T): T;
export declare function tenantIsolationPill(coverage: CoverageRow[] | undefined): string;
export declare function testQualityAction(row: TestQualityRow): string;
export declare function testQualitySection(tq: TestQuality): string;
export declare function testQualityBlock(data: FindingsDocument): string;
export declare function journeyCoverageSection(coverage: JourneyCoverageV1 | undefined, ledger: CoverageRow[] | undefined): string;
export declare function printedJourneyCoverage(record: JourneyCoverageV1): JourneyCoverageV1;
export declare function reconcileJourneyCoverageHtml(coverage: JourneyCoverageV1 | undefined, ledger: CoverageRow[] | undefined, html: string, maskedNames?: import("../src/findings.js").FindingsDocument["maskedNames"]): {
  ok: boolean;
  ledger: ReturnType<typeof journeyCoverageLedger> | null;
  errors: string[];
};
export declare function effectivenessSection(section: EffectivenessSectionV1 | undefined, ledger: CoverageRow[] | undefined): string;
export declare function effectivenessAppendix(section: EffectivenessSectionV1 | undefined, ledger: CoverageRow[] | undefined): string;
export declare function reconcileEffectivenessHtml(section: EffectivenessSectionV1 | undefined, ledger: CoverageRow[] | undefined, html: string, maskedNames?: import("../src/findings.js").FindingsDocument["maskedNames"]): {
  ok: boolean;
  ledger: ReturnType<typeof effectivenessLedger> | null;
  errors: string[];
};
export declare function derivedScopeLimits(coverage: CoverageRow[] | undefined): string;
export declare function legalTermsSection(data: FindingsDocument): string;
export declare function draftTermsBadge(data: FindingsDocument): string;
export declare function footerLabel(meta: Pick<FindingsDocument["meta"], "client" | "confidential">): string;
export declare function notApplicableSection(na: Finding[]): string;
export declare function readinessSection(readiness?: ReadinessDeliveryV1): string;
export declare function builtBundleSection(member?: ReadinessBuiltBundleDocumentV1, readiness?: ReadinessDeliveryV1): string;
export declare function reconcileBuiltBundleHtml(original: ReadinessBuiltBundleDocumentV1 | undefined, readiness: ReadinessDeliveryV1 | undefined, html: string, maskedNames?: import("../src/findings.js").FindingsDocument["maskedNames"]): {
  ok: boolean;
  ledger: { population: BuiltBundlePopulationNameV1; produced: number; delivered: number; unaccounted: number }[];
  errors: string[];
};
export declare function reconcileReadinessHtml(readiness: ReadinessDeliveryV1 | undefined, html: string, maskedNames?: import("../src/findings.js").FindingsDocument["maskedNames"]): {
  ok: boolean;
  ledger: ReadinessConservationLedger | null;
  errors: string[];
};

export declare function readinessDiffSection(diff: FindingsDocument["readinessDiff"], current?: ReadinessDeliveryV1): string;
export declare function reconcileReadinessDiffHtml(diff: FindingsDocument["readinessDiff"], current: ReadinessDeliveryV1 | undefined, html: string, maskedNames?: import("../src/findings.js").FindingsDocument["maskedNames"]): {
  ok: boolean;
  counts: Record<"workspaces" | "stages", { produced: number; delivered: number }> | null;
  errors: string[];
};
export declare function tenantIsolationLines(data: import("../src/findings.js").FindingsDocument): string;
export const PAGE_LABELS: readonly string[];

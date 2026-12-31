// Minimal ambient types for render.mjs's exported surface, so TS callers (src/report-render.test.ts)
// can import it under strict mode. Keep in sync with render.mjs — this file has no runtime effect.
// Same pattern, and the same reason, as rollup.d.mts / sections.d.mts.

import type { CoverageRow, Finding, FindingsDocument, FindingsValidationContext, ReportMeta } from "../src/findings.js";
import type { ReadinessBuiltBundleDocumentV1 } from "../src/audit-built-bundle-evidence.js";
import type { ReadinessDeliveryV1 } from "../src/audit-readiness-delivery.js";

export declare function buildHtml(data: FindingsDocument, validationContext?: FindingsValidationContext, options?: { publicSample?: boolean; treeRoots?: readonly string[] }): string;
export declare function admitStoredReport(raw: unknown): Promise<{ ok: boolean; errors: string[]; document: unknown; changed: number; notice?: string; data?: FindingsDocument }>;
export declare function renderReport(data: FindingsDocument, options?: { htmlPath?: string; pdfPath?: string; screenshotPath?: string; validationContext?: FindingsValidationContext; publicSample?: boolean; treeRoots?: readonly string[] }): Promise<{ html: string; checked: string }>;
/** `footer` is HTML: escape it before passing it, as footerLabel does. */
export declare function printHtml(html: string, options: { pdfPath?: string; screenshotPath?: string; footer: string }): Promise<void>;
export declare function reconcileBuiltBundleFindingsHtml(original: ReadinessBuiltBundleDocumentV1, readiness: ReadinessDeliveryV1 | undefined, findings: Finding[], html: string, options?: { treeRoots?: readonly string[]; baseline?: FindingsDocument["baseline"]; maskedNames?: FindingsDocument["maskedNames"] }): { ok: boolean; errors: string[] };
export declare function printedLedger(ledger: FindingsDocument["conservation"], findings: Finding[], names?: import("../src/scan/evidence-label.js").NameStep): FindingsDocument["conservation"];
export declare function conservationSection(ledger: FindingsDocument["conservation"], options?: { publicSample?: boolean }): string;
export declare function healthGauge(v: number): string;
export declare function severityDonut(counts: Record<string, number>): string;
export declare function completenessBanner(rows: CoverageRow[] | undefined): string;
export declare function coverageSection(rows: CoverageRow[], m: ReportMeta): string;
export declare function limitationsSection(rows: CoverageRow[]): string;
export declare function residualScopeSection(inventory: FindingsDocument["residualScope"]): string;

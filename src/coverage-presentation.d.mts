// Ambient types for coverage-presentation.mjs, same pattern as sample-note-labels.d.mts.
import type { CoverageClass } from "./findings.js";

export interface CoveragePresentation {
  readonly group: "core-not-run" | "optional-scope" | "not-applicable" | "coverage-notice" | "method-note";
  /** Whether the row states what the run did not read or run: a count worded "could not read" includes these rows and no others. */
  readonly notRead: boolean;
  /** Whether a graded free-scorecard row holding this class is marked partial: a core step that did not run. */
  readonly earnsPartial: boolean;
  readonly label: string;
  readonly heading: string;
  readonly intro: string;
  /** Appended to a SARIF result's message; empty for a row that declares no class. */
  readonly sentence: string;
  readonly cweLabel: string;
  readonly sarif: { readonly status: "not-assessed" | "method-limit"; readonly ruleSuffix: string; readonly tag: string; readonly cweTag: string; readonly prefix: string };
}
export declare const COVERAGE_PRESENTATIONS: readonly CoveragePresentation[];
export declare function coveragePresentation(coverageClass: CoverageClass | undefined): CoveragePresentation;
export declare function coverageNoticeLine(coverageClass: CoverageClass | undefined, id: string | undefined, text: string): string;
export declare const COVERAGE_NOTICE_PREFIXES: readonly string[];
export declare function assertsFinding(finding: { assessment?: { disposition: string } }): boolean;
export declare function isCoverageRow(finding: { coverageClass?: CoverageClass; assessment?: { disposition: string } }): boolean;

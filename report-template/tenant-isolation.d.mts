import type { CoverageRow, Finding, ReportMeta } from "../src/findings.js";

export declare function tenantIsolationCover(
  meta: Pick<ReportMeta, "tenantIsolation" | "tenantIsolationStatement">,
  coverage: readonly CoverageRow[] | undefined,
  findings: readonly Finding[] | undefined,
): { sentence: string; statement?: string };

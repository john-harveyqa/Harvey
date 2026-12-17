// How a coverage notice changes the module row it sits on (GitLab #3037, operator ruling 2026-12-16).
//
// The producer of a notice declares its class from what it measured (`Finding.coverageClass`, src/findings.ts). This is
// the one place that turns the declarations into row state, so the report Harvey delivers, the public sample, SARIF, the
// completeness banner and the investor summary all read the same row:
//   optional-scope  the module stays "ran" and the item is listed as "not assessed in this run";
//   core-not-run    the module reads "partial", with the notices as its reason;
//   method-limit    no effect on the row; the notice stays a method note.
// No class is ever guessed. A notice that declares none is left as it was before the field existed, and the undeclared
// producers are listed by src/coverage-notices.test.ts, which fails when that list grows. When it is empty the field
// becomes required, and an undeclared notice fails the tests and validateFindings (GitLab#3040).

import { findingModule } from "../report-template/dispositions.mjs";
import { moduleOfFinding } from "./audit-coverage.js";
import type { CoverageClass, CoverageNotice, CoverageRow, Finding } from "./findings.js";

/** A notice as a producer declared it: the class decides what it does to a row. */
export interface DeclaredNotice { id?: string; text: string; class: CoverageClass }

const hasEffect = (notice: DeclaredNotice): notice is CoverageNotice => notice.class === "optional-scope" || notice.class === "core-not-run";

/** One row with its declared notices applied. A row that is already partial or not run keeps its status and reason. */
export function foldCoverageNotices(row: CoverageRow, declared: readonly DeclaredNotice[]): CoverageRow {
  const notices = declared.filter(hasEffect).map((notice): CoverageNotice => ({ ...(notice.id ? { id: notice.id } : {}), text: notice.text, class: notice.class }));
  if (notices.length === 0) return row;
  const core = notices.filter((notice) => notice.class === "core-not-run");
  const demote = row.status === "ran" && core.length > 0;
  const named = core.flatMap((notice) => (notice.id ? [notice.id] : []));
  const reason = demote && !row.reason ? `${core.length} coverage notice(s) report a step that did not run or a population that was not assessed${named.length ? `: ${named.join(", ")}` : ""}. Each is listed with this row` : row.reason;
  return { ...row, ...(demote ? { status: "partial" as const } : {}), ...(reason ? { reason } : {}), notices: [...(row.notices ?? []), ...notices] };
}

const moduleOf = (finding: Finding): string => findingModule(finding) ?? /^M(?:10|[1-9])-/.exec(finding.id)?.[0].slice(0, -1) ?? moduleOfFinding(finding.taxonomy);

/**
 * The coverage ledger of a run with the run's declared notices applied, each to the first row of its module. The findings
 * are the run's own, so a producer that says a step did not run changes the module's row in every document built from them.
 */
export function applyCoverageClasses(rows: readonly CoverageRow[], findings: readonly Finding[]): CoverageRow[] {
  const byModule = new Map<string, DeclaredNotice[]>();
  const seen = new Set<string>();
  for (const finding of findings) {
    if (finding.coverageClass === undefined) continue;
    const key = `${finding.id}\u0000${finding.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const module = moduleOf(finding);
    byModule.set(module, [...(byModule.get(module) ?? []), { id: finding.id, text: finding.title, class: finding.coverageClass }]);
  }
  const first = new Map<string, number>();
  rows.forEach((row, index) => { if (!first.has(row.module)) first.set(row.module, index); });
  return rows.map((row, index) => (first.get(row.module) === index ? foldCoverageNotices(row, byModule.get(row.module) ?? []) : row));
}

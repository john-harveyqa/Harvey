// How a coverage notice changes the module row it sits on (GitLab #3037, operator ruling 2026-12-16).
//
// The producer of a notice declares its class from what it measured (`Finding.coverageClass`, src/findings.ts). This is
// the one place that turns the declarations into row state, so the report Harvey delivers, the public sample, SARIF, the
// completeness banner and the investor summary all read the same row:
//   optional-scope  the module stays "ran" and the item is listed as "not assessed in this run";
//   core-not-run    the module reads "partial", with the notices as its reason;
//   not-applicable  the module stays "ran" and the item is listed as "not applicable to this app" (the layer is absent from the target);
//   method-limit    no effect on the row; the notice stays a method note.
// No class is ever guessed. A notice that declares none is left as it was before the field existed, and the undeclared
// producers are listed by src/coverage-notices.test.ts, which fails when that list grows. When it is empty the field
// becomes required, and an undeclared notice fails the tests and validateFindings (GitLab#3048).

import { findingModule } from "../report-template/dispositions.mjs";
import { moduleOfFinding } from "./audit-coverage.js";
import type { CoverageClass, CoverageNotice, CoverageRow, Finding } from "./findings.js";

/** A notice as a producer declared it: the class decides what it does to a row. */
export interface DeclaredNotice { id?: string; text: string; class: CoverageClass }

const hasEffect = (notice: DeclaredNotice): notice is CoverageNotice => notice.class !== "method-limit";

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
 * The row a declared notice belongs to. A per-app or per-database tier writes one row per instance and the audit runner
 * namespaces that instance's finding ids as `<id>@<instance>` (src/audit-runner.ts), so a notice is matched to the row whose
 * instance its id ends with (the longest, because an instance name may itself hold an `@`). A notice with no instance goes to
 * the module's one row without an instance. A notice that names an instance matching no row is an error: landing it on
 * another instance's row would demote the wrong app. A notice that names no instance (its id holds no `@`) on a module that
 * has only per-instance rows is a module-wide statement, not a statement about one app, so it goes to every row of the
 * module (GitLab #3057); a module with no row at all has none to receive it.
 */
function rowsOf(rows: readonly CoverageRow[], module: string, id: string): number[] {
  const mine = rows.flatMap((row, index) => (row.module === module ? [index] : []));
  const named = mine.filter((index) => rows[index]!.instance !== undefined && id.endsWith(`@${rows[index]!.instance}`));
  if (named.length > 0) return [named.reduce((best, index) => (rows[index]!.instance!.length > rows[best]!.instance!.length ? index : best))];
  const whole = mine.filter((index) => rows[index]!.instance === undefined);
  if (whole.length === 1) return [whole[0]!];
  if (whole.length === 0 && mine.length > 0 && !id.includes("@")) return mine;
  throw new Error(`coverage notice ${id} belongs to module ${module}, but its instance matches no coverage row (${mine.length ? mine.map((index) => rows[index]!.instance ?? "(whole target)").join(", ") : "the module has no row"})`);
}

/**
 * The coverage ledger of a run with the run's declared notices applied, each to the row of its module and instance. The
 * findings are the run's own, so a producer that says a step did not run changes the module's row in every document built
 * from them.
 */
export function applyCoverageClasses(rows: readonly CoverageRow[], findings: readonly Finding[]): CoverageRow[] {
  const byRow = new Map<number, DeclaredNotice[]>();
  const seen = new Set<string>();
  for (const finding of findings) {
    if (finding.coverageClass === undefined) continue;
    const key = `${finding.id}\u0000${finding.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    for (const index of rowsOf(rows, moduleOf(finding), finding.id)) byRow.set(index, [...(byRow.get(index) ?? []), { id: finding.id, text: finding.title, class: finding.coverageClass }]);
  }
  return rows.map((row, index) => foldCoverageNotices(row, byRow.get(index) ?? []));
}

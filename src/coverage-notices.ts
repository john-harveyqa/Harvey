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
import { moduleOfFinding, printedTreeName } from "./audit-coverage.js";
import type { CoverageClass, CoverageNotice, CoverageRow, Finding } from "./findings.js";
import { heldCredentials } from "./secret-redact.js";

/** A notice as a producer declared it: the class decides what it does to a row. */
export interface DeclaredNotice { id?: string; text: string; class: CoverageClass }

/** Whether a declared class changes the module row it sits on: every class but `method-limit`, the note on a step that ran. */
export const affectsRow = (coverageClass: CoverageClass | undefined): coverageClass is CoverageNotice["class"] => coverageClass !== undefined && coverageClass !== "method-limit";
const hasEffect = (notice: DeclaredNotice): notice is CoverageNotice => affectsRow(notice.class);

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

// A repeated id is renamed `<id>~<content key>-<n>` when findings are prepared (report-template/dispositions.mjs), which
// keeps the producer's own id in `origin.producerId`. The instance and the module are read from that id; a finding that
// lost its origin (a replayed document, a raw import) has the rename stripped instead.
const RENAME_SUFFIX = /~[0-9a-f]{64}-\d+(?:~\d+)?$/;
const producerIdOf = (finding: Finding): string => finding.origin?.producerId ?? finding.id.replace(RENAME_SUFFIX, "");

/** The module a coverage row belongs to: the one the shared derivation lands its notice on (GitLab#3216: the free scorecard reads M1's rows by it). */
export const moduleOf = (finding: Finding): string => findingModule(finding) ?? /^M(?:1[01]|[1-9])-/.exec(producerIdOf(finding))?.[0].slice(0, -1) ?? moduleOfFinding(finding.taxonomy);

/**
 * The rows a declared notice belongs to. A per-app or per-database tier writes one row per instance and the audit runner
 * namespaces that instance's finding ids as `<id>@<instance>` (src/audit-runner.ts), so a notice is matched to the row whose
 * instance its id ends with (the longest, because an instance name may itself hold an `@`). A notice with no instance goes to
 * the module's one row without an instance, and a module-wide notice on a module that has only per-instance rows goes to
 * every one of them (GitLab #3057). A notice that names an instance matching no row (a per-app runner's tag on a module whose
 * rows are per project) goes to every row of the module and is reported as `unmatched`, so the document says so: landing it
 * on one guessed row would demote the wrong instance, and aborting would deliver no document at all (GitLab #3068). Applied
 * to every row, a `core-not-run` notice can demote them all and no other class changes a status, so nothing is hidden. The
 * assembled ledger holds a row for every module, so a module with no row is a caller bug and still throws.
 */
function rowsOf(rows: readonly CoverageRow[], module: string, id: string): { indices: number[]; unmatched: boolean } {
  const mine = rows.flatMap((row, index) => (row.module === module ? [index] : []));
  const named = mine.filter((index) => rows[index]!.instance !== undefined && id.endsWith(`@${rows[index]!.instance}`));
  if (named.length > 0) return { indices: [named.reduce((best, index) => (rows[index]!.instance!.length > rows[best]!.instance!.length ? index : best))], unmatched: false };
  const whole = mine.filter((index) => rows[index]!.instance === undefined);
  if (whole.length === 1) return { indices: [whole[0]!], unmatched: false };
  if (mine.length === 0) throw new Error(`coverage notice ${id} belongs to module ${module}, but its instance matches no coverage row (the module has no row)`);
  return { indices: mine, unmatched: id.includes("@") || whole.length > 1 };
}

/** A declared notice that matched none of its module's rows and was applied to every one of them. */
interface UnmatchedNotice { id: string; module: string; instance: string }

const hasRowEffect = (finding: Finding): boolean => affectsRow(finding.coverageClass);

/** The notices `applyCoverageClasses` applies to every row of their module because their instance matched no row, in a stable order. */
export function unmatchedCoverageNotices(rows: readonly CoverageRow[], findings: readonly Finding[]): UnmatchedNotice[] {
  const found = new Map<string, UnmatchedNotice>();
  for (const finding of findings) {
    const id = producerIdOf(finding);
    if (!hasRowEffect(finding) || found.has(id)) continue;
    const module = moduleOf(finding);
    if (rowsOf(rows, module, id).unmatched) found.set(id, { id, module, instance: id.includes("@") ? id.slice(id.indexOf("@") + 1) : "(no instance in the id)" });
  }
  return [...found.values()].sort((a, b) => a.id.localeCompare(b.id));
}

export const NOTICE_FALLBACK_ID = "COVERAGE-NOTICE-00";

/**
 * The row the assembler adds when a notice's instance matched no row of its module (GitLab #3068). It names each notice
 * and the instance that matched nothing, and it renders as a not-assessed row beside the other assembler disclosures.
 * Its class is `method-limit`: the notice it describes already carries the effect on the rows (a `core-not-run` notice
 * demotes every row it landed on), so this row adds none of its own, and it is never matched to a row itself.
 */
export function noticeFallbackDisclosure(unmatched: readonly UnmatchedNotice[]): Finding {
  const held = heldCredentials();
  // The id ends with the raw app name, so both are written as a row's label is.
  const printed = (name: string): string => printedTreeName(name, held);
  const list = unmatched.map((notice) => `${printed(notice.id)} (module ${notice.module}; instance \`${notice.id.includes("@") ? printed(notice.instance) : notice.instance}\` matched no coverage row)`).join("; ");
  return {
    id: NOTICE_FALLBACK_ID,
    title: `${unmatched.length} coverage notice(s) applied to every row of their module — the instance they name matched no row`,
    severity: "Info",
    confidence: "N/A",
    category: "Coverage",
    taxonomy: "Coverage ledger — notice attribution",
    location: "(engagement-wide)",
    status: "Open",
    evidence: `A producer tagged ${unmatched.length === 1 ? "a notice" : "notices"} with an instance (an app or a database) that none of the module's coverage rows carries: ${list}. Each notice was applied to every row of its module rather than to one guessed row.`,
    impact: "A notice that makes its module partial reads on every row of that module, so the rows may show a gap for an instance that was not the one affected. A notice of another class does not change any row's status. Nothing was dropped: each notice is listed on the rows it landed on.",
    fix: "Make the producer's instance tag match the instance name of its module's coverage rows (the app for a per-app tier, the database for a per-database one), so the notice lands on its own row.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
    coverageClass: "method-limit",
  };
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
    if (!hasRowEffect(finding)) continue;
    const key = `${finding.id}\u0000${finding.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    for (const index of rowsOf(rows, moduleOf(finding), producerIdOf(finding)).indices) byRow.set(index, [...(byRow.get(index) ?? []), { id: finding.id, text: finding.title, class: finding.coverageClass! }]);
  }
  return rows.map((row, index) => foldCoverageNotices(row, byRow.get(index) ?? []));
}

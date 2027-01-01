// The free tier's CODEBASE-HEALTH SCORECARD (#1305), implementing the operator's 2026-07-12
// correction to #227.
//
// The correction, verbatim: "the free grade is a **codebase-health scorecard across all modules**,
// and security is one (indicator-heavy) dimension, not the subject … So the decided shape — hygiene
// grade + risk disclosure + non-grading indicators + scope annotation — applies **per dimension**,
// composed into a health grade."
//
// What shipped instead (PR #244) was the security-hygiene grade ALONE: one composite penalty over
// one module's findings, annotated "hygiene only". Nine dimensions never entered, and the fact that
// they never entered was stated only inside the `--sarif-out` file — never in the terminal output a
// prospect actually reads. An unstated scope limitation reads as a clean bill of health.
//
// So this module owns three things:
//   1. PER-DIMENSION decomposition. Every module M1–M10 gets its own row with its own status, its
//      own number where one is honestly derivable, and its own scope sentence.
//   2. COMPOSITION. The overall health grade is the equal-weight mean of the GRADED dimensions only
//      — equal weight because CLAUDE.md's scope rule is that all ten modules carry equal weight, and
//      graded-only because averaging in a dimension that was never run would launder a gap into a
//      score.
//   3. FAIL-LOUD EXHAUSTIVENESS. DIMENSIONS is asserted exhaustive over M1–M10 at module load: a
//      module with nothing to say renders a row that says so and names the tier that would answer
//      it. There is no code path that drops a module. This is the same posture as the #1314 census
//      (a module with zero entries renders a `0` row rather than emitting no row at all) and the
//      M1-LANG-00 / INFRA-SCOPE-00 not-assessed family — a gap is a ROW, never silence.
//
// Two measurement kinds, because the operator's correction distinguishes them. M1 keeps the
// SEVERITY-weighted curve #244/#996 pinned (a single verified Critical is an F) — that curve is a
// security judgment and is deliberately untouched here. The quality dimensions the correction names
// as "factual measurements, FP-safe after triage" grade on DENSITY instead: findings per 1,000 lines
// of application code, or for M4 a duplication percentage. A density is a fact about the codebase
// that needs no exploitability judgment, which is exactly why the correction put them in the free
// tier's "real strength" bucket.

import { basename } from "node:path";
import type { Finding, MaskedName } from "./findings.js";
import type { MechanicalSourcePopulation } from "./scan/mechanical.js";
import type { SourceInput } from "./detectors/common.js";
import { FRAMEWORK_LABELS, type TargetFramework, type WorkspaceFramework } from "./scan/framework-detect.js";
import { printedLocation, printedNames, printedPath } from "./scan/evidence-label.js";
import type { TargetOrm } from "./scan/framework-detect.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { detectPerfCodeFindings } from "./detectors/perf-code.js";
import { detectSlopFindings } from "./detectors/slop.js";
import { CONFIG_FILE, NON_PRODUCT, SOURCE_FILE } from "./detectors/load-sources.js";
import { coverageNoticeLine, coveragePresentation } from "./coverage-presentation.mjs";
import { gradeOf, type Grade } from "./quick-scan.js";
import { jscpdSettingsNotAppliedSentence } from "./quality-scan.js";
import { comparedProgrammingLanguage } from "./diverged-clones.js";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { PIPELINE_NO_WORKFLOWS, PIPELINE_SCOPE, PIPELINE_SETTINGS_NOT_READ, PIPELINE_UNGRADED_REASON } from "./pipeline-security.js";

type DimensionStatus =
  | "graded" // a number this tier stands behind, composed into the health grade
  | "risk-band" // an exposure-surface band (M10), deliberately NOT a letter and NOT composed
  | "indicator-only" // measured, surfaced, deliberately NOT composed (needs confirmation elsewhere)
  | "not-assessed"; // this tier did not run it — the row states why and what would

// M10's band (operator ruling 2026-07-28 on #1305). Deliberately NOT the A–F letter scale: a letter
// on M10 reads as a protection verdict ("your PII is safe"), which only the connected tier can
// support. A band states how much sensitive data exists and how sensitive it is — exposure surface,
// which source genuinely measures — and says in the output what it does not mean.
export type RiskBand = "Low" | "Medium" | "High" | "Critical";

export interface HealthDimension {
  module: string; // one of AUDIT_MODULES
  label: string; // the plain-English dimension name a prospect reads
  status: DimensionStatus;
  grade?: Grade; // graded rows only
  score?: number; // graded rows only, 0–100, on the same curve as the overall grade
  measure?: string; // the raw fact behind the grade ("3.2 findings per 1k lines"), always shown
  count?: number; // findings/indicators this dimension actually produced
  scope: string; // what this row does and does not cover — travels WITH the number, never separately
  reason?: string; // why this tier could not answer all or part of the scope
  needs?: string; // how the unassessed scope can be answered
  notAssessedRows?: number; // in-dimension coverage rows that state what was not read or run (core-not-run, optional-scope): the count "could not read" is true of
  coverageNotes?: string[]; // the other in-dimension coverage rows (method notes, not-applicable, undeclared), worded by src/coverage-presentation.mjs, never under reason
  partial?: true; // graded rows, and M11's indicator-only row: a core step of this dimension did not run or did not reach part of its population (a core-not-run coverage row), so the letter and score cover only what was read. Absent otherwise; never set by an optional-scope, method-note or not-applicable row
  partialReasons?: string[]; // the core-not-run rows behind `partial`, worded like `reason`
  band?: RiskBand; // risk-band rows only
  bandDerivation?: string; // risk-band rows only: the inputs and the rule that produced the band
  bandCaveat?: string; // risk-band rows only: what the band does NOT mean, in the client's words
  // The DISCLOSED ROLLUP of this dimension's evidence (operator ruling 2026-07-28 on #1305).
  // Absent ⇒ this dimension surfaces no per-finding evidence, not "it had none".
  evidence?: ExampleRollup;
}

// At most five examples per dimension, duplicates collapsed to one row plus a count — the operator's
// ruling verbatim: "only show 5 examples of each and if there's dupes just give one example and
// state how many times it appears".
export const EXAMPLES_SHOWN = 5;

interface DimensionExample {
  shape: string; // the finding's taxonomy — the "shape" that repeats
  title: string;
  location: string; // ONE representative location; the rest are in the paid report
  occurrences: number; // how many times this shape appears IN THE FULL SET
}

// The rollup carries the TRUE totals next to the shown rows, because a capped list that says
// "5 findings" when 47 exist is a fabricated number, and a collapsed duplicate printed as one row
// reads as singular. CLAUDE.md: when volume is the objection the answer is a threshold or a
// DISCLOSED rollup (#935's shape) — never quietly showing fewer rows.
export interface ExampleRollup {
  examples: DimensionExample[];
  totalFindings: number; // every finding in the dimension, not just the shown ones
  totalShapes: number; // every distinct shape, not just the shown ones
  hiddenShapes: number; // shapes not shown
  hiddenFindings: number; // findings behind those shapes
  capped: boolean; // true ⇒ the list was cut; false ⇒ every shape is shown
}

// Group by shape, most-frequent first (deterministic tiebreak), keep the first `limit`. The totals
// are always computed over the WHOLE input, never over the kept slice — that arithmetic is the
// difference between a disclosed rollup and a silent truncation, and it is what the tests pin.
export function rollupExamples(findings: Finding[], limit = EXAMPLES_SHOWN): ExampleRollup {
  const byShape = new Map<string, Finding[]>();
  for (const f of findings) {
    const list = byShape.get(f.taxonomy) ?? [];
    list.push(f);
    byShape.set(f.taxonomy, list);
  }
  const ordered = [...byShape.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]));
  const shown = ordered.slice(0, limit);
  const hidden = ordered.slice(limit);
  return {
    examples: shown.map(([shape, hits]) => ({
      shape,
      title: hits[0]!.title,
      location: printedLocation([...hits].sort((a, b) => a.location.localeCompare(b.location))[0]!.location),
      occurrences: hits.length,
    })),
    totalFindings: findings.length,
    totalShapes: ordered.length,
    hiddenShapes: hidden.length,
    hiddenFindings: hidden.reduce((sum, [, hits]) => sum + hits.length, 0),
    capped: hidden.length > 0,
  };
}

export interface HealthScorecard {
  dimensions: HealthDimension[]; // EXHAUSTIVE over AUDIT_MODULES, in module order
  grade?: Grade; // absent when no dimension produced a grade
  score?: number; // absent when no dimension produced a grade
  gradedModules: string[];
  partialModules: string[]; // graded dimensions marked `partial`; when non-empty the overall grade covers only what those dimensions read
  unassessedModules: string[];
  composition: string; // how the overall grade was arrived at, in one sentence
  scopeSentence: string; // the #1305 disclosure: how many modules this run did not attempt
}

// Every module of AUDIT_MODULES, with the label a prospect reads. The list is the exhaustiveness contract:
// buildHealthScorecard emits exactly these rows, in this order, always.
const DIMENSIONS: { module: string; label: string }[] = [
  { module: "M1", label: "Security & multi-tenant isolation" },
  { module: "M2", label: "Live authorization pen test" },
  { module: "M3", label: "Hotspots & web vitals" },
  { module: "M4", label: "Duplication" },
  { module: "M5", label: "Dead code & slop" },
  { module: "M6", label: "Maintainability / reinvention" },
  { module: "M7", label: "Performance (source)" },
  { module: "M8", label: "Test quality" },
  { module: "M9", label: "Framework-boundary correctness" },
  { module: "M10", label: "Data classification (PII/PHI/PCI)" },
  { module: "M11", label: "Delivery pipeline security" },
];

// Fail loud at module load, not at render time: a scorecard that silently lost a module is exactly
// the defect #1305 records, so the list is re-checked at module load rather than trusted.
// GitLab #3499: the expected list is the audit's own module list, so a module added there without a row here fails at load.
const EXPECTED_MODULES: readonly string[] = AUDIT_MODULES;
{
  const listed = DIMENSIONS.map((d) => d.module);
  const missing = EXPECTED_MODULES.filter((m) => !listed.includes(m));
  const unexpected = listed.filter((m) => !EXPECTED_MODULES.includes(m));
  if (missing.length || unexpected.length || listed.length !== EXPECTED_MODULES.length) {
    throw new Error(
      `health-scorecard DIMENSIONS must be exhaustive over ${EXPECTED_MODULES[0]}–${EXPECTED_MODULES.at(-1)} exactly.` +
        `${missing.length ? ` Missing: ${missing.join(", ")}.` : ""}${unexpected.length ? ` Unexpected: ${unexpected.join(", ")}.` : ""}`,
    );
  }
}

// A detector's own not-assessed disclosure row (the M1-LANG-00 / "M9 — … — not assessed" family)
// carries confidence "N/A". It is a statement about COVERAGE, not a defect found, so it must never
// be counted as one — grading a coverage row would penalise a target for what Harvey could not see.
// It is counted separately and printed, because dropping it silently is the other failure.
const isDisclosureRow = (f: Finding): boolean => f.confidence === "N/A";

// What a dimension's coverage rows are shown as (GitLab #3159). Which rows state something the run did not read or run, and the
// words of the rest, come from src/coverage-presentation.mjs, the derivation the report, the sample and SARIF read: a method note on
// a step that ran is no "could not read" row, so it neither raises the count nor reaches `reason` and `needs`.
interface CoverageParts { count: number; reasons: string[]; needs: string[]; notes: string[]; core: string[] }
function coverageParts(rows: readonly Finding[], describe: (f: Finding) => string): CoverageParts {
  const notRead = rows.filter((f) => coveragePresentation(f.coverageClass).notRead);
  return {
    count: notRead.length,
    reasons: notRead.map(describe),
    needs: [...new Set(notRead.map((f) => f.fix))],
    // Only a core step that did not run earns Partial (operator rulings 2026-12-16 and 2026-12-20); a row that was left out of scope is not assessed, never partial.
    core: notRead.filter((f) => coveragePresentation(f.coverageClass).earnsPartial).map(describe),
    notes: rows.filter((f) => !notRead.includes(f)).map((f) => coverageNoticeLine(f.coverageClass, f.id, describe(f))),
  };
}
/** The marker a graded row carries for a core step that did not run: absent when there is none. */
const partialFields = (core: readonly string[]): Pick<HealthDimension, "partial" | "partialReasons"> => (core.length ? { partial: true, partialReasons: [...core] } : {});
const locationTitleImpact = (f: Finding): string => `${printedLocation(f.location)}: ${f.title}. ${f.impact}`;
/** The row fields for coverage rows alone: absent when there are none, `reason` and `needs` only from rows that were not read or run. */
function coverageFields(parts: CoverageParts): Pick<HealthDimension, "notAssessedRows" | "reason" | "needs" | "coverageNotes"> {
  return {
    ...(parts.count ? { notAssessedRows: parts.count, reason: parts.reasons.join("\n"), needs: parts.needs.join("\n") } : {}),
    ...(parts.notes.length ? { coverageNotes: parts.notes } : {}),
  };
}

// Density → score on the SAME curve the overall grade and M1's hygiene grade use (A ≥ 90 … F < 60),
// by piecewise-linear interpolation between published band edges. One curve in the codebase: a
// second grading scale would make two rows labelled "B" mean different things.
//
// The edges are stated in every scope line this module writes, so the number always ships with the
// rule that produced it. They are a PRESENTATION choice over a factual measurement — the density
// itself is the fact, and it is printed alongside the letter for exactly that reason.
interface Band {
  max: number; // upper edge of this band, in the measure's own units
  scoreAt: number; // score at that edge
}

function interpolate(value: number, bands: Band[], floorSlope: number): number {
  let lowValue = 0;
  let lowScore = 100;
  for (const b of bands) {
    if (value <= b.max) {
      const span = b.max - lowValue;
      const t = span === 0 ? 1 : (value - lowValue) / span;
      return Math.round(lowScore - t * (lowScore - b.scoreAt));
    }
    lowValue = b.max;
    lowScore = b.scoreAt;
  }
  return Math.max(0, Math.round(lowScore - floorSlope * (value - lowValue)));
}

// Findings per 1,000 lines of application code.
const DENSITY_BANDS: Band[] = [
  { max: 1, scoreAt: 90 },
  { max: 2.5, scoreAt: 80 },
  { max: 5, scoreAt: 70 },
  { max: 10, scoreAt: 60 },
];
const DENSITY_BAND_TEXT = "A ≤ 1.0, B ≤ 2.5, C ≤ 5.0, D ≤ 10.0, F above — findings per 1,000 lines";

export function densityScore(findingCount: number, kloc: number): number {
  if (kloc <= 0) return 100;
  return interpolate(findingCount / kloc, DENSITY_BANDS, 6);
}

// Duplicated lines as a percentage of comparable lines (jscpd's own headline number).
const DUPLICATION_BANDS: Band[] = [
  { max: 2, scoreAt: 90 },
  { max: 5, scoreAt: 80 },
  { max: 10, scoreAt: 70 },
  { max: 20, scoreAt: 60 },
];
const DUPLICATION_BAND_TEXT = "A ≤ 2%, B ≤ 5%, C ≤ 10%, D ≤ 20%, F above — duplicated lines";

export function duplicationScore(percentage: number): number {
  return interpolate(percentage, DUPLICATION_BANDS, 3);
}

const round1 = (n: number): string => (Math.round(n * 10) / 10).toFixed(1);

// A graded quality dimension: run its detector's output through the density curve, keeping its
// coverage-disclosure rows out of the numerator and visible in the row.
function gradedDensityRow(
  spec: { module: string; label: string },
  findings: Finding[],
  kloc: number,
  scopeTail: string,
): HealthDimension {
  const disclosures = findings.filter(isDisclosureRow);
  const parts = coverageParts(disclosures, locationTitleImpact);
  const defects = findings.filter((f) => !isDisclosureRow(f));
  // The score is computed on `defects` — the FULL set — and the rollup is derived from the same
  // array AFTERWARDS. A dimension graded on the five shown rows when forty-seven exist would be a
  // fabricated number; keeping the score off the rollup's output is what prevents that, and
  // `grades on the full set, not the shown examples` is the test that pins it.
  const score = densityScore(defects.length, kloc);
  return {
    module: spec.module,
    label: spec.label,
    status: "graded",
    grade: gradeOf(score),
    score,
    count: defects.length,
    measure: kloc > 0 ? `${round1(defects.length / kloc)} per 1,000 lines (${defects.length} in ${round1(kloc)}k lines)` : `${defects.length} finding(s)`,
    scope: `${scopeTail} Banding: ${DENSITY_BAND_TEXT}.`,
    evidence: rollupExamples(defects),
    ...coverageFields(parts),
    ...partialFields(parts.core),
  };
}

// Workspace disclosures can collectively cover the target. Grade a supported remainder only
// when source exists outside those scopes; zero findings alone does not establish assessment.
function whollyUnassessedM9Row(spec: { module: string; label: string }, findings: Finding[], sources: SourceInput[]): HealthDimension | undefined {
  const disclosures = findings.filter(isDisclosureRow);
  const unsupported = disclosures.filter((f) => f.taxonomy === "M9 — Not assessed (framework unsupported)");
  const covers = (f: Finding, path: string): boolean => f.location === "(whole target)" || path === f.location || path.startsWith(`${f.location}/`);
  if (!unsupported.length || !sources.every((source) => unsupported.some((row) => covers(row, source.path)))) return undefined;
  const defects = findings.filter((f) => !isDisclosureRow(f));
  if (defects.length > 0) return undefined;
  const parts = coverageParts(disclosures, (f) => `${f.title}. ${printedLocation(f.location)}: ${f.impact}`);
  return {
    module: spec.module,
    label: spec.label,
    status: "not-assessed",
    count: 0,
    scope: unsupported.map((f) => `${printedLocation(f.location)}: ${f.impact}`).join("\n"),
    ...coverageFields(parts),
    evidence: rollupExamples(defects),
  };
}

const SOURCE_POPULATION_NEXT_STEP = "Supply product source or correct the target and configured source boundaries, then rerun.";

// Configuration files can still produce real M9 findings when no JS/TS product source is
// available. Preserve those findings for the client without turning them
// into a density grade whose denominator was never examined.
function sourcePopulationGapM9Row(
  spec: { module: string; label: string },
  findings: Finding[],
  sourcePopulationGap: string,
): HealthDimension {
  const disclosures = findings.filter(isDisclosureRow);
  const defects = findings.filter((finding) => !isDisclosureRow(finding));
  const parts = coverageParts(disclosures, locationTitleImpact);
  return {
    module: spec.module,
    label: spec.label,
    status: "not-assessed",
    count: defects.length,
    measure: `${defects.length} configuration-visible finding(s); no product-source density grade assigned`,
    scope:
      "M9 configuration findings, when present, remain visible. A density grade was not assigned because no JS/TS product population was available.",
    reason: [sourcePopulationGap, ...parts.reasons].join("\n"),
    needs: [SOURCE_POPULATION_NEXT_STEP, ...parts.needs].join("\n"),
    ...(parts.count ? { notAssessedRows: parts.count } : {}),
    ...(parts.notes.length ? { coverageNotes: parts.notes } : {}),
    evidence: rollupExamples(defects),
  };
}


// One table's classification, exactly as tools/pii-classify.mjs already derives it from source. The
// per-table Low/Medium/High/Critical scale is that module's own shipped `scoreToSeverity` (category
// points x confidence weight, stacked across infotypes) — this module reuses it rather than
// inventing a parallel sensitivity scale that could disagree with the M10 findings themselves.
export interface PiiTableBand {
  table: string;
  severity: string; // "Low" | "Medium" | "High" | "Critical" | "Info", from the classifier
  categories: string[];
  columns: number;
}

const BAND_ORDER: RiskBand[] = ["Low", "Medium", "High", "Critical"];

// Volume is the operator's third named input ("volume of PII-bearing entities"). Forty tables of
// personal data is a materially larger exposure surface than one, at the same sensitivity, so the
// peak sensitivity is raised ONE step at this many PII-bearing tables. One step, capped at Critical:
// volume widens a breach, it does not make ordinary contact data regulated.
const VOLUME_ESCALATION_TABLES = 10;

// Derived ONLY from what the source declares: which columns are classified, what sensitivity class
// they fall in, and how many tables carry them. No protection signal (RLS, grants, policies) is an
// input, by ruling — mixing one in is what would turn this back into a protection verdict.
export function riskBandOf(pii: { tables: number; columns: number; tableBands?: PiiTableBand[] }): { band: RiskBand; derivation: string } {
  const bands = pii.tableBands ?? [];
  const rated = bands.filter((b) => BAND_ORDER.includes(b.severity as RiskBand));
  if (pii.tables === 0 || rated.length === 0) {
    return {
      band: "Low",
      derivation: `No table in your schema carries a column this tier classifies as personal, health, payment or secret data (${pii.columns} classified column(s)).`,
    };
  }
  const peakIndex = Math.max(...rated.map((b) => BAND_ORDER.indexOf(b.severity as RiskBand)));
  const peak = BAND_ORDER[peakIndex]!;
  const top = rated.find((b) => b.severity === peak)!;
  const atPeak = rated.filter((b) => b.severity === peak).length;
  const escalated = pii.tables >= VOLUME_ESCALATION_TABLES && peakIndex < BAND_ORDER.length - 1;
  const band = escalated ? BAND_ORDER[peakIndex + 1]! : peak;

  const sensitivity =
    `Most sensitive table: \`${top.table}\` — ${peak} (${top.categories.join(", ")}, ${top.columns} classified column(s))` +
    (atPeak > 1 ? `, one of ${atPeak} table(s) at that level.` : ".");
  // Three distinct cases, and conflating the last two prints a falsehood: a schema at 18 tables is
  // NOT "below the 10-table threshold" just because the band was already at the ceiling.
  const atVolume = pii.tables >= VOLUME_ESCALATION_TABLES;
  const volume = escalated
    ? ` ${pii.tables} tables hold classified data, at or above the ${VOLUME_ESCALATION_TABLES}-table volume threshold, which raises the band one step to ${band}.`
    : atVolume
      ? ` ${pii.tables} tables hold classified data, at or above the ${VOLUME_ESCALATION_TABLES}-table volume threshold — the band is already at ${band}, the highest, so volume cannot raise it further.`
      : ` ${pii.tables} table(s) hold classified data — below the ${VOLUME_ESCALATION_TABLES}-table volume threshold that would raise the band, so it stays at ${band}.`;
  return { band, derivation: sensitivity + volume };
}

// M10's evidence rollup obeys the same cap as every other dimension: the most sensitive tables
// first, the true total stated beside them.
function piiEvidence(bands: PiiTableBand[]): ExampleRollup {
  const ordered = [...bands].sort(
    (a, b) => BAND_ORDER.indexOf(b.severity as RiskBand) - BAND_ORDER.indexOf(a.severity as RiskBand) || b.columns - a.columns || a.table.localeCompare(b.table),
  );
  const shown = ordered.slice(0, EXAMPLES_SHOWN);
  const hidden = ordered.slice(EXAMPLES_SHOWN);
  return {
    examples: shown.map((b) => ({
      shape: `${b.severity} — ${b.categories.join(", ")}`,
      title: `Table \`${b.table}\``,
      location: b.table,
      occurrences: b.columns,
    })),
    totalFindings: bands.reduce((sum, b) => sum + b.columns, 0),
    totalShapes: bands.length,
    hiddenShapes: hidden.length,
    hiddenFindings: hidden.reduce((sum, b) => sum + b.columns, 0),
    capped: hidden.length > 0,
  };
}

// A dimension this tier did not run. The row is the product: it names the reason and the tier that
// would answer it, so a reader can tell "we looked and found nothing" from "we never looked".
function notAssessedRow(spec: { module: string; label: string }, reason: string, needs: string): HealthDimension {
  return {
    module: spec.module,
    label: spec.label,
    status: "not-assessed",
    scope: "Not attempted by the free scan. Absence of a result here is not evidence of absence of a problem.",
    reason,
    needs,
  };
}

export interface DuplicationMeasure {
  percentage: number;
  duplicatedLines: number;
  totalLines: number;
}

export interface SourceDimensionAssessment {
  findings?: Finding[];
  /** Findings from bounded source rules that require review and do not earn a density grade. */
  reviewFindings?: Finding[];
  kloc: number;
  examinedFiles: number;
  /** Files admitted to the source population used for the density grade. */
  gradedFiles?: number;
  scope: string;
}

export interface ScorecardInput {
  // M1's hygiene grade, computed by src/quick-scan.ts on its own severity-weighted curve and passed
  // in verbatim — this module never re-grades M1, so the #244/#996 pinned promises stay pinned.
  m1: {
    grade?: Grade; score?: number; gradedCount: number; indicatorCount: number; findings?: Finding[];
    /** M1's own coverage rows (GitLab#3216), read through the same split as M5, M7 and M9: a core step that did not run marks M1 partial. */
    coverageRows?: readonly Finding[];
  };
  // The target's FULL source set, exactly as loadSources returns it — test files included. This
  // module splits it itself rather than taking a pre-filtered list: M5/M7/M9 must see PRODUCT code
  // only (a perf finding in a test file is not an audit finding — the rule every other consumer of
  // these detectors applies), while M8's census is about the test files specifically. A caller that
  // pre-filtered would silently zero M8; a caller that did not would grade the target on its tests.
  sources: SourceInput[];
  kloc: number; // application lines of code / 1000, from measureCodebaseSize
  framework?: TargetFramework;
  nonNextWorkspaces?: WorkspaceFramework[];
  orm?: TargetOrm;
  // M4: jscpd's summary when the run succeeded, or the reason it did not. Exactly one is expected;
  // supplying neither is what a caller does when it deliberately skipped M4, and produces a row
  // saying so rather than a silent omission.
  duplication?: DuplicationMeasure;
  duplicationGap?: string;
  duplicationFindings?: Finding[]; // jscpdToFindings' output, for M4's capped example rollup
  /** The client's jscpd settings the duplication run did not apply, named in M4's row (GitLab #2316). */
  duplicationSettingsNotApplied?: readonly string[];
  /**
   * How many files jscpd compared in each format, from its own report (GitLab#3200). M4 grades when it compared code in any
   * language it reads and reads not assessed when it compared none, whatever the JS/TS count; absent when the report does not say.
   */
  duplicationComparedFormats?: Readonly<Record<string, number>>;
  // M6: the hand-rolled indicator rollup the free report already carries (#267).
  handrolledClasses: number;
  handrolledTotal: number;
  /**
   * The mechanical scan did not run (GitLab #2617). M1 and the M6 indicators come from it, so their rows say why and what
   * answers it; a hand-rolled count of 0 is then no result, not a clean one. `inPlace`: the passes that read the target in
   * place did not run either (GitLab !481 481-S1-2), and every row they feed carries that reason instead of a result.
   */
  mechanicalNotRun?: { readonly m6Reason: string; readonly needs: string; readonly inPlace?: string };
  // M8: whether package.json declares a test script. A runner declared with no test files behind it
  // is a louder finding than no runner at all, so the row distinguishes them.
  testRunnerDeclared?: boolean;
  // M10: tables carrying at least one classified PII/PHI/PCI column, and whether any schema was
  // readable at all — the difference between "no sensitive data" and "no schema to read".
  pii?: { tables: number; columns: number; tableBands?: PiiTableBand[] };
  piiGap?: string;
  /**
   * M11 (GitLab #3499): the workflow files the mechanical scan read and the delivery-pipeline rows it produced. Absent
   * when the scan carried no workflow receipt (it did not run), and the row then says so instead of reading as clean.
   * `semgrepGap` is what Semgrep's workflow rules left unread (pipelineSemgrepGap), null when nothing; it marks the row partial.
   */
  pipeline?: { workflowFiles: number; semgrepGap: string | null; findings: readonly Finding[] };
  /** Measured absence of admitted JS/TS product source, including configuration exclusions. */
  sourcePopulationGap?: string;
  /** M1's own mechanically admitted population may differ from independent module inputs. */
  m1AssessmentGap?: string;
  /** An explicitly measured M1 population takes precedence over the pricing inventory. */
  m1SourcePopulation?: MechanicalSourcePopulation;
  /** A producer-backed M5 assessment that remains valid when the JS/TS pricing population is empty. */
  m5SourceAssessment?: SourceDimensionAssessment;
  /** JS/TS files the source loader left out as too deeply nested to walk (GitLab #2020, !324 324-R1-1). */
  unwalkableSources?: readonly { path: string; reason: string }[];
  /** Paths the audit was not permitted to read, a directory with a trailing `/` (GitLab #2218). */
  unreadablePaths?: readonly string[];
  /** Harvey's own words counting names too long to list, which `unreadablePaths` does not hold (GitLab #4165). */
  countedUnreadable?: readonly string[];
  /** Entries the scan did not follow or open: a link out of the target, a loop, a FIFO or device (GitLab #2254, M1-ALIAS-00). */
  unfollowedPaths?: readonly string[];
  /** Fixed folder and file names holding the wrong kind of entry, so nothing was read there (GitLab #4142, M1-KIND-00). */
  wrongKindPaths?: readonly string[];
  /** Files declined at admission because their path is outside the target-relative identity contract (GitLab #2254, M1-PATH-00). */
  unadmittedPaths?: readonly string[];
  /** GitLab#4155: the judged-secret names of the target tree, each with the form it prints in. */
  maskedNames?: readonly MaskedName[];
}

// GitLab !324 324-R1-1: the M5, M7 and M9 rows walk the loaded sources, which leave out a file too deeply
// nested for the tree walks. Each row's scope says which files it did not read, so a grade is never
// read as covering them.
const UNWALKABLE_ROW_MODULES = new Set(["M5", "M7", "M9"]);
// GitLab #4142: which scorecard rows read each fixed location.
function wrongKindModules(path: string): readonly string[] {
  if (path.startsWith(".github")) return ["M11"];
  if (path === "public" || path === "supabase/functions" || path === "supabase/config.toml") return ["M1"];
  return ["M1", "M10"];
}
// The rows quick-scan fills from passes that read the target in place, not from the mechanical scan.
const IN_PLACE_MODULES = new Set(["M4", "M5", "M7", "M8", "M9", "M10"]);
function unwalkableScope(files: readonly { path: string; reason: string }[]): string {
  const shown = files.slice(0, 5).map((file) => printedLocation(file.path)).join(", ") + (files.length > 5 ? `, and ${files.length - 5} more` : "");
  return ` Not read by this row: ${files.length} JS/TS file(s) too deeply nested for the in-process tree walks (${shown}); MECH-DEEP-NESTING-00 names each with its reason, and an absence of findings in them is not assessed.`;
}

export function buildHealthScorecard(input: ScorecardInput): HealthScorecard {
  const spec = (m: string) => DIMENSIONS.find((d) => d.module === m)!;
  const { kloc } = input;
  const sources = input.sources.filter((f) => !NON_PRODUCT.test(f.path));
  const testFiles = input.sources.filter((f) => NON_PRODUCT.test(f.path));
  const dimensions: HealthDimension[] = [];

  // M1 — graded on the severity curve, not the density curve. Security is the one dimension where a
  // single instance is decisive, which is the whole point of the correction's "security is the
  // OUTLIER" sentence: it stays graded, it just stops being the headline.
  const m1PopulationGap = input.m1SourcePopulation
    ? input.m1SourcePopulation.productJsTs.files === 0
      ? `The mechanical context admitted no JS/TS product source. ${input.m1SourcePopulation.provenance} Falsifier: ${input.m1SourcePopulation.falsifier}`
      : undefined
    : input.sourcePopulationGap;
  const m1AssessmentGap = input.m1AssessmentGap ?? m1PopulationGap
    ?? (input.m1.grade === undefined || input.m1.score === undefined ? "No M1 source assessment was supplied for this scorecard." : undefined);
  if (m1AssessmentGap) {
    dimensions.push({
      ...notAssessedRow(spec("M1"), m1AssessmentGap, input.mechanicalNotRun?.needs ?? SOURCE_POPULATION_NEXT_STEP),
      count: input.m1.gradedCount,
      measure: `${input.m1.gradedCount} independently assessed mechanical hygiene issue(s); no product-source hygiene grade assigned`,
      scope: `Independently assessed mechanical findings remain visible. No hygiene grade was assigned because ${input.mechanicalNotRun ? "the mechanical scan did not run on this target" : "no JS/TS product source was available for examination"}.`,
      ...(input.m1.findings ? { evidence: rollupExamples(input.m1.findings) } : {}),
    });
  } else {
    // A row the producer declared twice (one per instance) is one row here, as the report's own derivation counts it.
    const m1Rows = [...new Map((input.m1.coverageRows ?? []).filter(isDisclosureRow).map((f) => [`${f.id}\u0000${f.title}`, f] as const)).values()];
    const m1Parts = coverageParts(m1Rows, locationTitleImpact);
    dimensions.push({
      ...spec("M1"),
      status: "graded",
      grade: input.m1.grade,
      score: input.m1.score,
      count: input.m1.gradedCount,
      measure: `${input.m1.gradedCount} mechanically-detected hygiene issue(s)`,
      scope:
        "Mechanically-verifiable hygiene only — dependency, secret and dangerous-config classes. " +
        "Tenant isolation and authorization are NOT graded from source; they ride as indicators below " +
        `(${input.m1.indicatorCount}) and are confirmed or cleared only by the deep scan. Severity-weighted, not density: one Critical is an F.`,
      ...(input.m1.findings ? { evidence: rollupExamples(input.m1.findings) } : {}),
      ...coverageFields(m1Parts),
      ...partialFields(m1Parts.core),
    });
  }

  dimensions.push(
    notAssessedRow(
      spec("M2"),
      "The live authorization pen test needs a running database and two seeded tenants; the free scan is source-only and starts no stack.",
      "connected / dynamic tier",
    ),
  );

  dimensions.push(
    notAssessedRow(
      spec("M3"),
      "Hotspot ranking needs the target's git history, and web vitals need a built, served app; the free scan reads a source tree only.",
      "connected tier (git history) + dynamic tier (vitals)",
    ),
  );

  // M4 — the operator's first-named source-gradable dimension.
  // GitLab#3200 (operator ruling 2026-12-20): the duplication engine reads many languages, so the JS/TS count does not decide
  // this row. It grades when the engine compared code in a language it reads, and reads not assessed when it compared none.
  const comparedNoCode = input.duplication !== undefined
    && (input.duplication.totalLines === 0 || (input.duplicationComparedFormats !== undefined && !comparedProgrammingLanguage(input.duplicationComparedFormats)));
  if (input.duplication && comparedNoCode) {
    const listed = Object.entries(input.duplicationComparedFormats ?? {}).filter(([, count]) => count > 0).map(([format, count]) => `${format} (${count} file${count === 1 ? "" : "s"})`).join(", ");
    // A clone the engine found in those files is still a finding of this module: it stays on the row as examples, so the
    // not-assessed status never drops what the scan produced (GitLab#3200; the paid M4-99 row lists them the same way).
    const clones = input.duplicationFindings ?? [];
    const cloneSentence = clones.length > 0
      ? `The ${clones.length} duplicate block${clones.length === 1 ? "" : "s"} it found in those files ${clones.length === 1 ? "is" : "are"} listed below; ${clones.length === 1 ? "it is" : "they are"} not a measure of the duplication of code.`
      : "";
    const row = notAssessedRow(
      spec("M4"),
      `The duplication engine compared no code in a programming language: ${listed ? `it compared only ${listed}, which are manifest, lockfile, configuration, data, markup, template, style or prose formats, so no duplication of code was measured` : "it compared no file"}. ${cloneSentence} ${input.sourcePopulationGap ?? ""}`.replace(/\s+/g, " ").trim(),
      SOURCE_POPULATION_NEXT_STEP,
    );
    // The engine ran on this tree, so the row does not say "Not attempted by the free scan".
    const ran = { ...row, scope: "The duplication engine ran on this tree and compared no code, so no duplication grade is given. Absence of a result here is not evidence of absence of a problem." };
    dimensions.push(clones.length > 0 ? { ...ran, evidence: rollupExamples(clones) } : ran);
  } else if (input.duplication) {
    const score = duplicationScore(input.duplication.percentage);
    const settingsNote = jscpdSettingsNotAppliedSentence(input.duplicationSettingsNotApplied ?? []);
    dimensions.push({
      ...spec("M4"),
      status: "graded",
      grade: gradeOf(score),
      score,
      count: input.duplication.duplicatedLines,
      measure: `${input.duplication.percentage}% duplicated (${input.duplication.duplicatedLines.toLocaleString("en-US")} of ${input.duplication.totalLines.toLocaleString("en-US")} comparable lines)`,
      scope: `Copy-paste clones across your source, excluding generated/vendored paths. A factual measurement — no exploitability judgment is involved. Banding: ${DUPLICATION_BAND_TEXT}.${settingsNote ? ` ${settingsNote}` : ""}`,
      ...(input.duplicationFindings ? { evidence: rollupExamples(input.duplicationFindings) } : {}),
    });
  } else {
    dimensions.push(
      notAssessedRow(
        spec("M4"),
        input.duplicationGap ?? input.sourcePopulationGap ?? "The duplication pass was not run for this scan.",
        "re-run once the duplication engine is available",
      ),
    );
  }

  if (input.sourcePopulationGap && !input.m5SourceAssessment) {
    dimensions.push(notAssessedRow(spec("M5"), input.sourcePopulationGap, SOURCE_POPULATION_NEXT_STEP));
  } else {
    const assessment = input.m5SourceAssessment;
    const gradedFindings = assessment?.findings ?? detectSlopFindings(sources);
    const reviewFindings = assessment?.reviewFindings ?? [];
    const reviewDefects = reviewFindings.filter((finding) => !isDisclosureRow(finding));
    const parts = coverageParts(reviewFindings.filter(isDisclosureRow), locationTitleImpact);
    const scope = assessment?.scope
      ?? "Unused/unreachable code and machine-authored slop, from your source. A count, not a judgment call — no verification needed.";
    const reviewScope = " Lower-confidence findings are listed as evidence. They do not count toward the grade until the deep scan confirms them.";
    if (assessment?.examinedFiles === 0) {
      // GitLab #3496: a check that reads other files can also leave part of them unread, and this row says so as the others do.
      const row: HealthDimension = {
        ...notAssessedRow(spec("M5"), [scope, ...parts.reasons].join("\n"), ["add source files that the dead-code checks can read", ...parts.needs].join("\n")),
        // "Not attempted" would contradict a coverage row from a check that did run.
        ...(parts.count || parts.notes.length ? { scope: "This scan found no source files that its dead-code checks can read, so dead code is not assessed here and gets no grade." } : {}),
        ...(parts.count ? { notAssessedRows: parts.count } : {}),
        ...(parts.notes.length ? { coverageNotes: parts.notes } : {}),
      };
      // GitLab #2637: a check that reads other files (unused CSS) still reports here. M5 stays not assessed, and the row
      // carries what was found, which the free report no longer counts anywhere else (selectScorecardM5Rows).
      dimensions.push(reviewDefects.length === 0 ? row : {
        ...row,
        count: reviewDefects.length,
        measure: `${reviewDefects.length} lower-confidence finding(s), listed below and not graded`,
        scope: "This scan found no source files that its dead-code checks can read, so dead code is not assessed here and gets no grade. One check that reads other files, the unused-CSS check on your stylesheets, did run; what it found is listed below as lower-confidence findings for the deep scan to confirm.",
        evidence: rollupExamples(reviewDefects),
      });
    } else if (assessment?.gradedFiles === 0) {
      dimensions.push({
        ...spec("M5"),
        status: "indicator-only",
        count: reviewDefects.length,
        measure: `${reviewDefects.length} lower-confidence finding(s); no grade, because there is no JavaScript or TypeScript source to grade`,
        scope: scope + reviewScope,
        reason: [
          "This scan found no JavaScript or TypeScript source, so dead code gets no grade here. The dead-code checks may still report lower-confidence findings.",
          ...parts.reasons,
        ].join("\n"),
        needs: [
          "have the deep scan check any lower-confidence findings; add JavaScript or TypeScript source to get a grade",
          ...parts.needs,
        ].join("\n"),
        evidence: rollupExamples(reviewDefects),
        ...(parts.count ? { notAssessedRows: parts.count } : {}),
        ...(parts.notes.length ? { coverageNotes: parts.notes } : {}),
      });
    } else {
      const row = gradedDensityRow(spec("M5"), gradedFindings, assessment?.kloc ?? kloc, scope + reviewScope);
      row.count = gradedFindings.length + reviewDefects.length;
      row.measure += `; ${reviewDefects.length} lower-confidence finding(s), listed below and not graded`;
      row.evidence = rollupExamples([...gradedFindings, ...reviewDefects]);
      if (parts.count) {
        row.notAssessedRows = (row.notAssessedRows ?? 0) + parts.count;
        row.reason = [row.reason, ...parts.reasons].filter(Boolean).join("\n");
        row.needs = [row.needs, ...parts.needs].filter(Boolean).join("\n");
      }
      if (parts.core.length) Object.assign(row, partialFields([...(row.partialReasons ?? []), ...parts.core]));
      if (parts.notes.length) row.coverageNotes = [...(row.coverageNotes ?? []), ...parts.notes];
      dimensions.push(row);
    }
  }

  // M6 — indicator-only by the correction's own framing: a hand-rolled shape may be a deliberate
  // choice, so it is surfaced and never composed into the grade.
  dimensions.push(input.mechanicalNotRun
    ? notAssessedRow(spec("M6"), input.mechanicalNotRun.m6Reason, input.mechanicalNotRun.needs)
    : input.sourcePopulationGap && input.handrolledTotal === 0
    ? notAssessedRow(spec("M6"), input.sourcePopulationGap, SOURCE_POPULATION_NEXT_STEP)
    : {
        ...spec("M6"),
        status: "indicator-only",
        count: input.handrolledTotal,
        measure: `${input.handrolledTotal} occurrence(s) across ${input.handrolledClasses} recognised shape(s)`,
        scope:
          "Recognisable hand-rolled shapes in your source. NOT composed into the health grade and no " +
          "defect is asserted — each may be a deliberate choice. The deep scan triages every one.",
      });

  // M7 is graded only when it has its OWN input: product source the perf detectors actually read.
  // The pricing `kloc` counts authored tests, so a tests-only target was graded "A" on code M7 never
  // examined (#1372).
  const m7Sources = sources.filter((source) => SOURCE_FILE.test(source.path) && !CONFIG_FILE.test(basename(source.path)));
  dimensions.push(input.sourcePopulationGap
    ? notAssessedRow(spec("M7"), input.sourcePopulationGap, SOURCE_POPULATION_NEXT_STEP)
    : m7Sources.length === 0
      ? notAssessedRow(
        spec("M7"),
        `M7 examined 0 product source files: ${testFiles.length} test/spec file(s) were found, but test files are excluded from M7's product-source input, so the pricing line count is not evidence M7 ran. ` +
          "Provenance: MEASURED from this scan's own source split. Falsifier: add one authored, non-test JS/TS source file and rerun; M7 must then be graded on that file's lines.",
        SOURCE_POPULATION_NEXT_STEP,
      )
      : gradedDensityRow(
        spec("M7"),
        detectPerfCodeFindings(sources, input.framework),
        kloc,
        "Performance anti-patterns visible in source (N+1 awaits, blocking sync I/O, render-loop allocations). Bundle weight and live vitals are separate tiers and are not in this number.",
      ));

  // M8 — the correction's own third bullet: "needs the target's tests to run — BUT 'NO TESTS' IS
  // ITSELF A GRADABLE FINDING". So the absence of tests is graded (it is a fact about the source,
  // decidable with no execution), while their PRESENCE is only an indicator: that files exist says
  // nothing about whether they pass or assert anything, and claiming otherwise from source is the
  // over-reach this tier exists to avoid. Mutation-scored quality stays a connected-tier claim.
  if (input.sourcePopulationGap) {
    dimensions.push(notAssessedRow(spec("M8"), input.sourcePopulationGap, SOURCE_POPULATION_NEXT_STEP));
  } else if (testFiles.length === 0) {
    dimensions.push({
      ...spec("M8"),
      status: "graded",
      grade: gradeOf(0),
      score: 0,
      count: 0,
      measure: `no test or spec files found across ${sources.length} source file(s)${input.testRunnerDeclared ? " — despite a test script being declared in package.json" : ""}`,
      scope:
        "Whether your codebase has automated tests at all. This is graded because it needs no " +
        "execution to establish" +
        (input.testRunnerDeclared
          ? " — and a declared test script with no test files behind it is the loudest form of it. "
          : ". ") +
        "How GOOD the tests are (do they assert anything, do they kill mutants) is measured by the deep scan, which runs your suite.",
    });
  } else {
    dimensions.push({
      ...spec("M8"),
      status: "indicator-only",
      count: testFiles.length,
      measure: `${testFiles.length} test/spec file(s) alongside ${sources.length} source file(s)`,
      scope:
        "Your codebase HAS automated tests — that is all this tier establishes, and it is why no " +
        "letter is assigned. It is not a statement that they pass, that they cover anything, or " +
        "that they assert anything: the deep scan runs your suite and mutation-scores it.",
    });
  }

  const m9Findings = detectAppRouterFindings(sources, input.framework, input.nonNextWorkspaces ?? [], input.orm);
  const m9Sources = sources.filter((source) => SOURCE_FILE.test(source.path) && !CONFIG_FILE.test(basename(source.path)));
  dimensions.push(input.sourcePopulationGap
    ? sourcePopulationGapM9Row(spec("M9"), m9Findings, input.sourcePopulationGap)
    : whollyUnassessedM9Row(spec("M9"), m9Findings, m9Sources) ??
      (m9Sources.length === 0 && m9Findings.every(isDisclosureRow) ? { ...notAssessedRow(
        spec("M9"),
        "No product source files were available for M9 examination in this scan." +
          (input.nonNextWorkspaces?.length ? ` Workspace configurations: ${input.nonNextWorkspaces.map((w) => `${printedLocation(w.rel)} (${FRAMEWORK_LABELS[w.framework]})`).join(", ")}.` : ""),
        "Supply product source in a supported format or review the framework boundary and rendering behavior directly.",
      ), count: 0 } : undefined) ??
      gradedDensityRow(
        spec("M9"),
        m9Findings,
        kloc,
        "Framework-boundary correctness — server/client boundary, caching and route-segment configuration read straight from your source.",
      ));

  // M10 — a RISK BAND, not a letter and not a bare indicator (operator ruling 2026-07-28 on #1305).
  // A letter would read as a protection verdict only the connected tier can support; a bare
  // indicator conveys no magnitude and under-delivers against the 2026-07-12 correction. The band
  // states how much sensitive data exists and how sensitive it is — exposure surface — and every
  // input to it is something the SOURCE can see. It is never composed into the letter grade.
  if (input.pii) {
    const { band, derivation } = riskBandOf(input.pii);
    dimensions.push({
      ...spec("M10"),
      status: "risk-band",
      band,
      count: input.pii.tables,
      measure: `${input.pii.tables} table(s) holding ${input.pii.columns} classified PII/PHI/PCI column(s)`,
      bandDerivation: derivation,
      bandCaveat:
        "What this band does NOT mean: it is NOT a statement that your data has been exposed, " +
        "breached, or accessed. It is NOT a verdict on your access controls — a `Critical` band on a " +
        "properly-locked-down database is normal and expected, and a `Low` band does NOT mean your " +
        "data is protected. It measures ONE thing: how much sensitive data your schema holds and how " +
        "sensitive it is. Whether each column is actually protected is a live-database question the " +
        "deep scan answers.",
      scope:
        "Which of your tables hold sensitive data, and how sensitive, classified from your " +
        "migrations. Rated Low/Medium/High/Critical for EXPOSURE SURFACE, deliberately not A–F: a " +
        "letter would imply a protection verdict this tier does not measure, so this band is reported " +
        "beside the graded dimensions and never averaged into them.",
      ...(input.pii.tableBands ? { evidence: piiEvidence(input.pii.tableBands) } : {}),
    });
  } else {
    dimensions.push(
      notAssessedRow(
        spec("M10"),
        input.piiGap ?? "No schema (SQL migrations or a Prisma schema) was found to classify, so no data inventory could be built.",
        "connected tier (reads the live schema directly)",
      ),
    );
  }

  // M11 — indicator-only in this version: its rows are reported in full and stay outside the grade, with the reason on
  // the row (GitLab #3499; the grading rule is separate work). No workflow file, or no receipt, is a stated row.
  // The pass's coverage rows (a workflow found and not read) are not findings: counted out, and stated on the row.
  const pipelineDefects = input.pipeline?.findings.filter((f) => !isDisclosureRow(f)) ?? [];
  const pipelineCoverage = coverageParts(input.pipeline?.findings.filter(isDisclosureRow) ?? [], locationTitleImpact);
  if (!input.pipeline) {
    dimensions.push(notAssessedRow(
      spec("M11"),
      input.mechanicalNotRun
        ? "The workflow files are read inside the mechanical scan, which did not run on this target."
        : "The scan carried no receipt of the workflow files it read, so no delivery-pipeline result is stated.",
      input.mechanicalNotRun?.needs ?? "rerun the scan; its report then counts the workflow files read",
    ));
  } else if (input.pipeline.workflowFiles === 0) {
    dimensions.push({
      ...notAssessedRow(spec("M11"), PIPELINE_NO_WORKFLOWS, "a GitHub Actions workflow file under .github/workflows; pipeline definitions of other systems are not read"),
      scope: "No workflow file was found to read. Absence of a result here is not evidence that the delivery pipeline is safe.",
      ...coverageFields(pipelineCoverage),
      ...(pipelineCoverage.count ? { reason: [PIPELINE_NO_WORKFLOWS, ...pipelineCoverage.reasons].join("\n") } : {}),
    });
  } else {
    const { semgrepGap } = input.pipeline;
    dimensions.push({
      ...spec("M11"),
      status: "indicator-only",
      count: pipelineDefects.length,
      measure: `${pipelineDefects.length} finding(s) across ${input.pipeline.workflowFiles} GitHub Actions workflow file(s) read${semgrepGap ? ", not every one by every check" : ""}`,
      scope: `${PIPELINE_SCOPE} ${PIPELINE_UNGRADED_REASON}`,
      ...coverageFields(pipelineCoverage),
      reason: [[semgrepGap, PIPELINE_SETTINGS_NOT_READ].filter(Boolean).join(" "), ...pipelineCoverage.reasons].join("\n"),
      needs: [`${semgrepGap ? "a rerun in which Semgrep's workflow rules complete on every workflow file, and " : ""}a read-only check of the repository's GitHub settings`, ...pipelineCoverage.needs].join("\n"),
      ...partialFields([...(semgrepGap ? [semgrepGap] : []), ...pipelineCoverage.core]),
      evidence: rollupExamples(pipelineDefects),
    });
  }

  const notRun = input.mechanicalNotRun;
  if (notRun?.inPlace) {
    for (const [index, dimension] of dimensions.entries()) {
      if (IN_PLACE_MODULES.has(dimension.module)) dimensions[index] = notAssessedRow(spec(dimension.module), notRun.inPlace, notRun.needs);
    }
  }
  if (input.unwalkableSources && input.unwalkableSources.length > 0) {
    const note = unwalkableScope(input.unwalkableSources);
    for (const dimension of dimensions) if (UNWALKABLE_ROW_MODULES.has(dimension.module)) dimension.scope += note;
  }
  // GitLab #2218: no module read a path the operating system refused, so every row that assessed something says so;
  // before, a free scan graded the rest of the tree and the report never named the file it skipped.
  const unread = input.unreadablePaths ?? [];
  const countedUnread = input.countedUnreadable ?? [];
  if (unread.length > 0 || countedUnread.length > 0) {
    const shown = unread.slice(0, 5).map(printedPath).join(", ") + (unread.length > 5 ? `, and ${unread.length - 5} more` : "");
    const counted = countedUnread.map((words) => `, and ${words}`).join("");
    const note = unread.length > 0
      ? ` Not read by this row: ${unread.length} path(s) the audit could not read (${shown})${counted}; M1-UNREAD-00 names each path, and an absence of findings in them is not assessed.`
      : ` Not read by this row: names the audit could not read and does not list, ${countedUnread.join(", and ")}; M1-UNREAD-00 says why, and an absence of findings in them is not assessed.`;
    for (const dimension of dimensions) if (dimension.status !== "not-assessed") dimension.scope += note;
  }
  // GitLab #2254: the same for a path the scan never followed or opened, and one it declined at admission; before, only
  // M4's not-graded reason named a link out of the target, and M5, M7 and M9 graded with no word that it was left out.
  const withheld: Array<[readonly string[] | undefined, (count: number, shown: string) => string]> = [
    [input.unfollowedPaths, (count, shown) => ` Not read by this row: ${count} path(s) the audit did not follow or open, a link the scan did not follow, or a file that is not a regular file (${shown}); M1-ALIAS-00 names each, and an absence of findings in them is not assessed.`],
    [input.unadmittedPaths, (count, shown) => ` The audit's file inventory declined ${count} file(s) whose path is outside the target-relative identity contract (${shown}); M1-PATH-00 names each, and the mechanical scan's absence of findings in them is not assessed.`],
  ];
  for (const [paths, sentence] of withheld) {
    if (!paths || paths.length === 0) continue;
    const shown = paths.slice(0, 5).map(printedPath).join(", ") + (paths.length > 5 ? `, and ${paths.length - 5} more` : "");
    for (const dimension of dimensions) if (dimension.status !== "not-assessed") dimension.scope += sentence(paths.length, shown);
  }

  // GitLab #4142: on the rows each location feeds, and on the reason of one that assessed nothing, so that row never reads
  // as "no such folder". M10's own not-assessed reason already names them (classifySchema).
  for (const dimension of dimensions) {
    const paths = (input.wrongKindPaths ?? []).filter((path) => wrongKindModules(path).includes(dimension.module));
    if (paths.length === 0 || (dimension.module === "M10" && dimension.status === "not-assessed")) continue;
    const note = ` Not read by this row: ${paths.join(", ")} ${paths.length === 1 ? "is not the kind of entry" : "are not the kind of entry"} the audit reads there (M1-KIND-00 names ${paths.length === 1 ? "it" : "them"}), so an absence of findings from ${paths.length === 1 ? "it" : "them"} is not assessed.`;
    if (dimension.status === "not-assessed") dimension.reason = `${dimension.reason ?? ""}${note}`;
    else dimension.scope += note;
  }

  const graded = dimensions.filter((d) => d.status === "graded");
  // Equal weight, graded dimensions only. CLAUDE.md: all ten modules carry equal weight — none is
  // the lead. Averaging in a dimension nobody ran would turn a coverage gap into a score, which is
  // the exact inversion #1305 exists to stop.
  const score = graded.length === 0 ? undefined : Math.round(graded.reduce((sum, d) => sum + (d.score ?? 0), 0) / graded.length);
  const unassessed = dimensions.filter((d) => d.status === "not-assessed").map((d) => d.module);
  // A partial dimension keeps its letter and its score in the mean (no score is invented for what was not read), but the overall
  // line is qualified so a reader never takes the mean for a full read of every graded dimension (operator ruling 2026-12-20).
  const partialModules = graded.filter((d) => d.partial).map((d) => d.module);

  const banded = dimensions.filter((d) => d.status === "risk-band");
  // The risk band is named on its own: folding it into "indicators" would hide that M10 carries a
  // real Low/Medium/High/Critical rating, which is the whole point of the 2026-07-28 ruling.
  const bandClause = banded.length
    ? ` ${banded.map((d) => `${d.module} carries a ${d.band} data-exposure rating, reported beside the letter grades rather than averaged into them`).join("; ")}.`
    : "";
  const notGraded = dimensions.filter((d) => d.status === "indicator-only").map((d) => d.module);
  const scopeSentence =
    unassessed.length === 0
      ? `All ${dimensions.length} modules were assessed by this scan${notGraded.length ? ` (${notGraded.join(", ")} as indicators only)` : ""}.${bandClause}`
      : `${unassessed.length} of the ${dimensions.length} audit modules were NOT run by this free scan (${unassessed.join(", ")})` +
        (notGraded.length ? `, and ${notGraded.length} more (${notGraded.join(", ")}) produced indicators that are deliberately not graded` : "") +
        `. Absence of a result for those is NOT evidence that they are clean — each row below says what it would take to answer it.${bandClause}`;

  // GitLab #4065: a row's title or sentence can name a path its location or the source list holds. GitLab#4155: or a name
  // only the tree holds, such as an imported data file's folder.
  const read = [...input.sources.map((source) => ({ location: source.path })), ...(input.m1.findings ?? []), ...(input.m1.coverageRows ?? []), ...(input.duplicationFindings ?? []), ...(input.pipeline?.findings ?? [])];
  return printedNames(read, input.maskedNames)({
    dimensions,
    ...(score === undefined ? {} : { grade: gradeOf(score), score }),
    gradedModules: graded.map((d) => d.module),
    partialModules,
    unassessedModules: unassessed,
    composition:
      graded.length === 0
        ? "No dimension could be graded by this scan, so there is no health grade — see the rows below."
        : `Equal-weight mean of the ${graded.length} graded dimension(s): ${graded.map((d) => `${d.module} ${d.score}`).join(", ")}. ` +
          `Indicator-only and not-assessed dimensions are deliberately excluded rather than scored as clean.` +
          (partialModules.length ? ` ${partialModules.join(", ")} ${partialModules.length === 1 ? "is" : "are"} partial: a core step did not run or did not reach part of its population, so that score covers only what was read.` : ""),
    scopeSentence,
  });
}

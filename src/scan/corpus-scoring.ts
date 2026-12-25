// Scoring for the external-repo corpus: a real scan of a pinned target against its recorded
// baseline rows. Policy only: the rows arrive as arguments (corpus-records.ts), and
// corpus-policy-ownership.test.ts fails on a target slug, repo or pin written into this file.

import type { Finding } from "../findings.js";
import { countedFor, moduleMatches, SCHEDULED_ONLY_MODULES } from "./corpus-module-classification.js";
import { isMutationBaseline, isNotRun, type ExternalTarget, type ModuleBaseline, type MutationBaseline } from "./corpus-records.js";

// #319: the ONE way a mutation score is written into the manifest's drift output — score always
// carried with the covered scope that makes it honest, never a bare percentage. scoreMutationBaseline
// routes every pass/fail line through this so "20%" never appears without "over lib/server-common.ts".
function formatMutationClaim(b: MutationBaseline, numbers?: { mutationScore: number; killed: number; valid: number }): string {
  const n = numbers ?? b;
  const scope = b.coveredScope.length === 1
    ? b.coveredScope[0]
    : `${b.coveredScope.length} files (${b.coveredScope.join(", ")})`;
  // #432: a nonzero tolerance means this baseline is a measured band, not a point value — say so
  // wherever the claim is printed, so a reader doesn't read "20% (7/35 killed)" as more precise
  // than it is.
  const band = b.tolerance ? ` (±${b.tolerance} killed, measured flaky — see note)` : "";
  return `${n.mutationScore}% (${n.killed}/${n.valid} killed)${band} over ${scope} — a scoped subset, NOT a whole-repo coverage claim`;
}

interface DriftRow {
  slug: string;
  module: string;
  expected: number;
  actual: number;
  drift: number;
  pass: boolean;
  detail: string;
  // #322: the tree this module's number describes — "whole-repo" unless the target declares a
  // per-module scan root. Recorded on every row of a target whose modules disagree on scope, so
  // two numbers over different trees can never sit side by side looking comparable.
  scope: string;
}

// #300: scores a REAL Stryker run against a target's recorded MutationBaseline. Exact equality on
// killed/valid is the DEFAULT (tolerance 0): the target tree is pinned, so a change in the count
// should mean something moved, and comparing counts (not just the rounded score) means a change
// in the killed count or in the mutant population (denominator) fails even when the rounded
// percentage is unchanged (7/35 vs 4/20 are both 20%).
//
// CONTRACT (#1271): this gate is AGGREGATE-ONLY. The baseline stores score/killed/valid, never a
// mutant identity or per-mutant status, so a run that kills a different mutant while keeping the
// same killed and valid counts is indistinguishable from the baseline and PASSES. Which mutants
// survive is UNMEASURED by this gate; the comparison has no field for that exchange, and no test
// here pretends otherwise. Identity preservation would be a schema change to MutationBaseline,
// the corpus producer and corpus-drift, and is not promised.
//
// #432 corrected this comment's original claim that "the mutators are deterministic, so the same
// suite against the same code kills the same mutants" — that is false in general. boxyhq's suite
// includes a test that calls Math.random() itself (unseeded, in the TARGET's own spec, not in
// Stryker), so which of two adjacent mutants gets killed depends on whether that call happens to
// land even or odd — measured 2026-07-16 (issue #432) as a genuine ~50/50 split of 7/35 vs 8/35
// killed across 4 runs, never anything outside that pair. `tolerance` exists for exactly this:
// earned per-target by measuring instability across multiple runs, not applied defensively.
//
// A drift outside the tolerance band is EITHER the target's suite/config changing under us
// (rebaseline with the measured note) OR our wrapper mis-reading Stryker's report (a scanner bug).
// As everywhere else in corpus scoring, the scorer refuses to guess which — it just refuses to be quiet.
export function scoreMutationBaseline(
  slug: string,
  baseline: MutationBaseline,
  actual: { mutationScore: number; killed: number; valid: number },
): DriftRow {
  const pass = Math.abs(actual.killed - baseline.killed) <= (baseline.tolerance ?? 0) && actual.valid === baseline.valid;
  const identical = actual.mutationScore === baseline.mutationScore && actual.killed === baseline.killed && actual.valid === baseline.valid;
  return {
    slug,
    module: "M8",
    expected: baseline.killed,
    actual: actual.killed,
    drift: actual.killed - baseline.killed,
    pass,
    scope: "whole-repo", // the mutate-glob subset is already stated in the claim itself (#319)
    // #319: even the drift line states the covered scope — the score never appears bare, so a
    // reader of the scorecard sees "20% over lib/server-common.ts", not a repo-level "20%".
    // #1419: a PASSING row used to print the BASELINE's percentage, never the one this run measured.
    // inbox-zero measured 75.2% in CI and the scorecard read `matches baseline: 76%` — a number
    // nobody measured, printed by a scorecard whose entire subject is measurements, which is what
    // #319 forbids one field over. The pass/fail arithmetic was and is sound: it keys on `killed`,
    // and the percentage moves independently because Stryker counts a TIMEOUT as detected but not as
    // killed. So the two numbers legitimately differ on a pass, and the row now says both and which
    // is which rather than silently substituting one for the other.
    detail: pass
      ? identical
        ? `matches baseline exactly: ${formatMutationClaim(baseline, actual)}`
        : `MEASURED ${formatMutationClaim(baseline, actual)} — within the baseline's band; RECORDED baseline is ${baseline.mutationScore}% (${baseline.killed}/${baseline.valid} killed)`
      : `DRIFT: expected ${formatMutationClaim(baseline)}, got ${actual.killed}/${actual.valid} (${actual.mutationScore}%) — the target's suite moved (rebaseline) or the wrapper mis-read the report (fix the scanner)`,
  };
}

// #321: the coverage guard fails loud on SILENCE (a module omitted with no reason) but is trusting
// of stated REASONS — and a not-run reason is a claim about the world that decays. saas-lite's
// M5-knip is blocked by an upstream eslint-patch bug that may resolve on a dependency bump; boxyhq's
// M10 was recorded not-run for "Prisma unparseable" long after #299 made it parseable, and only got
// caught because someone happened to work the parser. Nothing re-tested these.
//
// This closes that blind spot cheaply: the drift run ALREADY re-attempts every source-tier module
// on each pass (quality-scan runs knip whether or not the manifest thinks it can). So a module
// recorded not-run that nonetheless PRODUCES real findings this run is a reason that has outlived
// its truth — the run now says so, loudly, as a failing row. The scheduled job installs each
// target's deps first (corpus-drift.yml --install), so saas-lite's knip is re-tested exactly when
// its dependency tree moves, which is #321's specific ask.
//
// "did not run" disclosures (knip's #223 M5-00, mutation-scan's #224 M8-00, jscpd's #505/#931 M4-99)
// are NOT evidence the module now runs — they are the tool reporting it still couldn't — so they
// don't count as output. (M4-00, by contrast, is a REAL small-clone disclosure counted in totals,
// not a did-not-run sentinel — it must not be listed here.)
const DID_NOT_RUN_SENTINELS = new Set(["M5-00", "M8-00", "M4-99"]);

export function revalidateNotRunReasons(target: ExternalTarget, findings: Finding[]): DriftRow[] {
  return Object.entries(target.modules).flatMap(([module, baseline]) => {
    if (!isNotRun(baseline)) return [];
    const produced = findings.filter((f) => moduleMatches(f.taxonomy, module) && !DID_NOT_RUN_SENTINELS.has(f.id));
    if (produced.length === 0) return []; // reason still holds — the module produced no real output this run
    return [{
      slug: target.slug,
      module,
      expected: 0,
      actual: produced.length,
      drift: produced.length,
      pass: false,
      scope: scanScopeOf(target, module),
      detail: `NOT-RUN REASON MAY BE STALE: ${module} is recorded not-run ("${baseline.reason.slice(0, 90)}…") but this run produced ${produced.length} real ${module} finding(s) — the reason has outlived its truth. Re-verify, then measure a baseline for this module (replacing the not-run reason) or correct the reason.`,
    }];
  });
}

// #322: the tree a module's number describes. Only a target with declared scanRoots ever differs
// from "whole-repo"; on such a target the scope is appended to every scored row's detail so the
// modules' disagreement about what tree they measured can never be silent.
function scanScopeOf(target: ExternalTarget, module: string): string {
  return (target.scanRoots as Partial<Record<string, string>> | undefined)?.[module] ?? "whole-repo";
}

/**
 * A check one target's module needs beyond its count, keyed by module. The caller supplies it
 * (external-corpus.ts holds the only one, for a count-neutral reclassification), so no target is
 * named here.
 */
type RowLevelChecks = Partial<Record<string, (findings: Finding[], baseline: ModuleBaseline) => { pass: boolean; detail: string }>>;

/** What a scheduled run hands the scorer beside the mechanical scan's findings: which detectors ran, over how many files. */
export interface ScheduledScan {
  detectors: readonly { detector: string; unitsExamined: number; status: string }[];
}

// GitLab #1769: most of these rows count 0, and a count alone would still match with the detector
// unregistered or its path filter broken. So the score also holds the execution record and the Info
// rows, which is where a pin the detector read nothing on says "not assessed".
function scheduledCheck(module: string, detector: string, findings: Finding[], baseline: ModuleBaseline, scan: ScheduledScan): { pass: boolean; detail: string } {
  const record = scan.detectors.find((entry) => entry.detector === detector);
  const coverageRows = findings.filter((f) => moduleMatches(f.taxonomy, module) && f.severity === "Info").length;
  const expectedRows = baseline.total - baseline.counted;
  const problems = [
    ...(record ? [] : [`${detector} left no execution record, so it did not run`]),
    ...(record?.status === "not-assessed" ? [`${detector} did not finish, so it judged no file`] : []),
    ...(record && record.unitsExamined !== baseline.unitsExamined ? [`${detector} read ${record.unitsExamined} file(s), expected ${baseline.unitsExamined}`] : []),
    ...(coverageRows === expectedRows ? [] : [`${coverageRows} coverage row(s), expected ${expectedRows}`]),
  ];
  if (problems.length > 0) return { pass: false, detail: `POPULATION DRIFT: ${problems.join("; ")}` };
  return { pass: true, detail: baseline.unitsExamined === 0 ? `${detector} read 0 files: not assessed on this target, and its coverage row says so` : `${detector} read ${baseline.unitsExamined} file(s)` };
}

// Scores a real scan of `target`'s pinned commit against its recorded baseline. Exact equality:
// these are deterministic AST/text passes over a frozen tree, so any movement is a real change in
// scanner behavior and should be looked at — either a precision fix (update the baseline in the
// same PR) or a regression (fix the scanner). A tolerance band would just hide small drifts.
// Modules recorded as not-run are skipped, never scored 0 — a 0 would read as "clean".
// With `scheduled`, exactly the SCHEDULED_ONLY_MODULES are scored; without it, every other module is.
export function scoreCountedBaselines(target: ExternalTarget, findings: Finding[], rowLevelChecks: RowLevelChecks = {}, scheduled?: ScheduledScan): DriftRow[] {
  const hasRoots = Object.keys(target.scanRoots ?? {}).length > 0;
  return Object.entries(target.modules).flatMap(([module, baseline]) => {
    if (isNotRun(baseline)) return [];
    // #300: an M8 MutationBaseline is a percentage, not a finding count — scoreMutationBaseline
    // scores it from the Stryker report. Counting findings here would score it 0 and read as
    // "no M8 problems" on a target whose suite was never mutated.
    if (isMutationBaseline(baseline)) return [];
    const detector = SCHEDULED_ONLY_MODULES[module];
    if ((detector !== undefined) !== (scheduled !== undefined)) return [];
    const actual = countedFor(findings, module);
    const drift = actual - baseline.counted;
    const scope = scanScopeOf(target, module);
    const scopeNote = hasRoots ? ` [scanned scope: ${scope}]` : "";
    const semantic = detector !== undefined && scheduled ? scheduledCheck(module, detector, findings, baseline, scheduled) : rowLevelChecks[module]?.(findings, baseline);
    return [{
      slug: target.slug,
      module,
      expected: baseline.counted,
      actual,
      drift,
      pass: drift === 0 && (semantic?.pass ?? true),
      scope,
      detail: (drift === 0
        ? `matches baseline (${baseline.counted} counted)`
        : `DRIFT ${drift > 0 ? "+" : ""}${drift}: expected ${baseline.counted} counted, got ${actual} — a precision fix (update the baseline) or a regression (fix the scanner)`) + scopeNote
        + (semantic ? `; ${semantic.detail}` : ""),
    }];
  });
}

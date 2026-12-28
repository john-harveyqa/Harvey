// The free-tier calibration invariant for the external-repo corpus: a real quick-scan report scored
// against one target's expectation. Policy only: the expectation arrives as an argument (it is the
// `freeTier` object of the target's corpus-baselines/<slug>.json), and
// corpus-policy-ownership.test.ts fails on a target slug, repo or pin written into this file.

import type { QuickScanReport } from "../quick-scan.js";
import type { FreeTierExpectation } from "./corpus-records.js";
import { DOC_CONTEXT_CREDENTIAL_TAXONOMY } from "./secrets.js";

interface FreeTierRow {
  slug: string;
  check: string;
  pass: boolean;
  detail: string;
}

// #1473: the two channels a free scan can be loud on, measured separately so a row can say WHICH
// one carried the promise instead of implying both.
//
// The graded channel is loud on a Critical/High in the GRADED set, or on an F. Both, not just the
// grade: the grade is an arithmetic summary and a future re-weighting could move it off F while the
// same Criticals are still printed — the finding is the substance, the letter is the presentation.
//
// Deliberately NOT part of loudness: `report.informational` (#213 — seen, reported, non-grading by
// design) and the M6 handrolled rollup (#267). A target whose only signal is an informational note
// HAS stayed quiet in the sense this invariant means.
//
// Open product question, recorded rather than decided here (#1473): should a CONFIRMED
// object-level-authz finding ALSO appear in the indicator section? #220 frames indicators as
// UNCONFIRMED signals pointing at the deep scan, which argues no — a Confirmed row belongs in the
// graded set, which is where it is. Left as-is, and the invariant now measures the promise rather
// than the section, so the answer no longer changes whether a known-bad repo can be gated.
function measureLoudness(report: QuickScanReport): { graded: boolean; indicator: boolean; either: boolean; gradedHigh: number } {
  const gradedHigh = report.findings.filter((f) => f.severity === "Critical" || f.severity === "High").length;
  const graded = gradedHigh > 0 || report.grade === "F";
  const indicator = report.indicators.some((i) => i.severity !== "Info");
  return { graded, indicator, either: graded || indicator, gradedHigh };
}

// Scores a REAL free-tier quick-scan of `slug`'s pinned commit against #227's invariant.
export function scoreFreeTierExpectation(expectation: FreeTierExpectation, report: QuickScanReport): FreeTierRow[] {
  const loud = report.indicators.filter((i) => i.severity !== "Info");
  const rows: FreeTierRow[] = [];

  if (expectation.mustNotScoreF) {
    rows.push({
      slug: expectation.slug,
      check: "must not score F",
      pass: report.grade !== "F",
      detail: report.grade !== "F"
        ? `grade ${report.grade} (${report.score}/100)`
        : `CRIED WOLF: graded F (${report.score}/100) on a repo #227 calls sound — the free tier is failing decent repos`,
    });
  }

  // #1473: the channel-agnostic promise. Scored FIRST because it is the one the product actually
  // sells; the indicator row below is a claim about one section of the output.
  if (expectation.mustBeLoud) {
    const loudness = measureLoudness(report);
    const fired = loudness[expectation.mustBeLoud === "either" ? "either" : expectation.mustBeLoud];
    rows.push({
      slug: expectation.slug,
      check: `must be loud on a known-vulnerable repo (${expectation.mustBeLoud} channel)`,
      pass: fired,
      // Both channels are named either way — a pass that does not say which channel carried it is
      // how a row starts passing for a reason nobody checked.
      detail: `${fired ? "" : "STAYED QUIET: "}graded channel ${loudness.graded ? "LOUD" : "quiet"} (grade ${report.grade} ${report.score}/100, ${loudness.gradedHigh} Critical/High of ${report.total} graded), indicator channel ${loudness.indicator ? "LOUD" : "quiet"} (${loud.length} non-Info of ${report.indicators.length})${fired ? "" : ` — the "${expectation.mustBeLoud}" channel carried nothing on a repo the corpus records as known-vulnerable`}`,
    });
  }

  // #934: an unasserted indicator posture (tenancy NOT ASSESSED for this target) is an explicit
  // passing row, never a silently-absent check.
  // #1473: the row now distinguishes the two reasons the indicator channel is unasserted. A target
  // carrying `mustBeLoud` HAS an asserted posture — just on another channel — and saying "NOT
  // ASSESSED" about it would be the false statement that kept launch-mvp out of this gate.
  if (expectation.mustRaiseLoudIndicator === undefined) {
    rows.push({
      slug: expectation.slug,
      check: "indicator posture",
      pass: true,
      detail: expectation.mustBeLoud
        ? `indicator channel not asserted for this target — its loudness is asserted on the "${expectation.mustBeLoud}" channel above (#1473); ${loud.length} non-Info indicator(s) observed`
        : `not asserted — this target's tenancy posture is NOT ASSESSED (no M1 semantic/dynamic pass), so neither "must raise" nor "must not accuse" can honestly be scored; ${loud.length} non-Info indicator(s) observed`,
    });
  } else {
    const raised = loud.length > 0;
    rows.push({
      slug: expectation.slug,
      check: expectation.mustRaiseLoudIndicator ? "must raise a loud tenant-isolation indicator" : "must not accuse a sound repo of a tenancy hole",
      pass: raised === expectation.mustRaiseLoudIndicator,
      detail: raised === expectation.mustRaiseLoudIndicator
        ? `${loud.length} non-Info indicator(s)`
        : expectation.mustRaiseLoudIndicator
          ? `STAYED QUIET: 0 non-Info indicators on a known-vulnerable repo (${report.indicators.length} Info-only) — the deep-scan Critical has no free-tier signal`
          : `CRIED WOLF: ${loud.length} non-Info indicator(s) (${loud.map((i) => i.title).join("; ")}) on a repo #227 calls sound`,
    });
  }

  // #934: the doc-context credential invariant, two-sided (see FreeTierExpectation). Graded rows
  // must carry none; the informational section must still carry them — the pinned carbon tree HAS
  // placeholder creds in its docs/contrib/dev-compose surface, so zero reported means the detector
  // regressed, not that the repo cleaned up (the tree is frozen at the pin).
  if (expectation.mustNotGradeDocContextCreds) {
    const graded = report.findings.filter((f) => f.taxonomy === DOC_CONTEXT_CREDENTIAL_TAXONOMY);
    const reported = report.informational.filter((f) => f.taxonomy === DOC_CONTEXT_CREDENTIAL_TAXONOMY);
    const pass = graded.length === 0 && reported.length > 0;
    rows.push({
      slug: expectation.slug,
      check: "doc/example placeholder creds reported but never graded",
      pass,
      detail: pass
        ? `${reported.length} doc-context credential(s) in the informational section, 0 in the graded set`
        : graded.length > 0
          ? `CRIED WOLF: ${graded.length} doc-context credential(s) reached the graded set — #934's reclassification regressed`
          : "GONE DARK: 0 doc-context credentials reported on a pinned tree known to contain them — the detector (not the repo) changed; a lost finding is a recall regression, not a pass",
    });
  }

  return rows;
}

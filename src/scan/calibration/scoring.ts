// Scoring (GitLab #1120): one corpus entry against one Finding[] into a MatrixRow, and a whole
// corpus into a CoverageMatrix with its detection metrics. Pure over the entries it is handed — this
// module never imports the registry, so it scores exactly the corpus its caller named and nothing
// else, and a consumer scoring its own rows (M6, M9, knip, real-source recall) is scored by the same
// function as the gated answer key.

import { detectionMetrics, type DetectionMetrics } from "../detection-metrics.js";
import type { Finding, PrecisionTier, Severity } from "../../findings.js";
import type { CorpusEntry, LiveTier } from "./types.js";
import { isLiveTier } from "./constants.js";
import { relevantFindings } from "./matching.js";

function topTier(findings: Finding[]): PrecisionTier | undefined {
  if (findings.some((f) => f.precisionTier === "high")) return "high";
  if (findings.some((f) => f.precisionTier === "review")) return "review";
  return undefined;
}

// A mechanical finding reaching the corpus scorer MUST declare its precisionTier. An untiered
// finding scores as "no tier" in BOTH directions silently: a detector true-positive registers as
// an outright MISS, and a negative's untiered false-positive is indistinguishable from a clean
// clear (it never counts against precision). Detectors set an explicit conservative default, but
// a finding that still arrives untiered is a bug in whatever produced it — fail loud here rather
// than let it corrupt the numbers unseen (#327).
function assertTiered(entry: CorpusEntry, relevant: Finding[]): void {
  const untiered = relevant.filter((f) => f.precisionTier === undefined);
  if (untiered.length === 0) return;
  throw new Error(
    `Corpus entry ${entry.id} matched ${untiered.length} finding(s) with no precisionTier ` +
      `(${untiered.map((f) => `${f.id} @ ${f.location}`).join(", ")}). A mechanical finding reaching ` +
      `the calibration scorer must set precisionTier — an untiered finding silently mis-scores. ` +
      `Set it on the detector that produced it.`,
  );
}

export interface MatrixRow {
  id: string;
  kind: CorpusEntry["kind"];
  cls: string;
  expectedTier?: CorpusEntry["expectedTier"];
  // #1248: echoes the entry's soundness flag. Since #1628 every review-tier miss is fatal, so this
  // no longer decides the verdict — it decides the WORDING, keeping a soundness miss from being
  // narrated as a recall aspiration.
  mustCatch?: true;
  caughtTier?: PrecisionTier; // best tier a relevant finding landed at (positives)
  highFlagged: boolean; // a relevant finding at HIGH (free-count) tier exists
  reviewFlagged: boolean; // a relevant finding at review tier exists
  pass: boolean;
  detail: string;
  // #1157: severity-correctness scoring. `expectedSeverity` echoes the entry's answer key;
  // `deliveredSeverities` is the distinct set the caught findings actually carried; `severityMismatch`
  // is true only for a CAUGHT positive whose expectedSeverity is set and NO relevant finding delivered
  // it. A miss never sets it (the miss already fails); a negative/live/none row never does.
  expectedSeverity?: CorpusEntry["expectedSeverity"];
  deliveredSeverities?: Severity[];
  severityMismatch: boolean;
  // #1428: this row was NOT scored — its live venue was not available on this run. `pass: true` on
  // such a row is bookkeeping, not evidence, and a consumer blind to the difference is how
  // three gutted detectors produced a byte-identical GATE PASS. Anything that reports a pass rate
  // must report this count beside it.
  notScored: boolean;
  // GitLab #2002: a negative carrying `knownFalseAlarm`. "firing": the recorded finding fired and
  // nothing else unaccepted did (not cleared, and not a gate failure). "stale": it no longer fires (a
  // gate failure: remove the record). Absent on every other row, and on such a row when something
  // else unaccepted fired, which the ordinary negative rules then fail.
  knownFalseAlarm?: "firing" | "stale";
}

const NO_LIVE_VENUE: ReadonlySet<LiveTier> = new Set();

/** What a run must have to score a row of each live tier — printed in the NOT SCORED detail. */
const LIVE_VENUE_NEEDS: Record<LiveTier, string> = {
  local: "a Postgres connection to a `supabase start` stack",
  connected: "the project's own REST/GraphQL surface",
  hosted: "a hosted project and a Management API token",
};

// Scoring:
//   positive (static): pass = caught at any tier.
//   negative: pass = NO high-tier (free-count) finding is relevant. A review-tier hit is tolerated
//             (it gets triaged out of the count) but recorded.
//   live tier ("local"/"connected"): scored EXACTLY like the above when `scoredVenues` says this run
//             has that venue — the whole point of #1428. Otherwise the row is NOT SCORED: still
//             `pass: true` so an offline gate's arithmetic is unchanged, but flagged `notScored` so
//             no caller can read it as a result.
export function scoreEntry(entry: CorpusEntry, findings: Finding[], scoredVenues: ReadonlySet<LiveTier> = NO_LIVE_VENUE): MatrixRow {
  const relevant = relevantFindings(entry, findings);
  assertTiered(entry, relevant);
  const highFlagged = relevant.some((f) => f.precisionTier === "high");
  const reviewFlagged = relevant.some((f) => f.precisionTier === "review");
  const caughtTier = topTier(relevant);
  // A caught-and-clean severity default for every non-scored path; the positive branch overrides it.
  const noSev = { expectedSeverity: entry.expectedSeverity, severityMismatch: false, notScored: false };

  if (isLiveTier(entry.expectedTier) && !scoredVenues.has(entry.expectedTier)) {
    const detail = `NOT SCORED — needs the "${entry.expectedTier}" live venue (${LIVE_VENUE_NEEDS[entry.expectedTier]}), which this run does not have. Scored by \`pnpm validate:connected\`, never by a static run.`;
    return { id: entry.id, kind: entry.kind, cls: entry.cls, expectedTier: entry.expectedTier, caughtTier, highFlagged, reviewFlagged, pass: true, detail, ...noSev, notScored: true };
  }

  // "none": no mechanical rule by design (a measured LLM-tier class). The intended gap holds only
  // while NOTHING of the class fires; a relevant finding means a rule graduated, so it flips loud
  // (pass=false) rather than letting a by-design gap silently become a claimed catch (#425).
  if (entry.expectedTier === "none") {
    const held = relevant.length === 0;
    const measured = entry.gapKind === "measured-gap";
    const detail = held
      ? measured
        ? "MEASURED GAP — planted, scanned, nothing fired; outstanding work, not a boundary (see entry note for the tracking issue)"
        : "intended gap — no mechanical rule by design (measured LLM-tier); nothing fired"
      : `REGRESSION: a mechanical rule now reaches this ${measured ? "recorded gap — close the entry out and re-tier it" : "by-design gap — re-tier this entry"}. Fired: ${relevant.map((f) => f.taxonomy).join(", ")}`;
    return { id: entry.id, kind: entry.kind, cls: entry.cls, expectedTier: entry.expectedTier, caughtTier, highFlagged, reviewFlagged, pass: held, detail, ...noSev };
  }

  if (entry.kind === "positive") {
    const pass = caughtTier !== undefined;
    // #1157: a caught positive with an answer-keyed severity must DELIVER that severity. Scored only
    // when caught — a miss already fails on the tier. `some(===)` not "all", because an entry may
    // legitimately match a sibling finding of another severity; the assertion is that the expected
    // rating is present, which is exactly the #1063 "everything defaulted to Medium" failure mode.
    const deliveredSeverities = [...new Set(relevant.map((f) => f.severity))];
    const severityMismatch = pass && entry.expectedSeverity !== undefined && !relevant.some((f) => f.severity === entry.expectedSeverity);
    const sevDetail = entry.expectedSeverity === undefined ? "" : severityMismatch ? ` — SEVERITY MISRATED: expected ${entry.expectedSeverity}, delivered ${deliveredSeverities.join("/") || "none"}` : ` [severity ${entry.expectedSeverity} ✓]`;
    const detail = pass
      ? `caught at ${caughtTier}${entry.expectedTier && entry.expectedTier !== caughtTier ? ` (expected ${entry.expectedTier})` : ""}${sevDetail}`
      : "NOT caught by any rule";
    return { id: entry.id, kind: entry.kind, cls: entry.cls, expectedTier: entry.expectedTier, mustCatch: entry.mustCatch, caughtTier, highFlagged, reviewFlagged, pass, detail, expectedSeverity: entry.expectedSeverity, deliveredSeverities, severityMismatch, notScored: false };
  }

  // negative. #1344: `!highFlagged` alone let a widened rule light up a planted negative at review
  // tier while every gate stayed green (#1251). The free count still decides FALSE POSITIVE; a
  // review-tier taxonomy the entry has not recorded now decides REGRESSION.
  const accepted = new Set(entry.reviewTierHits ?? []);
  if (entry.knownFalseAlarm) return scoreKnownFalseAlarm(entry, entry.knownFalseAlarm, relevant, accepted, noSev);
  const unexpectedReview = [...new Set(relevant.filter((f) => f.precisionTier === "review" && !accepted.has(f.taxonomy)).map((f) => f.taxonomy))];
  const pass = !highFlagged && unexpectedReview.length === 0;
  const detail = highFlagged
    ? "FALSE POSITIVE in the free count"
    : unexpectedReview.length > 0
      ? `REVIEW-TIER REGRESSION: a rule newly fires on this benign fixture — ${unexpectedReview.join(", ")}. Narrow the rule, or record the taxonomy in this entry's reviewTierHits with the reason it is acceptable noise.`
      : reviewFlagged
        ? `cleared from the count (recorded review-tier hit only, triaged out: ${[...new Set(relevant.filter((f) => f.precisionTier === "review").map((f) => f.taxonomy))].join(", ")})`
        : "cleared — not flagged";
  return { id: entry.id, kind: entry.kind, cls: entry.cls, expectedTier: entry.expectedTier, caughtTier, highFlagged, reviewFlagged, pass, detail, ...noSev };
}

// GitLab #2002: a negative with ONE operator-accepted free-count false alarm. The record excuses
// exactly one finding that matches it (taxonomy, and the location ending in its `file:line`), and
// only from the gate, never from the count: the row is scored not cleared either way. It is matched
// by count, not by finding id, because the id carries a character offset that moves whenever the
// fixture file is edited (274-R1-1). `highFlagged` here means an UNRECORDED high-tier finding: any
// other high-tier finding, or a second one matching the record, which the gate fails as a free-count
// false positive. No match at all is a stale record.
function scoreKnownFalseAlarm(entry: CorpusEntry, alarm: NonNullable<CorpusEntry["knownFalseAlarm"]>, relevant: Finding[], accepted: ReadonlySet<string>, noSev: Pick<MatrixRow, "expectedSeverity" | "severityMismatch" | "notScored">): MatrixRow {
  const recorded = (f: Finding) => f.precisionTier === "high" && f.taxonomy === alarm.taxonomy && (f.location === alarm.location || f.location.endsWith(`/${alarm.location}`));
  const excused = relevant.findIndex(recorded);
  const matching = relevant.filter(recorded).length;
  const firing = excused >= 0;
  const unrecordedHigh = relevant.filter((f, i) => f.precisionTier === "high" && i !== excused);
  const unexpectedReview = [...new Set(relevant.filter((f) => f.precisionTier === "review" && !accepted.has(f.taxonomy)).map((f) => f.taxonomy))];
  const highFlagged = unrecordedHigh.length > 0;
  const beyond = matching > 1 ? ` (${matching} findings match the record, which excuses exactly one)` : "";
  const detail = highFlagged
    ? `FALSE POSITIVE in the free count beyond the recorded known false alarm${beyond}: ${unrecordedHigh.map((f) => `${f.taxonomy} @ ${f.location}`).join(", ")}`
    : !firing
      ? `STALE KNOWN-FALSE-ALARM RECORD: ${alarm.taxonomy} at ${alarm.location} no longer fires. Remove the record from ${entry.id} so the row is scored as an ordinary negative again.`
      : unexpectedReview.length > 0
        ? `REVIEW-TIER REGRESSION: a rule newly fires on this benign fixture — ${unexpectedReview.join(", ")}.`
        : `KNOWN FALSE ALARM — not cleared: ${alarm.taxonomy} at ${alarm.location}. Accepted by ${alarm.ruling}; cleared again by ${alarm.clearedBy}.`;
  const reviewFlagged = relevant.some((f) => f.precisionTier === "review");
  const knownFalseAlarm = !firing ? "stale" : highFlagged || unexpectedReview.length > 0 ? undefined : "firing";
  return { id: entry.id, kind: entry.kind, cls: entry.cls, expectedTier: entry.expectedTier, caughtTier: topTier(relevant), highFlagged, reviewFlagged, pass: false, detail, ...noSev, ...(knownFalseAlarm ? { knownFalseAlarm } : {}) };
}

/**
 * The rows that fail the gate on the NEGATIVE side, one implementation shared by
 * validate-calibration.ts and its unit tests: a free-count false positive; an unrecorded review-tier
 * hit (#1344); a stale known-false-alarm record (GitLab #2002). A firing known false alarm with
 * nothing else relevant is in none of the three.
 */
export function negativeGateFailures(rows: readonly MatrixRow[]): { freeCount: MatrixRow[]; reviewDrift: MatrixRow[]; staleAlarms: MatrixRow[] } {
  const negatives = rows.filter((r) => r.kind === "negative");
  return {
    freeCount: negatives.filter((r) => r.highFlagged),
    reviewDrift: negatives.filter((r) => !r.highFlagged && !r.pass && r.knownFalseAlarm === undefined),
    staleAlarms: negatives.filter((r) => r.knownFalseAlarm === "stale"),
  };
}

/**
 * The positives whose miss FAILS the calibration gate — one implementation, shared by the verdict
 * and by the negative control that proves the verdict can fail, so weakening it weakens the control
 * too (reverting the `review` clause makes the control print DID NOT FIRE and reds the gate).
 *
 * #1628 — REVIEW-TIER MISSES ARE FATAL, decided 2026-07-31. They used to print as "Review-tier
 * recall gaps (non-fatal, tracked)" and exit 0, which made a corpus row for a review-tier detector
 * bookkeeping rather than a guard: reverting `readMigrations` (#1323) left five rows dark and the
 * gate green; dropping the prop-spread sanitizer's identifier constraint (#1237) left two. Both
 * fixes had to ship a SEPARATE blocking test to get a failing direction at all. Two measurements
 * decided it rather than an argument:
 *   • POPULATION — 229 of the 384 mechanical positives this gate scores are review-tier and only 6
 *     carried #1248's opt-in `mustCatch`, so 223 rows (58%) could go dark without failing anything.
 *   • COST — zero. 0 review-tier misses locally AND in CI (run 30664500931, heavy-cli shard 1,
 *     2026-07-31: `positives caught: 359/359 static`). Making them fatal changed no verdict.
 * The corpus already has a tier for a gap we accept: `expectedTier: "none"`, whose `gapKind`
 * separates a settled boundary from outstanding work and which fails loud in the OTHER direction if
 * a rule starts firing. So `review` never meant "might not be caught" — a review row that catches
 * nothing at all is a regression, and is now scored as one.
 *
 * `mustCatch` survives as the LOUDER message (#1248): both are fatal, and a soundness fixture's miss
 * must not read as a recall aspiration in the output.
 */
export function fatalRecallMisses(rows: readonly MatrixRow[]): MatrixRow[] {
  return rows.filter(
    (r) =>
      r.kind === "positive" &&
      // A live row this run had no venue for is excluded from every count, never passed (#1428).
      !r.notScored &&
      // "none" is the accepted-gap tier and is scored by its own inverted rule above.
      r.expectedTier !== "none" &&
      (!r.pass || (r.expectedTier === "high" && !r.highFlagged)),
  );
}

/**
 * `findings` with everything that scores `entry` removed — the plant for #1628's negative control.
 * A gate nobody has watched go red reads exactly like one with no failing direction at all.
 */
export function darkenEntry(entry: CorpusEntry, findings: Finding[]): Finding[] {
  const relevant = new Set(relevantFindings(entry, findings));
  return findings.filter((f) => !relevant.has(f));
}

export interface CoverageMatrix {
  rows: MatrixRow[];
  positivesTotal: number; // static positives that MUST be caught (excludes the live AND none tiers)
  positivesCaught: number;
  positivesCaughtHigh: number;
  negativesTotal: number; // static negatives (excludes the live tiers)
  negativesCleared: number;
  // #1428: rows this run did not score because it had no live venue for them. Reported beside the
  // pass rate, never folded into it — the count IS the disclosure.
  liveNotScored: number;
  noRuleTotal: number; // positives with no mechanical rule ("none" tier)
  noRuleHeld: number; // ...of those, the gap still holds (nothing of the class fired)
  // The `none` tier holds two different things and the roll-up used to call all of them "by design",
  // which reports outstanding work as a settled boundary — the exact misreport `gapKind` exists to
  // prevent, and it widened as #1366 grew this set. Split so the summary line stops saying it.
  noRuleMeasuredGap: number; // ...of those, OUTSTANDING work (gapKind "measured-gap"), not a boundary
  // #881: the same two counts in the OWASP-Benchmark vocabulary. Scored on the basis this gate
  // already enforces — a positive is a TP when some rule caught it, a negative is an FP when a
  // FREE-COUNT (high-tier) finding lands on it — so the metrics and the pass/fail verdict can
  // never disagree. This is the M1 MECHANICAL corpus's number and nothing else's (#341).
  metrics: DetectionMetrics;
  ok: boolean; // every static positive caught, every negative cleared, every no-rule gap still held
}

// `scoredVenues` names the live venues THIS run has (empty for every static run). A live row in a
// venue this run has is scored — and counted — exactly like a static one; a live row in a venue it
// does not have is `notScored` and excluded from every denominator, so it can neither inflate a
// recall number nor hide inside one.
export function buildCoverageMatrix(findings: Finding[], corpus: CorpusEntry[], scoredVenues: ReadonlySet<LiveTier> = NO_LIVE_VENUE): CoverageMatrix {
  const rows = corpus.map((e) => scoreEntry(e, findings, scoredVenues));
  const staticPos = rows.filter((r) => r.kind === "positive" && !r.notScored && r.expectedTier !== "none");
  const staticNeg = rows.filter((r) => r.kind === "negative" && !r.notScored);
  const noRule = rows.filter((r) => r.kind === "positive" && r.expectedTier === "none");
  const positivesCaught = staticPos.filter((r) => r.pass).length;
  const negativesCleared = staticNeg.filter((r) => r.pass).length;
  const knownFalseAlarms = staticNeg.filter((r) => r.knownFalseAlarm === "firing").length;
  const noRuleHeld = noRule.filter((r) => r.pass).length;
  return {
    rows,
    positivesTotal: staticPos.length,
    positivesCaught,
    positivesCaughtHigh: staticPos.filter((r) => r.highFlagged).length,
    negativesTotal: staticNeg.length,
    negativesCleared,
    liveNotScored: rows.filter((r) => r.notScored).length,
    noRuleTotal: noRule.length,
    noRuleHeld,
    noRuleMeasuredGap: corpus.filter((e) => e.kind === "positive" && e.expectedTier === "none" && e.gapKind === "measured-gap").length,
    metrics: detectionMetrics({
      tp: positivesCaught,
      fn: staticPos.length - positivesCaught,
      fp: staticNeg.length - negativesCleared,
      tn: negativesCleared,
    }),
    // A firing known false alarm (GitLab #2002) is counted as the false positive it is, and is the
    // one negative that may be uncleared without failing the verdict.
    ok: positivesCaught === staticPos.length && negativesCleared + knownFalseAlarms === staticNeg.length && noRuleHeld === noRule.length,
  };
}

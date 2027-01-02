// Module- and tier-level effectiveness result (#1167, child of #1118).
//
// WHAT THIS IS. One versioned artifact that says, for every module M1–M10 at every producer tier
// (free / connected / dynamic / paid), what was MEASURED about its detectors — and, where nothing
// was, why not. It consumes the producer population the effectiveness inventory derives
// (effectivenessProducerBindings — one list, never a second detector enumeration) and the answer
// keys the repository already scores, and it reports four states that must never be confused:
//
//   scored            numbers computed HERE from reproducible inputs: a paired population (planted
//                     positives + benign twins) run through the real producer or scored against a
//                     committed artifact of its real output. Carries TP/FN/FP/TN, every raw row, and
//                     the digests of what was read.
//   scored-by-venue   a paired population exists and a named suite scores it on a named cadence, but
//                     its inputs (a live jscpd child, an executed stub-check, the network) are not
//                     available to this computation. The population is counted; the verdict is the
//                     venue's. No number is quoted on its behalf.
//   not-assessed      producers exist at this module/tier and nothing scores them against a paired
//                     population. Carries a recorded reason (kind, provenance, falsifier) and the
//                     substitute gate if one exists. Never a zero.
//   not-applicable    the inventory registers no true-finding producer at this module/tier.
//
// Every cell also says how many of the detectors registered there a planted example scores and names
// each one that none does, with its own reason (GitLab #3420, src/effectiveness-coverage.ts); a cell
// with any such detector is partly scored whatever its rows say.
//
// WHAT IT REFUSES TO DO. Fixture counts and detector counts are never inputs to a rate (#1118);
// populations from different venues, tiers, or tools are never pooled into one number; a row whose
// inputs never reach it (the 17 dependency-CVE positives the offline artifact never scans) is listed
// as deferred, never counted as caught OR as missed; and a population of zero reports as a problem,
// not as 100%.
//
// RATCHETS (criterion 6). validateEffectivenessResult fails loud on: a dark positive or a newly noisy
// benign twin in any scored row; a rule graduating onto a recorded `none` gap; a populated
// module/tier cell with no observation; a not-assessed row whose rows a scored observation now
// covers (a stale substitute); a deferral whose row the artifact now catches; a parity exemption the
// corpus has outgrown; a venue whose file no longer exists; a registered detector nothing scores and
// nobody explained; and an inventory exemption the result or a gate's cadence contradicts. Both directions are exercised in
// src/effectiveness-result.test.ts.
//
// Consumers: src/cli/effectiveness-result.ts (the artifact), src/cli/validate-calibration.ts (the
// per-module line beside the M1 matrix), and the delivery work #1168 owns.

import type { PlainWords } from "./effectiveness-schema.js";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { AUDIT_MODULES, type AuditModule } from "./audit-coverage.js";
import { cellCoverage, coverageProblems, exemptionProblems, familyCredits, findingAttributor, type CellCoverage, type FamilyCredit, type ScoredEvidence } from "./effectiveness-coverage.js";
import { m2DynamicObservations, m2ProducerRegistrations } from "./effectiveness-m2-dynamic.js";
import { buildExemptions, effectivenessProducerBindings, familyGateLinks, familyIdentity } from "./effectiveness-registry.js";
import { PRODUCER_TIERS, type EffectivenessExemption, type ProducerTier, type ProductionProducerBinding } from "./effectiveness-schema.js";
import { UNSCORED_PRODUCERS, unscoredFalsifier } from "./effectiveness-unscored.js";
import type { Finding } from "./findings.js";
import { validateRecordedReason, type ParsedReason } from "./recorded-reasons.js";
import { buildCoverageMatrix, CORPUS, fatalRecallMisses, isLiveTier, mechanicalCorpus, parityVerdict, relevantFindings, type CorpusEntry, type CoverageMatrix, type LiveTier, type MatrixRow } from "./scan/calibration.js";
import { m4m5Entries } from "./scan/calibration/m4-m5.entries.js";
import { m6HandrolledEntries } from "./scan/calibration/m6-handrolled.entries.js";
import { m8VacuousPolyglotEntries } from "./scan/calibration/m8-vacuous-polyglot.entries.js";
import { detectionMetrics, type DetectionMetrics } from "./scan/detection-metrics.js";
import { HEURISTIC_CORPUS, measureHeuristicPrecision } from "./scan/heuristic-precision.js";
import { scoreM6IndicatorCorpus } from "./scan/m6-indicator-corpus.js";
import { M7_CAPACITY_CAPTURES, scoreM7CapacityCorpus } from "./m7-capacity-corpus.js";
import { scoreM9Corpus } from "./scan/m9-corpus.js";
import { scoreM8SuiteAbsenceCorpus } from "./m8-suite-absence-corpus.js";
import { digestFile, digestTree, m4JscpdRows, m7LiveAdvisorRows, m8StubCheckRows, scoreM3FactCorpus, scoreM3TrendCorpus, scoreM4DivergedCorpus, scoreM7OwaspCorpus, scoreM8CaptureCorpus, scoreM10ColumnCorpus, type InputDigest, type ModuleCorpusScore } from "./scan/module-corpora.js";
import { committedScanFindings } from "./scan/rule-corpus-pairing.js";
import { SEMANTIC_CORPUS } from "./scan/semantic-corpus.js";
import { describeCadence, jobExecutedLines, jobStartProblem, loadGateInputs, SCORED_GATES, type Cadence, type ScoredGate, plainCadence } from "./scored-gates.js";

export const EFFECTIVENESS_RESULT_SCHEMA = 1 as const;

const REPO_ROOT = fileURLToPath(new URL("../", import.meta.url));
const COMMITTED_ARTIFACT = "dry-run/findings.json";
const ARTIFACT_FAMILY = "dry-run/artifact-family.json";

export interface EffectivenessRow {
  readonly id: string;
  readonly kind: "positive" | "negative";
  readonly expectedTier?: string;
  readonly pass: boolean;
  readonly detail: string;
  /** Listed for completeness but NOT scored here — its venue is another observation (#1428). */
  readonly notScored?: true;
  /** Present when this positive shares its finding with another class and holds its own instance in it (see maskingCheck). */
  readonly discriminator?: { readonly finding: string; readonly key: string };
}

export interface EffectivenessProvenance {
  /** Repo-relative `file#symbol` that produced the findings the rows were scored against. */
  readonly producer: string;
  /** The tool identity behind those findings: Harvey's own code at this revision, or a recorded capture. */
  readonly tool: string;
  readonly inputs: readonly InputDigest[];
  /** Reproduces the raw rows. */
  readonly command: string;
  /** Where the same observation is re-made on a cadence. */
  readonly cadence: string;
}

interface ObservationBase {
  readonly id: string;
  readonly module: AuditModule;
  readonly tier: ProducerTier;
  /** What was actually observed, in a reader's words. */
  readonly observation: string;
  /** What this row must not be read as establishing. */
  readonly doesNotEstablish: readonly string[];
  /** The client report's words for this row; a row without them is described there by fixed sentences. */
  readonly plain?: PlainWords;
  /** The registered finding families this row's passing positives score (src/effectiveness-coverage.ts). */
  readonly credits?: readonly FamilyCredit[];
}

/**
 * The one-positive-two-classes check (criterion 3's masking falsifier): two positive rows of
 * different classes whose relevant-finding sets are identical are one observation wearing two
 * labels. `checked` names how many positives were examined; `excluded` must say why the shape
 * has nowhere to occur for this row set (each row scored against its own fixture run).
 */
type MaskingCheck =
  | { readonly state: "checked"; readonly positivesExamined: number }
  | { readonly state: "excluded"; readonly reason: string };

/** Which side of a population an unpaired reason speaks for. */
type EmptySide = "negatives" | "positives";

interface ScoredPairing {
  /**
   * Present only while exactly one side of the population is empty: why no benign twin (or no
   * positive) exists, in the recorded-reason form, so a recall-only number is never read as a
   * precision claim. `side` names the empty side the reason was written for; a reason written
   * for the missing twins is not evidence about missing positives. Retired automatically the day
   * the other side gains a row.
   */
  readonly unpaired?: NotAssessedReason & { readonly side: EmptySide };
  readonly masking: MaskingCheck;
}

/** The counts always; a rate only where the row's population measures it (GitLab #3421). */
type RowConfusion = Pick<DetectionMetrics, "tp" | "fp" | "tn" | "fn"> & Partial<Pick<DetectionMetrics, "precision" | "recall" | "f1" | "fpr" | "youden">>;

export interface ScoredObservation extends ObservationBase {
  readonly state: "scored";
  readonly metric: "precision-recall-f1" | "recall-only" | "specificity-only";
  readonly population: { readonly positives: number; readonly negatives: number; readonly liveNotScored: number; readonly noRuleGaps: number };
  readonly confusion: RowConfusion;
  readonly rows: readonly EffectivenessRow[];
  readonly provenance: EffectivenessProvenance;
  /** Why this population may be read as a pair (criterion 3). */
  readonly pairing: ScoredPairing;
  /** The findings that satisfied the passing positives; the build turns them into `credits` and drops them. */
  readonly evidence?: readonly ScoredEvidence[];
  /** Ratchet failures local to this observation — empty on a clean row. */
  readonly problems: readonly string[];
}

export interface ScoredByVenueObservation extends ObservationBase {
  readonly state: "scored-by-venue";
  readonly venue: { readonly what: string; readonly invokes: string; readonly cadence: string };
  readonly population: { readonly positives: number; readonly negatives: number };
  readonly rowIds: readonly string[];
  /** Detectors the venue runs over these rows, for a venue that is a test file; validated against its source. */
  readonly runs?: readonly string[];
}

export interface NotAssessedReason {
  readonly kind: "empirical" | "decisional" | "structural";
  readonly claim: string;
  /** "MEASURED|TRIED|ASSUMED YYYY-MM-DD — …", the registry's own form (src/recorded-reasons.ts). */
  readonly provenance: string;
  /** Empirical/structural: what retires this row. Exits 0 when the blocker is gone, 127 when uncheckable. */
  readonly falsifier?: string;
  readonly owner?: string;
  readonly decision?: string;
}

export interface NotAssessedObservation extends ObservationBase {
  readonly state: "not-assessed";
  readonly population: { readonly producers: number; readonly positives: number; readonly negatives: number };
  readonly producerIds: readonly string[];
  /** Answer-key rows that belong to this population and that nothing scores. */
  readonly rowIds: readonly string[];
  readonly reason: NotAssessedReason;
  readonly substituteGates: readonly { readonly what: string; readonly cadence: string }[];
  /** A recorded reason that has decayed — the row's own rows are now reachable — fails here. */
  readonly problems: readonly string[];
}

export interface NotApplicableObservation extends ObservationBase {
  readonly state: "not-applicable";
  readonly reason: string;
}

export type EffectivenessObservation = ScoredObservation | ScoredByVenueObservation | NotAssessedObservation | NotApplicableObservation;

type EffectivenessCellState = "scored" | "partially-scored" | "scored-by-venue" | "partially-scored-by-venue" | "not-assessed" | "not-applicable";

export interface EffectivenessCell {
  readonly module: AuditModule;
  readonly tier: ProducerTier;
  readonly producers: number;
  readonly producerIds: readonly string[];
  readonly observationIds: readonly string[];
  /** How many of the registered detectors a planted example scores, and each one that none does, with its reason. */
  readonly coverage: CellCoverage;
  readonly state: EffectivenessCellState;
}

export interface EffectivenessResult {
  readonly schema: typeof EFFECTIVENESS_RESULT_SCHEMA;
  /** ISO date the observations were made. */
  readonly measuredAt: string;
  readonly sourceRevision?: string;
  readonly denominator: {
    readonly producers: number;
    readonly trueFindingProducers: number;
    readonly corpusRows: number;
    readonly modules: number;
    readonly tiers: number;
  };
  readonly cells: readonly EffectivenessCell[];
  readonly observations: readonly EffectivenessObservation[];
  readonly problems: readonly string[];
  readonly ok: boolean;
}

interface EffectivenessResultInputs {
  readonly root?: string;
  readonly corpus?: readonly CorpusEntry[];
  /** The committed offline scan, or a substitute (the controls darken and plant into it). */
  readonly committedFindings?: readonly Finding[];
  /** The recorded capacity captures, or a substitute directory (the controls edit a copy). */
  readonly capacityCapturesDir?: string;
  readonly bindings?: readonly ProductionProducerBinding[];
  readonly scoredGates?: readonly ScoredGate[];
  readonly now?: Date;
  readonly sourceRevision?: string;
}

// ---------------------------------------------------------------------------------------------
// Shared vocabulary
// ---------------------------------------------------------------------------------------------

const CORPUS_NOT_FIELD = "field precision or recall: the corpus plants one instance per class and one benign lookalike per catalogued FP shape, so these rates are properties of the answer key's positive:negative ratio, not of how often each shape occurs in a real repository";
const NOT_OTHER_TIERS = "anything about the same module at another tier — tiers are reported separately and never pooled";
const NOT_UNLISTED_PRODUCERS = "coverage of producers in this cell whose finding families no answer-key row exercises — producer-to-venue binding is the effectiveness inventory's claim (src/effectiveness-registry.ts), not this row's";

/**
 * Criterion 3: a scored row whose population has one empty side is a recall-only (or
 * specificity-only) number and may not stand without saying why no twin exists. These three are
 * the rows shipping that way; each reason retires itself when a twin row enters the corpus, and the
 * per-detector twin gap they point at is #1090's, not something to paper over with an invented twin.
 */
const CORPUS_NOT_FIELD_PLAIN = "It is not a rate for real repositories: the answer key plants one example of each problem and one harmless lookalike of each known false-alarm shape, so these rates reflect how the answer key is built.";
const NOT_OTHER_TIERS_PLAIN = "It says nothing about this module at another tier; tiers are reported separately and never combined.";
const NOT_UNLISTED_PRODUCERS_PLAIN = "It does not show coverage by detectors in this group that no planted example exercises.";
const NO_RATE_HERE_PLAIN = "No rate: this report carries only how many examples there are, and the other check holds the result.";
const SAVED_SCAN_SOURCE = "Calculated from a saved scan of Harvey's practice application.";
const DETECTOR_CHANGE = "A change to a detector or to the answer key would change these figures.";
const VENUE_CHANGE = "A rate would appear here if the saved results carried that check's verdict.";

const M1_TAGGED_UNPAIRED: NotAssessedReason = {
  kind: "structural",
  claim: "the three M1EXC rows are the auth-boundary family of the exception-flow detector and the answer key plants no benign boundary handler tagged M1 — the detector's one negative (M5EXC-N-SAFE-CONTROLS) is an M5 row scored under M5/free, and a row has one disposition. Recall of the family is measured here; its precision is not, and none is quoted (the per-detector twin gap is #1090's)",
  provenance: "MEASURED 2026-10-20 — src/scan/calibration/m5-exception-type.entries.ts carries three module: \"M1\" rows, all positive; this reason is dropped automatically once a negative M1-tagged row is scored here",
  falsifier: "test -f src/scan/calibration/m5-exception-type.entries.ts || exit 127; grep -q 'id: \"M1EXC-N' src/scan/calibration/m5-exception-type.entries.ts && exit 0; exit 1",
};
const M6_DISCLOSURE_UNPAIRED: NotAssessedReason = {
  kind: "structural",
  claim: "a source-coverage disclosure row asserts that a NotAssessed row is DELIVERED for a population the detector does not read (Python); its benign twin is a tree holding no such population and receiving no row, which the single calibration target does not model because it contains Python. Recall of the disclosure is measured here; its specificity needs a second target population (#1090)",
  provenance: "MEASURED 2026-10-20 — src/scan/calibration/m5-polyglot-quality.entries.ts carries one M6 row (M6-POLY-DISCLOSE-PYTHON), positive; targets/calibration contains Python sources",
  falsifier: "test -f src/scan/calibration/m5-polyglot-quality.entries.ts || exit 127; grep -q 'id: \"M6-POLY-N' src/scan/calibration/m5-polyglot-quality.entries.ts && exit 0; exit 1",
};
const M7_OWASP_UNPAIRED: NotAssessedReason = {
  kind: "structural",
  claim: "P-OWASP-NODE-BLOCKING-LOOP is the one row of the OWASP Node batch the perf-code detector owns; the batch's negatives are M1 rows scored in the mechanical matrix, and no M7-tagged negative exists. The class's benign shapes (src/detectors/__fixtures__/perf/sync-io negative, negative-build-script, negative-unreachable) are asserted silent only by the detector's unit test, src/detectors/perf-code.test.ts, which is a gate, not an answer-key population. Recall of this row is measured here; precision for the class is not a corpus number (#1090)",
  provenance: "MEASURED 2026-10-20 — src/scan/calibration/owasp-nodejs.entries.ts carries one module: \"M7\" row, positive; grep -c sync-io src/scan/heuristic-precision.ts is 0, and src/detectors/perf-code.test.ts asserts the three sync-io negatives",
  falsifier: "test -f src/scan/calibration/owasp-nodejs.entries.ts || exit 127; grep -q 'id: \"N-OWASP-NODE-BLOCKING' src/scan/calibration/owasp-nodejs.entries.ts && exit 0; exit 1",
};

const isoDate = (d: Date): string => d.toISOString().slice(0, 10);
const byText = (a: string, b: string): number => a.localeCompare(b);
const ids = (rows: readonly { id: string }[]): string[] => rows.map((r) => r.id);

function corpusTier(entry: CorpusEntry): ProducerTier {
  return isLiveTier(entry.expectedTier) ? "connected" : "free";
}

function moduleOf(entry: CorpusEntry): AuditModule {
  return (entry.module ?? "M1") as AuditModule;
}

function toRow(r: MatrixRow, discriminator?: { readonly finding: string; readonly key: string }): EffectivenessRow {
  return { id: r.id, kind: r.kind, ...(r.expectedTier ? { expectedTier: r.expectedTier } : {}), pass: r.pass, detail: r.detail, ...(r.notScored ? { notScored: true as const } : {}), ...(discriminator ? { discriminator } : {}) };
}

/** The same roll-up buildCoverageMatrix applies, over rows that were scored one fixture at a time. */
function rollUp(rows: readonly MatrixRow[]): Pick<CoverageMatrix, "positivesTotal" | "positivesCaught" | "negativesTotal" | "negativesCleared" | "liveNotScored" | "noRuleTotal" | "metrics"> {
  const staticPos = rows.filter((r) => r.kind === "positive" && !r.notScored && r.expectedTier !== "none");
  const staticNeg = rows.filter((r) => r.kind === "negative" && !r.notScored);
  const positivesCaught = staticPos.filter((r) => r.pass).length;
  const negativesCleared = staticNeg.filter((r) => r.pass).length;
  return {
    positivesTotal: staticPos.length,
    positivesCaught,
    negativesTotal: staticNeg.length,
    negativesCleared,
    liveNotScored: rows.filter((r) => r.notScored).length,
    noRuleTotal: rows.filter((r) => r.kind === "positive" && r.expectedTier === "none").length,
    metrics: detectionMetrics({ tp: positivesCaught, fn: staticPos.length - positivesCaught, fp: staticNeg.length - negativesCleared, tn: negativesCleared }),
  };
}

/** The entries of one scoring run and the findings they were scored against. */
interface MaskingPair {
  readonly findings: readonly Finding[];
  readonly entries: readonly CorpusEntry[];
}

interface PairingSpec {
  /** Provide the pairs to run the masking check; omit them and say in `excluded` why the shape has nowhere to occur. */
  readonly pairs?: readonly MaskingPair[];
  readonly excluded?: string;
  /** Attached only while the population is one-sided on exactly the side the reason names. */
  readonly unpaired?: { readonly side: EmptySide; readonly reason: NotAssessedReason };
}

interface ScoredSpec {
  readonly id: string;
  readonly module: AuditModule;
  readonly tier: ProducerTier;
  readonly observation: string;
  readonly rows: readonly MatrixRow[];
  readonly provenance: EffectivenessProvenance;
  readonly doesNotEstablish: readonly string[];
  readonly pairing: PairingSpec;
  /** What satisfied the passing positives, when `pairing` does not hold the findings the rows were scored against. */
  readonly evidence?: readonly ScoredEvidence[];
  readonly extraProblems?: readonly string[];
  readonly plain: PlainWords;
}

/** The findings that satisfied the passing positives of these scoring runs. */
function passingEvidence(pairs: readonly MaskingPair[], rows: readonly MatrixRow[]): ScoredEvidence[] {
  const passing = new Set(rows.filter((r) => r.kind === "positive" && r.pass && !r.notScored && r.expectedTier !== "none").map((r) => r.id));
  return pairs.flatMap(({ findings, entries }) => entries.filter((e) => passing.has(e.id)).flatMap((e) => relevantFindings(e, [...findings]).map((finding) => ({ rowId: e.id, finding }))));
}

const isStaticPositive = (e: CorpusEntry): boolean => e.kind === "positive" && !isLiveTier(e.expectedTier) && e.expectedTier !== "none";

/** The finding and the key by which a row holds its own instance inside a finding another class also scores on. */
interface RowDiscriminator {
  readonly finding: string;
  readonly key: string;
}

/**
 * A finding relevant to positives of two or more classes means one planted instance is credited
 * for another class: the detection one row exists to score could go dark while the sibling's
 * finding keeps the row green (#1062; the verifier's probe on !45 showed five b17 rows surviving
 * the removal of their own finding on boilerplate keys). The only accepted shape is an aggregate
 * finding that enumerates its instances (SUP-UNPINNED-TREE lists every third-party range): a row
 * passes on it only when that finding is the row's sole relevant finding AND the row keys on an
 * instance of its own that no other-class row keys on, and that (finding, key) pair is recorded on
 * the row so the exemption is explicit, never a key-signature proxy.
 */
function maskingCheck(pairing: PairingSpec): { check: MaskingCheck; problems: string[]; discriminators: Map<string, RowDiscriminator> } {
  const discriminators = new Map<string, RowDiscriminator>();
  if (!pairing.pairs) return { check: { state: "excluded", reason: pairing.excluded ?? "" }, problems: [], discriminators };
  const problems: string[] = [];
  let examined = 0;
  for (const pair of pairing.pairs) {
    const findings = [...pair.findings];
    const positives = pair.entries.filter(isStaticPositive);
    examined += positives.length;
    const relevant = new Map(positives.map((e) => [e.id, relevantFindings(e, findings)]));
    const byFinding = new Map<Finding, CorpusEntry[]>();
    for (const e of positives) for (const f of relevant.get(e.id) ?? []) byFinding.set(f, [...(byFinding.get(f) ?? []), e]);
    // A row's own instance in f: a key of its own that f carries and that no other-class row here lists.
    const instanceKey = (row: CorpusEntry, f: Finding, rows: CorpusEntry[]): string | undefined => {
      if ((relevant.get(row.id) ?? []).length !== 1) return undefined;
      const foreign = new Set(rows.filter((o) => o.cls !== row.cls).flatMap((o) => (o.match ?? []).map((k) => k.toLowerCase())));
      return (row.match ?? []).find((k) => !foreign.has(k.toLowerCase()) && relevantFindings({ ...row, match: [k] }, [f]).length === 1);
    };
    const reported = new Map<string, { rows: CorpusEntry[]; undiscriminated: Set<string>; findings: Finding[] }>();
    for (const [f, rows] of byFinding) {
      if (new Set(rows.map((r) => r.cls)).size < 2) continue;
      const undiscriminated = rows.filter((r) => instanceKey(r, f, rows) === undefined);
      if (undiscriminated.length === 0) {
        for (const r of rows) discriminators.set(r.id, { finding: f.id, key: instanceKey(r, f, rows)! });
        continue;
      }
      const groupKey = rows.map((r) => r.id).sort(byText).join(",");
      const group = reported.get(groupKey) ?? { rows, undiscriminated: new Set<string>(), findings: [] };
      for (const r of undiscriminated) group.undiscriminated.add(r.id);
      group.findings.push(f);
      reported.set(groupKey, group);
    }
    for (const group of reported.values()) {
      const named = group.findings.slice(0, 3).map((f) => `${f.id}@${f.location}`).join(", ") + (group.findings.length > 3 ? ` and ${group.findings.length - 3} more` : "");
      problems.push(`masking: ${group.findings.length} finding(s) (${named}) satisfy ${group.rows.map((r) => r.id).join(", ")} (${new Set(group.rows.map((r) => r.cls)).size} classes); ${[...group.undiscriminated].join(", ")} key(s) on nothing of its own there — a positive is credited for another class's finding, so re-key the row to its own instance`);
    }
  }
  return { check: { state: "checked", positivesExamined: examined }, problems, discriminators };
}

/** Score a row set into an observation, naming every failing direction the ratchet watches. */
function observe(spec: ScoredSpec): ScoredObservation {
  const summary = rollUp(spec.rows);
  const problems = [...(spec.extraProblems ?? [])];
  const masking = maskingCheck(spec.pairing);
  problems.push(...masking.problems);
  const oneSided = (summary.positivesTotal === 0) !== (summary.negativesTotal === 0);
  const emptySide: EmptySide | undefined = !oneSided ? undefined : summary.negativesTotal === 0 ? "negatives" : "positives";
  const unpaired = spec.pairing.unpaired && spec.pairing.unpaired.side === emptySide ? { ...spec.pairing.unpaired.reason, side: spec.pairing.unpaired.side } : undefined;
  const dark = fatalRecallMisses(spec.rows);
  if (dark.length) problems.push(`dark positive(s): ${dark.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  // GitLab #2002: a firing operator-accepted known false alarm stays counted as a false positive in
  // the confusion counts below, but it is not a regression; a stale record, or any other hit on the
  // same negative, still is.
  const noisy = spec.rows.filter((r) => r.kind === "negative" && !r.notScored && !r.pass && r.knownFalseAlarm !== "firing");
  if (noisy.length) problems.push(`noisy benign twin(s): ${noisy.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  const graduated = spec.rows.filter((r) => r.kind === "positive" && r.expectedTier === "none" && !r.pass);
  if (graduated.length) problems.push(`a rule now fires on a recorded gap: ${graduated.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  const misrated = spec.rows.filter((r) => r.severityMismatch);
  if (misrated.length) problems.push(`severity misrated: ${misrated.map((r) => `${r.id} (${r.detail})`).join("; ")}`);
  if (summary.positivesTotal === 0 && summary.negativesTotal === 0) problems.push("population of zero — nothing was scored, so no rate may be read off this row");
  return {
    state: "scored",
    id: spec.id,
    module: spec.module,
    tier: spec.tier,
    observation: spec.observation,
    metric: summary.negativesTotal === 0 ? "recall-only" : summary.positivesTotal === 0 ? "specificity-only" : "precision-recall-f1",
    population: { positives: summary.positivesTotal, negatives: summary.negativesTotal, liveNotScored: summary.liveNotScored, noRuleGaps: summary.noRuleTotal },
    confusion: summary.metrics,
    rows: spec.rows.map((r) => toRow(r, masking.discriminators.get(r.id))),
    provenance: spec.provenance,
    pairing: { ...(unpaired ? { unpaired } : {}), masking: masking.check },
    evidence: spec.evidence ?? passingEvidence(spec.pairing.pairs ?? [], spec.rows),
    doesNotEstablish: spec.doesNotEstablish,
    plain: spec.plain,
    problems,
  };
}

function fromModuleScore(score: ModuleCorpusScore, module: AuditModule, tier: ProducerTier, observation: string, cadence: string, doesNotEstablish: readonly string[], plain: PlainWords, extraProblems?: readonly string[], unpaired?: PairingSpec["unpaired"]): ScoredObservation {
  return observe({
    ...(score.caughtBy ? { evidence: score.caughtBy } : {}),
    id: `${module}/${tier}/${score.id}`,
    module,
    tier,
    observation,
    rows: score.matrix.rows,
    provenance: { producer: score.producer, tool: score.tool, inputs: score.inputs, command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json", cadence },
    pairing: { pairs: score.pairs ?? [{ findings: score.findings, entries: score.entries }], ...(unpaired ? { unpaired } : {}) },
    doesNotEstablish,
    plain,
    extraProblems,
  });
}

function digestFindings(findings: readonly Finding[]): string {
  return createHash("sha256").update(JSON.stringify(findings)).digest("hex");
}

/**
 * Whether a CI cadence's job still runs the way its row says, read from the tree rather than assumed
 * (#1420). Since #1480 the venue IS the `.gitlab-ci.yml` job, so the old migration-map lookup keyed on
 * a `.github/workflows` path would report every live venue as unmapped.
 */
function gitlabCadenceNote(root: string, cadence: Cadence): string {
  if (cadence.kind !== "workflow") return "";
  const venues = loadGateInputs(root).workflows;
  const lines = jobExecutedLines(venues, cadence.file, cadence.job);
  if (typeof lines === "string") return ` [GitLab: ${cadence.file} job ${cadence.job} is ${lines} — this cadence does not run (#1420)]`;
  const problem = jobStartProblem(venues, cadence);
  return problem ? ` [GitLab: ${problem}]` : "";
}

function gateCadence(root: string, gate: ScoredGate): string {
  return `${describeCadence(gate.cadence)}${gitlabCadenceNote(root, gate.cadence)}`;
}

const SCHEDULE_UNCONFIRMED = "The schedule for this check is not confirmed to be running, so treat its last result as old.";

const PLAIN_GATE_NAMES: Readonly<Record<string, string>> = { "validate-connected": "Harvey's live database check", "validate-calibration": "Harvey's full live scanner check", "validate-semantic": "Harvey's AI review check" };

const VERIFY_CADENCE = "pnpm verify — src/effectiveness-result.test.ts recomputes every scored row on every PR and local push";

// ---------------------------------------------------------------------------------------------
// M1 mechanical corpus against the committed offline artifact, with the rows the artifact does not
// reach partitioned out and handed to the live venue.
// ---------------------------------------------------------------------------------------------

const SECONDARY_MANIFEST = /^fixtures\/[^/]+\/package\.json$/;

/**
 * Why a mechanical-corpus row can be scored only by the live gate. src/cli/dry-run.ts keeps the
 * committed artifact network-independent (its own notes say so) and does not run
 * validate-calibration.ts#scanManifestFixtures over the secondary `fixtures/<app>/package.json`
 * roots, so the dependency-CVE pairs planted there, and the live npm-registry slopsquat lookup,
 * have no offline observation. MEASURED 2026-10-20: 17 positives and 11 negatives, every one a
 * secondary-manifest row or P-SLOPSQUAT; the artifact carries SUP-SLOPSQUAT-00 and DEP-REVIEW-00 as
 * its own disclosures of the two passes that did not run.
 */
// GitLab #1503: the dry-run now runs the declared-range OSV query over the lockfile-less fixture
// manifests, at review tier. A secondary-manifest row whose declared tier that review-tier row meets is
// scored by the artifact itself; a row that declares high (a curated free-tier catch) still needs
// scanManifestFixtures and stays deferred. Named rather than inferred, so an artifact that stops
// catching one fails here instead of quietly re-deferring it.
// GitLab #1509: an exact pin matched against a plain SEMVER range is now high from the declared-range
// query itself, so the two pinned-manifest rows that needed a curated high row (minimist on
// legacy-app, CVE-2025-29927 on b25-next-pinned-vuln) and P-REACT-DOM-CVE are scored by the artifact
// at their declared high tier.
// GitLab #1542: the curated producers now run on every nested dependency root in the main scan, so
// legacy-app's end-of-life row (P-NEXT-EOL) and b10-vuln-deps' jsonwebtoken severity-divergence row
// (P-JSONWEBTOKEN-CVE) are in the artifact too, and scanManifestFixtures no longer produces them.
// GitLab #1625: the supply-chain producers now run on every nested dependency root too, so legacy-app's
// known-malicious-package row (P-KNOWN-IOC-PKG) is in the artifact and scanManifestFixtures no longer produces it.
const ARTIFACT_SCORED_SECONDARY_MANIFEST_ROWS = new Set(["P-REACT-DOM-CVE", "P-NEXT-RANGE-FLOOR", "P-DEP-CVE-CRITICAL", "P-NEXT-CVE-29927", "P-NEXT-EOL", "P-JSONWEBTOKEN-CVE", "P-KNOWN-IOC-PKG"]);

export function liveVenueOnlyReason(entry: CorpusEntry): string | undefined {
  if (ARTIFACT_SCORED_SECONDARY_MANIFEST_ROWS.has(entry.id)) return undefined;
  if (SECONDARY_MANIFEST.test(entry.location) || entry.manifest?.startsWith("fixtures/")) {
    return "secondary manifest fixture — scanned by src/cli/validate-calibration.ts#scanManifestFixtures, which the offline dry-run does not run";
  }
  if (entry.match?.some((k) => k.toLowerCase().includes("slopsquat"))) {
    return "live npm-registry lookup — dry-run.ts skips slopsquat to stay network-independent (its SUP-SLOPSQUAT-00 row discloses that)";
  }
  return undefined;
}

function m1Observations(root: string, corpus: readonly CorpusEntry[], committed: readonly Finding[], committedIsDefault: boolean, gates: readonly ScoredGate[]): EffectivenessObservation[] {
  const mechanical = mechanicalCorpus([...corpus]);
  const deferred = mechanical.filter((e) => liveVenueOnlyReason(e) !== undefined);
  const offline = mechanical.filter((e) => liveVenueOnlyReason(e) === undefined);
  // #1067: a coverage disclosure (no precisionTier) asserts something was NOT assessed; the live gate
  // never sees these rows either, and assertTiered would refuse them. Excluded, counted, named.
  const untiered = committed.filter((f) => f.precisionTier === undefined);
  const tiered = committed.filter((f) => f.precisionTier !== undefined);
  const matrix = buildCoverageMatrix([...tiered], offline);
  const problems: string[] = [];
  // The deferral is a claim about the artifact, so it is re-tested against the artifact: a deferred
  // positive the artifact now catches AT ITS DECLARED TIER means the offline scan grew and the
  // deferral is stale. A lower-tier catch (GitLab #1503: a review-tier declared-range row for a
  // positive that declares the curated high-tier row) does not meet the row's claim.
  const deferredCaught = buildCoverageMatrix([...tiered], deferred.filter((e) => e.kind === "positive")).rows.filter((r) => r.pass && !r.notScored && r.caughtTier === r.expectedTier);
  if (deferredCaught.length) problems.push(`stale deferral: ${ids(deferredCaught).join(", ")} now caught by the offline artifact — score them here instead of deferring`);
  if (deferred.some((e) => liveVenueOnlyReason(e)?.includes("slopsquat")) && !committed.some((f) => f.id === "SUP-SLOPSQUAT-00")) {
    problems.push("stale deferral: the slopsquat row is deferred on the strength of SUP-SLOPSQUAT-00, and the artifact no longer carries that disclosure");
  }
  const inputs: InputDigest[] = committedIsDefault
    ? [digestFile(COMMITTED_ARTIFACT), ...(existsSync(join(root, ARTIFACT_FAMILY)) ? [digestFile(ARTIFACT_FAMILY)] : [])]
    : [{ path: `${COMMITTED_ARTIFACT} (substituted in-process: sha256 of the finding array)`, sha256: digestFindings(committed) }];
  const liveGate = gates.find((g) => g.id === "validate-calibration");
  const scored = observe({
    id: "M1/free/mechanical-corpus-committed-artifact",
    module: "M1",
    tier: "free",
    observation: `${offline.length} M1 mechanical-corpus rows scored against the committed offline scan of targets/calibration (${tiered.length} tiered findings; ${untiered.length} untiered coverage disclosures excluded: ${ids(untiered).join(", ")}). ${deferred.length} rows the artifact cannot reach are deferred to the live venue, listed separately, and counted neither as caught nor as missed.`,
    rows: matrix.rows,
    pairing: { pairs: [{ findings: tiered, entries: offline }] },
    provenance: {
      producer: "src/scan/calibration/scoring.ts#buildCoverageMatrix over src/scan/rule-corpus-pairing.ts#committedScanFindings",
      tool: "committed offline mechanical scan (src/cli/dry-run.ts; scanner identities in dry-run/artifact-family.json), kept honest by heavy:dry-run-drift",
      inputs,
      command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json",
      cadence: `${VERIFY_CADENCE}; the artifact is regenerated by .gitlab-ci.yml heavy:dry-run-drift`,
    },
    doesNotEstablish: [
      CORPUS_NOT_FIELD,
      `the live gate's verdict on the ${deferred.length} deferred rows — only ${liveGate ? `pnpm ${liveGate.script}` : "validate-calibration"} scores those`,
      "anything about the 21 live-tier rows, which no static run can score (they are reported under M1/connected)",
      NOT_OTHER_TIERS,
    ],
    plain: {
      measured: `${offline.length} planted items from the answer key, scored against a saved scan of Harvey's practice application.`,
      source: `${SAVED_SCAN_SOURCE} ${plainCadence({ kind: "verify" })}`,
      change: DETECTOR_CHANGE,
      standIns: [],
      limits: [
        CORPUS_NOT_FIELD_PLAIN,
        `It does not include the live check's verdict on ${deferred.length} further items that a saved scan cannot reach.`,
        "It says nothing about the items that need a running database; those are reported under the connected tier.",
        NOT_OTHER_TIERS_PLAIN,
      ],
    },
    extraProblems: problems,
  });
  const deferredPositives = deferred.filter((e) => e.kind === "positive");
  const deferredNegatives = deferred.filter((e) => e.kind === "negative");
  const byVenue: ScoredByVenueObservation = {
    state: "scored-by-venue",
    id: "M1/free/mechanical-corpus-live-venue-only",
    module: "M1",
    tier: "free",
    observation: `${deferredPositives.length} positives and ${deferredNegatives.length} negatives of the M1 mechanical corpus that only the live validate-calibration run can reach: ${[...new Set(deferred.map((e) => liveVenueOnlyReason(e)))].join(" | ")}`,
    venue: {
      what: "src/cli/validate-calibration.ts runs the real mechanical scan plus scanManifestFixtures over every fixtures/<app>/package.json and scores all of them with buildCoverageMatrix",
      invokes: "src/cli/validate-calibration.ts",
      cadence: liveGate ? gateCadence(root, liveGate) : "validate-calibration is not in SCORED_GATES",
    },
    population: { positives: deferredPositives.length, negatives: deferredNegatives.length },
    rowIds: ids(deferred),
    doesNotEstablish: ["any rate — this result carries the population, the venue carries the verdict", NOT_OTHER_TIERS],
    plain: {
      measured: `${deferredPositives.length} planted defects and ${deferredNegatives.length} harmless lookalikes that only a live run of the scanner can reach.`,
      source: `Scored by a full live run of the scanner. ${liveGate ? plainCadence(liveGate.cadence) : "No check is registered to run it."}`,
      change: VENUE_CHANGE,
      standIns: [`A full live run of the scanner over the practice application and its sample projects. ${liveGate ? plainCadence(liveGate.cadence) : "No check is registered to run it."}`],
      limits: [NO_RATE_HERE_PLAIN, NOT_OTHER_TIERS_PLAIN],
    },
  };
  return [scored, byVenue];
}

// ---------------------------------------------------------------------------------------------
// Heuristic corpus (M1 tenant-scope, M5 slop, M7 code tier, M8 test intent) — pure detectors.
// ---------------------------------------------------------------------------------------------

function heuristicObservations(root: string, gates: readonly ScoredGate[]): ScoredObservation[] {
  const measured = measureHeuristicPrecision();
  const gate = gates.find((g) => g.id === "validate-precision");
  const detectorsFor: Record<string, string> = {
    M1: "src/scan/prisma-tenant-scope.ts#detectPrismaTenantScopeFindings + src/scan/client-supplied-tenant.ts#detectClientSuppliedTenantFindings",
    M5: "src/detectors/slop.ts#detectSlopFindings",
    M7: "src/detectors/perf-code.ts#detectPerfCodeFindings",
    M8: "src/detectors/test-intent.ts#detectTestIntentFindings + src/detectors/vitest-intent.ts#detectVitestIntentFindings",
  };
  return measured.modules.map((m): ScoredObservation => {
    const module = m.module as AuditModule;
    const rows = measured.rows.filter((r) => r.module === m.module);
    const fixtureRoots = [...new Set(HEURISTIC_CORPUS.filter((e) => e.module === m.module).map((e) => `src/detectors/__fixtures__/${e.dir.split("/")[0]}`))].sort(byText);
    const failing = rows.filter((r) => !r.pass);
    return {
      state: "scored",
      id: `${module}/free/heuristic-corpus`,
      module,
      tier: "free",
      observation: `${m.positivesTotal} planted ${module} heuristic classes and ${m.negativesTotal} catalogued benign lookalikes run through the live detectors (src/scan/heuristic-precision.ts)`,
      metric: "precision-recall-f1",
      population: { positives: m.positivesTotal, negatives: m.negativesTotal, liveNotScored: 0, noRuleGaps: 0 },
      confusion: m.metrics,
      rows: rows.map((r) => ({ id: r.id, kind: r.kind, pass: r.pass, detail: r.detail })),
      evidence: rows.filter((r) => r.kind === "positive" && r.pass).flatMap((r) => r.findings.map((finding) => ({ rowId: r.id, finding }))),
      // One row per fixture directory, each scored only against the findings its own directory
      // produced (src/scan/heuristic-precision.ts#scoreHeuristicEntry → runDetectors(entry)), so no
      // finding is relevant to two rows and the masking shape has nowhere to occur.
      pairing: { masking: { state: "excluded", reason: "each heuristic row runs the detectors over its own fixture directory and scores only that directory's findings (src/scan/heuristic-precision.ts#scoreHeuristicEntry), so no finding is relevant to two rows" } },
      provenance: {
        producer: detectorsFor[module] ?? "src/scan/heuristic-precision.ts#runDetectors",
        tool: "Harvey heuristic detectors at this revision (pure TypeScript)",
        inputs: fixtureRoots.map(digestTree),
        command: `pnpm validate:precision --json`,
        cadence: gate ? gateCadence(root, gate) : VERIFY_CADENCE,
      },
      doesNotEstablish: [
        CORPUS_NOT_FIELD,
        ...(module === "M1" ? ["M1 mechanical recall — this is the tenant-scope/BOLA heuristic only; the mechanical corpus is M1/free/mechanical-corpus-committed-artifact"] : []),
        ...(module === "M5" ? ["M5 dead-code or other static-detector recall — this is the slop detector only; see the other M5 rows"] : []),
        NOT_OTHER_TIERS,
        NOT_UNLISTED_PRODUCERS,
      ],
      plain: {
        measured: `${m.positivesTotal} planted problem shapes and ${m.negativesTotal} harmless lookalikes run through the detectors.`,
        source: `Calculated by running the detectors over fixed code examples. ${gate ? plainCadence(gate.cadence) : plainCadence({ kind: "verify" })}`,
        change: "A change to a detector or to the examples would change these figures.",
        standIns: [],
        limits: [
          CORPUS_NOT_FIELD_PLAIN,
          ...(module === "M1" ? ["It covers only the tenant-scope check of this module, not the rest of its rules."] : []),
          ...(module === "M5" ? ["It covers only the checks for leftover and filler code in this module, not its other checks."] : []),
          NOT_OTHER_TIERS_PLAIN,
          NOT_UNLISTED_PRODUCERS_PLAIN,
        ],
      },
      problems: failing.length ? [`${failing.length} heuristic row(s) failing: ${failing.map((r) => `${r.id} (${r.detail})`).join("; ")}`] : [],
    };
  });
}

// ---------------------------------------------------------------------------------------------
// Not-assessed reasons and the venues they wait on
// ---------------------------------------------------------------------------------------------

function liveRows(corpus: readonly CorpusEntry[], module: AuditModule): CorpusEntry[] {
  return corpus.filter((e) => moduleOf(e) === module && isLiveTier(e.expectedTier));
}

/**
 * The live venues a gate's scheduled job gives it. validate-connected stands up a local stack and
 * its PostgREST, and no hosted project, so a "hosted" row is printed NOT SCORED on every run.
 * validateEffectivenessResult reads the gate's own source and fails when this list and the venues
 * the gate adds differ, so neither can move alone.
 */
const GATE_LIVE_VENUES: Readonly<Record<string, readonly LiveTier[]>> = { "validate-connected": ["local", "connected"] };

/**
 * The rows a venue gate's run gives a verdict, by the gate's own two steps: it keeps the rows with a
 * live tier (`CORPUS.filter(isLiveTier)`), and its scoring rule marks NOT SCORED each one whose venue
 * the run does not have (scoreEntry, through buildCoverageMatrix). A row with no live tier is never
 * read by the gate at all. A gate with no venue list scores every row it is handed.
 */
function venueScoredRows(gateId: string, rows: readonly CorpusEntry[]): CorpusEntry[] {
  const venues = GATE_LIVE_VENUES[gateId];
  if (!venues) return [...rows];
  const live = rows.filter((e) => isLiveTier(e.expectedTier));
  const scored = new Set(buildCoverageMatrix([], live, new Set(venues)).rows.filter((r) => !r.notScored).map((r) => r.id));
  return live.filter((e) => scored.has(e.id));
}

/** The venues the gate's source adds to its run, read from `venues.add("<tier>")`. */
function gateSourceVenues(root: string, gateId: string): string[] | undefined {
  const path = join(root, `src/cli/${gateId}.ts`);
  if (!existsSync(path)) return undefined;
  return [...new Set([...readFileSync(path, "utf8").matchAll(/\bvenues\.add\("([a-z]+)"\)/g)].map((m) => m[1]!))].sort(byText);
}

/** What a venue population with one empty side does not establish; undefined when both sides hold rows (or neither does). */
function venueOneSided(positives: number, negatives: number): string | undefined {
  if (positives > 0 && negatives === 0) return "precision — the venue scores no benign twin of this cell, so its verdict is recall only";
  if (negatives > 0 && positives === 0) return "recall — the venue scores no positive of this cell, so its verdict is specificity only";
  return undefined;
}

/** Rows of a venue gate's cell that the gate's run gives no verdict: their own not-assessed row, never the venue's population. */
function venueUnscoredObservation(spec: { plain: PlainWords; module: AuditModule; tier: ProducerTier; id: string; producerIds: readonly string[]; rows: readonly CorpusEntry[]; observation: string; reason: NotAssessedReason; substituteGates: NotAssessedObservation["substituteGates"]; doesNotEstablish: readonly string[] }): NotAssessedObservation {
  return {
    state: "not-assessed",
    id: spec.id,
    module: spec.module,
    tier: spec.tier,
    observation: spec.observation,
    population: { producers: spec.producerIds.length, positives: spec.rows.filter((e) => e.kind === "positive").length, negatives: spec.rows.filter((e) => e.kind === "negative").length },
    producerIds: spec.producerIds,
    rowIds: ids(spec.rows),
    reason: spec.reason,
    substituteGates: spec.substituteGates,
    doesNotEstablish: spec.doesNotEstablish,
    plain: spec.plain,
    problems: [],
  };
}

function noCadenceFalsifier(gateId: string): string {
  return `test -f src/scored-gates.ts || exit 127; grep -A12 'id: "${gateId}"' src/scored-gates.ts | grep -q 'kind: "none"' && exit 1; exit 0`;
}

/**
 * A cell scored by a registered gate: scored-by-venue when the gate runs on a cadence and has rows
 * of this cell to score, not-assessed with the gate's own reason when it runs on none.
 *
 * A gate on a cadence that holds no row of the cell scores nothing for it (GitLab #1592: M10/connected
 * read "no cadence" until validate-connected got one, and the answer key had no live-tier M10 row all
 * along). That is a not-assessed row saying so, with `noRows` naming the command that retires it; a
 * venue credited with an empty population would read as coverage.
 */
function gateBoundObservation(root: string, gate: ScoredGate | undefined, gateId: string, spec: { module: AuditModule; tier: ProducerTier; id: string; producerIds: readonly string[]; rows: readonly CorpusEntry[]; what: string; subject: string; issue: string; measuredAt: string; noRows?: { readonly provenance: string; readonly falsifier: string; readonly issue?: string } }): EffectivenessObservation {
  const positives = spec.rows.filter((e) => e.kind === "positive");
  const negatives = spec.rows.filter((e) => e.kind === "negative");
  if (gate && gate.cadence.kind !== "none" && spec.rows.length === 0 && spec.noRows) {
    return {
      state: "not-assessed",
      id: spec.id,
      module: spec.module,
      tier: spec.tier,
      observation: `${spec.what}; ${gateId} runs on a cadence and the answer key gives it no row of this cell to score`,
      population: { producers: spec.producerIds.length, positives: 0, negatives: 0 },
      producerIds: spec.producerIds,
      rowIds: [],
      reason: {
        kind: "structural",
        claim: `${gateId} is the scorer for this tier and scores no ${spec.module} row: the answer key carries no live-tier ${spec.module} positive and no benign twin, so its verdict says nothing about the ${spec.producerIds.length} ${spec.module}/${spec.tier} producer(s) and no rate is quoted${spec.noRows.issue ? ` (${spec.noRows.issue})` : ""}`,
        provenance: `MEASURED ${spec.measuredAt} — ${spec.noRows.provenance}`,
        falsifier: spec.noRows.falsifier,
      },
      substituteGates: [],
      doesNotEstablish: ["any rate — the venue ran and held no row of this cell", NOT_OTHER_TIERS],
      plain: {
        measured: `${spec.subject}.`,
        source: "Read from the answer key, which holds no planted example for this module and tier.",
        change: "Adding planted examples for this tier to the answer key would let it be scored.",
        why: "The check that would score this has no planted example for this module and tier, so there is nothing to rate.",
        standIns: [],
        limits: ["No rate: the check ran and held no example for this row.", NOT_OTHER_TIERS_PLAIN],
      },
      problems: [],
    };
  }
  if (gate && gate.cadence.kind !== "none") {
    const oneSided = venueOneSided(positives.length, negatives.length);
    return {
      state: "scored-by-venue",
      id: spec.id,
      module: spec.module,
      tier: spec.tier,
      observation: `${spec.what}; ${positives.length} positive and ${negatives.length} negative answer-key rows${oneSided ? `; not established: ${oneSided}` : ""}`,
      venue: { what: `src/cli/${gate.id}.ts — ${gate.measures}`, invokes: `src/cli/${gate.id}.ts`, cadence: gateCadence(root, gate) },
      population: { positives: positives.length, negatives: negatives.length },
      rowIds: ids(spec.rows),
      doesNotEstablish: [...(oneSided ? [oneSided] : []), "any rate — this result carries the population, the venue carries the verdict", NOT_OTHER_TIERS, NOT_UNLISTED_PRODUCERS],
      plain: {
        measured: `${spec.subject}.`,
        source: `Scored by a separate check. ${plainCadence(gate.cadence)}${gitlabCadenceNote(root, gate.cadence) ? ` ${SCHEDULE_UNCONFIRMED}` : ""}`,
        change: VENUE_CHANGE,
        standIns: [`${PLAIN_GATE_NAMES[gateId] ?? "A separate check"} scores these examples. ${plainCadence(gate.cadence)}${gitlabCadenceNote(root, gate.cadence) ? ` ${SCHEDULE_UNCONFIRMED}` : ""}`],
        limits: [
          ...(oneSided ? [positives.length ? "The check scores no harmless lookalike here, so it shows what was caught and not what was wrongly flagged." : "The check scores no planted defect here, so it shows what was wrongly flagged and not what was caught."] : []),
          NO_RATE_HERE_PLAIN,
          NOT_OTHER_TIERS_PLAIN,
          NOT_UNLISTED_PRODUCERS_PLAIN,
        ],
      },
    };
  }
  const tracked = gate && gate.cadence.kind === "none" ? `#${gate.cadence.issue}` : spec.issue;
  return {
    state: "not-assessed",
    id: spec.id,
    module: spec.module,
    tier: spec.tier,
    observation: `${spec.what}; ${positives.length} positive and ${negatives.length} negative answer-key rows exist and nothing runs their scorer on a cadence`,
    population: { producers: spec.producerIds.length, positives: positives.length, negatives: negatives.length },
    producerIds: spec.producerIds,
    rowIds: ids(spec.rows),
    reason: {
      kind: "empirical",
      claim: `${gateId} is the only scorer for this population and runs on no CI cadence (${tracked}), so its last verdict is a claim about the past and no rate is quoted here`,
      provenance: `MEASURED ${spec.measuredAt} — src/scored-gates.ts declares cadence.kind "none" for ${gateId}${gate ? "" : " (gate not registered)"}`,
      falsifier: noCadenceFalsifier(gateId),
    },
    substituteGates: gate ? [{ what: `src/cli/${gate.id}.ts by hand — ${gate.measures}`, cadence: describeCadence(gate.cadence) }] : [],
    doesNotEstablish: ["any rate — a gate that runs by hand has a last verdict, not a current one", NOT_OTHER_TIERS, NOT_UNLISTED_PRODUCERS],
    plain: {
      measured: `${spec.subject}.`,
      source: "The planted examples are in Harvey's answer key; the check that scores them runs on no schedule.",
      change: "Running that check on a regular schedule would let a rate be quoted.",
      why: "The only check that scores these examples runs on no schedule, so its last result may be out of date and no rate is quoted.",
      standIns: gate ? ["A check that someone at Harvey can start by hand."] : [],
      limits: ["No rate: a check run by hand has a past result, not a current one.", NOT_OTHER_TIERS_PLAIN, NOT_UNLISTED_PRODUCERS_PLAIN],
    },
    problems: [],
  };
}

// ---------------------------------------------------------------------------------------------
// M7 dynamic — the capacity tier, scored over recorded evidence runs (GitLab #1118)
// ---------------------------------------------------------------------------------------------

function m7CapacityObservation(capturesDir: string | undefined): ScoredObservation {
  const score = scoreM7CapacityCorpus(capturesDir === undefined ? {} : { capturesDir });
  const positives = score.rows.filter((r) => r.kind === "positive");
  const negatives = score.rows.filter((r) => r.kind === "negative");
  const caught = positives.filter((r) => r.pass).length;
  const cleared = negatives.filter((r) => r.pass).length;
  const named = (rows: readonly { id: string; detail: string }[]): string => rows.map((r) => `${r.id} (${r.detail})`).join("; ");
  const dark = positives.filter((r) => !r.pass);
  const noisy = negatives.filter((r) => !r.pass);
  const problems = [...score.problems];
  if (dark.length) problems.push(`dark positive(s): ${named(dark)}`);
  if (noisy.length) problems.push(`noisy benign twin(s): ${named(noisy)}`);
  if (score.rows.length === 0) problems.push("population of zero — nothing was scored, so no rate may be read off this row");
  return {
    state: "scored",
    id: "M7/dynamic/capacity-recorded-captures",
    module: "M7",
    tier: "dynamic",
    observation: `${positives.length} planted over-budget measurements and ${negatives.length} benign twins (the same metric under the same contract budget on a healthy run) across ${score.captures.length} recorded capacity-scan evidence directories (${score.captures.join(", ")}); the verdict table is recomputed from each capture's raw files at this revision and converted by the product's own capacityEvidenceFindings`,
    metric: negatives.length === 0 ? "recall-only" : positives.length === 0 ? "specificity-only" : "precision-recall-f1",
    population: { positives: positives.length, negatives: negatives.length, liveNotScored: 0, noRuleGaps: 0 },
    confusion: detectionMetrics({ tp: caught, fn: positives.length - caught, fp: negatives.length - cleared, tn: cleared }),
    rows: score.rows.map((r) => ({ id: r.id, kind: r.kind, pass: r.pass, detail: r.detail })),
    evidence: positives.flatMap((r) => (r.finding ? [{ rowId: r.id, finding: r.finding }] : [])),
    pairing: { masking: { state: "excluded", reason: "each row is scored on one measurement of one capture: a finding counts for a row only when its location is that row's subject and its evidence cites the place the contract states that metric's budget (src/m7-capacity-corpus.ts#overBudgetFinding), so no finding is relevant to two rows, and an over-budget finding no row claims is reported as a problem" } },
    provenance: {
      producer: "src/capacity-findings.ts#capacityEvidenceFindings over src/capacity-artifact.ts#normalizeCapacityEvidence, via src/m7-capacity-corpus.ts#scoreM7CapacityCorpus",
      tool: "Harvey's capacity collectors against the loopback fixture (recorded captures, src/scan/__fixtures__/m7-capacity/PROVENANCE.md); verdict rule and finding converter at this revision",
      inputs: [digestTree(M7_CAPACITY_CAPTURES), digestFile("src/capacity-artifact.ts"), digestFile("src/capacity-findings.ts")],
      command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json",
      cadence: VERIFY_CADENCE,
    },
    doesNotEstablish: [
      "that a live load run measures a real application correctly — the captures are recordings of the loopback fixture, re-made only by recording them again; the collectors are held to the fixture's own oracle by src/capacity-evidence.test.ts",
      "how often a real capacity defect is over a real contract's budget: a verdict compares a measurement with the number the engagement contract states, so these rates are properties of the planted defects and the fixture contract",
      `anything about the metrics the captures judged and no row labels (${score.unlabelledMetrics.join(", ") || "none"}), or the metrics no capture judged at all (${score.unjudgedMetrics.join(", ") || "none"}; query plans need a database)`,
      "the same producer at the connected tier, where the contract authorizes a connected target — reported under M7/connected and not scored here",
      NOT_OTHER_TIERS,
    ],
    plain: {
      measured: `${positives.length} planted over-budget measurements and ${negatives.length} healthy twins, taken from ${score.captures.length} recorded load tests of a test fixture.`,
      source: `Recalculated from the recorded load tests. ${plainCadence({ kind: "verify" })}`,
      change: "New recordings, a change to the verdict rules or different budgets would change these figures.",
      standIns: [],
      limits: [
        "It does not show that a live load test measures a real application correctly; the figures come from recordings of a test fixture.",
        "It is not a rate for real capacity defects: each verdict compares a measurement with the budget the engagement contract states.",
        "It says nothing about measurements that no planted example labels, or that no recording judged; query plans need a database.",
        "The same check at the connected tier is reported there and not scored here.",
        NOT_OTHER_TIERS_PLAIN,
      ],
    },
    problems,
  };
}

// ---------------------------------------------------------------------------------------------
// M10 paid — the opt-in semantic classifier (GitLab #1118)
// ---------------------------------------------------------------------------------------------

/**
 * What separates m10:data-map at the paid tier from the free one is the semantic pass (#855): a
 * model reads the names and types of the columns the dictionary left unclassified. Its answers are
 * the model's, so a score needs a recorded response of the real classifier over a labelled set of
 * columns, replayed through classifyWithFallback and dataMapToFindings the way the Stryker and
 * capacity captures are. No such recording exists, and none is written by hand here: a response
 * authored by the person who wrote the answer key would score the key against itself.
 */
function m10PaidObservation(producerIds: readonly string[], measuredAt: string): NotAssessedObservation {
  return {
    state: "not-assessed",
    id: "M10/paid/semantic-classifier-no-recorded-response",
    module: "M10",
    tier: "paid",
    observation: "the paid M10 tier is the opt-in semantic classifier (tools/pii-classify.mjs, --semantic with ANTHROPIC_API_KEY): a model classifies the columns the name dictionary left unresolved, and dataMapToFindings delivers them marked semantic",
    population: { producers: producerIds.length, positives: 0, negatives: 0 },
    producerIds,
    rowIds: [],
    reason: {
      kind: "empirical",
      claim: "no recorded response of the semantic classifier is committed, so there is no labelled set of dictionary-unresolved columns (regulated data under a non-obvious name, and benign twins) that it was scored on, and no rate is quoted. Recording one calls the paid Anthropic API under the operator's key (GitLab #3326)",
      provenance: `MEASURED ${measuredAt} — src/scan/__fixtures__/m10-semantic/response.json does not exist; TRIED 2026-12-22: ANTHROPIC_API_KEY was unset in the recording session, so createAnthropicSemanticClassifier refuses to build`,
      falsifier: "test -f tools/pii-classify.mjs || exit 127; test -f src/scan/__fixtures__/m10-semantic/response.json && exit 0; exit 1",
    },
    substituteGates: [{ what: "tools/pii-classify.test.ts — the response parser, the confidence clamp and the dictionary-first merge, against scripted responses; it says nothing about what the model answers", cadence: "pnpm verify (light vitest suite, every PR + every local push)" }],
    doesNotEstablish: ["any rate — nothing the model answered was scored", "the free tier's name and type classifier, which is scored under M10/free", NOT_OTHER_TIERS],
    plain: {
      measured: "The optional paid step in which an AI model classifies the database columns that the name dictionary could not.",
      source: "No answer from the model has been recorded for scoring.",
      change: "Recording the model's answers over a labelled set of columns would let a rate be quoted.",
      why: "No recorded answer of the model exists to score, so no rate is quoted.",
      standIns: [`A test of how answers are read, using scripted answers; it says nothing about what the model answers. ${plainCadence({ kind: "verify" })}`],
      limits: ["No rate: nothing the model answered was scored.", "It says nothing about the free name and type classifier, which has its own row.", NOT_OTHER_TIERS_PLAIN],
    },
    problems: [],
  };
}

// ---------------------------------------------------------------------------------------------
// The build
// ---------------------------------------------------------------------------------------------

function cellProducers(bindings: readonly ProductionProducerBinding[], module: AuditModule, tier: ProducerTier): string[] {
  return bindings
    .filter((b) => b.populationClass === "true-finding-producer" && b.modules.includes(module) && b.tiers.includes(tier))
    .map((b) => b.id)
    .sort(byText);
}

/** GitLab #3420: a cell with a registered detector, or a finding family of one, that nothing scores is partly scored whatever its rows say. */
function cellState(observations: readonly EffectivenessObservation[], coverage: CellCoverage): EffectivenessCellState {
  const state = rowsState(observations);
  if (coverage.unscored.length === 0) return state;
  return state === "scored" ? "partially-scored" : state === "scored-by-venue" ? "partially-scored-by-venue" : state;
}

function rowsState(observations: readonly EffectivenessObservation[]): EffectivenessCellState {
  const states = new Set(observations.map((o) => o.state).filter((s) => s !== "not-applicable"));
  if (states.size === 0) return "not-applicable";
  if (states.has("scored")) return states.size === 1 ? "scored" : "partially-scored";
  // A venue that scores some of a cell's rows while others have no verdict anywhere is not the whole cell (PR 244 review, 244-R1-1).
  if (states.has("scored-by-venue")) return states.size === 1 ? "scored-by-venue" : "partially-scored-by-venue";
  return "not-assessed";
}

/**
 * GitLab #3421: a one-sided row keeps its counts and drops every rate its empty side gives no measure
 * of. The metric is read off the population, overriding one a producer states by hand.
 */
function withAllowedRates(o: EffectivenessObservation): EffectivenessObservation {
  if (o.state !== "scored") return o;
  const { positives, negatives } = o.population;
  if (positives > 0 && negatives > 0) return o;
  const { tp, fp, tn, fn, recall } = o.confusion;
  return negatives === 0 ? { ...o, metric: "recall-only", confusion: { tp, fp, tn, fn, recall } } : { ...o, metric: "specificity-only", confusion: { tp, fp, tn, fn } };
}

const implementationNames = (binding: ProductionProducerBinding): string[] => binding.implementations.map((i) => i.symbol);

/**
 * What each row scores of the registered detectors. A scored row is credited from the findings that satisfied it. A
 * row a venue scores holds no findings here: a registered gate is credited through the inventory's own link between
 * its answer-key rows and the producers, and a venue that is a test file with the detectors it runs.
 */
function withCredits(root: string, bindings: readonly ProductionProducerBinding[], corpus: readonly CorpusEntry[]): (o: EffectivenessObservation) => EffectivenessObservation {
  const attribute = findingAttributor(root, bindings);
  const positives = new Set(ids(corpus.filter((e) => e.kind === "positive")));
  return (o) => {
    if (o.state === "scored") {
      const { evidence, ...rest } = o;
      return { ...rest, credits: familyCredits(evidence ?? [], attribute) };
    }
    if (o.state !== "scored-by-venue") return o;
    const planted = o.rowIds.filter((id) => positives.has(id));
    const gateId = /^src\/cli\/([\w-]+)\.ts$/.exec(o.venue.invokes)?.[1];
    const credits = bindings.filter((b) => b.populationClass === "true-finding-producer").flatMap((b) => b.findingFamilies.filter((entry) => entry.kind === "finding").flatMap((entry): FamilyCredit[] => {
      const familyId = familyIdentity(b.id, entry);
      const rowIds = gateId ? planted.filter((id) => familyGateLinks(bindings)[`${familyId}=>${gateId}`]?.includes(id)) : o.runs?.includes(b.id) ? planted : [];
      return rowIds.length > 0 ? [{ producerId: b.id, familyId, rowIds }] : [];
    }));
    return { ...o, credits };
  };
}

export function buildEffectivenessResult(inputs: EffectivenessResultInputs = {}): EffectivenessResult {
  const root = inputs.root ?? REPO_ROOT;
  const corpus = inputs.corpus ?? CORPUS;
  const committedIsDefault = inputs.committedFindings === undefined;
  const committed = inputs.committedFindings ?? committedScanFindings();
  const tiered = committed.filter((f) => f.precisionTier !== undefined);
  const bindings = inputs.bindings ?? effectivenessProducerBindings(root);
  const gates = inputs.scoredGates ?? SCORED_GATES;
  const measuredAt = isoDate(inputs.now ?? new Date());
  const producersAt = (module: AuditModule, tier: ProducerTier) => cellProducers(bindings, module, tier);
  const rowsOf = (module: AuditModule, predicate: (e: CorpusEntry) => boolean = () => true) => corpus.filter((e) => moduleOf(e) === module && predicate(e));
  const artifactProvenance = (producer: string): EffectivenessProvenance => ({
    producer,
    tool: "committed offline scan of targets/calibration (src/cli/dry-run.ts), kept honest by heavy:dry-run-drift",
    inputs: committedIsDefault ? [digestFile(COMMITTED_ARTIFACT)] : [{ path: `${COMMITTED_ARTIFACT} (substituted in-process: sha256 of the finding array)`, sha256: digestFindings(committed) }],
    command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json",
    cadence: `${VERIFY_CADENCE}; the artifact is regenerated by .gitlab-ci.yml heavy:dry-run-drift`,
  });
  const artifactRow = (id: string, module: AuditModule, entries: CorpusEntry[], producer: string, observation: string, doesNotEstablish: readonly string[], plain: { measured: string; limits: readonly string[]; why?: string; change?: string }, unpaired?: PairingSpec["unpaired"]): ScoredObservation =>
    observe({ id, module, tier: "free", observation, rows: buildCoverageMatrix([...tiered], entries).rows, provenance: artifactProvenance(producer), pairing: { pairs: [{ findings: tiered, entries }], ...(unpaired ? { unpaired } : {}) }, doesNotEstablish: [CORPUS_NOT_FIELD, ...doesNotEstablish, NOT_OTHER_TIERS, NOT_UNLISTED_PRODUCERS], plain: { measured: plain.measured, source: `${SAVED_SCAN_SOURCE} ${plainCadence({ kind: "verify" })}`, change: plain.change ?? DETECTOR_CHANGE, ...(plain.why ? { why: plain.why } : {}), standIns: [], limits: [CORPUS_NOT_FIELD_PLAIN, ...plain.limits, NOT_OTHER_TIERS_PLAIN, NOT_UNLISTED_PRODUCERS_PLAIN] } });

  const observations: EffectivenessObservation[] = [];

  // --- M1 ---
  observations.push(...m1Observations(root, corpus, committed, committedIsDefault, gates));
  // Rows that carry an EXPLICIT `module: "M1"` (the exception-flow detector's auth-boundary family,
  // #1929) fall outside mechanicalCorpus()'s `module === undefined` filter. Since #1447 the live gate
  // scores them in its own named block (m1TaggedMechanicalCorpus); this row scores the same rows
  // against the committed offline scan, a different producer run.
  const m1Tagged = corpus.filter((e) => e.module === "M1");
  if (m1Tagged.length) observations.push(artifactRow("M1/free/module-tagged-rows-committed-artifact", "M1", m1Tagged, "src/detectors/m5-exception-flow.ts (M1EXC-* auth-boundary family) via the committed dry-run", `${m1Tagged.length} explicitly M1-tagged answer-key rows, scored against the committed offline scan (validate-calibration scores the same rows live in its own M1-tagged block, #1447)`, ["the live gate's verdict — this row reads the committed artifact; the live scan of these rows is validate-calibration's M1-tagged block (#1447), whose result this row does not carry", "precision of the auth-boundary family — see the unpaired reason on this row"], {
    measured: `${m1Tagged.length} planted items for the security checks around error handling, scored against a saved scan.`,
    limits: ["It is not the verdict of a live scan; this row reads a saved scan.", "The share of flagged items that were real is not measured; the reason is stated with this row."],
    why: "The answer key has planted defects for this family and no harmless lookalike counted under this module, so only the share caught is measured.",
    change: "Counting a harmless lookalike under this module would let the share of flagged items that were real be measured.",
  }, { side: "negatives", reason: M1_TAGGED_UNPAIRED }));
  observations.push(...heuristicObservations(root, gates));
  observations.push(gateBoundObservation(root, gates.find((g) => g.id === "validate-connected"), "validate-connected", {
    module: "M1", tier: "connected", id: "M1/connected/live-tier-corpus", producerIds: producersAt("M1", "connected"), rows: venueScoredRows("validate-connected", liveRows(corpus, "M1")),
    what: "live-tier M1 rows (local and connected venues: Postgres state, PostgREST allow-list) scored only against a running stack by validate-connected", subject: "Database security examples that can only be scored against a running database", issue: "#887", measuredAt,
  }));
  // The live rows validate-connected reads and prints NOT SCORED on every run: their venue is one its job does not stand up.
  const m1VenueScored = new Set(ids(venueScoredRows("validate-connected", liveRows(corpus, "M1"))));
  const m1NoVenue = liveRows(corpus, "M1").filter((e) => !m1VenueScored.has(e.id));
  if (m1NoVenue.length) {
    const tiers = [...new Set(m1NoVenue.map((e) => String(e.expectedTier)))].sort(byText).join(", ");
    observations.push(venueUnscoredObservation({
      module: "M1", tier: "connected", id: "M1/connected/hosted-venue-rows", producerIds: producersAt("M1", "connected"), rows: m1NoVenue,
      observation: `${m1NoVenue.length} live-tier M1 row(s) whose venue (${tiers}: the Management API's GoTrue auth config) validate-connected's job does not stand up; the gate lists each as NOT SCORED`,
      reason: {
        kind: "empirical",
        claim: `validate-connected is the only scorer for these ${m1NoVenue.length} row(s) and its run has no ${tiers} venue (a hosted project and a Management API token), so it prints each as NOT SCORED and no rate is quoted (GitLab #3344)`,
        provenance: `MEASURED ${measuredAt} — src/cli/validate-connected.ts adds the venues ${(gateSourceVenues(root, "validate-connected") ?? []).join(" and ")} to its run and no other; the heavy:connected run of 2026-12-22 (GitLab job 19210721165) printed these rows as SKIP and "Scored 20/24; 0 failing; 4 not scored."`,
        falsifier: `test -f src/cli/validate-connected.ts || exit 127; grep -q 'venues.add("hosted")' src/cli/validate-connected.ts && exit 0; exit 1`,
      },
      substituteGates: [],
      doesNotEstablish: ["any rate — no run on any cadence gives these rows a verdict", NOT_OTHER_TIERS, NOT_UNLISTED_PRODUCERS],
      plain: {
        measured: `${m1NoVenue.length} planted items about a hosted database project's sign-in settings.`,
        source: "The planted examples are in Harvey's answer key; no scheduled check gives them a result.",
        change: "A live check that sets up a hosted project would score them.",
        why: "These examples need a hosted database project, which the scheduled live check does not set up, so it skips them and no rate is quoted.",
        standIns: [],
        limits: ["No rate: no scheduled run gives these examples a verdict.", NOT_OTHER_TIERS_PLAIN, NOT_UNLISTED_PRODUCERS_PLAIN],
      },
    }));
  }
  observations.push(gateBoundObservation(root, gates.find((g) => g.id === "validate-semantic"), "validate-semantic", {
    module: "M1", tier: "paid", id: "M1/paid/semantic-recorded-pass", producerIds: producersAt("M1", "paid"),
    rows: SEMANTIC_CORPUS.flatMap((t) => t.entries).map((e): CorpusEntry => ({ id: e.id, kind: e.kind, cls: e.cls, location: e.locations[0] ?? "", match: e.match, note: e.note })),
    what: "the paid LLM pass is an interactive vuln-scan/triage skill pair with no orchestrated self-emit path; validate-semantic scores its recorded M1.pass.json artifacts against the semantic answer keys", subject: "The paid AI review of security findings, scored from recorded review results", issue: "#1270", measuredAt,
  }));

  // --- M2 ---
  const parity = parityVerdict([...corpus]);
  const m2Exemption = parity.exempt.find((e) => e.module === "M2")?.exemption;
  // GitLab #1118: the labelled route population on targets/vuln-seam-app, scored from a recorded live probe run; the gates that
  // stood in for a score stay on the producers that still have no population.
  observations.push(...m2DynamicObservations({ root, producerIds: producersAt("M2", "dynamic"), producers: m2ProducerRegistrations(bindings), substituteGates: (m2Exemption?.substituteGates ?? []).map((g) => ({ what: g.what, cadence: describeCadence(g.cadence), ...(g.plain ? { plain: `${g.plain} ${plainCadence(g.cadence)}` } : {}) })), measuredAt, cadence: `${VERIFY_CADENCE}; src/effectiveness-m2-dynamic.test.ts replays the recording through the probes` }));

  // --- M3 ---
  observations.push(fromModuleScore(scoreM3FactCorpus(corpus), "M3", "free", "the three deterministic boolean sub-signals (truck-factor-1, co-change coupling edge, AI-provenance + high churn) scored over the committed real vitals capture", `${VERIFY_CADENCE} (src/hotspot-scan.test.ts scores the same rows)`, [CORPUS_NOT_FIELD, "hotspot RANK precision — a rank is an ordering over a continuous score, not a true/false finding, and m3.entries.ts deliberately models none", NOT_OTHER_TIERS], {
    measured: "Three yes-or-no hotspot signals (a single author, files that change together, heavily changed AI-assisted code), scored over a recorded analysis.",
    source: `Recalculated from a recorded hotspot analysis. ${plainCadence({ kind: "verify" })}`,
    change: DETECTOR_CHANGE,
    standIns: [],
    limits: [CORPUS_NOT_FIELD_PLAIN, "It does not measure how well the ranking orders hotspots, only the three signals.", NOT_OTHER_TIERS_PLAIN],
  }));

  observations.push(fromModuleScore(scoreM3TrendCorpus(corpus), "M3", "free", "the health-trend finding scored over two recorded second analyses of one seeded repository: one with a degrading file, one whose scores slip below vitals' degrading threshold", `${VERIFY_CADENCE} (src/hotspot-scan.test.ts scores the same rows)`, [CORPUS_NOT_FIELD, "vitals' own trend calculation — the recordings hold its answer, and only Harvey's reading of it is scored", NOT_OTHER_TIERS], {
    measured: "Whether falling code health is reported, from two recorded repeat analyses: one where a file got worse and one where scores barely moved.",
    source: `Recalculated from recorded repeat analyses. ${plainCadence({ kind: "verify" })}`,
    change: DETECTOR_CHANGE,
    standIns: [],
    limits: [CORPUS_NOT_FIELD_PLAIN, "It does not measure how the outside analysis tool decides that a file got worse, only how its answer is reported.", NOT_OTHER_TIERS_PLAIN],
  }));

  // --- M4 ---
  const m4 = scoreM4DivergedCorpus(corpus);
  observations.push(fromModuleScore(m4, "M4", "free", `the #360/#809 diverged-clone passes run over targets/calibration/dup (${m4.entries.filter((e) => e.kind === "positive").length} planted positives, drifted copies and copies differing only in data, and the diverged passes' own negatives)`, `${VERIFY_CADENCE} (src/quality-scan.test.ts scores the same rows beside jscpd)`, [CORPUS_NOT_FIELD, "jscpd exact-match clone recall — those rows need a live jscpd child and are reported under M4/free/jscpd-live-venue", NOT_OTHER_TIERS], {
    measured: "Planted copies of code that have drifted apart or that differ only in their texts and links, and harmless lookalikes, run through the detector.",
    source: `Calculated by running the detector over fixed code examples. ${plainCadence({ kind: "verify" })}`,
    change: DETECTOR_CHANGE,
    standIns: [],
    limits: [CORPUS_NOT_FIELD_PLAIN, "Copies found by the copy detector are not covered here; they have their own row.", NOT_OTHER_TIERS_PLAIN],
  }));
  const jscpdRows = m4JscpdRows(corpus);
  observations.push({
    state: "scored-by-venue",
    id: "M4/free/jscpd-live-venue",
    module: "M4",
    tier: "free",
    observation: `${jscpdRows.filter((e) => e.kind === "positive").length} jscpd exact-match clone positives (plus the aggregate disclosure) and ${jscpdRows.filter((e) => e.kind === "negative").length} jscpd-class negatives (generated, boilerplate, sub-floor) scored by running jscpd live over targets/calibration/dup`,
    venue: { what: "src/quality-scan.test.ts spawns node_modules/.bin/jscpd over targets/calibration/dup, maps the report with jscpdToFindings and scores every M4 row with buildCoverageMatrix", invokes: "src/quality-scan.test.ts", cadence: "pnpm verify (light vitest suite, every PR + every local push)" },
    population: { positives: jscpdRows.filter((e) => e.kind === "positive").length, negatives: jscpdRows.filter((e) => e.kind === "negative").length },
    rowIds: ids(jscpdRows),
    runs: ["quality:jscpd"],
    doesNotEstablish: ["any rate — this result carries the population, the venue carries the verdict", NOT_OTHER_TIERS],
    plain: {
      measured: "Planted exact copies of code and harmless lookalikes, scored by running the copy detector live.",
      source: `Scored by a live test of the copy detector. ${plainCadence({ kind: "verify" })}`,
      change: VENUE_CHANGE,
      standIns: [`A live test of the copy detector. ${plainCadence({ kind: "verify" })}`],
      limits: [NO_RATE_HERE_PLAIN, NOT_OTHER_TIERS_PLAIN],
    },
  });

  // --- M5 ---
  const knipIds = new Set(m4m5Entries.filter((e) => e.module === "M5").map((e) => e.id));
  const m5Static = rowsOf("M5", (e) => !knipIds.has(e.id));
  observations.push(artifactRow("M5/free/static-detectors-committed-artifact", "M5", m5Static, "src/scan/mechanical-engine-registry.ts structural-ast M5 detectors (exception flow, type escape, hardcoded deployment, polyglot quality, unused CSS) via the committed dry-run", `${m5Static.length} M5 answer-key rows for the pure-source M5 detectors scored against the committed offline scan`, ["knip dead-code recall — see M5/free/knip-corpus-rows"], { measured: `${m5Static.length} planted items for the slop and dead-code detectors that read source files, scored against a saved scan.`, limits: ["Dead code found by the external unused-code tool is not covered here; it has its own row."] }));
  const knipRows = rowsOf("M5", (e) => knipIds.has(e.id));
  // #1448: scored by validate-calibration's M5 knip block (src/scan/knip-calibration.ts), which runs the real
  // quality-scan CLI over targets/calibration's dead/ + pages/ subtree. dry-run still runs no knip, so the
  // committed artifact carries none of these findings; the venue, not the artifact, holds their verdict.
  observations.push(gateBoundObservation(root, gates.find((g) => g.id === "validate-calibration"), "validate-calibration", {
    module: "M5", tier: "free", id: "M5/free/knip-corpus-rows", producerIds: producersAt("M5", "free").filter((id) => id === "quality:knip"), rows: knipRows,
    what: "the knip dead-code rows (dead/orphan.ts, dead/never-imported.ts and their framework-magic, dynamic-reference and public-API negatives), scored by validate-calibration's M5 knip block running the real quality-scan CLI over targets/calibration's dead/ and pages/ subtree; dry-run runs no knip", subject: "Planted unused files and harmless lookalikes, scored by running the external unused-code tool", issue: "#1448", measuredAt,
  }));

  // --- M6 ---
  const m6 = scoreM6IndicatorCorpus(corpus.filter((e) => e.module === "M6" && m6HandrolledEntries.some((h) => h.id === e.id)));
  observations.push(observe({
    id: "M6/free/indicator-corpus",
    module: "M6",
    tier: "free",
    observation: `${m6.positivesTotal} indicator-class positives and ${m6.negativesTotal} benign twins run through the live detectHandrolledFindings over its committed fixtures; ${m6.classesDeclared} indicator classes declared by src/detectors/handrolled.ts, ${m6.uncovered.length} uncovered`,
    rows: m6.rows,
    evidence: passingEvidence(m6.pairs, m6.rows),
    pairing: { excluded: "each indicator row runs detectHandrolledFindings over its own fixture directory, path-prefixed with the row's location (src/scan/m6-indicator-corpus.ts), so no finding is relevant to two rows" },
    provenance: { producer: "src/detectors/handrolled.ts#detectHandrolledFindings via src/scan/m6-indicator-corpus.ts#scoreM6IndicatorCorpus", tool: "Harvey M6 indicator detector at this revision (pure TypeScript)", inputs: [digestTree("src/detectors/__fixtures__/handrolled"), digestFile("src/detectors/handrolled.ts")], command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json", cadence: `${VERIFY_CADENCE} (src/scan/m6-indicator-corpus.test.ts) and the live validate-calibration M6 block` },
    doesNotEstablish: [CORPUS_NOT_FIELD, "paid-tier M6 triage quality — indicators are non-grading free-tier signals", NOT_OTHER_TIERS],
    plain: {
      measured: `${m6.positivesTotal} planted simplification indicators and ${m6.negativesTotal} harmless twins run through the detector.`,
      source: `Calculated by running the detector over fixed code examples. ${plainCadence({ kind: "verify" })}`,
      change: DETECTOR_CHANGE,
      standIns: [],
      limits: [CORPUS_NOT_FIELD_PLAIN, "It does not measure the paid review of these indicators, which do not affect any grade.", NOT_OTHER_TIERS_PLAIN],
    },
    extraProblems: m6.uncovered.length ? [`${m6.uncovered.length} declared indicator class(es) with no positive row: ${m6.uncovered.join(", ")}`] : [],
  }));
  const m6Disclosure = rowsOf("M6", (e) => !m6HandrolledEntries.some((h) => h.id === e.id));
  if (m6Disclosure.length) observations.push(artifactRow("M6/free/source-coverage-disclosure-committed-artifact", "M6", m6Disclosure, "src/scan/polyglot-quality.ts#detectM6PolyglotCoverageFindings via the committed dry-run", `${m6Disclosure.length} M6 source-coverage disclosure row(s) — the NotAssessed row a non-JavaScript population must receive — scored against the committed offline scan`, ["indicator recall — see M6/free/indicator-corpus", "specificity of the disclosure — see the unpaired reason on this row"], {
    measured: "The notice that must appear when a repository holds a language the detector does not read, scored against a saved scan.",
    limits: ["It does not measure the simplification indicators; they have their own row.", "Whether the notice wrongly appears is not measured; the reason is stated with this row."],
    why: "The answer key has no second sample without the unread language, so only whether the notice appears is measured.",
    change: "Adding a second sample without that language would let a wrongly shown notice be measured.",
  }, { side: "negatives", reason: M6_DISCLOSURE_UNPAIRED }));

  // --- M7 ---
  observations.push(fromModuleScore(scoreM7OwaspCorpus(corpus), "M7", "free", "the OWASP Node blocking-event-loop row run through the live perf-code detector over its committed calibration fixture", `${VERIFY_CADENCE} (calibration.test.ts #1203 scores the same row)`, [CORPUS_NOT_FIELD, "M7 code-tier precision — that is M7/free/heuristic-corpus; this class's benign shapes are asserted only by src/detectors/perf-code.test.ts (see the unpaired reason on this row)", NOT_OTHER_TIERS], {
    measured: "One planted blocking-call defect in server code, run through the performance detector.",
    source: `Calculated by running the detector over a fixed code example. ${plainCadence({ kind: "verify" })}`,
    change: "Adding a harmless lookalike to the answer key would let the share of flagged items that were real be measured.",
    why: "No harmless lookalike is scored for this check: its harmless shapes are tried only by a separate test. So only the share caught is measured.",
    standIns: [],
    limits: [CORPUS_NOT_FIELD_PLAIN, "It does not measure how often this check is right about what it flags; the reason is stated with this row.", NOT_OTHER_TIERS_PLAIN],
  }, undefined, { side: "negatives", reason: M7_OWASP_UNPAIRED }));
  observations.push(gateBoundObservation(root, gates.find((g) => g.id === "validate-connected"), "validate-connected", {
    module: "M7", tier: "connected", id: "M7/connected/live-advisor-corpus", producerIds: producersAt("M7", "connected"), rows: venueScoredRows("validate-connected", m7LiveAdvisorRows(corpus)),
    what: "Splinter performance-advisor rows (unindexed FK, auth_rls_initplan, unused index) fire only against a live Postgres; src/perf-scan.test.ts proves the modelled report maps but marks every positive NOT SCORED", subject: "Planted database performance problems that the database adviser reports only on a running database", issue: "#887", measuredAt,
  }));
  // The advisor rows validate-connected never reads: they declare no live tier, so its corpus filter drops them.
  const m7VenueScored = new Set(ids(venueScoredRows("validate-connected", m7LiveAdvisorRows(corpus))));
  const m7Unread = m7LiveAdvisorRows(corpus).filter((e) => !m7VenueScored.has(e.id));
  if (m7Unread.length) {
    observations.push(venueUnscoredObservation({
      module: "M7", tier: "connected", id: "M7/connected/advisor-benign-twins-no-live-tier", producerIds: producersAt("M7", "connected"), rows: m7Unread,
      observation: `${m7Unread.length} Splinter performance-advisor row(s) (${ids(m7Unread).join(", ")}) that declare no live tier, so validate-connected does not read them; they are exercised only against a hand-modelled advisor report`,
      reason: {
        kind: "empirical",
        claim: `validate-connected is the only live scorer of the M7 advisor rows and does not read these ${m7Unread.length}: the answer key gives them no live tier, so no run scores a benign twin against a live Postgres and the connected M7 venue is recall only (GitLab #3343)`,
        provenance: `MEASURED ${measuredAt} — src/scan/calibration/m7.entries.ts declares no expectedTier on ${ids(m7Unread).join(", ")}, and src/cli/validate-connected.ts keeps only rows with a live tier; the heavy:connected run of 2026-12-22 (GitLab job 19210721165) lists three M7 rows, all positives`,
        falsifier: `test -f src/scan/calibration/m7.entries.ts || exit 127; grep -A7 'id: "M7-N-' src/scan/calibration/m7.entries.ts | grep -Eq 'expectedTier: "(local|connected)"' && exit 0; exit 1`,
      },
      substituteGates: [{ what: "src/perf-scan.test.ts — the three twins draw no finding from a modelled advisor report (a report its author wrote, not a live pull)", cadence: "pnpm verify — the light suite runs src/perf-scan.test.ts" }],
      doesNotEstablish: ["M7 connected precision — no live run reads a benign twin", NOT_OTHER_TIERS, NOT_UNLISTED_PRODUCERS],
      plain: {
        measured: `${m7Unread.length} harmless lookalikes of database performance problems that the live check does not read.`,
        source: "The lookalikes are in Harvey's answer key; they are exercised only against a hand-written sample of the database adviser's report.",
        change: "Marking them for the live check would let wrong flags be measured.",
        why: "The live check does not read these lookalikes, so on a live database only the share caught is measured.",
        standIns: ["A test shows they draw no finding from a hand-written sample report. It runs every time a change to Harvey is tested."],
        limits: ["It does not measure wrong flags on a live database.", NOT_OTHER_TIERS_PLAIN, NOT_UNLISTED_PRODUCERS_PLAIN],
      },
    }));
  }

  observations.push(m7CapacityObservation(inputs.capacityCapturesDir));

  // --- M8 ---
  const vacuousIds = new Set(m8VacuousPolyglotEntries.map((e) => e.id));
  observations.push(artifactRow("M8/free/vacuous-assertion-committed-artifact", "M8", rowsOf("M8", (e) => vacuousIds.has(e.id)), "src/detectors/m8-vacuous-assertion.ts#detectM8VacuousAssertionFindings via the committed dry-run", "the source-level vacuous-assertion rows (JS/TS and Python) scored against the committed offline scan", ["test-intent precision — see M8/free/heuristic-corpus"], { measured: "Planted tests that assert nothing, in JavaScript, TypeScript and Python, scored against a saved scan.", limits: ["It does not measure the other test-quality checks; they have their own row."] }));
  observations.push(fromModuleScore(scoreM8CaptureCorpus(corpus), "M8", "connected", "the recorded Stryker 9.6.1 captures of targets/calibration/test-quality mapped through the product's survivingMutantFindings / vacuousTestFindings; tiers stamped from each finding's own confidence", `${VERIFY_CADENCE} (src/mutation-scan.test.ts asserts the same captures)`, ["mutation-score accuracy on a live target — the capture is a recording, re-made only by `npx stryker run` over the fixture", "the product's precision tiering — M8 report findings carry no precisionTier, so the scorer stamps one from each finding's confidence (Confirmed → high, else review) to make them scoreable", "deletion-survival — see M8/connected/stub-check-venue", NOT_OTHER_TIERS], {
    measured: "Recorded results of a mutation-testing tool over planted weak tests, read through Harvey's own conversion.",
    source: `Recalculated from a recorded run. ${plainCadence({ kind: "verify" })}`,
    change: "A new recording or a change to the conversion would change these figures.",
    standIns: [],
    limits: ["It is a recording of a mutation-testing run, not a live run on your code.", "These findings carry no precision level of their own, so one was assigned from the confidence of each so it could be scored.", "It does not measure whether deleting code goes unnoticed; that has its own row.", NOT_OTHER_TIERS_PLAIN],
  }));
  for (const tier of ["free", "connected"] as const) {
    const suite = scoreM8SuiteAbsenceCorpus(tier, corpus);
    observations.push(observe({
      id: `M8/${tier}/${suite.id}`,
      module: "M8",
      tier,
      observation: `planted project trees under src/scan/__fixtures__/m8-suite-absence/${tier} run through the suite-absence decision of a single package and of a workspace member`,
      rows: suite.rows,
      provenance: { producer: suite.producer, tool: suite.tool, inputs: suite.inputs, command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json", cadence: VERIFY_CADENCE },
      pairing: { pairs: suite.pairs },
      doesNotEstablish: [
        "field precision or recall: each planted tree is one case, not every catalogued false-alarm shape of this check has a lookalike here, and the rates are properties of the answer key's positive:negative ratio",
        `${tier === "free" ? "a tests/ folder and package.json runner settings are planted as single projects only at the connected tier" : "a test/ folder, a runner configuration file, a test folder of helpers alone and the guard for a suite at the repository root are planted only at the free tier"}`,
        "that a tested single project is never reported as having no suite: one whose tests are not recognised by name or folder still is when no runner settings are recognised and no script named test hands a known runner settings or files in a form that is read (known defect)",
        "that an untested project with runner settings is reported as having no suite: it is reported as not assessed",
        "that a counted file under test/ or tests/ is a test: a helper there holding a test-case call or a non-constant assertion is counted",
        "that a folder-only file importing a known runner and read as no test means a suite: it is reported as not assessed, a setup file in an untested project included; neither that state nor a runner's call forms are planted",
        "that a lone test file is found when its checks are neither expect or assert calls nor ava, tap or tape methods on the test callback's parameter or the runner's import, nor in a local file it names by a relative path written as text, one starting ./ or ../ after from or import or given to any call (a bare . or .. only to from, import, require, requireActual or importActual; a load whose statement binds names never used is passed over), or one reached from such a file where that file is named or placed as a test or only lists loads and exports, up to 64 files and 4 MB, past which the suite reads as not assessed (a helper loaded through a path alias, a package name or a path built as the test runs; one behind a file outside the test places that declares or does anything of its own, uses await or async, or is over 64 KB; and a check in a followed file written another way, such as tap's t handed in, should, supertest's expect, expect.soft, a dynamically imported assert, a process exit or a throw in a file outside the test places, for example): it can read as a placeholder and the suite as absent",
        "that a single project whose only test file is a placeholder is reported as having no suite: it is reported as not assessed when a folder-only file imports a known runner, or when runner settings or the script named test choose test files",
        "a package inside a multi-package repository beyond the planted trees: its test script, package.json runner settings and own runner settings files are read only for whether they choose test files, and settings at the repository root are not read for this verdict",
        "that a test command is read for the files it chooses when it starts its runner other than directly or through npx, bunx, npm, pnpm, yarn, node, sh, a shell file of the package, run-s, npm-run-all, c8, nyc, dotenv, env-cmd or cross-env (any other launcher, a script file in another language, or a launcher option taking a separate value other than --reporter and --loglevel), or points npm, pnpm or yarn at other packages; none of these starts, nor a jest file pattern, is planted",
        "the guard for suites in child workspaces and the census walk of src/cli/mutation-scan.ts, which are not run here, so neither that guard nor that a full run reaches the decision is tried",
        "a target with a Stryker configuration — no planted tree holds one",
        NOT_OTHER_TIERS,
      ],
      plain: {
      measured: "Planted projects with no automated tests, and harmless lookalikes that have them, run through Harvey's check for a missing test suite.",
      source: `Calculated by running the check over fixed example projects. ${plainCadence({ kind: "verify" })}`,
      change: DETECTOR_CHANGE,
      standIns: [],
      limits: [
        "It is not a rate for real repositories: the example projects include harmless lookalikes for only some of the known false-alarm shapes, so these rates reflect how the examples were built.",
        tier === "free"
          ? "Tried here are a single project with tests in a folder named test, without the usual test or spec name ending, one whose test tool's settings file names its own test files, a package scanned alone whose tests are kept at the top of its repository, and an untested project with only helper files in a test folder."
          : "Tried here are a single project with tests in a folder named tests, without the usual test or spec name ending, and one whose package settings name its own test files. A package scanned alone whose tests are kept at the top of its repository is not tried here.",
        "A tested project can still be reported as having no test suite when Harvey does not recognise its tests by name, folder or content and nothing it reads says the test tool may run other files. A file named test at the top of the project, or a folder named spec without the usual test or spec name ending, can end this way.",
        "When a single project has no file counted as a test, but has settings for a test tool that Harvey recognises, or a command named test that hands a known test tool settings, or files outside the usual test places, in a form Harvey reads, its test suite is reported as not assessed instead of missing. That is also what a project with no tests at all gets if it has these.",
        "A file in a folder named test or tests, without the usual name ending, counts only when it holds what reads as a test or a check. A helper file there that holds one is counted even when the project has no test.",
        "A single project with no file counted as a test is also reported as not assessed when a file in such a folder loads a test tool Harvey knows, even if it is only a setup file. This is not tried here.",
        "A project whose only test file writes its checks in a way Harvey does not read can still be reported as having no test suite. Local files it loads are followed, within a limit: if one may hold the checks or cannot be read, or the limit is passed, the suite is reported as not assessed. A helper loaded through a path shortcut or a package name is not followed, nor is one behind an ordinary source file, and some styles of check are not recognised.",
        "A single project whose only test file is a placeholder can also be reported as not assessed instead of missing: when a file in a folder named test or tests loads a test tool Harvey knows, or when the test tool's settings or the command named test choose which files run.",
        "For a package inside a larger repository with no file counted as a test, or only a placeholder, its test command, its package settings and its own test tool settings files are read only to see whether they choose test files: if they do, its test suite is reported as not assessed unless a run of the package's test tool settles it. Settings kept at the top of the repository are not read for this, so a tested package selected only by those can still be reported as having no test suite.",
        "A test command is read where it starts a known test tool directly, through a usual package manager, the JavaScript runtime, a shell file of the project or a few common wrapper programs, in the spellings Harvey reads. One that starts it another way, for example through a script file in another language, is not, so a tested project or package run that way can still be reported as having no test suite. None of these ways is tried here.",
        "The check for tests kept in the packages under a repository is not tried here, and no whole scan is run.",
        "No example project holds the settings file of a mutation testing tool.",
        NOT_OTHER_TIERS_PLAIN,
      ],
      },
    }));
  }
  const stubRows = m8StubCheckRows(corpus);
  observations.push({
    state: "scored-by-venue",
    id: "M8/connected/stub-check-venue",
    module: "M8",
    tier: "connected",
    observation: `${stubRows.filter((e) => e.kind === "positive").length} deletion-survival positive and ${stubRows.filter((e) => e.kind === "negative").length} boundary negative, proven by executing the covering suite against a stubbed source`,
    venue: { what: "src/stub-check.test.ts transpiles and runs the covering suite with the subject's body stubbed to `return undefined` (runStubCheck) and asserts stubSurvivalFindings on both arms", invokes: "src/stub-check.test.ts", cadence: "pnpm verify (light vitest suite, every PR + every local push)" },
    population: { positives: stubRows.filter((e) => e.kind === "positive").length, negatives: stubRows.filter((e) => e.kind === "negative").length },
    rowIds: ids(stubRows),
    runs: ["mutation:stub-survival"],
    doesNotEstablish: ["any rate — this result carries the population, the venue carries the verdict", NOT_OTHER_TIERS],
    plain: {
      measured: "A planted function whose removal the tests fail to notice, and a lookalike, proven by running the tests against an emptied function.",
      source: `Scored by a test that runs this check. ${plainCadence({ kind: "verify" })}`,
      change: VENUE_CHANGE,
      standIns: [`A test that empties the function and runs its tests. ${plainCadence({ kind: "verify" })}`],
      limits: [NO_RATE_HERE_PLAIN, NOT_OTHER_TIERS_PLAIN],
    },
  });

  // --- M9 ---
  const m9 = scoreM9Corpus(corpus);
  observations.push(observe({
    id: "M9/free/app-router-corpus",
    module: "M9",
    tier: "free",
    observation: `${m9.positivesTotal} planted M9 positives and ${m9.negativesTotal} benign twins run through the live detectAppRouterFindings in five groups (${m9.groups.map((g) => `${g.id}: ${g.rows.length}`).join(", ")})`,
    rows: m9.rows,
    pairing: { pairs: m9.groups.flatMap((g) => g.pairs) },
    plain: {
      measured: `${m9.positivesTotal} planted page-boundary and rendering defects and ${m9.negativesTotal} harmless twins run through the detector.`,
      source: `Calculated by running the detector over fixed code examples. ${plainCadence({ kind: "verify" })}`,
      change: DETECTOR_CHANGE,
      standIns: [],
      limits: [CORPUS_NOT_FIELD_PLAIN, "These findings are marked for review and are never counted in the free security total.", NOT_OTHER_TIERS_PLAIN],
    },
    provenance: { producer: "src/detectors/app-router.ts#detectAppRouterFindings via src/scan/m9-corpus.ts#scoreM9Corpus", tool: "Harvey M9 boundary-model detector at this revision (pure TypeScript)", inputs: [{ path: "src/detectors/__fixtures__ + targets/calibration (every M9 fixture file read, path+text)", sha256: m9.inputsSha256 }], command: "tools/harvey-tsx src/cli/effectiveness-result.ts --json", cadence: `${VERIFY_CADENCE} (src/scan/calibration.test.ts M9 blocks assert the same groups)` },
    doesNotEstablish: [CORPUS_NOT_FIELD, "free-count inclusion — every M9 heuristic is review tier by construction and never enters the security free count", NOT_OTHER_TIERS],
    extraProblems: m9.unassigned.length ? [`${m9.unassigned.length} M9 answer-key row(s) no scorer group reads: ${ids(m9.unassigned).join(", ")}`] : [],
  }));

  // --- M10 ---
  observations.push(fromModuleScore(scoreM10ColumnCorpus(corpus), "M10", "free", "every column of the committed PII calibration migration classified by the name/type classifier and scored column-by-column", `${VERIFY_CADENCE} (tools/pii-classify.test.ts is the classifier's unit gate)`, [CORPUS_NOT_FIELD, "the engagement path's own output — this row runs the production classifier (tools/pii-classify.mjs#classifyColumn) through a column-level scoring adapter (src/scan/module-corpora.ts#m10ColumnFindings), not the table-level adapter the product ships (src/scan/external-corpus.ts#m10FindingsFromSchema)", "value-level classification or protection state — those are connected-tier producers (M10/connected)", NOT_OTHER_TIERS], {
    measured: "Every column of a planted database schema classified by the name and type classifier.",
    source: `Calculated by running the classifier over a fixed schema. ${plainCadence({ kind: "verify" })}`,
    change: DETECTOR_CHANGE,
    standIns: [],
    limits: [CORPUS_NOT_FIELD_PLAIN, "It scores the column classifier through a scoring adapter, not the exact path that builds a client's data map.", "It does not measure classification of stored values or their protection; those need the connected tier.", NOT_OTHER_TIERS_PLAIN],
  }));
  observations.push(gateBoundObservation(root, gates.find((g) => g.id === "validate-connected"), "validate-connected", {
    module: "M10", tier: "connected", id: "M10/connected/live-data-map", producerIds: producersAt("M10", "connected"), rows: venueScoredRows("validate-connected", liveRows(corpus, "M10")),
    what: "connected-tier M10 (value sampling, protection review, live data map) reads a running database", subject: "Data classification on a running database: value sampling, protection review and the live data map", issue: "#887", measuredAt,
    noRows: {
      issue: "GitLab #3327",
      provenance: "every M10 answer-key row is in src/scan/calibration/m10.entries.ts and none declares expectedTier local, connected or hosted; the heavy:connected job log lists M1 and M7 rows only",
      falsifier: `test -f src/scan/calibration/m10.entries.ts || exit 127; grep -Eq 'expectedTier: "(local|connected|hosted)"' src/scan/calibration/m10.entries.ts && exit 0; exit 1`,
    },
  }));
  if (producersAt("M10", "paid").length > 0) observations.push(m10PaidObservation(producersAt("M10", "paid"), measuredAt));

  // --- M11 ---
  // GitLab #3499, #3500: the workflow rows of the answer key (batch B22 and its benign twins) carry the M11
  // tag, so they are outside the untagged mechanical corpus M1 is scored on and are scored here, once, against the
  // committed offline scan.
  const m11Rows = corpus.filter((e) => e.module === "M11");
  if (m11Rows.length) observations.push(artifactRow("M11/free/workflow-permission-rows-committed-artifact", "M11", m11Rows, "src/scan/gha-permissions.ts (workflow token-permission pass) and src/scan/gha-outsider-chain.ts (outsider-chain check) via the committed dry-run", `${m11Rows.length} answer-key rows for GitHub Actions workflow token permissions and the outsider chain, scored against the committed offline scan`, ["the live gate's verdict — this row reads the committed artifact; the live scan of these rows is validate-calibration's tagged block, whose result this row does not carry", "the Semgrep registry rules that match in workflow files — they are third-party rules with no answer-key row under this module"], {
    measured: `${m11Rows.length} planted build automation files for the checks of what the build's access token is allowed to do and whether an outsider's code can reach it, some unsafe and some safe lookalikes, scored against a saved scan.`,
    limits: ["It is not the verdict of a live scan; this row reads a saved scan.", "Rules written by others that also read those files are not scored here."],
  }));

  // --- every remaining populated cell gets a structural disclosure, never silence ---
  for (const module of AUDIT_MODULES) {
    for (const tier of PRODUCER_TIERS) {
      const producerIds = producersAt(module, tier);
      if (producerIds.length === 0) {
        if (!observations.some((o) => o.module === module && o.tier === tier)) {
          observations.push({ state: "not-applicable", id: `${module}/${tier}/no-registered-producer`, module, tier, observation: `the effectiveness inventory registers no true-finding producer for ${module} at the ${tier} tier`, reason: "no producer population; nothing to measure and nothing to disclose", doesNotEstablish: [] });
        }
        continue;
      }
      if (observations.some((o) => o.module === module && o.tier === tier)) continue;
      const rows = corpus.filter((e) => moduleOf(e) === module && corpusTier(e) === tier);
      observations.push({
        state: "not-assessed",
        id: `${module}/${tier}/no-scorer`,
        module,
        tier,
        observation: `${producerIds.length} ${module} producer(s) registered at the ${tier} tier and no scorer binds them to a paired population`,
        population: { producers: producerIds.length, positives: rows.filter((e) => e.kind === "positive").length, negatives: rows.filter((e) => e.kind === "negative").length },
        producerIds,
        rowIds: ids(rows),
        reason: {
          kind: "structural",
          claim: `No scorer binds the ${module}/${tier} producer population (${producerIds.join(", ")}) to a labelled positive and a discriminating benign twin; fixture presence and detector count are not substituted for a number`,
          provenance: `MEASURED ${measuredAt} — src/effectiveness-result.ts enumerates no observation for this cell; producers from effectivenessProducerBindings()`,
          falsifier: `A calculator in src/effectiveness-result.ts emits a scored or scored-by-venue observation for ${module}/${tier}; this row is then retired automatically`,
        },
        substituteGates: [],
        doesNotEstablish: ["any rate — nothing was measured", NOT_OTHER_TIERS],
        plain: {
          measured: `${producerIds.length} detectors registered for this module and tier.`,
          source: "No check scores them.",
          change: "A labelled set of planted defects and harmless twins, with a check that scores it, would let a rate be quoted.",
          why: "No check ties these detectors to a set of planted defects and harmless twins, so no rate is quoted.",
          standIns: [],
          limits: ["No rate: nothing was measured.", NOT_OTHER_TIERS_PLAIN],
        },
        problems: [],
      });
    }
  }

  const credited = observations.map(withAllowedRates).map(withCredits(root, bindings, corpus));
  const cells: EffectivenessCell[] = AUDIT_MODULES.flatMap((module) => PRODUCER_TIERS.map((tier): EffectivenessCell => {
    const producerIds = producersAt(module, tier);
    const mine = credited.filter((o) => o.module === module && o.tier === tier);
    const coverage = cellCoverage(bindings, credited, module, tier);
    return { module, tier, producers: producerIds.length, producerIds, observationIds: ids(mine), coverage, state: cellState(mine, coverage) };
  }));

  const trueFindingProducers = bindings.filter((b) => b.populationClass === "true-finding-producer").length;
  const draft: EffectivenessResult = {
    schema: EFFECTIVENESS_RESULT_SCHEMA,
    measuredAt,
    ...(inputs.sourceRevision ? { sourceRevision: inputs.sourceRevision } : {}),
    denominator: { producers: bindings.length, trueFindingProducers, corpusRows: corpus.length, modules: AUDIT_MODULES.length, tiers: PRODUCER_TIERS.length },
    cells,
    observations: credited,
    problems: [],
    ok: false,
  };
  const problems = validateEffectivenessResult(draft, { root, bindings, corpus });
  return { ...draft, problems, ok: problems.length === 0 };
}

// ---------------------------------------------------------------------------------------------
// Validation — the ratchets, recomputed from the inputs rather than trusted from the result
// ---------------------------------------------------------------------------------------------

function reasonProblems(id: string, r: NotAssessedReason, exists: (p: string) => boolean): string[] {
  if (r.kind === "structural") {
    const out: string[] = [];
    if (!r.claim.trim()) out.push("structural reason has no claim");
    if (!/^(MEASURED|TRIED|ASSUMED) \d{4}-\d{2}-\d{2}/.test(r.provenance)) out.push(`structural reason provenance "${r.provenance}" is not "MEASURED|TRIED|ASSUMED YYYY-MM-DD …"`);
    if (!r.falsifier?.trim()) out.push("structural reason names nothing that would retire it");
    return out;
  }
  const fields: Record<string, string> = { REASON: r.claim, KIND: r.kind, PROVENANCE: r.provenance };
  if (r.falsifier) fields.FALSIFIER = r.falsifier;
  if (r.owner) fields.OWNER = r.owner;
  if (r.decision) fields.DECISION = r.decision;
  const parsed: ParsedReason = { file: `effectiveness-result (${id})`, line: 0, endLine: 0, fields, parseErrors: [] };
  return validateRecordedReason(parsed, exists);
}

export function validateEffectivenessResult(result: EffectivenessResult, inputs: { root?: string; bindings?: readonly ProductionProducerBinding[]; corpus?: readonly CorpusEntry[]; exemptions?: readonly EffectivenessExemption[] } = {}): string[] {
  const root = inputs.root ?? REPO_ROOT;
  const bindings = inputs.bindings ?? effectivenessProducerBindings(root);
  const corpus = inputs.corpus ?? CORPUS;
  const exists = (p: string) => existsSync(join(root, p));
  const problems: string[] = [];
  if (result.schema !== EFFECTIVENESS_RESULT_SCHEMA) problems.push(`schema ${String(result.schema)} is not supported`);

  const observationIds = ids(result.observations);
  for (const id of new Set(observationIds.filter((id, i) => observationIds.indexOf(id) !== i))) problems.push(`${id}: duplicate observation id`);
  const byCell = new Map<string, EffectivenessObservation[]>();
  for (const o of result.observations) {
    const key = `${o.module}/${o.tier}`;
    byCell.set(key, [...(byCell.get(key) ?? []), o]);
    if (!AUDIT_MODULES.includes(o.module)) problems.push(`${o.id}: module ${o.module} is not one of the audited modules`);
    if (!PRODUCER_TIERS.includes(o.tier)) problems.push(`${o.id}: tier ${o.tier} is not a producer tier`);
  }

  // Every module × tier exactly once, with the producer count the live bindings give it.
  const expectedCells = AUDIT_MODULES.flatMap((module) => PRODUCER_TIERS.map((tier) => `${module}/${tier}`));
  const seenCells = result.cells.map((c) => `${c.module}/${c.tier}`);
  for (const key of expectedCells) if (!seenCells.includes(key)) problems.push(`${key}: cell is missing — a module/tier that disappears reads as clean`);
  for (const key of new Set(seenCells.filter((k, i) => seenCells.indexOf(k) !== i))) problems.push(`${key}: duplicate cell`);
  for (const cell of result.cells) {
    const expectedProducers = cellProducers(bindings, cell.module, cell.tier);
    if (JSON.stringify(cell.producerIds) !== JSON.stringify(expectedProducers)) problems.push(`${cell.module}/${cell.tier}: cell producers do not match the live producer bindings (${cell.producerIds.length} recorded, ${expectedProducers.length} registered)`);
    const mine = byCell.get(`${cell.module}/${cell.tier}`) ?? [];
    if (JSON.stringify([...cell.observationIds].sort(byText)) !== JSON.stringify(ids(mine).sort(byText))) problems.push(`${cell.module}/${cell.tier}: cell observation ids do not match the observations present`);
    if (expectedProducers.length > 0 && mine.filter((o) => o.state !== "not-applicable").length === 0) problems.push(`${cell.module}/${cell.tier}: ${expectedProducers.length} producer(s) registered and no observation — a missing tier is the silent zero this result exists to prevent`);
    if (expectedProducers.length === 0 && mine.some((o) => o.state === "scored" || o.state === "scored-by-venue")) problems.push(`${cell.module}/${cell.tier}: scored with no registered producer — a number about nothing`);
    const coverage = cellCoverage(bindings, result.observations, cell.module, cell.tier);
    if (JSON.stringify(cell.coverage) !== JSON.stringify(coverage)) problems.push(`${cell.module}/${cell.tier}: the cell says ${cell.coverage.scored} of ${cell.coverage.registered} detectors are scored and lists ${cell.coverage.unscored.length} not scored; its rows score ${coverage.scored} of ${coverage.registered} and leave ${coverage.unscored.length}`);
    if (cell.state !== cellState(mine, coverage)) problems.push(`${cell.module}/${cell.tier}: cell state ${cell.state} does not follow from its observations and detectors (${cellState(mine, coverage)})`);
  }
  problems.push(...coverageProblems(bindings, result.observations));
  for (const entry of UNSCORED_PRODUCERS) for (const p of reasonProblems(entry.producerId, { ...entry, falsifier: unscoredFalsifier(entry, entry.tiers?.[0] ?? "free") }, exists)) problems.push(`src/effectiveness-unscored.ts: ${entry.producerId} — ${p}`);
  problems.push(...exemptionProblems(inputs.exemptions ?? buildExemptions(bindings, new Map()), result.observations));
  for (const module of AUDIT_MODULES) {
    if (!result.observations.some((o) => o.module === module && o.state !== "not-applicable")) problems.push(`${module}: no observation at any tier — every module has a registered producer population, so silence here is a dropped row`);
  }

  // Scored rows: arithmetic closes, no failing direction left unnamed, no population of zero. A row a
  // scored observation lists as notScored (a live-tier row inside a static matrix) is NOT scored by it.
  const scoredRowIds = new Set(result.observations.flatMap((o) => (o.state === "scored" ? o.rows.filter((r) => !r.notScored).map((r) => r.id) : [])));
  for (const o of result.observations) {
    if (o.state === "scored") {
      for (const p of o.problems) problems.push(`${o.id}: ${p}`);
      const { positives, negatives, liveNotScored, noRuleGaps } = o.population;
      if (o.rows.length !== positives + negatives + liveNotScored + noRuleGaps) problems.push(`${o.id}: ${o.rows.length} rows do not close on positives+negatives+liveNotScored+noRuleGaps (${positives + negatives + liveNotScored + noRuleGaps})`);
      if (o.confusion.tp + o.confusion.fn !== positives || o.confusion.fp + o.confusion.tn !== negatives) problems.push(`${o.id}: confusion matrix does not close on the population`);
      if (positives === 0 && negatives === 0 && !o.problems.some((p) => p.startsWith("population of zero"))) problems.push(`${o.id}: population of zero reported without a problem`);
      if (o.provenance.inputs.length === 0) problems.push(`${o.id}: scored row names no input it was computed from`);
      // Criterion 3: a one-sided population is not a pair. It stands only with a structured reason,
      // and a reason on a paired row is a decayed claim.
      const oneSided = (positives === 0) !== (negatives === 0);
      if (oneSided && !o.pairing.unpaired) problems.push(`${o.id}: ${negatives === 0 ? "no benign twin" : "no positive"} — a one-sided population is ${negatives === 0 ? "recall" : "specificity"} only and may not stand without a structured unpaired reason (kind, MEASURED|TRIED|ASSUMED provenance, falsifier) or a real twin`);
      if (oneSided && o.pairing.unpaired) for (const p of reasonProblems(`${o.id} (unpaired)`, o.pairing.unpaired, exists)) problems.push(`${o.id}: unpaired reason — ${p}`);
      if (oneSided && o.pairing.unpaired && o.pairing.unpaired.side !== (negatives === 0 ? "negatives" : "positives")) problems.push(`${o.id}: unpaired reason speaks for the ${o.pairing.unpaired.side} side but the ${negatives === 0 ? "negatives" : "positives"} side is the empty one — retire or rewrite the reason`);
      if (!oneSided && o.pairing.unpaired) problems.push(`${o.id}: carries an unpaired reason but both sides of its population are populated — retire the reason`);
      if (o.pairing.masking.state === "excluded" && !o.pairing.masking.reason.trim()) problems.push(`${o.id}: masking check skipped without a reason`);
      if (o.pairing.masking.state === "checked" && o.pairing.masking.positivesExamined !== positives) problems.push(`${o.id}: masking check examined ${o.pairing.masking.positivesExamined} positive(s) of ${positives}`);
    } else if (o.state === "scored-by-venue") {
      if (!exists(o.venue.invokes)) problems.push(`${o.id}: venue ${o.venue.invokes} does not exist in this checkout — a venue that vanished reads exactly like one that runs`);
      if (o.population.positives + o.population.negatives === 0) problems.push(`${o.id}: scored-by-venue with a population of zero`);
      for (const id of o.runs ?? []) {
        const names = bindings.filter((b) => b.id === id).flatMap(implementationNames);
        const source = exists(o.venue.invokes) ? readFileSync(join(root, o.venue.invokes), "utf8") : "";
        if (!names.some((name) => source.includes(`${name}(`))) problems.push(`${o.id}: credits ${id} to ${o.venue.invokes}, which calls ${names.length ? `none of ${names.join(", ")}` : "no detector of that name"}`);
      }
      const stale = o.rowIds.filter((id) => scoredRowIds.has(id));
      if (stale.length) problems.push(`${o.id}: ${stale.length} row(s) are also scored here (${stale.slice(0, 5).join(", ")}) — a row has exactly one disposition`);
      // PR 244 review, 244-R1-1: a venue is credited only with rows its own run gives a verdict. A row
      // the gate prints NOT SCORED, or never reads, has no verdict on that cadence.
      if (o.population.positives + o.population.negatives !== o.rowIds.length) problems.push(`${o.id}: population ${o.population.positives}+${o.population.negatives} does not close on its ${o.rowIds.length} credited row(s)`);
      const gateId = /^src\/cli\/([\w-]+)\.ts$/.exec(o.venue.invokes)?.[1];
      const venues = gateId === undefined ? undefined : GATE_LIVE_VENUES[gateId];
      if (gateId !== undefined && venues) {
        const scoredByGate = new Set(ids(venueScoredRows(gateId, corpus)));
        const uncredited = o.rowIds.filter((id) => !scoredByGate.has(id));
        if (uncredited.length) problems.push(`${o.id}: ${uncredited.length} row(s) credited to ${o.venue.invokes} that its run does not score (${uncredited.slice(0, 8).join(", ")}) — the gate prints them NOT SCORED or does not read them, so they have no verdict on its cadence`);
        const inSource = gateSourceVenues(root, gateId);
        if (inSource && inSource.join(",") !== [...venues].sort(byText).join(",")) problems.push(`${o.id}: ${o.venue.invokes} adds the venue(s) [${inSource.join(", ")}] to its run but this result credits it with [${[...venues].sort(byText).join(", ")}] — update GATE_LIVE_VENUES with the gate`);
      }
      const oneSided = venueOneSided(o.population.positives, o.population.negatives);
      if (oneSided && !o.doesNotEstablish.includes(oneSided)) problems.push(`${o.id}: a one-sided venue population (${o.population.positives} positive, ${o.population.negatives} negative) must say what it does not establish: "${oneSided}"`);
    } else if (o.state === "not-assessed") {
      for (const p of o.problems) problems.push(`${o.id}: ${p}`);
      for (const p of reasonProblems(o.id, o.reason, exists)) problems.push(`${o.id}: ${p}`);
      const stale = o.rowIds.filter((id) => scoredRowIds.has(id));
      if (stale.length) problems.push(`${o.id}: stale — ${stale.length} of its rows are now scored (${stale.slice(0, 5).join(", ")}); retire the substitute`);
      if (o.population.producers + o.population.positives + o.population.negatives === 0) problems.push(`${o.id}: not-assessed over an empty population — disclose what exists, not a placeholder`);
    }
  }

  // Answer-key rows: every corpus row has exactly one home.
  const homes = new Map<string, string[]>();
  for (const o of result.observations) {
    const rowIds = o.state === "scored" ? o.rows.filter((r) => !r.notScored).map((r) => r.id) : o.state === "not-applicable" ? [] : o.rowIds;
    for (const id of rowIds) homes.set(id, [...(homes.get(id) ?? []), o.id]);
  }
  const homeless = corpus.filter((e) => !homes.has(e.id));
  if (homeless.length) problems.push(`${homeless.length} answer-key row(s) appear in no observation: ${ids(homeless).slice(0, 8).join(", ")}${homeless.length > 8 ? ", …" : ""} — fixture presence with no venue`);
  for (const [id, owners] of homes) {
    const scoredOwners = owners.filter((owner) => result.observations.find((o) => o.id === owner)?.state === "scored");
    if (scoredOwners.length > 1) problems.push(`${id}: scored by ${scoredOwners.length} observations (${scoredOwners.join(", ")}) — a row pooled across venues counts twice`);
  }

  // The corpus's own parity exemptions must not have been outgrown.
  const parity = parityVerdict([...corpus]);
  if (parity.stale.length) problems.push(`stale parity exemption(s): ${parity.stale.join(", ")} now meet the minimum on real fixtures`);

  return problems;
}

export function serializeEffectivenessResult(result: EffectivenessResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}

/** One line per cell, the shape validate-calibration prints beside the M1 matrix. */
export function formatEffectivenessCells(result: EffectivenessResult): string[] {
  const byModule = new Map<AuditModule, EffectivenessCell[]>();
  for (const cell of result.cells) byModule.set(cell.module, [...(byModule.get(cell.module) ?? []), cell]);
  return AUDIT_MODULES.map((module) => {
    const cells = byModule.get(module) ?? [];
    return `${module.padEnd(4)} ${cells.map((c) => `${c.tier}=${c.state}${c.producers ? `(${c.coverage.scored} of ${c.producers}${c.coverage.inPart ? `, ${c.coverage.inPart} in part` : ""})` : ""}`).join("  ")}`;
  });
}

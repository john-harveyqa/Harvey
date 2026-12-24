// Delivery of the module/tier effectiveness result to the engagement document and the client report
// (GitLab #1168, child of GitLab #1118).
//
// src/effectiveness-result.ts measures; this file only carries. It reads the upstream artifact as
// data, projects each observation onto one client row, and accounts for every observation and every
// module/tier cell: delivered, or withheld with a stated reason. It computes no population and
// scores nothing. The one piece of arithmetic is naming the numerator and denominator a rate was
// computed from, out of the confusion counts the artifact already carries, so that no rate is ever
// printed without its counts and a zero denominator is never printed as a rate at all.
//
// An artifact this file does not understand, or one that is incomplete, failed its own ratchets or
// was measured at another revision, is withheld whole: the section then says "not assessed" for all
// ten modules with the reason. A partly trusted table would let a missing row read as a clean one.
//
// Two seams use the ledger: artifact -> assembled document (src/cli/run-audit.ts) and document ->
// rendered report (report-template/sections.mjs). Rows are compared by identity and content.

import { createHash } from "node:crypto";
import type { AuditModule } from "./audit-coverage.js";
import { PRODUCER_TIERS, UNNAMED_STAND_IN, UNRECORDED_SCHEDULE, type PlainWords, type ProducerTier } from "./effectiveness-schema.js";

// The modules in report order, with the names of the coverage ledger (MODULES in
// src/audit-coverage.ts). They are repeated here because src/findings.ts admits this section, and
// audit-coverage.ts reads the repository's execution log when it loads: a copy of src/ alone must
// still be able to load the findings schema. src/effectiveness-report.test.ts fails when the two differ.
const MODULE_NAMES: Record<AuditModule, string> = {
  M1: "Multi-tenant security",
  M2: "Local pen-test (dynamic)",
  M3: "Hotspot analysis",
  M4: "Duplication",
  M5: "Slop / dead code",
  M6: "Simplification / maintainability",
  M7: "Performance",
  M8: "Test quality",
  M9: "App Router boundary/rendering",
  M10: "Data classification (PII/PHI/PCI)",
  M11: "Delivery pipeline security",
};
const AUDIT_MODULES = Object.keys(MODULE_NAMES) as AuditModule[];

/** The upstream artifact schema this delivery understands (EFFECTIVENESS_RESULT_SCHEMA). */
const SUPPORTED_RESULT_SCHEMA = 1;
const RESULT_COMMAND = "tools/harvey-tsx src/cli/effectiveness-result.ts --json";

// `unrecognised` is this delivery's own state for a row whose state the result wrote in a word this
// report version does not know (the scorers add states over time). The row is delivered with its
// text and no score, and the other rows keep theirs: withholding all ten modules for one new word
// would hide every measured row behind a vocabulary change.
const ROW_STATES = ["scored", "scored-by-venue", "not-assessed", "not-applicable", "unrecognised"] as const;
// A cell's state is derived here from its delivered rows (cellStateOf), never copied from the result,
// so a cell state word the result adds later does not change how a cell is read.
const CELL_STATES = ["scored", "partially-scored", "scored-by-venue", "partially-scored-by-venue", "not-assessed", "not-applicable", "unrecognised"] as const;
const RATE_NAMES = ["recall", "precision", "specificity"] as const;
type RowState = (typeof ROW_STATES)[number];
type CellState = (typeof CELL_STATES)[number];
type RateName = (typeof RATE_NAMES)[number];

interface EffectivenessRateV1 {
  name: RateName;
  numerator: number;
  /** Always greater than zero: a rate over nothing is listed under `notMeasured` instead. */
  denominator: number;
}

interface EffectivenessReasonV1 {
  kind: string;
  claim: string;
  provenance: string | null;
  falsifier: string | null;
  owner: string | null;
  decision: string | null;
}

export interface EffectivenessRowV1 {
  id: string;
  module: AuditModule;
  tier: ProducerTier;
  state: RowState;
  /** The metric, or the substitute that stands in for one. */
  metric: string;
  rates: EffectivenessRateV1[];
  /** Rates this row does not quote, each with why. */
  notMeasured: { name: RateName; reason: string }[];
  /** The assessed population the row speaks for. */
  population: { positives: number; negatives: number; producers: number | null; listedNotScored: number; recordedGaps: number };
  observation: string;
  reason: EffectivenessReasonV1 | null;
  /** Gates that stand in for a score, each with when it runs. */
  substitutes: { what: string; cadence: string }[];
  provenance: { producer: string; tool: string; command: string; inputs: { path: string; sha256: string }[] } | null;
  cadence: string | null;
  /** What the row must not be read as establishing. */
  limitations: string[];
  /** The producer's words for the client report; absent when the result carried none. */
  plain?: PlainWords;
}

/** One detector, or part of one, that no planted example scores, in words a client can read. */
interface EffectivenessUnscoredV1 {
  name: string;
  /** True when another part of the same detector is scored. */
  part: boolean;
  why: string;
}

/** What the cell's state is over the detectors registered there, and not only over its rows (GitLab #3420). */
interface EffectivenessCoverageV1 {
  /** Detectors a planted example scores, at least in part. */
  scored: number;
  inPart: number;
  unscored: EffectivenessUnscoredV1[];
}

interface EffectivenessCellV1 {
  module: AuditModule;
  tier: ProducerTier;
  state: CellState;
  producers: number;
  rowIds: string[];
  /** Absent only from every cell of a section written before detectors were counted. */
  coverage?: EffectivenessCoverageV1;
}

interface EffectivenessSourceV1 {
  /** SHA-256 of the upstream artifact as serialized by its producer. */
  sha256: string;
  schema: number | null;
  measuredAt: string | null;
  sourceRevision: string | null;
  command: string;
}

interface EffectivenessAccountingV1 {
  rows: { produced: number; delivered: number; withheld: number };
  cells: { produced: number; delivered: number; withheld: number };
}

export type EffectivenessSectionV1 =
  | {
      schemaVersion: 1;
      kind: "harvey-effectiveness";
      state: "delivered";
      source: EffectivenessSourceV1;
      denominator: { producers: number; trueFindingProducers: number; answerKeyRows: number; modules: number; tiers: number };
      cells: EffectivenessCellV1[];
      rows: EffectivenessRowV1[];
      accounting: EffectivenessAccountingV1;
    }
  | {
      schemaVersion: 1;
      kind: "harvey-effectiveness";
      state: "not-assessed";
      reasonCode: string;
      reason: string;
      provenance: string;
      falsifier: string;
      source: EffectivenessSourceV1 | null;
      accounting: EffectivenessAccountingV1;
    };

const isObject = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const isCount = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const isText = (value: unknown): value is string => typeof value === "string" && value.trim().length > 0;
const isModule = (value: unknown): value is AuditModule => (AUDIT_MODULES as readonly unknown[]).includes(value);
const isTier = (value: unknown): value is ProducerTier => (PRODUCER_TIERS as readonly unknown[]).includes(value);
const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const duplicates = (ids: readonly string[]): string[] => [...new Set(ids.filter((id, index) => ids.indexOf(id) !== index))];
const isTextOrNull = (value: unknown): boolean => value === null || typeof value === "string";

// A key nothing here declares is refused rather than carried: the renderer prints what it is handed.
// The names are not echoed back, because an undeclared key is as much unreviewed text as its value.
const unknownKeys = (value: unknown, known: readonly string[], at: string): string[] =>
  isObject(value) && Object.keys(value).some((key) => !known.includes(key)) ? [`${at}: only ${known.join(", ")} are known`] : [];
/** The declared keys of a shape; a field added to the type and not listed here fails the typecheck. */
const keysOf = <T>(keys: Record<keyof T, true>): string[] => Object.keys(keys);
type DeliveredSection = Extract<EffectivenessSectionV1, { state: "delivered" }>;
type Population = EffectivenessRowV1["population"];
const KEYS = {
  delivered: keysOf<DeliveredSection>({ schemaVersion: true, kind: true, state: true, source: true, denominator: true, cells: true, rows: true, accounting: true }),
  notAssessed: keysOf<Extract<EffectivenessSectionV1, { state: "not-assessed" }>>({ schemaVersion: true, kind: true, state: true, reasonCode: true, reason: true, provenance: true, falsifier: true, source: true, accounting: true }),
  source: keysOf<EffectivenessSourceV1>({ sha256: true, schema: true, measuredAt: true, sourceRevision: true, command: true }),
  denominator: keysOf<DeliveredSection["denominator"]>({ producers: true, trueFindingProducers: true, answerKeyRows: true, modules: true, tiers: true }),
  cell: keysOf<EffectivenessCellV1>({ module: true, tier: true, state: true, producers: true, rowIds: true, coverage: true }),
  coverage: keysOf<EffectivenessCoverageV1>({ scored: true, inPart: true, unscored: true }),
  unscored: keysOf<EffectivenessUnscoredV1>({ name: true, part: true, why: true }),
  row: keysOf<EffectivenessRowV1>({ id: true, module: true, tier: true, state: true, metric: true, rates: true, notMeasured: true, population: true, observation: true, reason: true, substitutes: true, provenance: true, cadence: true, limitations: true, plain: true }),
  population: keysOf<Population>({ positives: true, negatives: true, producers: true, listedNotScored: true, recordedGaps: true }),
  rate: keysOf<EffectivenessRateV1>({ name: true, numerator: true, denominator: true }),
  notMeasured: keysOf<EffectivenessRowV1["notMeasured"][number]>({ name: true, reason: true }),
  reason: keysOf<EffectivenessReasonV1>({ kind: true, claim: true, provenance: true, falsifier: true, owner: true, decision: true }),
  substitute: keysOf<EffectivenessRowV1["substitutes"][number]>({ what: true, cadence: true }),
  provenance: keysOf<NonNullable<EffectivenessRowV1["provenance"]>>({ producer: true, tool: true, command: true, inputs: true }),
  input: keysOf<NonNullable<EffectivenessRowV1["provenance"]>["inputs"][number]>({ path: true, sha256: true }),
  accounting: keysOf<EffectivenessAccountingV1>({ rows: true, cells: true }),
  counts: keysOf<EffectivenessAccountingV1["rows"]>({ produced: true, delivered: true, withheld: true }),
};

// A row id is written into the page's attributes, so it is held to the shape the result gives it:
// its own module and tier, then a short lower-case hyphenated name.
const ROW_NAME = /^(?=.{1,64}$)[a-z0-9]+(?:-[a-z0-9]+)*$/;
function isRowId(id: unknown, module: unknown, tier: unknown): id is string {
  if (typeof id !== "string" || !isModule(module) || !isTier(tier)) return false;
  const prefix = `${module}/${tier}/`;
  return id.startsWith(prefix) && ROW_NAME.test(id.slice(prefix.length));
}

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObject(value)) return Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, nested]) => [key, canonical(nested)]));
  return value;
}
/** Key-order-independent JSON, the form both seams compare rows in. */
export const effectivenessJson = (value: unknown): string => JSON.stringify(canonical(value));

/**
 * The upstream text cites its own tracker as a bare `#N`, which a client has no host to open it on
 * and which this file has no evidence to assign one to. The number is kept and the missing host is
 * said, rather than guessed. A reference that already names its host is left as written.
 */
export function clientReferenceText(original: string): string {
  return original.replace(/(?<!&)#(\d+)\b/g, (raw: string, digits: string, at: number) => {
    const before = original.slice(Math.max(0, at - 40), at);
    // The forms tools/issue-reference-census.mjs reads as naming a host or another repository.
    if (/(?:\b(?:ATC|AoP|atc|aop|ci-infrastructure)(?:\s+(?:GitHub|GitLab|issue|MR|PR|finding))?\s*$)|[\w.-]+\/[\w.-]+$|\bPR\s*$|\bpull request\s*$|GitLab\s*$|GitHub\s*$/.test(before)) return raw;
    return `Harvey tracker item ${digits} (host not recorded)`;
  });
}

// A path on the machine that measured the result says nothing to a client and names the operator's
// account, so it is cut out of every text this section carries. Repository-relative paths are kept.
const MACHINE_PATH = /(?:\bfile:\/\/|(?<![\w.~/-])\/(?:Users|home|private|var|tmp|root|opt|Volumes|mnt|srv|usr|etc)\/|(?<![A-Za-z])[A-Za-z]:\\)[^\s"'`)\],;]*/g;
const withoutMachinePaths = (text: string): string => text.replace(MACHINE_PATH, "[machine path removed]");
const worded = (value: unknown): string => withoutMachinePaths(clientReferenceText(String(value)));
/** Every string of a section, identifiers included: ids, kinds, dates and revisions are client text too. */
const withoutMachinePathsDeep = <T>(value: T): T => (typeof value === "string" ? withoutMachinePaths(value) : Array.isArray(value) ? value.map(withoutMachinePathsDeep) : isObject(value) ? Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, withoutMachinePathsDeep(entry)])) : value) as T;

// A recall of "N of N planted defects caught" is over the planted defects a rule exists for. The
// answer key also records planted defects that no rule catches, and rows only a live run can score;
// the result leaves both out of the rates and counts them beside the population. A reader who is
// shown the rate without them reads "every planted defect was caught", which the key contradicts
// (PR 246 review, 246-R1-2). The result counts the recorded gaps together: it does not say which were
// measured as missed and which were left out by design, so neither does this text.
const outsideRateWords = (population: { recordedGaps: number; listedNotScored: number }): string[] => [
  ...(population.recordedGaps > 0 ? [`${population.recordedGaps} further planted defect(s) that no rule catches are not counted in the recall (recorded gaps: known misses, or classes left out by design)`] : []),
  ...(population.listedNotScored > 0 ? [`${population.listedNotScored} answer-key row(s) that only a live run can score are not scored here`] : []),
];
const outsideRateLimitations = (population: { recordedGaps: number; listedNotScored: number }): string[] => [
  ...(population.recordedGaps > 0 ? [`The answer key holds ${population.recordedGaps} further planted defect(s) for this module and tier that no rule catches (recorded gaps). They are left out of the counts above, so a recall of "N of N caught" here does not mean every planted defect was caught. The result counts them together and does not separate a defect measured as missed from a class left out by design.`] : []),
  ...(population.listedNotScored > 0 ? [`${population.listedNotScored} answer-key row(s) for this module and tier can only be scored by a live run. They are listed here and are not part of the counts above.`] : []),
];
const wordedList = (value: unknown): string[] => (Array.isArray(value) ? value.map(worded) : []);

/** The producer's client words, or nothing: a partly formed block is not completed by guessing. */
const PLAIN_LIST_MAX = 32;
const PLAIN_SENTENCES = ["measured", "source", "change", "why"] as const;
const PLAIN_LISTS = ["standIns", "limits"] as const;

/** The one shape a plain block may have, for reading a result and for admitting a stored document. */
function plainProblems(value: unknown, at: string): string[] {
  if (!isObject(value)) return [`${at}: expected an object`];
  const sentence = (entry: unknown): boolean => isText(entry) && entry.length <= SENTENCE_MAX;
  const expected = `expected text of at most ${SENTENCE_MAX} characters`;
  const known: readonly string[] = [...PLAIN_SENTENCES, ...PLAIN_LISTS];
  const out = unknownKeys(value, known, at);
  for (const key of PLAIN_SENTENCES) if (!(key === "why" && value[key] === undefined) && !sentence(value[key])) out.push(`${at}.${key}: ${expected}`);
  for (const key of PLAIN_LISTS) {
    const list = value[key];
    if (!Array.isArray(list) || list.length > PLAIN_LIST_MAX) out.push(`${at}.${key}: expected a list of at most ${PLAIN_LIST_MAX} sentences`);
    else if (!list.every(sentence)) out.push(`${at}.${key}: ${expected} in every entry`);
  }
  return out;
}

const plainOf = (value: unknown): PlainWords | undefined => (plainProblems(value, "plain").length ? undefined : (value as PlainWords));

function reasonOf(value: unknown, fallbackKind: string): EffectivenessReasonV1 | null {
  if (typeof value === "string") return { kind: fallbackKind, claim: worded(value), provenance: null, falsifier: null, owner: null, decision: null };
  if (!isObject(value)) return null;
  const optional = (key: string): string | null => (isText(value[key]) ? worded(value[key]) : null);
  return { kind: String(value.kind), claim: worded(value.claim), provenance: optional("provenance"), falsifier: optional("falsifier"), owner: optional("owner"), decision: optional("decision") };
}

const RATE_PARTS: Record<RateName, (c: Record<string, number>) => [number, number]> = {
  recall: (c) => [c.tp!, c.tp! + c.fn!],
  precision: (c) => [c.tp!, c.tp! + c.fp!],
  specificity: (c) => [c.tn!, c.tn! + c.fp!],
};
const EMPTY_SIDE: Record<RateName, string> = {
  recall: "this population holds no planted defect, so there is nothing a detector could have caught",
  precision: "nothing in this population was flagged, so there is no flagged row to divide by",
  specificity: "this population holds no benign lookalike, so there is nothing a detector could have wrongly flagged",
};

const KNOWN_METRICS = ["precision-recall-f1", "recall-only", "specificity-only"];
/** A scored row with a metric outside KNOWN_METRICS is read like a row in an unknown state: delivered, with no score. */
const stateRead = (o: Record<string, unknown>): unknown => (o.state === "scored" && !KNOWN_METRICS.includes(String(o.metric)) ? "scored with a metric this report does not know" : o.state);

/** The counts of a cell must close on its list, or a detector left out of the list would go unmentioned. */
function coverageCountProblems(at: string, producers: unknown, coverage: Record<string, unknown>, parts: readonly boolean[]): string[] {
  const { scored, inPart } = coverage;
  if (!isCount(producers) || !isCount(scored) || !isCount(inPart) || scored > producers || inPart > scored) return [`${at}: the scored detectors are not counted against the ${String(producers)} registered`];
  const whole = parts.filter((part) => !part).length;
  const out: string[] = [];
  if (whole !== producers - scored) out.push(`${at}: ${producers - scored} of ${producers} detectors are not scored and ${whole} are named`);
  if (parts.length - whole < inPart || (inPart === 0 && parts.length > whole)) out.push(`${at}: ${inPart} detector(s) are scored in part and ${parts.length - whole} unscored part(s) are named`);
  return out;
}

/** Shape problems of one upstream observation. Anything here withholds the whole artifact. */
function observationProblems(o: unknown, index: number): string[] {
  if (!isObject(o)) return [`observations[${index}]: not an object`];
  const at = isText(o.id) ? o.id : `observations[${index}]`;
  const out: string[] = [];
  if (!isText(o.id)) out.push(`${at}: no id`);
  if (!isModule(o.module)) out.push(`${at}: module ${String(o.module)} is not one of the audited modules`);
  if (!isTier(o.tier)) out.push(`${at}: tier ${String(o.tier)} is not a producer tier`);
  if (!isText(o.observation)) out.push(`${at}: does not say what was observed`);
  if (!Array.isArray(o.doesNotEstablish)) out.push(`${at}: carries no limitations list`);
  const population = isObject(o.population) ? o.population : {};
  if (stateRead(o) === "scored") {
    const confusion = isObject(o.confusion) ? o.confusion : {};
    const counts = ["tp", "fn", "fp", "tn"].map((key) => confusion[key]);
    if (!counts.every(isCount)) return [...out, `${at}: confusion counts are not whole numbers`];
    const [tp, fn, fp, tn] = counts as number[];
    if (!isCount(population.positives) || !isCount(population.negatives)) out.push(`${at}: population is not counted`);
    else {
      if (tp! + fn! !== population.positives || fp! + tn! !== population.negatives) out.push(`${at}: confusion counts do not add up to the stated population`);
      if (population.positives + population.negatives === 0) out.push(`${at}: zero denominator: a scored row over a population of zero is not a score`);
    }
    // The rates the artifact quotes must be the ones its own counts give; a rate edited apart from its counts is refused.
    for (const [name, quoted] of [["recall", confusion.recall], ["precision", confusion.precision], ["specificity", typeof confusion.fpr === "number" ? 1 - confusion.fpr : undefined]] as const) {
      const [numerator, denominator] = RATE_PARTS[name](confusion as Record<string, number>);
      // GitLab #3421: a one-sided row may leave out the rates its empty side gives no measure of; one it does quote is still checked.
      if (quoted === undefined && (o.metric === "specificity-only" || (o.metric === "recall-only" && name !== "recall"))) continue;
      if (denominator > 0 && (typeof quoted !== "number" || Math.abs(quoted - numerator / denominator) > 1e-9)) out.push(`${at}: quoted ${name} does not follow from its own counts (${numerator}/${denominator})`);
    }
    const provenance = isObject(o.provenance) ? o.provenance : {};
    if (!isText(provenance.producer) || !isText(provenance.tool) || !isText(provenance.command) || !isText(provenance.cadence)) out.push(`${at}: scored without producer, tool, command and cadence`);
    if (!Array.isArray(provenance.inputs) || provenance.inputs.length === 0 || !provenance.inputs.every((input) => isObject(input) && isText(input.path) && isText(input.sha256))) out.push(`${at}: scored without the digests of what it read`);
    if (Array.isArray(o.problems) && o.problems.length) out.push(`${at}: the artifact records ${o.problems.length} problem(s) on this row`);
  } else if (o.state === "scored-by-venue") {
    const venue = isObject(o.venue) ? o.venue : {};
    if (!isText(venue.what) || !isText(venue.invokes) || !isText(venue.cadence)) out.push(`${at}: scored elsewhere without naming the venue and when it runs`);
    if (!isCount(population.positives) || !isCount(population.negatives)) out.push(`${at}: population is not counted`);
    else if (population.positives + population.negatives === 0) out.push(`${at}: zero denominator: a venue cannot score a population of zero`);
  } else if (o.state === "not-assessed") {
    const reason = isObject(o.reason) ? o.reason : {};
    if (!isText(reason.kind) || !isText(reason.claim) || !isText(reason.provenance)) out.push(`${at}: not assessed without a reason and its provenance`);
    if (!isCount(population.producers) || !isCount(population.positives) || !isCount(population.negatives)) out.push(`${at}: population is not counted`);
    if (!Array.isArray(o.substituteGates) || !o.substituteGates.every((gate) => isObject(gate) && isText(gate.what) && isText(gate.cadence))) out.push(`${at}: substitute gates are malformed`);
  } else if (o.state === "not-applicable") {
    if (!isText(o.reason)) out.push(`${at}: not applicable without a reason`);
  } else if (!isText(o.state)) out.push(`${at}: no state`);
  // A state word this version does not know is delivered as `unrecognised` (projectRow), not refused.
  return out;
}

/** Everything that makes an upstream artifact undeliverable, in the order a reader would fix it. */
function artifactProblems(artifact: Record<string, unknown>): string[] {
  const out: string[] = [];
  const observations = Array.isArray(artifact.observations) ? artifact.observations : null;
  const cells = Array.isArray(artifact.cells) ? artifact.cells : null;
  if (!observations || !cells || !isObject(artifact.denominator)) return ["the artifact carries no observations, cells or denominator"];
  if (!["producers", "trueFindingProducers", "corpusRows", "modules", "tiers"].every((key) => isCount((artifact.denominator as Record<string, unknown>)[key]))) out.push("the artifact's denominator is not counted");
  out.push(...observations.flatMap(observationProblems));
  const ids = observations.flatMap((o) => (isObject(o) && isText(o.id) ? [o.id] : []));
  for (const id of duplicates(ids)) out.push(`${id}: duplicate row`);
  const keys: string[] = [];
  for (const [index, cell] of cells.entries()) {
    if (!isObject(cell) || !isModule(cell.module) || !isTier(cell.tier) || !isText(cell.state) || !isCount(cell.producers) || !Array.isArray(cell.observationIds)) { out.push(`cells[${index}]: malformed`); continue; }
    const key = `${cell.module}/${cell.tier}`;
    keys.push(key);
    const mine = observations.filter((o) => isObject(o) && o.module === cell.module && o.tier === cell.tier).map((o) => String((o as Record<string, unknown>).id));
    if (effectivenessJson([...cell.observationIds].sort()) !== effectivenessJson([...mine].sort())) out.push(`${key}: the cell does not list the rows present for it`);
    if (cell.producers > 0 && !observations.some((o) => isObject(o) && o.module === cell.module && o.tier === cell.tier && o.state !== "not-applicable")) out.push(`${key}: ${cell.producers} producer(s) and no row`);
    const coverage = isObject(cell.coverage) ? cell.coverage : {};
    const unscored = Array.isArray(coverage.unscored) ? coverage.unscored : null;
    if (!unscored || !unscored.every((entry) => isObject(entry) && typeof entry.whole === "boolean")) out.push(`${key}: the cell does not say which of its detectors are not scored`);
    else out.push(...coverageCountProblems(key, cell.producers, coverage, unscored.map((entry) => !entry.whole)));
  }
  for (const key of duplicates(keys)) out.push(`${key}: duplicate cell`);
  for (const module of AUDIT_MODULES) {
    const missing = PRODUCER_TIERS.filter((tier) => !keys.includes(`${module}/${tier}`));
    if (missing.length) out.push(`${module}: missing module/tier cell(s) ${missing.join(", ")}`);
    if (!observations.some((o) => isObject(o) && o.module === module)) out.push(`${module}: missing module: the artifact carries no row for it`);
  }
  return out;
}

function projectRow(o: Record<string, unknown>): EffectivenessRowV1 {
  const population = (isObject(o.population) ? o.population : {}) as Record<string, number | undefined>;
  const count = (value: unknown): number => (isCount(value) ? value : 0);
  const counted = { positives: count(population.positives), negatives: count(population.negatives), producers: isCount(population.producers) ? population.producers : null, listedNotScored: count(population.liveNotScored), recordedGaps: count(population.noRuleGaps) };
  const plain = plainOf(o.plain);
  const base = { id: String(o.id), module: o.module as AuditModule, tier: o.tier as ProducerTier, observation: worded(o.observation), limitations: [...wordedList(o.doesNotEstablish), ...outsideRateLimitations(counted)], ...(plain ? { plain } : {}) };
  if (stateRead(o) === "scored") {
    const confusion = o.confusion as Record<string, number>;
    const provenance = o.provenance as Record<string, unknown>;
    const pairing = isObject(o.pairing) ? o.pairing : {};
    const wanted: RateName[] = o.metric === "recall-only" ? ["recall"] : o.metric === "specificity-only" ? ["specificity"] : [...RATE_NAMES];
    const rates: EffectivenessRateV1[] = [];
    const notMeasured: { name: RateName; reason: string }[] = [];
    for (const name of RATE_NAMES) {
      const [numerator, denominator] = RATE_PARTS[name](confusion);
      if (wanted.includes(name) && denominator > 0) rates.push({ name, numerator, denominator });
      else notMeasured.push({ name, reason: wanted.includes(name) ? `Zero denominator: ${EMPTY_SIDE[name]}.` : `Not quoted: this row's metric is ${String(o.metric)}, because one side of its population is empty.` });
    }
    return { ...base, state: "scored", metric: String(o.metric), rates, notMeasured, population: counted, reason: reasonOf(pairing.unpaired, "structural"), substitutes: [], provenance: { producer: worded(provenance.producer), tool: worded(provenance.tool), command: worded(provenance.command), inputs: (provenance.inputs as { path: string; sha256: string }[]).map((input) => ({ path: worded(input.path), sha256: String(input.sha256) })) }, cadence: worded(provenance.cadence) };
  }
  if (o.state === "scored-by-venue") {
    const venue = o.venue as Record<string, unknown>;
    return { ...base, state: "scored-by-venue", metric: `substitute: the verdict of ${worded(venue.invokes)}; no rate is quoted here`, rates: [], notMeasured: [], population: counted, reason: null, substitutes: [{ what: worded(venue.what), cadence: worded(venue.cadence) }], provenance: null, cadence: worded(venue.cadence) };
  }
  if (o.state === "not-assessed") {
    const substitutes = (o.substituteGates as Record<string, unknown>[]).map((gate) => ({ what: worded(gate.what), cadence: worded(gate.cadence) }));
    return { ...base, state: "not-assessed", metric: substitutes.length ? "substitute gate; no rate" : "none: nothing was measured", rates: [], notMeasured: [], population: counted, reason: reasonOf(o.reason, "structural"), substitutes, provenance: null, cadence: substitutes.length ? substitutes.map((gate) => gate.cadence).join(" | ") : null };
  }
  if (o.state === "not-applicable") return { ...base, state: "not-applicable", metric: "none: no finding producer is registered here", rates: [], notMeasured: [], population: counted, reason: reasonOf(o.reason, "not-applicable"), substitutes: [], provenance: null, cadence: null };
  // Only the shape of a state word is kept: it is quoted to the client, and an unknown word is unreviewed text.
  const quoted = (value: unknown): string => (/^[a-z][a-z0-9-]{0,39}$/.test(String(value)) ? `"${String(value)}"` : "a word this report does not print");
  const said = o.state === "scored" ? `scored this row with the metric ${quoted(o.metric)}` : `gave this row the state ${quoted(o.state)}`;
  return { ...base, state: "unrecognised", metric: `none this report version can state: the result ${said}`, rates: [], notMeasured: [], population: counted, reason: reasonOf(o.reason, "structural"), substitutes: [], provenance: null, cadence: null, limitations: [...base.limitations, UNRECOGNISED_LIMIT] };
}

const UNRECOGNISED_LIMIT = "This report version does not recognise the state of this row, so it shows no score for it and does not say whether anything was measured. Treat it as not assessed until the report is produced by a version that knows the state.";

/** Field order is what the report prints: what the row is, its numbers, then why and from where. */
function inReadingOrder(row: EffectivenessRowV1): EffectivenessRowV1 {
  return { id: row.id, module: row.module, tier: row.tier, state: row.state, metric: row.metric, rates: row.rates, notMeasured: row.notMeasured, population: row.population, observation: row.observation, reason: row.reason, substitutes: row.substitutes, provenance: row.provenance, cadence: row.cadence, limitations: row.limitations, ...(row.plain ? { plain: row.plain } : {}) };
}

function withheld(reasonCode: string, reason: string, falsifier: string, source: EffectivenessSourceV1 | null, produced: { rows: number; cells: number }): EffectivenessSectionV1 {
  return {
    schemaVersion: 1, kind: "harvey-effectiveness", state: "not-assessed", reasonCode, reason, provenance: "MEASURED", falsifier, source,
    accounting: { rows: { produced: produced.rows, delivered: 0, withheld: produced.rows }, cells: { produced: produced.cells, delivered: 0, withheld: produced.cells } },
  };
}

const NO_SCORES = "No effectiveness score is shown for any module, and no module should be read as measured or as clean on the strength of this section.";

/**
 * The engagement's effectiveness section, from the upstream artifact as its producer serialized it,
 * or the stated gap when there is no artifact (`undefined`).
 * `expectedRevision` is the revision of the Harvey checkout assembling the engagement: a result
 * measured at another revision describes other detectors, so it is withheld as stale.
 */
export function buildEffectivenessSection(serialized: string | undefined, options: { expectedRevision?: string } = {}): EffectivenessSectionV1 {
  const section = withoutMachinePathsDeep(projectSection(serialized, options));
  // The run that assembles the engagement refuses a document whose section is invalid, after every
  // module has run. A projection this file's own validator would refuse is therefore withheld here,
  // with the reason, so a fault in this delivery costs the section and not the audit.
  const problems = validateEffectivenessSectionV1(section);
  if (problems.length === 0) return section;
  return withheld("effectiveness-section-invalid", `The effectiveness section built from the result did not pass this report's own checks (${problems.length} problem(s); first: ${withoutMachinePaths(problems.slice(0, 3).join("; "))}). ${NO_SCORES}`, `Run \`${RESULT_COMMAND}\` and \`pnpm test:file src/effectiveness-report.test.ts\` at the revision that produces the report; both exit 0 when the result and its delivery agree.`, section.source, { rows: section.accounting.rows.produced, cells: section.accounting.cells.produced });
}

function projectSection(serialized: string | undefined, options: { expectedRevision?: string }): EffectivenessSectionV1 {
  // No result at all: a document assembled from a bundle retained without one, or written before this section existed.
  if (serialized === undefined) return withheld("effectiveness-field-absent", `This document carries no effectiveness record. ${NO_SCORES}`, "Produce the engagement with a fresh run, `run-audit <target> --findings-out engagement.json`; `jq -e 'has(\"effectiveness\")' engagement.json` then exits 0. A document assembled from a bundle retained without one, or written before this section existed, carries no record.", null, { rows: 0, cells: 0 });
  const rerun = `Run \`${RESULT_COMMAND}\` at the revision that produces the report; it exits 0 when the result is current and complete, and the engagement then carries it.`;
  let artifact: unknown;
  try { artifact = JSON.parse(serialized); } catch { artifact = undefined; }
  if (!isObject(artifact)) return withheld("effectiveness-result-unreadable", `The effectiveness result could not be read as a result document. ${NO_SCORES}`, rerun, null, { rows: 0, cells: 0 });
  const produced = { rows: Array.isArray(artifact.observations) ? artifact.observations.length : 0, cells: Array.isArray(artifact.cells) ? artifact.cells.length : 0 };
  const source: EffectivenessSourceV1 = { sha256: sha256(serialized), schema: typeof artifact.schema === "number" ? artifact.schema : null, measuredAt: isText(artifact.measuredAt) ? artifact.measuredAt : null, sourceRevision: isText(artifact.sourceRevision) ? artifact.sourceRevision : null, command: RESULT_COMMAND };
  if (artifact.schema !== SUPPORTED_RESULT_SCHEMA) return withheld("effectiveness-result-schema-unsupported", `The effectiveness result is written in schema ${JSON.stringify(artifact.schema) ?? "(none)"}, and this report understands schema ${SUPPORTED_RESULT_SCHEMA}. Its rows are withheld, because a row read under the wrong schema could state a number that was never measured. ${NO_SCORES}`, rerun, source, produced);
  if (options.expectedRevision && source.sourceRevision && options.expectedRevision !== source.sourceRevision) return withheld("effectiveness-result-stale", `The effectiveness result was measured at revision ${source.sourceRevision}, and this report was produced by revision ${options.expectedRevision}. A result from another revision describes other detectors, so its rows are withheld as stale. ${NO_SCORES}`, rerun, source, produced);
  const problems = artifactProblems(artifact);
  if (problems.length) return withheld("effectiveness-result-incomplete", `The effectiveness result is incomplete or inconsistent (${problems.length} problem(s); first: ${withoutMachinePaths(problems.slice(0, 3).join("; "))}). Its rows are withheld, because a table with a missing or malformed row lets that row read as clean. ${NO_SCORES}`, rerun, source, produced);
  if (artifact.ok !== true) {
    const upstream = Array.isArray(artifact.problems) ? artifact.problems.map(worded) : [];
    return withheld("effectiveness-result-failed", `The effectiveness result failed its own checks (${upstream.length} problem(s)${upstream.length ? `; first: ${upstream.slice(0, 3).join("; ")}` : ""}). Scores from a failed measurement are withheld. ${NO_SCORES}`, rerun, source, produced);
  }
  const denominator = artifact.denominator as Record<string, number>;
  const rows = (artifact.observations as Record<string, unknown>[]).map(projectRow).map(inReadingOrder);
  const cells = (artifact.cells as Record<string, unknown>[]).map((cell): EffectivenessCellV1 => {
    const coverage = projectCoverage(cell.coverage as Record<string, unknown>);
    return { module: cell.module as AuditModule, tier: cell.tier as ProducerTier, state: cellStateOf(rows.filter((row) => row.module === cell.module && row.tier === cell.tier).map((row) => row.state), coverage), producers: cell.producers as number, rowIds: (cell.observationIds as unknown[]).map(String), coverage };
  });
  return {
    schemaVersion: 1, kind: "harvey-effectiveness", state: "delivered", source,
    denominator: { producers: denominator.producers!, trueFindingProducers: denominator.trueFindingProducers!, answerKeyRows: denominator.corpusRows!, modules: denominator.modules!, tiers: denominator.tiers! },
    cells, rows,
    accounting: { rows: { produced: rows.length, delivered: rows.length, withheld: 0 }, cells: { produced: cells.length, delivered: cells.length, withheld: 0 } },
  };
}

/** The document carries the client's words only; the claim, its provenance and the detector's id stay in the result. */
function projectCoverage(coverage: Record<string, unknown>): EffectivenessCoverageV1 {
  return {
    scored: coverage.scored as number, inPart: coverage.inPart as number,
    unscored: (coverage.unscored as Record<string, unknown>[]).map((entry) => ({ name: plainOr(entry.name, UNSCORED_FALLBACK.name), part: entry.whole === false, why: plainOr(entry.why, UNSCORED_FALLBACK.why) })),
  };
}

/** A cell whose rows are all scored is still only partly scored when a detector registered there is not. */
function cellStateOf(states: readonly RowState[], coverage: { unscored: readonly unknown[] } | undefined): CellState {
  const state = rowsStateOf(states);
  if (!coverage || coverage.unscored.length === 0) return state;
  return state === "scored" ? "partially-scored" : state === "scored-by-venue" ? "partially-scored-by-venue" : state;
}

function rowsStateOf(states: readonly RowState[]): CellState {
  const present = new Set(states.filter((state) => state !== "not-applicable"));
  if (present.size === 0) return "not-applicable";
  if (present.has("scored")) return present.size === 1 ? "scored" : "partially-scored";
  // A venue that scores some rows of a cell while others have no verdict has not scored the cell.
  if (present.has("scored-by-venue")) return present.size === 1 ? "scored-by-venue" : "partially-scored-by-venue";
  return present.has("unrecognised") ? "unrecognised" : "not-assessed";
}

function rowProblems(row: unknown, index: number): string[] {
  if (!isObject(row)) return [`effectiveness.rows[${index}]: expected an object`];
  const shapedId = isRowId(row.id, row.module, row.tier);
  const at = `effectiveness.rows[${index}]${shapedId ? ` (${String(row.id)})` : ""}`;
  const out = unknownKeys(row, KEYS.row, at);
  if (!shapedId) out.push(`${at}.id: expected the row's module and tier followed by a lower-case hyphenated name, as in M1/free/heuristic-corpus`);
  if (!isModule(row.module)) out.push(`${at}.module: expected ${AUDIT_MODULES[0]}-${AUDIT_MODULES.at(-1)}`);
  if (!isTier(row.tier)) out.push(`${at}.tier: expected one of ${PRODUCER_TIERS.join(", ")}`);
  if (!(ROW_STATES as readonly unknown[]).includes(row.state)) out.push(`${at}.state: expected one of ${ROW_STATES.join(", ")}`);
  if (row.plain !== undefined) out.push(...plainProblems(row.plain, `${at}.plain`));
  for (const key of ["metric", "observation"]) if (!isText(row[key])) out.push(`${at}.${key}: expected a non-empty string`);
  if (!Array.isArray(row.limitations) || !row.limitations.every(isText)) out.push(`${at}.limitations: expected an array of strings`);
  const population = isObject(row.population) ? row.population : {};
  out.push(...unknownKeys(population, KEYS.population, `${at}.population`));
  if (!["positives", "negatives", "listedNotScored", "recordedGaps"].every((key) => isCount(population[key])) || !(population.producers === null || isCount(population.producers))) out.push(`${at}.population: the assessed population must be counted`);
  if (isCount(population.recordedGaps) && isCount(population.listedNotScored) && Array.isArray(row.limitations)) {
    for (const sentence of outsideRateLimitations({ recordedGaps: population.recordedGaps, listedNotScored: population.listedNotScored })) if (!row.limitations.includes(sentence)) out.push(`${at}.limitations: the planted defects and rows left out of this row's counts (${population.recordedGaps} recorded gap(s), ${population.listedNotScored} live-only row(s)) must be stated in words, or its rate reads as covering them`);
  }
  const rates = Array.isArray(row.rates) ? row.rates : null;
  const notMeasured = Array.isArray(row.notMeasured) ? row.notMeasured : null;
  if (!rates || !notMeasured) return [...out, `${at}: rates and notMeasured must be arrays`];
  out.push(...rates.flatMap((rate) => unknownKeys(rate, KEYS.rate, `${at}.rates`)), ...notMeasured.flatMap((entry) => unknownKeys(entry, KEYS.notMeasured, `${at}.notMeasured`)));
  for (const rate of rates) {
    if (!isObject(rate) || !(RATE_NAMES as readonly unknown[]).includes(rate.name) || !isCount(rate.numerator) || !isCount(rate.denominator)) { out.push(`${at}.rates: each rate names itself, its numerator and its denominator`); continue; }
    if (rate.denominator === 0) out.push(`${at}.rates.${String(rate.name)}: zero denominator: a rate over nothing is not a score`);
    else if (rate.numerator > rate.denominator) out.push(`${at}.rates.${String(rate.name)}: numerator exceeds denominator`);
    const side = rate.name === "specificity" ? population.negatives : rate.name === "recall" ? population.positives : undefined;
    if (side !== undefined && rate.denominator !== side) out.push(`${at}.rates.${String(rate.name)}: denominator ${String(rate.denominator)} is not the assessed population (${String(side)})`);
  }
  if (!notMeasured.every((entry) => isObject(entry) && (RATE_NAMES as readonly unknown[]).includes(entry.name) && isText(entry.reason))) out.push(`${at}.notMeasured: each unquoted rate needs its reason`);
  const named = [...rates, ...notMeasured].map((entry) => (isObject(entry) ? String(entry.name) : ""));
  const reason = isObject(row.reason) ? row.reason : null;
  const reasoned = reason !== null && isText(reason.kind) && isText(reason.claim);
  if (row.reason !== null && !reasoned) out.push(`${at}.reason: expected null or a reason with a kind and a claim`);
  out.push(...unknownKeys(reason, KEYS.reason, `${at}.reason`));
  if (reason && !["provenance", "falsifier", "owner", "decision"].every((key) => reason[key] === undefined || isTextOrNull(reason[key]))) out.push(`${at}.reason: provenance, falsifier, owner and decision are each text or null`);
  if (Array.isArray(row.substitutes)) out.push(...row.substitutes.flatMap((gate) => unknownKeys(gate, KEYS.substitute, `${at}.substitutes`)));
  if (!isTextOrNull(row.cadence)) out.push(`${at}.cadence: expected text or null`);
  if (!Array.isArray(row.substitutes) || !row.substitutes.every((gate) => isObject(gate) && isText(gate.what) && isText(gate.cadence))) out.push(`${at}.substitutes: each substitute names what runs and when`);
  if (row.state === "scored") {
    if (rates.length === 0) out.push(`${at}: a scored row must state at least one rate with its denominator`);
    if (effectivenessJson([...named].sort()) !== effectivenessJson([...RATE_NAMES].sort())) out.push(`${at}: each of ${RATE_NAMES.join(", ")} must be either quoted with its counts or listed as not measured with a reason`);
    const provenance = isObject(row.provenance) ? row.provenance : {};
    if (!isText(provenance.producer) || !isText(provenance.tool) || !isText(provenance.command) || !Array.isArray(provenance.inputs) || provenance.inputs.length === 0) out.push(`${at}.provenance: a scored row names its producer, tool, command and inputs`);
    out.push(...unknownKeys(provenance, KEYS.provenance, `${at}.provenance`));
    if (Array.isArray(provenance.inputs)) {
      out.push(...provenance.inputs.flatMap((input) => unknownKeys(input, KEYS.input, `${at}.provenance.inputs`)));
      if (!provenance.inputs.every((input) => isObject(input) && isText(input.path) && isText(input.sha256))) out.push(`${at}.provenance.inputs: each input names its path and digest`);
    }
    if (!isText(row.cadence)) out.push(`${at}.cadence: a scored row says when it is re-measured`);
    if (rates.length < RATE_NAMES.length && notMeasured.some((entry) => isObject(entry) && String(entry.reason).startsWith("Not quoted")) && !reasoned) out.push(`${at}.reason: a one-sided score needs the reason its other side is empty`);
  } else {
    if (rates.length || notMeasured.length) out.push(`${at}: only a scored row may quote a rate; a count is not a score`);
    if (row.provenance !== null) out.push(`${at}.provenance: only a scored row carries one; expected null`);
    if (row.state === "scored-by-venue" && (!Array.isArray(row.substitutes) || row.substitutes.length === 0 || !isText(row.cadence))) out.push(`${at}: a row scored elsewhere names the venue and when it runs`);
    if (row.state === "not-assessed" && (!reasoned || !isText(reason?.provenance))) out.push(`${at}.reason: a not-assessed row carries its reason and provenance`);
    if (row.state === "not-applicable" && !reasoned) out.push(`${at}.reason: a not-applicable row says why`);
    if (row.state === "unrecognised" && !(Array.isArray(row.limitations) && row.limitations.includes(UNRECOGNISED_LIMIT))) out.push(`${at}.limitations: a row whose state is not recognised says so, and that it is to be read as not assessed`);
  }
  return out;
}

function coverageProblems(coverage: unknown, producers: number, at: string): string[] {
  const out = unknownKeys(coverage, KEYS.coverage, at);
  const unscored = isObject(coverage) && Array.isArray(coverage.unscored) ? coverage.unscored : null;
  if (!isObject(coverage) || !unscored) return [...out, `${at}: expected the detectors scored, those scored in part and a list of those not scored`];
  out.push(...unscored.flatMap((entry, index) => unknownKeys(entry, KEYS.unscored, `${at}.unscored[${index}]`)));
  if (!unscored.every((entry) => isObject(entry) && typeof entry.part === "boolean" && isPlainClientText(entry.name) && isPlainClientText(entry.why))) return [...out, `${at}.unscored: each detector not scored has a name and a reason in plain words, and says whether it is a part`];
  return [...out, ...coverageCountProblems(at, producers, coverage, unscored.map((entry) => (entry as { part: boolean }).part))];
}

function accountingProblems(accounting: unknown, delivered: { rows: number; cells: number } | null): string[] {
  if (!isObject(accounting)) return ["effectiveness.accounting: expected an object"];
  const out = unknownKeys(accounting, KEYS.accounting, "effectiveness.accounting");
  for (const population of ["rows", "cells"] as const) {
    const counts = isObject(accounting[population]) ? (accounting[population] as Record<string, unknown>) : {};
    out.push(...unknownKeys(counts, KEYS.counts, `effectiveness.accounting.${population}`));
    if (!isCount(counts.produced) || !isCount(counts.delivered) || !isCount(counts.withheld)) { out.push(`effectiveness.accounting.${population}: produced, delivered and withheld must be counted`); continue; }
    if (counts.produced !== counts.delivered + counts.withheld) out.push(`effectiveness.accounting.${population}: produced ${counts.produced} is not delivered ${counts.delivered} plus withheld ${counts.withheld}`);
    if (delivered ? counts.delivered !== delivered[population] : counts.delivered !== 0) out.push(`effectiveness.accounting.${population}: ${counts.delivered} declared delivered, ${delivered ? delivered[population] : 0} present in the document`);
    if (delivered && counts.withheld !== 0) out.push(`effectiveness.accounting.${population}: a delivered section withholds nothing; ${counts.withheld} declared withheld`);
  }
  return out;
}

/** Admission of the section as a document field: the same rules for a fresh run and a hand-edited file. */
export function validateEffectivenessSectionV1(value: unknown): string[] {
  if (!isObject(value)) return ["effectiveness: expected an object"];
  if (value.schemaVersion !== 1 || value.kind !== "harvey-effectiveness") return [`effectiveness: unknown schema (schemaVersion ${JSON.stringify(value.schemaVersion) ?? "absent"}, kind ${JSON.stringify(value.kind) ?? "absent"}); this report understands harvey-effectiveness version 1`];
  const out: string[] = [];
  const source = value.source;
  if (source !== null && !(isObject(source) && isText(source.sha256) && isText(source.command))) out.push("effectiveness.source: expected null or the digest and command of the result it was read from");
  out.push(...unknownKeys(source, KEYS.source, "effectiveness.source"));
  if (isObject(source) && !((source.schema === null || typeof source.schema === "number") && isTextOrNull(source.measuredAt) && isTextOrNull(source.sourceRevision))) out.push("effectiveness.source: schema is a number or null, and the date and revision are text or null");
  if (value.state === "not-assessed") {
    out.push(...unknownKeys(value, KEYS.notAssessed, "effectiveness"));
    for (const key of ["reasonCode", "reason", "provenance", "falsifier"]) if (!isText(value[key])) out.push(`effectiveness.${key}: a section that was not assessed states it`);
    if ("rows" in value || "cells" in value) out.push("effectiveness: a section that was not assessed cannot carry rows or cells");
    return [...out, ...accountingProblems(value.accounting, null)];
  }
  if (value.state !== "delivered") return [...out, `effectiveness.state: expected delivered or not-assessed, got ${JSON.stringify(value.state)}`];
  out.push(...unknownKeys(value, KEYS.delivered, "effectiveness"), ...unknownKeys(value.denominator, KEYS.denominator, "effectiveness.denominator"));
  if (!isObject(source)) out.push("effectiveness.source: a delivered section names the result it was read from");
  const denominator = isObject(value.denominator) ? value.denominator : {};
  if (!["producers", "trueFindingProducers", "answerKeyRows", "modules", "tiers"].every((key) => isCount(denominator[key]))) out.push("effectiveness.denominator: every count must be stated");
  if (!Array.isArray(value.rows) || !Array.isArray(value.cells)) return [...out, "effectiveness: a delivered section carries rows and cells"];
  out.push(...value.rows.flatMap(rowProblems));
  const rows = value.rows.filter(isObject);
  const ids = rows.map((row) => String(row.id));
  // A refused id is not quoted back: it is the unreviewed text the refusal is about.
  const named = new Map(rows.map((row) => [String(row.id), isRowId(row.id, row.module, row.tier) ? String(row.id) : "(a row with a refused id)"]));
  for (const id of duplicates(ids)) out.push(`effectiveness.rows: duplicate row ${named.get(id)}`);
  const keys: string[] = [];
  const listed = new Set<string>();
  let withCoverage = 0;
  for (const [index, cell] of value.cells.entries()) {
    out.push(...unknownKeys(cell, KEYS.cell, `effectiveness.cells[${index}]`));
    if (!isObject(cell) || !isModule(cell.module) || !isTier(cell.tier) || !(CELL_STATES as readonly unknown[]).includes(cell.state) || !isCount(cell.producers) || !Array.isArray(cell.rowIds) || !cell.rowIds.every(isText)) { out.push(`effectiveness.cells[${index}]: expected module, tier, state, producers and rowIds`); continue; }
    const key = `${cell.module}/${cell.tier}`;
    keys.push(key);
    const mine = rows.filter((row) => row.module === cell.module && row.tier === cell.tier);
    for (const id of cell.rowIds) listed.add(String(id));
    if (effectivenessJson([...cell.rowIds].map(String).sort()) !== effectivenessJson(mine.map((row) => String(row.id)).sort())) out.push(`effectiveness.cells ${key}: the cell lists row(s) that differ from the rows present for it; a dropped row would read as clean`);
    if (cell.producers > 0 && !mine.some((row) => row.state !== "not-applicable")) out.push(`effectiveness.cells ${key}: ${cell.producers} producer(s) and no row says what was measured or why not`);
    if (cell.coverage !== undefined) withCoverage++;
    const problems = cell.coverage === undefined ? [] : coverageProblems(cell.coverage, cell.producers, `effectiveness.cells ${key}.coverage`);
    out.push(...problems);
    if (problems.length === 0 && mine.every((row) => (ROW_STATES as readonly unknown[]).includes(row.state)) && cell.state !== cellStateOf(mine.map((row) => row.state as RowState), cell.coverage as EffectivenessCoverageV1 | undefined)) out.push(`effectiveness.cells ${key}: state ${String(cell.state)} does not follow from its rows and detectors`);
  }
  if (withCoverage !== 0 && withCoverage !== value.cells.length) out.push(`effectiveness.cells: ${value.cells.length - withCoverage} cell(s) do not say which of their detectors are scored, and the others do`);
  for (const key of duplicates(keys)) out.push(`effectiveness.cells: duplicate cell ${key}`);
  for (const module of AUDIT_MODULES) {
    const missing = PRODUCER_TIERS.filter((tier) => !keys.includes(`${module}/${tier}`));
    if (missing.length) out.push(`effectiveness: ${module} is missing its ${missing.join(", ")} tier(s); a module that is absent must not read as clean`);
  }
  for (const id of ids) if (!listed.has(id)) out.push(`effectiveness.rows: ${named.get(id)} belongs to no module/tier cell`);
  return [...out, ...accountingProblems(value.accounting, { rows: value.rows.length, cells: value.cells.length })];
}

interface EffectivenessLedger {
  ok: boolean;
  errors: string[];
  rows: { produced: number; delivered: number; withheld: number };
  cells: { produced: number; delivered: number; withheld: number };
  withheldReason: string | null;
}

/**
 * Produced equals delivered plus withheld, by identity and content, for rows and for cells.
 * `produced` is the section built from the upstream artifact; `delivered` is what a later seam holds:
 * the document's field, or the rows read back out of the rendered report.
 */
export function effectivenessLedger(produced: EffectivenessSectionV1, delivered: { rows: readonly unknown[]; cells: readonly unknown[] } | null): EffectivenessLedger {
  const errors: string[] = [];
  const want = produced.state === "delivered" ? { rows: produced.rows as unknown[], cells: produced.cells as unknown[] } : { rows: [], cells: [] };
  const got = delivered ?? { rows: [], cells: [] };
  const identity = { rows: (row: unknown) => (isObject(row) ? String(row.id) : "(not a row)"), cells: (cell: unknown) => (isObject(cell) ? `${String(cell.module)}/${String(cell.tier)}` : "(not a cell)") };
  for (const population of ["rows", "cells"] as const) {
    const wanted = new Map(want[population].map((unit) => [identity[population](unit), effectivenessJson(unit)]));
    const seen = got[population].map(identity[population]);
    for (const id of duplicates(seen)) errors.push(`${population}: ${id} is delivered more than once`);
    for (const unit of got[population]) {
      const id = identity[population](unit);
      if (!wanted.has(id)) errors.push(`${population}: ${id} was delivered and never produced`);
      else if (wanted.get(id) !== effectivenessJson(unit)) errors.push(`${population}: ${id} reached the deliverable changed`);
    }
    for (const id of wanted.keys()) if (!seen.includes(id)) errors.push(`${population}: ${id} was produced and not delivered`);
  }
  if (produced.state === "not-assessed" && (got.rows.length || got.cells.length)) errors.push("a withheld result delivered rows");
  return {
    ok: errors.length === 0, errors,
    rows: { produced: produced.accounting.rows.produced, delivered: got.rows.length, withheld: produced.accounting.rows.withheld },
    cells: { produced: produced.accounting.cells.produced, delivered: got.cells.length, withheld: produced.accounting.cells.withheld },
    withheldReason: produced.state === "not-assessed" ? produced.reasonCode : null,
  };
}

const RATE_WORDS: Record<RateName, (n: number, d: number) => string> = {
  recall: (n, d) => `recall ${n} of ${d} planted defects caught`,
  precision: (n, d) => `precision ${n} of ${d} flagged rows were planted defects`,
  specificity: (n, d) => `specificity ${n} of ${d} benign lookalikes left unflagged`,
};
/** A rate that is not complete never rounds up to 100%. */
const percent = (numerator: number, denominator: number): string => (numerator === denominator ? "100%" : `${Math.min(99.9, Math.round((numerator / denominator) * 1000) / 10).toFixed(1)}%`);
const TIER_LABEL: Record<ProducerTier, string> = { free: "free tier", connected: "connected tier", dynamic: "dynamic tier", paid: "paid tier" };

export const EFFECTIVENESS_CELL_LABEL: Record<CellState, string> = { scored: "Scored", "partially-scored": "Partly scored", "scored-by-venue": "Scored elsewhere, no rate here", "partially-scored-by-venue": "Partly scored elsewhere, no rate here; the rest not assessed", "not-assessed": "Not assessed", "not-applicable": "Not applicable", unrecognised: "State not recognised by this report version; read as not assessed" };
export const EFFECTIVENESS_MODULES: readonly AuditModule[] = AUDIT_MODULES;
export const EFFECTIVENESS_TIERS = PRODUCER_TIERS;
export const effectivenessModuleTitle = (module: AuditModule): string => `${module} ${MODULE_NAMES[module]}`;

/** What a cell of the module table says: its state, and how many of its detectors are scored. */
export function effectivenessCellText(cell: EffectivenessCellV1): string {
  const label = EFFECTIVENESS_CELL_LABEL[cell.state];
  if (!cell.coverage) return `${label} (${cell.producers} producer${cell.producers === 1 ? "" : "s"})`;
  if (cell.producers === 0) return label;
  const { scored, inPart } = cell.coverage;
  return `${label} (${scored} of ${cell.producers} detector${cell.producers === 1 ? "" : "s"}${inPart ? `, ${inPart} in part` : ""})`;
}

/** The sentence under a module's rows that names what its cell at one tier does not score; empty when it scores everything. */
export function effectivenessUnscoredText(cell: EffectivenessCellV1): string {
  if (!cell.coverage?.unscored.length) return "";
  const { scored, inPart, unscored } = cell.coverage;
  const label = TIER_LABEL[cell.tier];
  const one = scored === 1 || cell.producers === 1;
  return `${label.charAt(0).toUpperCase()}${label.slice(1)}: ${scored} of ${cell.producers} detector${cell.producers === 1 ? "" : "s"} ${one ? "has" : "have"} a planted example that scores ${one ? "it" : "them"}${inPart ? ` (${inPart} only in part)` : ""}. Not scored: ${unscored.map((entry) => entry.name).join("; ")}.`;
}

/** The one line a reader scans: the state, and for a score every rate with the counts behind it. */
export function effectivenessHeadline(row: EffectivenessRowV1): string {
  const where = `${row.module}, ${TIER_LABEL[row.tier]}`;
  const outside = outsideRateWords(row.population);
  if (row.state === "scored") {
    const quoted = row.rates.map((rate) => `${RATE_WORDS[rate.name](rate.numerator, rate.denominator)} (${percent(rate.numerator, rate.denominator)})`);
    const unquoted = row.notMeasured.map((entry) => `${entry.name} not measured`);
    return `${where}. Scored: ${[...quoted, ...unquoted].join("; ")}${outside.length ? `. Outside these rates: ${outside.join("; ")}` : ""}`;
  }
  if (row.state === "scored-by-venue") return `${where}. Scored elsewhere, no rate quoted here: ${row.population.positives} planted defect(s) and ${row.population.negatives} benign lookalike(s)${outside.length ? `. Outside that population: ${outside.join("; ")}` : ""}`;
  if (row.state === "not-assessed") return `${where}. Not assessed: ${row.population.producers ?? 0} producer(s), ${row.population.positives} planted defect(s) and ${row.population.negatives} benign lookalike(s) with no score. A gap, not a clean result`;
  if (row.state === "unrecognised") return `${where}. State not recognised by this report version: no score is shown for this row. A gap, not a clean result`;
  return `${where}. Not applicable: no finding producer is registered here`;
}

/**
 * What run-audit prints beside the ledger: each of the ten modules with the state of its four tiers,
 * then every row that has a population, with the counts behind any rate, then what the client report
 * will say where it prints less than the document holds.
 */
export function formatEffectivenessSummary(section: EffectivenessSectionV1): string[] {
  if (section.state === "not-assessed") return [...EFFECTIVENESS_MODULES.map((module) => `${effectivenessModuleTitle(module)}: not assessed (${section.reasonCode})`), `The client report says: ${effectivenessWithheldText(section.reasonCode)}`];
  const unworded = section.rows.filter((row) => effectivenessClientView(row).fixedSentence).length;
  const { measuredOn, harveyRevision } = effectivenessClientSource(section);
  const modules = EFFECTIVENESS_MODULES.flatMap((module) => {
    const tiers = EFFECTIVENESS_TIERS.map((tier) => {
      const cell = section.cells.find((candidate) => candidate.module === module && candidate.tier === tier);
      return `${tier}: ${cell ? effectivenessCellText(cell) : "missing"}`;
    });
    const unscored = section.cells.filter((cell) => cell.module === module).map(effectivenessUnscoredText).filter(Boolean);
    return [`${effectivenessModuleTitle(module)} | ${tiers.join(" | ")}`, ...unscored.map((text) => `    ${text}`), ...section.rows.filter((row) => row.module === module && row.state !== "not-applicable").map((row) => `    ${effectivenessHeadline(row)}`)];
  });
  return [...modules, `Measured on ${String(measuredOn)} at Harvey revision ${String(harveyRevision)}. Rows the client report describes with a fixed sentence for want of plain words: ${unworded}.`];
}

// ---------------------------------------------------------------------------------------------
// What the client report prints (GitLab #3364). The document keeps every technical field; the
// report prints only counts, this file's own sentences and the producer's plain words.
// ---------------------------------------------------------------------------------------------

// A producer's sentence is printed only when every word of it has a shape plain English has. Anything
// else (a path, a command, an identifier, a long number) replaces the whole sentence with a fixed one:
// rewriting it would mean guessing which part is safe. A new compound or name is refused until it is
// added to the reviewed words.
const SENTENCE_MAX = 500;
const PLAIN_CHARACTERS = /^[A-Za-z0-9 ,.;:'()?-]+$/;
const PLAIN_WORD = /^(?:M(?:1[01]|[1-9])|[A-Za-z][a-z]*(?:'[a-z]+)?|\d{1,4}|\d{4}-\d{2}-\d{2})$/;
const REVIEWED_WORDS: ReadonlySet<string> = new Set(["AI", "AI-assisted", "GraphQL", "JavaScript", "TypeScript", "blocking-call", "dead-code", "false-alarm", "hand-written", "machine-readable", "mutation-testing", "near-copies", "over-budget", "page-boundary", "pen-test", "recall-only", "sign-in", "specificity-only", "stand-in", "tenant-scope", "test-quality", "unused-code", "yes-or-no"]);
// Commands, tools and CI words that are shaped like English. "Python" is also a language name, so only
// its command spelling is here.
const COMMAND_WORD = /^(?:apt|awk|bash|brew|bun|cargo|cat|cd|chmod|curl|deno|docker|dockerfile|env|eslint|exit|gh|git|glab|gradle|grep|heavy|helm|jest|job|jobs|jq|jscpd|knip|kubectl|make|makefile|mvn|node|npm|npx|pip|pipeline|pipelines|playwright|pnpm|psql|pytest|rm|runner|runners|sed|semgrep|sh|stryker|sudo|supabase|terraform|tsc|tsx|vitest|wget|workflow|workflows|yarn|zsh)$/i;
const NUMBERED_RUN = /\b(?:run|build|id|number)s?\b[ :;,.'()?-]*\d/i;

export function isPlainClientText(value: unknown): value is string {
  if (!isText(value) || value.length > SENTENCE_MAX || !PLAIN_CHARACTERS.test(value) || NUMBERED_RUN.test(value)) return false;
  return value.split(" ").filter(Boolean).every((token) => {
    const word = token.replace(/^['(]+/, "").replace(/[)',.;:?]+$/, "");
    if (REVIEWED_WORDS.has(word) || REVIEWED_WORDS.has(word.charAt(0).toLowerCase() + word.slice(1))) return true;
    return PLAIN_WORD.test(word) && !COMMAND_WORD.test(word) && !/^python$/.test(word);
  });
}
const plainOr = (value: unknown, fallback: string): string => (isPlainClientText(value) ? value : fallback);

const KEPT_INTERNALLY = "is kept in the machine-readable engagement document; this report has no plain-language wording for it.";
export const EFFECTIVENESS_FALLBACK = {
  measured: `The description of what this row measured ${KEPT_INTERNALLY}`,
  source: `The record of where this row came from ${KEPT_INTERNALLY}`,
  change: `The record of what would change this row ${KEPT_INTERNALLY}`,
  why: `The reason for this row ${KEPT_INTERNALLY}`,
  standIn: `The name of the other check that stands in for a score ${KEPT_INTERNALLY}`,
  limit: `A further limit on what this row establishes ${KEPT_INTERNALLY}`,
} as const;

// These two are stored in the section, so its own check reads them: they must pass isPlainClientText themselves. The
// words they replace are in Harvey's result only, not in the engagement document.
const UNSCORED_FALLBACK = {
  name: "A detector this report has no plain name for",
  why: "The reason why this detector is not scored is in Harvey's own result, and it has no plain wording for this report.",
};

const NO_PRODUCER_WORDS = {
  limit: "Nothing was measured here, so it says nothing about how well anything detects.",
  measured: "Harvey registers no detector for this module at this tier.",
  source: "Read from Harvey's inventory of detectors.",
  change: "Registering a detector for this module at this tier would give it something to measure.",
};
const UNRECOGNISED_WORDS = {
  measured: "This report version does not know the state of this row.",
  source: "Read from Harvey's measurement of its own detectors.",
  change: "A report produced by a version that knows the state would describe it.",
};

export interface EffectivenessClientRow {
  id: string;
  module: AuditModule;
  tier: ProducerTier;
  state: RowState;
  whatWasMeasured: string;
  whyNoScore?: string;
  whereItCameFrom: string;
  whatWouldChangeIt: string;
  checksThatStandIn?: string[];
  limitations: string[];
  rates?: EffectivenessRateV1[];
  notMeasured?: { name: RateName; reason: string }[];
  population: EffectivenessRowV1["population"];
}

const NO_LIMIT_RECORDED = "No further limit is recorded for this row.";

// Every sentence that stands where the producer's own words should: this file's and the producers'.
const FIXED_SENTENCE_MARKS: readonly string[] = ["this report has no plain-language wording", UNNAMED_STAND_IN, UNRECORDED_SCHEDULE, UNRECOGNISED_WORDS.measured];

/** The client view of one row, and whether any of it is a fixed sentence for want of plain words. */
export function effectivenessClientView(row: EffectivenessRowV1): { client: EffectivenessClientRow; fixedSentence: boolean } {
  const client = effectivenessClientRow(row);
  const printed = [client.whatWasMeasured, client.whyNoScore, client.whereItCameFrom, client.whatWouldChangeIt, ...(client.checksThatStandIn ?? []), ...client.limitations, ...(client.notMeasured ?? []).map((entry) => entry.reason)];
  return { client, fixedSentence: printed.some((sentence) => FIXED_SENTENCE_MARKS.some((mark) => sentence?.includes(mark))) };
}

/** Each count by name, never a spread; an uncounted producer total is left out of the page. */
function clientPopulation({ positives, negatives, producers, listedNotScored, recordedGaps }: Population): Population {
  return { positives, negatives, listedNotScored, recordedGaps, ...(producers === null ? {} : { producers }) } as Population;
}

export function effectivenessClientRow(row: EffectivenessRowV1): EffectivenessClientRow {
  const outside = outsideRateLimitations(row.population);
  const own = [...outside, UNRECOGNISED_LIMIT];
  const producerLimits = row.limitations.filter((line) => !own.includes(line)).length;
  const fixed = row.state === "not-applicable" ? NO_PRODUCER_WORDS : row.state === "unrecognised" ? UNRECOGNISED_WORDS : undefined;
  const plain = fixed ? undefined : row.plain;
  // Limits are matched by position, so a list of another length is not paired off: it is counted.
  const limits = plain && plain.limits.length === producerLimits
    ? plain.limits.map((line) => plainOr(line, EFFECTIVENESS_FALLBACK.limit))
    : row.state === "not-applicable" ? [NO_PRODUCER_WORDS.limit] : fixed || producerLimits === 0 ? [] : [`${producerLimits} limit(s) on what this row establishes are kept in the machine-readable engagement document; this report has no plain-language wording for them.`];
  const needsWhy = !fixed && (row.state === "not-assessed" || row.reason !== null);
  const standIns = row.substitutes.map((_, index) => plainOr(plain?.standIns[index], EFFECTIVENESS_FALLBACK.standIn));
  const listed = [...limits, ...outside, ...(row.state === "unrecognised" ? [UNRECOGNISED_LIMIT] : [])];
  return {
    id: row.id, module: row.module, tier: row.tier, state: row.state,
    whatWasMeasured: fixed?.measured ?? plainOr(plain?.measured, EFFECTIVENESS_FALLBACK.measured),
    ...(needsWhy ? { whyNoScore: plainOr(plain?.why, EFFECTIVENESS_FALLBACK.why) } : {}),
    whereItCameFrom: fixed?.source ?? plainOr(plain?.source, EFFECTIVENESS_FALLBACK.source),
    whatWouldChangeIt: fixed?.change ?? plainOr(plain?.change, EFFECTIVENESS_FALLBACK.change),
    ...(standIns.length ? { checksThatStandIn: standIns } : {}),
    limitations: listed.length ? listed : [NO_LIMIT_RECORDED],
    ...(row.rates.length ? { rates: row.rates.map(({ name, numerator, denominator }) => ({ name, numerator, denominator })) } : {}),
    ...(row.notMeasured.length ? { notMeasured: row.notMeasured.map(({ name, reason }) => ({ name, reason: plainOr(reason, EFFECTIVENESS_FALLBACK.why) })) } : {}),
    population: clientPopulation(row.population),
  };
}

/** Which result was read, without the command that produces it. */
export function effectivenessClientSource(section: Extract<EffectivenessSectionV1, { state: "delivered" }>): Record<string, unknown> {
  const { source, denominator } = section;
  const shaped = (value: string | null, shape: RegExp): string => (value !== null && shape.test(value) ? value : "not recorded");
  return {
    measuredOn: shaped(source.measuredAt, /^\d{4}-\d{2}-\d{2}$/),
    harveyRevision: shaped(source.sourceRevision, /^[0-9a-f]{40}$/),
    resultDigest: shaped(source.sha256, /^[0-9a-f]{64}$/),
    denominator: { producers: denominator.producers, trueFindingProducers: denominator.trueFindingProducers, answerKeyRows: denominator.answerKeyRows, modules: denominator.modules, tiers: denominator.tiers },
  };
}

const WITHHELD_WORDS: Record<string, string> = {
  "effectiveness-field-absent": "This document carries no effectiveness record.",
  "effectiveness-result-unreadable": "The effectiveness result could not be read.",
  "effectiveness-result-schema-unsupported": "The effectiveness result is in a format this report version does not understand.",
  "effectiveness-result-stale": "The effectiveness result was measured on a different version of Harvey from the one that produced this report, so it describes other detectors.",
  "effectiveness-result-incomplete": "The effectiveness result is incomplete or inconsistent, and a table with a missing row could let that row read as clean.",
  "effectiveness-result-failed": "The effectiveness result failed its own checks.",
  "effectiveness-section-invalid": "The effectiveness section built from the result did not pass this report's own checks.",
};

/** The whole-section gap in fixed sentences: the recorded reason and falsifier stay in the document. */
export function effectivenessWithheldText(reasonCode: string): string {
  const known = Object.hasOwn(WITHHELD_WORDS, reasonCode);
  return `Detection effectiveness was not assessed. ${known ? WITHHELD_WORDS[reasonCode] : "The effectiveness result could not be used."} ${NO_SCORES} It would come from Harvey's measurement of its own detectors against its answer key. A complete, current measurement made by the version of Harvey that produces the report would let the scores be shown.${known ? ` (${reasonCode})` : ""}`;
}

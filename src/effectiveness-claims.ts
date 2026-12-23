// Claim guard: a count of detectors, rules or fixtures is not a measure of effectiveness (GitLab #1168,
// child of GitLab #1118).
//
// Harvey can count what it has (`pnpm detector-census`) and can score what it measured
// (src/effectiveness-result.ts). The two were once read as one: "N detectors" stood in for coverage.
// This guard reads prose and refuses a sentence that states an effectiveness property on the strength
// of an inventory count alone. A sentence passes when it carries a scored observation, which is a
// numerator with its denominator beside the word for what was scored, or when the clause making the
// statement denies the relation.
//
// Two readers, two scopes:
//
//   - Harvey's own capability and client prose (src/effectiveness-claims.test.ts) is read with
//     `countAsEffectivenessClaims`. Everything counted there is Harvey's, so any inventory unit counts.
//   - An engagement's free text (`engagementTextClaims`, called by src/cli/run-audit.ts before any
//     module runs) is mostly about the CLIENT's application, which has its own tests, checks, rules
//     and patterns. "The suite has 240 test cases but line coverage is 31%" is an audit result, not
//     a claim about Harvey. There only a count of Harvey's own inventory is read: detectors, or
//     another unit that the sentence itself ties to Harvey, the scan or the audit.
//
// Document admission (src/findings.ts) does not call this guard: a stored engagement file is never
// refused on its wording. It is a wording check on sentences. It does not read a table's columns,
// and it does not judge whether a quoted score is true; the effectiveness result does that.

const TIED_UNIT = "rules?|fixtures?|checks?|probes?|patterns?|signatures?|(?:corpus|answer-key) rows?";
const NUMBER = "(?:(?<![#+\\w.,-])\\d[\\d,]*\\+?|\\b(?:dozens|hundreds|thousands) of)";
const BETWEEN = "\\s+(?:[A-Za-z][\\w-]*\\s+){0,3}?";
/** A stated size of the inventory: "439 detectors", "over 2,800 rules", "hundreds of fixtures". Not an issue number or "N+1". */
const INVENTORY_COUNT = new RegExp(`${NUMBER}${BETWEEN}(?:detectors?|${TIED_UNIT}|test cases?)\\b`, "gi");
/** Detectors are Harvey's wherever they are counted. */
const DETECTOR_COUNT = new RegExp(`${NUMBER}${BETWEEN}detectors?\\b`, "gi");
// Another unit is Harvey's only when the words before the number say whose it is: a possessive
// ("Harvey's 40 checks", "the scan's 2,800 rules") or Harvey as the one that has or runs them
// ("Harvey runs 523 rules"). "The audit found 3 authorization checks missing" is about the client.
const OWNER = "(?:Harvey|our|the\\s+(?:scan|scanner|audit))(?:'s|\u2019s)|\\bour";
const HOLDER = "(?:Harvey|we|the\\s+(?:scan|scanner|audit))\\s+(?:runs?|has|have|ships?|uses?|appl(?:y|ies)|includes?|contains?|carr(?:y|ies)|executes?)";
const TIED_COUNT = new RegExp(`(?:\\b(?:${OWNER})|\\b${HOLDER})\\s+(?:(?:over|about|around|some|more than|nearly|roughly|its|all)\\s+){0,2}(${NUMBER}${BETWEEN}(?:${TIED_UNIT})\\b)`, "gi");

const NOUN_TERM = /\b(?:coverage|recall|precision|effectiveness|effective|accuracy|accurate|detection rate|catch rate|comprehensive(?:ly)?|thorough(?:ly)?|exhaustive(?:ly)?)\b/gi;
// The verb forms of the same claim ("523 detectors cover every risk", "and catches every leak").
// They are everyday words, so they are read only beside a count of Harvey's own inventory.
const VERB_TERM = /\b(?:covers?|covering|covered|catch(?:es)?|caught|(?:detects?|finds?|flags?)\s+(?:every|all|any)\b)/gi;

// A numerator with its denominator is a score only beside the word for what was scored, or with the
// percentage it works out to. "10 of 10 modules" and "40/40 cells" count parts of the product, and
// a bare fraction does not make the sentence a measurement.
const NOT_A_POPULATION = "(?!\\s+(?:modules?|tiers?|cells?|categories|areas?|phases?)\\b)";
const FRACTION_TEXT = `\\b\\d[\\d,]*(?:\\s*\\/\\s*|\\s+of\\s+)\\d[\\d,]*\\b${NOT_A_POPULATION}`;
const FRACTION = new RegExp(FRACTION_TEXT, "i");
const FRACTION_WITH_PERCENT = new RegExp(`${FRACTION_TEXT}(?:\\s+[\\w-]+){0,3}\\s*\\(\\s*\\d+(?:\\.\\d+)?\\s*%\\s*\\)`, "i");
const SCORE_WORDING = /\b(?:recall|precision|specificity|planted|caught|missed|flagged|cleared|false\s+(?:positives?|negatives?|alarms?)|true\s+(?:positives?|negatives?)|TP|FN|FP|TN)\b/i;
const CONFUSION_COUNT = /\bTP\s+\d+\b|\b\d+\s+(?:true|false)\s+(?:positives?|negatives?)\b/i;
const isScoredObservation = (sentence: string): boolean => CONFUSION_COUNT.test(sentence) || FRACTION_WITH_PERCENT.test(sentence) || (FRACTION.test(sentence) && SCORE_WORDING.test(sentence));

const DENIAL = /\b(?:not|never|no|nor|neither|cannot|without|rather than|instead of)\b|n't\b/i;
/** "Not only find bugs but give comprehensive coverage" asserts the claim; it denies nothing. */
const NOT_A_DENIAL = /\bnot\s+(?:only|just|merely|simply)\b/gi;

interface CountClaim {
  /** The sentence as written, whitespace collapsed. */
  readonly sentence: string;
  readonly count: string;
  readonly term: string;
}

/** One unit of prose a reader takes in at once: a sentence, a list item, a table row or a heading. */
function sentences(text: string): string[] {
  return text
    .split(/\n\s*\n|\n(?=\s*(?:[-*+]|\d+\.|#{1,6}|\|)\s)/)
    .flatMap((block) => block.replace(/\s*\n\s*/g, " ").split(/(?<=[.!?])\s+(?=[A-Z"'`*([])/))
    .map((sentence) => sentence.trim())
    .filter(Boolean);
}

/** A count supports a term only when both sit in one clause, this close together. */
const CLAIM_WINDOW_WORDS = 12;
const words = (fragment: string): number => fragment.trim().split(/\s+/).filter(Boolean).length;

interface Span { readonly index: number; readonly text: string }
const spans = (clause: string, pattern: RegExp, group = 0): Span[] => [...clause.matchAll(pattern)].map((match) => ({ index: match.index + match[0].length - match[group]!.length, text: match[group]! }));
const near = (clause: string, count: Span, term: Span): boolean => {
  const between = count.index < term.index ? clause.slice(count.index + count.text.length, term.index) : clause.slice(term.index + term.text.length, count.index);
  return words(between) <= CLAIM_WINDOW_WORDS;
};

/**
 * Every sentence of `text` that states an effectiveness property from an inventory count alone.
 * Read as Harvey's own prose unless `ownInventoryOnly` is set, which reads only counts of Harvey's
 * own inventory (an engagement's text, where other counts belong to the client's application).
 */
export function countAsEffectivenessClaims(text: string, { ownInventoryOnly = false }: { ownInventoryOnly?: boolean } = {}): CountClaim[] {
  const out: CountClaim[] = [];
  for (const sentence of sentences(text)) {
    if (isScoredObservation(sentence)) continue;
    // A colon, semicolon, dash or bracket starts another clause: "Coverage notice: 4 check families" claims nothing.
    for (const clause of sentence.split(/[;:()\u2013\u2014]|\s-\s/)) {
      // A denial exempts the clause it is in, not a claim made after it.
      if (DENIAL.test(clause.replace(NOT_A_DENIAL, " "))) continue;
      const own = [...spans(clause, DETECTOR_COUNT), ...spans(clause, TIED_COUNT, 1)];
      const nounCounts = ownInventoryOnly ? own : spans(clause, INVENTORY_COUNT);
      const pairs = [
        ...spans(clause, NOUN_TERM).flatMap((term) => nounCounts.filter((count) => near(clause, count, term)).map((count) => ({ count, term }))),
        ...spans(clause, VERB_TERM).flatMap((term) => own.filter((count) => count.index < term.index && near(clause, count, term)).map((count) => ({ count, term }))),
      ];
      const claim = pairs[0];
      if (claim) { out.push({ sentence, count: claim.count.text, term: claim.term.text }); break; }
    }
  }
  return out;
}

/**
 * The same claim in an engagement's free text, one message per sentence, read from every string
 * field of the given record (the `--meta` file). Only a count of Harvey's own inventory is read, so
 * wording about the client's tests, checks and rules passes.
 */
export function engagementTextClaims(record: unknown): string[] {
  if (typeof record !== "object" || record === null) return [];
  return Object.entries(record).flatMap(([field, value]) => (typeof value === "string" ? countAsEffectivenessClaims(value, { ownInventoryOnly: true }).map((claim) => `${field}: states "${claim.term}" from a count of Harvey's own inventory alone ("${claim.count}"); quote a measured score with its numerator and denominator, or drop the claim`) : []));
}

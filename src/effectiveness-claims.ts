// Claim guard: a count of detectors, rules or fixtures is not a measure of effectiveness (GitLab #1168,
// child of GitLab #1118).
//
// Harvey can count what it has (`pnpm detector-census`) and can score what it measured
// (src/effectiveness-result.ts). The two were once read as one: "N detectors" stood in for coverage.
// This guard reads prose and refuses a sentence that states an effectiveness property on the strength
// of an inventory count alone. A sentence passes when it carries a scored observation, which is a
// numerator with its denominator, or when the clause making the statement denies the relation.
//
// What it reads is decided by its callers: the tree's capability and client prose
// (src/effectiveness-claims.test.ts) and an engagement document's own free text at admission
// (src/findings.ts). It is a wording check on sentences. It does not read a table's columns, and it
// does not judge whether a quoted score is true; the effectiveness result does that.

const INVENTORY_UNIT = "detectors?|rules?|fixtures?|checks?|probes?|patterns?|signatures?|(?:corpus|answer-key) rows?|test cases?";
/** A stated size of the inventory: "439 detectors", "over 2,800 rules", "hundreds of fixtures". Not an issue number or "N+1". */
const INVENTORY_COUNT = new RegExp(`(?:(?<![#+\\w.,-])\\d[\\d,]*\\+?|\\b(?:dozens|hundreds|thousands) of)\\s+(?:[A-Za-z][\\w-]*\\s+){0,3}?(?:${INVENTORY_UNIT})\\b`, "gi");
const EFFECTIVENESS_TERM = /\b(?:coverage|recall|precision|effectiveness|effective|accuracy|accurate|detection rate|catch rate|comprehensive(?:ly)?|thorough(?:ly)?|exhaustive(?:ly)?)\b/gi;
/** A numerator with its denominator: "633/634", "633 of 634", or confusion counts. */
const SCORED_OBSERVATION = /\b\d[\d,]*\s*\/\s*\d[\d,]*\b|\b\d[\d,]*\s+of\s+\d[\d,]*\b|\bTP\s+\d+\b|\b\d+\s+(?:true|false)\s+(?:positives?|negatives?)\b/i;
const DENIAL = /\b(?:not|never|no|nor|neither|cannot|without|rather than|instead of)\b|n't\b/i;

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

/** Every sentence of `text` that states an effectiveness property from an inventory count alone. */
export function countAsEffectivenessClaims(text: string): CountClaim[] {
  const out: CountClaim[] = [];
  for (const sentence of sentences(text)) {
    if (SCORED_OBSERVATION.test(sentence)) continue;
    // A colon, semicolon, dash or bracket starts another clause: "Coverage notice: 4 check families" claims nothing.
    for (const clause of sentence.split(/[;:()\u2013\u2014]|\s-\s/)) {
      // A denial exempts the clause it is in, not a claim made after it.
      if (DENIAL.test(clause)) continue;
      const counts = [...clause.matchAll(INVENTORY_COUNT)];
      const claim = [...clause.matchAll(EFFECTIVENESS_TERM)].flatMap((term) => counts.filter((count) => {
        const between = count.index < term.index ? clause.slice(count.index + count[0].length, term.index) : clause.slice(term.index + term[0].length, count.index);
        return words(between) <= CLAIM_WINDOW_WORDS;
      }).map((count) => ({ sentence, count: count[0], term: term[0] })))[0];
      if (claim) { out.push(claim); break; }
    }
  }
  return out;
}

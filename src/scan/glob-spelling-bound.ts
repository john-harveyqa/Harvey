// The bound on brace expansion shared by the jscpd (M4, GitLab #2316) and knip (M5, GitLab #2324) client-pattern checks.
// Both engines glob with fast-glob 3.3.3, which expands braces with micromatch.braces (braces 3.0.3). This module imports
// nothing, so the knip check can also load it inside the knip child (GitLab #2324: a client's executable knip
// configuration is checked there, after it resolves).

/** The most spellings either check hands fast-glob's generateTasks, which builds every spelling in the caller's process. */
export const MAX_PATTERN_SPELLINGS = 256;

// braces 3.0.3 (lib/parse.js), which micromatch.braces runs, gives meaning to \ [ ] ( ) " ' ` and to "$" before "{";
// every other printable ASCII character is text to it, so in a pattern made only of those its braces pair as a stack's.
const BRACE_PLAIN = /^[\x20-\x7e]*$/;
const BRACE_SYNTAX = /[\\[\]()"'`$]/;

/**
 * An upper bound on how many spellings micromatch.braces (braces 3.0.3) makes of a pattern holding no backslash and no
 * `..` once the characters braces skips (U+00A0, U+FEFF) are removed, so no brace range: lists are its only expansion.
 *
 * Why it does not undercount (lib/parse.js, lib/expand.js): a list with c commas expands to the sum of its c+1 items, an
 * item to the product of the lists inside it (a paren node is transparent: its commas are text, its braces append into
 * the same item); text, quotes, brackets, "${", an unclosed brace and a comma-free brace add no spelling. So the count is
 * at most the product, over braces' own brace nodes, of (commas + 1). Every comma braces separates on is a "," after the
 * first "{", and that product is at most 2^(those commas): the comma bound, whatever braces pairs with what. For a
 * pattern of BRACE_PLAIN characters with no BRACE_SYNTAX, braces opens on "{", gives a comma to the innermost open brace,
 * closes on "}" when the innermost block is a brace and makes everything else text, which is the stack below, so the
 * product it computes is over braces' own brace nodes (GitLab !363 363-R2-1: ten extensions are ten spellings). Any other
 * pattern keeps the comma bound (363-R3-1: "{[}],x}" pairs differently in braces, where "[}]" is one text node).
 */
export function braceSpellingBound(pattern: string): number {
  if (!BRACE_PLAIN.test(pattern) || BRACE_SYNTAX.test(pattern)) {
    const firstBrace = pattern.indexOf("{");
    const commas = firstBrace < 0 ? 0 : pattern.slice(firstBrace).split(",").length - 1;
    return commas > 30 ? Infinity : 2 ** commas;
  }
  const open: number[] = [];
  let product = 1;
  for (const char of pattern) {
    if (char === "{") open.push(0);
    else if (char === "," && open.length > 0) open[open.length - 1]! += 1;
    else if (char === "}" && open.length > 0) {
      product *= open.pop()! + 1;
      if (product > MAX_PATTERN_SPELLINGS) return product;
    }
  }
  return product;
}

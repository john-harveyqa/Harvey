import { describe, expect, it } from "vitest";
import { workOf } from "./cli/counted-work-test-support.js";
import { redactedLines } from "./scan/source-excerpt.js";
import { redactSecrets } from "./secret-redact.js";
import { GROWTH_SHAPES } from "./cli/secret-redact-growth-shapes-test-support.js";

// GitLab #2394, GitLab #2756 (31-R1-3, 31-S1-2): the redactor reads a character loop, a pass that copies an array and a
// source excerpt in time linear in the text. The counter rows of src/secret-redact-wide-shapes.test.ts charge the searches
// of a run (a regular expression, indexOf) and do not see these loops, which were timed here, by the thread's CPU clock,
// until a hosted run read 1.5077 against a limit of 1.5 on a head that touches no redaction code, and another read a
// quadratic sample under 1.8, each at about twice the runner's cores. A clock reading measures the host as well as the loop,
// and a retake only narrows that, so these rows count work (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows").
//
// `workOf` (src/cli/counted-work-test-support.ts) says what is counted and what is not. The wide-shapes file's counter rows
// charge `exec`, `indexOf` and `lastIndexOf` by the characters the call covers, not by backtracking steps, and its "anchors
// every new expression" row checks a fixed list of eight expression names (GitLab #3160 tracks making that discover every
// expression). So time inside one built-in call that `workOf` does not charge is bounded only by the coarse CPU-time ceiling
// of src/secret-redact-cpu-ceiling.test.ts. Counting starts when that module loads, and V8 counts only a function that first
// runs after that, so these rows have a file of their own.

// A text four times as long may do at most 1.5 times the work per input character (the bound of the counter rows), and each
// doubling at most 1.3 times: a rule that reads from the start of the text again at each position grows it two times a
// doubling. The sizes start at 25 kB: MEASURED 2026-12-19, the heredoc shape counts 1.8 blocks a character at 6 kB and 13.5
// from 25 kB on (a text that short is read by a shorter path), which is no growth of the loop but is not flat either.
const SIZES = [25_000, 50_000, 100_000] as const;
const GROWTH_LIMIT = 1.5;
const DOUBLING_LIMIT = 1.3;
// The excerpt keeps the text it last read, so the same text a second time costs nothing: a second reading of one size is of a
// text one character longer, and the two counts agree within ten percent (a trailing space is not always free: the long-flag shape reads 5 percent more with it), which is how a count lost to a faster tier shows.
const perCharacter = (make: (n: number) => string, run: (text: string) => void, sizes: readonly number[] = SIZES): number[] =>
  sizes.map((n) => {
    const text = make(n);
    const work = workOf(() => run(text));
    const again = workOf(() => run(`${text} `));
    expect(Math.abs(again - work) / work, `${n} characters counted ${work}, then ${again} with one more`).toBeLessThan(0.1);
    expect(work, `no work was counted for ${n} characters`).toBeGreaterThan(n / 2);
    return work / n;
  });
const growth = (make: (n: number) => string, run: (text: string) => void, sizes: readonly number[] = SIZES): { overall: number; doubling: number } => {
  const work = perCharacter(make, run, sizes);
  return { overall: work.at(-1)! / work[0]!, doubling: Math.max(...work.slice(1).map((w, i) => w / work[i]!)) };
};
const isFlat = (g: { overall: number; doubling: number }): boolean => g.overall < GROWTH_LIMIT && g.doubling < DOUBLING_LIMIT;
const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);

describe("the redactor reads a character loop in work linear in the text, counted, not timed (GitLab #2394)", () => {
  const loops = GROWTH_SHAPES;
  // A constant factor on top of the growth bound: a text of 100 kB costs at most this many counted units per character
  // (MEASURED 2026-12-19: 1 to 13.5 on these shapes, in the redactor and in the excerpt, so the cap is seven times the most).
  const PER_CHARACTER_CAP = 100;
  it.each(loops)("does work in proportion to the text: %s", (_name, make) => {
    // The redactor, and the excerpt over the same text as the report reads a finding's source lines, the multi-line shapes
    // included: both held to the cap and the growth bound.
    const runs = [(text: string) => void redactSecrets(text), (text: string) => void redactedLines(text)];
    for (const run of runs) {
      const work = perCharacter(make, run);
      expect(work.at(-1)!).toBeLessThan(PER_CHARACTER_CAP);
      expect(isFlat({ overall: work.at(-1)! / work[0]!, doubling: Math.max(...work.slice(1).map((w, i) => w / work[i]!)) }), work.map((w) => w.toFixed(2)).join(", ")).toBe(true);
    }
  });
  // The shapes meet in one run, in two orders: a pass that remembers something from one shape across the text would show
  // here and not in a row that holds one shape.
  it("does work in proportion to the text when the shapes share one run, in either order", () => {
    const together = (order: typeof loops) => (n: number) => order.map(([, make]) => make(Math.floor(n / order.length))).join("\n");
    expect(isFlat(growth(together(loops), (text) => void redactSecrets(text)))).toBe(true);
    expect(isFlat(growth(together([...loops].reverse()), (text) => void redactSecrets(text)))).toBe(true);
  });
  // The instrument's own failing direction: a character loop that reads the text up to each of its positions in strides of
  // 64 is quadratic in the text and touches none of the searches the counter rows charge, which is what these rows are for.
  it("counts a character loop that is quadratic in the text as growing, and one that reads each character once as flat", () => {
    const quadratic = (text: string): void => {
      let sink = 0;
      for (let i = 0; i < text.length; i++) for (let j = 0; j < i; j += 64) sink += text.charCodeAt(j);
      if (sink < 0) throw new Error("unreachable");
    };
    const linear = (text: string): void => {
      let sink = 0;
      for (let i = 0; i < text.length; i++) sink += text.charCodeAt(i);
      if (sink < 0) throw new Error("unreachable");
    };
    const small = [3_125, 12_500, 50_000];
    expect(growth((n) => "a".repeat(n), quadratic, small).overall).toBeGreaterThan(3);
    expect(isFlat(growth((n) => "a".repeat(n), quadratic, small))).toBe(false);
    expect(growth((n) => "a".repeat(n), linear, small).overall).toBeLessThan(1.1);
  });
  it("counts a pass that upper-cases the rest of the text every few characters as growing (177-R1-1)", () => {
    const copying = (text: string): void => {
      let seen = 0;
      for (let i = 0; i < text.length; i += 8) seen += text.slice(i).toUpperCase().length;
      if (seen < 0) throw new Error("unreachable");
    };
    expect(isFlat(growth((n) => "a".repeat(n), copying))).toBe(false);
  });
  it("counts a pass that copies an array at each of the text's lines as growing", () => {
    const copying = (text: string): void => {
      const lines = text.split("\n");
      for (let i = 0; i < lines.length; i += 50) lines.slice(i);
    };
    expect(isFlat(growth((n) => fill("a\n", n), copying))).toBe(false);
  });
});

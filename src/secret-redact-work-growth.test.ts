import inspector from "node:inspector";
import { describe, expect, it } from "vitest";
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
// `workOf` is the engine's own count of how many times each block of code ran (block coverage: every loop body, branch and
// call of any code in the process outside node itself and node_modules; a call of a built-in is ONE count, whatever it scans),
// plus what the copying built-ins move, charged by the length of what they return: Array slice, concat, splice and join, and
// String toUpperCase, toLowerCase, normalize, repeat, padStart, padEnd and concat (split by the length it reads). It is the
// same number on a busy machine and an idle one. It does not charge String slice and substring (V8 shares their storage, so
// a length charge would invent growth), the scans of includes, startsWith and endsWith, nor the steps inside one regular
// expression. The wide-shapes file's counter rows charge `exec`, `indexOf` and `lastIndexOf` by the characters the call
// covers, not by backtracking steps, and its "anchors every new expression" row checks a fixed list of eight expression
// names (GitLab #3160 tracks making that discover every expression). So time inside one built-in call that this file does
// not charge is bounded only by the coarse CPU-time ceiling of src/secret-redact-cpu-ceiling.test.ts.
//
// V8 counts the blocks of a function only if it first runs after counting starts, and a function that has run before reads
// as nearly nothing (MEASURED 2026-12-19: 300 earlier passes of each shape left 0.0 to 0.3 blocks per character where a cold
// run read 1.0 to 13.5). So counting starts at the top of this file, which no other test shares a worker with, before any
// row has run the redactor, and each row checks that the count it took is in proportion to the text instead of passing on
// zero. The count slows the process by several times, which is why these rows have a file of their own.
type Coverage = { url: string; functions: { ranges: { count: number }[] }[] };
const takeCoverage = ((): (() => Coverage[]) => {
  const session = new inspector.Session();
  session.connect();
  const post = (method: string, params?: object): Coverage[] => {
    let taken: Coverage[] = [];
    session.post(method, params, (error, reply) => {
      if (error) throw error;
      if (reply && "result" in reply) taken = reply.result as Coverage[];
    });
    return taken;
  };
  post("Profiler.enable");
  post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
  return () => post("Profiler.takePreciseCoverage");
})();

type Method = (this: unknown, ...args: unknown[]) => unknown;
const COPIES: [object, string, (self: unknown, out: unknown) => number][] = [
  ...["slice", "concat", "splice"].map((name): [object, string, (self: unknown, out: unknown) => number] => [Array.prototype, name, (_self, out) => (out as unknown[]).length]),
  [Array.prototype, "join", (_self, out) => (out as string).length],
  ...["toUpperCase", "toLowerCase", "normalize", "repeat", "padStart", "padEnd", "concat"].map((name): [object, string, (self: unknown, out: unknown) => number] => [String.prototype, name, (_self, out) => (out as string).length]),
  [String.prototype, "split", (self, out) => (self as string).length + (out as unknown[]).length],
];
const workOf = (run: () => void): number => {
  let copied = 0;
  const originals = COPIES.map(([proto, name, charge]) => {
    const record = proto as Record<string, Method>;
    const original = record[name]!;
    record[name] = function (this: unknown, ...args: unknown[]) {
      const out = original.apply(this, args);
      copied += charge(this, out);
      return out;
    };
    return [record, name, original] as const;
  });
  takeCoverage();
  try {
    run();
  } finally {
    for (const [record, name, original] of originals) record[name] = original;
  }
  let ran = copied;
  for (const script of takeCoverage()) {
    if (script.url.startsWith("node:") || script.url.includes("node_modules")) continue;
    for (const fn of script.functions) for (const range of fn.ranges) ran += range.count;
  }
  return ran;
};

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
    // The redactor, the redactor told its text is SQL, and the excerpt over the same text as the report reads a finding's source lines, the multi-line shapes
    // included: each held to the cap and the growth bound.
    const runs = [(text: string) => void redactSecrets(text), (text: string) => void redactedLines(text), (text: string) => void redactSecrets(text, [], { sql: "statements" })];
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

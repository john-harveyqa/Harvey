import inspector from "node:inspector";
import { describe, expect, it } from "vitest";
import { redactedLines } from "./scan/source-excerpt.js";
import { redactSecrets } from "./secret-redact.js";

// GitLab #2394, GitLab #2756 (31-R1-3, 31-S1-2): the redactor reads a character loop, a pass that copies an array and a
// source excerpt in time linear in the text. The counter rows of src/secret-redact-wide-shapes.test.ts charge the searches
// of a run (a regular expression, indexOf) and do not see these loops, which were timed here, by the thread's CPU clock,
// until a hosted run read 1.5077 against a limit of 1.5 on a head that touches no redaction code, and another read a
// quadratic sample under 1.8, each at about twice the runner's cores. A clock reading measures the host as well as the loop,
// and a retake only narrows that, so these rows count work (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows").
//
// `workOf` is the engine's own count of how many times each block of code ran (block coverage: every loop body, branch and
// call of any code in the process outside node itself and node_modules), plus the elements an array copy moves. It is the
// same number on a busy machine and an idle one. What it does not see is the time inside one call of a built-in (a regular
// expression's backtracking, a string copy): those are held by the per-expression rules of the wide-shapes file and by its
// counter rows' scanned-character charge, and no row here claims them.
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

const workOf = (run: () => void): number => {
  const { slice, concat, splice } = Array.prototype;
  let copied = 0;
  takeCoverage();
  Array.prototype.slice = function (this: unknown[], ...args: [number?, number?]) {
    const out = slice.apply(this, args);
    copied += out.length;
    return out;
  };
  Array.prototype.concat = function (this: unknown[], ...args: unknown[]) {
    const out = concat.apply(this, args);
    copied += out.length;
    return out;
  };
  Array.prototype.splice = function (this: unknown[], ...args: [number, number?]) {
    const out = splice.apply(this, args as [number, number]);
    copied += out.length;
    return out;
  };
  try {
    run();
  } finally {
    Array.prototype.slice = slice;
    Array.prototype.concat = concat;
    Array.prototype.splice = splice;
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
  // The shapes of the wide-shapes file's counter rows ("by the counter"), which the counter reads as flat while these loops
  // read characters one at a time.
  const loops: [string, (n: number) => string][] = [
    ["a login call and a backslash run", (n) => "login(a, " + "\\".repeat(n)],
    ["a closed login call and a backslash run", (n) => "connect(host, " + "\\".repeat(n) + ")"],
    ["-p and attached -p runs", (n) => "x -p" + fill(".-p", n)],
    ["a credential heredoc and identical word-only lines", (n) => "password=$(cat <<EOF\n" + fill("end\n", n) + "EOF\n)"],
    ["an unterminated credential heredoc and identical word-only lines", (n) => "password <<EOF\n" + fill("x\n", n)],
    ["long flags that are each other's values", (n) => fill("--secret-key=", n)],
  ];
  // A constant factor on top of the growth bound: a text of 100 kB costs at most this many counted units per character
  // (MEASURED 2026-12-19: 1 to 13.5 on these shapes, in the redactor and in the excerpt, so the cap is seven times the most).
  const PER_CHARACTER_CAP = 100;
  it.each(loops)("does work in proportion to the text: %s", (_name, make) => {
    // The excerpt over the text, as the report reads a finding's source line. On many lines the excerpt's own work per
    // character is not flat (GitLab #2791), so only a one-line text holds the excerpt to the bound.
    const oneLine = !make(100).includes("\n");
    const runs = [(text: string) => void redactSecrets(text), ...(oneLine ? [(text: string) => void redactedLines(text)] : [])];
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
  it("counts a pass that copies an array at each of the text's lines as growing", () => {
    const copying = (text: string): void => {
      const lines = text.split("\n");
      for (let i = 0; i < lines.length; i += 50) lines.slice(i);
    };
    expect(isFlat(growth((n) => fill("a\n", n), copying))).toBe(false);
  });
});

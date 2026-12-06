import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { gitRefusalSummary } from "./git-refusal.js";

const target = "/nonexistent-target-2472";

// GitLab #2472: git fills a path into a message template with nothing between it and the text before. Of git 2.54.0's
// 2,138 message templates, each filled with a path in five shapes, 99 templates left part of the path in the line
// (MEASURED 2026-12-02 on main with the reviewers' corpus of !413). The rows below hold one template per glue shape, with the path in
// each of the five shapes the corpus used. Without the fix every row of the first four groups printed the path.
const PATHS = {
  plain: "/Users/x/Clientzq/mainzq",
  "with a space": "/Users/x/Clientzq Workzq/mainzq",
  "with a colon and space": "/Users/x/Clientzq: Workzq/mainzq",
  "with an apostrophe": "/Users/x/Client'zq Workzq/mainzq",
  "as a Windows path": "C:\\Users\\x\\Clientzq Workzq\\mainzq",
} as const;

const GLUED = [
  ["after a hyphen (an option)", (p: string) => `fatal: alias of --${p}`],
  ["after a hyphen (a helper name)", (p: string) => `fatal: git credential-${p}`],
  ["after a colon (a key)", (p: string) => `fatal: alias:${p} argv:[`],
  ["after a colon (a label)", (p: string) => `fatal: unrecognized width:${p}`],
  ["after a colon inside quotes", (p: string) => `hint: Did you mean ':3:${p}'?`],
  ["after a word and a dot (a config key)", (p: string) => `fatal: branch.${p}.merge`],
  ["after a word and a dot, before more text", (p: string) => `fatal: invalid column.${p} mode x`],
  ["after a glob and a dot", (p: string) => `fatal: unable to rename temporary '*.${p}' file to 'x'`],
  ["after a second slash (a ref prefix)", (p: string) => `fatal: refs/tags/${p}`],
  ["after a second slash (an admin directory)", (p: string) => `fatal: worktrees/${p}/gitdir`],
  ["after a second slash (a diff header)", (p: string) => `fatal: diff a/${p} b/x`],
] as const;

describe("gitRefusalSummary hides a path git glued to the text before it (GitLab #2472)", () => {
  it.each(GLUED.flatMap(([glue, make]) => Object.entries(PATHS).map(([shape, path]) => [glue, shape, make(path)] as const)))(
    "%s, path %s",
    (_glue, _shape, line) => {
      const summary = gitRefusalSummary(line, target);
      expect(summary).not.toMatch(/Users|Client|Work|mainzq/);
      expect(summary).toMatch(/^(?:fatal|hint): /);
      expect(summary).toContain("(local path)");
    },
  );

  // The other direction: text that only looks like a glued path stays as git printed it.
  it.each([
    ["a URL", "fatal: unable to access https://example.invalid/acme/app.git/: gone"],
    ["a URL with a port", "fatal: unable to access https://example.invalid:8443/acme/app.git/"],
    ["a file URL", "fatal: unable to access file:///srv/acme/app.git"],
    ["a relative path", "fatal: pathspec 'src/lib/a.ts' did not match any files"],
    ["a dot-relative path", "fatal: pathspec './src/a.ts' and '../b/c.ts' and '~/d.ts' did not match"],
    ["a word before a slash", "fatal: bad object refs/heads/main"],
  ])("leaves %s alone", (_what, line) => {
    expect(gitRefusalSummary(line, target)).toBe(line);
  });
});

// GitLab #2495: git echoes a client's configuration value in its refusal, and a credential written there as a quoted
// value of several words printed whole (a short first word) or after its first word (a long one). The first line is git
// 2.54.0's own text for `[core] bare = password=\"<value>\"` (MEASURED 2026-12-05); the rest vary the separator, the
// quote and the key.
describe("gitRefusalSummary hides a quoted credential of several words that git echoes (GitLab #2495)", () => {
  it.each([
    `fatal: bad boolean config value 'password="ab Qz7 lettersonly"' for 'core.bare'`,
    `fatal: bad boolean config value 'password: "Zq9wX7vB3n rest7 of9it"' for 'core.bare'`,
    `fatal: bad boolean config value 'password='ab Qz7 lettersonly'' for 'core.bare'`,
    `fatal: bad numeric config value 'token: "ab Qz7 lettersonly"' for 'index.threads': invalid unit`,
    `fatal: bad config line 3 in file /Users/x/Client Work/.git/config: secret_key = "ab Qz7 lettersonly"`,
  ])("%s", (line) => {
    const summary = gitRefusalSummary(line, target);
    expect(summary).not.toMatch(/Qz7|lettersonly|rest7|of9it|Zq9wX7vB3n|Client|Work/);
    expect(summary).toMatch(/^fatal: /);
  });

  // The quoted-value pass hides a quoted path after a credential word whole, so the four readings of such a line agree
  // where they disagreed before it, and the line printed its other text, which the withheld line hid (494 lines of the
  // !433 reviewers' fuzz corpus). A line whose readings disagree without the pass is withheld as it was.
  it.each([
    "password: 'x' lettersonlypassword\ffatal: Authorization: Bearer '/Users/x/token: Clientzq Workzq': x",
    "error: password=abc lettersonlypassword Bearer '/Users/x/Clientzq Workzq/mainzq'",
    "fatal: Authorization: Bearer '/Users/x/token: Clientzq Workzq': lettersonlypassword",
  ])("withholds a line whose readings disagree without the quoted-value pass: %s", (line) => {
    const summary = gitRefusalSummary(line, target);
    expect(summary).toMatch(/\[REDACTED\] \(git's message named a local path beside a credential, so Harvey withholds it\)$/);
    expect(summary).not.toMatch(/lettersonly|Clientzq|Workzq|mainzq/);
  });
});

// GitLab #2468: the scrubber's work must grow with the line, not with the square of it. The measure is work counted, not
// time (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"): every regular-expression execution and every
// indexOf/lastIndexOf search is charged the characters it scanned, and a row bounds how much the work per input character
// may grow when the line gets four times longer. The instrument does not see inside one regular-expression execution, so
// a second row reads the scrubber's source: no expression may scan to the end of the line and then have to match
// something after it (`[^\n]*` before a back-reference or a tail), which is what made one execution square the line.
describe("gitRefusalSummary does work proportional to the line (GitLab #2468)", () => {
  const scannedBy = (run: () => void): number => {
    const exec = RegExp.prototype.exec;
    const indexOf = String.prototype.indexOf;
    const lastIndexOf = String.prototype.lastIndexOf;
    let scanned = 0;
    RegExp.prototype.exec = function (this: RegExp, text: string) {
      const from = this.global || this.sticky ? this.lastIndex : 0;
      const match = exec.call(this, text);
      scanned += 1 + (match ? match.index + match[0].length - from : this.sticky ? 0 : text.length - from);
      return match;
    };
    String.prototype.indexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, position ?? 0);
      const at = indexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? at + search.length - from : this.length - from);
      return at;
    };
    String.prototype.lastIndexOf = function (this: string, search: string, position?: number) {
      const from = Math.max(0, Math.min(position ?? this.length, this.length));
      const at = lastIndexOf.call(this, search, position);
      scanned += 1 + (at >= 0 ? from - at : from);
      return at;
    };
    try {
      run();
    } finally {
      RegExp.prototype.exec = exec;
      String.prototype.indexOf = indexOf;
      String.prototype.lastIndexOf = lastIndexOf;
    }
    return scanned;
  };
  const SIZES = [5_000, 20_000, 80_000] as const;
  const growth = (make: (n: number) => string, run: (text: string) => void): { value: number; note: string } => {
    const perCharacter = SIZES.map((n) => scannedBy(() => run(make(n))) / n);
    const value = Math.max(...perCharacter.slice(1).map((work, i) => work / perCharacter[i]!));
    return { value, note: `${perCharacter.map((work) => work.toFixed(2)).join(", ")} characters scanned per input character at ${SIZES.join(", ")} characters` };
  };
  const fill = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const summarize = (text: string): void => { gitRefusalSummary(text, target); };

  it("counts a pass that scans the rest of the line again from each start as growing (the instrument's own failing direction)", () => {
    const rescanning = (text: string): void => {
      for (let at = text.indexOf("'"); at >= 0; at = text.indexOf("'", at + 1)) /z/.test(text.slice(at));
    };
    const { value, note } = growth((n) => fill("'/", n), rescanning);
    expect(value, note).toBeGreaterThan(3);
  });

  // Each unit opens a candidate as often as the scrubber can be made to: a quote and a path at every start, with and
  // without a colon and space after it, a path glued to a word, an `in file` anchor, a credential word.
  it.each([
    ["a single quote and a path at every start", "fatal: ", "'/"],
    ["a double quote and a path at every start", "fatal: ", '"/'],
    ["a quoted path at every start, each with a colon and space", "fatal: ", "'/a: "],
    ["a bare path and a colon and space at every start", "fatal: ", "/a: "],
    ["a bare path and a space at every start", "fatal: ", "/a b "],
    ["a path glued to a key at every start", "fatal: ", "alias:/a "],
    ["a path glued to a hyphen at every start", "fatal: ", "--/a "],
    ["an `in file` anchor and a path at every start", "fatal: ", "in file /a "],
    ["a Windows path at every start", "fatal: ", "C:\\a "],
    ["a credential word and a path at every start", "fatal: ", "password=/a "],
    // GitLab #2495: a quoted credential value runs to its closing quote or the line's end, searched from each label.
    ["a credential label and an opening quote at every start, never closed", "fatal: ", 'password="'],
    ["a credential label and an escaped opening quote at every start", "fatal: ", 'token=\\"a '],
    ["a credential label, a quote and a path at every start", "fatal: ", "secret_key: '/a "],
    ["one long path", "fatal: /", "a"],
    ["one long quoted path", "fatal: '/", "a"],
  ])("grows linearly on a hostile line: %s", (_label, head, unit) => {
    const { value, note } = growth((n) => `${head}${fill(unit, n)}`, summarize);
    expect(value, note).toBeLessThan(1.5);
  });

  // GitLab #2504 (the !433 acceptance check): the rows above count work outside one regular-expression execution, and
  // the old scrubber's cost was inside one, so they passed on it (growth 0.99 to 1.00 at 10a6163de). This row times the
  // scrubber on a hostile line against the same scrubber on an ordinary line of the same length in the same run, so the
  // machine's speed and load divide out. MEASURED 2026-12-05 under load: at 10a6163de a 40,000-character line of `'/`
  // took 29 s; here 70 ms, the ordinary line 370 ms. A sample far past the bound is not retried.
  it("takes no more on a hostile 40,000-character line than a small multiple of an ordinary line of that length", () => {
    const elapsed = (line: string): number => {
      const started = performance.now();
      summarize(line);
      return performance.now() - started;
    };
    const ordinary = Math.min(...[0, 1, 2].map(() => elapsed(`fatal: ${fill("abc def ", 40_000)}`)));
    const bound = 10 * ordinary + 50;
    for (const unit of ["'/", '"/', "'/a: "]) {
      const samples: number[] = [];
      while (samples.length < 3 && (samples.length === 0 || (samples.at(-1)! >= bound && samples.at(-1)! < 20 * bound))) samples.push(elapsed(`fatal: ${fill(unit, 40_000)}`));
      expect(Math.min(...samples), `${unit}: ${samples.map((ms) => ms.toFixed(0)).join(", ")} ms against ${ordinary.toFixed(0)} ms for the ordinary line`).toBeLessThan(bound);
    }
  });

  it("holds no expression that scans to the end of the line and then has to match more", () => {
    const source = readFileSync(new URL("./git-refusal.ts", import.meta.url), "utf8");
    const expressions = [...source.matchAll(/(?:new RegExp\(String\.raw`([^`]*)`|(?<![\w)\]])\/((?:[^/\n\\]|\\.)+)\/[dgimsuvy]*[,;)\s])/g)].map((m) => m[1] ?? m[2]!);
    // The reader must see the anchored expression (so it is reading the right text), or it proves nothing.
    expect(expressions.some((text) => text.includes("in file"))).toBe(true);
    expect(expressions.length).toBeGreaterThanOrEqual(4);
    const unbounded = expressions.filter((text) => /\[\^\\n\]\*(?!\$)/.test(text));
    expect(unbounded, `these expressions scan to the end of the line and then match more: ${unbounded.join(" | ")}`).toEqual([]);
  });
});

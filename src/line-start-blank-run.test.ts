// GitLab #4288: a pattern that starts at a line start under the `m` flag and lets white space cross line ends before it
// has to match anything else is retried from every line of a run of blank lines, each time reading the rest of the run
// (GitLab #4256, #4274, #4281). This finds every regex literal of that shape and times the ones it finds.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const ROOTS = ["src", "ci", "report-template", "tools"];
const CEILING_MS = 250;
const LINES = 40_000;

// Whether an unbounded repeat that can cross a line end is reachable from `^` before any other text must be consumed.
// `\s`, `\n`, `\r`, and any class that admits a line end (a negated one too) count as crossing.
function crossesFromLineStart(source: string): boolean {
  let i = 0;
  let found = false;
  interface State { anchored: boolean; open: boolean }
  // Reads one alternation, starting from `start`; returns whether any branch can reach its end without consuming text
  // on the line, and whether it passed a `^` on the way.
  const alternation = (start: boolean): { anchored: boolean; open: boolean; crosses: boolean } => {
    const out = { anchored: false, open: false, crosses: false };
    for (;;) {
      const branch: State = { anchored: start, open: true };
      while (i < source.length && source[i] !== "|" && source[i] !== ")") term(branch, out);
      if (branch.open) { out.open = true; out.anchored ||= branch.anchored; }
      if (source[i] !== "|") return out;
      i++;
    }
  };
  const repeat = (): { min: number; max: number } => {
    const q = /^(?:[*+?]|\{(\d+)(,(\d*))?\})\??/.exec(source.slice(i));
    if (!q) return { min: 1, max: 1 };
    i += q[0].length;
    if (q[0].startsWith("*")) return { min: 0, max: Infinity };
    if (q[0].startsWith("+")) return { min: 1, max: Infinity };
    if (q[0].startsWith("?")) return { min: 0, max: 1 };
    const min = Number(q[1]);
    return { min, max: q[2] === undefined ? min : q[3] ? Number(q[3]) : Infinity };
  };
  const admitsLineEnd = (atom: string): boolean => {
    const one = new RegExp(`^(?:${atom})$`);
    return one.test("\n") || one.test("\r");
  };
  const term = (state: State, out: { crosses: boolean }): void => {
    const from = i;
    if (source[i] === "(") {
      const head = /^\((?:\?(?::|=|!|<=|<!|<[^>]*>))?/.exec(source.slice(i))![0];
      const look = /[=!]$/.test(head);
      i += head.length;
      const inner = alternation(state.anchored && state.open);
      i++;
      const { min, max } = repeat();
      if (!state.open || look) return;
      out.crosses ||= inner.crosses;
      if (inner.crosses && state.anchored && max === Infinity) found = true;
      state.anchored ||= inner.anchored;
      if (!inner.open && min > 0) state.open = false;
      return;
    }
    if (source[i] === "^") { i++; state.anchored = true; return; }
    if (source[i] === "$") { i++; return; }
    if (source[i] === "[") {
      for (i++; source[i] !== "]"; i++) if (source[i] === "\\") i++;
      i++;
    } else if (source[i] === "\\") {
      const escape = /^\\(?:u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[pP]\{[^}]*\}|k<[^>]*>|.)/.exec(source.slice(i))![0];
      i += escape.length;
      if (escape === "\\b" || escape === "\\B") return;
    } else i++;
    const atom = source.slice(from, i);
    const { min, max } = repeat();
    if (!state.open) return;
    if (atom !== "." && !/^\\(?:k|[1-9])/.test(atom) && admitsLineEnd(atom)) {
      out.crosses = true;
      if (state.anchored && max > 64) found = true;
    } else if (min > 0) state.open = false;
  };
  alternation(false);
  return found;
}

interface Shaped { file: string; line: number; source: string; flags: string }

// Regex literals, and `new RegExp` over a literal or template (an interpolation read as the letter x).
function shapedPatterns(file: string, code = readFileSync(join(repoRoot, file), "utf8")): Shaped[] {
  const parsed = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true);
  const out: Shaped[] = [];
  const add = (node: ts.Node, source: string, flags: string): void => {
    if (flags.includes("m") && source.includes("^") && crossesFromLineStart(source)) out.push({ file, line: parsed.getLineAndCharacterOfPosition(node.getStart()).line + 1, source, flags });
  };
  const visit = (node: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(node)) {
      const end = node.text.lastIndexOf("/");
      add(node, node.text.slice(1, end), node.text.slice(end + 1));
    }
    if ((ts.isNewExpression(node) || ts.isCallExpression(node)) && node.expression.getText() === "RegExp") {
      const [pattern, flags] = node.arguments ?? [];
      const source = !pattern ? undefined : ts.isStringLiteralLike(pattern) ? pattern.text : ts.isTemplateExpression(pattern) ? pattern.head.text + pattern.templateSpans.map((span) => `x${span.literal.text}`).join("") : undefined;
      if (source !== undefined && flags && ts.isStringLiteralLike(flags)) add(node, source, flags.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(parsed);
  return out;
}

const firstPartyCode = ROOTS.flatMap((root) => readRecursiveSafe(join(repoRoot, root)).map((path) => `${root}/${path.replaceAll("\\", "/")}`))
  .filter((file) => /\.(?:ts|tsx|mts|cts|js|mjs|cjs)$/.test(file) && !/(?:^|\/)(?:node_modules|__fixtures__|__tests__)\/|\.test\.[cm]?[tj]sx?$/.test(file));

// GitLab #4341, #4366: nothing can stop one synchronous match, so each pattern is read on texts of blank lines that grow
// until one is over the CPU ceiling: by a line at a time up to 20 lines, by 5% up to 1,000, then by half again. For a
// pattern costing c*r^n from its first lines that reaches the ceiling within 1,000 lines, the read that stops it costs at
// most about r * (ceiling/c)^0.05 ceilings, and (ceiling/c)^0.05 is under 3 for a c of a nanosecond. Nothing here bounds
// a blow-up that starts only after hundreds of lines (`^\s{1000}(?:\s+)+a`), or one still under the ceiling at 1,000
// lines: one step there is dozens of lines or more, and that read can hang.
const LENGTHS = [1];
while (LENGTHS.at(-1)! < LINES) {
  const last = LENGTHS.at(-1)!;
  LENGTHS.push(Math.min(LINES, Math.ceil(last * (last < 1_000 ? 1.05 : 1.5))));
}

const threadCpuMs = (): number => {
  const { user, system } = process.threadCpuUsage();
  return (user + system) / 1_000;
};

// The number of blank lines at which one read reached the ceiling. `matchAll` steps past an empty match; a hand-written
// `exec` loop stays on it for ever (612-R1-1), and no test timeout can stop a synchronous loop.
function slowOnBlankLines(source: string, flags: string): number | undefined {
  const pattern = new RegExp(source, flags.includes("g") ? flags : `${flags}g`);
  return LENGTHS.find((lines) => {
    const text = `${"\n".repeat(lines)}\u0001`;
    const before = threadCpuMs();
    void Array.from(text.matchAll(pattern));
    return threadCpuMs() - before >= CEILING_MS;
  });
}

const report = (patterns: readonly Shaped[]): string[] =>
  patterns
    .filter((p) => slowOnBlankLines(p.source, p.flags) !== undefined)
    .map((p) => `${p.file}:${p.line} /${p.source}/${p.flags}: keep the leading white space on its line, [^\\S\\n\\r\\u2028\\u2029]*`);

describe("line-start patterns whose leading white space can cross lines", () => {
  it("none takes more than linear time on a long run of blank lines", () => {
    expect(report(firstPartyCode.flatMap((file) => shapedPatterns(file)))).toEqual([]);
  });

  it.each(["^\\s*$", "^\\s*(?:#.*)?$"])("times %s, which matches the empty string, and does not call it slow", (source) => {
    expect(crossesFromLineStart(source)).toBe(true);
    expect(slowOnBlankLines(source, "m")).toBeUndefined();
  });

  // The line counts bound the work each planted pattern is given: a quadratic one is stopped before the full text, and
  // one that grows faster after far fewer lines (GitLab #4341).
  it.each([
    ["quadratic", String.raw`^\s*alpha:`, LINES],
    ["cubic", String.raw`^\s*-?\s*key:`, 5_000],
    ["exponential", String.raw`^(?:\s+)+key:`, 40],
    ["three-or-more exponential", String.raw`^(?:\s{3,})+key:`, 100],
    ["six-or-more exponential", String.raw`^(?:\s{6,})+key:`, 150],
  ])("reports a planted %s pattern by file and line", (_growth, source, mostLines) => {
    const planted = shapedPatterns("src/planted.ts", `// planted\nexport const key = /${source}/m;\n`);
    expect(report(planted)).toEqual([expect.stringContaining(`src/planted.ts:2 /${source}/m:`)]);
    expect(slowOnBlankLines(source, "m")).toBeLessThanOrEqual(mostLines);
  });

  it("reports only the slow patterns of several read in one run, in either order", () => {
    const code = [String.raw`/^(?:\s+)+a/m`, String.raw`/^[^\S\n]*b/m`, String.raw`/^\s*$/m`, String.raw`/^\s*-?\s*c/m`].map((literal) => `void ${literal};`);
    for (const lines of [code, [...code].reverse()]) {
      const slow = report(shapedPatterns("src/planted.ts", lines.join("\n")));
      expect(slow.map((row) => row.split(" ")[0])).toEqual(["src/planted.ts:1", "src/planted.ts:4"]);
    }
  });

  it("finds the files it reads", () => {
    expect(firstPartyCode).toContain("src/scan/semgrep.ts");
    expect(firstPartyCode).toContain("tools/pii-classify.mjs");
  });

  it.each(["^\\s*a", "^\\s+a", "^\\**\\s*a", "^(?:-\\s*)?\\s*a", "(?:^|,)\\s*a", "(^|\\n)\\s*a", "^(?!\\s*#)", "^(?:\\s|x)*a", "^[\\s;]*a", "^\\n*a", "^[^#]*a"])("calls %s shaped", (source) => {
    expect(crossesFromLineStart(source)).toBe(true);
  });

  it.each(["^[^\\S\\n\\r\\u2028\\u2029]*a", "^-\\s*a", "^#+\\s*a", "^\\s{0,3}a", "^a\\s*b", "\\s*a", "^[ \\t]*a", "^(?:\\*+\\s*|[ \\t]*)a", "^(?:[ \\t]+|(?<=^[ \\t]*\\n))a", "^.*a"])("does not call %s shaped", (source) => {
    expect(crossesFromLineStart(source)).toBe(false);
  });
});

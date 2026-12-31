import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { productSourceInventory } from "./source-inventory.js";

// Text a client controls in package.json scripts (GitLab #3945).
const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function put(root: string, path: string, content: string): void {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), content);
}

function tree(files: Record<string, unknown>): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-inventory-coverage-"));
  dirs.push(root);
  for (const [path, content] of Object.entries({ "package.json": "{}", "src/x.ts": "export {};\n", ...files })) {
    put(root, path, typeof content === "string" ? content : JSON.stringify(content));
  }
  return root;
}

// The pattern main used, kept as the oracle for which scripts declare coverage.
const ORACLE = /\b(?:vitest|jest|c8|nyc)\b[^\n]*\s--coverage\b/;

// Every run of a regular expression over `text`, however it was called.
function regexRuns(text: string, work: () => void): { sources: string[]; scanned: number } {
  const exec = RegExp.prototype.exec;
  const seen = { sources: [] as string[], scanned: 0 };
  RegExp.prototype.exec = function (this: RegExp, input: string) {
    const from = this.global || this.sticky ? this.lastIndex : 0;
    const match = exec.call(this, input);
    if (input === text) {
      seen.sources.push(this.source);
      seen.scanned += (match ? match.index + match[0].length : input.length) - from;
    }
    return match;
  };
  try {
    work();
  } finally {
    RegExp.prototype.exec = exec;
  }
  return seen;
}

// A repetition with no upper bound lets one run cost more than the characters it passes over.
const unbounded = (source: string): boolean => /(?<!\\)(?:[*+]|\{\d+,\})/.test(source);

describe("which package scripts declare coverage (GitLab #3945)", () => {
  it.each([2000, 8000])("reads a line of %i runner names once", (names) => {
    const script = "jest ".repeat(names);
    const root = tree({ "package.json": { scripts: { test: script } } });

    const runs = regexRuns(script, () => productSourceInventory(root));

    expect(runs.sources.length).toBeGreaterThan(0);
    expect(runs.sources.filter(unbounded)).toEqual([]);
    // The root manifest's scripts are asked about twice, and each run starts where the last one ended.
    expect(runs.scanned).toBeLessThanOrEqual(2 * script.length);
  });

  it("is judged by an instrument that sees the pattern it replaced", () => {
    const script = "jest ".repeat(10);
    const runs = regexRuns(script, () => ORACLE.test(script));

    expect(runs.sources.filter(unbounded)).toHaveLength(1);
  });

  it("answers as before on generated scripts, at the root and in a member, in one run", () => {
    const words = ["jest", "vitest", "c8", "nyc", "xjest", "jestx", "--coverage", "--coveraged", "--coverage=1", "-coverage", "x", "_", "-", " ", " ", " ", "\n", "\r", "\t", "\u00a0", "\u2028", ";", "&&"];
    let seed = 3945;
    const next = (below: number): number => (seed = (seed * 48271) % 2147483647) % below;
    const script = (): string => Array.from({ length: 1 + next(12) }, () => words[next(words.length)]).join("");
    const root = tree({});
    const declared = { true: 0, false: 0 };
    for (let row = 0; row < 600; row++) {
      const scripts = [[script(), script()], [script()]] as const;
      put(root, "package.json", JSON.stringify({ scripts: { a: scripts[0][0], b: scripts[0][1] } }));
      put(root, "m/package.json", JSON.stringify({ scripts: { a: scripts[1][0] } }));

      const excluded = productSourceInventory(root).excludedDirectories.map((entry) => entry.path);

      for (const [path, own] of [["coverage", scripts[0]], ["m/coverage", scripts[1]]] as const) {
        const expected = ORACLE.test(own.join("\n"));
        declared[`${expected}`]++;
        expect(excluded.includes(path), JSON.stringify(own)).toBe(expected);
      }
    }
    expect(Math.min(declared.true, declared.false)).toBeGreaterThan(50);
  });
});

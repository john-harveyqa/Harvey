// GitLab #2162: a bare `ts.createScanner` reads a quote or backtick in a regular expression, a template continuation
// or JSX text as the start of a string, and loses every comment after it. Comments are read through
// src/detectors/source-comments.ts; any other use of the scanner is reviewed here, with why it is safe.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { parseFresh } from "./detectors/common.js";
import { SOURCE_FILE } from "./detectors/load-sources.js";
import { readRecursiveSafe } from "./fs-walk.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

const REVIEWED: Record<string, { uses: number; why: string }> = {
  "src/detectors/source-comments.ts": {
    uses: 1,
    why: "the helper itself: only a file with a syntax error is read by the bare scanner, which is what every caller did before GitLab #2162; its literal and JSX text cannot be taken from a recovered tree.",
  },
  "src/diverged-clones.ts": {
    uses: 2,
    why: "tokenize applies the three re-scans at the positions the parse tree gives (GitLab #1443, #1802); regexTokens reads only the text of one regular expression, to weigh it (GitLab #2178). Neither reads comments.",
  },
  "src/mutation-scan.ts": {
    uses: 2,
    why: "mayOnlyPassOn (GitLab #3985) only refuses a file, before any parse: a regular expression, template or JSX starts with a token it does not take, so it stops there. namedLoads (GitLab #3985) runs no parse on client text either; it re-scans regular expressions and template continuations, and what it misses the load pattern read beside it still takes.",
  },
};

function uses(path: string, text: string): number {
  if (!text.includes("createScanner")) return 0;
  let count = 0;
  const visit = (node: ts.Node): void => {
    // An import or a destructure names it again beside the call, so those count too and need the same review.
    if (ts.isIdentifier(node) && node.text === "createScanner") count++;
    ts.forEachChild(node, visit);
  };
  visit(parseFresh(path, text));
  return count;
}

describe("bare TypeScript scanners", () => {
  it("are only the reviewed ones", () => {
    const found: Record<string, number> = {};
    for (const top of ["src", "tools"]) {
      for (const name of readRecursiveSafe(join(ROOT, top))) {
        const path = `${top}/${name}`;
        if (!SOURCE_FILE.test(path) || path.includes("node_modules/") || path === "src/bare-scanner.test.ts") continue;
        const count = uses(path, readFileSync(join(ROOT, path), "utf8"));
        if (count > 0) found[path] = count;
      }
    }
    expect(found, "read comments with sourceComments (src/detectors/source-comments.ts), or add the file to REVIEWED with why it is safe").toEqual(
      Object.fromEntries(Object.entries(REVIEWED).map(([path, row]) => [path, row.uses])),
    );
  });

  it("counts a call, an import and an alias, and not a mention in a comment or string", () => {
    expect(uses("a.ts", "const s = ts.createScanner(1, false);")).toBe(1);
    expect(uses("a.ts", 'import { createScanner as make } from "typescript";')).toBe(1);
    expect(uses("a.ts", '// createScanner\nconst s = "ts.createScanner(";')).toBe(0);
  });
});

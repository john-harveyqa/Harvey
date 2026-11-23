import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain .mjs maintenance tool, no type declarations
import { unresolvableReferences } from "../tools/issue-reference-census.mjs";

// GitLab #1665 (remainder of #1495 and #1407): the library and report-template producers whose text a
// client reads must name the host of every issue they cite, `GitLab #N` or `GitHub #N (archived)`.
// src/pentest/client-issue-references.test.ts holds the same line for src/pentest/*.ts.
//
// WHY THESE FILES. Each is on the path from a probe or a renderer to the assembled document:
//   - src/audit-runners.ts writes every module's coverage row (`reason`, `detail`), which the report
//     prints in "Module coverage" and "What this engagement did not assess". A real run-audit on
//     targets/calibration (2026-11-10, GitLab #1665 comment) printed bare references from this file in 5
//     of the 10 module rows; src/audit-runner.test.ts now drives the runners and reads the rendered
//     document, so the population is the document's, not this list's.
//   - report-template/render.mjs and report-template/sections.mjs are the renderer's own wording.
// The rest of the library is classified in the remainder issue named in the MR that added this file.

const INDEX = JSON.parse(readFileSync(new URL("./issue-reference-index.json", import.meta.url), "utf8")) as { gitlabIssueIidRanges: [number, number][]; githubToGitlab: Record<string, number> };
const unresolvable = (text: string): string[] => unresolvableReferences(text, INDEX) as string[];

const CLIENT_FACING_FILES = ["src/audit-runners.ts", "report-template/render.mjs", "report-template/sections.mjs"] as const;

/** Every string or template-text fragment of a source file, with its line. A CSS colour is not a reference, so only `#N` of 2-5 digits counts. */
function literals(path: string, source: string): { at: string; text: string }[] {
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true);
  const out: { at: string; text: string }[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node)) {
      out.push({ at: `${path}:${file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1}`, text: node.text });
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return out;
}

/** The problems in `source`'s literals: a reference with no host, a number nothing was issued under, or a merge request. */
function problems(path: string, source: string): string[] {
  return literals(path, source)
    .filter(({ text }) => /(?<!&)#\d{2,5}\b/.test(text))
    .flatMap(({ at, text }) => unresolvable(text.replace(/#\d{6,}\b/g, "")).map((problem) => `${at}: ${problem}`));
}

const read = (path: string): string => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

describe("client-facing library and renderer text names the host of every issue it cites (GitLab #1665)", () => {
  it.each(CLIENT_FACING_FILES)("every string literal in %s resolves (discovery ratchet)", (path) => {
    expect(problems(path, read(path))).toEqual([]);
  });

  it("the registered files carry references, so the ratchet has a population", () => {
    const cited = CLIENT_FACING_FILES.flatMap((path) => literals(path, read(path)).filter(({ text }) => /GitLab #\d|GitHub #\d/.test(text)));
    expect(cited.length).toBeGreaterThan(40);
  });

  it.each(CLIENT_FACING_FILES)("%s fails the ratchet when one reference is made bare again", (path) => {
    const source = read(path);
    // A reference inside a string literal, quoted with the words before it so the edit lands on that literal and not on a comment.
    const target = literals(path, source).flatMap(({ text }) => {
      const found = /GitLab #\d{2,5}/.exec(text);
      if (!found) return [];
      const quoted = text.slice(Math.max(0, found.index - 20), found.index + found[0].length);
      return source.includes(quoted) ? [quoted] : [];
    })[0];
    expect(target, `${path} names a GitLab issue inside a literal`).toBeDefined();
    const mutated = source.replace(target!, target!.replace("GitLab #", "#"));
    expect(mutated).not.toBe(source);
    expect(problems(path, mutated)).toHaveLength(1);
  });

  it("refuses a bare number, a number GitLab never issued, and an unarchived GitHub number", () => {
    expect(problems("x.ts", 'const a = "see #420";')).toHaveLength(1);
    expect(problems("x.ts", 'const a = "see GitLab #99999";')).toHaveLength(1);
    expect(problems("x.ts", 'const a = "see GitHub #420";')).toHaveLength(1);
    expect(problems("x.ts", 'const a = "see GitHub #487 (archived)";')).toHaveLength(1);
  });

  it("accepts a host-named reference, an archived GitHub number, an entity and a colour", () => {
    expect(problems("x.ts", 'const a = "see GitLab #209 and GitHub #488 (archived)";')).toEqual([]);
    expect(problems("x.ts", "const a = \"it&#39;s #111827 and #fff\";")).toEqual([]);
  });
});

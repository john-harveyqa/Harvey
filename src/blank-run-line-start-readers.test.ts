// GitLab #4288: the whole-file readers whose line-start pattern let white space cross line ends, each timed through the
// function that runs it. src/line-start-blank-run.test.ts holds the shape itself across the tree.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { supersedingAcceptanceComments } from "./acceptance-conservation.js";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { parseCaseSet } from "./review-replay.js";
import { collectRowsGithub, type GhApi } from "./review-threads-github.js";
import { classifyThread } from "./review-threads.js";
import { undeclaredMatchKeyedShapes } from "./scan/match-keyed-corpora.js";
import { harveySemgrepRules } from "./scan/rule-corpus-pairing.js";
import { harveyRuleIds } from "./scan/semgrep.js";
import { importsOf } from "./trufflehog-go-imports.js";

// One coarse ceiling (docs/runbooks/flaky-test-policy.md); each replaced pattern took over twice this on LF lines.
const CEILING_MS = 250;
const LINES = 40_000;
const ENDINGS = [["LF", "\n"], ["CRLF", "\r\n"]] as const;

let root: string;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-blank-run-readers-"));
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});
const directory = (name: string, file: string, text: string): string => {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, file), text);
  return dir;
};

const thread = (body: string): GhApi => ({
  graphql: () => ({
    repository: { pullRequest: { reviewThreads: { pageInfo: { hasNextPage: false, endCursor: null }, nodes: [{ id: "T", isResolved: false, comments: { totalCount: 2, nodes: [
      { body: "<!-- harvey-review-finding: a -->", createdAt: "2027-01-01T00:00:00Z", viewerDidAuthor: true, authorAssociation: "OWNER", pullRequestReview: null },
      { body, createdAt: "2027-01-01T00:00:00Z", viewerDidAuthor: true, authorAssociation: "OWNER", pullRequestReview: null },
    ] } }] } } },
  }),
}) as unknown as GhApi;

const caseSet = (intent: string): string => JSON.stringify({ schemaVersion: 1, escapesSince: "2027-01-01", cases: [{ id: "a", kind: "positive", reviewer: "defect", issue: 1, mr: null, base: "a".repeat(40), head: "b".repeat(40), intent, expected: [], known: [], citedAs: [] }] });

const READERS: readonly (readonly [name: string, read: (blank: string, ending: string) => unknown])[] = [
  ["the superseding-acceptance reader", (blank) => supersedingAcceptanceComments([{ body: `${blank}x` }])],
  ["the replay-case intent checks", (blank) => parseCaseSet(caseSet(`${blank}x`))],
  ["the GitHub thread reply reader", (blank) => collectRowsGithub(thread(`${blank}x`), { owner: "o", name: "r" }, [1])],
  ["the GitLab thread reply reader", (blank) => classifyThread({ id: "d", notes: [{ body: "" }, { body: `${blank}x` }] } as never, false)],
  ["the Go import reader", (blank) => importsOf(`${blank}x`, "m/")],
];

describe("a long run of blank lines in a whole file", () => {
  describe.each(ENDINGS)("%s", (name, ending) => {
    const blank = ending.repeat(LINES);

    it.each(READERS)("does not stall %s", (_name, read) => {
      expect(cpuMsPerPass(() => read(blank, ending))).toBeLessThan(CEILING_MS);
    });

    it("does not stall the corpus-shape sweep", () => {
      const dir = directory(`shapes-${name}`, "a.ts", `${blank}x\n`);
      expect(cpuMsPerPass(() => undeclaredMatchKeyedShapes(dir))).toBeLessThan(CEILING_MS);
    });

    it("does not stall the rule-corpus pairing reader", () => {
      const dir = directory(`pairing-${name}`, "a.yml", `${blank}x\n`);
      expect(cpuMsPerPass(() => harveySemgrepRules(dir))).toBeLessThan(CEILING_MS);
    });

    it("does not stall the declared rule-id reader", () => {
      const dir = directory(`ids-${name}`, "a.yml", `${blank}x\n`);
      expect(cpuMsPerPass(() => harveyRuleIds(dir))).toBeLessThan(CEILING_MS);
    });
  });
});

describe("the same readers around blank lines", () => {
  it.each(ENDINGS)("reads the same answers (%s)", (name, ending) => {
    const lines = (...all: string[]): string => all.join(ending);
    const rules = directory(`found-${name}`, "a.yml", lines("", "", "  - id: harvey-a", "    harveyTaxonomy: \"M1 one\"", "", "- id: other.b", "-", "  id: harvey-c", ""));
    expect([...harveyRuleIds(rules)]).toEqual(["harvey-a", "harvey-c"]);
    expect(harveySemgrepRules(rules).map((r) => [r.id, r.taxonomy])).toEqual([["harvey-a", "M1 one"], ["harvey-c", "src.scan.rules.semgrep.harvey-c"]]);
    expect([...importsOf(lines("", "", "  a \"m/x\"", "", "\t\"m/y/z\"", ""), "m/")]).toEqual([["a", "x"], ["z", "y/z"]]);
    expect(classifyThread({ id: "d", notes: [{ body: "" }, { body: lines("", "", "  Resolution: fixed abc") }] } as never, false)).toBe("fixed");
    expect(collectRowsGithub(thread(lines("", "", " Resolution: wrong x")), { owner: "o", name: "r" }, [1]).rows.map((r) => r.answer)).toEqual(["wrong"]);
    const found = parseCaseSet(caseSet(lines("", "- follow-up: x", "", "**", "fix round 2", "", "Intended close"))).errors.join("\n");
    expect(found).toContain("`follow-up:` line");
    expect(found).toContain("review-round or fix-round");
    expect(found).toContain("`Intended close` line");
    const shapes = directory(`found-shapes-${name}`, "a.ts", lines("interface A {", "  match: string[];", "}"));
    expect(undeclaredMatchKeyedShapes(shapes)).toEqual(["a.ts"]);
    // A match at column 0 counts only after a blank line, as `^\s+` read it.
    const column0 = directory(`column0-${name}`, "a.ts", lines("a", "", "match: string[]"));
    expect(undeclaredMatchKeyedShapes(column0)).toEqual(["a.ts"]);
    writeFileSync(join(column0, "a.ts"), lines("a", "match: string[]"));
    expect(undeclaredMatchKeyedShapes(column0)).toEqual(name === "CRLF" ? ["a.ts"] : []);
  });
});

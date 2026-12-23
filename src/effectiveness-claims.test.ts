// GitLab #1168 — a count of detectors, rules or fixtures may not be written as effectiveness.
//
// The first block pins the rule in both directions on seeded sentences. The second reads the prose a
// prospect or a client reads, in this checkout, and fails on the first sentence that breaks it.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { countAsEffectivenessClaims, engagementTextClaims } from "./effectiveness-claims.js";
import { isDirectorySafe, readRecursiveSafe } from "./fs-walk.js";

const claims = (text: string): string[] => countAsEffectivenessClaims(text).map((claim) => `${claim.count} -> ${claim.term}`);

describe("count-as-effectiveness claim guard: the rule", () => {
  it.each<[string, string[]]>([
    ["439 detectors means comprehensive coverage.", ["439 detectors -> comprehensive"]],
    ["A count is not the point; 439 detectors means 439 coverage.", ["439 detectors -> coverage"]],
    ["Harvey ships 523 detectors across ten modules, giving thorough coverage of multi-tenant risk.", ["523 detectors -> thorough"]],
    ["Our recall is backed by 1,200 fixtures.", ["1,200 fixtures -> recall"]],
    ["With 2,800+ rules the scan is accurate.", ["2,800+ rules -> accurate"]],
    ["Hundreds of fixtures prove the effectiveness of M5.", ["Hundreds of fixtures -> effectiveness"]],
    ["| M4 | Duplication | 34 static detectors for exhaustive coverage |", ["34 static detectors -> exhaustive"]],
    ["- M9: 21 checks, complete precision", ["21 checks -> precision"]],
    // The verb forms of the claim (PR 246 review, 246-R1-3).
    ["Harvey's 523 detectors cover every multi-tenant risk.", ["523 detectors -> cover"]],
    ["Harvey runs 523 detectors and catches every cross-tenant leak.", ["523 detectors -> catches"]],
    ["Harvey runs 2,800 rules and detects every injection.", ["2,800 rules -> detects every"]],
    // A count of modules is not a score, whatever its shape.
    ["Harvey's 523 detectors give comprehensive coverage of 10 of 10 modules.", ["523 detectors -> comprehensive"]],
    ["Harvey's 523 detectors give comprehensive coverage, 40/40 cells.", ["523 detectors -> comprehensive"]],
    ["Harvey's 523 detectors give comprehensive coverage of 10 of 10 modules (100%).", ["523 detectors -> comprehensive"]],
    // "Not only" asserts the claim.
    ["Harvey's 523 detectors not only find bugs but give comprehensive coverage.", ["523 detectors -> comprehensive"]],
  ])("refuses %j", (sentence, expected) => {
    expect(claims(sentence)).toEqual(expected);
  });

  it.each([
    // A scored observation: the numerator with its denominator.
    "Recall 633/634 on the answer key, across 439 detectors.",
    "Recall 633 of 634 planted defects, measured over 439 detectors.",
    "TP 633 FN 1 across 439 detectors, so recall is high.",
    // A denial of the relation.
    "439 detectors is an inventory, not a measure of coverage.",
    "The detector count (439 detectors) never stands in for recall.",
    "This counts 523 detectors capable of firing, which isn't recall.",
    // A count and a term that do not meet in one clause.
    "Coverage notice SUP-SCOPE-00: Supply-chain scope: 4 resolved-tree check families.",
    "M1 has 298 detectors. Its recall is reported separately, with its denominator.",
    // Not an inventory count.
    "Cross-referencing for N+1 loop patterns was deferred for precision.",
    "Issue #1051 cross-user check improved coverage.",
    "The module has good coverage of App Router rules.",
    // An everyday verb beside a count that is not said to be Harvey's.
    "The 4 checks cover the admin routes.",
    "12 rules were added to cover the new router.",
    // A fraction beside the word for what was scored.
    "Harvey's 523 detectors caught 633 of 634 planted defects.",
    // A fraction with the percentage it works out to is a measurement, whatever was measured.
    "Tag coverage went from about 12 rules to 21/28 rules and 1,624/1,673 results (97%) carrying a tag.",
  ])("admits %j", (sentence) => {
    expect(claims(sentence)).toEqual([]);
  });

  it("reads a wrapped paragraph as one sentence and reports each offending sentence once", () => {
    const text = "Intro line.\n\nHarvey runs 439\ndetectors, which gives comprehensive\ncoverage and high recall.\n\nSecond paragraph: 12 rules were added.";
    expect(countAsEffectivenessClaims(text).map((claim) => claim.sentence)).toEqual(["Harvey runs 439 detectors, which gives comprehensive coverage and high recall."]);
  });
});

// An engagement's text is mostly about the client's application (PR 246 review, 246-R1-1). Only a
// count of Harvey's own inventory is read there.
describe("count-as-effectiveness claim guard: an engagement's own text", () => {
  const refused = (headline: string): string[] => engagementTextClaims({ client: "Acme", headline, overallHealth: 7 });

  it.each([
    // The reviewer's and the confirm pass's sentences: plain audit results about the client's code.
    "The suite has 240 test cases but line coverage is 31%.",
    "Test coverage is thin, and 3 authorization checks are missing on the admin routes.",
    "The app has 412 test cases with 38% line coverage.",
    "Row-level security coverage is incomplete, with 4 permission checks missing.",
    "Mutation score is 41%; 240 test cases leave the billing code untested.",
    // The client's own rules, checks and patterns.
    "The 12 RLS rules cover every tenant table.",
    "Their 30 lint rules give thorough coverage of the style guide.",
    "The audit found 3 authorization checks missing, so coverage of the admin routes is thin.",
    "Coverage of the 14 validation patterns in the API layer is effective.",
    // Harvey's inventory beside a measured score, or denied.
    "Harvey's 523 detectors caught 633 of 634 planted defects (recall).",
    "Harvey's 523 detectors are an inventory, not a measure of coverage.",
  ])("admits %j", (sentence) => {
    expect(refused(sentence)).toEqual([]);
  });

  it.each<[string, string]>([
    ["Harvey's 439 detectors give comprehensive coverage of the codebase.", 'headline: states "comprehensive" from a count of Harvey\'s own inventory alone ("439 detectors"); quote a measured score with its numerator and denominator, or drop the claim'],
    ["Harvey's 523 detectors cover every multi-tenant risk.", 'headline: states "cover" from a count of Harvey\'s own inventory alone ("523 detectors"); quote a measured score with its numerator and denominator, or drop the claim'],
    ["Harvey runs 523 detectors and catches every cross-tenant leak.", 'headline: states "catches" from a count of Harvey\'s own inventory alone ("523 detectors"); quote a measured score with its numerator and denominator, or drop the claim'],
    ["Harvey's 523 detectors give comprehensive coverage of 10 of 10 modules.", 'headline: states "comprehensive" from a count of Harvey\'s own inventory alone ("523 detectors"); quote a measured score with its numerator and denominator, or drop the claim'],
    ["Harvey's 523 detectors not only find bugs but give comprehensive coverage.", 'headline: states "comprehensive" from a count of Harvey\'s own inventory alone ("523 detectors"); quote a measured score with its numerator and denominator, or drop the claim'],
    ["The scan's 2,800 rules give exhaustive coverage.", 'headline: states "exhaustive" from a count of Harvey\'s own inventory alone ("2,800 rules"); quote a measured score with its numerator and denominator, or drop the claim'],
    ["Harvey runs over 2,800 rules, so the audit is thorough.", 'headline: states "thorough" from a count of Harvey\'s own inventory alone ("2,800 rules"); quote a measured score with its numerator and denominator, or drop the claim'],
  ])("refuses %j", (sentence, message) => {
    expect(refused(sentence)).toEqual([message]);
  });

  it("reads every string field, names the field, and ignores what is not text", () => {
    expect(engagementTextClaims({ scope: "the app", methodology: "Harvey's 523 detectors give thorough coverage.", outOfScope: "Harvey's 40 checks are effective.", overallHealth: 7 })).toHaveLength(2);
    expect(engagementTextClaims({ methodology: "Harvey's 523 detectors give thorough coverage." })[0]).toMatch(/^methodology: /);
    expect(engagementTextClaims(undefined)).toEqual([]);
    expect(engagementTextClaims("Harvey's 523 detectors give thorough coverage.")).toEqual([]);
  });
});

describe("count-as-effectiveness claim guard: this checkout's capability and client prose", () => {
  const root = new URL("../", import.meta.url);
  const PROSE = /\.(?:md|txt|html|tsx?|mjs)$/;
  // docs/evidence holds captured tool logs, which are records of what a tool printed and not Harvey's wording.
  const SKIP = /(?:^|\/)(?:node_modules|\.next|out)\/|^docs\/evidence\/|\.test\.tsx?$/;
  const surfaces = ["README.md", "MODULES.md", "briefs", "docs", "site/README.md", "site/app", "intake-site", "report-template"];
  const files = surfaces.flatMap((surface) => {
    const path = new URL(surface, root).pathname;
    return isDirectorySafe(path) ? readRecursiveSafe(path).map((relative) => `${surface}/${relative}`) : [surface];
  }).filter((file) => PROSE.test(file) && !SKIP.test(file));
  const read = (file: string): string => readFileSync(new URL(file, root), "utf8");

  it("reads a real population from every surface", () => {
    for (const surface of surfaces) expect(files.some((file) => file === surface || file.startsWith(`${surface}/`)), surface).toBe(true);
    expect(files.length).toBeGreaterThan(100);
  });

  it("states no effectiveness property from an inventory count alone", () => {
    const found = files.flatMap((file) => countAsEffectivenessClaims(read(file)).map((claim) => `${file}: "${claim.count}" -> ${claim.term}: ${claim.sentence.slice(0, 160)}`));
    expect(found).toEqual([]);
  });

  it("would fail if the capability map made the claim", () => {
    const seeded = `${read("MODULES.md")}\n\nHarvey's 523 detectors give comprehensive coverage of every module.\n`;
    expect(countAsEffectivenessClaims(seeded).map((claim) => claim.count)).toEqual(["523 detectors"]);
  });
});

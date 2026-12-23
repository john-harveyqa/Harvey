// GitLab #1168 — a count of detectors, rules or fixtures may not be written as effectiveness.
//
// The first block pins the rule in both directions on seeded sentences. The second reads the prose a
// prospect or a client reads, in this checkout, and fails on the first sentence that breaks it.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { countAsEffectivenessClaims } from "./effectiveness-claims.js";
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
  ])("admits %j", (sentence) => {
    expect(claims(sentence)).toEqual([]);
  });

  it("reads a wrapped paragraph as one sentence and reports each offending sentence once", () => {
    const text = "Intro line.\n\nHarvey runs 439\ndetectors, which gives comprehensive\ncoverage and high recall.\n\nSecond paragraph: 12 rules were added.";
    expect(countAsEffectivenessClaims(text).map((claim) => claim.sentence)).toEqual(["Harvey runs 439 detectors, which gives comprehensive coverage and high recall."]);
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

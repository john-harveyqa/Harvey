// GitLab #4274: the readers of Harvey's own rule files must not rescan a run of blank lines from every line in it (the
// GitLab #4264 shape, over src/scan/rules/semgrep/*.yml and tools/pii-classify.mjs).
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { piiClassifierLabels, semgrepRuleIds, semgrepTaxonomyById } from "./sample-app-kinds.js";

// One coarse ceiling (docs/runbooks/flaky-test-policy.md), as in src/fix/blank-run-client-text.test.ts. The rule-id
// reader is sized smaller than the others: the defect it had was cubic, so a larger run would not finish with the fix
// reverted, and the smaller run is still far over the ceiling there.
const CEILING_MS = 250;
const RULE_ID_LINES = 2_000;
const LINEAR_LINES = 40_000;
const ENDINGS = [["LF", "\n"], ["CRLF", "\r\n"], ["CR", "\r"], ["U+2028", "\u2028"], ["U+2029", "\u2029"]] as const;

let root: string;
beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-blank-run-rules-"));
  mkdirSync(join(root, "src/scan/rules/semgrep"), { recursive: true });
});
afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe("a long run of blank lines in a rule file", () => {
  it.each(ENDINGS)("does not stall the rule-id reader (%s)", (_name, newline) => {
    const text = `${newline.repeat(RULE_ID_LINES)}x`;
    expect(cpuMsPerPass(() => semgrepRuleIds(text))).toBeLessThan(CEILING_MS);
  });

  it.each(ENDINGS)("does not stall the M10 classifier reader (%s)", (_name, newline) => {
    const text = `${newline.repeat(LINEAR_LINES)}x`;
    expect(cpuMsPerPass(() => piiClassifierLabels(text))).toBeLessThan(CEILING_MS);
  });

  it.each(ENDINGS)("does not stall the taxonomy reader (%s)", (_name, newline) => {
    writeFileSync(join(root, "src/scan/rules/semgrep/blank.yml"), `${newline.repeat(LINEAR_LINES)}x\n`);
    expect(cpuMsPerPass(() => semgrepTaxonomyById(root))).toBeLessThan(CEILING_MS);
  });

  // GitLab #4288: the label reader runs only inside a rule's block, so the run has to follow a rule id.
  it.each(ENDINGS)("does not stall the taxonomy label reader (%s)", (_name, newline) => {
    writeFileSync(join(root, "src/scan/rules/semgrep/blank.yml"), `- id: harvey-a${newline.repeat(LINEAR_LINES)}x\n`);
    expect(cpuMsPerPass(() => semgrepTaxonomyById(root))).toBeLessThan(CEILING_MS);
  });
});

describe("the rule readers still find the same rules around blank lines", () => {
  it.each(ENDINGS)("rule ids (%s)", (_name, newline) => {
    const text = ["", " ", "id: harvey-a", "- id: harvey-b", "-", "id: harvey-c", "x id: harvey-not", "  \t id: harvey-d"].join(newline);
    expect(semgrepRuleIds(text)).toEqual(["harvey-a", "harvey-b", "harvey-c", "harvey-d"]);
  });

  it.each(ENDINGS)("M10 classifier labels (%s)", (_name, newline) => {
    const text = ["", "  [/\\d{3}/g, \"SSN\", \"PII\"],", "x", "[/a/, \"CARD_NUMBER\", \"PCI\"],", "  [/b/, \"lower\", \"X\"],"].join(newline);
    expect(piiClassifierLabels(text)).toEqual(["SSN", "CARD_NUMBER"]);
  });

  it.each(ENDINGS)("taxonomy by rule id (%s)", (_name, newline) => {
    writeFileSync(
      join(root, "src/scan/rules/semgrep/taxonomy.yml"),
      ["", "- id: harvey-a", "  harveyTaxonomy: \"M1 one\"", "", "  - id: harvey-b", "  harveyTaxonomy: \"M2 two\""].join(newline),
    );
    expect([...semgrepTaxonomyById(root)]).toEqual([
      ["harvey-a", "M1 one"],
      ["harvey-b", "M2 two"],
    ]);
  });
});

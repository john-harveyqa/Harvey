// GitLab #3887: the second and later lines of a row's field printed at column 0 in the free scan's text report, where a
// reader could take one for a new row. Every value here is made up: `<name> first\n<name> second`.
import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import type { HealthScorecard } from "../health-scorecard.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { render, renderScorecard } from "./quick-scan.js";

const two = (name: string) => `${name} first\n${name} second`;

const row = (id: string, extra: Partial<Finding>): Finding => ({
  id, title: `${id} title`, severity: "Low", category: "Made-up hygiene", taxonomy: "Made-up class", location: "made-up/file.ts:1",
  impact: two(`impact-${id}`), fix: two(`fix-${id}`), evidence: two(`evidence-${id}`), precisionTier: "high", ...extra,
} as Finding);
const reachability = (id: string): Partial<Finding> => ({ reachability: { status: "imported", rank: 0, justification: two(`reach-${id}`) } });

// Two rows of each kind in one report, so a field handled for the first row only is seen.
const findings = ["1", "2"].flatMap((n) => [
  row(`graded${n}`, {}),
  row(`indicator${n}`, { category: "Multi-tenant security", precisionTier: "review" }),
  row(`ci${n}`, { category: "CI/CD pipeline hygiene" }),
  row(`compose${n}`, { category: "Container orchestration (Compose)" }),
  row(`info${n}`, { category: "License compliance", ...reachability(`info${n}`) }),
  row(`dep${n}`, { category: "Dependency CVE", taxonomy: "Known-vulnerable dependency", dependency: `made-up-pkg${n}`, title: two(`advisory-dep${n}`), ...reachability(`dep${n}`) }),
]);
const report = buildQuickScanReport(findings);

// The line a field's second line is printed on must be exactly its row's indentation and the text.
function expectIndented(lines: readonly string[], fields: readonly (readonly [name: string, indent: number])[]) {
  for (const [name, indent] of fields) {
    expect(lines.filter((line) => line.trim() === `${name} second`), name).toEqual([`${" ".repeat(indent)}${name} second`]);
  }
}

describe("a multi-line field is indented with its row in the free scan's text report (GitLab #3887)", () => {
  it("indents every row kind of the findings sections", () => {
    const lines = render(report).split("\n");
    expectIndented(lines, ["1", "2"].flatMap((n) => [
      [`impact-graded${n}`, 6], [`impact-indicator${n}`, 6], [`impact-ci${n}`, 6], [`impact-compose${n}`, 6],
      [`evidence-info${n}`, 6], [`reach-info${n}`, 6], [`advisory-dep${n}`, 6], [`reach-dep${n}`, 6],
    ] as const));
    expectIndented(lines, [[`fix-${report.sample!.id}`, 4]]);
  });

  it("indents the scope line, the M1 gap line and the loop row", () => {
    const gap = two("gap");
    const loop = row("loop", {});
    const lines = render(buildQuickScanReport(findings, { m1AssessmentGap: gap }), undefined, gap, loop).split("\n");
    // The gap is printed twice, under "Scope:" and under "M1 hygiene was not assessed:".
    expect(lines.filter((line) => line.trim() === "gap second")).toEqual(["  gap second", "  gap second"]);
    expectIndented(lines, [["evidence-loop", 2], ["impact-loop", 2], ["fix-loop", 2]]);
  });

  it("indents every scorecard field", () => {
    const dimension = (n: string) => ({
      module: "M11", label: "Made-up dimension", status: "not-assessed", reason: two(`reason${n}`), needs: two(`needs${n}`),
      coverageNotes: [two(`note${n}`)], scope: two(`scope${n}`), bandCaveat: two(`caveat${n}`), bandDerivation: two(`derivation${n}`),
    });
    const scorecard = { scopeSentence: two("summary"), composition: two("composition"), partialModules: [], dimensions: [dimension("1"), dimension("2")] };
    const lines = renderScorecard(scorecard as unknown as HealthScorecard, [two("sent")]).join("\n").split("\n");
    expectIndented(lines, ["1", "2"].flatMap((n) => [
      [`reason${n}`, 9], [`needs${n}`, 9], [`note${n}`, 9], [`scope${n}`, 9], [`caveat${n}`, 9], [`derivation${n}`, 9],
    ] as const));
    expectIndented(lines, [["summary", 2], ["composition", 2], ["sent", 4]]);
  });

  it("changes layout only: blank lines and a continuation line's own indentation are kept", () => {
    const text = render(buildQuickScanReport([row("shape", { category: "License compliance", evidence: "made-up first\n\n  made-up nested\n" })]));
    expect(text).toContain("      Why not graded: made-up first\n\n        made-up nested\n\n");
  });
});

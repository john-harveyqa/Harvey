import { describe, expect, it } from "vitest";
import type { CoverageClass, Finding } from "../findings.js";
import { buildHealthScorecard, type HealthDimension } from "../health-scorecard.js";
import { renderScorecard } from "./quick-scan.js";

describe("quick-scan scorecard consumer", () => {
  it("renders a wholly unsupported M9 scope as unassessed with no earned grade", () => {
    const scorecard = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 },
      sources: [{ path: "src/main.ts", text: "export const value = 1;\n" }],
      kloc: 1,
      framework: "astro",
      handrolledClasses: 0,
      handrolledTotal: 0,
    });
    const output = renderScorecard(scorecard).join("\n");
    const m9Line = output.split("\n").find((line) => line.includes("M9") && line.includes("Framework-boundary correctness"));

    expect(m9Line).toContain("NOT ASSESSED by this scan");
    expect(m9Line).not.toMatch(/[A-F] \(\d+\/100\)/);
    expect(output).toContain("Why: M9 not assessed");
    expect(output).toContain("Astro");
    expect(output).toContain("How the grade was composed:");
    expect(output).not.toContain("M9 100");
  });

  // GitLab #3159: a method note on a step that ran is not a row the scan could not read.
  const row = (id: string, coverageClass: CoverageClass | undefined): Finding => ({
    id, title: `${id} title`, severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: `M5 — ${id}`, location: "(repo-wide)", status: "Open",
    evidence: `${id} evidence`, impact: `${id} impact`, fix: `${id} fix`, value: 1, ease: 5, safety: 5, mechanical: true, ...(coverageClass ? { coverageClass } : {}),
  });
  const ROWS: Finding[] = [row("ROW-METHOD", "method-limit"), row("ROW-OPTIONAL", "optional-scope"), row("ROW-CORE", "core-not-run"), row("ROW-NA", "not-applicable"), row("ROW-NONE", undefined)];
  const m5Of = (reviewFindings: Finding[]): HealthDimension => buildHealthScorecard({
    m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 },
    sources: [{ path: "src/main.ts", text: "export const value = 1;\n" }],
    kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
    m5SourceAssessment: { reviewFindings, kloc: 1, examinedFiles: 1, gradedFiles: 1, scope: "M5 fixture scope." },
  }).dimensions.find((d) => d.module === "M5")!;
  const printed = (d: HealthDimension): string => renderScorecard({ dimensions: [d], gradedModules: [], partialModules: [], unassessedModules: [], composition: "c", scopeSentence: "s" }).join("\n");

  it.each([[ROWS], [[...ROWS].reverse()]])("counts and words one row of each class by its class, whatever their order", (rows) => {
    const m5 = m5Of(rows);
    expect(m5).toMatchObject({ status: "graded", grade: "A", score: 100, notAssessedRows: 2 });
    expect(m5.reason).toContain("ROW-OPTIONAL title");
    expect(m5.reason).toContain("ROW-CORE title");
    for (const id of ["ROW-METHOD", "ROW-NA", "ROW-NONE"]) { expect(m5.reason, id).not.toContain(id); expect(m5.needs, id).not.toContain(id); }
    expect([...(m5.coverageNotes ?? [])].sort()).toEqual([
      "Coverage notice ROW-NONE: (repo-wide): ROW-NONE title. ROW-NONE impact",
      "Method note: ROW-METHOD: (repo-wide): ROW-METHOD title. ROW-METHOD impact",
      "Not applicable to this app: ROW-NA: (repo-wide): ROW-NA title. ROW-NA impact",
    ]);
    const text = printed(m5).replace(/\s+/g, " ");
    expect(text).toContain("(2 coverage row(s) inside this dimension state what it could not read");
    expect(text).toContain("Method note: ROW-METHOD");
    expect(text).toMatch(/Why: .*ROW-CORE title/);
    expect(text).not.toMatch(/Why: [^()]*ROW-METHOD/);
  });

  it("raises no count and no reason for a method note alone, and still does for a core step that did not run", () => {
    const methodOnly = m5Of([row("ROW-METHOD", "method-limit")]);
    expect(methodOnly).toMatchObject({ status: "graded", grade: "A", score: 100 });
    expect(methodOnly.notAssessedRows).toBeUndefined();
    expect(methodOnly.reason).toBeUndefined();
    expect(methodOnly.needs).toBeUndefined();
    expect(printed(methodOnly)).not.toContain("could not read");
    expect(m5Of([row("ROW-CORE", "core-not-run")])).toMatchObject({ notAssessedRows: 1, reason: expect.stringContaining("ROW-CORE title"), needs: "ROW-CORE fix" });
  });

  it("reads the M9 waterfall method note the real detector emits as a note on a step that ran", () => {
    const m9 = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 },
      sources: [
        { path: "next.config.js", text: "module.exports = {};\n" },
        { path: "app/page.tsx", text: "export default async function Page() {\n  const user = await db.user.findFirst();\n  if (!user) return null;\n  const posts = await db.post.findMany({ where: { id: 1 } });\n  return <div>{posts.length}</div>;\n}\n" },
      ],
      kloc: 1, framework: "next", handrolledClasses: 0, handrolledTotal: 0,
    }).dimensions.find((d) => d.module === "M9")!;
    expect(m9.status).toBe("graded");
    expect(m9.notAssessedRows).toBeUndefined();
    expect(m9.reason).toBeUndefined();
    expect(m9.coverageNotes).toEqual([expect.stringMatching(/^Method note: M9-\S+: \(whole target\): M9 data-fetching waterfall/)]);
    expect(printed(m9)).not.toContain("could not read");
  });

  // Review 195-R1-1: a note keeps the row's location, so two same-titled rows of two workspaces stay told apart.
  it.each([["apps/a", "apps/b"], ["apps/b", "apps/a"]])("names each workspace on two same-titled notes (%s then %s)", (first, second) => {
    const at = (id: string, location: string): Finding => ({ ...row(id, undefined), title: "M9 not assessed — server-only module guard (Remix)", location });
    const m5 = m5Of([at("M9-02", first), at("M9-11", second)]);
    for (const ws of [first, second]) expect(m5.coverageNotes, ws).toContainEqual(expect.stringContaining(`${ws}: M9 not assessed`));
    const text = printed(m5).replace(/\s+/g, " ");
    for (const ws of [first, second]) expect(text, ws).toContain(`${ws}: M9 not assessed`);
  });

  // GitLab #3206 (operator ruling 2026-12-20): a graded dimension with a core step that did not run keeps its letter, marked partial.
  const scorecardOf = (reviewFindings: Finding[]) => buildHealthScorecard({
    m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 },
    sources: [{ path: "src/main.ts", text: "export const value = 1;\n" }],
    kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
    m5SourceAssessment: { reviewFindings, kloc: 1, examinedFiles: 1, gradedFiles: 1, scope: "M5 fixture scope." },
  });

  it.each([[ROWS], [[...ROWS].reverse()]])("marks a graded dimension partial for its core-not-run row alone, whatever the order", (rows) => {
    const card = scorecardOf(rows);
    const m5 = card.dimensions.find((d) => d.module === "M5")!;
    expect(m5).toMatchObject({ status: "graded", grade: "A", score: 100, partial: true });
    expect(m5.partialReasons).toEqual([expect.stringContaining("ROW-CORE title")]);
    expect(JSON.stringify(m5.partialReasons)).not.toMatch(/ROW-(OPTIONAL|METHOD|NA|NONE)/);
    expect(card.partialModules).toEqual(["M5"]);
    expect(card.composition).toContain("M5 is partial");
    const text = renderScorecard(card).join("\n").replace(/\s+/g, " ");
    expect(text).toMatch(/Codebase Health [A-F] \(partial: M5\) \(\d+\/100\)/);
    expect(text).toMatch(/M5 +Dead code & slop — A \(partial, 100\/100 on the part read\)/);
    expect(text).toMatch(/Why: .*ROW-CORE title/);
    expect(text).not.toMatch(/M1 +Security[^—]*— [A-F] \(partial/);
  });

  it.each([["optional-scope"], ["method-limit"], ["not-applicable"], [undefined]] as const)("does not mark a graded dimension partial for a %s row", (coverageClass) => {
    const card = scorecardOf([row("ROW-X", coverageClass)]);
    const m5 = card.dimensions.find((d) => d.module === "M5")!;
    expect(m5.partial).toBeUndefined();
    expect(m5.partialReasons).toBeUndefined();
    expect(card.partialModules).toEqual([]);
    const text = renderScorecard(card).join("\n");
    expect(text).not.toContain("partial");
    expect(text).toMatch(/M5 +Dead code & slop — A \(100\/100\)/);
  });
});

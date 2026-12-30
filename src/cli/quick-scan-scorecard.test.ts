import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";
import type { CoverageClass, Finding } from "../findings.js";
import { buildHealthScorecard, type HealthDimension } from "../health-scorecard.js";
import { buildQuickScanReport, selectScorecardM5Rows } from "../quick-scan.js";
import { contentIdentity } from "../../report-template/dispositions.mjs";
import { egressSentences, egressSnapshot } from "../scan/egress.js";
import { scanSecrets } from "../scan/secrets.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "../scan/mechanical-detector-registry.js";
import { render, renderScorecard } from "./quick-scan.js";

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

// GitLab#3200 (operator ruling 2026-12-20): M4 grades when the duplication engine compared code in any language it reads, and
// reads not assessed when it compared none, whatever the count of JavaScript and TypeScript files.
describe("M4 in the free scorecard reads what the duplication engine compared (GitLab#3200)", () => {
  const NO_JS = "No JS/TS product source was available for this scan.";
  const m4Of = (extra: Partial<Parameters<typeof buildHealthScorecard>[0]>): HealthDimension => buildHealthScorecard({
    m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 },
    sources: [], kloc: 0, handrolledClasses: 0, handrolledTotal: 0,
    duplication: { percentage: 12, duplicatedLines: 24, totalLines: 200 },
    ...extra,
  }).dimensions.find((d) => d.module === "M4")!;
  // The same formats in two key orders: a verdict kept from the first format read would give different rows.
  const orders = (formats: Record<string, number>): Record<string, number>[] => [formats, Object.fromEntries(Object.entries(formats).reverse())];

  it.each([["python", { python: 2 }], ["go", { go: 2 }], ["a language beside configuration", { json: 1, yaml: 2, python: 1 }], ["javascript", { javascript: 2 }], ["SQL only (operator ruling: SQL counts as code)", { sql: 2 }], ["shell only (operator ruling: shell counts as code)", { bash: 2 }]] as const)("grades M4 on %s files with no JS/TS product source", (_label, formats) => {
    for (const comparedFormats of orders(formats)) {
      const m4 = m4Of({ sourcePopulationGap: NO_JS, duplicationComparedFormats: comparedFormats });
      expect(m4).toMatchObject({ status: "graded", grade: "D", score: 68, count: 24 });
      expect(m4.reason).toBeUndefined();
    }
  });

  it.each([["configuration and data only", { json: 1, yaml: 2, markdown: 3 }], ["a lockfile and a manifest", { json: 2 }]] as const)("reads M4 not assessed, saying no code was compared, for %s", (_label, formats) => {
    for (const comparedFormats of orders(formats)) {
      const m4 = m4Of({ sourcePopulationGap: NO_JS, duplicationComparedFormats: comparedFormats });
      expect(m4.status).toBe("not-assessed");
      expect(m4.grade).toBeUndefined();
      expect(m4.reason).toContain("compared no code in a programming language");
      for (const format of Object.keys(formats)) expect(m4.reason).toContain(format);
      expect(m4.reason).toContain(NO_JS);
      expect(m4.reason).toContain("manifest, lockfile, configuration, data, markup, template, style or prose formats");
      expect(m4.reason).not.toMatch(/shell or SQL/);
      expect(m4.scope).toContain("The duplication engine ran on this tree and compared no code");
      expect(m4.scope).not.toContain("Not attempted");
    }
  });

  it("keeps the clones found in a no-code tree on the not-assessed row, with the reason saying they are not a code measure", () => {
    const clone = (location: string): Finding => ({
      id: `M4-${location}`, title: "Duplicate block", severity: "Low", confidence: "Confirmed", category: "Maintainability", taxonomy: "M4 — Duplication", location,
      status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 3, safety: 5, mechanical: true,
    });
    for (const comparedFormats of orders({ yaml: 2, json: 1 })) {
      const m4 = m4Of({ sourcePopulationGap: NO_JS, duplicationComparedFormats: comparedFormats, duplicationFindings: [clone("a.yml:1"), clone("b.yml:1")] });
      expect(m4.status).toBe("not-assessed");
      expect(m4.evidence).toMatchObject({ totalFindings: 2 });
      expect(m4.reason).toContain("The 2 duplicate blocks it found in those files are listed below; they are not a measure of the duplication of code.");
      expect(m4.reason).toContain("manifest, lockfile, configuration, data, markup, template, style or prose formats");
      expect(renderScorecard(buildHealthScorecard({
        m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 }, sources: [], kloc: 0, handrolledClasses: 0, handrolledTotal: 0,
        duplication: { percentage: 12, duplicatedLines: 24, totalLines: 200 }, duplicationComparedFormats: comparedFormats, duplicationFindings: [clone("a.yml:1"), clone("b.yml:1")],
      })).join("\n")).toContain("a.yml:1");
    }
    expect(m4Of({ sourcePopulationGap: NO_JS, duplicationComparedFormats: { yaml: 2 } }).evidence).toBeUndefined();
  });

  it("reads M4 not assessed when the engine compared no line, and says so", () => {
    const m4 = m4Of({ sourcePopulationGap: NO_JS, duplication: { percentage: 0, duplicatedLines: 0, totalLines: 0 }, duplicationComparedFormats: {} });
    expect(m4).toMatchObject({ status: "not-assessed" });
    expect(m4.reason).toContain("compared no code in a programming language: it compared no file");
  });

  it("keeps the engine's own failure as the reason when it did not run, with or without JS/TS source", () => {
    for (const sourcePopulationGap of [undefined, NO_JS]) {
      const m4 = m4Of({ duplication: undefined, duplicationGap: "jscpd timed out", ...(sourcePopulationGap ? { sourcePopulationGap } : {}) });
      expect(m4.status).toBe("not-assessed");
      expect(m4.reason).toContain("jscpd timed out");
    }
  });

  it("renders the graded row beside the not-assessed M5, with the headline naming no partial module", () => {
    const card = buildHealthScorecard({
      m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 }, sources: [], kloc: 0, handrolledClasses: 0, handrolledTotal: 0,
      sourcePopulationGap: NO_JS, duplication: { percentage: 0, duplicatedLines: 0, totalLines: 90 }, duplicationComparedFormats: { python: 2 },
    });
    expect(card.gradedModules).toContain("M4");
    const text = renderScorecard(card).join("\n");
    expect(text).toMatch(/M4 +Duplication — A \(100\/100\)/);
    expect(text).toMatch(/M5 +Dead code & slop — NOT ASSESSED/);
  });
});

// GitLab#3216 (operator ruling 2026-12-20): M1's graded row reads its coverage rows through the same split as M5, M7 and M9, so a
// core step that did not run marks it partial and no other class does.
describe("M1 in the free scorecard is marked partial by its own core-not-run rows alone (GitLab#3216)", () => {
  const m1Row = (id: string, coverageClass: CoverageClass | undefined): Finding => ({
    id, title: `${id} title`, severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: "Committed credential — coverage not assessed", location: "(repo-wide)", status: "Open",
    evidence: `${id} evidence`, impact: `${id} impact`, fix: `${id} fix`, value: 1, ease: 5, safety: 5, mechanical: true, ...(coverageClass ? { coverageClass } : {}),
  });
  const ROWS = [m1Row("M1-METHOD", "method-limit"), m1Row("M1-OPTIONAL", "optional-scope"), m1Row("M1-CORE", "core-not-run"), m1Row("M1-NA", "not-applicable"), m1Row("M1-NONE", undefined)];
  const cardOf = (coverageRows: Finding[]) => buildHealthScorecard({
    m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0, coverageRows },
    sources: [{ path: "src/main.ts", text: "export const value = 1;\n" }], kloc: 1, handrolledClasses: 0, handrolledTotal: 0,
  });

  it.each([[ROWS], [[...ROWS].reverse()]])("marks M1 partial for its core-not-run row and for no other class, whatever the order", (rows) => {
    const card = cardOf(rows);
    const m1 = card.dimensions.find((d) => d.module === "M1")!;
    expect(m1).toMatchObject({ status: "graded", grade: "A", score: 100, partial: true, notAssessedRows: 2 });
    expect(m1.partialReasons).toEqual([expect.stringContaining("M1-CORE title")]);
    expect(JSON.stringify(m1.partialReasons)).not.toMatch(/M1-(OPTIONAL|METHOD|NA|NONE)/);
    expect(card.partialModules).toEqual(["M1"]);
    const text = renderScorecard(card).join("\n").replace(/\s+/g, " ");
    expect(text).toMatch(/Codebase Health [A-F] \(partial: M1\) \(\d+\/100\)/);
    expect(text).toMatch(/M1 +Security & multi-tenant isolation — A \(partial, 100\/100 on the part read\)/);
  });

  it.each([["optional-scope"], ["method-limit"], ["not-applicable"], [undefined]] as const)("leaves M1 unmarked for a %s row, and still lists it", (coverageClass) => {
    const card = cardOf([m1Row("M1-X", coverageClass)]);
    const m1 = card.dimensions.find((d) => d.module === "M1")!;
    expect(m1.partial).toBeUndefined();
    expect(card.partialModules).toEqual([]);
    expect(renderScorecard(card).join("\n")).toMatch(/M1 +Security & multi-tenant isolation — A \(100\/100\)/);
    expect(JSON.stringify(m1)).toContain("M1-X");
  });

  it("counts a row declared once per instance once", () => {
    const m1 = cardOf([m1Row("M1-CORE", "core-not-run"), m1Row("M1-CORE", "core-not-run")]).dimensions.find((d) => d.module === "M1")!;
    expect(m1.notAssessedRows).toBe(1);
  });
});

describe("quick-scan free report: what it counts and says it sent out", () => {
  const scorecard = (m5Rows: Finding[]) => buildHealthScorecard({
    m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0 },
    sources: [{ path: "index.ts", text: "export const one = 1;\n" }],
    kloc: 1,
    handrolledClasses: 0,
    handrolledTotal: 0,
    m5SourceAssessment: { reviewFindings: m5Rows, kloc: 1, examinedFiles: 2, gradedFiles: 1, scope: "two files" },
  });

  // GitLab #2637: a row the M5 section lists was not left out.
  it("counts no M5 review-tier row the scorecard lists as a signal left out", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-m5-shown-"));
    try {
      writeFileSync(join(dir, "index.ts"), "export const one = 1;\n");
      writeFileSync(join(dir, "job.py"), "def run():\n    try:\n        work()\n    except Exception:\n        pass\n");
      const context = new MechanicalScanContext(dir);
      const { findings } = runRegisteredMechanicalDetectors(context, { handrolledIndicators: true });
      context.dispose();
      const shown = selectScorecardM5Rows(findings).filter((row) => row.precisionTier === "review" && row.confidence !== "N/A");
      expect(shown.map((row) => row.location)).toEqual([expect.stringContaining("job.py")]);
      const report = buildQuickScanReport(findings);
      expect(report.reviewTierExcluded).toBe(0);
      const text = render(report, scorecard(selectScorecardM5Rows(findings)));
      expect(text).toContain("job.py");
      expect(text).not.toContain("lower-confidence signal");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // Review 286-R4-1: the unused-CSS check reports on a tree the M5 source rules examine no file of.
  it("lists or counts every M5 review-tier row when the source rules examined no file", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-m5-css-only-"));
    try {
      writeFileSync(join(dir, "index.html"), "<div class=\"used\"></div>\n");
      writeFileSync(join(dir, "site.css"), ".used { color: red; }\n.orphan { color: blue; }\n");
      const context = new MechanicalScanContext(dir);
      const { findings } = runRegisteredMechanicalDetectors(context, { handrolledIndicators: true });
      context.dispose();
      const m5 = selectScorecardM5Rows(findings).filter((row) => row.precisionTier === "review" && row.confidence !== "N/A");
      expect(m5.map((row) => row.location)).toEqual([expect.stringContaining("site.css")]);
      const report = buildQuickScanReport(findings);
      expect(report.reviewTierExcluded).toBe(0);
      const card = buildHealthScorecard({
        m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0 },
        sources: [],
        kloc: 0,
        handrolledClasses: 0,
        handrolledTotal: 0,
        m5SourceAssessment: { reviewFindings: selectScorecardM5Rows(findings), kloc: 0, examinedFiles: 0, gradedFiles: 0, scope: "No authored product source files were admitted to the M5 source rules." },
      });
      const json = JSON.parse(JSON.stringify({ ...report, scorecard: card })) as { scorecard: { dimensions: HealthDimension[] } };
      const row = json.scorecard.dimensions.find((d) => d.module === "M5")!;
      expect(row).toMatchObject({ status: "not-assessed", count: m5.length, evidence: { totalFindings: m5.length, examples: [{ location: m5[0]!.location }] } });
      expect(row.grade).toBeUndefined();
      const text = render(report, card);
      const section = text.slice(text.indexOf("    M5 "), text.indexOf("    M6 ")).replace(/\s+/g, " ");
      expect(section).toContain("NOT ASSESSED by this scan");
      expect(section).toContain(`${m5.length} lower-confidence finding(s), listed below and not graded`);
      expect(section).toContain("This scan found no source files that its dead-code checks can read, so dead code is not assessed here and gets no grade. One check that reads other files, the unused-CSS check on your stylesheets, did run; what it found is listed below as lower-confidence findings for the deep scan to confirm.");
      expect(section).toContain(m5[0]!.location);
      expect(section).not.toContain("Not attempted by the free scan");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #3496: the row carries what the unused-CSS check left unread, with and without a finding of its own.
  it.each([
    { shape: "an unused class", css: ".used { color: red; }\n.orphan { color: blue; }\n", findings: 1 },
    { shape: "no unused class", css: ".used { color: red; }\n", findings: 0 },
  ])("carries the unused-CSS coverage rows when the dead-code checks read no source file: $shape", ({ css, findings: defects }) => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-m5-css-scope-"));
    try {
      writeFileSync(join(dir, "index.html"), "<div class=\"used\"></div>\n");
      writeFileSync(join(dir, "site.css"), css);
      writeFileSync(join(dir, "b.scss"), "$c: red;\n.b { .c { color: $c; } }\n");
      const context = new MechanicalScanContext(dir);
      const { findings } = runRegisteredMechanicalDetectors(context, { handrolledIndicators: true });
      context.dispose();
      const scope = findings.find((f) => f.id === "M5-UNUSED-CSS-SCOPE-00")!;
      const card = buildHealthScorecard({
        m1: { grade: "A", score: 100, gradedCount: 0, indicatorCount: 0 },
        sources: [],
        kloc: 0,
        handrolledClasses: 0,
        handrolledTotal: 0,
        m5SourceAssessment: { reviewFindings: selectScorecardM5Rows(findings), kloc: 0, examinedFiles: 0, gradedFiles: 0, scope: "No source files were found for the dead-code checks to read." },
      });
      const json = JSON.parse(JSON.stringify({ scorecard: card })) as { scorecard: { dimensions: HealthDimension[] } };
      const row = json.scorecard.dimensions.find((d) => d.module === "M5")!;
      expect(row).toMatchObject({ status: "not-assessed", notAssessedRows: 1 });
      expect(row.count ?? 0).toBe(defects);
      expect(row.reason).toContain(scope.title);
      expect(row.reason).toContain(scope.impact);
      expect(row.needs).toContain(scope.fix);
      const text = render(buildQuickScanReport(findings), card);
      const section = text.slice(text.indexOf("    M5 "), text.indexOf("    M6 ")).replace(/\s+/g, " ");
      expect(section).toContain(scope.title);
      expect(section).toContain(scope.fix);
      expect(section).toContain("1 coverage row(s) inside this dimension state what it could not read");
      expect(section).toContain("add source files that the dead-code checks can read");
      expect(section).toContain("so dead code is not assessed here and gets no grade.");
      expect(section).not.toContain("Not attempted by the free scan");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // GitLab #2898: the banner no longer says nothing left the machine, and the run's account is printed.
  it("prints what the run sent out, not that nothing left the machine", () => {
    const dataSent = egressSentences(egressSnapshot(), false);
    const text = render({ ...buildQuickScanReport([]), dataSent }, scorecard([])).replace(/\s+/g, " ");
    expect(text).not.toContain("No source code left your machine");
    expect(text).not.toContain("Ran 100% locally");
    expect(text).toContain("The scan ran on this machine and your source files were not uploaded. What this run sent out (requests that failed are counted too):");
    expect(dataSent).toHaveLength(3);
    for (const sentence of dataSent) expect(text).toContain(sentence);
  });
});

// GitLab#3470, GitLab#3875: a second tool's row for a credential the report lists (found, not tested, or verified) was not
// left out of it.
describe("a gitleaks row for a credential the report already lists", () => {
  // Built at run time so no credential-shaped literal is committed.
  const shared = ["sk", "live", "x".repeat(24)].join("_");
  const sentence = "lower-confidence signal";
  type At = [file: string, line: number, value?: string];

  // The two scanners are stand-ins on PATH, so the rows are matched and marked by the real secret scan.
  // `verified`: credential testing was agreed and the stand-in reports its matches as live, in the run that tests them.
  const scan = (trufflehog: At[], gitleaks: At[], bundle = false, verified = false): Finding[] => {
    const root = mkdtempSync(join(tmpdir(), "harvey-repeat-"));
    const path = process.env.PATH;
    try {
      const bin = join(root, "bin");
      const target = join(root, "target");
      const built = join(root, "built");
      for (const dir of [bin, target, built]) mkdirSync(dir);
      const stub = (name: string, body: string): void => writeFileSync(join(bin, name), `#!${process.execPath}\nconst argv = process.argv.slice(2);\nconst wanted = ${JSON.stringify(bundle ? built : target)};\n${body}`, { mode: 0o755 });
      stub("trufflehog", `if (argv.includes("filesystem") && argv.at(-1) === wanted && argv.includes("--only-verified") === ${verified}) for (const [file, line, value] of ${JSON.stringify(trufflehog)}) console.log(JSON.stringify({ DetectorName: "Stripe", Verified: ${verified}, Raw: value ?? undefined, SourceMetadata: { Data: { Filesystem: { file: wanted + "/" + file, line } } } }));`);
      stub("gitleaks", `const after = (flag) => argv[argv.indexOf(flag) + 1];\nconst hits = after("-s") === wanted ? ${JSON.stringify(gitleaks)} : [];\nrequire("node:fs").writeFileSync(after("--report-path"), JSON.stringify(hits.map(([file, line, value], n) => ({ RuleID: "generic-api-key-" + n, File: wanted + "/" + file, StartLine: line, Secret: value ?? undefined }))));`);
      process.env.PATH = `${bin}${delimiter}${path}`;
      return scanSecrets(target, target, bundle ? built : undefined, verified ? { verificationTier: "free" } : {});
    } finally {
      process.env.PATH = path;
      rmSync(root, { recursive: true, force: true });
    }
  };
  const gitleaksRows = (rows: Finding[]): Finding[] => rows.filter((f) => /^SEC-GL-(source|bundle)-/.test(f.id));

  it.each([["a key-prefixed match", shared], ["an unconfirmed match, itself review tier", "plain-value"]])("is not counted as left out: %s", (_name, value) => {
    const rows = scan([["pay.ts", 1, value]], [["pay.ts", 1, value]]);
    const [row] = gitleaksRows(rows);
    expect([row?.precisionTier, row?.repeatsListedRow]).toEqual(["review", true]);
    // The mark is about this run's other scanner, so it must not rekey the row against an earlier audit.
    expect(contentIdentity(row!)).toBe(contentIdentity({ ...row!, repeatsListedRow: undefined }));
    for (const order of [rows, [...rows].reverse()]) {
      const report = buildQuickScanReport(order);
      expect(report.reviewTierExcluded).toBe(0);
      const text = render(report);
      expect(text).toContain("Credential found, not tested: Stripe");
      expect(text).not.toContain(sentence);
    }
    expect(JSON.stringify(rows)).not.toContain(value); // the mark is a boolean, never the value
  });

  it("counts a different value on the same line", () => {
    const report = buildQuickScanReport(scan([["pay.ts", 1, shared]], [["pay.ts", 1, "another-value"]]));
    expect(report.reviewTierExcluded).toBe(1);
    expect(render(report)).toContain("(1 lower-confidence signal was found");
  });

  it("counts the same value on another line or in another file", () => {
    expect(buildQuickScanReport(scan([["pay.ts", 1, shared]], [["pay.ts", 2, shared], ["other.ts", 1, shared]])).reviewTierExcluded).toBe(2);
  });

  it("on a one-line built file, leaves out only the gitleaks match of the listed value", () => {
    const rows = scan([["app.js", 1, shared]], [["app.js", 1, shared], ["app.js", 1, "value-a"], ["app.js", 1, "value-b"], ["app.js", 1, "value-c"]], true);
    expect(gitleaksRows(rows)).toHaveLength(4);
    expect(buildQuickScanReport(rows).reviewTierExcluded).toBe(3);
  });

  it.each([["TruffleHog", undefined, shared], ["gitleaks", shared, undefined], ["either tool", undefined, undefined]])("counts the row when %s gave no value to compare", (_tool, left, right) => {
    expect(buildQuickScanReport(scan([["pay.ts", 1, left]], [["pay.ts", 1, right]])).reviewTierExcluded).toBe(1);
  });

  describe("when the listed row is a verified secret (GitLab#3875)", () => {
    it.each([["in source", "pay.ts", false], ["in documentation", "docs/setup.md", false], ["in a built file", "app.js", true]])("is not counted as left out: %s", (_where, file, bundle) => {
      const rows = scan([[file, 1, shared]], [[file, 1, shared]], bundle, true);
      const [row] = gitleaksRows(rows);
      expect([row?.precisionTier, row?.repeatsListedRow]).toEqual(["review", true]);
      const report = buildQuickScanReport(rows);
      expect(report.findings.map((f) => f.title)).toEqual(["Verified secret: Stripe"]);
      expect(report.reviewTierExcluded).toBe(0);
      const text = render(report);
      expect(text).toContain("[Critical] Verified secret: Stripe");
      expect(text).not.toContain(sentence);
      expect(JSON.stringify(rows)).not.toContain(shared);
    });

    it.each<[string, At, At]>([
      ["a different value on the same line", ["pay.ts", 1, shared], ["pay.ts", 1, "another-value"]],
      ["the same value on another line", ["pay.ts", 1, shared], ["pay.ts", 2, shared]],
      ["the same value in another file", ["pay.ts", 1, shared], ["other.ts", 1, shared]],
      ["TruffleHog gave no value", ["pay.ts", 1], ["pay.ts", 1, shared]],
      ["gitleaks gave no value", ["pay.ts", 1, shared], ["pay.ts", 1]],
    ])("counts the row: %s", (_why, listed, other) => {
      const report = buildQuickScanReport(scan([listed], [other], false, true));
      expect(report.findings.map((f) => f.title)).toEqual(["Verified secret: Stripe"]);
      expect(report.reviewTierExcluded).toBe(1);
      expect(render(report)).toContain("(1 lower-confidence signal was found");
    });
  });
});

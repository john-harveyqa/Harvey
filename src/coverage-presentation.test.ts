import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { admitStoredReport, buildHtml, completenessBanner } from "../report-template/render.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { COVERAGE_PRESENTATIONS, coveragePresentation } from "./coverage-presentation.mjs";
import { COVERAGE_CLASSES, type CoverageClass, type CoverageRow, type Finding, type FindingsDocument, type ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { buildInvestorSummaryHtml } from "./investor-summary.js";
import { renderFidelityBreaches } from "./render-fidelity.js";
import { sampleNoteText } from "./sample-note-labels.mjs";
import { SAMPLE_FILES, sampleKeyEvidence, sampleOutputs, type SampleCapture, type SampleManifest } from "./sample-report.js";
import { toSarif } from "./sarif.js";
import { resolveBundleScan } from "./scan/secrets.js";

// GitLab #3157: a row's declared coverage class decides the words it is shown under, and one derivation
// (src/coverage-presentation.mjs) gives them to every place that shows the row. The wording is written out here, so a change
// to it is a change to this test: a method note on a step that ran never sits under words that say it was not assessed, not
// reached, not applicable or ruled out, and a row that declares no class sits under words that claim nothing.

type Declared = CoverageClass | "undeclared";
const EXPECTED: Record<Declared, { heading: string; label: string }> = {
  "method-limit": { heading: "Method notes (steps that ran)", label: "Method note" },
  "optional-scope": { heading: "Not assessed in this run", label: "Not assessed in this run" },
  "core-not-run": { heading: "Core steps that did not run", label: "Core step not run" },
  "not-applicable": { heading: "Checked &amp; ruled out (not applicable)", label: "Not applicable to this app" },
  undeclared: { heading: "Other coverage notices", label: "Coverage notice" },
};
// Words a heading or introduction may say only of the classes they are true for.
const CLAIMS: [RegExp, Declared[]][] = [
  [/not assessed/i, ["optional-scope"]],
  [/not reached/i, ["core-not-run"]],
  [/not applicable|ruled out|does not hold/i, ["not-applicable"]],
  [/did not run|Partial/i, ["core-not-run"]],
  [/step that ran|steps that ran/i, ["method-limit"]],
];

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-19", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const base = (): Finding => resolveBundleScan(tmpdir(), join(tmpdir(), "harvey-no-such-build-output")).disclosure!;
const row = (id: string, module: string, coverageClass: CoverageClass | undefined, extra: Partial<Finding> = {}): Finding => {
  const f: Finding = { ...base(), id, taxonomy: `${module} — presentation fixture ${id}`, title: `Title of ${id}`, evidence: `What ${id} examined and why.`, impact: `What ${id} means for a reader.`, ...extra };
  if (coverageClass === undefined) delete f.coverageClass;
  else f.coverageClass = coverageClass;
  return f;
};
// One row of each class and one that declares none, with two method notes on different modules, so rows of one class from
// several modules share the run.
const ROWS: [Finding, Declared][] = [
  [row("M5-METHOD-00", "M5", "method-limit", { cwe: ["CWE-20: Improper Input Validation"] }), "method-limit"],
  [row("M6-METHOD-00", "M6", "method-limit"), "method-limit"],
  [row("M7-LEFT-00", "M7", "optional-scope"), "optional-scope"],
  [row("M1-CORE-00", "M1", "core-not-run"), "core-not-run"],
  [row("M3-ABSENT-00", "M3", "not-applicable"), "not-applicable"],
  [row("M4-UNDECLARED-00", "M4", undefined), "undeclared"],
];
const documentOf = (rows: Finding[]): FindingsDocument => assembleEngagementDocument(AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` })), env, rows, meta);

/** The heading and introduction of the section a row is listed in: the last group heading before the row. */
function sectionOf(html: string, id: string): { group: string; heading: string; intro: string } {
  const at = html.indexOf(`data-finding-id="${id}"`);
  expect(at, id).toBeGreaterThan(0);
  const heads = [...html.slice(0, at).matchAll(/<h2(?: data-coverage-group="([^"]*)")?>([^<]*)<\/h2>\s*<div[^>]*>([^<]*)<\/div>/g)];
  const last = heads.at(-1)!;
  return { group: last[1] ?? "", heading: last[2]!, intro: last[3]! };
}
const coverageTable = (html: string): string => /<h2>Module coverage<\/h2>[\s\S]*?<\/table>/.exec(html)![0];
const tableRow = (html: string, module: string): string => coverageTable(html).split("<tr>").find((r) => r.startsWith(`<td class="b">${module}</td>`))!;

describe("each coverage class lands under wording that is true for it (GitLab #3157)", () => {
  for (const [name, order] of [["in one order", ROWS], ["in the reverse order", [...ROWS].reverse()]] as const) {
    describe(`the client report, rows ${name}`, () => {
      const doc = documentOf(order.map(([f]) => f));
      const html = buildHtml(doc);

      it("lists each row once, under its class's heading and introduction, and no introduction claims what is false for its rows", () => {
        for (const [f, declared] of order) {
          const section = sectionOf(html, f.id);
          expect(section.heading, f.id).toBe(EXPECTED[declared].heading);
          expect(section.group, f.id).toBe(coveragePresentation(f.coverageClass).group);
          for (const [claim, trueOf] of CLAIMS) if (!trueOf.includes(declared)) expect(`${section.heading} ${section.intro}`, `${f.id}: ${claim}`).not.toMatch(claim);
          expect(html.split(`data-finding-id="${f.id}"`).length - 1, f.id).toBe(1);
        }
        expect(sectionOf(html, "M5-METHOD-00").intro).toContain("a step that ran on this engagement");
      });

      it("delivers every row's own reason and impact to the rendered document, and its weakness class under its own class's label", () => {
        for (const [f] of order) {
          expect(html).toContain(f.evidence);
          expect(html).toContain(f.impact);
        }
        expect(html).toContain("Weakness class, named for reference only — the step ran; this row states a limit of its method, not a finding: CWE-20: Improper Input Validation");
        expect(html).not.toContain("NOT assessed on this target: CWE-20");
        expect(renderFidelityBreaches(doc, html)).toEqual([]);
      });

      it("labels a row beside its module by class, and only a core step that did not run makes a module Partial", () => {
        expect(tableRow(html, "M1")).toContain("<b>Core step not run:</b> M1-CORE-00:");
        expect(tableRow(html, "M7")).toContain("<b>Not assessed in this run:</b> M7-LEFT-00:");
        expect(tableRow(html, "M3")).toContain("<b>Not applicable to this app:</b> M3-ABSENT-00:");
        for (const module of ["M4", "M5", "M6"]) expect(tableRow(html, module)).not.toMatch(/Coverage notice|Not assessed|Not applicable|not run/);
        expect(doc.coverage!.filter((r) => r.status !== "ran").map((r) => r.module)).toEqual(["M1"]);
        expect(completenessBanner(doc.coverage as CoverageRow[])).toContain("M1 (partial)");
      });

      it("counts every coverage and scope row once, in a total that does not say not assessed", () => {
        const scope = doc.findings.filter((f) => f.confidence === "N/A");
        expect(scope.map((f) => f.id)).toEqual(expect.arrayContaining(ROWS.map(([f]) => f.id)));
        expect(html).toContain(`<span data-disposition="not-applicable" data-count="${scope.length}">Coverage and scope statements: ${scope.length}</span>`);
        expect(html).not.toContain("Not applicable / not assessed");
        const listed = [...html.matchAll(/<div class="na" id="[^"]*" data-finding-id="([^"]*)"/g)].map((m) => m[1]);
        expect(listed.sort()).toEqual(scope.map((f) => f.id).sort());
      });

      it("says in SARIF what each class means, and names a method note's weakness class as a method limit", () => {
        const sarif = toSarif(doc.findings, { coverage: doc.coverage as CoverageRow[] }) as { runs: { results: { ruleId: string; message: { text: string }; properties: Record<string, unknown> }[]; tool: { driver: { rules: { id: string; shortDescription: { text: string }; properties: { tags: string[] } }[] } } }[] };
        const result = (id: string) => sarif.runs[0]!.results.find((r) => r.properties.harveyId === id)!;
        const sentences: Record<Declared, string> = {
          "method-limit": "Method note: the step ran;", "optional-scope": "Not assessed in this run:", "core-not-run": "Core step not run:", "not-applicable": "Not applicable to this app:", undeclared: "",
        };
        for (const [f, declared] of order) {
          for (const [other, sentence] of Object.entries(sentences)) if (sentence) expect(result(f.id).message.text.includes(sentence), `${f.id} ${other}`).toBe(other === declared);
        }
        const method = result("M5-METHOD-00");
        expect(method.ruleId).toMatch(/ \[method limit\]$/);
        expect(method.properties.harveyCweStatus).toBe("method-limit");
        const rule = sarif.runs[0]!.tool.driver.rules.find((r) => r.id === method.ruleId)!;
        expect(rule.shortDescription.text).toBe("Method limit: Title of M5-METHOD-00");
        expect(rule.properties.tags).toEqual(expect.arrayContaining(["harvey/method-limit", "Method limit — CWE-20: Improper Input Validation"]));
        expect(rule.properties.tags.some((tag) => /not-assessed|Not assessed/.test(tag))).toBe(false);
      });

      it("names in the investor summary the headings the full report lists the rows under, and counts them as coverage and scope statements", () => {
        const summary = buildInvestorSummaryHtml(doc);
        const headings = [EXPECTED["core-not-run"], EXPECTED["optional-scope"], EXPECTED["not-applicable"], EXPECTED.undeclared, EXPECTED["method-limit"]].map((e) => `"${e.heading}"`).join(", ");
        expect(summary).toContain(`coverage and scope statements, each with its reason, under ${headings}:`);
        expect(summary).toContain("Coverage and scope statements");
        expect(summary).not.toMatch(/Not applicable \/ not assessed|narrower scope statements/);
      });
    });
  }
});

describe("the public sample pipeline words each class the same way (GitLab #3157)", () => {
  const ROOT = new URL("..", import.meta.url);
  const json = <T>(path: string) => JSON.parse(readFileSync(new URL(path, ROOT), "utf8")) as T;
  const manifest = json<SampleManifest>(SAMPLE_FILES.manifest);
  const committed = json<SampleCapture>(SAMPLE_FILES.capture);
  // Two method notes on different modules, one row of each other class, and every other notice of the run left undeclared.
  const CLASSES: [string, CoverageClass][] = [["M4-97", "method-limit"], ["M5-SCOPE-00", "method-limit"], ["M7-SCOPE-00", "optional-scope"], ["SEC-BUNDLE-00", "core-not-run"], ["M3-SCOPE-00", "not-applicable"]];
  const UNDECLARED = "M9-11";

  it("lists a method note as a method note beside its module in the document, on the page and in the rendered report, and each other class under its own label", async () => {
    const capture: SampleCapture = JSON.parse(JSON.stringify(committed));
    for (const [id, coverageClass] of CLASSES) capture.notices.find((n) => n.id === id)!.coverageClass = coverageClass;
    expect(capture.notices.find((n) => n.id === UNDECLARED)!.coverageClass).toBeUndefined();
    const outputs = sampleOutputs(manifest, capture, sampleKeyEvidence(fileURLToPath(ROOT)).key);
    const doc = JSON.parse(outputs.findings) as FindingsDocument;
    const notes = (module: string) => doc.coverage!.filter((r) => r.module === module).flatMap((r) => r.notes ?? []);
    for (const [id, module] of [["M4-97", "M4"], ["M5-SCOPE-00", "M5"]] as const) {
      const line = notes(module).find((n) => n.includes(`${id}:`))!;
      expect(line, id).toMatch(new RegExp(`^Method note: ${id}: `));
      expect(sampleNoteText(line)).toBe(line);
      expect(outputs.webModule).toContain(JSON.stringify(line).slice(1, -1));
    }
    expect(notes("M9").find((n) => n.includes(`${UNDECLARED}:`))).toMatch(new RegExp(`^Coverage notice ${UNDECLARED}: `));
    const before = (JSON.parse(readFileSync(new URL(SAMPLE_FILES.findings, ROOT), "utf8")) as FindingsDocument).coverage!.filter((r) => r.status !== "ran").map((r) => r.module);
    expect(doc.coverage!.filter((r) => r.status !== "ran").map((r) => r.module).sort()).toEqual([...new Set([...before, "M1"])].sort());

    const admitted = await admitStoredReport(JSON.parse(outputs.findings));
    expect(admitted.ok, admitted.errors.join("; ")).toBe(true);
    const html = buildHtml(admitted.data!, {}, { publicSample: true });
    expect(tableRow(html, "M4")).toContain('<span class="cov-note">Method note: M4-97: ');
    expect(tableRow(html, "M5")).toContain('<span class="cov-note">Method note: M5-SCOPE-00: ');
    expect(tableRow(html, "M7")).toContain("<b>Not assessed in this run:</b> M7-SCOPE-00:");
    expect(tableRow(html, "M1")).toContain("<b>Core step not run:</b> SEC-BUNDLE-00:");
    expect(tableRow(html, "M3")).toContain("<b>Not applicable to this app:</b> M3-SCOPE-00:");
    expect(tableRow(html, "M9")).toContain(`<span class="cov-note">Coverage notice ${UNDECLARED}: `);
    for (const [id, coverageClass] of CLASSES) {
      const label = EXPECTED[coverageClass].label;
      expect(html, id).toContain(`${label}${coverageClass === "method-limit" ? ":" : ":</b>"} ${id}: `);
      for (const other of Object.values(EXPECTED).map((e) => e.label).filter((l) => l !== label)) expect(html, `${id} under ${other}`).not.toMatch(new RegExp(`${other}:?(?:</b>)? ${id}:`));
    }
    expect(html).not.toContain("<b>Method note:</b> Method note:");
  });
});

// Every place that shows a row asks the shared derivation; none maps a class itself. The consumers are found, not listed: every
// module of the report template and the site's pages, and every source module that imports the report template, the
// derivation or the sample's note labels. In them no expression compares a row's class with a class name, and no string
// carries a heading or label the derivation owns. The owners are the derivation itself, src/coverage-notices.ts, which turns a
// class into its effect on the module row, and src/findings.ts, whose validator holds a delivered row to that effect.
const OWNERS = new Set(["src/coverage-presentation.mjs", "src/coverage-notices.ts", "src/findings.ts"]);
const NEEDLES = COVERAGE_PRESENTATIONS.flatMap((p) => [p.label, p.heading, p.heading.replace(/&/g, "&amp;"), p.intro, p.cweLabel]);

/** What in one source text places or words a row by its class outside the derivation. */
function presentationBypasses(text: string, name: string): string[] {
  const kind = name.endsWith(".tsx") ? ts.ScriptKind.TSX : name.endsWith(".mjs") ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, kind);
  const found: string[] = [];
  const isClassName = (node: ts.Node): boolean => (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && (COVERAGE_CLASSES as readonly string[]).includes(node.text);
  const readsClass = (node: ts.Node): boolean => {
    const inner = ts.isNonNullExpression(node) || ts.isParenthesizedExpression(node) ? node.expression : node;
    return ((ts.isPropertyAccessExpression(inner) || ts.isPropertyAccessChain(inner)) && ["class", "coverageClass"].includes(inner.name.text)) || (ts.isIdentifier(inner) && inner.text === "coverageClass");
  };
  const at = (node: ts.Node) => `${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind)
      && ((readsClass(node.left) && isClassName(node.right)) || (readsClass(node.right) && isClassName(node.left)))) found.push(`${at(node)} compares a row's class with a class name`);
    if (ts.isSwitchStatement(node) && readsClass(node.expression)) found.push(`${at(node)} switches on a row's class`);
    const words = ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node) || ts.isTemplateHead(node) || ts.isTemplateMiddle(node) || ts.isTemplateTail(node) || ts.isJsxText(node) ? node.text : undefined;
    if (words !== undefined) for (const needle of NEEDLES) if (words.includes(needle)) found.push(`${at(node)} writes "${needle}"`);
    ts.forEachChild(node, visit);
  };
  visit(file);
  return [...new Set(found)];
}

describe("every place that shows a coverage row asks the shared derivation (GitLab #3157)", () => {
  it("finds a class compared with a class name, a switch on a class, and a written label or heading, and nothing in a file that asks the derivation", () => {
    expect(presentationBypasses('const label = n.class === "optional-scope" ? "x" : "y";', "a.mjs")).toHaveLength(1);
    expect(presentationBypasses('if ("method-limit" !== finding.coverageClass) {}', "a.ts")).toHaveLength(1);
    expect(presentationBypasses("if (notice!.coverageClass == 'core-not-run') {}", "a.ts")).toHaveLength(1);
    expect(presentationBypasses("switch (row.coverageClass) { default: }", "a.ts")).toHaveLength(1);
    expect(presentationBypasses("const h = `<h2>Method notes (steps that ran)</h2>`;", "a.mjs")).not.toEqual([]);
    expect(presentationBypasses("const h = `<b>${x}</b> Coverage notice ${id}`;", "a.mjs")).not.toEqual([]);
    expect(presentationBypasses("export const P = () => <h2>Checked &amp; ruled out (not applicable)</h2>;", "a.tsx")).not.toEqual([]);
    expect(presentationBypasses('const label = coveragePresentation(n.class).label; const g = coveragePresentation(c).group === "optional-scope"; const d = f.disposition === "not-applicable";', "a.ts")).toEqual([]);
    expect(presentationBypasses("// a comment that says Method note is not code\nconst x = 1;", "a.ts")).toEqual([]);
  });

  it("finds no consumer of the report pipeline that places or words a row by its class itself", () => {
    const ROOT = fileURLToPath(new URL("..", import.meta.url));
    const files = ([["report-template", /\.mjs$/], ["site/app", /\.tsx?$/], ["src", /\.(ts|mjs)$/]] as const).flatMap(([root, extension]) => readRecursiveSafe(`${ROOT}${root}`)
      .filter((path) => extension.test(path) && !/(\.test\.|__fixtures__|\.d\.m?ts$|node_modules|sample-data\.ts$)/.test(path)).map((path) => `${root}/${path}`));
    const consumers = files.filter((path) => {
      if (!path.startsWith("src/")) return true;
      const text = readFileSync(`${ROOT}${path}`, "utf8");
      return /from "\.\.\/(?:\.\.\/)*report-template\/|coverage-presentation\.mjs"|sample-note-labels\.mjs"/.test(text);
    });
    // The discovery reaches the places the issue names, so an empty result is not an empty search.
    expect(consumers).toEqual(expect.arrayContaining(["report-template/render.mjs", "report-template/sections.mjs", "src/sample-report.ts", "src/sarif.ts", "src/investor-summary.ts", "src/render-fidelity.ts", "src/sample-note-labels.mjs", "site/app/sample-report/SampleReportClient.tsx"]));
    const bypasses = consumers.filter((path) => !OWNERS.has(path)).flatMap((path) => presentationBypasses(readFileSync(`${ROOT}${path}`, "utf8"), path));
    expect(bypasses).toEqual([]);
  });
});

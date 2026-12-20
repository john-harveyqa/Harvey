import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { admitStoredReport, buildHtml, completenessBanner } from "../report-template/render.mjs";
import { findingIdAttribute } from "../report-template/navigation.mjs";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { COVERAGE_PRESENTATIONS, coveragePresentation } from "./coverage-presentation.mjs";
import { COVERAGE_CLASSES, type CoverageClass, type CoverageRow, type Finding, type FindingsDocument, type ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { buildInvestorSummaryHtml, summaryFigures } from "./investor-summary.js";
import { renderFidelityBreaches, sarifNotAssessedCweBreaches } from "./render-fidelity.js";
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
// derivation or the sample's note labels. In them no expression, whatever holds it (a property, a variable, a call), is compared
// with a class name; no CWE status is compared with a literal (review 179-R1-1: the SARIF half of the fidelity check compared
// `harveyCweStatus` with "not-assessed" and so missed the method-limit class); and no string carries a heading, label, SARIF
// tag or rule suffix the derivation owns. "not-applicable" is also a population name, so a comparison of a `disposition` or a
// `status` with it, or of a population read through a call such as `populationOf(row)`, is not a class comparison. The owners are the derivation itself, src/coverage-notices.ts, which turns a
// class into its effect on the module row, and src/findings.ts, whose validator holds a delivered row to that effect.
const OWNERS = new Set(["src/coverage-presentation.mjs", "src/coverage-notices.ts", "src/findings.ts"]);
const NEEDLES = COVERAGE_PRESENTATIONS.flatMap((p) => [p.label, p.heading, p.heading.replace(/&/g, "&amp;"), p.intro, p.cweLabel, p.sarif.tag, p.sarif.cweTag, p.sarif.ruleSuffix]);

/** What in one source text places or words a row by its class outside the derivation. */
function presentationBypasses(text: string, name: string): string[] {
  const kind = name.endsWith(".tsx") ? ts.ScriptKind.TSX : name.endsWith(".mjs") ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, kind);
  const found: string[] = [];
  const isClassName = (node: ts.Node): boolean => (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && (COVERAGE_CLASSES as readonly string[]).includes(node.text);
  const unwrap = (node: ts.Node): ts.Node => (ts.isNonNullExpression(node) || ts.isParenthesizedExpression(node) ? unwrap(node.expression) : node);
  const nameOf = (node: ts.Node): string | undefined => {
    const inner = unwrap(node);
    return ts.isPropertyAccessExpression(inner) ? inner.name.text : ts.isIdentifier(inner) ? inner.text : ts.isCallExpression(inner) ? nameOf(inner.expression) : ts.isElementAccessExpression(inner) && ts.isStringLiteral(inner.argumentExpression) ? inner.argumentExpression.text : undefined;
  };
  const readsClass = (node: ts.Node): boolean => ["class", "coverageClass"].includes(nameOf(node) ?? "");
  // A class name compared with anything; "not-applicable" only when what it is compared with is not a population or a status.
  const comparedWithClass = (literal: ts.Node, other: ts.Node): boolean => isClassName(literal) && ((literal as ts.StringLiteral).text !== "not-applicable" || !/disposition|status|population/i.test(nameOf(other) ?? ""));
  const isLiteral = (node: ts.Node): boolean => ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
  const readsCweStatus = (node: ts.Node): boolean => /CweStatus$/.test(nameOf(node) ?? "");
  const at = (node: ts.Node) => `${name}:${file.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind)
      && (comparedWithClass(node.right, node.left) || comparedWithClass(node.left, node.right))) found.push(`${at(node)} compares a row's class with a class name`);
    if (ts.isBinaryExpression(node) && [ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken].includes(node.operatorToken.kind)
      && ((readsCweStatus(node.left) && isLiteral(node.right)) || (readsCweStatus(node.right) && isLiteral(node.left)))) found.push(`${at(node)} compares a CWE status with a literal`);
    if (ts.isCaseClause(node) && isClassName(node.expression)) found.push(`${at(node)} has a case for a class name`);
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
    // The shape of 179-R1-1, and a class held in a variable or reached through a call.
    expect(presentationBypasses('const bad = result?.properties?.harveyCweStatus !== "not-assessed";', "a.ts")).toHaveLength(1);
    expect(presentationBypasses('const cls = row.coverageClass; if (cls === "method-limit") {}', "a.ts")).toHaveLength(1);
    expect(presentationBypasses('if (classOf(row) !== "core-not-run") {}', "a.ts")).toHaveLength(1);
    expect(presentationBypasses('const tags = ["harvey/method-limit"];', "a.ts")).not.toEqual([]);
    expect(presentationBypasses('switch (k) { case "optional-scope": break; }', "a.ts")).not.toEqual([]);
    expect(presentationBypasses('const label = coveragePresentation(n.class).label; const same = coveragePresentation(c) === coveragePresentation("optional-scope"); const d = f.assessment.disposition === "not-applicable"; const s = row.status === "not-applicable"; const p = populationOf(f) === "not-applicable"; const e = expected.status !== result.harveyStatus;', "a.ts")).toEqual([]);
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

// Review 179-R1-1: the SARIF half of the render-fidelity check reads each row's expected CWE status, tag and rule suffix from
// the same derivation as the writer, so a correct document passes and a wrong label is still a breach. Called the way
// src/cli/validate-render-fidelity.ts calls it: the rendered report and toSarif of the same document.
describe("the render-fidelity check agrees with the SARIF writer for a row of every class that names a CWE (GitLab #3157)", () => {
  const cwe = { cwe: ["CWE-20: Improper Input Validation"], owasp: ["A03:2021 - Injection"] };
  const rows = [
    row("M5-METHOD-00", "M5", "method-limit", cwe), row("M7-LEFT-00", "M7", "optional-scope", cwe), row("M1-CORE-00", "M1", "core-not-run", cwe),
    row("M3-ABSENT-00", "M3", "not-applicable", cwe), row("M4-UNDECLARED-00", "M4", undefined, cwe),
  ];
  type Sarif = { runs: { results: { ruleId: string; properties: Record<string, unknown> }[]; tool: { driver: { rules: { id: string; properties: { tags: string[]; harveyCweStatus?: string } }[] } } }[] };
  const cliPath = (doc: FindingsDocument): { html: string; sarif: Sarif } => ({ html: buildHtml(doc), sarif: toSarif(doc.findings, { coverage: doc.coverage as CoverageRow[] }, { conservation: doc.conservation }) as Sarif });

  it("finds no breach in either half, in two orders", () => {
    for (const order of [rows, [...rows].reverse()]) {
      const doc = documentOf(order);
      const { html, sarif } = cliPath(doc);
      expect([...renderFidelityBreaches(doc, html), ...sarifNotAssessedCweBreaches(doc, sarif)]).toEqual([]);
      const method = sarif.runs[0]!.results.find((r) => r.properties.harveyId === "M5-METHOD-00")!;
      expect(method.properties.harveyCweStatus).toBe("method-limit");
      expect(sarif.runs[0]!.results.find((r) => r.properties.harveyId === "M1-CORE-00")!.properties.harveyCweStatus).toBe("not-assessed");
    }
  });

  it("still reports a wrong tag, a wrong status and a wrong rule suffix for the row's class as a breach", () => {
    const doc = documentOf(rows);
    const mutate = (change: (sarif: Sarif) => void): string[] => {
      const { sarif } = cliPath(doc);
      change(sarif);
      return sarifNotAssessedCweBreaches(doc, sarif).map((b) => `${b.id}: ${b.detail}`);
    };
    const ruleOf = (sarif: Sarif, id: string) => sarif.runs[0]!.tool.driver.rules.find((r) => r.id === sarif.runs[0]!.results.find((x) => x.properties.harveyId === id)!.ruleId)!;
    expect(mutate((sarif) => { const r = ruleOf(sarif, "M5-METHOD-00"); r.properties.tags = r.properties.tags.map((t) => (t === "harvey/method-limit" ? "harvey/not-assessed" : t)); })).toEqual([expect.stringMatching(/^M5-METHOD-00: .*rule lacks the harvey\/method-limit tag/)]);
    expect(mutate((sarif) => { sarif.runs[0]!.results.find((r) => r.properties.harveyId === "M1-CORE-00")!.properties.harveyCweStatus = "method-limit"; })).toEqual([expect.stringMatching(/^M1-CORE-00: .*result lacks harveyCweStatus=not-assessed/)]);
    expect(mutate((sarif) => { const r = sarif.runs[0]!.results.find((x) => x.properties.harveyId === "M5-METHOD-00")!; r.ruleId = r.ruleId.replace(" [method limit]", " [not assessed]"); })).toEqual([expect.stringMatching(/^M5-METHOD-00: .*rule id lacks the "\[method limit\]" suffix/)]);
  });
});

// Acceptance of PR 179, criterion 1: a producer may count a row that declares a class in another population (the Semgrep
// applicability rows are `inventory`), and the class must still decide where the row is listed. The populations producers
// put class rows in are discovered, from the committed dry-run report and from every producer literal that sets both a class
// and an assessment, not listed by hand.
describe("a declared class decides the section whatever population the row is counted in (GitLab #3157)", () => {
  const ROOT = fileURLToPath(new URL("..", import.meta.url));
  const discovered = (): string[] => {
    const report = JSON.parse(readFileSync(`${ROOT}dry-run/findings-report.json`, "utf8")) as FindingsDocument;
    const fromReport = report.findings.filter((f) => f.coverageClass !== undefined && f.assessment !== undefined).map((f) => f.assessment!.disposition);
    const fromSource = readRecursiveSafe(`${ROOT}src`).filter((path) => /\.ts$/.test(path) && !/\.test\.|__fixtures__|\.d\.ts$/.test(path)).flatMap((path) => {
      const text = readFileSync(`${ROOT}src/${path}`, "utf8");
      if (!text.includes("coverageClass") || !text.includes("disposition")) return [];
      const found: string[] = [];
      const visit = (node: ts.Node): void => {
        if (ts.isObjectLiteralExpression(node) && node.properties.some((p) => p.name?.getText() === "coverageClass")) {
          const assessment = node.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === "assessment");
          if (assessment && ts.isObjectLiteralExpression(assessment.initializer)) {
            const disposition = assessment.initializer.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === "disposition");
            if (disposition && ts.isStringLiteral(disposition.initializer)) found.push(disposition.initializer.text);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true));
      return found;
    });
    return [...new Set([...fromReport, ...fromSource])].sort();
  };
  const assessed = (disposition: string) => ({ assessment: { disposition, evidenceKind: "scope", reviewStatus: "unreviewed", sourceScope: "current", reason: `Counted as ${disposition} by its producer.` } as Finding["assessment"] });

  it("lists a row of each class under its class's heading for every population producers put one in, never as a card under that population", () => {
    const populations = discovered();
    // The Semgrep applicability rows are the reason this test exists; the discovery must reach them.
    expect(populations).toEqual(expect.arrayContaining(["inventory", "not-applicable"]));
    const classes: CoverageClass[] = [...COVERAGE_CLASSES];
    const built: [Finding, Declared][] = [...classes.flatMap((coverageClass) => [undefined, ...populations].map((disposition, n): [Finding, Declared] => [row(`M5-${coverageClass.toUpperCase()}-${n}`, "M5", coverageClass, disposition === undefined ? {} : assessed(disposition)), coverageClass])), [row("M4-UNDECLARED-0", "M4", undefined), "undeclared"]];
    for (const order of [built, [...built].reverse()]) {
      const doc = documentOf(order.map(([f]) => f));
      const html = buildHtml(doc);
      for (const [f, declared] of order) {
        expect(sectionOf(html, f.id).heading, `${f.id} ${f.assessment?.disposition ?? "(derived)"}`).toBe(EXPECTED[declared].heading);
        expect(html.split(`data-finding-id="${f.id}"`).length - 1, f.id).toBe(1);
      }
      expect(html).not.toMatch(/<section data-population="inventory">/);
      const moved = order.filter(([f]) => f.assessment !== undefined && f.assessment.disposition !== "not-applicable").length;
      expect(html).toContain(`${moved} of these rows are counted in another population and declare a coverage class, so each is listed under its class's heading after the findings.`);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
    }
  });

  it("keeps a row that declares no class in its own population's section", () => {
    const inventory = row("M10-INVENTORY-00", "M10", undefined, { confidence: "Likely", ...assessed("inventory") });
    const html = buildHtml(documentOf([inventory]));
    expect(html).toMatch(/<section data-population="inventory"><h2>Data inventory \(1\)<\/h2>[\s\S]*data-finding-id="M10-INVENTORY-00"/);
  });
});

// Review 179-R1-2: an introduction says what its rows' class establishes and nothing about a module's status, which only the
// coverage table states. Rows sit on modules that read Not assessed and Partial for reasons of their own, and the report is
// also rendered with no coverage ledger at all.
describe("no section introduction states a module status the coverage table can contradict (GitLab #3157)", () => {
  it("lists rows on modules that did not run or read Partial for another reason under introductions that claim no status", () => {
    const recorded = AUDIT_MODULES.map((module) => (module === "M10" || module === "M9" ? { module, status: "requires-live-run" as const, reason: `${module} did not run: its classifier failed` } : module === "M5" ? { module, status: "partial" as const, detail: "ran M5", reason: "a directory was left out of the M5 read" } : { module, status: "ran" as const, detail: `ran ${module}` }));
    const findings = [row("M10-ALIAS-00", "M10", "optional-scope"), row("M9-CORE-00", "M9", "core-not-run"), row("M5-METHOD-00", "M5", "method-limit"), row("M3-ABSENT-00", "M3", "not-applicable"), row("M4-UNDECLARED-00", "M4", undefined)];
    const doc = assembleEngagementDocument(recorded, env, findings, meta);
    expect(doc.coverage!.filter((r) => r.status !== "ran").map((r) => `${r.module}:${r.status}`).sort()).toEqual(["M10:requires-live-run", "M5:partial", "M9:requires-live-run"]);
    for (const html of [buildHtml(doc), buildHtml({ ...doc, coverage: undefined })]) {
      const badges = [...new Set([...html.matchAll(/<span class="cov-badge"[^>]*>([^<]*)<\/span>/g)].map((m) => m[1]!))];
      for (const f of findings) {
        const { intro } = sectionOf(html, f.id);
        for (const badge of badges) expect(intro, `${f.id} vs ${badge}`).not.toContain(badge);
        expect(intro, f.id).not.toMatch(/\bPartial\b|Module coverage|ran on the rest|\breads\b/);
      }
    }
  });
});

// Review 179-R2-1: a row that asserts a finding stays among the findings whatever class it declares. M3-AIAUTHOR-00 and
// M3-AVAILABILITY-00 are rated Confirmed and declare a class; were the class to move them, the full report would count one
// finding fewer than the investor summary and drop the row from the action plan. Each class is tried on a row counted as a
// current health finding (derived) and on one a review confirmed (explicit), beside a row that declares nothing.
describe("a row that asserts a finding stays a finding, whatever class it declares (GitLab #3157)", () => {
  const reviewed = { assessment: { disposition: "confirmed", evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: "current", reason: "Reviewed.", review: { reviewer: "r", evidence: ["e"] } } as Finding["assessment"] };
  const asserting = (id: string, module: string, coverageClass: CoverageClass | undefined, extra: Partial<Finding> = {}): Finding =>
    row(id, module, coverageClass, { confidence: "Confirmed", severity: "High", category: "Maintainability", ...extra });
  const cases: [string, Finding[]][] = [
    ...[...COVERAGE_CLASSES].map((coverageClass): [string, Finding[]] => [`${coverageClass}, current health finding`, [asserting("M5-PLAIN-00", "M5", undefined), asserting("M3-CLASSED-00", "M3", coverageClass)]]),
    ...[...COVERAGE_CLASSES].map((coverageClass): [string, Finding[]] => [`${coverageClass}, confirmed by review`, [asserting("M5-PLAIN-00", "M5", undefined), asserting("M3-CLASSED-00", "M3", coverageClass, reviewed)]]),
  ];

  it.each(cases)("%s: the report's findings, its actionable total and action plan, and the investor summary's findings to act on agree", (_name, rows) => {
    for (const order of [rows, [...rows].reverse()]) {
      const doc = documentOf(order);
      const html = buildHtml(doc);
      const mine = doc.findings.filter((f) => f.id === "M5-PLAIN-00" || f.id === "M3-CLASSED-00");
      expect(mine.map((f) => f.assessment!.disposition).every((d) => d === "confirmed" || d === "actionable")).toBe(true);
      // As on main: both rows are findings to act on, in the chart, the action plan and the investor summary alike.
      expect(html).toContain('data-chart-total="2"');
      const plan = [...(/<table class="action">[\s\S]*?<\/table>/.exec(html)?.[0] ?? "").matchAll(/data-finding-link="([^"]+)"/g)].map((m) => m[1]);
      expect(plan.sort()).toEqual(["M3-CLASSED-00", "M5-PLAIN-00"].map(findingIdAttribute).sort());
      const figures = new Map(summaryFigures(doc).figures.map((f) => [f.key, f]));
      expect(figures.get("actionable")!.ids.sort()).toEqual(["M3-CLASSED-00", "M5-PLAIN-00"]);
      expect(buildInvestorSummaryHtml(doc)).toContain('<div class="n"><span data-figure="actionable">2</span></div>findings to act on');
      // The row stays a finding card, never under a coverage heading, and shows its class's label there.
      const card = /<article class="finding" id="[^"]*" data-finding-id="M3-CLASSED-00"[\s\S]*?<\/article>/.exec(html)?.[0] ?? "";
      expect(card, "M3-CLASSED-00 card").not.toBe("");
      expect(card).toContain(`>${coveragePresentation(doc.findings.find((f) => f.id === "M3-CLASSED-00")!.coverageClass).label}</span>`);
      expect(html).not.toMatch(/<div class="na" id="[^"]*" data-finding-id="M3-CLASSED-00"/);
      expect(renderFidelityBreaches(doc, html)).toEqual([]);
    }
  });
});

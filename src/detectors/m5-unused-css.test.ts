import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import type { Finding, ReportMeta } from "../findings.js";
import { readEntriesSafe } from "../fs-walk.js";
import { m5UnusedCssEntries } from "../scan/calibration/m5-unused-css.entries.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { MECHANICAL_DETECTORS, runRegisteredMechanicalDetectors } from "../scan/mechanical-detector-registry.js";
import type { SourceInput } from "./common.js";
import { STYLESHEET_FILE } from "./load-sources.js";
import {
  detectM5UnusedCssFindings,
  M5_UNUSED_CSS_METADATA,
  M5_UNUSED_CSS_NOT_ASSESSED_ID,
  M5_UNUSED_CSS_SCOPE_ID,
  M5_UNUSED_CSS_TAXONOMY,
  M7_UNUSED_CSS_RUNTIME_TAXONOMY,
  m5UnusedCssNotAssessed,
  m5UnusedCssStylesheets,
} from "./m5-unused-css.js";

const CALIBRATION = fileURLToPath(new URL("../../targets/calibration/src/", import.meta.url));
const FIXTURE_ROOT = join(CALIBRATION, "m5-unused-css");

function loadFixtures(): SourceInput[] {
  const files: SourceInput[] = [];
  const walk = (dir: string): void => {
    for (const { path, isDirectory } of readEntriesSafe(dir).entries) {
      if (isDirectory) walk(path);
      else files.push({ path: relative(CALIBRATION, path).split(sep).join("/"), text: readFileSync(path, "utf8") });
    }
  };
  walk(FIXTURE_ROOT);
  return files.sort((a, b) => a.path.localeCompare(b.path));
}

const fixtures = loadFixtures();
const stylesheets = fixtures.filter((file) => STYLESHEET_FILE.test(file.path));
const css = (path: string, text: string): SourceInput => ({ path, text });
const tsx = (path: string, text: string): SourceInput => ({ path, text });
const defects = (findings: readonly Finding[]): Finding[] => findings.filter((finding) => finding.taxonomy === M5_UNUSED_CSS_TAXONOMY);

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function materialize(files: readonly SourceInput[]): string {
  const root = mkdtempSync(join(tmpdir(), "harvey-m5-unused-css-"));
  roots.push(root);
  writeFileSync(join(root, "package.json"), JSON.stringify({ name: "unused-css-fixture", dependencies: { react: "18.3.1" } }));
  for (const file of files) {
    mkdirSync(dirname(join(root, file.path)), { recursive: true });
    writeFileSync(join(root, file.path), file.text);
  }
  return root;
}

const META: ReportMeta = {
  client: "unused-css control", subtitle: "delivery control", date: "2026-10-16", commit: "test", auditor: "Harvey",
  confidential: true, overallHealth: 100, tenantIsolation: "not relevant", authModel: "not relevant",
  headline: "delivery control", scope: "fixture", methodology: "mechanical registry", outOfScope: "none",
};

describe("M5 unused-CSS classifier (#1184)", () => {
  it("reports the dead class, dead id and dead CSS Module class at review tier with the searched population in evidence", () => {
    const findings = detectM5UnusedCssFindings({ stylesheets, references: fixtures, framework: "next" });
    const rows = defects(findings);
    expect(rows.map((finding) => finding.location)).toEqual([
      "m5-unused-css/styles/app.css:6",
      "m5-unused-css/styles/app.css:10",
      "m5-unused-css/styles/dead.module.css:3",
    ]);
    expect(rows.map((finding) => finding.title)).toEqual([
      "Unused CSS selector: .dead-banner",
      "Unused CSS selector: #dead-anchor",
      "Unused CSS selector: .module-dead",
    ]);
    for (const finding of rows) {
      expect(finding).toMatchObject({ severity: "Low", confidence: "Review", precisionTier: "review", category: "Maintainability", status: "Open", mechanical: true });
      expect(finding.id).toMatch(/^M5CSS-\d{2}$/);
      expect(finding.evidence).toMatch(/appears as a whole identifier in the \d+ source file\(s\), \d+ markup\/SFC file\(s\) and the composes\/@extend values of \d+ stylesheet\(s\) searched/);
      expect(finding.impact).toContain(M7_UNUSED_CSS_RUNTIME_TAXONOMY);
    }
    expect(rows[0]!.evidence).toContain("Rule `.dead-banner` defines `.dead-banner`");
    expect(rows[0]!.evidence).toContain("camelCase form `deadBanner`");
    expect(rows[2]!.evidence).toContain("This is a CSS Module");
  });

  it("discloses every bounded population with exact counts in one scope row", () => {
    const findings = detectM5UnusedCssFindings({ stylesheets, references: fixtures, framework: "next" });
    const scope = findings.filter((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID);
    expect(scope).toHaveLength(1);
    expect(scope[0]).toMatchObject({ severity: "Info", confidence: "N/A", category: "Coverage" });
    const evidence = scope[0]!.evidence;
    expect(evidence).toContain("Admitted 5 plain CSS stylesheet(s)");
    expect(evidence).toContain("on a next target");
    expect(evidence).toContain("1 preprocessor stylesheet(s) (.scss/.sass/.less/.styl) not parsed [m5-unused-css/styles/theme.scss]");
    expect(evidence).toContain("1 vendor/build-path stylesheet(s) excluded [m5-unused-css/vendor/normalize.css]");
    expect(evidence).toContain("0 generated/minified stylesheet(s) excluded;");
    expect(evidence).toContain("0 stylesheet(s) failed to parse;");
    expect(evidence).toContain("1 escaped selector(s) that cannot be token-matched");
    expect(evidence).toContain("1 selector(s) suppressed because a recorded dynamic class fragment covers the name (1 of 1 recorded fragment(s) applied: btn-${…})");
    expect(evidence).toContain("Provenance: MEASURED");
    expect(evidence).toContain("Falsifier:");
    expect(findings).toHaveLength(4);
  });

  it("exercises every calibration row exactly: positives fire on their match key, negatives stay silent", () => {
    const findings = detectM5UnusedCssFindings({ stylesheets, references: fixtures });
    const rows = defects(findings);
    expect(m5UnusedCssEntries.filter((entry) => entry.kind === "positive").length).toBeGreaterThanOrEqual(3);
    for (const entry of m5UnusedCssEntries) {
      const atLocation = rows.filter((finding) => finding.location.startsWith(`${entry.location}:`));
      if (entry.kind === "positive") {
        const matched = atLocation.filter((finding) => entry.match!.some((key) => finding.evidence.includes(key)));
        expect(matched, entry.id).toHaveLength(1);
        expect(matched[0]!.severity, entry.id).toBe(entry.expectedSeverity);
        expect(matched[0]!.precisionTier, entry.id).toBe(entry.expectedTier);
      } else {
        expect(atLocation, entry.id).toEqual([]);
        expect(stylesheets.some((file) => file.path === entry.location), `${entry.id} fixture was read`).toBe(true);
      }
    }
  });

  it("treats both CSS Module reference forms and nested @media variants as references", () => {
    const findings = detectM5UnusedCssFindings({
      stylesheets: [css("src/panel.module.css", ".title-bar { x: 1 }\n.row-gap { x: 1 }\n.badge { x: 1 }\n@media print { .badge { x: 2 } }\n")],
      references: [tsx("src/panel.tsx", 'import styles from "./panel.module.css";\nexport const a = styles.titleBar;\nexport const b = styles["row-gap"];\nexport const c = <i className={styles.badge} />;\n')],
    });
    expect(findings).toEqual([]);
  });

  it("applies recorded dynamic prefixes and suffixes, ignores two-character fragments, and skips keyframes and attribute selectors", () => {
    const findings = detectM5UnusedCssFindings({
      stylesheets: [css("src/app.css", [
        ".is-active { x: 1 }",
        ".lg-wide { x: 1 }",
        ".x-dead { x: 1 }",
        "@keyframes spin { from { opacity: 0 } to { opacity: 1 } }",
        '[data-theme="dark"] .known:not(.other) { x: 1 }',
        "#root-dead { x: 1 }",
      ].join("\n"))],
      references: [tsx("src/app.tsx", [
        "const a = `is-${state}`;",
        'const b = size + "-wide";',
        "const c = `x-${n}`;",
        'const d = "known other";',
      ].join("\n"))],
    });
    const rows = defects(findings);
    expect(rows.map((finding) => finding.title)).toEqual(["Unused CSS selector: .x-dead", "Unused CSS selector: #root-dead"]);
    const scope = findings.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!;
    expect(scope.evidence).toContain("2 selector(s) suppressed because a recorded dynamic class fragment covers the name (2 of 2 recorded fragment(s) applied: is-${…}, ${…}-wide)");
  });

  it("reads composes and @extend values as references and counts a parse failure instead of throwing", () => {
    const findings = detectM5UnusedCssFindings({
      stylesheets: [
        css("src/base.module.css", ".base-pad { x: 1 }\n.ghost { x: 1 }\n"),
        css("src/broken.css", ".never-closed { color: red\n"),
      ],
      references: [
        css("src/card.module.css", ".card { composes: base-pad from \"./base.module.css\"; }\n"),
        tsx("src/card.tsx", 'import s from "./card.module.css"; export const c = s.card;\n'),
      ],
    });
    expect(defects(findings).map((finding) => finding.title)).toEqual(["Unused CSS selector: .ghost"]);
    const scope = findings.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!;
    expect(scope.evidence).toMatch(/1 stylesheet\(s\) failed to parse \[src\/broken\.css: [^\]]+\]/);
  });

  it("admits only plain authored CSS: preprocessor, vendor, build, minified and generated sheets are bounded", () => {
    const admitted = m5UnusedCssStylesheets([
      css("src/app.css", ".a { x: 1 }"),
      css("src/app.module.css", ".a { x: 1 }"),
      css("src/theme.scss", ".a { x: 1 }"),
      css("src/theme.less", ".a { x: 1 }"),
      css("vendor/normalize.css", ".a { x: 1 }"),
      css("dist/app.css", ".a { x: 1 }"),
      css("public/app.min.css", ".a { x: 1 }"),
      css("src/tokens.generated.css", ".a { x: 1 }"),
      css("src/build.a1b2c3d4e5.css", ".a { x: 1 }"),
      css("src/header.css", "/* @generated by tool */\n.a { x: 1 }"),
      css("src/minified.css", `.a{x:1}${".b{x:1}".repeat(400)}`),
    ]);
    expect(admitted.map((file) => file.path)).toEqual(["src/app.css", "src/app.module.css"]);
  });

  it("emits one typed NotAssessed row when stylesheets exist but none is admitted, and stays silent on a true-empty inventory", () => {
    const references = [tsx("src/app.tsx", "export const a = 1;\n")];
    const vendorOnly = [css("vendor/normalize.css", ".a { x: 1 }"), css("src/theme.scss", ".b { x: 1 }")];
    const receipt = m5UnusedCssNotAssessed(vendorOnly);
    expect(receipt).toMatchObject({
      reason: expect.stringContaining("No stylesheet admitted by the exact M5 unused-CSS selector was examined, although the stylesheet inventory contains 2 file(s): 1 preprocessor source(s) not parsed [src/theme.scss], 1 vendor/build-path sheet(s) [vendor/normalize.css]"),
      provenance: expect.stringContaining("m5UnusedCssStylesheets"),
      inventory: { broadUnits: 2, selectedUnits: 0, pathSetDigest: expect.any(String), scope: expect.stringContaining("stylesheet paths") },
    });
    const findings = detectM5UnusedCssFindings({ stylesheets: vendorOnly, references });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ id: M5_UNUSED_CSS_NOT_ASSESSED_ID, severity: "Info", confidence: "N/A", category: "Coverage" });
    expect(findings[0]!.evidence).toContain(receipt!.inventory.pathSetDigest);
    expect(findings[0]!.evidence).toContain("Falsifier:");
    expect(m5UnusedCssNotAssessed([])).toBeUndefined();
    expect(detectM5UnusedCssFindings({ stylesheets: [], references })).toEqual([]);
  });

  it("refuses to judge admitted stylesheets when there is no source or markup population to search", () => {
    const admitted = [css("src/app.css", ".orphan { x: 1 }")];
    // An admitted sheet IS an examined unit, so this is a finding row under a `ran` producer, not
    // the registry's zero-unit NotAssessed status.
    expect(m5UnusedCssNotAssessed(admitted)).toBeUndefined();
    const findings = detectM5UnusedCssFindings({ stylesheets: admitted, references: admitted });
    expect(findings.map((finding) => finding.id)).toEqual([M5_UNUSED_CSS_NOT_ASSESSED_ID]);
    expect(findings[0]!.evidence).toContain("no JavaScript/TypeScript, markup/SFC or other source file to search");
    expect(findings[0]!.evidence).toContain("admitted by the plain-CSS selector: 1");
    expect(detectM5UnusedCssFindings({ stylesheets: admitted, references: [...admitted, tsx("index.html", "<div></div>")] }).map((finding) => finding.title))
      .toEqual(["Unused CSS selector: .orphan"]);
  });

  it("has an explicit enabled/disabled failing direction", () => {
    expect(defects(detectM5UnusedCssFindings({ stylesheets, references: fixtures }))).toHaveLength(3);
    expect(detectM5UnusedCssFindings({ stylesheets, references: fixtures }, { enabled: false })).toEqual([]);
  });

  it("runs through the live registry over the shared context, reaches the assembled document and HTML, and is conserved", () => {
    const root = materialize(fixtures);
    const context = new MechanicalScanContext(root);
    expect(context.styleSheetFiles.map((file) => file.path)).toEqual(stylesheets.map((file) => file.path));
    expect(context.markupFiles).toEqual([]);
    const execution = runRegisteredMechanicalDetectors(context);
    expect(execution.records.find((record) => record.detector === "m5-unused-css")).toMatchObject({ module: "M5", status: "ran", unitsExamined: 5, findings: 4 });
    const produced = execution.findings.filter((finding) => finding.id.startsWith("M5CSS-") || finding.id === M5_UNUSED_CSS_SCOPE_ID);
    expect(produced).toHaveLength(4);
    expect(execution.findings.some((finding) => finding.id === "M1-PATHSCOPE-M5-UNUSED-CSS-00")).toBe(false);

    const document = assembleEngagementDocument([{ module: "M5", status: "ran" }], { connected: false, dynamic: false, llm: false }, produced, META, undefined, {});
    const delivered = document.findings.filter((finding) => produced.some((row) => row.id === finding.id));
    expect(delivered).toHaveLength(4);
    const html = buildHtml(document);
    for (const row of produced) expect(html, row.id).toContain(esc(row.evidence));
    expect(conservationLedger(produced, document.findings, { M5: produced }).ok).toBe(true);
    const dropped = conservationLedger(produced, document.findings.filter((finding) => finding.id !== M5_UNUSED_CSS_SCOPE_ID), { M5: produced });
    expect(dropped).toMatchObject({ ok: false, unaccounted: 1 });
    context.dispose();
  });

  it("records the registry run as not-assessed for a vendor-only stylesheet population and not-applicable with no stylesheets", () => {
    const vendorRoot = materialize([css("vendor/normalize.css", ".a { x: 1 }"), tsx("src/app.tsx", "export const a = 1;\n")]);
    const vendorContext = new MechanicalScanContext(vendorRoot);
    const vendorRun = runRegisteredMechanicalDetectors(vendorContext);
    expect(vendorRun.records.find((record) => record.detector === "m5-unused-css")).toMatchObject({
      status: "not-assessed", unitsExamined: 0, findings: 1,
      notAssessed: { reason: expect.stringContaining("No stylesheet admitted"), inventory: { broadUnits: 1, selectedUnits: 0 } },
    });
    expect(vendorRun.findings.some((finding) => finding.id === M5_UNUSED_CSS_NOT_ASSESSED_ID)).toBe(true);
    expect(vendorRun.findings.some((finding) => finding.id === "M1-PATHSCOPE-M5-UNUSED-CSS-00")).toBe(true);
    vendorContext.dispose();

    const bareRoot = materialize([tsx("src/app.tsx", "export const a = 1;\n")]);
    const bareContext = new MechanicalScanContext(bareRoot);
    const bareRun = runRegisteredMechanicalDetectors(bareContext);
    expect(bareRun.records.find((record) => record.detector === "m5-unused-css")).toMatchObject({ status: "not-applicable", unitsExamined: 0, findings: 0 });
    expect(bareRun.findings.some((finding) => finding.id.startsWith("M5-UNUSED-CSS") || finding.id === "M1-PATHSCOPE-M5-UNUSED-CSS-00")).toBe(false);
    bareContext.dispose();
  });

  it("exports applicability, examined-unit, fallback and runtime-correlation metadata that the registry consumes", () => {
    expect(M5_UNUSED_CSS_METADATA).toMatchObject({ id: "m5-unused-css", module: "M5", precisionTier: "review" });
    expect(M5_UNUSED_CSS_METADATA.applicableFiles).toContain(".css");
    expect(M5_UNUSED_CSS_METADATA.examinedUnit).toContain("postcss");
    expect(M5_UNUSED_CSS_METADATA.fallback).toContain("NotAssessed");
    expect(M5_UNUSED_CSS_METADATA.runtimeCorrelation).toContain(M7_UNUSED_CSS_RUNTIME_TAXONOMY);
    const registered = MECHANICAL_DETECTORS.find((definition) => definition.id === "m5-unused-css")!;
    expect(registered.findingIds).toEqual(M5_UNUSED_CSS_METADATA.findingIds);
    expect(registered.taxonomies).toEqual(M5_UNUSED_CSS_METADATA.taxonomies);
    expect(registered.positiveFixture).toMatchObject({ status: "covered", path: "src/detectors/m5-unused-css.test.ts" });
  });
});

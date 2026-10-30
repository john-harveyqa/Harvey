import { execFile } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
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
import { carriesClassAttribute, loadUnreadClassBearingPaths, MARKUP_EXTENSIONS, MARKUP_FILE, STYLESHEET_FILE, unreadClassBearingCandidate } from "./load-sources.js";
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
const REPO_ROOT = fileURLToPath(new URL("../../", import.meta.url));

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
const markup = fixtures.filter((file) => MARKUP_FILE.test(file.path));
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
      "m5-unused-css/styles/utility.css:11",
    ]);
    expect(rows.map((finding) => finding.title)).toEqual([
      "Unused CSS selector: .dead-banner",
      "Unused CSS selector: #dead-anchor",
      "Unused CSS selector: .module-dead",
      "Unused CSS selector: .utility-dead",
    ]);
    for (const finding of rows) {
      expect(finding).toMatchObject({ severity: "Low", confidence: "Review", precisionTier: "review", category: "Maintainability", status: "Open", mechanical: true });
      expect(finding.id).toMatch(/^M5CSS-\d{2}$/);
      expect(finding.evidence).toMatch(/appears as a whole identifier in the \d+ source file\(s\), 6 markup\/SFC\/template file\(s\) and the composes\/@extend values of \d+ stylesheet\(s\) searched/);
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
    expect(evidence).toContain("Admitted 7 plain CSS stylesheet(s)");
    expect(evidence).toContain("on a next target");
    expect(evidence).toContain("1 preprocessor stylesheet(s) (.scss/.sass/.less/.styl) not parsed [m5-unused-css/styles/theme.scss]");
    expect(evidence).toContain("1 vendor/build-path stylesheet(s) excluded [m5-unused-css/vendor/normalize.css]");
    expect(evidence).toContain("0 generated/minified stylesheet(s) excluded;");
    expect(evidence).toContain("0 stylesheet(s) failed to parse;");
    expect(evidence).toContain("1 escaped selector(s) that cannot be token-matched");
    expect(evidence).toContain("1 selector(s) suppressed because a recorded dynamic class fragment covers the name (1 of 1 recorded fragment(s) applied: btn-${…})");
    expect(evidence).toContain("1 single-file component(s) carry <style> blocks whose selectors were not parsed");
    expect(evidence).toContain("A utility CSS framework is in use (1 config file(s) [m5-unused-css/tailwind.config.ts]; 1 stylesheet(s) with framework directives [m5-unused-css/styles/utility.css])");
    expect(evidence).toContain(`a class referenced only from a file type outside the markup extensions read (${MARKUP_EXTENSIONS.map((extension) => `.${extension}`).join(", ")}) is not seen`);
    expect(evidence).toContain("0 file(s) of a type no reference inventory reads carry a class attribute (class=/className=).");
    expect(evidence).toContain("add each counted unread class-bearing file type to MARKUP_EXTENSIONS (src/detectors/load-sources.ts), then rerun — the bounded counts above, the unread class-bearing count included, must fall to zero.");
    expect(evidence).toContain("Provenance: MEASURED");
    expect(evidence).toContain("Falsifier:");
    expect(findings).toHaveLength(5);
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
    expect(findings.map((finding) => finding.id)).toEqual([M5_UNUSED_CSS_SCOPE_ID]);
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
    expect(defects(detectM5UnusedCssFindings({ stylesheets: admitted, references: [...admitted, tsx("index.html", "<div></div>")] })).map((finding) => finding.title))
      .toEqual(["Unused CSS selector: .orphan"]);
  });

  it("has an explicit enabled/disabled failing direction", () => {
    expect(defects(detectM5UnusedCssFindings({ stylesheets, references: fixtures }))).toHaveLength(4);
    expect(detectM5UnusedCssFindings({ stylesheets, references: fixtures }, { enabled: false })).toEqual([]);
  });

  it("runs through the live registry over the shared context, reaches the assembled document and HTML, and is conserved", () => {
    const root = materialize(fixtures);
    const context = new MechanicalScanContext(root);
    expect(context.styleSheetFiles.map((file) => file.path)).toEqual(stylesheets.map((file) => file.path));
    expect(markup.length).toBe(6);
    expect(context.markupFiles.map((file) => file.path)).toEqual(markup.map((file) => file.path));
    const execution = runRegisteredMechanicalDetectors(context);
    expect(execution.records.find((record) => record.detector === "m5-unused-css")).toMatchObject({ module: "M5", status: "ran", unitsExamined: 7, findings: 5 });
    const produced = execution.findings.filter((finding) => finding.id.startsWith("M5CSS-") || finding.id === M5_UNUSED_CSS_SCOPE_ID);
    expect(produced).toHaveLength(5);
    // The live seam, not just the unit: the markup-only negative stays silent through the shared
    // context, and the scope row carries the markup and SFC counts the context supplied.
    expect(produced.filter((finding) => finding.location.startsWith("m5-unused-css/styles/markup.css"))).toEqual([]);
    const liveScope = produced.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!;
    expect(liveScope.evidence).toContain("6 markup/SFC/template file(s)");
    expect(liveScope.evidence).toContain("1 single-file component(s) carry <style> blocks");
    expect(execution.findings.some((finding) => finding.id === "M1-PATHSCOPE-M5-UNUSED-CSS-00")).toBe(false);

    const document = assembleEngagementDocument([{ module: "M5", status: "ran" }], { connected: false, dynamic: false, llm: false }, produced, META, undefined, {});
    const delivered = document.findings.filter((finding) => produced.some((row) => row.id === finding.id));
    expect(delivered).toHaveLength(5);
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
    // The empty-population case, kept beside the non-empty one in the registry test above.
    expect(bareContext.markupFiles).toEqual([]);
    const bareRun = runRegisteredMechanicalDetectors(bareContext);
    expect(bareRun.records.find((record) => record.detector === "m5-unused-css")).toMatchObject({ status: "not-applicable", unitsExamined: 0, findings: 0 });
    expect(bareRun.findings.some((finding) => finding.id.startsWith("M5-UNUSED-CSS") || finding.id === "M1-PATHSCOPE-M5-UNUSED-CSS-00")).toBe(false);
    bareContext.dispose();
  });

  // GitLab #1414: one case per markup extension, so an extension added to MARKUP_EXTENSIONS that the
  // index does not read fails here by name rather than joining the population silently.
  it("keeps MARKUP_FILE and MARKUP_EXTENSIONS identical, so the examined-unit text names exactly what is read", () => {
    expect(MARKUP_FILE.source).toBe(`\\.(?:${MARKUP_EXTENSIONS.map((extension) => extension.replace(".", "\\.")).join("|")})$`);
    expect(MARKUP_FILE.flags).toBe("i");
  });

  it.each(MARKUP_EXTENSIONS)("treats a class referenced only from a .%s file as used", (extension) => {
    const sheet = css("src/app.css", ".only-in-markup { x: 1 }\n.never-referenced { x: 1 }\n");
    const page = { path: `src/view.${extension}`, text: '<div class="only-in-markup"></div>' };
    const findings = detectM5UnusedCssFindings({ stylesheets: [sheet], references: [sheet, page] });
    expect(defects(findings).map((finding) => finding.title)).toEqual(["Unused CSS selector: .never-referenced"]);
    expect(defects(findings)[0]!.evidence).toContain("0 source file(s), 1 markup/SFC/template file(s)");
  });

  it("counts SFC <style> blocks only in single-file components, and names each utility-framework signal separately", () => {
    const sheet = css("src/app.css", ".kept { x: 1 }\n");
    const findings = detectM5UnusedCssFindings({
      stylesheets: [sheet],
      references: [
        sheet,
        { path: "src/Card.vue", text: '<template><i class="kept"/></template>\n<style scoped>.a { x: 1 }</style>' },
        { path: "src/Pill.svelte", text: "<span>no style block</span>" },
        { path: "src/page.html", text: "<style>.b { x: 1 }</style>" },
        tsx("uno.config.mjs", "export default {};"),
      ],
    });
    const scope = findings.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!;
    expect(scope.evidence).toContain("1 single-file component(s) carry <style> blocks");
    expect(scope.evidence).toContain("(1 config file(s) [uno.config.mjs]; 0 stylesheet(s) with framework directives)");
    const directiveOnly = detectM5UnusedCssFindings({
      stylesheets: [sheet],
      references: [css("src/entry.css", '@import "tailwindcss";\n'), tsx("src/a.tsx", "const k = 'kept';")],
    });
    expect(directiveOnly.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!.evidence)
      .toContain("(0 config file(s); 1 stylesheet(s) with framework directives [src/entry.css])");
    const quiet = detectM5UnusedCssFindings({ stylesheets: [sheet], references: [tsx("src/a.tsx", "const k = 'kept';")] });
    expect(quiet.map((finding) => finding.id)).toEqual([M5_UNUSED_CSS_SCOPE_ID]);
    expect(quiet[0]!.evidence).not.toContain("utility CSS framework");
  });

  it("reads class-composition helper arguments and lazily-loaded route modules as references", () => {
    const findings = detectM5UnusedCssFindings({
      stylesheets: [css("src/app.css", ".is-open { x: 1 }\n.btn-solid { x: 1 }\n.settings-panel { x: 1 }\n.orphaned { x: 1 }\n")],
      references: [
        tsx("src/button.tsx", 'import clsx from "clsx";\nimport { cva } from "class-variance-authority";\nexport const b = cva("", { variants: { look: { solid: "btn-solid" } } });\nexport const c = (open: boolean) => clsx({ "is-open": open });\n'),
        tsx("src/routes.tsx", 'import { lazy } from "react";\nexport const Settings = lazy(() => import("./routes/settings"));\n'),
        // Imported by nothing statically: the search is the whole population, not the import graph.
        tsx("src/routes/settings.tsx", 'export default () => <section className="settings-panel" />;\n'),
      ],
    });
    expect(defects(findings).map((finding) => finding.title)).toEqual(["Unused CSS selector: .orphaned"]);
  });

  // Round 2 of GitLab #1414, the verifier's probe through the live registry: a class used only in a
  // server-side template was reported unused, and with no other bounded population the scope row
  // (and with it every stated bound) was absent from the deliverable.
  it.each(["templates/index.php", "views/page.xhtml", "views/page.ftl", "views/page.vm", "views/page.cfm", "views/page.mako"])(
    "reads %s through the live registry: no false unused selector, and the scope row is always delivered",
    (template) => {
      const root = materialize([
        css("public/site.css", ".hero { x: 1 }\n.footer-nav { x: 1 }\n"),
        { path: template, text: '<div class="hero"><nav class="footer-nav"></nav></div>\n' },
        tsx("src/a.ts", "export const a = 1;\n"),
      ]);
      const context = new MechanicalScanContext(root);
      const rows = runRegisteredMechanicalDetectors(context).findings.filter((finding) => finding.id.startsWith("M5CSS-") || finding.id === M5_UNUSED_CSS_SCOPE_ID);
      expect(rows.map((finding) => finding.id)).toEqual([M5_UNUSED_CSS_SCOPE_ID]);
      expect(rows[0]!.evidence).toContain("1 markup/SFC/template file(s)");
      expect(rows[0]!.evidence).toContain("is not seen either");
      context.dispose();
    },
  );

  // Round 3 of GitLab #1414: reading server-side templates must not turn their dynamic class
  // construction into false reports. One case per template syntax, each a pure-template reference
  // population (no JavaScript) beside one genuinely dead selector that must still be reported.
  const TEMPLATE_SYNTAX_CASES: { syntax: string; path: string; text: string; used: string[] }[] = [
    { syntax: "PHP short echo", path: "views/a.php", text: '<a class="btn-<?= $v ?>">go</a>', used: ["btn-primary"] },
    { syntax: "PHP echo tag", path: "views/a.php", text: '<a class="btn-<?php echo $v; ?>">go</a>', used: ["btn-primary"] },
    { syntax: "PHP . concatenation", path: "views/a.php", text: `<?php echo '<div class="alert-' . $level . '">'; ?>`, used: ["alert-warn"] },
    { syntax: "PHP string interpolation", path: "views/a.php", text: '<?php echo "<i class=\\"icon-$name\\">"; ?>', used: ["icon-home"] },
    { syntax: "PHP . concatenation suffix", path: "views/a.php", text: `<?php echo '<div class="' . $size . '-lg">'; ?>`, used: ["card-lg"] },
    { syntax: "PHP echo suffix", path: "views/a.php", text: '<div class="<?= $size ?>-lg"></div>', used: ["card-lg"] },
    { syntax: "ERB", path: "views/a.html.erb", text: '<a class="btn-<%= variant %>">go</a>', used: ["btn-primary"] },
    { syntax: "ERB suffix", path: "views/a.html.erb", text: '<div class="<%= size -%>-lg"></div>', used: ["card-lg"] },
    { syntax: "EJS unescaped", path: "views/a.ejs", text: '<a class="btn-<%- variant %>">go</a>', used: ["btn-primary"] },
    { syntax: "Twig output", path: "views/a.twig", text: '<a class="btn-{{ variant }}">go</a>', used: ["btn-primary"] },
    { syntax: "Twig ~ concatenation", path: "views/a.twig", text: `<div class="{{ 'alert-' ~ level }}"></div>`, used: ["alert-warn"] },
    { syntax: "Twig ~ concatenation suffix", path: "views/a.twig", text: `<div class="{{ size ~ '-lg' }}"></div>`, used: ["card-lg"] },
    { syntax: "Jinja tag", path: "views/a.jinja", text: '<div class="alert-{% if urgent %}warn{% endif %}"></div>', used: ["alert-warn"] },
    { syntax: "Handlebars triple-stash", path: "views/a.hbs", text: '<a class="btn-{{{variant}}}">go</a>', used: ["btn-primary"] },
    { syntax: "Blade raw echo", path: "views/a.blade.php", text: '<a class="btn-{!! $variant !!}">go</a>', used: ["btn-primary"] },
    { syntax: "Liquid", path: "views/a.liquid", text: '<a class="btn-{{ variant }}">go</a>', used: ["btn-primary"] },
    { syntax: "Go template", path: "views/a.gohtml", text: '<a class="btn-{{.Variant}}">go</a>', used: ["btn-primary"] },
    { syntax: "FreeMarker directive", path: "views/a.ftl", text: '<div class="alert-<#if urgent>warn</#if>"></div>', used: ["alert-warn"] },
    { syntax: "Velocity quiet reference", path: "views/a.vm", text: '<a class="btn-$!variant">go</a>', used: ["btn-primary"] },
    { syntax: "Razor expression", path: "views/a.cshtml", text: '<a class="btn-@Model.Variant">go</a>', used: ["btn-primary"] },
    { syntax: "Razor explicit expression", path: "views/a.cshtml", text: '<a class="btn-@(variant)">go</a>', used: ["btn-primary"] },
    { syntax: "ColdFusion", path: "views/a.cfm", text: '<a class="btn-#variant#">go</a>', used: ["btn-primary"] },
    { syntax: "ColdFusion suffix", path: "views/a.cfm", text: '<div class="#size#-lg"></div>', used: ["card-lg"] },
    { syntax: "Pug interpolation", path: "views/a.pug", text: 'a(class="btn-#{variant}") go', used: ["btn-primary"] },
    { syntax: "Python f-string", path: "app/views.py", text: 'def cls(variant):\n    return f"btn-{variant}"\n', used: ["btn-primary"] },
    { syntax: "Python %-format", path: "app/views.py", text: 'def cls(level):\n    return "alert-%s" % level\n', used: ["alert-warn"] },
  ];

  it.each(TEMPLATE_SYNTAX_CASES)("treats a class built by $syntax as dynamic in a pure-template population, and still reports the dead selector", ({ path, text, used }) => {
    const sheet = css("public/site.css", [...used.map((name) => `.${name} { x: 1 }`), ".dead-one { x: 1 }"].join("\n"));
    const findings = detectM5UnusedCssFindings({ stylesheets: [sheet], references: [sheet, { path, text }] });
    expect(defects(findings).map((finding) => finding.title)).toEqual(["Unused CSS selector: .dead-one"]);
    expect(findings.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!.evidence)
      .toContain(`${used.length} selector(s) suppressed because a recorded dynamic class fragment covers the name`);
  });

  // GitLab #1454: the seven sites the !46 verifier measured. Each holds incidental text that shares a
  // prefix with a dead selector; on 6f279284 the template-syntax patterns recorded it as a dynamic
  // class fragment and the dead selector disappeared into the scope row's suppressed count.
  const INCIDENTAL_FRAGMENT_CASES: { site: string; path: string; text: string; dead: string }[] = [
    { site: "Python logging %s", path: "app/service.py", text: 'import logging\n\ndef login(uid):\n    logging.info("user-%s logged in", uid)\n', dead: "user-dead" },
    { site: "Go fmt.Errorf %d", path: "pkg/toast.go", text: 'package toast\n\nimport "fmt"\n\nfunc Show(id int) error {\n\treturn fmt.Errorf("toast-%d failed", id)\n}\n', dead: "toast-dead" },
    { site: "Node log %s", path: "src/cache.js", text: 'export function hit(key) {\n  log("cache-%s hit", key);\n}\n', dead: "cache-dead" },
    { site: "Vue text interpolation", path: "src/List.vue", text: "<template>\n  <p>item-{{ count }}</p>\n</template>\n", dead: "item-dead" },
    { site: "React JSX text", path: "src/Steps.jsx", text: "export const Steps = ({ n }) => <p>step-{n}</p>;\n", dead: "step-dead" },
    { site: "TS regex quantifier", path: "src/match.ts", text: "export const many = /user-{2,}/;\n", dead: "user-dead" },
    { site: "Python f-string", path: "app/done.py", text: 'def done(uid):\n    print(f"user-{uid} done")\n', dead: "user-dead" },
  ];

  it.each(INCIDENTAL_FRAGMENT_CASES)("still reports the dead selector beside incidental text in a $site", ({ path, text, dead }) => {
    const sheet = css("src/site.css", ".live { x: 1 }\n.user-dead { x: 1 }\n.toast-dead { x: 1 }\n.cache-dead { x: 1 }\n.item-dead { x: 1 }\n.step-dead { x: 1 }\n");
    const findings = detectM5UnusedCssFindings({ stylesheets: [sheet], references: [sheet, tsx("src/index.ts", 'export const used = "live";\n'), { path, text }] });
    const titles = defects(findings).map((finding) => finding.title);
    expect(titles).toContain(`Unused CSS selector: .${dead}`);
    expect(titles).toHaveLength(5);
    expect(findings.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!.evidence)
      .toContain("0 selector(s) suppressed because a recorded dynamic class fragment covers the name");
  });

  // The narrowing must not cost a class genuinely built from printf or interpolation outside a
  // markup file: in a class attribute or helper argument, in an HTML string, or as a class list.
  const CLASS_LITERAL_CASES: { shape: string; path: string; text: string; used: string[] }[] = [
    { shape: "Python class_= keyword argument", path: "app/widgets.py", text: 'tag("a", class_=f"card btn-{variant}")\n', used: ["btn-primary"] },
    { shape: "clsx() argument", path: "src/a.js", text: 'export const c = clsx("rounded", "btn-%s shadow");\n', used: ["btn-primary"] },
    { shape: "HTML class attribute inside a Python f-string", path: "app/views.py", text: "def link(v):\n    return f'<a class=\"btn-{v}\">go</a>'\n", used: ["btn-primary"] },
    { shape: "Go Sprintf class list of defined names", path: "web/ui.go", text: 'package ui\n\nimport "fmt"\n\nfunc Cls(v string) string { return fmt.Sprintf("btn btn-%s", v) }\n', used: ["btn", "btn-primary"] },
    { shape: "C# interpolated string", path: "Views/Ui.cs", text: 'class Ui { string Cls(string v) => $"btn-{v}"; }\n', used: ["btn-primary"] },
    { shape: "Twig set tag after element text", path: "views/a.twig", text: "<p>notice</p>\n{% set cls = 'alert-' ~ level %}\n<div class=\"{{ cls }}\"></div>\n", used: ["alert-warn"] },
    { shape: "Svelte attribute after element text", path: "src/A.svelte", text: '<p>hello</p>\n<a class="btn-{variant}">go</a>\n', used: ["btn-primary"] },
  ];

  it.each(CLASS_LITERAL_CASES)("treats a class built in a $shape as dynamic, and still reports the dead selector", ({ path, text, used }) => {
    const sheet = css("public/site.css", [...used.map((name) => `.${name} { x: 1 }`), ".dead-one { x: 1 }"].join("\n"));
    const findings = detectM5UnusedCssFindings({ stylesheets: [sheet], references: [sheet, { path, text }] });
    expect(defects(findings).map((finding) => finding.title)).toEqual(["Unused CSS selector: .dead-one"]);
  });

  it("names the remaining recall cost of the narrowed fragment patterns in the scope row's known bounds", () => {
    const sheet = css("src/site.css", ".live { x: 1 }\n.dead-one { x: 1 }\n");
    const scope = detectM5UnusedCssFindings({ stylesheets: [sheet], references: [sheet, tsx("src/index.ts", 'export const used = "live";\n')] })
      .find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!.evidence;
    expect(scope).toContain("in a template without tag delimiters (Pug, HAML, Slim, plain MDX text) or inside a template code block incidental text that happens to open with a dead selector's name still hides it (a recall cost)");
    expect(scope).toContain('a literal that is exactly such a fragment, like a log line "user-%s", still hides a dead selector (a recall cost)');
  });

  it("reproduces the round-3 verifier probe through the live registry: PHP-built classes are dynamic, the dead one still fires", () => {
    const root = materialize([
      css("public/site.css", ".btn-primary { x: 1 }\n.alert-warn { x: 1 }\n.dead-one { x: 1 }\n"),
      { path: "templates/index.php", text: `<a class="btn-<?= $v ?>">go</a>\n<?php echo '<div class="alert-' . $level . '">'; ?>\n` },
    ]);
    const context = new MechanicalScanContext(root);
    const rows = runRegisteredMechanicalDetectors(context).findings.filter((finding) => finding.id.startsWith("M5CSS-") || finding.id.startsWith("M5-UNUSED-CSS"));
    expect(rows.filter((finding) => finding.id.startsWith("M5CSS-")).map((finding) => finding.title)).toEqual(["Unused CSS selector: .dead-one"]);
    expect(rows.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!.evidence)
      .toContain("2 selector(s) suppressed because a recorded dynamic class fragment covers the name (2 of 2 recorded fragment(s) applied: btn-${…}, alert-${…})");
    context.dispose();
  });

  it("counts a class-bearing file of an unread type on both execution paths and carries the bound onto each finding", () => {
    const files = [
      css("public/site.css", ".hero { x: 1 }\n"),
      { path: "views/page.latte", text: '<div class="hero"></div>\n' },
      { path: "docs/notes.txt", text: "no markup here\n" },
      { path: "public/logo.png", text: 'class="hero"' },
      tsx("src/a.ts", "export const a = 1;\n"),
    ];
    const root = materialize(files);
    const context = new MechanicalScanContext(root);
    expect(context.unreadClassBearingFiles).toEqual(["views/page.latte"]);
    // The detect-static CLI path reads the same population through its own loader.
    expect(loadUnreadClassBearingPaths(root)).toEqual(["views/page.latte"]);
    const rows = runRegisteredMechanicalDetectors(context).findings.filter((finding) => finding.id.startsWith("M5CSS-") || finding.id === M5_UNUSED_CSS_SCOPE_ID);
    const finding = rows.find((row) => row.id.startsWith("M5CSS-"))!;
    expect(finding.title).toBe("Unused CSS selector: .hero");
    expect(finding.evidence).toContain("1 file(s) of a type no reference inventory reads carry a class attribute (class=/className=) and were not searched [views/page.latte]. Check this name against them before deleting the rule.");
    expect(rows.find((row) => row.id === M5_UNUSED_CSS_SCOPE_ID)!.evidence)
      .toContain("1 file(s) of a type no reference inventory reads carry a class attribute (class=/className=) and were not searched [views/page.latte].");
    context.dispose();
    expect(unreadClassBearingCandidate("page.latte")).toBe(true);
    for (const read of ["a.ts", "a.py", "a.css", "a.php", "a.png"]) expect(unreadClassBearingCandidate(read), read).toBe(false);
    expect(carriesClassAttribute('<i className="x">')).toBe(true);
    expect(carriesClassAttribute('\0<i class="x">')).toBe(false);
  });

  // The detect-static CLI builds its own markup and unread-file feeds (src/cli/static-detect.ts);
  // the library tests above call the loaders directly and miss that wiring, so this runs the shipping CLI (GitLab #1452).
  it("feeds markup and unread class-bearing files to the unused-CSS pass in the detect-static CLI", async () => {
    const root = materialize([
      css("public/site.css", ".hero { x: 1 }\n.dead-one { x: 1 }\n"),
      { path: "views/page.php", text: '<div class="hero"></div>\n' },
      { path: "views/page.latte", text: '<div class="dead-one"></div>\n' },
    ]);
    const out = join(root, "..", `${relative(tmpdir(), root).replace(/[^A-Za-z0-9]+/g, "-")}-static.json`);
    roots.push(out);
    await promisify(execFile)(process.execPath, ["--import", "tsx", join(REPO_ROOT, "src/cli/static-detect.ts"), root, "--out", out], {
      cwd: REPO_ROOT, timeout: 25_000, maxBuffer: 4 * 1024 * 1024,
    });
    const produced = (JSON.parse(readFileSync(out, "utf8")) as Finding[]).filter((finding) => finding.id.startsWith("M5CSS-") || finding.id === M5_UNUSED_CSS_SCOPE_ID);
    const selectorRows = produced.filter((finding) => finding.id.startsWith("M5CSS-"));
    expect(selectorRows.map((finding) => finding.title)).toEqual(["Unused CSS selector: .dead-one"]);
    expect(selectorRows[0]!.evidence).toContain("1 file(s) of a type no reference inventory reads carry a class attribute (class=/className=) and were not searched [views/page.latte].");
    const scope = produced.find((finding) => finding.id === M5_UNUSED_CSS_SCOPE_ID)!;
    expect(scope.evidence).toContain("1 markup/SFC/template file(s)");
    expect(scope.evidence).toContain("[views/page.latte]");
  });

  it("exports applicability, examined-unit, fallback and runtime-correlation metadata that the registry consumes", () => {
    expect(M5_UNUSED_CSS_METADATA).toMatchObject({ id: "m5-unused-css", module: "M5", precisionTier: "review" });
    expect(M5_UNUSED_CSS_METADATA.applicableFiles).toContain(".css");
    expect(M5_UNUSED_CSS_METADATA.examinedUnit).toContain("postcss");
    for (const extension of MARKUP_EXTENSIONS) expect(M5_UNUSED_CSS_METADATA.examinedUnit).toMatch(new RegExp(`\\.${extension.replace(".", "\\.")}[,)]`));
    expect(M5_UNUSED_CSS_METADATA.examinedUnit).toContain("selectors inside SFC <style> blocks are counted, not parsed");
    expect(M5_UNUSED_CSS_METADATA.fallback).toContain("NotAssessed");
    expect(M5_UNUSED_CSS_METADATA.runtimeCorrelation).toContain(M7_UNUSED_CSS_RUNTIME_TAXONOMY);
    const registered = MECHANICAL_DETECTORS.find((definition) => definition.id === "m5-unused-css")!;
    expect(registered.findingIds).toEqual(M5_UNUSED_CSS_METADATA.findingIds);
    expect(registered.taxonomies).toEqual(M5_UNUSED_CSS_METADATA.taxonomies);
    expect(registered.positiveFixture).toMatchObject({ status: "covered", path: "src/detectors/m5-unused-css.test.ts" });
  });
});

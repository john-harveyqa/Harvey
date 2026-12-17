import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { completenessBanner, coverageSection } from "../report-template/render.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { capacityEvidenceFindings, capacityUnavailableFinding, readCapacityEvidenceDirectory } from "./capacity-findings.js";
import { applyCoverageClasses, foldCoverageNotices } from "./coverage-notices.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { detectM5UnusedCssFindings } from "./detectors/m5-unused-css.js";
import { divergedScopeFinding } from "./diverged-clones.js";
import { validateFindings, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { summaryFigures } from "./investor-summary.js";
import { lighthouseScopeDisclosureFinding } from "./lighthouse.js";
import { protectionScopeClass, readProtectionScopeVerdict } from "./pii-protection-review-catalog.js";
import { piiProtectionScope } from "./pii-protection-review.js";
import { realtimeScopeDisclosure } from "./pentest/realtime-probe.js";
import { bundleScanSkippedFinding } from "./scan/secrets.js";
import { semgrepApplicabilityFindings } from "./scan/semgrep.js";

// GitLab #3037: a coverage notice is never a "Method note". The producer of a notice declares what it does to its
// module's row, from what it measured; one derivation (src/coverage-notices.ts) turns the declarations into row state in
// the document Harvey delivers, so the report, SARIF, the banner and the investor summary read the same row.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-16", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const statusOf = (rows: readonly CoverageRow[] | undefined, module: string) => rows!.find((row) => row.module === module)!.status;
const document = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), env, findings, meta);

describe("a notice's declared class changes the module row of the document Harvey delivers", () => {
  it("reads Partial for the built-bundle secret scan that did not run, and lists it as the reason", () => {
    const doc = document([bundleScanSkippedFinding()]);
    expect(statusOf(doc.coverage, "M1")).toBe("partial");
    const m1 = doc.coverage!.find((row) => row.module === "M1")!;
    expect(m1.reason).toContain("SEC-BUNDLE-00");
    expect(m1.notices).toEqual([expect.objectContaining({ id: "SEC-BUNDLE-00", class: "core-not-run" })]);
    expect(validateFindings(doc).ok).toBe(true);
    // The other nine modules are untouched.
    for (const module of AUDIT_MODULES.filter((m) => m !== "M1")) expect(statusOf(doc.coverage, module)).toBe("ran");
  });

  it("keeps Assessed, and lists the item as not assessed in this run, for scope the run left out", () => {
    const doc = document([lighthouseScopeDisclosureFinding()]);
    expect(statusOf(doc.coverage, "M7")).toBe("ran");
    expect(doc.coverage!.find((row) => row.module === "M7")!.notices).toEqual([expect.objectContaining({ id: "M7-SCOPE-00", class: "optional-scope" })]);
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("leaves a notice that declares nothing as it was: no row effect and nothing attached", () => {
    const undeclared: Finding = { ...bundleScanSkippedFinding(), id: "X-UNDECLARED-00" };
    delete undeclared.coverageClass;
    const doc = document([undeclared]);
    expect(statusOf(doc.coverage, "M1")).toBe("ran");
    expect(doc.coverage!.every((row) => row.notices === undefined)).toBe(true);
  });

  it("does not let the order of the findings, or notices on other modules, decide a module's status", () => {
    const all = [lighthouseScopeDisclosureFinding(), bundleScanSkippedFinding(), divergedScopeFinding(27, 231), { ...bundleScanSkippedFinding(), id: "SEC-BUNDLE-01" }];
    for (const order of [all, [...all].reverse(), [all[2]!, all[0]!, all[3]!, all[1]!]]) {
      const doc = document(order);
      expect(AUDIT_MODULES.map((module) => statusOf(doc.coverage, module))).toEqual(["partial", "ran", "ran", "ran", "ran", "ran", "ran", "ran", "ran", "ran"]);
    }
  });

  it("keeps the status and reason of a row that already did not fully run", () => {
    const rows: CoverageRow[] = [{ module: "M2", name: "n", status: "requires-live-run", reason: "no stack" }];
    const folded = foldCoverageNotices(rows[0]!, [{ id: "X", text: "t", class: "core-not-run" }]);
    expect(folded).toMatchObject({ status: "requires-live-run", reason: "no stack" });
    expect(applyCoverageClasses(rows, [])).toEqual(rows);
  });
});

describe("a producer that emits one id for different situations declares the class from what it measured", () => {
  const classes = (findings: Finding[], id: string) => findings.filter((f) => f.id === id || f.id.startsWith(id)).map((f) => f.coverageClass);

  it("M5 unused CSS: core when a bounded population is above zero, a method limit when every count is zero", () => {
    const references = [{ path: "app/page.tsx", text: "export default () => <div className=\"a\" />;\n" }];
    const plain = [{ path: "styles/a.css", text: ".a { color: red; }\n" }];
    expect(classes(detectM5UnusedCssFindings({ stylesheets: plain, references }), "M5-UNUSED-CSS-SCOPE-00")).toEqual(["method-limit"]);
    const withPreprocessor = [...plain, { path: "styles/b.scss", text: ".b { color: blue; }\n" }];
    expect(classes(detectM5UnusedCssFindings({ stylesheets: withPreprocessor, references }), "M5-UNUSED-CSS-SCOPE-00")).toEqual(["core-not-run"]);
    // Both runs in one process: the second does not inherit the first's class.
    expect(classes(detectM5UnusedCssFindings({ stylesheets: plain, references }), "M5-UNUSED-CSS-SCOPE-00")).toEqual(["method-limit"]);
  });

  it("M9: the retry/fan-out row is core only when a counted sub-shape is above zero; the waterfall row is core because a pair was set aside", () => {
    const quiet = detectAppRouterFindings([{ path: "app/api/a/route.ts", text: "export async function GET() { return new Response('ok'); }\n" }]);
    expect(quiet.filter((f) => f.taxonomy === "M9 — Uncapped retry/fan-out — scope").map((f) => f.coverageClass)).toEqual(["method-limit"]);
    const library = detectAppRouterFindings([{ path: "app/api/a/route.ts", text: "import pRetry from \"p-retry\";\nexport async function GET() { return new Response(String(pRetry)); }\n" }]);
    expect(library.filter((f) => f.taxonomy === "M9 — Uncapped retry/fan-out — scope").map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    const page = "export default async function Page() {\n  const { data: team } = await supabase.from(\"teams\").select(\"id\").single();\n  if (!team) return null;\n  const { data: settings } = await supabase.from(\"settings\").select(\"theme\").single();\n  return null;\n}\n";
    const waterfall = detectAppRouterFindings([{ path: "app/dashboard/page.tsx", text: page }]);
    expect(waterfall.filter((f) => f.taxonomy === "M9 — Data-fetching waterfall — scope").map((f) => f.coverageClass)).toEqual(["core-not-run"]);
  });

  it("M7 capacity: no stated budget is left-out scope, a collector that could not observe is core, and each group is judged by its own members", () => {
    const { document: evidence, evidenceSha256: sha256 } = readCapacityEvidenceDirectory(fileURLToPath(new URL("./__fixtures__/capacity-evidence/accepted-v1", import.meta.url)));
    const { findings } = capacityEvidenceFindings(evidence, sha256);
    const byClass = findings.filter((f) => f.id.startsWith("M7CAP-NA-")).map((f) => [f.title.startsWith("Capacity collector observed nothing") ? "record" : "rows", f.coverageClass]);
    expect(byClass).toContainEqual(["rows", "optional-scope"]);
    expect(byClass).toContainEqual(["record", "core-not-run"]);
    // A verdict row that has a budget and no verdict is a measurement that did not happen: core.
    const budgeted = { ...evidence, verdicts: evidence.verdicts.map((row) => (row.verdict === "not-assessed" ? { ...row, budget: 10, budgetSource: "contract" } : row)) };
    const regrouped = capacityEvidenceFindings(budgeted as typeof evidence, sha256).findings.filter((f) => f.id.startsWith("M7CAP-NA-") && !f.title.startsWith("Capacity collector"));
    expect(regrouped.length).toBeGreaterThan(0);
    expect(regrouped.map((f) => f.coverageClass)).toEqual(regrouped.map(() => "core-not-run"));
    expect(findings.find((f) => f.id === "M7CAP-SCOPE-00")!.coverageClass).toBe("method-limit");
    expect(capacityUnavailableFinding("r", "p", "f").coverageClass).toBe("core-not-run");
  });

  it("M2 Realtime: a verified verdict is a statement, a not-assessed one is a probe that did not run", () => {
    expect(realtimeScopeDisclosure("http://x", "VERIFIED: tenant A saw only its own rows.", "orders").coverageClass).toBe("method-limit");
    expect(realtimeScopeDisclosure("http://x", undefined, "orders").coverageClass).toBe("core-not-run");
  });

  it("M4 diverged-clone scope is left-out scope; M7 Lighthouse categories are left-out scope", () => {
    expect(divergedScopeFinding(27, 231).coverageClass).toBe("optional-scope");
    expect(lighthouseScopeDisclosureFinding().coverageClass).toBe("optional-scope");
  });

  it("Semgrep applicability: a family with no applicable files is a statement, an unresolved one did not run", () => {
    const population = { candidatePaths: [], ownedRuleIds: [], policy: "p", sha256: "0".repeat(64), configSha256: "1".repeat(64), unresolvedLanguages: ["js"] };
    const rows = semgrepApplicabilityFindings({
      families: [
        { id: "fam-a", status: "not-applicable", applicability: { status: "not-applicable", population } },
        { id: "fam-b", status: "not-assessed", applicability: { status: "not-assessed", reason: "unresolved", falsifier: "f", provenance: ["p"], population } },
      ],
    } as never);
    expect(rows.map((f) => [f.id.split("-").slice(0, 3).join("-"), f.coverageClass])).toEqual([["SEM-APPLICABILITY-NA", "method-limit"], ["SEM-APPLICABILITY-UNRESOLVED", "core-not-run"]]);
  });

  it("M10 protection review: the class follows the measured scope verdict", () => {
    const verdict = (over: object) => readProtectionScopeVerdict({
      schemaVersion: 1, allowlistSource: "operator", apiConfigurationKnown: true, failedQueries: 0,
      schemas: [{ schema: "public", status: "examined", relations: 3, columns: 9 }, { schema: "auth", status: "not-selected", relations: 2, columns: 7 }], ...over,
    });
    expect(protectionScopeClass(verdict({}))).toEqual({ coverageClass: "optional-scope", leftOutSchemas: 1 });
    expect(protectionScopeClass(verdict({ failedQueries: 1 })).coverageClass).toBe("core-not-run");
    expect(protectionScopeClass(verdict({ schemas: [{ schema: "public", status: "examined", relations: 3, columns: 9 }] })).coverageClass).toBe("method-limit");
    expect(protectionScopeClass(undefined).coverageClass).toBe("core-not-run");
    const row = piiProtectionScope({ assessed: true, detail: "d", columnsChecked: 4, unprotected: 1, coverage: protectionScopeClass(verdict({})) });
    expect(row).toMatchObject({ id: "M10-PROT-00", coverageClass: "optional-scope" });
    expect(row.title).toContain("1 schema(s) outside the operator's allowlist not assessed in this run");
  });
});

describe("one document, three readers", () => {
  const modulesFullyAssessed = (html: string): number => Number(/(\d+)\/\d+ modules fully assessed/.exec(html)![1]);

  it("gives the report banner, the investor summary and the validator the same reading of a client-path document", () => {
    const doc = document([bundleScanSkippedFinding(), lighthouseScopeDisclosureFinding(), divergedScopeFinding(27, 231)]);
    const ran = doc.coverage!.filter((row) => row.status === "ran").length;
    expect(ran).toBe(9);
    expect(modulesFullyAssessed(completenessBanner(doc.coverage as CoverageRow[]))).toBe(ran);
    const figures = new Map(summaryFigures(doc).figures.map((f) => [f.key, f]));
    expect(figures.get("modules:ran")!.count).toBe(ran);
    expect(figures.get("modules:partly")!.ids).toEqual(["M1"]);
    expect(completenessBanner(doc.coverage as CoverageRow[])).toContain("M1 (partial)");
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("refuses a document that sets a step that did not run under a row that reads ran", () => {
    const doc = document([bundleScanSkippedFinding()]);
    const m1 = doc.coverage!.find((row) => row.module === "M1")!;
    m1.status = "ran";
    delete m1.reason;
    const result = validateFindings(doc);
    expect(result.ok).toBe(false);
    expect(result.errors.join("\n")).toMatch(/core-not-run notice .* cannot sit on a row that reads "ran"/);
    const bad = document([]);
    (bad.findings as Finding[]).push({ ...bundleScanSkippedFinding(), coverageClass: "favourable" as never });
    expect(validateFindings(bad).errors.join("\n")).toMatch(/coverageClass: "favourable" not one of/);
  });
});

describe("the report's wording", () => {
  const rows: CoverageRow[] = [
    { module: "M7", name: "Performance", status: "ran", detail: "ran", notes: ["A genuine limit of the method."], notices: [{ id: "M7-SCOPE-00", text: "Performance category only.", class: "optional-scope" }] },
    { module: "M1", name: "Security", status: "partial", reason: "A step did not run", notices: [{ id: "SEC-BUNDLE-00", text: "Bundle scan did not run.", class: "core-not-run" }] },
  ];

  it("labels scope left out as not assessed in this run, a step that did not run as a coverage notice, and keeps Method note for a method note", () => {
    const html = coverageSection(rows, { outOfScope: "none" } as never);
    expect(html).toContain("<b>Not assessed in this run:</b> M7-SCOPE-00: Performance category only.");
    expect(html).toContain("<b>Coverage notice:</b> SEC-BUNDLE-00: Bundle scan did not run.");
    expect(html).toContain("<b>Method note:</b> A genuine limit of the method.");
    expect(html).not.toMatch(/Method note:<\/b> (M7|SEC)/);
  });
});

// Every coverage-notice producer declares its class (GitLab#3040). A producer is found by what it writes: a row that marks
// itself `confidence: "N/A"` is a disclosure, so a source file is counted by those rows against the `coverageClass:` it sets.
// UNDECLARED lists the rows still to declare, per file, and may only shrink: the test fails when a file gains an undeclared
// row, when the total grows, and when an entry is stale. When the list is empty the field becomes required, and an
// undeclared notice fails these tests and validateFindings; no class is ever guessed for it.
const UNDECLARED_ROWS: Record<string, number> = {
  "src/audit-runners.ts": 2,
  "src/data-class-escalation.ts": 1,
  "src/detectors/app-router.ts": 5,
  "src/detectors/boundary-model.ts": 1,
  "src/detectors/bundle-stats.ts": 2,
  "src/detectors/hook-deps.ts": 1,
  "src/detectors/m5-hardcoded-deployment.ts": 1,
  "src/dynamic-validate.ts": 3,
  "src/lighthouse.ts": 2,
  "src/mutation-workspace.ts": 1,
  "src/pentest/auth-attack.ts": 1,
  "src/pentest/client-surface.ts": 1,
  "src/pentest/discovery.ts": 2,
  "src/pentest/prisma-standup.ts": 1,
  "src/pentest/reach-comparison.ts": 2,
  "src/pentest/report.ts": 4,
  "src/quality-scan.ts": 9,
  "src/scan/cache-tenant-scope.ts": 1,
  "src/scan/dep-reachability.ts": 1,
  "src/scan/dep-review-queue.ts": 1,
  "src/scan/dependencies.ts": 3,
  "src/scan/env-schema.ts": 1,
  "src/scan/ext-coverage.ts": 1,
  "src/scan/import-graph-scope.ts": 1,
  "src/scan/infra-scope.ts": 1,
  "src/scan/job-tenant-scope.ts": 1,
  "src/scan/language-coverage.ts": 1,
  "src/scan/manifest-osv.ts": 1,
  "src/scan/mechanical-architecture.ts": 3,
  "src/scan/mechanical-dependency-registry.ts": 1,
  "src/scan/mw-sole-authz.ts": 3,
  "src/scan/path-identity-coverage.ts": 4,
  "src/scan/path-scope.ts": 1,
  "src/scan/polyglot-quality.ts": 1,
  "src/scan/prisma-tenant-scope.ts": 1,
  "src/scan/runtime-version.ts": 1,
  "src/scan/secrets.ts": 6,
  "src/scan/semgrep.ts": 8,
  "src/scan/sfc-coverage.ts": 1,
  "src/scan/ssr-sanitizer.ts": 1,
  "src/scan/supabase-column-drift.ts": 1,
  "src/scan/supabase-config.ts": 1,
  "src/scan/supabase-drift.ts": 1,
  "src/scan/supabase-static.ts": 1,
  "src/scan/supabase.ts": 6,
  "src/scan/supply-chain.ts": 1,
  "src/scan/unstaged-scope.ts": 1,
  "src/scan/walk-depth.ts": 2,
  "src/simplify-scan.ts": 3,
};
const UNDECLARED_CAP = 100;

describe("the undeclared coverage-notice producers, found by discovery", () => {
  const SRC = fileURLToPath(new URL(".", import.meta.url));
  const count = (text: string, pattern: RegExp) => text.match(pattern)?.length ?? 0;
  const discovered = (): Record<string, number> => Object.fromEntries(readRecursiveSafe(SRC)
    .filter((path) => /\.(ts|mjs)$/.test(path) && !/(\.test\.|__fixtures__|\.pinned)/.test(path))
    .flatMap((path) => {
      const text = readFileSync(`${SRC}${path}`, "utf8");
      const undeclared = count(text, /confidence: "N\/A"/g) - count(text, /\bcoverageClass: /g);
      return undeclared > 0 ? [[`src/${path}`, undeclared] as [string, number]] : [];
    }).sort(([a], [b]) => a.localeCompare(b)));

  it("lists exactly the files that still hold an undeclared disclosure row, and the list does not grow", () => {
    const found = discovered();
    expect(found).toEqual(UNDECLARED_ROWS);
    expect(Object.values(found).reduce((sum, n) => sum + n, 0)).toBeLessThanOrEqual(UNDECLARED_CAP);
  });
});

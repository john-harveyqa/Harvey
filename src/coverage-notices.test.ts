import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import ts from "typescript";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { marksItselfScope } from "./sample-report.js";
import { completenessBanner, coverageSection } from "../report-template/render.mjs";
import { AUDIT_MODULES, buildAuditCoverage, formatAuditCoverage, type ModuleCoverage } from "./audit-coverage.js";
import { applyBaseline } from "./audit-diff.js";
import { assembleEngagementDocument, coverageLedger, deriveCoverage, recordedWithDerivedStatuses, withDerivedStatuses } from "./audit-report.js";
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
import { jscpdToFindings } from "./quality-scan.js";
import { piiProtectionScope } from "./pii-protection-review.js";
import { realtimeScopeDisclosure } from "./pentest/realtime-probe.js";
import { resolveBundleScan } from "./scan/secrets.js";
import { semgrepApplicabilityFindings } from "./scan/semgrep.js";
import { toSarif } from "./sarif.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// A supplied build output that is not there: the built-bundle secret scan's core-not-run row, from the producer (GitLab#3119).
const bundleNotRun = (): Finding => resolveBundleScan(tmpdir(), join(tmpdir(), "harvey-no-such-build-output")).disclosure!;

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
const ACCEPTED = fileURLToPath(new URL("./__fixtures__/capacity-evidence/accepted-v1", import.meta.url));
const findingsOf = (evidence: Parameters<typeof capacityEvidenceFindings>[0], sha256: string) => capacityEvidenceFindings(evidence, sha256, []).findings;
const document = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), env, findings, meta);

describe("a notice's declared class changes the module row of the document Harvey delivers", () => {
  it("reads Partial for the built-bundle secret scan that did not run, and lists it as the reason", () => {
    const doc = document([bundleNotRun()]);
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

  it("keeps Assessed, and lists the item as not applicable to this app, for a layer the target does not hold (GitLab #3061)", () => {
    // A fixture finding stands for a producer that measured the layer absent; no production producer declares the class yet.
    const absent: Finding = { ...lighthouseScopeDisclosureFinding(), coverageClass: "not-applicable" };
    const doc = document([absent]);
    expect(statusOf(doc.coverage, "M7")).toBe("ran");
    expect(doc.coverage!.find((row) => row.module === "M7")!.notices).toEqual([expect.objectContaining({ id: "M7-SCOPE-00", class: "not-applicable" })]);
    expect(doc.coverage!.every((row) => row.status === "ran")).toBe(true);
    expect(validateFindings(doc).ok).toBe(true);
    // The deliverable's coverage section and the SARIF export carry it under its own label, not as a gap or a method note.
    const html = coverageSection(doc.coverage as CoverageRow[], { outOfScope: "none" } as never);
    expect(html).toContain("<b>Not applicable to this app:</b> M7-SCOPE-00:");
    expect(html).not.toContain("Coverage notice:");
    expect(html).not.toContain("Not assessed in this run:");
    expect(JSON.stringify(toSarif(doc.findings, { coverage: doc.coverage as CoverageRow[] }))).toContain("Not applicable to this app: M7-SCOPE-00:");
    // Order of findings and the other classes beside it do not change that.
    for (const order of [[absent, bundleNotRun()], [bundleNotRun(), absent]]) {
      const both = document(order);
      expect([statusOf(both.coverage, "M7"), statusOf(both.coverage, "M1")]).toEqual(["ran", "partial"]);
    }
  });

  it("refuses a not-applicable notice with no text, and accepts it on a ran row", () => {
    const doc = document([{ ...lighthouseScopeDisclosureFinding(), coverageClass: "not-applicable" }]);
    expect(validateFindings(doc).ok).toBe(true);
    doc.coverage!.find((row) => row.module === "M7")!.notices![0]!.text = " ";
    expect(validateFindings(doc).errors.join("\n")).toMatch(/class: optional-scope\|core-not-run\|not-applicable/);
  });

  it("leaves a notice that declares nothing as it was: no row effect and nothing attached", () => {
    const undeclared: Finding = { ...bundleNotRun(), id: "X-UNDECLARED-00" };
    delete undeclared.coverageClass;
    const doc = document([undeclared]);
    expect(statusOf(doc.coverage, "M1")).toBe("ran");
    expect(doc.coverage!.every((row) => row.notices === undefined)).toBe(true);
  });

  it("does not let the order of the findings, or notices on other modules, decide a module's status", () => {
    const all = [lighthouseScopeDisclosureFinding(), bundleNotRun(), divergedScopeFinding(27, 231), { ...bundleNotRun(), id: "SEC-BUNDLE-01" }];
    for (const order of [all, [...all].reverse(), [all[2]!, all[0]!, all[3]!, all[1]!]]) {
      const doc = document(order);
      expect(AUDIT_MODULES.map((module) => statusOf(doc.coverage, module))).toEqual(["partial", ...AUDIT_MODULES.slice(1).map(() => "ran")]);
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

  it("M9: the retry/fan-out row is core only when a counted sub-shape is above zero; the waterfall row is a method limit because a pair set aside by policy was judged, not skipped (GitLab #3096)", () => {
    const quiet = detectAppRouterFindings([{ path: "app/api/a/route.ts", text: "export async function GET() { return new Response('ok'); }\n" }]);
    expect(quiet.filter((f) => f.taxonomy === "M9 — Uncapped retry/fan-out — scope").map((f) => f.coverageClass)).toEqual(["method-limit"]);
    const library = detectAppRouterFindings([{ path: "app/api/a/route.ts", text: "import pRetry from \"p-retry\";\nexport async function GET() { return new Response(String(pRetry)); }\n" }]);
    expect(library.filter((f) => f.taxonomy === "M9 — Uncapped retry/fan-out — scope").map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    const page = "export default async function Page() {\n  const { data: team } = await supabase.from(\"teams\").select(\"id\").single();\n  if (!team) return null;\n  const { data: settings } = await supabase.from(\"settings\").select(\"theme\").single();\n  return null;\n}\n";
    const waterfall = detectAppRouterFindings([{ path: "app/dashboard/page.tsx", text: page }]);
    expect(waterfall.filter((f) => f.taxonomy === "M9 — Data-fetching waterfall — scope").map((f) => f.coverageClass)).toEqual(["method-limit"]);
  });

  it("M7 capacity: a contract term left out is scope, a measurement that did not happen is core, and a group is core only if it holds a core member", () => {
    const { document: evidence, evidenceSha256: sha256 } = readCapacityEvidenceDirectory(ACCEPTED);
    const of = (doc: typeof evidence) => capacityEvidenceFindings(doc, sha256, []).findings.filter((f) => f.id.startsWith("M7CAP-NA-"));
    const kind = (f: Finding) => (f.title.startsWith("Capacity collector observed nothing") ? "record" : "rows");
    // As recorded: the pool observer returned HTTP 404 (not-observed, core), the contract names no hot query (left out), and five rows state no budget.
    const recorded = of(evidence);
    expect(recorded.map((f) => [f.evidence.includes("pool observer") ? "pool" : f.evidence.includes("no hot query") ? "plans" : "budget", f.coverageClass])).toEqual(expect.arrayContaining([["pool", "core-not-run"], ["plans", "optional-scope"], ["budget", "optional-scope"]]));
    // Contract-left-out only: the collector failure and the budgeted rows that carry no verdict are removed, so M7 reads Assessed and lists the items.
    const leftOutOnly = { ...evidence, verdicts: evidence.verdicts.filter((row) => !(row.verdict === "not-assessed" && row.budget !== null)), notAssessed: evidence.notAssessed.filter((record) => record.cause === "contract-left-out") };
    expect(of(leftOutOnly).map((f) => f.coverageClass)).toEqual(of(leftOutOnly).map(() => "optional-scope"));
    const assembled = (doc: typeof evidence) => document([...capacityEvidenceFindings(doc, sha256, []).findings]);
    expect(statusOf(assembled(leftOutOnly).coverage, "M7")).toBe("ran");
    expect(assembled(leftOutOnly).coverage!.find((row) => row.module === "M7")!.notices!.filter((n) => n.class === "optional-scope").length).toBeGreaterThan(0);
    // A collector failure gives Partial.
    expect(statusOf(assembled(evidence).coverage, "M7")).toBe("partial");
    expect(assembled(evidence).coverage!.find((row) => row.module === "M7")!.reason).toContain("M7CAP-NA-");
    // A record made before the cause was recorded gives its group no declared class (and so no effect), never a guessed one.
    const legacy = { ...leftOutOnly, notAssessed: leftOutOnly.notAssessed.map((record) => ({ subject: record.subject, status: record.status, reason: record.reason, provenance: record.provenance, falsifier: record.falsifier })) };
    expect(of(legacy).filter((f) => kind(f) === "rows").some((f) => f.evidence.includes("no hot query") && f.coverageClass === undefined)).toBe(true);
    expect(findingsOf(evidence, sha256).find((f) => f.id === "M7CAP-SCOPE-00")!.coverageClass).toBe("method-limit");
    expect(capacityUnavailableFinding("r", "p", "f").coverageClass).toBe("core-not-run");
  });

  // GitLab #3176 (operator ruling 2026-12-19): the clone previews' credential check is a core step that did not run when it could not
  // read some files it needed (a credential-named file, a clone's own file), and a method note when it read every one.
  it("M4 clone previews' credential check: core when it could not read a file it needed, a method limit when it read every one", () => {
    const code = Array.from({ length: 12 }, (_, i) => `x${i} = compute(${i}, "plain-${i}")`).join("\n");
    const files = new Map([["lib/a.py", code], ["lib/b.py", code], ["secrets.json", "{\"apiKey\": \"held-in-an-ignored-file-0002\"}"]]);
    const ref = (name: string) => ({ name, start: 1, end: 12, startLoc: { line: 1, column: 1 } });
    const run = (missing: string | undefined) => jscpdToFindings({
      statistics: { total: { percentage: 50, duplicatedLines: 12, lines: 24 }, formats: { python: { sources: { "lib/a.py": {}, "lib/b.py": {} } } } },
      duplicates: [{ format: "python", lines: 12, tokens: 96, fragment: code, firstFile: ref("lib/a.py"), secondFile: ref("lib/b.py") }],
      credentialFilesInTarget: [], credentialFilesIgnoredByTarget: { files: ["secrets.json"], unreadable: [] }, credentialCheckClientExcludes: [],
    }, (name) => { const text = name === missing ? undefined : files.get(name); return text === undefined ? undefined : { text }; });
    const situations: Array<[string | undefined, string]> = [[undefined, "method-limit"], ["secrets.json", "core-not-run"], ["lib/b.py", "core-not-run"]];
    for (const order of [situations, [...situations].reverse()]) {
      for (const [missing, expected] of order) {
        const findings = run(missing);
        expect(classes(findings, "M4-CRED-00")).toEqual([expected]);
        expect(statusOf(document(findings).coverage, "M4")).toBe(expected === "core-not-run" ? "partial" : "ran");
      }
    }
  });

  it("M2 Realtime: a verified verdict is a statement, a not-assessed one is a probe that did not run", () => {
    expect(realtimeScopeDisclosure("http://x", "VERIFIED: tenant A saw only its own rows.", "orders").coverageClass).toBe("method-limit");
    expect(realtimeScopeDisclosure("http://x", undefined, "orders").coverageClass).toBe("core-not-run");
  });

  it("M4 diverged-clone scope is left-out scope; M7 Lighthouse categories are left-out scope", () => {
    expect(divergedScopeFinding(27, 231).coverageClass).toBe("optional-scope");
    expect(lighthouseScopeDisclosureFinding().coverageClass).toBe("optional-scope");
  });

  it("Semgrep applicability: the class follows what the family and its command measured, not the unresolved status", () => {
    const population = { candidatePaths: [], ownedRuleIds: [], policy: "p", sha256: "0".repeat(64), configSha256: "1".repeat(64), unresolvedLanguages: ["js"] };
    const examined = [{ scanned: ["app/a.ts"], resultCount: 2, errors: [], skipped: [], skippedRules: [] }];
    // What a family of the shared command keeps: only the paths of its own results, so a family with no results has none.
    const noResults = [{ scanned: [], resultCount: 0, errors: [], skipped: [], skippedRules: [] }];
    const family = (id: string, evidence: string, loaded: string[], attempts: object[], verification = "single") => ({ id, status: "not-assessed", verification, loadedRuleIds: loaded, attempts, applicability: { status: "not-assessed", evidence, reason: "r", falsifier: "f", provenance: ["p"], population } });
    const classes = (families: object[], monolithicScanned?: number) => Object.fromEntries(semgrepApplicabilityFindings({ families } as never, monolithicScanned).map((f) => [f.title.split(" ")[2], f.coverageClass]));
    const unresolved = [
      family("fam-na", "x", [], []),
      family("fam-found", "selection-semantics-unresolved", ["r1"], examined),
      family("fam-idle", "selection-semantics-unresolved", ["r1"], noResults),
      family("fam-unloaded", "selection-semantics-unresolved", [], noResults),
      family("fam-owned", "owned-rules-not-loaded", [], noResults),
      family("fam-empty", "engine-empty-with-candidates", ["r1"], noResults),
    ].filter((f) => f.id !== "fam-na");
    // The shared command scanned 120 paths: a family that loaded its rules and found nothing is a method limit; the rest did not run.
    expect(classes(unresolved, 120)).toEqual({ "fam-found": "method-limit", "fam-idle": "method-limit", "fam-unloaded": "core-not-run", "fam-owned": "core-not-run", "fam-empty": "core-not-run" });
    // The shared command scanned nothing: no family of it examined anything.
    expect(classes(unresolved, 0)).toMatchObject({ "fam-found": "core-not-run", "fam-idle": "core-not-run" });
    // A family run in its own command reads that command's receipt, whether or not the shared count is known.
    const own = [family("own-ran", "selection-semantics-unresolved", ["r1"], examined, "paired-cold-exact"), family("own-idle", "selection-semantics-unresolved", ["r1"], noResults, "paired-cold-exact")];
    expect(classes(own, 120)).toEqual({ "own-ran": "method-limit", "own-idle": "core-not-run" });
    expect(classes(own)).toEqual({ "own-ran": "method-limit", "own-idle": "core-not-run" });
    // Operator ruling 2026-12-19, corrected (GitLab#3165, review 181-R2-2): a family that owns rules and finds no candidate file is not
    // applicable to the target; one that owns no rule of its own is a method note naming the family its rules run under. Neither makes
    // M1 Partial, alone or beside a family that ran, in either order.
    const owning = { id: "fam-own", status: "not-applicable", loadedRuleIds: [], attempts: [], excludedRuleIds: [], ownedRuleIds: ["r9"], applicability: { status: "not-applicable", population: { ...population, ownedRuleIds: ["r9"] } } };
    const owner = { id: "fam-typescript", status: "succeeded", ownedRuleIds: ["r1", "r2"] };
    const borrowing = { id: "fam-react", status: "not-applicable", loadedRuleIds: [], attempts: [], excludedRuleIds: ["r1", "r2"], ownedRuleIds: [], applicability: { status: "not-applicable", population } };
    const orphan = { ...borrowing, id: "fam-orphan", excludedRuleIds: ["r-nowhere"] };
    const empty = { ...borrowing, id: "fam-empty-pack", excludedRuleIds: [] };
    expect(classes([owning, owner, borrowing, orphan, empty], 120)).toEqual({ "fam-own": "not-applicable", "fam-react": "method-limit", "fam-orphan": "method-limit", "fam-empty-pack": "method-limit" });
    // A pack that loaded with no rule names no owner: it carries nothing to run elsewhere.
    expect(semgrepApplicabilityFindings({ families: [empty] } as never, 120)[0]!.title).toBe("Semgrep family fam-empty-pack owns no rules of its own; its pack carries none");
    const byId = (families: object[]) => Object.fromEntries(semgrepApplicabilityFindings({ families } as never, 120).map((f) => [f.title.split(" ")[2], f]));
    for (const order of [[owning, owner, borrowing, orphan], [orphan, borrowing, owner, owning]]) {
      const rows = byId(order);
      expect(rows["fam-own"]!.title).toBe("Semgrep family fam-own had no applicable target files");
      expect(rows["fam-react"]!.title).toBe("Semgrep family fam-react owns no rules of its own; its rules run under the family fam-typescript");
      expect(rows["fam-react"]!.assessment!.reason).toBe("Family fam-react owns no rules of its own: each rule it carries is owned by another family of the run (a registry rule by the family of the lowest-ordinal pack that carries it), and runs under the family fam-typescript.");
      // An owner the run's ownership lists do not name is not guessed.
      expect(rows["fam-orphan"]!.title).toBe("Semgrep family fam-orphan owns no rules of its own; its rules run under the families that own them");
    }
    for (const order of [[owning, borrowing, unresolved[1]!], [unresolved[1]!, borrowing, owning]]) {
      const doc = document(semgrepApplicabilityFindings({ families: [owner, ...order] } as never, 120));
      expect(statusOf(doc.coverage, "M1")).toBe("ran");
      expect(doc.coverage!.find((row) => row.module === "M1")!.notices).toEqual([expect.objectContaining({ id: expect.stringContaining("SEM-APPLICABILITY-NA-FAM-OWN"), class: "not-applicable" })]);
    }
    // The client-path document: a clean target whose unresolved family ran reads Assessed; a family whose rules did not load reads Partial.
    const rows = (families: object[], scanned: number) => semgrepApplicabilityFindings({ families } as never, scanned);
    expect(statusOf(document(rows([unresolved[1]!], 120)).coverage, "M1")).toBe("ran");
    expect(statusOf(document(rows([unresolved[2]!], 120)).coverage, "M1")).toBe("partial");
    expect(statusOf(document(rows([unresolved[1]!], 0)).coverage, "M1")).toBe("partial");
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
    const doc = document([bundleNotRun(), lighthouseScopeDisclosureFinding(), divergedScopeFinding(27, 231)]);
    const ran = doc.coverage!.filter((row) => row.status === "ran").length;
    expect(ran).toBe(AUDIT_MODULES.length - 1);
    expect(modulesFullyAssessed(completenessBanner(doc.coverage as CoverageRow[]))).toBe(ran);
    const figures = new Map(summaryFigures(doc).figures.map((f) => [f.key, f]));
    expect(figures.get("modules:ran")!.count).toBe(ran);
    expect(figures.get("modules:partly")!.ids).toEqual(["M1"]);
    expect(completenessBanner(doc.coverage as CoverageRow[])).toContain("M1 (partial)");
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("refuses a document that sets a step that did not run under a row that reads ran", () => {
    const doc = document([bundleNotRun()]);
    const m1 = doc.coverage!.find((row) => row.module === "M1")!;
    m1.status = "ran";
    delete m1.reason;
    const result = validateFindings(doc);
    expect(result.ok).toBe(false);
    expect(result.errors.join("\n")).toMatch(/core-not-run notice .* cannot sit on a row that reads "ran"/);
    const bad = document([]);
    (bad.findings as Finding[]).push({ ...bundleNotRun(), coverageClass: "favourable" as never });
    expect(validateFindings(bad).errors.join("\n")).toMatch(/coverageClass: "favourable" not one of/);
  });
});

describe("the report's wording", () => {
  const rows: CoverageRow[] = [
    { module: "M7", name: "Performance", status: "ran", detail: "ran", notes: ["A genuine limit of the method."], notices: [{ id: "M7-SCOPE-00", text: "Performance category only.", class: "optional-scope" }] },
    { module: "M1", name: "Security", status: "partial", reason: "A step did not run", notices: [{ id: "SEC-BUNDLE-00", text: "Bundle scan did not run.", class: "core-not-run" }] },
  ];

  // GitLab #3157: a core step that did not run is labelled as one, not with the neutral label a notice that declares no class has.
  it("labels scope left out as not assessed in this run, a step that did not run as a core step not run, and keeps Method note for a method note", () => {
    const html = coverageSection(rows, { outOfScope: "none" } as never);
    expect(html).toContain("<b>Not assessed in this run:</b> M7-SCOPE-00: Performance category only.");
    expect(html).toContain("<b>Core step not run:</b> SEC-BUNDLE-00: Bundle scan did not run.");
    expect(html).toContain("<b>Method note:</b> A genuine limit of the method.");
    expect(html).not.toMatch(/Method note:<\/b> (M7|SEC)/);
  });
});


// GitLab #3222: run-audit prints a ledger and writes one with --out before it assembles the document, and both said a
// module "ran" while the document said Partial. They are now laid over by the document's own derivation (deriveCoverage).
describe("the ledger run-audit prints and writes reads the statuses of the document (GitLab #3222)", () => {
  const printed = (recorded: ModuleCoverage[], findings: Finding[]) => formatAuditCoverage(withDerivedStatuses(buildAuditCoverage(recorded, env), deriveCoverage(recorded, env, findings).coverage));
  const lineOf = (text: string, module: string) => text.split("\n").find((line) => new RegExp(`^ {2}(RAN |PART|LIVE) {2}${module} `).test(line))!;
  const perApp = (): ModuleCoverage[] => [...everyModuleRan().filter((r) => r.module !== "M5"), { module: "M5", status: "ran", instance: "web" }, { module: "M5", status: "ran", instance: "admin" }];
  const notice = (id: string): Finding => ({ ...bundleNotRun(), id, taxonomy: "M5 — Unused CSS selector coverage bounded", title: `title of ${id}`, coverageClass: "core-not-run" });

  it("prints Partial for a module a core-not-run notice demoted, and counts it as not run in full", () => {
    const text = printed(everyModuleRan(), [bundleNotRun()]);
    expect(lineOf(text, "M1")).toMatch(/^ {2}PART {2}M1 .*SEC-BUNDLE-00/);
    expect(lineOf(text, "M2")).toMatch(/^ {2}RAN /);
    expect(text).toContain(`${AUDIT_MODULES.length - 1}/${AUDIT_MODULES.length} modules ran in full.`);
  });

  it("agrees with the assembled document on every module's status, whichever order the findings come in", () => {
    const findings = [bundleNotRun(), notice("M5-UNUSED-CSS-SCOPE-00@admin"), lighthouseScopeDisclosureFinding()];
    for (const order of [findings, [...findings].reverse()]) {
      const recorded = perApp();
      const doc = assembleEngagementDocument(recorded, env, order, meta);
      const text = printed(recorded, order);
      for (const module of AUDIT_MODULES) {
        const lines = text.split("\n").filter((line) => new RegExp(`^ {2}(RAN |PART|LIVE) {2}${module} `).test(line));
        const rows = doc.coverage!.filter((row) => row.module === module);
        expect(lines.map((line) => line.slice(2, 6))).toEqual(rows.map((row) => (row.status === "ran" ? "RAN " : row.status === "partial" ? "PART" : "LIVE")));
      }
      // The notice names the admin app: only that row is demoted, in the print and in the document.
      expect(doc.coverage!.filter((row) => row.module === "M5").map((row) => [row.instance, row.status])).toEqual([["web", "ran"], ["admin", "partial"]]);
      expect(text).toContain(`${AUDIT_MODULES.length - 2}/${AUDIT_MODULES.length} modules ran in full.`);
    }
  });

  it("writes the same statuses to --out, and leaves an unchanged entry as it was recorded", () => {
    const recorded = perApp();
    const out = recordedWithDerivedStatuses(recorded, deriveCoverage(recorded, env, [bundleNotRun(), notice("M5-UNUSED-CSS-SCOPE-00@admin")]).coverage);
    expect(out.find((r) => r.module === "M1")).toMatchObject({ status: "partial", reason: expect.stringContaining("SEC-BUNDLE-00") });
    expect(out.filter((r) => r.module === "M5").map((r) => [r.instance, r.status])).toEqual([["web", "ran"], ["admin", "partial"]]);
    expect(out.filter((r) => r.module !== "M1" && !(r.module === "M5" && r.instance === "admin"))).toEqual(recorded.filter((r) => r.module !== "M1" && !(r.module === "M5" && r.instance === "admin")));
  });

  it("prints a module that ran with only method or optional-scope notes as ran", () => {
    const text = printed(everyModuleRan(), [lighthouseScopeDisclosureFinding()]);
    expect(text).toContain(`${AUDIT_MODULES.length}/${AUDIT_MODULES.length} modules ran in full.`);
  });
});

describe("a notice is applied to the row of its own instance (GitLab #3037, review 153-R2-3)", () => {
  const row = (module: string, instance: string | undefined, status: CoverageRow["status"] = "ran"): CoverageRow => ({ module, name: module, status, ...(instance === undefined ? {} : { instance }), ...(status === "ran" ? {} : { reason: "earlier reason" }) });
  const notice = (id: string, coverageClass: Finding["coverageClass"], taxonomy = "M5 — Unused CSS selector coverage bounded"): Finding => ({ ...bundleNotRun(), id, taxonomy, title: `title of ${id}`, coverageClass });

  it("demotes only the app whose step did not run, and names it", () => {
    const rows = [row("M5", "web"), row("M5", "admin")];
    for (const order of [rows, [...rows].reverse()]) {
      const folded = applyCoverageClasses(order, [notice("M5-UNUSED-CSS-SCOPE-00@admin", "core-not-run")]);
      const byInstance = Object.fromEntries(folded.map((r) => [r.instance, r]));
      expect(byInstance.admin).toMatchObject({ status: "partial" });
      expect(byInstance.admin!.reason).toContain("M5-UNUSED-CSS-SCOPE-00@admin");
      expect(byInstance.web).toMatchObject({ status: "ran" });
      expect(byInstance.web!.notices).toBeUndefined();
    }
  });

  it("lands a notice on its own instance when another row of the module is already partial", () => {
    const folded = applyCoverageClasses([row("M5", "web", "partial"), row("M5", "admin")], [notice("M5-UNUSED-CSS-SCOPE-00@admin", "core-not-run")]);
    expect(folded[0]).toEqual(row("M5", "web", "partial"));
    expect(folded[1]).toMatchObject({ instance: "admin", status: "partial" });
  });

  it("separates the databases of M7 and M10, and matches an instance name that holds an @", () => {
    const rows = [row("M7", "db-a"), row("M7", "db-b"), row("M10", "@org/web"), row("M10", "web")];
    const folded = applyCoverageClasses(rows, [notice("M7CAP-NA-01@db-b", "optional-scope", "M7 — Capacity not assessed"), notice("M10-PROT-00@@org/web", "core-not-run", "M10 — PII/PHI/PCI protection")]);
    expect(folded.map((r) => [r.module, r.instance, r.status, r.notices?.map((n) => n.id)])).toEqual([
      ["M7", "db-a", "ran", undefined], ["M7", "db-b", "ran", ["M7CAP-NA-01@db-b"]], ["M10", "@org/web", "partial", ["M10-PROT-00@@org/web"]], ["M10", "web", "ran", undefined],
    ]);
  });

  it("puts a notice with no instance on the module's one whole-target row, and fails loudly when no row is its own", () => {
    expect(applyCoverageClasses([row("M5", undefined)], [notice("M5-UNUSED-CSS-SCOPE-00", "core-not-run")])[0]).toMatchObject({ status: "partial" });
    // GitLab #3068: an instance no row holds lands on every row of the module (src/coverage-notices-shapes.test.ts), it no longer throws.
    expect(applyCoverageClasses([row("M5", "web"), row("M5", "admin")], [notice("M5-UNUSED-CSS-SCOPE-00@docs", "core-not-run")]).map((r) => r.status)).toEqual(["partial", "partial"]);
    expect(() => applyCoverageClasses([row("M1", undefined)], [notice("M5-UNUSED-CSS-SCOPE-00", "core-not-run")])).toThrow(/the module has no row/);
  });
});

describe("a notice with no instance on a module that holds only per-app rows (GitLab #3057)", () => {
  const row = (module: string, instance: string | undefined): CoverageRow => ({ module, name: module, status: "ran", ...(instance === undefined ? {} : { instance }) });
  const escalation = (): Finding => ({ ...bundleNotRun(), id: "M10-ESCALATION-00", taxonomy: "M10 \u2014 Data-aware severity escalation", title: "Escalation not applied", coverageClass: "optional-scope" });
  const instances = ["proj-main", "proj-rag", "libs/a"];

  it("is a module-wide statement: it lands on every row of the module, in any order, and on no other module", () => {
    for (const order of [instances, [...instances].reverse(), [instances[1]!, instances[2]!, instances[0]!]]) {
      const rows = [row("M1", undefined), ...order.map((instance) => row("M10", instance))];
      const folded = applyCoverageClasses(rows, [escalation()]);
      expect(folded.filter((r) => r.module === "M10").map((r) => r.notices?.map((n) => n.id))).toEqual(order.map(() => ["M10-ESCALATION-00"]));
      expect(folded[0]).toEqual(row("M1", undefined));
    }
  });

  it("builds the delivered document from several instances without throwing, and every M10 row carries the notice", () => {
    const recorded = [...AUDIT_MODULES.filter((m) => m !== "M10").map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` })), ...instances.map((instance) => ({ module: "M10" as const, status: "ran" as const, detail: "ran M10", instance }))];
    const doc = assembleEngagementDocument(recorded, env, [{ ...escalation(), id: "SEC-ANY-00", taxonomy: "M1 \u2014 x" }, escalation()], meta);
    const m10 = doc.coverage!.filter((r) => r.module === "M10");
    expect(m10.map((r) => r.instance)).toEqual(instances);
    for (const r of m10) expect(r.notices).toEqual([expect.objectContaining({ id: "M10-ESCALATION-00", class: "optional-scope" })]);
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("puts a notice that names an instance no row holds on every row (GitLab #3068), and still throws for a module with no row", () => {
    expect(applyCoverageClasses([row("M10", "proj-main"), row("M10", "proj-rag")], [{ ...escalation(), id: "M10-ESCALATION-00@other" }]).map((r) => r.notices?.length)).toEqual([1, 1]);
    expect(() => applyCoverageClasses([row("M1", undefined)], [escalation()])).toThrow(/the module has no row/);
  });
});

describe("a re-audit baseline cannot give the delivered ledger and the export different notices (GitLab #3037)", () => {
  it("keeps the declared notices and the coverage rows of the document, whether the notice persists, is new, or only the prior held it", () => {
    const current = document([bundleNotRun(), lighthouseScopeDisclosureFinding()]);
    const prior = document([lighthouseScopeDisclosureFinding(), divergedScopeFinding(27, 231)]);
    const result = applyBaseline(current, prior, "prior");
    // The comparison keeps the findings it was given, with the declared class, and the coverage it was given.
    expect(result.coverage).toEqual(current.coverage);
    expect(result.findings.map((f) => f.coverageClass).sort()).toEqual(current.findings.map((f) => f.coverageClass).sort());
    // Re-deriving after the comparison, as the SARIF export did before it read the delivered ledger, gives the same rows.
    expect(applyCoverageClasses(coverageLedger(everyModuleRan(), env), result.findings)).toEqual(result.coverage);
    // A notice only the prior audit held stays in the comparison's prior rows and is not a notice on the current row.
    expect(result.baseline!.unresolved!.map((f) => f.id)).toContain("M4-97");
    expect(result.coverage!.find((row) => row.module === "M4")!.notices).toBeUndefined();
  });
});

// Every coverage-notice producer declares its class (GitLab#3048). Producers are discovered from what they EMIT first
// (GitLab#3037, review 153-R2-4): a finding that marks itself scope (the `marksItselfScope` rule the sample uses) in the
// committed dry-run family, the capacity fixture and the sample capture's notices is keyed by its id family and its taxonomy,
// and must carry a class or be on a list below. The text scan of the source is the second net: it counts, in each file, every
// object literal that sets a `confidence` expression containing "N/A" (a conditional one included), and a literal is declared
// only when `coverageClass` is a name inside that same literal, so no type annotation elsewhere can cancel an undeclared row.
// The lists may only shrink. When they are empty the field becomes required and an undeclared notice fails these tests and
// validateFindings; no class is ever guessed for it.
const UNDECLARED_DRY_RUN_FAMILIES: readonly string[] = [
  "M1-MWSOLE-<n> | Coverage — sole-middleware authorization not judged (middleware not confirmed to block anonymous callers)",
  "DEP-OSV-<n> | Known-vulnerable dependency — coverage not assessed",
  "M1-SQL-SCOPE-<n> | Coverage — SQL outside the schema surfaces M1 reads",
  "RUNTIME-VERSION-<n> | Coverage — runtime interpreter version not assessed",
];
const UNDECLARED_CAPTURE_FAMILIES: readonly string[] = [
  "M3-KNOWLEDGE-<n> | M3 — Knowledge risk coverage",
  "M2-GUEST-SCOPE | M2 — Scope disclosure",
  "M2-INVITATION-SCOPE | M2 — Scope disclosure",
  "M2-SHARE-SCOPE | M2 — Scope disclosure",
  "M2-TOKEN-SCOPE | M2 — Scope disclosure",
  "M5-SCOPE-<n> | M5 — Slop / dead code",
  "SB-SCOPE-<n> | Coverage — Supabase checks local mode could not run",
];
const DECLARED_CAPTURE_FAMILIES: readonly string[] = [
  "SB-DRIFT-<n> | Coverage — prod-vs-migration drift scope",
  "SB-DRIFT-COLUMNS-<n> | Coverage — prod-vs-migration column drift scope",
  "SEM-ERR-<n> | Coverage — files semgrep errored on or skipped",
  "M1-BRIEF-<n> | Coverage — M1 semantic brief provenance",
  "M10-PROT-<n> | M10 — PII/PHI/PCI protection",
  "M3-AVAILABILITY-<n> | M3 — Signal availability",
  "M3-SCOPE-<n> | M3 — Input scope",
  "M2-ACTIVE-EXPLOIT-COVERAGE | M2 — Scope disclosure",
  "M2-APP-ROUTE-COVERAGE | M2 — Scope disclosure",
  "M2-AUTH-ATTACK-COVERAGE | M2 — Scope disclosure",
  "M2-AUTH-AUTH-SESSION-FIXATION | M2 — Auth attack / session fixation",
  "M2-BIZLOGIC-COVERAGE | M2 — Scope disclosure",
  "M2-DATA-RESIDUE-SCOPE | M2 — Scope disclosure",
  "M2-EXPLORE-SCOPE | M2 — Scope disclosure",
  "M2-GRAPHQL-SCOPE | M2 — Scope disclosure",
  "M2-RACE-TOCTOU-COVERAGE | M2 — Scope disclosure",
  "M2-REALTIME-CHANNEL-SCOPE | M2 — Scope disclosure",
  "M2-REALTIME-SCOPE-<name> | M2 — Scope disclosure",
  "M2-SCOPE-RECONSTRUCTION | M2 — Scope disclosure",
  "M2-STORAGE-SCOPE | M2 — Scope disclosure",
  "M2-UPLOAD-COVERAGE | M2 — Scope disclosure",
  "M2-WEBHOOK-REPLAY-COVERAGE | M2 — Scope disclosure",
  "M4-<n> | M4 — Diverged clone (whole-repo)",
  "M7-SCOPE-<n> | M7 — Lighthouse categories out of scope",
  "M7CAP-NA-<n> | M7 — Capacity not assessed",
  "M7CAP-SCOPE-<n> | M7 — Capacity evidence scope",
  "M9-<n> | M9 — Data-fetching waterfall — scope",
  "M9-<n> | M9 — Uncapped retry/fan-out — scope",
  "SB-AUTHZ-<n> | Coverage — effective database authorization",
  // GitLab #3102: declared optional-scope for a target with infrastructure other than Compose; the calibration target now holds Compose only.
  "INFRA-SCOPE-<n> | Coverage — infrastructure/IaC out of scope",
];

const UNDECLARED_ROWS: Record<string, number> = {
  "src/data-class-escalation.ts": 1,
  "tools/pii-classify.mjs": 1,
  "src/detectors/app-router.ts": 1,
  "src/hotspot-scan.ts": 1,
  "src/scan/dependencies.ts": 1,
  "src/scan/mechanical-architecture.ts": 3,
  "src/scan/mw-sole-authz.ts": 1,
  "src/scan/path-scope.ts": 1,
  "src/scan/runtime-version.ts": 1,
  "src/scan/supabase-config.ts": 1,
  "src/scan/supabase-static.ts": 1,
  "src/scan/supabase.ts": 1,
  "src/simplify-scan.ts": 1,
};
const UNDECLARED_CAP = 15;

const familyOf = (f: { id: string; taxonomy: string }): string => `${f.id.replace(/@.*$/, "").replace(/-[0-9A-F]{8}$/, "-<hash>").replace(/-\d+$/, "-<n>").replace(/-[a-z][a-z_0-9]*$/, "-<name>")} | ${f.taxonomy}`;

/** The object literals of a source text that set a confidence expression containing "N/A" and do not declare a coverage class. */
function undeclaredRowsIn(text: string, name = "probe.ts"): number {
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true);
  const contains = (node: ts.Node, test: (n: ts.Node) => boolean): boolean => test(node) || ts.forEachChild(node, (child) => contains(child, test) || undefined) === true;
  let count = 0;
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      const confidence = node.properties.find((property): property is ts.PropertyAssignment => ts.isPropertyAssignment(property) && property.name.getText() === "confidence");
      const marksNotApplicable = confidence !== undefined && contains(confidence.initializer, (n) => (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && n.text === "N/A");
      if (marksNotApplicable && !contains(node, (n) => ts.isIdentifier(n) && n.text === "coverageClass")) count += 1;
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return count;
}

describe("the undeclared coverage-notice producers, found by discovery", () => {
  const ROOT = fileURLToPath(new URL("..", import.meta.url));
  const read = (path: string) => JSON.parse(readFileSync(`${ROOT}${path}`, "utf8")) as Finding[] | { findings?: Finding[]; notices?: { id: string; taxonomy: string }[] };
  const dryRun = (): Finding[] => { const doc = read("dry-run/findings.json"); return Array.isArray(doc) ? doc : doc.findings ?? []; };
  const captured = (): { id: string; taxonomy: string }[] => (read("report-template/sample-capture.json") as { notices: { id: string; taxonomy: string }[] }).notices;

  it("counts every undeclared N/A row of a source text, a conditional one included, and no type annotation cancels one", () => {
    const annotated = "type Scope = { coverageClass: CoverageClass; note: string };\nfunction f(scope: { coverageClass: CoverageClass }) {}\nconst row = { id: 'X-00', confidence: 'N/A', title: 't' };\n";
    expect(undeclaredRowsIn(annotated)).toBe(1);
    // Appending an undeclared row to a file that has the type annotation is counted, the declared one beside it is not.
    expect(undeclaredRowsIn(`${annotated}const declared = { coverageClass: 'core-not-run', confidence: 'N/A' };\nconst later = { confidence: 'N/A' };\n`)).toBe(2);
    expect(undeclaredRowsIn("const row = { confidence: measured ? 'Confirmed' : 'N/A' };\n")).toBe(1);
    expect(undeclaredRowsIn("const row = { ...(measured ? { coverageClass: 'method-limit' } : {}), confidence: measured ? 'Confirmed' : 'N/A' };\n")).toBe(0);
    expect(undeclaredRowsIn("const row = { confidence: 'Confirmed', note: 'N/A' };\n")).toBe(0);
    // GitLab #3061: the class that says a layer is absent counts as declared, like the other three.
    expect(undeclaredRowsIn("const row = { coverageClass: 'not-applicable', confidence: 'N/A' };\n")).toBe(0);
  });

  it("lists exactly the files that still hold an undeclared disclosure row, and the list does not grow", () => {
    // Every directory that holds a finding producer: the whole repository outside src and docs was searched for a "N/A"
    // confidence (git grep), and only tools/pii-classify.mjs writes one there (report-template and the other tools read it).
    // The same count runs over those directories, so a producer added to any of them is found.
    const roots: [string, RegExp][] = [["src", /\.(ts|mjs)$/], ["tools", /\.(ts|mjs)$/], ["report-template", /\.mjs$/]];
    const found = Object.fromEntries(roots.flatMap(([root, extension]) => readRecursiveSafe(`${ROOT}${root}`)
      .filter((path) => extension.test(path) && !/(\.test\.|__fixtures__|\.pinned|node_modules|\.d\.)/.test(path))
      .flatMap((path) => {
        const rows = undeclaredRowsIn(readFileSync(`${ROOT}${root}/${path}`, "utf8"), path);
        return rows > 0 ? [[`${root}/${path}`, rows] as [string, number]] : [];
      })).sort(([x], [y]) => x.localeCompare(y)));
    expect(found).toEqual(UNDECLARED_ROWS);
    expect(Object.values(found).reduce((sum, n) => sum + n, 0)).toBeLessThanOrEqual(UNDECLARED_CAP);
  });

  it("finds, in the dry-run family, every scope row that carries no class, and lists its family", () => {
    const undeclared = new Set(dryRun().filter((f) => marksItselfScope(f) && f.coverageClass === undefined).map(familyOf));
    expect([...undeclared].sort()).toEqual([...UNDECLARED_DRY_RUN_FAMILIES].sort());
  });

  it("finds a declared class on every scope row the capacity fixture produces", () => {
    const { document: evidence, evidenceSha256 } = readCapacityEvidenceDirectory(ACCEPTED);
    const scope = capacityEvidenceFindings(evidence, evidenceSha256, []).findings.filter((f) => marksItselfScope(f));
    expect(scope.length).toBeGreaterThan(0);
    expect(scope.filter((f) => f.coverageClass === undefined).map((f) => f.id)).toEqual([]);
  });

  it("knows the family of every notice of the sample capture, declared or on a list", () => {
    const known = new Set([...UNDECLARED_DRY_RUN_FAMILIES, ...UNDECLARED_CAPTURE_FAMILIES, ...DECLARED_CAPTURE_FAMILIES]);
    const dry = new Set(dryRun().filter((f) => marksItselfScope(f)).map(familyOf));
    const unknown = captured().map(familyOf).filter((family) => !known.has(family) && !dry.has(family));
    expect([...new Set(unknown)]).toEqual([]);
    // Each list entry is a family some output still shows, so a producer that declares leaves its list.
    const seen = new Set([...dry, ...captured().map(familyOf)]);
    expect([...UNDECLARED_CAPTURE_FAMILIES, ...DECLARED_CAPTURE_FAMILIES].filter((family) => !seen.has(family))).toEqual([]);
  });
});

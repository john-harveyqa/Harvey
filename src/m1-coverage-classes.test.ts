import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { validateFindings, type CoverageClass, type Finding, type ReportMeta } from "./findings.js";
import { checkWorkspaceNextEol, osvUnavailableFinding, type OsvAssessment } from "./scan/dependencies.js";
import { unrankedCveDisclosure } from "./scan/dep-reachability.js";
import { checkUnreadSourceExtensions } from "./scan/ext-coverage.js";
import { importGraphNotAssessedRows } from "./scan/import-graph-scope.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { checkUnassessedSfcFiles } from "./scan/sfc-coverage.js";
import { architectureFindings } from "./scan/mechanical-architecture.js";
import { pathScopeNotAssessedRows } from "./scan/path-scope.js";
import { checkRuntimeVersions } from "./scan/runtime-version.js";
import { checkUnadmittedTargetPaths, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { detectM5PolyglotQualityAndCoverageFindings, detectM6PolyglotCoverageFindings } from "./scan/polyglot-quality.js";
import { credentialTestingCheckFinding, deterministicSecretCandidateScopeFinding, gitHistoryNotSuppliedFinding, gitHistorySecretsUnavailableFinding, gitleaksAllowlistDisclosure, gitleaksUnavailableFinding, secretScanScopeFinding, truffleHogUnavailableFinding } from "./scan/secrets.js";
import { mergeSemgrepFamilyOutputs } from "./scan/semgrep-family-cache.js";
import { crossFileGuardListUnreadFinding, crossFilePathBuilderUncheckedFinding, semgrepErrorFinding, semgrepPinnedRuleExclusionFindings, semgrepScopeFinding, semgrepSuppressionFinding, semgrepUnavailableFinding } from "./scan/semgrep.js";
import { checkColumnDrift } from "./scan/supabase-column-drift.js";
import { checkMigrationDrift } from "./scan/supabase-drift.js";
import { gateOnAuthMethod } from "./scan/supabase-config.js";
import { checkUnreadSqlSurfaces } from "./scan/supabase-static.js";
import { licenseCoverageFinding, slopsquatCoverageFinding, supplyChainScopeFinding } from "./scan/supply-chain.js";
import { licenseScope } from "./sbom.js";
import { detectUnwalkableSourceFindings } from "./scan/walk-depth.js";

// GitLab#3042, #3043, #3044: every M1 coverage notice declares its class from what the producer measured on that run.
// Each producer is called as the scan calls it, on a target that gives it the situation; where one id covers more than
// one situation, the rows below give each situation its class from the counts, in more than one order.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const document = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), env, findings, meta);
const only = (findings: Finding[], id: string): Finding => {
  const found = findings.filter((finding) => finding.id === id);
  expect(found.map((finding) => finding.id)).toEqual([id]);
  return found[0]!;
};
const scratch = (files: Record<string, string>): string => {
  const dir = mkdtempSync(join(tmpdir(), "m1-classes-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
};

describe("a producer that is called once for one situation declares that situation's class", () => {
  const dir = scratch({ "a.ts": "export const a = 1;\n", "b.ts": "export const b = 1;\n" });
  const rows: [string, Finding, CoverageClass][] = [
    ["SEC-GL-ALLOW-00", gitleaksAllowlistDisclosure([{ file: "a.ts", rule: "r", reason: "sample-path" }])!, "method-limit"],
    ["SEC-TH-00", truffleHogUnavailableFinding("missing"), "core-not-run"],
    ["SEC-TH-CANARY-00", credentialTestingCheckFinding({ accepted: ["Gitlab"], incomplete: [] }, [], ["Gitlab"])!, "core-not-run"],
    ["SEC-SCOPE-00", secretScanScopeFinding("paid"), "method-limit"],
    ["SEC-CI-CANDIDATE-00", deterministicSecretCandidateScopeFinding("id"), "core-not-run"],
    ["SEC-GL-00", gitleaksUnavailableFinding("missing"), "core-not-run"],
    ["SEC-TH-GH-00", gitHistorySecretsUnavailableFinding("not a repository"), "core-not-run"],
    ["SEM-SUPPRESS-00", only(semgrepSuppressionFinding([{ check_id: "r", path: join(dir, "a.ts"), start: { line: 1 } }], dir), "SEM-SUPPRESS-00"), "method-limit"],
    ["SEM-SCOPE-02", only(crossFilePathBuilderUncheckedFinding({ files: ["a.ts"], reasons: ["r"], reported: 1 }), "SEM-SCOPE-02"), "method-limit"],
    ["SEM-SCOPE-01", only(crossFileGuardListUnreadFinding(["a.ts"]), "SEM-SCOPE-01"), "core-not-run"],
    ["SEM-SCOPE-00", only(semgrepScopeFinding(dir, { paths: { scanned: [] } }), "SEM-SCOPE-00"), "core-not-run"],
    ["SEM-ERR-00", only(semgrepErrorFinding(dir, { errors: [{ path: join(dir, "a.ts"), type: "Syntax error", message: "m" }] }), "SEM-ERR-00"), "core-not-run"],
    ["SEM-PIN-00", only(semgrepPinnedRuleExclusionFindings([{ ruleId: "r", family: "f", packs: ["p"], admittedSemanticSha256: ["a"], observedSemanticSha256: "b" }]), "SEM-PIN-00"), "core-not-run"],
    ["SEM-00", semgrepUnavailableFinding("missing"), "core-not-run"],
    ["DEP-NEXT-EOL-01", only(checkWorkspaceNextEol([{ manifest: "apps/a/package.json", specifier: "latest" }], undefined, false), "DEP-NEXT-EOL-01"), "core-not-run"],
    ["DEP-NEXT-EOL-02", only(checkWorkspaceNextEol([{ manifest: "apps/a/package.json", specifier: "^12.3.4" }], { versions: new Map([["next", "16.5.2"]]), candidates: new Map([["next", ["16.5.2"]]]), source: "package-lock.json" }, false), "DEP-NEXT-EOL-02"), "core-not-run"],
    ["DEP-REACH-00", unrankedCveDisclosure(2), "method-limit"],
    ["SUP-SLOPSQUAT-00", slopsquatCoverageFinding(["x"], "registry returned HTTP 503"), "core-not-run"],
    ["SUP-LICENSE-00", licenseCoverageFinding(["x"], "no verdict"), "core-not-run"],
    ["M1-PATH-00", only(checkUnadmittedTargetPaths(["a\\b.ts"]), "M1-PATH-00"), "core-not-run"],
    ["M1-ALIAS-00", only(checkUnassessedAliases([{ path: "l", kind: "symlink", reason: "leaves the tree" } as never]), "M1-ALIAS-00"), "core-not-run"],
    ["M1-UNREAD-00", only(checkUnreadablePaths(["secret/"]), "M1-UNREAD-00"), "core-not-run"],
    ["M1-WIDE-00", only(checkWideDirectories([{ path: "wide/", reason: "too wide" }]), "M1-WIDE-00"), "core-not-run"],
    ["MECH-DEEP-NESTING-00", only(detectUnwalkableSourceFindings([{ path: "deep.ts", reason: "nested" } as never]), "MECH-DEEP-NESTING-00"), "core-not-run"],
    ["MECH-DEEP-NESTING-x-00", only(detectUnwalkableSourceFindings([], "MECH-DEEP-NESTING-00", [{ detector: "x", selectedFiles: 3 }]), "MECH-DEEP-NESTING-x-00"), "core-not-run"],
    ["M1-EXT-00", only(checkUnreadSourceExtensions(dir, []), "M1-EXT-00"), "core-not-run"],
    ["INFRA-SCOPE-00", only(checkInfrastructureScope(scratch({ Dockerfile: "FROM node\n" })), "INFRA-SCOPE-00"), "optional-scope"],
  ];

  it.each(rows)("%s declares %s", (_label, finding, expected) => {
    expect(finding.coverageClass).toBe(expected);
  });

  it("gives M1 a Partial row, with the notice as its reason, for every core-not-run row, and a valid document", () => {
    for (const [label, finding] of rows.filter((row) => row[2] === "core-not-run")) {
      const doc = document([finding]);
      const changed = doc.coverage!.filter((row) => row.notices?.some((notice) => notice.id === finding.id));
      expect(changed.map((row) => [label, row.module, row.status])).toEqual([[label, "M1", "partial"]]);
      expect(changed[0]!.reason).toContain(finding.id);
      expect(validateFindings(doc).ok).toBe(true);
    }
  });

  it("keeps M1 Assessed and lists the item for the infrastructure scope the run left out", () => {
    const doc = document([rows.find((row) => row[0] === "INFRA-SCOPE-00")![1]]);
    const m1 = doc.coverage!.find((row) => row.module === "M1")!;
    expect(m1.status).toBe("ran");
    expect(m1.notices).toEqual([expect.objectContaining({ id: "INFRA-SCOPE-00", class: "optional-scope" })]);
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("leaves the rows whose class has no deciding fact undeclared, so they keep the behaviour main gives them (GitLab#3072)", () => {
    for (const orm of ["prisma", "drizzle", "knex", "raw-sql", "typeorm"] as const) expect(architectureFindings(orm).map((f) => f.coverageClass), orm).toEqual([undefined]);
    expect(pathScopeNotAssessedRows([{ path: "src/a.ts", text: "export const a = 1;\n" }]).filter((f) => f.coverageClass !== undefined)).toEqual([]);
    expect(pathScopeNotAssessedRows([{ path: "src/a.ts", text: "export const a = 1;\n" }]).length).toBeGreaterThan(0);
    for (const status of ["assessed", "partial", "not-assessed", "not-applicable"] as const) expect(osvUnavailableFinding({ schema: 1, inventory: { inputs: [{ path: "package.json", disposition: "not-applicable" }] }, status, invocations: [], reason: "r", provenance: "p", falsifier: "f" } as never).coverageClass, status).toBeUndefined();
    expect(osvUnavailableFinding("osv-scanner is missing").coverageClass).toBeUndefined();
    const pinless = scratch({ "README.md": "none\n" });
    expect(checkRuntimeVersions(pinless, []).map((f) => [f.id, f.coverageClass])).toEqual([["RUNTIME-VERSION-00", undefined]]);
    expect(checkUnreadSqlSurfaces(scratch({ "seeds/seed.sql": "insert into a values (1);\n" })).map((f) => f.coverageClass)).toEqual([undefined]);
    expect(gateOnAuthMethod({ id: "X", title: "t", severity: "Medium", category: "c", taxonomy: "x", location: "l", evidence: "e", impact: "i", fix: "f" } as never, "email", undefined).coverageClass).toBeUndefined();
  });

  it("states a method note without changing the row", () => {
    const doc = document([rows.find((row) => row[0] === "SEC-SCOPE-00")![1]]);
    expect(doc.coverage!.find((row) => row.module === "M1")!.status).toBe("ran");
    expect(doc.coverage!.every((row) => row.notices === undefined)).toBe(true);
  });

  it("gives the three path rows to the module their id names, so another module's notice never lands on M1", () => {
    const m3 = checkUnreadablePaths(["secret/"], "M3-UNREAD-00");
    const doc = document(m3);
    expect(doc.coverage!.map((row) => [row.module, row.status]).filter(([, status]) => status !== "ran")).toEqual([["M3", "partial"]]);
  });
});

describe("M1-EXT-00: source the loader does not read is a population not read, files excluded as generated are an exclusion the report states", () => {
  it("reads the class from what the unread files are, in either order", () => {
    const cases: [string, Finding, CoverageClass][] = [
      ["a source file nobody loaded", only(checkUnreadSourceExtensions(scratch({ "a.ts": "export const a = 1;\n" }), []), "M1-EXT-00"), "core-not-run"],
      ["only a minified file", only(checkUnreadSourceExtensions(scratch({ "vendor.min.js": "var a=1;\n" }), []), "M1-EXT-00"), "optional-scope"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, row]) => [label, row.coverageClass])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });
});

describe("DEP-OSV-00 stays undeclared: the inventory drops a manifest it refused to read, so no branch is a measured fact (GitLab#3072)", () => {
  it("declares no class for any status or inventory", () => {
    const assessment = (status: OsvAssessment["status"], inputs: unknown[]): OsvAssessment => ({ schema: 1, inventory: { inputs }, status, invocations: [], reason: "r", provenance: "p", falsifier: "f" }) as unknown as OsvAssessment;
    const read = [{ path: "package.json", disposition: "not-applicable" }];
    for (const status of ["assessed", "partial", "not-assessed", "not-applicable"] as const) for (const inputs of [[], read]) expect(osvUnavailableFinding(assessment(status, inputs)).coverageClass, `${status} ${inputs.length}`).toBeUndefined();
  });
});

describe("SB-DRIFT-00 and SB-DRIFT-COLUMNS-00: a full comparison states what the method cannot see, a missing or partial one is not assessed", () => {
  const migrations = [{ file: "supabase/migrations/001.sql", sql: "create table public.a (id int not null);\nalter table public.a enable row level security;\n" }];
  const tables = [{ schema: "public", name: "a", rlsEnabled: true, extensionOwned: false }];
  const columns = [{ schema: "public", table: "a", name: "id", notNull: true }];
  const full = { schemas: [{ schema: "public", status: "queried" as const }], queriesAttempted: 1, queriesCompleted: 1 };
  const partial = { schemas: [{ schema: "public", status: "queried" as const }, { schema: "private", status: "unassessed" as const, reason: "no USAGE" }], queriesAttempted: 2, queriesCompleted: 1 };
  const drift = (rows: Finding[]) => only(rows, "SB-DRIFT-00").coverageClass;
  const columnDrift = (rows: Finding[]) => only(rows, "SB-DRIFT-COLUMNS-00").coverageClass;

  it("table drift: compared in full, not compared, and compared with a schema unassessed", () => {
    const cases: [string, () => CoverageClass | undefined, CoverageClass][] = [
      ["full", () => drift(checkMigrationDrift(tables, [], migrations, undefined, full)), "method-limit"],
      ["no migrations", () => drift(checkMigrationDrift(tables, [], [])), "core-not-run"],
      ["partial scope", () => drift(checkMigrationDrift(tables, [], migrations, undefined, partial)), "core-not-run"],
      ["reason given", () => drift(checkMigrationDrift(tables, [], migrations, "catalog not read", full)), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, run]) => [label, run()])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });

  it("column drift: compared in full, not compared, and compared with a schema unassessed", () => {
    const cases: [string, () => CoverageClass | undefined, CoverageClass][] = [
      ["full", () => columnDrift(checkColumnDrift(columns, tables, migrations, undefined, full)), "method-limit"],
      ["no migrations", () => columnDrift(checkColumnDrift(columns, tables, [])), "core-not-run"],
      ["partial scope", () => columnDrift(checkColumnDrift(columns, tables, migrations, undefined, partial)), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, run]) => [label, run()])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });
});

describe("M1-IMPORTGRAPH-00: a missing repo-local edge is core, bare imports nothing declares are proportionate, a degraded alias table that cost none is a method note", () => {
  const dropped = [{ path: "src/a.ts", text: "import { x } from \"./missing\";\nexport const a = x;\n" }];
  const degraded = [
    { path: "package.json", text: JSON.stringify({ name: "root", workspaces: ["packages/*"] }) },
    { path: "packages/lib/package.json", text: JSON.stringify({ name: "@w/lib" }) },
    { path: "src/a.ts", text: "export const a = 1;\n" },
  ];
  // `edges` resolved imports of ./b, and `bare` imports of packages no manifest declares.
  const bareImports = (edges: number, bare: number) => [
    { path: "src/b.ts", text: "export const b = 1;\n" },
    ...Array.from({ length: edges }, (_, i) => ({ path: `src/e${i}.ts`, text: "import { b } from \"./b\";\nexport const e = b;\n" })),
    ...Array.from({ length: bare }, (_, i) => ({ path: `src/p${i}.ts`, text: `import x from "undeclared-package-${i}";\nexport const p = x;\n` })),
  ];
  it("reads the class from the kind and the share of the dropped imports, in either order", () => {
    const cases: [string, Finding[], CoverageClass][] = [
      ["a repo-local import that resolved to nothing", importGraphNotAssessedRows(dropped), "core-not-run"],
      ["a degraded alias table, no edge lost", importGraphNotAssessedRows(degraded), "method-limit"],
      ["1 undeclared package of 100 edges", importGraphNotAssessedRows(bareImports(99, 1)), "method-limit"],
      ["10 undeclared packages of 1000 edges (the count bound)", importGraphNotAssessedRows(bareImports(990, 10)), "method-limit"],
      ["11 undeclared packages of 1000 edges", importGraphNotAssessedRows(bareImports(989, 11)), "core-not-run"],
      ["6 undeclared packages of 100 edges", importGraphNotAssessedRows(bareImports(94, 6)), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, rows]) => [label, rows.map((row) => row.coverageClass)])).toEqual(order.map(([label, , expected]) => [label, [expected]]));
  });
});

// GitLab#3076 (operator ruling 2026-12-18): source in a language or file kind a module has no rules for is proportionate, exactly
// like Semgrep: at most 5% of the module's source files AND at most 10 files is a method limit that names the files, above either
// bound it is a core step not run, and a layer the target does not hold produces no row.
describe("M1-LANG-00, M1-SFC-00 and the M5 and M6 source-coverage rows are proportionate (GitLab#3076)", () => {
  const order2 = <T,>(cases: T[]): T[][] => [cases, [...cases].reverse()];
  const typescript = (count: number): Record<string, string> => Object.fromEntries(Array.from({ length: count }, (_, i) => [`src/f${i}.ts`, `export const v${i} = ${i};\n`]));
  const others = (count: number, ext: string, dir = "svc"): Record<string, string> => Object.fromEntries(Array.from({ length: count }, (_, i) => [`${dir}/x${i}.${ext}`, "x\n"]));
  const lang = (ts: number, py: number): Finding => only(checkUnanalysedLanguages(scratch({ ...typescript(ts), ...others(py, "py") })), "M1-LANG-00");
  const sfc = (ts: number, vue: number): Finding => only(checkUnassessedSfcFiles(scratch({ ...typescript(ts), ...others(vue, "vue", "ui") })), "M1-SFC-00");
  const sources = (ts: number, extra: Record<string, number>) => [
    ...Array.from({ length: ts }, (_, i) => ({ path: `src/f${i}.ts`, text: `export const v${i} = ${i};\n` })),
    ...Object.entries(extra).flatMap(([ext, count]) => Array.from({ length: count }, (_, i) => ({ path: `lib/${ext}/x${i}.${ext}`, text: "x\n" }))),
  ];
  const coverageRows = (rows: Finding[]) => rows.filter((f) => f.id.includes("SOURCE-COVERAGE"));
  // `count` files of one language beside `ts` TypeScript files: the cases of each bound, with the class the text must agree with.
  const bounds = (row: (ts: number, n: number) => Finding): [string, Finding, CoverageClass][] => [
    ["1 of 41 (2.4%)", row(40, 1), "method-limit"],
    ["2 of 40 (5%, the share boundary)", row(38, 2), "method-limit"],
    ["3 of 40 (7.5%)", row(37, 3), "core-not-run"],
    ["10 of 1010 (1%, the count boundary)", row(1000, 10), "method-limit"],
    ["11 of 1011 (1.1%, over the count bound alone)", row(1000, 11), "core-not-run"],
    ["10 of 200 (5% and 10, both boundaries)", row(190, 10), "method-limit"],
    ["4 of 4 (every file)", row(0, 4), "core-not-run"],
    ["12 of 12 (every file, over both bounds)", row(0, 12), "core-not-run"],
  ];

  it.each([["M1-LANG-00", lang, "a Python file"], ["M1-SFC-00", sfc, "a Vue file"]] as const)("%s reads the class from the share and the count of the files it counts, in either order, and its text agrees", (_id, row, what) => {
    const cases = bounds(row);
    for (const order of order2(cases)) expect(order.map(([label, finding]) => [label, finding.coverageClass])).toEqual(order.map(([label, , expected]) => [label, expected]));
    const [one, share, over, count, countOver, both, all, allOver] = cases.map(([, finding]) => finding);
    expect(one!.evidence).toContain("at or below both, so this is a limit of the method and the module stays assessed");
    expect(share!.evidence).toContain("(5%) against the share bound of 5% and the count bound of 10: at or below both");
    expect(over!.evidence).toContain("the share bound is exceeded, so the module reads partial");
    expect(countOver!.evidence).toContain("the count bound is exceeded, so the module reads partial");
    expect(all!.evidence).toContain("the share bound is exceeded");
    expect(allOver!.evidence).toContain("both bounds are exceeded");
    // The row's own impact says which case it is, and the files are named only where the note is a method limit.
    for (const finding of [one, share, count, both]) { expect(finding!.impact, what).toContain("stays assessed"); expect(finding!.evidence).toContain("The files:"); }
    for (const finding of [over, countOver, all, allOver]) { expect(finding!.impact, what).toContain("M1 reads partial"); expect(finding!.evidence).not.toContain("The files:"); }
    expect(count!.evidence).toMatch(/The files: .*x9\./);
  });

  it("M1-LANG-00 and M1-SFC-00 keep M1 Assessed within the bounds and make it Partial above them, in the assembled document", () => {
    for (const row of [lang, sfc]) {
      const within = document([row(38, 2)]);
      const above = document([row(37, 3)]);
      expect([within, above].map((doc) => doc.coverage!.find((r) => r.module === "M1")!.status)).toEqual(["ran", "partial"]);
      expect(within.coverage!.every((r) => r.notices === undefined)).toBe(true);
      expect(validateFindings(within).ok && validateFindings(above).ok).toBe(true);
    }
  });

  it("M1-LANG-00 counts every language together and every language's files named, so a few of each is judged on the sum", () => {
    const mixed = (py: number, go: number) => only(checkUnanalysedLanguages(scratch({ ...typescript(100), ...others(py, "py"), ...others(go, "go", "api") })), "M1-LANG-00");
    expect([mixed(3, 2).coverageClass, mixed(3, 3).coverageClass]).toEqual(["method-limit", "core-not-run"]);
    expect(mixed(3, 2).evidence).toContain("5 of the 105 source files M1 recognises");
  });

  it("the M6 rows read one class for every language the module has no classifier for, from the sum of their files", () => {
    // M6 examines JavaScript/TypeScript only; each language below has its own row.
    const cases: [string, Record<string, number>, number, CoverageClass][] = [
      ["5 languages of 2 files = 10 of 1010", { py: 2, go: 2, rs: 2, cs: 2, c: 2 }, 1000, "method-limit"],
      ["6 languages of 2 files = 12 of 1012: no one language is over a bound, the sum is", { py: 2, go: 2, rs: 2, cs: 2, c: 2, cpp: 2 }, 1000, "core-not-run"],
      ["one language, 2 of 40", { py: 2 }, 38, "method-limit"],
      ["one language, 3 of 40", { py: 3 }, 37, "core-not-run"],
    ];
    for (const order of order2(cases)) for (const [label, extra, ts, expected] of order) {
      const rows = detectM6PolyglotCoverageFindings(sources(ts, extra));
      expect(rows.map((f) => [label, f.id, f.coverageClass])).toEqual(rows.map((f) => [label, f.id, expected]));
      expect(rows.length).toBe(Object.keys(extra).length);
    }
    const method = detectM6PolyglotCoverageFindings(sources(38, { py: 2 }))[0]!;
    expect(method.evidence).toContain("2 of the 40 product source files M6 identified (5%) are in a language it has no classifier for against the share bound of 5% and the count bound of 10: at or below both");
    expect(method.evidence).toMatch(/Identified=2 \([0-9a-f]{64}\); examined=0/);
    expect(method.impact).toContain("stays assessed");
    const core = detectM6PolyglotCoverageFindings(sources(37, { py: 3 }))[0]!;
    expect(core.evidence).toContain("the share bound is exceeded");
    expect(core.impact).toContain("M6 reads partial");
  });

  it("the M5 rows of languages with no classifier (csharp, c, cpp) read the proportionate class, and the bounded Python rule set is a method limit whatever its size (GitLab#3135)", () => {
    const rows = (ts: number, extra: Record<string, number>) => coverageRows(detectM5PolyglotQualityAndCoverageFindings(sources(ts, extra)));
    expect(rows(38, { cs: 2 }).map((f) => [f.id, f.coverageClass])).toEqual([["M5-SOURCE-COVERAGE-CSHARP", "method-limit"]]);
    expect(rows(37, { cs: 3 }).map((f) => [f.id, f.coverageClass])).toEqual([["M5-SOURCE-COVERAGE-CSHARP", "core-not-run"]]);
    expect(rows(1000, { cs: 10 })[0]!.coverageClass).toBe("method-limit");
    expect(rows(1000, { cs: 11 })[0]!.coverageClass).toBe("core-not-run");
    // c and cpp together: 6 of 106 is above the share bound although each language holds 3.
    expect(rows(100, { c: 3, cpp: 3 }).map((f) => [f.id, f.coverageClass]).sort()).toEqual([["M5-SOURCE-COVERAGE-C", "core-not-run"], ["M5-SOURCE-COVERAGE-CPP", "core-not-run"]]);
    // Python is examined by a bounded rule set, so none of its files is unexamined: 40 Python files are no part of the gap, and the row is a method note at any size.
    expect(rows(1000, { py: 40, cs: 1 }).map((f) => [f.id, f.coverageClass]).sort()).toEqual([["M5-SOURCE-COVERAGE-CSHARP", "method-limit"], ["M5-SOURCE-COVERAGE-PYTHON", "method-limit"]]);
    expect(rows(0, { py: 5 }).map((f) => [f.id, f.coverageClass])).toEqual([["M5-SOURCE-COVERAGE-PYTHON", "method-limit"]]);
  });

  it("the M5 and M6 rows keep the module Assessed within the bounds and Partial above them, in the assembled document", () => {
    for (const rows of [(ts: number, n: number) => detectM6PolyglotCoverageFindings(sources(ts, { py: n })), (ts: number, n: number) => coverageRows(detectM5PolyglotQualityAndCoverageFindings(sources(ts, { cs: n })))]) {
      const module = rows(38, 2)[0]!.id.slice(0, 2);
      const within = document(rows(38, 2));
      const above = document(rows(37, 3));
      expect([within, above].map((doc) => doc.coverage!.find((r) => r.module === module)!.status)).toEqual(["ran", "partial"]);
    }
  });

  it("lists exactly the rows of the layers a target holds, and no row for a layer it does not", () => {
    const present = sources(0, { py: 1, c: 1 });
    expect(coverageRows(detectM5PolyglotQualityAndCoverageFindings(present)).map((f) => [f.id, f.coverageClass]).sort()).toEqual([["M5-SOURCE-COVERAGE-C", "core-not-run"], ["M5-SOURCE-COVERAGE-PYTHON", "method-limit"]]);
    expect(detectM6PolyglotCoverageFindings(present).map((f) => [f.id, f.coverageClass]).sort()).toEqual([["M6-SOURCE-COVERAGE-C", "core-not-run"], ["M6-SOURCE-COVERAGE-PYTHON", "core-not-run"]]);
    expect(checkUnanalysedLanguages(scratch({ "svc/app.py": "print(1)\n" })).map((f) => [f.id, f.coverageClass])).toEqual([["M1-LANG-00", "core-not-run"]]);
    expect(checkUnassessedSfcFiles(scratch({ "src/A.vue": "<template></template>\n" })).map((f) => [f.id, f.coverageClass])).toEqual([["M1-SFC-00", "core-not-run"]]);
    // Absent layers: the exact row list is empty for every producer, and one layer's rows do not appear for another's files.
    const onlyTypeScript = sources(5, {});
    expect(coverageRows(detectM5PolyglotQualityAndCoverageFindings(onlyTypeScript)).map((f) => f.id)).toEqual([]);
    expect(detectM6PolyglotCoverageFindings(onlyTypeScript).map((f) => f.id)).toEqual([]);
    expect(checkUnanalysedLanguages(scratch(typescript(5))).map((f) => f.id)).toEqual([]);
    expect(checkUnassessedSfcFiles(scratch(typescript(5))).map((f) => f.id)).toEqual([]);
    expect(checkUnanalysedLanguages(scratch({ ...typescript(5), "ui/A.vue": "<template></template>\n" })).map((f) => f.id)).toEqual([]);
    expect(checkUnassessedSfcFiles(scratch({ ...typescript(5), "svc/app.py": "print(1)\n" })).map((f) => f.id)).toEqual([]);
    expect(detectM6PolyglotCoverageFindings(sources(5, { cs: 1 })).map((f) => f.id)).toEqual(["M6-SOURCE-COVERAGE-CSHARP"]);
    expect(coverageRows(detectM5PolyglotQualityAndCoverageFindings(sources(5, { go: 1 }))).map((f) => f.id)).toEqual(["M5-SOURCE-COVERAGE-GO"]);
  });
});

describe("SUP-SCOPE-00: a complete inventory states what the method reads, an incomplete one or unread range sources are a population not assessed", () => {
  const scope = (completeness: "complete" | "incomplete", unread: number) => ({
    candidates: [], source: "package-lock.json", completeness, note: "n", direct: 0, transitive: 0,
    rangeScopes: [{ schemaVersion: 1, source: "package-lock.json", format: "package-lock", sourceVersion: "3", status: "read", edges: [], examined: 1, unread, unsupported: 0, excluded: { root: 0, workspace: 0, link: 0, peer: 0 }, detail: "d" }],
    declaredFrom: { manifests: 1, source: "package.json", unresolvedGlobs: [], unreadable: [] },
  }) as never;
  const row = (completeness: "complete" | "incomplete", unread: number) => supplyChainScopeFinding({ license: scope(completeness, unread), treeNames: 1, declaredNames: 1, workspaceInternalNames: [] }).coverageClass;
  it("reads the class from the inventory's completeness and the unread count", () => {
    const cases: [string, CoverageClass | undefined, CoverageClass][] = [
      ["complete", row("complete", 0), "method-limit"],
      ["incomplete", row("incomplete", 0), "core-not-run"],
      ["unread range source", row("complete", 2), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, actual]) => [label, actual])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });
});

describe("SEM-SCOPE-00 and SEM-ERR-00: files semgrep did not scan or errored on are proportionate (GitLab#3054)", () => {
  const files = (count: number): Record<string, string> => Object.fromEntries(Array.from({ length: count }, (_, i) => [`f${i}.ts`, `export const v${i} = ${i};\n`]));
  const scopeRow = (total: number, unscanned: number): Finding => {
    const dir = scratch(files(total));
    const scanned = Array.from({ length: total - unscanned }, (_, i) => join(dir, `f${i}.ts`));
    return only(semgrepScopeFinding(dir, { paths: { scanned } }), "SEM-SCOPE-00");
  };
  const errorRow = (total: number, errored: number, extra: Partial<Parameters<typeof semgrepErrorFinding>[1]> = {}): Finding => {
    const dir = scratch(files(total));
    const scanned = Array.from({ length: total }, (_, i) => join(dir, `f${i}.ts`));
    const errors = Array.from({ length: errored }, (_, i) => ({ path: join(dir, `f${i}.ts`), type: "Syntax error", message: "m" }));
    return only(semgrepErrorFinding(dir, { paths: { scanned }, errors, ...extra }), "SEM-ERR-00");
  };
  // The production shape: every run goes through mergeSemgrepFamilyOutputs with the target root, which writes the error paths of the
  // census with a placeholder for the root and paths.scanned as absolute paths.
  const mergedErrorRow = (total: number, errored: number): Finding => {
    const dir = scratch(files(total));
    const scanned = Array.from({ length: total }, (_, i) => join(dir, `f${i}.ts`));
    const errors = Array.from({ length: errored }, (_, i) => ({ path: join(dir, `f${i}.ts`), type: "Syntax error", message: "m" }));
    const merged = mergeSemgrepFamilyOutputs([{ family: "a", output: { results: [], errors, paths: { scanned, skipped: [] }, time: { rules: ["a"], fixpoint_timeouts: [] } }, cache: "miss", key: "a", unitsExamined: total }], dir);
    return only(semgrepErrorFinding(dir, merged), "SEM-ERR-00");
  };
  const order2 = <T,>(cases: T[]): T[][] => [cases, [...cases].reverse()];

  it("SEM-SCOPE-00: at or below 5% of the analysable files and 10 files is a method note; either bound exceeded is not assessed; the row states both bounds", () => {
    const cases: [string, Finding, CoverageClass][] = [
      ["1 of 40 (2.5%)", scopeRow(40, 1), "method-limit"],
      ["2 of 40 (5%, the share boundary)", scopeRow(40, 2), "method-limit"],
      ["3 of 40 (7.5%)", scopeRow(40, 3), "core-not-run"],
      ["10 of 1000 (1%, the count boundary)", scopeRow(1000, 10), "method-limit"],
      ["11 of 1000 (1.1%, over the count bound)", scopeRow(1000, 11), "core-not-run"],
      ["4 of 4 (every file)", scopeRow(4, 4), "core-not-run"],
    ];
    for (const order of order2(cases)) expect(order.map(([label, row]) => [label, row.coverageClass])).toEqual(order.map(([label, , expected]) => [label, expected]));
    expect(cases[1]![1].evidence).toContain("2 of the 40 JS/TS source files the pass targeted (5%) against the share bound of 5% and the count bound of 10: at or below both");
    expect(cases[2]![1].evidence).toContain("the share bound is exceeded");
    expect(cases[4]![1].evidence).toContain("the count bound is exceeded");
    expect(cases[1]![1].evidence).toContain("f39.ts");
    // The row's own text agrees with its class.
    expect(cases[1]![1].impact).toContain("limit of the pass");
    expect(cases[2]![1].impact).toContain("means nothing was looked for");
  });

  it("SEM-ERR-00: the share and the count of unique affected files decide the class, and a share that is not known is not assessed", () => {
    const cases: [string, Finding, CoverageClass][] = [
      ["5 of 100 (the share boundary)", errorRow(100, 5), "method-limit"],
      ["6 of 100", errorRow(100, 6), "core-not-run"],
      ["10 of 200 (both boundaries)", errorRow(200, 10), "method-limit"],
      ["11 of 200 (both exceeded)", errorRow(200, 11), "core-not-run"],
      ["10 of 1000 (the count boundary)", errorRow(1000, 10), "method-limit"],
      ["11 of 1000 (the count bound alone)", errorRow(1000, 11), "core-not-run"],
      ["0 errors, 1 skip of 40 (2.5%)", (() => { const dir = scratch(files(40)); return only(semgrepErrorFinding(dir, { paths: { scanned: Array.from({ length: 39 }, (_, i) => join(dir, `f${i}.ts`)), skipped: [{ path: join(dir, "f39.ts"), reason: "size" }] } }), "SEM-ERR-00"); })(), "method-limit"],
      ["an error naming no file", errorRow(20, 0, { errors: [{ type: "Syntax error", message: "m" }] }), "core-not-run"],
      ["no scanned-path list", errorRow(20, 1, { paths: undefined }), "core-not-run"],
    ];
    for (const order of order2(cases)) expect(order.map(([label, row]) => [label, row.coverageClass])).toEqual(order.map(([label, , expected]) => [label, expected]));
    expect(cases[0]![1].evidence).toContain("5 of the 100 files semgrep scanned (the pass's own list, any language) (5%) against the share bound of 5% and the count bound of 10: at or below both");
    expect(cases[5]![1].evidence).toContain("the count bound is exceeded");
    expect(cases[7]![1].evidence).toContain("names no file");
  });

  it("SEM-ERR-00 through the production merge counts each file once, in the denominator and the text", () => {
    const over = mergedErrorRow(400, 21);
    expect(over.coverageClass).toBe("core-not-run");
    expect(over.evidence).toContain("21 of the 400 files semgrep scanned");
    expect(over.evidence).not.toContain("421");
    // 10 of 190 is 5.26%: counted twice it would read 10 of 200, exactly 5%, and flip to a method note.
    const justOver = mergedErrorRow(190, 10);
    expect(justOver.coverageClass).toBe("core-not-run");
    expect(justOver.evidence).toContain("10 of the 190 files semgrep scanned");
    const at = mergedErrorRow(180, 9);
    expect(at.coverageClass).toBe("method-limit");
    expect(at.evidence).toContain("9 of the 180 files semgrep scanned");
  });

  it("decoy files do not dilute the count bound: 11 failing files beside 1000 trivial ones is not assessed", () => {
    expect(errorRow(1011, 11).coverageClass).toBe("core-not-run");
  });

  it("a method-limit row keeps M1 Assessed and an above-bound row makes it Partial, in the assembled document", () => {
    const within = document([scopeRow(40, 2)]);
    const above = document([scopeRow(40, 3)]);
    expect([within, above].map((doc) => doc.coverage!.find((row) => row.module === "M1")!.status)).toEqual(["ran", "partial"]);
    expect(validateFindings(within).ok && validateFindings(above).ok).toBe(true);
  });

  it("SEM-00, the pass that did not run, is core-not-run whatever the counts", () => {
    expect(semgrepUnavailableFinding("missing").coverageClass).toBe("core-not-run");
  });
});

// GitLab#3216 (operator ruling 2026-12-20): a row about an input the run was never given reads "not assessed in this run" and keeps M1
// Assessed; the same row about an input the run was given and could not use is a step that did not run, and M1 reads Partial.
describe("SEC-TH-GH-00: no git history supplied is optional scope, a repository git would not read is a step that did not run", () => {
  const rows: [string, Finding, CoverageClass][] = [
    ["a target that is not a repository root", gitHistoryNotSuppliedFinding(), "optional-scope"],
    ["a repository git refused to read", gitHistorySecretsUnavailableFinding("git refused to read the repository (dubious ownership), so git history was not scanned"), "core-not-run"],
    ["a git that would lazy-fetch the client's source", gitHistorySecretsUnavailableFinding("the installed git lazy-fetches; TruffleHog's clone was not started", "Re-run on a newer git."), "core-not-run"],
  ];
  it.each([rows, [...rows].reverse()])("reads each cause's class, whatever the order", (...order) => {
    expect(order.map(([label, finding]) => [label, finding.id, finding.coverageClass])).toEqual(order.map(([label, , expected]) => [label, "SEC-TH-GH-00", expected]));
  });
  it("lists the optional row on a document whose M1 stays Assessed, and the core rows on one that reads Partial", () => {
    const status = (finding: Finding) => {
      const doc = document([finding]);
      const m1 = doc.coverage!.find((row) => row.module === "M1")!;
      expect(validateFindings(doc).ok).toBe(true);
      return [m1.status, m1.notices?.map((notice) => notice.class)];
    };
    expect(status(rows[0]![1])).toEqual(["ran", ["optional-scope"]]);
    expect(status(rows[1]![1])).toEqual(["partial", ["core-not-run"]]);
    expect(status(rows[2]![1])).toEqual(["partial", ["core-not-run"]]);
  });
  it("says in the optional row what supplying the history would add", () => {
    const row = gitHistoryNotSuppliedFinding();
    expect(row.title).toContain("not assessed in this run");
    expect(row.fix).toContain("full git checkout");
    expect(row.fix).toContain("earlier versions of every file");
  });
});

describe("SUP-LICENSE-00 and SUP-SCOPE-00: no lockfile is optional scope, a lockfile that was not read in full is a step that did not run", () => {
  const manifest = JSON.stringify({ name: "x", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } });
  const covered = { denied: 0, misses: 0, unresolved: 0, population: 1, requests: 1 };
  const situations: [string, Record<string, string>][] = [
    ["a manifest and no lockfile", { "package.json": manifest }],
    ["a manifest and a lockfile that does not parse", { "package.json": manifest, "package-lock.json": "{ not json" }],
    ["a manifest and a lockfile of a manager Harvey has no parser for", { "package.json": manifest, "bun.lockb": "binary" }],
  ];
  const classes = (files: Record<string, string>, outcomes = covered) => {
    const scope = licenseScope(scratch(files));
    return { absent: scope.lockfileAbsent === true, license: licenseCoverageFinding([], "no verdict", scope, outcomes).coverageClass, scope: supplyChainScopeFinding({ license: scope, treeNames: 1, declaredNames: 1, workspaceInternalNames: [] }).coverageClass };
  };
  it.each([situations, [...situations].reverse()])("reads each situation's class from whether a lockfile is there, whatever the order", (...order) => {
    expect(order.map(([label, files]) => [label, classes(files)])).toEqual(order.map(([label]) => [label, label === situations[0]![0]
      ? { absent: true, license: "optional-scope", scope: "optional-scope" }
      : { absent: false, license: "core-not-run", scope: "core-not-run" }]));
  });
  it("keeps a lookup the run skipped or refused, and a share of misses over the bound, as a step that did not run even with no lockfile", () => {
    const files = situations[0]![1];
    expect(classes(files, { ...covered, denied: 1 }).license).toBe("core-not-run");
    expect(classes(files, { denied: 0, misses: 9, unresolved: 0, population: 10, requests: 10 }).license).toBe("core-not-run");
    expect(classes(files, { denied: 0, misses: 0, unresolved: 0, population: 10, requests: 10 }).license).toBe("optional-scope");
  });
  it("lists the optional rows on a document whose M1 stays Assessed, with the words that say what a lockfile would add", () => {
    const scope = licenseScope(scratch(situations[0]![1]));
    const rowsOf = [licenseCoverageFinding([], "no verdict", scope, covered), supplyChainScopeFinding({ license: scope, treeNames: 1, declaredNames: 1, workspaceInternalNames: [] })];
    const doc = document(rowsOf);
    expect(doc.coverage!.find((row) => row.module === "M1")).toMatchObject({ status: "ran", notices: [expect.objectContaining({ class: "optional-scope" }), expect.objectContaining({ class: "optional-scope" })] });
    expect(validateFindings(doc).ok).toBe(true);
    expect(rowsOf[0]!.title).toContain("no lockfile was supplied");
    expect(rowsOf[0]!.evidence).toContain("a lockfile would add every package reached through them");
    expect(rowsOf[1]!.evidence).toContain("a committed lockfile would add every package reached through the declared ones");
  });
});

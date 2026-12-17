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
import { architectureFindings } from "./scan/mechanical-architecture.js";
import { checkUnadmittedTargetPaths, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { detectM5PolyglotQualityAndCoverageFindings, detectM6PolyglotCoverageFindings } from "./scan/polyglot-quality.js";
import { checkRuntimeVersions } from "./scan/runtime-version.js";
import { deterministicSecretCandidateScopeFinding, gitHistorySecretsUnavailableFinding, gitleaksAllowlistDisclosure, gitleaksUnavailableFinding, secretScanScopeFinding, truffleHogUnavailableFinding } from "./scan/secrets.js";
import { crossFileGuardListUnreadFinding, crossFilePathBuilderUncheckedFinding, semgrepErrorFinding, semgrepPinnedRuleExclusionFindings, semgrepScopeFinding, semgrepSuppressionFinding, semgrepUnavailableFinding } from "./scan/semgrep.js";
import { checkColumnDrift } from "./scan/supabase-column-drift.js";
import { checkMigrationDrift } from "./scan/supabase-drift.js";
import { checkUnreadSqlSurfaces } from "./scan/supabase-static.js";
import { licenseCoverageFinding, slopsquatCoverageFinding, supplyChainScopeFinding } from "./scan/supply-chain.js";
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
const classOf = (findings: Finding[], id: string): CoverageClass | undefined => only(findings, id).coverageClass;

describe("a producer that is called once for one situation declares that situation's class", () => {
  const dir = scratch({ "a.ts": "export const a = 1;\n", "b.ts": "export const b = 1;\n" });
  const rows: [string, Finding, CoverageClass][] = [
    ["SEC-GL-ALLOW-00", gitleaksAllowlistDisclosure([{ file: "a.ts", rule: "r", reason: "sample-path" }])!, "method-limit"],
    ["SEC-TH-00", truffleHogUnavailableFinding("missing"), "core-not-run"],
    ["SEC-SCOPE-00", secretScanScopeFinding("paid"), "method-limit"],
    ["SEC-CI-CANDIDATE-00", deterministicSecretCandidateScopeFinding("id"), "core-not-run"],
    ["SEC-GL-00", gitleaksUnavailableFinding("missing"), "core-not-run"],
    ["SEC-TH-GH-00", gitHistorySecretsUnavailableFinding("not a repository"), "core-not-run"],
    ["SEM-SUPPRESS-00", only(semgrepSuppressionFinding([{ check_id: "r", path: join(dir, "a.ts"), start: { line: 1 } }], dir), "SEM-SUPPRESS-00"), "method-limit"],
    ["SEM-SCOPE-02", only(crossFilePathBuilderUncheckedFinding({ files: ["a.ts"], reasons: ["r"], reported: 1 }), "SEM-SCOPE-02"), "core-not-run"],
    ["SEM-SCOPE-01", only(crossFileGuardListUnreadFinding(["a.ts"]), "SEM-SCOPE-01"), "core-not-run"],
    ["SEM-SCOPE-00", only(semgrepScopeFinding(dir, { paths: { scanned: [] } }), "SEM-SCOPE-00"), "core-not-run"],
    ["SEM-ERR-00", only(semgrepErrorFinding(dir, { errors: [{ path: join(dir, "a.ts"), type: "Syntax error", message: "m" }] }), "SEM-ERR-00"), "core-not-run"],
    ["SEM-PIN-00", only(semgrepPinnedRuleExclusionFindings([{ ruleId: "r", family: "f", packs: ["p"], admittedSemanticSha256: ["a"], observedSemanticSha256: "b" }]), "SEM-PIN-00"), "core-not-run"],
    ["SEM-00", semgrepUnavailableFinding("missing"), "core-not-run"],
    ["DEP-NEXT-EOL-01", only(checkWorkspaceNextEol([{ manifest: "apps/a/package.json", specifier: "latest" }], undefined, false), "DEP-NEXT-EOL-01"), "core-not-run"],
    ["DEP-REACH-00", unrankedCveDisclosure(2), "core-not-run"],
    ["SUP-SLOPSQUAT-00", slopsquatCoverageFinding(["x"], "registry returned HTTP 503"), "core-not-run"],
    ["SUP-LICENSE-00", licenseCoverageFinding(["x"], "no verdict"), "core-not-run"],
    ["RUNTIME-VERSION-00", only(checkRuntimeVersions(dir, []), "RUNTIME-VERSION-00"), "core-not-run"],
    ["M1-PATH-00", only(checkUnadmittedTargetPaths(["a\\b.ts"]), "M1-PATH-00"), "core-not-run"],
    ["M1-ALIAS-00", only(checkUnassessedAliases([{ path: "l", kind: "symlink", reason: "leaves the tree" } as never]), "M1-ALIAS-00"), "core-not-run"],
    ["M1-UNREAD-00", only(checkUnreadablePaths(["secret/"]), "M1-UNREAD-00"), "core-not-run"],
    ["M1-WIDE-00", only(checkWideDirectories([{ path: "wide/", reason: "too wide" }]), "M1-WIDE-00"), "core-not-run"],
    ["MECH-DEEP-NESTING-00", only(detectUnwalkableSourceFindings([{ path: "deep.ts", reason: "nested" } as never]), "MECH-DEEP-NESTING-00"), "core-not-run"],
    ["MECH-DEEP-NESTING-x-00", only(detectUnwalkableSourceFindings([], "MECH-DEEP-NESTING-00", [{ detector: "x", selectedFiles: 3 }]), "MECH-DEEP-NESTING-x-00"), "core-not-run"],
    ["M1-EXT-00", only(checkUnreadSourceExtensions(dir, []), "M1-EXT-00"), "core-not-run"],
    ["INFRA-SCOPE-00", only(checkInfrastructureScope(scratch({ Dockerfile: "FROM node\n" })), "INFRA-SCOPE-00"), "optional-scope"],
    ["M1-LANG-00", only(checkUnanalysedLanguages(scratch({ "svc/app.py": "print(1)\n" })), "M1-LANG-00"), "core-not-run"],
    ["M1-ARCH-PRISMA", only(architectureFindings("prisma"), "M1-ARCH-PRISMA"), "not-applicable"],
    ["M1-ARCH-DRIZZLE", only(architectureFindings("drizzle"), "M1-ARCH-DRIZZLE"), "core-not-run"],
    ["M1-ARCH-KNEX", only(architectureFindings("knex"), "M1-ARCH-KNEX"), "core-not-run"],
    ["DEP-OSV-00 (the scanner did not run)", osvUnavailableFinding("osv-scanner is missing"), "core-not-run"],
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

  it("keeps M1 Assessed and lists the layer the app does not hold as not applicable", () => {
    const doc = document(architectureFindings("prisma"));
    const m1 = doc.coverage!.find((row) => row.module === "M1")!;
    expect(m1.status).toBe("ran");
    expect(m1.notices).toEqual([expect.objectContaining({ id: "M1-ARCH-PRISMA", class: "not-applicable" })]);
    expect(validateFindings(doc).ok).toBe(true);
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

describe("DEP-OSV-00: an assessed run that left out only first-party metadata is a method note, no applicable dependency population is not applicable, anything less is a population not assessed", () => {
  const assessment = (status: OsvAssessment["status"]): OsvAssessment => ({ schema: 1, inventory: { inputs: [] }, status, invocations: [], reason: "r", provenance: "p", falsifier: "f" }) as unknown as OsvAssessment;
  it("reads the class from the assessment's own status, in either order", () => {
    const statuses: OsvAssessment["status"][] = ["assessed", "partial", "not-assessed", "not-applicable"];
    for (const order of [statuses, [...statuses].reverse()]) {
      expect(order.map((status) => [status, osvUnavailableFinding(assessment(status)).coverageClass])).toEqual(order.map((status) => [status, status === "assessed" ? "method-limit" : status === "not-applicable" ? "not-applicable" : "core-not-run"]));
    }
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
      ["a supplied path with no migration files", () => drift(checkMigrationDrift(tables, [], [], undefined, undefined, true)), "not-applicable"],
      ["partial scope", () => drift(checkMigrationDrift(tables, [], migrations, undefined, partial)), "core-not-run"],
      ["reason given", () => drift(checkMigrationDrift(tables, [], migrations, "catalog not read", full)), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, run]) => [label, run()])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });

  it("column drift: compared in full, not compared, and compared with a schema unassessed", () => {
    const cases: [string, () => CoverageClass | undefined, CoverageClass][] = [
      ["full", () => columnDrift(checkColumnDrift(columns, tables, migrations, undefined, full)), "method-limit"],
      ["no migrations", () => columnDrift(checkColumnDrift(columns, tables, [])), "core-not-run"],
      ["a supplied path with no migration files", () => columnDrift(checkColumnDrift(columns, tables, [], undefined, undefined, true)), "not-applicable"],
      ["partial scope", () => columnDrift(checkColumnDrift(columns, tables, migrations, undefined, partial)), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, run]) => [label, run()])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });
});

describe("M1-SQL-SCOPE-00: a schema surface the static checks did not read is not assessed; seeds and unrelated SQL are scope left out", () => {
  const classFor = (files: Record<string, string>) => classOf(checkUnreadSqlSurfaces(scratch(files)), "M1-SQL-SCOPE-00");
  const migration = "create table public.a (id int not null);\n";
  it("reads the class from which unread files exist, in either order", () => {
    const cases: [string, Record<string, string>, CoverageClass][] = [
      ["a nested Supabase migration", { "nested/supabase/migrations/001.sql": migration }, "core-not-run"],
      ["only a seed and an unrelated query", { "seeds/seed.sql": "insert into a values (1);\n", "reports/q.sql": "select 1;\n" }, "optional-scope"],
      ["a seed beside a nested migration", { "seeds/seed.sql": "insert into a values (1);\n", "nested/supabase/migrations/001.sql": migration }, "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, files]) => [label, classFor(files)])).toEqual(order.map(([label, , expected]) => [label, expected]));
  });
});

describe("M1-IMPORTGRAPH-00: dropped edges are absent from the graph, a degraded alias table that cost none is a method note", () => {
  const dropped = [{ path: "src/a.ts", text: "import { x } from \"./missing\";\nexport const a = x;\n" }];
  const degraded = [
    { path: "package.json", text: JSON.stringify({ name: "root", workspaces: ["packages/*"] }) },
    { path: "packages/lib/package.json", text: JSON.stringify({ name: "@w/lib" }) },
    { path: "src/a.ts", text: "export const a = 1;\n" },
  ];
  it("reads the class from the dropped count", () => {
    expect(importGraphNotAssessedRows(dropped).map((row) => row.coverageClass)).toEqual(["core-not-run"]);
    expect(importGraphNotAssessedRows(degraded).map((row) => row.coverageClass)).toEqual(["method-limit"]);
    expect(importGraphNotAssessedRows(dropped).map((row) => row.coverageClass)).toEqual(["core-not-run"]);
  });
});

describe("M5 and M6 source coverage: a language no classifier examined is not assessed, one a bounded rule set examined in full is a method note", () => {
  const files = [
    { path: "svc/a.py", text: "print(1)\n" },
    { path: "native/a.c", text: "int main(void) { return 0; }\n" },
  ];
  it("gives each row its class from the identified and examined counts", () => {
    const m5 = detectM5PolyglotQualityAndCoverageFindings(files).filter((f) => f.id.includes("SOURCE-COVERAGE"));
    expect(m5.map((f) => [f.id, f.coverageClass])).toEqual(expect.arrayContaining([["M5-SOURCE-COVERAGE-PYTHON", "method-limit"], ["M5-SOURCE-COVERAGE-C", "core-not-run"]]));
    const m6 = detectM6PolyglotCoverageFindings(files);
    expect(m6.map((f) => [f.id, f.coverageClass])).toEqual(expect.arrayContaining([["M6-SOURCE-COVERAGE-PYTHON", "core-not-run"], ["M6-SOURCE-COVERAGE-C", "core-not-run"]]));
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
  const scopeClass = (total: number, unscanned: number): Finding => {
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

  it("SEM-SCOPE-00: at or below 5% of the analysable files is a method note, above it is not assessed, and the row states the threshold and the share", () => {
    const cases: [string, Finding, CoverageClass][] = [
      ["1 of 40 (2.5%)", scopeClass(40, 1), "method-limit"],
      ["2 of 40 (5%, the boundary)", scopeClass(40, 2), "method-limit"],
      ["3 of 40 (7.5%)", scopeClass(40, 3), "core-not-run"],
      ["1 of 4 (25%)", scopeClass(4, 1), "core-not-run"],
      ["4 of 4 (every file)", scopeClass(4, 4), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, row]) => [label, row.coverageClass])).toEqual(order.map(([label, , expected]) => [label, expected]));
    expect(cases[1]![1].evidence).toContain("2 of the 40 files the pass targeted (5%) is at or below the 5% threshold");
    expect(cases[2]![1].evidence).toContain("3 of the 40 files the pass targeted (7.5%) is above the 5% threshold");
    expect(cases[1]![1].evidence).toContain("f39.ts");
  });

  it("SEM-ERR-00: the share of unique affected files decides the class, and a share that cannot be computed is not assessed", () => {
    const cases: [string, Finding, CoverageClass][] = [
      ["1 of 20 (5%, the boundary)", errorRow(20, 1), "method-limit"],
      ["2 of 20 (10%)", errorRow(20, 2), "core-not-run"],
      ["0 errors, 1 skip of 40 (2.5%)", (() => { const dir = scratch(files(40)); return only(semgrepErrorFinding(dir, { paths: { scanned: Array.from({ length: 39 }, (_, i) => join(dir, `f${i}.ts`)), skipped: [{ path: join(dir, "f39.ts"), reason: "size" }] } }), "SEM-ERR-00"); })(), "method-limit"],
      ["an error naming no file", errorRow(20, 0, { errors: [{ type: "Syntax error", message: "m" }] }), "core-not-run"],
      ["no scanned-path list", errorRow(20, 1, { paths: undefined }), "core-not-run"],
    ];
    for (const order of [cases, [...cases].reverse()]) expect(order.map(([label, row]) => [label, row.coverageClass])).toEqual(order.map(([label, , expected]) => [label, expected]));
    expect(cases[0]![1].evidence).toContain("1 of the 20 files the pass targeted (5%) is at or below the 5% threshold");
    expect(cases[3]![1].evidence).toContain("names no file");
  });

  it("a method-limit row keeps M1 Assessed and an above-threshold row makes it Partial, in the assembled document", () => {
    const within = document([scopeClass(40, 2)]);
    const above = document([scopeClass(40, 3)]);
    expect([within, above].map((doc) => doc.coverage!.find((row) => row.module === "M1")!.status)).toEqual(["ran", "partial"]);
    expect(validateFindings(within).ok && validateFindings(above).ok).toBe(true);
  });

  it("SEM-00, the pass that did not run, is core-not-run whatever the counts", () => {
    expect(semgrepUnavailableFinding("missing").coverageClass).toBe("core-not-run");
  });
});

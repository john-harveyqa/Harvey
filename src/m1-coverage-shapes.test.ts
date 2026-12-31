import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { readRecursiveSafe } from "./fs-walk.js";
import { describe, expect, it } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { NOTICE_FALLBACK_ID } from "./coverage-notices.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { checkWorkspaceNextEol, osvUnavailableFinding } from "./scan/dependencies.js";
import { unrankedCveDisclosure } from "./scan/dep-reachability.js";
import { checkUnreadSourceExtensions } from "./scan/ext-coverage.js";
import { importGraphNotAssessedRows } from "./scan/import-graph-scope.js";
import { checkInfrastructureScope } from "./scan/infra-scope.js";
import { checkUnanalysedLanguages } from "./scan/language-coverage.js";
import { architectureFindings } from "./scan/mechanical-architecture.js";
import { checkUnadmittedTargetPaths, checkUnassessedAliases, checkUnreadablePaths, checkWideDirectories } from "./scan/path-identity-coverage.js";
import { detectM5PolyglotQualityAndCoverageFindings, detectM6PolyglotCoverageFindings } from "./scan/polyglot-quality.js";
import { checkRuntimeVersions } from "./scan/runtime-version.js";
import { deterministicSecretCandidateScopeFinding, gitHistoryNotSuppliedFinding, gitHistorySecretsUnavailableFinding, gitleaksAllowlistDisclosure, gitleaksUnavailableFinding, secretScanScopeFinding, truffleHogUnavailableFinding } from "./scan/secrets.js";
import { crossFileGuardListUnreadFinding, crossFilePathBuilderUncheckedFinding, semgrepErrorFinding, semgrepPinnedRuleExclusionFindings, semgrepScopeFinding, semgrepSuppressionFinding, semgrepUnavailableFinding } from "./scan/semgrep.js";
import { checkColumnDrift } from "./scan/supabase-column-drift.js";
import { checkMigrationDrift } from "./scan/supabase-drift.js";
import { licenseCoverageFinding, slopsquatCoverageFinding } from "./scan/supply-chain.js";
import { detectUnwalkableSourceFindings } from "./scan/walk-depth.js";

// GitLab#3042, #3043, #3044 (PR 156 review): a declared notice is applied to the row of its own module and instance, and the runner
// adds the producing runner's instance to its id (`<id>@<instance>`, src/audit-runner.ts). Every M1 row this change declares is tagged
// as the runner of the shape would tag it and assembled beside that shape's coverage rows: none may throw, the document validates, and
// the same id emitted twice with different text does not throw either. The path helpers are shared with M3, M4, M6 and M8 through
// other producers' calls, so their rows are assembled as those runners deliver them.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
type Runner = "M1" | "M3" | "M4" | "M5" | "M6" | "M7" | "M8" | "M9" | "M10";
interface Declared { finding: Finding; runner: Runner }
const APPS = ["apps/web", "apps/api"];
const PROJECTS = ["proj-main", "proj-rag"];

const scratch = (files: Record<string, string>): string => {
  const dir = mkdtempSync(join(tmpdir(), "m1-shapes-"));
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
};
const only = (findings: Finding[], id: string): Finding => findings.filter((finding) => finding.id === id)[0]!;
/** The runner that delivers a detect-static row: M5 to M8 by their taxonomy prefix, every other row through M9 (src/audit-runners.ts). */
const detectStaticRunner = (f: Finding): Runner => (/^(M5|M6|M7|M8) — /.exec(f.taxonomy)?.[1] as Runner | undefined) ?? "M9";

function declaredRows(): Declared[] {
  const dir = scratch({ "a.ts": "export const a = 1;\n", "b.ts": "export const b = 1;\n" });
  const rows: Declared[] = [];
  const add = (runner: Runner | ((f: Finding) => Runner), ...findings: Finding[]) => {
    for (const finding of findings) {
      if (finding.coverageClass === undefined) continue;
      rows.push({ finding: { ...finding, id: rows.some((r) => r.finding.id === finding.id) ? `${finding.id}-x${rows.length}` : finding.id }, runner: typeof runner === "function" ? runner(finding) : runner });
    }
  };
  add("M1", 
gitleaksAllowlistDisclosure([{ file: "a.ts", rule: "r", reason: "sample-path" }])!,
    truffleHogUnavailableFinding("missing"),
    secretScanScopeFinding("paid"),
    deterministicSecretCandidateScopeFinding("id"),
    gitleaksUnavailableFinding("missing"),
    gitHistorySecretsUnavailableFinding("not a repository"),
    gitHistoryNotSuppliedFinding(),
    only(semgrepSuppressionFinding([{ check_id: "r", path: join(dir, "a.ts"), start: { line: 1 } }], dir), "SEM-SUPPRESS-00"),
    only(crossFilePathBuilderUncheckedFinding({ files: ["a.ts"], reasons: ["r"], reported: 1 }), "SEM-SCOPE-02"),
    only(crossFileGuardListUnreadFinding(["a.ts"]), "SEM-SCOPE-01"),
    only(semgrepScopeFinding(dir, { paths: { scanned: [] } }), "SEM-SCOPE-00"),
    only(semgrepErrorFinding(dir, { errors: [{ path: join(dir, "a.ts"), type: "Syntax error", message: "m" }] }), "SEM-ERR-00"),
    only(semgrepPinnedRuleExclusionFindings([{ ruleId: "r", family: "f", packs: ["p"], admittedSemanticSha256: ["a"], observedSemanticSha256: "b" }]), "SEM-PIN-00"),
    semgrepUnavailableFinding("missing"),
    only(checkWorkspaceNextEol([{ manifest: "apps/a/package.json", specifier: "latest" }], undefined, false), "DEP-NEXT-EOL-01"),
    only(checkWorkspaceNextEol([{ manifest: "apps/a/package.json", specifier: "^12.3.4" }], { versions: new Map([["next", "16.5.2"]]), candidates: new Map([["next", ["16.5.2"]]]), source: "package-lock.json" }, false), "DEP-NEXT-EOL-02"),
    unrankedCveDisclosure(2),
    slopsquatCoverageFinding(["x"], "registry returned HTTP 503"),
    licenseCoverageFinding(["x"], "no verdict"),
    only(checkRuntimeVersions(dir, []), "RUNTIME-VERSION-00"),
    only(checkUnadmittedTargetPaths(["a\\b.ts"]), "M1-PATH-00"),
    only(checkUnassessedAliases([{ path: "l", kind: "symlink", reason: "leaves the tree" } as never]), "M1-ALIAS-00"),
    only(checkUnreadablePaths(["secret/"]), "M1-UNREAD-00"),
    only(checkWideDirectories([{ path: "wide/", reason: "too wide" }]), "M1-WIDE-00"),
    only(detectUnwalkableSourceFindings([{ path: "deep.ts", reason: "nested" } as never]), "MECH-DEEP-NESTING-00"),
    only(detectUnwalkableSourceFindings([], "MECH-DEEP-NESTING-00", [{ detector: "x", selectedFiles: 3 }]), "MECH-DEEP-NESTING-x-00"),
    only(checkUnreadSourceExtensions(dir, []), "M1-EXT-00"),
    only(checkInfrastructureScope(scratch({ Dockerfile: "FROM node\n" })), "INFRA-SCOPE-00"),
    only(checkUnanalysedLanguages(scratch({ "svc/app.py": "print(1)\n" })), "M1-LANG-00"),
    only(architectureFindings("drizzle"), "M1-ARCH-DRIZZLE"),
    only(architectureFindings("knex"), "M1-ARCH-KNEX"),
    osvUnavailableFinding("osv-scanner is missing"));
  add("M1", ...checkMigrationDrift([], [], []), ...checkColumnDrift([], [], []));
  add("M1", ...checkMigrationDrift([{ schema: "public", name: "a", rlsEnabled: true, extensionOwned: false }], [], [{ file: "m.sql", sql: "create table public.a (id int);" }], undefined, { schemas: [{ schema: "public", status: "queried" }], queriesAttempted: 1, queriesCompleted: 1 }));
  add("M1", ...importGraphNotAssessedRows([{ path: "src/a.ts", text: "import { x } from \"./missing\";\nexport const a = x;\n" }]));
  add("M1", ...checkUnadmittedTargetPaths(["a\\b.ts"]));
  // The shared path helpers as the other modules' producers call them.
  add("M3", ...checkUnreadablePaths(["secret/"], "M3-UNREAD-00"), ...checkUnassessedAliases([{ path: "l", kind: "symlink", reason: "leaves the tree" } as never], "M3-ALIAS-00"));
  add("M4", ...checkUnreadablePaths(["secret/"], "M4-UNREAD-00"));
  add("M6", ...checkUnreadablePaths(["secret/"], "M6-UNREAD-00"));
  add("M8", ...checkUnreadablePaths(["secret/"], "M8-UNREAD-00"), ...checkWideDirectories([{ path: "wide/", reason: "too wide" }], "M8-WIDE-00"));
  add(detectStaticRunner, ...checkUnreadablePaths(["secret/"], "M1-UNREAD-STATIC-00"), ...checkWideDirectories([{ path: "wide/", reason: "too wide" }], "M1-WIDE-STATIC-00"), ...detectUnwalkableSourceFindings([{ path: "deep.ts", reason: "nested" } as never], "MECH-DEEP-NESTING-STATIC-00"));
  const files = [{ path: "svc/a.py", text: "print(1)\n" }, { path: "native/a.c", text: "int main(void) { return 0; }\n" }];
  add(detectStaticRunner, ...detectM5PolyglotQualityAndCoverageFindings(files), ...detectM6PolyglotCoverageFindings(files));
  add("M1", only(semgrepScopeFinding(dir, { paths: { scanned: [] } }), "SEM-SCOPE-00"));
  add("M1", only(semgrepErrorFinding(dir, { paths: { scanned: [join(dir, "a.ts"), join(dir, "b.ts")] }, errors: [{ path: join(dir, "a.ts"), type: "Syntax error", message: "m" }] }), "SEM-ERR-00"));
  return rows;
}

type Shape = { name: string; instances: Partial<Record<Runner, readonly string[]>>; tagFor: Partial<Record<Runner, string>> };
const SHAPES: Shape[] = [
  { name: "a single row per module", instances: {}, tagFor: {} },
  { name: "per-app rows (a monorepo)", instances: { M4: APPS, M5: APPS, M9: APPS, M10: APPS }, tagFor: { M4: APPS[0]!, M5: APPS[0]!, M9: APPS[0]!, M10: APPS[0]! } },
  { name: "per-project rows (two Supabase projects in a monorepo)", instances: { M4: APPS, M5: APPS, M9: APPS, M7: PROJECTS, M10: PROJECTS }, tagFor: { M4: APPS[0]!, M5: APPS[0]!, M9: APPS[0]!, M7: PROJECTS[0]!, M10: PROJECTS[0]! } },
];

const assemble = (rows: readonly Declared[], shape: Shape, order: "as-is" | "reversed") => {
  const recorded: ModuleCoverage[] = AUDIT_MODULES.flatMap((module) => {
    const instances = shape.instances[module as Runner];
    return instances ? instances.map((instance) => ({ module, status: "ran" as const, detail: `ran ${module}`, instance })) : [{ module, status: "ran" as const, detail: `ran ${module}` }];
  });
  const tagged = rows.map(({ finding, runner }) => (shape.tagFor[runner] ? { ...finding, id: `${finding.id}@${shape.tagFor[runner]}` } : finding));
  return assembleEngagementDocument(recorded, env, order === "as-is" ? tagged : [...tagged].reverse(), meta);
};

describe("every M1 row this change declares assembles in each coverage-row shape", () => {
  it("finds the declared rows of every producer it touched, delivered by M1 and by the modules that share its path helpers", () => {
    const rows = declaredRows();
    expect(rows.length).toBeGreaterThan(35);
    const runners = new Set(rows.map((r) => r.runner));
    for (const runner of ["M1", "M3", "M4", "M6", "M8", "M9"] as const) expect(runners.has(runner), runner).toBe(true);
  });

  it.each(SHAPES.flatMap((shape) => (["as-is", "reversed"] as const).map((order) => [shape.name, order, shape] as const)))("%s, %s: none throws and the document validates", (_name, order, shape) => {
    const rows = declaredRows();
    for (const row of rows) {
      const doc = assemble([row], shape, order);
      expect(validateFindings(doc).ok, `${row.finding.id} in ${shape.name}`).toBe(true);
    }
    const all = assemble(rows, shape, order);
    expect(validateFindings(all).ok).toBe(true);
    const effective = rows.filter((r) => r.finding.coverageClass !== "method-limit");
    expect(all.coverage!.flatMap((row) => row.notices ?? []).length).toBeGreaterThanOrEqual(effective.length);
    // A correctly tagged notice lands on a row of its module: the fallback disclosure row is never added.
    expect(all.findings.some((f) => f.id === NOTICE_FALLBACK_ID), `the fallback row in ${shape.name}`).toBe(false);
  });

  it("does not throw for the same id emitted twice with different text", () => {
    for (const shape of SHAPES) {
      const rows = declaredRows();
      const twice = rows.flatMap((row) => [row, { ...row, finding: { ...row.finding, title: `${row.finding.title} (again)` } }]);
      const doc = assemble(twice, shape, "as-is");
      expect(validateFindings(doc).ok).toBe(true);
    }
  });

  it("does not throw when a row's instance tag matches no coverage row of its module: the fallback row is added and the document validates", () => {
    const shape = SHAPES[1]!;
    const row = declaredRows().find((r) => r.finding.id === "M4-UNREAD-00")!;
    const doc = assembleEngagementDocument(
      AUDIT_MODULES.flatMap((module) => (shape.instances[module as Runner] ?? [undefined]).map((instance) => ({ module, status: "ran" as const, detail: `ran ${module}`, ...(instance ? { instance } : {}) }))),
      env, [{ ...row.finding, id: `${row.finding.id}@apps/unknown` }], meta);
    expect(validateFindings(doc).ok).toBe(true);
    expect(doc.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(true);
  });
});

// The row set above is built from calls; this one is read from the source, so every row a producer declares is assembled whether or
// not a call above reaches it. For each object literal of src/scan that sets an "N/A" confidence and names `coverageClass`, one
// synthetic row is made per class the literal can declare, with its own id and taxonomy (an interpolation becomes "x"), and is
// delivered by the runner its id or taxonomy names (M1 otherwise).
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const CLASSES = ["method-limit", "optional-scope", "core-not-run", "not-applicable"];
function sourceRows(): Declared[] {
  const rows: Declared[] = [];
  for (const path of readRecursiveSafe(`${ROOT}src/scan`).filter((p) => /\.ts$/.test(p) && !/(\.test\.|__fixtures__|\.d\.)/.test(p))) {
    const file = ts.createSourceFile(path, readFileSync(`${ROOT}src/scan/${path}`, "utf8"), ts.ScriptTarget.Latest, true);
    const contains = (node: ts.Node, test: (n: ts.Node) => boolean): boolean => test(node) || ts.forEachChild(node, (child) => contains(child, test) || undefined) === true;
    const text = (node: ts.Expression | undefined, fallback: string): string => {
      if (node === undefined) return fallback;
      if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
      if (ts.isTemplateExpression(node)) return node.head.text + node.templateSpans.map((span) => `x${span.literal.text}`).join("");
      return fallback;
    };
    const visit = (node: ts.Node): void => {
      if (ts.isObjectLiteralExpression(node)) {
        const prop = (name: string) => node.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === name);
        const na = prop("confidence");
        const cls = prop("coverageClass");
        if (na && cls && contains(na.initializer, (n) => ts.isStringLiteral(n) && n.text === "N/A")) {
          const classes = new Set<string>();
          contains(cls.initializer, (n) => { if (ts.isStringLiteral(n) && CLASSES.includes(n.text)) classes.add(n.text); return false; });
          // A class that comes from a helper or a variable (the proportionate rule, a caller's argument) is one of the two a helper returns.
          if (classes.size === 0) { classes.add("method-limit"); classes.add("core-not-run"); }
          const id = text(prop("id")?.initializer, `DERIVED-${path.replace(/\W/g, "-")}-${node.getStart()}`);
          const taxonomy = text(prop("taxonomy")?.initializer, "Coverage — derived");
          const runner = ((/^M(1[01]|[1-9])-/.exec(id)?.[0].slice(0, -1) ?? /^(M(?:1[01]|[1-9])) — /.exec(taxonomy)?.[1]) ?? "M1") as Runner;
          for (const coverageClass of classes) {
            rows.push({ runner, finding: { id: `${id}${classes.size > 1 ? `-${coverageClass}` : ""}`, title: text(prop("title")?.initializer, id), severity: "Info", confidence: "N/A", category: "Coverage", taxonomy, location: "(repo-wide)", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 1, safety: 5, mechanical: true, coverageClass: coverageClass as Finding["coverageClass"] } });
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  }
  return rows;
}

describe("every row the producers declare, read from the source, assembles in each shape", () => {
  it("finds the declared rows of the producers", () => {
    const rows = sourceRows();
    expect(rows.length).toBeGreaterThan(50);
    // The Semgrep family with no candidate file is not applicable to the target (operator ruling 2026-12-19, GitLab#3165).
    expect(new Set(rows.map((r) => r.finding.coverageClass))).toEqual(new Set(["method-limit", "optional-scope", "core-not-run", "not-applicable"]));
    // Rows whose class comes from a helper or a variable are in the derived set too, each with both classes the helper can return.
    const ids = rows.map((r) => r.finding.id);
    for (const id of ["SEM-SCOPE-00", "SEM-ERR-00", "M1-IMPORTGRAPH-00"]) expect(ids.filter((x) => x.startsWith(`${id}-`)).sort(), id).toEqual([`${id}-core-not-run`, `${id}-method-limit`]);
    expect(ids.some((x) => x.startsWith("DERIVED-supply-chain-ts-"))).toBe(true);
  });

  it.each(SHAPES)("$name: none throws, the document validates, and the single-row shape adds no fallback row", (shape) => {
    const rows = sourceRows();
    for (const row of rows) expect(validateFindings(assemble([row], shape, "as-is")).ok, `${row.finding.id} in ${shape.name}`).toBe(true);
    const all = assemble(rows, shape, "reversed");
    expect(validateFindings(all).ok).toBe(true);
    if (Object.keys(shape.instances).length === 0) expect(all.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(false);
  });
});

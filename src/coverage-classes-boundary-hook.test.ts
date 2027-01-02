import { describe, expect, it, vi } from "vitest";
import { notApplicableSection } from "../report-template/sections.mjs";
import { AUDIT_MODULES, type AuditModule, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { detectHookDepFindings } from "./detectors/hook-deps.js";
import { validateFindings, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";
import { buildHealthScorecard } from "./health-scorecard.js";
import type { TargetFramework } from "./scan/framework-detect.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab#3065 and GitLab#3069 (operator ruling 2026-12-20). The M9 rows "not assessed — <check> (<framework>)" for a framework that
// Harvey has the check for only on Next.js declare a core step that did not run, and M7H-00 (files the hook-dependency lint could
// not parse) declares its class by the proportionality rule and is routed to the M7 runner. Each is followed through the shared
// derivation (assembleEngagementDocument), the runner logic (runAudit over the real M7 and M9 runners), the free scorecard and the
// rendered section, with several rows of different classes in one run and in both orders.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-20", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };

const route = { path: "app/routes/posts.tsx", text: "export async function loader() { return null; }\nexport default function P() { return null; }\n" };
const NON_NEXT: TargetFramework[] = ["remix", "react-router", "tanstack-start"];
const boundaryRows = (framework: TargetFramework): Finding[] => detectAppRouterFindings([route], framework).filter((f) => / — not assessed \(/.test(f.taxonomy));

/** A hook file the lint reads, and one it fails on. */
const parses = (n: number) => ({ path: `src/ok-${n}.tsx`, text: "import { useEffect } from 'react';\nexport const A = () => { useEffect(() => {}, []); return null; };\n" });
const broken = (n: number) => ({ path: `src/broken-${n}.tsx`, text: "useEffect(() => { const = ;\n" });
const hookRow = (parsing: number, failing: number, order: "broken-first" | "broken-last" = "broken-last"): Finding => {
  const ok = Array.from({ length: parsing }, (_, i) => parses(i));
  const bad = Array.from({ length: failing }, (_, i) => broken(i));
  const row = detectHookDepFindings(order === "broken-first" ? [...bad, ...ok] : [...ok, ...bad]).find((f) => f.id === "M7H-00");
  if (!row) throw new Error("no M7H-00 row");
  return row;
};

const ran = (instances: Partial<Record<AuditModule, readonly string[]>> = {}): ModuleCoverage[] =>
  AUDIT_MODULES.flatMap((module) => (instances[module] ?? [undefined]).map((instance) => ({ module, status: "ran" as const, detail: `ran ${module}`, ...(instance ? { instance } : {}) })));
const assemble = (findings: Finding[], instances: Partial<Record<AuditModule, readonly string[]>> = {}) => assembleEngagementDocument(ran(instances), env, findings, meta);
const rowsOf = (coverage: readonly CoverageRow[] | undefined, module: string) => coverage!.filter((row) => row.module === module);

describe("the M9 'not assessed' rows of Remix, React Router 7 and TanStack declare a core step that did not run (GitLab#3065)", () => {
  it.each(NON_NEXT)("%s: every row declares core-not-run and says what did not run", (framework) => {
    const rows = boundaryRows(framework);
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      expect(row.coverageClass, row.title).toBe("core-not-run");
      expect(row.title).toMatch(/^M9 not assessed — /);
      expect(row.impact).toContain("unassessed");
    }
  });

  it("Next.js has every check and draws none of these rows", () => {
    expect(boundaryRows("next")).toEqual([]);
  });

  it("through the shared derivation: M9 reads Partial and lists each row, beside a method note and a not-applicable row, in both orders", () => {
    const boundary = boundaryRows("remix");
    const methodNote: Finding = { ...boundary[0]!, id: "M9-90", taxonomy: "M9 — Other scope", coverageClass: "method-limit", title: "M9 data-fetching waterfall — limits of the method counted" };
    const absent: Finding = { ...boundary[0]!, id: "M9-91", taxonomy: "M9 — Other absent surface", coverageClass: "not-applicable", title: "M9 no such surface here" };
    for (const order of [[...boundary, methodNote, absent], [absent, methodNote, ...boundary]]) {
      const doc = assemble(order);
      expect(validateFindings(doc).ok).toBe(true);
      const [m9] = rowsOf(doc.coverage, "M9");
      expect(m9!.status).toBe("partial");
      expect((m9!.notices ?? []).filter((n) => n.class === "core-not-run").map((n) => n.id).sort()).toEqual(boundary.map((f) => f.id).sort());
    }
    // The method note and the absent surface alone leave the module assessed: only a boundary row demotes it.
    expect(rowsOf(assemble([methodNote, absent]).coverage, "M9")[0]!.status).toBe("ran");
  });

  it("per app: the row is applied to its own app's M9 row and the other app stays assessed", () => {
    const tagged = boundaryRows("remix").map((f) => ({ ...f, id: `${f.id}@apps/web` }));
    const doc = assemble(tagged, { M9: ["apps/web", "apps/api"] });
    const at = (instance: string) => rowsOf(doc.coverage, "M9").find((row) => row.instance === instance)!;

    expect(at("apps/web").status).toBe("partial");
    expect(at("apps/api").status).toBe("ran");
  });

  it("the free scorecard counts each row as a gap again and carries the not-assessed reason", () => {
    const findings = boundaryRows("remix");
    const card = buildHealthScorecard({ m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 }, sources: [route], kloc: 1, handrolledClasses: 0, handrolledTotal: 0, framework: "remix" });
    const m9 = card.dimensions.find((d) => d.module === "M9")!;
    expect(m9.notAssessedRows).toBe(findings.length);
    expect(m9.reason).toContain("not assessed");
    expect(m9.needs).toContain("Review this surface for Remix by hand");
  });

  it("the rendered section lists them under 'Core steps that did not run'", () => {
    const doc = assemble(boundaryRows("tanstack-start"));
    const html = notApplicableSection(doc.findings.filter((f) => f.confidence === "N/A"));
    expect(html).toContain("<h2 data-coverage-group=\"core-not-run\">Core steps that did not run</h2>");
    const section = html.slice(html.indexOf("data-coverage-group=\"core-not-run\""), html.indexOf("data-coverage-group=\"coverage-notice\""));
    for (const row of boundaryRows("tanstack-start")) expect(section).toContain(`data-finding-id="${row.id}"`);
  });
});

describe("M7H-00 is a core step not run only above the proportionality bounds, and is routed to the M7 runner (GitLab#3069)", () => {
  it.each([
    ["every hook file failed (1 of 1)", 0, 1, "core-not-run"],
    ["1 of 40 files (2.5%, 1 file)", 39, 1, "method-limit"],
    ["10 of 200 files (5%, 10 files): at both bounds", 190, 10, "method-limit"],
    ["3 of 40 files (7.5%): over the share bound", 37, 3, "core-not-run"],
    ["11 of 400 files (2.75%, 11 files): over the count bound", 389, 11, "core-not-run"],
  ])("%s", (_name, parsing, failing, expected) => {
    for (const order of ["broken-first", "broken-last"] as const) {
      const row = hookRow(parsing, failing, order);
      expect(row.coverageClass).toBe(expected);
      expect(row.taxonomy).toBe("M7 — Hook-dependency lint parse failure");
      expect(row.evidence).toContain(`${failing} of the ${parsing + failing} files with a dependency-taking hook call`);
      expect(row.evidence).toContain(expected === "core-not-run" ? "so the module reads partial" : "so this is a limit of the method and the module stays assessed");
      expect(`${row.title} ${row.impact}`).toMatch(expected === "core-not-run" ? /could not parse.*NOT assessed/s : /^Hook-dependency lint read all but (?!.*(?:NOT assessed|could not))/s);
      const m7 = rowsOf(assemble([row]).coverage, "M7")[0]!;
      expect(m7.status).toBe(expected === "core-not-run" ? "partial" : "ran");
    }
  });

  it("a file with no dependency-taking hook is not part of the population, so it cannot dilute a gap", () => {
    const plain = Array.from({ length: 500 }, (_, i) => ({ path: `src/plain-${i}.ts`, text: "export const x = 1;\n" }));
    const row = detectHookDepFindings([...plain, parses(0), broken(0)]).find((f) => f.id === "M7H-00")!;
    expect(row.coverageClass).toBe("core-not-run");
    expect(row.evidence).toContain("1 of the 2 files");
  });

  // The module is carried by the taxonomy the runner partitions on: before, the row was taken by M9's complement and read as M1.
  const CAPTURE = "/capture";
  const stub = (module: AuditModule): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran", detail: `ran ${module}` }) });
  const runners = AUDIT_RUNNERS.map((runner) => (runner.module === "M7" || runner.module === "M9" ? runner : stub(runner.module)));
  const context = (captured: Finding[], over: Partial<RunContext> = {}): RunContext => ({
    targetDir: "/target",
    env,
    exec: async () => ({ ok: true, output: "loaded 42 source files (30 product source, 2 config, 10 test/story) from /target\n" }),
    exists: () => true,
    isGitRepoRoot: () => true,
    detectOrm: () => "unknown",
    captureDir: CAPTURE,
    readFindings: (path: string) => (/M7\.json|M9\.json/.test(path) ? captured : []),
    readArtifact: () => undefined,
    ...over,
  });
  const deliver = async (captured: Finding[], over: Partial<RunContext> = {}) => {
    const result = await runAudit(runners, context(captured, over));
    return { result, doc: assembleEngagementDocument(result.recorded, env, result.findings, meta) };
  };

  it.each([
    ["a single app", {}],
    ["two apps", { apps: [{ name: "web", path: "/target/apps/web" }, { name: "api", path: "/target/apps/api" }] }],
  ])("the runner delivers M7H-00 on the M7 row and not on M9 or M1 (%s)", async (_name, over) => {
    const failing = hookRow(0, 1);
    for (const captured of [[failing, ...boundaryRows("remix")], [...boundaryRows("remix"), failing]]) {
      const { doc } = await deliver(captured, over);
      const delivered = doc.findings.filter((f) => f.id.startsWith("M7H-00"));
      expect(delivered).toHaveLength(1);
      expect(delivered[0]!.coverageClass).toBe("core-not-run");
      const hasNotice = (module: string) => rowsOf(doc.coverage, module).some((row) => (row.notices ?? []).some((n) => n.id?.startsWith("M7H-00")));
      expect(hasNotice("M7")).toBe(true);
      expect(hasNotice("M9")).toBe(false);
      expect(hasNotice("M1")).toBe(false);
    }
  });

  it("the runner delivers the M9 boundary rows on the M9 rows, each core-not-run, and M9 reads Partial in the delivered document", async () => {
    const { doc } = await deliver(boundaryRows("react-router"), { apps: [{ name: "web", path: "/target/apps/web" }, { name: "api", path: "/target/apps/api" }] });
    const m9 = rowsOf(doc.coverage, "M9");
    expect(m9.length).toBeGreaterThan(0);
    expect(m9.every((row) => row.status === "partial")).toBe(true);
    expect(m9.every((row) => (row.notices ?? []).some((n) => n.class === "core-not-run" && /^M9 not assessed — /.test(n.text)))).toBe(true);
  });
});

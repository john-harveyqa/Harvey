import { describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { validateFindings, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #3097 and #3104: the retry and fan-out row declares its class from what it counted, and its title and impact say the same thing.
// Every row is produced by the real detector and assembled through the document builder the engagement uses, in a single-row, per-app and
// per-project shape, so a row that demotes the module while its class says method limit, or the reverse, shows in the delivered row.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const SCOPE = "M9 — Uncapped retry/fan-out — scope";
const ROUTE = "app/api/sync/route.ts";

// Main's rule, unchanged: the class is `core-not-run` when a handler file imports a retry library or a fan-out could not be tied to the request.
const decided = `export async function GET() {\n  return new Response("ok");\n}\n`;
const unread = `import pRetry from "p-retry";\nexport async function GET() {\n  await pRetry(() => fetch("https://u.example.com/x"));\n  return new Response("ok");\n}\n`;

const scopeRows = (text: string): Finding[] => detectAppRouterFindings([{ path: ROUTE, text }]).filter((f) => f.taxonomy === SCOPE);
/** A row of another M9 producer that did not run (a framework whose boundary no M9 check reads), so a notice that demotes is on the page. */
const notRun = (): Finding => detectAppRouterFindings([{ path: "apps/site/src/p.ts", text: "export const x = 1;\n" }], "other", [{ rel: "apps/site", framework: "astro" }]).find((f) => f.coverageClass === "core-not-run")!;

const APPS = ["apps/web", "apps/api"];
const PROJECTS = ["proj-main", "proj-rag"];
const SHAPES = [
  { name: "a single row per module", instances: [] as string[] },
  { name: "per-app rows", instances: APPS },
  { name: "per-project rows", instances: PROJECTS },
];
const assemble = (findings: Finding[], instances: string[], tag?: string) => {
  const rows: ModuleCoverage[] = AUDIT_MODULES.flatMap((module) =>
    module === "M9" && instances.length ? instances.map((instance) => ({ module, status: "ran" as const, detail: `ran ${module}`, instance })) : [{ module, status: "ran" as const, detail: `ran ${module}` }]);
  return assembleEngagementDocument(rows, env, tag ? findings.map((f) => ({ ...f, id: `${f.id}@${tag}` })) : findings, meta);
};
const m9Rows = (doc: ReturnType<typeof assemble>): CoverageRow[] => doc.coverage!.filter((row) => row.module === "M9");

describe("the delivered M9 row when nothing was counted as a population it could not judge", () => {
  describe.each(SHAPES)("$name", ({ instances }) => {
    const tag = instances[0];
    it("stays assessed with no gap listed, and the row reads as a method limit", () => {
      const rows = scopeRows(decided);
      expect(rows).toHaveLength(1);
      expect(rows[0]!.coverageClass).toBe("method-limit");
      const doc = assemble(rows, instances, tag);
      expect(validateFindings(doc).ok).toBe(true);
      expect(m9Rows(doc).map((row) => row.status)).toEqual(m9Rows(doc).map(() => "ran"));
      expect(m9Rows(doc).every((row) => row.notices === undefined && row.reason === undefined)).toBe(true);
      const delivered = doc.findings.find((f) => f.taxonomy === SCOPE)!;
      expect(delivered.title).toMatch(/^M9 uncapped retry\/fan-out — 1 route\/edge handler checked, limits of the method counted$/);
      expect(`${delivered.title} ${delivered.impact}`).not.toMatch(/partially assessed|not fully assessed/i);
    });

    it("reads partial, on its own row only, when the same run has a site it did not read to a cap", () => {
      const rows = scopeRows(unread);
      expect(rows[0]!.coverageClass).toBe("core-not-run");
      const doc = assemble(rows, instances, tag);
      expect(validateFindings(doc).ok).toBe(true);
      const partial = m9Rows(doc).filter((row) => row.status === "partial");
      expect(partial).toHaveLength(1);
      expect(partial[0]!.notices).toEqual([expect.objectContaining({ class: "core-not-run", text: expect.stringMatching(/^M9 partially assessed — uncapped retry\/fan-out \(1 route\/edge handler\)$/) })]);
    });

    it("keeps a decided row beside one that did not run, in either order: the method limit never hides the gap", () => {
      const row = scopeRows(decided)[0]!;
      const failed = notRun();
      for (const findings of [[row, failed], [failed, row]]) {
        const doc = assemble(findings, instances, tag);
        expect(validateFindings(doc).ok).toBe(true);
        const partial = m9Rows(doc).filter((r) => r.status === "partial");
        expect(partial).toHaveLength(1);
        expect(partial[0]!.notices!.some((n) => n.text.includes("retry/fan-out"))).toBe(false);
      }
    });

    it("keeps a second row of the same id and different text apart: a decided row never hides the one that was not read", () => {
      const decidedRow = scopeRows(decided)[0]!;
      const sameId = { ...scopeRows(unread)[0]!, id: decidedRow.id };
      for (const findings of [[decidedRow, sameId], [sameId, decidedRow]]) {
        const doc = assemble(findings, instances, tag);
        expect(validateFindings(doc).ok).toBe(true);
        expect(m9Rows(doc).some((row) => row.status === "partial")).toBe(true);
      }
    });
  });
});

describe("the title and impact agree with the class in every branch", () => {
  it("a row that is core-not-run says partially assessed in both, and a method limit in neither", () => {
    const core = scopeRows(unread)[0]!;
    const limit = scopeRows(decided)[0]!;
    expect(core.coverageClass).toBe("core-not-run");
    expect(core.title).toContain("partially assessed");
    expect(core.impact).toContain("partially assessed");
    expect(limit.coverageClass).toBe("method-limit");
    expect(`${limit.title} ${limit.impact}`).not.toMatch(/partially assessed|not fully assessed/i);
  });
});

describe("the whole title, evidence lead and impact sentences of the row, in both branches (GitLab #3104)", () => {
  const PARTIAL_IMPACT = "These four sub-shapes are not fully assessed on this target. Recorded explicitly with their counts so the absence of a retry/fan-out finding reads as 'partially assessed', not 'assessed and clean'.";
  const LIMIT_IMPACT = "No retry library import and no unscoped fan-out was counted on this target, which are the populations this pass could not judge; what it does not reach are limits of its method, counted in the evidence. Recorded so the absence of a retry/fan-out finding reads as 'a limit of the method', not 'assessed and clean'.";
  const unscoped = `export async function GET() {\n  const { data: rows } = await supabase.from("jobs").select("id");\n  await Promise.all(rows.map((r) => fetch("https://u.example.com/" + r.id)));\n  return new Response("ok");\n}\n`;

  it("a method limit says so in its title, evidence lead and impact, and never says partially or not fully assessed", () => {
    const [r] = scopeRows(decided);
    expect(r!.coverageClass).toBe("method-limit");
    expect(r!.title).toBe("M9 uncapped retry/fan-out — 1 route/edge handler checked, limits of the method counted");
    expect(r!.impact).toBe(LIMIT_IMPACT);
    expect(r!.evidence).toContain("FOUR sub-shapes are limits of this pass's method, counted here on this target:");
    expect(`${r!.title} ${r!.impact} ${r!.evidence}`).not.toMatch(/partially assessed|not fully assessed|NOT fully assessed/);
  });

  it.each([
    ["a handler file that imports a retry library", unread],
    ["a fan-out this pass could not tie to the request", unscoped],
  ])("a row that is partial because of %s keeps main's title and impact in whole", (_name, text) => {
    const [r] = scopeRows(text);
    expect(r!.coverageClass).toBe("core-not-run");
    expect(r!.title).toBe("M9 partially assessed — uncapped retry/fan-out (1 route/edge handler)");
    expect(r!.impact).toBe(PARTIAL_IMPACT);
    expect(r!.evidence).toContain("FOUR sub-shapes were NOT fully assessed, counted here on this target:");
  });

  it("pluralises the handler count in both titles", () => {
    const two = (text: string) => detectAppRouterFindings([{ path: ROUTE, text }, { path: "app/api/other/route.ts", text }]).find((f) => f.taxonomy === SCOPE)!;
    expect(two(decided).title).toBe("M9 uncapped retry/fan-out — 2 route/edge handlers checked, limits of the method counted");
    expect(two(unread).title).toBe("M9 partially assessed — uncapped retry/fan-out (2 route/edge handlers)");
  });
});

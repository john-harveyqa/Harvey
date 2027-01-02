import { describe, expect, it, vi } from "vitest";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { validateFindings, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #3096: a pair the waterfall check set aside by policy is a limit of the method, not a step that did not run. Every row
// is produced by the real detector and assembled through the same document builder the engagement uses, in a single-row,
// per-app and per-project shape, so a notice that lands on the wrong row or demotes the module shows up in the delivered row.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const WATERFALL_SCOPE = "M9 — Data-fetching waterfall — scope";
const PAGE = "app/dashboard/page.tsx";

const diverted = `export default async function Page() {\n  const { data: team } = await supabase.from("teams").select("id").single();\n  if (!team) return null;\n  const { data: settings } = await supabase.from("settings").select("theme").single();\n  return null;\n}\n`;
const abortedOverWrite = `export default async function Page() {\n  const { data: current } = await supabase.from("receipt").select("status").eq("id", id).single();\n  if (current?.status === "Voided") throw new Error("voided");\n  const applied = await supabase.from("receipt").update({ status: "Pending" }).eq("id", id).select("id");\n  return applied;\n}\n`;
const independent = `export default async function Page() {\n  const { data: teams } = await supabase.from("teams").select("id");\n  const { data: projects } = await supabase.from("projects").select("id");\n  return null;\n}\n`;

const scopeRows = (text: string): Finding[] => detectAppRouterFindings([{ path: PAGE, text }]).filter((f) => f.taxonomy === WATERFALL_SCOPE);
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

describe("the class of the waterfall scope row is read from what the check measured (GitLab #3096)", () => {
  it.each([
    ["a pair behind a diverting guard", diverted],
    ["a pair with an abort over a write", abortedOverWrite],
    ["both exclusions in one run", `${diverted}\n${abortedOverWrite.replace("export default async function Page", "async function Other")}`],
  ])("declares a method limit for %s, with the excluded count in the row", (_name, text) => {
    const rows = scopeRows(text);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.coverageClass).toBe("method-limit");
    expect(rows[0]!.title).toMatch(/\d+ of \d+ adjacent query pairs? excluded by policy$/);
    expect(rows[0]!.title).not.toContain("partially assessed");
    expect(rows[0]!.impact).not.toContain("NOT assessed");
  });

  it("emits no row when nothing was set aside, so no class is declared", () => {
    expect(scopeRows(independent)).toEqual([]);
  });
});

describe.each(SHAPES)("the delivered M9 row when a pair was excluded by policy: $name", ({ instances }) => {
  const tag = instances[0];
  for (const text of [diverted, abortedOverWrite]) {
    it("stays assessed with no gap listed, and the count reaches the findings of the document", () => {
      const doc = assemble(scopeRows(text), instances, tag);
      expect(validateFindings(doc).ok).toBe(true);
      expect(m9Rows(doc).map((row) => row.status)).toEqual(m9Rows(doc).map(() => "ran"));
      expect(m9Rows(doc).every((row) => row.notices === undefined && row.reason === undefined)).toBe(true);
      expect(doc.findings.some((f) => f.taxonomy === WATERFALL_SCOPE && /1 of 1 adjacent query pair excluded by policy/.test(f.title))).toBe(true);
    });
  }

  it("still reads partial, on its own row only, when another M9 row of the run did not run, in either order", () => {
    const waterfall = scopeRows(diverted);
    const failed = notRun();
    for (const findings of [[...waterfall, failed], [failed, ...waterfall]]) {
      const doc = assemble(findings, instances, tag);
      expect(validateFindings(doc).ok).toBe(true);
      const partial = m9Rows(doc).filter((row) => row.status === "partial");
      expect(partial).toHaveLength(1);
      expect(partial[0]!.notices).toEqual([expect.objectContaining({ class: "core-not-run" })]);
      expect(partial[0]!.notices!.some((n) => n.text.includes("excluded by policy"))).toBe(false);
    }
  });

  it("keeps a second row of the same id and different text apart: the method limit never hides the one that did not run", () => {
    const waterfall = scopeRows(diverted)[0]!;
    const same = { ...notRun(), id: waterfall.id };
    for (const findings of [[waterfall, same], [same, waterfall]]) {
      const doc = assemble(findings, instances, tag);
      expect(validateFindings(doc).ok).toBe(true);
      expect(m9Rows(doc).some((row) => row.status === "partial")).toBe(true);
    }
  });
});

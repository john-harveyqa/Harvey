import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { esc } from "../report-template/sections.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { applyCoverageClasses, NOTICE_FALLBACK_ID, unmatchedCoverageNotices } from "./coverage-notices.js";
import { validateFindings, type CoverageClass, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { renderFidelityBreaches } from "./render-fidelity.js";
import { resolveBundleScan } from "./scan/secrets.js";

// A supplied build output that is not there: the built-bundle secret scan's core-not-run row, from the producer (GitLab#3119).
const bundleNotRun = (): Finding => resolveBundleScan(tmpdir(), join(tmpdir(), "harvey-no-such-build-output")).disclosure!;

// GitLab #3068: a declared notice whose instance matches no row of its module is applied to every row of the module and the
// document says so; it never stops the engagement document.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };

const recordedWith = (module: string, instances: readonly (string | undefined)[]): ModuleCoverage[] => [
  ...AUDIT_MODULES.filter((m) => m !== module).map((m) => ({ module: m, status: "ran" as const, detail: `ran ${m}` })),
  ...instances.map((instance) => ({ module: module as ModuleCoverage["module"], status: "ran" as const, detail: `ran ${module}`, ...(instance === undefined ? {} : { instance }) })),
];
const notice = (id: string, coverageClass: CoverageClass = "core-not-run", module = "M7"): Finding => ({ ...bundleNotRun(), id, taxonomy: `${module} — hook-dependency lint parse failure`, title: `${id} did not run on every file`, coverageClass });
const PROJECTS = ["proj-main", "proj-rag"];

describe("a per-app notice on a module whose rows are per project (GitLab #3068)", () => {
  const tagged = (cls?: CoverageClass) => notice("M7H-00@apps/web", cls);

  it("writes the document, demotes every row of the module for a core-not-run notice and leaves the other modules alone", () => {
    const doc = assembleEngagementDocument(recordedWith("M7", PROJECTS), env, [tagged()], meta);
    const m7 = doc.coverage!.filter((row) => row.module === "M7");
    expect(m7.map((row) => [row.instance, row.status])).toEqual([["proj-main", "partial"], ["proj-rag", "partial"]]);
    for (const row of m7) expect(row.notices).toEqual([expect.objectContaining({ id: "M7H-00@apps/web", class: "core-not-run" })]);
    for (const row of doc.coverage!.filter((r) => r.module !== "M7")) expect(row.status).toBe("ran");
    expect(validateFindings(doc).ok).toBe(true);
  });

  it("keeps every row's status for the other classes, and still lists the notice on each row", () => {
    for (const cls of ["optional-scope", "not-applicable"] as const) {
      const doc = assembleEngagementDocument(recordedWith("M7", PROJECTS), env, [tagged(cls)], meta);
      expect(doc.coverage!.every((row) => row.status === "ran")).toBe(true);
      expect(doc.coverage!.filter((row) => row.module === "M7").map((row) => row.notices?.map((n) => n.class))).toEqual([[cls], [cls]]);
      expect(doc.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(true);
      expect(validateFindings(doc).ok).toBe(true);
    }
  });

  it("states the notice and the instance that matched nothing, once, and it reaches the rendered report", () => {
    const doc = assembleEngagementDocument(recordedWith("M7", PROJECTS), env, [tagged(), notice("M7H-00@apps/admin")], meta);
    const rows = doc.findings.filter((f) => f.id === NOTICE_FALLBACK_ID);
    expect(rows).toHaveLength(1);
    const row = rows[0]!;
    expect(row.evidence).toContain("M7H-00@apps/web");
    expect(row.evidence).toContain("`apps/web` matched no coverage row");
    expect(row.evidence).toContain("`apps/admin` matched no coverage row");
    expect(row).toMatchObject({ severity: "Info", confidence: "N/A", coverageClass: "method-limit" });
    const html = buildHtml(doc);
    expect(html).toContain(esc(row.evidence));
    expect(html).toContain(esc(row.impact));
    expect(renderFidelityBreaches(doc, html)).toEqual([]);
    expect(validateFindings(doc).ok).toBe(true);
    // The assembler's own row is not a producer's: the conservation ledger declares it.
    expect(doc.conservation?.undeclaredGains ?? []).toEqual([]);
  });

  it("adds no disclosure when every notice found its row, or sits on the one whole-target row", () => {
    const matched = assembleEngagementDocument(recordedWith("M7", ["apps/web", "apps/admin"]), env, [tagged()], meta);
    expect(matched.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(false);
    expect(matched.coverage!.filter((row) => row.module === "M7").map((row) => [row.instance, row.status])).toEqual([["apps/web", "partial"], ["apps/admin", "ran"]]);
    const single = assembleEngagementDocument(recordedWith("M7", [undefined]), env, [tagged()], meta);
    expect(single.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(false);
  });

  it("gives the same rows whatever the order of the notices and of the rows", () => {
    const a = notice("M7H-00@apps/web");
    const b = notice("M7CAP-NA-01@apps/api", "optional-scope");
    const c = notice("M7H-01@proj-rag");
    for (const order of [[a, b, c], [c, b, a], [b, a, c]]) {
      for (const instances of [PROJECTS, [...PROJECTS].reverse()]) {
        const doc = assembleEngagementDocument(recordedWith("M7", instances), env, order, meta);
        const byInstance: Record<string, CoverageRow> = Object.fromEntries(doc.coverage!.filter((r) => r.module === "M7").map((r) => [r.instance ?? "", r]));
        expect(byInstance["proj-rag"]!.notices!.map((n) => n.id).sort()).toEqual(["M7CAP-NA-01@apps/api", "M7H-00@apps/web", "M7H-01@proj-rag"]);
        expect(byInstance["proj-main"]!.notices!.map((n) => n.id).sort()).toEqual(["M7CAP-NA-01@apps/api", "M7H-00@apps/web"]);
        expect(doc.findings.find((f) => f.id === NOTICE_FALLBACK_ID)!.evidence).toMatch(/M7CAP-NA-01@apps\/api.*M7H-00@apps\/web/);
      }
    }
  });

  it("does not let the disclosure be read back as a notice, and a method-limit notice that names no row cannot stop assembly", () => {
    const rows: CoverageRow[] = [{ module: "M7", name: "n", status: "ran", instance: "proj-main" }];
    expect(applyCoverageClasses(rows, [notice("M7H-00@apps/web", "method-limit")])).toEqual(rows);
    const disclosed = assembleEngagementDocument(recordedWith("M7", PROJECTS), env, [tagged()], meta);
    expect(unmatchedCoverageNotices(disclosed.coverage!, disclosed.findings).map((n) => n.id)).toEqual(["M7H-00@apps/web"]);
    // A document built again from a finding list that already holds the row does not add a second one.
    const again = assembleEngagementDocument(recordedWith("M7", PROJECTS), env, disclosed.findings.filter((f) => f.id !== "M10-ESCALATION-00"), meta);
    expect(again.findings.filter((f) => f.id === NOTICE_FALLBACK_ID)).toHaveLength(1);
  });

  it("matches a repeated id on its own instance: the same id with different text lands on its row only, with no disclosure", () => {
    const first = notice("M7H-00@apps/web");
    const second = { ...first, title: "M7H-00 did not run on a second set of files" };
    const other = { ...notice("M7H-00@apps/admin"), title: "M7H-00 did not run on the admin files" };
    for (const order of [[first, second], [second, first]]) {
      for (const instances of [["apps/web", "apps/admin"], ["apps/admin", "apps/web"]]) {
        const doc = assembleEngagementDocument(recordedWith("M7", instances), env, order, meta);
        expect(doc.findings.filter((f) => f.id.startsWith("M7H-00@apps/web~")).length).toBe(2);
        const byInstance: Record<string, CoverageRow> = Object.fromEntries(doc.coverage!.filter((r) => r.module === "M7").map((r) => [r.instance ?? "", r]));
        expect(byInstance["apps/web"]!.status).toBe("partial");
        expect(byInstance["apps/web"]!.notices).toHaveLength(2);
        expect(byInstance["apps/admin"]).toMatchObject({ status: "ran" });
        expect(byInstance["apps/admin"]!.notices).toBeUndefined();
        expect(doc.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(false);
      }
      // Two instances, each repeated.
      const both = assembleEngagementDocument(recordedWith("M7", ["apps/web", "apps/admin"]), env, [...order, other, { ...other, title: "M7H-00 did not run on more admin files" }], meta);
      const rows: Record<string, CoverageRow> = Object.fromEntries(both.coverage!.filter((r) => r.module === "M7").map((r) => [r.instance ?? "", r]));
      expect([rows["apps/web"]!.notices!.length, rows["apps/admin"]!.notices!.length]).toEqual([2, 2]);
      expect(both.findings.some((f) => f.id === NOTICE_FALLBACK_ID)).toBe(false);
    }
  });

  it("reads the producer's id from the rename suffix when a replayed finding carries no origin, and names that id in the disclosure", () => {
    const suffixed = `M7H-00@apps/web~${"a".repeat(64)}-1`;
    const rows: CoverageRow[] = [{ module: "M7", name: "n", status: "ran", instance: "apps/web" }, { module: "M7", name: "n", status: "ran", instance: "apps/admin" }];
    expect(applyCoverageClasses(rows, [notice(suffixed)]).map((r) => r.status)).toEqual(["partial", "ran"]);
    expect(applyCoverageClasses(rows, [notice(`${suffixed}~1`)]).map((r) => r.status)).toEqual(["partial", "ran"]);
    const stray = notice(`M7H-00@apps/other~${"b".repeat(64)}-2`);
    expect(unmatchedCoverageNotices(rows, [stray])).toEqual([{ id: "M7H-00@apps/other", module: "M7", instance: "apps/other" }]);
  });

  it("still throws for a module that holds no row at all, which an assembled ledger never has", () => {
    expect(() => applyCoverageClasses([{ module: "M1", name: "n", status: "ran" }], [notice("M7H-00@apps/web")])).toThrow(/the module has no row/);
  });
});

// Every producer that declares a coverage class, found in the source rather than listed: an object literal that sets
// `coverageClass` is a producer, and its id and taxonomy literals say what notice it emits.
interface Producer { file: string; id: string; taxonomy: string; module: string }
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const literal = (node: ts.Expression | undefined): string | undefined => {
  if (node === undefined) return undefined;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text + node.templateSpans.map((span) => `1${span.literal.text}`).join("");
  if (ts.isConditionalExpression(node)) return literal(node.whenTrue);
  return undefined;
};
function producersIn(text: string, file = "probe.ts"): Producer[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  const found: Producer[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      const property = (name: string) => node.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === name)?.initializer;
      const declares = node.properties.some((p) => (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) && p.name.getText() === "coverageClass");
      if (declares) {
        const taxonomy = literal(property("taxonomy")) ?? "";
        const id = literal(property("id")) ?? "PRODUCER-00";
        found.push({ file, id, taxonomy, module: /^M(?:1[01]|[1-9])\b/.exec(taxonomy)?.[0] ?? /^M(?:1[01]|[1-9])(?=-)/.exec(id)?.[0] ?? "M1" });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

describe("every producer that declares a coverage class assembles in the three row shapes (GitLab #3068)", () => {
  it("finds producers by their object literal, with the id and module they declare", () => {
    expect(producersIn("const a = { id: 'M9-X-00', taxonomy: 'M9 — y', coverageClass: 'core-not-run' };\nconst b = { id: `Z-${n}-00`, coverageClass };\nconst c = { id: 'N-00' };")).toEqual([
      { file: "probe.ts", id: "M9-X-00", taxonomy: "M9 — y", module: "M9" },
      { file: "probe.ts", id: "Z-1-00", taxonomy: "", module: "M1" },
    ]);
  });

  const producers = readRecursiveSafe(`${ROOT}src`)
    .filter((path) => /\.(ts|mjs)$/.test(path) && !/(\.test\.|__fixtures__|\.d\.|node_modules)/.test(path))
    .flatMap((path) => producersIn(readFileSync(`${ROOT}src/${path}`, "utf8"), `src/${path}`));

  it("discovers the producers of the capture, the scan, the detectors and the pentest", () => {
    const files = new Set(producers.map((p) => p.file));
    for (const file of ["src/scan/secrets.ts", "src/lighthouse.ts", "src/capacity-findings.ts", "src/detectors/app-router.ts", "src/pentest/realtime-probe.ts"]) expect(files, file).toContain(file);
    expect(producers.length).toBeGreaterThan(10);
  });

  const shapes: [string, (string | undefined)[], string][] = [
    ["a single row", [undefined], "apps/web"],
    ["per-app rows, the tag naming one of them", ["apps/web", "apps/admin"], "apps/web"],
    ["per-app rows, the tag naming none of them", ["apps/web", "apps/admin"], "apps/other"],
    ["per-project rows, the tag a per-app runner adds", PROJECTS, "apps/web"],
  ];

  it("writes a valid document for each producer, class and shape, and says so when the tag matched nothing", () => {
    let documents = 0;
    for (const producer of producers) {
      for (const [label, instances, tag] of shapes) {
        for (const cls of ["core-not-run", "optional-scope", "not-applicable"] as const) {
          const finding: Finding = { ...bundleNotRun(), id: `${producer.id}@${tag}`, taxonomy: producer.taxonomy || `${producer.module} — discovered`, coverageClass: cls };
          // Twice, with different text: the assembler renames a repeated id, and the instance is still the producer's.
          const doc = assembleEngagementDocument(recordedWith(producer.module, instances), env, [finding, { ...finding, title: `${finding.title} (second pass)` }], meta);
          const tagMatched = instances.length === 1 || instances.includes(tag);
          const where = `${producer.file} ${producer.id} ${cls} on ${label}`;
          expect(validateFindings(doc).ok, where).toBe(true);
          const rows = doc.coverage!.filter((row) => row.module === producer.module);
          expect(rows.some((row) => row.notices?.some((n) => n.id?.startsWith(finding.id))), where).toBe(true);
          if (tagMatched && instances.length > 1) expect(rows.filter((row) => row.notices?.length).map((row) => row.instance), where).toEqual([tag]);
          expect(doc.findings.some((f) => f.id === NOTICE_FALLBACK_ID), where).toBe(!tagMatched);
          if (cls !== "core-not-run") expect(rows.every((row) => row.status === "ran"), where).toBe(true);
          documents += 1;
        }
      }
    }
    expect(documents).toBe(producers.length * shapes.length * 3);
  });
});

import { describe, expect, it, vi } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import type { AuditModule } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { detectPerfCodeFindings } from "./detectors/perf-code.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { buildHealthScorecard } from "./health-scorecard.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab#3294: a manifest that declares `next` with no version the barrel-import check can read used to leave the check
// silent, so M7 read as assessed.

const PAGE = { path: "app/page.tsx", text: 'import { debounce } from "lodash-es";\nexport default function P() { return <div>{typeof debounce}</div>; }\n' };
const manifest = (body: unknown, path = "package.json") => ({ path, text: JSON.stringify(body) });
const deps = (next: unknown) => ({ dependencies: { next } });
const both = (main: unknown, dev: unknown) => ({ dependencies: { next: main }, devDependencies: { next: dev } });
const barrelRows = (...manifests: { path: string; text: string }[]): Finding[] =>
  detectPerfCodeFindings([...manifests, PAGE]).filter((f) => /barrel/i.test(f.taxonomy));
const summary = (rows: Finding[]) => rows.map((f) => (f.id === "M7C-00" ? `${f.coverageClass} ${f.location}` : f.title.replace(/^.*on Next (\S+).*$/, "finding $1"))).sort();

describe("a `next` value with no readable version is disclosed (GitLab#3294)", () => {
  it.each([
    ["null", null], ["a number", 12], ["zero", 0], ["false", false], ["an object", { a: 1 }], ["an array", ["12.3.4"]], ["empty", ""],
    ["a tag", "latest"], ["a workspace range", "workspace:*"], ["a catalog reference", "catalog:"], ["an npm alias", "npm:next@12.3.4"],
    ["a git URL", "git+https://token@example.invalid/next.git"], ["a floor with no upper bound", ">=12"], ["13 with no minor", "^13"], ["a union", "14 || 12"],
  ])("%s", (_name, value) => {
    const rows = barrelRows(manifest(deps(value), "apps/web/package.json"));
    expect(summary(rows)).toEqual(["core-not-run apps/web/package.json"]);
    expect(rows[0]!.evidence).toContain("apps/web/package.json declares `next`");
    expect(rows[0]!.evidence).toContain("was not run");
    expect(rows[0]!.evidence).toContain("Provenance: MEASURED");
    expect(rows[0]!.evidence).toContain("Falsifier:");
    expect(JSON.stringify(rows[0])).not.toContain("token@");
  });

  it.each([
    ["no next at all", { dependencies: { react: "18.0.0" } }, []],
    ["12.3.4", deps("12.3.4"), ["finding 12.3"]],
    ["13.4.0", deps("13.4.0"), ["finding 13.4"]],
    ["13.5.0", deps("13.5.0"), []],
    ["^14", deps("^14"), []],
    ["15.x", deps("15.x"), []],
    ["the lower of two sections, in devDependencies", both("14.0.0", "12.0.0"), ["finding 12.0"]],
    ["the lower of two sections, in dependencies", both("12.0.0", "14.0.0"), ["finding 12.0"]],
    ["a bare newer major in devDependencies does not hide dependencies", both("12.3.4", "^14"), ["finding 12.3"]],
  ])("leaves a readable shape without a coverage row: %s", (_name, body, expected) => {
    expect(summary(barrelRows(manifest(body)))).toEqual(expected);
  });

  it.each([["a number", 5], ["null", null], ["a tag", "latest"]])("an unreadable section (%s) beside a readable one", (_name, bad) => {
    expect(summary(barrelRows(manifest(both("12.3.4", bad))))).toEqual(["finding 12.3"]);
    expect(summary(barrelRows(manifest(both("14.2.0", bad))))).toEqual([]);
    // `dependencies` is what installs, so its unread value is disclosed whatever devDependencies says.
    expect(summary(barrelRows(manifest(both(bad, "12.3.4"))))).toEqual(["finding 12.3", "method-limit package.json"]);
    const rows = barrelRows(manifest(both(bad, "14.2.0")));
    expect(summary(rows)).toEqual(["core-not-run package.json"]);
    expect(rows[0]!.evidence).toContain("the value there that would be installed (`dependencies` before `devDependencies`) does not read");
    expect(rows[0]!.evidence).not.toContain("no value under");
  });

  it("masks a credential-shaped folder name in the manifest path", () => {
    const key = `sk_live_${"a1B2".repeat(8)}`;
    const rows = barrelRows(manifest(deps(null), `apps/${key}/package.json`));
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows[0])).not.toContain(key);
  });

  it("several manifests in one run, in both orders", () => {
    const bad = manifest(deps(null), "apps/a/package.json");
    const tag = manifest(deps("latest"), "apps/b/package.json");
    const old = manifest(deps("12.3.4"), "apps/c/package.json");
    const current = manifest(deps("14.2.0"), "apps/d/package.json");
    for (const order of [[bad, old, current, tag], [tag, current, old, bad]]) {
      expect(summary(barrelRows(...order))).toEqual(["finding 12.3", "method-limit apps/a/package.json, apps/b/package.json"]);
    }
    for (const order of [[bad, current, tag], [tag, current, bad]]) {
      expect(summary(barrelRows(...order))).toEqual(["core-not-run apps/a/package.json, apps/b/package.json"]);
    }
  });
});

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-22", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };

describe("the row reaches the assembled and rendered document (GitLab#3294)", () => {
  const stub = (module: AuditModule): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran", detail: `ran ${module}` }) });
  const runners = AUDIT_RUNNERS.map((runner) => (runner.module === "M7" || runner.module === "M9" ? runner : stub(runner.module)));
  const context = (captured: Finding[]): RunContext => ({
    targetDir: "/target",
    env,
    exec: async () => ({ ok: true, output: "loaded 2 source files (1 product source, 1 config, 0 test/story) from /target\n" }),
    exists: () => true,
    isGitRepoRoot: () => true,
    detectOrm: () => "unknown",
    captureDir: "/capture",
    readFindings: (path: string) => (/M7\.json|M9\.json/.test(path) ? captured : []),
    readArtifact: () => undefined,
  });

  it("the M7 row is partial, carries the notice, and the report prints the row and its reason", async () => {
    const result = await runAudit(runners, context(detectPerfCodeFindings([manifest(deps(null)), PAGE])));
    const doc = assembleEngagementDocument(result.recorded, env, result.findings, meta);
    expect(validateFindings(doc).ok).toBe(true);
    expect(doc.findings.filter((f) => f.id === "M7C-00")).toHaveLength(1);
    const noticed = doc.coverage!.filter((row) => (row.notices ?? []).some((n) => n.id === "M7C-00"));
    expect(noticed.map((row) => [row.module, row.status])).toEqual([["M7", "partial"]]);
    const html = buildHtml(doc);
    expect(html).toContain("Barrel imports not assessed: no Next version read from 1 package.json file");
    expect(html).toContain("no value under");
  });

  it("the free scorecard marks M7 partial with the manifest named", () => {
    const card = buildHealthScorecard({ m1: { grade: "B", score: 80, gradedCount: 1, indicatorCount: 0 }, sources: [manifest(deps("latest"), "apps/web/package.json"), PAGE], kloc: 1, handrolledClasses: 0, handrolledTotal: 0 });
    const m7 = card.dimensions.find((d) => d.module === "M7")!;
    expect(m7.partial).toBe(true);
    expect(m7.reason).toContain("apps/web/package.json: Barrel imports not assessed");
  });
});

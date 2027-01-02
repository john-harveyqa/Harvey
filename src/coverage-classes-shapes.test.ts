import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import ts from "typescript";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { readRecursiveSafe } from "./fs-walk.js";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { parseBundleStats, parseViteBundleStats } from "./detectors/bundle-stats.js";
import { detectHookDepFindings } from "./detectors/hook-deps.js";
import { detectM5HardcodedDeploymentFindings } from "./detectors/m5-hardcoded-deployment.js";
import { tenantKeySchemaFinding } from "./diverged-clones.js";
import { validateFindings, type Finding, type ReportMeta } from "./findings.js";
import { capScopeFinding, type VitalsReport } from "./hotspot-scan.js";
import { lighthouseUnavailableFinding, parseLighthouseFindings } from "./lighthouse.js";
import { mutationWorkspaceFinding, type MutationWorkspace } from "./mutation-workspace.js";
import {
  jscpdIgnoreScopeFinding, jscpdSettingsFinding, jscpdUnavailableFinding, knipEntryUncertainFinding, knipReachFinding, knipReducedTierFinding,
  knipSettingsFinding, knipUnavailableFinding,
} from "./quality-scan.js";
import { loadEffectiveAuthorization } from "./scan/supabase-authorization.js";
import { notRegularFileFinding, outsideTargetLinkFinding } from "./simplify-scan.js";
import { vitalsAvailabilityFinding } from "./vitals-history.js";
import { aiAuthorshipFinding, reconcileAiProvenance, type AiAuthorshipHistory } from "./ai-authorship-history.js";

vi.mock("./detectors/common.js", async (original) => (await import("./cli/shared-tree-test-support.js")).onSharedTree(await original()));

// GitLab #3046, #3047 (PR 156 round 1, 156-R1-1): a declared notice is applied to the row of its own module and instance, and the
// runner adds the producing runner's instance to its id (`<id>@<instance>`, src/audit-runner.ts). The producing runner is not always
// the module's: the detect-static rows no module claims go through the per-app M9 runner, the M7 rows ride the first Supabase
// project's row. This takes every declared row of the producers this change touched, tags it as the runner of the shape would, and
// assembles it beside that shape's coverage rows: none may throw, and the document validates.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
type Runner = "M1" | "M3" | "M4" | "M5" | "M6" | "M7" | "M8" | "M9" | "M10";
interface Declared { finding: Finding; runner: Runner }

const APPS = ["apps/web", "apps/api"];
const PROJECTS = ["proj-main", "proj-rag"];
const vitals = JSON.parse(readFileSync(new URL("./__fixtures__/vitals-report.json", import.meta.url), "utf8")) as VitalsReport;
const catalog = new URL("./scan/__fixtures__/supabase/effective-authorization-catalog.json", import.meta.url);
const workspace = { id: "w", directory: "apps/web", manifest: "apps/web/package.json", productionSources: ["a.ts"], configuredSources: [], selectedSources: [], unselectedSources: ["a.ts"], candidateTests: [] } as unknown as MutationWorkspace;
const ok = { status: "examined" as const, unitsExamined: 1 };

const inTree = <T>(files: Record<string, string>, body: (root: string) => T): T => {
  const root = mkdtempSync(join(tmpdir(), "harvey-shapes-"));
  try {
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, path)), { recursive: true });
      writeFileSync(join(root, path), text);
    }
    return body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};

/** The runner that delivers a detect-static row: M5 to M8 by their taxonomy prefix, every other row through M9 (the complement, src/audit-runners.ts). */
const detectStaticRunner = (f: Finding): Runner => (/^(M5|M6|M7|M8) — /.exec(f.taxonomy)?.[1] as Runner | undefined) ?? "M9";

async function declaredRows(): Promise<Declared[]> {
  const rows: Declared[] = [];
  const add = (runner: Runner | ((f: Finding) => Runner), ...findings: Finding[]) => {
    // One runner numbers its ids once; the producers are called separately here, so a repeated id is made distinct.
    for (const finding of findings) if (finding.coverageClass !== undefined) rows.push({ finding: { ...finding, id: rows.some((r) => r.finding.id === finding.id) ? `${finding.id}-x${rows.length}` : finding.id }, runner: typeof runner === "function" ? runner(finding) : runner });
  };
  add("M4", jscpdIgnoreScopeFinding([{ glob: "**/.pnpm-store/**", count: 1 }])!, jscpdSettingsFinding(["output"])!, jscpdUnavailableFinding("x"));
  add("M5", knipUnavailableFinding("x"), knipSettingsFinding(["entry"])!, knipReachFinding(true, "r"), knipEntryUncertainFinding("x"), knipReducedTierFinding("x"));
  add("M4", ...tenantKeySchemaFinding([{ path: "a.prisma", reason: "it is not a regular file" }]), ...tenantKeySchemaFinding([{ path: "b.prisma", reason: "the audit could not read it" }]).map((f) => ({ ...f, id: "M4-TKEY-01" })));
  add("M6", ...notRegularFileFinding(["p"], []), ...outsideTargetLinkFinding(["../x"], []));
  add("M8", mutationWorkspaceFinding(workspace, "bounded", "r"));
  add("M7", lighthouseUnavailableFinding("no build script"), ...parseLighthouseFindings([{ route: "/", result: { categories: { performance: { score: 0.4 } }, audits: { "largest-contentful-paint": { scoreDisplayMode: "error" } } } } as never]).filter((f) => f.taxonomy.includes("not measured")));
  inTree({ ".next/build-manifest.json": JSON.stringify({ pages: {}, rootMainFiles: [] }), ".next/app-path-routes-manifest.json": JSON.stringify({ "/page": "/" }) }, (root) => add("M7", ...parseBundleStats(join(root, ".next"))));
  inTree({ "dist/assets/a.js": "x\n".repeat(50) }, (root) => add("M7", ...parseViteBundleStats(join(root, "dist"))));
  // GitLab#3069: the taxonomy is M7's, so the M7 runner delivers it in every run shape (per project included).
  add(detectStaticRunner, ...detectHookDepFindings([{ path: "src/b.tsx", text: "useEffect(() => { const = ;\n" }]));
  add(detectStaticRunner, ...detectM5HardcodedDeploymentFindings([], { productSourceInventory: [{ path: "a.py", text: "" }] }));
  const cache = "import { unstable_cache } from \"next/cache\";\nimport { loadOrders } from \"../../lib/orders\";\nconst cached = unstable_cache(loadOrders, [\"orders\"]);\nexport default async function Page() { return <div>{(await cached()).length}</div>; }\n";
  const owner = "\"use server\";\nimport { createClient } from \"@/lib/supabase\";\n\nexport async function u(input: { user_id: string; logo: string }) {\n  const supabase = createClient();\n  await supabase.from(\"profiles\").update({ logo: input.logo }).eq(\"user_id\", input.user_id);\n}\n";
  const notes = (files: { path: string; text: string }[], ...rest: [Parameters<typeof detectAppRouterFindings>[1]?, Parameters<typeof detectAppRouterFindings>[2]?, Parameters<typeof detectAppRouterFindings>[3]?]) => detectAppRouterFindings(files, ...rest).filter((f) => f.confidence === "N/A");
  add(detectStaticRunner, ...notes([{ path: "app/orders/page.tsx", text: cache }]), ...notes([{ path: "app/actions.ts", text: owner }]));
  add(detectStaticRunner, ...notes([{ path: "apps/site/src/p.ts", text: "export const x = 1;\n" }], "other", [{ rel: "apps/site", framework: "astro" }]));
  add(detectStaticRunner, ...notes([{ path: "src/main.tsx", text: "export const x = 1;\n" }], "vite"));
  add(detectStaticRunner, ...notes([{ path: "app/page.tsx", text: "export default function P() { return null; }\n" }], undefined, [], "prisma"));
  // GitLab#3065: the not-assessed rows of a framework that has some M9 checks only (core-not-run, operator ruling 2026-12-20).
  for (const framework of ["remix", "react-router", "tanstack-start"] as const) add(detectStaticRunner, ...notes([{ path: "app/routes/p.tsx", text: "export default function P() { return null; }\n" }], framework));
  add("M3", capScopeFinding(vitals, 10, ""));
  const base = { currentHealth: ok, historyTrend: ok, knowledgeRisk: ok, aiProvenance: ok };
  add("M3", vitalsAvailabilityFinding(base), { ...vitalsAvailabilityFinding({ ...base, historyTrend: { status: "failed", unitsExamined: 0 } }), id: "M3-AVAILABILITY-01" });
  // GitLab#3094: the three outcomes of the AI-authorship row, each through its own id.
  const read: AiAuthorshipHistory = { outcome: "read", commitsExamined: 4, commitsTotal: 4, complete: true, shallow: false, limitedToTarget: false, messagesCut: 0, messagesUnscanned: 0, messageScanLimit: 1000, totalScanLimit: 10_000, attributedCommits: 0, byTool: {}, windowCommits: 2, attributedWindowCommits: 0, automationCommits: 0 };
  const authorship = (history: AiAuthorshipHistory) => aiAuthorshipFinding(history, reconcileAiProvenance([], history));
  add("M3", authorship(read), authorship({ ...read, attributedCommits: 2, byTool: { Claude: 2 }, attributedWindowCommits: 2, files: [{ file: "a.ts", attributed: 2, changes: 2 }] }), authorship({ outcome: "not-read", cause: "shallow", reason: "the repository is a shallow clone", commitsExamined: 1 }));
  const snapshot = JSON.parse(readFileSync(catalog, "utf8")).authorization;
  add("M1", ...(await loadEffectiveAuthorization(async () => [{ authorization: snapshot }], ["public"])).findings.filter((f) => f.id === "SB-AUTHZ-00"));
  add("M1", ...(await loadEffectiveAuthorization(async () => { throw new Error("no"); }, ["public"])).findings.map((f) => ({ ...f, id: "SB-AUTHZ-01" })));
  return rows;
}

/** The modules whose coverage rows the shape splits per instance, and the instances. A runner not listed records one whole-target row. */
type Shape = { name: string; instances: Partial<Record<Runner, readonly string[]>>; tagFor: Partial<Record<Runner, string>> };
const SHAPES: Shape[] = [
  { name: "a single row per module", instances: {}, tagFor: {} },
  { name: "per-app rows (a monorepo)", instances: { M4: APPS, M5: APPS, M9: APPS, M10: APPS }, tagFor: { M4: APPS[0]!, M5: APPS[0]!, M9: APPS[0]!, M10: APPS[0]! } },
  // Two Supabase projects: M7 and the live M10 are per project (the code tier rides the first project's row), the app runners stay per app.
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

describe("every row this change declares assembles in each coverage-row shape (156-R1-1)", () => {
  it("finds declared rows in the producers it touched", async () => {
    const rows = await declaredRows();
    expect(rows.length).toBeGreaterThan(25);
    expect(new Set(rows.map((r) => r.runner))).toEqual(new Set(["M1", "M3", "M4", "M5", "M6", "M7", "M8", "M9"]));
  });

  it.each(SHAPES.flatMap((shape) => (["as-is", "reversed"] as const).map((order) => [shape.name, order, shape] as const)))("%s, %s: none throws and the document validates", async (_name, order, shape) => {
    const rows = await declaredRows();
    for (const row of rows) {
      const doc = assemble([row], shape, order);
      expect(validateFindings(doc).ok, `${row.finding.id} in ${shape.name}`).toBe(true);
    }
    const all = assemble(rows, shape, order);
    expect(validateFindings(all).ok).toBe(true);
    // Every row that declares a class reached a coverage row's notices only for a class with an effect, and none was dropped silently.
    const effective = rows.filter((r) => r.finding.coverageClass !== "method-limit");
    const noticed = all.coverage!.flatMap((row) => row.notices ?? []);
    expect(noticed.length).toBeGreaterThanOrEqual(effective.length);
  });
});

// The table above is built by hand from the producers; this scan is the net under it. It counts, as src/coverage-notices.test.ts does for
// the undeclared rows, every object literal that sets an "N/A" confidence and names `coverageClass`, per file. A file that declares a
// row has to be classified here as assembled by this file, by a real-runner test, or by another batch's test, so a declared row always has an owner.
const ROOT = fileURLToPath(new URL("..", import.meta.url));
function declaredRowsIn(text: string, name: string): number {
  const file = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true);
  const contains = (node: ts.Node, test: (n: ts.Node) => boolean): boolean => test(node) || ts.forEachChild(node, (child) => contains(child, test) || undefined) === true;
  let count = 0;
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      const confidence = node.properties.find((p): p is ts.PropertyAssignment => ts.isPropertyAssignment(p) && p.name.getText() === "confidence");
      const marksNa = confidence !== undefined && contains(confidence.initializer, (n) => (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && n.text === "N/A");
      if (marksNa && contains(node, (n) => ts.isIdentifier(n) && n.text === "coverageClass")) count += 1;
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  return count;
}

describe("a file that declares a row has an owner in these tests (156-R2-7)", () => {
  const HERE = ["src/quality-scan.ts", "src/simplify-scan.ts", "src/mutation-workspace.ts", "src/detectors/bundle-stats.ts", "src/detectors/m5-hardcoded-deployment.ts", "src/hotspot-scan.ts", "src/vitals-history.ts", "src/ai-authorship-history.ts", "src/diverged-clones.ts", "src/scan/supabase-authorization.ts", "src/detectors/app-router.ts", "src/lighthouse.ts", "src/detectors/boundary-model.ts", "src/detectors/hook-deps.ts"];
  const REAL_RUNNER = ["src/audit-runners.ts"]; // M1-BRIEF-00 and M10-ALIAS-00: src/audit-runner.test.ts runs them through runAudit and assembleEngagementDocument
  it("lists every scanned file that declares a row", () => {
    const roots: [string, RegExp][] = [["src", /\.(ts|mjs)$/], ["tools", /\.(ts|mjs)$/], ["report-template", /\.mjs$/]];
    const found = roots.flatMap(([root, extension]) => readRecursiveSafe(`${ROOT}${root}`)
      .filter((path) => extension.test(path) && !/(\.test\.|__fixtures__|\.pinned|node_modules|\.d\.)/.test(path))
      .flatMap((path) => (declaredRowsIn(readFileSync(`${ROOT}${root}/${path}`, "utf8"), path) > 0 ? [`${root}/${path}`] : [])));
    // These two declare rows whose confidence is not the "N/A" literal (a default of the shared helper, "Confirmed"), which the scan does not see; the table above holds them.
    const unseen = ["src/scan/supabase-authorization.ts", "src/vitals-history.ts"];
    const mine = found.filter((file) => [...HERE, ...REAL_RUNNER].includes(file));
    expect(mine.sort()).toEqual([...HERE, ...REAL_RUNNER].filter((file) => !unseen.includes(file)).sort());
    // Declared elsewhere, by the batches that own them: none of this change's files may be missing from the two lists above.
    expect(found.filter((file) => file === "src/data-class-escalation.ts" || file === "tools/pii-classify.mjs")).toEqual([]);
  });
});

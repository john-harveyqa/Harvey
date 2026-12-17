import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error pii-classify is a plain .mjs tool with no declaration file
import { valueSamplingToFindings } from "../tools/pii-classify.mjs";
import { AUDIT_MODULES, type ModuleCoverage } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { dataClassJoinNotAssessed } from "./data-class-escalation.js";
import { detectAppRouterFindings } from "./detectors/app-router.js";
import { parseBundleStats, parseViteBundleStats } from "./detectors/bundle-stats.js";
import { detectHookDepFindings } from "./detectors/hook-deps.js";
import { detectM5HardcodedDeploymentFindings } from "./detectors/m5-hardcoded-deployment.js";
import { tenantKeySchemaFinding } from "./diverged-clones.js";
import { detectTargetFramework } from "./scan/framework-detect.js";
import { validateFindings, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";
import { capScopeFinding, knowledgeRiskNotAssessed, type VitalsReport } from "./hotspot-scan.js";
import { lighthouseUnavailableFinding, parseLighthouseFindings } from "./lighthouse.js";
import { mutationWorkspaceFinding, type MutationWorkspace } from "./mutation-workspace.js";
import {
  jscpdIgnoreScopeFinding, jscpdSettingsFinding, jscpdUnavailableFinding, knipEntryUncertainFinding, knipReachFinding,
  knipReducedTierFinding, knipSettingsFinding, knipUnavailableFinding,
} from "./quality-scan.js";
import { loadEffectiveAuthorization } from "./scan/supabase-authorization.js";
import { notRegularFileFinding, outsideTargetLinkFinding, unresolvedLinkFinding } from "./simplify-scan.js";
import { vitalsAvailabilityFinding } from "./vitals-history.js";

// GitLab #3046 and #3047: the M3 to M10 notice producers declare the class of each disclosure row from what the run
// measured (src/coverage-notices.ts turns the declaration into the module's row). Each producer is called with the counts
// that make its id mean one situation and then another, and every row that declares `core-not-run` is followed through
// assembleEngagementDocument to a Partial module row that validateFindings accepts.

const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-17", commit: "x", auditor: "a", confidential: true, overallHealth: 7,
  tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const env = { connected: false, dynamic: false, llm: false };
const everyModuleRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const statusOf = (rows: readonly CoverageRow[] | undefined, module: string) => rows!.find((row) => row.module === module)!.status;
const documentOf = (findings: Finding[]) => assembleEngagementDocument(everyModuleRan(), env, findings, meta);
const classOf = (finding: Finding | undefined) => finding?.coverageClass;
const byId = (findings: readonly Finding[], id: string) => findings.find((f) => f.id === id);

const withTree = <T>(files: Record<string, string>, body: (root: string) => T): T => {
  const root = mkdtempSync(join(tmpdir(), "harvey-classes-"));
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

const vitals = JSON.parse(readFileSync(new URL("./__fixtures__/vitals-report.json", import.meta.url), "utf8")) as VitalsReport;
const availability = (over: Partial<Parameters<typeof vitalsAvailabilityFinding>[0]> = {}): Parameters<typeof vitalsAvailabilityFinding>[0] => ({
  currentHealth: { status: "examined", unitsExamined: 7 },
  historyTrend: { status: "examined", unitsExamined: 7 },
  knowledgeRisk: { status: "examined", unitsExamined: 7 },
  aiProvenance: { status: "examined", unitsExamined: 2 },
  ...over,
});
const workspace = { id: "w", directory: "apps/web", manifest: "apps/web/package.json", productionSources: ["a.ts", "b.ts"], configuredSources: [], selectedSources: ["a.ts"], unselectedSources: ["b.ts"], candidateTests: [] } as unknown as MutationWorkspace;

describe("the M4 and M5 quality producers declare their class (GitLab #3046)", () => {
  it("a step that did not complete is core; a result that ran with a stated limit is a method note", () => {
    expect(classOf(knipUnavailableFinding("apps/web: timed out"))).toBe("core-not-run");
    expect(classOf(jscpdUnavailableFinding("apps/web: timed out"))).toBe("core-not-run");
    expect(classOf(jscpdIgnoreScopeFinding([{ glob: "**/.pnpm-store/**", count: 3 }]))).toBe("method-limit");
    expect(classOf(jscpdSettingsFinding(["output"]))).toBe("method-limit");
    expect(classOf(knipSettingsFinding(["entry"]))).toBe("method-limit");
    expect(classOf(knipReachFinding(true, "No reference leaves the folder."))).toBe("method-limit");
    expect(classOf(knipEntryUncertainFinding("apps/web: 90% of files unused"))).toBe("method-limit");
    expect(classOf(knipReducedTierFinding("apps/web: dependencies not installed"))).toBe("method-limit");
  });

  it("each core row gives Partial for its module and no other", () => {
    for (const [finding, module] of [[knipUnavailableFinding("apps/web: timed out"), "M5"], [jscpdUnavailableFinding("apps/web: timed out"), "M4"]] as const) {
      const doc = documentOf([finding]);
      expect(statusOf(doc.coverage, module)).toBe("partial");
      expect(doc.coverage!.find((row) => row.module === module)!.reason).toContain(finding.id);
      for (const other of AUDIT_MODULES.filter((m) => m !== module)) expect(statusOf(doc.coverage, other)).toBe("ran");
      expect(validateFindings(doc).ok).toBe(true);
    }
    // A method note beside it changes nothing.
    expect(statusOf(documentOf([knipReachFinding(true, "r")]).coverage, "M5")).toBe("ran");
  });
});

describe("M6 rows for files the audit did not read (GitLab #3046)", () => {
  it("files the audit never opens or follows by design are scope left out; a link it could not resolve is left undeclared", () => {
    expect(classOf(notRegularFileFinding(["pipe"])[0])).toBe("optional-scope");
    expect(classOf(outsideTargetLinkFinding(["../x"])[0])).toBe("optional-scope");
    // Whether an unresolved link points at nothing or at a place the audit may not search is not measured, so no class is chosen.
    expect(classOf(unresolvedLinkFinding(["dangling.ts"])[0])).toBeUndefined();
    const doc = documentOf(notRegularFileFinding(["pipe"]));
    expect(statusOf(doc.coverage, "M6")).toBe("ran");
    expect(doc.coverage!.find((row) => row.module === "M6")!.notices).toEqual([expect.objectContaining({ id: "M6-UNREAD-01", class: "optional-scope" })]);
  });
});

describe("M8 workspace rows (GitLab #3046)", () => {
  it("a workspace whose mutation run did not complete leaves production files unassessed: Partial", () => {
    for (const state of ["bounded", "timed-out", "not-selected"]) {
      const finding = mutationWorkspaceFinding(workspace, state, "reason");
      expect(classOf(finding)).toBe("core-not-run");
    }
    const doc = documentOf([mutationWorkspaceFinding(workspace, "bounded", "1 production file remains unassessed")]);
    expect(statusOf(doc.coverage, "M8")).toBe("partial");
    expect(validateFindings(doc).ok).toBe(true);
  });
});

describe("M7 bundle, hook and Lighthouse rows (GitLab #3046)", () => {
  it("a Turbopack build with page routes but no per-route attribution leaves the per-route check unrun: Partial", () => {
    withTree({
      ".next/build-manifest.json": JSON.stringify({ pages: {}, rootMainFiles: [] }),
      ".next/app-path-routes-manifest.json": JSON.stringify({ "/page": "/", "/about/page": "/about" }),
    }, (root) => {
      const rows = parseBundleStats(join(root, ".next"));
      expect(rows.map((f) => [f.id, f.coverageClass])).toEqual([["M7B-03", "core-not-run"]]);
      const doc = documentOf(rows);
      expect(statusOf(doc.coverage, "M7")).toBe("partial");
      expect(validateFindings(doc).ok).toBe(true);
    });
  });

  it("a Vite dist with assets and no index.html leaves the first-load budget unchecked: Partial", () => {
    withTree({ "dist/assets/app.js": "console.log('x');\n".repeat(50) }, (root) => {
      const rows = parseViteBundleStats(join(root, "dist"));
      expect(rows.map((f) => [f.id, f.coverageClass])).toEqual([["M7B-V0", "core-not-run"]]);
      expect(statusOf(documentOf(rows).coverage, "M7")).toBe("partial");
    });
  });

  it("the hook lint row exists only when a file could not be parsed, and stays undeclared: it is routed through the M9 runner's instance, a module-less taxonomy would land it on M1", () => {
    const parses = { path: "src/a.tsx", text: "import { useEffect } from 'react';\nexport const A = () => { useEffect(() => {}, []); return null; };\n" };
    expect(detectHookDepFindings([parses]).filter((f) => f.id === "M7H-00")).toEqual([]);
    const broken = { path: "src/b.tsx", text: "useEffect(() => { const = ;\n" };
    const rows = detectHookDepFindings([parses, broken]).filter((f) => f.id === "M7H-00");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.coverageClass).toBeUndefined();
    expect(rows[0]!.module).toBeUndefined();
  });

  it("Lighthouse: an errored metric audit and a tier that could not run are measurements that did not happen", () => {
    const page = { route: "/", result: { categories: { performance: { score: 0.4 } }, audits: { "largest-contentful-paint": { scoreDisplayMode: "error", errorMessage: "no paint" } } } };
    const errored = parseLighthouseFindings([page as never]).filter((f) => f.taxonomy.includes("not measured"));
    expect(errored.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    expect(classOf(lighthouseUnavailableFinding("no build script"))).toBe("core-not-run");
    expect(statusOf(documentOf([lighthouseUnavailableFinding("no build script")]).coverage, "M7")).toBe("partial");
  });
});

describe("M9 and M1 rows of the App Router detector (GitLab #3046)", () => {
  const rows = (files: { path: string; text: string }[], framework?: Parameters<typeof detectAppRouterFindings>[1], workspaces: Parameters<typeof detectAppRouterFindings>[2] = [], orm?: Parameters<typeof detectAppRouterFindings>[3]) =>
    detectAppRouterFindings(files, framework, workspaces, orm).filter((f) => f.confidence === "N/A");

  it("a cache call whose callback is not decidable from its file leaves those sites unassessed: Partial", () => {
    const text = "import { unstable_cache } from \"next/cache\";\nimport { loadOrders } from \"../../lib/orders\";\nconst cached = unstable_cache(loadOrders, [\"orders\"]);\nexport default async function Page() { return <div>{(await cached()).length}</div>; }\n";
    const row = rows([{ path: "app/orders/page.tsx", text }]).filter((f) => f.taxonomy === "M9 — Cross-user cache bleed — not assessed");
    expect(row.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    expect(statusOf(documentOf(row).coverage, "M9")).toBe("partial");
    // An inline callback decides, and there is no row at all.
    const inline = text.replace("unstable_cache(loadOrders,", "unstable_cache(async () => 1,");
    expect(rows([{ path: "app/orders/page.tsx", text: inline }]).filter((f) => f.taxonomy === "M9 — Cross-user cache bleed — not assessed")).toEqual([]);
  });

  it("a client-supplied owner id site set aside whole is a population not judged: the M1 row is Partial", () => {
    const text = "\"use server\";\nimport { createClient } from \"@/lib/supabase\";\n\nexport async function updateOrganisationLogo(input: { user_id: string; logo: string }) {\n  const supabase = createClient();\n  await supabase.from(\"profiles\").update({ logo: input.logo }).eq(\"user_id\", input.user_id);\n}\n";
    const row = rows([{ path: "app/actions.ts", text }]).filter((f) => f.taxonomy === "M1 — Client-supplied owner id — scope");
    expect(row.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    expect(statusOf(documentOf(row).coverage, "M1")).toBe("partial");
  });

  it("a framework no M9 check reads is core; a non-SSR SPA, which has none of the surfaces, is not applicable and keeps M9 assessed", () => {
    const files = [{ path: "src/main.tsx", text: "export const x = 1;\n" }];
    const astro = rows(files, "other", [{ rel: "apps/site", framework: "astro" }]).filter((f) => f.taxonomy === "M9 — Not assessed (framework unsupported)");
    expect(astro).toEqual([]);
    const unsupported = rows([{ path: "apps/site/src/p.ts", text: "export const x = 1;\n" }], "other", [{ rel: "apps/site", framework: "astro" }]).filter((f) => f.taxonomy === "M9 — Not assessed (framework unsupported)");
    expect(unsupported.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    expect(statusOf(documentOf(unsupported).coverage, "M9")).toBe("partial");
    const spa = rows([{ path: "apps/web/src/main.tsx", text: "export const x = 1;\n" }], "other", [{ rel: "apps/web", framework: "vite" }]).filter((f) => f.taxonomy === "M9 — Not applicable (non-Next SPA)");
    expect(spa.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
  });

  it.each([["Qwik City", { "@builder.io/qwik-city": "1" }], ["Vike", { vike: "1" }], ["SolidStart", { "@solidjs/start": "1" }]])("%s, which renders on the server, resolves to the Vite fallback and is not read as not applicable", (_name, dependency) => {
    withTree({ "package.json": JSON.stringify({ dependencies: { vite: "5", ...dependency } }), "src/main.tsx": "export const x = 1;\n" }, (root) => {
      const framework = detectTargetFramework(root);
      expect(framework).toBe("vite");
      const row = detectAppRouterFindings([{ path: "src/main.tsx", text: "export const x = 1;\n" }], framework).filter((f) => f.taxonomy === "M9 — Not applicable (non-Next SPA)");
      expect(row.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
      expect(statusOf(documentOf(row).coverage, "M9")).toBe("partial");
    });
  });

  it("a recognised non-Supabase data layer skips three checks, each a core row; a Supabase target draws none", () => {
    const file = { path: "app/page.tsx", text: "export default function Page() { return null; }\n" };
    const prisma = rows([file], undefined, [], "prisma").filter((f) => f.taxonomy.endsWith("— not assessed") && f.title.includes("data layer"));
    expect(prisma.map((f) => f.coverageClass)).toEqual(["core-not-run", "core-not-run", "core-not-run"]);
    expect(statusOf(documentOf(prisma).coverage, "M9")).toBe("partial");
    expect(rows([file], undefined, [], "supabase").filter((f) => f.title.includes("data layer"))).toEqual([]);
  });
});

describe("M10 rows (GitLab #3046, #3047)", () => {
  it("the severity join row is a method note: it assembles beside per-app M10 rows, lands on each, and demotes nothing", () => {
    expect(classOf(dataClassJoinNotAssessed("no schema"))).toBe("method-limit");
    const perApp: ModuleCoverage[] = [...everyModuleRan().filter((row) => row.module !== "M10"), { module: "M10", status: "ran", detail: "a", instance: "apps/a" }, { module: "M10", status: "ran", detail: "b", instance: "apps/b" }];
    for (const rows of [perApp, [...perApp].reverse(), everyModuleRan()]) {
      const doc = assembleEngagementDocument(rows, env, [], meta);
      expect(doc.findings.find((f) => f.id === "M10-ESCALATION-00")?.coverageClass).toBe("method-limit");
      expect(doc.coverage!.filter((row) => row.module === "M10").every((row) => row.status === "ran")).toBe(true);
      expect(validateFindings(doc).ok).toBe(true);
    }
    // With a data map the join ran and there is no row; M10 reads as recorded.
    const mapped = assembleEngagementDocument(perApp, env, [], meta, undefined, {});
    expect(mapped.findings.some((f) => f.id === "M10-ESCALATION-00")).toBe(false);
    expect(mapped.coverage!.filter((row) => row.module === "M10").every((row) => row.status === "ran")).toBe(true);
  });

  it("value sampling: candidates it failed to read are a step that did not complete; with none unread the row states its method", () => {
    const sampled = (over: Record<string, unknown>) => valueSamplingToFindings({ candidateCount: 4, sampledCount: 4, errorCount: 0, results: [], ...over }).find((f: Finding) => f.id === "M10-VS-00") as Finding;
    expect(classOf(sampled({}))).toBe("method-limit");
    expect(classOf(sampled({ sampledCount: 3, errorCount: 1 }))).toBe("core-not-run");
    // The two runs in one process keep their own class.
    expect(classOf(sampled({}))).toBe("method-limit");
    const doc = documentOf([sampled({ sampledCount: 3, errorCount: 1 })]);
    expect(statusOf(doc.coverage, "M10")).toBe("partial");
    expect(doc.coverage!.find((row) => row.module === "M10")!.notices).toEqual([expect.objectContaining({ id: "M10-VS-00", class: "core-not-run" })]);
  });
});

describe("M5 hardcoded-deployment source coverage (GitLab #3046)", () => {
  it("a row exists only when the inventory holds paths and the selector admitted none, and then the classifier did not run", () => {
    const python = [{ path: "svc/app.py", text: "x = 1\n" }];
    const rows = detectM5HardcodedDeploymentFindings([], { productSourceInventory: python });
    expect(rows.map((f) => f.coverageClass)).toEqual(["core-not-run"]);
    expect(statusOf(documentOf(rows).coverage, "M5")).toBe("partial");
    const typescript = [{ path: "src/a.ts", text: "export const x = 1;\n" }];
    expect(detectM5HardcodedDeploymentFindings(typescript, { productSourceInventory: typescript })).toEqual([]);
  });
});

describe("M3 rows (GitLab #3046)", () => {
  it("M3-SCOPE-00: vitals' caps are a limit of the method whether or not every total could be derived", () => {
    const wide = { ...vitals, files_analyzed: 1792, file_health: Object.fromEntries(Array.from({ length: 314 }, (_, i) => [`src/f${i}.ts`, 5])) } as VitalsReport;
    const derived = capScopeFinding(wide, 10, "");
    const underivable = capScopeFinding({ ...wide, file_health: undefined, files_analyzed: undefined } as unknown as VitalsReport, undefined, "no coupling total");
    expect([derived.confidence, underivable.confidence]).toEqual(["Confirmed", "N/A"]);
    expect([classOf(derived), classOf(underivable)]).toEqual(["method-limit", "method-limit"]);
    expect(statusOf(documentOf([underivable]).coverage, "M3")).toBe("ran");
  });

  it("M3-KNOWLEDGE-00: a measured clean result and an unmeasured one both stay undeclared, since the report cannot separate a target without history from a step that did not run", () => {
    const clean = { ...vitals, knowledge_risk: [] } as VitalsReport;
    const noGit = { ...vitals, knowledge_risk: [], mode: "complexity-only" } as VitalsReport;
    const starved = { ...vitals, knowledge_risk: [], file_health: {}, files_analyzed: undefined } as unknown as VitalsReport;
    expect(knowledgeRiskNotAssessed(clean)[0]).toMatchObject({ confidence: "Confirmed" });
    for (const shape of [clean, noGit, starved]) expect(classOf(knowledgeRiskNotAssessed(shape)[0])).toBeUndefined();
    expect(knowledgeRiskNotAssessed(noGit)[0]).toMatchObject({ confidence: "N/A" });
  });

  it("M3-AVAILABILITY-00: file health not examined or a sub-signal that failed is core; a sub-signal not available is scope; all examined is a statement", () => {
    const row = (over: Parameters<typeof availability>[0]) => vitalsAvailabilityFinding(availability(over));
    expect(classOf(row({}))).toBe("method-limit");
    // A first run has no prior snapshot and a repository may hold no AI files: neither demotes M3.
    expect(classOf(row({ historyTrend: { status: "not-assessed", unitsExamined: 0, reason: "no prior snapshot" } }))).toBe("optional-scope");
    expect(classOf(row({ aiProvenance: { status: "not-assessed", unitsExamined: 0, reason: "no AI files" } }))).toBe("optional-scope");
    // A step that was attempted and failed did not run: a history snapshot that could not be copied, git refused.
    expect(classOf(row({ knowledgeRisk: { status: "failed", unitsExamined: 0, reason: "git refused" } }))).toBe("core-not-run");
    expect(classOf(row({ historyTrend: { status: "failed", unitsExamined: 0, reason: "the prior snapshot could not be copied" } }))).toBe("core-not-run");
    expect(statusOf(documentOf([row({ historyTrend: { status: "failed", unitsExamined: 0 } })]).coverage, "M3")).toBe("partial");
    const reduced = row({ currentHealth: { status: "not-assessed", unitsExamined: 0, reason: "the reduced tier does not compute Vitals file health" } });
    expect(classOf(reduced)).toBe("core-not-run");
    expect(classOf(row({ currentHealth: { status: "failed", unitsExamined: 0, reason: "vitals exited 1" }, aiProvenance: { status: "not-assessed", unitsExamined: 0 } }))).toBe("core-not-run");
    // Several rows in one document, in both orders: the module is Partial only for the core one.
    for (const order of [[row({}), reduced], [reduced, row({})]]) expect(statusOf(documentOf(order).coverage, "M3")).toBe("partial");
    expect(statusOf(documentOf([row({}), row({ historyTrend: { status: "not-assessed", unitsExamined: 0 } })]).coverage, "M3")).toBe("ran");
    expect(validateFindings(documentOf([reduced])).ok).toBe(true);
  });
});

describe("M4 tenant-key schema row and database authorization (GitLab #3046)", () => {
  it("a Prisma schema left out by design is scope; one refused for permissions or over the size bound is a read that failed", () => {
    const by = (reasons: string[]) => tenantKeySchemaFinding(reasons.map((reason, i) => ({ path: `p${i}/schema.prisma`, reason })))[0]!;
    const designed = by(["it is not a regular file", "it is a link that resolves outside the target"]);
    expect(classOf(designed)).toBe("optional-scope");
    expect(classOf(by(["the audit was not permitted to read it"]))).toBe("core-not-run");
    expect(classOf(by(["it is larger than the 2 MiB bound"]))).toBe("core-not-run");
    // One failed read among designed exclusions decides the row, in both orders.
    expect(classOf(by(["it is not a regular file", "the audit was not permitted to read it"]))).toBe("core-not-run");
    expect(classOf(by(["the audit was not permitted to read it", "it is not a regular file"]))).toBe("core-not-run");
    expect(tenantKeySchemaFinding([])).toEqual([]);
    const doc = documentOf([designed]);
    expect(statusOf(doc.coverage, "M4")).toBe("ran");
    expect(doc.coverage!.find((r) => r.module === "M4")!.notices).toEqual([expect.objectContaining({ id: "M4-TKEY-00", class: "optional-scope" })]);
    expect(statusOf(documentOf([by(["it is larger than the 2 MiB bound"])]).coverage, "M4")).toBe("partial");
  });

  const snapshotUrl = new URL("./scan/__fixtures__/supabase/effective-authorization-catalog.json", import.meta.url);
  const recorded = (): { authorization: { tables: { name: string; role: string; columns: unknown[] }[] } } => JSON.parse(readFileSync(snapshotUrl, "utf8"));

  it("SB-AUTHZ-00: a catalog read in full states its method; a read that failed or was cut off is a step that did not run", async () => {
    const ok = await loadEffectiveAuthorization(async () => [{ authorization: recorded().authorization }], ["public"]);
    const assessed = byId(ok.findings, "SB-AUTHZ-00")!;
    expect(assessed.title).toContain("assessed");
    expect(classOf(assessed)).toBe("method-limit");
    const snapshot = recorded().authorization;
    snapshot.tables.find((t) => t.name === "column_open" && t.role === "anon")!.columns.pop();
    const incomplete = await loadEffectiveAuthorization(async () => [{ authorization: snapshot }], ["public"]);
    const failed = await loadEffectiveAuthorization(async () => { throw new Error("catalog not visible"); }, ["public"]);
    for (const result of [incomplete, failed]) {
      expect(result.findings.map((f) => [f.id, f.coverageClass])).toEqual([["SB-AUTHZ-00", "core-not-run"]]);
    }
    // One document, both orders: the notice that did not run decides the module.
    const doc = documentOf([...failed.findings, ...ok.findings.filter((f) => f.id !== "SB-AUTHZ-00")]);
    expect(statusOf(doc.coverage, "M1")).toBe("partial");
    expect(validateFindings(doc).ok).toBe(true);
    expect(statusOf(documentOf([assessed]).coverage, "M1")).toBe("ran");
  });
});

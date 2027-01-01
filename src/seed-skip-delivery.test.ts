// GitLab #4047: a table the two-tenant seed skipped is named in what the client receives. Every assertion here reads the
// rendered HTML, through the stand-up's own skip record, the written M2 pass or not-assessed record, and run-audit.

import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit, type ModuleRunner, type RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import { buildProvisioningPlan, runDynamicValidation, runMultiProjectDynamicValidation, type StandUpRunner } from "./dynamic-validate.js";
import type { Finding, ReportMeta } from "./findings.js";
import type { M2Family, SurfaceOutcome } from "./m2-scope-receipt.js";
import { appRouteDiscoveryRow, authAttackRow, supabaseSurfaceRows, type AppBehaviorProbed, type ScopeRow } from "./pentest/scope-ledger.js";
import type { SeedSkip } from "./pentest/two-tenant-seed.js";
import { runPrismaDynamicValidation, type PrismaStandUpRunner } from "./prisma-dynamic.js";
import { buildHtml } from "../report-template/render.mjs";

const NOW = Date.parse("2026-12-15T12:00:00.000Z");
const now = () => new Date(NOW).toISOString();
const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-15", commit: "abc", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};

const skip = (table: string): SeedSkip => ({ table, constraint: `${table}_check`, reason: "check_violation" });
const sentence = (table: string) =>
  `seed: table "${table}" was SKIPPED — its seed rows were refused on ${table}_check (check_violation); Harvey's generic two-tenant seed could not produce valid rows for this table, so its cross-tenant isolation was NOT probed`;
const many = (n: number) => Array.from({ length: n }, (_, i) => `table_${String(i).padStart(3, "0")}`);

const dirs: string[] = [];
const scratch = (): string => { const d = mkdtempSync(join(tmpdir(), "harvey-seed-skip-")); dirs.push(d); return d; };
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });

const FAMILIES: M2Family[] = ["identity-anon", "identity-tenant-a", "identity-tenant-b", "postgrest", "graphql", "realtime", "storage", "app-routes", "data-residue", "auth-attack", "concurrency", "business-logic", "file-upload", "webhook-replay", "active-exploit"];
const ALL_ASSESSED: SurfaceOutcome[] = FAMILIES.map((family) => ({ family, outcome: "assessed" }));
const ALL_PROBED: AppBehaviorProbed = { concurrency: "probed", businessLogic: "probed", upload: "probed", webhook: "probed", activeExploit: "probed" };
const identityRows: ScopeRow[] = ["identity: unauthenticated (anon)", 'identity: tenant A member (role "member")', 'identity: tenant B member (role "member")'].map((surface) => ({ surface, status: "probed", detail: "d" }));
const FINDING = { id: "M2-IDOR-1", severity: "High", confidence: "Confirmed", title: "cross-tenant read", category: "security", taxonomy: "M2 — Tenant isolation", location: "orders/[id]", status: "open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3 } as unknown as Finding;

const supabaseRunner = (seedSkips: SeedSkip[], over: Partial<StandUpRunner> = {}): StandUpRunner => ({
  standUpDb: () => ({ ok: true, output: "", seedSkips, scopeRows: [...identityRows, ...supabaseSurfaceRows(true)] }),
  runApp: () => ({ ok: true, output: "" }),
  pentest: () => ({ ok: true, findings: [FINDING], output: "", scopeRows: [appRouteDiscoveryRow([]), authAttackRow(true)], appBehaviorProbed: ALL_PROBED, surfaceOutcomes: ALL_ASSESSED }),
  ...over,
});
const layout = (dir = "/repo/supabase/migrations") => ({ migrationDirs: [dir], schemaFiles: [], scripts: { build: "next build", start: "next start" }, externalSeamDeps: [] });
const plan = () => buildProvisioningPlan(layout(), "create table orders (id uuid primary key, tenant_id uuid);", "/repo");
const supabase = (seedSkips: SeedSkip[], over: Partial<StandUpRunner> = {}) => {
  const target = scratch();
  const artifacts = scratch();
  const result = runDynamicValidation({ targetDir: target, layout: layout(), plan: plan(), artifactsDir: artifacts, now, runner: supabaseRunner(seedSkips, over) });
  return { target, artifacts, result };
};

const prismaRunner = (seedSkips: SeedSkip[], over: Partial<PrismaStandUpRunner> = {}): PrismaStandUpRunner => ({
  standUpDb: () => ({ ok: true, output: "stood up", seedSkips }),
  runApp: () => ({ ok: true, output: "booted" }),
  pentest: () => ({ ok: true, findings: [], output: "probed" }),
  ...over,
});
const prisma = (seedSkips: SeedSkip[], over: Partial<PrismaStandUpRunner> = {}) => {
  const target = scratch();
  const artifacts = scratch();
  mkdirSync(join(target, "prisma"), { recursive: true });
  const prismaLayout = { schemaPath: join(target, "prisma/schema.prisma"), migrationsDir: join(target, "prisma/migrations"), scripts: { build: "next build", start: "next start" } };
  const result = runPrismaDynamicValidation({ targetDir: target, layout: prismaLayout, artifactsDir: artifacts, now, runner: prismaRunner(seedSkips, over) });
  return { target, artifacts, result };
};

const delivered = async ({ target, artifacts }: { target: string; artifacts: string }) => {
  const ctx: RunContext = {
    targetDir: target, env: { connected: false, dynamic: true, llm: false }, exec: async () => ({ ok: true, output: "" }),
    exists: (p) => { try { readFileSync(p); return true; } catch { return false; } }, now: NOW, artifactsDir: artifacts,
    readArtifact: (p) => JSON.parse(readFileSync(p, "utf8")),
  };
  const others = AUDIT_MODULES.filter((m) => m !== "M2").map((module): ModuleRunner => ({ module, producers: [], run: () => ({ status: "ran" as const, detail: `ran ${module}` }) }));
  const result = await runAudit([...others, AUDIT_RUNNERS.find((r) => r.module === "M2")!], ctx);
  const document = assembleEngagementDocument(result.recorded, ctx.env, result.findings, meta);
  const html = buildHtml(document).replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&#x27;/g, "'").replace(/&apos;/g, "'");
  return { row: document.coverage!.find((r) => r.module === "M2")!, html, document };
};

describe("a table the seed skipped reaches the rendered report (GitLab #4047)", () => {
  it("Supabase, no skip: the M2 row reads ran and nothing mentions a skipped table", async () => {
    const { row, html } = await delivered(supabase([]));
    expect(row.status).toBe("ran");
    expect(row.reason).toBeUndefined();
    expect(html).not.toContain("SKIPPED");
    expect(html).not.toContain("seed skipped");
  });

  it("Supabase, one skip: the report names the table, and the M2 row reads partial with the count", async () => {
    const { row, html } = await delivered(supabase([skip("visits")]));
    expect(html).toContain(sentence("visits"));
    expect(row.status).toBe("partial");
    expect(row.reason).toContain("tables the two-tenant seed skipped: 1 not probed on this run");
    expect(html).toContain("tables the two-tenant seed skipped: 1 not probed on this run");
  });

  it("Supabase, 250 skips: every table is named and the row states the count", async () => {
    const tables = many(250);
    const { row, html } = await delivered(supabase(tables.map(skip)));
    for (const table of tables) expect(html).toContain(sentence(table));
    expect(row.status).toBe("partial");
    expect(row.reason).toContain("250 not probed on this run");
  });

  it("Prisma, probed run with one skip: the report names the table", async () => {
    const { row, html } = await delivered(prisma([skip("visits")]));
    expect(html).toContain(sentence("visits"));
    expect(row.status).toBe("partial");
  });

  it("Prisma, probed run with no skip: nothing mentions a skipped table", async () => {
    const { html } = await delivered(prisma([]));
    expect(html).not.toContain("SKIPPED");
    expect(html).not.toContain("seed skipped");
  });

  const longBoot = `next build failed: ${"compile error in a route ".repeat(200)}`;
  const notProbed: [string, () => ReturnType<typeof prisma>][] = [
    ["Prisma, a long boot failure", () => prisma([skip("visits")], { runApp: () => ({ ok: false, output: longBoot }) })],
    ["Prisma, a failed pen-test step", () => prisma([skip("visits")], { pentest: () => ({ ok: false, findings: [], output: "curl failed" }) })],
    ["Supabase, a failed pen-test step", () => supabase([skip("visits")], { pentest: () => ({ ok: false, findings: [], output: "curl failed" }) })],
  ];
  it.each(notProbed)("%s: the not-assessed row still names the skipped table", async (_name, runIt) => {
    const run = runIt();
    expect(run.result.artifactPath).toBeNull();
    const { html } = await delivered(run);
    expect(html).toContain(sentence("visits"));
  });

  it("a not-assessed record with more skips than fit states how many it does not name", async () => {
    const tables = many(200);
    const run = prisma(tables.map(skip), { runApp: () => ({ ok: false, output: longBoot }) });
    const { html } = await delivered(run);
    const named = tables.filter((table) => html.includes(`"${table}"`));
    expect(named.length).toBeGreaterThan(0);
    expect(html).toContain(`200 table(s) were skipped by the two-tenant seed`);
    expect(html).toContain(`${200 - named.length} more skipped table(s) are not named here`);
    expect(html).toContain("authenticated cross-tenant BOLA probe");
  });

  it("a held credential in a skip's database message is redacted, and a long message is cut with the count", async () => {
    const held = "Zq9FakeHeldSeedValue1234567890";
    const seedSkips = [{ table: "visits", constraint: "visits_check", reason: `trigger said ${held} ${"x".repeat(5000)}` }];
    const over = { credentialEnvironment: () => ({ HARVEY_APP_COOKIE_A: held }) };
    for (const run of [supabase(seedSkips, over), prisma(seedSkips, over)]) {
      const { html } = await delivered(run);
      expect(html).not.toContain(held);
      expect(html).toContain("trigger said [REDACTED]");
      expect(html).toMatch(/\[\d+ more characters not shown\]/);
      expect(html).not.toContain("x".repeat(400));
    }
  });

  it("two Supabase projects, one of which failed its pen-test: its skipped table is named beside the other's pass", async () => {
    const target = scratch();
    const artifacts = scratch();
    const dirsOf = ["a", "b"].map((name) => { const d = join(target, "apps", name, "supabase", "migrations"); mkdirSync(d, { recursive: true }); return d; });
    const result = runMultiProjectDynamicValidation({
      targetDir: target, layout: { ...layout(), migrationDirs: dirsOf }, artifactsDir: artifacts, now,
      makeProject: (project) => ({
        runner: project.label.endsWith("a") ? supabaseRunner([skip("visits")], { pentest: () => ({ ok: false, findings: [], output: "curl failed" }) }) : supabaseRunner([skip("orders")]),
        stop: () => undefined,
      }),
    });
    expect(result.artifactPath).not.toBeNull();
    const { html } = await delivered({ target, artifacts });
    expect(html).toContain(sentence("visits"));
    expect(html).toContain(sentence("orders"));
  });
});

// The cover's tenant-isolation claim rests on M2 and on a named list of M1 tenant-scoping steps (GitLab#3249), and counts
// an open M9 cross-user cache bleed as isolation evidence (GitLab#3254).

import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { isTenantScopingNotice, NOT_TENANT_SCOPING_NOTICES, NOT_TENANT_SCOPING_STEPS, TENANT_SCOPING_STEPS } from "../report-template/tenant-scoping.mjs";
import { assembleEngagementDocument, TENANT_ISOLATION_GAPS_FOUND } from "./audit-report.js";
import { AUDIT_MODULES, type EngagementEnv, type ModuleCoverage } from "./audit-coverage.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { Finding, ReportMeta } from "./findings.js";
import { readRecursiveSafe } from "./fs-walk.js";
import { MECHANICAL_REGISTRY } from "./scan/mechanical-engine-registry.js";

const root = resolve(import.meta.dirname, "..");
const env: EngagementEnv = { connected: true, dynamic: true, llm: true };
const stated = "Verified — tenants isolated";
const meta = { client: "c", subtitle: "s", date: "2026-12-21", commit: "abc1234", auditor: "a", confidential: true, overallHealth: 7, tenantIsolation: stated, authModel: "am", headline: "h", scope: "sc", methodology: "m", outOfScope: "o" } as ReportMeta;
const allRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran", detail: "ok" }));
const withStatus = (module: string, status: "partial" | "requires-live-run"): ModuleCoverage[] => allRan().map((row) => (row.module === module ? { ...row, status, reason: "no tier" } : row));
const row = (over: Partial<Finding> & { id: string }): Finding => ({ title: `row ${over.id}`, severity: "High", confidence: "Likely", category: "Security", taxonomy: "t", location: "a.ts:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 3, ease: 3, safety: 3, mechanical: true, ...over });
const notice = (id: string, coverageClass: Finding["coverageClass"] = "core-not-run"): Finding => row({ id, title: `notice ${id}`, severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: "Coverage — not assessed", coverageClass });
const cacheBleed = (over: Partial<Finding> = {}): Finding => row({ id: "M9-01", taxonomy: "M9 — Cross-user cache bleed", ...over });
const assemble = (recorded: ModuleCoverage[], findings: Finding[], written = stated) => assembleEngagementDocument(recorded, env, findings, { ...meta, tenantIsolation: written });
/** The cover as a reader sees it: the sentence followed by its pill. */
const cover = (doc: ReturnType<typeof assemble>): string => /Tenant isolation[\s\S]{0,400}?<\/div>\s*<div[^>]*>([\s\S]*?)<\/div>/.exec(buildHtml(doc))?.[1]?.trim() ?? buildHtml(doc);

const registeredSteps = [...new Set([
  ...MECHANICAL_REGISTRY.filter((entry) => entry.module === "M1").map((entry) => `${entry.phase}:${entry.id}`),
  ...Object.values(AUDIT_RUNNERS).flatMap((runner) => runner.producers).filter((producer) => producer.modules.includes("M1")).map((producer) => producer.id),
])];

describe("every M1 step is classified as tenant-scoping or not (GitLab#3249)", () => {
  const listed = TENANT_SCOPING_STEPS.map((entry) => entry.step);
  const excluded = Object.values(NOT_TENANT_SCOPING_STEPS).flat();

  it("puts each registered M1 step on exactly one side, and names no step that is not registered", () => {
    const classified = [...listed, ...excluded];
    expect(registeredSteps.length).toBeGreaterThan(50);
    expect(registeredSteps.filter((step) => !classified.includes(step))).toEqual([]);
    expect(classified.filter((step) => !registeredSteps.includes(step) && !step.startsWith("scope:"))).toEqual([]);
    expect(classified.filter((step, index) => classified.indexOf(step) !== index)).toEqual([]);
    expect(TENANT_SCOPING_STEPS.filter((entry) => entry.reason.length < 20)).toEqual([]);
  });

  it("classifies every coverage-row id the source writes, including the scope rows no registry lists", () => {
    const ids = new Set<string>();
    for (const path of readRecursiveSafe(join(root, "src"))) {
      if (!path.endsWith(".ts") || path.endsWith(".test.ts") || path.includes("__")) continue;
      for (const match of readFileSync(join(root, "src", path), "utf8").matchAll(/["'`]((?:M1|SB|SEM)-(?:[A-Z]+-)*\d\d)["'`]/g)) ids.add(match[1]!);
    }
    const not = Object.values(NOT_TENANT_SCOPING_NOTICES).flat();
    const excludedId = (id: string): boolean => not.some((pattern) => (pattern.endsWith("*") ? id.startsWith(pattern.slice(0, -1)) : id === pattern));
    expect(ids.size).toBeGreaterThan(30);
    expect([...ids].filter((id) => !isTenantScopingNotice(id) && !excludedId(id))).toEqual([]);
    expect([...ids].filter((id) => isTenantScopingNotice(id) && excludedId(id))).toEqual([]);
  });
});

describe("a listed M1 tenant-scoping step that did not run lowers the cover sentence and the pill (GitLab#3249)", () => {
  const listedIds = TENANT_SCOPING_STEPS.flatMap((entry) => entry.notices.map((pattern) => pattern.replace("*", "X-00")));

  it.each(listedIds)("%s: not verified, naming the M1 scope and the notice", (id) => {
    const doc = assemble(allRan(), [notice(id)]);
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 scope");
    expect(cover(doc)).toContain('Not fully verified — see M1 scope <span class="pill pill-unverified">');
    expect(cover(doc)).toContain(`M1 tenant-scoping step not run (${id})`);
  });

  it("reads a per-app or repeated notice id as the producer's own", () => {
    for (const id of ["M1-EXT-00@apps/web", `M1-EXT-00~${"a".repeat(64)}-2`]) expect(isTenantScopingNotice(id)).toBe(true);
  });

  it("leaves the operator's sentence and the pill alone for an unlisted M1 notice, a listed one that is not core-not-run, and an M1 row partial for another reason", () => {
    for (const doc of [assemble(allRan(), [notice("M1-BRIEF-00")]), assemble(allRan(), [notice("M1-EXT-00", "optional-scope")]), assemble(withStatus("M1", "partial"), [])]) {
      expect(doc.meta.tenantIsolation).toBe(stated);
      expect(cover(doc)).toContain(`${stated} <span class="pill">verified</span>`);
    }
  });

  it("lowers when M1 did not run at all", () => {
    const doc = assemble(withStatus("M1", "requires-live-run"), []);
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 scope");
    expect(cover(doc)).toContain("M1 requires-live-run");
  });

  it("names both scopes when both are short, never restores a claim over the operator's negative sentence, and is stable", () => {
    const doc = assemble(withStatus("M2", "requires-live-run"), [notice("SEM-00")], "Isolation broken: cross-tenant read confirmed");
    expect(doc.meta.tenantIsolation).toBe("Not fully verified — see M1 and M2 scope");
    expect(cover(doc)).toContain("M1 tenant-scoping step not run (SEM-00); M2 requires-live-run");
    expect(assembleEngagementDocument(withStatus("M2", "requires-live-run"), env, [notice("SEM-00")], doc.meta).meta.tenantIsolation).toBe(doc.meta.tenantIsolation);
  });
});

describe("an open M9 cross-user cache bleed is tenant-isolation evidence (GitLab#3254)", () => {
  it.each([["M2 short", withStatus("M2", "requires-live-run"), [] as Finding[], "M2"], ["a listed M1 step not run", allRan(), [notice("SEM-00")], "M1"]])("reads gaps found with %s", (_label, recorded, beside, scope) => {
    const doc = assemble(recorded, [...beside, cacheBleed()]);
    expect(doc.meta.tenantIsolation).toBe(`Gaps found — not fully verified (see ${scope} scope)`);
    expect(cover(doc)).toContain(`Gaps found — not fully verified (see ${scope} scope) <span class="pill pill-unverified">`);
  });

  it("does not count another M9 finding, the cache-bleed not-assessed row, or a dismissed cache bleed", () => {
    const dismissed = cacheBleed({ assessment: { disposition: "false-positive", evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: "current", reason: "keyed per user", review: { reviewer: "auditor", evidence: ["a.ts:1"] } } as Finding["assessment"] });
    const others = [cacheBleed({ id: "M9-02", taxonomy: "M9 — Server→client data leak" }), cacheBleed({ id: "M9-03", taxonomy: "M9 — Unsafe/missing cache config" }), cacheBleed({ id: "M9-04", confidence: "N/A", coverageClass: "core-not-run" }), dismissed];
    for (const finding of others) expect(assemble(withStatus("M2", "partial"), [finding]).meta.tenantIsolation).toBe("Not fully verified — see M2 scope");
  });

  it("keeps the operator's sentence while M2 and the listed M1 steps ran", () => {
    expect(assemble(allRan(), [cacheBleed()]).meta.tenantIsolation).toBe(stated);
    expect(assemble(withStatus("M2", "partial"), [cacheBleed()]).meta.tenantIsolation).toBe(TENANT_ISOLATION_GAPS_FOUND);
  });
});

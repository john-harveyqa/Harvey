// GitLab #3232 and #3238: the readers that decide from a module's status read the derived row, the one the client sees.
// Each case runs the document assembler, which both `run-audit` (a fresh run) and the replay delivery (`--assemble`) call.

import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { mechanicalFinding } from "./scan/common.js";
import { AUDIT_MODULES, type AuditModule, type ModuleCoverage } from "./audit-coverage.js";
import { diffAgainstBaseline } from "./audit-diff.js";
import { tenantIsolationCover } from "../report-template/tenant-isolation.mjs";
import { assembleEngagementDocument, deriveCoverage, modulesRanInReport, scopeFollowingReport } from "./audit-report.js";
import { validateFindings, type AuditContext, type CoverageRow, type Finding, type ReportMeta } from "./findings.js";

const env = { connected: false, dynamic: false, llm: false };
const stated = "Verified — tenants isolated";
const meta: ReportMeta = {
  client: "C", subtitle: "s", date: "2026-12-20", commit: "x", auditor: "a", confidential: true,
  overallHealth: 7, tenantIsolation: stated, authModel: "oauth", headline: "h", scope: "sc", methodology: "m", outOfScope: "none",
};
const allRan = (): ModuleCoverage[] => AUDIT_MODULES.map((module) => ({ module, status: "ran" as const, detail: `ran ${module}` }));
const notice = (module: AuditModule): Finding => ({
  id: `${module}-NOTICE-00`, title: `${module} left a step unrun`, severity: "Info", confidence: "N/A", category: "Coverage", taxonomy: "Coverage ledger",
  location: "(engagement-wide)", status: "Open", evidence: "e", impact: "i", fix: "f", value: 1, ease: 4, safety: 5, coverageClass: "core-not-run",
});
const context = (over: Partial<AuditContext> = {}): AuditContext => ({
  engagementId: "e-1", kind: "client-audit", target: { id: "target:x", revision: "r1" }, producerVersions: { engine: "1" },
  schemaVersion: "finding-dispositions/1", assessedScope: ["M1"], scopeComplete: true, ...over,
});

const defect = (module: AuditModule, over: Partial<Finding> = {}): Finding => ({
  id: `${module}-RLS-01`, title: "A table has no row-level security", severity: "High", confidence: "Confirmed", category: "Security", taxonomy: `${module} — tenant isolation`,
  location: "db/schema.sql:1", status: "Open", evidence: "e", impact: "i", fix: "f", value: 4, ease: 3, safety: 4, ...over,
});
// An M1 row filed under the multi-tenant category by its producer: unreviewed, so it reads pending-review.
const isolation = (over: Partial<Finding> = {}): Finding => defect("M1", { category: "Multi-tenant security", taxonomy: "M1 — Multi-tenant security", ...over });
const confirmedIsolation = (): Finding => isolation({ assessment: { disposition: "confirmed", evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: "current", reason: "reviewed by the auditor", review: { reviewer: "auditor", evidence: ["db/schema.sql:1"] } } });
// Rows that roll up to M1 by the ledger's fallback for unprefixed rows and say nothing about tenant isolation.
const UNRELATED: [string, Finding][] = [
  ["a dependency CVE", defect("M1", { id: "DEP-GHSA-axios", category: "Dependency CVE", taxonomy: "Dependency CVE" })],
  ["a committed credential", defect("M1", { id: "SEC-gitleaks-1", category: "Secret exposure", taxonomy: "Secret exposure" })],
  ["a Compose row", defect("M1", { id: "COMPOSE-1", category: "Container orchestration (Compose)", taxonomy: "Compose hardening" })],
  ["an RLS performance advisory", defect("M1", { id: "SB-RLS-INITPLAN-x", category: "Performance", taxonomy: "RLS policy re-evaluated per row (performance)" })],
];
// M2 rows built through the real mechanicalFinding with the field sets their emitters use (src/pentest/data-residue.ts,
// src/dynamic-validate.ts, src/pentest/app-hang.ts, src/pentest/client-surface.ts, and the cross-tenant app-route probe).
type M2Input = Partial<Parameters<typeof mechanicalFinding>[0]> & { id: string; title: string; taxonomy: string };
const m2Row = (over: M2Input): Finding => mechanicalFinding({ severity: "Medium", category: "Dynamic pen-test (M2)", location: "http://127.0.0.1:54321", evidence: "e", impact: "i", fix: "f", precisionTier: "high", ...over });
const M2_NOT_ISOLATION: [string, Finding][] = [
  ["a data-residue scope disclosure", m2Row({ id: "M2-DATA-RESIDUE-SCOPE", title: "Data residue after deletion: what the dynamic probe covered", severity: "Info", taxonomy: "M2 — Scope disclosure", coverageClass: "core-not-run" })],
  ["a provisioning failure", m2Row({ id: "M2-PROVISION-MIGRATE", title: "Client migrations do not apply cleanly to a fresh local stack", taxonomy: "M2 — Provisioning / reproducibility" })],
  ["a route hang", m2Row({ id: "M2-APP-ROUTE-HANG-1a2b3c4d", title: "Availability: GET /x did not send a response", confidence: "Confirmed", taxonomy: "M2 — App-route / availability (route sends no response)" })],
  ["an embedded client key", m2Row({ id: "M2-SURFACE-web-1", title: "Privileged key embedded in client-only app", severity: "Critical", category: "Dynamic pen-test (M2)", taxonomy: "Client-only surface / embedded secret" })],
  ["a data-residue finding", m2Row({ id: "M2-RESIDUE-SOFTDELETE-t", title: "Soft-deleted rows still served", taxonomy: "M2 — Data residue / soft delete" })],
];
const m2CrossTenant = (over: Partial<M2Input> = {}): Finding => m2Row({ id: "M2-APP-XTENANT-BOLA", title: "Tenant A reads tenant B", severity: "High", taxonomy: "M2 — App-route / cross-tenant (BOLA)", ...over });
const withM2 = (status: "partial" | "requires-live-run"): ModuleCoverage[] => allRan().map((row) => (row.module === "M2" ? { ...row, status, reason: "no stack" } : row));
const GAPS = "Gaps found — not fully verified (see M2 scope)";
const TENANT_ISOLATION_POSSIBLE_GAPS = "Possible gaps pending review — not fully verified (see M2 scope)";
const TENANT_ISOLATION_NOT_VERIFIED = "Not fully verified — see M2 scope";
// What the operator might write, as the sample report does ("GAPS FOUND ...") or as a plain verdict.
const NEGATIVE = ["GAPS FOUND IN SOURCE AND IN LIVE PROBES", "Isolation broken: cross-tenant read confirmed (M1-RLS-01)"];

describe("the tenant-isolation sentence follows the derived M2 row and the findings (GitLab #3238)", () => {
  it("keeps the operator's words while M2 ran, and says not fully verified when a notice or the run leaves M2 short", () => {
    expect(assembleEngagementDocument(allRan(), env, [], meta).meta.tenantIsolation).toBe(stated);
    // M2 reads "ran" from its runner and a core-not-run notice demotes it: the fresh-run seam, no replay involved.
    const demoted = assembleEngagementDocument(allRan(), env, [notice("M2")], meta);
    expect(demoted.coverage!.find((row) => row.module === "M2")!.status).toBe("partial");
    expect(demoted.meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(assembleEngagementDocument(withM2("requires-live-run"), env, [], meta).meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(validateFindings(demoted).ok).toBe(true);
  });

  it.each(NEGATIVE)("states the gaps, not the operator's sentence, when %s is written, M2 is short and an M2 or confirmed isolation finding is open", (negative) => {
    for (const recorded of [withM2("partial"), withM2("requires-live-run")]) {
      for (const finding of [defect("M2"), confirmedIsolation()]) {
        const doc = assembleEngagementDocument(recorded, env, [finding], { ...meta, tenantIsolation: negative });
        expect(doc.meta.tenantIsolation).toBe(GAPS);
      }
    }
    const viaNotice = assembleEngagementDocument(allRan(), env, [notice("M2"), defect("M2")], { ...meta, tenantIsolation: negative });
    expect(viaNotice.meta.tenantIsolation).toBe(GAPS);
  });

  it("words the three derived sentences as the report states them", () => {
    const words = (findings: Finding[]) => assembleEngagementDocument(withM2("partial"), env, findings, meta).meta.tenantIsolation;
    expect([words([defect("M2")]), words([m2CrossTenant({ confidence: "Review" })]), words([])]).toEqual(["Gaps found — not fully verified (see M2 scope)", "Possible gaps pending review — not fully verified (see M2 scope)", "Not fully verified — see M2 scope"]);
  });

  it.each(UNRELATED)("does not read %s as a tenant-isolation gap: not fully verified, whatever the operator wrote, on the cover too (214-R2-1)", (_label, finding) => {
    for (const recorded of [withM2("partial"), withM2("requires-live-run")]) {
      for (const written of ["HOLDS", stated, "GAPS FOUND"]) {
        const doc = assembleEngagementDocument(recorded, env, [finding], { ...meta, tenantIsolation: written });
        expect(doc.meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
        const cover = buildHtml(doc);
        expect(cover).toContain(`${TENANT_ISOLATION_NOT_VERIFIED} <span class="pill pill-unverified">`);
        expect(cover).not.toContain("Gaps found");
        expect(cover).not.toContain("Possible gaps");
      }
    }
  });

  it.each(M2_NOT_ISOLATION)("does not read %s as a tenant-isolation gap, with M2 short, on the cover too (214-R3-1)", (_label, row) => {
    for (const recorded of [withM2("partial"), withM2("requires-live-run")]) {
      for (const written of [stated, "GAPS FOUND"]) {
        const doc = assembleEngagementDocument(recorded, env, [row], { ...meta, tenantIsolation: written });
        expect(doc.meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
        const cover = buildHtml(doc);
        expect(cover).toContain(`${TENANT_ISOLATION_NOT_VERIFIED} <span class="pill pill-unverified">`);
        expect(cover).not.toMatch(/Gaps found|Possible gaps/);
      }
    }
  });

  it("grades an M2 cross-tenant row: Confirmed by the probe reads gaps found, a lesser grade reads possible gaps, a scope row beside it changes nothing", () => {
    for (const recorded of [withM2("partial"), withM2("requires-live-run")]) {
      const scope = M2_NOT_ISOLATION[0]![1];
      expect(assembleEngagementDocument(recorded, env, [m2CrossTenant(), scope], meta).meta.tenantIsolation).toBe(GAPS);
      const review = assembleEngagementDocument(recorded, env, [m2CrossTenant({ confidence: "Review" }), scope], meta);
      expect(review.meta.tenantIsolation).toBe(TENANT_ISOLATION_POSSIBLE_GAPS);
      expect(buildHtml(review)).toContain(`${TENANT_ISOLATION_POSSIBLE_GAPS} <span class="pill pill-unverified">`);
    }
  });

  it("says possible gaps for an unreviewed isolation finding and gaps found for a confirmed one, on the cover too", () => {
    for (const recorded of [withM2("partial"), withM2("requires-live-run")]) {
      const unreviewed = assembleEngagementDocument(recorded, env, [isolation({ id: "SB-RLS-STATIC-invoices", category: "Supabase config", taxonomy: "Migration table without RLS (static)" })], meta);
      expect(unreviewed.meta.tenantIsolation).toBe(TENANT_ISOLATION_POSSIBLE_GAPS);
      expect(buildHtml(unreviewed)).toContain(`${TENANT_ISOLATION_POSSIBLE_GAPS} <span class="pill pill-unverified">`);
      const confirmed = assembleEngagementDocument(recorded, env, [confirmedIsolation(), isolation({ id: "M1-RLS-02" })], meta);
      expect(confirmed.meta.tenantIsolation).toBe(GAPS);
      expect(buildHtml(confirmed)).toContain(`${GAPS} <span class="pill pill-unverified">`);
    }
  });

  it("lets no 'Verified' claim stand while M2 is short: gaps lead with an open finding, not fully verified without one", () => {
    for (const recorded of [withM2("partial"), withM2("requires-live-run")]) {
      const withFinding = assembleEngagementDocument(recorded, env, [defect("M2")], meta).meta.tenantIsolation;
      expect(withFinding).toBe(GAPS);
      expect(withFinding).not.toMatch(/verified —|Operator/i);
      expect(assembleEngagementDocument(recorded, env, [], meta).meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    }
  });

  it("counts only open isolation findings: a coverage row, a false positive, superseded evidence or another module's finding does not", () => {
    const quiet = (findings: Finding[]) => assembleEngagementDocument(withM2("partial"), env, findings, meta).meta.tenantIsolation;
    expect(quiet([notice("M1")])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(quiet([defect("M5", { category: "Quality", taxonomy: "M5 — dead code" })])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    const reviewed = (disposition: "false-positive" | "superseded" | "confirmed") => isolation({ assessment: { disposition, evidenceKind: "source-review", reviewStatus: "reviewed", sourceScope: disposition === "superseded" ? "historical" : "current", reason: "reviewed by the auditor", review: { reviewer: "auditor", evidence: ["db/schema.sql:1"] }, ...(disposition === "superseded" ? { supersededBy: { artifact: "later-run.json", reason: "a later run replaced it" } } : {}) } as Finding["assessment"] });
    expect(quiet([reviewed("false-positive")])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(quiet([reviewed("superseded")])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(quiet([reviewed("confirmed")])).toBe(GAPS);
    // An unprefixed Supabase RLS row is isolation evidence by its category and taxonomy; other Supabase settings are not.
    expect(quiet([defect("M1", { id: "SB-RLS-STATIC-invoices", category: "Supabase config", taxonomy: "Migration table without RLS (static)" })])).toBe(TENANT_ISOLATION_POSSIBLE_GAPS);
    expect(quiet([defect("M1", { id: "SB-SIGNUP", category: "Supabase config", taxonomy: "Open signup enabled" })])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
  });

  it("is idempotent, and a sentence that was not rewritten is the operator's own", () => {
    const first = assembleEngagementDocument(withM2("partial"), env, [defect("M2")], meta);
    const again = assembleEngagementDocument(withM2("partial"), env, [defect("M2")], first.meta);
    expect(again.meta.tenantIsolation).toBe(first.meta.tenantIsolation);
    expect(assembleEngagementDocument(allRan(), env, [defect("M2")], { ...meta, tenantIsolation: "GAPS FOUND" }).meta.tenantIsolation).toBe("GAPS FOUND");
    const row = (status: CoverageRow["status"]): CoverageRow => ({ module: "M2", status } as CoverageRow);
    expect(tenantIsolationCover({ tenantIsolation: stated }, [row("ran"), { module: "M1", status: "ran" } as CoverageRow], [])).toEqual({ sentence: stated });
    expect(tenantIsolationCover({ tenantIsolation: stated }, [], [])).toEqual({ sentence: "Not fully verified — see M1 and M2 scope", statement: stated });
  });
});

describe("the complete-scope flag follows the derived ledger (GitLab #3232)", () => {
  it("is false when a notice makes a module Partial, with a limitation naming the row, and stays true when every row ran", () => {
    const clean = assembleEngagementDocument(allRan(), env, [], meta, undefined, undefined, undefined, context());
    expect(clean.auditContext!.scopeComplete).toBe(true);
    const demoted = assembleEngagementDocument(allRan(), env, [notice("M5")], meta, undefined, undefined, undefined, context());
    expect(demoted.coverage!.find((row) => row.module === "M5")!.status).toBe("partial");
    expect(demoted.auditContext!.scopeComplete).toBe(false);
    expect(demoted.auditContext!.limitations!.join(" ")).toContain("M5: the report shows this module as partial");
    expect(demoted.meta.auditContext).toEqual(demoted.auditContext);
    expect(validateFindings(demoted).ok).toBe(true);
  });

  it("only moves to false, once: a context already incomplete, or already adjusted, is returned as it was", () => {
    const rows = deriveCoverage(allRan(), env, [notice("M5")]).coverage;
    const once = scopeFollowingReport(context(), rows);
    expect(once.scopeComplete).toBe(false);
    expect(scopeFollowingReport(once, rows)).toBe(once);
    const incomplete = context({ scopeComplete: false, limitations: ["earlier"] });
    expect(scopeFollowingReport(incomplete, rows)).toBe(incomplete);
    const whole = context();
    expect(scopeFollowingReport(whole, deriveCoverage(allRan(), env, []).coverage)).toBe(whole);
  });

  it("makes a re-audit compare as a scope change instead of a source change, with the same evidence otherwise", () => {
    const prior = context({ engagementId: "e-0", target: { id: "target:x", revision: "r0" } });
    const current = (findings: Finding[]) => assembleEngagementDocument(allRan(), env, findings, meta, undefined, undefined, undefined, context()).auditContext!;
    expect(diffAgainstBaseline([], [], { priorContext: prior, currentContext: current([]) }).comparison.kind).toBe("source-change");
    const afterNotice = diffAgainstBaseline([], [], { priorContext: prior, currentContext: current([notice("M5")]) }).comparison;
    expect(afterNotice.kind).toBe("scope-change");
    expect(afterNotice.limitations.join(" ")).toContain("M5: the report shows this module as partial");
  });
});

describe("run-audit --record banks the modules the report shows as ran (GitLab #3232)", () => {
  it("leaves out a module a notice made Partial, and one that did not run, and keeps the rest", () => {
    const recorded = allRan().map((row) => (row.module === "M2" ? { ...row, status: "requires-live-run" as const, reason: "no stack" } : row));
    const banked = modulesRanInReport(deriveCoverage(recorded, env, [notice("M5")]).coverage);
    expect(banked).not.toContain("M5");
    expect(banked).not.toContain("M2");
    expect(banked).toContain("M8");
  });
});

// GitLab #3232 and #3238: the readers that decide from a module's status read the derived row, the one the client sees.
// Each case runs the document assembler, which both `run-audit` (a fresh run) and the replay delivery (`--assemble`) call.

import { describe, expect, it } from "vitest";
import { AUDIT_MODULES, type AuditModule, type ModuleCoverage } from "./audit-coverage.js";
import { diffAgainstBaseline } from "./audit-diff.js";
import { assembleEngagementDocument, deriveCoverage, modulesRanInReport, scopeFollowingReport, TENANT_ISOLATION_NOT_VERIFIED, tenantIsolationFor } from "./audit-report.js";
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

describe("the tenant-isolation sentence follows the derived M2 row (GitLab #3238)", () => {
  it("keeps the operator's words while M2 ran, and replaces them when a notice or the run leaves M2 short", () => {
    expect(assembleEngagementDocument(allRan(), env, [], meta).meta.tenantIsolation).toBe(stated);
    // M2 reads "ran" from its runner and a core-not-run notice demotes it: the fresh-run seam, no replay involved.
    const demoted = assembleEngagementDocument(allRan(), env, [notice("M2")], meta);
    expect(demoted.coverage!.find((row) => row.module === "M2")!.status).toBe("partial");
    expect(demoted.meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    const unrun = allRan().map((row) => (row.module === "M2" ? { ...row, status: "requires-live-run" as const, reason: "no stack" } : row));
    expect(assembleEngagementDocument(unrun, env, [], meta).meta.tenantIsolation).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(validateFindings(demoted).ok).toBe(true);
  });

  it("only moves toward the weaker claim: a notice on another module, or a weaker stated sentence, is left alone", () => {
    expect(assembleEngagementDocument(allRan(), env, [notice("M5")], meta).meta.tenantIsolation).toBe(stated);
    expect(assembleEngagementDocument(allRan(), env, [], { ...meta, tenantIsolation: "Not assessed" }).meta.tenantIsolation).toBe("Not assessed");
    const row = (status: CoverageRow["status"]): CoverageRow => ({ module: "M2", status } as CoverageRow);
    for (const status of ["partial", "requires-live-run"] as const) expect(tenantIsolationFor(stated, [row(status)])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(tenantIsolationFor(stated, [])).toBe(TENANT_ISOLATION_NOT_VERIFIED);
    expect(tenantIsolationFor(stated, [row("ran")])).toBe(stated);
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

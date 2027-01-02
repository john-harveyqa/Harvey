// #1099: report-template/render.mjs (546 lines assembling the client-facing HTML — cover, grid,
// findings pages) had no test at all. sections.mjs and rollup.mjs already have one each
// (report-sections.test.ts, report-rollup.test.ts) — this is render.mjs's, covering the five
// functions with no other home: completenessBanner, coverageSection, limitationsSection,
// healthGauge, severityDonut. Importing render.mjs used to also RUN it (argv parsing, launching a
// real Chromium) as a side effect — render.mjs now guards that behind `isMain` so the exports can
// be imported here without driving the CLI.

import { describe, expect, it } from "vitest";
import { buildHtml, completenessBanner, coverageSection, healthGauge, limitationsSection, severityDonut } from "../report-template/render.mjs";
import type { CoverageRow, Finding, ReportMeta } from "./findings.js";
import { applyVerifyResults } from "./pentest/verify.js";
import { assembleReadinessBuiltBundleDocumentV1, type ReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";

const meta = (over: Partial<ReportMeta> = {}): ReportMeta => ({
  client: "Acme", subtitle: "Q3 audit", date: "2026-07-25", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 7, tenantIsolation: "Verified", authModel: "Supabase",
  headline: "Partial audit", scope: "the app repo at abc1234", methodology: "ten modules",
  outOfScope: "infrastructure", ...over,
});

const row = (over: Partial<CoverageRow> = {}): CoverageRow => ({ module: "M1", name: "Multi-tenant security", status: "ran", ...over });

const reportFinding = (id: string, severity: Finding["severity"]): Finding => ({
  id, title: `${severity} finding`, severity, confidence: "Confirmed", category: "Security",
  taxonomy: `test-${severity}`, location: `${id}.ts:1`, status: "Open", evidence: "evidence",
  impact: "impact", fix: "fix", value: 3, ease: 3, safety: 3,
  assessment: { disposition: "confirmed", evidenceKind: "runtime", reviewStatus: "reviewed", sourceScope: "current", reason: "Fixture independent reproduction", review: { reviewer: "fixture-reviewer", evidence: ["fixture/reproduction"] } },
});

const emptySeverityCases: Record<string, number>[] = [{}, { Critical: 0, High: 0 }];

describe("atomic built-bundle report context (#2140)", () => {
  it("renders source-only after JSON reload without changing scores or ordinary findings", () => {
    const builtBundle = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode: "source-only" });
    const data = JSON.parse(JSON.stringify({ meta: meta(), findings: [reportFinding("kept-normal", "High")], builtBundle }));
    const html = buildHtml(data, { expectedBuiltBundle: builtBundle });
    expect(html).toContain("source-only");
    expect(html).toContain("kept-normal");
    expect(html).toContain('font-size="34" font-weight="800" fill="#0f172a">7</text>');
    expect(() => buildHtml({ meta: meta(), findings: [] }, { expectedBuiltBundle: builtBundle })).toThrow();
  });
  it("rejects a present malformed or half-atomic companion instead of silently defaulting", () => {
    for (const builtBundle of [undefined, null, {}, { delivery: {} }, { source: {} }]) {
      expect(() => buildHtml({ meta: meta(), findings: [], builtBundle: builtBundle as unknown as ReadinessBuiltBundleDocumentV1 })).toThrow();
    }
    expect(buildHtml({ meta: meta(), findings: [] })).toContain("No built-bundle companion was retained for this audit; client assets were not assessed.");
  });
});

describe("replay annotation delivery (#2115)", () => {
  it.each(["proven", "unproven"] as const)("renders the %s annotation with escaped route notes", (verdict) => {
    const evidence = 'Victim route /failed returned 503; /empty had no IDs; source <img src=x onerror=alert(1)> & owned collection.';
    const doc = applyVerifyResults({ meta: meta(), findings: [reportFinding("IDOR-OBJECT", "High")] }, [
      { findingId: "IDOR-OBJECT", verdict, severity: "High", repro: null, evidence },
    ]);
    const html = buildHtml(doc);
    expect(html).toContain('<b>Note</b> M2 verify: Victim route /failed returned 503; /empty had no IDs; source &lt;img src=x onerror=alert(1)&gt; &amp; owned collection.');
    expect(html).not.toContain("<img src=x");
    expect(html).toContain(verdict === "proven" ? "Proven (dynamic)" : "Unproven (dynamic)");
  });
});

describe("healthGauge", () => {
  it("shows the numeric score and colors green at/above 7", () => {
    const svg = healthGauge(8);
    expect(svg).toContain(">8<");
    expect(svg).toContain("#15803d");
  });

  it("colors amber for a mid score and red below 4", () => {
    expect(healthGauge(5)).toContain("#ca8a04");
    expect(healthGauge(2)).toContain("#b3261e");
  });
});

describe("severityDonut", () => {
  it("totals only the severities present, ignoring zero-count entries", () => {
    const svg = severityDonut({ Critical: 2, High: 0, Medium: 1 });
    expect(svg).toContain(">3<"); // 2 + 1, not 3 entries
  });

  it.each(emptySeverityCases)("shows a real zero with no false segment or invalid geometry for %j", (counts) => {
    const svg = severityDonut(counts);
    expect(svg).toContain(">0</text>");
    expect(svg).not.toContain(">1</text>");
    expect(svg).not.toContain("<path");
    expect(svg).not.toMatch(/NaN|Infinity/);
  });

  it("keeps the visible zero and positive mixed total through generated HTML", () => {
    const emptyHtml = buildHtml({ meta: meta(), findings: [] });
    expect(emptyHtml).toMatch(/font-size="26"[^>]*>0<\/text>/);
    expect(emptyHtml).not.toMatch(/font-size="26"[^>]*>1<\/text>/);
    expect(emptyHtml).not.toMatch(/NaN|Infinity/);

    const mixedHtml = buildHtml({ meta: meta(), findings: [reportFinding("critical", "Critical"), reportFinding("medium", "Medium")] });
    expect(mixedHtml).toMatch(/font-size="26"[^>]*>2<\/text>/);
    expect(mixedHtml).toContain("Critical 1");
    expect(mixedHtml).toContain("Medium 1");
    expect(mixedHtml).not.toMatch(/NaN|Infinity/);
  });
});

describe("completenessBanner (#349)", () => {
  it("renders nothing when there is no coverage ledger (a hand-authored legacy doc)", () => {
    expect(completenessBanner(undefined)).toBe("");
    expect(completenessBanner([])).toBe("");
  });

  it("declares a full audit when every module ran", () => {
    const html = completenessBanner([row({ module: "M1" }), row({ module: "M2" })]);
    expect(html).toContain("Full 2-module audit");
    expect(html).toContain("all modules assessed");
  });

  it("names every module that did not fully run, and never silently drops one (#345)", () => {
    const html = completenessBanner([
      row({ module: "M1", status: "ran" }),
      row({ module: "M2", status: "requires-live-run" }),
      row({ module: "M3", status: "partial" }),
    ]);
    expect(html).toContain("1/3 modules fully assessed");
    expect(html).toContain("M2 (requires-live-run)");
    expect(html).toContain("M3 (partial)");
  });
});

describe("coverageSection (#349)", () => {
  it("does not say every module was assessed when one is partial, and prints the cover's count (GitLab#4311)", () => {
    const rows = [row({ module: "M1" }), row({ module: "M2", status: "partial", reason: "one table skipped" }), row({ module: "M3" })];
    const html = buildHtml({ meta: meta(), findings: [], coverage: rows });
    expect(html).toContain("2/3 modules fully assessed");
    expect(html).toContain("2 of 3 modules were fully assessed; the rest were assessed in part, with the reason in each row below.");
    expect(html).not.toContain("Every module was assessed.");
  });

  it("keeps the all-assessed and Not assessed intros as they were (GitLab#4311)", () => {
    expect(coverageSection([row({ module: "M1" }), row({ module: "M2" })], meta())).toContain("Every module was assessed.");
    const html = coverageSection([row({ module: "M1", status: "partial" }), row({ module: "M2", status: "requires-live-run" })], meta());
    expect(html).toContain("produced no findings because it did not run");
    expect(html).not.toContain("modules were fully assessed");
  });

  it("badges a fully-assessed module distinctly from one that never ran, and states the reason", () => {
    const html = coverageSection(
      [row({ module: "M1", status: "ran", detail: "mechanical + connected" }), row({ module: "M2", status: "requires-live-run", reason: "no live target provided" })],
      meta(),
    );
    expect(html).toContain("Assessed");
    expect(html).toContain("mechanical + connected");
    expect(html).toContain("Not assessed");
    expect(html).toContain("no live target provided");
    expect(html).toContain("this is not a clean result"); // #349: a not-assessed row must not read as clean
  });

  it("badges a blocked sub-step distinctly from an ordinary partial (#682)", () => {
    const html = coverageSection([row({ module: "M2", status: "partial", subStatus: "sub-step-blocked", reason: "seed step blocked" })], meta());
    expect(html).toContain("Partial — sub-step blocked");
  });

  it("names the per-instance app/DB on a monorepo row instead of folding it into the module headline (#506)", () => {
    const html = coverageSection([row({ module: "M1", instance: "apps/web" })], meta());
    expect(html).toContain("apps/web");
  });

  it("carries the report's outOfScope note", () => {
    const html = coverageSection([row()], meta({ outOfScope: "infrastructure code (Dockerfiles, Terraform)" }));
    expect(html).toContain("infrastructure code (Dockerfiles, Terraform)");
  });
});

describe("limitationsSection (#822)", () => {
  it("renders only the modules present in the coverage ledger, not the full ten", () => {
    const html = limitationsSection([row({ module: "M1" }), row({ module: "M7" })]);
    expect(html).toContain("Multi-tenant security");
    expect(html).toContain("Performance");
    expect(html).not.toContain("Data classification"); // M10's name — not in this ledger
  });

  it("states what a module's result does and does not prove, independent of whether it ran", () => {
    const html = limitationsSection([row({ module: "M8" })]);
    expect(html).toContain("scoped run is not a whole-repo coverage claim");
  });

  // #1279: of the four hedges #822 named, code-tier precision was the one that never landed — so a
  // client was told CWV is lab-only and told nothing about the precision of the tier that produces
  // the most rows. #1261 measured it in the field; this asserts the number reaches the client and
  // that it is the FIELD number. The labeled-corpus 100.0% (validate-precision.ts) is scored over
  // fixtures this repo authored and must never be what a client reads, so it is asserted absent.
  it("hedges M7's code-tier precision with the measured FIELD number, not the labeled-corpus one", () => {
    const html = limitationsSection([row({ module: "M7" })]);
    expect(html).toContain("47 of 65 graded findings held");
    expect(html).toContain("2026-07-28");
    expect(html).not.toContain("100%");
  });

  // The disclosure half: classes with too few field instances have NO stated precision, and an
  // unstated limitation reads as a clean bill of health. The note must say which way to read a
  // class it does not quote.
  it("says an unquoted M7 class is unmeasured rather than clean", () => {
    const html = limitationsSection([row({ module: "M7" })]);
    expect(html).toContain("unmeasured, not clean");
  });
});

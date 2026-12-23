// The two client-facing report sections that were specified but never reached the page
// (report-template/sections.mjs):
//
//   #1045 — §3b Test quality: render.mjs gated the section on a `testQuality` key NO producer ever
//           set, and the shape it drew (one overall score) was not the per-module table the
//           skeleton specifies. So a full mutation run's numbers were computed and dropped.
//   #1048 — §0 Limitations & liability: `grep -n liabilit report-template/*.mjs` returned nothing,
//           so every delivered report carried no scope caveat and no liability cap.
//
// These pin what a paying client SEES, plus the honesty rules the numbers must never lose: a scoped
// score is never a whole-repo claim, an ungenerated Line-cov cell is never drawn as 0%, and an
// absent measurement is a stated gap rather than an omitted section.

import { describe, expect, it } from "vitest";
import {
  DRAFT_NOTICE,
  DRAFT_TERMS,
  builtBundleSection,
  derivedScopeLimits,
  draftTermsBadge,
  footerLabel,
  legalTermsSection,
  notApplicableSection,
  readinessDiffSection,
  readinessSection,
  reconcileBuiltBundleHtml,
  reconcileReadinessDiffHtml,
  reconcileReadinessHtml,
  tenantIsolationPill,
  testQualityAction,
  testQualityBlock,
  testQualitySection,
} from "../report-template/sections.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import { runAudit } from "./audit-runner.js";
import type { RunContext } from "./audit-runner.js";
import { AUDIT_RUNNERS } from "./audit-runners.js";
import type { CoverageRow, Finding, FindingsDocument, ReportMeta, TestQuality } from "./findings.js";
import { validateFindings } from "./findings.js";
import { createReadinessDisclosureV1, type ReadinessDeliveryV1 } from "./audit-readiness-delivery.js";
import { diffReadiness } from "./audit-diff.js";
import { assembleReadinessBuiltBundleDocumentV1 } from "./audit-built-bundle-evidence.js";

describe("built client asset disclosures (#2140, #1660)", () => {
  it.each(["source-only", "companion-absent", "companion-withheld"] as const)("renders %s as one legible sentence group with provenance and falsifier, no machine dump", (reasonCode) => {
    const member = assembleReadinessBuiltBundleDocumentV1({ schemaVersion: 1, kind: "harvey-readiness-built-bundle-retained-source", availability: "not-assessed", reasonCode });
    const html = builtBundleSection(member);
    if (member.delivery.availability !== "not-assessed") throw new Error("fixture disclosure expected");
    for (const value of [member.delivery.reason, member.delivery.falsifier, ...member.delivery.provenance]) expect(html).toContain(value);
    expect(html).toContain("Built client asset evidence was not assessed.");
    for (const machine of ["reason Code", "reasonCode", "harvey-readiness-built-bundle-delivery", "data-built-bundle-group", "data-built-bundle-field", "Schema Version", "candidate Occurrences"]) expect(html).not.toContain(machine);
    expect(reconcileBuiltBundleHtml(member, undefined, html)).toMatchObject({ ok: true, errors: [], ledger: member.delivery.ledger });
    // Legibility must not cost the disclosure: each of reason, provenance and falsifier is required in the HTML.
    for (const value of [member.delivery.reason, member.delivery.falsifier, member.delivery.provenance[0]!]) {
      expect(reconcileBuiltBundleHtml(member, undefined, html.replace(value, "Nothing to report.")).ok).toBe(false);
    }
    expect(reconcileBuiltBundleHtml(member, undefined, "").ok).toBe(false);
  });

  it("historical absence is explicit and a hidden delivery cannot replace the visible section", () => {
    const html = builtBundleSection();
    expect(html).toContain("No built-bundle companion was retained for this audit; client assets were not assessed.");
    expect(reconcileBuiltBundleHtml(undefined, undefined, html).ok).toBe(true);
    expect(reconcileBuiltBundleHtml(undefined, undefined, "<script type=application/json>{}</script>").ok).toBe(false);
    expect(reconcileBuiltBundleHtml(undefined, undefined, html.replace("client assets were not assessed", "all client assets passed")).ok).toBe(false);
  });
});

const tq = (over: Partial<TestQuality> = {}): TestQuality => ({
  mutationScore: 62.5,
  coveredScope: ["src/auth.ts", "src/billing.ts"],
  wholeRepo: true,
  scopeNote: "run covered all 2 file(s) matched by the configured mutate globs",
  rows: [
    { module: "src/auth", lineCoverage: 94, mutationScore: 41, survivingCount: 12, hotspotSurvivingCount: 3 },
    { module: "src/billing", lineCoverage: 70, mutationScore: 68, survivingCount: 4, hotspotSurvivingCount: 0 },
  ],
  lineCoverage: { status: "ran" },
  survivors: [{ file: "src/auth.ts", line: 42, mutator: "ConditionalExpression", hotspot: true }],
  survivorTotal: 16,
  ...over,
});

const meta = (over: Partial<ReportMeta> = {}): ReportMeta => ({
  client: "Acme", subtitle: "Q3 audit", date: "2026-07-25", commit: "abc1234", auditor: "Harvey",
  confidential: true, overallHealth: 7, tenantIsolation: "Verified", authModel: "Supabase",
  headline: "Partial audit", scope: "the app repo at abc1234", methodology: "ten modules",
  outOfScope: "infrastructure", ...over,
});

const doc = (over: Partial<FindingsDocument> = {}): FindingsDocument => ({ meta: meta(), findings: [], ...over });

describe("Audit Readiness absence disclosures (#1898)", () => {
  it("distinguishes a known fresh no-request decision from unknown historical absence", () => {
    const fresh = createReadinessDisclosureV1("not-requested");
    const html = readinessSection(fresh);
    expect(html).toContain(fresh.reason);
    expect(html).toContain(fresh.falsifier);
    expect(reconcileReadinessHtml(fresh, html)).toEqual({ ok: true, ledger: null, errors: [] });
    const legacyDelivery = createReadinessDisclosureV1("legacy-evidence-unavailable");
    const legacy = readinessSection(legacyDelivery);
    expect(legacy).toContain("Whether readiness was requested or executed is unknown.");
    expect(legacy).not.toContain('data-readiness-population=');
    expect(legacy).not.toContain('data-readiness-accounting');
    expect(reconcileReadinessHtml(legacyDelivery, legacy).ok).toBe(true);
    expect(legacy).not.toContain(fresh.reason);
  });

  // GitLab #1660: a document with no readiness field is neither a known fresh run nor a known import.
  it("a document with no readiness field gets the neutral wording, claiming neither a fresh run nor imported history", () => {
    const html = readinessSection();
    const neutral = createReadinessDisclosureV1("readiness-field-absent");
    expect(html).toContain(neutral.reason);
    expect(html).toContain("carries no Audit Readiness evidence");
    for (const claim of ["fresh audit", "run-audit fresh invocation", "imported historical evidence", "not requested"]) expect(html).not.toContain(claim);
    expect(reconcileReadinessHtml(undefined, html).ok).toBe(true);
    expect(reconcileReadinessHtml(undefined, html.replace(neutral.reason, "Readiness passed.")).ok).toBe(false);
    // The explicit fresh-invocation record keeps its own wording.
    expect(readinessSection(createReadinessDisclosureV1("not-requested"))).toContain("not requested for this fresh audit");
  });

  it("renders the not-assessed readiness tier as one legible paragraph, not a key/value dump", () => {
    const html = readinessSection();
    expect(html).toContain("Audit Readiness was not assessed.");
    expect(html).toContain("Provenance:");
    expect(html).toContain("What would change this:");
    for (const machine of ["harvey-audit-readiness-delivery", "legacy-evidence-unavailable", "not-requested", "schema Version", "data-readiness-field", "candidate Occurrences", "<dl"]) expect(html).not.toContain(machine);
  });

  it("preserves every declared unavailability reason and refuses changed/unknown carriers", () => {
    for (const code of ["readiness-field-absent", "legacy-evidence-unavailable", "execution-evidence-unavailable", "integrity-refused"] as const) {
      const disclosure = createReadinessDisclosureV1(code);
      const html = readinessSection(disclosure);
      expect(html).toContain(disclosure.reason);
      expect(html).toContain(disclosure.falsifier);
      expect(reconcileReadinessHtml(disclosure, html.replace(disclosure.reason, "Not applicable in context.")).ok).toBe(false);
    }
    const disclosure = createReadinessDisclosureV1("not-requested");
    expect(() => readinessSection({ ...disclosure, reason: "Clean" })).toThrow(/readiness delivery/);
    expect(() => readinessSection({ ...disclosure, schemaVersion: 999 } as unknown as ReadinessDeliveryV1)).toThrow(/version/);
    expect(reconcileReadinessHtml(disclosure, "").ok).toBe(false);
  });
});

describe("Audit Readiness comparison absence disclosures (#1898)", () => {
  it("does not invent a comparison when no baseline comparison was produced", () => {
    expect(readinessDiffSection(undefined)).toBe("");
    expect(reconcileReadinessDiffHtml(undefined, undefined, "")).toEqual({ ok: true, counts: null, errors: [] });
  });

  it("keeps missing historical evidence distinct from a fresh no-request decision, including zero known rows", () => {
    const current = createReadinessDisclosureV1("not-requested");
    const diff = diffReadiness(undefined, current);
    const html = readinessDiffSection(diff, current);
    expect(html).toContain("readiness-field-absent");
    expect(html).toContain("Whether readiness was requested or executed is unknown.");
    expect(html).toContain(current.reason);
    expect(html).toContain(current.falsifier);
    expect(html).toContain("not-inferred");
    expect(html).not.toContain('data-readiness-diff-population=');
    expect(reconcileReadinessDiffHtml(diff, current, html)).toEqual({ ok: true, counts: { workspaces: { produced: 0, delivered: 0 }, stages: { produced: 0, delivered: 0 } }, errors: [] });
    expect(reconcileReadinessDiffHtml(diff, current, html.replace(current.reason, "Readiness passed")).ok).toBe(false);
    expect(() => readinessDiffSection({ ...diff, status: "compared" }, current)).toThrow(/Readiness diff/);
  });
});

describe("§3b Test quality — the documented per-module table (#1045)", () => {
  it("renders every column the skeleton specifies, with each module's real numbers", () => {
    const html = testQualitySection(tq());
    for (const header of ["Module / file", "Line cov", "Mutation score", "Surviving mutants (critical)", "Action"]) {
      expect(html).toContain(header);
    }
    expect(html).toContain("src/auth");
    expect(html).toContain("94%"); // line coverage — the column the old single-score shape had nowhere to put
    expect(html).toContain("41%"); // that module's mutation score, not just the overall one
    expect(html).toContain("3</b> of 12"); // hotspot survivors of total, per docs/m8-test-quality.md §5
  });

  // #1076: the covered-code score is Stryker's OTHER published headline metric — shown alongside
  // the primary score so "your tests are bad" and "your tests are decent but reach half the code"
  // don't collapse into one number. Absent from an older artifact ⇒ simply not rendered, never
  // fabricated as 0 or a copy of the primary score.
  it("shows the covered-code score alongside the primary score when the run computed it (#1076)", () => {
    const html = testQualitySection(tq({ mutationScoreBasedOnCoveredCode: 58.1 }));
    expect(html).toContain("58.1");
    expect(html).toContain("% of COVERED code");
  });

  it("omits the covered-code score entirely when the run's artifact predates it", () => {
    expect(testQualitySection(tq())).not.toContain("% of COVERED code");
  });

  it("flags the false-confidence gap — high line coverage over a low mutation score", () => {
    const html = testQualitySection(tq());
    // The auth row (94 line cov vs 41 mutation) is flagged; billing (70 vs 68) is within the gap.
    expect(html.match(/cov-badge[^>]*>False confidence/g)).toHaveLength(1);
    expect(html).toContain("False confidence: 94% of lines run but only 41% of injected faults are caught.");
  });

  it("says WHY a Line-cov cell is missing instead of drawing it as 0% (#819)", () => {
    const html = testQualitySection(tq({
      rows: [{ module: "src/auth", mutationScore: 41, survivingCount: 2, hotspotSurvivingCount: 0 }],
      lineCoverage: { status: "partial", reason: "no coverage script in the target's package.json" },
    }));
    expect(html).toContain("not generated");
    expect(html).toContain("no coverage script in the target's package.json");
    expect(html).not.toMatch(/<td>0%<\/td>/);
  });

  it("never presents a scoped or unverified score as a whole-repo claim (#319/#504)", () => {
    const scoped = testQualitySection(tq({ wholeRepo: false, scopeNote: "549 file(s) were never mutated" }));
    expect(scoped).toContain("NOT a whole-repo coverage claim");
    expect(scoped).toContain("549 file(s) were never mutated");
    expect(testQualitySection(tq())).not.toContain("NOT a whole-repo coverage claim");
  });

  it("discloses the surviving mutants it did not list individually, by count", () => {
    const html = testQualitySection(tq());
    expect(html).toContain("src/auth.ts</code>:42");
    expect(html).toContain("+ 15 more surviving mutant(s)"); // 16 total − 1 listed
  });

  it("derives an Action per row, and an operator-written one wins", () => {
    expect(testQualityAction({ module: "a", lineCoverage: 94, mutationScore: 41, survivingCount: 12, hotspotSurvivingCount: 3 }))
      .toMatch(/False confidence.*3 surviving mutant\(s\) on flagged M1\/M3 hotspot/s);
    expect(testQualityAction({ module: "a", mutationScore: 100, survivingCount: 0, hotspotSurvivingCount: 0 }))
      .toMatch(/No surviving mutants/);
    expect(testQualityAction({ module: "a", mutationScore: 41, survivingCount: 2, hotspotSurvivingCount: 0, action: "write a denial test for the RLS policy at line 42" }))
      .toBe("write a denial test for the RLS policy at line 42");
  });

  it("states the absence when no mutation measurement was produced — never an omitted section", () => {
    const coverage: CoverageRow[] = [{ module: "M8", name: "Test quality", status: "partial", reason: "Stryker's initial dry run FAILED" }];
    const html = testQualityBlock(doc({ coverage }));
    expect(html).toContain("No mutation measurement on this engagement");
    expect(html).toContain("Stryker's initial dry run FAILED");
    expect(html).toContain("not a clean result");
  });
});

// The acceptance criterion #1045 names: a --findings-out document produced from a target whose
// mutation tier really ran must render a non-empty test-quality section. This drives the WHOLE
// path — probe → runAudit → assembleEngagementDocument → renderer — against a fake Stryker
// artifact, which is exactly the seam that was missing (the producer never set the key).
describe("a real mutation run reaches the rendered report (#1045)", () => {
  const artifact = {
    summary: {
      overall: { mutationScore: 62.5 },
      coveredScope: ["src/auth.ts"],
      survivingMutants: [{ file: "src/auth.ts", line: 42, mutatorName: "ConditionalExpression", hotspot: true }],
    },
    reportRows: [{ module: "src/auth", lineCoverage: 94, mutationScore: 41, survivingCount: 12, hotspotSurvivingCount: 3 }],
    scope: { verified: true, scoped: false, note: "run covered all 1 file(s) matched by the configured mutate globs" },
    lineCoverage: { status: "ran" },
  };
  const ctx: RunContext = {
    targetDir: "/target",
    env: { connected: false, dynamic: false, llm: false },
    exec: async (_c, argv) => ({
      ok: true,
      output: argv.includes("mutation-scan")
        ? JSON.stringify(artifact)
        : argv.includes("quality-scan")
          ? "[]"
          : argv.includes("detect-static")
            ? "loaded 42 source files (30 product-code) from /target"
            : "",
    }),
    exists: () => true,
    isGitRepoRoot: () => true,
    captureDir: "/capture",
    readFindings: () => [],
    readArtifact: (p) => (p.endsWith("M8.json") ? artifact : undefined),
  };

  it("carries M8's per-module rows into the assembled document and out to the page", async () => {
    const { recorded, testQuality } = await runAudit(AUDIT_RUNNERS, ctx);
    expect(testQuality?.rows).toHaveLength(1);
    const assembled = assembleEngagementDocument(recorded, ctx.env, [], meta(), undefined, undefined, testQuality);
    expect(validateFindings(assembled).ok).toBe(true);
    const html = testQualityBlock(assembled);
    expect(html).toContain("62.5<span");
    expect(html).toContain("src/auth");
    expect(html).toContain("41%");
    expect(html).not.toContain("No mutation measurement");
  });
});

describe("§0 Limitations & liability (#1048)", () => {
  it("always renders — the section is never gated on the wording being present", () => {
    const html = legalTermsSection(doc());
    expect(html).toContain("Limitations &amp; liability");
  });

  it("marks tooling-drafted wording as unapproved, on the section AND the cover", () => {
    const html = legalTermsSection(doc());
    expect(html).toContain(DRAFT_NOTICE);
    expect(html).toContain("DO NOT DELIVER THIS REPORT AS-IS");
    expect(html).toContain("GitLab #12"); // the entity + engagement-terms work (GitHub #11 before the move)
    expect(html).toContain("GitLab #411"); // trust pages / legal review (GitHub #743 before the move)
    expect(draftTermsBadge(doc())).toContain(DRAFT_NOTICE);
  });

  it("covers every element the skeleton requires", () => {
    const text = DRAFT_TERMS.map(([h, p]) => `${h} ${p}`).join(" ").toLowerCase();
    expect(text).toContain("point-in-time");
    expect(text).toContain("not a complete inventory");
    expect(text).toContain("not a substitute for a full penetration test");
    expect(text).toContain("limited to the fees actually paid");
    expect(text).toContain("without warranty");
  });

  it("takes operator/counsel-approved wording verbatim and drops the draft banner", () => {
    const html = legalTermsSection(doc({ legalTerms: { text: "Liability is capped at the fees paid.", approvedBy: "Counsel" } }));
    expect(html).toContain("Liability is capped at the fees paid.");
    expect(html).toContain("approved by Counsel");
    expect(html).not.toContain(DRAFT_NOTICE);
    expect(html).not.toContain("Limitation of liability"); // the draft's own headings are gone
    expect(draftTermsBadge(doc({ legalTerms: { text: "x" } }))).toBe("");
  });

  it("marks the PDF footer confidential only when the document is", () => {
    expect(footerLabel({ client: "Acme <Ltd>", confidential: true })).toBe("Acme &lt;Ltd&gt; — Confidential");
    // GitLab #410: the public sample is rendered through the same path and is not confidential.
    expect(footerLabel({ client: "Harvey calibration app (sample)", confidential: false })).toBe("Harvey calibration app (sample)");
  });

  it("derives what was NOT assessed from the coverage ledger, with each reason", () => {
    const coverage: CoverageRow[] = [
      { module: "M1", name: "Multi-tenant security", status: "ran", detail: "pnpm scan" },
      { module: "M2", name: "Local pen-test", status: "requires-live-run", reason: "no local stack was stood up" },
    ];
    const derived = derivedScopeLimits(coverage);
    expect(derived).toContain("1 of 2 module row(s) were NOT fully assessed");
    expect(derived).toContain("M2 — requires-live-run: no local stack was stood up");
    expect(legalTermsSection(doc({ coverage }))).toContain("no local stack was stood up");
  });

  it("does not claim completeness when the ledger is absent", () => {
    expect(derivedScopeLimits(undefined)).toContain("treat the scope as unstated rather than complete");
  });
});

// #1067: the cover's tenant-isolation pill said "verified" in hardcoded HTML — the report's most
// prominent security claim, asserted on every engagement including the ones where M2 never ran.
// The completeness banner a few lines below it would say "Partial audit"; the two disagreed and
// the more visually dominant one was the unearned claim. Now derived from the same ledger.
describe("cover tenant-isolation pill (#1067)", () => {
  const ledger = (status: CoverageRow["status"]): CoverageRow[] => [
    { module: "M1", name: "Multi-tenant security", status: "ran", detail: "pnpm scan" },
    status === "ran"
      ? { module: "M2", name: "Local pen-test", status: "ran", detail: "two-tenant stack" }
      : { module: "M2", name: "Local pen-test", status, reason: "no local stack was stood up" },
  ];

  it("says the checks ran in full only when M2 actually ran", () => {
    expect(tenantIsolationPill(ledger("ran"))).toBe('<span class="pill">tenant-isolation checks ran in full</span>');
  });

  for (const status of ["partial", "requires-live-run"] as const) {
    it(`withdraws the claim and names the reason when M2 is ${status}`, () => {
      const pill = tenantIsolationPill(ledger(status));
      expect(pill).not.toContain("ran in full");
      expect(pill).toContain("NOT verified this engagement");
      expect(pill).toContain(`M2 ${status}`);
      expect(pill).toContain("see Module coverage");
    });
  }

  it("withdraws the claim when there is no ledger at all, rather than defaulting to verified", () => {
    for (const absent of [undefined, [] as CoverageRow[]]) {
      const pill = tenantIsolationPill(absent);
      expect(pill).toContain("NOT verified this engagement");
      expect(pill).toContain("absent from the coverage ledger");
    }
  });
});

// #1262. Every not-assessed row in the disclosure-row family carries its scope in `evidence` and
// sets no `note`. The N/A section printed `note ?? "Not applicable in context."`, so each one
// reached the deliverable and then had its reason replaced by the single sentence the coverage
// guard exists to prevent. The row was accounted for; what it said was not delivered.
describe('§"Checked & ruled out" — a not-assessed row keeps its reason (#1262)', () => {
  const row = (over: Partial<Finding> = {}): Finding =>
    ({
      id: "M9-08",
      title: "M9 partially assessed — uncapped retry/fan-out",
      severity: "Info",
      confidence: "N/A",
      category: "Performance",
      taxonomy: "M9 — Uncapped retry/fan-out — scope",
      location: "(whole target)",
      status: "Open",
      evidence: "THREE sub-shapes were NOT assessed, counted here: 2 handler files import a retry library.",
      impact: "unassessed",
      fix: "None — informational.",
      value: 1,
      ease: 5,
      safety: 5,
      ...over,
    }) as Finding;

  it("renders the row's own evidence, not a generic applicability sentence", () => {
    const html = notApplicableSection([row()]);
    expect(html).toContain("THREE sub-shapes were NOT assessed");
    expect(html).not.toContain("Not applicable in context.");
  });

  it("still prefers a hand-authored note where one is set", () => {
    const html = notApplicableSection([row({ note: "Federated auth — password policy does not apply." })]);
    expect(html).toContain("Federated auth");
    expect(html).not.toContain("THREE sub-shapes");
  });

  // GitLab #2175 (operator ruling 2026-12-10): the impact carries the client-visible limit, so it renders beside the reason.
  it("renders the row's impact after its reason, and no empty Impact line for a row without one", () => {
    const html = notApplicableSection([row({ impact: "The <b>retry</b> shapes counted here are not assessed, not clean." })]);
    expect(html).toContain('<div class="na-impact" data-not-assessed-impact="true"><b>Impact</b> The &lt;b&gt;retry&lt;/b&gt; shapes counted here are not assessed, not clean.</div>');
    expect(html.indexOf("THREE sub-shapes")).toBeLessThan(html.indexOf("na-impact"));
    expect(notApplicableSection([row({ impact: " " })])).not.toContain("na-impact");
  });

  it("renders nothing at all when there are no N/A rows", () => {
    expect(notApplicableSection([])).toBe("");
  });

  // GitLab #3157: "not reached" is said of a core step that did not run, never of a row that declares no class, which may be a
  // limit of a step that ran; neither introduction says an item was cleared.
  it("says an item was not reached only under a core step that did not run, and never that one was cleared", () => {
    const core = notApplicableSection([row({ coverageClass: "core-not-run" })]);
    expect(core).toContain("<h2 data-coverage-group=\"core-not-run\">Core steps that did not run</h2>");
    expect(core).toContain("it was not reached");
    const undeclared = notApplicableSection([row()]);
    expect(undeclared).toContain("<h2 data-coverage-group=\"coverage-notice\">Other coverage notices</h2>");
    // The heading and introduction, before the first row: the row itself says, in its own words, that sub-shapes were not assessed.
    const intro = (html: string) => html.slice(0, html.indexOf("<div class=\"na\""));
    expect(intro(undeclared)).not.toMatch(/not reached|not assessed|not applicable|ruled out/i);
    for (const html of [core, undeclared]) expect(intro(html)).not.toMatch(/\bwas cleared|is cleared/);
  });
});

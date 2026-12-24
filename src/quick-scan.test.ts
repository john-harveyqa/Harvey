import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { MechanicalScanContext } from "./scan/mechanical-context.js";
import { runRegisteredMechanicalDetectors } from "./scan/mechanical-detector-registry.js";
import type { Finding, PrecisionTier, Severity } from "./findings.js";
import { MODULES } from "./audit-coverage.js";
import { mechanicalFinding } from "./scan/common.js";
import { CI_PIPELINE_CATEGORY, CORS_BARE_WILDCARD_TAXONOMY, POSTMESSAGE_WILDCARD_TAXONOMY } from "./scan/semgrep.js";
import { bundleScanSkippedFinding, DOC_CONTEXT_CREDENTIAL_TAXONOMY, gitHistoryNotSuppliedFinding, NON_SHIPPING_CREDENTIAL_TAXONOMY, parseGitleaksFindings, secretScanScopeFinding } from "./scan/secrets.js";
import { egressFinding, egressSentences, egressSnapshot } from "./scan/egress.js";
import { toSarif } from "./sarif.js";
import { buildHtml } from "../report-template/render.mjs";
import {
  buildQuickScanReport,
  computeGrade,
  HANDROLLED_FILES_SHOWN,
  HANDROLLED_SECTION_BLURB,
  HANDROLLED_SECTION_TITLE,
  pickSample,
  rollupHandrolled,
  selectFreeFindings,
  selectGradedFindings,
  selectIndicators,
} from "./quick-scan.js";

function finding(id: string, severity: Severity, precisionTier: PrecisionTier, over: Partial<Finding> = {}): Finding {
  return {
    ...mechanicalFinding({
      id,
      title: `title ${id}`,
      severity,
      category: over.category ?? "Secret exposure",
      taxonomy: "t",
      location: `src/${id}.ts:1`,
      evidence: "e",
      impact: `risk ${id}`,
      fix: `fix ${id}`,
      precisionTier,
    }),
    ...over,
  };
}

describe("trust boundary — precision-tier gating", () => {
  it("keeps only high-precision findings out of a mixed set", () => {
    const findings = [finding("A", "Critical", "high"), finding("B", "High", "review")];
    expect(selectFreeFindings(findings).map((f) => f.id)).toEqual(["A"]);
  });

  // #1415 criterion 5. The free/paid split is a COMMERCIAL lever, so the proof it works is not that
  // MODULES[].freeTier holds the right value — it is that changing the value changes what a
  // free-tier client is handed. This flips M4 and watches an M4 finding leave the free set while an
  // identically-shaped M1 finding stays, then restores it. Before #1415 nothing read the field and
  // this test could not have failed in either direction.
  describe("commercial gating — MODULES[].freeTier decides which modules the free tier delivers", () => {
    const m1 = finding("m1", "Critical", "high", { taxonomy: "M1 — Multi-tenant security" });
    const m4 = finding("m4", "Critical", "high", { taxonomy: "M4 — Duplication" });

    afterEach(() => {
      MODULES.M4.freeTier = true;
    });

    it("delivers an M4 finding while M4 is a free module", () => {
      expect(MODULES.M4.freeTier).toBe(true);
      expect(selectFreeFindings([m1, m4]).map((f) => f.id)).toEqual(["m1", "m4"]);
      expect(buildQuickScanReport([m1, m4]).total).toBe(2);
    });

    it("withholds the same finding once M4 is moved behind the paywall, with no other change", () => {
      MODULES.M4.freeTier = false;
      expect(selectFreeFindings([m1, m4]).map((f) => f.id)).toEqual(["m1"]);
      // Followed through to the assembled free report, not just the selector: an accounted-for
      // filter that never reaches the client's numbers would prove nothing.
      expect(buildQuickScanReport([m1, m4]).total).toBe(1);
    });

    it("delivers a paid-LLM module's findings when it is offered free as a hook — the other legal divergence", () => {
      const m6 = finding("m6", "Critical", "high", { taxonomy: "M6 — Simplification / maintainability" });
      MODULES.M6.needs = "llm";
      try {
        expect(selectFreeFindings([m6]).map((f) => f.id)).toEqual(["m6"]);
      } finally {
        MODULES.M6.needs = "source";
      }
    });
  });

  it("a review-tier finding never reaches the free count, categories, or grade", () => {
    // One verified Low (score 97 → A) plus a heuristic 'Critical' that must be ignored.
    const report = buildQuickScanReport([
      finding("low", "Low", "high"),
      finding("noise", "Critical", "review", { category: "Leftover auth" }),
    ]);
    expect(report.total).toBe(1);
    expect(report.countsBySeverity.Critical).toBe(0);
    expect(report.categories).toEqual([{ category: "Secret exposure", count: 1 }]);
    expect(report.grade).toBe("A"); // the review 'Critical' did not tank the grade
    expect(report.reviewTierExcluded).toBe(1);
  });
});

describe("free/gated split", () => {
  const findings = [finding("A", "Critical", "high"), finding("B", "High", "high")];

  it("free (locked) withholds the fix for every finding except the teaser", () => {
    const report = buildQuickScanReport(findings);
    expect(report.locked).toBe(true);
    expect(report.findings.every((f) => f.fix === undefined)).toBe(true);
    expect(report.sample?.fix).toBe("fix A");
    expect(report.gated.length).toBeGreaterThan(0);
  });

  it("unlocked reveals the fix for every finding", () => {
    const report = buildQuickScanReport(findings, { unlocked: true });
    expect(report.locked).toBe(false);
    expect(report.findings.every((f) => typeof f.fix === "string")).toBe(true);
    expect(report.gated).toEqual([]);
  });

  // #866: the upsell list advertised SARIF export, PR checks, and monitoring, none of which
  // existed. Sales copy is subject to the same fail-loud rule as a coverage row, so the two
  // capabilities that are STILL unbuilt are pinned here: if either is ever actually shipped,
  // delete its entry from this list in the same commit that ships it.
  const UNBUILT_CAPABILITIES = ["pr check", "monitoring"];

  it("advertises no capability Harvey cannot deliver", () => {
    const advertised = buildQuickScanReport(findings).gated.join(" ").toLowerCase();
    for (const unbuilt of UNBUILT_CAPABILITIES) expect(advertised).not.toContain(unbuilt);
  });

  it("never gates the location — every finding is located in the free path", () => {
    const report = buildQuickScanReport(findings);
    expect(report.findings.every((f) => f.location.length > 0)).toBe(true);
    expect(report.findings.map((f) => f.risk)).toEqual(["risk A", "risk B"]); // diagnosis shown
  });
});

describe("teaser selection", () => {
  it("reveals the most severe finding, deterministic id tiebreak", () => {
    const sample = pickSample([finding("z", "High", "high"), finding("a", "Critical", "high"), finding("m", "Critical", "high")]);
    expect(sample?.id).toBe("a"); // Critical over High; 'a' before 'm'
  });

  it("is null for a clean scan", () => {
    expect(pickSample([])).toBeNull();
  });
});

describe("grade computation", () => {
  it("clean scan is A / 100", () => {
    expect(computeGrade([])).toEqual({ grade: "A", score: 100 });
  });

  it("a single verified Critical fails the repo", () => {
    expect(computeGrade([finding("c", "Critical", "high")])).toEqual({ grade: "F", score: 50 });
  });

  // #244 promises, consciously re-recorded under #996 (decision D): "two Highs a D" now holds
  // for two DISTINCT problem classes; two copies of the SAME class are one problem plus a small
  // increment (C), not double-counted.
  it("one High is a B, two distinct-class Highs a D", () => {
    expect(computeGrade([finding("h", "High", "high")]).grade).toBe("B");
    expect(
      computeGrade([finding("h1", "High", "high", { taxonomy: "cls-1" }), finding("h2", "High", "high", { taxonomy: "cls-2" })]).grade,
    ).toBe("D");
  });

  it("score floors at 0, never negative", () => {
    const many = Array.from({ length: 5 }, (_, i) => finding(`c${i}`, "Critical", "high", { taxonomy: `cls-${i}` }));
    expect(computeGrade(many)).toEqual({ grade: "F", score: 0 });
  });
});

// #996 (decision D): the grade counts DISTINCT problem classes (taxonomy), not copies — full
// penalty for a class's first instance, +3 per repeat. Fixes "7 copies of one misconfig = F"
// (carbon) while keeping three genuinely different Highs an F.
describe("distinct-class penalty curve (#996)", () => {
  const high = (id: string, taxonomy: string): Finding => finding(id, "High", "high", { taxonomy });

  it("two same-class Highs are one problem plus change — C, not D", () => {
    expect(computeGrade([high("h1", "same"), high("h2", "same")])).toEqual({ grade: "C", score: 77 });
  });

  it("the carbon shape — 7 copies of one High-class misconfig — is a D, not an automatic F", () => {
    const copies = Array.from({ length: 7 }, (_, i) => high(`h${i}`, "wildcard-cors"));
    expect(computeGrade(copies)).toEqual({ grade: "D", score: 62 }); // 20 + 6×3
  });

  it("three DISTINCT High classes still fail the repo", () => {
    expect(computeGrade([high("a", "cls-1"), high("b", "cls-2"), high("c", "cls-3")]).grade).toBe("F");
  });

  it("repeats of a Critical still sink the grade — the increment never resurrects a failed repo", () => {
    const copies = Array.from({ length: 3 }, (_, i) => finding(`c${i}`, "Critical", "high", { taxonomy: "same" }));
    expect(computeGrade(copies).grade).toBe("F"); // 50 + 2×3
  });

  it("a repeat never costs more than a first instance — Low repeats stay at the Low penalty", () => {
    expect(computeGrade([finding("l1", "Low", "high", { taxonomy: "same" }), finding("l2", "Low", "high", { taxonomy: "same" })])).toEqual({
      grade: "A",
      score: 94, // 3 + min(3, 3)
    });
  });

  it("charges the class's full penalty on its most severe instance regardless of input order", () => {
    const a = [finding("lo", "Low", "high", { taxonomy: "same" }), finding("hi", "High", "high", { taxonomy: "same" })];
    expect(computeGrade(a)).toEqual(computeGrade([...a].reverse()));
    expect(computeGrade(a).score).toBe(77); // 20 full + min(3, 3), never 3 full + min(20, 3)
  });
});

// GitLab #2637: a coverage row says what was not assessed. It is not a "lower-confidence signal".
describe("the excluded-signals count over a scan that produced findings and coverage rows", () => {
  const coverage = [gitHistoryNotSuppliedFinding(), bundleScanSkippedFinding(), secretScanScopeFinding("none"), egressFinding(egressSentences(egressSnapshot(), false))];

  it("counts only the review-tier findings the report does not show elsewhere", () => {
    expect(coverage.filter((row) => row.precisionTier !== undefined)).toEqual([]);
    const report = buildQuickScanReport([finding("shown", "High", "high"), finding("noise", "High", "review", { category: "Leftover auth" }), ...coverage]);
    expect(report.reviewTierExcluded).toBe(1);
  });

  it("is zero when the scan produced coverage rows and no review-tier finding", () => {
    expect(buildQuickScanReport(coverage).reviewTierExcluded).toBe(0);
  });

  // Review 286-R1-2: these coverage rows carry precisionTier "review", so a missing tier does not identify them.
  it("counts no review-tier coverage row a real scan of a TypeScript and Python tree produces", () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-polyglot-count-"));
    try {
      writeFileSync(join(dir, "index.ts"), "export const one = 1;\n");
      writeFileSync(join(dir, "job.py"), "def run():\n    return 1\n");
      const context = new MechanicalScanContext(dir);
      const { findings } = runRegisteredMechanicalDetectors(context, { handrolledIndicators: true });
      context.dispose();
      expect(findings.filter((row) => row.precisionTier === "review" && row.confidence === "N/A").map((row) => row.id)).toContain("M5-SOURCE-COVERAGE-PYTHON");
      expect(buildQuickScanReport(findings).reviewTierExcluded).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("clean scan report", () => {
  it("has no findings, no teaser, grade A", () => {
    const report = buildQuickScanReport([finding("noise", "High", "review")]);
    expect(report.total).toBe(0);
    expect(report.sample).toBeNull();
    expect(report.grade).toBe("A");
    expect(report.reviewTierExcluded).toBe(1);
  });
});

// #213/#227 — the free grade must reflect what we can actually stand behind. A dependency version
// falling in a CVE range is an exact match on the version, not proof of a vulnerability.
const cve = (id: string, severity: Severity): Finding => finding(id, severity, "high", { category: "Dependency CVE" });

describe("dependency-CVE version matches do not drive the grade (#213)", () => {
  it("excludes them from the graded set while keeping the verified-secret finding", () => {
    const graded = selectGradedFindings([cve("dep", "Critical"), finding("secret", "Low", "high")]);
    expect(graded.map((f) => f.id)).toEqual(["secret"]);
  });

  it("two CVE 'Criticals' and a High cannot produce an F — the sweep's exact inversion", () => {
    // supabase-multi-tenant-starter's free report: F (0/100) on 2 Critical + 1 High, all
    // next@14.2.0 version matches, while its real cross-tenant Critical went unmentioned.
    const report = buildQuickScanReport([cve("c1", "Critical"), cve("c2", "Critical"), cve("h1", "High")]);
    expect(report.grade).toBe("A");
    expect(report.score).toBe(100);
    expect(report.total).toBe(0);
    expect(report.countsBySeverity.Critical).toBe(0);
  });

  it("reports them in full rather than hiding them — seen, located, just not graded", () => {
    const report = buildQuickScanReport([cve("dep", "Critical")]);
    expect(report.informational.map((f) => f.id)).toEqual(["dep"]);
    expect(report.informational[0]?.location).toBe("src/dep.ts:1");
  });

  it("keeps the remediation gated on a CVE like any other finding, and revealed on unlock", () => {
    expect(buildQuickScanReport([cve("dep", "Critical")]).informational[0]?.fix).toBeUndefined();
    expect(buildQuickScanReport([cve("dep", "Critical")], { unlocked: true }).informational[0]?.fix).toBe("fix dep");
  });

  it("never picks an ungraded CVE as the teaser over a real graded finding", () => {
    const report = buildQuickScanReport([cve("aaa-dep", "Critical"), finding("zzz-secret", "Low", "high")]);
    expect(report.sample?.id).toBe("zzz-secret"); // Critical CVE loses to a graded Low
  });

  it("a real Critical still fails the repo — the grade is not simply defanged", () => {
    expect(buildQuickScanReport([finding("srv-key", "Critical", "high")]).grade).toBe("F");
  });
});

// #260 — the category exclusion is a default, not the actual test. A finding that carries its own
// confirmed-exploitability claim grades despite living in a non-grading category.
describe("exploitabilityVerified overrides the category default (#260)", () => {
  it("a Dependency CVE finding marked exploitabilityVerified grades like any other", () => {
    const verified = cve("confirmed-rce", "Critical");
    verified.exploitabilityVerified = true;
    const graded = selectGradedFindings([verified, cve("dep", "Critical")]);
    expect(graded.map((f) => f.id)).toEqual(["confirmed-rce"]);
  });

  it("moves the grade and can be picked as the teaser once verified", () => {
    const verified = cve("confirmed-rce", "Critical");
    verified.exploitabilityVerified = true;
    const report = buildQuickScanReport([verified]);
    expect(report.grade).toBe("F");
    expect(report.total).toBe(1);
    expect(report.sample?.id).toBe("confirmed-rce");
  });

  it("an unmarked CVE in the same batch stays informational, not graded", () => {
    const verified = cve("confirmed-rce", "Critical");
    verified.exploitabilityVerified = true;
    const report = buildQuickScanReport([verified, cve("still-just-a-match", "Critical")]);
    expect(report.total).toBe(1);
    expect(report.informational.map((f) => f.id)).toEqual(["still-just-a-match"]);
  });
});

// #934 — the carbon regression. The free tier graded crbnos/carbon F (0/100) on 14 "Critical"
// placeholder credentials living in self-hosting docs and example docker-composes. Reclassified
// (src/scan/secrets.ts), those findings carry the doc-context taxonomy at Low, and this suite pins
// the routing: reported in full, never in the count/grade/teaser.
describe("doc/example placeholder credentials do not tank the grade (#934)", () => {
  const docContextCred = (id: string): Finding =>
    finding(id, "Low", "high", {
      taxonomy: DOC_CONTEXT_CREDENTIAL_TAXONOMY,
      location: `contrib/deploying/docker-compose.prod.yml:${id.length}`,
    });

  it("the carbon shape — 14 doc-context creds and nothing else — grades A, not F", () => {
    const report = buildQuickScanReport(Array.from({ length: 14 }, (_, i) => docContextCred(`GL-${i + 1}`)));
    expect(report.grade).toBe("A");
    expect(report.score).toBe(100);
    expect(report.total).toBe(0);
  });

  it("reports them in full rather than hiding them — located, with the reclassification visible", () => {
    const report = buildQuickScanReport([docContextCred("GL-1")]);
    expect(report.informational.map((f) => f.id)).toEqual(["GL-1"]);
    expect(report.informational[0]?.location).toContain("docker-compose.prod.yml");
  });

  it("a real committed credential alongside them still grades F — the reclassification is not a secrets defang", () => {
    const report = buildQuickScanReport([
      finding("real-key", "Critical", "high", { taxonomy: "Committed credential" }),
      ...Array.from({ length: 14 }, (_, i) => docContextCred(`GL-${i + 1}`)),
    ]);
    expect(report.grade).toBe("F");
    expect(report.total).toBe(1);
    expect(report.sample?.id).toBe("real-key");
  });

  it("never picks a doc-context cred as the teaser over a graded finding", () => {
    const report = buildQuickScanReport([docContextCred("AAA-doc"), finding("zzz-real", "Low", "high")]);
    expect(report.sample?.id).toBe("zzz-real");
  });
});

// GitLab #1715 — the Langfuse shape: test-file and CHANGEME-marked credentials, reclassified by
// src/scan/secrets.ts, are reported in full and never graded, like #934's doc-context class.
describe("test, dev-tooling and marked-placeholder credentials do not grade (#1715)", () => {
  const toolingCred = (id: string): Finding =>
    finding(id, "Low", "high", { taxonomy: NON_SHIPPING_CREDENTIAL_TAXONOMY, location: `web/src/__tests__/server/${id}.servertest.ts:12` });

  it("reports them in the informational section and keeps them out of the count and grade", () => {
    const report = buildQuickScanReport(Array.from({ length: 15 }, (_, i) => toolingCred(`GL-${i + 1}`)));
    expect(report.total).toBe(0);
    expect(report.grade).toBe("A");
    expect(report.informational).toHaveLength(15);
  });

  it("a real committed credential beside them still grades F", () => {
    const report = buildQuickScanReport([finding("real-key", "Critical", "high", { taxonomy: "Committed credential" }), toolingCred("GL-1")]);
    expect(report.grade).toBe("F");
    expect(report.sample?.id).toBe("real-key");
  });
});

// GitLab #1715, operator ruling 2026-11-10 ("both halves Low"): the Langfuse committed private keys in
// test code follow the same rule, and the Low severity must survive to the client's HTML and SARIF, not
// only to the finding. A committed key in shipping source stays Critical in the same documents.
describe("a committed private key in test code reaches the deliverable at Low and does not grade (#1715)", () => {
  const testKey = "web/src/features/ai-gateway/server/auth/ingestionTokenVerifier.servertest.ts";
  const shippingKey = "web/src/server/auth/signing-key.ts";
  const meta = {
    client: "Acme", subtitle: "q", date: "2026-11-10", commit: "abc1234", auditor: "Harvey", confidential: true,
    overallHealth: 7, tenantIsolation: "Verified", authModel: "x", headline: "h", scope: "s", methodology: "m", outOfScope: "o",
  };
  const badges = (html: string) => [...html.matchAll(/<span class="badge" style="background:[^"]*">([^<]*)<\/span>/g)].map((m) => m[1]!).filter((b) => ["Critical", "High", "Medium", "Low"].includes(b)).sort();
  const keyRow = (file: string, line: number) =>
    parseGitleaksFindings([{ RuleID: "private-key", Description: "Private Key", File: file, StartLine: line, Match: "-----BEGIN EC PRIVATE KEY-----" }], "source");

  it("is Low and informational in the report, Low in the HTML and in the SARIF result properties, with the reason in each", () => {
    const findings = keyRow(testKey, 13);
    const report = buildQuickScanReport(findings);
    expect(report.grade).toBe("A");
    expect(report.total).toBe(0);
    expect(report.informational.map((f) => f.severity)).toEqual(["Low"]);
    const html = buildHtml({ meta, findings });
    expect(html).toContain(`${testKey}:13`);
    expect(html).toContain("Reclassified from Critical (GitLab #1715)");
    expect(html).toContain("rotate it if it was ever used");
    expect(badges(html)).toEqual(["Low"]);
    const sarif = toSarif(findings, { coverage: [] }) as { runs: { results: { properties: { severity: string }; message: { text: string } }[] }[] };
    const result = sarif.runs[0]!.results[0]!;
    expect(result.properties.severity).toBe("Low");
    expect(result.message.text).toContain("Reclassified from Critical (GitLab #1715)");
  });

  it("the shipping-source twin is Critical in the grade and the SARIF properties", () => {
    const findings = [...keyRow(testKey, 13), ...keyRow(shippingKey, 4)];
    const report = buildQuickScanReport(findings);
    expect(report.grade).toBe("F");
    expect(report.sample?.location).toContain(shippingKey);
    const sarif = toSarif(findings, { coverage: [] }) as { runs: { results: { properties: { severity: string } }[] }[] };
    expect(sarif.runs[0]!.results.map((r) => r.properties.severity).sort()).toEqual(["Critical", "Low"]);
    expect(badges(buildHtml({ meta, findings }))).toEqual(["Critical", "Low"]);
  });
});

// #996 — the carbon remainder. The three classes the operator ruled out of the grade, each
// two-sided: it must stay REPORTED (informational/CI section) and must stay OUT of the grade.
describe("#996 non-grading classes stay reported, never graded", () => {
  const corsWild = (id: string): Finding =>
    finding(id, "Low", "high", { taxonomy: CORS_BARE_WILDCARD_TAXONOMY, category: "Next.js/web footgun" });
  const postMsg = (id: string): Finding =>
    finding(id, "Medium", "high", { taxonomy: POSTMESSAGE_WILDCARD_TAXONOMY, category: "Next.js/web footgun" });
  const ciHigh = (id: string): Finding => finding(id, "High", "high", { category: CI_PIPELINE_CATEGORY, taxonomy: `gha-${id}` });

  it("the carbon shape — 7 bare-wildcard CORS + 3 CI Highs + 1 postMessage — grades A, not F", () => {
    const report = buildQuickScanReport([
      ...Array.from({ length: 7 }, (_, i) => corsWild(`cors-${i}`)),
      ...Array.from({ length: 3 }, (_, i) => ciHigh(`ci-${i}`)),
      postMsg("pm-1"),
    ]);
    expect(report.grade).toBe("A");
    expect(report.total).toBe(0);
    expect(report.informational).toHaveLength(11); // every one still reported
  });

  it("CI findings keep their real severity in the report — reported, never 'not assessed'", () => {
    const report = buildQuickScanReport([ciHigh("inj")]);
    expect(report.informational[0]?.severity).toBe("High");
    expect(report.informational[0]?.location.length).toBeGreaterThan(0);
  });

  it("wildcard CORS WITH credentials still grades — the demotion is only the bare shape", () => {
    // The graded rule keeps its check_id taxonomy, which is not in the non-grading set.
    const graded = finding("creds", "High", "high", { taxonomy: "src.scan.rules.semgrep.harvey-permissive-cors", category: "Next.js/web footgun" });
    const report = buildQuickScanReport([graded, corsWild("bare")]);
    expect(report.total).toBe(1);
    expect(report.grade).toBe("B");
    expect(report.informational.map((f) => f.id)).toEqual(["bare"]);
  });

  it("none of the three is ever the teaser over a graded finding", () => {
    const report = buildQuickScanReport([corsWild("aaa"), ciHigh("aab"), postMsg("aac"), finding("zzz", "Low", "high")]);
    expect(report.sample?.id).toBe("zzz");
  });
});

// #220/#227 — source-tier tenant-isolation signals. Silence about a probable cross-tenant hole
// is the worse failure, so these surface loudly; but static shape isn't proof, so they never grade.
const indicator = (id: string): Finding => finding(id, "Critical", "review", { category: "Multi-tenant security" });

describe("RLS/authz indicators are surfaced but never graded (#220)", () => {
  it("selects review-tier multi-tenant findings, leaving other review noise out", () => {
    const picked = selectIndicators([indicator("rls"), finding("noise", "Critical", "review", { category: "Leftover auth" })]);
    expect(picked.map((f) => f.id)).toEqual(["rls"]);
  });

  it("a Critical indicator does not move the grade, and is not the teaser", () => {
    const report = buildQuickScanReport([indicator("rls"), finding("dep", "Low", "high")]);
    expect(report.grade).toBe("A");
    expect(report.total).toBe(1);
    expect(report.indicators.map((f) => f.id)).toEqual(["rls"]);
    expect(report.sample?.id).toBe("dep");
  });

  it("is not silently swept into the 'excluded signals' tally — it's shown, not withheld", () => {
    const report = buildQuickScanReport([indicator("rls"), finding("other", "High", "review", { category: "Leftover auth" })]);
    expect(report.indicators).toHaveLength(1);
    expect(report.reviewTierExcluded).toBe(1); // the leftover-auth noise only
  });
});

// #267 — M6 "looks hand-rolled" indicators: the second non-grading indicators section, and the
// volume rule (roll up per class per file; the report keeps EVERY location — only the text
// renderer caps files, out loud). Mirrors src/detectors/handrolled.ts's makeIndicator exactly:
// severity Info, no precisionTier — the shape the real detector emits.
function m6(id: string, shape: string, location: string): Finding {
  return {
    id,
    status: "Open",
    category: "Maintainability",
    severity: "Info",
    confidence: "Review",
    title: `Looks hand-rolled: ${shape} — may be worth investigating`,
    taxonomy: `M6 — Indicator: ${shape}`,
    location,
    evidence: "e",
    impact: "i",
    fix: "non-grading indicator",
    value: 2,
    ease: 3,
    safety: 4,
  };
}

describe("M6 hand-rolled indicators are rolled up and never graded (#267)", () => {
  it("groups by class then by file, most occurrences first, keeping every location", () => {
    const rolled = rollupHandrolled([
      m6("a", "cookie parsing", "src/session.ts:12"),
      m6("b", "cookie parsing", "src/session.ts:30"),
      m6("c", "cookie parsing", "src/mw.ts:8"),
      m6("d", "JSON deep-equal", "src/eq.ts:3"),
      finding("noise", "High", "review", { category: "Leftover auth" }),
    ]);
    expect(rolled.map((c) => c.shape)).toEqual(["cookie parsing", "JSON deep-equal"]); // by total desc
    expect(rolled[0]).toMatchObject({ taxonomy: "M6 — Indicator: cookie parsing", total: 3 });
    expect(rolled[0]!.files).toEqual([
      { file: "src/session.ts", locations: ["src/session.ts:12", "src/session.ts:30"] },
      { file: "src/mw.ts", locations: ["src/mw.ts:8"] },
    ]);
  });

  it("the rollup itself never drops anything — the renderer's file cap is presentation only", () => {
    const many = Array.from({ length: HANDROLLED_FILES_SHOWN + 4 }, (_, i) => m6(`f${i}`, "random-string id", `src/f${i}.ts:1`));
    const rolled = rollupHandrolled(many);
    expect(rolled[0]!.files).toHaveLength(HANDROLLED_FILES_SHOWN + 4);
    expect(rolled[0]!.total).toBe(HANDROLLED_FILES_SHOWN + 4);
  });

  it("indicators reach the report but never the grade, count, or teaser", () => {
    const report = buildQuickScanReport([m6("a", "cookie parsing", "src/x.ts:1"), finding("dep", "Low", "high")]);
    expect(report.handrolled).toHaveLength(1);
    expect(report.grade).toBe("A");
    expect(report.total).toBe(1);
    expect(report.sample?.id).toBe("dep");
  });

  it("is not swept into the 'excluded signals' tally — shown, not withheld", () => {
    const report = buildQuickScanReport([
      m6("a", "cookie parsing", "src/x.ts:1"),
      m6("b", "cookie parsing", "src/x.ts:9"),
      finding("other", "High", "review", { category: "Leftover auth" }),
    ]);
    expect(report.handrolled[0]?.total).toBe(2);
    expect(report.reviewTierExcluded).toBe(1); // the leftover-auth noise only
  });

  it("a clean target has an empty section", () => {
    expect(buildQuickScanReport([]).handrolled).toEqual([]);
  });
});

// The #267 operator ruling's language discipline applies to the SECTION copy too, not just the
// detector fields (which src/detectors/handrolled.test.ts already locks): hedged, no replacement
// named, no defect asserted. If the copy drifts to "should be replaced with X", this fails.
describe("free-report hand-rolled section copy stays hedged (#267 language lock)", () => {
  const REPLACEMENT_NAMES =
    /structuredClone|isDeepStrictEqual|URLSearchParams|useSearchParams|next\/headers|cookies\(\)|randomUUID|nanoid|clsx|tailwind-merge|\bclassnames\b|lodash|should be replaced|replace (this|it) with/i;

  it("never names a replacement or asserts a defect", () => {
    for (const copy of [HANDROLLED_SECTION_TITLE, HANDROLLED_SECTION_BLURB]) {
      expect(copy).not.toMatch(REPLACEMENT_NAMES);
    }
  });

  it("hedges and stays out of the grade in so many words", () => {
    expect(HANDROLLED_SECTION_TITLE).toContain("may be worth investigating");
    expect(HANDROLLED_SECTION_BLURB).toContain("NOT counted in the grade");
    expect(HANDROLLED_SECTION_BLURB).toContain("no defect is asserted");
  });
});

describe("two-part headline — grade never travels as a security verdict (#227)", () => {
  it("annotates even a clean A with its scope and the risk disclosure", () => {
    const report = buildQuickScanReport([]);
    expect(report.grade).toBe("A");
    expect(report.gradeScope).toContain("hygiene only");
    expect(report.riskDisclosure).toContain("NOT assessed");
  });

  it("the calibration invariant: a sound repo's grade stays clean while a real Critical is still raised loudly", () => {
    // #227's corpus check — the free output must never contradict the deep-scan verdict.
    const sound = buildQuickScanReport([cve("next-cve", "Critical")]);
    expect(sound.grade).not.toBe("F");
    expect(sound.indicators).toEqual([]);

    const risky = buildQuickScanReport([cve("next-cve", "Critical"), indicator("self-join")]);
    expect(risky.indicators).toHaveLength(1);
    expect(risky.gradeScope).toContain("deep scan");
    expect(risky.riskDisclosure).toContain("indicators");
  });
});

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildHtml } from "../report-template/render.mjs";
import { assembleEngagementDocument } from "./audit-report.js";
import { validateFindings, type ReportMeta } from "./findings.js";
import { toSarif } from "./sarif.js";
import {
  LIGHTHOUSE_TEXT_MAX,
  lighthouseRunErrorReason,
  lighthouseScopeDisclosureFinding,
  lighthouseUnavailableFinding,
  parseLighthouseFindings,
  serveCommand,
  SPILLED_BASE_DISCLOSURE,
  type LighthouseResult,
} from "./lighthouse.js";

// REAL Lighthouse 13.4.0 capture (live run, 2026-07-26, #1130) — poor LCP (4.7s), poor TBT
// (3,150ms), poor CLS (0.595), performance score 0.32. Replaced the prior hand-written synthetic
// fixture (the highest-risk #1063 row in FIXTURE-INVENTORY.md); see the fixture's own _note for
// how it was captured. Every value below is byte-for-byte as Lighthouse emitted it.
const poor: LighthouseResult = JSON.parse(
  readFileSync(new URL("./__fixtures__/lighthouse-report.json", import.meta.url), "utf8"),
) as LighthouseResult;

// REAL Lighthouse 13.4.0 capture (2026-07-25, NO_FCP on a blank page) — the only live-captured
// scoreDisplayMode:"error" audit shape available (#1074's acceptance criteria: not hand-written).
// See the fixture's own _note for provenance and why this is committed even though, under the
// current CLI, a page this broken never reaches parseLighthouseFindings (its category score is
// also null, so lighthouseRunErrorReason already catches it upstream).
const errored: LighthouseResult = JSON.parse(
  readFileSync(new URL("./__fixtures__/lighthouse-report-errored.json", import.meta.url), "utf8"),
) as LighthouseResult;

// REAL Lighthouse 13.4.0 capture (2026-07-25) of the unused-css-rules audit's details/metricSavings
// opportunity shape.
const opportunityAudit = JSON.parse(
  readFileSync(new URL("./__fixtures__/lighthouse-opportunity-audit.json", import.meta.url), "utf8"),
) as NonNullable<LighthouseResult["audits"]>[string];

const good: LighthouseResult = {
  finalDisplayedUrl: "http://localhost:3000/",
  categories: { performance: { score: 0.97 } },
  audits: {
    "largest-contentful-paint": { numericValue: 1800 },
    "total-blocking-time": { numericValue: 90 },
    "cumulative-layout-shift": { numericValue: 0.02 },
  },
};

describe("parseLighthouseFindings", () => {
  it("emits one finding per failing metric plus the overall score, ids M7L-01… in order", () => {
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: poor }]);
    expect(findings.map((f) => f.taxonomy)).toEqual([
      'M7 — LCP over Core Web Vitals "Good" threshold',
      'M7 — TBT over Core Web Vitals "Good" threshold',
      'M7 — CLS over Core Web Vitals "Good" threshold',
      "M7 — Lighthouse performance score below Good",
    ]);
    expect(findings.map((f) => f.id)).toEqual(["M7L-01", "M7L-02", "M7L-03", "M7L-04"]);
  });

  it("scores every Poor-bucket metric of the real capture as Perf", () => {
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: poor }]);
    const byTax = (t: string) => findings.find((f) => f.taxonomy.startsWith(t));
    expect(byTax("M7 — LCP")?.severity).toBe("Perf"); // 4.7s ≥ 4.0s poorMin
    expect(byTax("M7 — TBT")?.severity).toBe("Perf"); // 3,150ms ≥ 600ms poorMin
    expect(byTax("M7 — CLS")?.severity).toBe("Perf"); // 0.595 ≥ 0.25 poorMin
    expect(byTax("M7 — Lighthouse performance score")?.severity).toBe("Perf"); // 0.32 < 0.5 poor
  });

  it("scores a needs-improvement metric (past Good, short of Poor) as Low", () => {
    const needsImprovement: LighthouseResult = {
      categories: { performance: { score: 0.7 } }, // < 0.9 good, ≥ 0.5 poor -> Low
      audits: { "cumulative-layout-shift": { numericValue: 0.15 } }, // > 0.1 good, < 0.25 poorMin -> Low
    };
    const findings = parseLighthouseFindings([{ route: "/", result: needsImprovement }]);
    expect(findings.find((f) => f.taxonomy.startsWith("M7 — CLS"))?.severity).toBe("Low");
    expect(findings.find((f) => f.taxonomy.startsWith("M7 — Lighthouse performance score"))?.severity).toBe("Low");
  });

  it("produces no findings when every metric is within Google's Good thresholds", () => {
    expect(parseLighthouseFindings([{ route: "/", result: good }])).toEqual([]);
  });

  it("does not flag a metric exactly at the Good threshold (strict >)", () => {
    const atThreshold: LighthouseResult = {
      categories: { performance: { score: 0.9 } },
      audits: { "largest-contentful-paint": { numericValue: 2500 }, "cumulative-layout-shift": { numericValue: 0.1 } },
    };
    expect(parseLighthouseFindings([{ route: "/", result: atThreshold }])).toEqual([]);
  });

  it("groups a metric across pages worst-first, with the failing-page count in the title", () => {
    const other: LighthouseResult = {
      finalDisplayedUrl: "http://localhost:3000/settings",
      audits: { "largest-contentful-paint": { numericValue: 3200 } },
    };
    const findings = parseLighthouseFindings([
      { route: "/settings", result: other }, // LCP 3.2s
      { route: "/dashboard", result: poor }, // LCP 4.8s — worse
    ]);
    const lcp = findings.find((f) => f.taxonomy.startsWith("M7 — LCP"));
    expect(lcp?.title).toContain("2 pages");
    expect(lcp?.location).toBe("/dashboard"); // worst page
    expect(lcp?.evidence.indexOf("/dashboard")).toBeLessThan(lcp!.evidence.indexOf("/settings"));
  });

  it("skips metrics a run did not record rather than treating a missing audit as 0", () => {
    const partial: LighthouseResult = { audits: { "largest-contentful-paint": { numericValue: 5000 } } };
    const findings = parseLighthouseFindings([{ route: "/", result: partial }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.taxonomy).toContain("LCP");
  });

  it("emits schema-valid findings", () => {
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: poor }]);
    const doc = { meta: validMeta(), findings };
    expect(validateFindings(doc).errors).toEqual([]);
  });
});

// #1074 point 1: an errored audit (scoreDisplayMode: "error", no numericValue) previously vanished
// through metricFinding's `typeof p.value === "number"` filter with no else branch — read as "no
// page failed this metric", i.e. a clean pass. It must instead surface as its own disclosure.
describe("parseLighthouseFindings — errored audit is disclosed, never read as a clean pass (#1074)", () => {
  it("does NOT return a clean [] when every metric audit on a page errored", () => {
    const findings = parseLighthouseFindings([{ route: "/", result: errored }]);
    expect(findings.length).toBeGreaterThan(0);
  });

  it("emits a NOT-measured disclosure per metric, naming the Lighthouse error", () => {
    const findings = parseLighthouseFindings([{ route: "/", result: errored }]);
    const lcpNotMeasured = findings.find((f) => f.taxonomy === "M7 — LCP not measured (Lighthouse audit error)");
    expect(lcpNotMeasured).toBeDefined();
    expect(lcpNotMeasured?.confidence).toBe("N/A");
    expect(lcpNotMeasured?.evidence).toContain("NO_FCP");
    expect(lcpNotMeasured?.title).not.toMatch(/good|within/i); // never phrased as a pass
  });

  it("does not ALSO emit the ordinary threshold finding for a metric that errored (no numericValue to compare)", () => {
    const findings = parseLighthouseFindings([{ route: "/", result: errored }]);
    expect(findings.find((f) => f.taxonomy === 'M7 — LCP over Core Web Vitals "Good" threshold')).toBeUndefined();
  });

  it("still reports the ordinary threshold finding for a metric that erred on one page but genuinely failed on another", () => {
    const mixed = parseLighthouseFindings([
      { route: "/broken", result: errored },
      { route: "/dashboard", result: poor }, // LCP 4.8s, genuinely measured and failing
    ]);
    expect(mixed.find((f) => f.taxonomy === 'M7 — LCP over Core Web Vitals "Good" threshold')?.location).toBe("/dashboard");
    expect(mixed.find((f) => f.taxonomy === "M7 — LCP not measured (Lighthouse audit error)")?.location).toBe("/broken");
  });

  it("emits schema-valid findings for the errored-audit disclosure", () => {
    const findings = parseLighthouseFindings([{ route: "/", result: errored }]);
    expect(validateFindings({ meta: validMeta(), findings }).errors).toEqual([]);
  });
});

// #1074 point 2: Lighthouse's own runWarnings (redirect, extension interference, throttling
// disabled, unresponsive page) were discarded even under a "Confirmed" finding.
describe("parseLighthouseFindings — runWarnings surfaced in evidence (#1074)", () => {
  it("appends a page's run warnings to a metric finding that names that page", () => {
    const warned: LighthouseResult = {
      finalDisplayedUrl: "http://localhost:3000/dashboard",
      categories: { performance: { score: 0.42 } },
      audits: { "largest-contentful-paint": { numericValue: 4800 } },
      runWarnings: ["The page may not be loading as expected because your test URL (http://localhost:3000/dashboard) was redirected"],
    };
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: warned }]);
    const lcp = findings.find((f) => f.taxonomy.startsWith("M7 — LCP"));
    expect(lcp?.evidence).toContain("redirected");
  });

  it("adds nothing when a page carries no run warnings (the real clean-run shape: [])", () => {
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: poor }]);
    const lcp = findings.find((f) => f.taxonomy.startsWith("M7 — LCP"));
    expect(lcp?.evidence).not.toContain("run warnings");
  });
});

// GitLab #1466: simulated throttling does not model the server's own response time, so a page whose
// server takes 4.5 s was graded on a simulated LCP of 0.9 s and raised no LCP finding. Both fixtures
// are REAL captures from one run (see their _note); the fast page is the no-false-positive control.
describe("parseLighthouseFindings — LCP graded on the worse of simulated and observed (#1466)", () => {
  const load = (name: string): LighthouseResult => JSON.parse(readFileSync(new URL(`./__fixtures__/${name}`, import.meta.url), "utf8")) as LighthouseResult;
  const slow = load("lighthouse-report-slow-server.json");
  const fast = load("lighthouse-report-fast-page.json");
  const lcpOf = (pages: Parameters<typeof parseLighthouseFindings>[0]) => parseLighthouseFindings(pages).find((f) => f.taxonomy.startsWith("M7 — LCP over"));

  it("a server-bound page (simulated 0.9 s, observed 4.5 s) yields a Perf LCP finding that names the observed measure", () => {
    const lcp = lcpOf([{ route: "/slow", result: slow }]);
    expect(lcp?.severity).toBe("Perf");
    expect(lcp?.id).toMatch(/^M7L-/);
    expect(lcp?.title).toBe(`1 page with LCP above Google's "Good" 2.5s (worst: 4.5s observed; simulated 0.9s)`);
    expect(lcp?.evidence).toContain("/slow (4.5s observed; simulated 0.9s)");
    expect(lcp?.evidence).toMatch(/does not model server response time/);
  });

  it("a page whose simulated and observed LCP are both under Good raises nothing new", () => {
    const withObserved = parseLighthouseFindings([{ route: "/fast", result: fast }]);
    const auditsWithoutObserved = Object.fromEntries(Object.entries(fast.audits!).filter(([id]) => id !== "metrics"));
    expect(withObserved).toEqual(parseLighthouseFindings([{ route: "/fast", result: { ...fast, audits: auditsWithoutObserved } }]));
    expect(withObserved.find((f) => f.taxonomy.includes("LCP"))).toBeUndefined();
  });

  it("an observed LCP SMALLER than the simulated one never lowers the grade, and the row says simulated", () => {
    const page: LighthouseResult = { audits: { "largest-contentful-paint": { numericValue: 4200 }, metrics: { details: { items: [{ observedLargestContentfulPaint: 300 }] } } } };
    const lcp = lcpOf([{ route: "/", result: page }]);
    expect(lcp?.severity).toBe("Perf");
    expect(lcp?.title).toContain("worst: 4.2s simulated");
    expect(lcp?.evidence).not.toMatch(/marked observed/);
  });

  // Only a metric with both values gets a measure label: CLS is not throttle-simulated, and an LCP
  // with no observation says nothing about which measure it is.
  it("labels no metric that lacks an observed value, CLS included", () => {
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: poor }]);
    const cls = findings.find((f) => f.taxonomy.startsWith("M7 — CLS over"));
    const lcp = findings.find((f) => f.taxonomy.startsWith("M7 — LCP over"));
    expect(cls?.title).toMatch(/\(worst: 0\.595\)$/);
    expect(lcp?.title).toMatch(/\(worst: 4\.7s\)$/);
    for (const f of findings) expect(`${f.title} ${f.evidence}`).not.toMatch(/simulated\)|\bsimulated;|s simulated|\d simulated/);
  });
});

// #1074 point 3: the opportunity/remediation layer (audits[].details.items, .overallSavings*) named
// the specific offending resources; Harvey read none of it, so `fix` was always the same constant
// prose regardless of what Lighthouse actually found.
describe("parseLighthouseFindings — opportunity findings name Lighthouse's own resources (#1074)", () => {
  it("emits an opportunity finding carrying the real named resource and its savings", () => {
    const withOpportunity: LighthouseResult = {
      finalDisplayedUrl: "http://localhost:3000/",
      categories: { performance: { score: 0.9 } },
      audits: { "unused-css-rules": opportunityAudit },
    };
    const findings = parseLighthouseFindings([{ route: "/", result: withOpportunity }]);
    const opp = findings.find((f) => f.taxonomy === "M7 — Lighthouse opportunity: Unused CSS");
    expect(opp).toBeDefined();
    expect(opp?.evidence).toContain("big.css"); // the specific resource Lighthouse named
    expect(opp?.fix).toContain("big.css"); // fix text is the named resource, not boilerplate
    expect(opp?.confidence).toBe("Confirmed");
  });

  it("emits nothing for an opportunity audit with no items (nothing to fix)", () => {
    const clean: LighthouseResult = {
      categories: { performance: { score: 0.97 } },
      audits: { "unused-css-rules": { score: 1, scoreDisplayMode: "metricSavings", details: { type: "opportunity", items: [] } } },
    };
    expect(parseLighthouseFindings([{ route: "/", result: clean }]).find((f) => f.taxonomy.includes("opportunity"))).toBeUndefined();
  });
});

// GitLab #1622 (operator ruling 2026-12-10): Google's TTFB thresholds. 1800 ms or more is Perf, 800 to
// 1800 ms is Low, below 800 ms raises nothing. The slow fixture is the real 4.5 s capture and the fast one
// the real 1 ms control; the middle values are the same slow audit with its measured time replaced.
describe("parseLighthouseFindings — TTFB graded on Google's thresholds (#1622)", () => {
  const load = (name: string): LighthouseResult => JSON.parse(readFileSync(new URL(`./__fixtures__/${name}`, import.meta.url), "utf8")) as LighthouseResult;
  const slow = load("lighthouse-report-slow-server.json");
  const fast = load("lighthouse-report-fast-page.json");
  const withTtfb = (ms: number | undefined): LighthouseResult => {
    const audit = { ...slow.audits!["server-response-time"]!, numericValue: ms };
    return { ...slow, audits: { "server-response-time": audit } };
  };
  const ttfb = (pages: Parameters<typeof parseLighthouseFindings>[0]) => parseLighthouseFindings(pages).find((f) => f.taxonomy.includes("Server response time"));

  it("the real 4.5 s capture is Perf and names the measured time and Google's thresholds", () => {
    const f = ttfb([{ route: "/slow", result: slow }]);
    expect(f?.severity).toBe("Perf");
    expect(f?.evidence).toContain("/slow (4502 ms)");
    expect(f?.evidence).toContain("Good under 800 ms, Poor from 1800 ms");
  });

  it("the real fast control raises no TTFB finding", () => {
    expect(ttfb([{ route: "/fast", result: fast }])).toBeUndefined();
  });

  it.each([
    [799, undefined],
    [800, "Low"],
    [1799, "Low"],
    [1800, "Perf"],
  ] as const)("a %i ms server response is %s", (ms, severity) => {
    expect(ttfb([{ route: "/p", result: withTtfb(ms) }])?.severity).toBe(severity);
  });

  it("a response with no measured time cannot be graded, so it keeps the prior Low", () => {
    expect(ttfb([{ route: "/p", result: withTtfb(undefined) }])?.severity).toBe("Low");
  });

  // The grade is per finding, taken over every page the finding lists, in either order.
  it("several pages in one run: the worst page sets the grade, a page under 800 ms is not listed, whatever the order", () => {
    const pages = [
      { route: "/mid", result: withTtfb(1000) },
      { route: "/ok", result: withTtfb(500) },
      { route: "/bad", result: withTtfb(2500) },
    ];
    for (const ordered of [pages, [...pages].reverse()]) {
      const f = ttfb(ordered);
      expect(f?.severity).toBe("Perf");
      expect(f?.title).toContain("2 pages");
      expect(f?.evidence).toContain("/bad (2500 ms), /mid (1000 ms)");
      expect(f?.evidence).not.toContain("/ok");
    }
    const f = ttfb([pages[0]!, pages[1]!]);
    expect(f?.severity).toBe("Low");
    expect(f?.title).toContain("1 page");
  });

  it("other opportunities keep the fixed Low", () => {
    const page: LighthouseResult = { audits: { "unused-css-rules": opportunityAudit } };
    expect(parseLighthouseFindings([{ route: "/", result: page }]).find((f) => f.taxonomy.includes("Unused CSS"))?.severity).toBe("Low");
  });
});

// GitLab #1622 (operator ruling 2026-12-10): the audit host's load is shown beside each finding whose timing
// was measured on it, and nothing is withheld on load.
describe("parseLighthouseFindings — audit host load shown with the finding (#1622)", () => {
  const slow = JSON.parse(readFileSync(new URL("./__fixtures__/lighthouse-report-slow-server.json", import.meta.url), "utf8")) as LighthouseResult;
  const found = (hostLoad?: { load1: number; cpus: number }) => parseLighthouseFindings([{ route: "/slow", result: slow, ...(hostLoad ? { hostLoad } : {}) }]);

  it("the LCP, score and TTFB findings each carry the load reading and CPU count", () => {
    // The slow capture scores 0.94, so the score row is read from the poor capture (0.32).
    const findings = [...found({ load1: 9.93, cpus: 4 }), ...parseLighthouseFindings([{ route: "/slow", result: poor, hostLoad: { load1: 9.93, cpus: 4 } }])];
    for (const tax of ["M7 — LCP over", "M7 — Lighthouse performance score", "M7 — Lighthouse opportunity: Server response time"]) {
      const f = findings.find((x) => x.taxonomy.startsWith(tax));
      expect(f, tax).toBeDefined();
      expect(f?.evidence, tax).toContain("Audit host load (1-minute average) when each page was measured — /slow: 9.93 on 4 CPUs.");
    }
  });

  it("a heavily loaded host withholds nothing: the same findings and severities as an idle one", () => {
    const strip = (fs: ReturnType<typeof found>) => fs.map((f) => ({ id: f.id, severity: f.severity, title: f.title }));
    expect(strip(found({ load1: 400, cpus: 1 }))).toEqual(strip(found({ load1: 0.1, cpus: 64 })));
    expect(found({ load1: 400, cpus: 1 }).find((f) => f.taxonomy.includes("LCP"))?.evidence).toContain("/slow: 400.00 on 1 CPU.");
  });

  it("says nothing about load when no reading was taken", () => {
    for (const f of found()) expect(f.evidence).not.toContain("Audit host load");
  });
});

describe("lighthouseScopeDisclosureFinding (#1074 point 4 — onlyCategories: [\"performance\"] is undisclosed)", () => {
  it("names the three unassessed categories and is schema-valid", () => {
    const f = lighthouseScopeDisclosureFinding();
    expect(f.id).toBe("M7-SCOPE-00");
    expect(f.confidence).toBe("N/A");
    expect(f.evidence).toMatch(/accessibility/i);
    expect(f.evidence).toMatch(/best-practices/i);
    expect(f.evidence).toMatch(/SEO/i);
    expect(validateFindings({ meta: validMeta(), findings: [f] }).errors).toEqual([]);
  });
});

describe("lighthouseUnavailableFinding", () => {
  // The reason reaches the client report; a credentialed --url embedded in it must not.
  it("redacts a credentialed --url embedded in the reason (userinfo, query token, fragment)", () => {
    const f = lighthouseUnavailableFinding("Lighthouse could not measure http://u:TOKSECRET@localhost:3000/p?x-vercel-protection-bypass=TOKSECRET#TOKSECRET: NO_FCP");
    expect(f.evidence).not.toContain("SECRET");
    expect(f.evidence).toContain("could not measure http://localhost:3000/p: NO_FCP");
  });

  // GitLab #1652/#1779: a --url base read as a spilled password costs some evidence text; the disclosure row says so.
  it("appends the spilled-base disclosure to either disclosure row, and to neither by default", () => {
    const unavailable = lighthouseUnavailableFinding("Lighthouse could not measure http://u/[REDACTED]: NO_FCP", SPILLED_BASE_DISCLOSURE);
    expect(unavailable.evidence).toBe(`The Lighthouse (Core Web Vitals) tier could not run: Lighthouse could not measure http://u/[REDACTED]: NO_FCP. ${SPILLED_BASE_DISCLOSURE}`);
    expect(lighthouseScopeDisclosureFinding(SPILLED_BASE_DISCLOSURE).evidence).toMatch(/not get from Lighthouse\. The base URL given for this Lighthouse pass reads as carrying a password/);
    // Review 297-S2-1: the sentence states the inverted rule the redactor applies.
    expect(SPILLED_BASE_DISCLOSURE).toContain("hidden everywhere except inside addresses on other hosts");
    expect(lighthouseUnavailableFinding("x").evidence).not.toContain("base URL given");
    expect(lighthouseScopeDisclosureFinding().evidence).not.toContain("base URL given");
    expect(validateFindings({ meta: validMeta(), findings: [unavailable, lighthouseScopeDisclosureFinding(SPILLED_BASE_DISCLOSURE)] }).errors).toEqual([]);
    // It quotes no URL or path, which the value scrub could rewrite when it matched the operator's base.
    expect(SPILLED_BASE_DISCLOSURE).not.toContain("/");
  });

  it("records the reason as a fail-loud disclosure finding, not a silent skip", () => {
    const f = lighthouseUnavailableFinding("next build failed: exit 1");
    expect(f.taxonomy).toBe("M7 — Core Web Vitals not measured");
    expect(f.evidence).toContain("next build failed: exit 1");
    expect(f.confidence).toBe("N/A");
    expect(validateFindings({ meta: validMeta(), findings: [f] }).errors).toEqual([]);
  });
});

describe("lighthouseRunErrorReason", () => {
  it("reports a runtimeError (NO_FCP) so the CLI discloses instead of reading it as clean", () => {
    const erroredRun: LighthouseResult = {
      categories: { performance: { score: null } },
      audits: {},
      runtimeError: { code: "NO_FCP", message: "The page did not paint any content." },
    };
    expect(lighthouseRunErrorReason(erroredRun)).toBe("NO_FCP — The page did not paint any content.");
  });

  it("reports a null/absent performance score as unmeasured", () => {
    expect(lighthouseRunErrorReason({ categories: { performance: { score: null } } })).toBe(
      "the run produced no performance score",
    );
    expect(lighthouseRunErrorReason({ audits: {} })).toBe("the run produced no performance score");
  });

  it("returns undefined for a genuinely measured run (numeric score)", () => {
    expect(lighthouseRunErrorReason(good)).toBeUndefined();
  });
});

describe("serveCommand (#577) — Vite has no `start`, its build is served by `vite preview`", () => {
  it("uses `npm run preview -- --port` for a Vite target", () => {
    expect(serveCommand("vite", 3000)).toEqual({
      args: ["run", "preview", "--", "--port", "3000"],
      label: "npm run preview -- --port 3000",
    });
  });

  it("uses `npm run start -- -p` for Next and for unknown/other targets", () => {
    expect(serveCommand("next", 4000).args).toEqual(["run", "start", "--", "-p", "4000"]);
    expect(serveCommand("other", 4000).args).toEqual(["run", "start", "--", "-p", "4000"]);
  });
});

function validMeta() {
  return {
    client: "t", subtitle: "t", date: "t", commit: "t", auditor: "t", confidential: true,
    overallHealth: 5, tenantIsolation: "t", authModel: "t", headline: "t", scope: "t",
    methodology: "t", outOfScope: "t",
  };
}

// GitLab #3844: the audited app writes these addresses and messages, so a signed link's token was printed whole. Every
// value below is made up. Asserted on the delivered findings file, HTML and SARIF, not only on the finding object.
describe("signed links and error messages of the audited app (GitLab #3844)", () => {
  const TOKEN = "Zq7Lm2Vx9Rk4Tn8Bw3Yc6Jd1Hf5Gs0Pa";
  const meta: ReportMeta = {
    client: "C", subtitle: "s", date: "2026-12-29", commit: "abc", auditor: "a", confidential: true,
    overallHealth: 7, tenantIsolation: "HOLDS", authModel: "oauth", headline: "h", scope: "sc",
    methodology: "m", outOfScope: "none",
  };

  function delivered(findings: ReturnType<typeof parseLighthouseFindings>): { name: string; text: string }[] {
    const document = assembleEngagementDocument([{ module: "M7", status: "ran", detail: "lighthouse" }], { connected: true, dynamic: false, llm: false }, findings, meta);
    return [
      { name: "findings file", text: JSON.stringify(document) },
      { name: "HTML", text: buildHtml(document) },
      { name: "SARIF", text: JSON.stringify(toSarif(document.findings, { coverage: document.coverage ?? [] })) },
    ];
  }

  function opportunity(...urls: string[]): LighthouseResult {
    return { audits: { "modern-image-formats": { details: { items: urls.map((url) => ({ url, wastedBytes: 2048 })), overallSavingsBytes: 4096 } } } };
  }

  it("a signed resource link keeps its path and loses its query in the findings file, HTML and SARIF", () => {
    const findings = parseLighthouseFindings([{ route: "/", result: opportunity(
      `https://cdn.example.test/hero.png?Expires=1&Signature=${TOKEN}&Key-Pair-Id=APKAEXAMPLE`,
      `wss://live.example.test/socket?k=${TOKEN}`,
      `https://cdn.example.test/logo.png#${TOKEN}`,
      `https://u:${TOKEN}@cdn.example.test/a.png`,
    ) }]);
    expect(findings[0]!.evidence).toContain("https://cdn.example.test/hero.png?[REDACTED] (2 KiB)");
    expect(findings[0]!.fix).toContain("wss://live.example.test/socket?[REDACTED] (2 KiB)");
    expect(findings[0]!.fix).toContain("https://cdn.example.test/logo.png?[REDACTED] (2 KiB)");
    for (const { name, text } of delivered(findings)) {
      expect(text, name).toContain("https://cdn.example.test/hero.png");
      expect(text, name).not.toContain(TOKEN);
    }
  });

  it("an address with no query or credential is printed unchanged", () => {
    const url = "https://cdn.example.test/_next/static/chunks/4bd1b696-409494caf8c83275.js";
    expect(parseLighthouseFindings([{ route: "/", result: opportunity(url) }])[0]!.evidence).toContain(`${url} (2 KiB)`);
  });

  it("an errored audit's message and a run warning are redacted in the findings file, HTML and SARIF", () => {
    const findings = parseLighthouseFindings([{ route: "/dashboard", result: {
      categories: { performance: { score: 0.4 } },
      audits: { "largest-contentful-paint": { scoreDisplayMode: "error", errorMessage: `Could not load https://cdn.example.test/hero.png?sig=ab(cd)${TOKEN} (password=${TOKEN})` } },
      runWarnings: [`The test URL was redirected to https://id.example.test/login?code=${TOKEN}. Try testing the second URL directly.`],
    } }]);
    expect(findings.map((f) => f.taxonomy)).toEqual(["M7 — LCP not measured (Lighthouse audit error)", "M7 — Lighthouse performance score below Good"]);
    for (const { name, text } of delivered(findings)) {
      expect(text, name).toContain("Could not load https://cdn.example.test/hero.png");
      expect(text, name).toContain("redirected to https://id.example.test/login");
      expect(text, name).not.toContain(TOKEN);
    }
  });

  it("a runtime error's message is redacted in the reason and in the unavailable disclosure", () => {
    const message = `Protocol error: Authorization: Bearer ${TOKEN} at https://app.example.test/x?sig=ab(cd)${TOKEN}`;
    const reason = lighthouseRunErrorReason({ runtimeError: { code: "NO_FCP", message } })!;
    expect(reason).toContain("NO_FCP — Protocol error: Authorization: Bearer [REDACTED]");
    expect(reason).not.toContain(TOKEN);
    expect(lighthouseUnavailableFinding(`Lighthouse could not measure /: ${message}`).evidence).not.toContain(TOKEN);
  });

  // Review 469-R1-1: Lighthouse fills `url` with a code preview for an inline style or script.
  it("keeps an inline style or script preview readable and hides a credential inside one", () => {
    const previews = [
      "#__next{min-height:100vh;display:flex} …",
      "body{margin:0;color:#111;background:#fff} …",
      "a:hover{color:#fff} …",
      "inline: const a = b ? c : d; f(…",
    ];
    const [finding] = parseLighthouseFindings([{ route: "/", result: opportunity(...previews) }]);
    for (const preview of previews) expect(finding!.evidence).toContain(`${preview} (2 KiB)`);
    const [leaky] = parseLighthouseFindings([{ route: "/", result: opportunity(
      `inline: const password = "${TOKEN}";`,
      `body{background:url(/a.png?k=${TOKEN})} …`,
    ) }]);
    expect(leaky!.evidence).not.toContain(TOKEN);
    expect(leaky!.evidence).toContain("inline: const password");
    expect(leaky!.evidence).toContain("url(/a.png?[REDACTED] …");
  });

  it("an item whose url is null is named as unnamed", () => {
    const [finding] = parseLighthouseFindings([{ route: "/", result: opportunity(null as unknown as string) }]);
    expect(finding!.evidence).toContain("(unnamed resource) (2 KiB)");
  });

  // Review 469-S1-1: the value scrub that runs later matches exactly, so text outside an address is left as written.
  it("leaves a message's text outside an address byte for byte", () => {
    const message = "Rejected MadeUp?Value)Tail and MadeUp#Other)Tail for the request";
    expect(lighthouseRunErrorReason({ runtimeError: { code: "NO_FCP", message } })).toBe(`NO_FCP — ${message}`);
  });

  // Review 469-S1-2: shapes redactUrlsInText alone stops short on.
  it("cuts the whole query or fragment of a relative, non-http or quoted address in a message", () => {
    for (const address of [
      `/reset?zz=${TOKEN}`,
      `../reset?zz=ab(cd)${TOKEN}`,
      `wss://live.example.test/(a)/s?zz=${TOKEN}`,
      `https://id.example.test/cb#zz=ab'${TOKEN}`,
      `https://id.example.test:8443?zz=ab)${TOKEN}`,
      `https://u:${TOKEN}@id.example.test/cb?zz=1`,
      `https://u:${TOKEN}#tail@id.example.test/cb`,
      `https://u:p@ss@id.example.test/cb?zz=ab)${TOKEN}`,
      `https://u:pa/${TOKEN}?x@id.example.test/cb`,
      `https://${TOKEN}#tail@id.example.test/cb`,
    ]) {
      const reason = lighthouseRunErrorReason({ runtimeError: { code: "NO_FCP", message: `Could not load '${address}'.` } })!;
      expect(reason, address).not.toContain(TOKEN);
      expect(reason, address).toContain("Could not load");
    }
    expect(lighthouseRunErrorReason({ runtimeError: { code: "NO_FCP", message: "Failed (see /a/b?x=1)." } })).toBe("NO_FCP — Failed (see /a/b?[REDACTED]).");
  });

  it("a page with no route is labelled by its final address without the query", () => {
    const [finding] = parseLighthouseFindings([{ route: "", result: { finalDisplayedUrl: `https://app.example.test/reset?t=${TOKEN}`, categories: { performance: { score: 0.4 } } } }]);
    expect(finding!.location).toBe("https://app.example.test/reset?[REDACTED]");
    expect(JSON.stringify(finding)).not.toContain(TOKEN);
  });

  it("withholds an address or message longer than the bound whole, and says so", () => {
    const long = `https://cdn.example.test/${"a".repeat(LIGHTHOUSE_TEXT_MAX)}?sig=${TOKEN}`;
    const [opportunityRow] = parseLighthouseFindings([{ route: "/", result: opportunity(long) }]);
    expect(opportunityRow!.evidence).toContain(`[address not shown: longer than ${LIGHTHOUSE_TEXT_MAX} characters] (2 KiB)`);
    const reason = lighthouseRunErrorReason({ runtimeError: { code: "NO_FCP", message: long } });
    expect(reason).toBe(`NO_FCP — [message not shown: longer than ${LIGHTHOUSE_TEXT_MAX} characters]`);
  });
});

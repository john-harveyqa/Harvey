import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  assertDisclosedDivergence,
  checkKnownDependencyCVEs,
  checkNextVersionCVEs,
  type CuratedDepCve,
  CURATED_CLAIMS,
  curatedAdvisoryIds,

  osvUnavailableFinding,
  parseOsvFindings,
  resolvedTree,
  runOsvScanner,
  type OsvScanResult,
  type ResolvedTree,
} from "./dependencies.js";
import type { Finding } from "../findings.js";
import { notApplicableSection } from "../../report-template/sections.mjs";

// The staleness check (src/cli/osv-staleness.ts, #247) verifies CURATED_CLAIMS against OSV over the
// network, so it can't run in verify. These offline tests guard the list it reads: an advisory
// whose claim silently vanishes would never be re-verified again.
describe("CURATED_CLAIMS (the OSV-verifiable restatement of the curated corpus)", () => {
  it("carries a real advisory id and fix boundary for every claim", () => {
    for (const claim of CURATED_CLAIMS) {
      expect(claim.advisory, claim.note).toMatch(/^GHSA-/);
      expect(claim.fixed, claim.note).toMatch(/^\d+\.\d+\.\d+/);
      expect(claim.pkg, claim.note).not.toBe("");
    }
  });

  // The #212 regression: the corpus asserted an RSC-RCE fix on the 14.2 line. No released 14.x is
  // affected (GHSA-9qr9-h5gf-34mp opens at 14.3.0-canary.77), so no 14.x fix may be claimed.
  it("claims no RSC-RCE fix on any next 14.x line", () => {
    const rsc = CURATED_CLAIMS.filter((c) => c.advisory === "GHSA-9qr9-h5gf-34mp");
    expect(rsc.length).toBeGreaterThan(0);
    expect(rsc.filter((c) => c.fixed.startsWith("14."))).toEqual([]);
  });

  // #271: a multi-range entry asserts a fix per line. Restating only one would leave the other
  // boundary hardcoded but never re-verified against OSV — the gap that let #212 ship.
  it("restates every range of a multi-range advisory, so no boundary goes unverified", () => {
    const fixesFor = (advisory: string, pkg: string) => CURATED_CLAIMS.filter((c) => c.advisory === advisory && c.pkg === pkg).map((c) => c.fixed);
    expect(fixesFor("GHSA-xvch-5gv4-984h", "minimist")).toEqual(expect.arrayContaining(["0.2.4", "1.2.6"]));
    expect(fixesFor("GHSA-5jpx-9hw9-2fx4", "next-auth")).toEqual(expect.arrayContaining(["4.24.12", "5.0.0-beta.30"]));
    expect(fixesFor("GHSA-3787-6prv-h9w3", "undici")).toEqual(expect.arrayContaining(["5.28.3", "6.6.1"]));
    // #292: axios's older 0.x line and ws's older 6.x/5.x lines each get their own claim.
    expect(fixesFor("GHSA-jr5f-v2jv-69x6", "axios")).toEqual(expect.arrayContaining(["0.30.0", "1.8.2"]));
    expect(fixesFor("GHSA-6fc8-4gx4-v693", "ws")).toEqual(expect.arrayContaining(["5.2.3", "6.2.2", "7.4.6"]));
  });

  it("restates every curated Next.js fix boundary, so none goes unverified", () => {
    const nextFixes = CURATED_CLAIMS.filter((c) => c.pkg === "next").map((c) => c.fixed);
    // The middleware-bypass table's four lines plus the seven RSC minors.
    expect(nextFixes).toEqual(expect.arrayContaining(["12.3.5", "13.5.9", "14.2.25", "15.2.3", "15.0.5", "16.0.7"]));
  });

  // GitLab #1506: a claim restates EVERY bound the scanner branches on, so osv-staleness can compare
  // each one. Each expectation is the primary record's own bound (api.osv.dev, MEASURED 2026-10-22).
  it.each([
    ["GHSA-2464-fhr4-w9xw", "next", "15.5.28", { introduced: "10.0.0", lastAffected: "15.5.27" }],
    // The reviewed record opens the 16.x range INCLUSIVELY; the repository advisory's "> 16.0.0" was corrected.
    ["GHSA-2464-fhr4-w9xw", "next", "16.4.1", { introduced: "16.0.0", lastAffected: "16.4.0" }],
    ["GHSA-9qr9-h5gf-34mp", "next", "15.0.5", { introduced: "14.3.0-canary.77" }],
    ["GHSA-f82v-jwr5-mffw", "next", "12.3.5", { introduced: "12.0.0" }],
    ["GHSA-cxjh-pqwp-8mfp", "follow-redirects", "1.15.6", { introduced: "0", lastAffected: "1.15.5" }],
    ["GHSA-6fc8-4gx4-v693", "ws", "5.2.3", { introduced: "5.0.0" }],
  ])("restates %s (%s, fixed %s) with its full range", (advisory, pkg, fixed, bounds) => {
    const claim = CURATED_CLAIMS.find((c) => c.advisory === advisory && c.pkg === pkg && c.fixed === fixed);
    expect(claim, `${advisory}@${fixed}`).toBeDefined();
    expect({ introduced: claim!.introduced, introducedExclusive: claim!.introducedExclusive, lastAffected: claim!.lastAffected })
      .toEqual({ introducedExclusive: undefined, lastAffected: undefined, ...bounds });
  });

  // GitLab #1503: every claim carries the reason its entry is kept, so osv-staleness can re-test it.
  it("records a kept reason for every claim, and the severity it diverges from for a divergence", () => {
    for (const claim of CURATED_CLAIMS) {
      expect(["osv-missing", "severity-divergence", "free-tier"], claim.note).toContain(claim.kept);
      if (claim.kept === "severity-divergence") expect(claim.osvSeverity, claim.note).toBeDefined();
      if (claim.kept === "osv-missing") expect(claim.repoAdvisory, claim.note).toMatch(/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/security\/advisories\/GHSA-/);
    }
  });
});

// GitLab #1503: the curated finding an OSV row folds into is matched on every id the advisory is
// known by. OSV's GHSA-2464-fhr4-w9xw record carries no CVE-2026-96889 alias (MEASURED 2026-10-22),
// so matching the finding id alone let the OSV row duplicate DEP-CVE-2026-96889.
describe("curatedAdvisoryIds", () => {
  it("maps a curated finding to its CVE and the GHSA record OSV keys it under", () => {
    expect([...curatedAdvisoryIds("DEP-CVE-2026-96889")].sort()).toEqual(["CVE-2026-96889", "GHSA-2464-fhr4-w9xw"]);
    expect([...curatedAdvisoryIds("DEP-CVE-2021-44906")].sort()).toEqual(["CVE-2021-44906", "GHSA-xvch-5gv4-984h"]);
    // A repository-advisory source resolves to its GHSA too (the 2026-10-15 undici entries).
    expect([...curatedAdvisoryIds("DEP-CVE-2026-109383")].sort()).toEqual(["CVE-2026-109383", "GHSA-2m5v-pch6-74hx"]);
  });

  it("folds a GHSA-only OSV occurrence into the curated row it duplicates", () => {
    const report: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "next", version: "14.2.35", ecosystem: "npm" }, vulnerabilities: [{ id: "GHSA-2464-fhr4-w9xw", summary: "image optimizer RCE", database_specific: { severity: "CRITICAL" } }] }] }] };
    const curated = checkNextVersionCVEs("14.2.35").find((f) => f.id === "DEP-CVE-2026-96889")!;
    const recorded: string[] = [];
    const delivered = parseOsvFindings(report, { entries: [{ source: "package-lock.json", sourceSha256: "0".repeat(64), name: "next", version: "14.2.35", finding: curated }], record: (id) => recorded.push(id) });
    expect(delivered).toEqual([]);
    expect(recorded).toEqual(["DEP-CVE-2026-96889"]);
  });
});

describe("checkNextVersionCVEs", () => {
  it("flags CVE-2025-29927 for an unpatched 15.x below the fixed version", () => {
    const findings = checkNextVersionCVEs("15.1.0");
    const ids = findings.map((f) => f.id);
    expect(ids).toContain("DEP-CVE-2025-29927");
    expect(findings.find((f) => f.id === "DEP-CVE-2025-29927")?.precisionTier).toBe("high");
  });

  it("does not flag CVE-2025-29927 once patched (15.2.3)", () => {
    const findings = checkNextVersionCVEs("15.2.3");
    expect(findings.map((f) => f.id)).not.toContain("DEP-CVE-2025-29927");
  });

  it("flags the RSC RCE for an unpatched minor line (15.2.0 < 15.2.6)", () => {
    const findings = checkNextVersionCVEs("15.2.0");
    expect(findings.map((f) => f.id)).toContain("DEP-CVE-2025-55182");
  });

  it("does not flag the RSC RCE for a minor line outside the advisory's ranges (e.g. 13.x)", () => {
    const findings = checkNextVersionCVEs("13.5.9");
    expect(findings.map((f) => f.id)).not.toContain("DEP-CVE-2025-55182");
  });

  // #212: the RSC ranges (GHSA-9qr9-h5gf-34mp) open at 14.3.0-canary.77, so no RELEASED 14.x is
  // affected. An earlier table wrongly listed a "14.2" line, making every next@14.2.x a Critical
  // false positive — the exact credibility-fatal shape this corpus is provenance-checked against.
  it("does not flag the RSC RCE on the stable 14.2 line (unaffected per the advisory)", () => {
    expect(checkNextVersionCVEs("14.2.5").map((f) => f.id)).not.toContain("DEP-CVE-2025-55182");
  });

  it("clears the RSC RCE at each line's OSV-stated fixed version", () => {
    for (const v of ["15.0.5", "15.1.9", "15.2.6", "15.3.6", "15.4.8", "15.5.7", "16.0.7"]) {
      expect(checkNextVersionCVEs(v).map((f) => f.id), v).not.toContain("DEP-CVE-2025-55182");
    }
  });

  it("flags the WebSocket SSRF for both vulnerable ranges", () => {
    expect(checkNextVersionCVEs("14.0.0").map((f) => f.id)).toContain("DEP-CVE-2026-44578");
    expect(checkNextVersionCVEs("16.1.0").map((f) => f.id)).toContain("DEP-CVE-2026-44578");
    expect(checkNextVersionCVEs("16.2.5").map((f) => f.id)).not.toContain("DEP-CVE-2026-44578");
  });

  it("flags EOL major lines as review-tier, not high", () => {
    const findings = checkNextVersionCVEs("13.5.9");
    const eol = findings.find((f) => f.id === "DEP-NEXT-EOL");
    expect(eol?.precisionTier).toBe("review");
  });

  it("flags nothing extra for a current, fully-patched version", () => {
    // 15.5.16 was this row until #1499: the 2026-10-14 release put it inside two new ranges.
    expect(checkNextVersionCVEs("15.5.28")).toEqual([]);
  });

  it("a major at/above its other curated fixes (12.3.5) draws EOL plus only the image-optimizer RCE", () => {
    // The P-NEXT-EOL fixture version: 12.3.5 isn't below any middleware/RSC/WS-SSRF fix for major
    // 12, but CVE-2026-96889's range opens at 10.0.0 (#1499) — an EOL line gets no 15.5.28 backport.
    const ids = checkNextVersionCVEs("12.3.5").map((f) => f.id);
    expect(ids).toEqual(["DEP-CVE-2026-96889", "DEP-NEXT-EOL"]);
  });

  it("encodes the manifest path into the finding location", () => {
    const finding = checkNextVersionCVEs("12.3.5", "fixtures/legacy-app/package.json")[0];
    expect(finding?.location).toBe("fixtures/legacy-app/package.json (next)");
  });

  it("flags CVE-2026-27978 (null-origin CSRF) for the 16.0.1–16.1.6 range, at high", () => {
    for (const v of ["16.0.1", "16.0.5", "16.1.6"]) {
      const f = checkNextVersionCVEs(v).find((x) => x.id === "DEP-CVE-2026-27978");
      expect(f, v).toBeDefined();
      expect(f?.precisionTier).toBe("high");
      // Medium, not High: the advisory rates it MODERATE (CVSS v4, user-interaction required).
      expect(f?.severity, v).toBe("Medium");
    }
  });

  it("does not flag null-origin once patched (16.1.7) or above the WS-SSRF fix (16.2.5)", () => {
    expect(checkNextVersionCVEs("16.1.7").map((f) => f.id)).not.toContain("DEP-CVE-2026-27978");
    expect(checkNextVersionCVEs("16.2.5").map((f) => f.id)).not.toContain("DEP-CVE-2026-27978");
  });

  it("16.4.1 is the fully-clean patched next-16 (no null-origin, RSC, WS-SSRF, or October-2026 row)", () => {
    expect(checkNextVersionCVEs("16.4.1")).toEqual([]);
    // 16.2.5 held this title until #1499; it now draws exactly the three October-2026 rows.
    expect(checkNextVersionCVEs("16.2.5").map((f) => f.id)).toEqual(["DEP-CVE-2026-96889", "DEP-GHSA-673q-mjm6-r5xr", "DEP-GHSA-p3m5-59mp-jv5r"]);
  });
});

// GitLab #1499 — the 2026-10-14 Next.js security release. Boundaries are the repository advisories'
// own ranges (see NEXT_OCTOBER_2026_ADVISORIES). Each case names the id it expects, so deleting a
// table entry or narrowing one of its ranges fails the matching row here.
describe("checkNextVersionCVEs — 2026-10-14 advisories (#1499)", () => {
  const ADVISORIES = [
    { id: "DEP-CVE-2026-96889", severity: "Critical", inRange: ["10.0.0", "14.2.35", "15.5.27", "16.0.0", "16.0.1", "16.4.0"], outOfRange: ["9.5.5", "15.5.28", "15.9.9", "16.4.1", "16.4.2"] },
    { id: "DEP-GHSA-673q-mjm6-r5xr", severity: "Critical", inRange: ["16.0.0", "16.3.8", "16.4.0"], outOfRange: ["15.5.27", "16.4.1", "16.4.2"] },
    { id: "DEP-GHSA-p3m5-59mp-jv5r", severity: "High", inRange: ["13.0.0", "15.5.27", "16.0.0", "16.4.0"], outOfRange: ["12.3.7", "15.5.28", "16.4.1"] },
  ] as const;
  const tree = (version: string): ResolvedTree => ({ versions: new Map([["next", version]]), source: "pnpm-lock.yaml" });

  for (const advisory of ADVISORIES) {
    it(`${advisory.id}: an exact DECLARED pin in range is a high-tier finding citing the OSV record`, () => {
      for (const version of advisory.inRange) {
        const finding = checkNextVersionCVEs(version).find((f) => f.id === advisory.id);
        expect(finding, version).toBeDefined();
        expect(finding?.severity, version).toBe(advisory.severity);
        expect(finding?.precisionTier, version).toBe("high");
        expect(finding?.evidence, version).toContain(`Installed next@${version} falls in the`);
        expect(finding?.evidence, version).toMatch(/per https:\/\/osv\.dev\/vulnerability\/GHSA-/);
      }
    });

    it(`${advisory.id}: a LOCKFILE-resolved version in range is flagged even under a patched-looking declared range`, () => {
      for (const version of advisory.inRange) {
        const finding = checkNextVersionCVEs("^16.4.1", "package.json", tree(version)).find((f) => f.id === advisory.id);
        expect(finding, version).toBeDefined();
        expect(finding?.evidence, version).toContain(`Installed next@${version} (resolved from pnpm-lock.yaml)`);
        expect(finding?.precisionTier, version).toBe("high");
      }
    });

    it(`${advisory.id}: fixed and out-of-range versions draw nothing, declared or resolved`, () => {
      for (const version of advisory.outOfRange) {
        expect(checkNextVersionCVEs(version).map((f) => f.id), version).not.toContain(advisory.id);
        expect(checkNextVersionCVEs("^13.0.0", "package.json", tree(version)).map((f) => f.id), version).not.toContain(advisory.id);
      }
    });
  }

  // GitLab #1506: the repository advisory opened the 16.x range at `> 16.0.0`, and Harvey flagged
  // 16.0.0 separately at review tier on its own sharp derivation. The reviewed record OSV ingested on
  // 2026-10-22 opens it at `>= 16.0.0`, so 16.0.0 is now inside the vendor-stated range, at high, and
  // the evidence cites the inclusive bound.
  it("DEP-CVE-2026-96889: next@16.0.0 is inside the reviewed record's inclusive 16.x range, at high", () => {
    for (const findings of [checkNextVersionCVEs("16.0.0"), checkNextVersionCVEs("^16.4.1", "package.json", tree("16.0.0"))]) {
      const finding = findings.find((f) => f.id === "DEP-CVE-2026-96889");
      expect(finding?.precisionTier).toBe("high");
      expect(finding?.evidence).toContain(">= 16.0.0 <= 16.4.0, fixed in 16.4.1");
      expect(finding?.fix).toMatch(/^Upgrade next to >= 16\.4\.1 /);
    }
  });

  it("a declared RANGE whose floor is in range is a review-tier conditional, never 'installed'", () => {
    const findings = checkNextVersionCVEs("^16.3.0");
    for (const id of ["DEP-CVE-2026-96889", "DEP-GHSA-673q-mjm6-r5xr", "DEP-GHSA-p3m5-59mp-jv5r"]) {
      const finding = findings.find((f) => f.id === id);
      expect(finding, id).toBeDefined();
      expect(finding?.precisionTier, id).toBe("review");
      expect(finding?.evidence, id).toContain("declares next@^16.3.0, whose range floor 16.3.0");
      expect(finding?.evidence, id).not.toContain("Installed");
    }
    // A declared range whose floor is the fix stays silent: the provenance never invents a hit.
    expect(checkNextVersionCVEs("^16.4.1")).toEqual([]);
    expect(checkNextVersionCVEs("~15.5.28")).toEqual([]);
  });

  // The dependency review queue reads every ">= x.y.z" in `fix` as a fixed boundary of `next`
  // (dep-review-queue.ts). The sharp workaround version once leaked in as "15.5.28 / 0.35.5".
  it("names only next's own fixed boundaries in a >= clause of the fix text", () => {
    for (const version of ["14.2.35", "16.3.0"]) {
      for (const finding of checkNextVersionCVEs(version).filter((f) => /96889|673q|p3m5/.test(f.id))) {
        const boundaries = [...finding.fix.matchAll(/>=\s*v?(\d+\.\d+\.\d+)/g)].map((m) => m[1]);
        // A 14.x/15.x client crosses a major when it upgrades, so it is told the 16.x fix as well.
        expect(boundaries, `${finding.id}@${version}`).toEqual(version.startsWith("16.") ? ["16.4.1"] : ["15.5.28", "16.4.1"]);
      }
    }
  });

  it("restates every October fix boundary as a staleness claim pinned to its repository advisory", () => {
    const october = CURATED_CLAIMS.filter((claim) => claim.pkg === "next" && claim.repoAdvisory);
    expect(october.map((claim) => `${claim.advisory}@${claim.fixed}`).sort()).toEqual([
      "GHSA-2464-fhr4-w9xw@15.5.28", "GHSA-2464-fhr4-w9xw@16.4.1", "GHSA-673q-mjm6-r5xr@16.4.1", "GHSA-p3m5-59mp-jv5r@15.5.28", "GHSA-p3m5-59mp-jv5r@16.4.1",
    ]);
    for (const claim of october) expect(claim.repoAdvisory).toBe(`https://github.com/vercel/next.js/security/advisories/${claim.advisory}`);
  });
});

// GitLab #1503 review: ">= <matched fix>" admits every higher version, and a higher version can sit
// inside a later affected range of the same advisory. A client on 15.x following ">= 15.5.16" could
// land on next@16.0.0..16.2.4 and stay vulnerable to GHSA-c4j6-fc7j-m34r.
describe("remediation covers every later affected range (#1503 review)", () => {
  const tree = (version: string): ResolvedTree => ({ versions: new Map([["next", version]]), source: "package-lock.json" });
  const fixAt = (id: string, version: string): string | undefined => checkNextVersionCVEs(`^${version}`, "package.json", tree(version)).find((f) => f.id === id)?.fix;

  it("names the 15.x and the 16.x fix for the advisories whose ranges span majors, on a 15.x lockfile version", () => {
    expect(fixAt("DEP-CVE-2026-44578", "15.4.0")).toBe("Upgrade next to >= 15.5.16 (15.x line) or >= 16.2.5 (16.x line).");
    expect(fixAt("DEP-CVE-2026-96889", "15.4.0")).toBe(
      "Upgrade next to >= 15.5.28 (15.x line) or >= 16.4.1 (16.x line) (the advisory's stated workaround is making sure the sharp package Next.js resolves is version 0.35.5 or later; upgrading next makes package managers provide it).",
    );
    expect(fixAt("DEP-GHSA-p3m5-59mp-jv5r", "15.4.0")).toBe("Upgrade next to >= 15.5.28 (15.x line) or >= 16.4.1 (16.x line).");
  });

  it("names only the matched line's fix once nothing later can be landed on", () => {
    expect(fixAt("DEP-CVE-2026-44578", "16.1.0")).toBe("Upgrade next to >= 16.2.5.");
    expect(fixAt("DEP-GHSA-p3m5-59mp-jv5r", "16.1.0")).toBe("Upgrade next to >= 16.4.1.");
  });

  const fixes = (claim: (typeof CURATED_CLAIMS)[number]): string[] => CURATED_CLAIMS.filter((c) => c.advisory === claim.advisory && c.pkg === claim.pkg).map((c) => c.fixed);
  const order = (a: string, b: string): number => { const [x, y] = [a, b].map((v) => v.split(/[.-]/).slice(0, 3).map(Number)); return x![0]! - y![0]! || x![1]! - y![1]! || x![2]! - y![2]!; };
  const findingFor = (claim: (typeof CURATED_CLAIMS)[number]): Finding => {
    const version = claim.introduced === "0" ? "0.0.1" : claim.introduced;
    const id = `DEP-${claim.note.split(" ")[0]}`;
    const found = (claim.pkg === "next" ? checkNextVersionCVEs(version) : checkKnownDependencyCVEs({ [claim.pkg]: version })).find((f) => f.id === id);
    expect(found, `${claim.note} at ${version}`).toBeDefined();
    return found!;
  };

  it("holds for every curated advisory with more than one range, not only Next's", () => {
    const multi = CURATED_CLAIMS.filter((claim) => fixes(claim).length > 1);
    expect(multi.length).toBeGreaterThan(10);
    for (const claim of multi) {
      const boundaries = [...findingFor(claim).fix.matchAll(/>=\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)/g)].map((m) => m[1]!);
      for (const later of fixes(claim).filter((f) => order(f, claim.fixed) >= 0)) expect(boundaries, `${claim.note} must name ${later}`).toContain(later);
    }
  });

  // The cited record is the one the bound was verified against: OSV once it carries the advisory,
  // the vendor page only while OSV 404s.
  it("cites the OSV record as the source of a bound OSV carries, and the vendor page only while OSV 404s", () => {
    for (const claim of CURATED_CLAIMS) {
      const cited = claim.kept === "osv-missing" ? claim.repoAdvisory : `https://osv.dev/vulnerability/${claim.advisory}`;
      expect(findingFor(claim).evidence, claim.note).toContain(`per ${cited}.`);
    }
  });

  it("DEP-CVE-2026-96889 cites the reviewed record for its inclusive 16.0.0 bound and discloses the vendor's divergent '> 16.0.0'", () => {
    const evidence = checkNextVersionCVEs("16.0.0").find((f) => f.id === "DEP-CVE-2026-96889")!.evidence;
    expect(evidence).toContain("per https://osv.dev/vulnerability/GHSA-2464-fhr4-w9xw.");
    expect(evidence).not.toContain("per https://github.com/vercel/next.js");
    expect(evidence).toContain('states the 16.x range as "> 16.0.0"');
    expect(evidence).toContain('">= 16.0.0, <= 16.4.0"');
    // The sibling advisories' vendor pages agree with OSV, so they carry no divergence disclosure.
    const others = checkNextVersionCVEs("16.0.0").filter((f) => /673q|p3m5/.test(f.id));
    expect(others).toHaveLength(2);
    for (const finding of others) expect(finding.evidence, finding.id).not.toContain("vendor's own repository advisory");
  });
});

// #1471 — the number a CVE row asserts, and where it came from. Until this landed the caller
// stripped the caret at the call site and the finding said "Installed next@14.2.5" about a manifest
// range floor: a measurement word for something nothing had installed, at Critical/Confirmed.
describe("checkNextVersionCVEs version provenance (#1471)", () => {
  const tree = (version: string): ResolvedTree => ({ versions: new Map([["next", version]]), source: "package-lock.json" });
  const row = (fs: Finding[], id: string): Finding | undefined => fs.find((f) => f.id === id);

  it("uses the LOCKFILE-resolved version, not the declared range floor, and cites the lockfile", () => {
    // The live shape on this repo's own calibration target: ^14.2.5 declared, 14.2.35 resolved.
    const findings = checkNextVersionCVEs("^14.2.5", "package.json", tree("14.2.35"));
    expect(findings.map((f) => f.id)).not.toContain("DEP-CVE-2025-29927");
    const ws = row(findings, "DEP-CVE-2026-44578");
    expect(ws?.evidence).toContain("Installed next@14.2.35 (resolved from package-lock.json)");
    expect(ws?.precisionTier).toBe("high");
  });

  it("still flags when the RESOLVED version is the vulnerable one, even under a wide declared range", () => {
    const findings = checkNextVersionCVEs("^14.0.0", "package.json", tree("14.2.5"));
    const mw = row(findings, "DEP-CVE-2025-29927");
    expect(mw?.precisionTier).toBe("high");
    expect(mw?.confidence).toBe("Confirmed");
    expect(mw?.evidence).toContain("Installed next@14.2.5 (resolved from package-lock.json)");
  });

  it("a declared RANGE with no lockfile is raised as a review-tier conditional, never as installed", () => {
    const findings = checkNextVersionCVEs("^14.2.0");
    const mw = row(findings, "DEP-CVE-2025-29927");
    expect(mw).toBeDefined();
    // The whole point: the claim must not contain the word "Installed", must name the declared
    // range, and must not reach the free count.
    expect(mw?.evidence).not.toContain("Installed");
    expect(mw?.evidence).toContain("declares next@^14.2.0, whose range floor 14.2.0");
    expect(mw?.evidence).toContain("an install can land on either side of the fix");
    expect(mw?.title).toContain("next@^14.2.0 (declared range, unresolved) may be vulnerable");
    expect(mw?.precisionTier).toBe("review");
    expect(mw?.confidence).toBe("Review");
    expect(mw?.severity).toBe("Critical"); // the weakness's impact is unchanged by the provenance
    expect(mw?.fix).toContain("Commit a lockfile");
  });

  it("an EXACT pin with no lockfile keeps the high-tier claim — whatever installs is that version", () => {
    const mw = row(checkNextVersionCVEs("14.2.5"), "DEP-CVE-2025-29927");
    expect(mw?.precisionTier).toBe("high");
    expect(mw?.evidence).toContain("Installed next@14.2.5 falls in the CVE-2025-29927 affected range >= 14.0.0 < 14.2.25");
    expect(mw?.evidence).not.toContain("either side of the fix");
  });

  it("a specifier with no derivable floor draws nothing rather than a 0.0.0 claim", () => {
    for (const spec of ["latest", "*", ">=14 <15", "git+https://github.com/vercel/next.js.git", "workspace:*"]) {
      expect(checkNextVersionCVEs(spec), spec).toEqual([]);
    }
  });

  it("carries the same provenance split into the curated non-Next table", () => {
    // Declared ^1.7.2 (vulnerable floor) against a lockfile resolving the patched 1.8.2: the row
    // the caller's old declared-range-wins ordering drew for a version nothing installs.
    const resolvedPatched: ResolvedTree = { versions: new Map([["axios", "1.8.2"]]), source: "pnpm-lock.yaml" };
    expect(checkKnownDependencyCVEs({ axios: "^1.7.2" }, "package.json", resolvedPatched)).toEqual([]);
    const conditional = checkKnownDependencyCVEs({ axios: "^1.7.2" })[0];
    expect(conditional?.precisionTier).toBe("review");
    expect(conditional?.evidence).toContain("declares axios@^1.7.2, whose range floor 1.7.2");
    const pinned = checkKnownDependencyCVEs({ axios: "1.7.2" })[0];
    expect(pinned?.precisionTier).toBe("high");
    expect(pinned?.evidence).toContain("Installed axios@1.7.2 falls in the CVE-2025-27152 affected range");
  });
});

// resolvedTree is the seam that decides which of the three provenances above a real scan gets, so
// it is exercised against the committed lockfiles rather than a hand-built map.
describe("resolvedTree (#1471)", () => {
  it("reads the resolved version out of the target's committed lockfile", () => {
    const tree = resolvedTree("targets/calibration");
    expect(tree?.source).toBe("package-lock.json");
    expect(tree?.versions.get("next")).toBe("14.2.35");
  });

  it("returns undefined for a root with no lockfile, so declared ranges are never read as resolved", () => {
    // collectDependencies falls back to the MANIFEST for such a root, and its "versions" are the
    // declared ranges — treating those as resolved is the defect this whole seam exists to prevent.
    expect(resolvedTree("targets/calibration/fixtures/b25-next-declared-range")).toBeUndefined();
    expect(resolvedTree("targets/calibration/fixtures/legacy-app")).toBeUndefined();
  });
});

// The prerelease comparator (#271) is only reachable through the curated ranges, but it decides
// whether a beta pin is flagged at all — so the semver §11 rules it rests on get asserted directly
// via the one curated entry that bounds a prerelease line (next-auth's 5.0.0-beta range).
describe("prerelease version ordering", () => {
  const vulnerable = (v: string) => checkKnownDependencyCVEs({ "next-auth": v }).some((f) => f.id === "DEP-GHSA-5jpx-9hw9-2fx4");

  it("orders numeric prerelease identifiers numerically, not as strings", () => {
    // The string compare that "beta.9" > "beta.30" would produce puts beta.9 outside the range.
    expect(vulnerable("5.0.0-beta.9"), "5.0.0-beta.9 < 5.0.0-beta.30").toBe(true);
    expect(vulnerable("5.0.0-beta.100"), "5.0.0-beta.100 > 5.0.0-beta.30").toBe(false);
  });

  it("ranks a release above its own prereleases, keeping a stable 5.0.0 out of the beta range", () => {
    expect(vulnerable("5.0.0")).toBe(false);
  });
});

describe("checkKnownDependencyCVEs", () => {
  it("flags minimist below the fix as a critical, free-count (high) finding", () => {
    const findings = checkKnownDependencyCVEs({ minimist: "1.2.5" });
    expect(findings).toHaveLength(1);
    expect(findings[0]?.id).toBe("DEP-CVE-2021-44906");
    expect(findings[0]?.severity).toBe("Critical");
    expect(findings[0]?.precisionTier).toBe("high");
  });

  it("does not flag minimist once patched (1.2.6)", () => {
    expect(checkKnownDependencyCVEs({ minimist: "1.2.6" })).toEqual([]);
  });

  // #271: GHSA-xvch-5gv4-984h has two disjoint ranges — 0.x below 0.2.4 and 1.x below 1.2.6. The
  // old unbounded "< 1.2.6" got BOTH edges wrong: it missed 0.x entirely (under-flag) and, once
  // widened naively, would call the patched 0.2.4 vulnerable (the #212 fabrication shape).
  it.each([
    ["0.0.8", true],
    ["0.2.3", true],
    ["0.2.4", false], // the 0.x line's own fix — vulnerable only BELOW it
    ["1.0.0", true],
  ])("matches OSV's two minimist ranges: 0.x %s vulnerable=%s", (version, vulnerable) => {
    const ids = checkKnownDependencyCVEs({ minimist: version }).map((f) => f.id);
    expect(ids.includes("DEP-CVE-2021-44906"), `minimist@${version}`).toBe(vulnerable);
  });

  // GitLab #1503: react-dom CVE-2018-6341 left the curated table — its span was knowingly
  // approximate and never free-tier, and OSV's GHSA-mvjj-gqq2-p4hw models every backported fix. The
  // declared-range OSV query (manifest-osv.test.ts) and osv-scanner deliver it instead.
  it("no longer curates react-dom; OSV is the record for CVE-2018-6341", () => {
    expect(checkKnownDependencyCVEs({ "react-dom": "16.4.0" })).toEqual([]);
    expect(CURATED_CLAIMS.some((claim) => claim.pkg === "react-dom")).toBe(false);
  });

  it("strips a caret/tilde range prefix before matching", () => {
    expect(checkKnownDependencyCVEs({ minimist: "~1.2.5" })).toHaveLength(1);
  });

  it("encodes the manifest path and package name into the location", () => {
    const finding = checkKnownDependencyCVEs({ minimist: "1.2.5" }, "fixtures/legacy-app/package.json")[0];
    expect(finding?.location).toBe("fixtures/legacy-app/package.json (minimist)");
  });

  // Batch B10 (#71) — each crisp <fixed boundary fires high on the vulnerable pin and clears on the patch.
  it.each([
    ["jsonwebtoken", "8.5.1", "9.0.2", "DEP-CVE-2022-23540"],
    ["next-auth", "4.19.0", "4.24.12", "DEP-CVE-2023-27490"],
    ["next-auth", "4.24.5", "4.24.12", "DEP-GHSA-5jpx-9hw9-2fx4"],
    ["follow-redirects", "1.15.4", "1.15.6", "DEP-CVE-2024-28849"],
    ["axios", "1.7.2", "1.8.2", "DEP-CVE-2025-27152"],
    ["cookie", "0.5.0", "0.7.0", "DEP-CVE-2024-47764"],
    ["ws", "7.4.5", "7.4.6", "DEP-CVE-2021-32640"],
    ["sharp", "0.31.3", "0.32.6", "DEP-CVE-2023-4863"],
  ])("flags vulnerable %s@%s at high and clears the patched @%s", (name, vuln, patched, id) => {
    const hit = checkKnownDependencyCVEs({ [name]: vuln }).find((f) => f.id === id);
    expect(hit, `${name}@${vuln}`).toBeDefined();
    expect(hit?.precisionTier).toBe("high");
    expect(checkKnownDependencyCVEs({ [name]: patched }).map((f) => f.id)).not.toContain(id);
  });

  it("yields the two-CVE undici cluster on one vulnerable pin, both cleared by the patch", () => {
    const vuln = checkKnownDependencyCVEs({ undici: "5.7.0" }).map((f) => f.id);
    expect(vuln).toContain("DEP-CVE-2022-35949");
    expect(vuln).toContain("DEP-CVE-2024-24758");
    // 5.28.3 is inside the 2026-10-15 advisories' 4.x-6.x ranges (GitLab #1503), so the assertion is about the cluster.
    expect(checkKnownDependencyCVEs({ undici: "5.28.3" }).map((f) => f.id).filter((id) => ["DEP-CVE-2022-35949", "DEP-CVE-2024-24758"].includes(id))).toEqual([]);
  });

  // GitLab #1503: the five High undici advisories osv-staleness discovered on the vendor repository
  // while OSV had no record of them. Each boundary is the advisory's own range; removing an entry or
  // shifting a bound by one release fails its row.
  it.each([
    ["DEP-CVE-2026-109383", ["4.0.0", "6.29.0", "7.0.0", "7.30.0", "8.0.0", "8.12.1"], ["3.3.6", "6.29.1", "7.30.1", "8.12.2"]],
    ["DEP-CVE-2026-109829", ["7.0.0", "7.30.0", "8.12.1"], ["6.29.0", "7.30.1", "8.12.2"]],
    ["DEP-CVE-2026-109855", ["8.11.0", "8.11.1"], ["8.10.9", "8.11.2", "8.12.0"]],
    ["DEP-CVE-2026-87018", ["4.2.1", "6.29.0", "7.30.0", "8.12.1"], ["4.2.0", "6.29.1", "7.30.1", "8.12.2"]],
    ["DEP-CVE-2026-109869", ["6.23.0", "6.29.0", "7.18.0", "7.30.0", "8.0.0", "8.12.1"], ["6.22.0", "6.29.1", "7.17.9", "7.30.1", "8.12.2"]],
  ])("%s fires inside every vendor range and clears at each fix", (id, inRange, outOfRange) => {
    for (const version of inRange) {
      const finding = checkKnownDependencyCVEs({ undici: version }).find((f) => f.id === id);
      expect(finding, `undici@${version}`).toBeDefined();
      expect(finding?.severity).toBe("High");
      expect(finding?.precisionTier).toBe("high");
      expect(finding?.evidence).toMatch(/per https:\/\/github\.com\/nodejs\/undici\/security\/advisories\/GHSA-/);
    }
    for (const version of outOfRange) expect(checkKnownDependencyCVEs({ undici: version }).map((f) => f.id), `undici@${version}`).not.toContain(id);
  });

  // #212: OSV puts the CVE-2022-35949 fix at 5.8.2, not 5.8.1 — 5.8.1 is still vulnerable.
  it("treats undici 5.8.1 as still vulnerable to the pathname SSRF (fixed in 5.8.2)", () => {
    expect(checkKnownDependencyCVEs({ undici: "5.8.1" }).map((f) => f.id)).toContain("DEP-CVE-2022-35949");
    expect(checkKnownDependencyCVEs({ undici: "5.8.2" }).map((f) => f.id)).not.toContain("DEP-CVE-2022-35949");
  });

  // #212: an unverifiable CVE id in a client report is credibility-fatal, so every curated entry
  // carries the OSV advisory its id and range were checked against, surfaced in the evidence.
  it("cites the OSV advisory it was verified against in the evidence", () => {
    const finding = checkKnownDependencyCVEs({ minimist: "1.2.5" })[0];
    expect(finding?.evidence).toContain("https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h");
  });

  it("does not flag a patched 6.x ws (6.2.2) against the 7.4.6 fix on the maintained line", () => {
    expect(checkKnownDependencyCVEs({ ws: "6.2.2" }).map((f) => f.id)).not.toContain("DEP-CVE-2021-32640");
  });

  // #292: OSV lists three disjoint ws lines (5.x, 6.x, 7.x), each with its own fix. The old
  // single-range "7.x only" entry under-flagged a vulnerable 5.x/6.x pin entirely.
  it.each([
    ["4.9.9", false], // below OSV's asserted 5.x floor — not part of this advisory's ranges
    ["5.0.0", true],
    ["5.2.2", true],
    ["5.2.3", false], // the 5.x line's own fix
    ["6.0.0", true],
    ["6.2.1", true],
    ["6.2.2", false], // the 6.x line's own fix
    ["7.4.5", true],
    ["7.4.6", false], // the 7.x line's own fix
  ])("matches OSV's three ws ranges: %s vulnerable=%s", (version, vulnerable) => {
    const ids = checkKnownDependencyCVEs({ ws: version }).map((f) => f.id);
    expect(ids.includes("DEP-CVE-2021-32640"), `ws@${version}`).toBe(vulnerable);
  });

  // #292: OSV's axios 0.x range is unbounded below (introduced "0"), same as minimist's 0.x line.
  it.each([
    ["0.0.1", true],
    ["0.29.1", true],
    ["0.30.0", false], // the 0.x line's own fix
    ["1.0.0", true],
    ["1.8.1", true],
    ["1.8.2", false], // the 1.x line's own fix
  ])("matches OSV's two axios ranges: %s vulnerable=%s", (version, vulnerable) => {
    const ids = checkKnownDependencyCVEs({ axios: version }).map((f) => f.id);
    expect(ids.includes("DEP-CVE-2025-27152"), `axios@${version}`).toBe(vulnerable);
  });

  // #271: both advisories list an unbounded range, so a pre-4.x next-auth is affected too — the
  // old `introduced: "4.0.0"` scoping silently missed it.
  it("flags a next-auth below the 4.x line, which OSV's unbounded range covers", () => {
    const ids = checkKnownDependencyCVEs({ "next-auth": "3.29.0" }).map((f) => f.id);
    expect(ids).toContain("DEP-CVE-2023-27490");
    expect(ids).toContain("DEP-GHSA-5jpx-9hw9-2fx4");
  });

  // #271: GHSA-5jpx also affects the v5 beta line below beta.30. This needs prerelease-aware
  // comparison — on a numeric-triple-only compare every 5.0.0-beta.x collapses to 5.0.0 and the
  // range can never match.
  it.each([
    ["5.0.0-beta.0", true],
    ["5.0.0-beta.29", true],
    ["5.0.0-beta.30", false], // the beta line's own fix
    ["5.0.0-beta.31", false],
  ])("tracks the next-auth 5.0.0-beta line: %s vulnerable=%s", (version, vulnerable) => {
    const ids = checkKnownDependencyCVEs({ "next-auth": version }).map((f) => f.id);
    expect(ids.includes("DEP-GHSA-5jpx-9hw9-2fx4"), `next-auth@${version}`).toBe(vulnerable);
  });

  // #271: the two undici CVEs diverge above 5.x — CVE-2024-24758 has a 6.x range (fixed 6.6.1),
  // CVE-2022-35949 does NOT. Asserting a 6.x range for both would fabricate a finding on 6.x.
  it.each([
    ["6.6.0", true],
    ["6.6.1", false],
  ])("flags undici 6.x for the proxy-auth leak only: %s vulnerable=%s", (version, vulnerable) => {
    const ids = checkKnownDependencyCVEs({ undici: version }).map((f) => f.id);
    expect(ids.includes("DEP-CVE-2024-24758"), `undici@${version}`).toBe(vulnerable);
    expect(ids, `undici@${version} is outside CVE-2022-35949's range (< 5.8.2)`).not.toContain("DEP-CVE-2022-35949");
  });

  // The evidence must cite the range that actually matched, not the entry's first one — a 6.x
  // finding citing "< 5.28.3" would be self-contradicting to the client reading the report.
  it("cites the specific matched range in the evidence for a multi-range entry", () => {
    const finding = checkKnownDependencyCVEs({ undici: "6.6.0" }).find((f) => f.id === "DEP-CVE-2024-24758");
    expect(finding?.evidence).toContain(">= 6.0.0 <= 6.6.0, fixed in 6.6.1");
  });
});

// #255: a curated severity may diverge from OSV's own database_specific rating when we have a
// reasoned basis, but the divergence must never ship silently. assertDisclosedDivergence is the
// mechanical guard; these tests exercise it directly rather than only asserting the current
// corpus is clean, so a future entry that re-rates without disclosing fails here first.
describe("assertDisclosedDivergence (#255 — diverge, but disclose)", () => {
  const base: CuratedDepCve = {
    name: "example-pkg",
    ranges: [{ introduced: "0", fixed: "2.0.0" }],
    id: "CVE-0000-00000",
    severity: "High",
    tier: "high",
    kept: "free-tier",
    summary: "test fixture",
    fix: "upgrade",
    source: "https://osv.dev/vulnerability/GHSA-0000-0000-0000",
  };

  it("passes an entry with no osvSeverity set (no claimed divergence)", () => {
    expect(() => assertDisclosedDivergence(base)).not.toThrow();
  });

  it("passes an entry whose divergence carries a reason", () => {
    expect(() =>
      assertDisclosedDivergence({ ...base, osvSeverity: "Medium", divergenceReason: "auth-focused context raises impact" }),
    ).not.toThrow();
  });

  it("throws when osvSeverity diverges from severity with no divergenceReason", () => {
    expect(() => assertDisclosedDivergence({ ...base, osvSeverity: "Medium" })).toThrow(/requires disclosure/);
  });

  it("throws when divergenceReason is only whitespace", () => {
    expect(() => assertDisclosedDivergence({ ...base, osvSeverity: "Medium", divergenceReason: "   " })).toThrow(/requires disclosure/);
  });

  it("throws when osvSeverity is set equal to severity (not an actual divergence)", () => {
    expect(() => assertDisclosedDivergence({ ...base, osvSeverity: "High", divergenceReason: "redundant" })).toThrow(/not a divergence/);
  });

  // GitLab #1503: the kept reason must not contradict the entry it labels.
  it("throws when an entry kept for the free tier is review-tiered", () => {
    expect(() => assertDisclosedDivergence({ ...base, tier: "review" })).toThrow(/kept as free-tier but tiered review/);
    expect(() => assertDisclosedDivergence({ ...base, tier: "review", kept: "osv-missing" })).not.toThrow();
  });

  it("throws when an entry kept for a severity divergence records no osvSeverity", () => {
    expect(() => assertDisclosedDivergence({ ...base, kept: "severity-divergence" })).toThrow(/records no osvSeverity/);
    expect(() => assertDisclosedDivergence({ ...base, kept: "severity-divergence", osvSeverity: "Medium", divergenceReason: "context" })).not.toThrow();
  });
});

describe("jsonwebtoken CVE-2022-23540 severity disclosure (#255)", () => {
  it("rates the finding High while disclosing OSV's Moderate rating and the reason", () => {
    const finding = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }).find((f) => f.id === "DEP-CVE-2022-23540");
    expect(finding?.severity).toBe("High");
    expect(finding?.evidence).toContain("Harvey rates this High; OSV rates Medium because");
  });

  it("does not append a divergence disclosure to a non-diverging entry (minimist)", () => {
    const finding = checkKnownDependencyCVEs({ minimist: "1.2.5" }).find((f) => f.id === "DEP-CVE-2021-44906");
    expect(finding?.evidence).not.toContain("Harvey rates this");
  });

  // #255 corpus audit: these four entries were unexplained drift (no reasoned basis recorded),
  // so they were aligned to OSV's own rating rather than kept-and-disclosed like jsonwebtoken.
  it.each([
    ["next-auth", "4.19.0", "DEP-CVE-2023-27490", "High"],
    ["undici", "5.7.0", "DEP-CVE-2022-35949", "Medium"],
    ["undici", "5.7.0", "DEP-CVE-2024-24758", "Low"],
    ["ws", "7.4.5", "DEP-CVE-2021-32640", "Medium"],
  ])("%s@%s (%s) is aligned to OSV's severity (%s), no disclosure needed", (name, vuln, id, severity) => {
    const finding = checkKnownDependencyCVEs({ [name]: vuln }).find((f) => f.id === id);
    expect(finding?.severity).toBe(severity);
    expect(finding?.evidence).not.toContain("Harvey rates this");
  });
});

// #1063: every one of these reads a CAPTURED osv-scanner 2.3.8 report, not a hand-written one.
// The bug this replaces existed because the old fixture used `score: "7.5"` — a bare number
// osv-scanner never emits — invented from Harvey's own TypeScript type. The type was wrong, the
// fixture was derived from the wrong type, and the test confirmed the fixture, so every
// dependency CVE shipped as Medium for as long as the test stayed green.
// Capture command and what was elided: src/scan/__fixtures__/osv/PROVENANCE.md.
const capturedOsvReport = JSON.parse(
  readFileSync(new URL("./__fixtures__/osv/osv-scanner-2.3.8-report.json", import.meta.url), "utf8"),
) as OsvScanResult;

const capturedVulns = capturedOsvReport.results?.[0]?.packages?.flatMap((p) => p.vulnerabilities ?? []) ?? [];

describe("parseOsvFindings over a captured osv-scanner report", () => {
  it("keeps the fixture honest: osv-scanner's severity score is a CVSS VECTOR, never a number", () => {
    const scores = capturedVulns.flatMap((v) => (v.severity ?? []).map((s) => s.score));
    expect(scores.length).toBeGreaterThan(0);
    for (const score of scores) {
      expect(score).toMatch(/^CVSS:\d/);
      expect(Number(score?.split("/")[0])).toBeNaN();
    }
  });

  it("rates each advisory from its own severity band instead of collapsing to Medium (#1063)", () => {
    const byId = new Map(parseOsvFindings(capturedOsvReport).map((f) => [f.id, f.severity]));
    expect(byId.get("DEP-OSV-GHSA-jf85-cpcp-j695-lodash@4.17.11")).toBe("Critical"); // lodash, CRITICAL
    expect(byId.get("DEP-OSV-GHSA-5c6j-r48x-rmvq-serialize-javascript@4.0.0")).toBe("High"); // serialize-javascript, HIGH
    expect(byId.get("DEP-OSV-GHSA-89xv-2m56-2m9x-next@14.2.35")).toBe("High"); // next, HIGH, CVSS_V4 only
    expect(byId.get("DEP-OSV-GHSA-952p-6rrq-rcjv-micromatch@3.1.10")).toBe("Medium"); // micromatch, MODERATE
    expect(byId.get("DEP-OSV-GHSA-848j-6mx2-7j84-elliptic@6.6.1")).toBe("Low"); // elliptic, LOW
  });

  it("retains curated advisory hits when no emitted representative is supplied", () => {
    const ids = parseOsvFindings(capturedOsvReport).map((f) => f.id);
    expect(ids).toContain("DEP-OSV-GHSA-c4j6-fc7j-m34r-next@14.2.35");
    expect(ids.length).toBe(capturedVulns.length);
  });

  it("names what the rating came from, so a reader can tell a real rating from a default", () => {
    const critical = parseOsvFindings(capturedOsvReport).find((f) => f.id === "DEP-OSV-GHSA-jf85-cpcp-j695-lodash@4.17.11");
    expect(critical?.evidence).toContain("Rated Critical from the advisory's own CRITICAL rating");
  });

  it("tags a generic transitive-dep CVE as review precision", () => {
    expect(parseOsvFindings(capturedOsvReport).every((f) => f.precisionTier === "review")).toBe(true);
  });

  it("discloses an unrated advisory rather than passing the Medium default off as a rating", () => {
    const unrated: OsvScanResult = {
      results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "acme", version: "1.0.0" }, vulnerabilities: [{ id: "GHSA-none-none-none", summary: "unrated" }] }] }],
    };
    const finding = parseOsvFindings(unrated)[0];
    expect(finding?.severity).toBe("Medium");
    expect(finding?.evidence).toContain("carried NO machine-readable severity");
  });

  it("degrades gracefully to no findings for a target with no lockfile (runOsvScanner returns {})", () => {
    expect(parseOsvFindings({})).toEqual([]);
  });

  // #1079: the fixed version, the CWE ids, the advisory links and the narrative all came out of the
  // tool and were all discarded — remediation read "Upgrade past the vulnerable range" with no
  // version, and 0 of 35 DEP-OSV rows carried a CWE, silently voiding #455 ticket routing for the
  // whole category. The vulnerability object below is CAPTURED VERBATIM from
  // `osv-scanner --format json --lockfile targets/calibration/package-lock.json` on osv-scanner
  // 2.3.8 / osv-scalibr 0.4.5, 2026-07-26 (details truncated to its first two paragraphs).
  describe("the advisory fields osv-scanner supplies reach the finding (#1079)", () => {
    const captured: OsvScanResult = {
      results: [
        {
          source: { path: "package-lock.json" },
          packages: [
            {
              package: { name: "brace-expansion", version: "1.1.16", ecosystem: "npm" },
              vulnerabilities: [
                {
                  id: "GHSA-mh99-v99m-4gvg",
                  summary: "brace-expansion: DoS via unbounded expansion length causing an out-of-memory process crash",
                  details:
                    "### Summary\n\n`expand()` bounds the *number* of results it produces (the `max` option,\n`100_000` by default) but not their *length*. By chaining many brace groups,\nan attacker keeps the result count under `max` while making every result grow\nwith the number of groups.",
                  aliases: ["CVE-2026-14257"],
                  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
                  affected: [
                    {
                      package: { name: "brace-expansion", ecosystem: "npm" },
                      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "5.0.8" }] }],
                    },
                  ],
                  references: [
                    { type: "WEB", url: "https://github.com/juliangruber/brace-expansion/security/advisories/GHSA-mh99-v99m-4gvg" },
                    { type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-14257" },
                  ],
                  database_specific: { cwe_ids: ["CWE-400", "CWE-770"] },
                },
              ],
            },
          ],
        },
      ],
    };

    it("names the fixed version in the remediation instead of 'past the vulnerable range'", () => {
      const f = parseOsvFindings(captured)[0];
      expect(f?.fix).toContain("Upgrade brace-expansion from 1.1.16 to 5.0.8");
      // The summary stays in the title — stripping it broke the calibration corpus's
      // P-NEXT-CVE-CACHE keyword match, which is the corpus catching a real regression.
      expect(f?.title).toBe("brace-expansion@1.1.16: brace-expansion: DoS via unbounded expansion length causing an out-of-memory process crash (advisory fix boundaries: 5.0.8)");
    });

    it("carries the advisory's CWE ids so #455 ticket routing works for the category", () => {
      expect(parseOsvFindings(captured)[0]?.cwe).toEqual(["CWE-400", "CWE-770"]);
    });

    it("does not print the one-line summary as both title and impact", () => {
      const f = parseOsvFindings(captured)[0];
      expect(f?.impact).toContain("bounds the *number* of results");
      // The GitHub advisory template's leading "### Summary" heading is not the narrative.
      expect(f?.impact).not.toContain("###");
      expect(f?.impact).not.toBe(f?.title);
    });

    it("says so explicitly when the advisory publishes no fixed version — silence would read as 'just upgrade'", () => {
      const noFix: OsvScanResult = {
        results: [
          {
            packages: [
              {
                package: { name: "abandoned", version: "1.0.0" },
                vulnerabilities: [{ id: "GHSA-none", summary: "unpatched", affected: [{ package: { name: "abandoned" }, ranges: [{ events: [{ introduced: "0" }] }] }] }],
              },
            ],
          },
        ],
      };
      expect(parseOsvFindings(noFix)[0]?.fix).toContain("No fixed version is published");
    });
  });
});

describe("curated + OSV dedup (issue #73)", () => {
  const represented = (findings: Finding[]) => ({
    entries: findings.map((finding) => ({ source: "package-lock.json", sourceSha256: "a".repeat(64), name: "next", version: "14.2.35", finding })),
    record: (id: string, reason: string) => { findings.find((finding) => finding.id === id)!.evidence += ` ${reason}`; },
  });
  it("merges to exactly one finding when OSV independently resolves the same GHSA as a curated CVE", () => {
    // Reproduces #73: committing a lockfile lets OSV-Scanner resolve next@14.2.35, which falls
    // in both the curated WebSocket-SSRF range and OSV's own GHSA-c4j6-fc7j-m34r match.
    const curated = checkNextVersionCVEs("14.2.35");
    const osvResult: OsvScanResult = {
      results: [
        {
          source: { path: "package-lock.json" },
          packages: [
            {
              package: { name: "next", version: "14.2.35" },
              vulnerabilities: [
                { id: "GHSA-c4j6-fc7j-m34r", aliases: ["CVE-2026-44578"], summary: "WebSocket-upgrade SSRF", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N" }], database_specific: { severity: "HIGH" } },
              ],
            },
          ],
        },
      ],
    };
    const merged = [...curated, ...parseOsvFindings(osvResult, represented(curated))];
    // 14.2.35 also draws the 2026-10-14 curated rows (#1499), which OSV here does not report; the
    // dedup claim is that the OSV twin of the WS-SSRF row adds NOTHING beyond the curated set.
    expect(merged).toHaveLength(curated.length);
    expect(merged.filter((f) => /44578|c4j6/.test(f.id))).toHaveLength(1);
    expect(merged[0]?.id).toBe("DEP-CVE-2026-44578");
    expect(merged[0]?.evidence).toContain("npm:next@14.2.35 from package-lock.json");
    expect(merged[0]?.evidence).toContain("duplicate OSV row is not delivered separately");
  });

  it("preserves two genuinely distinct CVEs on the same package", () => {
    const osvResult: OsvScanResult = {
      results: [
        {
          source: { path: "package-lock.json" },
          packages: [
            {
              package: { name: "next", version: "14.2.35" },
              vulnerabilities: [
                // This alias matches the supplied emitted representative.
                { id: "GHSA-c4j6-fc7j-m34r", aliases: ["CVE-2026-44578"], summary: "WebSocket-upgrade SSRF", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N" }], database_specific: { severity: "HIGH" } },
                // Unrelated CVE on the same package: not curated, must survive.
                { id: "GHSA-aaaa-bbbb-cccc", summary: "unrelated prototype pollution", severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }], database_specific: { severity: "MODERATE" } },
              ],
            },
          ],
        },
      ],
    };
    const curated = checkNextVersionCVEs("14.2.35");
    const merged = [...curated, ...parseOsvFindings(osvResult, represented(curated))];
    const ids = merged.map((f) => f.id);
    expect(ids).toContain("DEP-CVE-2026-44578");
    expect(ids).toContain("DEP-OSV-GHSA-aaaa-bbbb-cccc-next@14.2.35");
    expect(merged).toHaveLength(curated.length + 1);
  });
});

// #1175: found live on cipherx during the #1174 disclosure re-scan — a single OSV advisory
// against two different packages produced two findings with the SAME id ("DEP-OSV-<GHSA>" was
// derived from the advisory alone), and validateFindings' unique-id check refused to export the
// whole document. Both findings are real and both must reach the deliverable.
describe("one advisory affecting two packages gets two distinct, delivered findings (#1175)", () => {
  const sharedAdvisory: OsvScanResult = {
    results: [
      {
        source: { path: "package-lock.json" },
        packages: [
          {
            package: { name: "pkg-a", version: "1.0.0" },
            vulnerabilities: [{ id: "GHSA-shared-0001-aaaa", summary: "shared advisory hits pkg-a" }],
          },
          {
            package: { name: "pkg-b", version: "2.0.0" },
            vulnerabilities: [{ id: "GHSA-shared-0001-aaaa", summary: "shared advisory hits pkg-b" }],
          },
        ],
      },
    ],
  };

  it("gives each affected package its own id instead of colliding on the shared GHSA", () => {
    const findings = parseOsvFindings(sharedAdvisory);
    expect(findings).toHaveLength(2);
    const ids = findings.map((f) => f.id);
    expect(new Set(ids).size).toBe(2);
    expect(ids).toContain("DEP-OSV-GHSA-shared-0001-aaaa-pkg-a@1.0.0");
    expect(ids).toContain("DEP-OSV-GHSA-shared-0001-aaaa-pkg-b@2.0.0");
  });

  it("still collapses a genuine duplicate — same advisory, same package, same version", () => {
    const trueDuplicate: OsvScanResult = {
      results: [
        {
          source: { path: "package-lock.json" },
          packages: [
            {
              package: { name: "pkg-a", version: "1.0.0" },
              // Same advisory reported twice for the identical package/version — a byte-identical
              // repeat, not two distinct findings.
              vulnerabilities: [
                { id: "GHSA-shared-0001-aaaa", summary: "shared advisory hits pkg-a" },
                { id: "GHSA-shared-0001-aaaa", summary: "shared advisory hits pkg-a" },
              ],
            },
          ],
        },
      ],
    };
    const findings = parseOsvFindings(trueDuplicate);
    expect(findings).toHaveLength(2); // parseOsvFindings itself doesn't dedupe...
    expect(new Set(findings.map((f) => f.id)).size).toBe(1); // ...but the id is identical...
    expect(JSON.stringify(findings[0])).toBe(JSON.stringify(findings[1])); // ...and so is the content,
    // which is exactly what audit-report.ts's dedupeFindings (byte-identical, not id-only) collapses.
  });
});

// #512: an osv-scanner that could not run at all previously degraded to an EMPTY result — every
// deliverable then read "zero vulnerable dependencies" instead of "the CVE pass did not run".
// mechanical.ts now substitutes this disclosure finding, same contract as M5-00/M7L-00/M8-00.
describe("osvUnavailableFinding", () => {
  it("discloses the CVE-pass coverage gap without claiming zero vulnerable dependencies", () => {
    const finding = osvUnavailableFinding("osv-scanner not found on PATH");
    expect(finding.id).toBe("DEP-OSV-00");
    expect(finding.severity).toBe("Info");
    expect(finding.confidence).toBe("N/A");
    expect(finding.evidence).toContain("osv-scanner not found on PATH");
    expect(finding.impact).toContain("incomplete");
    expect(finding.impact).toContain("not a finding of zero vulnerable dependencies");
  });
});

// #1363: a selected pnpm importer whose version is missing or not a string names no package. The
// parser counts it, and this seam must refuse to admit the lock to OSV as complete and say why in the
// client-facing row — before the fix it reported a complete input with one resolved package.
describe("a selected pnpm importer without a string version is not admitted to OSV as complete (#1363)", () => {
  const lock = (version: string | undefined): string => [
    "lockfileVersion: '9.0'", "importers:", "  .:", "    dependencies:", "      alias:", "        specifier: npm:real@1.0.0",
    ...(version === undefined ? [] : [`        version: ${version}`]),
    "packages:", "  real@1.0.0:", "    resolution: {integrity: sha512-synthetic}",
  ].join("\n");
  const run = (version: string | undefined) => {
    const dir = mkdtempSync(join(tmpdir(), "osv-1363-"));
    try {
      writeFileSync(join(dir, "pnpm-lock.yaml"), lock(version));
      return runOsvScanner(dir);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };

  it.each([["missing", undefined], ["null", "null"], ["numeric", "5"], ["an object", "{a: 1}"]])("refuses a %s version and carries the reason to the client row", (_label, version) => {
    const { assessment, execution } = run(version);
    expect(execution.inputs[0]).toMatchObject({ status: "input-not-assessed", inputGap: { code: "incomplete-parse", unmatched: 1, resolved: 1 } });
    expect(assessment.status).toBe("not-assessed");
    expect(assessment.invocations[0]).toMatchObject({ status: "not-assessed", examinedPackages: [] });
    expect(assessment.invocations[0]!.reason).toContain("1 unresolved entries");
    const finding = osvUnavailableFinding(assessment);
    expect(finding.title).toContain("not-assessed");
    expect(finding.evidence).toContain("1 unresolved entries");
    expect(notApplicableSection([finding])).toContain("1 unresolved entries");
  });

  it("does not raise the preflight gap for the valid inverse", () => {
    const { execution } = run("real@1.0.0");
    expect(execution.inputs[0]!.inputGap).toBeUndefined();
    expect(execution.inputs[0]!.status).not.toBe("input-not-assessed");
  });
});

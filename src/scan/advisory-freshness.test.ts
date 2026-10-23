import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { discoverHighAdvisories, judgeDiscovered, keptReasonDrift, osvRecordDrift, repoAdvisoryDrift, sightingFromOsvRecord, sightingsFromOsv, sightingsFromVendor } from "./advisory-freshness.js";
import { ADVISORY_WAIVERS, type AdvisoryWaiver } from "./advisory-waivers.js";
import { CURATED_CLAIMS, type CuratedClaim } from "./dependencies.js";

// Primary records captured live on 2026-10-22; see the fixture's own `provenance` field.
const captured = JSON.parse(readFileSync(new URL("./__fixtures__/advisory-freshness/next-2026-10-14.json", import.meta.url), "utf8")) as {
  osvQuery: { vulns: { id: string }[] };
  vendorList: unknown[];
  repoAdvisory: unknown;
};
const OCTOBER = ["GHSA-2464-fhr4-w9xw", "GHSA-673q-mjm6-r5xr", "GHSA-p3m5-59mp-jv5r"];
const osvRecord = (id: string): unknown => captured.osvQuery.vulns.find((v) => v.id === id);
const claim = (advisory: string, fixed: string): CuratedClaim => {
  const found = CURATED_CLAIMS.find((c) => c.advisory === advisory && c.fixed === fixed);
  if (!found) throw new Error(`no curated claim ${advisory}@${fixed}`);
  return found;
};

// GitLab #1506: every bound, not just `fixed`. The production claims match the captured records;
// each mutation below is the shape a stale transcription takes, and each must be named.
describe("osvRecordDrift compares every bound of a curated claim (#1506)", () => {
  it("accepts the production claims against the captured OSV records", () => {
    for (const [advisory, fixed] of [["GHSA-2464-fhr4-w9xw", "15.5.28"], ["GHSA-2464-fhr4-w9xw", "16.4.1"], ["GHSA-673q-mjm6-r5xr", "16.4.1"], ["GHSA-p3m5-59mp-jv5r", "15.5.28"], ["GHSA-p3m5-59mp-jv5r", "16.4.1"]] as const) {
      expect(osvRecordDrift(claim(advisory, fixed), osvRecord(advisory)), `${advisory}@${fixed}`).toBeUndefined();
    }
  });

  // The exact mutation the !64 verifier measured exiting 0 before #1506.
  it("names both bounds when the 15.x range is mutated to introduced 11.0.0 / lastAffected 15.5.20", () => {
    const drift = osvRecordDrift({ ...claim("GHSA-2464-fhr4-w9xw", "15.5.28"), introduced: "11.0.0", lastAffected: "15.5.20" }, osvRecord("GHSA-2464-fhr4-w9xw"));
    expect(drift).toContain("introduced bound: the claim opens >= 11.0.0 but OSV opens >= 10.0.0");
    expect(drift).toContain("lastAffected bound: the claim records <= 15.5.20 but OSV records <= 15.5.27");
  });

  it("names the introduced bound when the claim's exclusivity differs from OSV's inclusive range", () => {
    expect(osvRecordDrift({ ...claim("GHSA-2464-fhr4-w9xw", "16.4.1"), introducedExclusive: true }, osvRecord("GHSA-2464-fhr4-w9xw")))
      .toBe("introduced bound: the claim opens > 16.0.0 but OSV opens >= 16.0.0");
  });

  it("names a missing or extra last-affected bound", () => {
    const noLast: CuratedClaim = { ...claim("GHSA-673q-mjm6-r5xr", "16.4.1"), lastAffected: undefined };
    expect(osvRecordDrift(noLast, osvRecord("GHSA-673q-mjm6-r5xr"))).toBe("lastAffected bound: the claim records none but OSV records <= 16.4.0");
    const ws = { advisory: "GHSA-x", pkg: "ws", introduced: "7.0.0", lastAffected: "7.4.5", fixed: "7.4.6", note: "", kept: "free-tier" } as const;
    const record = { affected: [{ package: { name: "ws", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "7.0.0" }, { fixed: "7.4.6" }] }] }] };
    expect(osvRecordDrift(ws, record)).toBe("lastAffected bound: the claim records <= 7.4.5 but OSV records none");
  });

  it("still fails a fixed version OSV does not list", () => {
    expect(osvRecordDrift({ ...claim("GHSA-2464-fhr4-w9xw", "15.5.28"), fixed: "15.5.29" }, osvRecord("GHSA-2464-fhr4-w9xw"))).toContain("lists no fixed event at 15.5.29");
  });
});

describe("repoAdvisoryDrift compares every bound against a repository advisory (#1506)", () => {
  // The repository advisory still reads "> 16.0.0"; the curated claim follows the reviewed record.
  // Against the repository record that is drift, named as the introduced bound.
  it("names the exclusivity difference the reviewed record corrected", () => {
    expect(repoAdvisoryDrift(claim("GHSA-2464-fhr4-w9xw", "16.4.1"), captured.repoAdvisory)).toBe("introduced bound: the claim opens >= 16.0.0 but the repository advisory opens > 16.0.0");
    expect(repoAdvisoryDrift({ ...claim("GHSA-2464-fhr4-w9xw", "16.4.1"), introducedExclusive: true }, captured.repoAdvisory)).toBeUndefined();
  });

  it("accepts the 15.x claim and names a mutated last-affected bound", () => {
    expect(repoAdvisoryDrift(claim("GHSA-2464-fhr4-w9xw", "15.5.28"), captured.repoAdvisory)).toBeUndefined();
    expect(repoAdvisoryDrift({ ...claim("GHSA-2464-fhr4-w9xw", "15.5.28"), lastAffected: "15.5.20" }, captured.repoAdvisory)).toBe("lastAffected bound: the claim records <= 15.5.20 but the repository advisory records <= 15.5.27");
  });
});

// GitLab #1503: a kept reason is re-tested, so it does not outlive its truth.
describe("keptReasonDrift", () => {
  const base = claim("GHSA-2464-fhr4-w9xw", "15.5.28");
  it("fails an osv-missing entry once OSV carries the record, and passes it while OSV 404s", () => {
    expect(keptReasonDrift({ ...base, kept: "osv-missing" }, { found: true, record: osvRecord("GHSA-2464-fhr4-w9xw") })).toContain("OSV now carries it");
    expect(keptReasonDrift({ ...base, kept: "osv-missing" }, { found: false })).toBeUndefined();
  });

  it("fails a free-tier entry whose advisory OSV does not carry", () => {
    expect(keptReasonDrift(base, { found: false })).toContain("kept as free-tier");
    expect(keptReasonDrift(base, { found: true, record: osvRecord("GHSA-2464-fhr4-w9xw") })).toBeUndefined();
  });

  it("fails a severity divergence once OSV's rating moves", () => {
    const jwt = CURATED_CLAIMS.find((c) => c.kept === "severity-divergence")!;
    expect(keptReasonDrift(jwt, { found: true, record: { database_specific: { severity: "MODERATE" } } })).toBeUndefined();
    expect(keptReasonDrift(jwt, { found: true, record: { database_specific: { severity: "HIGH" } } })).toBe("kept for diverging from OSV's Medium rating, but OSV now rates it High");
  });
});

// GitLab #1503 part 2's stated test: a fixture response holding the 2026-10-14 Next.js advisories
// goes red until they are represented or waived.
describe("discovery over the captured 2026-10-14 Next.js advisories", () => {
  const discovered = discoverHighAdvisories([...sightingsFromOsv("next", captured.osvQuery), ...sightingsFromVendor("next", captured.vendorList)]);
  const unrepresentedIds = (claims: readonly CuratedClaim[], waivers: readonly AdvisoryWaiver[]): string[] => judgeDiscovered(discovered, claims, waivers).unrepresented.map((a) => a.id).sort();
  const withoutOctober = CURATED_CLAIMS.filter((c) => !OCTOBER.includes(c.advisory));

  it("discovers all three as high/critical, from both OSV and the vendor", () => {
    expect(discovered.map((a) => `${a.id} ${a.severity} ${a.ratedHighBy.join("+")}`)).toEqual([
      "GHSA-2464-fhr4-w9xw CRITICAL osv+vendor", "GHSA-673q-mjm6-r5xr CRITICAL osv+vendor", "GHSA-p3m5-59mp-jv5r HIGH osv+vendor",
    ]);
  });

  it("is red while none is represented or waived", () => {
    expect(unrepresentedIds(withoutOctober, [])).toEqual(OCTOBER);
  });

  it("is green once they are represented by curated claims", () => {
    expect(unrepresentedIds(CURATED_CLAIMS, [])).toEqual([]);
    expect(judgeDiscovered(discovered, CURATED_CLAIMS, []).represented).toBe(3);
  });

  it("is green once they are waived with a written reason, and a reasonless waiver is refused", () => {
    const waiver = (advisory: string, reason = "delivered by the live OSV pass"): AdvisoryWaiver => ({ advisory, pkg: "next", kind: "osv-delivered", summary: "", reason, recorded: "2026-10-22" });
    const verdict = judgeDiscovered(discovered, withoutOctober, OCTOBER.map((id) => waiver(id)));
    expect(verdict.unrepresented).toEqual([]);
    expect(verdict.waived).toBe(3);
    expect(judgeDiscovered(discovered, withoutOctober, [waiver(OCTOBER[0]!, " ")]).invalidWaivers.map((w) => w.reason)).toContain("the waiver carries no written reason");
  });

  // The #1499 gap itself: published by the vendor, not yet in OSV. Waiving it as OSV-delivered would
  // promise every target a row none of them gets.
  it("refuses an osv-delivered waiver for an advisory only the vendor publishes", () => {
    const vendorOnly = discoverHighAdvisories(sightingsFromVendor("next", captured.vendorList));
    const verdict = judgeDiscovered(vendorOnly, withoutOctober, OCTOBER.map((advisory) => ({ advisory, pkg: "next", kind: "osv-delivered", summary: "", reason: "r", recorded: "2026-10-22" })));
    expect(verdict.invalidWaivers.map((w) => w.waiver.advisory)).toEqual(OCTOBER);
    expect(verdict.waived).toBe(0);
  });

  it("reports a waiver whose advisory is no longer discovered as stale", () => {
    const verdict = judgeDiscovered([], [], [{ advisory: "GHSA-gone-0000-0000", pkg: "next", kind: "osv-delivered", summary: "", reason: "r", recorded: "2026-10-22" }]);
    expect(verdict.invalidWaivers[0]?.reason).toMatch(/^stale:/);
  });

  // An OSV record retracted by the reviewed database stays out even where the vendor copy does not
  // show the retraction (MEASURED 2026-10-22 on axios GHSA-rm8p-cx58-hcvx).
  it("drops an advisory OSV marks withdrawn, whatever the vendor list says", () => {
    const vendor = { ghsa_id: "GHSA-rm8p-cx58-hcvx", severity: "high", state: "published", vulnerabilities: [{ package: { ecosystem: "npm", name: "axios" } }] };
    const osv = sightingFromOsvRecord("axios", { id: "GHSA-rm8p-cx58-hcvx", withdrawn: "2025-07-24T13:35:30Z", database_specific: { severity: "HIGH" }, affected: [{ package: { ecosystem: "npm", name: "axios" } }] });
    expect(discoverHighAdvisories([...sightingsFromVendor("axios", [vendor]), osv!])).toEqual([]);
    expect(discoverHighAdvisories(sightingsFromVendor("axios", [vendor])).map((a) => a.id)).toEqual(["GHSA-rm8p-cx58-hcvx"]);
  });
});

describe("ADVISORY_WAIVERS", () => {
  it("names each waived advisory once, with a written reason, for a package Harvey curates", () => {
    const curated = new Set(CURATED_CLAIMS.map((c) => c.pkg));
    const keys = ADVISORY_WAIVERS.map((w) => `${w.pkg} ${w.advisory}`);
    expect(new Set(keys).size).toBe(keys.length);
    for (const waiver of ADVISORY_WAIVERS) {
      expect(waiver.reason.trim().length, waiver.advisory).toBeGreaterThan(40);
      expect(curated.has(waiver.pkg), waiver.pkg).toBe(true);
      expect(CURATED_CLAIMS.some((c) => c.pkg === waiver.pkg && c.advisory === waiver.advisory), `${waiver.advisory} is both curated and waived`).toBe(false);
    }
  });
});

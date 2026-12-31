import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { brokenFreeTierPromises, discoverHighAdvisories, githubRequestInit, idConventionDrift, judgeDiscovered, keptReasonDrift, osvRecordDrift, repoAdvisoryDrift, sightingFromOsvRecord, sightingsFromOsv, sightingsFromVendor, unmirroredOsvRanges, type AdvisorySighting } from "./advisory-freshness.js";
import { ADVISORY_WAIVERS, type AdvisoryWaiver, type FreeTierPromise } from "./advisory-waivers.js";
import { CURATED_CLAIMS, type CuratedClaim } from "./dependencies.js";

// Primary records captured live on 2026-10-22; see the fixture's own `provenance` field.
const captured = JSON.parse(readFileSync(new URL("./__fixtures__/advisory-freshness/next-2026-10-14.json", import.meta.url), "utf8")) as {
  osvQuery: { vulns: { id: string }[] };
  vendorList: unknown[];
  repoAdvisory: unknown;
};
const OCTOBER = ["GHSA-2464-fhr4-w9xw", "GHSA-673q-mjm6-r5xr", "GHSA-p3m5-59mp-jv5r"];
const osvRecord = (id: string): unknown => captured.osvQuery.vulns.find((v) => v.id === id);
// The October-2026 Next.js claims exactly as Harvey curated them until GitLab #1509 retired them
// (OSV now delivers the advisories at high tier). They stay here as fixtures: against the captured
// primary records they are still the clearest test of the bound comparison osv-staleness runs.
const OCTOBER_CLAIMS: CuratedClaim[] = [
  { advisory: "GHSA-2464-fhr4-w9xw", pkg: "next", introduced: "10.0.0", lastAffected: "15.5.27", fixed: "15.5.28", note: "", kept: "osv-missing" },
  { advisory: "GHSA-2464-fhr4-w9xw", pkg: "next", introduced: "16.0.0", lastAffected: "16.4.0", fixed: "16.4.1", note: "", kept: "osv-missing" },
  { advisory: "GHSA-673q-mjm6-r5xr", pkg: "next", introduced: "16.0.0", lastAffected: "16.4.0", fixed: "16.4.1", note: "", kept: "osv-missing" },
  { advisory: "GHSA-p3m5-59mp-jv5r", pkg: "next", introduced: "13.0.0", lastAffected: "15.5.27", fixed: "15.5.28", note: "", kept: "osv-missing" },
  { advisory: "GHSA-p3m5-59mp-jv5r", pkg: "next", introduced: "16.0.0", lastAffected: "16.4.0", fixed: "16.4.1", note: "", kept: "osv-missing" },
];
const claim = (advisory: string, fixed: string): CuratedClaim => {
  const found = OCTOBER_CLAIMS.find((c) => c.advisory === advisory && c.fixed === fixed);
  if (!found) throw new Error(`no October claim ${advisory}@${fixed}`);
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
    const ws = { advisory: "GHSA-x", pkg: "ws", introduced: "7.0.0", lastAffected: "7.4.5", fixed: "7.4.6", note: "", kept: "osv-missing" } as const;
    const record = { affected: [{ package: { name: "ws", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "7.0.0" }, { fixed: "7.4.6" }] }] }] };
    expect(osvRecordDrift(ws, record)).toBe("lastAffected bound: the claim records <= 7.4.5 but OSV records none");
  });

  it("still fails a fixed version OSV does not list", () => {
    expect(osvRecordDrift({ ...claim("GHSA-2464-fhr4-w9xw", "15.5.28"), fixed: "15.5.29" }, osvRecord("GHSA-2464-fhr4-w9xw"))).toContain("lists no fixed event at 15.5.29");
  });
});

// #1520 gap 1: OSV -> claim. The captured 2026-10-14 records carry two intervals each (or one) and the
// October claims mirror them; every mutation below is a way OSV moves that a claim -> OSV check never sees.
describe("unmirroredOsvRanges checks OSV's ranges against the claims (#1520)", () => {
  const claimsFor = (advisory: string): CuratedClaim[] => OCTOBER_CLAIMS.filter((c) => c.advisory === advisory);
  const recordWith = (advisory: string, mutate: (ranges: { type: string; events: Record<string, string>[] }[]) => void): unknown => {
    const copy = structuredClone(osvRecord(advisory)) as { affected: { package: { name: string }; ranges: { type: string; events: Record<string, string>[] }[] }[] };
    mutate(copy.affected.find((a) => a.package.name === "next")!.ranges);
    return copy;
  };

  it("finds nothing while every OSV interval of the captured records is mirrored", () => {
    for (const advisory of OCTOBER) expect(unmirroredOsvRanges(claimsFor(advisory), osvRecord(advisory)), advisory).toEqual([]);
  });

  it("names an interval OSV states that the claims do not carry, in a new range or a second interval", () => {
    expect(unmirroredOsvRanges(claimsFor("GHSA-p3m5-59mp-jv5r").slice(0, 1), osvRecord("GHSA-p3m5-59mp-jv5r")))
      .toEqual(["OSV states the affected range >= 16.0.0 < 16.4.1 for npm/next that no curated claim of this advisory mirrors, so the curated row under-states the affected versions"]);
    const newRange = recordWith("GHSA-673q-mjm6-r5xr", (ranges) => ranges.push({ type: "SEMVER", events: [{ introduced: "17.0.0" }, { fixed: "17.1.0" }] }));
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), newRange)).toEqual([expect.stringContaining(">= 17.0.0 < 17.1.0 for npm/next")]);
    const secondInterval = recordWith("GHSA-673q-mjm6-r5xr", (ranges) => ranges[0]!.events.push({ introduced: "17.0.0" }, { fixed: "17.1.0" }));
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), secondInterval)).toEqual([expect.stringContaining(">= 17.0.0 < 17.1.0 for npm/next")]);
  });

  it("names a range that moved its fixed version or opening bound, an open-ended one, and a last_affected-only one", () => {
    const moved = recordWith("GHSA-673q-mjm6-r5xr", (ranges) => { ranges[0]!.events = [{ introduced: "15.0.0" }, { fixed: "16.4.2" }]; });
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), moved)).toEqual([expect.stringContaining(">= 15.0.0 < 16.4.2 for npm/next")]);
    const open = recordWith("GHSA-673q-mjm6-r5xr", (ranges) => { ranges[0]!.events = [{ introduced: "16.0.0" }]; });
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), open)).toEqual([expect.stringContaining(">= 16.0.0 with no end for npm/next")]);
    const lastOnly = recordWith("GHSA-673q-mjm6-r5xr", (ranges) => { ranges[0]!.events = [{ introduced: "16.0.0" }, { last_affected: "16.4.0" }]; });
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), lastOnly)).toEqual([expect.stringContaining(">= 16.0.0 <= 16.4.0 for npm/next")]);
  });

  it("ignores another package's ranges and a record osvRecordDrift already refuses", () => {
    const other = { affected: [{ package: { name: "left-pad", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "9.9.9" }] }] }] };
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), other)).toEqual([]);
    expect(unmirroredOsvRanges(claimsFor("GHSA-673q-mjm6-r5xr"), recordWith("GHSA-673q-mjm6-r5xr", (ranges) => { ranges[0]!.type = "ECOSYSTEM"; }))).toEqual([]);
  });
});

// #1527: a GHSA-keyed curated entry must follow the "CVE when assigned" convention.
describe("idConventionDrift (#1527)", () => {
  it("flags a GHSA-keyed claim once OSV aliases a CVE, and not a CVE-keyed or alias-less one", () => {
    const record = osvRecord("GHSA-p3m5-59mp-jv5r");
    expect(idConventionDrift({ id: "GHSA-p3m5-59mp-jv5r" }, record)).toContain("the curated finding id GHSA-p3m5-59mp-jv5r is a GHSA, but OSV now aliases CVE-2026-94482: key the entry by its CVE (id CVE-2026-94482)");
    expect(idConventionDrift({ id: "CVE-2026-94482" }, record)).toBeUndefined();
    expect(idConventionDrift({ id: "GHSA-p3m5-59mp-jv5r" }, { ...(record as object), aliases: ["GHSA-other"] })).toBeUndefined();
    expect(idConventionDrift({}, record)).toBeUndefined();
  });

  // GitLab #1944 / #2462: ws GHSA-37g9-w4hg-h9qr was keyed by its GHSA until OSV carried it (alias CVE-2026-140009);
  // osv-staleness failed it (keptReasonDrift) and the rows were retired, so no claim of it remains.
  it("reads the production claims' id, which is CVE-keyed today except osv-missing advisories with no CVE yet", () => {
    const ghsaKeyed = CURATED_CLAIMS.filter((c) => c.id?.startsWith("GHSA-"));
    expect([...new Set(ghsaKeyed.map((c) => c.id))].sort()).toEqual(["GHSA-2m9r-3c99-8x45", "GHSA-37m8-qm4g-gxcg", "GHSA-96x6-9jq2-jqcp", "GHSA-g987-ghpm-49w8", "GHSA-hxh7-q3v4-r388", "GHSA-r7r7-378m-mqq3", "GHSA-wwgw-vggh-5g74"]);
    expect(ghsaKeyed.every((c) => c.kept === "osv-missing")).toBe(true);
    expect(CURATED_CLAIMS.every((c) => c.id !== undefined)).toBe(true);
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

// GitLab #1944: the maintainers of ws wrote four release lines into ONE vulnerable_version_range string.
// The parser used to let the last line overwrite the first, so every other claim read as drift.
describe("repoAdvisoryDrift on a repository advisory that states several release lines in one range (#1944)", () => {
  // The vulnerabilities entry exactly as api.github.com/repos/websockets/ws/security-advisories/GHSA-37g9-w4hg-h9qr
  // returned it on 2026-11-18.
  const wsAdvisory = { vulnerabilities: [{ package: { ecosystem: "npm", name: "ws" }, vulnerable_version_range: "< 5.2.8, >= 6.0.0 < 6.2.7, >= 7.0.0 < 7.5.14, >= 8.0.0 < 8.23.0", patched_versions: "5.2.8, 6.2.7, 7.5.14, 8.23.0" }] };
  // The four claims the table held until GitLab #2462 retired them, restated here as the parser's fixture.
  const wsClaims: CuratedClaim[] = ([["0", "5.2.8"], ["6.0.0", "6.2.7"], ["7.0.0", "7.5.14"], ["8.0.0", "8.23.0"]] as const).map(([introduced, fixed]) => ({ advisory: "GHSA-37g9-w4hg-h9qr", pkg: "ws", introduced, fixed, note: `ws ${introduced} to ${fixed}`, kept: "osv-missing" }));

  it("accepts each of the four release-line claims against its own line", () => {
    expect(wsClaims.map((c) => c.fixed)).toEqual(["5.2.8", "6.2.7", "7.5.14", "8.23.0"]);
    for (const c of wsClaims) expect(repoAdvisoryDrift(c, wsAdvisory), c.note).toBeUndefined();
  });

  it("still names a mutated bound on one release line, and does not blame the sibling lines", () => {
    const seven = wsClaims.find((c) => c.fixed === "7.5.14")!;
    expect(repoAdvisoryDrift({ ...seven, introduced: "7.1.0" }, wsAdvisory)).toBe("introduced bound: the claim opens >= 7.1.0 but the repository advisory opens >= 7.0.0");
    expect(repoAdvisoryDrift({ ...seven, lastAffected: "7.5.13" }, wsAdvisory)).toBe("lastAffected bound: the claim records <= 7.5.13 but the repository advisory records none");
  });
});

// GitLab #1503: a kept reason is re-tested, so it does not outlive its truth.
describe("keptReasonDrift", () => {
  const base = claim("GHSA-2464-fhr4-w9xw", "15.5.28");
  it("fails an osv-missing entry once OSV carries the record, and passes it while OSV 404s", () => {
    expect(keptReasonDrift({ ...base, kept: "osv-missing" }, { found: true, record: osvRecord("GHSA-2464-fhr4-w9xw") })).toContain("OSV now carries it");
    expect(keptReasonDrift({ ...base, kept: "osv-missing" }, { found: false })).toBeUndefined();
  });

  it("fails a severity-divergence entry whose advisory OSV does not carry", () => {
    const divergent: CuratedClaim = { ...base, kept: "severity-divergence", osvSeverity: "Critical" };
    expect(keptReasonDrift(divergent, { found: false })).toContain("kept as severity-divergence");
    expect(keptReasonDrift(divergent, { found: true, record: osvRecord("GHSA-2464-fhr4-w9xw") })).toBeUndefined();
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
    expect(unrepresentedIds(OCTOBER_CLAIMS, [])).toEqual([]);
    expect(judgeDiscovered(discovered, OCTOBER_CLAIMS, []).represented).toBe(3);
  });

  // GitLab #1509: the free-tier waiver promises a high-tier OSV row, which only a plain SEMVER range
  // earns. The captured records are SEMVER, so the waiver holds; the same records re-expressed as an
  // ECOSYSTEM range must turn the waiver invalid instead of quietly moving the advisory to review.
  it("accepts a free-tier waiver while OSV's range is plain SEMVER, and refuses it once it is not", () => {
    const freeTier = (advisory: string): AdvisoryWaiver => ({ advisory, pkg: "next", kind: "osv-delivered-free-tier", summary: "", reason: "reaches the free report through OSV", recorded: "2026-10-23" });
    expect(judgeDiscovered(discovered, withoutOctober, OCTOBER.map(freeTier))).toMatchObject({ waived: 3, invalidWaivers: [] });
    const ecosystem = structuredClone(captured.osvQuery) as unknown as { vulns: { affected: { ranges: { type: string }[] }[] }[] };
    for (const vuln of ecosystem.vulns) for (const affected of vuln.affected) for (const range of affected.ranges) range.type = "ECOSYSTEM";
    const reExpressed = discoverHighAdvisories([...sightingsFromOsv("next", ecosystem), ...sightingsFromVendor("next", captured.vendorList)]);
    const verdict = judgeDiscovered(reExpressed, withoutOctober, OCTOBER.map(freeTier));
    expect(verdict.waived).toBe(0);
    expect(verdict.invalidWaivers.map((w) => w.reason)).toEqual(OCTOBER.map(() => "waived as reaching the free report at high tier, but OSV's record for npm/next is not plain SEMVER (it includes an unsupported ECOSYSTEM range), so a lockfile-resolved or pinned match is tiered review"));
  });

  // #1520: every waiver's stated reason says OSV carries the advisory "with SEMVER ranges", and the
  // declared-range query evaluates only SEMVER intervals, so an ordinary osv-delivered waiver is voided
  // by the same re-expression and the failure names the waiver, without the free-tier promise.
  it("refuses an osv-delivered waiver once OSV's range is not SEMVER, naming the waiver", () => {
    const delivered = (advisory: string): AdvisoryWaiver => ({ advisory, pkg: "next", kind: "osv-delivered", summary: "", reason: "delivered by the live OSV pass", recorded: "2026-10-22" });
    expect(judgeDiscovered(discovered, withoutOctober, OCTOBER.map(delivered))).toMatchObject({ waived: 3, invalidWaivers: [] });
    const ecosystem = structuredClone(captured.osvQuery) as unknown as { vulns: { affected: { ranges: { type: string }[] }[] }[] };
    for (const vuln of ecosystem.vulns) for (const affected of vuln.affected) for (const range of affected.ranges) range.type = "ECOSYSTEM";
    const reExpressed = discoverHighAdvisories([...sightingsFromOsv("next", ecosystem), ...sightingsFromVendor("next", captured.vendorList)]);
    const verdict = judgeDiscovered(reExpressed, withoutOctober, OCTOBER.map(delivered));
    expect(verdict.waived).toBe(0);
    expect(verdict.invalidWaivers.map((w) => w.waiver.advisory)).toEqual(OCTOBER);
    expect(verdict.invalidWaivers[0]?.reason).toContain("waived as delivered by the live OSV pass with SEMVER ranges, but OSV's record for npm/next is not plain SEMVER (it includes an unsupported ECOSYSTEM range)");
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
  it("names each waived advisory once, with a written reason, and never one Harvey also curates", () => {
    const keys = ADVISORY_WAIVERS.map((w) => `${w.pkg} ${w.advisory}`);
    expect(new Set(keys).size).toBe(keys.length);
    for (const waiver of ADVISORY_WAIVERS) {
      expect(waiver.reason.trim().length, waiver.advisory).toBeGreaterThan(40);
      expect(CURATED_CLAIMS.some((c) => c.pkg === waiver.pkg && c.advisory === waiver.advisory), `${waiver.advisory} is both curated and waived`).toBe(false);
    }
  });

  // GitLab #1509: the ten high/critical advisories retired from the curated table, and the three
  // Critical RCEs the scope note named, are each held to the free-tier promise osv-staleness re-checks.
  // GitLab #1553 adds the five High undici advisories retired once OSV ingested them, GitLab #2485 the ws GHSA-37g9 one, GitLab #3418 the axios GHSA-6746 one, and GitLab #4108 four more ws ones.
  it("waives every retired high/critical curated advisory and every named scope-note RCE as free-tier", () => {
    const freeTier = ADVISORY_WAIVERS.filter((w) => w.kind === "osv-delivered-free-tier").map((w) => `${w.pkg} ${w.advisory}`).sort();
    expect(freeTier).toEqual([
      "axios GHSA-6746-99mh-37fc", "axios GHSA-jr5f-v2jv-69x6", "minimist GHSA-xvch-5gv4-984h",
      "next GHSA-2464-fhr4-w9xw", "next GHSA-2xp9-vwfh-vxw4", "next GHSA-673q-mjm6-r5xr", "next GHSA-9qr9-h5gf-34mp", "next GHSA-c4j6-fc7j-m34r",
      "next GHSA-f82v-jwr5-mffw", "next GHSA-p293-qw3h-jr36", "next GHSA-p3m5-59mp-jv5r", "next GHSA-vcvr-r3jv-pc5j",
      "next-auth GHSA-7r7x-4c4q-c4qf", "sharp GHSA-54xq-cgqr-rpm3",
      "undici GHSA-2m5v-pch6-74hx", "undici GHSA-4w7w-5xrc-9h26", "undici GHSA-qq8j-7v2v-3rwp", "undici GHSA-qrxm-fqhp-jwvm", "undici GHSA-xjj6-f33q-929c", "ws GHSA-25qv-j4h4-x525", "ws GHSA-37g9-w4hg-h9qr", "ws GHSA-8862-65x6-997w", "ws GHSA-rx28-c24h-x234", "ws GHSA-w7p6-25gg-jppr",
    ]);
    for (const waiver of ADVISORY_WAIVERS.filter((w) => w.kind === "osv-delivered-free-tier")) expect(waiver.reason, waiver.advisory).toContain("plain SEMVER");
  });
});

// GitLab #1509 (MR !76 fix round): a free-tier promise holds only while OSV returns the advisory for
// its package, unwithdrawn and plain SEMVER, at any severity.
describe("brokenFreeTierPromises", () => {
  const promise: FreeTierPromise = { pkg: "cookie", advisory: "GHSA-pxg6-pf52-xh8x", madeBy: "retired curated entry CVE-2024-47764" };
  const sighting = (overrides: Partial<AdvisorySighting> = {}): AdvisorySighting => ({ id: promise.advisory, aliases: [], pkg: "cookie", source: "osv", severity: "LOW", withdrawn: false, summary: "cookie", ...overrides });

  it("holds for a LOW advisory OSV states as plain SEMVER, which discovery never sees", () => {
    expect(discoverHighAdvisories([sighting()])).toEqual([]);
    expect(brokenFreeTierPromises([promise], [sighting()])).toEqual([]);
  });

  it.each([
    ["no OSV sighting", [], "OSV's query for npm/cookie no longer returns it"],
    ["only a vendor sighting", [sighting({ source: "vendor" })], "OSV's query for npm/cookie no longer returns it"],
    ["a withdrawn record", [sighting({ withdrawn: true })], "OSV marks it withdrawn"],
    ["an ECOSYSTEM range", [sighting({ notPlainSemver: "it includes an unsupported ECOSYSTEM range" })], "OSV's record for npm/cookie is not plain SEMVER (it includes an unsupported ECOSYSTEM range)"],
  ] as [string, AdvisorySighting[], string][])("breaks on %s", (_case, sightings, reason) => {
    const broken = brokenFreeTierPromises([promise], sightings);
    expect(broken).toHaveLength(1);
    expect(broken[0]!.reason).toContain(reason);
  });

  it("matches the promise through an alias", () => {
    expect(brokenFreeTierPromises([{ ...promise, advisory: "CVE-2024-47764" }], [sighting({ aliases: ["CVE-2024-47764"] })])).toEqual([]);
  });
});

// GitLab #1511: the header is sent only when the variable carries a token.
describe("githubRequestInit", () => {
  it("adds a bearer credential for a token, trimmed", () => {
    expect(githubRequestInit("  tok123\n", "https://api.github.com/repos/a/b/security-advisories").headers.authorization).toBe("Bearer tok123");
  });
  it.each(["https://evil.example/x", "http://api.github.com/x", "https://api.github.com.evil.example/x", "https://api.github.com@evil.example/x", "not a url"])("never sends the token to %s", (url) => {
    expect(githubRequestInit("tok123", url).headers).not.toHaveProperty("authorization");
  });
  it.each([undefined, "", "  "])("sends no credential for %j", (token) => {
    expect(githubRequestInit(token, "https://api.github.com/x").headers).not.toHaveProperty("authorization");
  });
});

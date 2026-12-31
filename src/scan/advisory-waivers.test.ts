// GitLab #2485: how a waiver is classified and dated. A curated entry retired because OSV now carries its advisory
// reached the free report while it was curated, so its waiver must be the free-tier kind: osv-staleness then keeps
// checking that OSV still states the advisory in plain SEMVER ranges at high severity, and fails when it stops.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { checkKnownDependencyCVEs } from "./dependencies.js";
import { ADVISORY_WAIVERS, FREE_TIER_PROMISES, RETIRED_FREE_REPORT_CURATED, type AdvisoryWaiver } from "./advisory-waivers.js";

const key = (pkg: string, advisory: string): string => `${pkg}\0${advisory}`;

/** Retired free-report curated advisories that a plain `osv-delivered` waiver holds, or that have no waiver at all. */
function misclassified(waivers: readonly AdvisoryWaiver[]): string[] {
  return RETIRED_FREE_REPORT_CURATED.flatMap(({ pkg, advisory }) => {
    const held = waivers.filter((waiver) => key(waiver.pkg, waiver.advisory) === key(pkg, advisory));
    return held.length === 1 && held[0]!.kind === "osv-delivered-free-tier" ? [] : [`${pkg} ${advisory}: ${held.map((waiver) => waiver.kind).join(", ") || "no waiver"}`];
  });
}

describe("advisory waivers (GitLab #2485)", () => {
  it("waives every retired free-report curated advisory with the free-tier kind, so osv-staleness keeps its SEMVER check", () => {
    expect(RETIRED_FREE_REPORT_CURATED.length).toBeGreaterThan(0);
    expect(misclassified(ADVISORY_WAIVERS)).toEqual([]);
  });

  it("promises each retired free-report advisory once", () => {
    for (const { pkg, advisory } of RETIRED_FREE_REPORT_CURATED) {
      expect(FREE_TIER_PROMISES.filter((promise) => promise.pkg === pkg && promise.advisory === advisory), `${pkg} ${advisory}`).toHaveLength(1);
    }
    const keys = FREE_TIER_PROMISES.map((promise) => key(promise.pkg, promise.advisory));
    expect(new Set(keys).size).toBe(keys.length);
  });

  it("goes red when such an advisory is waived with the plain kind, or left without a waiver, in either order", () => {
    const plain = (waiver: AdvisoryWaiver): AdvisoryWaiver => ({ ...waiver, kind: "osv-delivered" });
    const retired = new Set(RETIRED_FREE_REPORT_CURATED.map(({ pkg, advisory }) => key(pkg, advisory)));
    const demoted = ADVISORY_WAIVERS.map((waiver) => (retired.has(key(waiver.pkg, waiver.advisory)) ? plain(waiver) : waiver));
    expect(misclassified(demoted)).toHaveLength(RETIRED_FREE_REPORT_CURATED.length);
    expect(misclassified([...demoted].reverse())).toHaveLength(RETIRED_FREE_REPORT_CURATED.length);
    expect(misclassified(ADVISORY_WAIVERS.filter((waiver) => !retired.has(key(waiver.pkg, waiver.advisory))))).toHaveLength(RETIRED_FREE_REPORT_CURATED.length);
  });

  it("names the retired entry and the issue that retired it in the ws GHSA-37g9 waiver", () => {
    const waiver = ADVISORY_WAIVERS.find((candidate) => candidate.advisory === "GHSA-37g9-w4hg-h9qr")!;
    expect(waiver.kind).toBe("osv-delivered-free-tier");
    expect(waiver.reason).toContain('Retired curated entry GHSA-37g9-w4hg-h9qr (kept "osv-missing" until OSV ingested the advisory; GitLab #2462)');
  });

  // GitLab #3418: OSV carries this one (alias CVE-2026-139876), so the live OSV pass delivers it and the curated row is gone.
  it("holds the retired axios GHSA-6746-99mh-37fc to the free report through its waiver", () => {
    const waiver = ADVISORY_WAIVERS.find((candidate) => candidate.advisory === "GHSA-6746-99mh-37fc")!;
    expect(waiver.kind).toBe("osv-delivered-free-tier");
    expect(waiver.reason).toContain("Retired curated entry GHSA-6746-99mh-37fc");
    expect(FREE_TIER_PROMISES.map((promise) => promise.advisory)).toContain("GHSA-6746-99mh-37fc");
    expect(checkKnownDependencyCVEs({ axios: "1.20.0" }).map((finding) => finding.id)).not.toContain("DEP-GHSA-6746-99mh-37fc");
  });

  // GitLab #4108: OSV carries all four (aliases CVE-2026-162250 to -162253), so the live OSV pass delivers them and the
  // curated rows are gone.
  it.each(["GHSA-25qv-j4h4-x525", "GHSA-8862-65x6-997w", "GHSA-rx28-c24h-x234", "GHSA-w7p6-25gg-jppr"])("holds the retired ws %s to the free report through its waiver", (advisory) => {
    const waiver = ADVISORY_WAIVERS.find((candidate) => candidate.advisory === advisory)!;
    expect(waiver.kind).toBe("osv-delivered-free-tier");
    expect(waiver.reason).toContain(`Retired curated entry ${advisory}`);
    expect(FREE_TIER_PROMISES.map((promise) => promise.advisory)).toContain(advisory);
    expect(checkKnownDependencyCVEs({ ws: "7.4.5" }).map((finding) => finding.id)).not.toContain(`DEP-${advisory}`);
  });

  it("dates each batch by the day it was recorded, and holds the helpers to taking that date as an argument", () => {
    const byDate = new Map<string, number>();
    for (const waiver of ADVISORY_WAIVERS) byDate.set(waiver.recorded, (byDate.get(waiver.recorded) ?? 0) + 1);
    // Existing waivers keep the dates they carried; a batch added later carries its own.
    expect([...byDate.keys()].sort()).toEqual(["2026-10-22", "2026-10-23", "2026-10-30", "2026-12-02", "2026-12-24", "2026-12-31"]);
    expect(byDate.get("2026-12-02")).toBe(1);
    expect(ADVISORY_WAIVERS.find((waiver) => waiver.recorded === "2026-12-02")?.advisory).toBe("GHSA-37g9-w4hg-h9qr");
    // A helper with a date written into it stamps every later waiver with that date.
    const source = readFileSync(fileURLToPath(new URL("./advisory-waivers.ts", import.meta.url)), "utf8");
    expect(source.match(/\brecorded:\s*"\d{4}-\d{2}-\d{2}"/g) ?? []).toEqual([]);
  });
});

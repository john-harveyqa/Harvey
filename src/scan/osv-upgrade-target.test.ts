import { describe, expect, it } from "vitest";
import { osvRemediation, upgradeTarget, type OsvAffectedPackage } from "./osv-remediation.js";

// GitLab #1543: the free report's per-package rollup names one upgrade release for several
// advisories. A Finding carries each advisory's fix only as the sentence osvRemediation wrote, so
// upgradeTarget reads that sentence back. These tests feed it the REAL osvRemediation output, so a
// reworded fix sentence fails here instead of silently turning every rollup into "no upgrade stated".
const lines = (...fixes: [string, string][]): OsvAffectedPackage[] => [{
  package: { name: "next", ecosystem: "npm" },
  ranges: [{ type: "SEMVER", events: fixes.flatMap(([introduced, fixed]) => [{ introduced }, { fixed }]) }],
}];
const fixFor = (affected: OsvAffectedPackage[], installed = "14.2.35"): string => osvRemediation("next", installed, "GHSA-test", affected, "npm").fix;

describe("upgradeTarget (#1543)", () => {
  it("reads the one fix a single-fix advisory names", () => {
    const fix = fixFor(lines(["0", "15.5.16"]));
    expect(fix).toContain("Upgrade next from 14.2.35 to 15.5.16, a published fix");
    expect(upgradeTarget([fix])).toEqual({ release: "15.5.16", basis: "every-advisory" });
  });

  it("reads the nearest fix and the later lines' fixes of a multi-line advisory", () => {
    const fix = fixFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]));
    expect(fix).toContain("to 15.5.16 (15.x line), or to a later line's fix: 16.2.5 (16.x line)");
    expect(upgradeTarget([fix])).toEqual({ release: "15.5.16", basis: "every-advisory" });
  });

  it("names the lowest release EVERY advisory lists, and says so", () => {
    const a = fixFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]));
    const c = fixFor(lines(["0", "15.5.20"], ["16.0.0", "16.2.5"]));
    expect(upgradeTarget([a, c])).toEqual({ release: "16.2.5", basis: "every-advisory" });
  });

  it("falls back to the highest nearest fix when no release is shared, and labels it as that", () => {
    const a = fixFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]));
    const b = fixFor(lines(["0", "15.5.28"], ["16.0.0", "16.4.1"]));
    // 15.5.28 sits between a's fixes, outside both of a's affected intervals, so a's own range establishes it.
    expect(upgradeTarget([a, b])).toEqual({ release: "15.5.28", basis: "highest-nearest", outside: 2 });
    expect(upgradeTarget([b, a])).toEqual({ release: "15.5.28", basis: "highest-nearest", outside: 2 });
  });

  it("does not count an advisory whose affected range contains the release (#1565)", () => {
    const a = fixFor(lines(["0", "15.5.16"], ["15.5.20", "15.5.30"]));
    const b = fixFor(lines(["0", "15.5.28"]));
    const c = fixFor(lines(["0", "15.5.28"], ["16.0.0", "16.1.0"]));
    expect(a).toContain("{< 15.5.16} {>= 15.5.20 < 15.5.30}");
    expect(upgradeTarget([a, b, c])).toEqual({ release: "15.5.28", basis: "highest-nearest", outside: 2 });
  });

  it("reads inclusive, open-ended, whole-line and explicitly listed affected terms, and never counts a range it cannot read in full", () => {
    // One advisory whose stated range is replaced by `terms`, beside one that names 15.5.28 as its nearest fix:
    // 15.5.28 is the target, and the other advisory counts only if `terms` read in full and exclude it.
    const withTerms = (terms: string): string => fixFor(lines(["0", "15.5.16"])).replace(/\{< 15\.5\.16\}/, terms);
    const named = fixFor(lines(["0", "15.5.28"]));
    const outside = (terms: string): number => (upgradeTarget([withTerms(terms), named]) as { outside: number }).outside;
    expect(outside("{>= 15.5.20 <= 15.5.28}")).toBe(1);
    expect(outside("{>= 15.5.20 < 15.5.28}")).toBe(2);
    expect(outside("{>= 15.5.29}")).toBe(2);
    expect(outside("{every version}")).toBe(1);
    expect(outside("{< 15.5.16} {exactly 15.5.28}")).toBe(1);
    expect(outside("{< 15.5.16} {exactly 15.5.31}")).toBe(2);
    expect(outside("{< not-a-version}")).toBe(1);
    expect(outside("{surprise}")).toBe(1);
  });

  // The affected-range sentence is what lets the rollup say a release is outside an advisory it does not
  // list it for. It also records an explicitly listed affected version no interval covers.
  it("writes an explicitly listed affected version no interval covers into the sentence, so the release is not counted outside it (#1565)", () => {
    const affected: OsvAffectedPackage[] = [{
      package: { name: "next", ecosystem: "npm" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "15.5.16" }] }],
      versions: ["14.2.35", "15.5.28"],
    }];
    const fix = osvRemediation("next", "14.2.35", "GHSA-x", affected, "npm").fix;
    expect(fix).toContain("Affected SEMVER range: {< 15.5.16} {exactly 15.5.28}.");
    expect(upgradeTarget([fix, fixFor(lines(["0", "15.5.28"]))])).toEqual({ release: "15.5.28", basis: "highest-nearest", outside: 1 });
  });

  // M2c (#1565 verification): the advisory lists the release as a LATER line's fix, not its nearest one,
  // as a 14.2.35 / 15.5.28 backport pair does. Without a stated range (the sentence an older producer
  // wrote) the published-fix list is the only proof, and it must count every list that names the release.
  describe("an advisory that lists the release as a later line's fix", () => {
    const backport = fixFor(lines(["0", "14.2.35"], ["15.0.0", "15.5.28"]), "14.2.5");
    const nearest = fixFor(lines(["0", "15.5.28"]), "14.2.5");
    const elsewhere = fixFor(lines(["0", "15.5.20"], ["16.0.0", "16.0.5"]), "14.2.5");
    const unstated = (fix: string): string => fix.replace(/ Affected SEMVER range: (?:\{[^}]*\} ?)+\./, "");

    it("counts it, from the range its sentence states", () => {
      expect(backport).toContain("to 14.2.35 (14.x line), or to a later line's fix: 15.5.28 (15.x line)");
      expect(upgradeTarget([backport, nearest, elsewhere])).toEqual({ release: "15.5.28", basis: "highest-nearest", outside: 3 });
    });

    it("counts it from the published-fix list alone when no range is stated", () => {
      expect(unstated(backport)).not.toContain("Affected SEMVER range");
      expect(upgradeTarget([unstated(backport), unstated(nearest), unstated(elsewhere)])).toEqual({ release: "15.5.28", basis: "highest-nearest", outside: 2 });
    });
  });

  it("states no release when any row names no concrete fix", () => {
    const named = fixFor(lines(["0", "15.5.16"]));
    const unavailable = fixFor(lines(["0", "15.5.16"]), "not-a-version");
    expect(unavailable).toContain("A safe concrete upgrade cannot be established");
    expect(upgradeTarget([named, unavailable])).toBeUndefined();
    expect(upgradeTarget(["Declare next at a version outside every affected range of GHSA-x (OSV fix boundaries: 15.5.28), and commit a lockfile so the version that resolves is auditable."])).toBeUndefined();
    expect(upgradeTarget([])).toBeUndefined();
  });
});

import { describe, expect, it } from "vitest";
import type { AffectedRange } from "../findings.js";
import { osvRemediation, upgradeTarget, type OsvAffectedPackage, type RemediationRow } from "./osv-remediation.js";

// GitLab #1543: the free report's per-package rollup names one upgrade release for several
// advisories. A Finding carries each advisory's fix as the sentence osvRemediation wrote and (GitLab
// #1576) its affected range as a structured field, so upgradeTarget reads both back. These tests feed it
// the REAL osvRemediation output, so a reworded fix sentence fails here instead of silently turning every
// rollup into "no upgrade stated".
const lines = (...fixes: [string, string][]): OsvAffectedPackage[] => [{
  package: { name: "next", ecosystem: "npm" },
  ranges: [{ type: "SEMVER", events: fixes.flatMap(([introduced, fixed]) => [{ introduced }, { fixed }]) }],
}];
const rowFor = (affected: OsvAffectedPackage[], installed = "14.2.35"): RemediationRow => {
  const { fix, affectedRange } = osvRemediation("next", installed, "GHSA-test", affected, "npm");
  return { fix, ...(affectedRange ? { affectedRange } : {}) };
};
const fixFor = (affected: OsvAffectedPackage[], installed = "14.2.35"): string => rowFor(affected, installed).fix;
const withRange = (row: RemediationRow, affectedRange: AffectedRange): RemediationRow => ({ fix: row.fix, affectedRange });
const noRange = (row: RemediationRow): RemediationRow => ({ fix: row.fix });

describe("upgradeTarget (#1543)", () => {
  it("reads the one fix a single-fix advisory names", () => {
    const row = rowFor(lines(["0", "15.5.16"]));
    expect(row.fix).toContain("Upgrade next from 14.2.35 to 15.5.16, a published fix");
    expect(upgradeTarget([row])).toEqual({ release: "15.5.16", basis: "every-advisory" });
  });

  it("reads the nearest fix and the later lines' fixes of a multi-line advisory", () => {
    const row = rowFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]));
    expect(row.fix).toContain("to 15.5.16 (15.x line), or to a later line's fix: 16.2.5 (16.x line)");
    expect(upgradeTarget([row])).toEqual({ release: "15.5.16", basis: "every-advisory" });
  });

  it("names the lowest release EVERY advisory lists, and says so", () => {
    const a = rowFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]));
    const c = rowFor(lines(["0", "15.5.20"], ["16.0.0", "16.2.5"]));
    expect(upgradeTarget([a, c])).toEqual({ release: "16.2.5", basis: "every-advisory" });
  });

  it("falls back to a fix the ranges establish when no release is shared, and labels it as that", () => {
    const a = rowFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]));
    const b = rowFor(lines(["0", "15.5.28"], ["16.0.0", "16.4.1"]));
    // 15.5.28 sits between a's fixes, outside both of a's affected intervals, so a's own range establishes it.
    expect(upgradeTarget([a, b])).toEqual({ release: "15.5.28", basis: "ranges", outside: 2, inside: 0 });
    expect(upgradeTarget([b, a])).toEqual({ release: "15.5.28", basis: "ranges", outside: 2, inside: 0 });
  });

  // GitLab #1576: the nearest fix is not always the best one to name. When one advisory's own range
  // contains it, a later published fix every range excludes is named instead of a release known affected.
  it("names a later fix that every stated range excludes instead of one an advisory's range contains (#1565, #1576)", () => {
    const a = rowFor(lines(["0", "15.5.16"], ["15.5.20", "15.5.30"]));
    const b = rowFor(lines(["0", "15.5.28"]));
    const c = rowFor(lines(["0", "15.5.28"], ["16.0.0", "16.1.0"]));
    expect(a.affectedRange).toEqual({ package: "next", intervals: [{ to: "15.5.16" }, { from: "15.5.20", to: "15.5.30" }], versions: [] });
    expect(upgradeTarget([a, b, c])).toEqual({ release: "15.5.30", basis: "ranges", outside: 3, inside: 0 });
  });

  it("reports an advisory whose range contains the only candidate as INSIDE, never as merely not shown (#1576)", () => {
    // a's second interval is open-ended, so every release from 15.5.20 up stays affected by it.
    const a = rowFor(lines(["0", "15.5.16"]));
    const open = withRange(a, { package: "next", intervals: [{ to: "15.5.16" }, { from: "15.5.20" }], versions: [] });
    const b = rowFor(lines(["0", "15.5.28"]));
    expect(upgradeTarget([open, b])).toEqual({ release: "15.5.28", basis: "ranges", outside: 1, inside: 1 });
    // Without the range the same advisory is only "not shown": the distinction the inside count carries.
    expect(upgradeTarget([noRange(open), b])).toEqual({ release: "15.5.28", basis: "ranges", outside: 1, inside: 0 });
  });

  it("reads inclusive, open-ended, whole-line and explicitly listed affected terms, and never counts a range it cannot read in full", () => {
    // One advisory whose stated range is replaced by `range`, beside one that names 15.5.28 as its nearest fix:
    // 15.5.28 is the target; the other advisory is outside only if `range` reads in full and excludes it.
    const base = rowFor(lines(["0", "15.5.16"]));
    const named = rowFor(lines(["0", "15.5.28"]));
    const tally = (intervals: AffectedRange["intervals"], versions: string[] = []): [number, number] => {
      const result = upgradeTarget([withRange(base, { package: "next", intervals, versions }), named]) as { outside: number; inside: number };
      return [result.outside, result.inside];
    };
    expect(tally([{ from: "15.5.20", to: "15.5.28", inclusive: true }])).toEqual([1, 1]);
    expect(tally([{ from: "15.5.20", to: "15.5.28" }])).toEqual([2, 0]);
    expect(tally([{ from: "15.5.29" }])).toEqual([2, 0]);
    expect(tally([{}])).toEqual([1, 1]);
    expect(tally([{ to: "15.5.16" }], ["15.5.28"])).toEqual([1, 1]);
    expect(tally([{ to: "15.5.16" }], ["15.5.31"])).toEqual([2, 0]);
    expect(tally([{ to: "not-a-version" }])).toEqual([1, 0]);
  });

  // The affected range is what lets the rollup say a release is outside an advisory it does not list it
  // for. It also records an explicitly listed affected version no interval covers.
  it("records an explicitly listed affected version no interval covers, so the release is not counted outside it (#1565)", () => {
    const affected: OsvAffectedPackage[] = [{
      package: { name: "next", ecosystem: "npm" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "15.5.16" }] }],
      versions: ["14.2.35", "15.5.28"],
    }];
    const row = rowFor(affected);
    expect(row.affectedRange).toEqual({ package: "next", intervals: [{ to: "15.5.16" }], versions: ["15.5.28"] });
    expect(row.fix).not.toContain("Affected SEMVER range");
    expect(upgradeTarget([row, rowFor(lines(["0", "15.5.28"]))])).toEqual({ release: "15.5.28", basis: "ranges", outside: 1, inside: 1 });
  });

  // M2c (#1565 verification): the advisory lists the release as a LATER line's fix, not its nearest one,
  // as a 14.2.35 / 15.5.28 backport pair does. Without a stated range the published-fix list is the only
  // proof, and it must count every list that names the release.
  describe("an advisory that lists the release as a later line's fix", () => {
    const backport = rowFor(lines(["0", "14.2.35"], ["15.0.0", "15.5.28"]), "14.2.5");
    const nearest = rowFor(lines(["0", "15.5.28"]), "14.2.5");
    const elsewhere = rowFor(lines(["0", "15.5.20"], ["16.0.0", "16.0.5"]), "14.2.5");

    it("counts it, from the range its row states", () => {
      expect(backport.fix).toContain("to 14.2.35 (14.x line), or to a later line's fix: 15.5.28 (15.x line)");
      expect(upgradeTarget([backport, nearest, elsewhere])).toEqual({ release: "15.5.28", basis: "ranges", outside: 3, inside: 0 });
    });

    it("counts it from the published-fix list alone when no range is stated", () => {
      expect(upgradeTarget([noRange(backport), noRange(nearest), noRange(elsewhere)])).toEqual({ release: "15.5.28", basis: "ranges", outside: 2, inside: 0 });
    });
  });

  it("states no release when any row names no concrete fix", () => {
    const named = rowFor(lines(["0", "15.5.16"]));
    const unavailable = rowFor(lines(["0", "15.5.16"]), "not-a-version");
    expect(unavailable.fix).toContain("A safe concrete upgrade cannot be established");
    expect(unavailable.affectedRange).toBeUndefined();
    expect(upgradeTarget([named, unavailable])).toBeUndefined();
    expect(upgradeTarget([{ fix: "Declare next at a version outside every affected range of GHSA-x (OSV fix boundaries: 15.5.28), and commit a lockfile so the version that resolves is auditable." }])).toBeUndefined();
    expect(upgradeTarget([])).toBeUndefined();
  });
});

// GitLab #1576 item 3: the range is data, not prose, so the fix text never carries machine notation.
describe("affected range as a structured field (#1576)", () => {
  it("never writes brace notation into the fix text", () => {
    for (const row of [rowFor(lines(["0", "15.5.16"])), rowFor(lines(["0", "15.5.16"], ["16.0.0", "16.2.5"]))]) {
      expect(row.fix).not.toMatch(/[{}]|Affected SEMVER/);
    }
  });
});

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
    expect(upgradeTarget([a, b])).toEqual({ release: "15.5.28", basis: "highest-nearest" });
    expect(upgradeTarget([b, a])).toEqual({ release: "15.5.28", basis: "highest-nearest" });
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

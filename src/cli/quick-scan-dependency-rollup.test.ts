import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { buildQuickScanReport, computeGrade, selectFreeFindings, selectGradedFindings } from "../quick-scan.js";
import { isDependencyAdvisoryRow } from "../quick-scan-dependency-rollup.js";
import { BERRY_DISCLOSURE } from "../scan/lockfile-artifact-source.js";
import { instanceSource, instanceVersion } from "../scan/dep-review-queue.js";
import { EXACT_PIN_UNCHECKED, osvRemediation, type OsvAffectedPackage } from "../scan/osv-remediation.js";
import { render, renderDependencyRollups } from "./quick-scan.js";

// GitLab #1543 (operator ruling 2026-10-23): dependency advisories reach the free report with their
// real severity, rolled up per package, dev dependencies labelled, every row still in the full
// export, and the hygiene grade untouched. The rows here are the calibration target's REAL dependency
// rows (dry-run/findings.json, produced by the shipping detectors from the committed snapshots), not
// hand-built ones, so a reworded producer sentence or a changed row shape fails these tests.
const FINDINGS = JSON.parse(readFileSync(new URL("../../dry-run/findings.json", import.meta.url), "utf8")) as Finding[];
const freeAdvisories = selectFreeFindings(FINDINGS).filter(isDependencyAdvisoryRow);
const report = buildQuickScanReport(FINDINGS);
const text = render(report);

// The review queue's own record of which instances are dev-only, read independently of the rollup.
const devOnlyById = new Map(FINDINGS.flatMap((f) => (f.dependencyReviewQueue?.groups ?? []).flatMap((g) => g.instances.map((i) => [i.findingId, i.devOnly] as const))));

describe("dependency advisories in the free report (#1543)", () => {
  it("has real advisory rows to roll up on the calibration target, so the assertions below are not vacuous", () => {
    expect(freeAdvisories.length).toBeGreaterThan(100);
    expect(report.dependencyRollups.length).toBeGreaterThan(10);
    expect(report.dependencyRollups.length).toBeLessThan(freeAdvisories.length);
  });

  describe("label: the advisory's own severity, with a note that the grade does not move", () => {
    it("prints a Critical advisory as [Critical], never [Info]", () => {
      const critical = report.dependencyRollups.find((r) => r.worstSeverity === "Critical");
      expect(critical).toBeDefined();
      expect(text).toContain(`[Critical] ${critical!.package}@${critical!.version}`);
      expect(text).not.toMatch(/\[Info\] \S+@\d/);
      for (const rollup of report.dependencyRollups) expect(text).toContain(`[${rollup.worstSeverity}] ${rollup.package}@${rollup.version}`);
    });

    it("each rollup's label is the worst severity among the advisories it carries, and its counts add up", () => {
      for (const rollup of report.dependencyRollups) {
        const severities = rollup.advisories.map((a) => a.severity);
        const rank = ["Critical", "High", "Medium", "Low", "Perf", "Info", "Watch"];
        expect(rollup.worstSeverity).toBe(rank.find((s) => severities.includes(s as never)));
        expect(Object.values(rollup.severityCounts).reduce((a, b) => a + b, 0)).toBe(rollup.advisoryCount);
        expect(rollup.advisories).toHaveLength(rollup.advisoryCount);
      }
    });

    it("states in the section that dependency findings do not move the hygiene grade", () => {
      const section = renderDependencyRollups(report.dependencyRollups).join("\n").replace(/\s+/g, " ");
      expect(section).toContain("Dependency advisories — reported, not graded");
      expect(section).toContain("Dependency findings do not move your hygiene grade");
    });

    it("leaves the grade, score, counts, categories and teaser exactly as they are without the dependency rows", () => {
      const withoutDependencies = FINDINGS.filter((f) => !freeAdvisories.includes(f));
      const a = buildQuickScanReport(FINDINGS);
      const b = buildQuickScanReport(withoutDependencies);
      for (const key of ["grade", "score", "total", "countsBySeverity", "categories", "sample"] as const) expect(a[key]).toEqual(b[key]);
      expect({ grade: a.grade, score: a.score }).toEqual(computeGrade(selectGradedFindings(FINDINGS)));
      // The calibration target is already at the floor (F, 0/100), so also pin a grade that is not: one
      // High graded alone is a B, and a hundred Critical dependency rows beside it must leave it a B.
      const high = selectGradedFindings(FINDINGS).find((f) => f.severity === "High")!;
      const alone = buildQuickScanReport([high]);
      expect({ grade: alone.grade, score: alone.score }).toEqual({ grade: "B", score: 80 });
      const beside = buildQuickScanReport([high, ...freeAdvisories.filter((f) => f.severity === "Critical").slice(0, 100)]);
      expect({ grade: beside.grade, score: beside.score, total: beside.total }).toEqual({ grade: "B", score: 80, total: 1 });
      expect(beside.dependencyRollups.length).toBeGreaterThan(0);
    });
  });

  describe("volume: one block per package, every advisory row kept", () => {
    it("moves each free advisory row out of `informational` and into exactly one rollup", () => {
      const rolled = report.dependencyRollups.flatMap((r) => r.advisories.map((a) => a.id));
      expect(rolled.slice().sort()).toEqual(freeAdvisories.map((f) => f.id).sort());
      expect(new Set(rolled).size).toBe(rolled.length);
      expect(report.informational.filter((f) => rolled.includes(f.id))).toEqual([]);
    });

    it("keeps the coverage-disclosure rows that name no package as rows of their own", () => {
      for (const id of ["DEP-OSV-00", "DEP-OSVQ-00"]) expect(report.informational.map((f) => f.id)).toContain(id);
    });

    it("keeps the same package version in two lockfiles as two rollups, each with only its own lockfile's rows", () => {
      // GitLab #1542: a nested root's curated row is located at its manifest but states the lockfile it
      // was resolved from; that lockfile is its source, the same rule the rollup and review queue apply.
      const sourceOf = (id: string): string => instanceSource(freeAdvisories.find((f) => f.id === id)!);
      for (const rollup of report.dependencyRollups) {
        expect(new Set(rollup.advisories.map((a) => sourceOf(a.id)))).toEqual(new Set([rollup.source]));
      }
      const twice = report.dependencyRollups.filter((r) => report.dependencyRollups.some((o) => o !== r && o.package === r.package && o.version === r.version));
      expect(twice.length).toBeGreaterThanOrEqual(2);
    });

    it("carries every advisory row of every rollup in the JSON report, fix withheld until unlock", () => {
      const json = JSON.parse(JSON.stringify(report)) as typeof report;
      expect(json.dependencyRollups.reduce((sum, r) => sum + r.advisories.length, 0)).toBe(freeAdvisories.length);
      expect(json.dependencyRollups.every((r) => r.advisories.every((a) => a.fix === undefined))).toBe(true);
      const unlocked = buildQuickScanReport(FINDINGS, { unlocked: true });
      expect(unlocked.dependencyRollups.every((r) => r.advisories.every((a) => typeof a.fix === "string" && a.fix.length > 0))).toBe(true);
    });

    it("discloses the rollup in the rendered report: how many advisories, across how many packages, and where the rows are", () => {
      const section = renderDependencyRollups(report.dependencyRollups).join("\n").replace(/\s+/g, " ");
      expect(section).toContain(`${freeAdvisories.length} advisories across ${report.dependencyRollups.length} package versions`);
      expect(section).toContain("Every advisory is one row in the --json output and in the paid report; none is dropped");
    });

    it("renders far fewer dependency lines than rows, and each package block once", () => {
      const lines = renderDependencyRollups(report.dependencyRollups);
      expect(lines.length).toBeLessThan(freeAdvisories.length * 3);
      for (const rollup of report.dependencyRollups) {
        const headline = lines.filter((l) => l.startsWith(`    [${rollup.worstSeverity}] ${rollup.package}@${rollup.version}`) && l.includes(`${rollup.advisoryCount} advisor`));
        expect(headline.length).toBeGreaterThanOrEqual(1);
      }
    });

    it("names an upgrade release the advisories' own fixes support, or says none is stated", () => {
      const named = report.dependencyRollups.find((r) => r.upgrade?.basis === "ranges");
      expect(named).toBeDefined();
      const block = renderDependencyRollups([named!]).join("\n").replace(/\s+/g, " ");
      expect(block).toContain(`Upgrade to ${named!.upgrade!.release}`);
      expect(block).toMatch(/outside the affected range of (all )?\d+/);
      expect(block).not.toMatch(/at least/i);
      expect(block).toContain("Re-scan after upgrading");
      const unnamed = report.dependencyRollups.find((r) => r.upgrade === undefined);
      expect(unnamed).toBeDefined();
      expect(renderDependencyRollups([unnamed!]).join("\n").replace(/\s+/g, " ")).toMatch(/No upgrade release is stated for (these \d+ advisories|this advisory); the fix/);
    });
  });

  // GitLab #1565: "Upgrade to at least 15.5.28" claimed a lower bound; next 16.0.0 is still affected by
  // most of next@14.2.5's advisories. Two advisories share a 15.x/16.x shape: one fixes 15.5.16 and 16.2.5,
  // the other 15.5.28 and 16.4.1, so no release is in both lists and the rollup falls back to the highest
  // nearest fix, 15.5.28. Each advisory's own affected range then decides whether that release is outside it.
  describe("the line the rollup states about the upgrade release (#1565)", () => {
    const base = freeAdvisories[0]!;
    const dependency = base.dependency!;
    const version = instanceVersion(base);
    const affected = (...fixes: [string, string][]): OsvAffectedPackage[] => [{
      package: { name: dependency, ecosystem: "npm" },
      ranges: [{ type: "SEMVER", events: fixes.flatMap(([introduced, fixed]) => [{ introduced }, { fixed }]) }],
    }];
    const rollupOf = (...ranges: [string, string][][]) => {
      const rows: Finding[] = ranges.map((r, i) => ({ ...base, id: `TEST-1565-${i}`, ...osvRemediation(dependency, "14.2.5", `GHSA-${i}`, affected(...r), "npm") }));
      return buildQuickScanReport(rows).dependencyRollups.find((r) => r.package === dependency && r.version === version)!;
    };
    const text = (rollup: ReturnType<typeof rollupOf>): string => renderDependencyRollups([rollup]).join("\n").replace(/\s+/g, " ");

    it("says the release is outside every advisory's affected range when each range proves it, and keeps the re-scan line", () => {
      const rollup = rollupOf([["0", "15.5.16"], ["16.0.0", "16.2.5"]], [["0", "15.5.28"], ["16.0.0", "16.4.1"]]);
      expect(rollup.advisoryCount).toBe(2);
      expect(rollup.upgrade).toEqual({ release: "15.5.28", basis: "ranges", outside: 2, inside: 0 });
      expect(text(rollup)).toContain("Upgrade to 15.5.28: it is outside the affected range of both advisories. Re-scan after upgrading");
      expect(text(rollup)).not.toMatch(/at least|not shown to be/i);
    });

    it("names the later fix every range excludes, and says 'all 3' for three advisories (#1576)", () => {
      const rollup = rollupOf([["0", "15.5.16"], ["15.5.20", "15.5.30"]], [["0", "15.5.28"]], [["0", "15.5.28"]]);
      expect(rollup.upgrade).toEqual({ release: "15.5.30", basis: "ranges", outside: 3, inside: 0 });
      expect(text(rollup)).toContain("Upgrade to 15.5.30: it is outside the affected range of all 3 advisories. Re-scan after upgrading");
    });

    it("hedges, naming the advisory whose range contains the release, when no fix is outside every range (#1576)", () => {
      const open: OsvAffectedPackage[] = [{ package: { name: dependency, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "15.5.16" }, { introduced: "15.5.20" }] }] }];
      const rows: Finding[] = [
        { ...base, id: "TEST-1576-0", ...osvRemediation(dependency, "14.2.5", "GHSA-0", open, "npm") },
        { ...base, id: "TEST-1576-1", ...osvRemediation(dependency, "14.2.5", "GHSA-1", affected(["0", "15.5.28"]), "npm") },
        { ...base, id: "TEST-1576-2", ...osvRemediation(dependency, "14.2.5", "GHSA-2", affected(["0", "15.5.28"]), "npm") },
      ];
      const rollup = buildQuickScanReport(rows).dependencyRollups.find((r) => r.package === dependency && r.version === version)!;
      expect(rollup.upgrade).toEqual({ release: "15.5.28", basis: "ranges", outside: 2, inside: 1 });
      expect(text(rollup)).toContain("It is outside the affected range of 2 of them, but INSIDE the affected range of 1 of them, so that advisory still affects it");
      expect(text(rollup)).toContain("do not read it as \"this version or later\"");
      expect(text(rollup)).not.toMatch(/at least|not shown to be/i);
    });
  });

  describe("dev dependencies stay in, labelled", () => {
    it("labels exactly the rollups whose every advisory the review queue proved dev-only", () => {
      const labelled = report.dependencyRollups.filter((r) => r.devStatus === "dev-only");
      expect(labelled.length).toBeGreaterThan(0);
      expect(labelled.length).toBeLessThan(report.dependencyRollups.length);
      for (const rollup of report.dependencyRollups) {
        const proven = rollup.advisories.every((a) => devOnlyById.get(a.id) === true);
        expect(rollup.devStatus === "dev-only").toBe(proven);
        const headline = renderDependencyRollups([rollup]).find((l) => l.startsWith("    ["))!;
        expect(headline.includes("(dev dependency)")).toBe(proven);
        // #1566 (e), (f): a lockfile-proven dev row says the lockfile proved it, and carries that basis as
        // data. The manifest note's "with no lockfile" would be false on it.
        expect(rollup.devBasis).toBe(proven ? "lockfile" : undefined);
        const rendered = renderDependencyRollups([rollup]).join("\n").replace(/\s+/g, " ");
        expect(rendered.includes("Dev dependency: the lockfile records it as reachable only through devDependencies.")).toBe(proven);
        expect(rendered).not.toContain("with no lockfile, whether anything else pulls it into production is not established");
      }
    });

    it("keeps a dev-only advisory in the free report rather than dropping it", () => {
      const devRows = freeAdvisories.filter((f) => devOnlyById.get(f.id) === true);
      expect(devRows.length).toBeGreaterThan(0);
      const rolled = new Set(report.dependencyRollups.flatMap((r) => r.advisories.map((a) => a.id)));
      for (const row of devRows) expect(rolled.has(row.id)).toBe(true);
    });

    it("labels nothing when no review queue vouches for the lockfile", () => {
      const noQueue = buildQuickScanReport(FINDINGS.filter((f) => f.id !== "DEP-REVIEW-00"));
      expect(noQueue.dependencyRollups.some((r) => r.devStatus === "dev-only")).toBe(false);
      expect(renderDependencyRollups(noQueue.dependencyRollups).join("\n")).not.toContain("(dev dependency)");
    });
  });

  describe("provenance caveats the free report would otherwise hide", () => {
    it("marks a package whose rows rest on an uncompared Yarn Berry checksum, with the row's own sentence", () => {
      const berryRows = freeAdvisories.filter((f) => f.evidence.includes(BERRY_DISCLOSURE));
      expect(berryRows.length).toBeGreaterThan(0);
      const berry = report.dependencyRollups.filter((r) => r.provenanceCaveats.some((c) => c.kind === "yarn-berry-checksum-not-compared"));
      expect(berry.flatMap((r) => r.advisories.map((a) => a.id)).sort()).toEqual(berryRows.map((f) => f.id).sort());
      const block = renderDependencyRollups(berry).join("\n").replace(/\s+/g, " ");
      expect(block).toContain("checksum not compared with the npm registry's");
      expect(block).toContain(BERRY_DISCLOSURE);
    });

    it("marks a package whose rows rest on an exact pin with no lockfile, with the row's own sentence", () => {
      const pinnedRows = freeAdvisories.filter((f) => f.evidence.includes(EXACT_PIN_UNCHECKED));
      expect(pinnedRows.length).toBeGreaterThan(0);
      const pinned = report.dependencyRollups.filter((r) => r.provenanceCaveats.some((c) => c.kind === "exact-pin-no-provenance-check"));
      // A curated row of the same package and root carries no such sentence (GitLab #3255 curated next advisories, drawn
      // at exact pins with no lockfile), so it sits in the rollup beside the caveat and the caveat counts only the rows
      // that carry the sentence.
      const pinnedIds = pinned.flatMap((r) => r.advisories.map((a) => a.id)).sort();
      const sentenceIds = new Set(pinnedRows.map((f) => f.id));
      const extra = pinnedIds.filter((id) => !sentenceIds.has(id));
      expect([...sentenceIds].filter((id) => !pinnedIds.includes(id))).toEqual([]);
      expect(extra.filter((id) => !/^DEP-(CVE|GHSA)-/.test(id))).toEqual([]);
      const pinnedPackages = new Set(pinnedRows.map((f) => `${f.location}`));
      expect(freeAdvisories.filter((f) => extra.includes(f.id)).filter((f) => !pinnedPackages.has(f.location))).toEqual([]);
      for (const rollup of pinned) {
        const caveat = rollup.provenanceCaveats.find((c) => c.kind === "exact-pin-no-provenance-check");
        expect(caveat, `${rollup.package}@${rollup.version} ${rollup.source}`).toMatchObject({ rows: rollup.advisories.filter((a) => sentenceIds.has(a.id)).length });
      }
      const block = renderDependencyRollups(pinned).join("\n").replace(/\s+/g, " ");
      expect(block).toContain("pinned version, no provenance check possible");
      expect(block).toContain(EXACT_PIN_UNCHECKED.replace(/\.$/, ""));
    });

    it("prints no caveat for a package whose rows matched the registry's published integrity", () => {
      const matched = report.dependencyRollups.filter((r) => r.advisories.every((a) => {
        const row = freeAdvisories.find((f) => f.id === a.id)!;
        return row.evidence.includes("its recorded integrity equals the npm registry's published dist.integrity");
      }));
      expect(matched.length).toBeGreaterThan(0);
      for (const rollup of matched) {
        expect(rollup.provenanceCaveats).toEqual([]);
        expect(renderDependencyRollups([rollup]).join("\n")).not.toContain("Provenance caveat");
      }
    });
  });

  describe("dependency rows that are not per-package advisories", () => {
    it("print their own severity in the informational section, so a runtime-version Critical is not an [Info]", () => {
      const php = report.informational.find((f) => f.id === "RUNTIME-PHP-CVE")!;
      expect(php.severity).toBe("Critical");
      expect(text).toContain(`[Critical] ${php.title}`);
      const disclosure = report.informational.find((f) => f.id === "DEP-OSV-00")!;
      expect(text).toContain(`[${disclosure.severity}] ${disclosure.title}`);
    });

    it("keeps [Info] for the other ungraded classes", () => {
      const license = FINDINGS.find((f) => f.category === "License compliance" && f.precisionTier === "high")!;
      expect(text).toContain(`[Info] ${license.title}`);
    });
  });
});

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { buildQuickScanReport } from "../quick-scan.js";
import { inventoryOsvInputs } from "../scan/dependencies.js";
import type { OsvVulnerability } from "../scan/dependencies.js";
import { checkManifestOsvAdvisories, lockfileLessManifests, type ManifestAdvisorySource } from "../scan/manifest-osv.js";
import { MechanicalScanContext } from "../scan/mechanical-context.js";
import { renderDependencyRollups } from "./quick-scan.js";

// GitLab #1558 and #1559: a lockfile-less manifest's exact pins reach the free report through the
// real producer (lockfileLessManifests -> checkManifestOsvAdvisories -> buildQuickScanReport -> the
// renderer), so the dev label and the upgrade line are asserted on the rendered text, not on a helper.
const advisory = (id: string, pkg: string, ...ranges: Record<string, string>[][]): OsvVulnerability => ({
  id, summary: `${id} summary`, details: "details.", database_specific: { severity: "HIGH" },
  affected: [{ package: { name: pkg, ecosystem: "npm" }, ranges: ranges.map((events) => ({ type: "SEMVER", events })) }],
});

const ADVISORIES: Record<string, OsvVulnerability[]> = {
  "dev-only-pkg": [advisory("GHSA-dev-0001", "dev-only-pkg", [{ introduced: "0" }, { fixed: "2.0.0" }])],
  "both-pkg": [advisory("GHSA-both-0001", "both-pkg", [{ introduced: "0" }, { fixed: "2.0.0" }])],
  "runtime-pkg": [advisory("GHSA-run-0001", "runtime-pkg", [{ introduced: "0" }, { fixed: "2.0.0" }])],
  // An older line's fix (1.0.5) precedes the pin and must never be offered as the upgrade.
  "old-line-pkg": [advisory("GHSA-old-0001", "old-line-pkg", [{ introduced: "0" }, { fixed: "1.0.5" }, { introduced: "1.1.0" }, { fixed: "1.6.0" }])],
  // GHSA-xvch-5gv4-984h's shape (minimist): two release lines, each with its own fix.
  "two-line-pkg": [advisory("GHSA-two-0001", "two-line-pkg", [{ introduced: "0" }, { fixed: "0.2.4" }], [{ introduced: "1.0.0" }, { fixed: "1.2.6" }])],
  // Overlapping ranges in ONE advisory: 1.2.0 closes the first interval but sits inside the second.
  "overlap-pkg": [advisory("GHSA-ovl-0001", "overlap-pkg", [{ introduced: "0" }, { fixed: "1.2.0" }], [{ introduced: "1.1.0" }, { fixed: "1.6.0" }])],
  "unfixed-pkg": [advisory("GHSA-unf-0001", "unfixed-pkg", [{ introduced: "0" }])],
};

const source: ManifestAdvisorySource = {
  provenance: "controlled test source",
  async advisories(name) { return ADVISORIES[name] ?? []; },
  async dependencySpecs() { return {}; },
};

async function render(pkg: Record<string, unknown>): Promise<{ rows: Finding[]; text: string; rollups: ReturnType<typeof buildQuickScanReport>["dependencyRollups"] }> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-pin-rollup-"));
  try {
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "fx", ...pkg }));
    const context = new MechanicalScanContext(dir);
    try {
      const { manifests } = lockfileLessManifests(dir, inventoryOsvInputs(dir, context.paths));
      const rows = await checkManifestOsvAdvisories({ manifests, source, curatedFindings: [] });
      const report = buildQuickScanReport(rows);
      return { rows, rollups: report.dependencyRollups, text: renderDependencyRollups(report.dependencyRollups).join("\n").replace(/\s+/g, " ") };
    } finally { context.dispose(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// The headline of one package's block: from its "] name@version" up to the advisory count.
const block = (text: string, name: string): string => {
  const start = text.indexOf(`] ${name}@`);
  expect(start).toBeGreaterThanOrEqual(0);
  return text.slice(start, text.indexOf(" — ", start));
};

describe("lockfile-less exact pins in the free report", () => {
  it("labels a pin declared only under devDependencies as a dev dependency (#1558)", async () => {
    const { text, rollups } = await render({ devDependencies: { "dev-only-pkg": "1.5.0" } });
    expect(rollups.find((r) => r.package === "dev-only-pkg")?.devStatus).toBe("dev-only");
    expect(block(text, "dev-only-pkg")).toContain("dev-only-pkg@1.5.0 (dev dependency)");
    expect(text).toContain("Dev dependency: the manifest declares it only under devDependencies");
  });

  it("leaves a pin declared in BOTH dependencies and devDependencies unlabelled: runtime wins (#1558)", async () => {
    const { text, rollups } = await render({ dependencies: { "both-pkg": "1.5.0" }, devDependencies: { "both-pkg": "1.5.0" } });
    expect(rollups.find((r) => r.package === "both-pkg")?.devStatus).not.toBe("dev-only");
    expect(text).not.toContain("(dev dependency)");
  });

  it("leaves a package unlabelled when a devDependencies npm alias installs the same package as a runtime dependency: runtime wins (#1558)", async () => {
    const { text, rollups } = await render({ dependencies: { "both-pkg": "1.5.0" }, devDependencies: { "dev-alias": "npm:both-pkg@1.5.0" } });
    expect(rollups).toHaveLength(1);
    expect(rollups[0]?.advisoryCount).toBe(2);
    expect(rollups[0]?.devStatus).not.toBe("dev-only");
    expect(text).not.toContain("(dev dependency)");
  });

  it("queries the runtime spec when a name sits in both dependencies and devDependencies with different specs (#1558)", async () => {
    const { text, rollups } = await render({ dependencies: { "both-pkg": "1.5.0" }, devDependencies: { "both-pkg": "1.0.0" } });
    expect(rollups.map((r) => r.version)).toEqual(["1.5.0"]);
    expect(text).toContain("both-pkg@1.5.0");
    expect(text).not.toContain("both-pkg@1.0.0");
    expect(text).not.toContain("(dev dependency)");
  });

  it("leaves a runtime-only pin, and one in optionalDependencies, unlabelled (#1558)", async () => {
    const { text } = await render({ dependencies: { "runtime-pkg": "1.5.0" }, optionalDependencies: { "both-pkg": "1.5.0" }, devDependencies: { "both-pkg": "1.5.0" } });
    expect(text).toContain("runtime-pkg@1.5.0");
    expect(text).toContain("both-pkg@1.5.0");
    expect(text).not.toContain("(dev dependency)");
  });

  it("names the upgrade release for an exact pin whose advisory carries a fixed version, never an older line's (#1559)", async () => {
    const { text, rollups } = await render({ dependencies: { "runtime-pkg": "1.5.0", "old-line-pkg": "1.2.0" } });
    expect(rollups.find((r) => r.package === "runtime-pkg")?.upgrade).toEqual({ release: "2.0.0", basis: "every-advisory" });
    expect(rollups.find((r) => r.package === "runtime-pkg")?.upgrade?.basis).toBe("every-advisory");
    expect(text).toContain("Upgrade to 2.0.0.");
    expect(rollups.find((r) => r.package === "old-line-pkg")?.upgrade).toEqual({ release: "1.6.0", basis: "every-advisory" });
    expect(text).not.toContain("Upgrade to at least 1.0.5");
    expect(text).not.toContain("No upgrade release is stated");
  });

  it("names the nearest release outside EVERY affected range of the advisory, so a two-line advisory is not called a 'highest' fix (#1559)", async () => {
    const { text, rollups } = await render({ dependencies: { "two-line-pkg": "0.2.2" } });
    expect(rollups[0]?.upgrade).toEqual({ release: "0.2.4", basis: "every-advisory" });
    expect(text).toContain("Upgrade to 0.2.4.");
    expect(text).not.toMatch(/at least|the highest/);
  });

  it("never recommends a release the same advisory still affects, when its ranges overlap (#1559)", async () => {
    const { text, rollups } = await render({ dependencies: { "overlap-pkg": "1.0.0" } });
    expect(rollups[0]?.upgrade?.release).toBe("1.6.0");
    expect(text).not.toContain("1.2.0");
  });

  it("never calls a fix 'the highest' unless it is the highest of several advisories' nearest fixes (#1559)", async () => {
    const { rollups } = await render({ dependencies: { "two-line-pkg": "0.2.2" } });
    const wording = (advisoryCount: number): string => renderDependencyRollups([{ ...rollups[0]!, advisoryCount, upgrade: { release: "0.2.4", basis: "highest-nearest" } }]).join(" ").replace(/\s+/g, " ");
    expect(wording(1)).toContain("Upgrade to 0.2.4, the nearest fix this advisory names.");
    expect(wording(1)).not.toMatch(/highest|at least/);
    expect(wording(3)).toContain("Upgrade to at least 0.2.4, the highest of the nearest fixes the 3 advisories name.");
  });

  it("still says no upgrade release is stated when the advisory names no fixed version (#1559)", async () => {
    const { text, rollups } = await render({ dependencies: { "unfixed-pkg": "1.5.0" } });
    expect(rollups.find((r) => r.package === "unfixed-pkg")?.upgrade).toBeUndefined();
    expect(text).toContain("No upgrade release is stated for this advisory; the fix is in the paid report.");
  });
});

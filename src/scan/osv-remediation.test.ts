import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { parseOsvFindings, type OsvScanResult } from "./dependencies.js";
import { osvRemediation, upgradeTarget } from "./osv-remediation.js";
import type { RegistryIntegritySource } from "./registry-integrity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";

const FFLATE_FIXES = ["0.4.9", "0.5.4", "0.6.11", "0.7.5", "0.8.3"];

type TestRange = { type?: string; events?: { introduced?: string; fixed?: string; last_affected?: string; limit?: string }[] };

// fflate fetched from the npm registry with an integrity hash, as an ordinary lockfile records it, and
// the registry publishing that same hash (GitLab #1544).
const FIXTURE_REGISTRY: RegistryIntegritySource = { provenance: "read from the test registry", publishedIntegrity: async () => "sha512-fixture" };
const registryLock = (version: string) => (): string => JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/fflate": { version, resolved: `https://registry.npmjs.org/fflate/-/fflate-${version}.tgz`, integrity: "sha512-fixture" } } });

function report(version: string, ranges: TestRange[]): OsvScanResult {
  return {
    results: [{
      source: { path: "package-lock.json" },
      packages: [{
        package: { name: "fflate", version, ecosystem: "npm" },
        vulnerabilities: [{
          id: "GHSA-px8p-9vwx-vf98",
          aliases: ["CVE-2026-27818"],
          summary: "fflate path traversal",
          details: "A malicious archive can write outside the extraction directory.",
          affected: [{ package: { name: "fflate", ecosystem: "npm" }, ranges }],
          database_specific: { severity: "HIGH", cwe_ids: ["CWE-22"] },
        }],
      }],
    }],
  };
}

const releaseLines: TestRange[] = [{
  type: "SEMVER",
  events: FFLATE_FIXES.flatMap((fixed, index) => [
    { introduced: index === 0 ? "0" : `0.${index + 4}.0` },
    { fixed },
  ]),
}];

async function finding(version: string, ranges: TestRange[] = releaseLines): Promise<Finding> {
  return (await parseOsvFindings(report(version, ranges), registryLock(version), FIXTURE_REGISTRY))[0]!;
}

describe("OSV release-line remediation (#2042)", () => {
  it.each([
    ["0.6.10", "0.6.11"],
    ["0.7.4", "0.7.5"],
    ["0.8.2", "0.8.3"],
  ])("selects a non-affected fix for retained fflate@%s", async (installed, fixed) => {
    const result = await finding(installed);
    expect(result.id).toBe(`DEP-OSV-GHSA-px8p-9vwx-vf98-fflate@${installed}`);
    expect(result.dependency).toBe("fflate");
    expect(result.fix).toContain(`Upgrade fflate from ${installed} to ${fixed}`);
    expect(result.fix).not.toContain("0.4.9 or later");
    expect(fixed).not.toBe(installed);
    expect(result.evidence).toContain("GHSA-px8p-9vwx-vf98");
  });

  // GitLab #1509 (the !66 multi-range guidance, moved onto the OSV path): every later line's safe fix
  // is named, labelled by line, because "0.6.11 or later" would admit 0.7.0..0.7.4.
  it("names every later line's safe fix, not only the nearest one", async () => {
    expect((await finding("0.6.10")).fix).toBe("Upgrade fflate from 0.6.10 to 0.6.11 (0.6.x line), or to a later line's fix: 0.7.5 (0.7.x line), 0.8.3 (0.8.x line). Each is a published fix outside every affected SEMVER interval in GHSA-px8p-9vwx-vf98; a release between them can sit inside a later affected range, so do not read any one of them as \"this version or later\". Affected SEMVER range: {< 0.4.9} {>= 0.5.0 < 0.5.4} {>= 0.6.0 < 0.6.11} {>= 0.7.0 < 0.7.5} {>= 0.8.0 < 0.8.3}. Verify that the lockfile resolves the chosen release after updating.");
    expect((await finding("0.8.2")).fix).toBe("Upgrade fflate from 0.8.2 to 0.8.3, a published fix outside every affected SEMVER interval in GHSA-px8p-9vwx-vf98. Affected SEMVER range: {< 0.4.9} {>= 0.5.0 < 0.5.4} {>= 0.6.0 < 0.6.11} {>= 0.7.0 < 0.7.5} {>= 0.8.0 < 0.8.3}. Verify that the lockfile resolves 0.8.3 after updating.");
  });

  it("sorts and deduplicates fixed events before choosing the installed release line", async () => {
    const scrambled = [{ type: "SEMVER", events: [
      { fixed: "0.8.3" }, { introduced: "0.8.0" },
      { fixed: "0.6.11" }, { fixed: "0.6.11" }, { introduced: "0.6.0" },
      { fixed: "0.4.9" }, { introduced: "0" },
      { fixed: "0.7.5" }, { introduced: "0.7.0" },
      { fixed: "0.5.4" }, { introduced: "0.5.0" },
    ] }];
    const result = await finding("0.6.10", scrambled);
    expect(result.fix).toContain("from 0.6.10 to 0.6.11");
    expect(result.title).toContain("advisory fix boundaries: 0.4.9 / 0.5.4 / 0.6.11 / 0.7.5 / 0.8.3");
  });

  it("checks a candidate against every affected range instead of stopping at its own interval", async () => {
    const overlapping = [
      { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.1.0" }] },
      { type: "SEMVER", events: [{ introduced: "1.1.0" }, { fixed: "1.2.0" }] },
    ];
    expect((await finding("1.0.0", overlapping)).fix).toContain("from 1.0.0 to 1.2.0");
  });

  it("discloses an advisory with no published fix", async () => {
    const result = await finding("1.0.0", [{ type: "SEMVER", events: [{ introduced: "0" }] }]);
    expect(result.fix).toContain("No fixed version is published");
    expect(result.fix).toContain("safe concrete upgrade cannot be established");
  });

  it.each([{}, 42, null, "0.6.11"])("preserves the finding with malformed affected versions %j", async (versions) => {
    const input = report("0.6.10", releaseLines);
    input.results![0]!.packages![0]!.vulnerabilities![0]!.affected![0]!.versions = versions as unknown as string[];
    const result = (await parseOsvFindings(input, registryLock("0.6.10"), FIXTURE_REGISTRY))[0]!;
    expect(result.id).toBe("DEP-OSV-GHSA-px8p-9vwx-vf98-fflate@0.6.10");
    expect(result.fix).toContain("safe concrete upgrade cannot be established");
    expect(result.fix).toContain("explicitly affected versions field is not an array");
  });

  it.each([
    ["non-SEMVER range", "1.0.0", [{ type: "GIT", events: [{ introduced: "deadbeef" }, { fixed: "cafebabe" }] }], "unsupported GIT range"],
    ["missing range type", "1.0.0", [{ events: [{ introduced: "0" }, { fixed: "1.0.1" }] }], "range with no declared type"],
    ["unsupported installed version", "workspace:*", releaseLines, "installed version is not an exact semantic version"],
    ["malformed boundary", "1.0.0", [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: ">=1.0.1" }] }], "not an exact semantic version"],
  ])("discloses why it cannot prove a safe version for %s", async (_case, installed, ranges, reason) => {
    const result = await finding(installed, ranges);
    expect(result.fix).toContain("safe concrete upgrade cannot be established");
    expect(result.fix).toContain(reason);
    expect(result.fix).not.toMatch(/Upgrade fflate .* or later/);
  });

  it.each([
    {
      label: "safe fflate advice",
      installed: "0.6.10",
      ranges: releaseLines,
      expected: "Upgrade fflate from 0.6.10 to 0.6.11",
    },
    {
      label: "multiple-limit uncertainty",
      installed: "1.0.0",
      ranges: [
        { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.1.0" }] },
        { type: "SEMVER", events: [{ introduced: "0" }, { limit: "1.1.0" }, { introduced: "1.2.0" }, { limit: "2.0.0" }] },
      ],
      expected: "limit-bearing SEMVER ranges are not supported for safe upgrade selection",
    },
    {
      label: "infinite-limit uncertainty",
      installed: "1.0.0",
      ranges: [
        { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.1.0" }] },
        { type: "SEMVER", events: [{ introduced: "0" }, { limit: "*" }] },
      ],
      expected: "limit-bearing SEMVER ranges are not supported for safe upgrade selection",
    },
    {
      label: "an explicitly affected fixed boundary",
      installed: "1.0.0",
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.1.0" }] }],
      versions: ["1.1.0"],
      expected: "no published fixed boundary is newer than the installed version and outside every affected interval",
    },
  ] as { label: string; installed: string; ranges: TestRange[]; expected: string; versions?: string[] }[])("delivers $label through the assembled document and rendered HTML", async ({ installed, ranges, expected, versions }) => {
    const input = report(installed, ranges);
    if (versions) input.results![0]!.packages![0]!.vulnerabilities![0]!.affected![0]!.versions = versions;
    const parsed = (await parseOsvFindings(input, registryLock(installed), FIXTURE_REGISTRY))[0]!;
    const document = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, [parsed], {
      client: "Controlled fflate target",
      subtitle: "OSV remediation delivery",
      date: "2026-09-12",
      commit: "a".repeat(40),
      auditor: "Harvey",
      confidential: true,
      overallHealth: 5,
      tenantIsolation: "Unmeasured",
      authModel: "Unmeasured",
      headline: "Dependency remediation",
      scope: "Controlled dependency input",
      methodology: "Production OSV parser, report assembly, and HTML renderer",
      outOfScope: "Live deployment behavior",
    });
    const delivered = document.findings.find((entry) => entry.id === parsed.id)!;
    const html = buildHtml(document);
    expect(delivered.fix).toContain(expected);
    expect(JSON.stringify(document)).toContain(expected);
    if (installed === "1.0.0") {
      expect(delivered.fix).toContain("safe concrete upgrade cannot be established");
      expect(delivered.fix).not.toContain("Upgrade fflate from 1.0.0 to 1.1.0");
      expect(delivered.id).toBe("DEP-OSV-GHSA-px8p-9vwx-vf98-fflate@1.0.0");
      expect(delivered.title).toContain("advisory fix boundaries:");
      expect(delivered.evidence).toContain("These boundaries alone do not establish a safe upgrade");
      expect(delivered.title).not.toContain("fixed in 1.1.0");
      expect(delivered.evidence).not.toContain("affected range is fixed in");
    }
    expect(html).toContain(esc(delivered.title));
    expect(html).toContain(esc(delivered.evidence));
    expect(html).toContain(esc(delivered.fix));
    expect(renderFidelityBreaches(document, html)).toEqual([]);
  });
});

// GitLab #1566 mutant (d): an unavailable remediation must say it established nothing, because the
// lockfile-less producer reads `establishedSafe` to decide whether its fix sentence may be an upgrade.
describe("osvRemediation establishedSafe (#1566)", () => {
  const range = (events: Record<string, string>[]) => [{ package: { name: "fflate", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events }] }];
  it.each([
    ["no fixed boundary", "0.6.10", range([{ introduced: "0" }])],
    ["an installed version that is no exact semver", "^0.6.10", range([{ introduced: "0" }, { fixed: "0.6.11" }])],
    ["an installed version already past every fix", "0.9.0", range([{ introduced: "0" }, { fixed: "0.6.11" }])],
  ])("is false, with the cannot-establish sentence, for %s", (_label, installed, affected) => {
    const result = osvRemediation("fflate", installed, "GHSA-x", affected, "npm");
    expect(result.establishedSafe).toBe(false);
    expect(result.fix).toContain("Review GHSA-x, select a published version outside every affected interval");
  });

  // GitLab #1575: a single-advisory rollup can never be `highest-nearest`, which is why the renderer has
  // no single-advisory branch for it. If this fails, that branch has to come back.
  it("upgradeTarget over ONE advisory is always every-advisory, never highest-nearest", () => {
    const fix = osvRemediation("fflate", "0.2.2", "GHSA-x", [{ package: { name: "fflate", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "0.2.4" }, { introduced: "1.0.0" }, { fixed: "1.2.6" }] }] }], "npm").fix;
    expect(upgradeTarget([fix])).toEqual({ release: "0.2.4", basis: "every-advisory" });
  });

  it("is true when a published fix outside every affected interval is established", () => {
    expect(osvRemediation("fflate", "0.6.10", "GHSA-x", range([{ introduced: "0" }, { fixed: "0.6.11" }]), "npm").establishedSafe).toBe(true);
  });
});

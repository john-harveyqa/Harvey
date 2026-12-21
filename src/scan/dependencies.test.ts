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
  inventoryOsvInputs,
  osvUnavailableFinding,
  parseOsvFindings,
  resolvedTree,
  runOsvScanner,
  type OsvScanResult,
  type OsvVulnerability,
  type ResolvedTree,
} from "./dependencies.js";
import type { Finding } from "../findings.js";
import { ADVISORY_WAIVERS } from "./advisory-waivers.js";
import { CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT, committedRegistryIntegritySource, RegistryIntegrityAbort, type RegistryIntegrityInput, type RegistryIntegritySource } from "./registry-integrity.js";
import { notApplicableSection } from "../../report-template/sections.mjs";

// GitLab #1509/#1544: a high OSV row needs its lockfile entry to be the npm registry's artifact by
// content: its recorded integrity must equal the registry's published dist.integrity
// (src/scan/lockfile-artifact-source.ts). This states that precondition for a synthetic report: every
// package it names, resolved from registry.npmjs.org with the hash FIXTURE_REGISTRY publishes.
const FIXTURE_REGISTRY: RegistryIntegritySource = { provenance: "read from the test registry", publishedIntegrity: async () => "sha512-fixture" };
// The captured report's rows are the calibration root lockfile's: replay the committed snapshot.
const CALIBRATION_REGISTRY = committedRegistryIntegritySource(CALIBRATION_REGISTRY_INTEGRITY_SNAPSHOT);
function registryLockfile(result: OsvScanResult): () => string {
  const packages = (result.results ?? []).flatMap((source) => source.packages ?? []).map((row, index) => {
    const { name, version } = row.package!;
    return [`node_modules/.fixture-${index}/node_modules/${name}`, { version, resolved: `https://registry.npmjs.org/${name}/-/${name!.split("/").at(-1)}-${version}.tgz`, integrity: "sha512-fixture" }];
  });
  return () => JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries(packages) });
}

// GitLab #1509: the 17 advisories the curated table carried only because every OSV-sourced row used
// to be review tier. OSV now delivers each at high on a lockfile-resolved or exactly pinned version.
const RETIRED_FREE_TIER = [
  "GHSA-f82v-jwr5-mffw", "GHSA-9qr9-h5gf-34mp", "GHSA-c4j6-fc7j-m34r", "GHSA-mq59-m269-xvcx", "GHSA-2464-fhr4-w9xw",
  "GHSA-673q-mjm6-r5xr", "GHSA-p3m5-59mp-jv5r", "GHSA-xvch-5gv4-984h", "GHSA-7r7x-4c4q-c4qf", "GHSA-5jpx-9hw9-2fx4",
  "GHSA-cxjh-pqwp-8mfp", "GHSA-jr5f-v2jv-69x6", "GHSA-8qr4-xgw6-wmr3", "GHSA-3787-6prv-h9w3", "GHSA-pxg6-pf52-xh8x",
  "GHSA-6fc8-4gx4-v693", "GHSA-54xq-cgqr-rpm3",
];

// GitLab #1553: the five undici advisories GitLab #1503 curated as osv-missing, retired once OSV
// ingested them (2026-10-23/27).
const OSV_INGESTED = ["GHSA-2m5v-pch6-74hx", "GHSA-4w7w-5xrc-9h26", "GHSA-qq8j-7v2v-3rwp", "GHSA-qrxm-fqhp-jwvm", "GHSA-xjj6-f33q-929c"];

// The staleness check (src/cli/osv-staleness.ts, #247) verifies CURATED_CLAIMS against OSV over the
// network, so it can't run in verify. These offline tests guard the list it reads: an advisory
// whose claim silently vanishes would never be re-verified again.
describe("CURATED_CLAIMS (the OSV-verifiable restatement of the curated corpus)", () => {
  it("carries a real advisory id and fix boundary for every claim", async () => {
    for (const claim of CURATED_CLAIMS) {
      expect(claim.advisory, claim.note).toMatch(/^GHSA-/);
      expect(claim.fixed, claim.note).toMatch(/^\d+\.\d+\.\d+/);
      expect(claim.pkg, claim.note).not.toBe("");
    }
  });

  // GitLab #1509 acceptance 2: the free-tier entries are gone. GitLab #1553 then retired the five
  // osv-missing undici advisories once OSV carried them, so the one entry left is jsonwebtoken's #255
  // severity divergence.
  it("keeps only the entries with a live reason: none of the retired free-tier or OSV-ingested advisories", async () => {
    expect(CURATED_CLAIMS.filter((claim) => RETIRED_FREE_TIER.includes(claim.advisory) || OSV_INGESTED.includes(claim.advisory))).toEqual([]);
    // GitLab #1776 added the first live osv-missing entry: undici GHSA-mqg3-3v4r-cm32, which OSV lists under no package.
    // GitLab #1944 added the second, ws GHSA-37g9-w4hg-h9qr; GitLab #2462 retired it once OSV carried it.
    // GitLab #2248 added the third package: three axios advisories OSV did not carry on 2026-11-27.
    // GitLab #2856 added ws again: two advisories published 2026-12-09 that OSV did not carry on 2026-12-12.
    // GitLab #3255 added next (five advisories of 2026-12-15) and two more ws advisories (2026-12-18).
    expect(new Set(CURATED_CLAIMS.map((claim) => `${claim.pkg} ${claim.kept}`))).toEqual(new Set(["jsonwebtoken severity-divergence", "undici osv-missing", "axios osv-missing", "ws osv-missing", "next osv-missing"]));
    expect(CURATED_CLAIMS.some((claim) => claim.advisory === "GHSA-qwph-4952-7xr6")).toBe(true);
  });

  // GitLab #1553: each retired advisory keeps the free-report promise it had while curated.
  it("moves every OSV-ingested advisory's free-report promise to a free-tier waiver", async () => {
    expect(ADVISORY_WAIVERS.filter((waiver) => OSV_INGESTED.includes(waiver.advisory)).map((waiver) => `${waiver.pkg} ${waiver.advisory} ${waiver.kind}`).sort())
      .toEqual(OSV_INGESTED.map((advisory) => `undici ${advisory} osv-delivered-free-tier`).sort());
  });

  // GitLab #1506: a claim restates EVERY bound the scanner branches on, so osv-staleness can compare
  // each one. Each expectation is the primary record's own bound.
  it.each([
    ["GHSA-qwph-4952-7xr6", "jsonwebtoken", "9.0.0", { introduced: "0" }],
  ])("restates %s (%s, fixed %s) with its full range", async (advisory, pkg, fixed, bounds) => {
    const claim = CURATED_CLAIMS.find((c) => c.advisory === advisory && c.pkg === pkg && c.fixed === fixed);
    expect(claim, `${advisory}@${fixed}`).toBeDefined();
    expect({ introduced: claim!.introduced, introducedExclusive: claim!.introducedExclusive, lastAffected: claim!.lastAffected })
      .toEqual({ introducedExclusive: undefined, lastAffected: undefined, ...bounds });
  });

  // GitLab #1503: every claim carries the reason its entry is kept, so osv-staleness can re-test it.
  it("records a kept reason for every claim, and the severity it diverges from for a divergence", async () => {
    for (const claim of CURATED_CLAIMS) {
      expect(["osv-missing", "severity-divergence"], claim.note).toContain(claim.kept);
      if (claim.kept === "severity-divergence") expect(claim.osvSeverity, claim.note).toBeDefined();
      if (claim.kept === "osv-missing") expect(claim.repoAdvisory, claim.note).toMatch(/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/security\/advisories\/GHSA-/);
    }
  });
});

// GitLab #1503: the curated finding an OSV row folds into is matched on every id the advisory is
// known by: OSV does not always alias the CVE, so matching the finding id alone let an OSV row
// duplicate the curated row (MEASURED 2026-10-22 on GHSA-2464-fhr4-w9xw, then still curated).
describe("curatedAdvisoryIds", () => {
  it("maps a curated finding to its CVE and the GHSA record OSV keys it under", async () => {
    expect([...curatedAdvisoryIds("DEP-CVE-2022-23540")].sort()).toEqual(["CVE-2022-23540", "GHSA-qwph-4952-7xr6"]);
  });

  it("folds a GHSA-only OSV occurrence into the curated row it duplicates", async () => {
    const report: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "jsonwebtoken", version: "8.5.1", ecosystem: "npm" }, vulnerabilities: [{ id: "GHSA-qwph-4952-7xr6", summary: "jsonwebtoken unrestricted algorithms", database_specific: { severity: "MODERATE" } }] }] }] };
    const curated = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }).find((f) => f.id === "DEP-CVE-2022-23540")!;
    const recorded: string[] = [];
    const delivered = await parseOsvFindings(report, registryLockfile(report), FIXTURE_REGISTRY, { entries: [{ source: "package-lock.json", sourceSha256: "0".repeat(64), name: "jsonwebtoken", version: "8.5.1", finding: curated }], record: (id) => recorded.push(id) });
    expect(delivered).toEqual([]);
    expect(recorded).toEqual(["DEP-CVE-2022-23540"]);
  });
});

describe("checkNextVersionCVEs", () => {
  it("flags EOL major lines as review-tier, not high", async () => {
    const eol = checkNextVersionCVEs("13.5.9").find((f) => f.id === "DEP-NEXT-EOL");
    expect(eol?.precisionTier).toBe("review");
  });

  // GitLab #1509: OSV delivers every Next advisory this used to curate, so the producer's only row
  // is the end-of-life one. A version inside every one of the retired ranges draws nothing here.
  it("emits only the end-of-life row; every Next advisory comes from OSV", async () => {
    for (const version of ["14.2.5", "15.1.0", "15.2.0", "16.0.5", "15.5.28", "16.4.1"]) expect(checkNextVersionCVEs(version), version).toEqual([]);
    expect(checkNextVersionCVEs("12.3.5").map((f) => f.id)).toEqual(["DEP-NEXT-EOL"]);
  });

  it("encodes the manifest path into the finding location", async () => {
    const finding = checkNextVersionCVEs("12.3.5", "fixtures/legacy-app/package.json")[0];
    expect(finding?.location).toBe("fixtures/legacy-app/package.json (next)");
  });

  it("names the declared range, not a floor, when no lockfile resolves an EOL next", async () => {
    expect(checkNextVersionCVEs("^12.3.0")[0]?.title).toBe("next@^12.3.0 is on an end-of-life major version line");
    expect(checkNextVersionCVEs("^12.3.0", "package.json", { versions: new Map([["next", "12.3.7"]]), candidates: new Map([["next", ["12.3.7"]]]), source: "package-lock.json" })[0]?.evidence)
      .toContain("Installed next@12.3.7 (resolved from package-lock.json) is on major 12");
  });

  it("a specifier with no derivable floor draws nothing rather than a 0.0.0 claim", async () => {
    for (const spec of ["latest", "*", ">=12 <13", "git+https://github.com/vercel/next.js.git", "workspace:*"]) {
      expect(checkNextVersionCVEs(spec), spec).toEqual([]);
    }
  });
});

// resolvedTree is the seam that decides which of the three provenances a real scan gets, so it is
// exercised against the committed lockfiles rather than a hand-built map.
describe("resolvedTree (#1471)", () => {
  it("reads the resolved version out of the target's committed lockfile", async () => {
    const tree = resolvedTree("targets/calibration");
    expect(tree?.source).toBe("package-lock.json");
    expect(tree?.versions.get("next")).toBe("14.2.35");
  });

  it("returns undefined for a root with no lockfile, so declared ranges are never read as resolved", async () => {
    // collectDependencies falls back to the MANIFEST for such a root, and its "versions" are the
    // declared ranges — treating those as resolved is the defect this whole seam exists to prevent.
    expect(resolvedTree("targets/calibration/fixtures/b25-next-declared-range")).toBeUndefined();
    expect(resolvedTree("targets/calibration/fixtures/legacy-app")).toBeUndefined();
  });
});

// The prerelease comparator (#271) is only reachable through the curated ranges. Since GitLab #1509
// retired next-auth's 5.0.0-beta range, no curated bound is a prerelease, but an INSTALLED version
// can be one, and semver §11 still decides whether it sits below its release's range boundary.
// GitLab #1553 retired the undici range this used; jsonwebtoken's (< 9.0.0) is the one left.
describe("prerelease version ordering", () => {
  const vulnerable = (v: string) => checkKnownDependencyCVEs({ jsonwebtoken: v }).some((f) => f.id === "DEP-CVE-2022-23540");

  it("ranks a prerelease below its own release, keeping 9.0.0-rc.1 inside a range that ends before 9.0.0", async () => {
    expect(vulnerable("9.0.0-rc.1"), "9.0.0-rc.1 < 9.0.0").toBe(true);
    expect(vulnerable("9.0.0")).toBe(false);
    expect(vulnerable("9.0.1-rc.1"), "9.0.1-rc.1 > 9.0.0, above the range").toBe(false);
  });
});

// GitLab #1776: the vendor's own ranges for GHSA-mqg3-3v4r-cm32 (nodejs/undici repository advisory,
// MEASURED 2026-11-07): >= 7.30.1 < 7.30.2 and >= 8.12.2 < 8.12.4. Removing the entry fails every case.
describe("undici GHSA-mqg3-3v4r-cm32 (CVE-2026-116592), curated while OSV lists it under no package", () => {
  const flagged = (v: string) => checkKnownDependencyCVEs({ undici: v }).some((f) => f.id === "DEP-CVE-2026-116592");

  it.each([["7.30.1", true], ["7.30.2", false], ["7.30.0", false], ["8.12.1", false], ["8.12.2", true], ["8.12.3", true], ["8.12.4", false]])("undici@%s flagged: %s", async (version, expected) => {
    expect(flagged(version)).toBe(expected);
  });

  it("restates both ranges as claims against the repository advisory", async () => {
    const claims = CURATED_CLAIMS.filter((claim) => claim.advisory === "GHSA-mqg3-3v4r-cm32");
    expect(claims.map((claim) => [claim.introduced, claim.fixed])).toEqual([["7.30.1", "7.30.2"], ["8.12.2", "8.12.4"]]);
    expect(claims.every((claim) => claim.kept === "osv-missing" && claim.repoAdvisory?.endsWith("/GHSA-mqg3-3v4r-cm32"))).toBe(true);
  });
});

// GitLab #2462: OSV now serves ws GHSA-37g9-w4hg-h9qr (alias CVE-2026-140009), so the four curated rows were
// retired under the #1509 rule; the lockfile OSV pass delivers it. A curated row would double-report it.
describe("ws GHSA-37g9-w4hg-h9qr, retired from the curated table once OSV carried it", () => {
  it("curates no row for it, on any release line", () => {
    expect(CURATED_CLAIMS.filter((claim) => claim.advisory === "GHSA-37g9-w4hg-h9qr" || claim.id === "GHSA-37g9-w4hg-h9qr")).toEqual([]);
    // GitLab #2856 and #3255: the curated ws advisories (2026-12-09 and 2026-12-18) are the only rows a ws in range draws.
    for (const version of ["5.2.7", "6.2.6", "7.4.6", "7.5.13", "8.22.9"]) {
      expect(checkKnownDependencyCVEs({ ws: version }).map((f) => f.id).sort(), version).toEqual(["DEP-GHSA-25qv-j4h4-x525", "DEP-GHSA-8862-65x6-997w", "DEP-GHSA-rx28-c24h-x234", "DEP-GHSA-w7p6-25gg-jppr"]);
    }
  });
});

// GitLab #2856: two ws advisories published 2026-12-09, High (CVSS 3.1 7.5), no CVE id, OSV answered 404.
describe("ws GHSA-rx28-c24h-x234 and GHSA-w7p6-25gg-jppr, curated while OSV carries no record of them", () => {
  const flagged = (v: string, id: string) => checkKnownDependencyCVEs({ ws: v }).some((f) => f.id === `DEP-${id}`);

  it.each([
    // rx28 opens at 0, w7p6 at 5.0.0: 4.x is inside only the first.
    ["4.9.9", true, false], ["5.0.0", true, true], ["5.2.8", true, true], ["5.2.9", false, false],
    ["6.2.7", true, true], ["6.2.8", false, false], ["7.5.14", true, true], ["7.5.15", false, false],
    ["8.22.1", true, true], ["8.23.1", true, true], ["8.23.2", false, false],
  ])("ws@%s flagged: rx28 %s, w7p6 %s", (version, rx28, w7p6) => {
    expect(flagged(version, "GHSA-rx28-c24h-x234")).toBe(rx28);
    expect(flagged(version, "GHSA-w7p6-25gg-jppr")).toBe(w7p6);
  });

  it("reaches the report at high tier with the advisory's own fix text", () => {
    for (const id of ["GHSA-rx28-c24h-x234", "GHSA-w7p6-25gg-jppr"]) {
      const row = checkKnownDependencyCVEs({ ws: "8.22.1" }).find((f) => f.id === `DEP-${id}`);
      expect(row?.precisionTier, id).toBe("high");
      expect(row?.severity, id).toBe("High");
      expect(row?.fix, id).toContain("8.23.2");
    }
  });

  // 82-R1-1: each advisory attaches a version condition to its workaround; a fix text without it tells a client the
  // workaround helps where it does not.
  it("words each interim workaround with the version condition its advisory attaches", () => {
    const fix = (id: string) => checkKnownDependencyCVEs({ ws: "8.22.1" }).find((f) => f.id === `DEP-${id}`)?.fix ?? "";
    const rx28 = fix("GHSA-rx28-c24h-x234");
    expect(rx28).toContain("5.2.5, 6.2.4, 7.5.11 and 8.21.0");
    expect(rx28).toContain("older versions ignore the option");
    const w7p6 = fix("GHSA-w7p6-25gg-jppr");
    expect(w7p6).toContain("outside ws 8.17.0 to 8.23.1");
    expect(w7p6).toContain("does not prevent the crash");
  });

  it("restates every release line as a claim against its repository advisory", () => {
    const lines = (id: string) => CURATED_CLAIMS.filter((claim) => claim.advisory === id);
    expect(lines("GHSA-rx28-c24h-x234").map((claim) => [claim.introduced, claim.fixed])).toEqual([["0", "5.2.9"], ["6.0.0", "6.2.8"], ["7.0.0", "7.5.15"], ["8.0.0", "8.23.2"]]);
    expect(lines("GHSA-w7p6-25gg-jppr").map((claim) => [claim.introduced, claim.fixed])).toEqual([["5.0.0", "5.2.9"], ["6.0.0", "6.2.8"], ["7.0.0", "7.5.15"], ["8.0.0", "8.23.2"]]);
    for (const claim of [...lines("GHSA-rx28-c24h-x234"), ...lines("GHSA-w7p6-25gg-jppr")]) {
      expect(claim.kept === "osv-missing" && claim.repoAdvisory?.endsWith(`/${claim.advisory}`), claim.note).toBe(true);
    }
  });
});

// GitLab #3255: seven High advisories the vendors published on 2026-12-15 (next) and 2026-12-18 (ws) that OSV did not
// carry. The ranges and ids below are each repository advisory's own (MEASURED 2026-12-20), written out here
// rather than derived from the table, so a transcription slip in the table fails.
describe("next and ws advisories of December 2026, curated while OSV carries no record of them", () => {
  const NEXT: Array<[string, string, string]> = [
    // [finding id, advisory, introduced on the 15.x line]
    ["CVE-2026-154798", "GHSA-4f2j-f7g9-g3gf", "13.0.0"],
    ["CVE-2026-154799", "GHSA-7v27-pfr2-q832", "15.5.0"],
    ["CVE-2026-154800", "GHSA-8887-pcm3-cj28", "15.5.0"],
    ["CVE-2026-154801", "GHSA-88fg-wmqf-r2vf", "15.5.0"],
    ["CVE-2026-154808", "GHSA-rq6j-fh97-5944", "15.0.0"],
  ];
  const WS = ["GHSA-25qv-j4h4-x525", "GHSA-8862-65x6-997w"];
  const flagged = (pkg: string, version: string, id: string) => checkKnownDependencyCVEs({ [pkg]: version }).some((f) => f.id === `DEP-${id}`);

  it.each(NEXT)("%s (%s) restates both release lines with their inclusive upper bound", (id, advisory, introduced) => {
    const claims = CURATED_CLAIMS.filter((claim) => claim.advisory === advisory);
    expect(claims.map((claim) => [claim.pkg, claim.id, claim.introduced, claim.lastAffected, claim.fixed])).toEqual([
      ["next", id, introduced, "15.5.29", "15.5.31"],
      ["next", id, "16.0.0", "16.5.1", "16.5.2"],
    ]);
    expect(claims.every((claim) => claim.kept === "osv-missing" && claim.repoAdvisory?.endsWith(`/${advisory}`))).toBe(true);
  });

  it.each(NEXT)("%s flags a next inside its ranges and no patched or older release", (id, _advisory, introduced) => {
    expect(flagged("next", introduced, id)).toBe(true);
    expect(flagged("next", "15.5.29", id)).toBe(true);
    expect(flagged("next", "15.5.31", id)).toBe(false);
    expect(flagged("next", "16.0.0", id)).toBe(true);
    expect(flagged("next", "16.5.1", id)).toBe(true);
    expect(flagged("next", "16.5.2", id)).toBe(false);
    expect(flagged("next", "12.3.7", id)).toBe(false);
  });

  it("opens the 15.x line where each advisory does: 15.0.0 is inside only the distDir and credential advisories", () => {
    const ids = checkKnownDependencyCVEs({ next: "15.0.0" }).map((f) => f.id).sort();
    expect(ids).toEqual(["DEP-CVE-2026-154798", "DEP-CVE-2026-154808"]);
    expect(checkKnownDependencyCVEs({ next: "15.5.0" }).map((f) => f.id).sort()).toEqual(NEXT.map(([id]) => `DEP-${id}`));
  });

  it.each(WS)("%s restates every release line, from 2.0.0, with its fixed versions", (advisory) => {
    const claims = CURATED_CLAIMS.filter((claim) => claim.advisory === advisory);
    expect(claims.map((claim) => [claim.introduced, claim.fixed])).toEqual([["2.0.0", "5.2.10"], ["6.0.0", "6.2.9"], ["7.0.0", "7.5.16"], ["8.0.0", "8.23.4"]]);
    expect(claims.every((claim) => claim.kept === "osv-missing" && claim.repoAdvisory?.endsWith(`/${advisory}`))).toBe(true);
    for (const [version, hit] of [["1.1.5", false], ["2.0.0", true], ["5.2.9", true], ["5.2.10", false], ["6.2.8", true], ["6.2.9", false], ["7.5.15", true], ["7.5.16", false], ["8.23.3", true], ["8.23.4", false]] as const) {
      expect(flagged("ws", version, advisory), `${advisory} ws@${version}`).toBe(hit);
    }
  });

  it("reaches the report at high tier, with the fix text and the workaround condition each advisory attaches", () => {
    const next = (id: string) => checkKnownDependencyCVEs({ next: "15.5.29" }).find((f) => f.id === `DEP-${id}`);
    for (const [id] of NEXT) {
      expect(next(id)?.precisionTier, id).toBe("high");
      expect(next(id)?.severity, id).toBe("High");
      expect(next(id)?.fix, id).toContain("15.5.31");
    }
    expect(next("CVE-2026-154801")?.fix).toContain("`HEAD` handler");
    expect(next("CVE-2026-154808")?.fix).toContain("`distDir`");
    const ws = (id: string) => checkKnownDependencyCVEs({ ws: "8.22.1" }).find((f) => f.id === `DEP-${id}`);
    expect(ws("GHSA-25qv-j4h4-x525")?.fix).toContain("5.2.5, 6.2.4, 7.5.11 and 8.21.0");
    expect(ws("GHSA-25qv-j4h4-x525")?.fix).toContain("older versions ignore the option");
    expect(ws("GHSA-8862-65x6-997w")?.fix).toContain("`permessage-deflate`");
    for (const id of WS) expect(ws(id)?.fix, id).toContain("8.23.4");
  });
});

// GitLab #2871: each axios and undici fix text names the condition its repository advisory's Workarounds section
// attaches. One finding per advisory is read at a version inside its range; a workaround worded without its condition
// tells a client it mitigates where it does not (82-R1-1 found this on the ws rows).
describe("curated axios and undici interim workarounds carry their advisory's condition", () => {
  const rows: [string, string, string, string[]][] = [
    ["GHSA-37m8-qm4g-gxcg", "axios", "0.34.0", ["`HTTP_PROXY` and `NO_PROXY`", "proxy dependency in use read", "known not to apply Node's native environment proxying"]],
    ["GHSA-g987-ghpm-49w8", "axios", "1.20.0", ["ASCII/Punycode", "compressed form", "does not apply Node's native environment proxying"]],
    ["GHSA-wwgw-vggh-5g74", "axios", "1.20.0", ["on a process that depends on `proxy: false`"]],
    ["GHSA-96x6-9jq2-jqcp", "axios", "1.20.0", ["hand-set", "on a request that follows redirects"]],
    ["GHSA-6746-99mh-37fc", "axios", "1.20.0", ["fetch adapter with `config.signal`"]],
    ["GHSA-2m9r-3c99-8x45", "axios", "1.20.0", ["large numeric path components"]],
    ["GHSA-hxh7-q3v4-r388", "axios", "1.20.0", ["untrusted object"]],
    ["GHSA-r7r7-378m-mqq3", "axios", "1.20.0", ["every nonzero `maxRate` component", "0 disables throttling"]],
    ["CVE-2026-137980", "undici", "8.12.3", ["requests to untrusted origins"]],
    ["CVE-2026-138000", "undici", "8.12.3", ["array of pairs"]],
    ["CVE-2026-139849", "undici", "8.12.3", ["`Agent` (direct routes)", "`ProxyAgent` (proxied routes)"]],
    ["CVE-2026-141996", "undici", "8.12.3", ["requests that follow redirects"]],
    ["CVE-2026-139829", "undici", "8.12.3", ["untrusted HTTP/2 servers"]],
    ["CVE-2026-133890", "undici", "8.12.3", ["redirect-capable requests"]],
    ["CVE-2026-137987", "undici", "8.12.3", ["`allowH2: false`"]],
  ];

  it.each(rows)("%s names its workaround conditions", (id, pkg, version, conditions) => {
    const finding = checkKnownDependencyCVEs({ [pkg]: version }).find((f) => f.id === `DEP-${id}`);
    expect(finding, `${id} fires at ${pkg}@${version}`).toBeDefined();
    for (const condition of conditions) expect(finding?.fix, `${id}: ${condition}`).toContain(condition);
  });

  it("states no interim workaround where the advisory says there is none", () => {
    const fix = checkKnownDependencyCVEs({ undici: "8.4.0" }).find((f) => f.id === "DEP-CVE-2026-141997")?.fix ?? "";
    expect(fix).toContain("There is no workaround.");
    expect(fix).not.toContain("Until then");
  });
});

// GitLab #2248 and #2387: eight axios advisories (CVSS 4.0 8.2 or 8.3), High, no CVE id, OSV answered 404.
// Without these entries no target's OSV pass reports them and a client on an old axios is told nothing.
describe("axios repository advisories, curated while OSV carries no record", () => {
  const ids = (v: string) => checkKnownDependencyCVEs({ axios: v }).map((f) => f.id).sort();
  // GitLab #3261: GHSA-vwp8-gcp6-rrjw is curated under its CVE id, so it is named by that id, not by `DEP-GHSA-`.
  const pollution = "CVE-2026-144328";
  const want = (...ghsas: string[]) => ghsas.map((g) => (g.startsWith("CVE-") ? `DEP-${g}` : `DEP-GHSA-${g}`)).sort();
  const npm = "37m8-qm4g-gxcg", noProxy = "g987-ghpm-49w8", native = "wwgw-vggh-5g74";
  const redirect = "96x6-9jq2-jqcp", unsub = "6746-99mh-37fc", formData = "2m9r-3c99-8x45", multipart = "hxh7-q3v4-r388", rate = "r7r7-378m-mqq3";
  const line1 = [noProxy, native, redirect, formData, multipart, rate, pollution];

  it.each([
    ["0.13.1", []],
    ["0.14.0", [pollution]],
    ["0.16.2", [pollution]],
    ["0.17.0", [native, pollution]],
    ["0.19.0", [noProxy, native, pollution]],
    ["0.25.0", [noProxy, native, redirect, pollution]],
    ["0.27.0", [noProxy, native, redirect, multipart, pollution]],
    ["0.28.0", [noProxy, native, redirect, formData, multipart, pollution]],
    ["0.31.0", [npm, noProxy, native, redirect, formData, multipart, pollution]],
    ["0.34.0", [npm, noProxy, native, redirect, formData, multipart, pollution]],
    ["0.35.0", [pollution]],
    ["0.36.0", []],
    ["1.0.0", line1],
    ["1.7.5", line1],
    ["1.7.6", [...line1, unsub]],
    ["1.20.9", [...line1, unsub]],
    ["1.21.0", [pollution]],
    ["1.21.1", [pollution]],
    ["1.22.0", []],
  ])("axios@%s draws %j", async (version, expected) => {
    expect(ids(version)).toEqual(want(...expected));
  });

  // GitLab #3261 (218-R1-1): a release published after the vendor's inclusive `lastAffected` and before `fixed` is
  // unpatched, so a range with a fixed bound matches introduced <= version < fixed; a version the vendor's own bound
  // covers keeps the plain wording, and the row for a gap release says why it is named.
  it("matches a release between the vendor's last listed version and the fix, and says why", () => {
    for (const gap of ["0.35.0", "1.21.1"]) {
      const row = checkKnownDependencyCVEs({ axios: gap }).find((f) => f.id === `DEP-${pollution}`);
      expect(row, gap).toBeDefined();
      expect(row?.evidence, gap).toContain("the vendor's advisory lists up to");
      expect(row?.evidence, gap).toContain(`${gap} is published before the fix, is not patched`);
    }
    const listed = checkKnownDependencyCVEs({ axios: "1.21.0" }).find((f) => f.id === `DEP-${pollution}`);
    expect(listed?.evidence).toContain("(>= 1.0.0 <= 1.21.0, fixed in 1.22.0)");
    expect(listed?.evidence).not.toContain("the vendor's advisory lists up to");
  });

  it("reaches the report at high tier with the advisory's own fix text for GHSA-vwp8-gcp6-rrjw", () => {
    const row = checkKnownDependencyCVEs({ axios: "1.21.0" }).find((f) => f.id === `DEP-${pollution}`);
    expect(row?.precisionTier).toBe("high");
    expect(row?.severity).toBe("High");
    expect(row?.fix).toContain("1.22.0");
    expect(row?.fix).toContain("0.36.0");
    expect(row?.fix).toContain("proxy: false");
  });

  it("reaches the report at high tier with the advisory's own fix text", () => {
    for (const ghsa of [native, redirect, unsub, formData, multipart, rate]) {
      const row = checkKnownDependencyCVEs({ axios: "1.7.6" }).find((f) => f.id === `DEP-GHSA-${ghsa}`);
      expect(row?.precisionTier).toBe("high");
      expect(row?.severity).toBe("High");
      expect(row?.fix).toContain("1.21.0");
    }
  });

  it("restates every release line as a claim against its repository advisory", () => {
    const lines = (advisory: string) => CURATED_CLAIMS.filter((claim) => claim.advisory === advisory).map((c) => [c.introduced, c.fixed]);
    expect(lines(`GHSA-${npm}`)).toEqual([["0.31.0", "0.35.0"]]);
    expect(lines(`GHSA-${noProxy}`)).toEqual([["0.19.0", "0.35.0"], ["1.0.0", "1.21.0"]]);
    expect(lines(`GHSA-${native}`)).toEqual([["0.17.0", "0.35.0"], ["1.0.0", "1.21.0"]]);
    expect(lines(`GHSA-${redirect}`)).toEqual([["0.25.0", "0.35.0"], ["1.0.0", "1.21.0"]]);
    expect(lines(`GHSA-${unsub}`)).toEqual([["1.7.6", "1.21.0"]]);
    expect(lines(`GHSA-${formData}`)).toEqual([["0.28.0", "0.35.0"], ["1.0.0", "1.21.0"]]);
    expect(lines(`GHSA-${multipart}`)).toEqual([["0.27.0", "0.35.0"], ["1.0.0", "1.21.0"]]);
    expect(lines(`GHSA-${rate}`)).toEqual([["1.0.0", "1.21.0"]]);
    expect(CURATED_CLAIMS.filter((claim) => claim.id === pollution).map((c) => [c.advisory, c.introduced, c.fixed])).toEqual([["GHSA-vwp8-gcp6-rrjw", "0.14.0", "0.36.0"], ["GHSA-vwp8-gcp6-rrjw", "1.0.0", "1.22.0"]]);
    const all = CURATED_CLAIMS.filter((claim) => claim.pkg === "axios");
    expect(all.every((claim) => claim.kept === "osv-missing" && claim.repoAdvisory?.endsWith(`/${claim.advisory}`))).toBe(true);
  });
});

describe("checkKnownDependencyCVEs", () => {
  // GitLab #1503: react-dom CVE-2018-6341 left the curated table — its span was knowingly
  // approximate and never free-tier, and OSV's GHSA-mvjj-gqq2-p4hw models every backported fix. The
  // declared-range OSV query (manifest-osv.test.ts) and osv-scanner deliver it instead.
  it("no longer curates react-dom; OSV is the record for CVE-2018-6341", async () => {
    expect(checkKnownDependencyCVEs({ "react-dom": "16.4.0" })).toEqual([]);
    expect(CURATED_CLAIMS.some((claim) => claim.pkg === "react-dom")).toBe(false);
  });

  // GitLab #1509: each of these vulnerable pins drew a curated free-tier row before the ruling; OSV
  // is now their record, so the curated table is silent on them. GitLab #1553 retired undici's
  // osv-missing rows the same way once OSV ingested them.
  it.each([
    ["minimist", "1.2.5", []],
    ["next-auth", "4.19.0", []],
    ["follow-redirects", "1.15.4", []],
    ["cookie", "0.5.0", []],
    ["sharp", "0.31.3", []],
    ["undici", "5.7.0", []],
  ])("no longer curates the retired %s@%s advisory", async (name, version, expected) => {
    expect(checkKnownDependencyCVEs({ [name]: version }).map((f) => f.id).sort()).toEqual(expected);
  });

  // ws@7.4.5 drew the retired CVE-2021-32640 row; GitLab #2462 retired the 2026 memory-exhaustion row too.
  it("curates for ws@7.4.5 only the four December 2026 advisories, neither the retired CVE-2021-32640 nor the OSV-served GHSA-37g9", async () => {
    expect(checkKnownDependencyCVEs({ ws: "7.4.5" }).map((f) => f.id).sort()).toEqual(["DEP-GHSA-25qv-j4h4-x525", "DEP-GHSA-8862-65x6-997w", "DEP-GHSA-rx28-c24h-x234", "DEP-GHSA-w7p6-25gg-jppr"]);
  });

  it("strips a caret/tilde range prefix before matching", async () => {
    expect(checkKnownDependencyCVEs({ jsonwebtoken: "~8.5.1" })).toHaveLength(1);
  });

  it("encodes the manifest path and package name into the location", async () => {
    const finding = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }, "fixtures/b10-vuln-deps/package.json")[0];
    expect(finding?.location).toBe("fixtures/b10-vuln-deps/package.json (jsonwebtoken)");
  });

  it("flags the vulnerable jsonwebtoken at high and clears the patched 9.0.2", async () => {
    expect(checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }).map((f) => [f.id, f.precisionTier])).toEqual([["DEP-CVE-2022-23540", "high"]]);
    expect(checkKnownDependencyCVEs({ jsonwebtoken: "9.0.2" })).toEqual([]);
    // GitLab #1504: the curated range's fix travels as a structured boundary for the review queue.
    expect(checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" })[0]?.fixedBoundaries).toEqual([{ package: "jsonwebtoken", version: "9.0.0" }]);
  });

  // GitLab #1553: the five undici advisories GitLab #1503 curated as osv-missing are OSV's now. The
  // curated check draws none of them, and the OSV row for GHSA-xjj6-f33q-929c, built from the record
  // api.osv.dev returned on 2026-10-30 (MEASURED: three SEMVER ranges, database_specific HIGH), reaches
  // the tier, severity and fix boundaries the curated entry asserted (High, high, 6.29.1/7.30.1/8.12.2).
  it("delivers the retired undici advisories from OSV, not the curated table", async () => {
    // GitLab #2646: the December curated entries draw rows on these versions now, so the check names the five retired ids.
    const retired = ["CVE-2026-109383", "CVE-2026-109829", "CVE-2026-109855", "CVE-2026-87018", "CVE-2026-109869"].map((cve) => `DEP-${cve}`);
    for (const version of ["5.7.0", "6.25.0", "7.20.0", "8.11.1"]) expect(checkKnownDependencyCVEs({ undici: version }).map((f) => f.id).filter((id) => retired.includes(id)), `undici@${version}`).toEqual([]);
    const xjj6: OsvVulnerability = {
      id: "GHSA-xjj6-f33q-929c", aliases: ["CVE-2026-109869"], summary: "undici vulnerable to Denial of Service via unhandled error on excessive content-encodings",
      database_specific: { severity: "HIGH" },
      affected: [["6.23.0", "6.29.1"], ["7.18.0", "7.30.1"], ["8.0.0", "8.12.2"]].map(([introduced, fixed]) => ({ package: { name: "undici", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }] })),
    };
    for (const [version, fixed] of [["6.25.0", "6.29.1"], ["7.20.0", "7.30.1"], ["8.5.0", "8.12.2"]] as const) {
      const report: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "undici", version, ecosystem: "npm" }, vulnerabilities: [xjj6] }] }] };
      const [row, ...rest] = await parseOsvFindings(report, registryLockfile(report), FIXTURE_REGISTRY);
      expect(rest).toEqual([]);
      expect([row?.id, row?.severity, row?.precisionTier]).toEqual([`DEP-OSV-GHSA-xjj6-f33q-929c-undici@${version}`, "High", "high"]);
      expect(row?.title).toContain("(advisory fix boundaries: 6.29.1 / 7.30.1 / 8.12.2)");
      expect(row?.fix).toContain(`Upgrade undici from ${version} to ${fixed}`);
    }
  });

  // #212: an unverifiable CVE id in a client report is credibility-fatal, so every curated entry
  // carries the advisory its id and range were checked against, surfaced in the evidence.
  it("cites the OSV advisory it was verified against in the evidence", async () => {
    const finding = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" })[0];
    expect(finding?.evidence).toContain("https://osv.dev/vulnerability/GHSA-qwph-4952-7xr6");
  });

});

// #1471 — the number a curated row asserts, and where it came from. Until this landed the caller
// stripped the caret at the call site and the finding said "Installed next@14.2.5" about a manifest
// range floor: a measurement word for something nothing had installed, at Critical/Confirmed.
describe("curated version provenance (#1471)", () => {
  const tree = (version: string): ResolvedTree => ({ versions: new Map([["jsonwebtoken", version]]), candidates: new Map([["jsonwebtoken", [version]]]), source: "package-lock.json" });
  const row = (fs: Finding[]): Finding | undefined => fs.find((f) => f.id === "DEP-CVE-2022-23540");

  it("uses the LOCKFILE-resolved version, not the declared range floor, and cites the lockfile", async () => {
    // Declared ^8.5.0 (vulnerable floor) against a lockfile resolving the patched 9.0.2: the row the
    // caller's old declared-range-wins ordering drew for a version nothing installs.
    expect(checkKnownDependencyCVEs({ jsonwebtoken: "^8.5.0" }, "package.json", tree("9.0.2"))).toEqual([]);
    const resolved = row(checkKnownDependencyCVEs({ jsonwebtoken: "^9.0.0" }, "package.json", tree("8.5.1")));
    expect(resolved?.evidence).toContain("Installed jsonwebtoken@8.5.1 (resolved from package-lock.json)");
    expect(resolved?.precisionTier).toBe("high");
    expect(resolved?.confidence).toBe("Confirmed");
  });

  it("a declared RANGE with no lockfile is raised as a review-tier conditional, never as installed", async () => {
    const conditional = row(checkKnownDependencyCVEs({ jsonwebtoken: "^8.5.0" }));
    // The whole point: the claim must not contain the word "Installed", must name the declared
    // range, and must not reach the free count.
    expect(conditional?.evidence).not.toContain("Installed");
    expect(conditional?.evidence).toContain("declares jsonwebtoken@^8.5.0, whose range floor 8.5.0");
    expect(conditional?.evidence).toContain("an install can land on either side of the fix");
    expect(conditional?.title).toContain("jsonwebtoken@^8.5.0 (declared range, unresolved) may be vulnerable");
    expect(conditional?.precisionTier).toBe("review");
    expect(conditional?.confidence).toBe("Review");
    expect(conditional?.severity).toBe("High"); // the weakness's impact is unchanged by the provenance
    expect(conditional?.fix).toContain("Commit a lockfile");
  });

  it("an EXACT pin with no lockfile keeps the high-tier claim — whatever installs is that version", async () => {
    const pinned = row(checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }));
    expect(pinned?.precisionTier).toBe("high");
    expect(pinned?.evidence).toContain("Installed jsonwebtoken@8.5.1 falls in the CVE-2022-23540 affected range (< 9.0.0)");
    expect(pinned?.evidence).not.toContain("either side of the fix");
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
    kept: "osv-missing",
    summary: "test fixture",
    fix: "upgrade",
    source: "https://osv.dev/vulnerability/GHSA-0000-0000-0000",
  };

  it("passes an entry with no osvSeverity set (no claimed divergence)", async () => {
    expect(() => assertDisclosedDivergence(base)).not.toThrow();
  });

  it("passes an entry whose divergence carries a reason", async () => {
    expect(() =>
      assertDisclosedDivergence({ ...base, osvSeverity: "Medium", divergenceReason: "auth-focused context raises impact" }),
    ).not.toThrow();
  });

  it("throws when osvSeverity diverges from severity with no divergenceReason", async () => {
    expect(() => assertDisclosedDivergence({ ...base, osvSeverity: "Medium" })).toThrow(/requires disclosure/);
  });

  it("throws when divergenceReason is only whitespace", async () => {
    expect(() => assertDisclosedDivergence({ ...base, osvSeverity: "Medium", divergenceReason: "   " })).toThrow(/requires disclosure/);
  });

  it("throws when osvSeverity is set equal to severity (not an actual divergence)", async () => {
    expect(() => assertDisclosedDivergence({ ...base, osvSeverity: "High", divergenceReason: "redundant" })).toThrow(/not a divergence/);
  });

  it("throws when an entry kept for a severity divergence records no osvSeverity", async () => {
    expect(() => assertDisclosedDivergence({ ...base, kept: "severity-divergence" })).toThrow(/records no osvSeverity/);
    expect(() => assertDisclosedDivergence({ ...base, kept: "severity-divergence", osvSeverity: "Medium", divergenceReason: "context" })).not.toThrow();
  });
});

describe("jsonwebtoken CVE-2022-23540 severity disclosure (#255)", () => {
  it("rates the finding High while disclosing OSV's Moderate rating and the reason", async () => {
    const finding = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" }).find((f) => f.id === "DEP-CVE-2022-23540");
    expect(finding?.severity).toBe("High");
    expect(finding?.evidence).toContain("Harvey rates this High; OSV rates Medium because");
  });
});

// GitLab #1509 (operator ruling 2026-10-22, option 2): an OSV row is high only when the version is
// lockfile-resolved or exactly pinned AND the advisory's range is plain SEMVER containing it. Every
// osv-scanner row is lockfile-resolved, so on this path the range shape decides; the version-source
// half is exercised on the declared-range path in manifest-osv.test.ts. Each review case below names
// the shape that keeps it out of the free report, and fails if the SEMVER condition is dropped.
describe("OSV tier rule: lockfile-resolved or exact pin, and a plain SEMVER range (#1509)", () => {
  const record = (name: string, version: string, vuln: OsvVulnerability): OsvScanResult => ({ results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name, version, ecosystem: "npm" }, vulnerabilities: [vuln] }] }] });
  const semver = (name: string, id: string, ranges: [string, string][], severity = "CRITICAL"): OsvVulnerability => ({
    id, summary: `${id} summary`, database_specific: { severity },
    affected: [{ package: { name, ecosystem: "npm" }, ranges: ranges.map(([introduced, fixed]) => ({ type: "SEMVER", events: [{ introduced }, { fixed }] })) }],
  });
  const one = async (result: OsvScanResult): Promise<Finding> => {
    const findings = await parseOsvFindings(result, registryLockfile(result), FIXTURE_REGISTRY);
    expect(findings).toHaveLength(1);
    return findings[0]!;
  };

  it("tiers a lockfile-resolved version inside a plain SEMVER range high, and says why on the row", async () => {
    const finding = await one(record("minimist", "1.2.5", semver("minimist", "GHSA-xvch-5gv4-984h", [["0", "0.2.4"], ["1.0.0", "1.2.6"]])));
    expect(finding.precisionTier).toBe("high");
    expect(finding.evidence).toContain("High tier: minimist@1.2.5 is resolved by package-lock.json (its recorded integrity equals the npm registry's published dist.integrity for minimist@1.2.5, read from the test registry), and GHSA-xvch-5gv4-984h states its affected range as plain SEMVER (>= 1.0.0 < 1.2.6) containing that version");
  });

  // The verifier's examples from the #1509 scope note: Critical unauthenticated RCEs that were
  // waived as OSV-delivered and therefore paid-report-only. Ranges MEASURED at api.osv.dev on
  // 2026-10-23; each in-range lockfile version must now be high.
  it.each([
    ["GHSA-2xp9-vwfh-vxw4", [["10.0.0", "15.5.24"], ["16.0.0", "16.3.3"]], ["14.2.35", "16.3.2"]],
    ["GHSA-p293-qw3h-jr36", [["13.4.0", "15.5.24"], ["16.0.0", "16.3.3"]], ["14.2.35", "16.0.0"]],
    ["GHSA-vcvr-r3jv-pc5j", [["16.2.0", "16.3.6"]], ["16.2.0", "16.3.0", "16.3.5"]],
  ] as const)("puts %s in the free report on an in-range lockfile version", async (id, ranges, versions) => {
    for (const version of versions) {
      const finding = await one(record("next", version, semver("next", id, ranges.map(([a, b]) => [a, b]))));
      expect(finding.precisionTier, `${id} next@${version}`).toBe("high");
      expect(finding.severity).toBe("Critical");
    }
  });

  it("keeps an ECOSYSTEM range at review, naming the range shape", async () => {
    const vuln = semver("next", "GHSA-3h52-269p-cp9r", [["13.0", "14.2.15"]], "LOW");
    vuln.affected![0]!.ranges![0]!.type = "ECOSYSTEM";
    const finding = await one(record("next", "14.2.5", vuln));
    expect(finding.precisionTier).toBe("review");
    expect(finding.evidence).toContain("Review tier: next@14.2.5 is resolved by package-lock.json (its recorded integrity equals the npm registry's published dist.integrity for next@14.2.5, read from the test registry), but GHSA-3h52-269p-cp9r's affected range is not a plain SEMVER range containing it that Harvey can evaluate exactly (it includes an unsupported ECOSYSTEM range)");
  });

  it("keeps a limit-bearing SEMVER range at review", async () => {
    const vuln = semver("acme", "GHSA-limt-0000-0000", [["0", "2.0.0"]]);
    vuln.affected![0]!.ranges![0]!.events!.push({ limit: "3.0.0" });
    expect((await one(record("acme", "1.0.0", vuln))).precisionTier).toBe("review");
  });

  // GitLab #1522: the osv-scanner path, with the three flatmap-stream@0.1.1 records as api.osv.dev
  // returned them on 2026-10-30 (MEASURED: MAL-2025-20690 has no severity, no aliases, no related).
  it("rates an unrated MAL- record Critical with its stated basis, and relates it to the same version's GHSA rows", async () => {
    const malicious: OsvVulnerability[] = [
      { id: "MAL-2025-20690", summary: "Malicious code in flatmap-stream (npm)", affected: [{ package: { name: "flatmap-stream", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] },
      { id: "GHSA-mh6f-8j2x-4483", summary: "Critical severity vulnerability that affects event-stream and flatmap-stream", database_specific: { severity: "CRITICAL" }, affected: [{ package: { name: "flatmap-stream", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] },
    ];
    const report: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "flatmap-stream", version: "0.1.1", ecosystem: "npm" }, vulnerabilities: malicious }] }] };
    const findings = await parseOsvFindings(report, registryLockfile(report), FIXTURE_REGISTRY);
    expect(findings.map((f) => [f.id, f.severity])).toEqual([["DEP-OSV-MAL-2025-20690-flatmap-stream@0.1.1", "Critical"], ["DEP-OSV-GHSA-mh6f-8j2x-4483-flatmap-stream@0.1.1", "Critical"]]);
    expect(findings[0]!.evidence).toContain("Rated Critical from Harvey's rating for an OSV malicious-package (MAL-) record, which carries no severity of its own: the record states this published package version is malware");
    expect(findings[0]!.impact).toContain("The same flatmap-stream version is also matched by GHSA-mh6f-8j2x-4483 (Critical)");
    // An unrated record that is not a malicious-package record keeps the disclosed default.
    const unrated: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "acme", version: "1.0.0", ecosystem: "npm" }, vulnerabilities: [{ id: "GHSA-none-0000-0000", summary: "unrated", affected: [{ package: { name: "acme", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }] }] }] }] };
    const [plain] = await parseOsvFindings(unrated, registryLockfile(unrated), FIXTURE_REGISTRY);
    expect([plain?.severity, plain?.evidence.includes("Harvey's default")]).toEqual(["Medium", true]);
  });

  it("keeps a match made only by an explicit version list at review", async () => {
    const finding = await one(record("flatmap-stream", "0.1.1", { id: "GHSA-9x64-5r7x-2q53", summary: "malicious", database_specific: { severity: "CRITICAL" }, affected: [{ package: { name: "flatmap-stream", ecosystem: "npm" }, versions: ["0.1.1"] }] }));
    expect(finding.precisionTier).toBe("review");
    expect(finding.evidence).toContain("the advisory names this version in an explicit version list, not in a SEMVER range");
  });

  it("keeps a provider match its own SEMVER range does not contain at review rather than trusting it", async () => {
    const finding = await one(record("next", "16.4.1", semver("next", "GHSA-673q-mjm6-r5xr", [["16.0.0", "16.4.1"]])));
    expect(finding.precisionTier).toBe("review");
    expect(finding.evidence).toContain("no SEMVER interval of the advisory contains this version");
  });

  it("keeps an advisory with no affected entry for the package at review", async () => {
    expect((await one(record("acme", "1.0.0", { id: "GHSA-none-0000-0000", summary: "no affected data" }))).precisionTier).toBe("review");
  });
});

// GitLab #1509 fix round (verifier finding, MEASURED on MR !76), re-ruled by #1544 (operator ruling
// 2026-10-23): the lockfile half of the rule decides whether an entry is the npm registry's artifact
// BY CONTENT. Its recorded integrity must equal the registry's published dist.integrity, whichever
// host, mirror or file delivered it; a different hash, no hash, an unpublished version or a failed
// lookup keeps the in-range row at review and says why. The registry control stays high.
describe("OSV tier rule: the lockfile entry must be the npm registry's artifact, by content (#1509, #1544)", () => {
  const lodash: OsvVulnerability = {
    id: "GHSA-jf85-cpcp-j695", summary: "Prototype Pollution in lodash", database_specific: { severity: "CRITICAL" },
    affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }] }],
  };
  const PUBLISHED = "sha512-cQKh8igo5QUhZ7lg38DYWAxMvjSAKG0A8wGSVimP07SIUEK2UO+arSRKbRZWtelMtN5V0Hkwh5ryOto/SshYIg==";
  const npm = (answers: Record<string, string | null> = { "lodash@4.17.11": PUBLISHED }): RegistryIntegritySource & { asked: string[] } => {
    const asked: string[] = [];
    return {
      asked,
      provenance: "read from the test registry",
      async publishedIntegrity(name, version) {
        asked.push(`${name}@${version}`);
        if (!Object.hasOwn(answers, `${name}@${version}`)) throw new TypeError("fetch failed");
        return answers[`${name}@${version}`]!;
      },
    };
  };
  const report = (vulnerabilities: OsvVulnerability[] = [lodash]): OsvScanResult => ({ results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "lodash", version: "4.17.11", ecosystem: "npm" }, vulnerabilities }] }] });
  const lockWith = (entry: Record<string, unknown>) => () => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "fixture" }, "node_modules/lodash": { version: "4.17.11", ...entry } } });
  const tierOf = async (entry: Record<string, unknown>, registry: RegistryIntegrityInput = npm()): Promise<Finding> => {
    const findings = await parseOsvFindings(report(), lockWith(entry), registry);
    expect(findings).toHaveLength(1);
    return findings[0]!;
  };

  it("tiers the registry control high and states the content basis on the row", async () => {
    const finding = await tierOf({ resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz", integrity: PUBLISHED });
    expect(finding.precisionTier).toBe("high");
    expect(finding.evidence).toContain("High tier: lodash@4.17.11 is resolved by package-lock.json (its recorded integrity equals the npm registry's published dist.integrity for lodash@4.17.11, read from the test registry), and GHSA-jf85-cpcp-j695 states its affected range as plain SEMVER (< 4.17.12) containing that version, so the version match is exact.");
  });

  it.each([
    ["private-mirror (Artifactory)", { resolved: "https://artifactory.example.com/artifactory/api/npm/npm-remote/lodash/-/lodash-4.17.11.tgz", integrity: PUBLISHED }],
    ["file-tarball with the registry's bytes", { resolved: "file:vendor/lodash-4.17.11.tgz", integrity: PUBLISHED }],
    ["no-resolved (omit-lockfile-registry-resolved)", { integrity: PUBLISHED }],
  ])("tiers a %s entry high, because its integrity equals the registry's", async (_kind, entry) => {
    expect((await tierOf(entry)).precisionTier).toBe("high");
  });

  it.each([
    ["git-resolved", { resolved: "git+ssh://git@github.com/lodash/lodash.git#0843bd46ef805dd03c0c8d804630804f3ba0ca3c" }, "recorded with no integrity hash (fetched from a git repository (github.com)), so its bytes are not established as the npm registry's"],
    ["patched URL-tarball", { resolved: "https://example.com/forks/lodash-4.17.11-patched.tgz", integrity: "sha512-patched" }, `recorded with integrity sha512-patched (fetched from https://example.com), which differs from the npm registry's published dist.integrity for lodash@4.17.11 (${PUBLISHED}): the same name and version with different bytes, such as a fork or an internally patched build`],
    ["patched private-mirror", { resolved: "https://artifactory.example.com/artifactory/api/npm/npm-internal/lodash/-/lodash-4.17.11.tgz", integrity: "sha512-patched" }, `recorded with integrity sha512-patched (fetched from https://artifactory.example.com), which differs from the npm registry's published dist.integrity for lodash@4.17.11 (${PUBLISHED})`],
    ["no resolved and no integrity", {}, "recorded with no integrity hash and no resolved source, so its bytes are not established as the npm registry's"],
    ["registry URL with no integrity", { resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz" }, "recorded with no integrity hash (fetched from https://registry.npmjs.org), so its bytes are not established as the npm registry's"],
  ])("keeps a %s entry inside a SEMVER range at review and names why", async (_kind, entry, reason) => {
    const finding = await tierOf(entry);
    expect(finding.precisionTier).toBe("review");
    expect(finding.evidence).toContain(`Review tier: package-lock.json resolves lodash@4.17.11, but that entry is ${reason}`);
    expect(finding.evidence).not.toContain("the version match is exact");
  });

  it("fails closed: an unreachable registry, an unpublished version and a run with no registry all stay review", async () => {
    const entry = { resolved: "https://artifactory.example.com/artifactory/api/npm/npm-remote/lodash/-/lodash-4.17.11.tgz", integrity: PUBLISHED };
    const unreachable = await tierOf(entry, npm({}));
    expect(unreachable.precisionTier).toBe("review");
    expect(unreachable.evidence).toContain("which was not compared with the npm registry's published dist.integrity for lodash@4.17.11 because the lookup failed: fetch failed");
    const unpublished = await tierOf(entry, npm({ "lodash@4.17.11": null }));
    expect(unpublished.precisionTier).toBe("review");
    expect(unpublished.evidence).toContain("but the npm registry publishes no lodash@4.17.11 to compare it with");
    const offline = await tierOf(entry, { unavailable: "this run makes no network requests (skipNetworkChecks) and no committed registry snapshot was supplied" });
    expect(offline.precisionTier).toBe("review");
    expect(offline.evidence).toContain("because this run makes no network requests (skipNetworkChecks)");
  });

  it("asks the registry once per identity, however many advisories it carries", async () => {
    const registry = npm();
    const findings = await parseOsvFindings(report([lodash, { ...lodash, id: "GHSA-4xc9-xhrj-v574" }]), lockWith({ integrity: PUBLISHED }), registry);
    expect(findings.map((f) => f.precisionTier)).toEqual(["high", "high"]);
    expect(registry.asked).toEqual(["lodash@4.17.11"]);
  });

  it("aborts instead of tiering when a committed snapshot lacks the answer", async () => {
    await expect(parseOsvFindings(report(), lockWith({ integrity: PUBLISHED }), { provenance: "snapshot", publishedIntegrity: async () => { throw new RegistryIntegrityAbort("registry snapshot has no entry for lodash@4.17.11"); } }))
      .rejects.toThrow("registry snapshot has no entry for lodash@4.17.11");
  });

  it("keeps a row at review when the lockfile has no entry for it, or fails to read", async () => {
    const absent = (await parseOsvFindings(report(), () => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "fixture" } } }), npm()))[0]!;
    expect(absent.precisionTier).toBe("review");
    expect(absent.evidence).toContain("not found as an entry of that lockfile");
    const unread = (await parseOsvFindings(report(), () => undefined, npm()))[0]!;
    expect(unread.precisionTier).toBe("review");
    expect(unread.evidence).toContain("in a lockfile Harvey could not read or parse");
  });

  it("never turns a withdrawn advisory into a row, as manifest-osv.ts does not", async () => {
    const lockfile = lockWith({ resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.11.tgz", integrity: PUBLISHED });
    expect(await parseOsvFindings(report([{ ...lodash, withdrawn: "2026-10-20T00:00:00Z" }]), lockfile, npm())).toEqual([]);
    expect(await parseOsvFindings(report([lodash]), lockfile, npm())).toHaveLength(1);
  });
});

// GitLab #1544 acceptance per lockfile format: the same minimist@1.2.5 (inside GHSA-xvch-5gv4-984h's
// plain SEMVER range) resolved through a private mirror is high when its recorded integrity equals
// the registry's and review when it differs. The pnpm integrity-only shape (registry host in .npmrc)
// was accepted under any registry before #1544; it now passes only the content comparison. Yarn
// Berry's checksum is a different format: it keeps MR !76's rule and the row says it was not compared.
describe("OSV tier rule per lockfile format: a private mirror decided by content (#1544)", () => {
  const PUBLISHED = "sha512-FM9nNUYrRBAELZQT3xeZQ7fmMOBg6nWNmJKTcgsJeaLstP/UODVpGsr5OhXhhXg6f+qtJ8uiZ+PUxkDWcgIXLw==";
  const minimist: OsvVulnerability = {
    id: "GHSA-xvch-5gv4-984h", summary: "Prototype Pollution in minimist", database_specific: { severity: "CRITICAL" },
    affected: [{ package: { name: "minimist", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.6" }] }] }],
  };
  const asked: string[] = [];
  const registry: RegistryIntegritySource = { provenance: "read from the test registry", publishedIntegrity: async (name, version) => { asked.push(`${name}@${version}`); return PUBLISHED; } };
  const lockfiles: Record<string, [string, (integrity: string) => string]> = {
    "package-lock (Artifactory)": ["package-lock.json", (integrity) => JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "fixture" }, "node_modules/minimist": { version: "1.2.5", resolved: "https://artifactory.example.com/artifactory/api/npm/npm-remote/minimist/-/minimist-1.2.5.tgz", integrity } } })],
    "Yarn classic (Nexus)": ["yarn.lock", (integrity) => `# yarn lockfile v1\n\n\nminimist@1.2.5:\n  version "1.2.5"\n  resolved "https://nexus.example.com/repository/npm-proxy/minimist/-/minimist-1.2.5.tgz#67d6"\n  integrity ${integrity}\n`],
    "pnpm tarball (Verdaccio)": ["pnpm-lock.yaml", (integrity) => `lockfileVersion: '9.0'\n\npackages:\n\n  minimist@1.2.5:\n    resolution: {integrity: ${integrity}, tarball: https://verdaccio.example.com/minimist/-/minimist-1.2.5.tgz}\n`],
    "pnpm integrity-only": ["pnpm-lock.yaml", (integrity) => `lockfileVersion: '9.0'\n\npackages:\n\n  minimist@1.2.5:\n    resolution: {integrity: ${integrity}}\n`],
  };
  const rowFor = async (path: string, text: string): Promise<Finding> => {
    const result: OsvScanResult = { results: [{ source: { path }, packages: [{ package: { name: "minimist", version: "1.2.5", ecosystem: "npm" }, vulnerabilities: [minimist] }] }] };
    const findings = await parseOsvFindings(result, () => text, registry);
    expect(findings).toHaveLength(1);
    return findings[0]!;
  };

  it.each(Object.keys(lockfiles))("tiers a %s entry high when its integrity equals the registry's", async (format) => {
    const [path, lock] = lockfiles[format]!;
    const finding = await rowFor(path, lock(PUBLISHED));
    expect(finding.precisionTier).toBe("high");
    expect(finding.evidence).toContain("its recorded integrity equals the npm registry's published dist.integrity for minimist@1.2.5");
  });

  it.each(Object.keys(lockfiles))("keeps a %s entry at review when its integrity differs, naming the mismatch", async (format) => {
    const [path, lock] = lockfiles[format]!;
    const finding = await rowFor(path, lock("sha512-patchedbuild"));
    expect(finding.precisionTier).toBe("review");
    expect(finding.evidence).toContain(`recorded with integrity sha512-patchedbuild`);
    expect(finding.evidence).toContain(`which differs from the npm registry's published dist.integrity for minimist@1.2.5 (${PUBLISHED})`);
  });

  it("keeps a Yarn Berry npm: entry on the current rule and discloses its checksum was not compared", async () => {
    asked.length = 0;
    const berry = ["__metadata:", "  version: 8", "  cacheKey: 10c0", "", '"minimist@npm:1.2.5":', "  version: 1.2.5", '  resolution: "minimist@npm:1.2.5"', "  checksum: 10c0/84e8de59", "  languageName: node", ""].join("\n");
    const finding = await rowFor("yarn.lock", berry);
    expect(finding.precisionTier).toBe("high");
    expect(finding.evidence).toContain("High tier: minimist@1.2.5 is resolved by yarn.lock (Yarn Berry records an npm: registry resolution with a checksum, but Berry's checksum hashes Yarn's own cache archive, a different format from the npm registry's dist.integrity, so its bytes were not compared with the registry's; the entry is accepted on its npm: resolution, whichever registry .yarnrc.yml names)");
    expect(asked).toEqual([]);
  });
});

// GitLab #1503 review, carried onto the OSV path by #1509: "upgrade to the matched line's fix" read
// as "this version or later", and a later version can sit inside a later affected range of the same
// advisory. A client on 14.x following "15.5.16 or later" could land on next@16.0.0..16.2.4 and stay
// vulnerable to GHSA-c4j6-fc7j-m34r. The retired curated rows named every later line's fix; OSV rows
// name every published fix that is outside every affected interval, labelled by its line.
describe("OSV remediation names every safe fix on a later line (#1509, from #1503)", () => {
  const october = JSON.parse(readFileSync(new URL("./__fixtures__/advisory-freshness/next-2026-10-14.json", import.meta.url), "utf8")) as { osvQuery: { vulns: OsvVulnerability[] } };
  const captured = JSON.parse(readFileSync(new URL("./__fixtures__/osv/osv-scanner-2.3.8-report.json", import.meta.url), "utf8")) as OsvScanResult;
  const c4j6 = captured.results!.flatMap((r) => r.packages ?? []).flatMap((p) => p.vulnerabilities ?? []).find((v) => v.id === "GHSA-c4j6-fc7j-m34r")!;
  const fixAt = async (vuln: OsvVulnerability, version: string): Promise<string> => {
    const result: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "next", version, ecosystem: "npm" }, vulnerabilities: [vuln] }] }] };
    return (await parseOsvFindings(result, registryLockfile(result), FIXTURE_REGISTRY))[0]!.fix;
  };
  const vuln = (id: string): OsvVulnerability => october.osvQuery.vulns.find((v) => v.id === id)!;

  it("names the 15.x and the 16.x fix for an advisory whose ranges span majors", async () => {
    expect(await fixAt(c4j6, "14.2.35")).toBe("Upgrade next from 14.2.35 to 15.5.16 (15.x line), or to a later line's fix: 16.2.5 (16.x line). Each is a published fix outside every affected SEMVER interval in GHSA-c4j6-fc7j-m34r; a release between them can sit inside a later affected range, so do not read any one of them as \"this version or later\". Verify that the lockfile resolves the chosen release after updating.");
    for (const id of ["GHSA-2464-fhr4-w9xw", "GHSA-p3m5-59mp-jv5r"]) {
      const fix = await fixAt(vuln(id), "15.4.0");
      expect(fix, id).toContain("Upgrade next from 15.4.0 to 15.5.28 (15.x line), or to a later line's fix: 16.4.1 (16.x line).");
    }
  });

  it("names only the matched line's fix once nothing later can be landed on", async () => {
    expect(await fixAt(c4j6, "16.1.0")).toBe("Upgrade next from 16.1.0 to 16.2.5, a published fix outside every affected SEMVER interval in GHSA-c4j6-fc7j-m34r. Verify that the lockfile resolves 16.2.5 after updating.");
    expect(await fixAt(vuln("GHSA-673q-mjm6-r5xr"), "16.0.5")).toContain("Upgrade next from 16.0.5 to 16.4.1, a published fix");
  });

  it("names every later fixed boundary for every captured multi-range record, at every in-range line", async () => {
    const order = (a: string, b: string): number => { const [x, y] = [a, b].map((v) => v.split(".").map(Number)); return x![0]! - y![0]! || x![1]! - y![1]! || x![2]! - y![2]!; };
    const records = [c4j6, vuln("GHSA-2464-fhr4-w9xw"), vuln("GHSA-p3m5-59mp-jv5r")];
    for (const record of records) {
      const intervals = record.affected!.flatMap((a) => a.ranges ?? []).map((r) => r.events!) .map((events) => ({ from: events.find((e) => e.introduced)!.introduced!, fixed: events.find((e) => e.fixed)!.fixed! }));
      for (const { from, fixed } of intervals) {
        const fix = await fixAt(record, from === "0" ? "0.0.1" : from);
        for (const later of intervals.map((i) => i.fixed).filter((f) => order(f, fixed) >= 0)) expect(fix, `${record.id} from ${from} must name ${later}`).toContain(later);
      }
    }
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
  // The report was captured from this lockfile (__fixtures__/osv/PROVENANCE.md), so the tier rule reads it.
  const calibrationLockfile = (): string => readFileSync(join(import.meta.dirname, "../../targets/calibration/package-lock.json"), "utf8");
  it("keeps the fixture honest: osv-scanner's severity score is a CVSS VECTOR, never a number", async () => {
    const scores = capturedVulns.flatMap((v) => (v.severity ?? []).map((s) => s.score));
    expect(scores.length).toBeGreaterThan(0);
    for (const score of scores) {
      expect(score).toMatch(/^CVSS:\d/);
      expect(Number(score?.split("/")[0])).toBeNaN();
    }
  });

  it("rates each advisory from its own severity band instead of collapsing to Medium (#1063)", async () => {
    const byId = new Map((await parseOsvFindings(capturedOsvReport, calibrationLockfile, CALIBRATION_REGISTRY)).map((f) => [f.id, f.severity]));
    expect(byId.get("DEP-OSV-GHSA-jf85-cpcp-j695-lodash@4.17.11")).toBe("Critical"); // lodash, CRITICAL
    expect(byId.get("DEP-OSV-GHSA-5c6j-r48x-rmvq-serialize-javascript@4.0.0")).toBe("High"); // serialize-javascript, HIGH
    expect(byId.get("DEP-OSV-GHSA-89xv-2m56-2m9x-next@14.2.35")).toBe("High"); // next, HIGH, CVSS_V4 only
    expect(byId.get("DEP-OSV-GHSA-952p-6rrq-rcjv-micromatch@3.1.10")).toBe("Medium"); // micromatch, MODERATE
    expect(byId.get("DEP-OSV-GHSA-848j-6mx2-7j84-elliptic@6.6.1")).toBe("Low"); // elliptic, LOW
  });

  it("retains every advisory hit when no emitted representative is supplied", async () => {
    const ids = (await parseOsvFindings(capturedOsvReport, calibrationLockfile, CALIBRATION_REGISTRY)).map((f) => f.id);
    expect(ids).toContain("DEP-OSV-GHSA-c4j6-fc7j-m34r-next@14.2.35");
    expect(ids.length).toBe(capturedVulns.length);
  });

  it("names what the rating came from, so a reader can tell a real rating from a default", async () => {
    const critical = (await parseOsvFindings(capturedOsvReport, calibrationLockfile, CALIBRATION_REGISTRY)).find((f) => f.id === "DEP-OSV-GHSA-jf85-cpcp-j695-lodash@4.17.11");
    expect(critical?.evidence).toContain("Rated Critical from the advisory's own CRITICAL rating");
  });

  // GitLab #1509: every captured row is lockfile-resolved and every captured range plain SEMVER, so all
  // are high; before the ruling this asserted the opposite ("a version match is review").
  it("tiers every captured lockfile row high, because each captured range is plain SEMVER", async () => {
    expect((await parseOsvFindings(capturedOsvReport, calibrationLockfile, CALIBRATION_REGISTRY)).map((f) => f.precisionTier)).toEqual(capturedVulns.map(() => "high"));
  });

  it("discloses an unrated advisory rather than passing the Medium default off as a rating", async () => {
    const unrated: OsvScanResult = {
      results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "acme", version: "1.0.0" }, vulnerabilities: [{ id: "GHSA-none-none-none", summary: "unrated" }] }] }],
    };
    const finding = (await parseOsvFindings(unrated, registryLockfile(unrated), FIXTURE_REGISTRY))[0];
    expect(finding?.severity).toBe("Medium");
    expect(finding?.evidence).toContain("carried NO machine-readable severity");
  });

  // GitLab #1407 guard, reached by GitLab #1509's new axios lockfile fixtures: GHSA-m7pr-hjqh-92cm's
  // narrative cites "(#10661)", axios's own pull request, which a client reads as a Harvey issue.
  it("writes an advisory's own issue references as the vendor repository's, never as a bare #N", async () => {
    const vuln = { id: "GHSA-m7pr-hjqh-92cm", summary: "Axios: no_proxy bypass via IP alias allows SSRF", details: "The fix for no_proxy hostname normalization bypass (#10661) is incomplete.", database_specific: { severity: "MODERATE" } };
    const at = async (references: { type: string; url: string }[]) => {
      const result: OsvScanResult = { results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "axios", version: "1.8.2", ecosystem: "npm" }, vulnerabilities: [{ ...vuln, references }] }] }] };
      return (await parseOsvFindings(result, registryLockfile(result), FIXTURE_REGISTRY))[0]!.impact;
    };
    expect(await at([{ type: "WEB", url: "https://github.com/axios/axios/security/advisories/GHSA-m7pr-hjqh-92cm" }, { type: "PACKAGE", url: "https://github.com/axios/axios" }])).toContain("bypass (axios/axios#10661) is incomplete");
    expect(await at([{ type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-42038" }])).toContain("bypass (upstream issue 10661) is incomplete");
    expect(await at([])).not.toMatch(/(^|[^\w/])#\d/);
  });

  it("degrades gracefully to no findings for a target with no lockfile (runOsvScanner returns {})", async () => {
    expect(await parseOsvFindings({}, () => undefined, FIXTURE_REGISTRY)).toEqual([]);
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

    it("names the fixed version in the remediation instead of 'past the vulnerable range'", async () => {
      const f = (await parseOsvFindings(captured, registryLockfile(captured), FIXTURE_REGISTRY))[0];
      expect(f?.fix).toContain("Upgrade brace-expansion from 1.1.16 to 5.0.8");
      // The summary stays in the title — stripping it broke the calibration corpus's
      // P-NEXT-CVE-CACHE keyword match, which is the corpus catching a real regression.
      expect(f?.title).toBe("brace-expansion@1.1.16: brace-expansion: DoS via unbounded expansion length causing an out-of-memory process crash (advisory fix boundaries: 5.0.8)");
    });

    it("carries the advisory's CWE ids so #455 ticket routing works for the category", async () => {
      expect((await parseOsvFindings(captured, registryLockfile(captured), FIXTURE_REGISTRY))[0]?.cwe).toEqual(["CWE-400", "CWE-770"]);
    });

    it("does not print the one-line summary as both title and impact", async () => {
      const f = (await parseOsvFindings(captured, registryLockfile(captured), FIXTURE_REGISTRY))[0];
      expect(f?.impact).toContain("bounds the *number* of results");
      // The GitHub advisory template's leading "### Summary" heading is not the narrative.
      expect(f?.impact).not.toContain("###");
      expect(f?.impact).not.toBe(f?.title);
    });

    it("says so explicitly when the advisory publishes no fixed version — silence would read as 'just upgrade'", async () => {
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
      expect((await parseOsvFindings(noFix, registryLockfile(noFix), FIXTURE_REGISTRY))[0]?.fix).toContain("No fixed version is published");
    });
  });
});


// Issue #73, re-keyed by GitLab #1509 onto the curated entry that remains: committing a lockfile lets
// osv-scanner resolve jsonwebtoken@8.5.1, which falls in both the curated CVE-2022-23540 range
// (kept for its #255 severity divergence) and OSV's own GHSA-qwph-4952-7xr6 match. The advisory must
// be delivered once, as the curated row, never also as an OSV row or once as GHSA and once as CVE.
describe("curated + OSV dedup (issue #73)", () => {
  const represented = (findings: Finding[]) => ({
    entries: findings.map((finding) => ({ source: "package-lock.json", sourceSha256: "a".repeat(64), name: "jsonwebtoken", version: "8.5.1", finding })),
    record: (id: string, reason: string) => { findings.find((finding) => finding.id === id)!.evidence += ` ${reason}`; },
  });
  const qwph = { id: "GHSA-qwph-4952-7xr6", aliases: ["CVE-2022-23540"], summary: "jsonwebtoken unrestricted key type", database_specific: { severity: "MODERATE" } };
  const report = (vulnerabilities: OsvVulnerability[]): OsvScanResult => ({ results: [{ source: { path: "package-lock.json" }, packages: [{ package: { name: "jsonwebtoken", version: "8.5.1" }, vulnerabilities }] }] });

  it("merges to exactly one finding when OSV independently resolves the same GHSA as a curated CVE", async () => {
    const curated = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" });
    const merged = [...curated, ...await parseOsvFindings(report([qwph]), registryLockfile(report([qwph])), FIXTURE_REGISTRY, represented(curated))];
    expect(merged.map((f) => f.id)).toEqual(["DEP-CVE-2022-23540"]);
    expect(merged[0]?.evidence).toContain("npm:jsonwebtoken@8.5.1 from package-lock.json");
    expect(merged[0]?.evidence).toContain("duplicate OSV row is not delivered separately");
  });

  it("preserves two genuinely distinct advisories on the same package", async () => {
    const curated = checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" });
    const unrelated = { id: "GHSA-aaaa-bbbb-cccc", summary: "unrelated prototype pollution", database_specific: { severity: "MODERATE" } };
    const merged = [...curated, ...await parseOsvFindings(report([qwph, unrelated]), registryLockfile(report([qwph, unrelated])), FIXTURE_REGISTRY, represented(curated))];
    expect(merged.map((f) => f.id)).toEqual(["DEP-CVE-2022-23540", "DEP-OSV-GHSA-aaaa-bbbb-cccc-jsonwebtoken@8.5.1"]);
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

  it("gives each affected package its own id instead of colliding on the shared GHSA", async () => {
    const findings = await parseOsvFindings(sharedAdvisory, registryLockfile(sharedAdvisory), FIXTURE_REGISTRY);
    expect(findings).toHaveLength(2);
    const ids = findings.map((f) => f.id);
    expect(new Set(ids).size).toBe(2);
    expect(ids).toContain("DEP-OSV-GHSA-shared-0001-aaaa-pkg-a@1.0.0");
    expect(ids).toContain("DEP-OSV-GHSA-shared-0001-aaaa-pkg-b@2.0.0");
  });

  it("still collapses a genuine duplicate — same advisory, same package, same version", async () => {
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
    const findings = await parseOsvFindings(trueDuplicate, registryLockfile(trueDuplicate), FIXTURE_REGISTRY);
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
  it("discloses the CVE-pass coverage gap without claiming zero vulnerable dependencies", async () => {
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

  it.each([["missing", undefined], ["null", "null"], ["numeric", "5"], ["an object", "{a: 1}"]])("refuses a %s version and carries the reason to the client row", async (_label, version) => {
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

  it("does not raise the preflight gap for the valid inverse", async () => {
    const { execution } = run("real@1.0.0");
    expect(execution.inputs[0]!.inputGap).toBeUndefined();
    expect(execution.inputs[0]!.status).not.toBe("input-not-assessed");
  });
});

// GitLab #1544 inline fix: every real Yarn Berry lockfile records its root (and each workspace) as
// `<name>@workspace:<path>` at version 0.0.0-use.local. osv-scanner omits that first-party entry, so
// counting it as a resolved package turned every Berry lockfile into "partial" OSV coverage, and the
// dry-run's requireOsvExecution refused the B30 Berry fixture outright.
describe("a Yarn Berry workspace entry is first-party, not an unassessed resolved package (#1544)", () => {
  it("records the workspace as a workspace package and only the npm: entries as resolved", () => {
    const dir = mkdtempSync(join(tmpdir(), "osv-berry-"));
    try {
      writeFileSync(join(dir, "yarn.lock"), [
        "__metadata:", "  version: 8", "  cacheKey: 10c0", "",
        '"app@workspace:.":', "  version: 0.0.0-use.local", '  resolution: "app@workspace:."', "  languageName: unknown", "  linkType: soft", "",
        '"@scope/lib@workspace:packages/lib":', "  version: 0.0.0-use.local", '  resolution: "@scope/lib@workspace:packages/lib"', "  languageName: unknown", "  linkType: soft", "",
        '"minimist@npm:1.2.5":', "  version: 1.2.5", '  resolution: "minimist@npm:1.2.5"', "  checksum: 10c0/abc", "  languageName: node", "  linkType: hard", "",
      ].join("\n"));
      const input = inventoryOsvInputs(dir).inputs.find((candidate) => candidate.path === "yarn.lock")!;
      expect(input.resolvedPackages).toEqual(["npm:minimist@1.2.5"]);
      expect(input.workspacePackages).toEqual(["npm:@scope/lib@0.0.0-use.local", "npm:app@0.0.0-use.local"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

// GitLab #2646: eight High undici advisories nodejs/undici published on 2026-12-04, each with several release lines.
// OSV answered no record for any of them on 2026-12-07, so each is curated here from the repository advisory's own ranges.
describe("undici December 2026 repository advisories, curated while OSV carries no record", () => {
  const cves = { a: "CVE-2026-138000", b: "CVE-2026-139849", c: "CVE-2026-137980", d: "CVE-2026-141996", e: "CVE-2026-141997", f: "CVE-2026-139829", g: "CVE-2026-133890", h: "CVE-2026-137987" } as const;
  const ghsas = ["GHSA-4232-7jh5-4qqf", "GHSA-5p8q-mfqp-v63m", "GHSA-8gc2-q8ww-ghwg", "GHSA-fgj4-8x8v-fqhm", "GHSA-h5rf-4xrf-76mc", "GHSA-mf4q-95qj-5v8f", "GHSA-v75p-g438-v7rr", "GHSA-w33r-f3gw-3gch"];
  const drawn = (version: string): string[] => checkKnownDependencyCVEs({ undici: version }).map((f) => f.id).filter((id) => Object.values(cves).some((cve) => id === `DEP-${cve}`)).sort();
  const want = (...keys: (keyof typeof cves)[]): string[] => keys.map((key) => `DEP-${cves[key]}`).sort();

  it.each<[string, (keyof typeof cves)[]]>([
    ["5.7.0", []],
    ["6.8.0", ["d"]],
    ["6.14.0", ["b", "d"]],
    ["6.26.0", ["b", "d", "e"]],
    ["6.29.1", ["b", "d", "e"]],
    ["6.29.2", []],
    ["7.0.0", ["b", "c", "d", "f"]],
    ["7.17.0", ["b", "c", "d", "f", "h"]],
    ["7.26.0", ["b", "c", "d", "e", "f", "h"]],
    ["7.30.1", ["b", "c", "d", "e", "f", "g", "h"]],
    ["7.30.3", ["b", "c", "d", "e", "f", "g", "h"]],
    ["7.30.4", []],
    ["8.0.0", ["b", "c", "d", "f", "h"]],
    ["8.3.0", ["b", "c", "d", "e", "f", "h"]],
    ["8.4.1", ["b", "c", "d", "f", "h"]],
    ["8.12.0", ["a", "b", "c", "d", "f", "h"]],
    ["8.12.2", ["a", "b", "c", "d", "f", "g", "h"]],
    ["8.14.0", ["a", "b", "c", "d", "f", "g", "h"]],
    ["8.14.1", []],
  ])("undici@%s draws %j", (version, expected) => {
    expect(drawn(version)).toEqual(want(...expected));
  });

  it("reaches the report at high tier with the advisory's own fix text", () => {
    const rows = checkKnownDependencyCVEs({ undici: "7.30.3" });
    for (const key of ["b", "c", "d", "f", "g", "h"] as const) {
      const row = rows.find((f) => f.id === `DEP-${cves[key]}`);
      expect(row?.precisionTier, cves[key]).toBe("high");
      expect(row?.severity, cves[key]).toBe("High");
      expect(row?.fix, cves[key]).toContain("7.30.4");
    }
  });

  it("restates every release line as a claim against its repository advisory", () => {
    const lines = (advisory: string) => CURATED_CLAIMS.filter((claim) => claim.advisory === advisory).map((c) => [c.introduced, c.fixed]);
    expect(lines("GHSA-4232-7jh5-4qqf")).toEqual([["8.12.0", "8.14.1"]]);
    expect(lines("GHSA-h5rf-4xrf-76mc")).toEqual([["6.26.0", "6.29.2"], ["7.26.0", "7.30.4"], ["8.3.0", "8.4.1"]]);
    expect(lines("GHSA-5p8q-mfqp-v63m")).toEqual([["6.14.0", "6.29.2"], ["7.0.0", "7.30.4"], ["8.0.0", "8.14.1"]]);
    const mine = CURATED_CLAIMS.filter((claim) => ghsas.includes(claim.advisory));
    expect(mine.every((claim) => claim.kept === "osv-missing" && claim.repoAdvisory?.endsWith(`/${claim.advisory}`))).toBe(true);
  });

  // The advisory-freshness check fails the day one of these is neither curated nor waived; this fails the same day in the suite.
  it("keeps each of the eight either curated or waived", () => {
    const represented = (curated: readonly string[], waived: readonly string[]): string[] => ghsas.filter((g) => !curated.includes(g) && !waived.includes(g));
    const curatedNow = CURATED_CLAIMS.filter((claim) => claim.pkg === "undici").map((claim) => claim.advisory);
    const waivedNow = ADVISORY_WAIVERS.filter((waiver) => waiver.pkg === "undici").map((waiver) => waiver.advisory);
    expect(represented(curatedNow, waivedNow)).toEqual([]);
  });
});

import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Finding } from "../findings.js";
import { checkKnownDependencyCVEs, runOsvScanner, type OsvInputInventory, type OsvVulnerability } from "./dependencies.js";
import { CALIBRATION_MANIFEST_OSV_SNAPSHOT, checkManifestOsvAdvisories, committedManifestAdvisorySource, liveManifestAdvisorySource, lockfileLessManifests, recordingManifestAdvisorySource, type DeclaredManifest, type ManifestAdvisorySource } from "./manifest-osv.js";
import { MechanicalScanContext } from "./mechanical-context.js";
import { runRegisteredDependencyDetectors } from "./mechanical-dependency-registry.js";
import { runRegisteredNormalizationEngines } from "./mechanical-normalization-registry.js";
import { assembleEngagementDocument } from "../audit-report.js";
import { conservationLedger } from "../conservation-ledger.js";
import { renderFidelityBreaches } from "../render-fidelity.js";
import { buildHtml } from "../../report-template/render.mjs";
import { esc } from "../../report-template/sections.mjs";

const advisory = (id: string, pkg: string, events: Record<string, string>[], severity = "HIGH", extra: Partial<OsvVulnerability> = {}): OsvVulnerability => ({
  id, summary: `${id} summary`, details: `${id} details paragraph.`, database_specific: { severity },
  affected: [{ package: { name: pkg, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events }] }], ...extra,
});

function source(records: Record<string, OsvVulnerability[]>, specs: Record<string, { dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }> = {}): ManifestAdvisorySource & { queried: string[] } {
  const queried: string[] = [];
  return {
    queried,
    provenance: "controlled test source",
    async advisories(name) {
      queried.push(name);
      if (name === "unreachable") throw new Error("connect ECONNREFUSED");
      return records[name] ?? [];
    },
    async dependencySpecs(name, version) {
      const found = specs[`${name}@${version}`];
      if (!found) throw new Error(`no registry manifest for ${name}@${version}`);
      return found;
    },
  };
}

const run = (dependencies: Record<string, string>, src: ManifestAdvisorySource | { unavailable: string }, curatedFindings: Finding[] = [], path = "package.json") =>
  checkManifestOsvAdvisories({ manifests: [{ path, dependencies }], source: src, curatedFindings });
const coverage = (findings: Finding[]): Finding => findings.find((f) => f.id === "DEP-OSVQ-00")!;
const rows = (findings: Finding[]): Finding[] => findings.filter((f) => f.id !== "DEP-OSVQ-00");

const AXIOS = advisory("GHSA-jr5f-v2jv-69x6", "axios", [{ introduced: "1.0.0" }, { fixed: "1.8.2" }], "HIGH", { aliases: ["CVE-2025-27152"] });
// The curated entry that remains after GitLab #1509 (kept for its #255 severity divergence).
const JWT = advisory("GHSA-qwph-4952-7xr6", "jsonwebtoken", [{ introduced: "0" }, { fixed: "9.0.0" }], "MODERATE", { aliases: ["CVE-2022-23540"] });

describe("checkManifestOsvAdvisories — what a declared range allows (#1503 part 1)", () => {
  it("raises a declared range that admits an affected version, as an allowance at review tier, never as installed", async () => {
    const [row] = rows(await run({ axios: "^1.7.2" }, source({ axios: [AXIOS] })));
    expect(row?.id).toBe("DEP-OSVQ-GHSA-jr5f-v2jv-69x6-axios#package.json");
    expect(row?.precisionTier).toBe("review");
    expect(row?.severity).toBe("High");
    expect(row?.location).toBe("package.json (axios)");
    expect(row?.evidence).toContain("package.json declares axios@^1.7.2, which allows axios@1.7.2, a version GHSA-jr5f-v2jv-69x6 lists as affected (affected range >= 1.0.0 < 1.8.2)");
    expect(row?.evidence).toContain("not a measured installed version");
    expect(row?.evidence).not.toContain("Installed");
    expect(row?.title).toContain("(declared range, no lockfile) allows GHSA-jr5f-v2jv-69x6");
    expect(row?.title).toContain("advisory fix boundaries: 1.8.2");
    // GitLab #1504: the boundary is a structured field too, not only title prose.
    expect(row?.fixedBoundaries).toEqual([{ package: "axios", version: "1.8.2" }]);
    expect(row?.evidence).toContain("Review tier: package.json declares axios@^1.7.2, a range rather than a version");
  });

  it("names the lowest affected version a range admits, not only its floor", async () => {
    // ^1.9.0 admits 1.9.0..<2.0.0; the advisory covers 1.9.5..<1.9.7, above the floor.
    const later = advisory("GHSA-later", "axios", [{ introduced: "1.9.5" }, { fixed: "1.9.7" }]);
    expect(rows(await run({ axios: "^1.9.0" }, source({ axios: [later] })))[0]?.evidence).toContain("which allows axios@1.9.5");
  });

  // GitLab #1509 condition 1: an exact pin is the one manifest declaration any install lands on, so
  // with a plain SEMVER range the pinned row is high (free report); the range row above stays review.
  it("states an exact pin as pinned, at high tier when OSV's range is plain SEMVER", async () => {
    const [row] = rows(await run({ axios: "1.7.2" }, source({ axios: [AXIOS] })));
    expect(row?.evidence).toContain("package.json pins axios@1.7.2 exactly");
    expect(row?.title).toContain("axios@1.7.2 (pinned, no lockfile)");
    expect(row?.precisionTier).toBe("high");
    expect(row?.evidence).toContain("The pin admits exactly this version");
    expect(row?.evidence).toContain("High tier: axios@1.7.2 is pinned exactly in package.json, and GHSA-jr5f-v2jv-69x6 states its affected range as plain SEMVER (>= 1.0.0 < 1.8.2)");
    // GitLab #1544 scope note: the #1509 ruling keeps an exact pin high, and the row says plainly
    // that no registry-provenance check was possible.
    expect(row?.evidence).toContain("No registry-provenance check was possible: with no lockfile there is no recorded integrity hash to compare with the npm registry's published one");
  });

  // GitLab #1566 (a)/(b) and #1575: the lockfile-less fix sentence is client-visible text. A pin names the
  // release with the no-lockfile closing; a declared range never takes the single-version upgrade sentence.
  it("words an exact pin's fix as an upgrade with the no-lockfile closing, never the lockfile one", async () => {
    const [row] = rows(await run({ axios: "1.7.2" }, source({ axios: [AXIOS] })));
    expect(row?.fix).toBe("Upgrade axios from 1.7.2 to 1.8.2, a published fix outside every affected SEMVER interval in GHSA-jr5f-v2jv-69x6. Verify that an install resolves 1.8.2 after updating, and commit a lockfile so the version that resolves is auditable.");
    expect(row?.fix).not.toContain("the lockfile resolves");
  });

  it("keeps a declared range's fix as the boundary sentence, not a pinned upgrade (#1566 mutant b)", async () => {
    const [row] = rows(await run({ axios: "^1.7.2" }, source({ axios: [AXIOS] })));
    expect(row?.fix).toBe("Declare axios at a version outside every affected range of GHSA-jr5f-v2jv-69x6 (OSV fix boundaries: 1.8.2), and commit a lockfile so the version that resolves is auditable.");
  });

  it("keeps an exact pin's fix as the no-fixed-version sentence when the advisory names no fix (#1566 mutants c, d)", async () => {
    const unfixed = advisory("GHSA-unfixed", "axios", [{ introduced: "1.0.0" }]);
    const [row] = rows(await run({ axios: "1.7.2" }, source({ axios: [unfixed] })));
    expect(row?.fix).toBe("GHSA-unfixed names no fixed version for axios; replace or remove the dependency, and commit a lockfile so the version that resolves is auditable.");
  });

  // GitLab #1509 condition 2: the pin alone is not enough. An ECOSYSTEM range — evaluable here, so
  // the row is still delivered — keeps a pinned match at review.
  it("keeps an exact pin at review when OSV states the range as ECOSYSTEM, not SEMVER", async () => {
    const ecosystem = advisory("GHSA-3h52-269p-cp9r", "next", [{ introduced: "13.0" }, { fixed: "14.2.15" }], "LOW");
    ecosystem.affected![0]!.ranges![0]!.type = "ECOSYSTEM";
    const [row] = rows(await run({ next: "14.2.5" }, source({ next: [ecosystem] })));
    expect(row?.precisionTier).toBe("review");
    expect(row?.evidence).toContain("Review tier: next@14.2.5 is pinned exactly in package.json, but GHSA-3h52-269p-cp9r's affected range is not a plain SEMVER range containing it that Harvey can evaluate exactly (it includes an unsupported ECOSYSTEM range)");
  });

  it.each([
    ["^1.8.2", "the range floor is the fix"],
    ["~0.30.0", "a tilde range wholly on the unaffected 0.30 line"],
    ["1.8.2", "an exact pin at the fix"],
    [">=2.0.0 <3", "a comparator range past every affected version"],
  ])("draws nothing for %s (%s)", async (spec) => {
    expect(rows(await run({ axios: spec }, source({ axios: [AXIOS] })))).toEqual([]);
  });

  it("ignores an overlap made only of prereleases npm would never resolve to", async () => {
    const beta = advisory("GHSA-beta", "next-auth", [{ introduced: "5.0.0-beta.0" }, { fixed: "5.0.0-beta.30" }]);
    expect(rows(await run({ "next-auth": "^4.24.0" }, source({ "next-auth": [beta] })))).toEqual([]);
    expect(rows(await run({ "next-auth": "5.0.0-beta.3" }, source({ "next-auth": [beta] })))).toHaveLength(1);
    // An open-ended range reaches a canary-only window solely through prereleases: no row.
    const canaryOnly = advisory("GHSA-canary", "next", [{ introduced: "16.0.0-canary.0" }, { fixed: "16.0.0" }]);
    expect(rows(await run({ next: ">=15.0.0" }, source({ next: [canaryOnly] })))).toEqual([]);
    // A window that opens at a canary names the first RELEASE inside it, never the canary.
    const rsc = advisory("GHSA-9qr9-h5gf-34mp", "next", [{ introduced: "14.3.0-canary.77" }, { fixed: "15.0.5" }], "CRITICAL");
    expect(rows(await run({ next: "^14.2.0" }, source({ next: [rsc] })))[0]?.evidence).toContain("which allows next@14.3.0, a version");
  });

  it("evaluates every alternative of a || range and an inclusive last_affected bound", async () => {
    const last = advisory("GHSA-last", "lib", [{ introduced: "2.0.0" }, { last_affected: "2.1.0" }]);
    expect(rows(await run({ lib: "^1.0.0 || ~2.1.0" }, source({ lib: [last] })))[0]?.evidence).toContain("which allows lib@2.1.0");
    expect(rows(await run({ lib: "^1.0.0 || ~2.2.0" }, source({ lib: [last] })))).toEqual([]);
  });

  // MEASURED 2026-10-22 on GHSA-3h52-269p-cp9r: an npm ECOSYSTEM range with a partial "13.0" bound.
  it("evaluates an npm ECOSYSTEM range, reading a partial bound as x.y.0", async () => {
    const eco: OsvVulnerability = { id: "GHSA-eco", database_specific: { severity: "LOW" }, affected: [{ package: { name: "next", ecosystem: "npm" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "13.0" }, { fixed: "14.2.30" }] }] }] };
    expect(rows(await run({ next: "14.2.5" }, source({ next: [eco] })))).toHaveLength(1);
    expect(rows(await run({ next: "12.3.4" }, source({ next: [eco] })))).toEqual([]);
  });

  it("queries the aliased package an npm alias installs", async () => {
    const src = source({ axios: [AXIOS] });
    const [row] = rows(await run({ "http-client": "npm:axios@^1.7.2" }, src));
    expect(src.queried).toEqual(["axios"]);
    expect(row?.location).toBe("package.json (http-client)");
    expect(row?.dependency).toBe("axios");
  });

  it("skips a withdrawn advisory", async () => {
    expect(rows(await run({ axios: "^1.7.2" }, source({ axios: [{ ...AXIOS, withdrawn: "2026-01-01T00:00:00Z" }] })))).toEqual([]);
  });
});

describe("checkManifestOsvAdvisories — fails closed and loud", () => {
  // Like DEP-OSV-00, the coverage row is a not-assessed disclosure: a fully assessed run emits none,
  // and each row it does emit names where its advisory data came from.
  it("emits no coverage row when every declared dependency was assessed, and each row names its source", async () => {
    const findings = await run({ axios: "^1.7.2", react: "^18.3.1" }, source({ axios: [AXIOS] }));
    expect(findings.find((f) => f.id === "DEP-OSVQ-00")).toBeUndefined();
    expect(rows(findings)[0]?.evidence).toContain("OSV data was controlled test source.");
  });

  it("names every specifier that is not a registry semver range instead of dropping it", async () => {
    const row = coverage(await run({ a: "latest", b: "workspace:*", c: "github:owner/repo", d: "*", axios: "^1.7.2" }, source({ axios: [AXIOS] })));
    expect(row.title).toBe("Declared-range dependency assessment partial — 4 item(s) not checked against OSV; 1 of 5 declared dependencies checked");
    expect(row.taxonomy).toBe("Known-vulnerable dependency — declared range not assessed");
    expect(row.precisionTier).toBe("high");
    expect(row.evidence).toContain("Advisory data: controlled test source.");
    for (const name of ["a", "b", "c", "d"]) expect(row.evidence).toContain(`package.json#${name}:`);
    expect(row.evidence).toContain("dist-tag");
    expect(row.evidence).toContain("admits every published version");
  });

  it("discloses a failed OSV query with its reason, never a clean result", async () => {
    const findings = await run({ unreachable: "^1.0.0" }, source({}));
    expect(rows(findings)).toEqual([]);
    const row = coverage(findings);
    expect(row.title).toContain("not assessed — 1 item(s) not checked against OSV; 0 of 1");
    expect(row.evidence).toContain("package.json#unreachable: OSV query failed: connect ECONNREFUSED");
    expect(row.impact).toContain("NOT checked");
  });

  // The live source's provenance says its data "was queried live"; a run in which every query
  // failed obtained none, and must not claim it did.
  it("says the live query was attempted and failed, not that data was queried, when every OSV query fails", async () => {
    const offline = liveManifestAdvisorySource(async () => { throw new Error("getaddrinfo ENOTFOUND api.osv.dev"); });
    const row = coverage(await run({ axios: "^1.7.2", lodash: "^4.17.0" }, offline));
    expect(row.evidence).not.toContain("queried live at engagement time");
    expect(row.evidence).toContain("Advisory data: none obtained — attempted live at engagement time (https://api.osv.dev/v1/query;");
    expect(row.evidence).toContain("and every one of the 2 OSV queries failed.");
    expect(row.evidence).toContain("package.json#axios: OSV query failed: getaddrinfo ENOTFOUND api.osv.dev");
  });

  // #1526: with the live source configured but every spec unassessable, no query is made at all.
  it("says no OSV query was made, and why, when every declared spec is unassessable", async () => {
    let requests = 0;
    const live = liveManifestAdvisorySource(async () => { requests++; throw new Error("must not be called"); });
    const row = coverage(await run({ foo: "workspace:*" }, live));
    expect(requests).toBe(0);
    expect(row.evidence).toContain("0 of 1 declared dependencies");
    expect(row.evidence).toContain("Advisory data: none obtained — no OSV query was made, because every declared dependency spec was unassessable");
    expect(row.evidence).not.toContain("queried live");
    expect(row.evidence).not.toContain("queries failed");
  });

  it("keeps the queried-live claim when some OSV queries answered", async () => {
    const live = liveManifestAdvisorySource(async (_url, init) => {
      if (String(init?.body).includes('"axios"')) return new Response(JSON.stringify({ vulns: [] }), { status: 200 });
      throw new Error("getaddrinfo ENOTFOUND api.osv.dev");
    });
    const row = coverage(await run({ axios: "^1.7.2", lodash: "^4.17.0" }, live));
    expect(row.title).toContain("partial");
    expect(row.evidence).toContain("Advisory data: queried live at engagement time");
    expect(row.evidence).not.toContain("every one of the");
  });

  it("discloses the whole population when no advisory source is available", async () => {
    const findings = await run({ axios: "^1.7.2", next: "^14.2.0" }, { unavailable: "this run makes no network requests" });
    expect(rows(findings)).toEqual([]);
    expect(coverage(findings).evidence).toContain("package.json#axios: this run makes no network requests");
    expect(coverage(findings).evidence).toContain("package.json#next: this run makes no network requests");
  });

  it("counts every not-assessed item past the listed ones, by reason", async () => {
    const many = Object.fromEntries(Array.from({ length: 15 }, (_, i) => [`dep-${i}`, "^1.0.0"]));
    expect(coverage(await run(many, { unavailable: "offline" })).evidence).toContain("3 more not-assessed item(s), by reason: 3 × offline.");
  });

  it("discloses an advisory whose range cannot be evaluated", async () => {
    const limited = advisory("GHSA-limit", "axios", [{ introduced: "0" }, { limit: "2.0.0" }]);
    expect(coverage(await run({ axios: "^1.7.2" }, source({ axios: [limited] }))).evidence).toContain("package.json#axios GHSA-limit: a limit-bearing range is not evaluated");
  });

  it("aborts on a snapshot miss rather than committing a degraded artifact", async () => {
    await expect(run({ "not-in-the-snapshot": "^1.0.0" }, committedManifestAdvisorySource(CALIBRATION_MANIFEST_OSV_SNAPSHOT))).rejects.toThrow(/has no query for npm\/not-in-the-snapshot; recapture/);
  });
});

describe("checkManifestOsvAdvisories — no duplicate of a curated row", () => {
  it("leaves an advisory a curated row already delivers to that row, and says so when it discloses", async () => {
    const curated = checkKnownDependencyCVEs({ jsonwebtoken: "^8.5.0" });
    expect(curated.map((f) => f.id)).toEqual(["DEP-CVE-2022-23540"]);
    const findings = await run({ jsonwebtoken: "^8.5.0", other: "latest" }, source({ jsonwebtoken: [JWT] }), curated);
    expect(rows(findings)).toEqual([]);
    expect(coverage(findings).evidence).toContain("GHSA-qwph-4952-7xr6 on package.json (jsonwebtoken) is delivered as DEP-CVE-2022-23540");
    // #1520: a fully assessed run emits no DEP-OSVQ-00, so the curated row itself records the corroboration, once.
    const fully = checkKnownDependencyCVEs({ jsonwebtoken: "^8.5.0" });
    const corroborated = await run({ jsonwebtoken: "^8.5.0" }, source({ jsonwebtoken: [JWT] }), fully);
    expect(corroborated).toEqual([]);
    expect(fully[0]!.evidence).toContain("OSV also matched GHSA-qwph-4952-7xr6 (aliases: CVE-2022-23540) against the declared jsonwebtoken@^8.5.0 from package.json (OSV data was controlled test source).");
    expect(fully[0]!.evidence).toContain("is represented by this DEP-CVE-2022-23540 finding, so the duplicate OSV row is not delivered separately.");
    await run({ jsonwebtoken: "^8.5.0" }, source({ jsonwebtoken: [JWT] }), fully);
    expect(fully[0]!.evidence.match(/OSV also matched/g)).toHaveLength(1);
    // The same advisory on a manifest the curated row does not cover is still delivered.
    expect(rows(await run({ jsonwebtoken: "^8.5.0" }, source({ jsonwebtoken: [JWT] }), curated, "apps/web/package.json"))).toHaveLength(1);
  });

  it("matches a curated row by its GHSA record even when OSV carries no CVE alias", async () => {
    const unaliased = { ...JWT, aliases: undefined };
    expect(rows(await run({ jsonwebtoken: "8.5.1" }, source({ jsonwebtoken: [unaliased] }), checkKnownDependencyCVEs({ jsonwebtoken: "8.5.1" })))).toEqual([]);
    expect(rows(await run({ jsonwebtoken: "8.5.1" }, source({ jsonwebtoken: [unaliased] }), []))).toHaveLength(1);
  });
});

// #1506: a framework release outside every framework advisory can still DECLARE a vulnerable
// transitive range. Real data: the committed calibration snapshot holds next@15.5.28's and
// next@16.4.1's registry manifests and sharp's OSV records, as captured 2026-10-22.
describe("checkManifestOsvAdvisories — a fixed framework's own transitive specs (#1506)", () => {
  const snapshot = committedManifestAdvisorySource(CALIBRATION_MANIFEST_OSV_SNAPSHOT);

  it("reports next@15.5.28's `sharp: ^0.34.3 || ^0.35.5` at review tier, naming the spec", async () => {
    const sharp = rows(await run({ next: "15.5.28" }, snapshot)).find((f) => f.id === "DEP-OSVQ-GHSA-wq5f-xc86-pv6w-next>sharp#package.json");
    expect(sharp?.precisionTier).toBe("review");
    expect(sharp?.location).toBe("package.json (next > sharp)");
    expect(sharp?.dependency).toBe("sharp");
    // GitLab #1504: the structured boundaries name the transitive package the row is about.
    expect(sharp?.fixedBoundaries?.every((boundary) => boundary.package === "sharp")).toBe(true);
    expect(sharp?.fixedBoundaries?.length).toBeGreaterThan(0);
    expect(sharp?.title).toBe("next@15.5.28 declares sharp@^0.34.3 || ^0.35.5, which allows GHSA-wq5f-xc86-pv6w: " + sharp?.title.split(": ").slice(1).join(": "));
    expect(sharp?.evidence).toContain("its floor next@15.5.28 itself declares sharp@^0.34.3 || ^0.35.5 (https://registry.npmjs.org/next/15.5.28), which allows sharp@0.34.3");
    expect(sharp?.evidence).toContain("The framework version can be outside every next advisory and still admit a vulnerable sharp.");
    // GitLab #1509: a transitive spec is neither resolved nor pinned by this manifest, so it stays review and says why.
    expect(sharp?.evidence).toContain("Review tier: the version is one the framework's own declared range allows");
  });

  // GitLab #1522: the calibration legacy-app fixture pins flatmap-stream@0.1.1. OSV's MAL-2025-20690
  // carries no severity and fell to the Medium default beside GitHub's two Critical records for the
  // same version; none of the three records names another.
  it("rates the unrated MAL- record for flatmap-stream Critical, saying why, and relates it to the GHSA rows", async () => {
    const manifests: DeclaredManifest[] = [{ path: "fixtures/legacy-app/package.json", dependencies: { "flatmap-stream": "0.1.1" } }];
    const findings = rows(await checkManifestOsvAdvisories({ manifests, source: snapshot, curatedFindings: [] }));
    expect(findings.map((f) => [f.id, f.severity]).sort()).toEqual([
      ["DEP-OSVQ-GHSA-9x64-5r7x-2q53-flatmap-stream#fixtures/legacy-app/package.json", "Critical"],
      ["DEP-OSVQ-GHSA-mh6f-8j2x-4483-flatmap-stream#fixtures/legacy-app/package.json", "Critical"],
      ["DEP-OSVQ-MAL-2025-20690-flatmap-stream#fixtures/legacy-app/package.json", "Critical"],
    ]);
    const mal = findings.find((f) => f.id.startsWith("DEP-OSVQ-MAL-2025-20690"))!;
    expect(mal.evidence).toContain("Rated Critical from Harvey's rating for an OSV malicious-package (MAL-) record, which carries no severity of its own: the record states this published package version is malware");
    expect(mal.evidence).not.toContain("Harvey's default");
    expect(mal.impact).toContain("The same flatmap-stream version is also matched by GHSA-9x64-5r7x-2q53 (Critical), GHSA-mh6f-8j2x-4483 (Critical): every one of these rows concerns this one malicious package");
  });

  it("draws no sharp row for next@16.4.1, whose own spec is ^0.35.5", async () => {
    const findings = await run({ next: "16.4.1" }, snapshot);
    expect(findings.filter((f) => f.location.includes("(next > sharp)"))).toEqual([]);
    expect(findings.find((f) => f.id === "DEP-OSVQ-00")).toBeUndefined();
  });

  it("notes a direct declaration of the same transitive, which a package manager may dedupe to", async () => {
    const manifests: DeclaredManifest[] = [{ path: "package.json", dependencies: { next: "15.5.28", sharp: "^0.35.5" } }];
    const findings = await checkManifestOsvAdvisories({ manifests, source: snapshot, curatedFindings: [] });
    expect(findings.find((f) => f.id === "DEP-OSVQ-GHSA-wq5f-xc86-pv6w-next>sharp#package.json")?.evidence).toContain("package.json also declares sharp@^0.35.5 directly");
  });

  it("discloses a registry lookup failure for the framework's own manifest", async () => {
    const findings = await run({ next: "15.5.28" }, source({ next: [] }));
    expect(coverage(findings).evidence).toContain("package.json#next (next@15.5.28's own dependencies): npm registry lookup failed: no registry manifest for next@15.5.28");
  });
});

// Accounted for is not delivered: the producer's rows must survive the real registry, normalization,
// assembly and renderer, with conservation intact.
describe("manifest-osv-advisories through the production registry and renderer", () => {
  it("delivers declared-range rows and DEP-OSVQ-00 into the rendered deliverable", async () => {
    // `latest` is not a semver range, so DEP-OSVQ-00 discloses it alongside the fold note.
    const dir = mkdtempSync(join(tmpdir(), "harvey-manifest-osv-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "lockfile-less", dependencies: { jsonwebtoken: "^8.5.0", tagged: "latest" } }));
      const context = new MechanicalScanContext(dir);
      try {
        const osv = runOsvScanner(dir);
        const input = { context, pkg: { dependencies: { jsonwebtoken: "^8.5.0", tagged: "latest" } }, osv, skipNetworkChecks: true, manifestAdvisories: source({ jsonwebtoken: [JWT] }) };
        const early = await runRegisteredDependencyDetectors(input, "early");
        const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        const record = supply.records.find((r) => r.detector === "manifest-osv-advisories");
        expect(record?.status).toBe("ran");
        expect(record?.examinedUnitIdentities).toEqual([{ producer: "manifest-osv-advisories", kind: "declared-dependency", identity: "package.json#jsonwebtoken" }, { producer: "manifest-osv-advisories", kind: "declared-dependency", identity: "package.json#tagged" }]);
        const produced = [...early.findings, ...supply.findings];
        // The curated table already delivers CVE-2022-23540 for this manifest, so the OSV row folds into it.
        expect(produced.map((f) => f.id)).toContain("DEP-CVE-2022-23540");
        expect(produced.map((f) => f.id)).not.toContain("DEP-OSVQ-GHSA-qwph-4952-7xr6-jsonwebtoken#package.json");
        const normalized = runRegisteredNormalizationEngines({ findings: produced, readLockfile: (path) => context.readAdmittedText(path), sources: context.sourceFiles, directDeps: new Set(["jsonwebtoken"]) });
        const doc = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, normalized.findings, { client: "Controlled lockfile-less manifest", subtitle: "Declared-range OSV", date: "2026-10-22", commit: "b".repeat(40), auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Declared-range dependency advisories", scope: "Controlled dependency inputs", methodology: "Production registry, normalization, assembly and renderer", outOfScope: "Live deployment behavior" });
        expect(conservationLedger(normalized.findings, doc.findings).ok).toBe(true);
        const html = buildHtml(doc);
        expect(renderFidelityBreaches(doc, html)).toEqual([]);
        const disclosure = doc.findings.find((f: Finding) => f.id === "DEP-OSVQ-00");
        expect(disclosure?.evidence).toContain("is delivered as DEP-CVE-2022-23540");
        // #1520: the curated row that reached the deliverable says OSV corroborates it.
        const curatedRow = doc.findings.find((f: Finding) => f.id === "DEP-CVE-2022-23540");
        expect(curatedRow?.evidence).toContain("OSV also matched GHSA-qwph-4952-7xr6 (aliases: CVE-2022-23540) against the declared jsonwebtoken@^8.5.0 from package.json");
        expect(html).toContain(esc(curatedRow!.evidence));
        expect(disclosure?.evidence).toContain("package.json#tagged: \"latest\" is not a semver range");
        expect(html).toContain(esc(disclosure!.evidence));
      } finally { context.dispose(); }

      // With a dependency no curated row covers, the OSV row itself reaches the HTML.
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "lockfile-less", dependencies: { lib: "^2.0.0" } }));
      const lib = advisory("GHSA-lib0-0000-0000", "lib", [{ introduced: "2.0.0" }, { fixed: "2.0.5" }]);
      const second = new MechanicalScanContext(dir);
      try {
        const input = { context: second, pkg: { dependencies: { lib: "^2.0.0" } }, osv: runOsvScanner(dir), skipNetworkChecks: true, manifestAdvisories: source({ lib: [lib] }) };
        const early = await runRegisteredDependencyDetectors(input, "early");
        const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        const normalized = runRegisteredNormalizationEngines({ findings: [...early.findings, ...supply.findings], readLockfile: (path) => second.readAdmittedText(path), sources: second.sourceFiles, directDeps: new Set(["lib"]) });
        const doc = assembleEngagementDocument([], { connected: false, dynamic: false, llm: false }, normalized.findings, { client: "Controlled lockfile-less manifest", subtitle: "Declared-range OSV", date: "2026-10-22", commit: "b".repeat(40), auditor: "Harvey", confidential: true, overallHealth: 5, tenantIsolation: "Unmeasured", authModel: "Unmeasured", headline: "Declared-range dependency advisories", scope: "Controlled dependency inputs", methodology: "Production registry, normalization, assembly and renderer", outOfScope: "Live deployment behavior" });
        const row = doc.findings.find((f: Finding) => f.id === "DEP-OSVQ-GHSA-lib0-0000-0000-lib#package.json");
        expect(row).toBeDefined();
        expect(buildHtml(doc)).toContain(esc(row!.evidence));
      } finally { second.dispose(); }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  // GitLab #1542: a NESTED lockfile-less manifest is a dependency root too. The curated producers ran
  // on the scanned root only, so a nested manifest declaring jsonwebtoken@^8.5.0 drew OSV's Medium
  // declared-range row and never Harvey's High severity-divergence row (nor a next EOL row).
  it("runs the curated producers on a nested lockfile-less manifest, and the OSV row folds into that root's curated row", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-manifest-osv-nested-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "root", private: true }));
      mkdirSync(join(dir, "apps/legacy"), { recursive: true });
      writeFileSync(join(dir, "apps/legacy/package.json"), JSON.stringify({ name: "legacy", dependencies: { jsonwebtoken: "^8.5.0", next: "12.3.5" } }));
      const context = new MechanicalScanContext(dir);
      try {
        const input = { context, pkg: { name: "root" } as never, osv: runOsvScanner(dir), skipNetworkChecks: true, manifestAdvisories: source({ jsonwebtoken: [JWT], next: [] }) };
        const early = await runRegisteredDependencyDetectors(input, "early");
        const supply = await runRegisteredDependencyDetectors({ ...input, priorFindings: early.findingsByDetector }, "supply");
        const produced = [...early.findings, ...supply.findings];
        const curated = produced.find((f) => f.id === "DEP-CVE-2022-23540#apps/legacy/package.json");
        expect([curated?.location, curated?.severity, curated?.precisionTier]).toEqual(["apps/legacy/package.json (jsonwebtoken)", "High", "review"]);
        expect(produced.find((f) => f.id === "DEP-NEXT-EOL#apps/legacy/package.json")?.location).toBe("apps/legacy/package.json (next)");
        expect(produced.map((f) => f.id)).not.toContain("DEP-OSVQ-GHSA-qwph-4952-7xr6-jsonwebtoken#apps/legacy/package.json");
        expect(produced.find((f) => f.id === "DEP-OSVQ-00")?.evidence).toContain("GHSA-qwph-4952-7xr6 on apps/legacy/package.json (jsonwebtoken) is delivered as DEP-CVE-2022-23540#apps/legacy/package.json");
        expect(early.records.find((r) => r.detector === "curated-dependency-cves")?.examinedUnitIdentities).toEqual([
          { producer: "curated-dependency-cves", kind: "declared-dependency", identity: "apps/legacy/package.json#jsonwebtoken" },
          { producer: "curated-dependency-cves", kind: "declared-dependency", identity: "apps/legacy/package.json#next" },
        ]);
      } finally { context.dispose(); }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("a dependency named __proto__ (GitLab#3927)", () => {
  it("is declared, queried, delivered and kept in a captured snapshot", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-osvq-proto-"));
    try {
      const text = '{"dependencies":{"__proto__":"1.0.0","axios":"^1.7.2"}}';
      writeFileSync(join(dir, "package.json"), text);
      const inventory = { inputs: [{ path: "package.json", disposition: "missing-input", sha256: createHash("sha256").update(text).digest("hex") }] } as unknown as OsvInputInventory;
      const { manifests, units } = lockfileLessManifests(dir, inventory);
      expect(Object.entries(manifests[0]!.dependencies)).toEqual([["__proto__", "1.0.0"], ["axios", "^1.7.2"]]);
      expect(units.map((unit) => unit.name)).toEqual(["__proto__", "axios"]);

      const hit = advisory("GHSA-test-prot-0000", "__proto__", [{ introduced: "0" }, { fixed: "2.0.0" }]);
      const inner = source(Object.fromEntries([["__proto__", [hit]], ["axios", [AXIOS]]]));
      const recorder = recordingManifestAdvisorySource(inner, "2026-01-01T00:00:00.000Z");
      const found = rows(await checkManifestOsvAdvisories({ manifests, source: recorder.source, curatedFindings: [] }));
      expect(found.map((f) => f.location)).toEqual(["package.json (__proto__)", "package.json (axios)"]);
      expect(Object.keys(recorder.snapshot().osv)).toEqual(["__proto__", "axios"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Offline OSV transport for the shipping CLI test. Every requested advisory gets an answer;
// an unexpected URL throws before any network request can escape this replacement fetch.
import { CURATED_CLAIMS } from "../../scan/dependencies.ts";

const scenario = process.env.HARVEY_OSV_STALENESS_SCENARIO ?? "valid";
const focus = CURATED_CLAIMS[0];
const claimsByAdvisory = new Map();
for (const claim of CURATED_CLAIMS) {
  const group = claimsByAdvisory.get(claim.advisory) ?? [];
  group.push(claim);
  claimsByAdvisory.set(claim.advisory, group);
}

function justBefore(fixed) {
  const prerelease = /^(.*-.*\.)(\d+)$/.exec(fixed);
  if (prerelease) return `${prerelease[1]}${Number(prerelease[2]) - 1}`;
  return `${fixed}-0`;
}

let requests = 0;
globalThis.fetch = async (url) => {
  requests++;
  const parsed = new globalThis.URL(url);
  const pending = scenario === "osv_pending" || scenario === "osv_pending_wrong_fix";
  const repo = /^\/repos\/[^/]+\/[^/]+\/security-advisories\/(GHSA-[\w-]+)$/.exec(parsed.pathname);
  if (pending && parsed.origin === "https://api.github.com" && repo) {
    // The repository-advisory fallback (#1499) is only reachable after an OSV 404 for a claim that
    // names one; answer with the patched versions the claims hardcode (or omit them).
    const repoClaims = (claimsByAdvisory.get(repo[1]) ?? []).filter((claim) => claim.repoAdvisory);
    if (repoClaims.length === 0) throw new Error(`Unexpected repository advisory ${url}`);
    const vulnerabilities = repoClaims.map((claim) => ({
      package: { ecosystem: "npm", name: claim.pkg },
      patched_versions: scenario === "osv_pending_wrong_fix" ? "0.0.1" : claim.fixed,
    }));
    return globalThis.Response.json({ ghsa_id: repo[1], vulnerabilities });
  }
  if (parsed.origin !== "https://api.osv.dev" || !parsed.pathname.startsWith("/v1/vulns/")) {
    throw new Error(`Unexpected OSV request ${url}`);
  }
  const id = parsed.pathname.slice("/v1/vulns/".length);
  const claims = claimsByAdvisory.get(id);
  if (!claims) throw new Error(`Unexpected advisory ${id}`);
  if (pending && claims.some((claim) => claim.repoAdvisory)) return new globalThis.Response("not found", { status: 404 });
  if (id === focus.advisory && scenario === "malformed_json") return new globalThis.Response("{", { status: 200 });
  const affected = [...new Set(claims.map((claim) => claim.pkg))].map((name) => ({
    package: { name, ecosystem: "npm" },
    ranges: [...new Set(claims.filter((claim) => claim.pkg === name).map((claim) => claim.fixed))]
      .map((fixed) => ({ type: "SEMVER", events: [{ introduced: justBefore(fixed) }, { fixed }] })),
  }));
  if (id === focus.advisory) {
    const target = affected.find((entry) => entry.package.name === focus.pkg);
    if (!target) throw new Error("Focus claim missing from fixture");
    if (scenario === "overlap_open") target.ranges.push({ type: "SEMVER", events: [{ introduced: "0" }] });
    if (scenario === "explicit_version") target.versions = [focus.fixed];
    if (scenario === "wrong_ecosystem") target.package.ecosystem = "PyPI";
    if (scenario === "missing_ecosystem") delete target.package.ecosystem;
    if (scenario === "wildcard_package" || scenario === "foreign_wildcard") affected.push({
      package: { name: "*", ecosystem: scenario === "foreign_wildcard" ? "PyPI" : "npm" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }],
    });
    if (scenario === "unsupported_range") target.ranges.push({ type: "ECOSYSTEM", events: [{ introduced: "0" }] });
    if (scenario === "malformed_event") target.ranges.push({ type: "SEMVER", events: [{ introduced: "0", fixed: focus.fixed }] });
    if (scenario === "malformed_versions") target.versions = "invalid";
    if (scenario === "limit_affects") target.ranges.push({ type: "SEMVER", events: [{ introduced: "0" }, { limit: "99.0.0" }] });
    if (scenario === "limit_excludes") target.ranges.push({ type: "SEMVER", events: [{ introduced: "0" }, { limit: "1.0.0" }] });
    if (scenario === "conflicting_events") target.ranges.push({ type: "SEMVER", events: [{ introduced: "0" }, { fixed: focus.fixed }, { introduced: focus.fixed }] });
  }
  return globalThis.Response.json({ id, affected });
};

process.on("exit", () => console.error(`OFFLINE_FETCH_REQUESTS=${requests}`));

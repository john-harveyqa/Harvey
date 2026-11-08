// Offline OSV / GitHub transport for the shipping CLI test. Every requested URL gets an answer; an
// unexpected one throws before any network request can escape this replacement fetch.
//
// Claims are answered with records synthesized from their own full bounds (#1506), so a valid run
// verifies every bound; claims kept as `osv-missing` 404 at OSV and are answered by their
// repository advisory (#1499). Discovery (#1503 part 2) returns, per watched package, every waived
// advisory and every curated advisory as a HIGH OSV record with a plain SEMVER range (#1509: a
// free-tier waiver is only valid while OSV's range is plain SEMVER), every other free-tier promise
// as a MODERATE one, and an empty vendor list.
import { CURATED_CLAIMS } from "../../scan/dependencies.ts";
import { ADVISORY_WAIVERS, FREE_TIER_PROMISES } from "../../scan/advisory-waivers.ts";
import { syntheticPendingClaims } from "./claims.ts";

// GitLab #1553: the CLI reads this same array, so a synthetic osv-missing claim appended here is one
// the CLI verifies (see claims.ts).
CURATED_CLAIMS.push(...syntheticPendingClaims(CURATED_CLAIMS));

const scenario = process.env.HARVEY_OSV_STALENESS_SCENARIO ?? "valid";
const focus = CURATED_CLAIMS.find((claim) => claim.kept !== "osv-missing");
const pending = CURATED_CLAIMS.find((claim) => claim.kept === "osv-missing");
const freeTierWaiver = ADVISORY_WAIVERS.find((waiver) => waiver.kind === "osv-delivered-free-tier");
const deliveredWaiver = ADVISORY_WAIVERS.find((waiver) => waiver.kind === "osv-delivered");
const retiredBelowHigh = FREE_TIER_PROMISES.find((promise) => promise.madeBy.startsWith("retired curated entry"));
// #1527: stands in for a curated entry still keyed by its GHSA, of which the real table holds none.
if (scenario === "ghsa_keyed_claim") focus.id = focus.advisory;
const claimsByAdvisory = new Map();
for (const claim of CURATED_CLAIMS) {
  const group = claimsByAdvisory.get(claim.advisory) ?? [];
  group.push(claim);
  claimsByAdvisory.set(claim.advisory, group);
}

const OSV_LABEL = { Critical: "CRITICAL", High: "HIGH", Medium: "MODERATE", Low: "LOW" };

function rangeFor(claim) {
  const affected = { package: { name: claim.pkg, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: claim.introduced }, { fixed: claim.fixed }] }] };
  if (claim.lastAffected) affected.database_specific = { last_known_affected_version_range: `<= ${claim.lastAffected}` };
  return affected;
}

function repoRange(claim) {
  const open = claim.introduced === "0" ? "" : `${claim.introducedExclusive ? ">" : ">="} ${claim.introduced}, `;
  return claim.lastAffected ? `${open}<= ${claim.lastAffected}` : `${open}< ${claim.fixed}`;
}

let requests = 0;
let githubRequests = 0;
let githubAuthenticated = 0;
globalThis.fetch = async (url, init) => {
  requests++;
  const parsed = new globalThis.URL(url);
  if (parsed.origin === "https://api.github.com") {
    githubRequests++;
    if (/^Bearer \S+$/.test(new globalThis.Headers(init?.headers).get("authorization") ?? "")) githubAuthenticated++;
    const list = /^\/repos\/[^/]+\/[^/]+\/security-advisories$/.exec(parsed.pathname);
    if (list) {
      if (scenario === "discovery_failure") return new globalThis.Response("rate limited", { status: 403 });
      if (scenario === "token_rejected") return new globalThis.Response("bad credentials", { status: 401 });
      if (scenario === "foreign_next_link" && !parsed.searchParams.has("page")) return globalThis.Response.json([], { headers: { link: `<https://evil.example/next?page=2>; rel="next"` } });
      return globalThis.Response.json([]);
    }
    const repo = /^\/repos\/[^/]+\/[^/]+\/security-advisories\/(GHSA-[\w-]+)$/.exec(parsed.pathname);
    const repoClaims = repo ? (claimsByAdvisory.get(repo[1]) ?? []).filter((claim) => claim.repoAdvisory) : [];
    if (repoClaims.length === 0) throw new Error(`Unexpected GitHub request ${url}`);
    const vulnerabilities = repoClaims.map((claim) => ({
      package: { ecosystem: "npm", name: claim.pkg },
      vulnerable_version_range: scenario === "repo_exclusive" && claim === pending ? repoRange({ ...claim, introducedExclusive: true }) : repoRange(claim),
      patched_versions: scenario === "osv_pending_wrong_fix" ? "0.0.1" : claim.fixed,
    }));
    return globalThis.Response.json({ ghsa_id: repo[1], vulnerabilities });
  }
  if (parsed.origin !== "https://api.osv.dev") throw new Error(`Unexpected request ${url}`);
  if (parsed.pathname === "/v1/query") {
    const pkg = JSON.parse(init.body).package.name;
    const high = [
      ...ADVISORY_WAIVERS.filter((waiver) => waiver.pkg === pkg && !(scenario === "stale_waiver" && waiver === ADVISORY_WAIVERS[0])).map((waiver) => waiver.advisory),
      ...[...new Set(CURATED_CLAIMS.filter((claim) => claim.pkg === pkg && claim.kept !== "osv-missing").map((claim) => claim.advisory))],
      ...(scenario === "new_advisory" && pkg === "next" ? ["GHSA-test-new0-adv1"] : []),
    ];
    // The retired below-high promises, as OSV rates them: MODERATE, so discovery does not see them.
    const moderate = FREE_TIER_PROMISES.filter((promise) => promise.pkg === pkg && !high.includes(promise.advisory)).map((promise) => promise.advisory);
    const ecosystem = (id) => (scenario === "free_tier_ecosystem" && id === freeTierWaiver.advisory && pkg === freeTierWaiver.pkg)
      || (scenario === "delivered_ecosystem" && id === deliveredWaiver.advisory && pkg === deliveredWaiver.pkg)
      || (scenario === "retired_below_high_ecosystem" && id === retiredBelowHigh.advisory && pkg === retiredBelowHigh.pkg);
    const vulns = [...high.map((id) => [id, "HIGH"]), ...moderate.map((id) => [id, "MODERATE"])]
      .map(([id, severity]) => ({ id, summary: `controlled ${id}`, database_specific: { severity }, affected: [{ package: { name: pkg, ecosystem: "npm" }, ranges: [{ type: ecosystem(id) ? "ECOSYSTEM" : "SEMVER", events: [{ introduced: "0" }] }] }] }));
    return globalThis.Response.json({ vulns });
  }
  if (!parsed.pathname.startsWith("/v1/vulns/")) throw new Error(`Unexpected OSV request ${url}`);
  const id = parsed.pathname.slice("/v1/vulns/".length);
  const claims = claimsByAdvisory.get(id);
  if (!claims) throw new Error(`Unexpected advisory ${id}`);
  const missing = claims.some((claim) => claim.kept === "osv-missing");
  if (missing && !(scenario === "osv_ingested" && claims.includes(pending))) return new globalThis.Response("not found", { status: 404 });
  if (scenario === "divergence_404" && claims.includes(focus)) return new globalThis.Response("not found", { status: 404 });
  if (id === focus.advisory && scenario === "malformed_json") return new globalThis.Response("{", { status: 200 });
  const affected = claims.map(rangeFor);
  const severity = claims.find((claim) => claim.osvSeverity)?.osvSeverity;
  const record = { id, affected, ...(scenario === "ghsa_keyed_claim" && id === focus.advisory ? { aliases: ["CVE-2022-23540"] } : {}), ...(severity ? { database_specific: { severity: scenario === "severity_moved" ? "CRITICAL" : OSV_LABEL[severity] } } : {}) };
  if (id === focus.advisory) {
    const target = affected[claims.indexOf(focus)];
    const events = target.ranges[0].events;
    // #1520: OSV adds an affected range the claim does not mirror.
    if (scenario === "new_range") target.ranges.push({ type: "SEMVER", events: [{ introduced: "50.0.0" }, { fixed: "51.0.0" }] });
    if (scenario === "mutated_introduced") events[0] = { introduced: "0.0.1" };
    if (scenario === "mutated_last_affected") target.database_specific = { last_known_affected_version_range: "<= 0.0.1" };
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
  return globalThis.Response.json(record);
};

process.on("exit", () => console.error(`OFFLINE_FETCH_REQUESTS=${requests} OFFLINE_GITHUB_REQUESTS=${githubRequests} OFFLINE_GITHUB_AUTHENTICATED=${githubAuthenticated}`));

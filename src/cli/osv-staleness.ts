// Check every curated advisory claim against its primary record, then discover the high/critical
// advisories nobody curated (GitLab #1503 part 2), and re-verify every advisory promised to the free
// report at any severity (GitLab #1509). The decisions live in
// src/scan/advisory-freshness.ts; this file owns the network and the report. Intentionally outside
// the offline verify gate: the scheduled run detects upstream advisory drift.
import "./sync-stdio.js";
import { CURATED_CLAIMS, type CuratedClaim } from "../scan/dependencies.js";
import { ADVISORY_WAIVERS, FREE_TIER_PROMISES, VENDOR_ADVISORY_REPOS, watchedPackages } from "../scan/advisory-waivers.js";
import { brokenFreeTierPromises, discoverHighAdvisories, GITHUB_API_ORIGIN, githubRequestInit, idConventionDrift, judgeDiscovered, keptReasonDrift, osvRecordDrift, repoAdvisoryDrift, sightingFromOsvRecord, sightingsFromOsv, sightingsFromVendor, unmirroredOsvRanges, type AdvisorySighting } from "../scan/advisory-freshness.js";

const OSV = "https://api.osv.dev/v1";
const GITHUB_API = GITHUB_API_ORIGIN;
// GitLab #1511: unauthenticated api.github.com allows 60 requests/hour per source IP and one run spends
// about 22, so a shared runner IP can exhaust it. A token from the environment lifts that; without
// one the run falls back to unauthenticated, says so, and fails closed on a rate limit as before.
const GITHUB_TOKEN = process.env.HARVEY_GITHUB_ADVISORY_TOKEN?.trim() || undefined;
let githubRequests = 0;
const githubFetch = (url: string): Promise<Response> => {
  // A pagination link is read from the response; one that leaves api.github.com is not followed.
  if (new URL(url).origin !== GITHUB_API_ORIGIN) throw new Error(`refusing to request ${new URL(url).origin}: GitHub API requests stay on ${GITHUB_API_ORIGIN}`);
  githubRequests++;
  return fetch(url, githubRequestInit(GITHUB_TOKEN, url));
};
const tokenHint = (status: number): string => status === 401 && GITHUB_TOKEN ? " (HARVEY_GITHUB_ADVISORY_TOKEN may be invalid or expired)"
  : !GITHUB_TOKEN && [403, 429].includes(status) ? " (unauthenticated run: set HARVEY_GITHUB_ADVISORY_TOKEN to lift the 60 requests/hour limit)" : "";
const REPO_ADVISORY = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/security\/advisories\/(GHSA-[\w-]+)$/;

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const viaRepoAdvisory = new Set<CuratedClaim>();
// Each live, unwithdrawn OSV record a claim was checked against, keyed advisory + package, for the OSV -> claim check.
const osvRecords = new Map<string, unknown>();

async function checkClaim(claim: CuratedClaim): Promise<string | undefined> {
  const res = await fetch(`${OSV}/vulns/${claim.advisory}`);
  if (res.status === 404) {
    const kept = keptReasonDrift(claim, { found: false });
    if (!claim.repoAdvisory) return `${claim.advisory} 404s at OSV — withdrawn, rejected, or never existed`;
    const match = REPO_ADVISORY.exec(claim.repoAdvisory);
    if (!match || match[2] !== claim.advisory) return `${claim.advisory} 404s at OSV and its repoAdvisory ${claim.repoAdvisory} is not that advisory's GitHub repository URL`;
    const repo = await githubFetch(`${GITHUB_API}/repos/${match[1]}/security-advisories/${match[2]}`);
    if (!repo.ok) return `${claim.advisory} 404s at OSV and its repository advisory returned HTTP ${repo.status}${tokenHint(repo.status)}`;
    const drift = [repoAdvisoryDrift(claim, await repo.json()), kept].filter(Boolean).join("; ");
    if (!drift) viaRepoAdvisory.add(claim);
    return drift ? `${claim.advisory} (${claim.pkg}): ${drift}` : undefined;
  }
  if (!res.ok) return `${claim.advisory}: OSV returned HTTP ${res.status} — cannot verify`;

  const vuln: unknown = await res.json();
  if (!record(vuln)) return `${claim.advisory}: malformed OSV record`;
  if (vuln.withdrawn !== undefined) {
    if (typeof vuln.withdrawn !== "string" || !vuln.withdrawn) return `${claim.advisory}: malformed withdrawn timestamp`;
    return `${claim.advisory} was WITHDRAWN at OSV on ${vuln.withdrawn}`;
  }
  osvRecords.set(`${claim.advisory}\0${claim.pkg}`, vuln);
  const drift = [osvRecordDrift(claim, vuln), keptReasonDrift(claim, { found: true, record: vuln }), idConventionDrift(claim, vuln)].filter(Boolean).join("; ");
  return drift ? `${claim.advisory} (${claim.pkg}): ${drift}` : undefined;
}

async function osvSightings(pkg: string): Promise<AdvisorySighting[]> {
  const found: AdvisorySighting[] = [];
  let pageToken: string | undefined;
  for (let page = 0; page < 50; page++) {
    const res = await fetch(`${OSV}/query`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ package: { name: pkg, ecosystem: "npm" }, ...(pageToken ? { page_token: pageToken } : {}) }) });
    if (!res.ok) throw new Error(`OSV query for npm/${pkg} returned HTTP ${res.status}`);
    const body: unknown = await res.json();
    found.push(...sightingsFromOsv(pkg, body));
    pageToken = record(body) && typeof body.next_page_token === "string" && body.next_page_token ? body.next_page_token : undefined;
    if (!pageToken) return found;
  }
  throw new Error(`OSV query for npm/${pkg} did not finish within 50 pages`);
}

async function osvRecordSighting(pkg: string, id: string): Promise<AdvisorySighting[]> {
  const res = await fetch(`${OSV}/vulns/${id}`);
  if (res.status === 404) return [];
  if (!res.ok) throw new Error(`OSV lookup of ${id} returned HTTP ${res.status}`);
  return [sightingFromOsvRecord(pkg, await res.json())].filter((s): s is AdvisorySighting => s !== undefined);
}

async function vendorSightings(pkg: string, repo: string): Promise<AdvisorySighting[]> {
  const found: AdvisorySighting[] = [];
  let url: string | undefined = `${GITHUB_API}/repos/${repo}/security-advisories?state=published&per_page=100`;
  for (let page = 0; url && page < 20; page++) {
    const res = await githubFetch(url);
    if (!res.ok) throw new Error(`the ${repo} repository advisory list returned HTTP ${res.status}${tokenHint(res.status)}`);
    found.push(...sightingsFromVendor(pkg, await res.json()));
    url = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get("link") ?? "")?.[1];
  }
  if (url) throw new Error(`the ${repo} repository advisory list did not finish within 20 pages`);
  return found;
}

async function main(): Promise<void> {
  console.log(`GitHub API mode: ${GITHUB_TOKEN ? "authenticated (HARVEY_GITHUB_ADVISORY_TOKEN)" : "UNAUTHENTICATED fallback (HARVEY_GITHUB_ADVISORY_TOKEN not set; 60 requests/hour per source IP)"}`);
  console.log(`Verifying ${CURATED_CLAIMS.length} curated advisory claims against api.osv.dev\n`);
  const results = await Promise.all(
    CURATED_CLAIMS.map(async (claim) => {
      try {
        return { claim, drift: await checkClaim(claim) };
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        return { claim, drift: `${claim.advisory} (${claim.pkg}): cannot verify OSV response: ${reason}` };
      }
    }),
  );
  // OSV -> claim (#1520): a range OSV states that no claim of the advisory mirrors is drift on the advisory's first claim.
  for (const [key, vuln] of osvRecords) {
    const [advisory, pkg] = key.split("\0");
    const unmirrored = unmirroredOsvRanges(CURATED_CLAIMS.filter((claim) => claim.advisory === advisory && claim.pkg === pkg), vuln);
    const first = results.find((result) => result.claim.advisory === advisory && result.claim.pkg === pkg)!;
    if (unmirrored.length > 0) first.drift = [first.drift, `${advisory} (${pkg}): ${unmirrored.join("; ")}`].filter(Boolean).join("; ");
  }
  const drifted = results.filter((result) => result.drift !== undefined);
  for (const { claim, drift } of results) {
    console.log(`  ${drift ? "DRIFT" : "ok   "}  ${claim.note}${viaRepoAdvisory.has(claim) ? " (repository advisory; OSV does not carry it yet)" : ""}`);
    if (drift) console.log(`         ${drift}`);
  }

  const packages = watchedPackages(CURATED_CLAIMS);
  console.log(`\nDiscovering high/critical advisories for ${packages.length} watched packages (OSV, plus vendor repository advisories)\n`);
  const discoveryFailures: string[] = [];
  const failSoft = (query: Promise<AdvisorySighting[]>): Promise<AdvisorySighting[]> => query.catch((error: unknown) => {
    discoveryFailures.push(error instanceof Error ? error.message : String(error));
    return [];
  });
  const sightings = (await Promise.all(packages.flatMap((pkg) => [
    osvSightings(pkg),
    ...(VENDOR_ADVISORY_REPOS[pkg] ? [vendorSightings(pkg, VENDOR_ADVISORY_REPOS[pkg])] : []),
  ].map(failSoft)))).flat();
  // OSV's package query omits withdrawn records, so a high vendor advisory OSV did not return is
  // looked up by id: OSV may have withdrawn it, or carry it under another package, or lack it.
  const vendorOnly = sightings.filter((s) => s.source === "vendor" && ["HIGH", "CRITICAL"].includes(s.severity) &&
    !sightings.some((o) => o.source === "osv" && o.pkg === s.pkg && o.id === s.id));
  sightings.push(...(await Promise.all(vendorOnly.map((s) => failSoft(osvRecordSighting(s.pkg, s.id))))).flat());
  const discovered = discoverHighAdvisories(sightings);
  const verdict = judgeDiscovered(discovered, CURATED_CLAIMS, ADVISORY_WAIVERS);
  for (const failure of discoveryFailures) console.log(`  CANNOT DISCOVER  ${failure}`);
  for (const advisory of verdict.unrepresented) {
    console.log(`  UNREPRESENTED  ${advisory.pkg} ${advisory.id}${advisory.aliases.length ? ` (${advisory.aliases.join(", ")})` : ""} — ${advisory.severity} per ${advisory.ratedHighBy.join(" + ")}; ${advisory.carriedBy.includes("osv") ? "OSV carries it" : "OSV has NO record of it"}: ${advisory.summary}`);
  }
  for (const { waiver, reason } of verdict.invalidWaivers) console.log(`  INVALID WAIVER  ${waiver.pkg} ${waiver.advisory}: ${reason}`);
  console.log(`  ${discovered.length} high/critical advisories discovered: ${verdict.represented} represented by a curated claim, ${verdict.waived} waived, ${verdict.unrepresented.length} unrepresented.`);
  const broken = brokenFreeTierPromises(FREE_TIER_PROMISES, sightings);
  for (const { promise, reason } of broken) console.log(`  BROKEN FREE-TIER PROMISE  ${promise.pkg} ${promise.advisory} (${promise.madeBy}): ${reason}`);
  console.log(`  ${FREE_TIER_PROMISES.length - broken.length} of ${FREE_TIER_PROMISES.length} free-tier promises hold at any severity.`);

  console.log(`  ${githubRequests} api.github.com requests made, ${GITHUB_TOKEN ? "all authenticated" : "all unauthenticated"}.`);

  const failed = drifted.length > 0 || verdict.unrepresented.length > 0 || verdict.invalidWaivers.length > 0 || broken.length > 0 || discoveryFailures.length > 0;
  if (drifted.length > 0) {
    console.error(`\n${drifted.length} of ${CURATED_CLAIMS.length} curated claims no longer match OSV.`);
    console.error("Each one is a fact this scanner asserts to clients. Re-verify against the advisory and correct src/scan/dependencies.ts (see #212).");
  } else {
    console.log(`\nAll ${CURATED_CLAIMS.length} curated claims still match OSV.`);
    if (viaRepoAdvisory.size > 0) console.log(`${viaRepoAdvisory.size} of them were verified against their GitHub repository advisory because OSV does not carry the advisory yet.`);
  }
  if (verdict.unrepresented.length > 0) {
    console.error(`${verdict.unrepresented.length} high/critical advisories on watched packages are neither represented nor waived. Add a curated entry in src/scan/dependencies.ts (when OSV lacks it or is wrong about it) or a waiver with its reason in src/scan/advisory-waivers.ts.`);
  }
  if (verdict.invalidWaivers.length > 0) console.error(`${verdict.invalidWaivers.length} waivers in src/scan/advisory-waivers.ts no longer hold.`);
  if (broken.length > 0) console.error(`${broken.length} advisories promised to the free report (FREE_TIER_PROMISES in src/scan/advisory-waivers.ts) would no longer reach it. Decide per advisory: a curated entry if OSV is now wrong, or withdraw the promise with its reason.`);
  if (discoveryFailures.length > 0) console.error(`${discoveryFailures.length} discovery queries failed; an advisory that query would have returned is not proven represented.`);
  if (failed) process.exit(1);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});

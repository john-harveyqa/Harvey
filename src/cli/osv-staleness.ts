// Check every curated advisory claim against its primary record, then discover the high/critical
// advisories nobody curated (GitLab #1503 part 2). The decisions live in
// src/scan/advisory-freshness.ts; this file owns the network and the report. Intentionally outside
// the offline verify gate: the scheduled run detects upstream advisory drift.
import "./sync-stdio.js";
import { CURATED_CLAIMS, type CuratedClaim } from "../scan/dependencies.js";
import { ADVISORY_WAIVERS } from "../scan/advisory-waivers.js";
import { discoverHighAdvisories, judgeDiscovered, keptReasonDrift, osvRecordDrift, repoAdvisoryDrift, sightingFromOsvRecord, sightingsFromOsv, sightingsFromVendor, type AdvisorySighting } from "../scan/advisory-freshness.js";

const OSV = "https://api.osv.dev/v1";
const GITHUB_API = "https://api.github.com";
const REPO_ADVISORY = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/security\/advisories\/(GHSA-[\w-]+)$/;

// The vendor repository whose GitHub security advisories are read for discovery, per curated
// package. A vendor can publish there days before OSV ingests the record — the 2026-10-14 Next.js
// advisories reached OSV on 2026-10-22 (MEASURED). MEASURED 2026-10-22: every repository below
// answers GET /repos/<repo>/security-advisories with HTTP 200.
const VENDOR_ADVISORY_REPOS: Readonly<Record<string, string>> = {
  next: "vercel/next.js",
  sharp: "lovell/sharp",
  axios: "axios/axios",
  undici: "nodejs/undici",
  ws: "websockets/ws",
  jsonwebtoken: "auth0/node-jsonwebtoken",
  "next-auth": "nextauthjs/next-auth",
  "follow-redirects": "follow-redirects/follow-redirects",
  minimist: "minimistjs/minimist",
  cookie: "jshttp/cookie",
};

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const viaRepoAdvisory = new Set<CuratedClaim>();

async function checkClaim(claim: CuratedClaim): Promise<string | undefined> {
  const res = await fetch(`${OSV}/vulns/${claim.advisory}`);
  if (res.status === 404) {
    const kept = keptReasonDrift(claim, { found: false });
    if (!claim.repoAdvisory) return `${claim.advisory} 404s at OSV — withdrawn, rejected, or never existed`;
    const match = REPO_ADVISORY.exec(claim.repoAdvisory);
    if (!match || match[2] !== claim.advisory) return `${claim.advisory} 404s at OSV and its repoAdvisory ${claim.repoAdvisory} is not that advisory's GitHub repository URL`;
    const repo = await fetch(`${GITHUB_API}/repos/${match[1]}/security-advisories/${match[2]}`);
    if (!repo.ok) return `${claim.advisory} 404s at OSV and its repository advisory returned HTTP ${repo.status}`;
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
  const drift = [osvRecordDrift(claim, vuln), keptReasonDrift(claim, { found: true, record: vuln })].filter(Boolean).join("; ");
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
    const res = await fetch(url);
    if (!res.ok) throw new Error(`the ${repo} repository advisory list returned HTTP ${res.status}`);
    found.push(...sightingsFromVendor(pkg, await res.json()));
    url = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get("link") ?? "")?.[1];
  }
  if (url) throw new Error(`the ${repo} repository advisory list did not finish within 20 pages`);
  return found;
}

async function main(): Promise<void> {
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
  const drifted = results.filter((result) => result.drift !== undefined);
  for (const { claim, drift } of results) {
    console.log(`  ${drift ? "DRIFT" : "ok   "}  ${claim.note}${viaRepoAdvisory.has(claim) ? " (repository advisory; OSV does not carry it yet)" : ""}`);
    if (drift) console.log(`         ${drift}`);
  }

  const packages = [...new Set(CURATED_CLAIMS.map((claim) => claim.pkg))].sort();
  console.log(`\nDiscovering high/critical advisories for ${packages.length} curated packages (OSV, plus vendor repository advisories)\n`);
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

  const failed = drifted.length > 0 || verdict.unrepresented.length > 0 || verdict.invalidWaivers.length > 0 || discoveryFailures.length > 0;
  if (drifted.length > 0) {
    console.error(`\n${drifted.length} of ${CURATED_CLAIMS.length} curated claims no longer match OSV.`);
    console.error("Each one is a fact this scanner asserts to clients. Re-verify against the advisory and correct src/scan/dependencies.ts (see #212).");
  } else {
    console.log(`\nAll ${CURATED_CLAIMS.length} curated claims still match OSV.`);
    if (viaRepoAdvisory.size > 0) console.log(`${viaRepoAdvisory.size} of them were verified against their GitHub repository advisory because OSV does not carry the advisory yet.`);
  }
  if (verdict.unrepresented.length > 0) {
    console.error(`${verdict.unrepresented.length} high/critical advisories on curated packages are neither represented nor waived. Add a curated entry in src/scan/dependencies.ts (when OSV lacks it or is wrong about it) or a waiver with its reason in src/scan/advisory-waivers.ts.`);
  }
  if (verdict.invalidWaivers.length > 0) console.error(`${verdict.invalidWaivers.length} waivers in src/scan/advisory-waivers.ts no longer hold.`);
  if (discoveryFailures.length > 0) console.error(`${discoveryFailures.length} discovery queries failed; an advisory that query would have returned is not proven represented.`);
  if (failed) process.exit(1);
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});

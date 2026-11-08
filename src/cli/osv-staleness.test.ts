import { spawn } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CURATED_CLAIMS as CURATED } from "../scan/dependencies.js";
import { ADVISORY_WAIVERS, FREE_TIER_PROMISES, watchedPackages } from "../scan/advisory-waivers.js";
import { syntheticPendingClaims } from "../__fixtures__/osv-staleness/claims.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CLI = join(ROOT, "src/cli/osv-staleness.ts");
const FETCH = join(ROOT, "src/__fixtures__/osv-staleness/fetch.mjs");
// GitLab #1553: the population fetch.mjs hands the CLI, including the synthetic osv-missing claim
// that stands in while the curated table has none.
const CURATED_CLAIMS = [...CURATED, ...syntheticPendingClaims(CURATED)];

async function runCli(scenario: string, extraEnv: Record<string, string> = {}): Promise<{ code: number | null; output: string }> {
  const child = spawn(process.execPath, ["--import", "tsx", "--import", FETCH, CLI], {
    cwd: ROOT,
    env: { ...process.env, HARVEY_GITHUB_ADVISORY_TOKEN: "", HARVEY_OSV_STALENESS_SCENARIO: scenario, ...extraEnv },
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  let output = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => { output += chunk; });
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => { output += chunk; });
  return await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, output }));
  });
}

// One request per claim, one repository-advisory request per claim kept as osv-missing (OSV 404s
// for it), and per watched package one OSV query plus one vendor list (every watched package has a
// vendor repository). GitLab #1509: "watched" is no longer "curated" — eight of the ten packages lost
// their curated claims and are watched through their waivers and the vendor map.
const packages = watchedPackages(CURATED_CLAIMS).length;
const pendingClaims = CURATED_CLAIMS.filter((claim) => claim.kept === "osv-missing").length;
const REQUESTS = CURATED_CLAIMS.length + pendingClaims + 2 * packages;
// The fixture drifts one advisory, so every claim restating a range of that advisory drifts with it.
const sameAdvisory = (kept: string, repoBacked = false): number => {
  const first = CURATED_CLAIMS.find((claim) => claim.kept === kept && (!repoBacked || claim.repoAdvisory))!;
  return CURATED_CLAIMS.filter((claim) => claim.advisory === first.advisory).length;
};
const represented = new Set(CURATED_CLAIMS.filter((claim) => claim.kept !== "osv-missing").map((claim) => `${claim.pkg} ${claim.advisory}`)).size;

describe("shipping OSV staleness checker (#2054)", () => {
  it.each(["valid", "limit_excludes", "foreign_wildcard"])("verifies the complete curated population for %s", async (scenario) => {
    const result = await runCli(scenario);
    expect(result.output).toContain(`OFFLINE_FETCH_REQUESTS=${REQUESTS}`);
    expect(result.output).toContain(`All ${CURATED_CLAIMS.length} curated claims still match OSV.`);
    expect(result.output).toContain(`${represented + ADVISORY_WAIVERS.length} high/critical advisories discovered: ${represented} represented by a curated claim, ${ADVISORY_WAIVERS.length} waived, 0 unrepresented.`);
    expect(result.output).toContain(`${FREE_TIER_PROMISES.length} of ${FREE_TIER_PROMISES.length} free-tier promises hold at any severity.`);
    expect(result.code).toBe(0);
  });

  // GitLab #1511: the token reaches every api.github.com request and the run says which mode it ran in;
  // without one no request carries credentials and the run states the unauthenticated fallback.
  it("sends the GitHub token on every api.github.com request when one is set, and says so", async () => {
    const result = await runCli("valid", { HARVEY_GITHUB_ADVISORY_TOKEN: "ghp_offline-fixture-token" });
    const github = pendingClaims + packages;
    expect(github).toBeGreaterThan(0);
    expect(result.output).toContain(`OFFLINE_GITHUB_REQUESTS=${github} OFFLINE_GITHUB_AUTHENTICATED=${github}`);
    expect(result.output).toContain("GitHub API mode: authenticated (HARVEY_GITHUB_ADVISORY_TOKEN)");
    expect(result.output).toContain(`${github} api.github.com requests made, all authenticated.`);
    expect(result.output).not.toContain("ghp_offline-fixture-token");
    expect(result.code).toBe(0);
  });

  it("omits the authorization header and discloses the unauthenticated fallback when no token is set", async () => {
    const result = await runCli("valid", { HARVEY_GITHUB_ADVISORY_TOKEN: "   " });
    const github = pendingClaims + packages;
    expect(result.output).toContain(`OFFLINE_GITHUB_REQUESTS=${github} OFFLINE_GITHUB_AUTHENTICATED=0`);
    expect(result.output).toContain("GitHub API mode: UNAUTHENTICATED fallback");
    expect(result.output).toContain(`${github} api.github.com requests made, all unauthenticated.`);
    expect(result.code).toBe(0);
  });

  // The next-page URL comes from the response, so it is not trusted with the credential.
  it("does not follow a pagination link off api.github.com, and never sends the token there", async () => {
    const result = await runCli("foreign_next_link", { HARVEY_GITHUB_ADVISORY_TOKEN: "ghp_offline-fixture-token" });
    expect(result.output).toContain("refusing to request https://evil.example");
    expect(result.output).not.toContain("Unexpected request");
    expect(result.output).not.toContain("ghp_offline-fixture-token");
    expect(result.code).toBe(1);
  });

  it("says a rejected token may be invalid without printing it", async () => {
    const result = await runCli("token_rejected", { HARVEY_GITHUB_ADVISORY_TOKEN: "ghp_offline-fixture-token" });
    expect(result.output).toContain("returned HTTP 401 (HARVEY_GITHUB_ADVISORY_TOKEN may be invalid or expired)");
    expect(result.output).not.toContain("ghp_offline-fixture-token");
    expect(result.code).toBe(1);
  });

  it("names the missing token when an unauthenticated run is rate limited", async () => {
    const result = await runCli("discovery_failure");
    expect(result.output).toContain("returned HTTP 403 (unauthenticated run: set HARVEY_GITHUB_ADVISORY_TOKEN");
    expect(result.code).toBe(1);
  });

  // #1499 / GitLab #1503: a claim kept because OSV lacks the advisory is verified against the
  // repository advisory it names while OSV 404s.
  it("verifies every osv-missing claim against its repository advisory", async () => {
    expect(pendingClaims).toBeGreaterThan(0);
    const result = await runCli("valid");
    expect(result.output).toContain(`${pendingClaims} of them were verified against their GitHub repository advisory`);
  });

  it.each([
    ["osv_pending_wrong_fix", "the repository advisory lists no patched version", pendingClaims],
    // GitLab #1506: bounds are compared at the repository advisory too.
    ["repo_exclusive", "introduced bound: the claim opens >= ", 1],
    // GitLab #1503: kept reasons are re-tested.
    ["osv_ingested", "kept because OSV had no record of the advisory, but OSV now carries it", sameAdvisory("osv-missing")],
    // GitLab #1509 retired the repository-backed free-tier claims this scenario used; a 404 for the
    // one claim OSV must carry (the severity divergence) is still drift.
    ["divergence_404", "404s at OSV — withdrawn, rejected, or never existed", sameAdvisory("severity-divergence")],
    ["severity_moved", "kept for diverging from OSV's Medium rating, but OSV now rates it Critical", 1],
    // GitLab #1506: a mutated bound exits non-zero with a message naming the bound.
    ["mutated_introduced", "introduced bound: the claim opens from the first release but OSV opens >= 0.0.1", 1],
    ["mutated_last_affected", "lastAffected bound: the claim records none but OSV records <= 0.0.1", 1],
    // GitLab #1520: OSV -> claim. A range OSV adds that no claim mirrors names the advisory and the range.
    ["new_range", "OSV states the affected range >= 50.0.0 < 51.0.0 for npm/jsonwebtoken that no curated claim of this advisory mirrors", 1],
    // GitLab #1527: a GHSA-keyed claim whose OSV record has gained a CVE alias.
    ["ghsa_keyed_claim", "is a GHSA, but OSV now aliases CVE-2022-23540: key the entry by its CVE", 1],
  ])("fails the %s scenario naming the drift", async (scenario, reason, drifted) => {
    const result = await runCli(scenario);
    expect(result.output).toContain(reason);
    expect(result.output).toContain(`${drifted} of ${CURATED_CLAIMS.length} curated claims no longer match OSV.`);
    expect(result.code).toBe(1);
  });

  // GitLab #1503 part 2: a NEW high advisory on a curated package fails the job until it is
  // represented or waived, and a waiver that no longer names a live advisory fails too.
  it("fails on a newly discovered advisory that is neither represented nor waived", async () => {
    const result = await runCli("new_advisory");
    expect(result.output).toContain("UNREPRESENTED  next GHSA-test-new0-adv1 — HIGH per osv; OSV carries it");
    expect(result.output).toContain("1 high/critical advisories on watched packages are neither represented nor waived.");
    expect(result.output).toContain(`All ${CURATED_CLAIMS.length} curated claims still match OSV.`);
    expect(result.code).toBe(1);
  });

  // GitLab #1509: a free-tier waiver promises a high-tier OSV row; an ECOSYSTEM range breaks that promise.
  it("fails a free-tier waiver whose OSV range is no longer plain SEMVER", async () => {
    const waiver = ADVISORY_WAIVERS.find((candidate) => candidate.kind === "osv-delivered-free-tier")!;
    const result = await runCli("free_tier_ecosystem");
    expect(result.output).toContain(`INVALID WAIVER  ${waiver.pkg} ${waiver.advisory}: waived as reaching the free report at high tier, but OSV's record for npm/${waiver.pkg} is not plain SEMVER (it includes an unsupported ECOSYSTEM range)`);
    expect(result.output).toContain("1 waivers in src/scan/advisory-waivers.ts no longer hold.");
    expect(result.code).toBe(1);
  });

  // GitLab #1520: every waiver's stated reason says OSV carries it with SEMVER ranges, not only the free-tier ones.
  it("fails an osv-delivered waiver whose OSV range is no longer SEMVER, naming the waiver", async () => {
    const waiver = ADVISORY_WAIVERS.find((candidate) => candidate.kind === "osv-delivered")!;
    const result = await runCli("delivered_ecosystem");
    expect(result.output).toContain(`INVALID WAIVER  ${waiver.pkg} ${waiver.advisory}: waived as delivered by the live OSV pass with SEMVER ranges, but OSV's record for npm/${waiver.pkg} is not plain SEMVER (it includes an unsupported ECOSYSTEM range)`);
    expect(result.output).toContain("1 waivers in src/scan/advisory-waivers.ts no longer hold.");
    expect(result.code).toBe(1);
  });

  // GitLab #1509 (MR !76 fix round): the retired MODERATE/LOW advisories have no waiver, because
  // discovery sees high/critical only. Their free-tier promise is checked at any severity.
  it("fails when OSV re-expresses a retired below-high advisory as a non-SEMVER range", async () => {
    const promise = FREE_TIER_PROMISES.find((candidate) => candidate.madeBy.startsWith("retired curated entry"))!;
    const result = await runCli("retired_below_high_ecosystem");
    expect(result.output).toContain(`BROKEN FREE-TIER PROMISE  ${promise.pkg} ${promise.advisory} (${promise.madeBy}): OSV's record for npm/${promise.pkg} is not plain SEMVER (it includes an unsupported ECOSYSTEM range)`);
    expect(result.output).toContain(`${FREE_TIER_PROMISES.length - 1} of ${FREE_TIER_PROMISES.length} free-tier promises hold at any severity.`);
    // Discovery alone stays green: the advisory is MODERATE, so only the promise check catches it.
    expect(result.output).toContain(`${represented + ADVISORY_WAIVERS.length} high/critical advisories discovered: ${represented} represented by a curated claim, ${ADVISORY_WAIVERS.length} waived, 0 unrepresented.`);
    expect(result.output).not.toContain("INVALID WAIVER");
    expect(result.code).toBe(1);
  });

  it("covers every retired below-high advisory, not only the free-tier waivers", () => {
    const waived = new Set(ADVISORY_WAIVERS.filter((waiver) => waiver.kind === "osv-delivered-free-tier").map((waiver) => waiver.advisory));
    expect(FREE_TIER_PROMISES.filter((promise) => !waived.has(promise.advisory)).map((promise) => promise.advisory).sort()).toEqual([
      "GHSA-3787-6prv-h9w3", "GHSA-5jpx-9hw9-2fx4", "GHSA-6fc8-4gx4-v693", "GHSA-8qr4-xgw6-wmr3", "GHSA-cxjh-pqwp-8mfp", "GHSA-mq59-m269-xvcx", "GHSA-pxg6-pf52-xh8x",
    ]);
  });

  it("fails on a stale waiver", async () => {
    const result = await runCli("stale_waiver");
    expect(result.output).toContain(`INVALID WAIVER  ${ADVISORY_WAIVERS[0]!.pkg} ${ADVISORY_WAIVERS[0]!.advisory}: stale`);
    expect(result.code).toBe(1);
  });

  it("fails closed when discovery cannot reach a source", async () => {
    const result = await runCli("discovery_failure");
    expect(result.output).toContain("CANNOT DISCOVER  the vercel/next.js repository advisory list returned HTTP 403");
    expect(result.output).toContain("discovery queries failed");
    expect(result.code).toBe(1);
  });

  it.each([
    ["overlap_open", "remains affected"],
    ["explicit_version", "remains affected"],
    ["limit_affects", "remains affected"],
    // The focus claim (jsonwebtoken since GitLab #1509) is its advisory's only npm entry.
    ["wrong_ecosystem", "lists no affected entry for npm/"],
    ["missing_ecosystem", "malformed package identity"],
    ["wildcard_package", "unsupported wildcard package identity"],
    ["unsupported_range", "unsupported type or malformed events"],
    ["malformed_event", "exactly one boundary"],
    ["malformed_versions", "malformed versions array"],
    ["conflicting_events", "conflicting boundaries at one version"],
    ["malformed_json", "cannot verify OSV response"],
  ])("fails a %s record with a concrete reason", async (scenario, reason) => {
    const result = await runCli(scenario);
    expect(result.output).toContain(`OFFLINE_FETCH_REQUESTS=${REQUESTS}`);
    expect(result.output).toContain(reason);
    expect(result.output).toMatch(/\d+ of \d+ curated claims no longer match OSV\./);
    expect(result.code).toBe(1);
  });
});

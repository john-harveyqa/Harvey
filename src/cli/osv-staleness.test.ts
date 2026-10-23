import { spawn } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CURATED_CLAIMS } from "../scan/dependencies.js";
import { ADVISORY_WAIVERS } from "../scan/advisory-waivers.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CLI = join(ROOT, "src/cli/osv-staleness.ts");
const FETCH = join(ROOT, "src/__fixtures__/osv-staleness/fetch.mjs");

async function runCli(scenario: string): Promise<{ code: number | null; output: string }> {
  const child = spawn(process.execPath, ["--import", "tsx", "--import", FETCH, CLI], {
    cwd: ROOT,
    env: { ...process.env, HARVEY_OSV_STALENESS_SCENARIO: scenario },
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
// for it), and per curated package one OSV query plus one vendor list (every curated package has a
// vendor repository).
const packages = new Set(CURATED_CLAIMS.map((claim) => claim.pkg)).size;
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
    expect(result.code).toBe(0);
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
    ["free_tier_404", "kept as free-tier, a reason that holds only for an advisory OSV carries", sameAdvisory("free-tier", true)],
    ["severity_moved", "kept for diverging from OSV's Medium rating, but OSV now rates it Critical", 1],
    // GitLab #1506: a mutated bound exits non-zero with a message naming the bound.
    ["mutated_introduced", "introduced bound: the claim opens >= ", 1],
    ["mutated_last_affected", "lastAffected bound: the claim records none but OSV records <= 0.0.1", 1],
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
    expect(result.output).toContain("1 high/critical advisories on curated packages are neither represented nor waived.");
    expect(result.output).toContain(`All ${CURATED_CLAIMS.length} curated claims still match OSV.`);
    expect(result.code).toBe(1);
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
    ["wrong_ecosystem", "lists no fixed event at"],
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

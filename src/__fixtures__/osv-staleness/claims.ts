// The curated-claim population the offline osv-staleness test runs against. GitLab #1553 retired the
// last real `osv-missing` entries (the five undici advisories OSV ingested on 2026-10-23/27), which
// would leave the CLI's repository-advisory fallback with no claim to exercise. While the curated
// table holds no `osv-missing` entry, one synthetic claim stands in for it, so that path stays tested.
// fetch.mjs appends it to the CLI's own CURATED_CLAIMS array (the same module instance), and the test
// derives its expected counts from the same list.
import type { CuratedClaim } from "../../scan/dependencies.js";

const SYNTHETIC_PENDING: CuratedClaim = Object.freeze({
  advisory: "GHSA-test-pend-0001",
  pkg: "undici",
  introduced: "8.11.0",
  fixed: "8.11.2",
  note: "GHSA-test-pend-0001 — undici (>= 8.11.0 < 8.11.2), synthetic osv-missing claim (offline fixture)",
  kept: "osv-missing",
  repoAdvisory: "https://github.com/nodejs/undici/security/advisories/GHSA-test-pend-0001",
});

export function syntheticPendingClaims(curated: readonly CuratedClaim[]): CuratedClaim[] {
  return curated.some((claim) => claim.kept === "osv-missing") ? [] : [SYNTHETIC_PENDING];
}

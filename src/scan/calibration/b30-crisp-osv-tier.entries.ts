// Batch B30 — the crisp-OSV tier rule (GitLab #1509, operator ruling 2026-10-22, option 2). An
// OSV-sourced dependency row is HIGH (free report) only when the version is lockfile-resolved or
// exactly pinned AND the advisory's affected range is plain SEMVER containing it (osvMatchTier,
// src/scan/osv-remediation.ts). No new detector: these rows score both halves of that rule against
// the real producers — osv-scanner over committed lockfiles, and the declared-range OSV query
// (src/scan/manifest-osv.ts) replaying the committed snapshot for lockfile-less manifests.
//
// Positives: the advisories the ruling must keep (or newly put) in the free report, on lockfiles.
// The two b30 roots exist because no other fixture resolves a next inside CVE-2025-29927's 15.x
// range or GHSA-vcvr-r3jv-pc5j's 16.2-16.3 range; the two root-lockfile rows are the Critical RCEs the
// #1509 scope note named as review-only before the ruling.
//
// Negatives: one per way a match can miss the rule. Each uses `reviewTierHits`: promoting the row to
// high fails it as a free-count false positive, which is the corpus-level failing direction for each
// condition. The gate also passes a negative whose row is absent ("cleared — not flagged", MEASURED
// 2026-10-23 when the lockfile-source roots were not yet in the scan scope), so calibration.test.ts
// checks the committed dry-run artifact still delivers each lockfile row at review. See
// GROUND-TRUTH.md §B30.

import type { CorpusEntry } from "./types.js";

const NEXT15 = "fixtures/b30-lock-next15-range/package-lock.json";
const NEXT16 = "fixtures/b30-lock-next16-og/package-lock.json";
const ROOT_NEXT = "package-lock.json (next@14.2.35)";
const DEPENDENCY = "Known-vulnerable dependency";

export const b30CrispOsvTierEntries: CorpusEntry[] = [
  // --- POSITIVES ---
  { id: "P-OSV-CRISP-LOCK-29927", kind: "positive", cls: "Lockfile-resolved framework CVE from OSV — Next middleware auth bypass (CVE-2025-29927)", location: NEXT15, match: ["GHSA-f82v-jwr5-mffw"], expectedTier: "high", expectedSeverity: "Critical", note: "b30-lock-next15-range declares next@^15.2.0 and its lockfile resolves next@15.2.2, inside GHSA-f82v-jwr5-mffw's plain SEMVER range >= 15.0.0 < 15.2.3. osv-scanner's row is high because the version is lockfile-resolved, even though the manifest declares a range: the lockfile, not the manifest, is the version source. This advisory was the curated CVE-2025-29927 entry until GitLab #1509." },
  { id: "P-OSV-CRISP-LOCK-MINIMIST", kind: "positive", cls: "Lockfile-resolved dependency CVE from OSV — minimist prototype pollution (CVE-2021-44906)", location: NEXT15, match: ["GHSA-xvch-5gv4-984h"], expectedTier: "high", expectedSeverity: "Critical", note: "The same lockfile resolves minimist@1.2.5, inside GHSA-xvch-5gv4-984h's range >= 1.0.0 < 1.2.6 (CVSS 9.8). Lockfile twin of the exact-pin row P-DEP-CVE-CRITICAL; the curated minimist entry was retired by GitLab #1509." },
  { id: "P-OSV-CRISP-LOCK-OG-RCE", kind: "positive", cls: "Lockfile-resolved framework CVE from OSV — Next next/og ImageResponse RCE (GHSA-vcvr-r3jv-pc5j)", location: NEXT16, match: ["GHSA-vcvr-r3jv-pc5j"], expectedTier: "high", expectedSeverity: "Critical", note: "b30-lock-next16-og's lockfile resolves next@16.3.0, inside GHSA-vcvr-r3jv-pc5j's range >= 16.2.0 < 16.3.6. Named by the GitLab #1509 scope note: before the ruling it was waived as OSV-delivered and only ever reached the paid report." },
  { id: "P-OSV-CRISP-LOCK-AVIF-RCE", kind: "positive", cls: "Lockfile-resolved framework CVE from OSV — Next AVIF image-optimizer RCE (GHSA-2xp9-vwfh-vxw4)", location: ROOT_NEXT, match: ["GHSA-2xp9-vwfh-vxw4"], expectedTier: "high", expectedSeverity: "Critical", note: "The root package-lock.json resolves next@14.2.35, inside GHSA-2xp9-vwfh-vxw4's range >= 10.0.0 < 15.5.24. Named by the GitLab #1509 scope note as a Critical unauthenticated RCE that was review-only before the ruling." },
  { id: "P-OSV-CRISP-LOCK-WIN-RCE", kind: "positive", cls: "Lockfile-resolved framework CVE from OSV — Next windows-hosted RCE (GHSA-p293-qw3h-jr36)", location: ROOT_NEXT, match: ["GHSA-p293-qw3h-jr36"], expectedTier: "high", expectedSeverity: "Critical", note: "The root package-lock.json resolves next@14.2.35, inside GHSA-p293-qw3h-jr36's range >= 13.4.0 < 15.5.24. Named by the GitLab #1509 scope note as a Critical unauthenticated RCE that was review-only before the ruling." },

  // --- NEGATIVES: each condition's failing direction ---
  { id: "N-OSV-DECLARED-RANGE-REVIEW", kind: "negative", cls: "OSV match against a declared range with no lockfile stays review", location: "fixtures/b25-next-declared-range/package.json (next)", match: ["GHSA-f82v-jwr5-mffw"], reviewTierHits: [DEPENDENCY], note: "Condition 1 (version source). b25-next-declared-range declares next@^14.2.0 with no lockfile; the declared-range OSV query reports GHSA-f82v-jwr5-mffw because the range ALLOWS 14.2.0, and OSV's range is plain SEMVER. The row must stay review: a range is not a version. Dropping the lockfile-or-exact-pin condition from osvMatchTier promotes it and fails this row." },
  { id: "N-OSV-PINNED-ECOSYSTEM-REVIEW", kind: "negative", cls: "Exact pin matched against a non-SEMVER (ECOSYSTEM) OSV range stays review", location: "fixtures/b25-next-pinned-vuln/package.json (next)", match: ["GHSA-3h52-269p-cp9r"], reviewTierHits: [DEPENDENCY], note: "Condition 2 (range shape). b25-next-pinned-vuln pins next@14.2.5 exactly, so the version half of the rule holds, but OSV states GHSA-3h52-269p-cp9r with an ECOSYSTEM range whose bound is the partial version '13.0' (MEASURED in the committed snapshot). The declared-range query can still evaluate it, so the row is delivered, at review. Dropping the plain-SEMVER condition from osvMatchTier promotes it and fails this row." },
  // Condition 1, lockfile half (MR !76 verifier finding): a lockfile version counts only when the
  // entry is an npm registry artifact (src/scan/lockfile-artifact-source.ts). Each root resolves a
  // version inside a plain SEMVER range from another source, so only the source keeps the row review.
  { id: "N-OSV-LOCK-REPO-SOURCE-REVIEW", kind: "negative", cls: "Lockfile entry resolved from a git repository stays review", location: "fixtures/b30-lock-repo-resolved/package-lock.json", match: ["GHSA-jf85-cpcp-j695"], reviewTierHits: [DEPENDENCY], note: "Condition 1, source. b30-lock-repo-resolved's lockfile resolves lodash@4.17.11 from git+ssh://git@github.com/lodash/lodash.git with no integrity hash. 4.17.11 is inside GHSA-jf85-cpcp-j695's plain SEMVER range (< 4.17.12), and the root lockfile's registry lodash@4.17.11 is high on the same advisory, so the source alone keeps this row review. Dropping the source check from osvMatchTier promotes it and fails this row." },
  { id: "N-OSV-LOCK-URL-TARBALL-REVIEW", kind: "negative", cls: "Lockfile entry resolved from a non-registry tarball URL stays review", location: "fixtures/b30-lock-url-tarball/package-lock.json", match: ["GHSA-xvch-5gv4-984h"], reviewTierHits: [DEPENDENCY], note: "Condition 1, source. b30-lock-url-tarball's lockfile resolves minimist@1.2.5 from https://example.com/forks/minimist-1.2.5-patched.tgz. 1.2.5 is inside GHSA-xvch-5gv4-984h's plain SEMVER range (>= 1.0.0 < 1.2.6), and P-OSV-CRISP-LOCK-MINIMIST is high on the same version from the registry, so the source alone keeps this row review." },
  { id: "N-OSV-LOCK-FILE-TARBALL-REVIEW", kind: "negative", cls: "Lockfile entry resolved from a local file tarball stays review", location: "fixtures/b30-lock-file-tarball/package-lock.json", match: ["GHSA-jf85-cpcp-j695"], reviewTierHits: [DEPENDENCY], note: "Condition 1, source. b30-lock-file-tarball's lockfile resolves lodash@4.17.11 from file:vendor/lodash-4.17.11.tgz (with an integrity hash, which proves only that the vendored bytes are unchanged). 4.17.11 is inside GHSA-jf85-cpcp-j695's plain SEMVER range, so the source alone keeps this row review." },
  { id: "N-OSV-PINNED-EXPLICIT-LIST-REVIEW", kind: "negative", cls: "Exact pin matched only by an OSV explicit version list stays review", location: "fixtures/legacy-app/package.json (flatmap-stream)", match: ["GHSA-9x64-5r7x-2q53"], reviewTierHits: [DEPENDENCY], note: "Condition 2, second shape. legacy-app pins flatmap-stream@0.1.1; OSV's GHSA-9x64-5r7x-2q53 names 0.1.1 in an explicit `versions` list and states no range at all, so the match does not rest on a SEMVER range and stays review. The same package's MAL-2025-20690 and GHSA-mh6f-8j2x-4483 records do state SEMVER ranges and are high, and the curated IOC row P-KNOWN-IOC-PKG is high either way." },
];

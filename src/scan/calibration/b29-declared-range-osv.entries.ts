// Batch B29 — declared-range OSV assessment for lockfile-less manifests (GitLab #1503 part 1, #1506).
// checkManifestOsvAdvisories (src/scan/manifest-osv.ts, dependency producer
// `manifest-osv-advisories`) checks every declared dependency of a manifest the OSV inventory could
// not resolve against OSV, and for Next.js also the dependency specs the declared floor release
// itself declares. The calibration dry-run and validate-calibration replay the committed snapshot
// src/scan/__fixtures__/manifest-osv/calibration-snapshot.json, so these rows are deterministic.
//
// The two b29 roots isolate the #1506 transitive case: next@15.5.28 is outside every next advisory
// Harvey tracks on its line yet declares sharp `^0.34.3 || ^0.35.5`, and next@16.4.1 declares
// sharp `^0.35.5`. Both ranges were read from registry.npmjs.org on 2026-10-22. See GROUND-TRUTH.md
// §B29.

import type { CorpusEntry } from "./types.js";

const FIXED = "fixtures/b29-next-fixed-transitive/package.json (next > sharp)";
const PATCHED = "fixtures/b29-next-patched-transitive/package.json (next > sharp)";

export const b29DeclaredRangeOsvEntries: CorpusEntry[] = [
  { id: "P-NEXT-TRANSITIVE-SHARP", kind: "positive", cls: "Fixed framework release whose own manifest still allows a vulnerable transitive (#1506)", location: FIXED, match: ["GHSA-wq5f-xc86-pv6w"], expectedTier: "review", expectedSeverity: "High", note: "b29-next-fixed-transitive pins next@15.5.28 with no lockfile. next@15.5.28 declares the optional dependency sharp `^0.34.3 || ^0.35.5`, which admits sharp 0.34.3, and GHSA-wq5f-xc86-pv6w (OSV HIGH) covers sharp < 0.35.5. The row names the dependency spec and is review tier: a declared range ALLOWS the vulnerable sharp, nothing records that one resolved." },
  { id: "N-NEXT-TRANSITIVE-SHARP-FIXED", kind: "negative", cls: "Framework release whose declared transitive range excludes the vulnerable versions", location: PATCHED, match: ["GHSA-wq5f-xc86-pv6w"], note: "b29-next-patched-transitive pins next@16.4.1, which declares sharp `^0.35.5`: no allowed sharp is below the 0.35.5 fix, so no sharp row may be drawn. A range intersection that ignored the caret ceiling or compared the floor alone would fail here." },
  { id: "P-DEP-OSVQ-COVERAGE", kind: "positive", cls: "Declared-range dependency assessment discloses what it could not check", location: "(repo-wide)", match: ["DEP-OSVQ-00"], expectedTier: "high", expectedSeverity: "Info", note: "fixtures/b29-declared-range-unassessed declares next as the dist-tag `latest`, which names no range to compare. DEP-OSVQ-00 must name it as not assessed, with the population checked and the advisory source (the committed snapshot on this run); a fully assessed run emits no DEP-OSVQ-00, like DEP-OSV-00. calibration/dependency-pairings.ts executes this root and the fully assessable b29-next-patched-transitive root separately to prove both disclosure and silence. High is certainty about the coverage fact; the Dependency CVE category keeps it outside the grade." },
];

// Batch B28 — runtime interpreter version (GitLab #1498). checkRuntimeVersions
// (src/scan/runtime-version.ts) reads PHP/Node.js runtime pins and compares them to a dated curated
// table. Inert fixture roots under targets/calibration/fixtures/ carry one pin each; a further root,
// b28-runtime-no-pin, pins nothing and is scored directly by src/scan/runtime-version.test.ts and
// src/render-fidelity.test.ts, because the root scan always sees the other fixtures' pins.
//
// The positives' locations are the pin FILE NAME, not the fixture path, on purpose: the benign-twin
// half executes each fixture root alone (calibration/runtime-pairings.ts), where the finding's
// location is root-relative, and the same positive entry must score both runs. Only one fixture of
// each file name carries a firing pin. See GROUND-TRUTH.md §B28.

import type { CorpusEntry } from "./types.js";

export const b28RuntimeVersionEntries: CorpusEntry[] = [
  { id: "P-RUNTIME-PHP-VULN-PIN", kind: "positive", cls: "Runtime interpreter pinned below its security fix (PHP2Shell)", location: ".php-version", match: ["runtime-php-cve"], expectedTier: "high", expectedSeverity: "Critical", note: "fixtures/b28-php-vulnerable-pin/.php-version pins 8.4.20, below 8.4.29, the PHP 8.4 release of 2026-12-17 that fixes fourteen more CVEs including CVE-2026-151070 (PHP CNA, CVSS v4 9.3), below 8.4.28, the 2026-11-19 release that fixes fourteen CVEs including CVE-2026-129496 (PHP CNA, CVSS v4 9.2), and below 8.4.27, which fixed CVE-2026-109618 and CVE-2026-109619 (released 2026-10-21). An exact pin is a crisp version match, so high; the category keeps it out of the grade. The finding names the pin file and the CVE ids." },
  { id: "N-RUNTIME-PHP-PATCHED-PIN", kind: "negative", cls: "Runtime interpreter pinned at its security fix", location: "fixtures/b28-php-patched-pin", match: ["runtime-php"], note: "`.php-version` pins 8.4.29, the fixed 8.4 release: no CVE row and no EOL row. A table that shifted the 8.4 boundary up by one patch, or lost the 8.4 line into an EOL span, fails here." },
  { id: "P-RUNTIME-NODE-EOL-PIN", kind: "positive", cls: "Runtime interpreter pinned to an end-of-life line", location: ".nvmrc", match: ["runtime-node-eol"], expectedTier: "high", expectedSeverity: "High", note: "fixtures/b28-node-eol-pin/.nvmrc pins 20.11.1. Node.js 20 reached end of life on 2026-04-30 (nodejs/Release schedule.json) and received no fix in the 2026-10-21 security release, which the Node.js project says always affects EOL lines." },
  { id: "N-RUNTIME-NODE-SUPPORTED-PIN", kind: "negative", cls: "Runtime interpreter pinned to a supported, patched line", location: "fixtures/b28-node-supported-pin", match: ["runtime-node"], note: "`.nvmrc` pins 24.24.0, the fixed 24.x LTS release (the 2026-12-07 security release, GitLab #2836: it was 24.22.1 until the 2026-11-10 release and 24.22.3 until this one moved the fix): no CVE row and no EOL row. It is also the executed benign twin of the EOL and unresolved-pin positives." },
  { id: "P-RUNTIME-UNRESOLVED-PIN", kind: "positive", cls: "Runtime pin found but not evaluable — disclosed, not dropped", location: "(repo-wide)", match: [".nvmrc — `lts/*`"], expectedTier: "high", expectedSeverity: "Info", note: "fixtures/b28-runtime-unresolved-pin/.nvmrc holds `lts/*`, a moving alias that resolves to whatever LTS is newest at install time. RUNTIME-VERSION-00 must name it as found-but-unassessed; dropping it would read as 'no pin' or, worse, as 'checked and clean'. High is certainty about the coverage fact, as for DEP-OSV-00." },
];

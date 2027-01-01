// GitLab #1498 (operator ruling 2026-10-22: option (b), PHP and Node.js from the start) — the
// interpreter a target deploys on. OSV-Scanner reads lockfiles, and no lockfile records the PHP or
// Node.js version, so an interpreter-level CVE (PHP2Shell, CVE-2026-109618/109619; the Node.js
// October 2026 security release) was invisible on every target, and nothing said so.
//
// This check reads the runtime PINS a repo declares, reports each pin WITH the file it came from,
// and compares it to a small, dated, curated table. It never claims what is deployed: an exact pin
// "pins" a version; a range, a partial version or a floating image tag only "allows" one. A repo
// with no readable PHP/Node.js pin gets an explicit not-assessed row, never silence.
//
// Which versions of a range are evaluated: the lowest version each alternative admits, plus — for
// an alternative with an upper bound (^8.2.35, ~22.1, 20.x, >=22 <26) — the first version of every
// table line the bound lets in, because a bounded constraint names those lines explicitly. An
// unbounded `>=X` is judged on its floor alone: it states a minimum, and flagging every future line
// it would admit would flag every open-ended constraint ever written.

import { readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { statSafe } from "../fs-walk.js";
import { lineRest, stripTrailingComment } from "../line-rest.js";
import type { Finding, Severity } from "../findings.js";
import { mechanicalFinding } from "./common.js";

export type Runtime = "php" | "node";
type Version = readonly [number, number, number];

// The date every row below was last read from its primary source. Its staleness gate is not in
// `pnpm verify` (operator ruling on GitLab #1503, option (c)): src/scan/runtime-feeds.ts holds the
// 60-day window and its measured basis; the daily schedule:freshness job fails when the table is
// older than that or drifts from the vendors' release feeds; and the merge-request-only
// light:runtime-freshness job blocks only a merge request that touches this table or its check.
// Refreshing it means re-reading the primary sources below, not bumping the date.
export const RUNTIME_TABLE_AS_OF = "2026-12-20";

interface SupportedLine {
  line: string;
  floor: string;
  ceiling: string;
  fixed: string;
  supportEnds: string;
}

interface EolSpan {
  label: string;
  floor: string;
  ceiling: string;
}

interface RuntimeAdvisory {
  id: string;
  severity: string;
  url: string;
  lines: readonly string[];
  // The first release of each affected line that fixes it. A pin at or above it is not told about
  // the advisory: with one `fixed` per line, a pin on the October release would otherwise be shown the
  // October CVEs as unpatched because a November release exists (GitLab #1944).
  fixedIn: Readonly<Record<string, string>>;
  // The first release of a line that the flaw affects, where it is not the line's first release (GitLab #2033): a CVE
  // record can open a range mid-line, and a pin below the start is not affected. A line absent here is affected from its
  // first release.
  introducedIn?: Readonly<Record<string, string>>;
  // The CVE record is a bundled library's and names no release of the runtime, so the lines and fix come from the
  // runtime's release notes. The end-of-life row's sentence about the runtime's own CVE records leaves it out.
  libraryRecord?: true;
}

export interface RuntimeTable {
  label: string;
  // First version the table says nothing about (a line not yet released on RUNTIME_TABLE_AS_OF).
  ceiling: string;
  supported: readonly SupportedLine[];
  eol: readonly EolSpan[];
  advisories: readonly RuntimeAdvisory[];
  release: string;
  supportSource: string;
  cveSeverity: Severity;
  eolSeverity: Severity;
  impact: string;
  fixNote: string;
}

// Every row below was read from its primary source on the dates stated:
//   PHP  — 2026-10-22: CVE records cveawg.mitre.org/api/cve/CVE-2026-109618 and -109619 (CNA: PHP
//          Group, CVSS v4 9.2 CRITICAL, affected 8.2.* < 8.2.35, 8.3.* < 8.3.36, 8.4.* < 8.4.27,
//          8.5.* < 8.5.12); the php-src GitHub advisories each states as "< 8.2.35" with no lower
//          bound; releases 8.5.12/8.4.27/8.3.36/8.2.35 dated 21 Oct 2026 in php.net/releases.
//          2026-11-19: php.net/ChangeLog-8.php, the 19 Nov 2026 entries for 8.5.13, 8.4.28, 8.3.37 and
//          8.2.36 (seventeen GHSA/CVE ids, each under the extension it fixed), and for each of the
//          seventeen cveawg.mitre.org/api/cve/CVE-2026-<id> (CNA: PHP Group), whose affected ranges
//          give the lines below and whose CVSS v4 scores give the severities. A CVE a record lists on
//          a line is on that line only because the record says so: CVE-2026-129182, -129438 and
//          -129474 are 8.5 only, -129501 is 8.4 and 8.5, -129481 is 8.3 to 8.5. Those records open
//          some ranges mid-line (CVE-2026-127960 at 8.2.28, 8.3.18 and 8.4.5; CVE-2026-129291 at
//          8.2.7), which `introducedIn` carries so that a pin below the start is not told of the CVE
//          (GitLab #2033; both records re-read 2026-11-23). The 8.5.13 entry also names CVE-2026-48841, a
//          uriparser CVE with an "Upgrade to uriparser 1.0.3" note; its record was unpublished then (see
//          2026-12-28 below). Security-support end dates for 8.2 to 8.6 from
//          php.net/supported-versions.php and https://www.php.net/releases/branches.php (8.6: initial
//          release 2026-11-19, active support 2028-12-31, security support 2030-12-31).
//          2026-12-20: php.net/ChangeLog-8.php, the 17 Dec 2026 entries for 8.6.1, 8.5.14, 8.4.29, 8.3.38 and
//          8.2.37 (the same fifteen CVE ids in each, counted per section on 2026-12-20), and for each of the fifteen
//          cveawg.mitre.org/api/cve/CVE-<id> (CNA: PHP Group), whose affected ranges open at 0 (8.2) or at the
//          line's first release (8.3 to 8.6) and end below the five fixed releases, so none needs `introducedIn`,
//          and whose CVSS v4 scores give the severities. 8.6.1 is the first fix on the 8.6 line, so the 8.6 row
//          moves from its first release to 8.6.1. php.net/releases/index.php?json&version=8 tags all five security.
//          CVE-2026-48841 still answered 404 on 2026-12-20.
//          2026-12-28 (CVE-2026-48841 only; no other PHP or Node.js row was re-read, so the as-of date stands):
//          cveawg.mitre.org/api/cve/CVE-2026-48841, published 2026-12-27 (CNA: MITRE), is a uriparser record:
//          affected below uriparser 1.0.3, CVSS v3.1 4.8 MEDIUM, no PHP release named. The PHP line comes from the
//          php-src NEWS files: the tags php-8.5.13, php-8.6.0 and php-8.6.1 name the id; php-8.2.36, php-8.3.37 and
//          php-8.4.28 do not, and php-8.4.28 has no ext/uri/uriparser. 8.5.0 bundles uriparser 0.9.9, so the 8.5 line
//          is affected from its first release; 8.6 shipped with the fix.
//   Node — 2026-10-22: nodejs.org/en/blog/vulnerability/october-2026-security-releases (fixed 22.23.4,
//          24.22.1, 26.12.1; per-CVE affected lines and severities as listed there).
//          2026-11-18: nodejs.org/en/blog/vulnerability/november-2026-security-releases (fixed 22.23.5,
//          24.22.3, 26.13.1; sixteen CVEs, each with the lines it affects and its severity as listed
//          there; the release dates, 2026-11-11 for 22.x and 2026-11-10 for 24.x and 26.x, from
//          nodejs.org/dist/index.json). Release-line end dates from github.com/nodejs/Release
//          schedule.json.
//          2026-12-12: nodejs.org/en/blog/vulnerability/december-2026-security-releases (fixed 22.24.0,
//          24.24.0, 26.15.0; seventeen CVEs, each with the lines it affects and its severity as listed
//          there). The post is dated and headed Wednesday 2026-12-09, but nodejs.org/dist/index.json
//          dates the three releases 2026-12-07 and flags them security, so the release dates are the
//          index's. The registry records (cveawg.mitre.org/api/cve/CVE-2026-<id>) exist for all
//          seventeen ids; those for CVE-2026-143946 (26.x), -143949, -143936 (24.x and 26.x),
//          -143884 and -143941 (22.x, 24.x, 26.x) were read 2026-12-12 and give the same lines.
const NODE_OCTOBER_2026 = "https://nodejs.org/en/blog/vulnerability/october-2026-security-releases";
const NODE_NOVEMBER_2026 = "https://nodejs.org/en/blog/vulnerability/november-2026-security-releases";
const NODE_OCTOBER_FIXED = { "22": "22.23.4", "24": "24.22.1", "26": "26.12.1" } as const;
const NODE_DECEMBER_2026 = "https://nodejs.org/en/blog/vulnerability/december-2026-security-releases";
const NODE_DECEMBER_FIXED = { "22": "22.24.0", "24": "24.24.0", "26": "26.15.0" } as const;
const NODE_NOVEMBER_FIXED = { "22": "22.23.5", "24": "24.22.3", "26": "26.13.1" } as const;
const PHP_OCTOBER_FIXED = { "8.2": "8.2.35", "8.3": "8.3.36", "8.4": "8.4.27", "8.5": "8.5.12" } as const;
const PHP_NOVEMBER_FIXED = { "8.2": "8.2.36", "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13" } as const;
const PHP_DECEMBER_FIXED = { "8.2": "8.2.37", "8.3": "8.3.38", "8.4": "8.4.29", "8.5": "8.5.14", "8.6": "8.6.1" } as const;
const PHP_DECEMBER_LINES = ["8.2", "8.3", "8.4", "8.5", "8.6"] as const;
const GHSA = "https://github.com/php/php-src/security/advisories/";

// A CVE that a release's notes name but whose public record is not published yet (GitLab #2036). It is not a table row,
// which needs the affected lines and severity from the record, and the release-number comparison in runtime-feeds.ts
// does not see a missing id, so the freshness check asks the registry for each one and reports when it answers.
export interface PendingAdvisory {
  id: string;
  runtime: Runtime;
  // The release whose notes name the id.
  release: string;
  // The day the registry was read and had no record.
  readUnpublishedOn: string;
}

export const PENDING_ADVISORIES: readonly PendingAdvisory[] = [];

export const RUNTIME_TABLE: Readonly<Record<Runtime, RuntimeTable>> = {
  php: {
    label: "PHP",
    // PHP 8.6 (released 2026-11-19) carried its first release, 8.6.0, as `fixed` until its first security release, 8.6.1
    // (2026-12-17): a line no advisory affects has no newer fix to name (GitLab #2032). The tiling check below and
    // compare() in runtime-feeds.ts accept that shape only for a line's first release.
    ceiling: "8.7.0",
    supported: [
      { line: "8.2", floor: "8.2.0", ceiling: "8.3.0", fixed: "8.2.37", supportEnds: "2026-12-31" },
      { line: "8.3", floor: "8.3.0", ceiling: "8.4.0", fixed: "8.3.38", supportEnds: "2027-12-31" },
      { line: "8.4", floor: "8.4.0", ceiling: "8.5.0", fixed: "8.4.29", supportEnds: "2028-12-31" },
      { line: "8.5", floor: "8.5.0", ceiling: "8.6.0", fixed: "8.5.14", supportEnds: "2029-12-31" },
      { line: "8.6", floor: "8.6.0", ceiling: "8.7.0", fixed: "8.6.1", supportEnds: "2030-12-31" },
    ],
    eol: [{ label: "PHP 8.1 and older", floor: "0.0.0", ceiling: "8.2.0" }],
    advisories: [
      { id: "CVE-2026-109618", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-w8hw-w9fx-j79w`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_OCTOBER_FIXED },
      { id: "CVE-2026-109619", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-6wmf-4rv5-p3rp`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_OCTOBER_FIXED },
      { id: "CVE-2026-115560", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-658j-r8rw-q6mx`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-126714", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-fm2m-fjf5-v3cp`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-129182", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-2fjv-p558-g82m`, lines: ["8.5"], fixedIn: { "8.5": "8.5.13" } },
      { id: "CVE-2026-129289", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-qc49-hpvq-g2w6`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-129474", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-8mjj-2r7p-4hg2`, lines: ["8.5"], fixedIn: { "8.5": "8.5.13" } },
      { id: "CVE-2026-129481", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-g3vh-838c-65v7`, lines: ["8.3", "8.4", "8.5"], fixedIn: { "8.3": "8.3.37", "8.4": "8.4.28", "8.5": "8.5.13" } },
      { id: "CVE-2026-129496", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-gr4f-wgx5-jpfv`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-127960", severity: "high, CVSS v4 8.7", url: `${GHSA}GHSA-mmf9-xm3v-hg2x`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED, introducedIn: { "8.2": "8.2.28", "8.3": "8.3.18", "8.4": "8.4.5" } },
      { id: "CVE-2026-128064", severity: "high, CVSS v4 8.2", url: `${GHSA}GHSA-f6gg-rchx-xw8j`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-128090", severity: "high, CVSS v4 7.7", url: `${GHSA}GHSA-68fq-fh7h-f8gr`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-129291", severity: "high, CVSS v4 8.8", url: `${GHSA}GHSA-jm4m-qfqx-967m`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED, introducedIn: { "8.2": "8.2.7" } },
      { id: "CVE-2026-129538", severity: "medium, CVSS v4 6.9", url: `${GHSA}GHSA-5j3f-64r7-f564`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-15353", severity: "medium, CVSS v4 6.3", url: `${GHSA}GHSA-q23r-hr55-xmpg`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-129438", severity: "medium, CVSS v4 6.3", url: `${GHSA}GHSA-mg3p-mxj9-g2mm`, lines: ["8.5"], fixedIn: { "8.5": "8.5.13" } },
      { id: "CVE-2026-129501", severity: "medium, CVSS v4 6.3", url: `${GHSA}GHSA-x8r7-mg3g-74hg`, lines: ["8.4", "8.5"], fixedIn: { "8.4": "8.4.28", "8.5": "8.5.13" } },
      { id: "CVE-2026-129506", severity: "medium, CVSS v4 6.3", url: `${GHSA}GHSA-4646-p932-gw34`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-129292", severity: "medium, CVSS v4 5.3", url: `${GHSA}GHSA-3mg3-cr28-46gc`, lines: ["8.2", "8.3", "8.4", "8.5"], fixedIn: PHP_NOVEMBER_FIXED },
      { id: "CVE-2026-48841", severity: "medium, CVSS v3.1 4.8, rated for the bundled uriparser library", url: "https://github.com/php/php-src/blob/php-8.5.13/NEWS", lines: ["8.5"], fixedIn: { "8.5": "8.5.13" }, libraryRecord: true },
      { id: "CVE-2026-151070", severity: "critical, CVSS v4 9.3", url: `${GHSA}GHSA-2pc2-jj6q-5rph`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-151113", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-6mvj-rw88-vq2q`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150630", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-q3c8-9r63-7m6r`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-128988", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-8w5p-3fr7-83xp`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150691", severity: "critical, CVSS v4 9.2", url: `${GHSA}GHSA-72xx-jh52-448m`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150739", severity: "high, CVSS v4 8.2", url: `${GHSA}GHSA-2cjx-4p9f-p5vq`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2024-8928", severity: "high, CVSS v4 8.7", url: `${GHSA}GHSA-626f-5vcj-8h2p`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150185", severity: "high, CVSS v4 8.7", url: `${GHSA}GHSA-m3cg-vcm6-v2vc`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-151055", severity: "medium, CVSS v4 6.9", url: `${GHSA}GHSA-m3cq-rxj5-32q9`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-151056", severity: "medium, CVSS v4 6.9", url: `${GHSA}GHSA-2j6r-mvv5-p6pf`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-151083", severity: "medium, CVSS v4 6.9", url: `${GHSA}GHSA-588p-2r25-9crr`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-151112", severity: "medium, CVSS v4 6.9", url: `${GHSA}GHSA-jh9v-8282-q3w8`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150690", severity: "medium, CVSS v4 6.3", url: `${GHSA}GHSA-846w-7xwm-8x7c`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150728", severity: "medium, CVSS v4 6.3", url: `${GHSA}GHSA-8mvj-9vcm-2r68`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
      { id: "CVE-2026-150387", severity: "medium, CVSS v4 5.3", url: `${GHSA}GHSA-q8fm-p8fx-h6r6`, lines: PHP_DECEMBER_LINES, fixedIn: PHP_DECEMBER_FIXED },
    ],
    release: "the PHP 8.6.1 / 8.5.14 / 8.4.29 / 8.3.38 / 8.2.37 security releases of 2026-12-17 (which include the 8.5.13 / 8.4.28 / 8.3.37 / 8.2.36 security releases of 2026-11-19 and the 8.5.12 / 8.4.27 / 8.3.36 / 8.2.35 security releases of 2026-10-21)",
    supportSource: "https://www.php.net/supported-versions.php",
    cveSeverity: "Critical",
    eolSeverity: "High",
    impact: "Unauthenticated remote-code-execution flaws in the PHP interpreter itself (\"PHP2Shell\"): CVE-2026-109618 corrupts request memory through out-of-memory handling, and CVE-2026-109619 reuses stale per-worker global state across requests. Both are rated critical (CVSS v4 9.2) by the PHP CNA, and no lockfile scan can see them. The 2026-11-19 releases fix further flaws in the interpreter and its bundled extensions, some rated critical (CVSS v4 9.2), among them use-after-free flaws in the timezone cache, in magic-method backtraces and in session shutdown, session flaws that can lead to remote code execution, and PHP-FPM request smuggling. The 2026-12-17 releases fix more, among them SQL injection and command injection through string escaping, and memory corruption in the Apache module and the JIT.",
    fixNote: "Rebuild and redeploy any image built from a floating tag (php:8.x) so it picks up the fixed release.",
  },
  node: {
    label: "Node.js",
    ceiling: "27.0.0",
    supported: [
      { line: "22", floor: "22.0.0", ceiling: "23.0.0", fixed: "22.24.0", supportEnds: "2027-04-30" },
      { line: "24", floor: "24.0.0", ceiling: "25.0.0", fixed: "24.24.0", supportEnds: "2028-04-30" },
      { line: "26", floor: "26.0.0", ceiling: "27.0.0", fixed: "26.15.0", supportEnds: "2029-04-30" },
    ],
    eol: [
      { label: "Node.js 21 and older (18.x support ended 2025-04-30, 20.x on 2026-04-30)", floor: "0.0.0", ceiling: "22.0.0" },
      { label: "Node.js 23.x (support ended 2025-06-01)", floor: "23.0.0", ceiling: "24.0.0" },
      { label: "Node.js 25.x (support ended 2026-06-01)", floor: "25.0.0", ceiling: "26.0.0" },
    ],
    advisories: [
      { id: "CVE-2026-111497", severity: "high", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-105482", severity: "high", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-105483", severity: "high", url: NODE_OCTOBER_2026, lines: ["24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-106069", severity: "high", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-105481", severity: "medium", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-106072", severity: "medium", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-106074", severity: "medium", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-106070", severity: "low", url: NODE_OCTOBER_2026, lines: ["26"], fixedIn: NODE_OCTOBER_FIXED },
      { id: "CVE-2026-106073", severity: "low", url: NODE_OCTOBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_OCTOBER_FIXED },
      // The November post lists this October CVE again: it affects 22.x and 24.x too, so those lines are fixed only by the
      // November release, while 26.x was already fixed by the October one. 26.12.1 is read from three primary sources, none
      // of them the blog's prose (GitLab #1955, re-read 2026-11-23): the fixing commit "src: fix the fs permission tree node
      // on wildcard nodes" is in the nodejs.org release pages for v26.12.1 (c273a408c9), v22.23.5 and v24.22.3 and not in
      // v26.13.1's; nodejs/security-wg vuln/core/index.json carries the CVE as vulnerable "26.x", patched "^26.12.1"; and
      // the CVE record lists 26.12.0 as the last affected release. The November blog's "22.x, 24.x, 26.x" is the one
      // source that names 22 and 24 here, so they stay at the November fix.
      { id: "CVE-2026-106071", severity: "low", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: { "22": "22.23.5", "24": "24.22.3", "26": "26.12.1" } },
      { id: "CVE-2026-123863", severity: "high", url: NODE_NOVEMBER_2026, lines: ["24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123864", severity: "high", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123865", severity: "high", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123866", severity: "high", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-126051", severity: "high", url: NODE_NOVEMBER_2026, lines: ["24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123872", severity: "high", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123874", severity: "high", url: NODE_NOVEMBER_2026, lines: ["24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123828", severity: "medium", url: NODE_NOVEMBER_2026, lines: ["24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123867", severity: "medium", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123868", severity: "medium", url: NODE_NOVEMBER_2026, lines: ["24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123871", severity: "medium", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123877", severity: "medium", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123875", severity: "medium", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123829", severity: "low", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-123862", severity: "low", url: NODE_NOVEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_NOVEMBER_FIXED },
      { id: "CVE-2026-143941", severity: "high", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143942", severity: "high", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143943", severity: "high", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143948", severity: "high", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143884", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143936", severity: "medium", url: NODE_DECEMBER_2026, lines: ["24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-144275", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143937", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143938", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143940", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143946", severity: "medium", url: NODE_DECEMBER_2026, lines: ["26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-144276", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-144277", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143947", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-143949", severity: "medium", url: NODE_DECEMBER_2026, lines: ["24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-144283", severity: "medium", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
      { id: "CVE-2026-123873", severity: "low", url: NODE_DECEMBER_2026, lines: ["22", "24", "26"], fixedIn: NODE_DECEMBER_FIXED },
    ],
    release: "the Node.js 22.24.0 / 24.24.0 / 26.15.0 security releases of 2026-12-07 (which include the 22.23.5 / 24.22.3 / 26.13.1 security releases of 2026-11-10/11 and the 22.23.4 / 24.22.1 / 26.12.1 security releases of 2026-10-20/21)",
    supportSource: "https://github.com/nodejs/Release/blob/main/schedule.json",
    cveSeverity: "High",
    eolSeverity: "High",
    impact: "The Node.js October, November and December 2026 security releases fix CVEs in the runtime itself, the highest rated high: among them CVE-2026-111497 (a Brotli decoder out-of-bounds write that permits remote code execution), TLS certificate hostname-verification bypasses, and, in November, unauthenticated remote crashes of HTTP/2 and TLS servers, a TLS 1.2 renegotiation bypass of client-certificate authentication, flaws that copy freed server memory to a peer, and, in December, a use-after-free that lets a remote client crash an HTTP/2 server, a further client-certificate bypass after TLS renegotiation and an IPv6 certificate hostname-verification bypass. The Node.js project states that end-of-life lines are always affected when a security release occurs.",
    fixNote: "Rebuild any user-land startup snapshot or single-executable application after upgrading (CVE-2026-106074 caches entropy into them), and redeploy images built from a floating tag (node:2x).",
  },
};

// Throws unless a runtime's supported lines and EOL spans tile [0.0.0, ceiling) exactly: a gap would let a pin in
// it pass as clean, an overlap would judge one version twice. Run for every table at import time.
export function assertTableTiles(runtime: string, table: Pick<RuntimeTable, "ceiling" | "supported" | "eol" | "advisories">): void {
  const spans = [...table.supported, ...table.eol].sort((a, b) => cmp(parseVersion(a.floor), parseVersion(b.floor)));
  let next = "0.0.0";
  for (const span of spans) {
    if (span.floor !== next) throw new Error(`runtime table ${runtime}: span starting ${span.floor} does not continue from ${next}`);
    next = span.ceiling;
  }
  if (next !== table.ceiling) throw new Error(`runtime table ${runtime}: spans end at ${next}, not the table ceiling ${table.ceiling}`);
  for (const line of table.supported) {
    if (!within(parseVersion(line.fixed), line.floor, line.ceiling)) throw new Error(`runtime table ${runtime}: ${line.line} fix ${line.fixed} is outside its line`);
    for (const a of table.advisories) {
      const start = a.introducedIn?.[line.line];
      const fix = a.fixedIn[line.line];
      if (start === undefined) continue;
      if (!a.lines.includes(line.line) || fix === undefined) throw new Error(`runtime table ${runtime}: ${a.id} starts on ${line.line} but does not name it as affected and fixed`);
      if (!within(parseVersion(start), line.floor, line.ceiling) || cmp(parseVersion(start), parseVersion(fix)) >= 0) throw new Error(`runtime table ${runtime}: ${a.id} start ${start} is outside ${line.line} or not below its fix ${fix}`);
    }
    // A line's `fixed` is the newest fix any advisory on it names; otherwise a pin below `fixed` could match no advisory.
    // A line no advisory affects yet (just launched) carries its first release instead: nothing is below it to judge.
    const named = table.advisories.flatMap((a) => (a.lines.includes(line.line) && a.fixedIn[line.line] ? [a.fixedIn[line.line]!] : []));
    const newest = named.sort((x, y) => cmp(parseVersion(y), parseVersion(x)))[0];
    if (newest === undefined ? line.fixed !== line.floor : newest !== line.fixed) throw new Error(`runtime table ${runtime}: ${line.line} fix ${line.fixed} is not the newest fix its advisories name (${newest ?? "none"})`);
  }
}
for (const [runtime, table] of Object.entries(RUNTIME_TABLE)) assertTableTiles(runtime, table);

// .nvmrc `lts/<codename>` aliases, from the codenames in nodejs/Release schedule.json. `lts/*` and
// other moving aliases resolve to whatever is newest at install time, so they stay unassessed.
export const NODE_LTS_CODENAMES: Readonly<Record<string, string>> = { hydrogen: "18", iron: "20", jod: "22", krypton: "24", lithium: "26" };

// Version files for runtimes the table does not cover. They are reported in the not-assessed row,
// so a Python or Ruby pin reads as "not checked", not as "no runtime to check".
const OTHER_RUNTIME_FILES: Record<string, string> = {
  ".python-version": "Python",
  "runtime.txt": "Python (runtime.txt)",
  ".ruby-version": "Ruby",
  ".java-version": "Java",
};
const OTHER_TOOL_VERSIONS: Record<string, string> = {
  python: "Python", ruby: "Ruby", golang: "Go", go: "Go", java: "Java", elixir: "Elixir", erlang: "Erlang",
  rust: "Rust", deno: "Deno", bun: "Bun", dotnet: ".NET", "dotnet-core": ".NET",
};

export const PIN_FILE = /^(composer\.json|package\.json|\.php-version|\.nvmrc|\.node-version|\.tool-versions|\.python-version|runtime\.txt|\.ruby-version|\.java-version|Dockerfile(\..+)?|.+\.dockerfile)$/i;
export const EXCLUDED_SEGMENT = /^(node_modules|\.git|vendor|dist|build|\.next|coverage|out)$/;
const MAX_PIN_FILE_BYTES = 1024 * 1024;

/** Target-relative paths of every file that can carry a runtime pin; the producer's examined units. */
export function runtimePinCandidates(paths: readonly string[]): string[] {
  return paths.filter((path) => PIN_FILE.test(basename(path)) && !path.split("/").some((part) => EXCLUDED_SEGMENT.test(part)));
}

interface Pin {
  runtime: Runtime;
  file: string;
  key: string;
  spec: string;
}

interface UnassessedPin {
  where: string;
  reason: string;
}

export function parseVersion(value: string): Version {
  const [a = 0, b = 0, c = 0] = value.split(".").map(Number);
  return [a, b, c];
}

export function cmp(a: Version, b: Version): number {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}

const show = (v: Version): string => v.join(".");

interface Interval {
  lo: Version;
  hi?: Version; // exclusive; undefined = unbounded
}

interface VersionRange {
  lo: Version;
  hi: Version;
  parts: 1 | 2 | 3;
}

// A version token as a range: "8" = [8.0.0, 9.0.0), "8.3" / "8.3.*" / "8.x" = [8.3.0, 8.4.0) /
// [8.0.0, 9.0.0), "8.3.10" = exactly 8.3.10.
function partial(token: string): VersionRange | undefined {
  const m = /^v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?$/.exec(token);
  if (!m) return undefined;
  const major = Number(m[1]);
  const wild = (part: string | undefined): boolean => part === undefined || /^[xX*]$/.test(part);
  if (wild(m[2])) return { lo: [major, 0, 0], hi: [major + 1, 0, 0], parts: 1 };
  const minor = Number(m[2]);
  if (wild(m[3])) return { lo: [major, minor, 0], hi: [major, minor + 1, 0], parts: 2 };
  const patch = Number(m[3]);
  return { lo: [major, minor, patch], hi: [major, minor, patch + 1], parts: 3 };
}

function comparator(token: string, dialect: "npm" | "composer"): Interval | undefined | "any" {
  if (/^[*xX]$/.test(token)) return "any";
  const m = /^(>=|<=|>|<|=|\^|~)?(.+)$/.exec(token);
  if (!m) return undefined;
  const p = partial(m[2]!);
  if (!p) return undefined;
  switch (m[1]) {
    case undefined:
    case "=":
      return { lo: p.lo, hi: p.hi };
    case ">=":
      return { lo: p.lo };
    case ">":
      return { lo: p.hi };
    case "<":
      return { lo: [0, 0, 0], hi: p.lo };
    case "<=":
      return { lo: [0, 0, 0], hi: p.hi };
    case "^":
      return { lo: p.lo, hi: p.lo[0] > 0 ? [p.lo[0] + 1, 0, 0] : p.hi };
    default: {
      // Tilde: npm `~8.2` = [8.2.0, 8.3.0); Composer `~8.2` = [8.2.0, 9.0.0). Both read `~8.2.3`
      // as [8.2.3, 8.3.0) and `~8` as [8.0.0, 9.0.0).
      if (p.parts === 3 || (p.parts === 2 && dialect === "npm")) return { lo: p.lo, hi: [p.lo[0], p.lo[1] + 1, 0] };
      return { lo: p.lo, hi: [p.lo[0] + 1, 0, 0] };
    }
  }
}

function intersect(a: Interval, b: Interval): Interval {
  const lo = cmp(a.lo, b.lo) >= 0 ? a.lo : b.lo;
  const hi = a.hi && b.hi ? (cmp(a.hi, b.hi) <= 0 ? a.hi : b.hi) : (a.hi ?? b.hi);
  return hi ? { lo, hi } : { lo };
}

// npm semver (engines.node) or Composer (require.php) constraint → the intervals it admits.
// Undefined when any part is outside the supported grammar: the pin is then disclosed, not guessed.
function parseConstraint(spec: string, dialect: "npm" | "composer"): Interval[] | undefined {
  const cleaned = spec.trim().replace(/@[a-z]+$/i, "").replace(/(>=|<=|>|<|=|\^|~)\s+/g, "$1");
  if (!cleaned) return undefined;
  const intervals: Interval[] = [];
  for (const alternative of cleaned.split(/\s*\|\|?\s*/)) {
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(alternative);
    let interval: Interval = { lo: [0, 0, 0] };
    if (hyphen) {
      const from = partial(hyphen[1]!);
      const to = partial(hyphen[2]!);
      if (!from || !to) return undefined;
      interval = { lo: from.lo, hi: to.hi };
    } else {
      const tokens = alternative.split(dialect === "composer" ? /\s*,\s*|\s+/ : /\s+/).filter(Boolean);
      if (tokens.length === 0) return undefined;
      for (const token of tokens) {
        const bound = comparator(token, dialect);
        if (bound === undefined) return undefined;
        if (bound !== "any") interval = intersect(interval, bound);
      }
    }
    if (!interval.hi || cmp(interval.lo, interval.hi) < 0) intervals.push(interval);
  }
  return intervals.length ? intervals : undefined;
}

function exactVersion(intervals: readonly Interval[]): Version | undefined {
  const only = intervals.length === 1 ? intervals[0]! : undefined;
  if (!only?.hi) return undefined;
  const [a, b, c] = only.lo;
  return cmp(only.hi, [a, b, c + 1]) === 0 ? only.lo : undefined;
}

interface Classified {
  // `upper` is the exclusive bound of what the pin admits on the line: the pin itself plus one patch, or a range's end.
  vulnerable: Map<string, { line: SupportedLine; version: Version; upper: Version | undefined }>;
  eol: Map<string, Version>;
  unknownOnly: boolean;
}

function within(v: Version, floor: string, ceiling: string): boolean {
  return cmp(v, parseVersion(floor)) >= 0 && cmp(v, parseVersion(ceiling)) < 0;
}

function classify(table: RuntimeTable, intervals: readonly Interval[]): Classified {
  const lineStarts = [...table.supported.map((s) => s.floor), ...table.eol.map((e) => e.floor)].map(parseVersion);
  const candidates: { v: Version; hi: Version | undefined }[] = [];
  for (const interval of intervals) {
    candidates.push({ v: interval.lo, hi: interval.hi });
    if (interval.hi) for (const start of lineStarts) if (cmp(start, interval.lo) > 0 && cmp(start, interval.hi) < 0) candidates.push({ v: start, hi: interval.hi });
  }
  const result: Classified = { vulnerable: new Map(), eol: new Map(), unknownOnly: true };
  for (const { v, hi } of candidates) {
    if (cmp(v, parseVersion(table.ceiling)) >= 0) continue;
    result.unknownOnly = false;
    const line = table.supported.find((s) => within(v, s.floor, s.ceiling));
    if (line && line.supportEnds < RUNTIME_TABLE_AS_OF) {
      const label = `${table.label} ${line.line} (security support ended ${line.supportEnds})`;
      if (!result.eol.has(label)) result.eol.set(label, v);
    } else if (line) {
      if (cmp(v, parseVersion(line.fixed)) < 0) {
        const seen = result.vulnerable.get(line.line);
        // Two alternatives on one line keep the lowest-listed version and the widest bound either admits (no bound wins).
        if (!seen) result.vulnerable.set(line.line, { line, version: v, upper: hi });
        else if (seen.upper && (!hi || cmp(hi, seen.upper) > 0)) seen.upper = hi;
      }
    } else {
      const span = table.eol.find((e) => within(v, e.floor, e.ceiling));
      if (span && !result.eol.has(span.label)) result.eol.set(span.label, v);
    }
  }
  return result;
}

function readSmall(scanDir: string, path: string): string | undefined {
  const full = join(scanDir, path);
  const stat = statSafe(full);
  if (!stat?.isFile() || stat.size > MAX_PIN_FILE_BYTES) return undefined;
  return readFileSync(full, "utf8");
}

function firstLine(text: string): string {
  return text.split(/\r?\n/).map((line) => stripTrailingComment(line, "#").trim()).find(Boolean) ?? "";
}

function jsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function field(object: Record<string, unknown> | undefined, ...keys: string[]): unknown {
  let current: unknown = object;
  for (const key of keys) current = current && typeof current === "object" ? (current as Record<string, unknown>)[key] : undefined;
  return current;
}

interface Discovery {
  pins: Pin[];
  unassessed: UnassessedPin[];
  others: string[];
}

// GitLab #1505: Docker lets an `ARG` declared BEFORE the first FROM be used inside a FROM line, so
// `ARG NODE_VERSION=20` + `FROM node:${NODE_VERSION}` pins Node 20 unless the build overrides it. The
// default is what the repository declares, which is all this check compares. An ARG with no default,
// or one declared after a FROM (not visible to later FROM lines), stays unresolved.
function globalArgDefaults(lines: readonly string[]): Map<string, string> {
  const defaults = new Map<string, string>();
  for (const raw of lines) {
    if (/^\s*FROM\s/i.test(raw)) break;
    const declared = lineRest(raw, /^\s*ARG(?=\s)/i, true)?.value;
    if (!declared) continue;
    for (const match of declared.matchAll(/([A-Za-z_]\w*)(?:=(?:"([^"]*)"|'([^']*)'|(\S*)))?/g)) {
      const value = match[2] ?? match[3] ?? match[4];
      if (value === undefined) defaults.delete(match[1]!);
      else defaults.set(match[1]!, value);
    }
  }
  return defaults;
}

function expandArgs(text: string, defaults: ReadonlyMap<string, string>): string {
  return text.replace(/\$(?:\{([A-Za-z_]\w*)(?::?-([^}]*))?\}|([A-Za-z_]\w*))/g, (whole, braced: string | undefined, fallback: string | undefined, bare: string | undefined) => {
    const value = defaults.get(braced ?? bare ?? "");
    return value ? value : fallback ?? (value === undefined ? whole : "");
  });
}

function discoverPins(scanDir: string, files: readonly string[]): Discovery {
  const found: Discovery = { pins: [], unassessed: [], others: [] };
  const pin = (runtime: Runtime, file: string, key: string, spec: string): void => {
    found.pins.push({ runtime, file, key, spec: spec.trim() });
  };
  for (const file of files) {
    const text = readSmall(scanDir, file);
    if (text === undefined) continue;
    const name = basename(file);
    if (name === "composer.json") {
      const json = jsonObject(text);
      for (const [key, value] of [["require.php", field(json, "require", "php")], ["config.platform.php", field(json, "config", "platform", "php")]] as const) {
        if (typeof value === "string") pin("php", file, key, value);
      }
    } else if (name === "package.json") {
      const engines = field(jsonObject(text), "engines", "node");
      if (typeof engines === "string") pin("node", file, "engines.node", engines);
    } else if (name === ".php-version") {
      pin("php", file, "", firstLine(text));
    } else if (name === ".nvmrc" || name === ".node-version") {
      const value = firstLine(text);
      const alias = /^lts\/([a-z]+)$/i.exec(value)?.[1]?.toLowerCase();
      if (alias && NODE_LTS_CODENAMES[alias]) pin("node", file, value, NODE_LTS_CODENAMES[alias]);
      else pin("node", file, "", value);
    } else if (name === ".tool-versions") {
      text.split(/\r?\n/).forEach((raw, index) => {
        const [tool, version] = stripTrailingComment(raw, "#").trim().split(/\s+/);
        if (!tool || !version) return;
        if (tool === "php") pin("php", file, `line ${index + 1}: php`, version);
        else if (tool === "nodejs" || tool === "node") pin("node", file, `line ${index + 1}: ${tool}`, version);
        else if (OTHER_TOOL_VERSIONS[tool]) found.others.push(`${file} line ${index + 1} (${OTHER_TOOL_VERSIONS[tool]} ${version})`);
      });
    } else if (OTHER_RUNTIME_FILES[name]) {
      found.others.push(`${file} (${OTHER_RUNTIME_FILES[name]} ${firstLine(text)})`);
    } else {
      // Dockerfile: every FROM line whose image is the official `php` or `node` image, after
      // resolving the build-argument defaults declared before the first FROM.
      const dockerLines = text.split(/\r?\n/);
      const args = globalArgDefaults(dockerLines);
      dockerLines.forEach((raw, index) => {
        const from = /^\s*FROM\s+(?:--\S+\s+)*(\S+)/i.exec(raw)?.[1];
        if (!from) return;
        const resolved = expandArgs(from, args);
        const ref = resolved.replace(/@sha256:[0-9a-f]+$/i, "");
        const image = /^(?:.*\/)?([^/:]+)(?::([^/]+))?$/.exec(ref);
        const runtime = image?.[1] === "php" ? "php" : image?.[1] === "node" ? "node" : undefined;
        if (!runtime) return;
        const tag = image?.[2] ?? "latest";
        const key = `line ${index + 1}: FROM ${from}${resolved === from ? "" : ` (build-argument default: ${resolved})`}`;
        const version = /^(\d+(?:\.\d+){0,2})(?=$|[-_])/.exec(tag)?.[1];
        if (version) pin(runtime, file, key, version);
        else found.unassessed.push({ where: `${file} (${key})`, reason: `the image tag \`${tag}\` names no version (a moving alias or an unresolved build argument)` });
      });
    }
  }
  return found;
}

// A version file IS the pin, so it carries no key; a manifest field or Dockerfile line names one.
function locationOf(p: Pin): string {
  return p.key ? `${p.file} (${p.key})` : p.file;
}

function pinName(p: Pin): string {
  return p.key ? `${p.file} ${p.key}` : p.file;
}

const PROVENANCE = `Harvey's runtime advisory table is dated ${RUNTIME_TABLE_AS_OF}; this compares the version the repository DECLARES, and says nothing about the interpreter actually running in production, which Harvey does not inspect.`;

// GitLab#3309: two pins can earn the same verdict (two FROM lines, or a Dockerfile beside .nvmrc), so the id names the pin:
// its file, plus the line or manifest field where the file can hold more than one.
function findingId(kind: "CVE" | "EOL", p: Pin): string {
  const line = /^line (\d+):/.exec(p.key)?.[1];
  const anchor = line ?? (/(?:^|\/)(?:package|composer)\.json$/.test(p.file) ? p.key : undefined);
  return `RUNTIME-${p.runtime.toUpperCase()}-${kind}#${p.file}${anchor ? `:${anchor}` : ""}`;
}

function subject(p: Pin, label: string, exact: Version | undefined): string {
  return exact ? `${locationOf(p)} pins ${label} ${show(exact)}` : `${locationOf(p)} declares \`${p.spec}\`, which allows`;
}

// The advisories that still apply to at least one of the evaluated pins: on an affected line, below that line's fix, and
// with the pin admitting at least one release from the line's affected start (GitLab #2033). A range admits up to its upper
// bound, so `^8.2` is still told of a CVE that starts at 8.2.28; an exact pin below the start is not.
function applicableAdvisories(table: RuntimeTable, rows: readonly { line: SupportedLine; version: Version; upper: Version | undefined }[]): RuntimeAdvisory[] {
  return table.advisories.filter((a) => rows.some(({ line, version, upper }) => {
    const fixedIn = a.fixedIn[line.line];
    if (!a.lines.includes(line.line) || fixedIn === undefined || cmp(version, parseVersion(fixedIn)) >= 0) return false;
    const start = a.introducedIn?.[line.line];
    return start === undefined || upper === undefined || cmp(parseVersion(start), upper) < 0;
  }));
}

function cveFinding(runtime: Runtime, p: Pin, exact: Version | undefined, hits: Classified["vulnerable"]): Finding {
  const table = RUNTIME_TABLE[runtime];
  const rows = [...hits.values()];
  const allowed = rows.map(({ line, version }) => `${exact ? "" : `${table.label} ${show(version)} `}(${table.label} ${line.line} line, fixed in ${line.fixed})`).join("; ");
  const applicable = applicableAdvisories(table, rows);
  const ids = applicable.map((a) => `${a.id} (${a.severity})`).join(", ");
  const urls = [...new Set(applicable.map((a) => a.url))];
  return mechanicalFinding({
    id: findingId("CVE", p),
    title: exact
      ? `${table.label} ${show(exact)} pinned in ${p.file} is below the ${rows[0]!.line.fixed} security fix`
      : `${pinName(p)} \`${p.spec}\` allows a ${table.label} version with unpatched runtime CVEs`,
    severity: table.cveSeverity,
    category: "Dependency CVE",
    taxonomy: "Known-vulnerable runtime interpreter",
    location: locationOf(p),
    evidence: `${subject(p, table.label, exact)} ${allowed} — below the version that fixes ${ids}, fixed in ${table.release} (${urls.join(", ")}).${exact ? "" : " A constraint, partial version or floating image tag admits a range; this shows the declared pin does not exclude a vulnerable version, not which version is deployed."} ${PROVENANCE}`,
    impact: table.impact,
    fix: `Run ${table.label} at or above ${rows.map(({ line }) => line.fixed).join(" / ")} and raise the pin in ${p.file} so it cannot select an older release. ${table.fixNote}`,
    precisionTier: exact ? "high" : "review",
    references: urls,
  });
}

function eolFinding(runtime: Runtime, p: Pin, exact: Version | undefined, hits: Classified["eol"]): Finding {
  const table = RUNTIME_TABLE[runtime];
  const spans = [...hits.entries()];
  const allowed = spans.map(([label, version]) => exact ? `(${label})` : `${table.label} ${show(version)} (${label})`).join("; ");
  const own = table.advisories.filter((a) => !a.libraryRecord);
  const urls = [...new Set([table.supportSource, ...own.map((a) => a.url)])];
  return mechanicalFinding({
    id: findingId("EOL", p),
    title: exact
      ? `${table.label} ${show(exact)} pinned in ${p.file} is end-of-life`
      : `${pinName(p)} \`${p.spec}\` allows an end-of-life ${table.label} version`,
    severity: table.eolSeverity,
    category: "Dependency CVE",
    taxonomy: "EOL runtime interpreter",
    location: locationOf(p),
    evidence: `${subject(p, table.label, exact)} ${allowed}, a line that no longer receives security fixes (${table.supportSource}). It received no fix in ${table.release}; ${runtime === "php" ? `PHP's own CVE records for ${own.map((a) => a.id).join(", ")} name fixes only on 8.2 and newer, and most state the affected range with no lower bound (${own.map((a) => a.url).join(", ")})` : `the Node.js project states that end-of-life lines are always affected when a security release occurs (${NODE_OCTOBER_2026}, ${NODE_NOVEMBER_2026}, ${NODE_DECEMBER_2026})`}.${exact ? "" : " A constraint, partial version or floating image tag admits a range; this shows the declared pin does not exclude an end-of-life version, not which version is deployed."} ${PROVENANCE}`,
    impact: `${table.impact} An end-of-life line receives none of these fixes, nor any future one.`,
    fix: `Move to a supported ${table.label} line at or above ${table.supported.filter((s) => s.supportEnds >= RUNTIME_TABLE_AS_OF).map((s) => s.fixed).join(" / ")} and raise the pin in ${p.file}. ${table.fixNote}`,
    precisionTier: exact ? "high" : "review",
    references: urls,
  });
}

const PIN_SOURCES = "composer.json require.php / config.platform.php, .php-version, .tool-versions (php, nodejs), Dockerfile `FROM php:` / `FROM node:`, package.json engines.node, .nvmrc, .node-version";

function notAssessedFinding(noPin: boolean, unassessed: readonly UnassessedPin[], others: readonly string[]): Finding {
  const sentences: string[] = [];
  if (noPin) sentences.push(`No PHP or Node.js runtime pin was found in the repository (looked for ${PIN_SOURCES}), so the interpreter version this application deploys on was not checked against known runtime CVEs.`);
  if (unassessed.length) sentences.push(`${unassessed.length} runtime pin${unassessed.length === 1 ? " was" : "s were"} found but could not be evaluated: ${unassessed.map((u) => `${u.where} — ${u.reason}`).join("; ")}.`);
  if (others.length) sentences.push(`Version pins for runtimes the table does not cover were found and not checked: ${others.join("; ")}.`);
  sentences.push(`Harvey's runtime advisory table (dated ${RUNTIME_TABLE_AS_OF}) covers PHP and Node.js only.`);
  return {
    id: "RUNTIME-VERSION-00",
    title: noPin ? "Runtime interpreter version not pinned in the repo — not checked against runtime CVEs" : "Runtime interpreter version not assessed for some pins",
    severity: "Info",
    // Certainty about the coverage fact, as DEP-OSV-00 states it; the category keeps it ungraded.
    precisionTier: "high",
    confidence: "N/A",
    category: "Dependency CVE",
    taxonomy: "Coverage — runtime interpreter version not assessed",
    location: "(repo-wide)",
    status: "Open",
    evidence: sentences.join(" "),
    impact: "A vulnerable or end-of-life interpreter is a risk class the lockfile scan cannot see: PHP2Shell (CVE-2026-109618/109619) and the Node.js October 2026 release are flaws in the interpreter, not in any package. Recorded so the absence of a runtime finding reads as 'not checked', not 'checked and clean'.",
    fix: "Pin the production interpreter version in the repository (an exact Dockerfile tag, .nvmrc / engines.node, composer.json config.platform.php) so it can be audited, and confirm the deployed version against the vendor's current security releases.",
    value: 1,
    ease: 4,
    safety: 5,
    mechanical: true,
  };
}

export function checkRuntimeVersions(scanDir: string, paths: readonly string[]): Finding[] {
  const { pins, unassessed, others } = discoverPins(scanDir, runtimePinCandidates(paths));
  const findings: Finding[] = [];
  const unassessable = [...unassessed];
  for (const p of pins) {
    const table = RUNTIME_TABLE[p.runtime];
    const dialect = p.runtime === "php" && p.file.endsWith("composer.json") ? "composer" : "npm";
    const intervals = parseConstraint(p.spec, dialect);
    if (!intervals) {
      unassessable.push({ where: locationOf(p), reason: `\`${p.spec}\` is not a version or constraint Harvey can evaluate` });
      continue;
    }
    const result = classify(table, intervals);
    if (result.unknownOnly) {
      unassessable.push({ where: locationOf(p), reason: `\`${p.spec}\` is newer than every ${table.label} line in the table (first unknown: ${table.ceiling})` });
      continue;
    }
    const exact = exactVersion(intervals);
    if (result.vulnerable.size) findings.push(cveFinding(p.runtime, p, exact, result.vulnerable));
    if (result.eol.size) findings.push(eolFinding(p.runtime, p, exact, result.eol));
  }
  const assessedPins = pins.length - (unassessable.length - unassessed.length);
  if (assessedPins === 0 || unassessable.length || others.length) findings.push(notAssessedFinding(pins.length + unassessed.length === 0, unassessable, others));
  return findings;
}

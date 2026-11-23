// GitLab #1503 part 3 — the runtime advisory table (src/scan/runtime-version.ts, #1498) checked
// against the vendors' own machine-readable release feeds. OSV does not track the PHP or Node.js
// interpreters, so the curated table is the only place those facts live, and it rots silently:
// the October 2026 Node.js and PHP releases were noticed by the operator, not by Harvey.
//
// What is compared, per runtime, and the feed each fact comes from (each URL fetched and its shape
// read on 2026-10-22):
//   - the newest SECURITY release on every supported line, against the table's `fixed` version:
//     Node.js https://nodejs.org/dist/index.json (`security: true` per release); PHP
//     https://www.php.net/releases/index.php?json&version=<major>&max=200 (`tags` includes
//     "security").
//   - every line's end of security support, against the table's `supportEnds` and its EOL spans:
//     Node.js https://raw.githubusercontent.com/nodejs/Release/main/schedule.json (`start`/`end`
//     per line); PHP https://www.php.net/releases/branches.php (`initial_release`,
//     `security_support_end` per branch — the data behind php.net/supported-versions.php).
//   - a released line the table does not cover (at or above its ceiling), and Node.js LTS codenames
//     the `.nvmrc lts/<codename>` reader would not resolve.
// endoflife.date is not used: both vendors publish the support dates themselves.
//
// Compared separately (GitLab #2036): each id in PENDING_ADVISORIES, a CVE a release names whose record was not published when
// the table was read, is asked of cveawg.mitre.org, and a published record is drift, because its row is now missing.
//
// NOT compared, stated so this check's silence is not read as coverage: the CVE ids and the lines
// each one affects, for every CVE that is not pending. No current machine-readable primary feed carries them — MEASURED 2026-10-22,
// nodejs/security-wg vuln/core/index.json lists 194 entries ending at CVE-2026-58045 (the July
// release) and none of the ten October 2026 CVEs, and php.net's release JSON names no CVE ids.
// A newer security release still fails the check, so the table's CVE list is re-read whenever its
// fixed versions are.

import { NODE_LTS_CODENAMES, PENDING_ADVISORIES, RUNTIME_TABLE, RUNTIME_TABLE_AS_OF, cmp, parseVersion, type PendingAdvisory, type Runtime, type RuntimeTable } from "./runtime-version.js";

/**
 * The staleness window, moved here from src/scan/runtime-version.test.ts when the gate left
 * `pnpm verify` (#1503, operator ruling (c)). 60 days, MEASURED 2026-10-22: PHP shipped security
 * releases on 2026-09-24 and 2026-10-21 (php.net/releases JSON), and Node.js's 2026 security
 * releases were 41-85 days apart (Jan 12, Mar 24, Jun 17, Jul 28, Oct 20/21; nodejs.org/dist
 * index.json `security: true`). A table older than 60 days has very likely missed a PHP release
 * and is at or past the next Node.js window.
 */
export const MAX_TABLE_AGE_DAYS = 60;

/**
 * How long a CVE may stay pending before a person looks at it (GitLab #2036). 90 days: ASSUMED from the 41-85 days
 * between Node.js security releases measured for the window above, so an id still unpublished after a full cycle is
 * unusual; the figure is a prompt to look, not a finding about the id.
 */
export const MAX_PENDING_DAYS = 90;

/** The part of a runtime table the feeds can contradict. */
export type FeedTable = Pick<RuntimeTable, "label" | "ceiling" | "supported" | "eol">;

export interface Drift {
  readonly runtime: string;
  readonly line: string;
  readonly problem: string;
  readonly table: string;
  readonly feed: string;
  readonly source: string;
}

/** A feed answered, but not in the shape this check reads: as unverifiable as no answer. */
class FeedShapeError extends Error {}

const NODE_RELEASES = "https://nodejs.org/dist/index.json";
const NODE_SCHEDULE = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json";
const PHP_BRANCHES = "https://www.php.net/releases/branches.php";
const phpReleases = (major: number): string => `https://www.php.net/releases/index.php?json&version=${major}&max=200`;

type Version = ReturnType<typeof parseVersion>;
const show = (v: Version): string => v.join(".");
const DAY_MS = 86_400_000;

/** Why the table is too old (or future-dated) to trust on `today` (YYYY-MM-DD), or undefined. */
export function tableAgeProblem(today: string, asOf = RUNTIME_TABLE_AS_OF, maxDays = MAX_TABLE_AGE_DAYS): string | undefined {
  const age = Math.floor((Date.parse(`${today}T00:00:00Z`) - Date.parse(`${asOf}T00:00:00Z`)) / DAY_MS);
  if (Number.isNaN(age)) return `cannot compute the table's age: as-of ${asOf}, today ${today}`;
  if (age > maxDays) return `src/scan/runtime-version.ts RUNTIME_TABLE_AS_OF=${asOf} is ${age} days old (window ${maxDays}); re-verify the PHP and Node.js rows against their primary sources and re-date the table`;
  if (age < -1) return `RUNTIME_TABLE_AS_OF=${asOf} is in the future (today ${today})`;
  return undefined;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isoDate(value: unknown, where: string): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}/.test(value)) throw new FeedShapeError(`${where} is not an ISO date`);
  return value.slice(0, 10);
}

function exactVersion(value: unknown, where: string): Version {
  const m = typeof value === "string" ? /^v?(\d+\.\d+\.\d+)$/.exec(value) : null;
  if (!m) throw new FeedShapeError(`${where} is not an exact version`);
  return parseVersion(m[1]!);
}

function within(v: Version, floor: string, ceiling: string): boolean {
  return cmp(v, parseVersion(floor)) >= 0 && cmp(v, parseVersion(ceiling)) < 0;
}

interface Release {
  readonly version: Version;
  readonly date: string;
  readonly security: boolean;
}

/** A release line as a feed states it: its first version, whether it has shipped, and when security support ends. */
interface FeedLine {
  readonly name: string;
  readonly floor: Version;
  readonly released: boolean;
  readonly end: string;
  readonly codename?: string;
}

interface Comparison {
  readonly runtime: Runtime;
  readonly table: FeedTable;
  readonly releases: readonly Release[];
  readonly lines: readonly FeedLine[];
  readonly releaseSource: string;
  readonly lineSource: string;
  readonly today: string;
  readonly asOf: string;
}

function compare(c: Comparison): Drift[] {
  const drift: Drift[] = [];
  const add = (line: string, problem: string, table: string, feed: string, source: string): void => {
    drift.push({ runtime: c.table.label, line, problem, table, feed, source });
  };
  for (const line of c.table.supported) {
    const newest = c.releases
      .filter((r) => r.security && within(r.version, line.floor, line.ceiling))
      .reduce<Release | undefined>((best, r) => (!best || cmp(r.version, best.version) > 0 ? r : best), undefined);
    if (!newest) {
      // A line with no security release has no true `fixed` beyond its own first release (GitLab #2032, #2041): the
      // table then carries the line's `floor`, and assertTableTiles() allows that only while no advisory names the line.
      // That is accepted however many later releases the line has shipped, because none of them fixed a flaw. Tested
      // against the line's floor, not "patch is 0": every Node.js minor is X.Y.0, so a `fixed` of 28.1.0 is a later
      // release the table has no security row for, and still drifts. A line the feed lists no release for also drifts.
      const released = c.releases.some((r) => within(r.version, line.floor, line.ceiling));
      const firstReleaseOnly = released && cmp(parseVersion(line.fixed), parseVersion(line.floor)) === 0;
      if (!firstReleaseOnly) add(line.line, "the feed lists no security release on this line", `fixed ${line.fixed}`, "none", c.releaseSource);
    } else if (cmp(newest.version, parseVersion(line.fixed)) !== 0) {
      add(line.line, cmp(newest.version, parseVersion(line.fixed)) > 0 ? "a newer security release than the table records" : "the table records a fix the feed does not list as a security release", `fixed ${line.fixed}`, `newest security release ${show(newest.version)} (${newest.date})`, c.releaseSource);
    }
    const fed = c.lines.find((f) => cmp(f.floor, parseVersion(line.floor)) === 0);
    if (!fed) add(line.line, "the support schedule has no entry for this line", `support ends ${line.supportEnds}`, "absent", c.lineSource);
    else if (fed.end !== line.supportEnds) add(line.line, "a changed end of security support", `support ends ${line.supportEnds}`, `support ends ${fed.end}`, c.lineSource);
  }
  for (const fed of c.lines.filter((f) => f.released)) {
    const feedEol = fed.end < c.today;
    const supported = c.table.supported.find((s) => within(fed.floor, s.floor, s.ceiling));
    const eol = c.table.eol.find((e) => within(fed.floor, e.floor, e.ceiling));
    if (!supported && !eol) {
      add(fed.name, "a released line the table does not cover", `ceiling ${c.table.ceiling}`, `${fed.name} released, support ends ${fed.end}`, c.lineSource);
    } else if (eol && !feedEol) {
      add(fed.name, "a supported line the table treats as end-of-life", eol.label, `support ends ${fed.end}`, c.lineSource);
    } else if (supported && feedEol && supported.supportEnds >= c.asOf) {
      // classify() in runtime-version.ts judges support against the table's as-of date, so a line
      // whose support ended after that date is still reported as supported until it is re-dated.
      add(fed.name, "support ended after the table's as-of date, so the scanner still treats this line as supported", `as of ${c.asOf}, support ends ${supported.supportEnds}`, `support ended ${fed.end}`, c.lineSource);
    }
  }
  if (c.runtime === "node") {
    for (const fed of c.lines.filter((f) => f.released && f.codename && f.end >= c.today)) {
      const mapped = NODE_LTS_CODENAMES[fed.codename!.toLowerCase()];
      if (mapped !== String(fed.floor[0])) add(fed.name, "an LTS codename `.nvmrc lts/<codename>` would not resolve", mapped === undefined ? "no entry" : `lts/${fed.codename!.toLowerCase()} -> ${mapped}`, `${fed.name} codename ${fed.codename}`, c.lineSource);
    }
    for (const [codename, major] of Object.entries(NODE_LTS_CODENAMES)) {
      const fed = c.lines.find((f) => f.name === `v${major}`);
      if (fed?.codename?.toLowerCase() !== codename) add(`v${major}`, "an LTS codename the schedule no longer gives this line", `lts/${codename} -> ${major}`, fed ? `codename ${fed.codename ?? "(none)"}` : "line absent", c.lineSource);
    }
  }
  return drift;
}

function nodeReleases(feed: unknown): Release[] {
  if (!Array.isArray(feed) || feed.length === 0) throw new FeedShapeError(`${NODE_RELEASES} is not a nonempty array`);
  // The index also lists pre-releases (v27.0.0-alpha.0.0.0 led it from 2026-10-29, GitLab #1724); they
  // are not releases a security row can name, so they are skipped. An index of only pre-releases is
  // still a shape error.
  const releases = feed.flatMap((entry: unknown, index): Release[] => {
    if (record(entry) && typeof entry.version === "string" && entry.version.includes("-")) return [];
    if (!record(entry) || typeof entry.security !== "boolean") throw new FeedShapeError(`${NODE_RELEASES}[${index}] has no boolean security flag`);
    return [{ version: exactVersion(entry.version, `${NODE_RELEASES}[${index}].version`), date: isoDate(entry.date, `${NODE_RELEASES}[${index}].date`), security: entry.security }];
  });
  if (releases.length === 0) throw new FeedShapeError(`${NODE_RELEASES} lists no release, only pre-releases`);
  return releases;
}

function nodeLines(feed: unknown, today: string): FeedLine[] {
  if (!record(feed) || Object.keys(feed).length === 0) throw new FeedShapeError(`${NODE_SCHEDULE} is not a nonempty object`);
  return Object.entries(feed).map(([name, entry]) => {
    const m = /^v(\d+)(?:\.(\d+))?$/.exec(name);
    if (!m || !record(entry)) throw new FeedShapeError(`${NODE_SCHEDULE} entry ${name} is not a release line`);
    const floor: Version = m[2] === undefined ? [Number(m[1]), 0, 0] : [Number(m[1]), Number(m[2]), 0];
    const start = entry.start === undefined ? undefined : isoDate(entry.start, `${NODE_SCHEDULE} ${name}.start`);
    const codename = typeof entry.codename === "string" && entry.codename ? entry.codename : undefined;
    return { name, floor, released: start !== undefined && start <= today, end: isoDate(entry.end, `${NODE_SCHEDULE} ${name}.end`), ...(codename ? { codename } : {}) };
  });
}

function phpReleaseList(feeds: readonly unknown[], urls: readonly string[]): Release[] {
  return feeds.flatMap((feed, index) => {
    if (!record(feed) || Object.keys(feed).length === 0) throw new FeedShapeError(`${urls[index]} is not a nonempty object`);
    return Object.entries(feed).map(([version, entry]) => {
      if (!record(entry) || !Array.isArray(entry.tags)) throw new FeedShapeError(`${urls[index]} ${version} has no tags array`);
      const date = typeof entry.date === "string" && !Number.isNaN(Date.parse(`${entry.date} UTC`)) ? new Date(Date.parse(`${entry.date} UTC`)).toISOString().slice(0, 10) : undefined;
      if (!date) throw new FeedShapeError(`${urls[index]} ${version}.date is not a date`);
      return { version: exactVersion(version, `${urls[index]} key ${version}`), date, security: entry.tags.includes("security") };
    });
  });
}

function phpLines(feed: unknown, today: string): FeedLine[] {
  if (!Array.isArray(feed) || feed.length === 0) throw new FeedShapeError(`${PHP_BRANCHES} is not a nonempty array`);
  return feed.map((entry: unknown, index) => {
    const branch = record(entry) && typeof entry.branch === "string" ? /^(\d+)\.(\d+)$/.exec(entry.branch) : null;
    if (!record(entry) || !branch) throw new FeedShapeError(`${PHP_BRANCHES}[${index}] has no major.minor branch`);
    const initial = entry.initial_release == null ? undefined : isoDate(entry.initial_release, `${PHP_BRANCHES} ${branch[0]}.initial_release`);
    return { name: branch[0], floor: [Number(branch[1]), Number(branch[2]), 0] as const, released: initial !== undefined && initial <= today, end: isoDate(entry.security_support_end, `${PHP_BRANCHES} ${branch[0]}.security_support_end`) };
  });
}

/** Fetches one feed URL as parsed JSON; throws when it is unreachable, non-2xx, or not JSON. */
export type FetchJson = (url: string) => Promise<unknown>;

export interface FeedReport {
  readonly drift: readonly Drift[];
  /** Feeds that could not be read, with the reason. A runtime with one is not compared at all. */
  readonly unverifiable: readonly string[];
  /** Every feed URL that answered in a readable shape. */
  readonly checked: readonly string[];
}

interface FeedCheckOptions {
  readonly today: string;
  readonly table?: Readonly<Record<Runtime, FeedTable>>;
  readonly asOf?: string;
}

/** Compares the runtime table with every feed; a runtime with any unreadable feed is reported unverifiable, never clean. */
export async function checkRuntimeFeeds(fetchJson: FetchJson, options: FeedCheckOptions): Promise<FeedReport> {
  const table = options.table ?? RUNTIME_TABLE;
  const asOf = options.asOf ?? RUNTIME_TABLE_AS_OF;
  const phpUrls = [...new Set(table.php.supported.map((line) => parseVersion(line.floor)[0]))].map(phpReleases);
  const urls = [NODE_RELEASES, NODE_SCHEDULE, PHP_BRANCHES, ...phpUrls];
  const answers = new Map<string, unknown>();
  const unverifiable: string[] = [];
  await Promise.all(urls.map(async (url) => {
    try {
      answers.set(url, await fetchJson(url));
    } catch (error) {
      unverifiable.push(`${url}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }));
  const drift: Drift[] = [];
  const checked: string[] = [];
  const run = (runtime: Runtime, need: readonly string[], build: () => Omit<Comparison, "runtime" | "table" | "today" | "asOf">): void => {
    if (!need.every((url) => answers.has(url))) return;
    try {
      drift.push(...compare({ runtime, table: table[runtime], today: options.today, asOf, ...build() }));
      checked.push(...need);
    } catch (error) {
      if (!(error instanceof FeedShapeError)) throw error;
      unverifiable.push(`${table[runtime].label}: ${error.message}`);
    }
  };
  run("node", [NODE_RELEASES, NODE_SCHEDULE], () => ({
    releases: nodeReleases(answers.get(NODE_RELEASES)), lines: nodeLines(answers.get(NODE_SCHEDULE), options.today),
    releaseSource: NODE_RELEASES, lineSource: NODE_SCHEDULE,
  }));
  run("php", [PHP_BRANCHES, ...phpUrls], () => ({
    releases: phpReleaseList(phpUrls.map((url) => answers.get(url)), phpUrls), lines: phpLines(answers.get(PHP_BRANCHES), options.today),
    releaseSource: phpUrls.join(", "), lineSource: PHP_BRANCHES,
  }));
  return { drift, unverifiable: unverifiable.sort(), checked: checked.sort() };
}

/** What the CVE registry answered for one record URL; a throw is "no answer". */
export type FetchCveRecord = (url: string) => Promise<{ status: number; body?: unknown }>;

interface PendingReport {
  readonly drift: readonly Drift[];
  /** Pending ids the registry did not answer for in a readable shape: neither published nor unpublished is known. */
  readonly notChecked: readonly string[];
  /** Pending ids the registry answered "no such record" for. */
  readonly stillUnpublished: readonly string[];
}

const cveRecordUrl = (id: string): string => `https://cveawg.mitre.org/api/cve/${id}`;

/** Asks the registry about each pending id: a published record, or one pending past MAX_PENDING_DAYS, is drift; a silent registry is not checked. */
export async function checkPendingAdvisories(fetchRecord: FetchCveRecord, options: { today: string; pending?: readonly PendingAdvisory[] }): Promise<PendingReport> {
  const drift: Drift[] = [];
  const notChecked: string[] = [];
  const stillUnpublished: string[] = [];
  for (const p of options.pending ?? PENDING_ADVISORIES) {
    const url = cveRecordUrl(p.id);
    const label = RUNTIME_TABLE[p.runtime].label;
    const named = `pending since ${p.readUnpublishedOn}, named in the ${label} ${p.release} notes`;
    let answer: Awaited<ReturnType<FetchCveRecord>>;
    try {
      answer = await fetchRecord(url);
    } catch (error) {
      notChecked.push(`${p.id}: ${error instanceof Error ? error.message : String(error)} (${url})`);
      continue;
    }
    if (answer.status === 404) {
      stillUnpublished.push(p.id);
      const age = Math.floor((Date.parse(`${options.today}T00:00:00Z`) - Date.parse(`${p.readUnpublishedOn}T00:00:00Z`)) / DAY_MS);
      if (Number.isNaN(age)) notChecked.push(`${p.id}: cannot compute how long it has been pending: read ${p.readUnpublishedOn}, today ${options.today}`);
      else if (age > MAX_PENDING_DAYS) drift.push({ runtime: label, line: p.id, problem: `still unpublished after ${age} days (limit ${MAX_PENDING_DAYS}); a person should look at whether it will ever publish, then keep or remove the pending entry`, table: named, feed: "registry answers 404", source: url });
      continue;
    }
    const meta = answer.status === 200 && record(answer.body) && record(answer.body.cveMetadata) ? answer.body.cveMetadata : undefined;
    const state = typeof meta?.state === "string" ? meta.state : undefined;
    if (state === "PUBLISHED") {
      const published = typeof meta?.datePublished === "string" ? ` ${meta.datePublished.slice(0, 10)}` : "";
      drift.push({ runtime: label, line: p.id, problem: `the record is now published: add its row to the ${label} advisories (affected lines and severity from the record) and remove it from PENDING_ADVISORIES`, table: named, feed: `record published${published}`, source: url });
    } else if (state === "REJECTED") {
      drift.push({ runtime: label, line: p.id, problem: "the record is REJECTED: remove it from PENDING_ADVISORIES", table: named, feed: "record rejected", source: url });
    } else {
      notChecked.push(`${p.id}: registry answered ${answer.status === 200 ? "200 with no cveMetadata.state" : `HTTP ${answer.status}`} (${url})`);
    }
  }
  return { drift, notChecked: notChecked.sort(), stillUnpublished };
}

/** Exit status for a run: 1 when the table is stale or drifts, else 127 when anything could not be verified, else 0. */
export function feedExitCode(ageProblem: string | undefined, report: FeedReport, pending?: PendingReport): 0 | 1 | 127 {
  if (ageProblem || report.drift.length || pending?.drift.length) return 1;
  return report.unverifiable.length || pending?.notChecked.length ? 127 : 0;
}

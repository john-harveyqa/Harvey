import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { MAX_PENDING_DAYS, MAX_TABLE_AGE_DAYS, checkPendingAdvisories, checkRuntimeFeeds, feedExitCode, tableAgeProblem, type FeedReport, type FeedTable, type FetchCveRecord } from "./runtime-feeds.js";
import { PENDING_ADVISORIES, RUNTIME_TABLE, type PendingAdvisory, type Runtime } from "./runtime-version.js";

// Real feed responses recorded 2026-10-22, trimmed to 2026 releases (node-dist-index.json,
// php-releases-8.json) or kept whole (node-schedule.json, php-branches.json), from the four URLs
// src/scan/runtime-feeds.ts names. They pin the vendors' real shapes; the mutations below add one
// fact at a time to them.
const SNAPSHOT = new URL("../__fixtures__/runtime-feeds/2026-10-22/", import.meta.url);
const load = (name: string): unknown => JSON.parse(readFileSync(new URL(name, SNAPSHOT), "utf8"));
const FEEDS: Record<string, string> = {
  "https://nodejs.org/dist/index.json": "node-dist-index.json",
  "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json": "node-schedule.json",
  "https://www.php.net/releases/branches.php": "php-branches.json",
  "https://www.php.net/releases/index.php?json&version=8&max=200": "php-releases-8.json",
};

type Feeds = Record<string, unknown>;
const SCHEDULE = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json";
const rawSnapshot = (): Feeds => Object.fromEntries(Object.entries(FEEDS).map(([url, file]) => [url, load(file)]));
// The recorded schedule has `v26.codename: ""` (the codename was unpublished on 2026-10-22). Node 26
// is now "Lithium" (live schedule.json read 2026-11-05) and NODE_LTS_CODENAMES carries it (#1512),
// so every case but the two below starts from the schedule as it reads now.
const snapshot = (): Feeds => {
  const feeds = rawSnapshot();
  (feeds[SCHEDULE] as Record<string, Record<string, string>>).v26!.codename = "Lithium";
  return feeds;
};
const fetchFrom = (feeds: Feeds) => async (url: string): Promise<unknown> => {
  if (!(url in feeds)) throw new Error(`unexpected feed ${url}`);
  const answer = feeds[url];
  if (answer instanceof Error) throw answer;
  return answer;
};

// The table's feed-checked facts as they stood on 2026-10-22, written out rather than imported, so
// these tests keep proving the comparison after src/scan/runtime-version.ts is next refreshed.
const TABLE_2026_10_22: Record<Runtime, FeedTable> = {
  php: {
    label: "PHP", ceiling: "8.6.0",
    supported: [
      { line: "8.2", floor: "8.2.0", ceiling: "8.3.0", fixed: "8.2.35", supportEnds: "2026-12-31" },
      { line: "8.3", floor: "8.3.0", ceiling: "8.4.0", fixed: "8.3.36", supportEnds: "2027-12-31" },
      { line: "8.4", floor: "8.4.0", ceiling: "8.5.0", fixed: "8.4.27", supportEnds: "2028-12-31" },
      { line: "8.5", floor: "8.5.0", ceiling: "8.6.0", fixed: "8.5.12", supportEnds: "2029-12-31" },
    ],
    eol: [{ label: "PHP 8.1 and older", floor: "0.0.0", ceiling: "8.2.0" }],
  },
  node: {
    label: "Node.js", ceiling: "27.0.0",
    supported: [
      { line: "22", floor: "22.0.0", ceiling: "23.0.0", fixed: "22.23.4", supportEnds: "2027-04-30" },
      { line: "24", floor: "24.0.0", ceiling: "25.0.0", fixed: "24.22.1", supportEnds: "2028-04-30" },
      { line: "26", floor: "26.0.0", ceiling: "27.0.0", fixed: "26.12.1", supportEnds: "2029-04-30" },
    ],
    eol: [
      { label: "Node.js 21 and older", floor: "0.0.0", ceiling: "22.0.0" },
      { label: "Node.js 23.x", floor: "23.0.0", ceiling: "24.0.0" },
      { label: "Node.js 25.x", floor: "25.0.0", ceiling: "26.0.0" },
    ],
  },
};
const AS_OF = "2026-10-22";

const check = (feeds: Feeds, overrides: { table?: Record<Runtime, FeedTable>; today?: string } = {}): Promise<FeedReport> =>
  checkRuntimeFeeds(fetchFrom(feeds), { today: overrides.today ?? AS_OF, asOf: AS_OF, table: overrides.table ?? TABLE_2026_10_22 });
const lines = (report: FeedReport): string[] => report.drift.map((d) => `${d.runtime} ${d.line}: ${d.problem} | ${d.table} | ${d.feed}`);

describe("runtime table vs release feeds (#1503 part 3)", () => {
  it("the 2026-10-22 table matches the 2026-10-22 feeds: no drift, every feed read, exit 0", async () => {
    const report = await check(snapshot());
    expect(lines(report)).toEqual([]);
    expect(report.unverifiable).toEqual([]);
    expect(report.checked).toEqual(Object.keys(FEEDS).sort());
    expect(feedExitCode(undefined, report)).toBe(0);
  });

  // #1503 acceptance: "fails when a feed reports a newer security release than the table records".
  // The realistic case — the table as it stood before the October 2026 releases, against them.
  it("a table from before the October 2026 releases goes red against the October feeds, naming each line and both versions", async () => {
    const before = structuredClone(TABLE_2026_10_22);
    before.node.supported = before.node.supported.map((l) => ({ ...l, fixed: { "22": "22.23.2", "24": "24.18.1", "26": "26.5.1" }[l.line]! }));
    before.php.supported = before.php.supported.map((l) => ({ ...l, fixed: { "8.2": "8.2.34", "8.3": "8.3.35", "8.4": "8.4.26", "8.5": "8.5.11" }[l.line]! }));
    const report = await check(snapshot(), { table: before });
    expect(lines(report)).toEqual(expect.arrayContaining([
      "Node.js 22: a newer security release than the table records | fixed 22.23.2 | newest security release 22.23.4 (2026-10-20)",
      "Node.js 24: a newer security release than the table records | fixed 24.18.1 | newest security release 24.22.1 (2026-10-20)",
      "Node.js 26: a newer security release than the table records | fixed 26.5.1 | newest security release 26.12.1 (2026-10-21)",
      "PHP 8.2: a newer security release than the table records | fixed 8.2.34 | newest security release 8.2.35 (2026-10-21)",
      "PHP 8.5: a newer security release than the table records | fixed 8.5.11 | newest security release 8.5.12 (2026-10-21)",
    ]));
    expect(report.drift).toHaveLength(7);
    expect(feedExitCode(undefined, report)).toBe(1);
  });

  it("a future security release on one line fails only that line; a non-security release does not", async () => {
    const feeds = snapshot();
    (feeds["https://nodejs.org/dist/index.json"] as unknown[]).unshift({ version: "v24.23.0", date: "2027-01-13", security: true }, { version: "v26.13.0", date: "2027-01-14", security: false });
    (feeds["https://www.php.net/releases/index.php?json&version=8&max=200"] as Record<string, unknown>)["8.4.28"] = { version: "8.4.28", date: "18 Nov 2026", tags: ["security"] };
    expect(lines(await check(feeds))).toEqual([
      "Node.js 24: a newer security release than the table records | fixed 24.22.1 | newest security release 24.23.0 (2027-01-13)",
      "PHP 8.4: a newer security release than the table records | fixed 8.4.27 | newest security release 8.4.28 (2026-11-18)",
    ]);
  });

  it("a table fix the feed does not mark as a security release fails", async () => {
    const table = structuredClone(TABLE_2026_10_22);
    table.node.supported = [{ ...table.node.supported[0]!, fixed: "22.23.5" }, ...table.node.supported.slice(1)]; // a mistyped fix: no such release
    expect(lines(await check(snapshot(), { table }))).toEqual([
      "Node.js 22: the table records a fix the feed does not list as a security release | fixed 22.23.5 | newest security release 22.23.4 (2026-10-20)",
    ]);
  });

  it("an end-of-support change in either schedule fails, naming both dates", async () => {
    const feeds = snapshot();
    (feeds["https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"] as Record<string, Record<string, string>>).v22!.end = "2027-10-31";
    (feeds["https://www.php.net/releases/branches.php"] as Record<string, string>[]).find((b) => b.branch === "8.3")!.security_support_end = "2028-06-30T00:00:00+00:00";
    expect(lines(await check(feeds))).toEqual([
      "Node.js 22: a changed end of security support | support ends 2027-04-30 | support ends 2027-10-31",
      "PHP 8.3: a changed end of security support | support ends 2027-12-31 | support ends 2028-06-30",
    ]);
  });

  it("a newly released line beyond the table's ceiling fails; an announced but unreleased one does not", async () => {
    const feeds = snapshot();
    (feeds["https://www.php.net/releases/branches.php"] as unknown[]).unshift({ branch: "8.6", state: "stable", initial_release: "2026-10-01T00:00:00+00:00", security_support_end: "2030-12-31T00:00:00+00:00" });
    // v27 is in the real schedule with start 2027-04-22: listed, not released, so not drift today.
    expect(lines(await check(feeds))).toEqual(["PHP 8.6: a released line the table does not cover | ceiling 8.6.0 | 8.6 released, support ends 2030-12-31"]);
    expect(lines(await check(snapshot(), { today: "2027-04-22" }))).toContain("Node.js v27: a released line the table does not cover | ceiling 27.0.0 | v27 released, support ends 2030-04-30");
  });

  // GitLab #2032: a line that has just launched has no security release, so the table carries its first release.
  describe("a line with no security release yet", () => {
    const PHP_RELEASES = "https://www.php.net/releases/index.php?json&version=8&max=200";
    const withLine86 = (): { feeds: Feeds; table: Record<Runtime, FeedTable> } => {
      const feeds = snapshot();
      (feeds["https://www.php.net/releases/branches.php"] as unknown[]).unshift({ branch: "8.6", state: "stable", initial_release: "2026-10-01T00:00:00+00:00", security_support_end: "2030-12-31T00:00:00+00:00" });
      (feeds[PHP_RELEASES] as Record<string, unknown>)["8.6.0"] = { version: "8.6.0", date: "1 Oct 2026", tags: [] };
      const table = structuredClone(TABLE_2026_10_22);
      table.php = { ...table.php, ceiling: "8.7.0", supported: [...table.php.supported, { line: "8.6", floor: "8.6.0", ceiling: "8.7.0", fixed: "8.6.0", supportEnds: "2030-12-31" }] };
      return { feeds, table };
    };

    it("is accepted when its newest release is the first one and the table's fixed", async () => {
      const { feeds, table } = withLine86();
      const report = await check(feeds, { table });
      expect(lines(report)).toEqual([]);
      expect(feedExitCode(undefined, report)).toBe(0);
    });

    // GitLab #2041: later releases that fixed no flaw do not make the line's first release stale.
    it("is accepted when the feed carries 8.6.0 and 8.6.1, neither tagged security, and the table's fixed is 8.6.0", async () => {
      const { feeds, table } = withLine86();
      (feeds[PHP_RELEASES] as Record<string, unknown>)["8.6.1"] = { version: "8.6.1", date: "3 Dec 2026", tags: [] };
      expect(lines(await check(feeds, { table }))).toEqual([]);
    });

    it("still drifts when a later release on the line is tagged security and the table carries only the first", async () => {
      const { feeds, table } = withLine86();
      (feeds[PHP_RELEASES] as Record<string, unknown>)["8.6.1"] = { version: "8.6.1", date: "3 Dec 2026", tags: ["security"] };
      expect(lines(await check(feeds, { table }))).toEqual(["PHP 8.6: a newer security release than the table records | fixed 8.6.0 | newest security release 8.6.1 (2026-12-03)"]);
    });

    it("still drifts when the table's fixed is not the line's first release", async () => {
      const { feeds, table } = withLine86();
      table.php.supported = table.php.supported.map((l) => (l.line === "8.6" ? { ...l, fixed: "8.6.1" } : l));
      expect(lines(await check(feeds, { table }))).toEqual(["PHP 8.6: the feed lists no security release on this line | fixed 8.6.1 | none"]);
    });

    it("still drifts when the table's fixed is the line's newest release but not its first (.1 with no security tag)", async () => {
      const { feeds, table } = withLine86();
      (feeds[PHP_RELEASES] as Record<string, unknown>)["8.6.1"] = { version: "8.6.1", date: "3 Dec 2026", tags: [] };
      table.php.supported = table.php.supported.map((l) => (l.line === "8.6" ? { ...l, fixed: "8.6.1" } : l));
      expect(lines(await check(feeds, { table }))).toEqual(["PHP 8.6: the feed lists no security release on this line | fixed 8.6.1 | none"]);
    });

    // GitLab #2041: every Node.js minor is X.Y.0, so "patch is 0" does not separate a line's first release from its first minor.
    describe("a Node.js line with no security release yet", () => {
      const NODE_INDEX = "https://nodejs.org/dist/index.json";
      const withLine28 = (...versions: string[]): { feeds: Feeds; table: Record<Runtime, FeedTable> } => {
        const feeds = snapshot();
        (feeds[SCHEDULE] as Record<string, unknown>).v28 = { start: "2026-10-01", end: "2030-04-30" };
        (feeds[NODE_INDEX] as unknown[]).unshift(...versions.map((version) => ({ version: `v${version}`, date: "2026-10-01", security: false })));
        const table = structuredClone(TABLE_2026_10_22);
        table.node = { ...table.node, ceiling: "29.0.0", supported: [...table.node.supported, { line: "28", floor: "28.0.0", ceiling: "29.0.0", fixed: "28.0.0", supportEnds: "2030-04-30" }] };
        return { feeds, table };
      };
      const setFixed = (table: Record<Runtime, FeedTable>, fixed: string): void => {
        table.node.supported = table.node.supported.map((l) => (l.line === "28" ? { ...l, fixed } : l));
      };

      it("is accepted after its first non-security minor while the table's fixed is the line's first release", async () => {
        const { feeds, table } = withLine28("28.1.0", "28.0.0");
        expect(lines(await check(feeds, { table }))).toEqual([]);
      });

      it("does not read a fixed of 28.1.0 as current just because 28.1.0 ends in .0", async () => {
        const { feeds, table } = withLine28("28.1.0", "28.0.0");
        setFixed(table, "28.1.0");
        expect(lines(await check(feeds, { table }))).toEqual(["Node.js 28: the feed lists no security release on this line | fixed 28.1.0 | none"]);
      });

      it("still drifts when a security release on the line is not in the table", async () => {
        const { feeds, table } = withLine28("28.1.0", "28.0.0");
        (feeds[NODE_INDEX] as unknown[]).unshift({ version: "v28.1.1", date: "2026-11-01", security: true });
        expect(lines(await check(feeds, { table }))).toEqual(["Node.js 28: a newer security release than the table records | fixed 28.0.0 | newest security release 28.1.1 (2026-11-01)"]);
      });
    });

    it("does not rescue a stale row on a line that has security releases", async () => {
      const { feeds, table } = withLine86();
      table.php.supported = table.php.supported.map((l) => (l.line === "8.4" ? { ...l, fixed: "8.4.0" } : l));
      expect(lines(await check(feeds, { table }))).toEqual(["PHP 8.4: a newer security release than the table records | fixed 8.4.0 | newest security release 8.4.27 (2026-10-21)"]);
    });

    it("a line the feed lists with no release at all still drifts", async () => {
      const { feeds, table } = withLine86();
      delete (feeds[PHP_RELEASES] as Record<string, unknown>)["8.6.0"];
      expect(lines(await check(feeds, { table }))).toEqual(["PHP 8.6: the feed lists no security release on this line | fixed 8.6.0 | none"]);
    });

    it("Node.js reads as before: a newer non-security release changes nothing, and a stale fix still drifts", async () => {
      const feeds = snapshot();
      (feeds["https://nodejs.org/dist/index.json"] as unknown[]).unshift({ version: "v26.13.0", date: "2027-01-14", security: false });
      expect(lines(await check(feeds))).toEqual([]);
      const table = structuredClone(TABLE_2026_10_22);
      table.node.supported = table.node.supported.map((l) => (l.line === "24" ? { ...l, fixed: "24.0.0" } : l));
      expect(lines(await check(snapshot(), { table }))).toEqual(["Node.js 24: a newer security release than the table records | fixed 24.0.0 | newest security release 24.22.1 (2026-10-20)"]);
    });
  });

  it("a line whose support ended after the table's as-of date fails until the table is re-dated", async () => {
    // PHP 8.2's security support ends 2026-12-31; on 2027-01-05 the table dated 2026-10-22 still
    // classifies 8.2 as supported. Re-dating it to a day after the end clears the row.
    expect(lines(await check(snapshot(), { today: "2027-01-05" }))).toEqual([
      "PHP 8.2: support ended after the table's as-of date, so the scanner still treats this line as supported | as of 2026-10-22, support ends 2026-12-31 | support ended 2026-12-31",
    ]);
    const report = await checkRuntimeFeeds(fetchFrom(snapshot()), { today: "2027-01-05", asOf: "2027-01-05", table: TABLE_2026_10_22 });
    expect(lines(report)).toEqual([]);
  });

  it("a supported line the table files as end-of-life fails", async () => {
    const table = structuredClone(TABLE_2026_10_22);
    table.node.eol = [{ label: "Node.js 23 and older", floor: "0.0.0", ceiling: "24.0.0" }, table.node.eol[2]!];
    table.node.supported = table.node.supported.slice(1);
    expect(lines(await check(snapshot(), { table }))).toContain("Node.js v22: a supported line the table treats as end-of-life | Node.js 23 and older | support ends 2027-04-30");
  });

  it("an LTS codename the .nvmrc reader does not resolve fails", async () => {
    const feeds = snapshot();
    (feeds[SCHEDULE] as Record<string, Record<string, string>>).v26!.codename = "Zirconium";
    expect(lines(await check(feeds))).toEqual([
      "Node.js v26: an LTS codename `.nvmrc lts/<codename>` would not resolve | no entry | v26 codename Zirconium",
      "Node.js v26: an LTS codename the schedule no longer gives this line | lts/lithium -> 26 | codename Zirconium",
    ]);
  });

  // GitLab #1512: the first real-world drift this check caught. Before the map gained lithium the
  // live v26 codename had no entry; the recorded 2026-10-22 schedule shows the reverse direction
  // (an entry the schedule does not give), so both halves of the comparison stay exercised.
  it("a map entry the schedule does not give fails; the live v26 codename is mapped", async () => {
    expect(lines(await check(rawSnapshot()))).toEqual(["Node.js v26: an LTS codename the schedule no longer gives this line | lts/lithium -> 26 | codename (none)"]);
    expect(lines(await check(snapshot()))).toEqual([]);
  });

  it("an unreachable feed is unverifiable (127), never clean and never stale; the other runtime is still compared", async () => {
    const feeds = snapshot();
    feeds["https://www.php.net/releases/branches.php"] = new Error("fetch failed");
    const report = await check(feeds);
    expect(report.unverifiable).toEqual(["https://www.php.net/releases/branches.php: fetch failed"]);
    expect(report.checked).toEqual(["https://nodejs.org/dist/index.json", "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"]);
    expect(feedExitCode(undefined, report)).toBe(127);
    // Drift found in the runtime that WAS readable still fails: 1 outranks 127.
    (feeds["https://nodejs.org/dist/index.json"] as unknown[]).unshift({ version: "v22.24.0", date: "2027-01-13", security: true });
    expect(feedExitCode(undefined, await check(feeds))).toBe(1);
  });

  it("a pre-release entry leading the Node.js index is skipped (GitLab #1724, 2026-11-04 shape)", async () => {
    const feeds = snapshot();
    (feeds["https://nodejs.org/dist/index.json"] as unknown[]).unshift({ version: "v27.0.0-alpha.0.0.0", date: "2026-10-29", lts: false, security: false });
    const report = await check(feeds);
    expect(report.unverifiable).toEqual([]);
    expect(feedExitCode(undefined, report)).toBe(0);
  });

  it("a Node.js index with only pre-releases, or none, is still unverifiable", async () => {
    for (const index of [[{ version: "v27.0.0-alpha.0.0.0", date: "2026-10-29", security: false }], []]) {
      const feeds = snapshot();
      feeds["https://nodejs.org/dist/index.json"] = index;
      const report = await check(feeds);
      expect(report.unverifiable).toHaveLength(1);
      expect(feedExitCode(undefined, report)).toBe(127);
    }
  });

  it("a feed that answers in an unexpected shape is unverifiable, not clean", async () => {
    const feeds = snapshot();
    feeds["https://nodejs.org/dist/index.json"] = [{ version: "v26.12.1", date: "2026-10-21" }];
    const report = await check(feeds);
    expect(report.unverifiable).toEqual(["Node.js: https://nodejs.org/dist/index.json[0] has no boolean security flag"]);
    expect(report.drift).toEqual([]);
    expect(feedExitCode(undefined, report)).toBe(127);
  });
});

// The #1498 staleness window, moved out of `pnpm verify` (#1503, operator ruling (c)). Pure date
// arithmetic with the clock passed in, so nothing in the light suite depends on today's date.
describe("runtime table age (#1498 window, #1503 ruling (c))", () => {
  it(`passes through day ${MAX_TABLE_AGE_DAYS} and fails from day ${MAX_TABLE_AGE_DAYS + 1}`, () => {
    expect(tableAgeProblem("2026-12-21", "2026-10-22")).toBeUndefined(); // 60 days
    expect(tableAgeProblem("2026-12-22", "2026-10-22")).toContain("is 61 days old (window 60)");
  });

  it("fails a future-dated table and an unparseable date", () => {
    expect(tableAgeProblem("2026-10-21", "2026-10-22")).toBeUndefined(); // one day of clock skew
    expect(tableAgeProblem("2026-10-20", "2026-10-22")).toContain("is in the future");
    expect(tableAgeProblem("2026-10-22", "not-a-date")).toContain("cannot compute");
  });

  it("a stale table fails even when every feed agrees and even when a feed is unreachable", () => {
    const clean: FeedReport = { drift: [], unverifiable: [], checked: ["x"] };
    expect(feedExitCode("stale", clean)).toBe(1);
    expect(feedExitCode("stale", { ...clean, unverifiable: ["x: down"] })).toBe(1);
  });
});

// GitLab #2036: a CVE a release names whose record was unpublished when the table was read.
describe("pending CVE records", () => {
  const pending: PendingAdvisory = { id: "CVE-2026-00001", runtime: "php", release: "8.5.13", readUnpublishedOn: "2026-11-19" };
  const run = (fetchRecord: FetchCveRecord, today = "2026-11-23") => checkPendingAdvisories(fetchRecord, { today, pending: [pending] });
  const published = (state: string): FetchCveRecord => async () => ({ status: 200, body: { cveMetadata: { state, datePublished: "2026-11-30T10:00:00.000Z" } } });

  it("CVE-2026-48841, published 2026-12-27, is a table row and no longer pending (GitLab #2165)", () => {
    expect(PENDING_ADVISORIES.map((p) => p.id)).not.toContain("CVE-2026-48841");
    expect(RUNTIME_TABLE.php.advisories.map((a) => a.id)).toContain("CVE-2026-48841");
  });

  it("a record the registry does not have is still unpublished: no drift, no unchecked row", async () => {
    const report = await run(async () => ({ status: 404 }));
    expect(report).toEqual({ drift: [], notChecked: [], stillUnpublished: [pending.id] });
    expect(feedExitCode(undefined, { drift: [], unverifiable: [], checked: [] }, report)).toBe(0);
  });

  it("a published record is drift naming the id and the row to add", async () => {
    const report = await run(published("PUBLISHED"));
    expect(report.drift).toHaveLength(1);
    expect(report.drift[0]).toMatchObject({ runtime: "PHP", line: pending.id, feed: "record published 2026-11-30", source: "https://cveawg.mitre.org/api/cve/CVE-2026-00001" });
    expect(report.drift[0]!.problem).toContain("add its row to the PHP advisories");
    expect(report.stillUnpublished).toEqual([]);
    expect(feedExitCode(undefined, { drift: [], unverifiable: [], checked: [] }, report)).toBe(1);
  });

  it("a rejected record is drift too: its pending entry is to be removed", async () => {
    const report = await run(published("REJECTED"));
    expect(report.drift[0]!.problem).toContain("REJECTED");
  });

  it("a registry that does not answer, or answers in another shape, is not checked and never read as unpublished", async () => {
    for (const fetchRecord of [
      async () => { throw new Error("fetch failed"); },
      async () => ({ status: 503 }),
      async () => ({ status: 200 }),
      async () => ({ status: 200, body: { unrelated: true } }),
    ] as FetchCveRecord[]) {
      const report = await run(fetchRecord);
      expect(report.notChecked).toHaveLength(1);
      expect(report.notChecked[0]).toContain(pending.id);
      expect(report.stillUnpublished).toEqual([]);
      expect(report.drift).toEqual([]);
      expect(feedExitCode(undefined, { drift: [], unverifiable: [], checked: [] }, report)).toBe(127);
    }
  });

  it("an id still unpublished after the age limit is reported, and one on the limit is not", async () => {
    const day = (n: number): string => new Date(Date.parse("2026-11-19T00:00:00Z") + n * 86_400_000).toISOString().slice(0, 10);
    expect((await run(async () => ({ status: 404 }), day(MAX_PENDING_DAYS))).drift).toEqual([]);
    const old = await run(async () => ({ status: 404 }), day(MAX_PENDING_DAYS + 1));
    expect(old.drift).toHaveLength(1);
    expect(old.drift[0]!.problem).toContain(`still unpublished after ${MAX_PENDING_DAYS + 1} days`);
    expect(old.stillUnpublished).toEqual([pending.id]);
  });
});


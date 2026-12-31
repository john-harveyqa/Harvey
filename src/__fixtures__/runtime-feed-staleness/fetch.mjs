// Offline feed transport (and clock) for the shipping runtime-feed-staleness CLI test. The feeds are
// synthesized FROM the live runtime table, so the clean scenario agrees with whatever the table says
// today and each other scenario plants exactly one fault. An unexpected URL throws before any network
// request can escape this replacement fetch.
import { NODE_LTS_CODENAMES, PENDING_ADVISORIES, RUNTIME_TABLE, RUNTIME_TABLE_AS_OF } from "../../scan/runtime-version.ts";

const scenario = process.env.HARVEY_RUNTIME_FEED_SCENARIO ?? "current";
const today = process.env.HARVEY_RUNTIME_FEED_TODAY ?? RUNTIME_TABLE_AS_OF;
const fixedNow = Date.parse(`${today}T12:00:00Z`);
const RealDate = Date;
globalThis.Date = class extends RealDate {
  constructor(...args) { super(...(args.length ? args : [fixedNow])); }
  static now() { return fixedNow; }
};

const major = (version) => Number(version.split(".")[0]);
const bump = (version) => version.split(".").map((part, index) => (index === 2 ? Number(part) + 1 : part)).join(".");
const codenameFor = (line) => Object.entries(NODE_LTS_CODENAMES).find(([, value]) => value === String(line))?.[0];
const title = (name) => name[0].toUpperCase() + name.slice(1);

function feeds() {
  const nodeIndex = RUNTIME_TABLE.node.supported.map((line) => ({ version: `v${line.fixed}`, date: RUNTIME_TABLE_AS_OF, security: true }));
  if (scenario === "new_security") nodeIndex.unshift({ version: `v${bump(RUNTIME_TABLE.node.supported[0].fixed)}`, date: today, security: true });
  const schedule = {};
  for (const line of RUNTIME_TABLE.node.supported) schedule[`v${major(line.floor)}`] = { start: "2000-01-01", end: line.supportEnds };
  // An LTS codename on an end-of-life line (Hydrogen, Iron) still needs its schedule entry.
  for (const line of Object.values(NODE_LTS_CODENAMES)) schedule[`v${line}`] ??= { start: "2000-01-01", end: "2001-01-01" };
  for (const [name, entry] of Object.entries(schedule)) {
    const codename = codenameFor(major(name.slice(1)));
    if (codename) entry.codename = title(codename);
  }
  const branches = RUNTIME_TABLE.php.supported.map((line) => ({ branch: line.line, initial_release: "2000-01-01T00:00:00+00:00", security_support_end: `${line.supportEnds}T00:00:00+00:00` }));
  const releases = {};
  for (const line of RUNTIME_TABLE.php.supported) {
    const url = `https://www.php.net/releases/index.php?json&version=${major(line.floor)}&max=200`;
    releases[url] ??= {};
    releases[url][line.fixed] = { version: line.fixed, date: "01 Jan 2026", tags: ["security"] };
  }
  return {
    "https://nodejs.org/dist/index.json": nodeIndex,
    "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json": schedule,
    "https://www.php.net/releases/branches.php": branches,
    ...releases,
  };
}

// The shipped pending list can be empty, so the CLI is exercised on a planted entry.
PENDING_ADVISORIES.push({ id: "CVE-2026-00001", runtime: "php", release: "8.5.13", readUnpublishedOn: "2026-11-19" });

// The CVE registry: 404 for a record it has not published, which is every pending id unless the scenario says otherwise.
const pendingUrls = new Map(PENDING_ADVISORIES.map((p) => [`https://cveawg.mitre.org/api/cve/${p.id}`, p]));

let requests = 0;
globalThis.fetch = async (url) => {
  requests++;
  if (pendingUrls.has(url)) {
    if (scenario === "pending_unreachable") throw new TypeError("fetch failed");
    if (scenario === "pending_unavailable") return new globalThis.Response(null, { status: 503 });
    if (scenario === "pending_published") return globalThis.Response.json({ cveMetadata: { cveId: pendingUrls.get(url).id, state: "PUBLISHED", datePublished: "2026-11-30T10:00:00.000Z" } });
    return new globalThis.Response(null, { status: 404 });
  }
  const answers = feeds();
  if (!(url in answers)) throw new Error(`Unexpected feed request ${url}`);
  if (scenario === "unreachable" && url === "https://www.php.net/releases/branches.php") throw new TypeError("fetch failed");
  return globalThis.Response.json(answers[url]);
};

process.on("exit", () => console.error(`OFFLINE_FETCH_REQUESTS=${requests}`));

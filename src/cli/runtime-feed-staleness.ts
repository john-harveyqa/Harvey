// tools/harvey-tsx src/cli/runtime-feed-staleness.ts — GitLab #1503 part 3 and the #1498 staleness gate (operator ruling (c)).
//
// Fails when the runtime advisory table in src/scan/runtime-version.ts is older than its window or
// disagrees with the Node.js and PHP release feeds (src/scan/runtime-feeds.ts says which facts and
// which feeds). Network-bound by design, so it is NOT in `pnpm verify`: the daily freshness
// workflow (.github/workflows/freshness.yml, GitLab #2852) runs it, and light:runtime-freshness runs it on a merge request that touches the table or this
// check. Exit codes: 1 stale or drifted (each runtime/line printed with the table's and the feed's
// values); 127 a feed could not be read and nothing else failed (unverifiable is not stale); 0 clean.
import "./sync-stdio.js";
import { assertKnownFlags } from "./args.js";
import { RUNTIME_TABLE_AS_OF } from "../scan/runtime-version.js";
import { MAX_PENDING_DAYS, MAX_TABLE_AGE_DAYS, checkPendingAdvisories, checkRuntimeFeeds, feedExitCode, tableAgeProblem, type FetchCveRecord, type FetchJson } from "../scan/runtime-feeds.js";

assertKnownFlags([]);

const fetchJson: FetchJson = async (url) => {
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000), headers: { accept: "application/json" } });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return (await response.json()) as unknown;
};

// The registry answers 404 for a record it has not published; that status is data here, not a failure.
const fetchCveRecord: FetchCveRecord = async (url) => {
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000), headers: { accept: "application/json" } });
  if (response.status === 200) {
    try {
      return { status: 200, body: (await response.json()) as unknown };
    } catch {
      return { status: 200 };
    }
  }
  return { status: response.status };
};

const today = new Date().toISOString().slice(0, 10);
const age = tableAgeProblem(today);
console.log(`Runtime advisory table (src/scan/runtime-version.ts) dated ${RUNTIME_TABLE_AS_OF}; today ${today}; window ${MAX_TABLE_AGE_DAYS} days`);
console.log(age ? `  STALE  ${age}` : "  ok     within the window");

const report = await checkRuntimeFeeds(fetchJson, { today });
console.log("\nRelease feeds:");
for (const url of report.checked) console.log(`  ok     ${url}`);
for (const problem of report.unverifiable) console.log(`  CANNOT VERIFY  ${problem}`);
for (const d of report.drift) {
  console.log(`  DRIFT  ${d.runtime} ${d.line}: ${d.problem} — table: ${d.table}; feed: ${d.feed} (${d.source})`);
}

const pending = await checkPendingAdvisories(fetchCveRecord, { today });
console.log(`\nPending CVE records (named in release notes, unpublished when read; asked of the CVE registry, limit ${MAX_PENDING_DAYS} days):`);
for (const id of pending.stillUnpublished) console.log(`  ok     ${id}: no record yet`);
for (const problem of pending.notChecked) console.log(`  NOT CHECKED  ${problem}`);
for (const d of pending.drift) console.log(`  DRIFT  ${d.runtime} ${d.line}: ${d.problem} — table: ${d.table}; feed: ${d.feed} (${d.source})`);
console.log("\nNot compared: the CVE ids and affected lines in the table's advisory rows, except the pending ids above. No current machine-readable primary feed carries them (src/scan/runtime-feeds.ts header); a newer security release still fails this check.");

const code = feedExitCode(age, report, pending);
const driftCount = report.drift.length + pending.drift.length;
if (code === 1) {
  console.error(`\nRUNTIME TABLE STALE — ${driftCount} drift row(s)${age ? " and the table is past its window" : ""}. Re-read the primary sources named in src/scan/runtime-version.ts, update the rows AND RUNTIME_TABLE_AS_OF.`);
} else if (code === 127) {
  console.error(`\nCANNOT VERIFY — ${report.unverifiable.length + pending.notChecked.length} feed or registry problem(s); nothing compared drifted. Exit 127: this is not a stale verdict.`);
} else {
  console.log(`\nRuntime table current against ${report.checked.length} feed(s) and ${pending.stillUnpublished.length} pending CVE id(s).`);
}
process.exit(code);

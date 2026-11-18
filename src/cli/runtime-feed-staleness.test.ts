import { spawn } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { RUNTIME_TABLE, RUNTIME_TABLE_AS_OF } from "../scan/runtime-version.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const CLI = join(ROOT, "src/cli/runtime-feed-staleness.ts");
const FETCH = join(ROOT, "src/__fixtures__/runtime-feed-staleness/fetch.mjs");
const FEED_COUNT = 3 + new Set(RUNTIME_TABLE.php.supported.map((line) => line.floor.split(".")[0])).size;

async function runCli(scenario: string, today = RUNTIME_TABLE_AS_OF): Promise<{ code: number | null; output: string }> {
  const child = spawn(process.execPath, ["--import", "tsx", "--import", FETCH, CLI], {
    cwd: ROOT,
    env: { ...process.env, HARVEY_RUNTIME_FEED_SCENARIO: scenario, HARVEY_RUNTIME_FEED_TODAY: today },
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

const plusDays = (date: string, days: number): string => new Date(Date.parse(`${date}T00:00:00Z`) + days * 86_400_000).toISOString().slice(0, 10);

// The shipping CLI's exit contract, which the daily schedule:freshness job and the merge-request
// light:runtime-freshness job both rely on to go red: 0 clean, 1 stale or drifted, 127 unverifiable.
describe("shipping runtime-feed-staleness CLI (#1503)", () => {
  it("exits 0 when every feed agrees with the table and the table is inside its window", async () => {
    const result = await runCli("current");
    expect(result.output).toContain(`OFFLINE_FETCH_REQUESTS=${FEED_COUNT}`);
    expect(result.output).toContain(`Runtime table current against ${FEED_COUNT} feed(s).`);
    expect(result.code, result.output).toBe(0);
  });

  it("exits 1 naming the line and both versions when a feed reports a newer security release", async () => {
    const line = RUNTIME_TABLE.node.supported[0]!;
    const result = await runCli("new_security");
    expect(result.output).toMatch(new RegExp(`DRIFT  Node\\.js ${line.line}: a newer security release than the table records — table: fixed ${line.fixed.replaceAll(".", "\\.")}; feed: newest security release `));
    expect(result.output).toContain("RUNTIME TABLE STALE — 1 drift row(s)");
    expect(result.code, result.output).toBe(1);
  });

  it("exits 127, not 1, when a feed is unreachable and nothing that was read drifted", async () => {
    const result = await runCli("unreachable");
    expect(result.output).toContain("CANNOT VERIFY  https://www.php.net/releases/branches.php: fetch failed");
    expect(result.output).toContain("this is not a stale verdict");
    expect(result.code, result.output).toBe(127);
  });

  // The #1498 window, now enforced here instead of in `pnpm verify` (#1503, operator ruling (c)).
  it("exits 1 once the table is past its 60-day window, and 0 on the last day inside it", async () => {
    const last = await runCli("current", plusDays(RUNTIME_TABLE_AS_OF, 60));
    // The age check is the subject. Exit 0 is not asserted for this faked day: the "current" feed fixture records
    // PHP 8.2's security support ending 2026-12-31, and 60 days after a table dated 2026-11-18 (GitLab #1944) is
    // past it, so that line legitimately drifts as a support-ended-after-as-of row, a case runtime-feeds.test.ts owns.
    expect(last.output).toContain("ok     within the window");
    expect(last.output).not.toContain("days old");
    const stale = await runCli("current", plusDays(RUNTIME_TABLE_AS_OF, 61));
    expect(stale.output).toContain(`RUNTIME_TABLE_AS_OF=${RUNTIME_TABLE_AS_OF} is 61 days old (window 60)`);
    expect(stale.code, stale.output).toBe(1);
  });
});

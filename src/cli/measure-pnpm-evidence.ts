// #1349 — re-testable measurement for one of the six-gate program's decisional/empirical bounds
// recorded in docs/design/acceptance-conservation.md: `citedScripts` (src/acceptance-conservation.ts)
// truth-checks an unbackticked `pnpm <script>` reference only where its syntax is unambiguous:
// `pnpm run <script>` or a script name containing `:` or `-`. This CLI replays that shipping
// extraction over a larger, live population of merged PR bodies. It prints every `met` line whose
// unbackticked evidence names a real `package.json` script that the shipping checker would still
// skip, and exits 0 the moment one exists. Exit 1 means the remaining narrowing costs nothing on
// this population.
//
//   gh pr list --repo jharvieux/Harvey --state merged --limit 200 --json number,body > /tmp/harvey-pnpm-evidence.json 2>/dev/null || exit 127; tools/harvey-tsx src/cli/measure-pnpm-evidence.ts < /tmp/harvey-pnpm-evidence.json
//
// Reads PR data from stdin so this tool stays pure/offline-testable; the falsifier in the registry
// block supplies the live `gh pr list` population.
//
// Exit codes are three-valued, because this runs as a FALSIFIER: 0 = the blocker is gone (an
// unbackticked-but-real reference exists), 1 = the blocker still holds, 127 = the measurement could
// not be taken. The third one is load-bearing. `gh` failing — offline, unauthenticated, revoked
// token, repo renamed — delivers empty or garbled stdin, and dying on JSON.parse would exit 1,
// which `revalidateReasons` reads as "the blocker still holds": a green re-validation that
// re-tested nothing (the #1246 shape). An unreadable or empty population is therefore UNVERIFIABLE,
// never a measurement. Zero PRs counts as unreadable for the same reason a bound whose population
// is zero is a guess rather than a limit.
import "./sync-stdio.js";
import { readFileSync } from "node:fs";
import { parseBody, unbacktickedPnpmReferences, unbacktickedPnpmScriptNames } from "../acceptance-conservation.js";

const raw = readFileSync(0, "utf8");

function unverifiable(why: string): never {
  console.error(`UNVERIFIABLE: ${why} — the merged-PR population could not be read, so nothing was measured. Exiting 127 rather than 1 so this is not mistaken for "the blocker still holds".`);
  process.exit(127);
}

let parsed: unknown;
try {
  parsed = JSON.parse(raw);
} catch {
  unverifiable(`stdin is not parseable JSON (${raw.length} bytes)`);
}
if (!Array.isArray(parsed)) unverifiable(`stdin parsed to ${parsed === null ? "null" : typeof parsed}, not the expected \`gh pr list --json number,body\` array`);
if (parsed.length === 0) unverifiable("stdin is an empty array — zero merged PRs to measure");
const prs = parsed as { number: number; body: string | null }[];
const scripts = new Set(Object.keys(JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")).scripts));

let metLines = 0;
let pnpmMentions = 0;
let backtickedPnpm = 0;
let unbacktickedReferences = 0;
let skippedRealReferences = 0;
const uncaught: { pr: number; line: string; skipped: number }[] = [];

for (const pr of prs) {
  if (!pr.body) continue;
  for (const d of parseBody(pr.body).dispositions) {
    if (d.disposition !== "met") continue;
    metLines++;
    if (!/\bpnpm\b/.test(d.detail)) continue;
    pnpmMentions++;
    if (/`[^`]*\bpnpm\b[^`]*`/.test(d.detail)) backtickedPnpm++;
    const references = unbacktickedPnpmReferences(d.detail);
    unbacktickedReferences += references.length;
    const handled = new Map<string, number>();
    for (const name of unbacktickedPnpmScriptNames(d.detail)) handled.set(name, (handled.get(name) ?? 0) + 1);
    const skipped = references.filter(({ name }) => {
      if (!scripts.has(name)) return false;
      const handledCount = handled.get(name) ?? 0;
      if (handledCount === 0) return true;
      handled.set(name, handledCount - 1);
      return false;
    });
    skippedRealReferences += skipped.length;
    if (skipped.length > 0) uncaught.push({ pr: pr.number, line: d.detail, skipped: skipped.length });
  }
}

console.log(`PRs scanned: ${prs.length}; total met lines: ${metLines}; met lines mentioning pnpm: ${pnpmMentions} (${backtickedPnpm} containing backticked pnpm); unbackticked immediate pnpm references: ${unbacktickedReferences}`);
if (skippedRealReferences === 0) {
  console.log("0 unbackticked-but-real pnpm script references found — the narrowing still costs nothing on this population.");
  process.exit(1);
}
console.log(`${skippedRealReferences} unbackticked pnpm reference(s) name a REAL script — the narrowing now under-serves a real case:`);
for (const u of uncaught) console.log(`  PR #${u.pr} (${u.skipped}): ${u.line}`);
process.exit(0);

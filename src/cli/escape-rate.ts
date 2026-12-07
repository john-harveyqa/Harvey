import "./sync-stdio.js";
// Escape rate: how often a defect reaches main (GitLab #1922). Computed from GitLab and git at run
// time; nothing is stored.
//
//   tools/harvey-tsx src/cli/escape-rate.ts [--days N | --since ISO] [--until ISO] [--ref origin/main] [--json]
//
// Defaults: the last 30 days, ref origin/main (run `git fetch origin main` first for fresh merges).
//
// RED HOURS: only ref=main, source=push pipelines count (GitLab #1858); schedule pipelines never do.
// A `failed` push pipeline starts a red interval at its finish time; the next `success` push
// pipeline ends it at its finish time. `canceled`/`skipped` pipelines are neither (counted and
// disclosed); a still-red main runs to the end of the window and is flagged. A failed pipeline
// whose failed jobs all carry an infrastructure failure_reason (runner_system_failure, ...) is not
// red and is listed separately. The pipelines of the 7 days before the window are read so main's
// state at the window's start is known; intervals are clipped to the window. A push pipeline's job
// list is not read for `light:verify`, so a push pipeline is judged by its own status.
//
// MERGES: merge commits on the first-parent line of --ref in the window
// (`git rev-list --merges --first-parent`), so a merge brought in by another merge counts once.
//
// TRACED BUGS: issues labelled `bug`, created in the window, whose description or notes carry the
// line-anchored trace `Introduced-by: !<MR iid>` (or `none`) and
// `Should-have-caught: pipeline|acceptance-verifier|defect-review|none`. The MR must exist and be
// merged to count as traced. Issues with no Introduced-by line are listed as untraced, not guessed.
//
// Exit: 0 reported; 2 bad flags; 1 GitLab or git unreachable, or a rate limit that did not clear within the
// retries (nothing is reported from partial data).
import { execFileSync } from "node:child_process";
import { arg, assertKnownFlags } from "./args.js";
import { collectEscapeReport, formatEscapeReport } from "../escape-rate.js";
import { blockingSleep, retryOnRateLimit } from "../rate-limit-retry.js";

const FLAGS = ["--days", "--since", "--until", "--ref", "--json"] as const;
assertKnownFlags(FLAGS);

function parseDate(flag: string, value: string): Date {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) { console.error(`${flag}: not a date: ${value}`); process.exit(2); }
  return d;
}

function glab(path: string): unknown {
  return JSON.parse(execFileSync("glab", ["api", path], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }));
}

// A run reads a few hundred pages, so one HTTP 429 must not end it (GitLab #2249); a limit that does not clear still does.
const glabWithBackoff = (path: string): unknown => retryOnRateLimit(() => glab(path), path, { sleep: blockingSleep, onRetry: (s) => console.error(`escape-rate: GitLab answered 429 (rate limit); retrying in ${s} s`) });

const now = new Date();
const until = parseDate("--until", arg("--until") ?? now.toISOString());
const days = Number(arg("--days") ?? 30);
if (!Number.isFinite(days) || days <= 0) { console.error(`--days: not a positive number: ${arg("--days")}`); process.exit(2); }
const sinceFlag = arg("--since");
const since = sinceFlag ? parseDate("--since", sinceFlag) : new Date(until.getTime() - days * 86_400_000);
const ref = arg("--ref") ?? "origin/main";

try {
  const report = collectEscapeReport({
    api: glabWithBackoff,
    mergeCount: (from, to, r) => Number(execFileSync("git", ["rev-list", "--merges", "--first-parent", "--count", `--since=${from.toISOString()}`, `--until=${to.toISOString()}`, r], { encoding: "utf8" }).trim()),
  }, since, until, now, ref);
  if (process.argv.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else for (const line of formatEscapeReport(report)) console.log(line);
} catch (e) {
  console.error(`escape-rate: could not read GitLab or git, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

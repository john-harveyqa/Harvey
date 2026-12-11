import "./sync-stdio.js";
// Escape rate: how often a defect reaches main (GitLab #1922). Computed from GitLab and git at run
// time; nothing is stored.
//
//   tools/harvey-tsx src/cli/escape-rate.ts [--days N | --since ISO] [--until ISO] [--ref origin/main] [--json]
//                                           [--ci auto|gitlab|github] [--github-since ISO] [--github-repo owner/name]
//
// Defaults: the last 30 days, ref origin/main (run `git fetch origin main` first for fresh merges).
//
// RED HOURS: only ref=main, source=push pipelines count (GitLab #1858); schedule pipelines never do.
// Since GitLab #2726 main's checks run in the GitHub `ci` workflow: `--ci auto` (the default) counts the GitLab
// pipelines up to the first GitHub run of main and the GitHub runs after it (`--github-since` names that
// instant when it is known; otherwise it is found from the window), `--ci gitlab` or `--ci github` reads one
// host. Only the window and its 7-day lookback are listed from GitHub, so the run count is bounded by the window. GitHub is read with `gh`, which must be logged in. The printed report says how many of each were read.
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
// FOUND BEFORE MERGE (GitLab #2829): a `Found-before-merge: !N or PR #N (the review)` line, honoured only when that change merged and the issue was created no later than its merge, puts the issue in its own count, outside the traced bugs; a refused declaration is printed with why.
//
// TRACED BUGS: issues labelled `bug`, created in the window, whose description or notes carry the
// line-anchored trace `Introduced-by: !<MR iid>` or `Introduced-by: PR #<GitHub pull request>` (or `none`) and
// `Should-have-caught: pipeline|acceptance-verifier|defect-review|none`. The MR must exist and be
// merged to count as traced. Issues with no Introduced-by line are listed as untraced, not guessed.
//
// Exit: 0 reported; 2 bad flags; 1 GitLab, GitHub or git unreachable, or a rate limit that did not clear within the
// retries (nothing is reported from partial data).
import { execFileSync } from "node:child_process";
import { arg, assertKnownFlags } from "./args.js";
import { collectEscapeReport, formatEscapeReport, type RedSource } from "../escape-rate.js";
import { GITHUB_REPO, githubApi } from "../github-read.js";
import { blockingSleep, retryOnRateLimit } from "../rate-limit-retry.js";

const FLAGS = ["--days", "--since", "--until", "--ref", "--json", "--ci", "--github-since", "--github-repo"] as const;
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
const ci = arg("--ci") ?? "auto";
if (ci !== "auto" && ci !== "gitlab" && ci !== "github") { console.error(`--ci: not auto, gitlab or github: ${ci}`); process.exit(2); }
const githubSinceFlag = arg("--github-since");
const githubSince = githubSinceFlag ? parseDate("--github-since", githubSinceFlag) : undefined;
const githubRepo = arg("--github-repo") ?? GITHUB_REPO;
if (!/^[\w.-]+\/[\w.-]+$/.test(githubRepo)) { console.error(`--github-repo: not owner/name: ${githubRepo}`); process.exit(2); }

try {
  const report = collectEscapeReport({
    api: glabWithBackoff,
    mergeCount: (from, to, r) => Number(execFileSync("git", ["rev-list", "--merges", "--first-parent", "--count", `--since=${from.toISOString()}`, `--until=${to.toISOString()}`, r], { encoding: "utf8" }).trim()),
    github: { repo: githubRepo, api: githubApi },
  }, since, until, now, ref, { redSource: ci as RedSource, githubSince });
  if (process.argv.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else for (const line of formatEscapeReport(report)) console.log(line);
} catch (e) {
  console.error(`escape-rate: could not read GitLab, GitHub or git, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

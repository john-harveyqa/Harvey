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
// disclosed); a still-red main runs to the end of the window and is flagged. Finish time is the
// API's updated_at. The pipelines of the 7 days before the window are read so main's state at the
// window's start is known; intervals are clipped to the window. A push pipeline's job list is not
// read, so a push pipeline without `light:verify` would count by its own status.
//
// MERGES: merge commits reachable from --ref in the window (`git rev-list --merges`).
//
// TRACED BUGS: issues labelled `bug`, created in the window, whose description or notes carry the
// line-anchored trace `Introduced-by: !<MR iid>` (or `none`) and
// `Should-have-caught: pipeline|acceptance-verifier|defect-review|none`. The MR must exist and be
// merged to count as traced. Issues with no Introduced-by line are listed as untraced, not guessed.
//
// Exit: 0 reported; 2 bad flags; 1 GitLab or git unreachable (nothing is reported from partial data).
import { execFileSync } from "node:child_process";
import { arg, assertKnownFlags } from "./args.js";
import { buildEscapeReport, formatEscapeReport, type BugIssue, type PipelineRow } from "../escape-rate.js";

const FLAGS = ["--days", "--since", "--until", "--ref", "--json"] as const;
assertKnownFlags(FLAGS);

const LOOKBACK_MS = 7 * 86_400_000;
const PAGE = 100;

function parseDate(flag: string, value: string): Date {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) { console.error(`${flag}: not a date: ${value}`); process.exit(2); }
  return d;
}

function glab<T>(path: string): T {
  return JSON.parse(execFileSync("glab", ["api", path], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })) as T;
}

function allPages<T>(path: string): T[] {
  const out: T[] = [];
  for (let page = 1; ; page++) {
    const rows = glab<T[]>(`${path}${path.includes("?") ? "&" : "?"}per_page=${PAGE}&page=${page}`);
    out.push(...rows);
    if (rows.length < PAGE) return out;
  }
}

const now = new Date();
const until = parseDate("--until", arg("--until") ?? now.toISOString());
const days = Number(arg("--days") ?? 30);
if (!Number.isFinite(days) || days <= 0) { console.error(`--days: not a positive number: ${arg("--days")}`); process.exit(2); }
const sinceFlag = arg("--since");
const since = sinceFlag ? parseDate("--since", sinceFlag) : new Date(until.getTime() - days * 86_400_000);
const ref = arg("--ref") ?? "origin/main";

try {
  const pipelines = allPages<PipelineRow>(`projects/:id/pipelines?ref=main&source=push&updated_after=${new Date(since.getTime() - LOOKBACK_MS).toISOString()}&updated_before=${until.toISOString()}`);
  const mergeCount = Number(execFileSync("git", ["rev-list", "--merges", "--count", `--since=${since.toISOString()}`, `--until=${until.toISOString()}`, ref], { encoding: "utf8" }).trim());
  const issues = allPages<{ iid: number; title: string; description: string | null }>(`projects/:id/issues?labels=bug&scope=all&created_after=${since.toISOString()}&created_before=${until.toISOString()}`);
  const bugs: BugIssue[] = issues.map((i) => {
    const notes = allPages<{ body: string; system: boolean }>(`projects/:id/issues/${i.iid}/notes?sort=asc&order_by=created_at`).filter((n) => !n.system).map((n) => n.body);
    return { iid: i.iid, title: i.title, texts: [i.description ?? "", ...notes] };
  });
  const merged = new Map<number, boolean>();
  for (const b of bugs) {
    for (const m of b.texts.join("\n").matchAll(/^\s*Introduced-by:\s*!(\d+)\s*$/gim)) {
      const iid = Number(m[1]);
      if (merged.has(iid)) continue;
      try { merged.set(iid, glab<{ state: string }>(`projects/:id/merge_requests/${iid}`).state === "merged"); } catch (e) { if (!/404/.test(String(e))) throw e; merged.set(iid, false); }
    }
  }
  const report = buildEscapeReport({ pipelines, mergeCount, bugs, mrMerged: (iid) => merged.get(iid) === true }, since, until, now, ref);
  if (process.argv.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else for (const line of formatEscapeReport(report)) console.log(line);
} catch (e) {
  console.error(`escape-rate: could not read GitLab or git, so nothing is reported: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}

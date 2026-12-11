// Escape rate (GitLab #1922): how often a defect reaches main, computed at run time from GitLab
// and git. Nothing here is stored; a caller supplies the data (the CLI reads it, tests replay
// recorded API responses).
//
// RED HOURS. Only pipelines with ref=main AND source=push count (GitLab #1858): schedule runs such
// as dependency:renovate carry no verify job and read as green main. Pipelines are ordered by the
// time they finished: `finished_at` when the caller has read it (the list endpoint omits it, and
// one request per pipeline is an N+1, so the CLI reads it only for the pipelines that bound an
// interval), else the list's `updated_at` (a terminal pipeline is not touched afterwards; MEASURED
// 2026-11-16 on pipeline 3041898027: the two differ by 10 ms). A
// `failed` push pipeline starts a red interval at its finish time when main is not already red;
// the next `success` push pipeline ends it at its own finish time. `canceled` and `skipped`
// pipelines ran no verdict, so they neither start nor end red; they are counted, not hidden.
// Pipelines still running do not end red either. A red interval still open at the window's end is
// clipped to the end (or now) and flagged. Intervals are clipped to the window, and the caller
// should fetch a lookback before the window so main's state at its start is known.
//
// GITHUB ACTIONS (GitLab #2726). Main's push checks moved to the `ci` workflow of the GitHub repository, so
// red hours read that workflow's runs of main with event=push, mapped onto the same rows: `success` is
// success, `failure` and `timed_out` are failed, `cancelled`, `skipped`, `neutral`, `stale` and
// `action_required` ran no verdict, and a run still queued or in progress is running; a run finishes when
// its `updated_at` says (a completed run is not touched afterwards). A GitHub run that never started
// (`startup_failure`) is an infrastructure failure. A runner lost mid-run is a failed job like any other
// there, so it counts as red: only startup_failure is told apart. Both hosts are read in `auto` mode: the
// GitLab pipelines count up to the first GitHub run of main, the GitHub runs from then on, so a window that
// spans the move is measured on each side by the host that gated main then, never twice. The two-host
// overlap while GitLab still ran its own checks is not counted from the GitLab side. `gitlab` and `github`
// read one host only.
//
// INFRASTRUCTURE FAILURES. A `failed` push pipeline whose failed jobs ALL carry an infrastructure
// `failure_reason` (INFRA_REASONS) says nothing about the code on main, so it is not red: it
// neither starts nor ends an interval and is reported separately with its reasons, when it finished
// inside the window (the lookback is read for state, not for this list; GitLab #1928). A failed
// pipeline with no readable failed job, or any job that failed for another reason, counts as red.

const PUSH_SOURCE = "push";
const CHECKS = ["pipeline", "acceptance-verifier", "defect-review", "none"] as const;
type Check = (typeof CHECKS)[number];

export interface PipelineRow {
  id: number; ref: string; source: string; status: string; created_at: string; updated_at: string;
  /** Read per pipeline by collectEscapeReport; absent from the list endpoint. */
  finished_at?: string | null;
  /** `failure_reason` of each failed job, read by collectEscapeReport for failed pipelines only. */
  failure_reasons?: string[];
}
interface RedInterval { start: string; end: string; hours: number; openAtEnd: boolean; failedPipelineId: number; recoveredByPipelineId: number | null }
interface RedReport {
  hours: number;
  intervals: RedInterval[];
  pushPipelines: number;
  excluded: { notMainPush: number; canceledOrSkipped: number; inProgress: number };
  infraFailures: { id: number; reasons: string[] }[];
  /** Which host's pipelines were read (GitLab #2726): the cut-over is the creation time of main's first GitHub run, or null when none was read. */
  sources?: { mode: RedSource; gitlab: number; github: number; gitlabAfterCutover: number; cutover: string | null };
}
export type RedSource = "auto" | "gitlab" | "github";

/** One run of the GitHub `ci` workflow, trimmed to what is read (`actions/workflows/ci.yml/runs`). */
export interface GithubRun { id: number; head_branch: string | null; event: string; status: string; conclusion: string | null; created_at: string; updated_at: string }

const GITHUB_NO_VERDICT = new Set(["cancelled", "skipped", "neutral", "stale", "action_required"]);
/** A GitHub run as the row computeRed reads; the run's own head_branch and event are kept so a run of another branch or event is excluded there. */
export function githubRunToRow(run: GithubRun): PipelineRow {
  const done = run.status === "completed";
  const status = !done ? "running" : run.conclusion === "success" ? "success" : run.conclusion === "failure" || run.conclusion === "timed_out" || run.conclusion === "startup_failure" ? "failed" : GITHUB_NO_VERDICT.has(run.conclusion ?? "") ? "canceled" : "running";
  return {
    id: run.id, ref: run.head_branch ?? "", source: run.event, status, created_at: run.created_at, updated_at: run.updated_at, finished_at: done ? run.updated_at : null,
    ...(status === "failed" ? { failure_reasons: [run.conclusion === "startup_failure" ? "startup_failure" : "script_failure"] } : {}),
  };
}

// GitLab job failure_reason values (and GitHub's `startup_failure`) that describe the runner, scheduler or quota rather than the
// code under test. job_execution_timeout and script_failure are NOT here: a hang or a failing
// script is a code signal.
const INFRA_REASONS = new Set([
  "runner_system_failure", "stuck_or_timeout_failure", "stuck_pending_no_matching_runners", "no_matching_runners", "runner_unsupported",
  "scheduler_failure", "data_integrity_failure", "api_failure", "job_token_expired", "ci_quota_exceeded", "failed_to_pull_image", "startup_failure",
]);
const infraOnly = (reasons: readonly string[] | undefined): boolean => !!reasons && reasons.length > 0 && reasons.every((r) => INFRA_REASONS.has(r));

const TERMINAL_NO_VERDICT = new Set(["canceled", "cancelled", "skipped", "manual"]);
const hoursBetween = (a: number, b: number): number => (b - a) / 3_600_000;

export function computeRed(rows: readonly PipelineRow[], windowStart: Date, windowEnd: Date, now: Date, ref = "main"): RedReport {
  const excluded = { notMainPush: 0, canceledOrSkipped: 0, inProgress: 0 };
  const infraFailures: { id: number; reasons: string[] }[] = [];
  const verdicts: { id: number; at: number; ok: boolean }[] = [];
  let pushPipelines = 0;
  const lo = windowStart.getTime();
  const hi = Math.min(windowEnd.getTime(), now.getTime());
  for (const row of rows) {
    if (row.ref !== ref || row.source !== PUSH_SOURCE) { excluded.notMainPush++; continue; }
    pushPipelines++;
    const at = Date.parse(row.finished_at ?? row.updated_at);
    if (row.status === "success") verdicts.push({ id: row.id, at, ok: true });
    else if (row.status === "failed" && infraOnly(row.failure_reasons)) { if (at >= lo && at <= hi) infraFailures.push({ id: row.id, reasons: [...new Set(row.failure_reasons)] }); }
    else if (row.status === "failed") verdicts.push({ id: row.id, at, ok: false });
    else if (TERMINAL_NO_VERDICT.has(row.status)) excluded.canceledOrSkipped++;
    else excluded.inProgress++;
  }
  verdicts.sort((a, b) => a.at - b.at || a.id - b.id);
  const intervals: RedInterval[] = [];
  const close = (start: number, end: number, openAtEnd: boolean, failedId: number, recoveredBy: number | null): void => {
    const s = Math.max(start, lo), e = Math.min(end, hi);
    if (e <= s) return;
    intervals.push({ start: new Date(s).toISOString(), end: new Date(e).toISOString(), hours: hoursBetween(s, e), openAtEnd, failedPipelineId: failedId, recoveredByPipelineId: recoveredBy });
  };
  let open: { at: number; id: number } | undefined;
  for (const v of verdicts) {
    if (!v.ok && !open) open = { at: v.at, id: v.id };
    else if (v.ok && open) { close(open.at, v.at, false, open.id, v.id); open = undefined; }
  }
  if (open) close(open.at, hi, true, open.id, null);
  return { hours: intervals.reduce((n, i) => n + i.hours, 0), intervals, pushPipelines, excluded, infraFailures };
}

// Trace convention on a bug issue (description or any note), one per line, line-anchored:
//   Introduced-by: !<merge request iid> | PR #<GitHub pull request number> | none | unknown        (`not traced` reads as `unknown`)
//   Should-have-caught: pipeline | acceptance-verifier | defect-review | none
// Either value may be followed by one parenthesised reason, which is kept (GitLab #2249):
//   Introduced-by: none (pre-existing)      Introduced-by: !453 (found before merge)
// `!N` names a merged GitLab merge request, `PR #N` a merged pull request of the GitHub repository (GitLab #2726); both
// forms are read, since the bugs already filed name merge requests and new ones name pull requests.
// `none` says no merged change introduced the defect; `unknown` says nobody traced it. Anything else after the
// keyword, text after the closing parenthesis included, is reported as malformed, never read as traced.
// Later text wins over earlier (description first, then notes oldest to newest).
//
// FOUND BEFORE MERGE (GitLab #2829). A bug a review caught before the introducing change merged, accepted as a follow-up, is
// not an escape. The issue says so with a third line, `Found-before-merge: !<MR iid> | PR #<number> (<the review that caught it>)`;
// the parenthesised reason is required, since it is what ties the declaration to a review. The declaration is honoured only when
// the named change is the one the Introduced-by line names (`!60` and `PR #60` are different changes), it merged, AND the issue was created no later than that merge; otherwise it is refused, reported with the reason
// and the issue is traced by its Introduced-by line like any other. An honoured one is counted apart from traced escapes.
interface Trace {
  foundBeforeMerge?: number | { pr: number }; foundBeforeMergeReason?: string;
  introducedBy?: number | { pr: number } | "none" | "unknown"; introducedByReason?: string;
  shouldHaveCaught?: Check; shouldHaveCaughtReason?: string;
  malformed: string[];
}

/** `value` is the text after the colon: a keyword, then optionally ` (reason)`. A value whose parentheses do not form one group that ends the line comes back whole, so it matches no keyword. Linear: no regular expression backtracks over the text. */
function splitReason(value: string): { word: string; reason?: string } {
  const open = value.indexOf("(");
  if (open < 0) return { word: value.trim() };
  const group = value.slice(open);
  let depth = 0;
  for (let i = 0; i < group.length; i++) {
    if (group[i] === "(") depth++;
    else if (group[i] === ")" && --depth === 0 && i < group.length - 1) return { word: value.trim() };
  }
  const reason = group.slice(1, -1).trim();
  if (depth !== 0 || !group.endsWith(")") || reason === "") return { word: value.trim() };
  return { word: value.slice(0, open).trim(), reason };
}

/** A line longer than this is never a trace written by hand; it is matched only for its keyword and reported cut. */
const MAX_TRACE_LINE = 2000;
const TRACE_KEY = /^\s*(Introduced-by|Should-have-caught|Found-before-merge):/i;

export function parseTrace(texts: readonly string[]): Trace {
  const trace: Trace = { malformed: [] };
  for (const text of texts) {
    for (const line of text.split(/\r?\n/)) {
      const key = TRACE_KEY.exec(line);
      if (!key) continue;
      const keyword = key[1]?.toLowerCase();
      const introduced = keyword === "introduced-by";
      if (keyword === "found-before-merge") {
        const value = line.slice(key[0].length).trim();
        const { word, reason } = value.length > MAX_TRACE_LINE ? { word: value, reason: undefined } : splitReason(value);
        const mr = /^!(\d+)$/.exec(word);
        const pr = /^PR\s+#(\d+)$/i.exec(word);
        if ((!mr && !pr) || reason === undefined) { trace.malformed.push(`Found-before-merge: ${value.length > MAX_TRACE_LINE ? `${value.slice(0, 80)}... (${value.length} characters)` : value}`); continue; }
        trace.foundBeforeMerge = mr ? Number(mr[1]) : { pr: Number(pr?.[1]) };
        trace.foundBeforeMergeReason = reason;
        continue;
      }
      const value = line.slice(key[0].length).trim();
      if (value.length > MAX_TRACE_LINE) { trace.malformed.push(`${introduced ? "Introduced-by" : "Should-have-caught"}: ${value.slice(0, 80)}... (${value.length} characters)`); continue; }
      const { word, reason } = splitReason(value);
      if (introduced) {
        const lower = word.toLowerCase();
        const mr = /^!(\d+)$/.exec(word);
        const pr = /^PR\s+#(\d+)$/i.exec(word);
        const origin = mr ? Number(mr[1]) : pr ? { pr: Number(pr[1]) } : lower === "none" ? "none" : lower === "unknown" || lower === "not traced" ? "unknown" : undefined;
        if (origin === undefined) { trace.malformed.push(`Introduced-by: ${value}`); continue; }
        trace.introducedBy = origin;
        if (reason !== undefined) trace.introducedByReason = reason; else delete trace.introducedByReason;
      } else if ((CHECKS as readonly string[]).includes(word.toLowerCase())) {
        trace.shouldHaveCaught = word.toLowerCase() as Check;
        if (reason !== undefined) trace.shouldHaveCaughtReason = reason; else delete trace.shouldHaveCaughtReason;
      } else trace.malformed.push(`Should-have-caught: ${value}`);
    }
  }
  return trace;
}

/** `createdAt` is the issue's creation time, read for a Found-before-merge declaration. */
interface BugIssue { iid: number; title: string; texts: string[]; createdAt?: string }
/** When the named change merged, if it did (ISO time), for the Found-before-merge check. */
interface MergeTimes { mr(iid: number): string | undefined; pr(number: number): string | undefined }
interface BugReport {
  bugIssues: number;
  traced: number;
  byCheck: Record<Check | "unrecorded", number>;
  notFromMergedChange: number[];
  /** `Introduced-by: unknown`: someone looked and could not name the introducing change. Not the same as `untraced`. */
  unknownOrigin: number[];
  untraced: number[];
  /** The parenthesised reason on an `Introduced-by` line, for the issues that wrote one. */
  introducedByReasons: { iid: number; reason: string }[];
  malformed: { iid: number; lines: string[] }[];
  /** `mr` is the GitLab merge request iid, or null when the trace names a GitHub pull request, whose number is `pr`. */
  tracedIssues: { iid: number; mr: number | null; pr: number | null; shouldHaveCaught: Check | "unrecorded" }[];
  /** Issues whose Found-before-merge declaration was honoured: counted apart, never as an escape or in `traced`. */
  foundBeforeMerge: { iid: number; mr: number | null; pr: number | null; reason: string }[];
  /** Declarations not honoured, each with its reason; such an issue is traced by its Introduced-by line instead. */
  foundBeforeMergeRefused: { iid: number; reason: string }[];
}

/** `mrMerged(iid)` answers whether that merge request exists and is merged; `prMerged(number)` the same for a GitHub pull request. */
export function summarizeBugs(issues: readonly BugIssue[], mrMerged: (iid: number) => boolean, prMerged: (number: number) => boolean = () => false, mergedAt?: MergeTimes): BugReport {
  const report: BugReport = { bugIssues: issues.length, traced: 0, byCheck: { pipeline: 0, "acceptance-verifier": 0, "defect-review": 0, none: 0, unrecorded: 0 }, notFromMergedChange: [], unknownOrigin: [], untraced: [], introducedByReasons: [], malformed: [], tracedIssues: [], foundBeforeMerge: [], foundBeforeMergeRefused: [] };
  for (const issue of issues) {
    const trace = parseTrace(issue.texts);
    if (trace.malformed.length) report.malformed.push({ iid: issue.iid, lines: trace.malformed });
    if (trace.introducedByReason !== undefined) report.introducedByReasons.push({ iid: issue.iid, reason: trace.introducedByReason });
    const declared = trace.foundBeforeMerge;
    if (declared !== undefined) {
      const label = typeof declared === "number" ? `!${declared}` : `PR #${declared.pr}`;
      const merged = typeof declared === "number" ? mrMerged(declared) : prMerged(declared.pr);
      const at = merged ? (typeof declared === "number" ? mergedAt?.mr(declared) : mergedAt?.pr(declared.pr)) : undefined;
      const created = issue.createdAt === undefined ? NaN : Date.parse(issue.createdAt);
      const mergedTime = at === undefined ? NaN : Date.parse(at);
      const intro = trace.introducedBy;
      const sameChange = typeof declared === "number" ? intro === declared : typeof intro === "object" && intro.pr === declared.pr;
      const introLabel = intro === undefined ? "no Introduced-by line" : typeof intro === "object" ? `Introduced-by: PR #${intro.pr}` : `Introduced-by: ${typeof intro === "number" ? `!${intro}` : intro}`;
      const refusal = !sameChange ? `Found-before-merge names ${label} but the issue has ${introLabel}; it must name the same change as the Introduced-by line`
        : !merged ? `${label} is not a merged change`
        : Number.isNaN(created) || Number.isNaN(mergedTime) ? `the issue's creation time or the merge time of ${label} was not read`
        : created > mergedTime ? `the issue was created at ${issue.createdAt}, after ${label} merged at ${at}, so nothing shows a review caught it first`
        : undefined;
      if (refusal === undefined) { report.foundBeforeMerge.push({ iid: issue.iid, mr: typeof declared === "number" ? declared : null, pr: typeof declared === "number" ? null : declared.pr, reason: trace.foundBeforeMergeReason ?? "" }); continue; }
      report.foundBeforeMergeRefused.push({ iid: issue.iid, reason: refusal });
    }
    if (trace.introducedBy === undefined) { report.untraced.push(issue.iid); continue; }
    if (trace.introducedBy === "unknown") { report.unknownOrigin.push(issue.iid); continue; }
    const origin = trace.introducedBy;
    if (origin === "none" || !(typeof origin === "number" ? mrMerged(origin) : prMerged(origin.pr))) { report.notFromMergedChange.push(issue.iid); continue; }
    const check = trace.shouldHaveCaught ?? "unrecorded";
    report.traced++;
    report.byCheck[check]++;
    report.tracedIssues.push({ iid: issue.iid, mr: typeof origin === "number" ? origin : null, pr: typeof origin === "number" ? null : origin.pr, shouldHaveCaught: check });
  }
  return report;
}

export interface EscapeSource {
  /** One GitLab REST GET (`projects/:id/...`); throws an error naming the HTTP status on failure. */
  api(path: string): unknown;
  /** Merge commits on the first-parent line of `ref` in the window. */
  mergeCount(since: Date, until: Date, ref: string): number;
  /** One GitHub REST GET of the repository named in `repo` (`repos/<repo>/...`), for the Actions runs of main and the pull requests a trace names; throws on failure (GitLab #2726). */
  github?: { repo: string; api(path: string): unknown };
}

const PAGE = 100;
const LOOKBACK_MS = 7 * 86_400_000;

function allPages<T>(src: Pick<EscapeSource, "api">, path: string): T[] {
  const out: T[] = [];
  for (let page = 1; ; page++) {
    const rows = src.api(`${path}${path.includes("?") ? "&" : "?"}per_page=${PAGE}&page=${page}`) as T[];
    out.push(...rows);
    if (rows.length < PAGE) return out;
  }
}

interface CollectOptions {
  /** Which host's pipelines give main's red hours; default `auto` (see GITHUB ACTIONS above). Without `src.github`, `auto` reads GitLab only. */
  redSource?: RedSource;
  /** The instant main's checks moved to GitHub. Default: found from one query for runs created before the lookback, else the earliest run inside it. */
  githubSince?: Date;
}
/** GitHub returns at most this many results for a listing filtered by branch, event or creation time. */
const GITHUB_LIST_CAP = 1000;

/**
 * Main's push runs of the GitHub `ci` workflow created in [lookbackStart, until] (a bounded listing, so the cap is
 * reached only by a window of about a thousand pushes), and the instant the GitLab pipelines stop counting: --github-since
 * when given; else lookbackStart when one query for runs created before it finds any (the move is older than the
 * lookback, so every GitLab pipeline read is after it); else the earliest run read.
 */
function readGithubRuns(gh: NonNullable<EscapeSource["github"]>, lookbackStart: Date, until: Date, githubSince: Date | undefined): { runs: GithubRun[]; cutover: Date | null } {
  const lower = githubSince && githubSince.getTime() > lookbackStart.getTime() ? githubSince : lookbackStart;
  const base = `repos/${gh.repo}/actions/workflows/ci.yml/runs?branch=main&event=push`;
  const runs: GithubRun[] = [];
  // A --github-since after the window's end leaves no GitHub run in it, and GitHub answers a reversed range with every run, so it is not asked.
  if (lower.getTime() > until.getTime()) return { runs, cutover: githubSince ?? null };
  const range = encodeURIComponent(`${lower.toISOString()}..${until.toISOString()}`);
  for (let page = 1; ; page++) {
    const read = gh.api(`${base}&created=${range}&per_page=${PAGE}&page=${page}`) as { workflow_runs: GithubRun[] };
    runs.push(...read.workflow_runs);
    if (read.workflow_runs.length < PAGE) break;
    if (runs.length >= GITHUB_LIST_CAP) throw new Error(`GitHub lists at most ${GITHUB_LIST_CAP} runs per query and the window and its lookback hold that many runs of main; narrow it with --days or --since`);
  }
  if (githubSince) return { runs, cutover: githubSince };
  const before = gh.api(`${base}&created=${encodeURIComponent(`<${lookbackStart.toISOString()}`)}&per_page=1`) as { total_count: number };
  if (before.total_count > 0) return { runs, cutover: lookbackStart };
  const first = runs.reduce<number | null>((lo, r) => { const at = Date.parse(r.created_at); return lo === null || at < lo ? at : lo; }, null);
  return { runs, cutover: first === null ? null : new Date(first) };
}

/** Reads everything the report needs through `src`, so the shipping path is testable from recorded responses. */
export function collectEscapeReport(src: EscapeSource, since: Date, until: Date, now: Date, ref: string, options: CollectOptions = {}): EscapeReport {
  const mode = options.redSource ?? "auto";
  if (mode === "github" && !src.github) throw new Error("--ci github needs a GitHub read, and none was given");
  const lookbackStart = new Date(since.getTime() - LOOKBACK_MS);
  const github = mode !== "gitlab" && src.github ? readGithubRuns(src.github, lookbackStart, until, options.githubSince) : { runs: [], cutover: null };
  const cutover = github.cutover;
  const listed = mode === "github" ? [] : allPages<PipelineRow>(src, `projects/:id/pipelines?ref=main&source=push&updated_after=${lookbackStart.toISOString()}&updated_before=${until.toISOString()}`);
  const pipelines = cutover === null ? listed : listed.filter((row) => Date.parse(row.updated_at) < cutover.getTime());
  for (const row of pipelines) {
    if (row.status === "failed") row.failure_reasons = allPages<{ failure_reason: string | null }>(src, `projects/:id/pipelines/${row.id}/jobs?scope[]=failed`).map((j) => j.failure_reason ?? "unknown");
  }
  const byId = new Map(pipelines.map((p) => [p.id, p]));
  // The same bounds the GitLab listing asks for: updated inside the lookback and the window.
  const githubRows = github.runs.map(githubRunToRow).filter((row) => Date.parse(row.updated_at) >= lookbackStart.getTime() && Date.parse(row.updated_at) <= until.getTime());
  const rows = [...pipelines, ...githubRows];
  for (const interval of computeRed(rows, since, until, now).intervals) {
    for (const id of [interval.failedPipelineId, interval.recoveredByPipelineId]) {
      const row = id === null ? undefined : byId.get(id);
      if (row) row.finished_at = (src.api(`projects/:id/pipelines/${row.id}`) as { finished_at: string | null }).finished_at;
    }
  }
  const { bugs, mrMerged, prMerged, mergedAt } = readBugIssues(src, since, until);
  const report = buildEscapeReport({ pipelines: rows, mergeCount: src.mergeCount(since, until, ref), bugs, mrMerged, prMerged, mergedAt }, since, until, now, ref);
  report.red.sources = { mode, gitlab: pipelines.length, github: githubRows.length, gitlabAfterCutover: listed.length - pipelines.length, cutover: cutover?.toISOString() ?? null };
  return report;
}

/** The `bug` issues created in the window with their non-system notes, and whether each introducing MR merged. The review replay set (GitLab #1923) reads escapes through this too. */
export function readBugIssues(src: Pick<EscapeSource, "api" | "github">, since: Date, until: Date): { bugs: BugIssue[]; mrMerged: (iid: number) => boolean; prMerged: (number: number) => boolean; mergedAt: MergeTimes } {
  const issues = allPages<{ iid: number; title: string; description: string | null; created_at?: string }>(src, `projects/:id/issues?labels=bug&scope=all&created_after=${since.toISOString()}&created_before=${until.toISOString()}`);
  const bugs: BugIssue[] = issues.map((i) => {
    const notes = allPages<{ body: string; system: boolean }>(src, `projects/:id/issues/${i.iid}/notes?sort=asc&order_by=created_at`).filter((n) => !n.system).map((n) => n.body);
    return { iid: i.iid, title: i.title, texts: [i.description ?? "", ...notes], createdAt: i.created_at };
  });
  const merged = new Map<number, boolean>();
  const mrAt = new Map<number, string>();
  const prsMerged = new Map<number, boolean>();
  const prAt = new Map<number, string>();
  const check = (bug: BugIssue, origin: number | { pr: number } | "none" | "unknown" | undefined): void => {
    if (typeof origin === "object") {
      const gh = src.github;
      if (!gh) throw new Error(`#${bug.iid} names GitHub pull request #${origin.pr} as the introducing change, and no GitHub read was given to check that it merged`);
      if (prsMerged.has(origin.pr)) return;
      try {
        const pull = gh.api(`repos/${gh.repo}/pulls/${origin.pr}`) as { merged?: boolean; merged_at?: string | null };
        prsMerged.set(origin.pr, pull.merged === true);
        if (pull.merged_at) prAt.set(origin.pr, pull.merged_at);
      } catch (e) { if (!/\bHTTP 404\b/.test(String(e))) throw e; prsMerged.set(origin.pr, false); }
      return;
    }
    if (typeof origin !== "number" || merged.has(origin)) return;
    try {
      const mr = src.api(`projects/:id/merge_requests/${origin}`) as { state: string; merged_at?: string | null };
      merged.set(origin, mr.state === "merged");
      if (mr.merged_at) mrAt.set(origin, mr.merged_at);
    } catch (e) { if (!/\bHTTP 404\b/.test(String(e))) throw e; merged.set(origin, false); }
  };
  for (const bug of bugs) {
    const trace = parseTrace(bug.texts);
    check(bug, trace.foundBeforeMerge);
    check(bug, trace.introducedBy);
  }
  return { bugs, mrMerged: (iid) => merged.get(iid) === true, prMerged: (n) => prsMerged.get(n) === true, mergedAt: { mr: (iid) => mrAt.get(iid), pr: (n) => prAt.get(n) } };
}

interface EscapeData { pipelines: PipelineRow[]; mergeCount: number; bugs: BugIssue[]; mrMerged: (iid: number) => boolean; prMerged?: (number: number) => boolean; mergedAt?: MergeTimes }
interface EscapeReport { since: string; until: string; ref: string; mergeCount: number; red: RedReport; bugs: BugReport }

export function buildEscapeReport(data: EscapeData, since: Date, until: Date, now: Date, ref: string): EscapeReport {
  return { since: since.toISOString(), until: until.toISOString(), ref, mergeCount: data.mergeCount, red: computeRed(data.pipelines, since, until, now), bugs: summarizeBugs(data.bugs, data.mrMerged, data.prMerged, data.mergedAt) };
}

export function formatEscapeReport(r: EscapeReport): string[] {
  const lines = [
    `Escape rate ${r.since} .. ${r.until} on ${r.ref}`,
    `  main red: ${r.red.hours.toFixed(1)} h over ${r.red.intervals.length} interval(s), from ${r.red.pushPipelines} source=push pipeline(s) (excluded: ${r.red.excluded.notMainPush} not main push, ${r.red.excluded.canceledOrSkipped} canceled/skipped, ${r.red.excluded.inProgress} still running)`,
  ];
  const src = r.red.sources;
  if (src) lines.push(`  main red read from: ${src.mode}; ${src.gitlab} GitLab pipeline(s)${src.cutover ? ` before the checks moved to GitHub at ${src.cutover}` : ""}, ${src.github} GitHub run(s)${src.gitlabAfterCutover ? `, ${src.gitlabAfterCutover} GitLab pipeline(s) after the move not counted (GitHub's runs gate main from then)` : ""}`);
  if (r.red.infraFailures.length) lines.push(`  infrastructure-only failures, not counted as red: ${r.red.infraFailures.map((f) => `${f.id} (${f.reasons.join(", ")})`).join("; ")}`);
  for (const i of r.red.intervals) lines.push(`    ${i.start} .. ${i.end} ${i.hours.toFixed(1)} h, first failed pipeline ${i.failedPipelineId}, ${i.recoveredByPipelineId === null ? "STILL RED at window end" : `recovered by pipeline ${i.recoveredByPipelineId}`}`);
  lines.push(`  merges: ${r.mergeCount}`);
  const b = r.bugs;
  lines.push(`  bug issues created in range: ${b.bugIssues}; traced to a merged change: ${b.traced}; not from a merged change: ${b.notFromMergedChange.length}; not traced (Introduced-by: unknown): ${b.unknownOrigin.length}; untraced (no Introduced-by line): ${b.untraced.length}`);
  lines.push(`  should-have-caught (traced): ${Object.entries(b.byCheck).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  lines.push(`  found before merge (a review caught it; not an escape, not in the traced count): ${b.foundBeforeMerge.length}${b.foundBeforeMerge.length ? ` ${b.foundBeforeMerge.map((f) => `#${f.iid}`).join(" ")}` : ""}`);
  for (const f of b.foundBeforeMerge) lines.push(`    #${f.iid} found before ${f.mr === null ? `PR #${f.pr}` : `!${f.mr}`} merged: ${f.reason}`);
  for (const f of b.foundBeforeMergeRefused) lines.push(`  REFUSED Found-before-merge on #${f.iid}: ${f.reason}`);
  for (const t of b.tracedIssues) lines.push(`    #${t.iid} introduced by ${t.mr === null ? `PR #${t.pr}` : `!${t.mr}`}, should have been caught by: ${t.shouldHaveCaught}`);
  for (const m of b.malformed) lines.push(`  MALFORMED trace line on #${m.iid}: ${m.lines.join(" | ")}`);
  if (b.unknownOrigin.length) lines.push(`  not traced (Introduced-by: unknown): ${b.unknownOrigin.map((n) => `#${n}`).join(" ")}`);
  if (b.untraced.length) lines.push(`  untraced bug issues: ${b.untraced.map((n) => `#${n}`).join(" ")}`);
  return lines;
}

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
}

// GitLab job failure_reason values that describe the runner, scheduler or quota rather than the
// code under test. job_execution_timeout and script_failure are NOT here: a hang or a failing
// script is a code signal.
const INFRA_REASONS = new Set([
  "runner_system_failure", "stuck_or_timeout_failure", "stuck_pending_no_matching_runners", "no_matching_runners", "runner_unsupported",
  "scheduler_failure", "data_integrity_failure", "api_failure", "job_token_expired", "ci_quota_exceeded", "failed_to_pull_image",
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
//   Introduced-by: !<merge request iid> | none | unknown        (`not traced` reads as `unknown`)
//   Should-have-caught: pipeline | acceptance-verifier | defect-review | none
// Either value may be followed by one parenthesised reason, which is kept (GitLab #2249):
//   Introduced-by: none (pre-existing)      Introduced-by: !453 (found before merge)
// `none` says no merged change introduced the defect; `unknown` says nobody traced it. Anything else after the
// keyword, text after the closing parenthesis included, is reported as malformed, never read as traced.
// Later text wins over earlier (description first, then notes oldest to newest).
interface Trace {
  introducedBy?: number | "none" | "unknown"; introducedByReason?: string;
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
const TRACE_KEY = /^\s*(Introduced-by|Should-have-caught):/i;

export function parseTrace(texts: readonly string[]): Trace {
  const trace: Trace = { malformed: [] };
  for (const text of texts) {
    for (const line of text.split(/\r?\n/)) {
      const key = TRACE_KEY.exec(line);
      if (!key) continue;
      const introduced = key[1]?.toLowerCase() === "introduced-by";
      const value = line.slice(key[0].length).trim();
      if (value.length > MAX_TRACE_LINE) { trace.malformed.push(`${introduced ? "Introduced-by" : "Should-have-caught"}: ${value.slice(0, 80)}... (${value.length} characters)`); continue; }
      const { word, reason } = splitReason(value);
      if (introduced) {
        const lower = word.toLowerCase();
        const mr = /^!(\d+)$/.exec(word);
        const origin = mr ? Number(mr[1]) : lower === "none" ? "none" : lower === "unknown" || lower === "not traced" ? "unknown" : undefined;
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

interface BugIssue { iid: number; title: string; texts: string[] }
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
  tracedIssues: { iid: number; mr: number; shouldHaveCaught: Check | "unrecorded" }[];
}

/** `mrMerged(iid)` answers whether that merge request exists and is merged. */
export function summarizeBugs(issues: readonly BugIssue[], mrMerged: (iid: number) => boolean): BugReport {
  const report: BugReport = { bugIssues: issues.length, traced: 0, byCheck: { pipeline: 0, "acceptance-verifier": 0, "defect-review": 0, none: 0, unrecorded: 0 }, notFromMergedChange: [], unknownOrigin: [], untraced: [], introducedByReasons: [], malformed: [], tracedIssues: [] };
  for (const issue of issues) {
    const trace = parseTrace(issue.texts);
    if (trace.malformed.length) report.malformed.push({ iid: issue.iid, lines: trace.malformed });
    if (trace.introducedByReason !== undefined) report.introducedByReasons.push({ iid: issue.iid, reason: trace.introducedByReason });
    if (trace.introducedBy === undefined) { report.untraced.push(issue.iid); continue; }
    if (trace.introducedBy === "unknown") { report.unknownOrigin.push(issue.iid); continue; }
    if (trace.introducedBy === "none" || !mrMerged(trace.introducedBy)) { report.notFromMergedChange.push(issue.iid); continue; }
    const check = trace.shouldHaveCaught ?? "unrecorded";
    report.traced++;
    report.byCheck[check]++;
    report.tracedIssues.push({ iid: issue.iid, mr: trace.introducedBy, shouldHaveCaught: check });
  }
  return report;
}

export interface EscapeSource {
  /** One GitLab REST GET (`projects/:id/...`); throws an error naming the HTTP status on failure. */
  api(path: string): unknown;
  /** Merge commits on the first-parent line of `ref` in the window. */
  mergeCount(since: Date, until: Date, ref: string): number;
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

/** Reads everything the report needs through `src`, so the shipping path is testable from recorded responses. */
export function collectEscapeReport(src: EscapeSource, since: Date, until: Date, now: Date, ref: string): EscapeReport {
  const pipelines = allPages<PipelineRow>(src, `projects/:id/pipelines?ref=main&source=push&updated_after=${new Date(since.getTime() - LOOKBACK_MS).toISOString()}&updated_before=${until.toISOString()}`);
  for (const row of pipelines) {
    if (row.status === "failed") row.failure_reasons = allPages<{ failure_reason: string | null }>(src, `projects/:id/pipelines/${row.id}/jobs?scope[]=failed`).map((j) => j.failure_reason ?? "unknown");
  }
  const byId = new Map(pipelines.map((p) => [p.id, p]));
  for (const interval of computeRed(pipelines, since, until, now).intervals) {
    for (const id of [interval.failedPipelineId, interval.recoveredByPipelineId]) {
      const row = id === null ? undefined : byId.get(id);
      if (row) row.finished_at = (src.api(`projects/:id/pipelines/${row.id}`) as { finished_at: string | null }).finished_at;
    }
  }
  const { bugs, mrMerged } = readBugIssues(src, since, until);
  return buildEscapeReport({ pipelines, mergeCount: src.mergeCount(since, until, ref), bugs, mrMerged }, since, until, now, ref);
}

/** The `bug` issues created in the window with their non-system notes, and whether each introducing MR merged. The review replay set (GitLab #1923) reads escapes through this too. */
export function readBugIssues(src: Pick<EscapeSource, "api">, since: Date, until: Date): { bugs: BugIssue[]; mrMerged: (iid: number) => boolean } {
  const issues = allPages<{ iid: number; title: string; description: string | null }>(src, `projects/:id/issues?labels=bug&scope=all&created_after=${since.toISOString()}&created_before=${until.toISOString()}`);
  const bugs: BugIssue[] = issues.map((i) => {
    const notes = allPages<{ body: string; system: boolean }>(src, `projects/:id/issues/${i.iid}/notes?sort=asc&order_by=created_at`).filter((n) => !n.system).map((n) => n.body);
    return { iid: i.iid, title: i.title, texts: [i.description ?? "", ...notes] };
  });
  const merged = new Map<number, boolean>();
  for (const bug of bugs) {
    const iid = parseTrace(bug.texts).introducedBy;
    if (typeof iid !== "number" || merged.has(iid)) continue;
    try { merged.set(iid, (src.api(`projects/:id/merge_requests/${iid}`) as { state: string }).state === "merged"); } catch (e) { if (!/\bHTTP 404\b/.test(String(e))) throw e; merged.set(iid, false); }
  }
  return { bugs, mrMerged: (iid) => merged.get(iid) === true };
}

interface EscapeData { pipelines: PipelineRow[]; mergeCount: number; bugs: BugIssue[]; mrMerged: (iid: number) => boolean }
interface EscapeReport { since: string; until: string; ref: string; mergeCount: number; red: RedReport; bugs: BugReport }

export function buildEscapeReport(data: EscapeData, since: Date, until: Date, now: Date, ref: string): EscapeReport {
  return { since: since.toISOString(), until: until.toISOString(), ref, mergeCount: data.mergeCount, red: computeRed(data.pipelines, since, until, now), bugs: summarizeBugs(data.bugs, data.mrMerged) };
}

export function formatEscapeReport(r: EscapeReport): string[] {
  const lines = [
    `Escape rate ${r.since} .. ${r.until} on ${r.ref}`,
    `  main red: ${r.red.hours.toFixed(1)} h over ${r.red.intervals.length} interval(s), from ${r.red.pushPipelines} source=push pipeline(s) (excluded: ${r.red.excluded.notMainPush} not main push, ${r.red.excluded.canceledOrSkipped} canceled/skipped, ${r.red.excluded.inProgress} still running)`,
  ];
  if (r.red.infraFailures.length) lines.push(`  infrastructure-only failures, not counted as red: ${r.red.infraFailures.map((f) => `${f.id} (${f.reasons.join(", ")})`).join("; ")}`);
  for (const i of r.red.intervals) lines.push(`    ${i.start} .. ${i.end} ${i.hours.toFixed(1)} h, first failed pipeline ${i.failedPipelineId}, ${i.recoveredByPipelineId === null ? "STILL RED at window end" : `recovered by pipeline ${i.recoveredByPipelineId}`}`);
  lines.push(`  merges: ${r.mergeCount}`);
  const b = r.bugs;
  lines.push(`  bug issues created in range: ${b.bugIssues}; traced to a merged change: ${b.traced}; not from a merged change: ${b.notFromMergedChange.length}; not traced (Introduced-by: unknown): ${b.unknownOrigin.length}; untraced (no Introduced-by line): ${b.untraced.length}`);
  lines.push(`  should-have-caught (traced): ${Object.entries(b.byCheck).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  for (const t of b.tracedIssues) lines.push(`    #${t.iid} introduced by !${t.mr}, should have been caught by: ${t.shouldHaveCaught}`);
  for (const m of b.malformed) lines.push(`  MALFORMED trace line on #${m.iid}: ${m.lines.join(" | ")}`);
  if (b.unknownOrigin.length) lines.push(`  not traced (Introduced-by: unknown): ${b.unknownOrigin.map((n) => `#${n}`).join(" ")}`);
  if (b.untraced.length) lines.push(`  untraced bug issues: ${b.untraced.map((n) => `#${n}`).join(" ")}`);
  return lines;
}

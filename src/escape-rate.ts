// Escape rate (GitLab #1922): how often a defect reaches main, computed at run time from GitLab
// and git. Nothing here is stored; a caller supplies the data (the CLI reads it, tests replay
// recorded API responses).
//
// RED HOURS. Only pipelines with ref=main AND source=push count (GitLab #1858): schedule runs such
// as dependency:renovate carry no verify job and read as green main. Pipelines are ordered by the
// time they finished (the API's updated_at; a terminal pipeline is not touched afterwards). A
// `failed` push pipeline starts a red interval at its finish time when main is not already red;
// the next `success` push pipeline ends it at its own finish time. `canceled` and `skipped`
// pipelines ran no verdict, so they neither start nor end red; they are counted, not hidden.
// Pipelines still running do not end red either. A red interval still open at the window's end is
// clipped to the end (or now) and flagged. Intervals are clipped to the window, and the caller
// should fetch a lookback before the window so main's state at its start is known.

export const PUSH_SOURCE = "push";
export const CHECKS = ["pipeline", "acceptance-verifier", "defect-review", "none"] as const;
export type Check = (typeof CHECKS)[number];

export interface PipelineRow { id: number; ref: string; source: string; status: string; created_at: string; updated_at: string }
export interface RedInterval { start: string; end: string; hours: number; openAtEnd: boolean; failedPipelineId: number; recoveredByPipelineId: number | null }
export interface RedReport {
  hours: number;
  intervals: RedInterval[];
  pushPipelines: number;
  excluded: { notMainPush: number; canceledOrSkipped: number; inProgress: number };
}

const TERMINAL_NO_VERDICT = new Set(["canceled", "cancelled", "skipped", "manual"]);
const hoursBetween = (a: number, b: number): number => (b - a) / 3_600_000;

export function computeRed(rows: readonly PipelineRow[], windowStart: Date, windowEnd: Date, now: Date, ref = "main"): RedReport {
  const excluded = { notMainPush: 0, canceledOrSkipped: 0, inProgress: 0 };
  const verdicts: { id: number; at: number; ok: boolean }[] = [];
  let pushPipelines = 0;
  for (const row of rows) {
    if (row.ref !== ref || row.source !== PUSH_SOURCE) { excluded.notMainPush++; continue; }
    pushPipelines++;
    if (row.status === "success") verdicts.push({ id: row.id, at: Date.parse(row.updated_at), ok: true });
    else if (row.status === "failed") verdicts.push({ id: row.id, at: Date.parse(row.updated_at), ok: false });
    else if (TERMINAL_NO_VERDICT.has(row.status)) excluded.canceledOrSkipped++;
    else excluded.inProgress++;
  }
  verdicts.sort((a, b) => a.at - b.at || a.id - b.id);
  const lo = windowStart.getTime();
  const hi = Math.min(windowEnd.getTime(), now.getTime());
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
  return { hours: intervals.reduce((n, i) => n + i.hours, 0), intervals, pushPipelines, excluded };
}

// Trace convention on a bug issue (description or any note), one per line, line-anchored:
//   Introduced-by: !<merge request iid>    or    Introduced-by: none
//   Should-have-caught: pipeline | acceptance-verifier | defect-review | none
// Later text wins over earlier (description first, then notes oldest to newest).
export interface Trace { introducedBy?: number | "none"; shouldHaveCaught?: Check; malformed: string[] }

export function parseTrace(texts: readonly string[]): Trace {
  const trace: Trace = { malformed: [] };
  for (const text of texts) {
    for (const line of text.split(/\r?\n/)) {
      const intro = /^\s*Introduced-by:\s*(.*?)\s*$/i.exec(line);
      if (intro) {
        const value = intro[1] ?? "";
        const mr = /^!(\d+)$/.exec(value);
        if (mr) trace.introducedBy = Number(mr[1]);
        else if (value.toLowerCase() === "none") trace.introducedBy = "none";
        else trace.malformed.push(`Introduced-by: ${value}`);
        continue;
      }
      const check = /^\s*Should-have-caught:\s*(.*?)\s*$/i.exec(line);
      if (check) {
        const value = (check[1] ?? "").toLowerCase();
        if ((CHECKS as readonly string[]).includes(value)) trace.shouldHaveCaught = value as Check;
        else trace.malformed.push(`Should-have-caught: ${check[1] ?? ""}`);
      }
    }
  }
  return trace;
}

export interface BugIssue { iid: number; title: string; texts: string[] }
export interface BugReport {
  bugIssues: number;
  traced: number;
  byCheck: Record<Check | "unrecorded", number>;
  notFromMergedChange: number[];
  untraced: number[];
  malformed: { iid: number; lines: string[] }[];
  tracedIssues: { iid: number; mr: number; shouldHaveCaught: Check | "unrecorded" }[];
}

/** `mrMerged(iid)` answers whether that merge request exists and is merged. */
export function summarizeBugs(issues: readonly BugIssue[], mrMerged: (iid: number) => boolean): BugReport {
  const report: BugReport = { bugIssues: issues.length, traced: 0, byCheck: { pipeline: 0, "acceptance-verifier": 0, "defect-review": 0, none: 0, unrecorded: 0 }, notFromMergedChange: [], untraced: [], malformed: [], tracedIssues: [] };
  for (const issue of issues) {
    const trace = parseTrace(issue.texts);
    if (trace.malformed.length) report.malformed.push({ iid: issue.iid, lines: trace.malformed });
    if (trace.introducedBy === undefined) { report.untraced.push(issue.iid); continue; }
    if (trace.introducedBy === "none" || !mrMerged(trace.introducedBy)) { report.notFromMergedChange.push(issue.iid); continue; }
    const check = trace.shouldHaveCaught ?? "unrecorded";
    report.traced++;
    report.byCheck[check]++;
    report.tracedIssues.push({ iid: issue.iid, mr: trace.introducedBy, shouldHaveCaught: check });
  }
  return report;
}

export interface EscapeData { pipelines: PipelineRow[]; mergeCount: number; bugs: BugIssue[]; mrMerged: (iid: number) => boolean }
export interface EscapeReport { since: string; until: string; ref: string; mergeCount: number; red: RedReport; bugs: BugReport }

export function buildEscapeReport(data: EscapeData, since: Date, until: Date, now: Date, ref: string): EscapeReport {
  return { since: since.toISOString(), until: until.toISOString(), ref, mergeCount: data.mergeCount, red: computeRed(data.pipelines, since, until, now), bugs: summarizeBugs(data.bugs, data.mrMerged) };
}

export function formatEscapeReport(r: EscapeReport): string[] {
  const lines = [
    `Escape rate ${r.since} .. ${r.until} on ${r.ref}`,
    `  main red: ${r.red.hours.toFixed(1)} h over ${r.red.intervals.length} interval(s), from ${r.red.pushPipelines} source=push pipeline(s) (excluded: ${r.red.excluded.notMainPush} not main push, ${r.red.excluded.canceledOrSkipped} canceled/skipped, ${r.red.excluded.inProgress} still running)`,
  ];
  for (const i of r.red.intervals) lines.push(`    ${i.start} .. ${i.end} ${i.hours.toFixed(1)} h, first failed pipeline ${i.failedPipelineId}, ${i.recoveredByPipelineId === null ? "STILL RED at window end" : `recovered by pipeline ${i.recoveredByPipelineId}`}`);
  lines.push(`  merges: ${r.mergeCount}`);
  const b = r.bugs;
  lines.push(`  bug issues created in range: ${b.bugIssues}; traced to a merged change: ${b.traced}; not from a merged change: ${b.notFromMergedChange.length}; untraced (no Introduced-by line): ${b.untraced.length}`);
  lines.push(`  should-have-caught (traced): ${Object.entries(b.byCheck).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  for (const t of b.tracedIssues) lines.push(`    #${t.iid} introduced by !${t.mr}, should have been caught by: ${t.shouldHaveCaught}`);
  for (const m of b.malformed) lines.push(`  MALFORMED trace line on #${m.iid}: ${m.lines.join(" | ")}`);
  if (b.untraced.length) lines.push(`  untraced bug issues: ${b.untraced.map((n) => `#${n}`).join(" ")}`);
  return lines;
}

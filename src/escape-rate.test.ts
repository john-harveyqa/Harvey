import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildEscapeReport, collectEscapeReport, computeRed, formatEscapeReport, githubRunToRow, parseTrace, readBugIssues, summarizeBugs, type EscapeSource, type GithubRun, type PipelineRow } from "./escape-rate.js";

// Recorded GitLab API rows (glab api projects/:id/pipelines, 2026-11-16), trimmed to the fields read.
// push-pipelines.json spans the 2026-11-08/09 red range of GitLab #1856/#1857; schedule-pipelines.json
// holds the dependency schedule runs of the same days, two of which succeeded INSIDE the red range.
const load = (name: string): PipelineRow[] => JSON.parse(readFileSync(new URL(`./__fixtures__/escape-rate/${name}`, import.meta.url), "utf8")) as PipelineRow[];
const push = load("push-pipelines.json");
const schedule = load("schedule-pipelines.json");
const infraWindow = load("push-pipelines-infra.json");
const readJson = (name: string): unknown => JSON.parse(readFileSync(new URL(`./__fixtures__/escape-rate/${name}`, import.meta.url), "utf8"));
const details = readJson("pipeline-details.json") as Record<string, { finished_at: string; failedJobs: { name: string; failure_reason: string }[] }>;
const withReasons = (rows: PipelineRow[]): PipelineRow[] => rows.map((r) => (r.status === "failed" ? { ...r, failure_reasons: (details[String(r.id)]?.failedJobs ?? []).map((j) => j.failure_reason) } : r));
const d = (s: string): Date => new Date(s);
const NOW = d("2026-11-16T00:00:00Z");

describe("computeRed", () => {
  it("measures the recorded red range from its first failed push pipeline to the next green one", () => {
    const red = computeRed(push, d("2026-11-08T12:00:00Z"), d("2026-11-10T00:00:00Z"), NOW);
    expect(red.intervals).toHaveLength(1);
    expect(red.intervals[0]).toMatchObject({ start: "2026-11-08T12:36:04.723Z", end: "2026-11-09T21:38:45.967Z", failedPipelineId: 3041898027, recoveredByPipelineId: 3047016607, openAtEnd: false });
    expect(red.hours).toBeCloseTo(33.04, 1);
  });

  it("never lets a schedule pipeline turn main green or red", () => {
    const red = computeRed([...push, ...schedule], d("2026-11-08T12:00:00Z"), d("2026-11-10T00:00:00Z"), NOW);
    expect(red.intervals).toHaveLength(1);
    expect(red.intervals[0]?.recoveredByPipelineId).toBe(3047016607);
    expect(red.hours).toBeCloseTo(33.04, 1);
    expect(red.excluded.notMainPush).toBe(schedule.length);
    expect(red.pushPipelines).toBe(push.length);
  });

  it("clips an interval to the window", () => {
    const red = computeRed(push, d("2026-11-09T00:00:00Z"), d("2026-11-09T12:00:00Z"), NOW);
    expect(red.hours).toBeCloseTo(12, 5);
    expect(red.intervals[0]?.openAtEnd).toBe(false);
  });

  it("does not let canceled or running pipelines end red, and runs an open interval to the window end", () => {
    const row = (id: number, status: string, at: string): PipelineRow => ({ id, ref: "main", source: "push", status, created_at: at, updated_at: at });
    const red = computeRed([row(1, "success", "2026-11-01T00:00:00Z"), row(2, "failed", "2026-11-01T10:00:00Z"), row(3, "canceled", "2026-11-01T11:00:00Z"), row(4, "skipped", "2026-11-01T11:30:00Z"), row(5, "running", "2026-11-01T12:00:00Z")], d("2026-11-01T00:00:00Z"), d("2026-11-01T14:00:00Z"), NOW);
    expect(red.intervals).toEqual([expect.objectContaining({ openAtEnd: true, recoveredByPipelineId: null, failedPipelineId: 2 })]);
    expect(red.hours).toBeCloseTo(4, 5);
    expect(red.excluded).toEqual({ notMainPush: 0, canceledOrSkipped: 2, inProgress: 1 });
  });

  it("reports zero when every push pipeline passed", () => {
    expect(computeRed(push.filter((p) => p.status === "success"), d("2026-11-08T00:00:00Z"), d("2026-11-10T00:00:00Z"), NOW).hours).toBe(0);
  });
});

describe("parseTrace", () => {
  // Bodies recorded from the notes posted on GitLab #1856 and #1857.
  const note = "Trace for GitLab #1922 (escape-rate). Evidence: red from !188.\n\nIntroduced-by: !188\nShould-have-caught: pipeline";

  it("reads the merge request and the check from a note", () => {
    expect(parseTrace(["## What is wrong\nbody", note])).toEqual({ introducedBy: 188, shouldHaveCaught: "pipeline", malformed: [] });
  });

  it("lets a later note override an earlier one, and accepts none", () => {
    expect(parseTrace([note, "Introduced-by: none\nShould-have-caught: none"])).toMatchObject({ introducedBy: "none", shouldHaveCaught: "none" });
  });

  it("flags a value outside the convention instead of guessing", () => {
    const t = parseTrace(["Introduced-by: the tracer MR\nShould-have-caught: reviewer"]);
    expect(t.introducedBy).toBeUndefined();
    expect(t.shouldHaveCaught).toBeUndefined();
    expect(t.malformed).toHaveLength(2);
  });

  it("keeps the reason on a reasoned line and still reads its value (GitLab #2249)", () => {
    expect(parseTrace(["Introduced-by: none (pre-existing; the design dates from #1921)\nShould-have-caught: none (the macOS job does not run in merge-request pipelines)"])).toEqual({
      introducedBy: "none", introducedByReason: "pre-existing; the design dates from #1921", shouldHaveCaught: "none", shouldHaveCaughtReason: "the macOS job does not run in merge-request pipelines", malformed: [],
    });
    expect(parseTrace(["Introduced-by: !453 (found before merge)"])).toEqual({ introducedBy: 453, introducedByReason: "found before merge", malformed: [] });
    expect(parseTrace(["Introduced-by: unknown (one of the merges in a..b)"])).toMatchObject({ introducedBy: "unknown", introducedByReason: "one of the merges in a..b" });
    expect(parseTrace(["Introduced-by: not traced (no time)"])).toMatchObject({ introducedBy: "unknown" });
    expect(parseTrace(["Introduced-by: none (a (nested) reason)"])).toMatchObject({ introducedBy: "none", introducedByReason: "a (nested) reason" });
  });

  it("still names a value outside the grammar, even with a reason or text after the parenthesis", () => {
    for (const bad of ["none found (pre-existing)", "none found", "!409 (the reader), per the verifier", "perhaps (pre-existing)", "none ()", "!12 and !13", "!453 (found before merge) and !460 (the other half)", "none (pre-existing) but maybe !12 (check)", "none (unclosed", "none (a) (b)", "none )x("]) {
      const t = parseTrace([`Introduced-by: ${bad}`]);
      expect(t.malformed, bad).toEqual([`Introduced-by: ${bad}`]);
      expect(t.introducedBy, bad).toBeUndefined();
    }
    for (const bad of ["reviewer (the defect review)", "pipeline (the first) and defect-review (the second)", "none (x) but also pipeline (y)", "none ()"]) {
      const t = parseTrace([`Should-have-caught: ${bad}`]);
      expect(t.malformed, bad).toEqual([`Should-have-caught: ${bad}`]);
      expect(t.shouldHaveCaught, bad).toBeUndefined();
    }
  });

  it("reads a long run of spaces in linear time and reports an over-long line cut (GitLab #2249, 487-S1-1)", () => {
    const started = performance.now();
    const spaced = parseTrace([`Introduced-by: none${" ".repeat(200_000)}(x`, `Should-have-caught:${" ".repeat(200_000)}pipeline`, `Introduced-by:${" ".repeat(200_000)}`]);
    expect(performance.now() - started).toBeLessThan(2000);
    expect(spaced.shouldHaveCaught).toBe("pipeline");
    expect(spaced.malformed).toHaveLength(2);
    const long = parseTrace([`Introduced-by: none (${"r".repeat(5000)})`]);
    expect(long.introducedBy).toBeUndefined();
    expect(long.malformed).toEqual([expect.stringMatching(/^Introduced-by: none \(r+\.\.\. \(5007 characters\)$/)]);
  });

  it("drops a reason when a later line restates the value without one", () => {
    expect(parseTrace(["Introduced-by: none (pre-existing)", "Introduced-by: !5"])).toEqual({ introducedBy: 5, malformed: [] });
  });

  it("ignores the convention quoted mid-line", () => {
    expect(parseTrace(["write `Introduced-by: !5` on the issue"])).toEqual({ malformed: [] });
  });
});

describe("summarizeBugs and the assembled report", () => {
  const issues = [
    { iid: 1856, title: "a", texts: ["body", "Introduced-by: !188\nShould-have-caught: pipeline"] },
    { iid: 1857, title: "b", texts: ["Introduced-by: !185"] },
    { iid: 1900, title: "c", texts: ["Introduced-by: none"] },
    { iid: 1901, title: "d", texts: ["Introduced-by: !9999\nShould-have-caught: none"] },
    { iid: 1902, title: "e", texts: ["no trace here"] },
  ];
  const merged = (iid: number): boolean => iid !== 9999;

  it("counts only issues whose introducing MR is merged, by check, and lists the rest", () => {
    const r = summarizeBugs(issues, merged);
    expect(r.bugIssues).toBe(5);
    expect(r.traced).toBe(2);
    expect(r.byCheck).toEqual({ pipeline: 1, "acceptance-verifier": 0, "defect-review": 0, none: 0, unrecorded: 1 });
    expect(r.notFromMergedChange).toEqual([1900, 1901]);
    expect(r.untraced).toEqual([1902]);
  });

  it("keeps none, unknown, no line and a malformed line apart when several share one run, in any order (GitLab #2249)", () => {
    const set = [
      { iid: 1, title: "a", texts: ["Introduced-by: none (pre-existing)\nShould-have-caught: none (no check existed)"] },
      { iid: 2, title: "b", texts: ["Introduced-by: unknown (one of the merges in a..b)"] },
      { iid: 3, title: "c", texts: ["Introduced-by: !188 (found before merge)\nShould-have-caught: pipeline"] },
      { iid: 4, title: "d", texts: ["Introduced-by: none found (pre-existing)"] },
      { iid: 5, title: "e", texts: ["nothing"] },
      { iid: 6, title: "f", texts: ["Introduced-by: not traced"] },
    ];
    for (const issues of [set, [...set].reverse(), [set[3]!, set[2]!, set[5]!, set[0]!, set[4]!, set[1]!]]) {
      const r = summarizeBugs(issues, merged);
      expect(r.traced).toBe(1);
      expect(r.tracedIssues).toEqual([{ iid: 3, mr: 188, pr: null, shouldHaveCaught: "pipeline" }]);
      expect([...r.notFromMergedChange]).toEqual([1]);
      expect([...r.unknownOrigin].sort()).toEqual([2, 6]);
      expect([...r.untraced].sort()).toEqual([4, 5]);
      expect(r.malformed).toEqual([{ iid: 4, lines: ["Introduced-by: none found (pre-existing)"] }]);
      expect([...r.introducedByReasons].sort((x, y) => x.iid - y.iid)).toEqual([{ iid: 1, reason: "pre-existing" }, { iid: 2, reason: "one of the merges in a..b" }, { iid: 3, reason: "found before merge" }]);
    }
  });

  it("prints unknown and malformed lines as their own outcomes", () => {
    const report = buildEscapeReport({ pipelines: [], mergeCount: 0, bugs: [{ iid: 2, title: "b", texts: ["Introduced-by: unknown (x)"] }, { iid: 4, title: "d", texts: ["Introduced-by: none found"] }, { iid: 1, title: "a", texts: ["Introduced-by: none (pre-existing)"] }], mrMerged: merged }, d("2026-11-08T12:00:00Z"), d("2026-11-10T00:00:00Z"), NOW, "origin/main");
    const text = formatEscapeReport(report).join("\n");
    expect(text).toContain("not from a merged change: 1; not traced (Introduced-by: unknown): 1; untraced (no Introduced-by line): 1");
    expect(text).toContain("not traced (Introduced-by: unknown): #2");
    expect(text).toContain("MALFORMED trace line on #4: Introduced-by: none found");
  });

  it("puts red hours, merges and traced bugs into the printed report", () => {
    const report = buildEscapeReport({ pipelines: [...push, ...schedule], mergeCount: 45, bugs: issues, mrMerged: merged }, d("2026-11-08T12:00:00Z"), d("2026-11-10T00:00:00Z"), NOW, "origin/main");
    const text = formatEscapeReport(report).join("\n");
    expect(text).toContain("main red: 33.0 h over 1 interval(s)");
    expect(text).toContain("merges: 45");
    expect(text).toContain("traced to a merged change: 2");
    expect(text).toContain("#1856 introduced by !188, should have been caught by: pipeline");
    expect(text).not.toContain("STILL RED");
  });
});

describe("readBugIssues and a merge request that cannot be read (GitLab #2249, 487-R1-2)", () => {
  const api = (mr: number, failure: string) => ({
    api(path: string): unknown {
      if (path.startsWith("projects/:id/issues?")) return /page=1/.test(path) ? [{ iid: 9, title: "t", description: `Introduced-by: !${mr}` }] : [];
      if (/issues\/9\/notes/.test(path)) return [];
      throw new Error(`Command failed: glab api ${path}\n${failure}`);
    },
  });
  const when = [d("2026-11-01T00:00:00Z"), d("2026-11-02T00:00:00Z")] as const;

  it("does not read a failure on merge_requests/1404 as 'not found' because the path contains 404", () => {
    expect(() => readBugIssues(api(1404, "glab: HTTP 429"), ...when)).toThrow(/HTTP 429/);
    expect(() => readBugIssues(api(1404, "glab: HTTP 502"), ...when)).toThrow(/HTTP 502/);
  });

  it("still reads a real HTTP 404 as a merge request that does not exist", () => {
    const { mrMerged } = readBugIssues(api(12, "glab: 404 Not Found (HTTP 404)"), ...when);
    expect(mrMerged(12)).toBe(false);
  });
});

describe("infrastructure failures", () => {
  const win = [d("2026-11-05T12:00:00Z"), d("2026-11-06T00:00:00Z")] as const;

  it("does not count a push pipeline that failed only on runner_system_failure as red, and reports it", () => {
    const red = computeRed(withReasons(infraWindow), win[0], win[1], NOW);
    expect(red.intervals.map((i) => i.failedPipelineId)).toEqual([3033050216]);
    expect(red.hours).toBeCloseTo(0.76, 1);
    expect(red.infraFailures).toEqual([{ id: 3034074852, reasons: ["runner_system_failure"] }]);
  });

  it("counts a failure with any code reason, or no readable failed job, as red", () => {
    const row = (id: number, at: string, reasons: string[]): PipelineRow => ({ id, ref: "main", source: "push", status: "failed", created_at: at, updated_at: at, failure_reasons: reasons });
    const ok: PipelineRow = { id: 9, ref: "main", source: "push", status: "success", created_at: "2026-11-01T05:00:00Z", updated_at: "2026-11-01T05:00:00Z" };
    expect(computeRed([row(1, "2026-11-01T01:00:00Z", ["runner_system_failure", "script_failure"]), ok], d("2026-11-01T00:00:00Z"), d("2026-11-02T00:00:00Z"), NOW).hours).toBeCloseTo(4, 5);
    expect(computeRed([row(2, "2026-11-01T01:00:00Z", []), ok], d("2026-11-01T00:00:00Z"), d("2026-11-02T00:00:00Z"), NOW).hours).toBeCloseTo(4, 5);
  });

  it("lists an infra-only failure only when it finished inside the window, not in the lookback before it (GitLab #1928)", () => {
    const infra = (id: number, at: string): PipelineRow => ({ id, ref: "main", source: "push", status: "failed", created_at: at, updated_at: at, failure_reasons: ["runner_system_failure"] });
    const rows = [infra(1, "2026-11-01T11:59:59Z"), infra(2, "2026-11-01T12:00:00Z"), infra(3, "2026-11-02T00:00:00Z"), infra(4, "2026-11-02T00:00:01Z")];
    const red = computeRed(rows, d("2026-11-01T12:00:00Z"), d("2026-11-02T00:00:00Z"), NOW);
    expect(red.infraFailures.map((f) => f.id)).toEqual([2, 3]);
    expect(red.pushPipelines).toBe(4);
  });

  it("prefers finished_at over updated_at for an interval boundary", () => {
    const rows = withReasons(infraWindow).map((r) => (r.id === 3033050216 ? { ...r, finished_at: details["3033050216"]?.finished_at ?? null } : r));
    expect(computeRed(rows, win[0], win[1], NOW).intervals[0]?.start).toBe("2026-11-05T17:28:28.761Z");
  });
});

describe("collectEscapeReport (the shipping path, from recorded responses)", () => {
  const notes = readJson("issue-1856-notes.json") as { id: number; body: string; system: boolean }[];
  const calls: string[] = [];
  const source = (mergeArgs: unknown[]): EscapeSource => ({
    api(path) {
      calls.push(path);
      const page = /[?&]page=(\d+)/.exec(path)?.[1];
      if (path.startsWith("projects/:id/pipelines?")) return page === "1" ? infraWindow : [];
      const jobs = /pipelines\/(\d+)\/jobs\?scope\[\]=failed/.exec(path);
      if (jobs) return page === "1" ? details[jobs[1] ?? ""]?.failedJobs ?? [] : [];
      const detail = /pipelines\/(\d+)$/.exec(path);
      if (detail) return { finished_at: details[detail[1] ?? ""]?.finished_at ?? null };
      if (path.startsWith("projects/:id/issues?")) return page === "1" ? [{ iid: 1856, title: "a", description: "## What is wrong" }, { iid: 1900, title: "b", description: "Introduced-by: !150" }] : [];
      if (/issues\/1856\/notes/.test(path)) {
        // The API honours sort=; a client that forgets it receives newest first.
        const ordered = [...notes, { id: 1, system: false, body: "Should-have-caught: acceptance-verifier" }, { id: 2, system: true, body: "Introduced-by: !7" }];
        return page === "1" ? (path.includes("sort=asc") ? ordered : [...ordered].reverse()) : [];
      }
      if (/issues\/\d+\/notes/.test(path)) return [];
      if (path.endsWith("merge_requests/188")) return { state: "merged" };
      throw new Error(`glab: 404 Not Found (HTTP 404) ${path}`);
    },
    mergeCount: (...args) => { mergeArgs.push(...args); return 42; },
  });
  const run = (): ReturnType<typeof collectEscapeReport> => (calls.length = 0, collectEscapeReport(source([]), d("2026-11-05T12:00:00Z"), d("2026-11-06T00:00:00Z"), NOW, "origin/main"));

  it("reads system notes out, notes oldest first, and resolves the introducing MR", () => {
    const r = run();
    expect(r.bugs.tracedIssues).toEqual([{ iid: 1856, mr: 188, pr: null, shouldHaveCaught: "acceptance-verifier" }]);
    expect(r.bugs.notFromMergedChange).toEqual([1900]);
  });

  it("reads failure reasons for failed pipelines only, and finished_at only for interval boundaries", () => {
    const r = run();
    expect(calls.filter((c) => /\/jobs\?/.test(c)).map((c) => /pipelines\/(\d+)/.exec(c)?.[1]).sort()).toEqual(["3033050216", "3034074852"]);
    expect(calls.filter((c) => /pipelines\/\d+$/.test(c)).length).toBeLessThanOrEqual(2);
    expect(r.red.intervals[0]?.start).toBe("2026-11-05T17:28:28.761Z");
    expect(r.red.infraFailures.map((f) => f.id)).toEqual([3034074852]);
  });

  it("passes the ref and window to the merge counter", () => {
    const args: unknown[] = [];
    const r = collectEscapeReport(source(args), d("2026-11-05T12:00:00Z"), d("2026-11-06T00:00:00Z"), NOW, "origin/main");
    expect(r.mergeCount).toBe(42);
    expect(args[2]).toBe("origin/main");
  });
});

// GitLab #2726: main's checks moved to the GitHub `ci` workflow, and new bugs name pull requests.
describe("GitHub Actions runs as red hours (GitLab #2726)", () => {
  const run = (id: number, conclusion: string | null, at: string, extra: Partial<GithubRun> = {}): GithubRun => ({ id, head_branch: "main", event: "push", status: conclusion === null ? "in_progress" : "completed", conclusion, created_at: at, updated_at: at, ...extra });

  it("maps a run's conclusion onto the row computeRed reads, and tells a run that never started from one that failed", () => {
    const at = "2026-12-09T10:00:00Z";
    const mapped = Object.fromEntries(["success", "failure", "timed_out", "startup_failure", "cancelled", "skipped", "neutral", "action_required"].map((c) => [c, githubRunToRow(run(1, c, at)).status]));
    expect(mapped).toEqual({ success: "success", failure: "failed", timed_out: "failed", startup_failure: "failed", cancelled: "canceled", skipped: "canceled", neutral: "canceled", action_required: "canceled" });
    expect(githubRunToRow(run(2, null, at))).toMatchObject({ status: "running", finished_at: null });
    expect(githubRunToRow(run(3, "failure", at))).toMatchObject({ source: "push", ref: "main", failure_reasons: ["script_failure"], finished_at: at });
    // startup_failure is an infrastructure failure: no interval, listed apart.
    const rows = [run(1, "success", "2026-12-09T08:00:00Z"), run(2, "startup_failure", "2026-12-09T09:00:00Z"), run(3, "failure", "2026-12-09T10:00:00Z"), run(4, "success", "2026-12-09T12:00:00Z")].map(githubRunToRow);
    const red = computeRed(rows, d("2026-12-09T00:00:00Z"), d("2026-12-10T00:00:00Z"), d("2026-12-10T00:00:00Z"));
    expect(red.hours).toBeCloseTo(2, 5);
    expect(red.infraFailures).toEqual([{ id: 2, reasons: ["startup_failure"] }]);
  });

  it("excludes a run of another branch or event, as a GitLab pipeline of another ref or source is", () => {
    const rows = [run(1, "failure", "2026-12-09T08:00:00Z", { head_branch: "gh-ci/x" }), run(2, "failure", "2026-12-09T09:00:00Z", { event: "pull_request" })].map(githubRunToRow);
    const red = computeRed(rows, d("2026-12-09T00:00:00Z"), d("2026-12-10T00:00:00Z"), d("2026-12-10T00:00:00Z"));
    expect(red.hours).toBe(0);
    expect(red.excluded.notMainPush).toBe(2);
  });

  // A GitHub listing as the real one answers it: newest first, filtered by `created` (`a..b`, `<a`, `>=a`), and never more than 1000 results (523-R1-1).
  const fakeGithub = (runs: GithubRun[], paths: string[] = []): NonNullable<EscapeSource["github"]> => ({
    repo: "o/r",
    api(path) {
      paths.push(path);
      const u = new URL(`https://x/${path}`);
      const page = Number(u.searchParams.get("page") ?? 1), perPage = Number(u.searchParams.get("per_page") ?? 30), created = u.searchParams.get("created");
      const at = (r: GithubRun): number => Date.parse(r.created_at);
      const range = created === null ? undefined : created.includes("..") ? created.split("..").map((x) => Date.parse(x)) : undefined;
      // GitHub ignores a reversed range and answers every run (523-R2-1).
      const reversed = range !== undefined && range[0]! > range[1]!;
      const keep = (r: GithubRun): boolean => (created === null || reversed ? true : range ? at(r) >= range[0]! && at(r) <= range[1]! : created.startsWith("<") ? at(r) < Date.parse(created.slice(1)) : at(r) >= Date.parse(created.slice(2)));
      const pool = runs.filter(keep).sort((a, b) => at(b) - at(a));
      return { total_count: pool.length, workflow_runs: pool.slice(0, 1000).slice((page - 1) * perPage, page * perPage) };
    },
  });

  // GitLab pipelines up to the first GitHub run of main, GitHub runs from there, so a window across the move is read from each side once.
  describe("a window that spans the move", () => {
    const gl = (id: number, status: string, at: string): PipelineRow => ({ id, ref: "main", source: "push", status, created_at: at, updated_at: at, finished_at: at });
    // Red on GitLab from 12-07 12:00; GitHub's first run (12-09 08:00) is green and ends it. A GitLab failure at 12-09 20:00 is after the move and not counted.
    const gitlabRows = [gl(10, "success", "2026-12-07T08:00:00Z"), gl(11, "failed", "2026-12-07T12:00:00Z"), gl(12, "failed", "2026-12-09T20:00:00Z")];
    const githubRuns = [run(900, "success", "2026-12-09T08:00:00Z"), run(901, "failure", "2026-12-09T14:00:00Z"), run(902, "success", "2026-12-09T16:00:00Z")];
    const source = (rows: PipelineRow[], runs: GithubRun[], paths: string[] = []): EscapeSource => ({
      api(path) {
        paths.push(path);
        const page = /[?&]page=(\d+)/.exec(path)?.[1];
        if (path.startsWith("projects/:id/pipelines?")) return page === "1" ? rows : [];
        if (/pipelines\/\d+\/jobs/.test(path)) return page === "1" ? [{ failure_reason: "script_failure" }] : [];
        const detail = /pipelines\/(\d+)$/.exec(path);
        if (detail) return { finished_at: rows.find((r) => String(r.id) === detail[1])?.updated_at ?? null };
        if (path.startsWith("projects/:id/issues?")) return [];
        throw new Error(`unexpected ${path}`);
      },
      mergeCount: () => 0,
      github: fakeGithub(runs, paths),
    });
    const collect = (src: EscapeSource, mode: "auto" | "gitlab" | "github" = "auto") => collectEscapeReport(src, d("2026-12-07T00:00:00Z"), d("2026-12-10T00:00:00Z"), d("2026-12-10T00:00:00Z"), "origin/main", { redSource: mode });

    it("ends a GitLab-era red interval at the first GitHub green run, counts the GitHub red after it, and drops the GitLab failure after the move", () => {
      const red = collect(source(gitlabRows, githubRuns)).red;
      expect(red.intervals.map((i) => [i.start, i.end, i.failedPipelineId, i.recoveredByPipelineId])).toEqual([
        ["2026-12-07T12:00:00.000Z", "2026-12-09T08:00:00.000Z", 11, 900],
        ["2026-12-09T14:00:00.000Z", "2026-12-09T16:00:00.000Z", 901, 902],
      ]);
      expect(red.sources).toEqual({ mode: "auto", gitlab: 2, github: 3, gitlabAfterCutover: 1, cutover: "2026-12-09T08:00:00.000Z" });
      expect(red.hours).toBeCloseTo(44 + 2, 5);
    });

    it("gives the same figure whatever order either host's rows arrive in", () => {
      const forward = collect(source(gitlabRows, githubRuns)).red;
      const reversed = collect(source([...gitlabRows].reverse(), [...githubRuns].reverse())).red;
      expect(reversed.intervals).toEqual(forward.intervals);
    });

    it("reads one host only when asked, and reads GitLab alone when no GitHub read is given or GitHub has no run of main", () => {
      const gitlabOnly = collect(source(gitlabRows, githubRuns), "gitlab").red;
      expect(gitlabOnly.sources).toMatchObject({ gitlab: 3, github: 0, gitlabAfterCutover: 0, cutover: null });
      expect(gitlabOnly.intervals).toHaveLength(1);
      expect(gitlabOnly.intervals[0]?.recoveredByPipelineId).toBeNull();
      const githubOnly = collect(source(gitlabRows, githubRuns), "github").red;
      expect(githubOnly.sources).toMatchObject({ gitlab: 0, github: 3 });
      expect(githubOnly.hours).toBeCloseTo(2, 5);
      const noGithub = { ...source(gitlabRows, githubRuns) };
      delete noGithub.github;
      expect(collect(noGithub).red.sources).toMatchObject({ gitlab: 3, github: 0, cutover: null });
      expect(() => collect(noGithub, "github")).toThrow(/needs a GitHub read/);
      expect(collect(source(gitlabRows, [])).red.sources).toMatchObject({ gitlab: 3, github: 0, cutover: null });
    });

    it("asks GitHub for main's push runs of the ci workflow only, and for the failed-job reasons of GitLab pipelines only", () => {
      const paths: string[] = [];
      collect(source(gitlabRows, githubRuns, paths));
      const base = "repos/o/r/actions/workflows/ci.yml/runs?branch=main&event=push";
      // The window's lookback start to its end, then one query for runs created before the lookback to find whether the move is older than it.
      expect(paths.filter((p) => p.startsWith("repos/"))).toEqual([`${base}&created=${encodeURIComponent("2026-11-30T00:00:00.000Z..2026-12-10T00:00:00.000Z")}&per_page=100&page=1`, `${base}&created=${encodeURIComponent("<2026-11-30T00:00:00.000Z")}&per_page=1`]);
      expect(paths.filter((p) => /\/jobs\?/.test(p))).toHaveLength(1);
    });

    it("takes the cut-over from --github-since when given, and lists only the window and its lookback from it", () => {
      const paths: string[] = [];
      const red = collectEscapeReport(source(gitlabRows, githubRuns, paths), d("2026-12-07T00:00:00Z"), d("2026-12-10T00:00:00Z"), d("2026-12-10T00:00:00Z"), "origin/main", { githubSince: d("2026-12-09T00:00:00Z") }).red;
      expect(red.sources?.cutover).toBe("2026-12-09T00:00:00.000Z");
      expect(paths.filter((p) => p.startsWith("repos/"))).toEqual([`repos/o/r/actions/workflows/ci.yml/runs?branch=main&event=push&created=${encodeURIComponent("2026-12-09T00:00:00.000Z..2026-12-10T00:00:00.000Z")}&per_page=100&page=1`]);
    });

    // 523-R2-1: a --github-since after the window's end has no GitHub run in the window, and GitHub answers the reversed range with every run.
    it("does not ask GitHub for runs when --github-since is after the window's end, and counts the GitLab pipelines of the window", () => {
      const paths: string[] = [];
      const red = collectEscapeReport(source(gitlabRows, githubRuns, paths), d("2026-12-07T00:00:00Z"), d("2026-12-10T00:00:00Z"), d("2026-12-10T00:00:00Z"), "origin/main", { githubSince: d("2026-12-20T00:00:00Z") }).red;
      expect(paths.filter((p) => p.startsWith("repos/"))).toEqual([]);
      expect(red.sources).toEqual({ mode: "auto", gitlab: 3, github: 0, gitlabAfterCutover: 0, cutover: "2026-12-20T00:00:00.000Z" });
    });

    // 523-R1-1: a listing of every run since the move hit GitHub's 1000-result cap and refused every report. 1100 runs, one every 2 h.
    describe("more than 1000 runs since the move", () => {
      const first = Date.parse("2026-12-09T07:46:10Z");
      const many = Array.from({ length: 1100 }, (_, i) => run(48_000_000_000 + i, "success", new Date(first + i * 2 * 3600_000).toISOString()));
      const until = new Date(first + 1099 * 2 * 3600_000 + 3600_000), since = new Date(until.getTime() - 7 * 86_400_000);
      const collectMany = (opts: { githubSince?: Date }, paths: string[] = []) => collectEscapeReport({ api: () => [], mergeCount: () => 0, github: fakeGithub(many, paths) }, since, until, until, "origin/main", opts);

      it("reports the last 7 days, with and without --github-since, from a bounded listing", () => {
        for (const opts of [{}, { githubSince: new Date(first) }]) {
          const paths: string[] = [];
          const r = collectMany(opts, paths).red;
          expect(r.sources?.github, JSON.stringify(opts)).toBe(14 * 12);
          expect(r.hours).toBe(0);
          expect(paths.length).toBeLessThanOrEqual(4);
        }
        // The move is older than the lookback: GitLab rows of the window are all after it.
        expect(collectMany({}).red.sources?.cutover).toBe(new Date(since.getTime() - 7 * 86_400_000).toISOString());
        expect(collectMany({ githubSince: new Date(first) }).red.sources?.cutover).toBe(new Date(first).toISOString());
      });

      it("still refuses, naming the window, when the window itself holds a thousand runs", () => {
        expect(() => collectEscapeReport({ api: () => [], mergeCount: () => 0, github: fakeGithub(many) }, new Date(first), until, until, "origin/main")).toThrow(/at most 1000 runs per query.*narrow it with --days or --since/);
      });
    });

    // The lookback is the state before the window, read from GitHub as GitLab reads it: a red that began inside it counts into the window; one before it is not read, on either host.
    it("counts a red span that began inside the lookback into the window, as the GitLab read does", () => {
      const sinceW = d("2026-12-07T00:00:00Z"), untilW = d("2026-12-10T00:00:00Z");
      const at = "2026-12-03T00:00:00Z";
      const viaGithub = collectEscapeReport({ api: () => [], mergeCount: () => 0, github: fakeGithub([run(1, "failure", at)]) }, sinceW, untilW, untilW, "origin/main").red;
      const viaGitlab = collectEscapeReport({ api: (p: string) => (/page=1$/.test(p) && p.startsWith("projects/:id/pipelines?") ? [{ id: 1, ref: "main", source: "push", status: "failed", created_at: at, updated_at: at, finished_at: at }] : /\/jobs\?/.test(p) && /page=1$/.test(p) ? [{ failure_reason: "script_failure" }] : /pipelines\/1$/.test(p) ? { finished_at: at } : []), mergeCount: () => 0 }, sinceW, untilW, untilW, "origin/main").red;
      expect(viaGithub.hours).toBeCloseTo(72, 5);
      expect(viaGithub.intervals[0]).toMatchObject({ openAtEnd: true, start: sinceW.toISOString() });
      expect(viaGitlab.hours).toBeCloseTo(viaGithub.hours, 5);
      const older = collectEscapeReport({ api: () => [], mergeCount: () => 0, github: fakeGithub([run(1, "failure", "2026-11-20T00:00:00Z")]) }, sinceW, untilW, untilW, "origin/main").red;
      expect(older.hours).toBe(0);
    });

    it("prints where the red hours were read from", () => {
      const lines = formatEscapeReport(collect(source(gitlabRows, githubRuns)));
      expect(lines.join("\n")).toContain("main red read from: auto; 2 GitLab pipeline(s) before the checks moved to GitHub at 2026-12-09T08:00:00.000Z, 3 GitHub run(s), 1 GitLab pipeline(s) after the move not counted");
    });
  });
});

describe("Introduced-by naming a GitHub pull request (GitLab #2726)", () => {
  it("reads `PR #N` beside the merge request form, with a reason, and refuses a form it does not know", () => {
    expect(parseTrace(["Introduced-by: PR #52\nShould-have-caught: pipeline"])).toEqual({ introducedBy: { pr: 52 }, shouldHaveCaught: "pipeline", malformed: [] });
    expect(parseTrace(["Introduced-by: pr  #7 (found in review)"])).toMatchObject({ introducedBy: { pr: 7 }, introducedByReason: "found in review" });
    expect(parseTrace(["Introduced-by: PR #7\nIntroduced-by: !188"])).toMatchObject({ introducedBy: 188 });
    expect(parseTrace(["Introduced-by: !188\nIntroduced-by: PR #7"])).toMatchObject({ introducedBy: { pr: 7 } });
    for (const bad of ["PR 52", "PR #x", "pull #52", "#52", "PR #52 and !3"]) {
      const t = parseTrace([`Introduced-by: ${bad}`]);
      expect(t.introducedBy, bad).toBeUndefined();
      expect(t.malformed, bad).toEqual([`Introduced-by: ${bad}`]);
    }
  });

  const issues = [
    { iid: 1, title: "a", texts: ["Introduced-by: PR #52\nShould-have-caught: defect-review"] },
    { iid: 2, title: "b", texts: ["Introduced-by: !188\nShould-have-caught: pipeline"] },
    { iid: 3, title: "c", texts: ["Introduced-by: PR #53 (closed unmerged)"] },
    { iid: 4, title: "d", texts: ["Introduced-by: PR #54"] },
  ];
  it("counts a pull request only when it merged, beside merge requests, in any order", () => {
    for (const order of [issues, [...issues].reverse()]) {
      const r = summarizeBugs(order, (n) => n === 188, (n) => n === 52 || n === 54);
      expect([...r.tracedIssues].sort((a, b) => a.iid - b.iid)).toEqual([{ iid: 1, mr: null, pr: 52, shouldHaveCaught: "defect-review" }, { iid: 2, mr: 188, pr: null, shouldHaveCaught: "pipeline" }, { iid: 4, mr: null, pr: 54, shouldHaveCaught: "unrecorded" }]);
      expect(r.notFromMergedChange).toEqual([3]);
    }
    expect(summarizeBugs(issues, () => true).tracedIssues.map((t) => t.iid)).toEqual([2]);
  });

  it("reads each named pull request's merged flag from GitHub once, reads a missing one as not merged, and fails without a GitHub read", () => {
    const seen: string[] = [];
    const src: Pick<EscapeSource, "api" | "github"> = {
      api(path) {
        const page = /[?&]page=(\d+)/.exec(path)?.[1];
        if (path.startsWith("projects/:id/issues?")) return page === "1" ? issues.map((i) => ({ iid: i.iid, title: i.title, description: i.texts[0] })).concat({ iid: 5, title: "e", description: "Introduced-by: PR #52" }) : [];
        if (/issues\/\d+\/notes/.test(path)) return [];
        if (path.endsWith("merge_requests/188")) return { state: "merged" };
        throw new Error(`unexpected ${path}`);
      },
      github: { repo: "o/r", api: (path) => { seen.push(path); if (path.endsWith("/pulls/53")) throw new Error("gh: Not Found (HTTP 404)"); return { merged: path.endsWith("/pulls/52") }; } },
    };
    const read = readBugIssues(src, d("2026-12-01T00:00:00Z"), d("2026-12-10T00:00:00Z"));
    expect(seen).toEqual(["repos/o/r/pulls/52", "repos/o/r/pulls/53", "repos/o/r/pulls/54"]);
    expect([read.prMerged(52), read.prMerged(53), read.prMerged(54), read.mrMerged(188)]).toEqual([true, false, false, true]);
    expect(() => readBugIssues({ api: src.api }, d("2026-12-01T00:00:00Z"), d("2026-12-10T00:00:00Z"))).toThrow(/names GitHub pull request #52.*no GitHub read/);
  });

  it("prints a pull request origin as PR #N", () => {
    const report = buildEscapeReport({ pipelines: [], mergeCount: 0, bugs: [issues[0]!], mrMerged: () => false, prMerged: () => true }, d("2026-12-01T00:00:00Z"), d("2026-12-10T00:00:00Z"), NOW, "origin/main");
    expect(formatEscapeReport(report).join("\n")).toContain("#1 introduced by PR #52, should have been caught by: defect-review");
  });
});

describe("Found-before-merge: a bug a review caught before the change merged (GitLab #2829)", () => {
  const MR_MERGED = "2026-12-05T12:00:00Z";
  const PR_MERGED = "2026-12-06T12:00:00Z";
  // Issue iid -> [description, created_at]. 10, 11: honoured (before the merge); 12: created after the merge; 13: PR never merged;
  // 14: no reason; 15: honoured but also an Introduced-by line; 16: refused, falls back to its Introduced-by line; 17: a plain escape.
  const rows: Record<number, [string, string]> = {
    10: ["Introduced-by: !300\nFound-before-merge: !300 (defect-review of the MR found it)", "2026-12-05T10:00:00Z"],
    11: ["Introduced-by: PR #60\nFound-before-merge: PR #60 (the PR's security review found it)\nShould-have-caught: defect-review", "2026-12-06T11:00:00Z"],
    12: ["Introduced-by: !300\nFound-before-merge: !300 (claimed)", "2026-12-05T12:00:01Z"],
    13: ["Introduced-by: PR #61\nFound-before-merge: PR #61 (claimed)", "2026-12-06T09:00:00Z"],
    14: ["Found-before-merge: !300", "2026-12-05T10:00:00Z"],
    15: ["Introduced-by: !300\nShould-have-caught: none\nFound-before-merge: !300 (review thread)", "2026-12-05T09:00:00Z"],
    16: ["Introduced-by: !300\nShould-have-caught: pipeline\nFound-before-merge: !300 (claimed)", "2026-12-07T09:00:00Z"],
    17: ["Introduced-by: !300\nShould-have-caught: pipeline", "2026-12-07T09:00:00Z"],
    // 18: Introduced-by names a change merged long before; the PR named by Found-before-merge merged after the issue was filed.
    18: ["Introduced-by: !40\nFound-before-merge: PR #60 (a later PR's review)", "2026-12-06T11:00:00Z"],
    // 19: same number, other host: !60 is a different change from PR #60.
    19: ["Introduced-by: !60\nFound-before-merge: PR #60 (review)", "2026-12-06T11:00:00Z"],
    20: ["Found-before-merge: PR #60 (review)", "2026-12-06T11:00:00Z"],
    21: ["Introduced-by: none\nFound-before-merge: PR #60 (review)", "2026-12-06T11:00:00Z"],
    22: ["Introduced-by: unknown\nFound-before-merge: PR #60 (review)", "2026-12-06T11:00:00Z"],
  };
  const src = (order: number[]): EscapeSource => ({
    api(path) {
      const page = /[?&]page=(\d+)/.exec(path)?.[1];
      if (path.startsWith("projects/:id/pipelines?")) return [];
      if (path.startsWith("projects/:id/issues?")) return page === "1" ? order.map((iid) => ({ iid, title: `t${iid}`, description: rows[iid]![0], created_at: rows[iid]![1] })) : [];
      if (/issues\/\d+\/notes/.test(path)) return [];
      if (path.endsWith("merge_requests/300")) return { state: "merged", merged_at: MR_MERGED };
      if (path.endsWith("merge_requests/40")) return { state: "merged", merged_at: "2026-11-01T00:00:00Z" };
      if (path.endsWith("merge_requests/60")) return { state: "merged", merged_at: PR_MERGED };
      throw new Error(`glab: 404 Not Found (HTTP 404) ${path}`);
    },
    mergeCount: () => 1,
    github: { repo: "o/r", api: (path) => { if (path.endsWith("/pulls/60")) return { merged: true, merged_at: PR_MERGED }; if (path.endsWith("/pulls/61")) return { merged: false, merged_at: null }; return { workflow_runs: [], total_count: 0 }; } },
  });
  const collect = (order: number[]) => collectEscapeReport(src(order), d("2026-12-01T00:00:00Z"), d("2026-12-10T00:00:00Z"), d("2026-12-11T00:00:00Z"), "origin/main", { redSource: "gitlab" });

  it("parses the line, requires a change and a reason, and keeps it apart from Introduced-by", () => {
    expect(parseTrace(["Found-before-merge: PR #60 (security review)"])).toEqual({ foundBeforeMerge: { pr: 60 }, foundBeforeMergeReason: "security review", malformed: [] });
    expect(parseTrace(["Found-before-merge: !9 (review)"])).toMatchObject({ foundBeforeMerge: 9 });
    for (const bad of ["!9", "none", "PR #9 and !3 (x)", "9 (x)"]) expect(parseTrace([`Found-before-merge: ${bad}`]), bad).toEqual({ malformed: [`Found-before-merge: ${bad}`] });
  });

  it("counts an honoured declaration in its own category, never as an escape, and reports refused ones, in any issue order", () => {
    for (const order of [[10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22], [22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10]]) {
      const b = collect(order).bugs;
      expect(b.foundBeforeMerge.map((f) => f.iid).sort((x, y) => x - y)).toEqual([10, 11, 15]);
      expect(b.foundBeforeMerge.find((f) => f.iid === 11)).toMatchObject({ mr: null, pr: 60 });
      expect(b.tracedIssues.map((t) => t.iid).sort((x, y) => x - y)).toEqual([12, 16, 17, 18, 19]);
      expect(b.traced).toBe(5);
      expect(b.byCheck).toMatchObject({ pipeline: 2, unrecorded: 3, none: 0, "defect-review": 0 });
      expect(b.foundBeforeMergeRefused.map((r) => r.iid).sort((x, y) => x - y)).toEqual([12, 13, 16, 18, 19, 20, 21, 22]);
      expect(b.foundBeforeMergeRefused.find((r) => r.iid === 12)?.reason).toMatch(/after !300 merged/);
      expect(b.foundBeforeMergeRefused.find((r) => r.iid === 13)?.reason).toMatch(/PR #61 is not a merged change/);
      expect(b.malformed).toEqual([{ iid: 14, lines: ["Found-before-merge: !300"] }]);
      expect(b.foundBeforeMergeRefused.find((r) => r.iid === 18)?.reason).toMatch(/names PR #60 but the issue has Introduced-by: !40/);
      expect(b.foundBeforeMergeRefused.find((r) => r.iid === 19)?.reason).toMatch(/names PR #60 but the issue has Introduced-by: !60/);
      expect(b.foundBeforeMergeRefused.find((r) => r.iid === 20)?.reason).toMatch(/no Introduced-by line/);
      expect(b.foundBeforeMergeRefused.find((r) => r.iid === 21)?.reason).toMatch(/Introduced-by: none/);
      expect(b.tracedIssues.find((t) => t.iid === 19)).toMatchObject({ mr: 60, pr: null });
      expect(b.untraced).toEqual(expect.arrayContaining([14, 20]));
      expect(b.notFromMergedChange).toEqual(expect.arrayContaining([13, 21]));
      expect(b.unknownOrigin).toEqual([22]);
    }
  });

  it("prints the category with its count and issue numbers in the text and the JSON of the report", () => {
    const report = collect([10, 11, 12, 17]);
    const text = formatEscapeReport(report).join("\n");
    expect(text).toContain("found before merge (a review caught it; not an escape, not in the traced count): 2 #10 #11");
    expect(text).toContain("REFUSED Found-before-merge on #12");
    expect(text).toContain("traced to a merged change: 2;");
    const json = JSON.parse(JSON.stringify(report)) as { bugs: { foundBeforeMerge: { iid: number }[]; traced: number } };
    expect(json.bugs.foundBeforeMerge.map((f) => f.iid)).toEqual([10, 11]);
    expect(json.bugs.traced).toBe(2);
  });

  it("refuses a declaration when the merge time was not read", () => {
    const r = summarizeBugs([{ iid: 1, title: "a", texts: ["Introduced-by: !5\nFound-before-merge: !5 (review)"], createdAt: "2026-12-01T00:00:00Z" }], () => true);
    expect(r.foundBeforeMerge).toEqual([]);
    expect(r.foundBeforeMergeRefused[0]?.reason).toMatch(/was not read/);
  });
});

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildEscapeReport, collectEscapeReport, computeRed, formatEscapeReport, parseTrace, readBugIssues, summarizeBugs, type EscapeSource, type PipelineRow } from "./escape-rate.js";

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
      expect(r.tracedIssues).toEqual([{ iid: 3, mr: 188, shouldHaveCaught: "pipeline" }]);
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
    expect(r.bugs.tracedIssues).toEqual([{ iid: 1856, mr: 188, shouldHaveCaught: "acceptance-verifier" }]);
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

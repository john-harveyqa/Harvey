import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildEscapeReport, computeRed, formatEscapeReport, parseTrace, summarizeBugs, type PipelineRow } from "./escape-rate.js";

// Recorded GitLab API rows (glab api projects/:id/pipelines, 2026-11-16), trimmed to the fields read.
// push-pipelines.json spans the 2026-11-08/09 red range of GitLab #1856/#1857; schedule-pipelines.json
// holds the dependency schedule runs of the same days, two of which succeeded INSIDE the red range.
const load = (name: string): PipelineRow[] => JSON.parse(readFileSync(new URL(`./__fixtures__/escape-rate/${name}`, import.meta.url), "utf8")) as PipelineRow[];
const push = load("push-pipelines.json");
const schedule = load("schedule-pipelines.json");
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

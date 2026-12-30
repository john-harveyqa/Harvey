// GitLab#2649: a killed or failed heavy:cli run is never a timing sample, so the evidence record is the
// only trace of it. These hold the generator to keeping every one, and the job-list check to catching a
// record that lost one and was recounted to match.
import { describe, expect, it } from "vitest";
import { loadHeavyRegistry } from "./heavy-test-plan.mjs";
import {
  buildEvidence,
  evidenceDifferences,
  jobListProblems,
  jobsInWindow,
  listHeavyJobs,
  withEvidence,
  type SavedJob,
  type VitestReport,
} from "./heavy-weigh-evidence.js";

const window = { since: "2026-01-01T00:00:00Z", until: "2026-01-15T00:00:00Z" };
const SHA = "a".repeat(40);

const job = (id: number, status: string, failureReason?: string, started = "2026-01-02T08:00:00Z"): SavedJob => ({
  id,
  name: "heavy:cli: [1]",
  status,
  ...(failureReason ? { failure_reason: failureReason } : {}),
  started_at: started,
  duration: failureReason === "job_execution_timeout" ? 1805.4 : 600.7,
  ref: "main",
  pipeline: { id: id + 1000, source: "schedule" },
  commit: { id: SHA },
});

type Result = VitestReport["testResults"][number];
const file = (name: string, seconds: number, failure?: string, title = "does the thing"): Result => ({
  name: `/builds/group/project/src/${name}`,
  status: failure ? "failed" : "passed",
  startTime: 0,
  endTime: seconds * 1000,
  assertionResults: [{ status: failure ? "failed" : "passed", title, duration: seconds * 1000, failureMessages: failure ? [failure] : [] }],
});
const report = (...testResults: Result[]): VitestReport => ({ startTime: 0, testResults });

const jobs = [
  job(1, "success"),
  job(2, "failed", "job_execution_timeout"),
  job(3, "failed", "script_failure"),
  job(4, "failed", "script_failure"),
  job(5, "failed", "runner_system_failure"),
  job(6, "success"),
  job(7, "success", undefined, "2026-02-01T00:00:00Z"),
  { ...job(8, "success"), name: "heavy:render-fidelity" },
  job(9, "canceled"),
];
const reports = new Map<number, VitestReport>([
  [1, report(file("a.test.ts", 10), file("b.test.ts", 5))],
  [3, report(file("a.test.ts", 900, "AssertionError: expected /Users/somebody/x to equal 1"), file("b.test.ts", 6))],
  [4, report(file("b.test.ts", 7))],
  [6, report(file("a.test.ts", 100), file("b.test.ts", 5))],
]);
const options = { window, cut: 1.5, splitTests: new Map<string, number>(), sourceAt: () => undefined };

const accounted = (evidence: ReturnType<typeof buildEvidence>): number[] =>
  [...new Set([...evidence.killedJobs, ...evidence.excludedSamples.failedRuns, ...evidence.otherFailedJobs].map((r) => r.jobId))].sort((a, b) => a - b);

// The committed registry supplies the shape; its evidence is replaced by what the fixture gives.
function recorded(): ReturnType<typeof loadHeavyRegistry> {
  const registry = loadHeavyRegistry();
  registry.weightProvenance.jobs = [{ id: 1, shard: 1, wallSeconds: 600, suiteSeconds: 15 }];
  const method = "Rules. (0 of 0 jobs; x, so they are neither samples nor outliers) (outliers: 0 across 0 files; x) (kind none; x";
  registry.weightProvenance.workloadEvidence!.method = method;
  return withEvidence(registry, jobsInWindow(jobs, window), buildEvidence(jobs, reports, options), "2026-01-15T00:00:00Z");
}

describe("heavy re-weigh evidence", () => {
  it("names every failed and killed job of the input, and only heavy:cli jobs inside the window", () => {
    const evidence = buildEvidence(jobs, reports, options);
    expect(accounted(evidence)).toEqual([2, 3, 4, 5]);
    expect(evidence.killedJobs.map((k) => [k.jobId, k.durationSeconds])).toEqual([[2, 1805]]);
    expect(evidence.excludedSamples.failedRuns.map((r) => [r.jobId, r.file, r.cause.kind])).toEqual([[3, "src/a.test.ts", "test-failure"]]);
    expect(evidence.otherFailedJobs.map((o) => [o.jobId, o.failureReason])).toEqual([[4, "script_failure"], [5, "runner_system_failure"]]);
    expect(evidence.population).toEqual({ jobs: 6, withTimings: 4, killedAtJobLimit: 1, failedFileRuns: 1 });
    expect(evidence.excludedSamples.failedRuns[0]!.cause.detail).toContain("expected <path> to equal 1");
  });

  it("never weighs a failed run, leaves out an outlier, and names it", () => {
    const evidence = buildEvidence(jobs, reports, options);
    expect(evidence.largest.map((s) => [s.file, s.seconds, s.jobId])).toEqual([["src/a.test.ts", 10, 1], ["src/b.test.ts", 7, 4]]);
    expect(evidence.excludedSamples.outliers).toEqual([{ file: "src/a.test.ts", seconds: 100, jobId: 6 }]);
  });

  it("refuses a passed job whose report is missing instead of dropping its samples", () => {
    const partial = new Map(reports);
    partial.delete(1);
    expect(() => buildEvidence(jobs, partial, options)).toThrow(/job 1 passed but its report is missing/);
  });

  it("names why a timed-out run was left out", () => {
    const source = `it("waits", async () => {\n  }, 60_000);`;
    const run = (message: string, seconds: number, sourceAt: () => string | undefined) =>
      buildEvidence([job(3, "failed", "script_failure")], new Map([[3, report(file("a.test.ts", seconds, message, "waits"))]]), { ...options, sourceAt }).excludedSamples.failedRuns[0]!.cause.kind;
    expect(run("Error: STACK_TRACE_ERROR", 61, () => source)).toBe("test-timeout");
    expect(run("Error: STACK_TRACE_ERROR", 61, () => undefined)).toBe("unknown");
    expect(run("child timed out after 120000ms (signal SIGKILL)", 121, () => undefined)).toBe("child-process-timeout");
  });

  // 495-S1-1: the detail is committed to a public repository. Every made-up value is joined at run time.
  const password = ["zq-made", "up-pass-2649"].join("-");
  const bearer = ["zqMadeUp", "Bearer2649abcdefXYZ0123456789"].join("");
  const causeDetail = (message: string, title = "does the thing"): string =>
    buildEvidence([job(3, "failed", "script_failure")], new Map([[3, report(file("a.test.ts", 1, message, title))]]), options).excludedSamples.failedRuns[0]!.cause.detail;
  it.each([
    ["a URL credential", `Error: Command failed: git clone https://zq-user:${password}@git.invalid/x.git`, password],
    ["an authorization header", `Error: sent Authorization: Bearer ${bearer}`, bearer],
    ["a credential that the cut would split", `${"x".repeat(100)} https://zq-user:${password}@git.invalid/x.git`, password.slice(0, 7)],
    ["a path under /opt", "Error: ENOENT /opt/zq-private/engagement/key", "zq-private"],
    ["a path under /root", "Error: spawn /root/zq-private/bin failed", "zq-private"],
    ["a quoted path with a space", "Error: open '/Volumes/zq Disk/zq-private'", "zq-private"],
    ["an unquoted path with a space", "Error: open /Volumes/zq Disk/zq-private/x failed", "zq-private"],
    ["a path glued to a flag", "Error: cc -I/srv/zq-private/include", "zq-private"],
  ])("keeps %s out of a failed run's cause", (_shape, message, secret) => {
    expect(causeDetail(message)).not.toContain(secret);
  });

  // 495-S2-1: a colour code ends in a letter, which hid what followed it from the rules and the path pattern.
  const gitlabToken = ["glpat", "-", "zqMadeUp0123456789ab"].join("");
  const esc = String.fromCharCode(27);
  it.each([
    ["a token after a colour code", `Error: ${esc}[31m${gitlabToken}${esc}[39m`, gitlabToken],
    ["an assignment with a coloured key", `Error: ${esc}[33mAPI_KEY${esc}[39m=${password}`, password],
    ["a coloured /builds path", `Error: ${esc}[36m/builds/zq-private/p${esc}[39m`, "zq-private"],
    ["a coloured /Users path", `Error: at ${esc}[90m/Users/zq-private/x${esc}[39m`, "zq-private"],
    ["a path after an 8-bit colour code", `Error: ${String.fromCharCode(0x9b)}31m/builds/zq-private/p`, "zq-private"],
    ["a path after a written colour code", "Error: expected '\\u001b[31m/builds/zq-private/p'", "zq-private"],
  ])("keeps %s out of the cause, in the message and in a title", (_shape, text, secret) => {
    expect(causeDetail(text)).not.toContain(secret);
    expect(causeDetail("boom", text)).not.toContain(secret);
  });

  it("keeps a path and a credential in a test title out of the cause, and leaves a relative path readable", () => {
    expect(causeDetail("boom", "reads /Users/zq-operator/notes")).not.toContain("zq-operator");
    expect(causeDetail("boom", `rejects https://zq-user:${password}@git.invalid`)).not.toContain(password);
    expect(causeDetail("AssertionError: expected 1 to be 2 // Object.is equality")).toContain("2 // Object.is equality");
    expect(causeDetail("Error: read file:///opt/zq-private/a")).not.toContain("zq-private");
    expect(causeDetail("Error: src/cli/x.ts and /tmp/zq-run/y", "boom")).toContain("Error: src/cli/x.ts and <tmp>");
  });

  // 495-S1-2: both halves of the git operand come from GitLab.
  it.each([
    ["a commit id that is an option", "--output=zq", "a.test.ts"],
    ["a short commit id", "abc1234", "a.test.ts"],
    ["a path that climbs", SHA, "../../zq.test.ts"],
    ["a path holding a NUL", SHA, "a\0.test.ts"],
    ["a file outside src/", SHA, "/opt/zq/other.test.ts"],
  ])("refuses %s before git is asked for the source", (_shape, sha, name) => {
    const result = file("a.test.ts", 61, "Error: STACK_TRACE_ERROR");
    result.name = name.startsWith("/") ? name : `/builds/group/project/src/${name}`;
    let reads = 0;
    const bad = { ...job(3, "failed", "script_failure"), commit: { id: sha } };
    expect(() => buildEvidence([bad], new Map([[3, report(result)]]), { ...options, sourceAt: () => { reads++; return undefined; } })).toThrow(/commit id|repository-relative|outside src/);
    expect(reads).toBe(0);
  });

  it("reproduces its own record, and reports one that lost a failed run", () => {
    const registry = recorded();
    const generated = buildEvidence(jobs, reports, options);
    expect(evidenceDifferences(registry, jobsInWindow(jobs, window), generated)).toEqual([]);
    registry.weightProvenance.workloadEvidence!.excludedSamples!.failedRuns = [];
    expect(evidenceDifferences(registry, jobsInWindow(jobs, window), generated)).toEqual(["workloadEvidence.excludedSamples differs from what the input gives"]);
  });

  it("agrees with the job list, and catches a record that dropped a run and was recounted to match", () => {
    expect(jobListProblems(recorded(), jobs, window)).toEqual([]);

    const noKill = recorded();
    const evidence = noKill.weightProvenance.workloadEvidence!;
    evidence.killedJobs = [];
    evidence.population = { ...evidence.population!, jobs: 5, killedAtJobLimit: 0 };
    expect(jobListProblems(noKill, jobs, window)).toEqual(expect.arrayContaining([
      "the job list has 6 heavy:cli jobs in the window; population.jobs is 5",
      "job 2 was killed at the limit and killedJobs does not name it",
    ]));

    const noFailure = recorded();
    noFailure.weightProvenance.workloadEvidence!.excludedSamples!.failedRuns = [];
    noFailure.weightProvenance.workloadEvidence!.population!.failedFileRuns = 0;
    expect(jobListProblems(noFailure, jobs, window)).toEqual(["job 3 failed and nothing in the record names it"]);
  });

  it("stops paging a GitLab list that never ends", () => {
    let reads = 0;
    const full = Array.from({ length: 100 }, (_, id) => ({ id }));
    expect(() => listHeavyJobs(() => { reads++; return full; }, "p", window)).toThrow(/more than 100 pages/);
    expect(reads).toBe(100);
  });
});

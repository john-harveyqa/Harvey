import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
// @ts-expect-error: a plain ESM tool with no type declarations, imported for its one export.
import { dueHeavySchedules, glabOnce, pagedActiveJobs, run } from "./local-yield.mjs";

// GitLab #2375: local test runs yield to the hosted CI that shares this machine.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL = join(REPO_ROOT, "tools", "local-yield.mjs");
const scratch: string[] = [];
afterEach(() => {
  for (const path of scratch.splice(0)) rmSync(path, { recursive: true, force: true });
});

const WALL_START = Date.parse("2026-12-08T07:50:00Z");
type Job = { id: number; name: string; status: string; ref?: string; pipeline?: { id: number }; tag_list?: string[] };
type Read = { jobs: Job[] } | { error: string };

function harness(options: { env?: Record<string, string>; platform?: string; reads?: Read[]; budgetMinutes?: number; blocked?: Record<number, { blocked: boolean } | { error: string }>; scheduleReads?: Array<{ schedules: Array<{ id: number; description?: string; dueAt: number }> } | { error: string }>; runners?: (path: string) => { jobs: Array<{ online?: boolean; paused?: boolean; active?: boolean }> } | { error: string } } = {}) {
  const logs: string[] = [];
  const execs: string[][] = [];
  const envs: Array<Record<string, string | undefined>> = [];
  const reads = [...(options.reads ?? [])];
  let clock = 0;
  let readsMade = 0;
  const pipelineReads: number[] = [];
  const runnerPaths: string[] = [];
  const scheduleReads = [...(options.scheduleReads ?? [])];
  const deps = {
    env: { ...(options.budgetMinutes === undefined ? {} : { HARVEY_LOCAL_YIELD_WAIT_MINUTES: String(options.budgetMinutes) }), ...options.env },
    platform: options.platform ?? "darwin",
    log: (line: string) => logs.push(line),
    activeJobs: async () => {
      readsMade++;
      return reads.length > 1 ? reads.shift()! : (reads[0] ?? { jobs: [] });
    },
    listRunners: async (path: string) => {
      runnerPaths.push(path);
      return options.runners ? options.runners(path) : { error: "runner read not stubbed" };
    },
    heavySchedules: async () => (scheduleReads.length > 1 ? scheduleReads.shift()! : (scheduleReads[0] ?? { schedules: [] })),
    wallClock: () => WALL_START + clock,
    blockedPipeline: async (pipeline: number) => {
      pipelineReads.push(pipeline);
      return options.blocked?.[pipeline] ?? { blocked: false };
    },
    sleep: async (ms: number) => {
      clock += ms;
    },
    now: () => clock,
    pollMs: 60_000,
    exec: async (command: string[], env: Record<string, string | undefined>) => {
      execs.push(command);
      envs.push(env);
      return 0;
    },
  };
  return { deps, logs, execs, envs, readsMade: () => readsMade, pipelineReads, runnerPaths };
}

const verifyJob: Job = { id: 101, name: "light:verify", status: "running", ref: "refs/merge-requests/7/head", pipeline: { id: 55 } };

describe("local-yield (GitLab #2375)", () => {
  it("runs the command untouched and silent under CI, so hosted light:verify neither waits on itself nor changes", async () => {
    for (const key of ["CI", "GITLAB_CI", "GITHUB_ACTIONS"]) {
      const h = harness({ env: { [key]: "true" }, reads: [{ jobs: [verifyJob] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-hosted", "--", "verify-guard", "pnpm", "verify:steps"], h.deps)).toBe(0);
      expect(h.execs).toEqual([["verify-guard", "pnpm", "verify:steps"]]);
      expect(h.logs).toEqual([]);
      expect(h.readsMade()).toBe(0);
    }
  });

  it("runs at macOS background priority (taskpolicy -b) and only reads GitLab when asked to wait", async () => {
    const h = harness({ reads: [{ jobs: [verifyJob] }] });
    expect(await run(["--", "vitest", "run", "src/a.test.ts"], h.deps)).toBe(0);
    expect(h.execs).toEqual([["taskpolicy", "-b", "vitest", "run", "src/a.test.ts"]]);
    expect(h.readsMade()).toBe(0);
    expect(h.logs.join("\n")).toMatch(/background priority \(taskpolicy -b\)/);
  });

  it("says so and runs at normal priority off macOS", async () => {
    const h = harness({ platform: "linux" });
    await run(["--", "vitest", "run"], h.deps);
    expect(h.execs).toEqual([["vitest", "run"]]);
    expect(h.logs.join("\n")).toMatch(/not macOS \(linux\)/);
  });

  it("prints that the opt-out was used, and then neither waits nor lowers priority", async () => {
    const h = harness({ env: { HARVEY_LOCAL_YIELD: "off" }, reads: [{ jobs: [verifyJob] }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(0);
    expect(h.execs).toEqual([["pnpm", "verify:steps"]]);
    expect(h.readsMade()).toBe(0);
    expect(h.logs).toEqual([expect.stringMatching(/HARVEY_LOCAL_YIELD=off is set, so this run neither waits for hosted CI nor lowers its priority/)]);
  });

  it("waits while a hosted light:verify runs, naming the job and the deadline, then starts when it clears", async () => {
    const h = harness({ reads: [{ jobs: [verifyJob] }, { jobs: [verifyJob] }, { jobs: [] }], budgetMinutes: 30 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(0);
    expect(h.readsMade()).toBe(3);
    const text = h.logs.join("\n");
    expect(text).toMatch(/waiting: light:verify \(job 101, running, pipeline 55, ref refs\/merge-requests\/7\/head\) is running or queued/);
    expect(text).toMatch(/until 1970-01-01T00:30:00\.000Z \(30 min\); set HARVEY_LOCAL_YIELD=off to run now/);
    expect(text).toMatch(/hosted CI is clear after 120s; starting/);
    expect(h.logs.filter((line) => line.includes("waiting:"))).toHaveLength(1);
    expect(h.execs).toEqual([["taskpolicy", "-b", "pnpm", "verify:steps"]]);
  });

  it("waits for heavy jobs and the coverage run too, but not for the cheap jobs", async () => {
    for (const name of ["heavy:cli", "heavy:connected", "schedule:coverage-light"]) {
      const h = harness({ reads: [{ jobs: [{ id: 1, name, status: "running" }] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(75);
    }
    const cheap = harness({ reads: [{ jobs: ["ci:migration-contract", "light:delivery", "light:site-build", "ci:ready"].map((name, id) => ({ id, name, status: "running" })) }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "x"], cheap.deps)).toBe(0);
    expect(cheap.execs).toHaveLength(1);
  });

  it("waits for a watched job that is queued for the runner, not only one already running (MR !376 review 376-R1-2)", async () => {
    for (const status of ["pending", "waiting_for_resource", "preparing"]) {
      const h = harness({ reads: [{ jobs: [{ ...verifyJob, status }] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps), status).toBe(75);
      expect(h.logs.join("\n")).toContain(`light:verify (job 101, ${status}, pipeline 55`);
      expect(h.execs).toEqual([]);
    }
  });

  // GitLab #2726: the light checks moved to GitHub; what GitLab still queues for a runner nobody has online or unpaused never starts here.
  describe("only what a local runner can still start (GitLab #2726)", () => {
    const queued = (id: number, name: string, tag_list: string[], status = "pending"): Job => ({ id, name, status, ref: "main", pipeline: { id: 900 + id }, tag_list });
    const served = (tag: string) => (path: string) => ({ jobs: path.includes(`tag_list=${tag}`) ? [{ online: true, paused: false, active: true }] : [] });
    const wait = ["--wait-for-hosted", "--", "pnpm", "verify:steps"];

    it("does not hold for a queued light job when no online, unpaused runner serves its tags, and says which it skipped", async () => {
      const h = harness({ reads: [{ jobs: [queued(1, "light:verify", ["owned-linux"])] }], runners: () => ({ jobs: [] }), budgetMinutes: 0 });
      expect(await run(wait, h.deps)).toBe(0);
      expect(h.execs).toEqual([["taskpolicy", "-b", "pnpm", "verify:steps"]]);
      expect(h.logs.join("\n")).toContain("not waiting for queued jobs tagged owned-linux (first: light:verify (job 1, pending, pipeline 901, ref main)): no online, unpaused runner serves those tags");
      expect(h.runnerPaths).toEqual(["projects/87481294/runners?status=online&paused=false&tag_list=owned-linux&per_page=100"]);
    });

    it("still holds for a queued job whose tags a runner serves, and for a running job whatever the runners say", async () => {
      const a = harness({ reads: [{ jobs: [queued(1, "light:verify", ["owned-linux"])] }], runners: served("owned-linux"), budgetMinutes: 0 });
      expect(await run(wait, a.deps)).toBe(75);
      const b = harness({ reads: [{ jobs: [queued(2, "heavy:cli", ["owned-linux"], "running")] }], runners: () => ({ jobs: [] }), budgetMinutes: 0 });
      expect(await run(wait, b.deps)).toBe(75);
      expect(b.runnerPaths).toEqual([]);
    });

    it("judges each tag set on its own, in either order: an unserved job beside a served one leaves only the served one holding", async () => {
      const light = queued(1, "light:verify", ["owned-light"]);
      const heavy = queued(2, "heavy:cli", ["owned-linux"]);
      for (const jobs of [[light, heavy], [heavy, light]]) {
        const h = harness({ reads: [{ jobs }], runners: served("owned-linux"), budgetMinutes: 0 });
        expect(await run(wait, h.deps)).toBe(75);
        const refusal = h.logs.find((line) => line.includes("REFUSING")) ?? "";
        expect(refusal).toContain("heavy:cli (job 2");
        expect(refusal).not.toContain("light:verify");
      }
    });

    it("does not count a paused or offline runner, and counts the job as before when the runner read fails", async () => {
      for (const runner of [{ online: true, paused: true }, { online: false, paused: false }, { online: true, paused: false, active: false }]) {
        const h = harness({ reads: [{ jobs: [queued(1, "light:verify", ["owned-linux"])] }], runners: () => ({ jobs: [runner] }), budgetMinutes: 0 });
        expect(await run(wait, h.deps), JSON.stringify(runner)).toBe(0);
      }
      const h = harness({ reads: [{ jobs: [queued(1, "light:verify", ["owned-linux"])] }], runners: () => ({ error: "glab api exited 1" }), budgetMinutes: 0 });
      expect(await run(wait, h.deps)).toBe(75);
      expect(h.logs.join("\n")).toContain("could not tell whether a runner serves tags owned-linux (glab api exited 1); counting light:verify");
    });

    it("applies to the single-file path's heavy-only hold, and never reads runners for a job it does not watch", async () => {
      const h = harness({ reads: [{ jobs: [queued(1, "heavy:cli", ["owned-linux"]), queued(2, "light:verify", ["owned-light"])] }], runners: () => ({ jobs: [] }), budgetMinutes: 0 });
      expect(await run(["--wait-for-heavy", "--", "pnpm", "test:file", "x"], h.deps)).toBe(0);
      expect(h.runnerPaths).toEqual(["projects/87481294/runners?status=online&paused=false&tag_list=owned-linux&per_page=100"]);
    });
  });

  it("waits for a created job that can run, but not for one held behind an unplayed ci:ready", async () => {
    const created = { ...verifyJob, status: "created" };
    const runnable = harness({ reads: [{ jobs: [created] }], budgetMinutes: 0, blocked: { 55: { blocked: false } } });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], runnable.deps)).toBe(75);
    expect(runnable.pipelineReads).toEqual([55]);

    // A merge request whose ci:ready nobody has played keeps light:verify in `created` for days.
    const gated = harness({ reads: [{ jobs: [created, { ...created, id: 102, name: "heavy:cli" }] }], budgetMinutes: 0, blocked: { 55: { blocked: true } } });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], gated.deps)).toBe(0);
    expect(gated.pipelineReads).toEqual([55]);
    expect(gated.logs.join("\n")).not.toMatch(/waiting:|REFUSING/);
    expect(gated.execs).toEqual([["taskpolicy", "-b", "pnpm", "verify:steps"]]);

    const unreadable = harness({ reads: [{ jobs: [created] }], budgetMinutes: 0, blocked: { 55: { error: "glab api exited 1" } } });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], unreadable.deps)).toBe(0);
    expect(unreadable.logs.join("\n")).toMatch(/WARNING: could not tell whether light:verify \(job 101, created, pipeline 55.*\(glab api exited 1\); not waiting for it/);
  });

  it("does not wait for finished or unstarted-by-rule jobs of the watched names", async () => {
    const h = harness({ reads: [{ jobs: ["manual", "success", "failed", "canceled", "skipped"].map((status, id) => ({ id, name: "light:verify", status, pipeline: { id: 9 } })) }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(0);
    expect(h.pipelineReads).toEqual([]);
  });

  it("refuses with exit 75 at the deadline rather than compete, and runs nothing", async () => {
    const h = harness({ reads: [{ jobs: [verifyJob] }], budgetMinutes: 2 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(75);
    expect(h.execs).toEqual([]);
    expect(h.logs.join("\n")).toMatch(/REFUSING to start: light:verify \(job 101.*still running, queued or due after 120s, the 2 min deadline\. .*HARVEY_LOCAL_YIELD=off/);
  });

  it("fails open with a printed warning when GitLab cannot be read", async () => {
    const h = harness({ reads: [{ error: "glab api exited 1" }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(0);
    expect(h.logs.join("\n")).toMatch(/WARNING: could not read hosted CI jobs \(glab api exited 1\); proceeding without waiting/);
    expect(h.execs).toEqual([["taskpolicy", "-b", "pnpm", "verify:steps"]]);
  });

  it("marks the wrapped command's environment as inside the wrapper, except under CI where the environment is passed unchanged", async () => {
    const local = harness();
    await run(["--", "pnpm", "verify:guarded"], local.deps);
    expect(local.envs[0]!.HARVEY_LOCAL_YIELD_ACTIVE).toBe("1");
    const optedOut = harness({ env: { HARVEY_LOCAL_YIELD: "off" } });
    await run(["--", "pnpm", "verify:guarded"], optedOut.deps);
    expect(optedOut.envs[0]!.HARVEY_LOCAL_YIELD_ACTIVE).toBe("1");
    const ci = harness({ env: { CI: "true" } });
    await run(["--", "pnpm", "verify:guarded"], ci.deps);
    expect(ci.envs[0]).toEqual({ CI: "true" });
  });

  it("--notice says a directly run inner link of `pnpm verify` does not yield, and stays silent inside the wrapper or under CI", async () => {
    const direct = harness();
    expect(await run(["--notice", "verify:steps"], direct.deps)).toBe(0);
    expect(direct.logs).toEqual([expect.stringMatching(/^local-yield: `pnpm verify:steps` does not yield: it runs the full gate at normal priority without waiting for hosted CI\. `pnpm verify` is the yielding entry/)]);
    expect(direct.execs).toEqual([]);
    for (const env of [{ HARVEY_LOCAL_YIELD_ACTIVE: "1" }, { CI: "true" }, { GITLAB_CI: "true" }]) {
      const quiet = harness({ env });
      expect(await run(["--notice", "verify:guarded"], quiet.deps)).toBe(0);
      expect(quiet.logs, JSON.stringify(env)).toEqual([]);
    }
    expect(await run(["--notice"], harness().deps)).toBe(2);
    expect(await run(["--notice", "a", "b"], harness().deps)).toBe(2);
  });

  describe("--wait-for-heavy (GitLab #2650: the single-file path holds for the nightly heavy run, and only for heavy)", () => {
    const nightly: Job = { id: 900, name: "heavy:cli", status: "running", ref: "main", pipeline: { id: 4242 } };

    it("waits while a heavy job runs, names its pipeline and the deadline, releases when it ends, then runs at background priority", async () => {
      const h = harness({ reads: [{ jobs: [nightly] }, { jobs: [{ ...nightly, status: "pending" }] }, { jobs: [] }] });
      expect(await run(["--wait-for-heavy", "--", "vitest", "run", "x.test.ts"], h.deps)).toBe(0);
      expect(h.readsMade()).toBe(3);
      const text = h.logs.join("\n");
      expect(text).toMatch(/waiting: heavy:cli \(job 900, running, pipeline 4242, ref main\) is running or queued/);
      expect(text).toMatch(/until 1970-01-01T01:00:00\.000Z \(60 min\)/);
      expect(text).toMatch(/hosted heavy CI is clear after 120s; starting/);
      expect(h.execs).toEqual([["taskpolicy", "-b", "vitest", "run", "x.test.ts"]]);
    });

    it("does not wait for light jobs, which are queued almost continuously, nor for the coverage run", async () => {
      const jobs = ["light:verify", "light:push-gates", "light:push-digest", "schedule:coverage-light"].map((name, id) => ({ id, name, status: "pending", pipeline: { id: 1 } }));
      const h = harness({ reads: [{ jobs }], budgetMinutes: 0 });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(0);
      expect(h.readsMade()).toBe(1);
      expect(h.logs.join("\n")).not.toMatch(/waiting|REFUSING/);
      const wide = harness({ reads: [{ jobs }], budgetMinutes: 0 });
      expect(await run(["--wait-for-hosted", "--", "x"], wide.deps)).toBe(75);
    });

    it("refuses with exit 75 at the ceiling, which is 60 minutes unless HARVEY_LOCAL_YIELD_WAIT_MINUTES says otherwise", async () => {
      const h = harness({ reads: [{ jobs: [nightly] }] });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(75);
      expect(h.logs.join("\n")).toMatch(/REFUSING to start: heavy:cli \(job 900, running, pipeline 4242.*after 3600s, the 60 min deadline/);
      expect(h.execs).toEqual([]);
      const short = harness({ reads: [{ jobs: [nightly] }], budgetMinutes: 5 });
      expect(await run(["--wait-for-heavy", "--", "x"], short.deps)).toBe(75);
      expect(short.logs.join("\n")).toMatch(/after 300s, the 5 min deadline/);
    });

    it("follows the pipeline, not the clock: a created heavy job counts only when its pipeline can run", async () => {
      const created: Job = { id: 901, name: "heavy:cli", status: "created", pipeline: { id: 77 } };
      const runnable = harness({ reads: [{ jobs: [created] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-heavy", "--", "x"], runnable.deps)).toBe(75);
      const held = harness({ reads: [{ jobs: [created] }], budgetMinutes: 0, blocked: { 77: { blocked: true } } });
      expect(await run(["--wait-for-heavy", "--", "x"], held.deps)).toBe(0);
    });

    it("HARVEY_LOCAL_YIELD=off skips the wait and says so; CI and a GitLab read failure do not hold the run", async () => {
      const off = harness({ env: { HARVEY_LOCAL_YIELD: "off" }, reads: [{ jobs: [nightly] }] });
      expect(await run(["--wait-for-heavy", "--", "x"], off.deps)).toBe(0);
      expect(off.readsMade()).toBe(0);
      expect(off.logs.join("\n")).toMatch(/HARVEY_LOCAL_YIELD=off is set, so this run neither waits/);
      const ci = harness({ env: { CI: "true" }, reads: [{ jobs: [nightly] }] });
      expect(await run(["--wait-for-heavy", "--", "x"], ci.deps)).toBe(0);
      expect(ci.readsMade()).toBe(0);
      const broken = harness({ reads: [{ error: "glab api exited 4" }] });
      expect(await run(["--wait-for-heavy", "--", "x"], broken.deps)).toBe(0);
      expect(broken.logs.join("\n")).toMatch(/WARNING: could not read hosted CI jobs \(glab api exited 4\)/);
    });
  });

  describe("heavy schedule due within a margin, and the paged job read (GitLab #2650)", () => {
    const due = (minutesFromStart: number) => ({ id: 4509617, description: "Nightly heavy", dueAt: WALL_START + minutesFromStart * 60_000 });

    it("holds for a heavy schedule that is due, then releases when it is no longer due, naming the margin and grace", async () => {
      const h = harness({ reads: [{ jobs: [] }], scheduleReads: [{ schedules: [due(10)] }, { schedules: [due(10)] }, { schedules: [] }] });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(0);
      const text = h.logs.join("\n");
      expect(text).toMatch(/waiting: heavy schedule 4509617 \(Nightly heavy\) due in 10 min \(15 min margin before, 30 min grace after\)/);
      expect(text).toMatch(/hosted heavy CI is clear after 120s; starting/);
    });

    it("says an overdue schedule has not been started, and refuses at the ceiling", async () => {
      const h = harness({ reads: [{ jobs: [] }], scheduleReads: [{ schedules: [due(-8)] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(75);
      expect(h.logs.join("\n")).toMatch(/heavy schedule 4509617 \(Nightly heavy\) due 8 min ago and GitLab has not yet moved its next run on/);
    });

    it("warns and proceeds when the schedule read fails", async () => {
      const h = harness({ reads: [{ jobs: [] }], scheduleReads: [{ error: "glab api exited 4" }] });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(0);
      expect(h.logs.join("\n")).toMatch(/WARNING: could not read pipeline schedules \(glab api exited 4\)/);
    });

    const list = [
      { id: 1, active: true, next_run_at: "2026-12-08T08:00:00.000Z", description: "heavy" },
      { id: 2, active: true, next_run_at: "2026-12-08T08:05:00.000Z", description: "light kind" },
      { id: 3, active: false, next_run_at: "2026-12-08T08:00:00.000Z", description: "paused heavy" },
      { id: 4, active: true, next_run_at: "2026-12-09T08:00:00.000Z", description: "tomorrow" },
      { id: 5, active: true, next_run_at: "2026-12-08T08:02:00.000Z", description: "connected" },
    ];
    const kinds: Record<string, string> = { "projects/87481294/pipeline_schedules/1": "heavy", "projects/87481294/pipeline_schedules/2": "light", "projects/87481294/pipeline_schedules/3": "heavy", "projects/87481294/pipeline_schedules/5": "connected" };
    const readers = (calls: string[]) => ({
      all: async () => ({ jobs: list }),
      record: async (path: string) => {
        calls.push(path);
        return { value: { variables: [{ key: "HARVEY_SCHEDULE_KIND", value: kinds[path] }] } };
      },
    });

    it("picks active schedules of a heavy kind inside [due - 15 min, due + 30 min], by variable, and fetches only candidates", async () => {
      const at = (iso: string) => Date.parse(iso);
      for (const [now, expected] of [
        ["2026-12-08T07:44:00Z", []],
        ["2026-12-08T07:46:00Z", [1]],
        ["2026-12-08T08:08:00Z", [1, 5]],
        ["2026-12-08T08:31:00Z", [5]],
        ["2026-12-08T08:33:00Z", []],
      ] as const) {
        const calls: string[] = [];
        const r = readers(calls);
        const found = await dueHeavySchedules(at(now), r.all, r.record);
        expect("schedules" in found && found.schedules.map((x: { id: number }) => x.id), now).toEqual(expected);
        expect(calls.every((path) => !/\/(3|4)$/.test(path)), "inactive and far schedules are never fetched").toBe(true);
      }
    });

    it("a schedule read or record failure is reported as an error, not as clear", async () => {
      expect(await dueHeavySchedules(0, async () => ({ error: "glab api exited 4" }), async () => ({ value: {} }))).toEqual({ error: "glab api exited 4" });
      const r = readers([]);
      expect(await dueHeavySchedules(Date.parse("2026-12-08T07:55:00Z"), r.all, async () => ({ error: "glab api exited 7" }))).toEqual({ error: "glab api exited 7" });
    });

    it("warns, once, about a schedule record that comes back without its variables, and holds for the readable ones", async () => {
      const r = readers([]);
      const found = await dueHeavySchedules(Date.parse("2026-12-08T07:55:00Z"), r.all, async (path: string) => (path.endsWith("/1") ? { value: { variables: null } } : r.record(path)));
      expect(found).toMatchObject({ unreadable: [1] });
      const h = harness({ reads: [{ jobs: [] }], scheduleReads: [{ schedules: [], unreadable: [1] }, { schedules: [due(5)], unreadable: [1] }, { schedules: [], unreadable: [1] }] });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(0);
      expect(h.logs.filter((line) => /pipeline schedule 1 came back without its variables/.test(line))).toHaveLength(1);
    });

    const manyUnplayed = (count: number, extra: Job[] = []): Job[] => [...extra, ...Array.from({ length: count }, (_, i) => ({ id: 500 + i, name: "light:verify", status: "created", pipeline: { id: 7000 + i } }))];

    it("does not resolve one pipeline per created job while a running or pending job already holds the run", async () => {
      const h = harness({ reads: [{ jobs: manyUnplayed(150, [{ id: 1, name: "light:verify", status: "pending", pipeline: { id: 1 } }]) }], budgetMinutes: 0, blocked: {} });
      expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(75);
      expect(h.pipelineReads).toHaveLength(0);
    });

    it("drops a kept 'blocked' answer once the listing shows that pipeline's ci:ready pending, so the hold stays while it waits for a runner", async () => {
      const created: Job = { id: 600, name: "light:verify", status: "created", pipeline: { id: 8100 } };
      const played: Job = { id: 601, name: "ci:ready", status: "pending", pipeline: { id: 8100 } };
      const h = harness({ reads: [{ jobs: [created] }, { jobs: [created, played] }, { jobs: [] }], scheduleReads: [{ schedules: [due(5)] }, { schedules: [] }], blocked: { 8100: { blocked: true } }, budgetMinutes: 30 });
      expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(0);
      expect(h.readsMade()).toBe(3);
      expect(h.logs.join("\n")).toMatch(/hosted CI is clear after 120s/);
      expect(h.pipelineReads).toEqual([8100]);
    });

    it("does not keep a failed pipeline read: it is asked again on the next poll, warning once per poll", async () => {
      const created: Job = { id: 600, name: "light:verify", status: "created", pipeline: { id: 8200 } };
      const answers: Array<{ blocked: boolean } | { error: string }> = [{ error: "glab api exited 429" }, { blocked: true }];
      const h = harness({ reads: [{ jobs: [created] }], scheduleReads: [{ schedules: [due(5)] }, { schedules: [due(5)] }, { schedules: [] }], budgetMinutes: 30 });
      h.deps.blockedPipeline = async (pipeline: number) => {
        h.pipelineReads.push(pipeline);
        return answers.shift() ?? { blocked: true };
      };
      expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(0);
      expect(h.pipelineReads).toEqual([8200, 8200]);
      expect(h.logs.filter((line) => /could not tell whether light:verify \(job 600.*glab api exited 429/.test(line))).toHaveLength(1);
    });

    it("asks once per pipeline for the whole run, not once per poll, when only unplayed pipelines are listed", async () => {
      const jobs = manyUnplayed(40);
      const blocked = Object.fromEntries(jobs.map((job) => [job.pipeline!.id, { blocked: true }]));
      const h = harness({ reads: [{ jobs }], scheduleReads: [{ schedules: [due(5)] }, { schedules: [due(5)] }, { schedules: [due(5)] }, { schedules: [] }], blocked, budgetMinutes: 30 });
      expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(0);
      expect(h.readsMade()).toBe(4);
      expect(h.pipelineReads).toHaveLength(40);
    });

    const jobsOnPage = (page: number, total: number) => Array.from({ length: Math.min(100, total - (page - 1) * 100) }, (_, i) => ({ id: page * 1000 + i, name: "ci:ready", status: "created", pipeline: { id: page } }));

    it("pages through the listing so a heavy job on a later page holds the run", async () => {
      const pages: Job[][] = [jobsOnPage(1, 250), jobsOnPage(2, 250), [...jobsOnPage(3, 250).slice(0, 49), { id: 9, name: "heavy:cli", status: "running", pipeline: { id: 4242 } }]];
      const seen: string[] = [];
      const h = harness({ budgetMinutes: 0 });
      const deps: Record<string, unknown> = {
        ...h.deps,
        listPage: async (path: string) => {
          seen.push(path);
          return { jobs: pages[Number(/[?&]page=(\d+)/.exec(path)![1]) - 1] ?? [] };
        },
      };
      delete deps.activeJobs;
      expect(await run(["--wait-for-heavy", "--", "x"], deps)).toBe(75);
      expect(seen).toHaveLength(3);
      expect(h.logs.join("\n")).toMatch(/REFUSING to start: heavy:cli \(job 9, running, pipeline 4242/);
      expect(h.logs.join("\n")).not.toMatch(/cut off/);
    });

    it("stops at the page limit and says the read was cut off, naming the count", async () => {
      let calls = 0;
      const read = await pagedActiveJobs(async () => {
        calls++;
        return { jobs: jobsOnPage(1, 100) };
      }, 3);
      expect(calls).toBe(3);
      expect(read).toMatchObject({ truncated: true });
      expect((read as { jobs: unknown[] }).jobs).toHaveLength(300);
      const h = harness({ reads: [{ ...read, jobs: (read as { jobs: Job[] }).jobs, truncated: true } as never] });
      expect(await run(["--wait-for-heavy", "--", "x"], h.deps)).toBe(0);
      expect(h.logs.join("\n")).toMatch(/WARNING: the active-job listing was cut off after 300 jobs \(10 pages of 100\)/);
    });

    it("a failure on a later page is a truncated read with the reason, a failure on the first page is an error", async () => {
      const later = await pagedActiveJobs(async (path: string) => (path.endsWith("page=2") ? { error: "glab api exited 429" } : { jobs: jobsOnPage(1, 100) }));
      expect(later).toMatchObject({ truncated: true, partialError: "glab api exited 429" });
      expect(await pagedActiveJobs(async () => ({ error: "glab api exited 4" }))).toEqual({ error: "glab api exited 4" });
    });
  });

  it("refuses a missing command or an unknown option with exit 2", async () => {
    for (const argv of [[], ["--"], ["vitest"], ["--wait", "--", "vitest"]]) {
      const h = harness();
      expect(await run(argv, h.deps)).toBe(2);
      expect(h.execs).toEqual([]);
    }
  });
});

// Review finding 366-R1-1: a run makes many reads, so the HTTP 429 waits are bounded per run and not per read.
describe("local-yield while GitLab keeps answering 429 (GitLab #3582)", () => {
  // The job page answers with six created heavy jobs of six pipelines; every later read is a 429.
  const queued = Array.from({ length: 6 }, (_, i) => ({ id: i, name: "heavy:cli", status: "created", pipeline: { id: 100 + i }, tag_list: ["h"] }));
  async function heldAt429(minutes: string | undefined, rateLimitedFrom = 2) {
    let calls = 0;
    let clock = 0;
    let waited = 0;
    const execs: string[][] = [];
    const code = await run(["--wait-for-heavy", "--", "vitest"], {
      env: minutes === undefined ? {} : { HARVEY_LOCAL_YIELD_WAIT_MINUTES: minutes },
      platform: "linux",
      log: () => {},
      now: () => clock,
      wallClock: () => WALL_START,
      sleep: async (ms: number) => { clock += ms; },
      retrySleep: async (seconds: number) => { waited += seconds; clock += seconds * 1000; },
      readGlab: async () => (++calls < rateLimitedFrom ? { jobs: queued } : { error: "glab api exited 1", rateLimited: true }),
      exec: async (command: string[]) => { execs.push(command); return 0; },
    });
    return { code, calls, waited, execs };
  }

  it.each([
    // Reads: the job page, six runner reads, six pipeline reads, the schedule list. The back-off adds 7 calls once.
    ["the default deadline", undefined, 127, 21],
    ["a zero deadline", "0", 0, 14],
    ["a deadline shorter than the back-off", "0.25", 15, 18],
  ])("with %s the 429 waits of the whole run stay within one total", async (_name, minutes, seconds, calls) => {
    const result = await heldAt429(minutes);
    expect({ waited: result.waited, calls: result.calls }).toEqual({ waited: seconds, calls });
    expect(result.execs.length + (result.code === 75 ? 1 : 0)).toBe(1);
  });

  it("starts the command after one back-off when every read is a 429", async () => {
    const result = await heldAt429(undefined, 1);
    expect(result).toMatchObject({ code: 0, waited: 127, calls: 8, execs: [["vitest"]] });
  });
});

describe("local-yield as launched (GitLab #2375)", () => {
  function fakeGlab(body: string): string {
    const bin = mkdtempSync(join(tmpdir(), "local-yield-bin-"));
    scratch.push(bin);
    writeFileSync(join(bin, "glab"), `#!/bin/sh\n${body}\n`);
    chmodSync(join(bin, "glab"), 0o755);
    return bin;
  }
  const launch = (args: string[], env: Record<string, string>) =>
    spawnSync(process.execPath, [TOOL, ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", ...env } });

  // GitLab #3906: `survived` appears only when the stub outlived its deadline, so no clock is read.
  it("kills a glab that ignores SIGTERM and never answers, and says which read", async () => {
    const bin = fakeGlab(`trap '' TERM\nsleep 6\n: > "$(dirname "$0")/survived"`);
    vi.stubEnv("PATH", `${bin}${delimiter}${process.env.PATH}`);
    try {
      expect(await glabOnce("projects/1/jobs", true, 1000)).toEqual({ error: "glab api projects/1/jobs did not answer within 1s" });
    } finally { vi.unstubAllEnvs(); }
    expect(existsSync(join(bin, "survived"))).toBe(false);
  }, 30_000);

  it("passes the command's exit status through", () => {
    const result = launch(["--", process.execPath, "-e", "process.exit(3)"], {});
    expect(result.status).toBe(3);
  });

  it("reads active jobs through glab and refuses on a running light:verify (stub glab, no network)", () => {
    const bin = fakeGlab(`echo '[{"id":9,"name":"light:verify","status":"running","ref":"main","pipeline":{"id":4}}]'`);
    const result = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], { PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" });
    expect(result.status).toBe(75);
    expect(result.stderr).toMatch(/REFUSING to start: light:verify \(job 9, running, pipeline 4, ref main\)/);
  });

  // The stub answers the project jobs list (which must ask for the queued scopes) and pipeline 4's manual jobs.
  const twoPathGlab = (manual: string) =>
    fakeGlab([
      `case "$2" in`,
      `  projects/87481294/pipelines/4/jobs\\?scope\\[\\]=manual*) echo '${manual}' ;;`,
      `  *scope\\[\\]=pending*scope\\[\\]=waiting_for_resource*scope\\[\\]=created*) echo '[{"id":9,"name":"light:verify","status":"created","ref":"refs/merge-requests/7/head","pipeline":{"id":4}}]' ;;`,
      `  projects/87481294/pipeline_schedules) echo "[]" ;;`,
      `  *) exit 9 ;;`,
      `esac`,
    ].join("\n"));

  it("as launched, a created light:verify behind an unplayed ci:ready does not hold a local run; a runnable one does", () => {
    const env = (bin: string) => ({ PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" });
    const gated = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], env(twoPathGlab(`[{"id":8,"name":"ci:ready","status":"manual","allow_failure":false}]`)));
    expect(gated.status, gated.stderr).toBe(0);
    expect(gated.stderr).not.toMatch(/WARNING|REFUSING/);
    const runnable = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], env(twoPathGlab(`[]`)));
    expect(runnable.status, runnable.stderr).toBe(75);
    expect(runnable.stderr).toMatch(/REFUSING to start: light:verify \(job 9, created, pipeline 4/);
    // A manual job that may fail does not hold the pipeline, so the created job behind it can run.
    const optional = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], env(twoPathGlab(`[{"id":8,"name":"manual:optional","status":"manual","allow_failure":true}]`)));
    expect(optional.status, optional.stderr).toBe(75);
  });

  it("as launched, `--notice` prints its line only outside the wrapper and outside CI", () => {
    const direct = launch(["--notice", "verify:guarded"], {});
    expect(direct.status).toBe(0);
    expect(direct.stderr).toMatch(/`pnpm verify:guarded` does not yield/);
    expect(launch(["--notice", "verify:guarded"], { CI: "true" }).stderr).toBe("");
    expect(launch(["--notice", "verify:guarded"], { HARVEY_LOCAL_YIELD_ACTIVE: "1" }).stderr).toBe("");
  });

  it("holds a heavy job through glab and refuses when launched with --wait-for-heavy, and a run with no wait flag never reads GitLab", () => {
    const bin = fakeGlab(`echo '[{"id":5,"name":"heavy:cli","status":"running","ref":"main","pipeline":{"id":4242}}]'`);
    const env = { PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" };
    const held = launch(["--wait-for-heavy", "--", process.execPath, "-e", "process.exit(0)"], env);
    expect(held.status, held.stderr).toBe(75);
    expect(held.stderr).toMatch(/pipeline 4242/);
    expect(launch(["--", process.execPath, "-e", "process.exit(0)"], env).status).toBe(0);
  });

  it("as launched, a due heavy schedule served by glab holds the run and names the schedule; the same schedule on a light kind does not", () => {
    const dueAt = new Date(Date.now() - 5 * 60_000).toISOString();
    const stub = (kind: string) =>
      fakeGlab(
        [
          `case "$2" in`,
          `  projects/87481294/pipeline_schedules/7) echo '{"variables":[{"key":"HARVEY_SCHEDULE_KIND","value":"${kind}"}]}' ;;`,
          `  projects/87481294/pipeline_schedules) echo '[{"id":7,"description":"stub nightly","active":true,"next_run_at":"${dueAt}"}]' ;;`,
          `  *) echo '[]' ;;`,
          `esac`,
        ].join("\n"),
      );
    const env = (bin: string) => ({ PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" });
    const held = launch(["--wait-for-heavy", "--", process.execPath, "-e", "process.exit(0)"], env(stub("heavy")));
    expect(held.status, held.stderr).toBe(75);
    expect(held.stderr).toMatch(/REFUSING to start: heavy schedule 7 \(stub nightly\) due 5 min ago/);
    const light = launch(["--wait-for-heavy", "--", process.execPath, "-e", "process.exit(0)"], env(stub("light")));
    expect(light.status, light.stderr).toBe(0);
  });

  it("waits out an HTTP 429 on the job read instead of letting the run start beside hosted CI (GitLab #3582)", () => {
    const bin = fakeGlab([
      `if [ ! -e "$0.asked" ]; then : > "$0.asked"; echo 'glab: 429 Too Many Requests (HTTP 429)' >&2; exit 1; fi`,
      `echo '[]'`,
    ].join("\n"));
    const result = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], { PATH: `${bin}:${process.env.PATH}` });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toMatch(/GitLab answered 429 \(rate limit\); retrying in 1 s/);
    expect(result.stderr).not.toMatch(/WARNING|Too Many Requests/);
  });

  it("asks with --include and waits the Retry-After GitLab sent", () => {
    const bin = fakeGlab([
      `[ "$3" = --include ] || exit 9`,
      `if [ ! -e "$0.asked" ]; then : > "$0.asked"; printf 'HTTP/2.0 429 Too Many Requests\\r\\nRetry-After: 2\\r\\n\\r\\n{}'; echo '(HTTP 429)' >&2; exit 1; fi`,
      `printf 'HTTP/2.0 200 OK\\r\\n\\r\\n[]'`,
    ].join("\n"));
    const result = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], { PATH: `${bin}:${process.env.PATH}` });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toMatch(/retrying in 2 s/);
    expect(result.stderr).not.toMatch(/WARNING/);
  });

  it("fails open, printing only glab's exit status, when glab fails", () => {
    const bin = fakeGlab(`echo 'secret-looking glab output' >&2; echo 'not json'; exit 4`);
    const result = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], { PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" });
    expect(result.status).toBe(0);
    expect(result.stderr).toMatch(/WARNING: could not read hosted CI jobs \(glab api exited 4\)/);
    expect(result.stderr).not.toMatch(/secret-looking/);
  });

  it("is what `pnpm verify`, `pnpm test` and `pnpm test:file` launch, and the inner verify links announce themselves", () => {
    const scripts = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")).scripts as Record<string, string>;
    expect(scripts.verify).toBe("node tools/local-yield.mjs --wait-for-hosted -- pnpm verify:guarded");
    expect(scripts["verify:guarded"]).toBe("node tools/local-yield.mjs --notice verify:guarded && verify-guard pnpm verify:steps");
    expect(scripts["verify:steps"]).toMatch(/^node tools\/verify-steps\.mjs --needs=test:select=typecheck:measured,lint -- node tools\/local-yield\.mjs --notice verify:steps -- pnpm typecheck:measured -- /);
    expect(scripts.test).toBe("node tools/local-yield.mjs --wait-for-heavy -- vitest run --passWithNoTests");
    expect(scripts["test:file"]).toBe("node tools/local-yield.mjs --wait-for-heavy -- vitest run");
  });
});

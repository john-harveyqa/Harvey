#!/usr/bin/env node
// Make a local test run yield to the hosted CI that shares this machine (GitLab #2375).
//
//   node tools/local-yield.mjs [--wait-for-hosted | --wait-for-heavy] -- <command> [args...]
//
// WHY. The GitLab runners are Colima VMs on the same Mac that sweep agents run tests on. On
// 2026-11-28 ten hosted checks failed on load alone, every one in files the change did not touch,
// while local agents ran the light suite beside them. The shared verify-guard
// (@harvieux/verify-guard) serializes local verifies against each other and annotates load, but it
// deliberately does nothing about CI. This wrapper sits in front of it and of single-file test runs.
//
// TWO MECHANISMS, NEITHER UNDER CI.
//
//   1. BACKGROUND PRIORITY on macOS: the command runs under `taskpolicy -b` (PRIO_DARWIN_BG, which
//      every child inherits). MEASURED 2026-11-28 on this 10-core host with the CI VM busy, ten local
//      busy loops beside four default-priority ones: the CI VM process got 0.82 CPU-s/s with the loops
//      at default priority, 0.79 at `nice -n 19` and 1.11 under `taskpolicy -b`, against 1.05-1.13 with
//      no local load; the default-priority loops kept 64%, 61% and 83% of their unloaded throughput.
//      `nice` does not move the share on macOS, so it is not used. Elsewhere the command runs unchanged
//      and the wrapper says so.
//
//   2. WAIT FOR HOSTED CI (only with --wait-for-hosted, which `pnpm verify` passes). Before starting,
//      read this project's active jobs through `glab api` and, while a light:verify, heavy:* or
//      schedule:coverage-light job is running OR queued to run, wait with a printed reason and a
//      printed deadline. Queued counts: owned-linux runs one job at a time, so a light:verify that is
//      `pending` behind light:delivery, or `waiting_for_resource`, starts minutes later beside whatever
//      the local gate began (MEASURED 2026-11-28 20:27-20:31Z, MR !376 review 376-R1-2). A `created`
//      job counts only when it can run: one whose pipeline holds an unplayed blocking manual job (a
//      merge request whose `ci:ready` nobody has played, GitLab #2375) may sit there for days and must
//      not stall local work. At the deadline, refuse (exit 75) rather than compete. When GitLab cannot
//      be read (no glab, no auth, offline, a timeout, unparseable output) it FAILS OPEN with a printed
//      warning: a local gate that a network outage blocks would be routed around.
//
//   3. WAIT FOR HOSTED HEAVY ONLY (--wait-for-heavy, which `pnpm test:file` and `pnpm test` pass; GitLab
//      #2650). Same read, same queued/created rules and same fail-open, but only a heavy:* job holds the
//      run, because since !482 every merge-request push queues light jobs almost continuously and a wait
//      on those would never open for the single-file path executors use. The hold follows the pipeline
//      that GitLab actually shows (the 08:00Z nightly, a delayed one or one played by hand), never the
//      clock, with one schedule-derived addition: an active schedule whose HARVEY_SCHEDULE_KIND is heavy
//      or connected also holds the run from 15 minutes before its next_run_at until GitLab moves that
//      time on, which its scheduler does just before it creates the pipeline (MEASURED: due 08:00Z,
//      pipelines created 08:08-08:10Z), for at most 30 minutes after the due time. Both numbers are
//      chosen, not measured limits. A check costs at most 10 job-listing calls (100 jobs per page; a
//      cut-off read prints a warning naming the count), one schedule-list call and one record call per
//      schedule inside that window, plus one call per distinct pipeline holding a created watched job,
//      but only when no running, pending or waiting watched job already holds the run, and each
//      pipeline's answer is kept for the rest of the run, except that the answer for a pipeline is
//      dropped to "can run" when the listing shows its ci:ready pending or running (played, waiting for
//      a runner; its light:verify stays `created` until it finishes), and an answer that failed to read
//      is never kept. A failed schedule read warns and proceeds,
//      and so does a schedule record that comes back without its variables. The deadline is HARVEY_LOCAL_YIELD_WAIT_MINUTES when set, else 60 minutes (a chosen
//      default, not a measured nightly duration); at it the run is refused with exit 75. If both flags
//      are given, the wider --wait-for-hosted set applies.
//
//   4. ONLY WHAT STILL RUNS ON THIS MAC (GitLab #2726). Code review and the light checks moved to GitHub, whose
//      runners are not this machine (GitLab #2721). What stays here is what GitLab's local runners still serve:
//      the heavy:* jobs, the macOS sandbox runner, and any light job until its runner is paused. A job that is
//      running or preparing always counts (it holds a runner now). A job that is only queued (pending,
//      waiting_for_resource or created-and-able-to-run) counts only while an online, unpaused runner carries
//      all of its tags, read once per tag set per poll from `projects/<id>/runners`; otherwise nobody here will
//      ever start it, and holding for it would stall every local test run until the deadline. The skipped job
//      is named in a printed line, so a job ignored is never silent. A runner read that fails counts the queued
//      job as before (the deadline bounds it). No call goes to GitHub: nothing GitHub runs shares this host.
//
// Under CI (CI, GITLAB_CI or GITHUB_ACTIONS set) the command runs exactly as given, with nothing
// printed: hosted light:verify runs `pnpm verify` too, and must neither wait on itself nor change.
// HARVEY_LOCAL_YIELD=off skips both mechanisms and prints that it did, so a bypass is never silent.
// glab authenticates from its own store; nothing here reads, passes or prints a token, and a failed
// call is reported by its exit status alone, never by its output.

import { spawn } from "node:child_process";
import os from "node:os";
import { clearTimeout, setTimeout } from "node:timers";
import { isCliEntryPoint } from "../src/cli-entry-point.ts";
import { isRateLimited, RATE_LIMIT_WAITS_SECONDS, retryOnRateLimitAsync, splitResponse } from "../src/rate-limit-retry.ts";

const PROJECT_ID = "87481294";
/** Statuses in which a job holds, or is about to take, a runner slot. `created` is resolved per pipeline. */
const ACTIVE = ["running", "preparing", "pending", "waiting_for_resource"];
const JOBS_PATH = `projects/${PROJECT_ID}/jobs?${[...ACTIVE, "created"].map((s) => `scope[]=${s}`).join("&")}&per_page=100`;
/** The listing is id-descending and mostly `created` jobs of unplayed merge-request pipelines (MEASURED 2026-12-07: 698 active jobs, 7 pages), so a running heavy job can sit past page 1. */
const JOBS_PER_PAGE = 100;
/** At most this many calls per check for the job read (1000 jobs); past it the read is reported truncated. */
const MAX_JOB_PAGES = 10;
const SCHEDULES_PATH = `projects/${PROJECT_ID}/pipeline_schedules`;
const scheduleDetailPath = (id) => `${SCHEDULES_PATH}/${id}`;
/** Schedule kinds whose pipeline runs heavy:* jobs (.gitlab-ci.yml: `heavy` runs the heavy:cli shards and more, `connected` runs heavy:connected). */
const HEAVY_SCHEDULE_KINDS = ["heavy", "connected"];
/** Hold this long before a heavy schedule's next_run_at. A chosen margin: a test run begun any later overlaps the pipeline's first jobs. */
const SCHEDULE_MARGIN_MS = 15 * 60_000;
/** Hold this long after next_run_at while GitLab has not moved it on (it does so just before creating the pipeline). MEASURED 2026-12-06 and -07: due 08:00Z, pipelines created 08:08-08:10Z; 30 minutes is a chosen allowance of about three times that. */
const SCHEDULE_GRACE_MS = 30 * 60_000;
/** Runners that could start a job with these tags: online and unpaused. The server filters on the tags (the sweep runbook reads the macOS runner the same way). */
const runnersServingPath = (tags) => `projects/${PROJECT_ID}/runners?status=online&paused=false&tag_list=${tags.map(encodeURIComponent).join(",")}&per_page=100`;
const QUEUED = ["pending", "waiting_for_resource", "created"];
const pipelineManualPath = (pipeline) => `projects/${PROJECT_ID}/pipelines/${pipeline}/jobs?scope[]=manual&per_page=100`;
const OPT_OUT = "HARVEY_LOCAL_YIELD";
/** Set on the wrapped command's environment, so the inner links of `pnpm verify` know they are inside it. */
const ACTIVE_MARK = "HARVEY_LOCAL_YIELD_ACTIVE";
const CI_KEYS = ["CI", "GITLAB_CI", "GITHUB_ACTIONS"];
const WAIT_MINUTES = "HARVEY_LOCAL_YIELD_WAIT_MINUTES";
const DEFAULT_WAIT_MINUTES = 30;
const DEFAULT_HEAVY_WAIT_MINUTES = 60;
const POLL_MS = 60_000;
const GLAB_TIMEOUT_MS = 20_000;
/** All HTTP 429 waits of one run together, one full back-off; the wrapper's deadline lowers it (GitLab #3582). */
const RETRY_BUDGET_SECONDS = RATE_LIMIT_WAITS_SECONDS.reduce((sum, seconds) => sum + seconds, 0);
/** EX_TEMPFAIL: the gate did not run because the machine was busy, not because anything failed. */
const REFUSED = 75;

const hostedHeavy = (name) => name === "light:verify" || name === "schedule:coverage-light" || name.startsWith("heavy:");
const heavyOnly = (name) => name.startsWith("heavy:");

function waitBudgetMs(env, fallback = DEFAULT_WAIT_MINUTES) {
  const raw = env[WAIT_MINUTES];
  const minutes = raw === undefined || raw === "" ? fallback : Number(raw);
  return (Number.isFinite(minutes) && minutes >= 0 ? minutes : fallback) * 60_000;
}

function describe(job) {
  const where = [job.status, job.pipeline?.id ? `pipeline ${job.pipeline.id}` : null, job.ref ? `ref ${job.ref}` : null].filter(Boolean).join(", ");
  return `${job.name} (job ${job.id}${where ? `, ${where}` : ""})`;
}

/**
 * The watched jobs that are running or will run without anyone acting. A `created` job is kept only
 * when its pipeline has no unplayed blocking manual job; a pipeline whose manual jobs cannot be read
 * leaves that job out (fail open, as for GitLab itself) and the warning says so.
 */
async function busyJobs(jobs, blockedPipeline, log, isWatched = hostedHeavy, verdicts = new Map()) {
  const watched = jobs.filter((job) => typeof job?.name === "string" && isWatched(job.name));
  const busy = watched.filter((job) => ACTIVE.includes(job.status));
  // A job already running or queued holds the run, so the one-call-per-pipeline resolution below is skipped.
  if (busy.length > 0) return busy;
  // A played ci:ready is pending or running on the runner while its pipeline's light:verify is still
  // `created`, and ci:ready is not a watched job. The listing already carries it, so the pipeline's kept
  // "blocked" answer is replaced by "can run" here, with no further call.
  for (const job of jobs) {
    if (job?.name === "ci:ready" && ACTIVE.includes(job.status) && job.pipeline?.id !== undefined) verdicts.set(job.pipeline.id, { blocked: false });
  }
  const failed = new Map();
  const warned = new Set();
  for (const job of watched.filter((candidate) => candidate.status === "created")) {
    const pipeline = job.pipeline?.id;
    if (pipeline === undefined) continue;
    if (!verdicts.has(pipeline) && !failed.has(pipeline)) {
      const answer = await blockedPipeline(pipeline);
      if (answer.error) failed.set(pipeline, answer);
      else verdicts.set(pipeline, answer);
    }
    const verdict = verdicts.get(pipeline) ?? failed.get(pipeline);
    if (verdict.error) {
      // Not cached: a read that failed (HTTP 429, a timeout) is asked again on the next poll.
      if (!warned.has(pipeline)) log(`local-yield: WARNING: could not tell whether ${describe(job)} can run (${verdict.error}); not waiting for it.`);
      warned.add(pipeline);
    } else if (!verdict.blocked) {
      busy.push(job);
    }
  }
  return busy;
}

/**
 * `jobs` without the watched jobs that are only queued and that no online, unpaused local runner could
 * start (see mechanism 4 in the header). Jobs with no tag list, running jobs and unwatched jobs pass
 * through. `answers` holds one answer per tag set for the whole run; a failed read is not kept.
 */
export async function runnerBackedJobs(jobs, isWatched, listRunners, log, answers = new Map(), warned = new Set()) {
  const kept = [];
  for (const job of jobs) {
    const tags = Array.isArray(job?.tag_list) ? [...job.tag_list].sort() : [];
    if (typeof job?.name !== "string" || !isWatched(job.name) || !QUEUED.includes(job.status) || tags.length === 0) {
      kept.push(job);
      continue;
    }
    const key = tags.join(",");
    if (!answers.has(key)) {
      const read = await listRunners(runnersServingPath(tags));
      if (read.error) {
        if (!warned.has(`error:${key}`)) log(`local-yield: WARNING: could not tell whether a runner serves tags ${key} (${read.error}); counting ${describe(job)} as before.`);
        warned.add(`error:${key}`);
        kept.push(job);
        continue;
      }
      answers.set(key, read.jobs.some((runner) => runner?.online !== false && runner?.paused !== true && runner?.active !== false));
    }
    if (answers.get(key)) kept.push(job);
    else if (!warned.has(key)) {
      warned.add(key);
      log(`local-yield: not waiting for queued jobs tagged ${key} (first: ${describe(job)}): no online, unpaused runner serves those tags, so nothing on this machine will start them.`);
    }
  }
  return kept;
}

/** One `glab api <path>`. Its output is never printed; an HTTP 429 and its Retry-After are all a failure is read for. */
export function glabOnce(path, expectArray = true, timeoutMs = GLAB_TIMEOUT_MS) {
  return new Promise((done) => {
    let stdout = "";
    let stderr = "";
    let child;
    try {
      child = spawn("glab", ["api", path, "--include"], { stdio: ["ignore", "pipe", "pipe"] });
    } catch (error) {
      done({ error: `glab could not start (${error.code ?? "error"})` });
      return;
    }
    // SIGKILL, since a stuck glab has outlived SIGTERM (GitLab #3906); the pipes are closed because a process it
    // started may still hold them, and `close` waits for both.
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      child.stdout.destroy();
      child.stderr.destroy();
    }, timeoutMs);
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", (error) => {
      clearTimeout(timer);
      done({ error: `glab could not start (${error.code ?? "error"})` });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (signal) return done({ error: `glab api ${path} did not answer within ${timeoutMs / 1000}s` });
      const response = splitResponse(stdout);
      if (code !== 0) return done({ error: `glab api exited ${code}`, rateLimited: isRateLimited(stderr), retryAfter: response.retryAfter });
      try {
        const jobs = JSON.parse(response.body);
        done(Array.isArray(jobs) || !expectArray ? { jobs } : { error: "glab api returned something other than a job list" });
      } catch {
        done({ error: "glab api returned unparseable output" });
      }
    });
  });
}

/**
 * `once` behind the shared HTTP 429 back-off (GitLab #3582): without it, the first job read of a busy minute let the
 * gate start beside hosted CI. Every read made through one returned function counts against the same total, and no
 * wait passes `deadline`; once either is spent a 429 fails at once, so the run fails open as for any other failure.
 */
function retryingList(once, { deadline, now, sleep, log }) {
  const budget = {
    spentSeconds: 0,
    get totalSeconds() {
      return Math.min(RETRY_BUDGET_SECONDS, this.spentSeconds + Math.max(0, (deadline - now()) / 1000));
    },
  };
  const hooks = { budget, sleep, onRetry: (seconds) => log(`local-yield: GitLab answered 429 (rate limit); retrying in ${seconds} s`) };
  return (path, expectArray) =>
    retryOnRateLimitAsync(
      async () => {
        const read = await once(path, expectArray);
        if (read.rateLimited) throw new Error(`HTTP 429${read.retryAfter === undefined ? "" : `\nretry-after: ${read.retryAfter}`}`);
        return read;
      },
      path,
      hooks,
    ).catch((error) => ({ error: error.message }));
}

/**
 * The active-job listing across pages: one call per 100 jobs, at most MAX_JOB_PAGES, stopping at the
 * first short page. `truncated` is set when the last page allowed was still full.
 */
export async function pagedActiveJobs(listPage = glabOnce, maxPages = MAX_JOB_PAGES) {
  const jobs = [];
  for (let page = 1; page <= maxPages; page++) {
    const read = await listPage(`${JOBS_PATH}&page=${page}`);
    if (read.error) return page === 1 ? read : { jobs, truncated: true, partialError: read.error };
    jobs.push(...read.jobs);
    if (read.jobs.length < JOBS_PER_PAGE) return { jobs, truncated: false };
  }
  return { jobs, truncated: true };
}

/**
 * Active schedules of a heavy kind whose next_run_at is within the margin ahead or the grace behind
 * `at`. GitLab leaves next_run_at at the due time until the pipeline is created, then moves it on, so
 * an overdue value means "due, pipeline not created yet". The list omits variables, so the kind is read
 * from each candidate's own record (usually none: at most one call per schedule inside the window).
 */
export async function dueHeavySchedules(at, listAll = glabOnce, listRecord = glabRecord) {
  const read = await listAll(SCHEDULES_PATH);
  if (read.error) return read;
  const due = [];
  const unreadable = [];
  for (const schedule of read.jobs) {
    const dueAt = Date.parse(schedule?.next_run_at);
    if (schedule?.active !== true || !Number.isFinite(dueAt)) continue;
    if (dueAt - at > SCHEDULE_MARGIN_MS || at - dueAt > SCHEDULE_GRACE_MS) continue;
    const record = await listRecord(scheduleDetailPath(schedule.id));
    if (record.error) return record;
    if (!Array.isArray(record.value?.variables)) {
      unreadable.push(schedule.id);
      continue;
    }
    const kind = record.value.variables.find((variable) => variable?.key === "HARVEY_SCHEDULE_KIND")?.value;
    if (HEAVY_SCHEDULE_KINDS.includes(kind)) due.push({ id: schedule.id, description: schedule.description, dueAt });
  }
  return { schedules: due, unreadable };
}

/** `glab api <path>` parsed as one JSON object, or the reason it could not be. */
async function glabRecord(path, list = glabOnce) {
  const read = await list(path, false);
  return read.error ? read : { value: read.jobs };
}

/** A pipeline is blocked when it holds an unplayed manual job that may not fail (`ci:ready`). */
async function glabBlockedPipeline(pipeline, list = glabOnce) {
  const read = await list(pipelineManualPath(pipeline));
  return read.error ? read : { blocked: read.jobs.some((job) => job?.status === "manual" && job.allow_failure === false) };
}

function runChild(command, env) {
  return new Promise((done) => {
    const child = spawn(command[0], command.slice(1), { stdio: "inherit", env });
    const forward = (signal) => () => child.kill(signal);
    const onInt = forward("SIGINT");
    const onTerm = forward("SIGTERM");
    process.on("SIGINT", onInt);
    process.on("SIGTERM", onTerm);
    const finish = (code) => {
      process.off("SIGINT", onInt);
      process.off("SIGTERM", onTerm);
      done(code);
    };
    child.on("error", (error) => {
      process.stderr.write(`local-yield: could not start "${command[0]}": ${error.message}\n`);
      finish(127);
    });
    child.on("close", (code, signal) => finish(signal ? 128 + (os.constants.signals[signal] ?? 0) : (code ?? 1)));
  });
}

/**
 * Run `argv` (`[--wait-for-hosted] -- <command...>`) and resolve to the exit code. Every effect is
 * injectable so the tests use stubs, never the network or a real child.
 */
export async function run(
  argv,
  {
    env = process.env,
    platform = process.platform,
    log = (line) => process.stderr.write(`${line}\n`),
    readGlab = glabOnce,
    retrySleep = (seconds) => new Promise((done) => setTimeout(done, seconds * 1000)),
    listPage,
    activeJobs,
    heavySchedules,
    listRunners,
    wallClock = () => Date.now(),
    blockedPipeline,
    sleep = (ms) => new Promise((done) => setTimeout(done, ms)),
    now = () => Date.now(),
    pollMs = POLL_MS,
    exec = runChild,
  } = {},
) {
  if (argv[0] === "--notice") {
    // GitLab #2375: `pnpm verify:guarded` and `pnpm verify:steps` are the inner links of `pnpm verify`,
    // reached through this wrapper (which marks its child with ACTIVE) or under CI. Called directly they
    // run the full gate with neither the wait nor background priority, so they say so, once.
    if (argv.length !== 2) {
      log("local-yield: usage: node tools/local-yield.mjs --notice <script name>");
      return 2;
    }
    if (!CI_KEYS.some((key) => env[key]) && !env[ACTIVE_MARK]) {
      log(`local-yield: \`pnpm ${argv[1]}\` does not yield: it runs the full gate at normal priority without waiting for hosted CI. \`pnpm verify\` is the yielding entry (GitLab #2375).`);
    }
    return 0;
  }
  const separator = argv.indexOf("--");
  const options = separator === -1 ? [] : argv.slice(0, separator);
  const command = separator === -1 ? [] : argv.slice(separator + 1);
  if (command.length === 0 || options.some((option) => option !== "--wait-for-hosted" && option !== "--wait-for-heavy")) {
    log("local-yield: usage: node tools/local-yield.mjs [--wait-for-hosted | --wait-for-heavy] -- <command> [args...]");
    return 2;
  }
  if (CI_KEYS.some((key) => env[key])) return exec(command, env);
  const childEnv = { ...env, [ACTIVE_MARK]: "1" };
  if (env[OPT_OUT] === "off") {
    log(`local-yield: ${OPT_OUT}=off is set, so this run neither waits for hosted CI nor lowers its priority (GitLab #2375).`);
    return exec(command, childEnv);
  }

  const waitsForHosted = options.includes("--wait-for-hosted");
  if (waitsForHosted || options.includes("--wait-for-heavy")) {
    const what = waitsForHosted ? "hosted CI" : "hosted heavy CI";
    const began = now();
    const budget = waitBudgetMs(env, waitsForHosted ? DEFAULT_WAIT_MINUTES : DEFAULT_HEAVY_WAIT_MINUTES);
    let announced = false;
    const verdicts = new Map();
    const warnedUnreadable = new Set();
    const runnerWarned = new Set();
    // One reader for the whole run: its HTTP 429 waits are counted once, not once per read.
    const list = retryingList(readGlab, { deadline: began + budget, now, sleep: retrySleep, log });
    const readJobs = activeJobs ?? (() => pagedActiveJobs(listPage ?? list));
    const readSchedules = heavySchedules ?? ((at) => dueHeavySchedules(at, list, (path) => glabRecord(path, list)));
    const readRunners = listRunners ?? list;
    const readBlocked = blockedPipeline ?? ((pipeline) => glabBlockedPipeline(pipeline, list));
    for (;;) {
      const read = await readJobs();
      if (read.error) {
        log(`local-yield: WARNING: could not read hosted CI jobs (${read.error}); proceeding without waiting for them.`);
        break;
      }
      if (read.truncated) {
        log(
          `local-yield: WARNING: the active-job listing was cut off after ${read.jobs.length} jobs (${MAX_JOB_PAGES} pages of ${JOBS_PER_PAGE}` +
            `${read.partialError ? `, then ${read.partialError}` : ""}); a heavy job past that point is not seen, so this hold may release too early.`,
        );
      }
      const isWatched = waitsForHosted ? hostedHeavy : heavyOnly;
      const here = await runnerBackedJobs(read.jobs, isWatched, readRunners, log, new Map(), runnerWarned);
      const busy = (await busyJobs(here, readBlocked, log, isWatched, verdicts)).map(describe);
      const schedules = await readSchedules(wallClock());
      if (schedules.error) {
        log(`local-yield: WARNING: could not read pipeline schedules (${schedules.error}); not holding for a heavy schedule that is due.`);
      } else {
        const at = wallClock();
        for (const id of schedules.unreadable ?? []) {
          if (warnedUnreadable.has(id)) continue;
          warnedUnreadable.add(id);
          log(`local-yield: WARNING: pipeline schedule ${id} came back without its variables, so whether it is a heavy schedule is unknown; not holding for it.`);
        }
        for (const due of schedules.schedules) {
          const minutes = Math.round(Math.abs(due.dueAt - at) / 60_000);
          busy.push(
            `heavy schedule ${due.id}${due.description ? ` (${due.description})` : ""} ${due.dueAt > at ? `due in ${minutes} min` : `due ${minutes} min ago and GitLab has not yet moved its next run on`}` +
              ` (${SCHEDULE_MARGIN_MS / 60_000} min margin before, ${SCHEDULE_GRACE_MS / 60_000} min grace after)`,
          );
        }
      }
      if (busy.length === 0) {
        if (announced) log(`local-yield: ${what} is clear after ${Math.round((now() - began) / 1000)}s; starting.`);
        break;
      }
      const elapsed = now() - began;
      if (elapsed >= budget) {
        log(
          `local-yield: REFUSING to start: ${busy.join("; ")} still running, queued or due after ${Math.round(elapsed / 1000)}s,` +
            ` the ${Math.round(budget / 60_000)} min deadline. Run again later, raise ${WAIT_MINUTES}, or set ${OPT_OUT}=off to compete anyway.`,
        );
        return REFUSED;
      }
      if (!announced) {
        log(
          `local-yield: waiting: ${busy.join("; ")} is running or queued on this machine's CI runners, and a local test run beside it` +
            ` fails or slows hosted checks on load (GitLab #2375, #2650). Polling every ${Math.round(pollMs / 1000)}s until` +
            ` ${new Date(began + budget).toISOString()} (${Math.round(budget / 60_000)} min); set ${OPT_OUT}=off to run now.`,
        );
        announced = true;
      }
      await sleep(pollMs);
    }
  }

  if (platform === "darwin") {
    log("local-yield: running at macOS background priority (taskpolicy -b) so the CI VM keeps its CPU share.");
    return exec(["taskpolicy", "-b", ...command], childEnv);
  }
  log(`local-yield: not macOS (${platform}), so the command runs at normal priority.`);
  return exec(command, childEnv);
}

if (isCliEntryPoint(import.meta.url)) process.exit(await run(process.argv.slice(2)));

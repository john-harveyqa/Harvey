#!/usr/bin/env node
// Make a local test run yield to the hosted CI that shares this machine (GitLab #2375).
//
//   node tools/local-yield.mjs [--wait-for-hosted] -- <command> [args...]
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
//      read this project's running jobs through `glab api` and, while a light:verify, heavy:* or
//      schedule:coverage-light job is running, wait with a printed reason and a printed deadline. At
//      the deadline, refuse (exit 75) rather than compete. When GitLab cannot be read (no glab, no
//      auth, offline, a timeout, unparseable output) it FAILS OPEN with a printed warning: a local gate
//      that a network outage blocks would be routed around.
//
// Under CI (CI, GITLAB_CI or GITHUB_ACTIONS set) the command runs exactly as given, with nothing
// printed: hosted light:verify runs `pnpm verify` too, and must neither wait on itself nor change.
// HARVEY_LOCAL_YIELD=off skips both mechanisms and prints that it did, so a bypass is never silent.
// glab authenticates from its own store; nothing here reads, passes or prints a token, and a failed
// call is reported by its exit status alone, never by its output.

import { spawn } from "node:child_process";
import os from "node:os";
import { pathToFileURL } from "node:url";
import { resolve as resolvePath } from "node:path";
import { clearTimeout, setTimeout } from "node:timers";

const PROJECT_ID = "87481294";
const JOBS_PATH = `projects/${PROJECT_ID}/jobs?scope[]=running&per_page=100`;
const OPT_OUT = "HARVEY_LOCAL_YIELD";
const WAIT_MINUTES = "HARVEY_LOCAL_YIELD_WAIT_MINUTES";
const DEFAULT_WAIT_MINUTES = 30;
const POLL_MS = 60_000;
const GLAB_TIMEOUT_MS = 20_000;
/** EX_TEMPFAIL: the gate did not run because the machine was busy, not because anything failed. */
const REFUSED = 75;

const hostedHeavy = (name) => name === "light:verify" || name === "schedule:coverage-light" || name.startsWith("heavy:");

function waitBudgetMs(env) {
  const raw = env[WAIT_MINUTES];
  const minutes = raw === undefined || raw === "" ? DEFAULT_WAIT_MINUTES : Number(raw);
  return (Number.isFinite(minutes) && minutes >= 0 ? minutes : DEFAULT_WAIT_MINUTES) * 60_000;
}

function describe(job) {
  const where = [job.pipeline?.id ? `pipeline ${job.pipeline.id}` : null, job.ref ? `ref ${job.ref}` : null].filter(Boolean).join(", ");
  return `${job.name} (job ${job.id}${where ? `, ${where}` : ""})`;
}

/** Running jobs of this project, or the reason they could not be read. Exit status only, never output. */
function glabRunningJobs() {
  return new Promise((done) => {
    let stdout = "";
    let child;
    try {
      child = spawn("glab", ["api", JOBS_PATH], { stdio: ["ignore", "pipe", "ignore"] });
    } catch (error) {
      done({ error: `glab could not start (${error.code ?? "error"})` });
      return;
    }
    const timer = setTimeout(() => child.kill("SIGTERM"), GLAB_TIMEOUT_MS);
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.on("error", (error) => {
      clearTimeout(timer);
      done({ error: `glab could not start (${error.code ?? "error"})` });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (signal) return done({ error: `glab api did not answer within ${GLAB_TIMEOUT_MS / 1000}s` });
      if (code !== 0) return done({ error: `glab api exited ${code}` });
      try {
        const jobs = JSON.parse(stdout);
        done(Array.isArray(jobs) ? { jobs } : { error: "glab api returned something other than a job list" });
      } catch {
        done({ error: "glab api returned unparseable output" });
      }
    });
  });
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
    runningJobs = glabRunningJobs,
    sleep = (ms) => new Promise((done) => setTimeout(done, ms)),
    now = () => Date.now(),
    pollMs = POLL_MS,
    exec = runChild,
  } = {},
) {
  const separator = argv.indexOf("--");
  const options = separator === -1 ? [] : argv.slice(0, separator);
  const command = separator === -1 ? [] : argv.slice(separator + 1);
  if (command.length === 0 || options.some((option) => option !== "--wait-for-hosted")) {
    log("local-yield: usage: node tools/local-yield.mjs [--wait-for-hosted] -- <command> [args...]");
    return 2;
  }
  if (["CI", "GITLAB_CI", "GITHUB_ACTIONS"].some((key) => env[key])) return exec(command, env);
  if (env[OPT_OUT] === "off") {
    log(`local-yield: ${OPT_OUT}=off is set, so this run neither waits for hosted CI nor lowers its priority (GitLab #2375).`);
    return exec(command, env);
  }

  if (options.includes("--wait-for-hosted")) {
    const began = now();
    const budget = waitBudgetMs(env);
    let announced = false;
    for (;;) {
      const read = await runningJobs();
      if (read.error) {
        log(`local-yield: WARNING: could not read hosted CI jobs (${read.error}); proceeding without waiting for them.`);
        break;
      }
      const busy = read.jobs.filter((job) => typeof job?.name === "string" && hostedHeavy(job.name));
      if (busy.length === 0) {
        if (announced) log(`local-yield: hosted CI is clear after ${Math.round((now() - began) / 1000)}s; starting.`);
        break;
      }
      const elapsed = now() - began;
      if (elapsed >= budget) {
        log(
          `local-yield: REFUSING to start: ${busy.map(describe).join("; ")} still running after ${Math.round(elapsed / 1000)}s,` +
            ` the ${Math.round(budget / 60_000)} min deadline. Run again later, raise ${WAIT_MINUTES}, or set ${OPT_OUT}=off to compete anyway.`,
        );
        return REFUSED;
      }
      if (!announced) {
        log(
          `local-yield: waiting: ${busy.map(describe).join("; ")} is running on this machine's CI runner, and a local gate beside it` +
            ` fails hosted checks on load (GitLab #2375). Polling every ${Math.round(pollMs / 1000)}s until` +
            ` ${new Date(began + budget).toISOString()} (${Math.round(budget / 60_000)} min); set ${OPT_OUT}=off to run now.`,
        );
        announced = true;
      }
      await sleep(pollMs);
    }
  }

  if (platform === "darwin") {
    log("local-yield: running at macOS background priority (taskpolicy -b) so the CI VM keeps its CPU share.");
    return exec(["taskpolicy", "-b", ...command], env);
  }
  log(`local-yield: not macOS (${platform}), so the command runs at normal priority.`);
  return exec(command, env);
}

const invoked = process.argv[1] ? pathToFileURL(resolvePath(process.argv[1])).href : null;
if (invoked === import.meta.url) process.exit(await run(process.argv.slice(2)));

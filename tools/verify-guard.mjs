#!/usr/bin/env node
// Serialize local verify runs against each other, and record the load every run ran under.
//
// #1429. `pnpm verify` runs on the machine that also hosts this project's GitLab runners and the
// other repos' verify runs. Nothing arbitrated between them, so vitest's 30s default timeouts fired
// on tests that are not slow, and a timeout reads exactly like a defect.
//
// MEASURED. 2026-10-17: Harvey's secret-spawn-guard.test.ts timed out at 30000ms under load 29.98
// (3.0 per core) while an AoP `pnpm verify` ran in another checkout — 41.6s and 68.7s under that
// load, 6.9s with the machine free, 196/196 passing, no code change. 2026-10-18: three consecutive
// verify runs failed on timeouts alone; the worst showed three failures in one file at load 22.80
// (2.3 per core) where that file is 308/308 in 50.79s isolated. CI passed every one of those
// commits.
//
// TWO MECHANISMS, BECAUSE ONE OF THEM MUST NOT APPLY IN CI.
//
//   1. A HOST-LEVEL LOCK, taken by local verify runs only. The lock file lives under the user's
//      home rather than in a repo, because the 2026-10-17 failure crossed repositories: AoP's
//      verify broke Harvey's test. A per-repo lock would not have seen it.
//
//      It is SKIPPED under CI. `light:verify` runs `pnpm verify` on a runner on this same host, so
//      a CI job that waited on a lock a local run holds would stall the pipeline behind a human.
//      That failure is worse than the one this fixes, so CI annotates and proceeds.
//
//   2. LOAD ANNOTATION on every run, CI included. The lock handles local-versus-local; nothing
//      local can arbitrate a runner job, so the remaining contention is recorded instead. Every run
//      prints the load it started, peaked and ended at, which is what makes a timeout classifiable
//      without re-running the suite to find out.
//
// WAITING IS BOUNDED AND FAIL-OPEN. A lock that outlives its holder would make verify unusable, so
// a dead PID is stolen immediately, a hold older than MAX_HOLD_MS is stolen with a warning, and a
// wait longer than the budget proceeds anyway and says so. Every one of those paths is announced on
// stderr: the point is that the run is never silently serialized or silently not serialized.

import { spawn } from "node:child_process";
import { mkdirSync, openSync, writeSync, closeSync, readFileSync, unlinkSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { cpus, loadavg } from "node:os";
// Imported explicitly rather than relied on as ambient globals: tools/*.mjs is linted without
// browser/node global presets, so an ambient `setInterval` is a no-undef error here.
import { setInterval, clearInterval, setTimeout } from "node:timers";

/** Host-level, deliberately outside any repo: the contention this guards crosses repositories. */
export const LOCK_PATH = join(homedir(), ".cache", "harvieux-dev", "verify.lock");

/** A hold older than this is treated as abandoned. A verify that runs this long has other problems. */
export const MAX_HOLD_MS = 90 * 60 * 1000;

/** How long to wait for the lock before proceeding anyway, with a warning. */
export const DEFAULT_WAIT_MS = 45 * 60 * 1000;

/** Per-core load above which concurrent work is competing rather than coexisting. */
export const BUSY_PER_CORE = 1.0;
/** Per-core load at which the measured false failures occurred (2.3 and 3.0 per core). */
export const CONTENDED_PER_CORE = 2.0;

/**
 * Whether this run should take the host lock.
 *
 * False under CI: `light:verify` runs on a runner on this same host, and a CI job waiting on a lock
 * held by a local run would stall the pipeline behind a person. `HARVEY_VERIFY_NO_LOCK=1` is the
 * operator's escape hatch for the same reason, and both still annotate.
 */
export function shouldSerialize(env = process.env) {
  return !(env.CI || env.GITLAB_CI || env.GITHUB_ACTIONS || env.HARVEY_VERIFY_NO_LOCK);
}

export function formatHolder({ pid, repo, command, startedAt }) {
  return `${JSON.stringify({ pid, repo, command, startedAt })}\n`;
}

/** Returns the holder record, or null when the file is absent, empty or unreadable as one. */
export function parseHolder(text) {
  if (!text || !text.trim()) return null;
  try {
    const h = JSON.parse(text);
    return typeof h?.pid === "number" ? h : null;
  } catch {
    return null;
  }
}

/**
 * Whether a lock may be taken over. A malformed record counts as stale: an unreadable lock that
 * blocked every future run would be worse than a lost race, and the takeover is announced.
 */
export function isHolderStale(holder, now, isAlive) {
  if (!holder) return true;
  if (!isAlive(holder.pid)) return true;
  const started = Date.parse(holder.startedAt ?? "");
  return Number.isFinite(started) && now - started > MAX_HOLD_MS;
}

/** Load as a multiple of available cores, which is what makes the number comparable across hosts. */
export function perCore(load, cores = cpus().length) {
  return cores > 0 ? load / cores : load;
}

export function loadVerdict(load, cores = cpus().length) {
  const pc = perCore(load, cores);
  if (pc >= CONTENDED_PER_CORE) return "contended";
  if (pc >= BUSY_PER_CORE) return "busy";
  return "quiet";
}

/**
 * The line a reader needs when a run goes red: what the load was, and whether that is enough to
 * explain a timeout. It deliberately does not claim the failure WAS contention — this process does
 * not read the child's output and so does not know an assertion from a timeout.
 */
export function annotate({ exitCode, startLoad, peakLoad, endLoad, cores, serialized, waitedMs }) {
  const v = loadVerdict(peakLoad, cores);
  const lines = [
    `verify-guard: load ${startLoad.toFixed(2)} start / ${peakLoad.toFixed(2)} peak / ${endLoad.toFixed(2)} end` +
      ` on ${cores} cores (${perCore(peakLoad, cores).toFixed(2)} per core at peak, ${v})` +
      `${serialized ? "" : " — not serialized"}${waitedMs > 0 ? `, waited ${Math.round(waitedMs / 1000)}s for the lock` : ""}`,
  ];
  if (exitCode !== 0 && v === "contended") {
    lines.push(
      `verify-guard: this run FAILED at ${perCore(peakLoad, cores).toFixed(2)} per core, which is the range where` +
        ` #1429's measured false failures occurred (2.3 and 3.0 per core).`,
      `verify-guard: if the failures are TIMEOUTS rather than assertions, re-run those files isolated before` +
        ` concluding anything — a timeout is absence of evidence, a failed assertion is evidence of a defect.`,
    );
  } else if (exitCode !== 0 && v === "busy") {
    lines.push(`verify-guard: the machine was busy but below the range where #1429's false failures were measured.`);
  }
  return lines;
}

const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
};

function tryAcquire(record) {
  mkdirSync(dirname(LOCK_PATH), { recursive: true });
  try {
    const fd = openSync(LOCK_PATH, "wx");
    writeSync(fd, formatHolder(record));
    closeSync(fd);
    return true;
  } catch (err) {
    if (err?.code !== "EEXIST") throw err;
    return false;
  }
}

function readHolder() {
  try {
    return parseHolder(readFileSync(LOCK_PATH, "utf8"));
  } catch {
    return null;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function acquire(record, waitMs, log) {
  const began = Date.now();
  let announced = false;
  for (;;) {
    if (tryAcquire(record)) return { acquired: true, waitedMs: Date.now() - began };
    const holder = readHolder();
    if (isHolderStale(holder, Date.now(), alive)) {
      log(`verify-guard: taking over a stale lock (${holder ? `pid ${holder.pid}` : "unreadable record"}).`);
      try {
        unlinkSync(LOCK_PATH);
      } catch {
        /* another run won the takeover; fall through and retry */
      }
      continue;
    }
    if (!announced) {
      log(
        `verify-guard: waiting — ${holder.repo ?? "another repo"} is running "${holder.command ?? "verify"}"` +
          ` as pid ${holder.pid}. Running both is what #1429 is about. Ctrl-C to skip, or set HARVEY_VERIFY_NO_LOCK=1.`,
      );
      announced = true;
    }
    if (Date.now() - began > waitMs) {
      log(`verify-guard: waited ${Math.round((Date.now() - began) / 1000)}s and proceeding ANYWAY, unserialized.`);
      return { acquired: false, waitedMs: Date.now() - began };
    }
    await sleep(2000);
  }
}

function release(record) {
  const holder = readHolder();
  // Only remove a lock this process still owns: a takeover may have handed it to someone else.
  if (holder?.pid === record.pid) {
    try {
      unlinkSync(LOCK_PATH);
    } catch {
      /* already gone */
    }
  }
}

export async function run(argv, { env = process.env, log = (m) => process.stderr.write(`${m}\n`) } = {}) {
  if (argv.length === 0) {
    log("verify-guard: needs a command to run, e.g. node tools/verify-guard.mjs pnpm verify:steps");
    return 2;
  }
  const cores = cpus().length;
  const record = { pid: process.pid, repo: process.cwd(), command: argv.join(" "), startedAt: new Date().toISOString() };

  let serialized = false;
  let waitedMs = 0;
  if (shouldSerialize(env)) {
    const got = await acquire(record, Number(env.HARVEY_VERIFY_WAIT_MS ?? DEFAULT_WAIT_MS), log);
    serialized = got.acquired;
    waitedMs = got.waitedMs;
  }

  const startLoad = loadavg()[0];
  let peakLoad = startLoad;
  const sampler = setInterval(() => {
    peakLoad = Math.max(peakLoad, loadavg()[0]);
  }, 5000);
  sampler.unref?.();

  let exitCode = 1;
  try {
    exitCode = await new Promise((resolve) => {
      const child = spawn(argv[0], argv.slice(1), { stdio: "inherit", env });
      const forward = (sig) => () => child.kill(sig);
      const onInt = forward("SIGINT");
      const onTerm = forward("SIGTERM");
      process.on("SIGINT", onInt);
      process.on("SIGTERM", onTerm);
      child.on("error", (err) => {
        log(`verify-guard: could not start "${argv[0]}" — ${err.message}`);
        resolve(127);
      });
      child.on("close", (code, signal) => {
        process.off("SIGINT", onInt);
        process.off("SIGTERM", onTerm);
        resolve(signal ? 128 : (code ?? 1));
      });
    });
  } finally {
    clearInterval(sampler);
    if (serialized) release(record);
  }

  const endLoad = loadavg()[0];
  peakLoad = Math.max(peakLoad, endLoad);
  for (const line of annotate({ exitCode, startLoad, peakLoad, endLoad, cores, serialized, waitedMs })) log(line);
  return exitCode;
}

const invokedDirectly = process.argv[1] && import.meta.url === `file://${process.argv[1]}`;
if (invokedDirectly) run(process.argv.slice(2)).then((c) => process.exit(c));

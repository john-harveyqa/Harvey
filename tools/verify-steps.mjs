#!/usr/bin/env node
// Run the steps of `pnpm verify:steps` past a failed one, and report each at the end (GitLab #1598).
//
//   node tools/verify-steps.mjs [--needs=<step>=<step>[,<step>...] ...] -- <step> [args...] -- <step> [args...] ...
//
// WHY. As an `&&` chain the gate stopped at its first failing step, so a red test step left knip, the
// test-only-export ratchet, precision, doctrine and the census unread: one push showed the first of
// several failures and each later one cost another push and another hosted run. The CI jobs lost that
// shape in GitLab #1042 (ci/gitlab/independent-gates.sh); this is the same shape for the verify gate,
// which runs locally and in the hosted `verify` job alike.
//
// The steps stay words of the package.json script, each after its own `--`, because three readers
// follow that script to the steps: src/review-scope.ts (the files behind the chain are rated High),
// src/scored-gates.ts (a gate that declares the `verify` cadence must be a step) and the census.
//
// A STEP RUNS WHATEVER THE EARLIER ONES RETURNED, unless a `--needs` names it (operator ruling
// 2026-12-26). `--needs=test:select=typecheck:measured,lint` skips the step whose last word is
// `test:select` when the step whose last word is `typecheck:measured` or `lint` failed: the test step
// is most of the gate's time, and a tree that does not typecheck or lint is fixed and pushed again
// whatever the tests say. Every other step still runs. A name is a step's last word, so the rule is
// written in package.json beside the steps and names none here; a name that matches no step, matches
// two, or names a step that does not come first is refused before anything runs (exit 2), so a
// renamed step fails the gate instead of quietly dropping the rule.
//
// A SIGNAL STOPS THE RUN. SIGINT or SIGTERM is passed to the running step, and no later step starts;
// the report lists each of them as not run, with the signal. Review 408-R1-1: pnpm starts a script as
// `sh -c "<script>"`, and a SIGTERM to pnpm or to verify-guard can end that shell alone, leaving the
// runner to start every remaining step with no parent. Two things stop that. The package.json script
// is this one command and nothing else (the notice that stood before `&&` is the first step), because
// macOS's sh replaces itself with a single command, so the signal is the runner's. And because Debian's
// sh does not (MEASURED 2026-12-27, hosted run 52038573018), and stays the parent of an `&&` list
// everywhere, the runner also watches for its parent to end, and then stops as on SIGTERM.
//
// EXIT STATUS. 0 when every step passed; the first failed step's own status otherwise, which is what
// the `&&` chain returned; 128 + the signal's number when stopped; 2 for a command line it refuses.
import { spawn } from "node:child_process";
import os from "node:os";
import { clearInterval, setInterval } from "node:timers";
import { isCliEntryPoint } from "../src/cli-entry-point.ts";

const NAME = "verify-steps";
const STOP_SIGNALS = ["SIGINT", "SIGTERM"];
const NEEDS = "--needs=";
const PARENT_POLL_MS = 250;
const USAGE = `usage: node tools/${NAME}.mjs [--needs=<step>=<step>[,<step>...] ...] -- <step> [args...] [-- <step> [args...] ...]`;

/**
 * The steps of `argv` (the words after each `--`) and, per step index, the indexes of the steps it
 * needs; or `{ error }` for a command line that names no step, an empty one, or a `--needs` that does
 * not name one guarded step and earlier steps it needs, each by its last word.
 */
function plan(argv) {
  const first = argv.indexOf("--");
  if (first === -1) return { error: USAGE };
  const steps = [];
  for (const word of argv.slice(first)) {
    if (word === "--") steps.push([]);
    else steps.at(-1).push(word);
  }
  if (steps.some((step) => step.length === 0)) return { error: USAGE };
  const needs = new Map();
  for (const option of argv.slice(0, first)) {
    if (!option.startsWith(NEEDS)) return { error: USAGE };
    const [guarded, list, ...rest] = option.slice(NEEDS.length).split("=");
    const names = [guarded, ...(list ?? "").split(",")];
    if (rest.length > 0 || names.length < 2 || names.includes("")) return { error: USAGE };
    const indexes = [];
    for (const name of names) {
      const found = steps.flatMap((step, index) => (step.at(-1) === name ? [index] : []));
      if (found.length !== 1) return { error: `${NAME}: \`${option}\` names \`${name}\`, the last word of ${found.length} steps; it must be the last word of exactly one` };
      indexes.push(found[0]);
    }
    const late = indexes.slice(1).find((index) => index >= indexes[0]);
    if (late !== undefined) return { error: `${NAME}: \`${option}\` needs \`${steps[late].join(" ")}\`, which does not run before \`${steps[indexes[0]].join(" ")}\`` };
    needs.set(indexes[0], [...(needs.get(indexes[0]) ?? []), ...indexes.slice(1)]);
  }
  return { steps, needs };
}

/** Call `onGone` once, when the process that started this one has ended (the parent id changes); returns how to stop watching. */
function watchParent(onGone) {
  const started = process.ppid;
  const timer = setInterval(() => {
    if (process.ppid === started) return;
    clearInterval(timer);
    onGone(started);
  }, PARENT_POLL_MS);
  return () => clearInterval(timer);
}

function runStep(step) {
  return new Promise((done) => {
    const child = spawn(step[0], step.slice(1), { stdio: "inherit" });
    const forwards = STOP_SIGNALS.map((signal) => [signal, () => child.kill(signal)]);
    for (const [signal, forward] of forwards) process.on(signal, forward);
    const finish = (code) => {
      for (const [signal, forward] of forwards) process.off(signal, forward);
      done(code);
    };
    child.on("error", (error) => {
      process.stderr.write(`${NAME}: could not start "${step[0]}": ${error.message}\n`);
      finish(127);
    });
    child.on("close", (code, signal) => finish(signal ? 128 + (os.constants.signals[signal] ?? 0) : (code ?? 1)));
  });
}

/**
 * Run the steps of `argv` in order and resolve to the exit status. Every effect is injected, so the
 * tests run no child: `exec` runs one step and resolves to its status, `signals` is where the stop
 * signals are listened for, `now` is the clock the step times are read from, `parent` watches for the
 * starting process to end and `stopSelf` is what the runner then does.
 */
export async function run(
  argv,
  {
    exec = runStep,
    log = (line) => process.stderr.write(`${line}\n`),
    signals = process,
    now = Date.now,
    parent = watchParent,
    stopSelf = () => process.kill(process.pid, "SIGTERM"),
  } = {},
) {
  const { steps, needs, error } = plan(argv);
  if (error) {
    log(error);
    return 2;
  }
  let stopped;
  const onSignal = (signal) => () => void (stopped ??= signal);
  const listeners = STOP_SIGNALS.map((signal) => [signal, onSignal(signal)]);
  for (const [signal, listener] of listeners) signals.on(signal, listener);
  const unwatch = parent((pid) => {
    log(`${NAME}: the process that started this run (pid ${pid}) has ended; stopping as on SIGTERM.`);
    stopSelf();
  });

  const rows = [];
  try {
    for (const [index, step] of steps.entries()) {
      const name = step.join(" ");
      const at = `${NAME}: [${index + 1}/${steps.length}] ${name}`;
      if (stopped) {
        rows.push({ name, state: "not run", detail: `the run was stopped by ${stopped}` });
        continue;
      }
      const unmet = (needs.get(index) ?? []).filter((needed) => rows[needed].state === "FAILED").map((needed) => rows[needed].name);
      if (unmet.length > 0) {
        rows.push({ name, state: "skipped", detail: `skipped because ${unmet.join(" and ")} failed` });
        log(`${at}: ${rows.at(-1).detail}`);
        continue;
      }
      log(at);
      const started = now();
      const status = await exec(step);
      const seconds = Math.round((now() - started) / 1000);
      rows.push(status === 0 ? { name, state: "passed", detail: `${seconds}s` } : { name, state: "FAILED", status, detail: `exit ${status}, ${seconds}s` });
      log(`${at}: ${rows.at(-1).state} (${rows.at(-1).detail})`);
    }
  } finally {
    unwatch();
    for (const [signal, listener] of listeners) signals.off(signal, listener);
  }

  const count = (state) => rows.filter((row) => row.state === state).length;
  const failed = rows.filter((row) => row.state === "FAILED");
  const skipped = rows.filter((row) => row.state === "skipped");
  log(`${NAME}: ${rows.length} step(s): ${count("passed")} passed, ${failed.length} FAILED, ${skipped.length} skipped, ${count("not run")} not run`);
  for (const row of rows) log(`${NAME}:   ${row.state.padEnd(7)}  ${row.name} (${row.detail})`);
  if (stopped) {
    const last = rows.findLast((row) => row.state === "passed" || row.state === "FAILED");
    log(`${NAME}: STOPPED by ${stopped}${last ? ` during \`${last.name}\`` : ""}: ${count("not run")} step(s) did not run, so this report is not the whole gate.`);
    return 128 + (os.constants.signals[stopped] ?? 0);
  }
  if (failed.length > 0) {
    const rest = skipped.length > 0 ? `Skipped, so not judged: ${skipped.map((row) => row.name).join("; ")}. Every other step ran.` : "Every step ran, so this list is complete.";
    log(`${NAME}: FAILED: ${failed.map((row) => row.name).join("; ")}. ${rest}`);
    return failed[0].status;
  }
  log(`${NAME}: PASSED: all ${rows.length} step(s) ran and passed.`);
  return 0;
}

if (isCliEntryPoint(import.meta.url)) process.exit(await run(process.argv.slice(2)));

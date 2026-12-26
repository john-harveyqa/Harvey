#!/usr/bin/env node
// Run every step of `pnpm verify:steps`, even after one fails, and report each at the end (GitLab #1598).
//
//   node tools/verify-steps.mjs -- <step> [args...] -- <step> [args...] ...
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
// EVERY STEP RUNS. No step is skipped because an earlier one failed: each reads the tree, not an
// earlier step's verdict. The one step that reads another's output, validate:typecheck-memory, judges
// the figure of each typecheck part that ran and names each part that did not, so its answer after a
// failed typecheck is still a true one.
//
// A SIGNAL STOPS THE RUN. SIGINT or SIGTERM is passed to the running step, and no later step starts;
// the report lists each of them as not run, with the signal.
//
// EXIT STATUS. 0 when every step passed; the first failed step's own status otherwise, which is what
// the `&&` chain returned; 128 + the signal's number when stopped; 2 for a command line with no step.
import { spawn } from "node:child_process";
import os from "node:os";
import { isCliEntryPoint } from "../src/cli-entry-point.ts";

const NAME = "verify-steps";
const STOP_SIGNALS = ["SIGINT", "SIGTERM"];

/** The steps of `argv`: the words after each `--`, or null when `argv` does not start with one or a step is empty. */
function stepsOf(argv) {
  if (argv[0] !== "--") return null;
  const steps = [];
  for (const word of argv) {
    if (word === "--") steps.push([]);
    else steps.at(-1).push(word);
  }
  return steps.some((step) => step.length === 0) ? null : steps;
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
 * signals are listened for, `now` is the clock the step times are read from.
 */
export async function run(
  argv,
  {
    exec = runStep,
    log = (line) => process.stderr.write(`${line}\n`),
    signals = process,
    now = Date.now,
  } = {},
) {
  const steps = stepsOf(argv);
  if (steps === null) {
    log(`usage: node tools/${NAME}.mjs -- <step> [args...] [-- <step> [args...] ...]`);
    return 2;
  }
  let stopped;
  const onSignal = (signal) => () => void (stopped ??= signal);
  const listeners = STOP_SIGNALS.map((signal) => [signal, onSignal(signal)]);
  for (const [signal, listener] of listeners) signals.on(signal, listener);

  const rows = [];
  try {
    for (const [index, step] of steps.entries()) {
      const name = step.join(" ");
      if (stopped) {
        rows.push({ name, state: "not run", detail: `the run was stopped by ${stopped}` });
        continue;
      }
      log(`${NAME}: [${index + 1}/${steps.length}] ${name}`);
      const started = now();
      const status = await exec(step);
      const seconds = Math.round((now() - started) / 1000);
      rows.push(status === 0 ? { name, state: "passed", detail: `${seconds}s` } : { name, state: "FAILED", status, detail: `exit ${status}, ${seconds}s` });
      log(`${NAME}: [${index + 1}/${steps.length}] ${name}: ${rows.at(-1).state} (${rows.at(-1).detail})`);
    }
  } finally {
    for (const [signal, listener] of listeners) signals.off(signal, listener);
  }

  const failed = rows.filter((row) => row.state === "FAILED");
  const notRun = rows.filter((row) => row.state === "not run");
  log(`${NAME}: ${rows.length} step(s): ${rows.length - failed.length - notRun.length} passed, ${failed.length} FAILED, ${notRun.length} not run`);
  for (const row of rows) log(`${NAME}:   ${row.state.padEnd(7)}  ${row.name} (${row.detail})`);
  if (stopped) {
    const last = rows.findLast((row) => row.state !== "not run");
    log(`${NAME}: STOPPED by ${stopped}${last ? ` during \`${last.name}\`` : ""}: ${notRun.length} step(s) did not run, so this report is not the whole gate.`);
    return 128 + (os.constants.signals[stopped] ?? 0);
  }
  if (failed.length > 0) {
    log(`${NAME}: FAILED: ${failed.map((row) => row.name).join("; ")}. Every step ran, so this list is complete.`);
    return failed[0].status;
  }
  log(`${NAME}: PASSED: all ${rows.length} step(s) ran and passed.`);
  return 0;
}

if (isCliEntryPoint(import.meta.url)) process.exit(await run(process.argv.slice(2)));

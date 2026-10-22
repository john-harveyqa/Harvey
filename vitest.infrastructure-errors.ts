import { writeSync } from "node:fs";
import type { Reporter, TestModule } from "vitest/node";

// GitLab #1431: a run with ZERO failed tests can still exit 1, because vitest counts an unhandled
// `[vitest-worker]: Timeout calling "onTaskUpdate"` as a failed run. That error comes from vitest's own
// worker-to-main reporter channel (a fixed 60 s ack window, see the REASON block in vitest.config.ts),
// not from any test, and the default summary names no test at all, so the natural reading is "the
// suite is broken somewhere" and the natural response is a bisect.
//
// This reporter does not change the exit code: a reporter channel that timed out may also have lost a
// result, and suppressing the error wholesale is the decisional REASON in vitest.config.ts. It says,
// after the summary, which kind of failure the run had: how many tests failed, whether every collected
// test reported a final result, and that the remaining errors are infrastructure.

const RPC_TIMEOUT = /^\[vitest-worker\]: Timeout calling "[^"]+"/;

export interface RunTally {
  tests: number;
  failedTests: number;
  /** Tests with no final result: the channel that timed out may have dropped them. */
  unfinishedTests: number;
  /** Files that failed outside any test (collection or a hook), which a test count would hide. */
  failedModules: number;
}

/** The lines to print, or null when the run has no reporter-channel timeout to classify. */
export function infrastructureVerdict(tally: RunTally, errors: ReadonlyArray<{ message?: string }>): string[] | null {
  const rpc = errors.filter((error) => RPC_TIMEOUT.test(error.message ?? ""));
  if (rpc.length === 0) return null;
  const other = errors.length - rpc.length;
  const calls = [...new Set(rpc.map((error) => RPC_TIMEOUT.exec(error.message ?? "")![0]))].join("; ");
  const lines = [`${rpc.length} unhandled error(s) are vitest's own reporter-channel timeout (${calls}), raised by the test runner, not by a test or by Harvey code.`];
  const clean = tally.failedTests === 0 && tally.failedModules === 0 && tally.unfinishedTests === 0 && other === 0;
  if (clean) {
    lines.unshift("INFRASTRUCTURE FAILURE, NOT A TEST FAILURE (GitLab #1431)");
    lines.push(
      `No test failed: 0 of ${tally.tests} failed, every collected test reported a final result, and no other error was raised.`,
      "The run exits 1 only because of the timeout above. It happens when a worker's event loop is blocked past vitest's 60 s ack window, usually under host load: re-run before investigating, and do not bisect.",
    );
    return lines;
  }
  lines.unshift("REPORTER-CHANNEL TIMEOUT ALONGSIDE OTHER FAILURES (GitLab #1431)");
  if (tally.failedTests > 0 || tally.failedModules > 0) lines.push(`${tally.failedTests} failed test(s) and ${tally.failedModules} failed file(s) are real results; read them as you would without the timeout.`);
  if (tally.unfinishedTests > 0) lines.push(`${tally.unfinishedTests} test(s) have no final result, so the channel may have lost them: re-run to learn their outcome.`);
  if (other > 0) lines.push(`${other} other unhandled error(s) are NOT reporter-channel timeouts; investigate them.`);
  return lines;
}

export function tallyRun(modules: ReadonlyArray<TestModule>): RunTally {
  const tally: RunTally = { tests: 0, failedTests: 0, unfinishedTests: 0, failedModules: 0 };
  for (const module of modules) {
    if (module.state() === "failed" && module.errors().length > 0) tally.failedModules++;
    for (const test of module.children.allTests()) {
      tally.tests++;
      const state = test.result().state;
      if (state === "failed") tally.failedTests++;
      else if (state === "pending") tally.unfinishedTests++;
    }
  }
  return tally;
}

export default class InfrastructureErrorReporter implements Reporter {
  private verdict: string[] | null = null;

  onTestRunEnd(modules: ReadonlyArray<TestModule>, unhandledErrors: ReadonlyArray<{ message?: string }>): void {
    const first = this.verdict === null;
    this.verdict = infrastructureVerdict(tallyRun(modules), unhandledErrors);
    // The default reporter prints its summary concurrently with this hook, after its own awaits, so the
    // verdict is written synchronously at exit to land below the summary rather than above it.
    if (first && this.verdict) process.once("exit", () => {
      if (this.verdict) writeSync(2, `\n${this.verdict.map((line) => `  ${line}`).join("\n")}\n\n`);
    });
  }
}

import { readFileSync, writeFileSync, writeSync } from "node:fs";
import { freemem, totalmem } from "node:os";
import { relative } from "node:path";
import type { Reporter, TestModule, Vitest } from "vitest/node";

// GitLab #1431: a run with ZERO failed tests can still exit 1, because vitest counts an unhandled
// `[vitest-worker]: Timeout calling "onTaskUpdate"` as a failed run. That error comes from vitest's own
// worker-to-main reporter channel (a fixed 60 s ack window, see the REASON block in vitest.config.ts),
// not from any test, and the default summary names no test at all, so the natural reading is "the
// suite is broken somewhere" and the natural response is a bisect.
//
// For that error this reporter does not change the exit code: a reporter channel that timed out may also have lost a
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

// GitLab #1573: a forks-pool worker that dies mid-file (MEASURED in 10 of 10 CI occurrences: the
// container's memory-cgroup OOM killer) leaves tinypool sending on a closed IPC channel. That surfaces
// in the main process as an anonymous `Unhandled Rejection: Error: Channel closed`
// (ERR_IPC_CHANNEL_CLOSED), and vitest's handler calls process.exit() at once: no summary, no
// onTestRunEnd, nothing that names a file. So the files a worker was running are tracked here, and the
// `exit` listener (which process.exit() still runs) names them when the run never reached its end.
const WORKER_DEATH = /Channel closed|Worker exited unexpectedly/;

function isWorkerDeath(error: unknown): boolean {
  const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
  return code === "ERR_IPC_CHANNEL_CLOSED" || WORKER_DEATH.test(String(message ?? ""));
}

/**
 * The lines to print when the run exits before its end on a worker death, or null for any other early
 * exit (an interrupt, a config error), which this has nothing to say about.
 */
export function workerDeathVerdict(inFlight: readonly string[], error: unknown): string[] | null {
  if (!isWorkerDeath(error)) return null;
  const { code, message } = error as { code?: unknown; message?: unknown };
  const files = inFlight.length > 0 ? [...inFlight].sort().join(", ") : "(none recorded: the worker died before any file was queued)";
  return [
    "TEST WORKER DIED MID-FILE, NO TEST ASSERTION FAILED (GitLab #1573)",
    `The run stopped before its summary on: ${String(message)}${code ? ` (${String(code)})` : ""}.`,
    `Test file(s) in flight: ${files}. One of them was running in the worker that died.`,
    "If the output above shows `FATAL ERROR: Reached heap limit`, a named file outgrew the worker heap cap (LIGHT_WORKER_HEAP_MB in vitest.config.ts).",
    "Otherwise the worker was killed from outside, usually by the kernel OOM killer. On the owned runner the job container is capped at 3 GiB: look for an oom-kill at this time in the runner VM's kernel log (`colima ssh -p gitlab-ci -- sudo dmesg -T | grep -i oom-kill`), and measure the named files' peak memory before re-running.",
  ];
}

// GitLab #3296: a hosted runner killed for memory, or lost altogether, leaves no test failure and no file
// name. In CI the vitest main process prints what the machine has left and which files are running, so the
// last lines before a kill say both. A thread count that climbs on its own is a process that keeps spawning.
const RESOURCE_INTERVAL_MS = 15_000;

interface ResourceSample { availableBytes: number; totalBytes: number; threads: number | null }

function sampleResources(): ResourceSample {
  let threads: number | null = null;
  // The fourth field of /proc/loadavg is runnable/total scheduling entities. macOS has no such file.
  try { threads = Number(readFileSync("/proc/loadavg", "utf8").split(" ")[3]?.split("/")[1]) || null; } catch { /* not Linux */ }
  return { availableBytes: freemem(), totalBytes: totalmem(), threads };
}

export function startResourceLog(running: () => readonly string[], write: (line: string) => void, sample: () => ResourceSample = sampleResources, intervalMs: number = RESOURCE_INTERVAL_MS): () => void {
  const gib = (bytes: number): string => (bytes / 1024 ** 3).toFixed(1);
  let lowest = Infinity;
  const timer = setInterval(() => {
    const now = sample();
    lowest = Math.min(lowest, now.availableBytes);
    const files = [...running()].sort().join(", ") || "(none)";
    // The main process's stderr is a non-blocking pipe: a full one throws EAGAIN here, and an error thrown in a
    // timer ends the run with no test named. The line is dropped instead.
    try {
      write(`harvey-resources: ${gib(now.availableBytes)} of ${gib(now.totalBytes)} GiB available (lowest ${gib(lowest)}), ${now.threads ?? "unknown"} threads; running: ${files}\n`);
    } catch { /* the next tick writes again */ }
  }, intervalMs);
  timer.unref();
  return () => clearInterval(timer);
}

/** GitLab #3778: one finished file as a shard records it. The time is all a worker spends on it, imports and hooks included, which no other reporter gives. */
function fileResult(module: TestModule): { file: string; passed: boolean; seconds: number } {
  const { environmentSetupDuration, prepareDuration, collectDuration, setupDuration, duration } = module.diagnostic();
  const ms = environmentSetupDuration + prepareDuration + collectDuration + setupDuration + duration;
  return { file: relative(process.cwd(), module.moduleId), passed: module.ok(), seconds: Math.round(ms) / 1000 };
}

/** A serialized vitest error from a worker names its test file in VITEST_TEST_PATH. */
function unhandledLine(error: unknown): string {
  const { message, VITEST_TEST_PATH: path } = (error ?? {}) as { message?: unknown; VITEST_TEST_PATH?: unknown };
  const text = String(message ?? error).split("\n")[0]!.slice(0, 300);
  return typeof path === "string" ? `${relative(process.cwd(), path)}: ${text}` : text;
}

/**
 * GitLab#4354: what HARVEY_FILE_RESULTS holds. `unhandled` and `unfinished` are read by src/cli/test-deps.ts before it
 * forgives a failure, because a failed file's clean rerun says nothing about them.
 */
export function runResults(modules: ReadonlyArray<TestModule>, unhandledErrors: ReadonlyArray<unknown>): { files: ReturnType<typeof fileResult>[]; unhandled: string[]; unfinished: string[] } {
  const done = new Set(["passed", "failed", "skipped"]);
  const unfinished = modules.filter((module) => !done.has(module.state()) || [...module.children.allTests()].some((test) => test.result().state === "pending"));
  return { files: modules.map(fileResult), unhandled: unhandledErrors.map(unhandledLine), unfinished: unfinished.map((module) => relative(process.cwd(), module.moduleId)) };
}

export default class InfrastructureErrorReporter implements Reporter {
  private verdict: string[] | null = null;
  private readonly inFlight = new Set<string>();
  private runEnded = false;
  private lastError: unknown = undefined;
  private stopResourceLog: (() => void) | undefined;
  private resultsFile: string | undefined;
  private results: ReturnType<typeof runResults> | undefined;

  private writeResults(): void {
    if (this.resultsFile && this.results) writeFileSync(this.resultsFile, JSON.stringify(this.results));
  }

  onInit(vitest?: Vitest): void {
    if (process.env.CI) this.stopResourceLog = startResourceLog(() => [...this.inFlight], (line) => writeSync(2, line));
    // GitLab #2145: read once and removed before any worker starts, so the marker belongs to the vitest process
    // test-deps started and a vitest a test runs on purpose (its own worker killed) cannot write the outer run's.
    const marker = process.env.HARVEY_WORKER_DEATH_MARKER;
    delete process.env.HARVEY_WORKER_DEATH_MARKER;
    // GitLab #3778: read once and removed for the same reason.
    this.resultsFile = process.env.HARVEY_FILE_RESULTS;
    delete process.env.HARVEY_FILE_RESULTS;
    // Prepended so it records the error before vitest's own listener calls process.exit(). It only
    // observes: vitest's listener still decides the exit.
    process.prependListener("unhandledRejection", (reason) => { this.lastError ??= reason; });
    // GitLab#4354: one raised after onTestRunEnd (a teardown) is in no list vitest hands a reporter.
    const late = (error: unknown): void => {
      if (!this.results) return;
      this.results.unhandled.push(unhandledLine(error));
      this.writeResults();
    };
    // GitLab#4412: vitest removes its rejection listener when it closes, and the two here stop Node from failing the
    // process itself, so they have to fail it. Before the close, vitest's listener prints the error and exits.
    let closed = false;
    process.prependListener("unhandledRejection", (reason) => {
      process.exitCode ||= 1;
      if (closed) console.error(`Unhandled rejection after vitest closed, failing the run (GitLab#4412): ${unhandledLine(reason)}`);
      late(reason);
    });
    process.on("uncaughtExceptionMonitor", late);
    // A global teardown that rejects reaches neither listener: vitest catches it around `close`.
    if (vitest) {
      // Called in the same tick as the removal of vitest's listener, so no rejection falls between the two.
      vitest.onClose(() => { closed = true; });
      const close = vitest.close.bind(vitest);
      vitest.close = () => close().catch((error: unknown) => { late(error); throw error; });
    }
    // Prepended too: vitest's own `exit` listener calls process.exit() again, which ends the process
    // without running any listener registered after it.
    process.prependOnceListener("exit", () => {
      if (this.runEnded) return;
      const lines = workerDeathVerdict([...this.inFlight], this.lastError);
      if (lines) writeSync(2, `\n${lines.map((line) => `  ${line}`).join("\n")}\n\n`);
      // GitLab #2145: src/cli/test-deps.ts reads this back, because vitest's exit status is 1 here and names nothing.
      if (lines && marker) writeFileSync(marker, lines.join("\n"));
    });
  }

  onTestModuleQueued(module: TestModule): void {
    this.inFlight.add(relative(process.cwd(), module.moduleId));
  }

  onTestModuleEnd(module: TestModule): void {
    this.inFlight.delete(relative(process.cwd(), module.moduleId));
  }

  onTestRunEnd(modules: ReadonlyArray<TestModule>, unhandledErrors: ReadonlyArray<{ message?: string }>): void {
    this.runEnded = true;
    this.stopResourceLog?.();
    if (this.resultsFile) this.results = runResults(modules, unhandledErrors);
    this.writeResults();
    const first = this.verdict === null;
    this.verdict = infrastructureVerdict(tallyRun(modules), unhandledErrors);
    // The default reporter prints its summary concurrently with this hook, after its own awaits, so the
    // verdict is written synchronously at exit to land below the summary rather than above it.
    if (first && this.verdict) process.once("exit", () => {
      if (this.verdict) writeSync(2, `\n${this.verdict.map((line) => `  ${line}`).join("\n")}\n\n`);
    });
  }
}

import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getHeapStatistics } from "node:v8";
import { isMainThread } from "node:worker_threads";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { TestModule } from "vitest/node";
import InfrastructureErrorReporter, { infrastructureVerdict, runResults, type RunTally, startResourceLog, tallyRun, workerDeathVerdict } from "../vitest.infrastructure-errors.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// Awaited, not spawnSync, so this worker keeps servicing its RPC channel while the child runs (#1348).
const running = new Set<ChildProcess>();
afterEach(() => { for (const child of running) child.kill("SIGKILL"); running.clear(); });

function runVitestChild(args: string[], env: NodeJS.ProcessEnv): Promise<{ status: number | null; out: string }> {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn("node_modules/.bin/vitest", args, { cwd: REPO_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    running.add(child);
    let out = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { out += chunk; });
    const deadline = setTimeout(() => child.kill("SIGTERM"), 25_000);
    child.once("error", (error) => { clearTimeout(deadline); running.delete(child); rejectRun(error); });
    child.once("close", (status) => { clearTimeout(deadline); running.delete(child); resolveRun({ status, out }); });
  });
}

// GitLab #1431: the exact unhandled error two consecutive full verifies exited 1 on with zero failed tests.
const RPC = { message: '[vitest-worker]: Timeout calling "onTaskUpdate"' };
const GREEN: RunTally = { tests: 10886, failedTests: 0, unfinishedTests: 0, failedModules: 0 };

describe("classifying a run that failed on vitest's reporter channel (GitLab #1431)", () => {
  it("says plainly that no test failed when the only errors are reporter-channel timeouts", () => {
    const lines = infrastructureVerdict(GREEN, [RPC, RPC])!;
    expect(lines[0]).toBe("INFRASTRUCTURE FAILURE, NOT A TEST FAILURE (GitLab #1431)");
    expect(lines.join("\n")).toContain("No test failed: 0 of 10886 failed");
    expect(lines.join("\n")).toContain('Timeout calling "onTaskUpdate"');
    expect(lines.join("\n")).toContain("do not bisect");
  });

  it("stays silent on a run without a reporter-channel timeout", () => {
    expect(infrastructureVerdict(GREEN, [])).toBeNull();
    expect(infrastructureVerdict(GREEN, [{ message: "TypeError: x is not a function" }])).toBeNull();
  });

  it("never calls a run clean when a test failed, a file failed, a result is missing, or another error was raised", () => {
    const cases: [RunTally, { message?: string }[], string][] = [
      [{ ...GREEN, failedTests: 2 }, [RPC], "2 failed test(s) and 0 failed file(s) are real results"],
      [{ ...GREEN, failedModules: 1 }, [RPC], "0 failed test(s) and 1 failed file(s) are real results"],
      [{ ...GREEN, unfinishedTests: 3 }, [RPC], "3 test(s) have no final result"],
      [GREEN, [RPC, { message: "Error: boom" }], "1 other unhandled error(s) are NOT reporter-channel timeouts"],
    ];
    for (const [tally, errors, expected] of cases) {
      const lines = infrastructureVerdict(tally, errors)!;
      expect(lines[0]).toBe("REPORTER-CHANNEL TIMEOUT ALONGSIDE OTHER FAILURES (GitLab #1431)");
      expect(lines.join("\n")).not.toContain("No test failed");
      expect(lines.join("\n")).toContain(expected);
    }
  });

  it("is registered beside the default reporter, so the summary is still printed", () => {
    const config = readFileSync(new URL("../vitest.config.ts", import.meta.url), "utf8");
    expect(config).toMatch(
      /reporters:\s*\[\s*"default",\s*fileURLToPath\(new URL\("\.\/vitest\.infrastructure-errors\.ts", import\.meta\.url\)\)\s*\]/,
    );
  });
});

// GitLab #1573: ten CI runs died with nothing but `Unhandled Rejection: Error: Channel closed`
// (ERR_IPC_CHANNEL_CLOSED), because the container's OOM killer SIGKILLed a forks-pool worker and
// vitest exits on that rejection before any summary. The verdict must name the in-flight files.
describe("naming the files a dead test worker was running (GitLab #1573)", () => {
  const CHANNEL_CLOSED = Object.assign(new Error("Channel closed"), { code: "ERR_IPC_CHANNEL_CLOSED" });

  it("names every in-flight file and the likely cause on a closed IPC channel", () => {
    const lines = workerDeathVerdict(["src/source-inventory.test.ts", "src/effectiveness-route-graph.test.ts"], CHANNEL_CLOSED)!;
    expect(lines[0]).toBe("TEST WORKER DIED MID-FILE, NO TEST ASSERTION FAILED (GitLab #1573)");
    const text = lines.join("\n");
    expect(text).toContain("Channel closed (ERR_IPC_CHANNEL_CLOSED)");
    expect(text).toContain("src/effectiveness-route-graph.test.ts, src/source-inventory.test.ts");
    expect(text).toContain("OOM killer");
  });

  it("recognises tinypool's own exit error, and says so when no file had been queued", () => {
    const text = workerDeathVerdict([], new Error("Worker exited unexpectedly"))!.join("\n");
    expect(text).toContain("Worker exited unexpectedly");
    expect(text).toContain("none recorded");
  });

  it("stays silent on an early exit that is not a worker death", () => {
    expect(workerDeathVerdict(["src/a.test.ts"], undefined)).toBeNull();
    expect(workerDeathVerdict(["src/a.test.ts"], new Error("Interrupted"))).toBeNull();
  });

  it("REPORTS: a real run whose worker is SIGKILLed mid-file exits non-zero and names that file", async () => {
    const { status, out } = await runVitestChild(
      ["run", "src/vitest-infrastructure-errors.test.ts", "-t", "worker death fixture"],
      { ...process.env, HARVEY_WORKER_DEATH_FIXTURE: "1" },
    );
    expect(status, out).not.toBe(0);
    expect(out).toContain("TEST WORKER DIED MID-FILE");
    expect(out).toContain("Test file(s) in flight: src/vitest-infrastructure-errors.test.ts.");
  });

  // V8 reports the old-space cap plus a fixed young-space allowance: 192 MiB over the cap at 128, 768
  // and 2048 MiB (MEASURED, node 24.19.0, 2026-11-07). The margin leaves room for a different V8
  // without letting an uncapped host's own default (1728 MiB in a 3 GiB container) read as capped.
  const YOUNG_SPACE_ALLOWANCE_MIB = 256;

  it("runs this light-suite worker under the heap cap vitest.config.ts sets", (context) => {
    // Uncapped, V8 sized the limit at 4288 MiB on a macOS host and 1728 MiB in a node:24.19.0-bookworm
    // container capped at 3 GiB like CI's (MEASURED 2026-10-31), and two workers' garbage grew until
    // CI's OOM killer ended them. The threshold is derived from the configured cap, so the failing
    // direction no longer depends on how much memory the host has (GitLab #1666).
    //
    // The cap travels in `poolOptions.forks.execArgv`, so it reaches only a forked worker. Stryker's
    // vitest runner forces `pool: "threads"`, whose workers are worker_threads: there is no cap to
    // observe there, and asserting one would fail a guard-mutation shard for a reason unrelated to
    // the mutated code.
    if (!isMainThread) return context.skip("worker_threads pool (Stryker forces it): the forks-only heap cap does not apply");
    const config = readFileSync(new URL("../vitest.config.ts", import.meta.url), "utf8");
    const cap = Number(/const LIGHT_WORKER_HEAP_MB = (\d+);/.exec(config)?.[1]);
    expect(cap, "vitest.config.ts no longer declares LIGHT_WORKER_HEAP_MB").toBeGreaterThan(0);
    expect(process.execArgv, "the light-suite worker heap cap is gone (vitest.config.ts poolOptions.forks.execArgv)").toContain(`--max-old-space-size=${cap}`);
    const limitMiB = getHeapStatistics().heap_size_limit / 1024 / 1024;
    expect(limitMiB, "V8 did not apply the configured heap cap").toBeGreaterThanOrEqual(cap);
    expect(limitMiB, "V8's limit is far above the configured cap").toBeLessThan(cap + YOUNG_SPACE_ALLOWANCE_MIB);
  });

  // Runs only inside the child above: the shape an OOM kill has, a SIGKILL with no JavaScript error.
  it.runIf(process.env.HARVEY_WORKER_DEATH_FIXTURE === "1")("worker death fixture: the kernel kills this worker mid-file", async () => {
    process.kill(process.pid, "SIGKILL");
    await new Promise((resolve) => setTimeout(resolve, 10_000));
  });
});

// GitLab #1431: tallyRun is what tells the verdict apart — if it miscounts failed tests, a run with
// REAL failures plus a reporter-channel timeout would still print "INFRASTRUCTURE FAILURE, NOT A TEST
// FAILURE". Guard every counter so no-opping one goes red here.
describe("tallyRun counts failed tests, failed modules, and pending tests (GitLab #1431)", () => {
  function fakeModule(opts: { state?: string; errors?: number; tests: string[] }): TestModule {
    return {
      state: () => opts.state ?? "passed",
      errors: () => Array.from({ length: opts.errors ?? 0 }, () => ({ message: "boom" })),
      children: { allTests: () => opts.tests.map((state) => ({ result: () => ({ state }) })) },
    } as unknown as TestModule;
  }

  it("tallies a failed test, a failed module with errors, and a pending test", () => {
    const modules = [
      fakeModule({ state: "failed", errors: 1, tests: ["failed", "passed"] }),
      fakeModule({ tests: ["pending", "passed"] }),
    ];
    const tally = tallyRun(modules);
    expect(tally.tests).toBe(4);
    // Goes red if `if (state === "failed") tally.failedTests++` is no-opped.
    expect(tally.failedTests).toBe(1);
    expect(tally.failedModules).toBe(1);
    expect(tally.unfinishedTests).toBe(1);
  });

  it("does not count a failed module that raised no error (a test failed, not the module)", () => {
    const tally = tallyRun([fakeModule({ state: "failed", errors: 0, tests: ["failed"] })]);
    expect(tally.failedModules).toBe(0);
    expect(tally.failedTests).toBe(1);
  });
});

// GitLab #3296: three hosted runs were killed with no failed test, and nothing recorded memory or the files running.
describe("recording what a CI run had left when it was killed (GitLab #3296)", () => {
  afterEach(() => { vi.useRealTimers(); vi.unstubAllEnvs(); });
  const GiB = 1024 ** 3;

  it("prints available memory, its low point, the thread count and the running files until stopped", () => {
    vi.useFakeTimers();
    const lines: string[] = [];
    const samples = [{ availableBytes: 9 * GiB, totalBytes: 16 * GiB, threads: 400 }, { availableBytes: 2 * GiB, totalBytes: 16 * GiB, threads: 3000 }, { availableBytes: 5 * GiB, totalBytes: 16 * GiB, threads: null }];
    const stop = startResourceLog(() => ["src/b.test.ts", "src/a.test.ts"], (line) => lines.push(line), () => samples.shift()!, 1000);
    vi.advanceTimersByTime(3000);
    stop();
    vi.advanceTimersByTime(5000);
    expect(lines).toEqual([
      "harvey-resources: 9.0 of 16.0 GiB available (lowest 9.0), 400 threads; running: src/a.test.ts, src/b.test.ts\n",
      "harvey-resources: 2.0 of 16.0 GiB available (lowest 2.0), 3000 threads; running: src/a.test.ts, src/b.test.ts\n",
      "harvey-resources: 5.0 of 16.0 GiB available (lowest 2.0), unknown threads; running: src/a.test.ts, src/b.test.ts\n",
    ]);
  });

  it("drops a line whose write throws, and writes the next one (266-R1-2)", () => {
    vi.useFakeTimers();
    const lines: string[] = [];
    let writes = 0;
    const stop = startResourceLog(() => [], (line) => {
      if (++writes === 1) throw Object.assign(new Error("resource temporarily unavailable, write"), { code: "EAGAIN" });
      lines.push(line);
    }, () => ({ availableBytes: GiB, totalBytes: 16 * GiB, threads: 1 }), 1000);
    expect(() => vi.advanceTimersByTime(1000)).not.toThrow();
    vi.advanceTimersByTime(1000);
    stop();
    expect(lines).toEqual(["harvey-resources: 1.0 of 16.0 GiB available (lowest 1.0), 1 threads; running: (none)\n"]);
  });

  it.each([["1", 1], ["", 0]])("is started by the reporter when CI=%j (%i timer) and stopped when the run ends", (ci, timers) => {
    vi.useFakeTimers();
    vi.stubEnv("CI", ci);
    const emitter: NodeJS.EventEmitter = process;
    const events = ["unhandledRejection", "uncaughtExceptionMonitor", "exit"];
    const before = events.map((event) => emitter.listeners(event));
    const reporter = new InfrastructureErrorReporter();
    try {
      reporter.onInit();
      expect(vi.getTimerCount()).toBe(timers);
      reporter.onTestRunEnd([], []);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      events.forEach((event, index) => {
        for (const listener of emitter.listeners(event)) if (!before[index]!.includes(listener)) emitter.off(event, listener as () => void);
      });
    }
  });
});

// GitLab#4354: a traced run that holds either of these is not forgiven.
describe("what a run's results file says beyond its failed files", () => {
  const module = (name: string, state: string, tests: string[] = []) => ({
    moduleId: resolve(process.cwd(), name),
    state: () => state,
    ok: () => state !== "failed",
    diagnostic: () => ({ environmentSetupDuration: 0, prepareDuration: 0, collectDuration: 0, setupDuration: 0, duration: 0 }),
    children: { allTests: () => tests.map((result) => ({ result: () => ({ state: result }) })) },
  }) as unknown as TestModule;

  it("names each file with no final state, though vitest calls it ok, and no finished one", () => {
    const results = runResults([module("queued.test.ts", "queued"), module("pending.test.ts", "pending"), module("lost.test.ts", "passed", ["passed", "pending"]), module("passed.test.ts", "passed", ["passed"]), module("failed.test.ts", "failed", ["failed"]), module("skipped.test.ts", "skipped", ["skipped"])], []);
    expect(results.unfinished).toEqual(["queued.test.ts", "pending.test.ts", "lost.test.ts"]);
  });

  it("keeps the first line of each unhandled error, with its file when vitest names one", () => {
    const results = runResults([], [{ message: "boom\nsecond line", VITEST_TEST_PATH: resolve(process.cwd(), "a.test.ts") }, { message: "x".repeat(500) }]);
    expect(results.unhandled).toEqual(["a.test.ts: boom", "x".repeat(300)]);
  });
});

// GitLab#4412: vitest stops listening for rejections when it closes, and this reporter's own listeners keep Node from
// failing the process in its place.
describe("a rejection around the end of a run with a global teardown (GitLab#4412)", () => {
  // beforeExit fires once nothing else is pending, so the rejection is after the close on a host of any speed.
  const LATE = 'process.once("beforeExit", () => { setTimeout(() => { Promise.reject(new Error("rejected late")); }, 10); });';
  const DURING = 'Promise.reject(new Error("rejected during close")); return new Promise((done) => setTimeout(done, 300));';
  const AFTER_CLOSE = "Unhandled rejection after vitest closed, failing the run (GitLab#4412): rejected late";
  const made: string[] = [];
  afterEach(() => { for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true }); });

  async function runWithTeardown(teardown: string, results: boolean): Promise<{ status: number | null; out: string; unhandled: string[] | undefined }> {
    const dir = mkdtempSync(join(tmpdir(), "harvey-late-rejection-"));
    made.push(dir);
    writeFileSync(join(dir, "vitest.config.mjs"), 'export default { test: { globals: true, include: ["a.test.js"], globalSetup: "./setup.js" } };\n');
    writeFileSync(join(dir, "setup.js"), `export default () => () => { ${teardown} };\n`);
    writeFileSync(join(dir, "a.test.js"), 'it("passes", () => {});\n');
    const file = join(dir, "results.json");
    const run = await runVitestChild(
      ["run", "--root", dir, "--config", join(dir, "vitest.config.mjs"), "--reporter=default", `--reporter=${join(REPO_ROOT, "vitest.infrastructure-errors.ts")}`],
      { ...process.env, HARVEY_FILE_RESULTS: results ? file : undefined },
    );
    return { ...run, unhandled: results ? (JSON.parse(readFileSync(file, "utf8")) as { unhandled: string[] }).unhandled : undefined };
  }

  it.each([false, true])("fails a run whose every test passed, results file requested: %s", async (results) => {
    const { status, out, unhandled } = await runWithTeardown(LATE, results);
    expect(out).toContain("1 passed");
    expect(status, out).toBe(1);
    expect(out).toContain(AFTER_CLOSE);
    expect(unhandled).toEqual(results ? ["rejected late"] : undefined);
  });

  it("leaves a run with a quiet teardown green", async () => {
    const { status, out } = await runWithTeardown("", false);
    expect(status, out).toBe(0);
  });

  it("does not repeat a rejection vitest is still there to report", async () => {
    const { status, out } = await runWithTeardown(DURING, false);
    expect(status, out).toBe(1);
    expect(out).toContain("rejected during close");
    expect(out).not.toContain("after vitest closed");
  });
});

// #1695 — the probe's own failing direction.
//
// A setup file that is not registered, or a heartbeat that is not running, produces exactly what a
// healthy run produces: nothing. So this blocks the loop for real, in the worker the probe is
// supposed to be watching, and requires it to have SEEN the block and named this test. If
// `setupFiles` loses the entry, the import below is the only thing that loads the module, its
// `beforeEach` never registers, and the attribution assertion goes red rather than silent.

import { spawn, type ChildProcess } from "node:child_process";
import { readFile, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { assertBlockBelow, describeBlock, enforcedBlockLimit, MAX_ENFORCED_BLOCK_MS, worstBlock } from "./vitest-event-loop-probe.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

// #1348 — the two real child runs below are whole vitest runs. Driven through spawnSync they blocked
// this file's own worker for the child's full duration: MEASURED 2026-10-21, full verify at a
// 7.87x-core peak, the ENFORCES run held the worker 57,265 ms, 95% of the 60 s RPC-ack window this
// probe exists to guard. Awaited, the worker keeps servicing its RPC channel while the child works.
// The 120 s kill and the status/stdout/stderr the assertions read are unchanged.
const running = new Set<ChildProcess>();
afterEach(() => { for (const child of running) child.kill("SIGKILL"); running.clear(); });

async function runVitestChild(args: string[], env: NodeJS.ProcessEnv = process.env): Promise<{ status: number | null; out: string }> {
  let serviced = false;
  const heartbeat = new Promise<void>((resolveHeartbeat) => setImmediate(() => { serviced = true; resolveHeartbeat(); }));
  const result = await new Promise<{ status: number | null; out: string }>((resolveRun, rejectRun) => {
    const child = spawn("node_modules/.bin/vitest", args, { cwd: REPO_ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    running.add(child);
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => { stdout += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => { stderr += chunk; });
    const deadline = setTimeout(() => child.kill("SIGTERM"), 120_000);
    child.once("error", (error) => { clearTimeout(deadline); running.delete(child); rejectRun(error); });
    child.once("close", (status) => { clearTimeout(deadline); running.delete(child); resolveRun({ status, out: `${stdout}${stderr}` }); });
  });
  expect(serviced, "the vitest child run must service this worker's event loop while it works").toBe(true);
  await heartbeat;
  return result;
}

// #1813's light-suite population: these files run production CLIs in child processes. The probe
// measurement below is the lifecycle evidence; this ratchet makes a later replacement of awaited
// spawn with execFileSync/spawnSync fail during the ordinary light suite rather than rediscovering
// the file-wide worker stall under CI contention.
const AWAITED_LIGHT_CLI_TESTS = [
  "src/cli/validate-reasons.test.ts",
  "src/cli/validate-acceptance.test.ts",
  "src/cli/validate-test-only-exports.test.ts",
  "src/cli/brief-freshness.test.ts",
  "src/cli/fix-verify-cli.test.ts",
];

function blockLoopFor(ms: number): void {
  const until = performance.now() + ms;
  while (performance.now() < until) {
    /* deliberately synchronous: this is the shape execFileSync imposes on a worker */
  }
}

// One heartbeat period has to elapse AFTER the block for the interval to fire and observe the gap.
const settle = () => new Promise((r) => setTimeout(r, 400));

describe("the event-loop probe attributes a blocking window (#1695)", () => {
  it("sees a real synchronous block in this worker and names the test that caused it", async () => {
    const before = worstBlock().ms;
    blockLoopFor(700);
    await settle();

    const after = worstBlock();
    expect(after.ms, `the probe saw no block larger than ${before}ms after this test blocked its worker for 700ms — either setupFiles no longer registers src/vitest-event-loop-probe.ts, or its heartbeat is not running`).toBeGreaterThan(500);
    expect(after.during).toContain("vitest-event-loop-probe.test.ts");
    expect(after.during).toContain("names the test that caused it");
  });

  it("states the block as a fraction of the 60s ack window, which is the number #1120's constraint is about", () => {
    expect(describeBlock(30_000, "x")).toContain("50% of vitest's 60000ms RPC-ack window");
    expect(describeBlock(61_000, "src/cli/run-audit.test.ts > y")).toContain("102%");
    expect(describeBlock(61_000, "src/cli/run-audit.test.ts > y")).toContain("during: src/cli/run-audit.test.ts > y");
  });

  it("freezes the measured #1813 population below 25% of the 60s ack window in both directions", () => {
    expect(MAX_ENFORCED_BLOCK_MS).toBe(15_000);
    for (const file of [...AWAITED_LIGHT_CLI_TESTS, "src/fix/detector-rerun.test.ts", "src/source-inventory.test.ts"]) {
      expect(enforcedBlockLimit(`/checkout/${file}`), file).toBe(15_000);
    }
    expect(enforcedBlockLimit("/checkout/src/some-other.test.ts")).toBeUndefined();
    expect(() => assertBlockBelow(14_999, "fixture > below", "fixture.test.ts")).not.toThrow();
    expect(() => assertBlockBelow(15_000, "fixture > at threshold", "fixture.test.ts")).toThrow("exceeded its 15000ms event-loop budget");
  });

  it("says how many tests a window spanned — the fact that turns 'which test' into 'which file'", () => {
    // MEASURED 2026-08-01: the worst window in all three heavy runs spanned a whole file of
    // synchronous tests, none of which individually came near 60s. A report that named only a test
    // would send the reader after the wrong thing.
    expect(describeBlock(42_246, "src/fix/detector-rerun.test.ts > (between tests)", 20)).toContain("spanning 20 tests that never yielded the loop");
    // One test is not a span, and saying "spanning 1 tests" would be noise on the common case.
    expect(describeBlock(8_000, "f > t", 1)).not.toContain("spanning");
    expect(describeBlock(8_000, "f > t")).not.toContain("spanning");
  });

  it("is REGISTERED, not merely importable — a setup file nobody loads reports the same nothing as a clean run", () => {
    // First, so its heartbeat is running before any other setup file's hooks register (#1361).
    expect(readFileSync(join(REPO_ROOT, "vitest.config.ts"), "utf8")).toMatch(/setupFiles: \["\.\/src\/vitest-event-loop-probe\.ts"[,\]]/);
  });

  it("prints its attribution to a stream a dying worker has already flushed", () => {
    // stderr, not console.log: the run this exists for ends with the worker's channel starved, and
    // #1768 measured that a queued pipe write can be discarded on exit. `process.stderr.write` is
    // the same call src/cli/sync-stdio.ts makes synchronous for exactly that reason.
    const source = readFileSync(join(REPO_ROOT, "src", "vitest-event-loop-probe.ts"), "utf8");
    expect(source).toContain("process.stderr.write(`harvey-eventloop BLOCKED");
    expect(source).not.toContain("console.log");
  });

  it("keeps the measured light CLI runners awaited, so a file-wide synchronous window cannot return", () => {
    for (const file of AWAITED_LIGHT_CLI_TESTS) {
      const source = readFileSync(join(REPO_ROOT, file), "utf8");
      expect(source, `${file} must await a spawned child process`).toMatch(/\bspawn\(/);
      expect(source, `${file} must not block its Vitest worker on a child process`).not.toMatch(/\b(?:execFileSync|spawnSync)\s*\(/);
    }
  });

  it("REPORTS: a real vitest run over a blocking test emits the attribution where a human reads it", async () => {
    // The in-process assertions above read the counter; nothing there proves a human ever SEES the
    // line. This drives a real child run of the blocking test with a floor it will clear, and reads
    // the same combined stream a CI log is.
    const { out } = await runVitestChild(
      ["run", "src/vitest-event-loop-probe.test.ts", "-t", "names the test that caused it"],
      { ...process.env, HARVEY_EVENTLOOP_FLOOR_MS: "500" },
    );
    expect(out, "a real run of a test that blocks its worker for 700ms printed no harvey-eventloop line").toContain("harvey-eventloop BLOCKED");
    expect(out).toContain("vitest-event-loop-probe.test.ts > sees a real synchronous block");
    // The floor is a floor: the same run must NOT narrate every scheduling hiccup, or the signal
    // this exists to surface arrives buried.
    expect(out.split("harvey-eventloop BLOCKED").length - 1).toBeLessThan(5);
  });

  // #1409: a test that resumes from I/O and then blocks to its very end is observed only after the
  // boundary yield and the NEXT test's beforeEach have run. The probe named that next test, and
  // #1409 recorded a 2.3 s test as a 17 s window. The fixture pair below runs only in this child.
  it("ATTRIBUTES a block that ends its test to that test, not to the one after it", async () => {
    const { status, out } = await runVitestChild(
      ["run", "src/vitest-event-loop-probe.test.ts", "-t", "attribution fixture"],
      { ...process.env, HARVEY_EVENTLOOP_FLOOR_MS: "500", HARVEY_PROBE_ATTRIBUTION_FIXTURE: "1" },
    );
    expect(status, out).toBe(0);
    const blocked = out.split("\n").filter((line) => line.includes("harvey-eventloop BLOCKED"));
    expect(blocked.some((line) => line.includes("attribution fixture: blocks to the end of its test")), out).toBe(true);
    expect(blocked.filter((line) => line.includes("attribution fixture: follows the blocking test")), out).toEqual([]);
  });

  it.runIf(process.env.HARVEY_PROBE_ATTRIBUTION_FIXTURE === "1")("attribution fixture: blocks to the end of its test", async () => {
    // Resume from real I/O, as a test awaiting a child or a file does, then never yield again.
    await new Promise((resolveRead) => { readFile(fileURLToPath(import.meta.url), () => resolveRead(undefined)); });
    blockLoopFor(900);
  });

  it.runIf(process.env.HARVEY_PROBE_ATTRIBUTION_FIXTURE === "1")("attribution fixture: follows the blocking test", async () => {
    await settle();
  });

  it("ENFORCES: a real guarded file retains its measured maximum and frozen limit", async () => {
    // One test of the guarded file is enough: the line under test comes from the file's afterAll, not
    // from how many tests it ran. The whole file is five child CLI runs, which at load pushed this
    // test past its 30 s budget on a host measurement and not on the probe (#1615).
    const child = await runVitestChild(["run", "src/cli/fix-verify-cli.test.ts", "-t", "the main guard actually fires"]);
    const out = child.out;
    expect(child.status, out).toBe(0);
    expect(out).toContain("harvey-eventloop ENFORCED max");
    expect(out).toContain("limit: <15000ms");
    expect(out).toContain("src/cli/fix-verify-cli.test.ts");
  });
});

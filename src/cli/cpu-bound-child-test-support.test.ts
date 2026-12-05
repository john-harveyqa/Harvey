// GitLab #1684, #1830, #1831: the shared CPU-bounded child runner, driven with injected samplers and real
// groups. Each control names the rule it holds; the MR records the mutation that turns it red.
import { spawn } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { isProcessRunning as alive, startCpuBoundedChild } from "./cpu-bound-child-test-support.js";
import { waitUntilGone } from "./wait-until-gone-test-support.js";
import type { AliveProbe } from "./process-group-zombie-test-support.js";

const never = (stage: string) => async (): Promise<Map<number, number>> => { throw new Error(stage); };
// Busy for ~1.6 s of its own CPU, then exits 0 with a marker: three times the 500 ms stall window below.
const worksThenExits = "const end = process.cpuUsage().user + 1_600_000; while (process.cpuUsage().user < end); console.log('done')";

describe("a stall is only ever called from a successful read (#1830)", () => {
  it("does not end a child that keeps working while every sample throws for longer than stallMs", async () => {
    const result = await startCpuBoundedChild({ command: process.execPath, args: ["-e", worksThenExits], stallMs: 500, wallCeilingMs: 60_000, sampleMs: 50, sample: never("ps timed out") }).result;
    expect(result).toMatchObject({ killed: null, code: 0 });
    expect(result.stdout).toMatch(/done/);
  });

  it("does not end a child whose samples list no member of its group", async () => {
    const result = await startCpuBoundedChild({ command: process.execPath, args: ["-e", worksThenExits], stallMs: 500, wallCeilingMs: 60_000, sampleMs: 50, sample: async () => new Map() }).result;
    expect(result).toMatchObject({ killed: null, code: 0 });
  });

  it("still ends a child whose every sample fails at the wall ceiling, and says the samples failed", async () => {
    const result = await startCpuBoundedChild({ command: process.execPath, args: ["-e", "setInterval(() => {}, 1000)"], stallMs: 500, wallCeilingMs: 800, sampleMs: 50, sample: never("ps timed out") }).result;
    expect(result.killed).toBe("wall-ceiling");
    expect(result.cause).toContain("sampler-unavailable, last: Error: ps timed out");
  });
});

describe("the runner owns the child's whole process group (#1831)", () => {
  const withGrandchild = "const c = require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' }); process.stdout.write(String(c.pid) + '\\n'); setInterval(() => {}, 1000)";

  it("kills a descendant too when the child is cancelled", async () => {
    const owned = startCpuBoundedChild({ command: process.execPath, args: ["-e", withGrandchild], stallMs: 60_000, wallCeilingMs: 120_000 });
    while (!owned.pid || !alive(owned.pid)) await new Promise((done) => setTimeout(done, 10));
    await new Promise((done) => setTimeout(done, 300));
    await owned.cancel();
    const result = await owned.result;
    const grandchild = Number(result.stdout.split("\n")[0]);
    expect(grandchild).toBeGreaterThan(1);
    expect(await waitUntilGone(grandchild)).toBe(true);
  });

  // The vitest worker can die mid-control (Ctrl-C to the harness's group, a crash): a detached child no
  // longer shares the worker's group, so only the runner's own exit hook stops it. A separate node process
  // plays the worker: it starts a spinner through the runner and exits at once without cleaning up.
  it("kills a detached spinner when the process that started it exits without cleaning up", async () => {
    const support = join(import.meta.dirname, "cpu-bound-child-test-support.ts");
    const worker = spawn(process.execPath, ["--import", "tsx", "-e", `
      const { startCpuBoundedChild } = await import(${JSON.stringify(support)});
      const owned = startCpuBoundedChild({ command: process.execPath, args: ["-e", "for (;;);"], stallMs: 60_000, wallCeilingMs: 120_000 });
      owned.result.catch(() => {});
      process.stdout.write(String(owned.pid) + "\\n", () => process.exit(0));
    `], { stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    worker.stdout.on("data", (chunk: Buffer) => { out += chunk.toString("utf8"); });
    await new Promise((done) => worker.once("close", done));
    const spinner = Number(out.trim());
    try {
      expect(spinner).toBeGreaterThan(1);
      // The group is signalled synchronously in the exit hook, but reaping takes the kernel a moment.
      const deadline = Date.now() + 5_000;
      while (alive(spinner) && Date.now() < deadline) await new Promise((done) => setTimeout(done, 25));
      expect(alive(spinner)).toBe(false);
    } finally {
      if (spinner > 1) { try { process.kill(-spinner, "SIGKILL"); } catch { /* already gone */ } }
    }
  });
});

// A vitest worker is stopped by a signal (the pool's teardown, Ctrl-C to the harness's group), and the
// 'exit' event does not run for a process a signal terminates, so the runner also handles these.
describe.each(["SIGTERM", "SIGINT", "SIGHUP"] as const)("a worker stopped by %s (#1831)", (signal) => {
  it("kills the detached spinner it started, and still dies of the signal", async () => {
    const support = join(import.meta.dirname, "cpu-bound-child-test-support.ts");
    const worker = spawn(process.execPath, ["--import", "tsx", "-e", `
      const { startCpuBoundedChild } = await import(${JSON.stringify(support)});
      const owned = startCpuBoundedChild({ command: process.execPath, args: ["-e", "for (;;);"], stallMs: 60_000, wallCeilingMs: 120_000 });
      owned.result.catch(() => {});
      process.stdout.write(String(owned.pid) + "\\n");
      setInterval(() => {}, 1000);
    `], { stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    worker.stdout.on("data", (chunk: Buffer) => { out += chunk.toString("utf8"); });
    const closed = new Promise<NodeJS.Signals | null>((done) => worker.once("close", (_code, ended) => done(ended)));
    const deadline = Date.now() + 20_000;
    while (!out.includes("\n") && Date.now() < deadline) await new Promise((done) => setTimeout(done, 25));
    const spinner = Number(out.trim());
    try {
      expect(spinner).toBeGreaterThan(1);
      expect(alive(spinner)).toBe(true);
      worker.kill(signal);
      expect(await closed).toBe(signal);
      const gone = Date.now() + 5_000;
      while (alive(spinner) && Date.now() < gone) await new Promise((done) => setTimeout(done, 25));
      expect(alive(spinner)).toBe(false);
    } finally {
      if (spinner > 1) { try { process.kill(-spinner, "SIGKILL"); } catch { /* already gone */ } }
      worker.kill("SIGKILL");
    }
  });
});

// GitLab #2496 (452-R1-1): the single-probe checks after a SIGKILL read this helper, and init reaping the grandchild shows
// as /proc state X while kill(pid, 0) still succeeds. Nothing here waits for a real process: the probe is injected.
describe("isProcessRunning reads a process being reaped as gone", () => {
  const present = (line: string): AliveProbe => ({ kill: () => {}, platform: "linux", readStat: () => line });
  const isRunning = (probe: AliveProbe): boolean => alive(4242, probe);

  it("counts Z, X and x as not running, and R and S as running", () => {
    for (const state of ["Z", "X", "x"]) expect(isRunning(present(`4242 (node) ${state} 1 4242`)), state).toBe(false);
    for (const state of ["R", "S"]) expect(isRunning(present(`4242 (node) ${state} 1 4242`)), state).toBe(true);
  });

  it("reads the state after the last parenthesis", () => {
    expect(isRunning(present("4242 (a) Z b) S 1 4242"))).toBe(true);
    expect(isRunning(present("4242 (a) S b) X 1 4242"))).toBe(false);
  });

  it("counts a vanished process, an unreadable /proc entry and a failed kill probe as not running", () => {
    const gone = (code: string) => (): never => { throw Object.assign(new Error(code), { code }); };
    expect(isRunning({ kill: () => {}, platform: "linux", readStat: gone("ENOENT") })).toBe(false);
    expect(isRunning({ kill: () => {}, platform: "linux", readStat: gone("EACCES") })).toBe(false);
    expect(isRunning({ kill: gone("ESRCH"), platform: "linux", readStat: () => "4242 (node) S 1" })).toBe(false);
    expect(isRunning({ kill: () => {}, platform: "darwin" })).toBe(true);
  });
});

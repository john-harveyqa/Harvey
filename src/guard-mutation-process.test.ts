import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runGuardCommand } from "./guard-mutation-process.js";
import { GroupCpuMeter } from "./process-group-cpu.js";
import { goneWithin, holdDeadline, lateStart } from "./cli/held-deadline-test-support.js";
import { killIfStillOwned, ownedNow, type OwnedPid } from "./cli/process-start-test-support.js";

const dirs: string[] = [];
afterEach(() => { vi.unstubAllEnvs(); for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });
function fixture(source: string) {
  const dir = mkdtempSync(join(tmpdir(), "harvey-guard-process-")); dirs.push(dir);
  const script = join(dir, "child.cjs"); writeFileSync(script, source);
  return { dir, options: { command: [process.execPath, script], cwd: dir, bundleDir: dir, outputPrefix: "child", timeoutMs: 5_000, killGraceMs: 150 } };
}

function cpuOnly(options: ReturnType<typeof fixture>["options"]) {
  const rest: Partial<typeof options> & Omit<typeof options, "timeoutMs"> = { ...options };
  delete rest.timeoutMs;
  return rest;
}

describe("isolated guard processes and first-byte responsiveness", () => {
  it("services the parent event loop while a real child waits; anchors latency to the child's first byte", async () => {
    const p = fixture("process.stdout.write('READY '+Date.now()+'\\n'); setTimeout(()=>process.stdout.write('DONE\\n'), 800);");
    let firstByteObserved = 0; let ticksAfterByte = 0;
    const heartbeat = setInterval(() => { if (firstByteObserved) ticksAfterByte++; }, 20);
    try {
      const result = await runGuardCommand({ ...p.options, onFirstByte: () => { firstByteObserved = Date.now(); } });
      const childFirstByte = Number(/READY (\d+)/.exec(result.stdout.tail)?.[1]);
      expect(result.state).toBe("exited"); expect(result.exitCode).toBe(0);
      expect(childFirstByte).toBeGreaterThan(0);
      // A synchronous process call observes READY only after the 800ms child has finished.
      expect(firstByteObserved - childFirstByte).toBeLessThan(500);
      expect(ticksAfterByte).toBeGreaterThan(10);
      expect(result.fromFirstByteMs).toBeGreaterThan(700);
      expect(result.maxParentBlockMs).toBeLessThan(500);
      expect(result.stdout.bytes).toBe(readFileSync(join(p.dir, "child.stdout.log")).length);
    } finally { clearInterval(heartbeat); }
  });

  it("retains complete output and bounded tails for a failed child", async () => {
    const p = fixture("process.stdout.write('x'.repeat(60000)); process.stderr.write('distinct-shard-cause\\n'); process.exitCode=9;");
    const result = await runGuardCommand(p.options);
    expect(result.exitCode).toBe(9); expect(result.stdout.bytes).toBe(60000);
    expect(Buffer.byteLength(result.stdout.tail)).toBe(16 * 1024);
    expect(result.stderr.tail).toContain("distinct-shard-cause");
    expect(readFileSync(join(p.dir, "child.stdout.log")).length).toBe(60000);
  });

  it("times out a silent process and kills its independently running descendant", async () => {
    // GitLab#3930: the descendant is started and its pid written after the 350 ms deadline would have passed.
    const p = fixture(`${lateStart(450)} const {spawn}=require('node:child_process'); const fs=require('node:fs');
const child=spawn(process.execPath,['-e',"setTimeout(()=>{},40000)"],{stdio:'ignore'});
process.on('SIGTERM',()=>{}); fs.writeFileSync('pid.tmp',String(child.pid)); fs.renameSync('pid.tmp','descendant.pid'); setTimeout(()=>process.exit(99),20000);`);
    const pidFile = join(p.dir, "descendant.pid");
    const deadline = holdDeadline(350);
    let descendant: OwnedPid | undefined;
    try {
      const pending = runGuardCommand({ ...p.options, timeoutMs: 350 });
      const expired = await deadline.expire(() => existsSync(pidFile));
      const pid = Number(readFileSync(pidFile, "utf8"));
      descendant = ownedNow(pid);
      const result = await pending;
      expect(result.state).toBe("timed-out"); expect(result.firstByteAt).toBeNull();
      expect(result.terminationAcknowledged).toBe(true); expect(performance.now() - expired).toBeLessThan(2_000);
      expect(await goneWithin(pid), "the descendant is still running").toBe(true);
    } finally {
      deadline.restore();
      if (descendant) killIfStillOwned(descendant);
    }
  });

  it("records cancellation and a missing executable as terminal results", async () => {
    const p = fixture("process.stdout.write('READY\\n'); setInterval(()=>{},1000);");
    const abort = new AbortController();
    const result = await runGuardCommand({ ...p.options, signal: abort.signal, onFirstByte: () => abort.abort() });
    expect(result.state).toBe("aborted"); expect(result.terminationAcknowledged).toBe(true);
    const missing = await runGuardCommand({ ...p.options, command: [join(p.dir, "absent")], outputPrefix: "absent" });
    expect(missing.state).toBe("spawn-error"); expect(missing.error).toContain("ENOENT");
  });

  it("fully replaces the environment when supplied and preserves inheritance when omitted", async () => {
    vi.stubEnv("HARVEY_GUARD_PARENT_CANARY", "parent-only");
    const p = fixture("process.stdout.write(JSON.stringify({parent:process.env.HARVEY_GUARD_PARENT_CANARY??null,only:process.env.HARVEY_GUARD_ONLY??null}));");
    const isolated = await runGuardCommand({ ...p.options, env: { HARVEY_GUARD_ONLY: "child" } });
    expect(isolated.state).toBe("exited"); expect(isolated.stdout.complete).toBe(true);
    expect(JSON.parse(isolated.stdout.tail)).toEqual({ parent: null, only: "child" });
    const inherited = await runGuardCommand({ ...p.options, outputPrefix: "inherited" });
    expect(JSON.parse(inherited.stdout.tail)).toEqual({ parent: "parent-only", only: null });
  });

  it("caps the combined raw prefix, reports observed versus retained bytes, and kills the overflowing group", async () => {
    const p = fixture(`const {spawn}=require('node:child_process'),fs=require('node:fs');
const child=spawn(process.execPath,['-e',"setTimeout(()=>{},40000)"],{stdio:'ignore'});
fs.writeFileSync('descendant.pid',String(child.pid)); process.on('SIGTERM',()=>{});
process.stdout.write('FIRST:'+ 'x'.repeat(10000)); process.stderr.write('SECOND:'+ 'y'.repeat(10000)); setInterval(()=>{},1000);`);
    const result = await runGuardCommand({ ...p.options, maxOutputBytes: 2048 });
    expect(result.state).toBe("output-limited"); expect(result.terminationAcknowledged).toBe(true);
    expect(result.error).toMatch(/2048-byte limit.*retained prefix/);
    expect(result.signal).toBe("SIGKILL");
    expect(result.stdout.complete).toBe(false); expect(result.stderr.complete).toBe(false);
    expect(result.stdout.retainedBytes + result.stderr.retainedBytes).toBe(2048);
    expect(result.stdout.truncatedBytes + result.stderr.truncatedBytes).toBeGreaterThan(0);
    for (const [name, complete] of [["stdout", `FIRST:${"x".repeat(10000)}`], ["stderr", `SECOND:${"y".repeat(10000)}`]] as const) {
      const output = result[name], retained = readFileSync(join(p.dir, output.path));
      expect(retained.length).toBe(output.retainedBytes);
      expect(output.bytes).toBe(output.retainedBytes + output.truncatedBytes);
      expect(retained.toString()).toBe(complete.slice(0, retained.length));
      expect(output.sha256).toBe(createHash("sha256").update(retained).digest("hex"));
    }
    // GitLab#3957: the leader may be killed before it reaps the descendant, which then waits for PID 1 to.
    expect(await goneWithin(Number(readFileSync(join(p.dir, "descendant.pid"), "utf8"))), "the descendant is still running").toBe(true);
  });

  it.each([0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1])("rejects invalid output cap %s before spawning", async (maxOutputBytes) => {
    const p = fixture("require('node:fs').writeFileSync('ran','unexpected');");
    await expect(runGuardCommand({ ...p.options, maxOutputBytes })).rejects.toThrow(/positive safe integer/);
    expect(existsSync(join(p.dir, "ran"))).toBe(false);
  });

  // #1389: the leader exits cleanly, but its group's last member is a zombie whose parent (in a
  // sibling job group) reaps nothing for 300 ms. macOS answers the post-close sweep with EPERM until
  // that parent exits; reading it as an error made a clean run report `exited` with an error set.
  it("does not turn a clean exit into an error while the group's last member is still being reaped", async () => {
    const dir = mkdtempSync(join(tmpdir(), "harvey-guard-process-")); dirs.push(dir);
    const joinLeaderGroup = "perl -e '$g = shift; if (!fork) { setpgrp(0, $g); exit 0 } select(undef, undef, undef, 0.3)' $$ </dev/null >/dev/null 2>&1 & sleep 0.1";
    const result = await runGuardCommand({ command: ["/bin/sh", "-c", `set -m; ${joinLeaderGroup}`], cwd: dir, bundleDir: dir, outputPrefix: "child", timeoutMs: 5_000, killGraceMs: 150 });
    expect(result).toMatchObject({ state: "exited", exitCode: 0, error: null, terminationAcknowledged: true });
  });
});

// #1497: a wall-clock deadline on a CPU-bound child measures the host, not the child. `cpuBound`
// bounds the owned group by the CPU it is actually given, so each direction is pinned here: a stuck
// child and a runaway child are still terminated, and a starved one that keeps progressing is not.
describe("CPU-bounded guard processes (#1497)", () => {
  const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
  // Holds the child stopped for `stopMs` of every `stopMs + runMs`: a controlled stand-in for a busy
  // host, which a wall deadline confuses with a stuck child. The child may not finish until the
  // starver releases it `holdMs` after it reported its pid, so how long it takes is set by this test
  // and not by how fast the host runs the child (#1617: a CPU-work target finished inside the wall
  // deadline on a runner with a cold, CPU-heavy node start).
  async function starve(dir: string, finished: () => boolean, holdMs: number, stopMs = 90, runMs = 10): Promise<void> {
    const pidFile = join(dir, "child.pid");
    while (!existsSync(pidFile) || readFileSync(pidFile, "utf8") === "") { if (finished()) return; await sleep(5); }
    const pid = Number(readFileSync(pidFile, "utf8"));
    const heldSince = Date.now();
    while (!finished()) {
      if (Date.now() - heldSince >= holdMs) writeFileSync(join(dir, "release"), "");
      try { process.kill(pid, "SIGSTOP"); await sleep(stopMs); } catch { return; } finally { try { process.kill(pid, "SIGCONT"); } catch { /* already exited */ } }
      await sleep(runMs);
    }
  }
  // Keeps spending CPU (so it is progressing, never stuck) until released.
  const worker = `const fs=require('node:fs'); fs.writeFileSync('child.pid',String(process.pid));
const spin=()=>{const end=performance.now()+1; while(performance.now()<end){}};
while(!fs.existsSync('release')) spin(); process.stdout.write('DONE\\n');`;

  it("terminates a group that stops making CPU progress, and not before the stall bound", async () => {
    const p = fixture("process.stdout.write('READY\\n'); setInterval(()=>{},1000);");
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 10_000, stallMs: 600 } });
    expect(result).toMatchObject({ state: "timed-out", boundReached: "cpu-stall", terminationAcknowledged: true });
    expect(result.error).toMatch(/^cpu-stall: process group made no CPU progress for \d+ms \(stall bound 600ms\)$/);
    expect(result.cpu!.samples.read).toBeGreaterThan(0);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(600);
  });

  it("terminates a group that spends its CPU budget, however long that takes", async () => {
    const p = fixture("process.stdout.write('READY\\n'); for(;;){}");
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 400, stallMs: 5_000 } });
    expect(result).toMatchObject({ state: "timed-out", boundReached: "cpu-budget", terminationAcknowledged: true });
    expect(result.error).toBe("cpu-budget: process group used its 400ms CPU budget");
    expect(result.cpu).toMatchObject({ budgetMs: 400, stallMs: 5_000, wallCeilingMs: 4_000 });
    expect(result.cpu!.usedMs).toBeGreaterThanOrEqual(400);
  });

  // #1744: without python3 the macOS meter reads only live members' CPU; the bound still fires and says so.
  it.skipIf(process.platform !== "darwin")("discloses a lower-bound meter in the bound's message and the cpu record when python3 is absent on macOS", async () => {
    const bin = mkdtempSync(join(tmpdir(), "harvey-guard-nopython-")); dirs.push(bin);
    symlinkSync("/bin/ps", join(bin, "ps"));
    vi.stubEnv("PATH", bin);
    const p = fixture("process.stdout.write('READY\\n'); for(;;){}");
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 400, stallMs: 5_000 } });
    expect(result).toMatchObject({ state: "timed-out", boundReached: "cpu-budget" });
    expect(result.error).toContain("the CPU figure is a lower bound, so the group may have used more: python3 proc_pid_rusage helper failed");
    expect(result.cpu!.lowerBound).toContain("python3 proc_pid_rusage helper failed");
  });

  it("lets a starved child that keeps progressing finish, where a wall deadline of the stall bound kills it", async () => {
    const run = async (bound: { timeoutMs: number } | { cpuBound: { budgetMs: number; stallMs: number } }) => {
      const p = fixture(worker);
      let finished = false;
      // Released 1.5 s after it starts, which is past the 1 s stall bound and the 1 s wall deadline.
      const starved = starve(p.dir, () => finished, 1_500);
      try { return await runGuardCommand({ ...cpuOnly(p.options), ...bound }); } finally { finished = true; await starved; }
    };
    const cpu = await run({ cpuBound: { budgetMs: 5_000, stallMs: 1_000 } });
    expect(cpu).toMatchObject({ state: "exited", exitCode: 0, error: null, boundReached: null });
    expect(cpu.stdout.tail).toBe("DONE\n");
    // The same starvation outlasts a wall deadline equal to the stall bound: that is the defect.
    expect(cpu.elapsedMs).toBeGreaterThan(1_000);
    const wall = await run({ timeoutMs: 1_000 });
    expect(wall).toMatchObject({ state: "timed-out", boundReached: "wall-deadline", cpu: null });
  });

  // #1684's control, on the production runner: the leader idles and only its grandchild spins. A meter
  // that read the leader alone would see no progress and call it a stall; reading the group, the
  // grandchild's CPU spends the budget, and the group kill takes the grandchild with it.
  it("measures the whole group: an idle leader with a spinning grandchild spends its budget, never stalls", async () => {
    const p = fixture(`const {spawn}=require('node:child_process'); const fs=require('node:fs');
const child=spawn(process.execPath,['-e','const end=Date.now()+40000; while(Date.now()<end){}'],{stdio:'ignore'});
fs.writeFileSync('grandchild.pid',String(child.pid)); setTimeout(()=>process.exit(99),40000);`);
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 1_500, stallMs: 1_000 } });
    const pid = Number(readFileSync(join(p.dir, "grandchild.pid"), "utf8"));
    const grandchild = ownedNow(pid);
    try {
      expect(result).toMatchObject({ state: "timed-out", boundReached: "cpu-budget", terminationAcknowledged: true });
      // GitLab#3957: the grandchild is an orphan once its leader is killed, and stays listed until PID 1 reaps it.
      expect(await goneWithin(pid), "the grandchild is still running").toBe(true);
    } finally { if (grandchild) killIfStillOwned(grandchild); }
  });

  // #1734: the wall ceiling. The child sleeps and burns about 1 ms of CPU every 5 s, so it never spends
  // its budget; the stall bound is set past the test so only the ceiling can end it. The child exits by
  // itself at 12 s, so a missing ceiling fails on the assertion and not on the test timeout.
  it("ends a trickle-CPU child at the wall ceiling with its own reason", async () => {
    const p = fixture(`process.stdout.write('READY\\n');
const burn=()=>{const t=process.cpuUsage(); while(process.cpuUsage(t).user+process.cpuUsage(t).system<1000){}};
burn(); setInterval(burn,5000); setTimeout(()=>process.exit(0),12000);`);
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 5_000, stallMs: 25_000, wallCeilingMs: 6_000 } });
    expect(result).toMatchObject({ state: "timed-out", boundReached: "wall-ceiling", terminationAcknowledged: true });
    expect(result.error).toMatch(/^wall-ceiling: process group ran \d+ms of wall time, past its 6000ms ceiling, having used \d+ms of its 5000ms CPU budget$/);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(6_000);
    expect(result.cpu!.usedMs).toBeLessThan(5_000);
  });
});

// #1734: what a failed CPU sample means. The meter's reads are replaced here so a failure can be made
// to happen on demand on both platforms; the real samplers' own failure shapes are pinned in
// process-group-cpu.test.ts and the darwin-only control below.
describe("CPU-bound decisions when the meter cannot read the group (#1734)", () => {
  afterEach(() => { vi.restoreAllMocks(); });
  // Idle for 1.5 s, then exit 0: three times the 500 ms stall bound, so any rule that reads a failed
  // sample as "no progress" kills it.
  const idleThenExit = "process.stdout.write('READY\\n'); setTimeout(()=>{},1500);";

  it.each([
    ["the sampler throws (ps past its timeout)", async function (this: GroupCpuMeter) { throw new Error("Command failed: ps -Ao pid=,pgid=,time= (timed out)"); }],
    ["the sample lists no member of the group", async function (this: GroupCpuMeter) { this.members = 0; return 0; }],
  ])("records sampler-unavailable and does not call it a stall when %s", async (_label, advance) => {
    vi.spyOn(GroupCpuMeter.prototype, "advance").mockImplementation(advance);
    const p = fixture(idleThenExit);
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 10_000, stallMs: 500 } });
    expect(result).toMatchObject({ state: "exited", exitCode: 0, error: null, boundReached: null });
    expect(result.cpu!.samples.read).toBe(0);
    expect(result.cpu!.samples["sampler-unavailable"]).toBeGreaterThan(2);
    expect(result.cpu!.lastSamplerError).toMatch(/timed out|no member/);
  });

  it("still calls a stall once a read lands that saw no progress since the last read that did, failures in between", async () => {
    let call = 0;
    vi.spyOn(GroupCpuMeter.prototype, "advance").mockImplementation(async function (this: GroupCpuMeter) {
      call++;
      // A first read that sees startup CPU, then failures, then reads that see nothing new.
      if (call > 1 && call <= 4) throw new Error("ps timed out");
      this.members = 1;
      const gained = call === 1 ? 40 : 0;
      this.total += gained;
      return gained;
    });
    const p = fixture("process.stdout.write('READY\\n'); setInterval(()=>{},1000);");
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 10_000, stallMs: 1_000 } });
    expect(result).toMatchObject({ state: "timed-out", boundReached: "cpu-stall" });
    expect(result.error).toMatch(/^cpu-stall: process group made no CPU progress for \d+ms \(stall bound 1000ms\); 3 CPU sample\(s\) sampler-unavailable, last: Error: ps timed out$/);
  });

  // A trickle that shows progress on every read defeats the stall bound by construction; the default
  // ceiling (10x the CPU budget: 1 500 ms here) is what ends it, and a sampler that never settles
  // meets the same ceiling.
  it.each([
    ["a trickle that progresses on every read", async function (this: GroupCpuMeter) { this.members = 1; this.total += 1; return 1; }],
    ["a sample that never settles", () => new Promise<number>(() => {})],
  ])("ends %s at the default wall ceiling, not as a stall", async (label, advance) => {
    vi.spyOn(GroupCpuMeter.prototype, "advance").mockImplementation(advance);
    // Exits by itself at 6 s, so a missing ceiling fails on the assertion and not on the test timeout.
    const p = fixture("process.stdout.write('READY\\n'); setTimeout(()=>{},6000);");
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 150, stallMs: 300 } });
    expect(result).toMatchObject({ state: "timed-out", boundReached: "wall-ceiling", terminationAcknowledged: true });
    expect(result.cpu!.wallCeilingMs).toBe(1_500);
    expect(result.elapsedMs).toBeGreaterThanOrEqual(1_500);
    if (label.includes("never settles")) expect(result.error).toMatch(/; a CPU sample has been in flight for \d+ms$/);
  });

  it("refuses a wall ceiling that is not a finite positive time", async () => {
    const p = fixture("");
    for (const wallCeilingMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 1_000, stallMs: 1_000, wallCeilingMs } })).rejects.toThrow("finite positive time bounds");
    }
  });

  // The real macOS sampler, made to print what ps would never print. Linux reads kernel-formatted
  // /proc stat lines and spawns nothing, so it has no counterpart here.
  it.skipIf(process.platform !== "darwin")("treats ps output it cannot parse as sampler-unavailable on macOS", async () => {
    const bin = mkdtempSync(join(tmpdir(), "harvey-guard-ps-")); dirs.push(bin);
    writeFileSync(join(bin, "ps"), "#!/bin/sh\necho 'ps: garbled listing'\n", { mode: 0o755 });
    vi.stubEnv("PATH", `${bin}:${process.env.PATH ?? ""}`);
    const p = fixture(idleThenExit);
    const result = await runGuardCommand({ ...cpuOnly(p.options), cpuBound: { budgetMs: 10_000, stallMs: 500 } });
    expect(result).toMatchObject({ state: "exited", exitCode: 0, error: null, boundReached: null });
    expect(result.cpu!.samples.read).toBe(0);
    expect(result.cpu!.lastSamplerError).toContain("not pid, ppid, pgid and time");
  });

  it("refuses both bounds at once, and neither", async () => {
    const p = fixture("");
    await expect(runGuardCommand({ ...p.options, cpuBound: { budgetMs: 1_000, stallMs: 1_000 } })).rejects.toThrow("a wall deadline or a CPU bound, not both");
    await expect(runGuardCommand(cpuOnly(p.options))).rejects.toThrow("finite positive time bounds");
  });
});

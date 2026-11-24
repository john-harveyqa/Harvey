// GitLab #1870: how the macOS proc_pid_rusage helper's failures reach GroupCpuMeter. The `ps` and
// `python3` answers are scripted through a stand-in for node:child_process, and process.platform reads
// "darwin", so the macOS branch runs the same on the Linux CI image; anything not scripted goes to the
// real execFile, which the darwin-only tests at the end use to show the same rules against real python3.
import { execFileSync, type ExecFileException } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

type Answer = { stdout: string } | { error: Partial<ExecFileException> } | "real";
type Callback = (error: ExecFileException | null, stdout: string, stderr: string) => void;
const scripted = vi.hoisted(() => ({ ps: [] as Answer[], python3: [] as Answer[], spawned: { ps: 0, python3: 0 } }));

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const execFile = (file: string, args: string[], options: { encoding: "utf8"; timeout: number }, callback: Callback) => {
    if (file !== "ps" && file !== "python3") return actual.execFile(file, args, options, callback);
    scripted.spawned[file]++;
    const answer = scripted[file].shift() ?? "real";
    if (answer === "real") return actual.execFile(file, args, options, callback);
    setImmediate(() => "stdout" in answer ? callback(null, answer.stdout, "") : callback(Object.assign(new Error(answer.error.message ?? "failed"), answer.error), "", ""));
    return undefined;
  };
  return { ...actual, execFile };
});

// A fresh module per test, as a fresh process would load it, so a latch one test sets is not read by the next.
async function freshMeter(): Promise<typeof import("./process-group-cpu.js").GroupCpuMeter> {
  vi.resetModules();
  return (await import("./process-group-cpu.js")).GroupCpuMeter;
}

const LEADER = 4100, CHILD = 4101;
// Leader 0.50 s and child 0.20 s of their own CPU, both in group 4100, plus a process outside it.
const PS = `    1     0     1   0:01.00\n ${LEADER}     1 ${LEADER}   0:00.50\n ${CHILD} ${LEADER} ${LEADER}   0:00.20\n`;
const exited: Answer = { error: { code: 3, killed: false, message: "Command failed: python3 -I -c import ctypes,errno,sys" } };
// The shapes execFile's callback receives, MEASURED 2026-11-23 on macOS 27 with Node 24.
const noPython: Answer = { error: { code: "ENOENT", errno: -2, syscall: "spawn python3", message: "spawn python3 ENOENT" } };
const timedOut: Answer = { error: { code: null, killed: true, signal: "SIGTERM", message: "Command failed: python3 -I -c import ctypes,errno,sys" } };

// Collected before any beforeEach swaps process.platform, so the darwin-only block follows the real host.
const onDarwin = process.platform === "darwin";
let realPlatform: PropertyDescriptor;
beforeEach(() => {
  realPlatform = Object.getOwnPropertyDescriptor(process, "platform")!;
  Object.defineProperty(process, "platform", { ...realPlatform, value: "darwin" });
  scripted.ps.length = 0; scripted.python3.length = 0;
  scripted.spawned.ps = 0; scripted.spawned.python3 = 0;
});
afterEach(() => {
  Object.defineProperty(process, "platform", realPlatform);
  vi.unstubAllEnvs();
});

describe("the macOS proc_pid_rusage helper's failures (GitLab #1870)", () => {
  it("reads an all-exited sample (helper exit 3) as one sample with nothing reaped, then credits the next read's rise with no lower bound", async () => {
    const GroupCpuMeter = await freshMeter();
    scripted.ps.push({ stdout: PS }, { stdout: PS });
    scripted.python3.push(exited, { stdout: `${LEADER} 300\n${CHILD} 0\n` });
    const meter = new GroupCpuMeter(LEADER);
    expect(await meter.advance()).toBe(700);
    expect(meter.lowerBound).toBeNull();
    // The leader reaped 300 ms between the reads; the exit-3 sample latched nothing, so this read credits it.
    expect(await meter.advance()).toBe(300);
    expect(meter.lowerBound).toBeNull();
    expect(scripted.spawned.python3).toBe(2);
  });

  it("asks a missing python3 once per process: a second meter does not spawn it again, and both say they are lower bounds", async () => {
    const GroupCpuMeter = await freshMeter();
    scripted.ps.push({ stdout: PS }, { stdout: PS }, { stdout: PS });
    scripted.python3.push(noPython, noPython, noPython);
    const first = new GroupCpuMeter(LEADER);
    await first.advance();
    await first.advance();
    const second = new GroupCpuMeter(LEADER);
    await second.advance();
    expect(scripted.spawned.python3).toBe(1);
    expect(first.lowerBound).toBe("python3 proc_pid_rusage helper failed: spawn python3 ENOENT");
    expect(second.lowerBound).toBe(first.lowerBound);
  });

  it("latches a python3 that exits with a status other than the helper's (the clean-macOS shim exits 1)", async () => {
    const GroupCpuMeter = await freshMeter();
    scripted.ps.push({ stdout: PS }, { stdout: PS });
    scripted.python3.push({ error: { code: 1, killed: false, message: "Command failed: python3 -I -c import ctypes,errno,sys\nxcrun: error: invalid active developer path" } });
    await new GroupCpuMeter(LEADER).advance();
    const second = new GroupCpuMeter(LEADER);
    await second.advance();
    expect(scripted.spawned.python3).toBe(1);
    expect(second.lowerBound).toBe("python3 proc_pid_rusage helper failed: Command failed: python3 -I -c import ctypes,errno,sys");
  });

  it("clears the lower bound when a read after a timed-out one succeeds, and credits the rise the timeout missed", async () => {
    const GroupCpuMeter = await freshMeter();
    scripted.ps.push({ stdout: PS }, { stdout: PS }, { stdout: PS });
    scripted.python3.push({ stdout: `${LEADER} 0\n${CHILD} 0\n` }, timedOut, { stdout: `${LEADER} 250\n${CHILD} 0\n` });
    const meter = new GroupCpuMeter(LEADER);
    expect(await meter.advance()).toBe(700);
    expect(meter.lowerBound).toBeNull();
    expect(await meter.advance()).toBe(0);
    expect(meter.lowerBound).toEqual(expect.stringMatching(/^python3 proc_pid_rusage helper failed: Command failed/));
    expect(await meter.advance()).toBe(250);
    expect(meter.lowerBound).toBeNull();
    expect(scripted.spawned.python3).toBe(3);
  });

  it("keeps a member the helper may not read (errno, not exited) as that sample's lower bound, without latching", async () => {
    const GroupCpuMeter = await freshMeter();
    scripted.ps.push({ stdout: PS }, { stdout: PS });
    scripted.python3.push({ stdout: `${LEADER} 0\n${CHILD} errno 1\n` }, { stdout: `${LEADER} 0\n${CHILD} 40\n` });
    const meter = new GroupCpuMeter(LEADER);
    await meter.advance();
    expect(meter.lowerBound).toBe(`proc_pid_rusage could not read the reaped-children CPU of pid ${CHILD} (errno 1)`);
    expect(await meter.advance()).toBe(40);
    expect(meter.lowerBound).toBeNull();
  });

  it("keeps the lower bound across a sample that does not see the group", async () => {
    const GroupCpuMeter = await freshMeter();
    scripted.ps.push({ stdout: PS }, { stdout: "    1     0     1   0:01.00\n" });
    scripted.python3.push(timedOut);
    const meter = new GroupCpuMeter(LEADER);
    await meter.advance();
    await meter.advance();
    expect(meter.members).toBe(0);
    expect(meter.lowerBound).toEqual(expect.stringMatching(/^python3 proc_pid_rusage helper failed/));
  });

  // The same rules against the real helper. The group listing is scripted so the pids are chosen: one
  // that does not exist, pid 1 (which a user process may not read), and this worker itself.
  describe.skipIf(!onDarwin)("against the real python3 helper on macOS", () => {
    // One member, `pid`, listed in group `pgid` with 0.50 s of its own CPU.
    const listing = (pid: number, pgid = pid) => ({ stdout: `    1     0     1   0:01.00\n ${pid}     1 ${pgid}   0:00.50\n` });

    it("an exited pid makes the real helper exit 3, which latches nothing; the same meter's next read of a live pid credits its reaped CPU", async () => {
      const GroupCpuMeter = await freshMeter();
      const gone = Number(execFileSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8", timeout: 30_000 }));
      scripted.ps.push(listing(gone));
      const meter = new GroupCpuMeter(gone);
      expect(await meter.advance()).toBe(500);
      expect(meter.lowerBound).toBeNull();
      // This worker reaps a child that spins 300 ms of CPU; the next sample lists the worker in the same group.
      execFileSync(process.execPath, ["-e", "const t=process.cpuUsage();while(process.cpuUsage(t).user+process.cpuUsage(t).system<300000){}"], { timeout: 30_000 });
      scripted.ps.push(listing(process.pid, gone));
      const gained = await meter.advance();
      expect(scripted.spawned.python3).toBe(2);
      expect(meter.lowerBound).toBeNull();
      expect(gained).toBeGreaterThanOrEqual(500 + 300);
    });

    it("a pid the real helper may not read is that sample's lower bound, named with its errno", async () => {
      const GroupCpuMeter = await freshMeter();
      scripted.ps.push({ stdout: "    1     0     1   0:01.00\n" });
      const meter = new GroupCpuMeter(1);
      await meter.advance();
      expect(meter.lowerBound).toBe("proc_pid_rusage could not read the reaped-children CPU of pid 1 (errno 1)");
    });

    it("with python3 absent from PATH, the real spawn fails once per process however many meters ask", async () => {
      const GroupCpuMeter = await freshMeter();
      const bin = mkdtempSync(join(tmpdir(), "harvey-no-python-1870-"));
      vi.stubEnv("PATH", bin);
      try {
        for (let i = 0; i < 3; i++) {
          scripted.ps.push(listing(process.pid));
          const meter = new GroupCpuMeter(process.pid);
          await meter.advance();
          expect(meter.lowerBound).toBe("python3 proc_pid_rusage helper failed: spawn python3 ENOENT");
        }
        expect(scripted.spawned).toEqual({ ps: 3, python3: 1 });
      } finally {
        rmSync(bin, { recursive: true, force: true });
      }
    });
  });
});

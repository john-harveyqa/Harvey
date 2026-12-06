import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { GroupCpuMeter } from "./process-group-cpu.js";
import { signalOwnedGroup } from "./process-group-signal.js";

describe("process-group CPU meter (#1497)", () => {
  it("counts only forward movement per member, so a member leaving the sample never subtracts", async () => {
    const samples = [new Map([[10, 100], [11, 50]]), new Map([[10, 160]]), new Map([[10, 160], [12, 30]]), new Map([[10, 150]])];
    const meter = new GroupCpuMeter(10, async () => samples.shift()!);
    expect(await meter.advance()).toBe(150);
    expect(await meter.advance()).toBe(60);
    expect(await meter.advance()).toBe(30);
    expect(await meter.advance()).toBe(0);
    expect(meter.total).toBe(240);
  });

  // #1537: a child's CPU is counted once however it was sampled. Members are {cpuMs, ppid, reapedMs}.
  describe("reaped-child accounting from /proc-shaped samples (#1537)", () => {
    const member = (cpuMs: number, ppid: number, reapedMs = 0) => ({ cpuMs, ppid, reapedMs });
    const run = async (samples: Array<Map<number, ReturnType<typeof member>>>) => {
      const meter = new GroupCpuMeter(1, async () => samples.shift()!);
      for (let i = samples.length; i > 0; i--) await meter.advance();
      return meter.total;
    };

    it("credits a sampled child's unsampled tail once: 500 sampled, 800 final, leader 10 then 12", async () => {
      expect(await run([new Map([[1, member(10, 0)], [2, member(500, 1)]]), new Map([[1, member(12, 0, 800)]])])).toBe(812);
    });
    it("credits a child that started and exited between samples", async () => {
      expect(await run([new Map([[1, member(10, 0)]]), new Map([[1, member(12, 0, 60)]])])).toBe(72);
    });
    it("does not re-credit a child sampled at its final value", async () => {
      expect(await run([new Map([[1, member(10, 0)], [2, member(800, 1)]]), new Map([[1, member(12, 0, 800)]])])).toBe(812);
    });
    // advance() walks members in Map insertion order, and /proc is read in ascending pid order, so after
    // pid wraparound a grandchild can precede its parent. Swapping pid values alone never changes the
    // insertion order, so the order is stated explicitly: both orders must credit the same total.
    it.each([["child before grandchild", false], ["grandchild before child", true]])("credits child and grandchild once when both are reaped inside one interval: %s", async (_label, grandchildFirst) => {
      // child 100 + grandchild 50 sampled; the child's final 200 includes the grandchild's final 200.
      const childEntry: [number, ReturnType<typeof member>] = [2, member(100, 1)];
      const grandchildEntry: [number, ReturnType<typeof member>] = [3, member(50, 2)];
      const first = new Map<number, ReturnType<typeof member>>([[1, member(10, 0)], ...(grandchildFirst ? [grandchildEntry, childEntry] : [childEntry, grandchildEntry])]);
      expect(await run([first, new Map([[1, member(12, 0, 400)]])])).toBe(412);
    });
    it("rolls a reaped grandchild into its still-live parent, then the parent into the leader", async () => {
      const first = new Map([[1, member(10, 0)], [2, member(100, 1)], [3, member(50, 2)]]);
      // Grandchild ends at 200; the child ends at 120 of its own, so the leader reaps 120 + 200 = 320.
      const second = new Map([[1, member(10, 0)], [2, member(110, 1, 200)]]);
      const third = new Map([[1, member(12, 0, 320)]]);
      expect(await run([first, second, third])).toBe(12 + 320);
    });
  });

  // #1537: Linux-only because /proc stat accounting is a Linux behaviour; macOS reads ps. CI runs Linux.
  // The sampling interval is the one every production caller uses (guard-mutation-process.ts
  // CPU_SAMPLE_MS): at the 15 ms the first version of this test used, the old two-field sum agreed
  // with the truth and hid that a child's CPU after its last sample is lost.
  describe.skipIf(process.platform !== "linux")("agrees with the CPU the group really used at the production sampling interval", () => {
    const SAMPLE_MS = 250;
    const GNU_TIME = "/usr/bin/time";
    const hasGnuTime = existsSync(GNU_TIME);

    // Each child reports its own process.cpuUsage() from its exit handler, so startup is in the figure too.
    async function measure(children: number, spinMs: number): Promise<{ meter: number; reported: number; kernel: number; time?: number }> {
      const child = `const t=process.cpuUsage();while(process.cpuUsage(t).user+process.cpuUsage(t).system<${spinMs * 1000}){}process.on('exit',()=>{const u=process.cpuUsage();require('fs').writeSync(1,String((u.user+u.system)/1000))})`;
      const leader = `const {execFileSync}=require('child_process');let ms=0;for(let i=0;i<${children};i++)ms+=Number(execFileSync(process.execPath,['-e',${JSON.stringify(child)}],{encoding:'utf8'}));const u=process.cpuUsage();const f=require('fs').readFileSync('/proc/self/stat','utf8');const k=f.slice(f.lastIndexOf(')')+2).split(' ');process.stdout.write('done '+(ms+(u.user+u.system)/1000)+' '+(Number(k[11])+Number(k[12])+Number(k[13])+Number(k[14]))*10+'\\n');process.stdin.resume()`;
      const argv = ["-e", leader];
      // GNU time is the group's parent and reports the leader's own plus waited-for children CPU when the leader exits.
      const proc = hasGnuTime
        ? spawn(GNU_TIME, ["-f", "TIME %U %S", process.execPath, ...argv], { detached: true, stdio: ["pipe", "pipe", "pipe"] })
        : spawn(process.execPath, argv, { detached: true, stdio: ["pipe", "pipe", "ignore"] });
      try {
        const meter = new GroupCpuMeter(proc.pid!);
        let output = "";
        let timeOutput = "";
        proc.stdout!.on("data", (chunk: Buffer) => { output += chunk.toString(); });
        proc.stderr?.on("data", (chunk: Buffer) => { timeOutput += chunk.toString(); });
        const closed = once(proc, "close");
        while (!output.includes("\n")) { await meter.advance(); await new Promise((done) => setTimeout(done, SAMPLE_MS)); }
        await meter.advance();
        const metered = meter.total;
        const [, reportedText, kernelText] = output.split(/[ \n]/);
        const reported = Number(reportedText);
        const kernel = Number(kernelText);
        if (!hasGnuTime) return { meter: metered, reported, kernel };
        proc.stdin!.end();
        await closed;
        const [user, system] = /TIME ([\d.]+) ([\d.]+)/.exec(timeOutput)!.slice(1).map(Number);
        return { meter: metered, reported, kernel, time: (user! + system!) * 1000 };
      } finally {
        await signalOwnedGroup(proc.pid!, "SIGKILL").catch(() => undefined);
      }
    }
    const within = (value: number, truth: number) => Math.abs(value - truth) / truth;

    // Each case keeps the spin near 1.5 s so it holds under a loaded host; nothing here is a wall-clock bound.
    it.each([
      ["3 children spinning 500 ms each, sampled several times each", 3, 500, 1400],
      ["20 children spinning 40 ms each, mostly exiting between samples", 20, 40, 700],
    ])("%s", async (_label, children, spinMs, minimumMs) => {
      const result = await measure(children, spinMs);
      console.log(`#1537 meter=${result.meter.toFixed(0)}ms reported=${result.reported.toFixed(0)}ms kernel=${result.kernel.toFixed(0)}ms time=${result.time?.toFixed(0) ?? "n/a"}ms`);
      expect(result.reported).toBeGreaterThan(minimumMs);
      // GitLab #1914: `reported` is each child's cpuUsage() at its exit event, so it leaves out the CPU a child
      // spends tearing down after that event, which the meter correctly counts and which grows when the host is
      // oversubscribed (meter 11% above `reported` at 2.93x cores on the hosted runner, 20 children). It is a
      // floor, never the figure the meter is held to. The bound is held against `kernel`: the leader's own
      // /proc/self/stat total of itself plus every child it reaped, which includes that teardown, taken in the
      // same window. What is left between meter and kernel is the meter's own logic (credit once, keep tails).
      expect(result.meter).toBeGreaterThanOrEqual(result.reported * 0.9);
      expect(within(result.meter, result.kernel)).toBeLessThan(0.1);
      // Only meaningful where GNU time is installed. The CI image node:24.19.0-bookworm has no /usr/bin/time,
      // so on CI this comparison is skipped and only the cpuUsage comparison above runs.
      if (result.time !== undefined) expect(within(result.meter, result.time)).toBeLessThan(0.1);
    });
  });

  // #1734, #1744: the platform control for a member that starts and exits between two reads. Linux credits
  // it through the leader's reaped-children CPU from /proc (#1537); macOS through proc_pid_rusage, read by
  // a python3 helper. `ps` alone has no such figure, so macOS with the helper off (or python3 absent)
  // is a disclosed lower bound: the second and third tests hold that half.
  async function childExitingBetweenReads(meterFor: (pid: number) => GroupCpuMeter): Promise<{ childMs: number; gained: number; meter: GroupCpuMeter }> {
    const child = "const t=process.cpuUsage();while(process.cpuUsage(t).user+process.cpuUsage(t).system<600000){}const u=process.cpuUsage();process.stdout.write(String((u.user+u.system)/1000))";
    const leader = `process.stdout.write('ready\\n');process.stdin.once('data',()=>{const ms=require('child_process').execFileSync(process.execPath,['-e',${JSON.stringify(child)}],{encoding:'utf8'});process.stdout.write('child '+ms+'\\n')})`;
    const proc = spawn(process.execPath, ["-e", leader], { detached: true, stdio: ["pipe", "pipe", "ignore"] });
    try {
      let output = "";
      proc.stdout!.on("data", (chunk: Buffer) => { output += chunk.toString(); });
      while (!output.includes("ready\n")) await new Promise((done) => setTimeout(done, 20));
      const meter = meterFor(proc.pid!);
      await meter.advance();
      proc.stdin!.write("go\n");
      // No read while the child runs: it starts and exits between these two.
      while (!output.includes("child ")) await new Promise((done) => setTimeout(done, 20));
      const gained = await meter.advance();
      return { childMs: Number(/child ([\d.]+)/.exec(output)![1]), gained, meter };
    } finally {
      await signalOwnedGroup(proc.pid!, "SIGKILL").catch(() => undefined);
    }
  }

  it("credits CPU of a child that started and exited between two reads, within 10% (Linux /proc, macOS proc_pid_rusage)", async () => {
    const { childMs, gained, meter } = await childExitingBetweenReads((pid) => new GroupCpuMeter(pid));
    console.log(`#1744 ${process.platform} helper on: child used ${childMs.toFixed(0)}ms, meter credited ${gained}ms, lowerBound=${meter.lowerBound}`);
    expect(childMs).toBeGreaterThanOrEqual(500);
    expect(gained).toBeGreaterThanOrEqual(childMs * 0.9);
    expect(gained).toBeLessThanOrEqual(childMs * 1.1 + 100);
    expect(meter.lowerBound).toBeNull();
  });

  // The failing direction: the same group with the helper switched off is what the `ps` sampler read before #1744.
  it.skipIf(process.platform !== "darwin")("misses that child when the macOS helper is off, and says the figure is a lower bound", async () => {
    const { childMs, gained, meter } = await childExitingBetweenReads((pid) => new GroupCpuMeter(pid, undefined, false));
    console.log(`#1744 darwin helper off: child used ${childMs.toFixed(0)}ms, meter credited ${gained}ms, lowerBound=${meter.lowerBound}`);
    expect(gained).toBeLessThan(childMs * 0.5);
    expect(meter.lowerBound).toContain("switched off");
  });

  it.skipIf(process.platform !== "darwin")("falls back to the disclosed lower bound when python3 is not on PATH", async () => {
    const bin = mkdtempSync(join(tmpdir(), "harvey-no-python-"));
    symlinkSync("/bin/ps", join(bin, "ps"));
    vi.stubEnv("PATH", bin);
    try {
      const { childMs, gained, meter } = await childExitingBetweenReads((pid) => new GroupCpuMeter(pid));
      console.log(`#1744 darwin python3 absent: child used ${childMs.toFixed(0)}ms, meter credited ${gained}ms, lowerBound=${meter.lowerBound}`);
      expect(gained).toBeLessThan(childMs * 0.5);
      expect(meter.lowerBound).toMatch(/python3 proc_pid_rusage helper failed/);
    } finally {
      vi.unstubAllEnvs();
      rmSync(bin, { recursive: true, force: true });
    }
  });

  it("reads real CPU from a busy owned group and none from an idle one", async () => {
    const busy = spawn(process.execPath, ["-e", "process.stdout.write('ready\\n'); for(;;){}"], { detached: true, stdio: ["ignore", "pipe", "ignore"] });
    const idle = spawn(process.execPath, ["-e", "process.stdout.write('ready\\n'); setInterval(()=>{},1000)"], { detached: true, stdio: ["ignore", "pipe", "ignore"] });
    try {
      await Promise.all([once(busy.stdout!, "data"), once(idle.stdout!, "data")]);
      const busyMeter = new GroupCpuMeter(busy.pid!);
      const idleMeter = new GroupCpuMeter(idle.pid!);
      await busyMeter.advance(); await idleMeter.advance();
      const busyBase = busyMeter.total;
      const idleBase = idleMeter.total;
      // Ends on evidence, not on a timer: the busy group must use a real amount of CPU however starved this
      // host is, and the idle one is sampled over the same span. GitLab #1914: stopping at the first clock
      // tick (10 ms) let a loaded runner charge the idle group one tick of its own startup, equal to the
      // busy group's one tick, in three hosted runs. 300 ms is 30 ticks, so one stray tick no longer ties.
      while (busyMeter.total - busyBase < 300) {
        await new Promise((done) => setTimeout(done, 50));
        await busyMeter.advance();
      }
      await idleMeter.advance();
      const busyGain = busyMeter.total - busyBase;
      expect(busyGain).toBeGreaterThanOrEqual(300);
      expect(idleMeter.total - idleBase).toBeLessThan(busyGain / 2);
    } finally {
      for (const child of [busy, idle]) await signalOwnedGroup(child.pid!, "SIGKILL").catch(() => undefined);
    }
  });
});

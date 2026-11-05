import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { describe, expect, it } from "vitest";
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
    async function measure(children: number, spinMs: number): Promise<{ meter: number; reported: number; time?: number }> {
      const child = `const t=process.cpuUsage();while(process.cpuUsage(t).user+process.cpuUsage(t).system<${spinMs * 1000}){}process.on('exit',()=>{const u=process.cpuUsage();require('fs').writeSync(1,String((u.user+u.system)/1000))})`;
      const leader = `const {execFileSync}=require('child_process');let ms=0;for(let i=0;i<${children};i++)ms+=Number(execFileSync(process.execPath,['-e',${JSON.stringify(child)}],{encoding:'utf8'}));const u=process.cpuUsage();process.stdout.write('done '+(ms+(u.user+u.system)/1000)+'\\n');process.stdin.resume()`;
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
        const reported = Number(output.split(" ")[1]);
        if (!hasGnuTime) return { meter: metered, reported };
        proc.stdin!.end();
        await closed;
        const [user, system] = /TIME ([\d.]+) ([\d.]+)/.exec(timeOutput)!.slice(1).map(Number);
        return { meter: metered, reported, time: (user! + system!) * 1000 };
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
      console.log(`#1537 meter=${result.meter.toFixed(0)}ms reported=${result.reported.toFixed(0)}ms time=${result.time?.toFixed(0) ?? "n/a"}ms`);
      expect(result.reported).toBeGreaterThan(minimumMs);
      expect(within(result.meter, result.reported)).toBeLessThan(0.1);
      // Only meaningful where GNU time is installed. The CI image node:24.19.0-bookworm has no /usr/bin/time,
      // so on CI this comparison is skipped and only the cpuUsage comparison above runs.
      if (result.time !== undefined) expect(within(result.meter, result.time)).toBeLessThan(0.1);
    });
  });

  // #1734: the platform control for a member that starts and exits between two reads. Linux credits it
  // through the leader's reaped-children CPU (#1537). macOS `ps` has no such figure, so there the meter
  // reads only the leader's own CPU: the REASON beside MemberCpu in process-group-cpu.ts. When the
  // macOS half fails, that REASON is stale; retire it with GitLab #1744.
  it("credits CPU of a child that started and exited between two reads on Linux, and not on macOS", async () => {
    const child = "const t=process.cpuUsage();while(process.cpuUsage(t).user+process.cpuUsage(t).system<600000){}const u=process.cpuUsage();process.stdout.write(String((u.user+u.system)/1000))";
    const leader = `process.stdout.write('ready\\n');process.stdin.once('data',()=>{const ms=require('child_process').execFileSync(process.execPath,['-e',${JSON.stringify(child)}],{encoding:'utf8'});process.stdout.write('child '+ms+'\\n')})`;
    const proc = spawn(process.execPath, ["-e", leader], { detached: true, stdio: ["pipe", "pipe", "ignore"] });
    try {
      let output = "";
      proc.stdout!.on("data", (chunk: Buffer) => { output += chunk.toString(); });
      while (!output.includes("ready\n")) await new Promise((done) => setTimeout(done, 20));
      const meter = new GroupCpuMeter(proc.pid!);
      await meter.advance();
      proc.stdin!.write("go\n");
      // No read while the child runs: it starts and exits between these two.
      while (!output.includes("child ")) await new Promise((done) => setTimeout(done, 20));
      const gained = await meter.advance();
      const childMs = Number(/child ([\d.]+)/.exec(output)![1]);
      console.log(`#1734 ${process.platform}: child used ${childMs.toFixed(0)}ms, meter credited ${gained}ms between the two reads`);
      expect(childMs).toBeGreaterThanOrEqual(600);
      if (process.platform === "linux") expect(gained).toBeGreaterThanOrEqual(childMs * 0.9);
      else expect(gained).toBeLessThan(childMs * 0.5);
    } finally {
      await signalOwnedGroup(proc.pid!, "SIGKILL").catch(() => undefined);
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
      // Ends on evidence, not on a timer: the busy group must show progress eventually however
      // starved this host is, and the idle one is sampled over the same span.
      while ((await busyMeter.advance()) === 0) await new Promise((done) => setTimeout(done, 50));
      await idleMeter.advance();
      expect(busyMeter.total).toBeGreaterThan(0);
      expect(idleMeter.total).toBeLessThan(busyMeter.total);
    } finally {
      for (const child of [busy, idle]) await signalOwnedGroup(child.pid!, "SIGKILL").catch(() => undefined);
    }
  });
});

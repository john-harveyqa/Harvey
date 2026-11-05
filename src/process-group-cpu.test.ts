import { spawn } from "node:child_process";
import { once } from "node:events";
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

  // #1537: Linux-only because the four-field sum is a /proc behaviour; macOS reads ps. CI runs Linux.
  it.skipIf(process.platform !== "linux")("agrees with the CPU the leader and its reaped, sampled children report", async () => {
    const child = "const t=process.cpuUsage();while(process.cpuUsage(t).user+process.cpuUsage(t).system<800000){}const u=process.cpuUsage();process.stdout.write(String((u.user+u.system)/1000))";
    const leader = `const {execFileSync}=require('child_process');let ms=0;for(let i=0;i<3;i++)ms+=Number(execFileSync(process.execPath,['-e',${JSON.stringify(child)}],{encoding:'utf8'}));const u=process.cpuUsage();process.stdout.write('done '+(ms+(u.user+u.system)/1000)+'\\n');process.stdin.resume()`;
    const proc = spawn(process.execPath, ["-e", leader], { detached: true, stdio: ["pipe", "pipe", "ignore"] });
    try {
      const meter = new GroupCpuMeter(proc.pid!);
      let output = "";
      proc.stdout!.on("data", (chunk: Buffer) => { output += chunk.toString(); });
      while (!output.includes("\n")) { await meter.advance(); await new Promise((done) => setTimeout(done, 15)); }
      await meter.advance();
      const reported = Number(output.split(" ")[1]);
      expect(reported).toBeGreaterThan(2000);
      expect(Math.abs(meter.total - reported) / reported).toBeLessThan(0.1);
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

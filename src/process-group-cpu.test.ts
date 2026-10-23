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

// #1497 — the CPU an owned process group has actually been given, for bounds that must not measure
// host load. A wall-clock deadline on a CPU-bound child times out when the machine is busy, not when
// the child is wrong; the child's own CPU time advances only when it runs.
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { readNamesBounded } from "./fs-walk.js";

// Linux's own ceiling on pid values (PID_MAX_LIMIT), so the /proc listing is bounded by a real limit.
const PID_MAX_LIMIT = 4_194_304;

/** Each live member of process group `pgid` mapped to its cumulative user+system CPU in ms. */
async function processGroupCpuMs(pgid: number): Promise<Map<number, number>> {
  const members = new Map<number, number>();
  if (process.platform === "linux") {
    for (const entry of readNamesBounded("/proc", PID_MAX_LIMIT, () => new Error("/proc lists more entries than Linux allows pids"))) {
      if (!/^\d+$/.test(entry)) continue;
      const stat = await readFile(`/proc/${entry}/stat`, "utf8").catch((error: NodeJS.ErrnoException) => {
        if (error.code === "ENOENT" || error.code === "ESRCH") return null;
        throw error;
      });
      if (stat === null) continue;
      // After the parenthesised command name: state, ppid, pgrp, ... then utime and stime at
      // offsets 11-12, in USER_HZ ticks, which Linux fixes at 100 for userspace. cutime and cstime
      // are deliberately not read: a reaped child that was sampled as its own member already
      // counted, and adding it again through its parent double-counts (#1537). Per-pid monotonicity
      // comes from the Math.max clamp in advance(), not from the field choice. The cost is that a
      // child that lives and dies entirely between two samples goes unmeasured.
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (Number(fields[2]) !== pgid) continue;
      members.set(Number(entry), fields.slice(11, 13).reduce((sum, ticks) => sum + Number(ticks), 0) * 10);
    }
    return members;
  }
  // Wrapped here rather than promisified at module scope: the environment census evaluates this
  // module's top level when it walks registry imports, and admits only demonstrably inert statements.
  const stdout = await new Promise<string>((done, fail) => {
    execFile("ps", ["-Ao", "pid=,pgid=,time="], { encoding: "utf8", timeout: 5_000 }, (error, output) => { if (error) fail(error); else done(output); });
  });
  for (const line of stdout.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+([\d:.]+)\s*$/.exec(line);
    if (match === null || Number(match[2]) !== pgid) continue;
    // [[hh:]mm:]ss.cc
    members.set(Number(match[1]), Math.round(match[3]!.split(":").reduce((total, part) => total * 60 + Number(part), 0) * 1000));
  }
  return members;
}

/**
 * Accumulates a group's CPU across samples. Only forward movement per pid is counted, so a member
 * that exits (and drops out of the sample) never makes the total go backwards.
 */
export class GroupCpuMeter {
  private readonly last = new Map<number, number>();
  total = 0;

  constructor(private readonly pgid: number, private readonly sample: (pgid: number) => Promise<Map<number, number>> = processGroupCpuMs) {}

  /** Returns how much CPU the group used since the previous call. */
  async advance(): Promise<number> {
    let gained = 0;
    for (const [pid, cpuMs] of await this.sample(this.pgid)) {
      gained += Math.max(0, cpuMs - (this.last.get(pid) ?? 0));
      this.last.set(pid, cpuMs);
    }
    this.total += gained;
    return gained;
  }
}

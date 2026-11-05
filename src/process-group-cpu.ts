// #1497 — the CPU an owned process group has actually been given, for bounds that must not measure
// host load. A wall-clock deadline on a CPU-bound child times out when the machine is busy, not when
// the child is wrong; the child's own CPU time advances only when it runs.
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { readNamesBounded } from "./fs-walk.js";

// Linux's own ceiling on pid values (PID_MAX_LIMIT), so the /proc listing is bounded by a real limit.
const PID_MAX_LIMIT = 4_194_304;

/**
 * What one sample reports for a member. macOS `ps` reports only `cpuMs` and has no reaped-children
 * counter, so there a child that starts and exits between two samples goes unmeasured; Linux adds
 * the reaping accounting.
 */
// #1734: on macOS the meter is a lower bound. A member is counted only up to its last sample, so a
// budget under-counts a group whose work runs in short-lived children (the wall ceiling in
// guard-mutation-process.ts still ends it), and a stall is misread only when a whole stall window's
// progress happened in members that started and exited between reads while the leader used no CPU.
// The kernel does keep the figure: proc_pid_rusage(RUSAGE_INFO_V2).ri_child_user_time read 1.03 s for
// the same reaped child through python3 ctypes (MEASURED 2026-11-05); Node has no binding for it, and
// choosing a transport (native addon, helper process) was not attempted this round: GitLab #1744.
// The control in process-group-cpu.test.ts ("credits CPU of a child that started and exited between
// two reads") pins this on macOS and the #1537 accounting on Linux.
//
// REASON: macOS `ps` reports only a live member's own CPU, including under `-S` ("sum exited children"), so a group member's CPU after its last sample is never read
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-05
// FALSIFIER: [ "$(uname)" = Darwin ] || exit 127; node -e 'const c=require("node:child_process"); const leader=`require("node:child_process").spawnSync(process.execPath,["-e","const t=process.cpuUsage();while(process.cpuUsage(t).user<6e5);"]);console.log(1);setInterval(()=>{},1e3)`; const p=c.spawn(process.execPath,["-e",leader],{stdio:["ignore","pipe","ignore"]}); const end=(code)=>{p.kill("SIGKILL");process.exit(code)}; setTimeout(()=>end(127),60e3).unref(); p.stdout.once("data",()=>{try{const t=(a)=>c.execFileSync("ps",[...a,"-o","time=","-p",String(p.pid)],{encoding:"utf8"}).trim().split(":").reduce((s,x)=>s*60+Number(x),0); const reaped=t(["-S"])-t([]); end(Number.isFinite(reaped)?(reaped>=0.4?0:1):127)}catch{end(127)}})'
// TOUCHES: src/process-group-cpu.ts, src/guard-mutation-process.ts
type MemberCpu = number | { cpuMs: number; ppid: number; reapedMs: number };

/** Each live member of process group `pgid` mapped to its cumulative CPU in ms. */
async function processGroupCpuMs(pgid: number): Promise<Map<number, MemberCpu>> {
  const members = new Map<number, MemberCpu>();
  if (process.platform === "linux") {
    for (const entry of readNamesBounded("/proc", PID_MAX_LIMIT, () => new Error("/proc lists more entries than Linux allows pids"))) {
      if (!/^\d+$/.test(entry)) continue;
      const stat = await readFile(`/proc/${entry}/stat`, "utf8").catch((error: NodeJS.ErrnoException) => {
        if (error.code === "ENOENT" || error.code === "ESRCH") return null;
        throw error;
      });
      if (stat === null) continue;
      // After the parenthesised command name: state, ppid, pgrp, ... then utime, stime, cutime and
      // cstime at offsets 11-14, in USER_HZ ticks, which Linux fixes at 100 for userspace. A reaped
      // child's CPU moves into its parent's cutime/cstime and leaves the sample, so the sampler hands
      // up both halves (own CPU, and reaped-children CPU with the ppid) and GroupCpuMeter credits each
      // unit of CPU exactly once: summing all four fields here double-counts a child that was sampled
      // before it was reaped (#1537), summing two loses whatever a child used after its last sample.
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (Number(fields[2]) !== pgid) continue;
      const ms = (first: number) => (Number(fields[first]) + Number(fields[first + 1])) * 10;
      members.set(Number(entry), { cpuMs: ms(11), ppid: Number(fields[1]), reapedMs: ms(13) });
    }
    return members;
  }
  // Wrapped here rather than promisified at module scope: the environment census evaluates this
  // module's top level when it walks registry imports, and admits only demonstrably inert statements.
  const stdout = await new Promise<string>((done, fail) => {
    execFile("ps", ["-Ao", "pid=,pgid=,time="], { encoding: "utf8", timeout: 5_000 }, (error, output) => { if (error) fail(error); else done(output); });
  });
  // #1734: output this parser does not recognise is a failed sample, never an empty group. Read as
  // an empty group it would show no CPU progress, and a stall bound would kill a child it never saw.
  let rows = 0;
  for (const line of stdout.split("\n")) {
    if (line.trim() === "") continue;
    const match = /^\s*(\d+)\s+(\d+)\s+(\d+(?::\d+)*(?:\.\d+)?)\s*$/.exec(line);
    if (match === null) throw new Error(`ps printed a line that is not pid, pgid and time: ${JSON.stringify(line.slice(0, 80))}`);
    rows++;
    if (Number(match[2]) !== pgid) continue;
    // [[hh:]mm:]ss.cc
    members.set(Number(match[1]), Math.round(match[3]!.split(":").reduce((total, part) => total * 60 + Number(part), 0) * 1000));
  }
  if (rows === 0) throw new Error("ps listed no processes");
  return members;
}

/**
 * Accumulates a group's CPU across samples, crediting every unit once. Per pid only forward movement
 * counts, so a member that exits never makes the total go backwards. When a parent's reaped-children
 * CPU rises, only the rise beyond what the reaped children were already credited for (as sampled
 * members, with their own reaped subtrees rolled up) is added, so a child counts once whether it was
 * sampled, partly sampled, or started and exited between two samples. Not read, so never counted: CPU
 * in the final interval before the whole group exits, and CPU of children re-parented outside the group;
 * callers consult the total only while the group is live (guard-mutation-process.ts).
 */
export class GroupCpuMeter {
  private readonly last = new Map<number, number>();
  private readonly reaped = new Map<number, number>();
  private readonly parent = new Map<number, number>();
  // Credit already given to a pid's departed subtree that its own reaped-children CPU has not yet absorbed.
  private readonly unclaimed = new Map<number, number>();
  private readonly gone = new Set<number>();
  total = 0;
  /** How many members the latest successful sample found; 0 means the sample did not see the group. */
  members = 0;

  constructor(private readonly pgid: number, private readonly sample: (pgid: number) => Promise<Map<number, MemberCpu>> = processGroupCpuMs) {}

  /** Returns how much CPU the group used since the previous call. */
  async advance(): Promise<number> {
    const members = await this.sample(this.pgid);
    this.members = members.size;
    let gained = 0;
    for (const pid of this.parent.keys()) {
      if (members.has(pid) || this.gone.has(pid)) continue;
      this.gone.add(pid);
      this.passUp(this.parent.get(pid)!, (this.last.get(pid) ?? 0) + (this.reaped.get(pid) ?? 0) + (this.unclaimed.get(pid) ?? 0));
    }
    for (const [pid, member] of members) {
      const { cpuMs, ppid, reapedMs } = typeof member === "number" ? { cpuMs: member, ppid: 0, reapedMs: 0 } : member;
      gained += Math.max(0, cpuMs - (this.last.get(pid) ?? 0));
      this.last.set(pid, cpuMs);
      const rise = reapedMs - (this.reaped.get(pid) ?? 0);
      if (rise > 0) {
        const credited = this.unclaimed.get(pid) ?? 0;
        gained += Math.max(0, rise - credited);
        this.unclaimed.set(pid, Math.max(0, credited - rise));
        this.reaped.set(pid, reapedMs);
      }
      this.parent.set(pid, ppid);
      this.gone.delete(pid);
    }
    this.total += gained;
    return gained;
  }

  // A departed pid's credit belongs to its parent's reaped total; if the parent has departed too
  // (child and parent both gone inside one interval), it belongs to the grandparent's, and so on.
  private passUp(start: number, credit: number): void {
    const seen = new Set<number>();
    for (let pid: number | undefined = start; pid !== undefined && !seen.has(pid); pid = this.gone.has(pid) ? this.parent.get(pid) : undefined) {
      seen.add(pid);
      this.unclaimed.set(pid, (this.unclaimed.get(pid) ?? 0) + credit);
    }
  }
}

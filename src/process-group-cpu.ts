// #1497 — the CPU an owned process group has actually been given, for bounds that must not measure
// host load. A wall-clock deadline on a CPU-bound child times out when the machine is busy, not when
// the child is wrong; the child's own CPU time advances only when it runs.
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { readNamesVolatile } from "./fs-walk.js";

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
// The kernel does keep the figure: proc_pid_rusage(RUSAGE_INFO_V2).ri_child_user_time read 1.03 s, via
// python3 ctypes, for a parent that had reaped a 1 s CPU child (MEASURED 2026-11-05); Node has no
// binding for it, and choosing a transport (native addon, helper process) was not attempted this
// round: GitLab #1744. The control in process-group-cpu.test.ts ("credits CPU of a child that started
// and exited between two reads") pins this on macOS and the #1537 accounting on Linux. The falsifier
// runs this meter across a leader that reaps a 600 ms child between two reads and exits 0 once the
// meter credits it.
//
// REASON: on macOS the meter credits none of a group member's CPU after its last sample, because `ps` (including under -S, "sum exited children") reports only a live member's own CPU
// KIND: empirical
// PROVENANCE: MEASURED 2026-11-05
// FALSIFIER: test -f src/process-group-cpu.ts && test -d node_modules/tsx || exit 127; [ "$(uname)" = Darwin ] || exit 127; node --import tsx --input-type=module -e 'try { const {GroupCpuMeter}=await import("./src/process-group-cpu.ts"); const {spawn}=await import("node:child_process"); const leader=`console.log("ready");process.stdin.once("data",()=>{require("node:child_process").spawnSync(process.execPath,["-e","const t=process.cpuUsage();while(process.cpuUsage(t).user<6e5);"]);console.log("done")})`; const p=spawn(process.execPath,["-e",leader],{detached:true,stdio:["pipe","pipe","ignore"]}); const end=(code)=>{try{process.kill(-p.pid,"SIGKILL")}catch{} process.exit(code)}; setTimeout(()=>end(127),60e3).unref(); let out=""; p.stdout.on("data",(d)=>{out+=d}); const until=async(s)=>{while(!out.includes(s)) await new Promise((r)=>setTimeout(r,20))}; await until("ready"); const meter=new GroupCpuMeter(p.pid); await meter.advance(); p.stdin.write("go\n"); await until("done"); end((await meter.advance())>=400?0:1) } catch { process.exit(127) }'
// TOUCHES: src/process-group-cpu.ts, src/guard-mutation-process.ts
type MemberCpu = number | { cpuMs: number; ppid: number; reapedMs: number };

/** Each live member of process group `pgid` mapped to its cumulative CPU in ms. */
async function processGroupCpuMs(pgid: number): Promise<Map<number, MemberCpu>> {
  const members = new Map<number, MemberCpu>();
  if (process.platform === "linux") {
    for (const entry of readNamesVolatile("/proc", PID_MAX_LIMIT, () => new Error("/proc lists more entries than Linux allows pids"))) {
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

export type CpuBoundKind = "cpu-budget" | "cpu-stall" | "wall-ceiling";
interface CpuBoundLimits { budgetMs: number; stallMs: number; wallCeilingMs: number }
export type CpuMeterReading = Pick<GroupCpuMeter, "advance" | "total" | "members">;

export interface CpuBoundJudge {
  /** Takes at most one sample at a time, then reports a bound through `onBound` the first time one is reached. Never rejects. */
  tick(): Promise<void>;
  /** A sample that failed, or that listed no member of the group, is `sampler-unavailable`: evidence of nothing, never a stall. */
  readonly samples: { read: number; "sampler-unavailable": number };
  readonly lastSamplerError: string | null;
  /** The meter's total at the latest successful read. */
  readonly usedMs: number;
}

/**
 * The one decision procedure for bounding a process group by its CPU (#1684): a budget of CPU, a stall
 * (no CPU advance across `stallMs`), and a wall ceiling for a group that trickles CPU or whose every
 * sample fails. Used by runGuardCommand and by every test that bounds a child the same way, so the rules
 * live in one place. Meter and clock are injectable; the meter must read the child's PROCESS
 * GROUP (spawn detached), never the leader alone.
 *
 * A stall is called only at a SUCCESSFUL read that finds no CPU advance. The counters are cumulative, so
 * two reads bracket every unit used between them, however many samples failed in between. The window is
 * measured to the moment the read was REQUESTED, not to when its result landed: a slow sampler (`ps` up
 * to its 5 s timeout under load) can only lengthen the unobserved no-progress window, never shorten it
 * below `stallMs` (#1748). Progress is stamped at landing time, the latest moment it could have happened.
 */
export function createCpuBoundJudge(options: {
  limits: CpuBoundLimits;
  meter: CpuMeterReading;
  onBound: (kind: CpuBoundKind, cause: string) => void;
  now?: () => number;
  /** False once the owner has stopped caring (the child is already being ended): the judge then decides nothing. */
  live?: () => boolean;
}): CpuBoundJudge {
  const { limits, meter, onBound } = options;
  const now = options.now ?? (() => performance.now());
  const live = options.live ?? (() => true);
  const startedAt = now();
  let progressAt = startedAt;
  let samplingSince: number | null = null;
  let ended = false;
  let lastSamplerError: string | null = null;
  let usedMs = 0;
  const samples = { read: 0, "sampler-unavailable": 0 };
  const end = (kind: CpuBoundKind, why: string): void => {
    ended = true;
    const unavailable = samples["sampler-unavailable"];
    const inFlight = samplingSince === null ? "" : `; a CPU sample has been in flight for ${Math.round(now() - samplingSince)}ms`;
    onBound(kind, `${why}${unavailable === 0 ? "" : `; ${unavailable} CPU sample(s) sampler-unavailable, last: ${lastSamplerError}`}${inFlight}`);
  };
  const unavailable = (why: string): void => { samples["sampler-unavailable"]++; lastSamplerError = why; };
  return {
    samples,
    get lastSamplerError() { return lastSamplerError; },
    get usedMs() { return usedMs; },
    async tick() {
      if (ended || !live()) return;
      // Judged on every tick, so a sampler that hangs or keeps failing still meets this bound.
      const wallMs = now() - startedAt;
      if (wallMs >= limits.wallCeilingMs) return end("wall-ceiling", `process group ran ${Math.round(wallMs)}ms of wall time, past its ${limits.wallCeilingMs}ms ceiling, having used ${usedMs}ms of its ${limits.budgetMs}ms CPU budget`);
      if (samplingSince !== null) return;
      const requestedAt = samplingSince = now();
      let gained: number;
      try { gained = await meter.advance(); } catch (cause) { samplingSince = null; return unavailable(String(cause)); }
      samplingSince = null;
      const readAt = now();
      if (meter.members === 0) return unavailable("the sample listed no member of the process group");
      samples.read++;
      usedMs = meter.total;
      if (gained > 0) progressAt = readAt;
      if (ended || !live()) return;
      if (meter.total >= limits.budgetMs) end("cpu-budget", `process group used its ${limits.budgetMs}ms CPU budget`);
      else if (requestedAt - progressAt >= limits.stallMs) end("cpu-stall", `process group made no CPU progress for ${Math.round(requestedAt - progressAt)}ms (stall bound ${limits.stallMs}ms)`);
    },
  };
}

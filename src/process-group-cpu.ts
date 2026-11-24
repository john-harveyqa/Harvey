// #1497 — the CPU an owned process group has actually been given, for bounds that must not measure
// host load. A wall-clock deadline on a CPU-bound child times out when the machine is busy, not when
// the child is wrong; the child's own CPU time advances only when it runs.
import { execFile, type ExecFileException } from "node:child_process";
import { readFile } from "node:fs/promises";
import { readNamesVolatile } from "./fs-walk.js";

// Linux's own ceiling on pid values (PID_MAX_LIMIT), so the /proc listing is bounded by a real limit.
const PID_MAX_LIMIT = 4_194_304;

/**
 * What one sample reports for a member: its own CPU, its parent, and the CPU of the children it has
 * reaped. Linux reads all three from /proc (cutime/cstime). macOS `ps` reports only the own CPU, so the
 * reaped half comes from proc_pid_rusage through a python3 helper (#1744); without python3 a child that
 * starts and exits between two samples goes unmeasured and the meter is a lower bound, disclosed
 * through `lowerBound` on the sample and `GroupCpuMeter.lowerBound`.
 */
type MemberCpu = number | { cpuMs: number; ppid: number; reapedMs: number };
type GroupSample = Map<number, MemberCpu> & { lowerBound?: string };

// RUSAGE_INFO_V2 fills 16 bytes of uuid, then u64 slots: ri_child_user_time and ri_child_system_time
// are slots 12 and 13, in mach absolute-time ticks that mach_timebase_info converts (125/3 on Apple
// silicon). MEASURED 2026-11-10, macOS 27.0.1: 1023 ms read for a parent that had reaped a 1 s CPU
// child. Pids arrive as argv and the answer leaves on stdout; nothing else crosses. A pid that has
// exited (ESRCH) prints nothing; one that fails otherwise (EPERM for a process it may not read: pid 1
// MEASURED 2026-11-23) prints `<pid> errno <n>`. Exit 3 means every pid had exited, which happens
// routinely when the whole sampled set ends between `ps` and this call (GitLab #1870). TRIED 2026-11-09:
// perl syscall(336, ...) answers EINVAL or ESRCH on this OS build, so it is not a transport. The
// fallback (python3 absent or failing) is the old lower bound, never worse than before #1744. Linux is
// unchanged: /proc already carries reaped children (#1537).
const RUSAGE_HELPER = [
  "import ctypes,errno,sys",
  "l=ctypes.CDLL('/usr/lib/libSystem.B.dylib',use_errno=True)",
  "class T(ctypes.Structure):_fields_=[('n',ctypes.c_uint32),('d',ctypes.c_uint32)]",
  "t=T();l.mach_timebase_info(ctypes.byref(t))",
  "b=(ctypes.c_uint64*32)();n=0",
  "for a in sys.argv[1:]:",
  " p=int(a)",
  " if l.proc_pid_rusage(p,2,b)==0:n+=1;print(p,(b[12]+b[13])*t.n//t.d//1000000)",
  " elif ctypes.get_errno()!=errno.ESRCH:n+=1;print(p,'errno',ctypes.get_errno())",
  "sys.exit(0 if n or len(sys.argv)<2 else 3)",
].join("\n");

// GitLab #1870: python3 missing (ENOENT, EACCES), or a python3 that exits with any other status than the
// helper's own (the clean-macOS /usr/bin/python3 shim exits 1: MEASURED 2026-11-23 with DEVELOPER_DIR
// pointing nowhere, `xcrun: error: missing DEVELOPER_DIR path`), or a helper whose output this parser
// does not recognise, will answer the same way next time. Each is latched once per process, keyed by the
// PATH python3 was resolved through, so the shim is asked once and not once per meter. A timeout, a
// signal or a transient spawn failure (EAGAIN, ENOMEM) fails that one sample and is retried. The map is
// made on first use: the environment census admits no top-level `new Map()` (see reapedChildrenMs).
const unusableHelper: { byPath?: Map<string, string> } = {};

class UnusableHelper extends Error {}

/** Reaped-children CPU in ms per pid, with why this sample is only a lower bound if it is; or the reason none could be read. */
async function reapedChildrenMs(pids: number[]): Promise<{ reaped: Map<number, number>; lowerBound?: string } | string> {
  const searchPath = process.env.PATH ?? "";
  unusableHelper.byPath ??= new Map();
  const latched = unusableHelper.byPath.get(searchPath);
  if (latched !== undefined) return latched;
  try {
    const reaped = new Map<number, number>();
    const unreadable: string[] = [];
    // Wrapped here rather than promisified at module scope: the environment census evaluates this
    // module's top level when it walks registry imports, and admits only demonstrably inert statements.
    const stdout = await new Promise<string>((done, fail) => {
      execFile("python3", ["-I", "-c", RUSAGE_HELPER, ...pids.map(String)], { encoding: "utf8", timeout: 5_000 }, (error, output) => { if (error) fail(error); else done(output); });
    }).catch((error: ExecFileException) => {
      // Every pid had exited: one sample with no reaped CPU to read, and nothing lost, because a parent
      // still in the group reads the departed members' CPU as its own reaped total at the next sample.
      if (error.code === 3) return "";
      // A numeric code is an exit status; a timeout or a signal leaves it null.
      if (error.code === "ENOENT" || error.code === "EACCES" || typeof error.code === "number") throw new UnusableHelper(error.message);
      throw error;
    });
    for (const line of stdout.split("\n")) {
      if (line.trim() === "") continue;
      const match = /^(\d+) (?:(\d+)|errno (\d+))$/.exec(line);
      if (match === null) throw new UnusableHelper(`the helper printed ${JSON.stringify(line.slice(0, 80))}`);
      if (match[2] !== undefined) reaped.set(Number(match[1]), Number(match[2]));
      else unreadable.push(`pid ${match[1]} (errno ${match[3]})`);
    }
    return unreadable.length === 0 ? { reaped } : { reaped, lowerBound: `proc_pid_rusage could not read the reaped-children CPU of ${unreadable.join(", ")}` };
  } catch (cause) {
    const reason = `python3 proc_pid_rusage helper failed: ${(cause as Error).message.split("\n")[0]}`;
    if (cause instanceof UnusableHelper) unusableHelper.byPath.set(searchPath, reason);
    return reason;
  }
}

/** Each live member of process group `pgid` mapped to its cumulative CPU in ms. */
async function processGroupCpuMs(pgid: number, rusageHelper: boolean): Promise<GroupSample> {
  const members: GroupSample = new Map();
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
  const stdout = await new Promise<string>((done, fail) => {
    execFile("ps", ["-Ao", "pid=,ppid=,pgid=,time="], { encoding: "utf8", timeout: 5_000 }, (error, output) => { if (error) fail(error); else done(output); });
  });
  // #1734: output this parser does not recognise is a failed sample, never an empty group. Read as
  // an empty group it would show no CPU progress, and a stall bound would kill a child it never saw.
  let rows = 0;
  const parents = new Map<number, number>();
  for (const line of stdout.split("\n")) {
    if (line.trim() === "") continue;
    const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+(?::\d+)*(?:\.\d+)?)\s*$/.exec(line);
    if (match === null) throw new Error(`ps printed a line that is not pid, ppid, pgid and time: ${JSON.stringify(line.slice(0, 80))}`);
    rows++;
    if (Number(match[3]) !== pgid) continue;
    parents.set(Number(match[1]), Number(match[2]));
    // [[hh:]mm:]ss.cc
    members.set(Number(match[1]), Math.round(match[4]!.split(":").reduce((total, part) => total * 60 + Number(part), 0) * 1000));
  }
  if (rows === 0) throw new Error("ps listed no processes");
  if (members.size === 0) return members;
  const read = rusageHelper ? await reapedChildrenMs([...members.keys()]) : "the proc_pid_rusage helper is switched off";
  const reaped = typeof read === "string" ? new Map<number, number>() : read.reaped;
  const lowerBound = typeof read === "string" ? read : read.lowerBound;
  if (lowerBound !== undefined) members.lowerBound = lowerBound;
  for (const [pid, cpuMs] of members) members.set(pid, { cpuMs: cpuMs as number, ppid: parents.get(pid)!, reapedMs: reaped.get(pid) ?? 0 });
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
  /**
   * Why `total` is only a lower bound, as the latest sample that saw the group reports it (reaped-children
   * CPU it could not read, #1744), or null. A bound that fires on this meter says so in its message.
   * Re-derived at each such sample (GitLab #1870): a read that recovers after a failed one credits the
   * whole rise of every live parent's reaped total, so the failed sample loses nothing beyond what the
   * class doc above names as never read.
   */
  lowerBound: string | null = null;
  private readonly sample: (pgid: number) => Promise<GroupSample>;

  /** `rusageHelper: false` reads macOS the way it was read before #1744; the tests use it to measure what the helper adds. */
  constructor(private readonly pgid: number, sample?: (pgid: number) => Promise<GroupSample>, rusageHelper = true) {
    this.sample = sample ?? ((group) => processGroupCpuMs(group, rusageHelper));
  }

  /** Returns how much CPU the group used since the previous call. */
  async advance(): Promise<number> {
    const members = await this.sample(this.pgid);
    this.members = members.size;
    if (members.size > 0) this.lowerBound = members.lowerBound ?? null;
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
export type CpuMeterReading = Pick<GroupCpuMeter, "advance" | "total" | "members"> & Partial<Pick<GroupCpuMeter, "lowerBound">>;

export interface CpuBoundJudge {
  /** Takes at most one sample at a time, then reports a bound through `onBound` the first time one is reached. Never rejects. */
  tick(): Promise<void>;
  /** A sample that failed, or that listed no member of the group, is `sampler-unavailable`: evidence of nothing, never a stall. */
  readonly samples: { read: number; "sampler-unavailable": number };
  readonly lastSamplerError: string | null;
  /** Why the CPU figure is only a lower bound (#1744), or null. */
  readonly lowerBound: string | null;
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
    onBound(kind, `${why}${unavailable === 0 ? "" : `; ${unavailable} CPU sample(s) sampler-unavailable, last: ${lastSamplerError}`}${inFlight}${meter.lowerBound ? `; the CPU figure is a lower bound, so the group may have used more: ${meter.lowerBound}` : ""}`);
  };
  const unavailable = (why: string): void => { samples["sampler-unavailable"]++; lastSamplerError = why; };
  return {
    samples,
    get lastSamplerError() { return lastSamplerError; },
    get lowerBound() { return meter.lowerBound ?? null; },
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

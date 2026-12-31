// GitLab #2510 — the only code that signals the process group of a run src/client-run-group.ts owns. What may be
// signalled is decided by two functions that read a process table and send nothing: runGroupOf, when the
// run starts, and runGroupMembers, again immediately before every signal. Only a group whose leader this process itself
// just started is recorded. A group is refused when its id is not a whole number above 1, when Harvey or a process above it
// is a member, when the id now names another process, and when the table was not read. A refusal signals nothing and is
// reported. (On 2026-12-21 a mutated process-killing test signalled every process of the account.)
import { waitForGroupGone } from "./process-group-signal.js";
import { type ProcessTableRow, readProcessTable } from "./process-tree.js";

export interface RunGroup {
  /** The group's id: the pid of the leader Harvey started. */
  readonly pgid: number;
  /** The leader's start time, as src/process-tree.ts reads it. */
  readonly started: string;
}

/** `none`: nothing was left. `ended`: this many processes were left and none is now. `not-stopped`: some may still run. */
export type RunGroupEnd = { readonly state: "none" } | { readonly state: "ended"; readonly processes: number } | { readonly state: "not-stopped"; readonly reason: string };

const END_BOUND_MS = 10_000;

/** Why `pgid` may not be signalled by the process `self` whatever it names, or undefined. */
function unsafeGroup(pgid: number, rows: readonly ProcessTableRow[], self: number): string | undefined {
  if (!Number.isSafeInteger(pgid) || pgid <= 1) return "its id is not a whole number above 1";
  const byPid = new Map(rows.map((row) => [row.pid, row]));
  if (!byPid.has(self)) return "the process table did not list Harvey";
  const seen = new Set<number>();
  for (let at = byPid.get(self); at !== undefined && !seen.has(at.pid); at = byPid.get(at.ppid)) {
    seen.add(at.pid);
    if (at.pid === pgid || at.pgid === pgid) return "Harvey or a process that started it is a member of it";
  }
  return undefined;
}

/** The group the child `pid`, just started by `self` and not reaped, leads; or why it is not one Harvey may end. */
export function runGroupOf(pid: number, rows: readonly ProcessTableRow[], self: number = process.pid): RunGroup | { refused: string } {
  const unsafe = unsafeGroup(pid, rows, self);
  if (unsafe !== undefined) return { refused: unsafe };
  const leader = rows.find((row) => row.pid === pid);
  if (leader === undefined) return { refused: "the process table did not list the run" };
  if (leader.ppid !== self) return { refused: "the process is not one Harvey started" };
  if (leader.pgid !== pid) return { refused: "the run does not lead a process group of its own" };
  return { pgid: pid, started: leader.started };
}

/** The processes left in `group`, or why it may not be signalled now. */
export function runGroupMembers(group: RunGroup, rows: readonly ProcessTableRow[], self: number = process.pid): readonly ProcessTableRow[] | { refused: string } {
  const unsafe = unsafeGroup(group.pgid, rows, self);
  if (unsafe !== undefined) return { refused: unsafe };
  const leader = rows.find((row) => row.pid === group.pgid);
  if (leader !== undefined && leader.started !== group.started) return { refused: "its id now belongs to another process" };
  return rows.filter((row) => row.pgid === group.pgid && !row.zombie);
}

interface GroupSignals {
  read: () => readonly ProcessTableRow[];
  kill: (target: number, signal: NodeJS.Signals | 0) => void;
}

const REAL: GroupSignals = {
  read: () => { try { return readProcessTable(); } catch { throw new Error("the process table was not read"); } },
  kill: (target, signal) => { process.kill(target, signal); },
};

/** Kills what is left of `group`, and kills again until no member is left, for at most END_BOUND_MS. Never throws. */
export async function endRunGroup(group: RunGroup, { read, kill }: GroupSignals = REAL): Promise<RunGroupEnd> {
  let left = 0;
  try {
    const outcome = await waitForGroupGone(group.pgid, END_BOUND_MS, "SIGKILL", (target, signal) => {
      const members = runGroupMembers(group, read());
      if ("refused" in members) throw new Error(members.refused);
      if (members.length === 0) throw Object.assign(new Error("no member is left"), { code: "ESRCH" });
      left = Math.max(left, members.length);
      kill(target, signal);
    });
    if (outcome === "timeout") return { state: "not-stopped", reason: `a process was still running ${END_BOUND_MS / 1000} seconds after Harvey first killed the run's process group` };
    return left === 0 ? { state: "none" } : { state: "ended", processes: left };
  } catch (error) {
    return { state: "not-stopped", reason: `Harvey refused to signal the run's process group: ${(error as Error).message}` };
  }
}

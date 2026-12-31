// End a child's descendants by ancestry (GitLab#2604).
//
// probeExec's deadline signals the direct child (`pnpm`), and a wrapper's alarm left the node child it started
// running (MEASURED by the GitLab#426 acceptance check). The child stays in its caller's process group, so a
// terminal interrupt, a hang-up or a kill of the whole group still reaches it without code of ours; what this
// module adds is the end of the child's own descendants when a deadline or an output cap stops it.
//
// How: a snapshot of the process table (pid, parent pid and start time of every process) is taken BEFORE
// anything is signalled, every descendant of the child in it is the set to end, and each is signalled by pid. A
// grandchild whose parent dies and is re-parented is still in the set, because the snapshot came first. After the
// grace a fresh snapshot is read and every member of the set that is still alive, with the start time it had when
// it was recorded, plus whatever it has started since, is killed; that repeats until none is left.
//
// Only a pid that was a descendant of the child in a snapshot is ever signalled. Never pid 0 or 1, this process,
// or an ancestor of this process. A pid is trusted only while its start time is the one recorded, so a pid the
// system reused for something else is skipped.
//
// A second check follows the building of the set: a pid is signalled only if, in the snapshot it was found in, its
// chain of parents reaches the child or a descendant recorded earlier with the same start time. Any other pid is
// refused and counted, and once one has been refused nothing more is signalled by that tree. It checks against the
// same roots the set was walked from, so it catches a fault in how candidates are collected and not a fault in the
// roots. The child itself must also be this process's own child in the first snapshot, or the tree signals nothing:
// that catches a wrong pid handed in. Neither covers every fault in this file, so the tests that run the real tree
// wrap process.kill in a guard of their own (src/cli/signal-guard-test-support.ts).
//
// The child's pid is a root only while the child is unreaped, which the caller states (`rootAlive`, no default). A
// reaped child's pid may belong to any process by now, and trusting it would make that process's descendants the set
// to end, which the ancestry check could not refuse because it is made against the same root.
//
// Residual limits: a descendant that double-forks and is re-parented to init BEFORE the first snapshot is not
// found, as a child that calls setsid escaped the group kill this replaces. A descendant that starts a new child
// between two snapshots and exits before the next is missed unless that child is still alive at the next one. If
// the process table is not readable, only the child itself is stopped and the result says so.

import { execFileSync } from "node:child_process";

export interface ProcessRow {
  readonly pid: number;
  readonly ppid: number;
  /** The start time as `ps` prints it; compared for equality only. */
  readonly started: string;
}

/** A row as `ps` gives it: also the process group, and whether the process has ended and waits to be reaped. */
export interface ProcessTableRow extends ProcessRow {
  readonly pgid: number;
  readonly zombie: boolean;
}

type ProcessTableReader = () => ProcessRow[];

const PS = "/bin/ps";
const PS_TIMEOUT_MS = 2_000;
const PS_MAX_BUFFER = 16 * 1024 * 1024;

/**
 * Every process, from `ps`. Fixed arguments, no shell, a constructed environment, output read as three integers, a state
 * and the rest of the line as an opaque start time that is compared for equality only, so macOS and procps (the Linux
 * hosted image) need not print it alike. This blocks the event loop for as long as `ps` runs (typically tens of
 * milliseconds, at most PS_TIMEOUT_MS). It runs when a deadline or the output cap has stopped a child, and when a
 * client-code run that leads its own process group starts and ends (src/client-run-group.ts).
 */
export function readProcessTable(): ProcessTableRow[] {
  const env: Record<string, string> = { PATH: "/usr/bin:/bin", LC_ALL: "C" };
  if (process.env.TZ !== undefined) env.TZ = process.env.TZ;
  const text = execFileSync(PS, ["-axo", "pid=,ppid=,pgid=,stat=,lstart="], {
    encoding: "utf8", timeout: PS_TIMEOUT_MS, maxBuffer: PS_MAX_BUFFER, stdio: ["ignore", "pipe", "ignore"], env,
  });
  const rows: ProcessTableRow[] = [];
  for (const line of text.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S.*?)\s*$/.exec(line);
    if (match) rows.push({ pid: Number(match[1]), ppid: Number(match[2]), pgid: Number(match[3]), zombie: match[4]!.startsWith("Z"), started: match[5]! });
  }
  // A table that does not list this process was not read correctly: treat it as unreadable, not as empty.
  if (!rows.some((row) => row.pid === process.pid)) throw new Error("the process table did not list this process");
  return rows;
}

function descendantsIn(rows: readonly ProcessRow[], roots: ReadonlySet<number>): ProcessRow[] {
  const children = new Map<number, ProcessRow[]>();
  for (const row of rows) children.set(row.ppid, [...(children.get(row.ppid) ?? []), row]);
  const found: ProcessRow[] = [];
  const seen = new Set<number>(roots);
  const queue = [...roots];
  while (queue.length) {
    for (const child of children.get(queue.shift()!) ?? []) {
      if (seen.has(child.pid)) continue;
      seen.add(child.pid);
      found.push(child);
      queue.push(child.pid);
    }
  }
  return found;
}

/** This process and its ancestors: never signalled. */
function protectedPids(rows: readonly ProcessRow[]): Set<number> {
  const parent = new Map(rows.map((row) => [row.pid, row.ppid]));
  const protectedSet = new Set<number>([process.pid]);
  for (let pid = parent.get(process.pid); pid !== undefined && pid > 1 && !protectedSet.has(pid); pid = parent.get(pid)) protectedSet.add(pid);
  return protectedSet;
}

const send = (pid: number, signal: NodeJS.Signals): void => {
  if (!Number.isSafeInteger(pid) || pid <= 1 || pid === process.pid) return;
  try { process.kill(pid, signal); } catch { /* already gone */ }
};

/** True when the chain of parents from `pid` in this snapshot reaches a trusted pid (or `pid` is one). */
function reachesTrusted(pid: number, byPid: ReadonlyMap<number, ProcessRow>, trusted: ReadonlySet<number>): boolean {
  let current = pid;
  for (let steps = 0; steps <= byPid.size; steps++) {
    if (trusted.has(current)) return true;
    const row = byPid.get(current);
    if (!row) return false;
    current = row.ppid;
  }
  return false;
}

export class DescendantTree {
  /** False when the process table could not be read: only the child itself is stopped then. */
  readonly enumerated: boolean;
  private readonly ours = new Map<number, string>();
  private refusedPids = 0;
  private rootListed = false;
  private finalClear = false;

  /**
   * `rootAlive` has no default: the caller says whether the child is still unreaped. A child that has been reaped
   * leaves its pid free for any process, so then nothing is trusted from the root and nothing is signalled.
   */
  constructor(private readonly root: number, rootAlive: boolean, private readonly read: ProcessTableReader = readProcessTable) {
    let rows: ProcessRow[] | undefined;
    try { rows = this.read(); } catch { rows = undefined; }
    this.enumerated = rows !== undefined;
    if (rows) {
      const listed = rootAlive ? rows.find((row) => row.pid === root) : undefined;
      this.rootListed = listed !== undefined;
      // The child probeExec hands in was spawned by this process. A root with another parent is the wrong pid.
      if (listed && listed.ppid !== process.pid) this.refusedPids++;
      else this.absorb(rows, true, rootAlive);
    }
  }

  /**
   * What the stop measured, for the report: "complete" only when the child was alive and listed at the first snapshot,
   * nothing was refused, and the last snapshot listed no descendant; "not-enumerated" when the table could not be read;
   * otherwise "partial" (the processes that could be found were ended and others may still run).
   */
  get end(): "complete" | "partial" | "not-enumerated" {
    if (!this.enumerated) return "not-enumerated";
    return this.rootListed && this.refusedPids === 0 && this.finalClear ? "complete" : "partial";
  }

  private absorb(rows: readonly ProcessRow[], first: boolean, rootAlive: boolean): ProcessRow[] {
    const protectedSet = protectedPids(rows);
    const byPid = new Map(rows.map((row) => [row.pid, row]));
    // Roots of this reading: the child if it is listed, and every recorded pid still alive with its recorded start time.
    const roots = new Set<number>();
    // Once the child has been reaped its pid may belong to anything, so it is a root only while the child is alive.
    if (rootAlive && byPid.has(this.root)) roots.add(this.root);
    for (const [pid, started] of this.ours) if (byPid.get(pid)?.started === started) roots.add(pid);
    const live = [...roots].filter((pid) => pid !== this.root).map((pid) => byPid.get(pid)!);
    const candidates = new Map<number, ProcessRow>();
    for (const row of [...live, ...descendantsIn(rows, roots)]) candidates.set(row.pid, row);
    const found = [...candidates.values()].filter((row) => row.pid > 1 && row.pid !== this.root && !protectedSet.has(row.pid));
    // The invariant, independent of how `candidates` was built: only a pid whose ancestry reaches the root is kept.
    const safe = found.filter((row) => reachesTrusted(row.pid, byPid, roots));
    this.refusedPids += found.length - safe.length;
    if (safe.length !== found.length) return [];
    for (const row of safe) if (first || !this.ours.has(row.pid)) this.ours.set(row.pid, row.started);
    return safe;
  }

  /** How many pids were refused (a wrong root, or ancestry that did not reach it); nothing is signalled once above 0. */
  get refused(): number { return this.refusedPids; }

  private ends(pid: number, signal: NodeJS.Signals): void {
    if (this.refusedPids > 0) return;
    if (!this.ours.has(pid)) { this.refusedPids++; return; }
    send(pid, signal);
  }

  /** SIGTERM (or any signal) to every descendant recorded by the first snapshot. */
  signalRecorded(signal: NodeJS.Signals): void {
    for (const pid of this.ours.keys()) this.ends(pid, signal);
  }

  /** Kill every recorded descendant still alive, and whatever it has started; returns how many were found. */
  killRemaining(rootAlive: boolean): number {
    this.finalClear = false;
    if (!this.enumerated || this.refusedPids > 0) return 0;
    let rows: ProcessRow[];
    try { rows = this.read(); } catch { return 0; }
    const found = this.absorb(rows, false, rootAlive);
    for (const row of found) this.ends(row.pid, "SIGKILL");
    this.finalClear = found.length === 0 && this.refusedPids === 0;
    return found.length;
  }
}

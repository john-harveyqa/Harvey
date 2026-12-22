// A test file that runs the real DescendantTree wraps process.kill in this guard, so a wrong line in the code under
// test reaches no process outside the test's own (GitLab#2604: a mutated build once signalled every process of the
// account). It shares no code with src/process-tree.ts: its own `ps` read, its own walk, its own refusal.
//
// A signal is forwarded only to a pid whose chain of parents, in a table this guard reads at that moment, reaches the
// test process, or to a pid the test registered (held to the start time it had then), for a process the test knows is
// re-parented. Everything else throws and is recorded: pid 1 and below (so group signals too), this process and its
// ancestors, a table that fails to read. Signal 0 sends nothing and only asks whether a pid exists, so it passes for
// any pid above 1.
//
// What it covers: calls to `process.kill` in the process that installed it. It does not cover another Node process
// (which installs its own) or ChildProcess.kill, which signals only the direct child that handle spawned.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

export interface GuardRow {
  readonly pid: number;
  readonly ppid: number;
  readonly pgid: number;
  readonly started: string;
}

export interface Refusal {
  readonly pid: number;
  readonly signal: string | number | undefined;
  readonly why: string;
}

function readOwnTable(): GuardRow[] {
  const env: Record<string, string> = { PATH: "/usr/bin:/bin", LC_ALL: "C" };
  const text = execFileSync("/bin/ps", ["-axo", "pid=,ppid=,pgid=,lstart="], { encoding: "utf8", timeout: 5_000, maxBuffer: 16 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"], env });
  const rows: GuardRow[] = [];
  for (const line of text.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S.*?)\s*$/.exec(line);
    if (match) rows.push({ pid: Number(match[1]), ppid: Number(match[2]), pgid: Number(match[3]), started: match[4]! });
  }
  return rows;
}

/** The pid and every pid above it, in this table. */
function chainOf(pid: number, byPid: ReadonlyMap<number, GuardRow>): number[] {
  const chain: number[] = [];
  for (let current: number | undefined = pid; current !== undefined && !chain.includes(current); current = byPid.get(current)?.ppid) chain.push(current);
  return chain;
}

export interface SignalGuard {
  /** True while process.kill is this guard's wrapper. */
  installed(): boolean;
  /** Admit a process the test knows about, at the start time it has now; false when the table does not list it. */
  register(pid: number): boolean;
  /** Signal the group led by a direct child of this process (a `detached` spawn); refused for anything else. */
  signalGroup(leaderPid: number | undefined, signal: NodeJS.Signals): void;
  /** The refusals since the last call. Production code swallows what `process.kill` throws, so a test reads these. */
  takeRefused(): Refusal[];
  restore(): void;
}

export function installSignalGuard(read: () => GuardRow[] = readOwnTable): SignalGuard {
  // Called unbound: Node's process.kill reads nothing from `this`.
  const underneath = process.kill;
  const registered = new Map<number, string>();
  let refused: Refusal[] = [];

  const refuse = (pid: number, signal: string | number | undefined, why: string): never => {
    refused.push({ pid, signal, why });
    throw new Error(`signal guard refused ${String(signal ?? "SIGTERM")} to ${pid}: ${why}`);
  };
  /** The table, only when it was read and lists this process. */
  const table = (): Map<number, GuardRow> | undefined => {
    try {
      const byPid = new Map(read().map((row) => [row.pid, row]));
      return byPid.has(process.pid) ? byPid : undefined;
    } catch {
      return undefined;
    }
  };
  const above1 = (pid: number): boolean => Number.isSafeInteger(pid) && pid > 1;
  /** The row of a pid that may be considered at all: above 1, not this process or above it, listed. */
  const rowOf = (pid: number, signal: string | number | undefined): { row: GuardRow; byPid: Map<number, GuardRow> } => {
    if (!above1(pid)) return refuse(pid, signal, "the pid is not above 1 (pid 0 and negative pids signal whole groups)");
    const byPid = table();
    if (!byPid) return refuse(pid, signal, "the guard could not read the process table");
    if (chainOf(process.pid, byPid).includes(pid)) return refuse(pid, signal, "it is this process or one of its ancestors");
    const row = byPid.get(pid);
    // Gone already: nothing is sent, and the caller sees what a signal to a gone process gives.
    if (!row) throw Object.assign(new Error(`signal guard: no process ${pid}`), { code: "ESRCH" });
    return { row, byPid };
  };

  const guarded = (pid: number, signal?: string | number): true => {
    if (signal === 0 && above1(pid)) return underneath(pid, 0);
    const { row, byPid } = rowOf(pid, signal);
    if (registered.get(pid) !== row.started && !chainOf(row.ppid, byPid).includes(process.pid)) return refuse(pid, signal, "it does not descend from this process and was not registered");
    return underneath(pid, signal);
  };
  process.kill = guarded as typeof process.kill;

  return {
    installed: () => process.kill === (guarded as typeof process.kill),
    register(pid) {
      const byPid = table();
      const row = byPid?.get(pid);
      if (!byPid || !row || !above1(pid) || chainOf(process.pid, byPid).includes(pid)) return false;
      registered.set(pid, row.started);
      return true;
    },
    signalGroup(leaderPid, signal) {
      if (leaderPid === undefined || !above1(leaderPid)) return refuse(leaderPid ?? Number.NaN, signal, "the group leader has no pid above 1");
      const { row } = rowOf(leaderPid, signal);
      if (row.ppid !== process.pid || row.pgid !== leaderPid) return refuse(-leaderPid, signal, "only a group led by a direct child of this process is signalled");
      underneath(-leaderPid, signal);
    },
    takeRefused() {
      const out = refused;
      refused = [];
      return out;
    },
    restore() { process.kill = underneath; },
  };
}

/**
 * Register the pids a stand-in publishes (a JSON object of pids) as soon as the file is readable, so a grandchild is
 * admitted while it is still listed under its parent and before the deadline under test signals it. Returns the stop.
 */
export function registerWhenPublished(guard: SignalGuard, pidFile: string): () => void {
  const poll = setInterval(() => {
    let pids: unknown[];
    try { pids = Object.values(JSON.parse(readFileSync(pidFile, "utf8")) as Record<string, unknown>); } catch { return; }
    clearInterval(poll);
    for (const pid of pids) if (typeof pid === "number") guard.register(pid);
  }, 20);
  return () => clearInterval(poll);
}

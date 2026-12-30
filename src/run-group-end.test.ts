// GitLab #2510: what may be signalled when a client-code run ends, shown over recorded process tables. No process is
// started and no signal is sent in the first two groups: the kill is a recorder. The last group starts one process group of
// its own and its kill checks the target itself, sharing no code with src/run-group-end.ts, before it sends anything.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { killIfStillOwned, type OwnedPid, ownedNow } from "./cli/process-start-test-support.js";
import { leftoverNote } from "./client-run-group.js";
import { type ProcessTableRow, readProcessTable } from "./process-tree.js";
import { endRunGroup, runGroupMembers, runGroupOf } from "./run-group-end.js";

const SELF = 500;
const row = (pid: number, ppid: number, pgid: number, more: Partial<ProcessTableRow> = {}): ProcessTableRow => ({ pid, ppid, pgid, started: `start-${pid}`, zombie: false, ...more });
// init, a shell that leads a group, Harvey in a group its launcher leads, and an unrelated session.
const HOST = [row(1, 0, 1), row(400, 1, 400), row(450, 400, 450), row(SELF, 450, 450), row(900, 1, 900), row(901, 900, 900)];
const GROUP = { pgid: 700, started: "start-700" };

describe("which run may be recorded as Harvey's own group", () => {
  it("records the group a child Harvey just started leads", () => {
    expect(runGroupOf(700, [...HOST, row(700, SELF, 700)], SELF)).toEqual(GROUP);
    expect(runGroupOf(700, [...HOST, row(700, SELF, 700, { zombie: true })], SELF), "a run that has already ended is not reaped yet").toEqual(GROUP);
  });

  it.each<[string, number, ProcessTableRow[]]>([
    ["0 (Harvey's own group)", 0, [row(0, 0, 0)]],
    ["1", 1, []],
    ["-1 (every process)", -1, [row(-1, SELF, -1)]],
    ["a negative group", -700, [row(700, SELF, 700)]],
    ["not a number", Number.NaN, []],
    ["not whole", 700.5, [row(700.5, SELF, 700.5)]],
    ["Harvey itself", SELF, []],
    ["the group Harvey is in", 450, []],
    ["a process above Harvey", 400, []],
    ["a process the table does not list", 700, []],
    ["another process's child", 700, [row(700, 900, 700)]],
    ["a child in Harvey's own group", 700, [row(700, SELF, 450)]],
  ])("refuses %s", (_what, pid, extra) => {
    expect(runGroupOf(pid, [...HOST, ...extra], SELF)).toEqual({ refused: expect.any(String) });
  });
});

describe("what is left of a recorded group, read before every signal", () => {
  it("is its living members and nothing else, whether or not the leader is still listed", () => {
    const members = [row(701, 1, 700), row(702, 701, 700), row(703, 1, 700, { zombie: true }), row(704, 701, 704)];
    expect(runGroupMembers(GROUP, [...HOST, ...members], SELF)).toEqual([members[0], members[1]]);
    expect(runGroupMembers(GROUP, [...HOST, row(700, SELF, 700)], SELF)).toEqual([row(700, SELF, 700)]);
    expect(runGroupMembers(GROUP, HOST, SELF)).toEqual([]);
  });

  it.each<[string, { pgid: number; started: string }, ProcessTableRow[]]>([
    ["an id that now names a later process", GROUP, [...HOST, row(700, 1, 700, { started: "later" }), row(701, 700, 700)]],
    ["a table that does not list Harvey", GROUP, [row(701, 1, 700)]],
    ["an empty table", GROUP, []],
    ["a group Harvey has joined", GROUP, [row(1, 0, 1), row(SELF, 1, 700), row(701, 1, 700)]],
    ["a group a process above Harvey has joined", GROUP, [row(1, 0, 1), row(450, 1, 700), row(SELF, 450, 450)]],
    ["group 0", { pgid: 0, started: "x" }, HOST],
    ["group 1", { pgid: 1, started: "start-1" }, HOST],
    ["group -1", { pgid: -1, started: "x" }, HOST],
  ])("is refused for %s", (_what, group, rows) => {
    expect(runGroupMembers(group, rows, SELF)).toEqual({ refused: expect.any(String) });
  });
});

describe("endRunGroup over a scripted process table", () => {
  const me = row(process.pid, 1, process.pid);
  /** Hands out one table per read (the last repeats) and records what would be signalled. */
  function host(...tables: (ProcessTableRow[] | Error)[]) {
    const sent: [number, NodeJS.Signals | 0][] = [];
    let reads = 0;
    const read = () => {
      const table = tables[Math.min(reads++, tables.length - 1)]!;
      if (table instanceof Error) throw table;
      return table;
    };
    return { sent, reads: () => reads, signals: { read, kill: (target: number, signal: NodeJS.Signals | 0) => { sent.push([target, signal]); } } };
  }
  const group = { pgid: process.pid + 1, started: "leader" };
  const left = (pid: number) => row(pid, 1, group.pgid);

  it("signals nothing when nothing is left", async () => {
    const { sent, signals } = host([me]);
    expect(await endRunGroup(group, signals)).toEqual({ state: "none" });
    expect(sent).toEqual([]);
  });

  it("kills the group and nothing else, again while a member is left, reading the table before each signal", async () => {
    const { sent, reads, signals } = host([me, left(9_001), left(9_002)], [me, left(9_003)], [me]);
    expect(await endRunGroup(group, signals)).toEqual({ state: "ended", processes: 2 });
    expect(sent).toEqual([[-group.pgid, "SIGKILL"], [-group.pgid, "SIGKILL"]]);
    expect(reads(), "one read before each signal, and one that found nobody").toBe(3);
  });

  it("stops at once, and says why, when the id names another process or the table is not read", async () => {
    const reused = host([me, left(9_001)], [me, row(group.pgid, 1, group.pgid, { started: "later" })]);
    expect(await endRunGroup(group, reused.signals)).toEqual({ state: "not-stopped", reason: expect.stringContaining("belongs to another process") });
    expect(reused.sent, "only the signal sent while the group was Harvey's").toHaveLength(1);
    const unread = host(new Error("no table"));
    expect(await endRunGroup(group, unread.signals)).toEqual({ state: "not-stopped", reason: expect.stringContaining("no table") });
    expect(unread.sent).toEqual([]);
  });

  it.each([0, 1, -1, process.pid])("never signals group %s", async (pgid) => {
    const { sent, signals } = host([me, row(1, 0, 1), row(9_001, 1, pgid)]);
    expect(await endRunGroup({ pgid, started: `start-${pgid}` }, signals)).toMatchObject({ state: "not-stopped" });
    expect(sent).toEqual([]);
  });
});

describe("leftoverNote", () => {
  it("adds up what was ended, gives each reason once, and always says what is not found", () => {
    const stuck = { state: "not-stopped", reason: "why" } as const;
    expect(leftoverNote("the runs", [{ state: "none" }])).toBeUndefined();
    expect(leftoverNote("the runs", [{ state: "ended", processes: 1 }])).toBe("Harvey ended 1 process the runs left running. A process that moved to a process group of its own is not found or ended");
    expect(leftoverNote("the runs", [{ state: "ended", processes: 2 }, stuck, { state: "ended", processes: 1 }, stuck])).toBe("Harvey ended 3 processes the runs left running; processes the runs left may still be running (why). A process that moved to a process group of its own is not found or ended");
  });
});

// Real processes: a leader this test starts in a new group, which starts one process and ends, leaving it behind.
describe("endRunGroup over a real group", () => {
  const cleanup: OwnedPid[] = [];
  let dir = "";
  afterEach(() => {
    for (const owned of cleanup.splice(0)) killIfStillOwned(owned);
    if (dir !== "") rmSync(dir, { recursive: true, force: true });
  });
  /** The process group of a pid, by a read of its own. */
  const groupOf = (pid: number): number => Number(execFileSync("/bin/ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }).trim());

  it("ends what the run left behind and nothing outside its group", async () => {
    dir = mkdtempSync(join(tmpdir(), "harvey-run-group-"));
    const pidFile = join(dir, "left.pid");
    const idle = "setTimeout(() => {}, 60000)";
    const leaves = `const fs=require("node:fs");const c=require("node:child_process").spawn(process.execPath,["-e",${JSON.stringify(idle)}],{stdio:"ignore"});c.once("spawn",()=>{fs.writeFileSync(${JSON.stringify(`${pidFile}.tmp`)},String(c.pid));fs.renameSync(${JSON.stringify(`${pidFile}.tmp`)},${JSON.stringify(pidFile)});process.exit(0)})`;
    const bystander = spawn(process.execPath, ["-e", idle], { stdio: "ignore" });
    const leader = spawn(process.execPath, ["-e", leaves], { detached: true, stdio: "ignore" });
    const closed = new Promise((done) => leader.once("close", done));
    const recorded = runGroupOf(leader.pid!, readProcessTable());
    for (const pid of [bystander.pid!, leader.pid!]) { const owned = ownedNow(pid); if (owned) cleanup.push(owned); }
    await closed;
    expect(existsSync(pidFile), "the run left a process and said which").toBe(true);
    const leftPid = Number(readFileSync(pidFile, "utf8"));
    const owned = ownedNow(leftPid);
    if (owned) cleanup.push(owned);
    if ("refused" in recorded) throw new Error(recorded.refused);
    const own = groupOf(process.pid);
    expect(own).toBeGreaterThan(1);
    expect(recorded.pgid).toBe(leader.pid);
    expect(recorded.pgid).not.toBe(own);
    expect(groupOf(leftPid)).toBe(recorded.pgid);
    // Nothing is sent unless the target is exactly the group this test started, which is above 1 and not the test's own.
    const kill = (target: number, signal: NodeJS.Signals | 0): void => {
      if (!Number.isSafeInteger(leader.pid) || leader.pid! <= 1 || leader.pid === own || target !== -leader.pid! || signal !== "SIGKILL") throw new Error(`the test refused ${signal} to ${target}`);
      process.kill(target, signal);
    };
    expect(await endRunGroup(recorded, { read: readProcessTable, kill })).toEqual({ state: "ended", processes: 1 });
    expect(ownedNow(leftPid), "the process the run left is gone").toBeUndefined();
    expect(ownedNow(bystander.pid!), "a process of the test's own group is left alone").toBeDefined();
  }, 30_000);
});

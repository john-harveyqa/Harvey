// GitLab#2604: what DescendantTree (src/process-tree.ts) may signal, shown over a recorded process table with an injected
// reader and a spied process.kill. No process is started and no real signal is sent here: every tree below is given its
// own reader, the spy is installed before each row, and a row fails if the spy is missing.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DescendantTree, type ProcessRow } from "./process-tree.js";

beforeEach(() => {
  vi.spyOn(process, "kill").mockImplementation((() => true) as typeof process.kill);
  expect(vi.isMockFunction(process.kill), "process.kill must be spied before any DescendantTree is built").toBe(true);
});
afterEach(() => { vi.restoreAllMocks(); });

describe("DescendantTree over a recorded process table", () => {
  const row = (pid: number, ppid: number, started = `start-${pid}`): ProcessRow => ({ pid, ppid, started });
  const signalled = () => {
    const calls: [number, string | number | undefined][] = [];
    vi.mocked(process.kill).mockImplementation(((pid: number, signal?: string | number) => { calls.push([pid, signal]); return true; }) as typeof process.kill);
    return calls;
  };

  it("signals the child's descendants and nothing else", () => {
    const calls = signalled();
    const table = [row(1, 0), row(100, process.pid), row(101, 100), row(102, 101), row(200, 1), row(201, 200), row(process.pid, 1)];
    const tree = new DescendantTree(100, true, () => table);
    expect(tree.enumerated).toBe(true);
    tree.signalRecorded("SIGTERM");
    expect(calls.sort()).toEqual([[101, "SIGTERM"], [102, "SIGTERM"]]);
  });

  it("finds a grandchild whose parent has left and been re-parented, from the first snapshot", () => {
    const calls = signalled();
    let table = [row(1, 0), row(100, process.pid), row(101, 100), row(102, 101), row(process.pid, 1)];
    const tree = new DescendantTree(100, true, () => table);
    // 101 has gone; 102 is now a child of init and still has its recorded start time.
    table = [row(1, 0), row(102, 1), row(process.pid, 1)];
    expect(tree.killRemaining(false)).toBe(1);
    expect(calls).toEqual([[102, "SIGKILL"]]);
  });

  it("skips a pid the system has reused (its start time is not the recorded one) and kills what the live one started", () => {
    const calls = signalled();
    let table = [row(1, 0), row(100, process.pid), row(101, 100), row(102, 101), row(process.pid, 1)];
    const tree = new DescendantTree(100, true, () => table);
    table = [row(1, 0), row(101, 1, "a later start"), row(102, 101, "start-102"), row(103, 102), row(process.pid, 1)];
    tree.killRemaining(false);
    expect(calls.map(([pid]) => pid).sort()).toEqual([102, 103]);
  });

  it("never signals this process, an ancestor of it, or pid 0 or 1", () => {
    const calls = signalled();
    const table = [row(1, 0), row(100, process.pid), row(50, 100), row(process.pid, 50), row(0, 100), row(1, 100), row(300, 100)];
    const tree = new DescendantTree(100, true, () => table);
    tree.signalRecorded("SIGTERM");
    tree.killRemaining(true);
    expect([...new Set(calls.map(([pid]) => pid))]).toEqual([300]);
  });

  it("does not treat the child's pid as a root once the child is gone, however the system has reused it", () => {
    const calls = signalled();
    let table = [row(1, 0), row(100, process.pid), row(101, 100), row(process.pid, 1)];
    const tree = new DescendantTree(100, true, () => table);
    table = [row(1, 0), row(100, 1, "an unrelated process"), row(500, 100), row(process.pid, 1)];
    tree.killRemaining(false);
    expect(calls.map(([pid]) => pid)).not.toContain(500);
  });

  it("refuses the whole tree when the pid handed in is not this process's own child", () => {
    // 1, this process's parent and an unrelated process stand in for a wrong root; each has children of its own.
    const table = [row(1, 0), row(50, 1), row(process.pid, 50), row(100, process.pid), row(101, 100), row(200, 1), row(201, 200)];
    for (const wrong of [1, 50, 200]) {
      const calls = signalled();
      const tree = new DescendantTree(wrong, true, () => table);
      tree.signalRecorded("SIGTERM");
      expect(calls, `root ${wrong}`).toEqual([]);
      expect(tree.killRemaining(true)).toBe(0);
      expect(calls, `root ${wrong}`).toEqual([]);
      expect(tree.refused).toBeGreaterThan(0);
      expect(tree.end).toBe("partial");
    }
  });

  it("trusts nothing from a root that is reported dead, however the system has reused its pid: the constructor signals nothing", () => {
    // The first table lists pid 100, the child's, as an unrelated process that has children of its own.
    const calls = signalled();
    const table = [row(1, 0), row(100, 1, "an unrelated process"), row(500, 100), row(501, 500), row(process.pid, 1)];
    const tree = new DescendantTree(100, false, () => table);
    tree.signalRecorded("SIGTERM");
    expect(calls, "no SIGTERM to the unrelated process's children").toEqual([]);
    expect(tree.killRemaining(false)).toBe(0);
    expect(calls, "no SIGKILL either").toEqual([]);
    expect(tree.refused).toBe(0);
    expect(tree.end).toBe("partial");
  });

  it("measures the stop: complete only when the child was listed alive and the last snapshot lists no descendant", () => {
    signalled();
    const base = [row(1, 0), row(100, process.pid), row(101, 100), row(process.pid, 1)];
    let table = base;
    const complete = new DescendantTree(100, true, () => table);
    table = [row(1, 0), row(process.pid, 1)];
    expect(complete.killRemaining(false)).toBe(0);
    expect(complete.end).toBe("complete");

    // A descendant still listed at the last snapshot: not complete.
    table = base;
    const lingering = new DescendantTree(100, true, () => table);
    table = [row(1, 0), row(101, 1), row(process.pid, 1)];
    expect(lingering.killRemaining(false)).toBe(1);
    expect(lingering.end).toBe("partial");

    // The child was not listed at the first snapshot: not complete even though the last snapshot is empty.
    table = [row(1, 0), row(process.pid, 1)];
    const unlisted = new DescendantTree(100, true, () => table);
    expect(unlisted.killRemaining(false)).toBe(0);
    expect(unlisted.end).toBe("partial");

    // A last snapshot that fails to read says nothing.
    table = base;
    let broken = false;
    const unread = new DescendantTree(100, true, () => { if (broken) throw new Error("ps failed"); return table; });
    broken = true;
    unread.killRemaining(false);
    expect(unread.end).toBe("partial");

    const none = new DescendantTree(100, true, () => { throw new Error("ps failed"); });
    expect(none.end).toBe("not-enumerated");
  });

  it("falls back to the child alone, and says so, when the process table is not readable", () => {
    const calls = signalled();
    const tree = new DescendantTree(100, true, () => { throw new Error("ps failed"); });
    expect(tree.enumerated).toBe(false);
    tree.signalRecorded("SIGTERM");
    expect(tree.killRemaining(true)).toBe(0);
    expect(calls).toEqual([]);
  });

  it("never signals a pid outside the child's descendants, over snapshots that share one run, in every order", () => {
    // Two unrelated families (pids 200-203 and 300-303) sit beside the child's (100-104) in every snapshot, and the
    // second snapshot re-parents 103 to init and reuses pid 101 for a process with another start time.
    const unrelated = [row(200, 1), row(201, 200), row(202, 201), row(203, 1), row(300, 1), row(301, 300), row(302, 301), row(303, 300)];
    const ours = new Set([101, 102, 103, 104]);
    const first = [row(1, 0), row(100, process.pid), row(101, 100), row(102, 101), row(103, 102), row(104, 100), row(process.pid, 1), ...unrelated];
    const second = [row(1, 0), row(103, 1), row(101, 1, "reused"), row(105, 103), row(process.pid, 1), ...unrelated];
    const orders: ProcessRow[][][] = [[first, second], [first, second.slice().reverse()], [first.slice().reverse(), second]];
    for (const [one, two] of orders) {
      const calls = signalled();
      let table = one!;
      const tree = new DescendantTree(100, true, () => table);
      tree.signalRecorded("SIGTERM");
      table = two!;
      tree.killRemaining(false);
      table = one!;
      tree.killRemaining(true);
      const pids = new Set(calls.map(([pid]) => pid));
      expect(pids.size, "something was signalled").toBeGreaterThan(0);
      for (const pid of pids) expect(ours.has(pid) || pid === 105, `pid ${pid} is not a descendant of the child`).toBe(true);
      expect(tree.refused).toBe(0);
    }
  });

  it("refuses a pid whose ancestry does not reach the child in the snapshot it was found in, and then signals nothing at all", () => {
    // The reader hands out a row whose parent reads 100 for its first two reads (the protected-pid map and the walk
    // that finds descendants) and 1 after that, so the walk that finds it and the check that confirms it disagree: the
    // confirmation refuses it, as it would any set that was built wrongly.
    let reads = 0;
    const unstable = { pid: 101, started: "start-101", get ppid() { return reads++ < 2 ? 100 : 1; } } as ProcessRow;
    const calls = signalled();
    const table = [row(1, 0), row(100, process.pid), unstable, row(102, 100), row(200, 1), row(process.pid, 1)];
    const tree = new DescendantTree(100, true, () => table);
    expect(tree.refused).toBe(1);
    tree.signalRecorded("SIGTERM");
    expect(tree.killRemaining(true)).toBe(0);
    expect(calls, "a refused set is not signalled, not even its members that were sound").toEqual([]);
  });
});

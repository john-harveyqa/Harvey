// GitLab#2604: what the test-side signal guard (src/cli/signal-guard-test-support.ts) lets through. process.kill is
// replaced by a recorder BEFORE the guard wraps it, and the process table is injected, so no row sends a signal: what
// the recorder holds is everything that would have reached the system.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { installSignalGuard, type GuardRow, type SignalGuard } from "./cli/signal-guard-test-support.js";

const ANCESTOR = 900_050;
const CHILD = 900_100;
const GRANDCHILD = 900_101;
const UNRELATED = 900_200;
const UNRELATED_CHILD = 900_201;
const ORPHAN = 900_300;
const LEADER = 900_400;

const row = (pid: number, ppid: number, started = `start-${pid}`, pgid = 900_000): GuardRow => ({ pid, ppid, pgid, started });
const baseTable = (): GuardRow[] => [
  row(1, 0), row(ANCESTOR, 1), row(process.pid, ANCESTOR), row(CHILD, process.pid), row(GRANDCHILD, CHILD),
  row(UNRELATED, 1), row(UNRELATED_CHILD, UNRELATED), row(ORPHAN, 1), row(LEADER, process.pid, "lead", LEADER),
];

let real: typeof process.kill;
let sent: [number, string | number | undefined][] = [];
let table: GuardRow[] | Error = [];
let guard: SignalGuard;

beforeEach(() => {
  real = process.kill;
  sent = [];
  table = baseTable();
  process.kill = ((pid: number, signal?: string | number) => { sent.push([pid, signal]); return true; }) as typeof process.kill;
  guard = installSignalGuard(() => { if (table instanceof Error) throw table; return table; });
});
afterEach(() => {
  guard.restore();
  process.kill = real;
});

describe("the signal guard refuses everything outside the test's own processes", () => {
  it.each([
    ["an unrelated process", UNRELATED],
    ["a child of an unrelated process", UNRELATED_CHILD],
    ["a re-parented process nobody registered", ORPHAN],
    ["pid 1", 1],
    ["pid 0, the caller's own group", 0],
    ["a negative pid, a group", -CHILD],
    ["every process", -1],
    ["this process", process.pid],
    ["an ancestor of this process", ANCESTOR],
  ])("refuses %s, records it and sends nothing", (_name, pid) => {
    for (const signal of ["SIGKILL", "SIGTERM", undefined] as const) expect(() => process.kill(pid, signal)).toThrow(/signal guard refused/);
    expect(sent).toEqual([]);
    expect(guard.takeRefused().map((refusal) => refusal.pid)).toEqual([pid, pid, pid]);
  });

  it("refuses even a real descendant when its table read fails or does not list this process", () => {
    table = new Error("ps failed");
    expect(() => process.kill(CHILD, "SIGKILL")).toThrow(/could not read/);
    table = baseTable().filter((entry) => entry.pid !== process.pid);
    expect(() => process.kill(CHILD, "SIGKILL")).toThrow(/could not read/);
    expect(sent).toEqual([]);
    expect(guard.takeRefused()).toHaveLength(2);
  });

  it("sends nothing for a pid the table does not list, and answers as a gone process does", () => {
    expect(() => process.kill(900_999, "SIGKILL")).toThrow(expect.objectContaining({ code: "ESRCH" }));
    expect(sent).toEqual([]);
  });

  it("forwards to descendants and to a registered re-parented pid, and to nothing else in one run", () => {
    expect(guard.register(ORPHAN)).toBe(true);
    process.kill(CHILD, "SIGTERM");
    process.kill(GRANDCHILD, "SIGKILL");
    process.kill(ORPHAN, "SIGKILL");
    expect(() => process.kill(UNRELATED, "SIGKILL")).toThrow(/refused/);
    expect(sent).toEqual([[CHILD, "SIGTERM"], [GRANDCHILD, "SIGKILL"], [ORPHAN, "SIGKILL"]]);
  });

  it("drops a registration once the pid names a process with another start time", () => {
    guard.register(ORPHAN);
    table = baseTable().map((entry) => (entry.pid === ORPHAN ? { ...entry, started: "a later process" } : entry));
    expect(() => process.kill(ORPHAN, "SIGKILL")).toThrow(/refused/);
    expect(sent).toEqual([]);
  });

  it.each([["pid 1", 1], ["this process", process.pid], ["an ancestor", ANCESTOR], ["a pid not listed", 900_999]])("does not register %s", (_name, pid) => {
    expect(guard.register(pid)).toBe(false);
  });

  it("signals a group only when a direct child of this process leads it", () => {
    guard.signalGroup(LEADER, "SIGINT");
    expect(sent).toEqual([[-LEADER, "SIGINT"]]);
    for (const pid of [CHILD, GRANDCHILD, UNRELATED, ANCESTOR, 1, undefined]) expect(() => guard.signalGroup(pid, "SIGINT"), String(pid)).toThrow(/signal guard/);
    expect(sent).toEqual([[-LEADER, "SIGINT"]]);
  });

  it("passes signal 0, which sends nothing, to any pid above 1 and to no other", () => {
    process.kill(UNRELATED, 0);
    expect(() => process.kill(1, 0)).toThrow(/refused/);
    expect(sent).toEqual([[UNRELATED, 0]]);
  });

  it("is what process.kill is until restored", () => {
    expect(guard.installed()).toBe(true);
    guard.restore();
    expect(guard.installed()).toBe(false);
  });
});

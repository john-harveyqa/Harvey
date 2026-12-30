// GitLab#2604: probeExec's own wiring of DescendantTree, shown with no real signal to any pid but the direct child.
//
// terminate() must tell DescendantTree whether the child is still unreaped (a reaped child's pid may have been reused,
// so it must not be a root), and the escalation timer must read that again. These rows replace DescendantTree with a
// subclass that records what it was given and reads an injected process table, and spy process.kill before the run.
//
// What a real signal can still reach with the production wiring reverted: DescendantTree signals only through
// process.kill, which is spied and swallows every call, so the fake pids below are never signalled. The one real signal
// is probeExec's `child.kill`, which goes through the ChildProcess handle of the process this test spawned: it is the
// direct child only, and Node sends nothing once that child has been reaped (the handle is gone). Nothing here calls
// process.kill with the spy removed except the cleanup of the holder, after the spy is restored, gated on the start
// time recorded for it.
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import { holdDeadline, lateStart } from "./cli/held-deadline-test-support.js";
import { killIfStillOwned, ownedNow, type OwnedPid } from "./cli/process-start-test-support.js";
import type { ProcessRow } from "./process-tree.js";

const seen = vi.hoisted(() => ({
  constructed: [] as { root: number; rootAlive: boolean }[],
  killRemainingArgs: [] as boolean[],
  table: (() => []) as (root: number) => unknown[],
}));

vi.mock("./process-tree.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./process-tree.js")>();
  class RecordingTree extends actual.DescendantTree {
    constructor(root: number, rootAlive: boolean) {
      seen.constructed.push({ root, rootAlive });
      super(root, rootAlive, () => seen.table(root) as ProcessRow[]);
    }
    override killRemaining(rootAlive: boolean): number {
      seen.killRemainingArgs.push(rootAlive);
      return super.killRemaining(rootAlive);
    }
  }
  return { ...actual, DescendantTree: RecordingTree };
});

const { probeExec } = await import("./probe-exec.js");

const FAKE_UNRELATED_CHILD = 900_001;
const FAKE_DESCENDANT = 900_002;
const row = (pid: number, ppid: number, started: string): ProcessRow => ({ pid, ppid, started });

let root = "";
let spy: MockInstance<typeof process.kill>;
let calls: [number, string | number | undefined][] = [];
const owned: OwnedPid[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-2604w-"));
  mkdirSync(join(root, "pids"));
});
beforeEach(() => {
  seen.constructed.length = 0;
  seen.killRemainingArgs.length = 0;
  calls = [];
  spy = vi.spyOn(process, "kill").mockImplementation(((pid: number, signal?: string | number) => { calls.push([pid, signal]); return true; }) as typeof process.kill);
  expect(vi.isMockFunction(process.kill), "process.kill must be spied before probeExec runs").toBe(true);
});
afterEach(() => {
  spy.mockRestore();
  for (const holder of owned.splice(0)) killIfStillOwned(holder);
});
afterAll(() => { rmSync(root, { recursive: true, force: true }); });

// A child that starts a holder of its inherited pipes (outliving it, with a bounded life of its own) and publishes the
// holder's pid. The holder writes `<pidFile>.reaped` once the child has been reaped. `beforePublish` and `afterPublish`
// decide how the child itself leaves. GitLab#3930: all of it starts after the rows' 1500 ms deadline would have passed.
const HOLDER = `
  const [child, reaped] = process.argv.slice(1);
  const wait = setInterval(() => { try { process.kill(Number(child), 0); } catch { clearInterval(wait); require("node:fs").writeFileSync(reaped, "1"); } }, 10);
  setTimeout(() => process.exit(0), 40000);
`;
const childScript = (pidFile: string, beforePublish: string, afterPublish: string): string => `
  ${lateStart(1_600)}
  const { spawn } = require("node:child_process");
  const { writeFileSync, renameSync } = require("node:fs");
  const holder = spawn(process.execPath, ["-e", ${JSON.stringify(HOLDER)}, String(process.pid), ${JSON.stringify(`${pidFile}.reaped`)}], { stdio: ["ignore", "inherit", "inherit"], detached: true });
  holder.unref();
  ${beforePublish}
  writeFileSync(${JSON.stringify(`${pidFile}.tmp`)}, String(holder.pid));
  renameSync(${JSON.stringify(`${pidFile}.tmp`)}, ${JSON.stringify(pidFile)});
  ${afterPublish}
`;
const recordHolder = (pidFile: string): void => {
  if (!existsSync(pidFile)) return;
  const holder = ownedNow(Number(readFileSync(pidFile, "utf8")));
  if (holder) owned.push(holder);
};

// Runs probeExec and expires its 1500 ms deadline only once `ready` holds.
const runToDeadline = async (script: string, pidFile: string, ready: () => boolean): ReturnType<typeof probeExec> => {
  const deadline = holdDeadline(1_500);
  try {
    const pending = probeExec(process.execPath, ["-e", script], { timeoutMs: 1_500 });
    await deadline.expire(ready);
    return await pending;
  } finally {
    deadline.restore();
    recordHolder(pidFile);
  }
};

describe("probeExec tells DescendantTree whether the child is unreaped", () => {
  it("the child exited 0 and a holder keeps the pipes: the root is reported dead, and an unrelated process under its pid is not signalled", async () => {
    // The injected table lists the child's pid as an unrelated process that has a child of its own.
    seen.table = (child) => [row(1, 0, "init"), row(child, 1, "an unrelated process"), row(FAKE_UNRELATED_CHILD, child, "x"), row(process.pid, 1, "self")];
    const pidFile = join(root, "pids", "exited.json");
    const result = await runToDeadline(childScript(pidFile, "", "process.exit(0);"), pidFile, () => existsSync(`${pidFile}.reaped`));
    expect(result.receipt?.outcome.state).toBe("timed-out");
    expect(result.receipt?.outcome.observedExitCode, "the child had exited 0 before the deadline").toBe(0);
    expect(seen.constructed).toHaveLength(1);
    expect(seen.constructed[0]!.rootAlive, "a reaped child is not a root").toBe(false);
    expect(calls.map(([pid]) => pid), "the unrelated process's child is never signalled").not.toContain(FAKE_UNRELATED_CHILD);
    expect(calls).toEqual([]);
  });

  it("the child is alive at the deadline: the root is reported alive and its descendants are signalled", async () => {
    seen.table = (child) => [row(1, 0, "init"), row(child, process.pid, "the child"), row(FAKE_DESCENDANT, child, "d"), row(process.pid, 1, "self")];
    const result = await probeExec(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { timeoutMs: 800 });
    expect(result.receipt?.outcome.state).toBe("timed-out");
    expect(seen.constructed).toHaveLength(1);
    expect(seen.constructed[0]!.rootAlive).toBe(true);
    expect(calls, "the recorded descendant is signalled through the spy").toContainEqual([FAKE_DESCENDANT, "SIGTERM"]);
  });

  it("the child leaves between the first signal and the escalation: the escalation re-reads liveness and reports the root dead", async () => {
    // The child exits after SIGTERM while a holder keeps the pipes open. GitLab#3957: the 500 ms escalation is held until
    // the child has been reaped, so the child has no window to beat.
    seen.table = (child) => [row(1, 0, "init"), row(child, process.pid, "the child"), row(FAKE_DESCENDANT, child, "d"), row(process.pid, 1, "self")];
    const pidFile = join(root, "pids", "leaves.json");
    const escalation = holdDeadline(500);
    let result: Awaited<ReturnType<typeof probeExec>>;
    try {
      const pending = runToDeadline(childScript(pidFile, 'process.on("SIGTERM", () => setTimeout(() => process.exit(0), 100)); setTimeout(() => process.exit(99), 20000);', ""), pidFile, () => existsSync(pidFile));
      await escalation.expire(() => existsSync(`${pidFile}.reaped`));
      result = await pending;
    } finally { escalation.restore(); }
    expect(result.receipt?.outcome.state).toBe("timed-out");
    expect(result.receipt?.outcome.observedExitCode, "the child left through its SIGTERM handler, not its own 20 s exit").toBe(0);
    expect(seen.constructed[0]!.rootAlive, "alive at the deadline").toBe(true);
    expect(seen.killRemainingArgs.length).toBeGreaterThan(0);
    expect(seen.killRemainingArgs[0], "the escalation found the child already exited").toBe(false);
  });
});

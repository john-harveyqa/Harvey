// GitLab#2604: a stopped child's descendants are ended by ancestry (src/process-tree.ts), and the child stays in its
// caller's process group (no `detached`), so a group-wide signal reaches it with no code of ours.
//
// These rows start real processes and signal real pids. process.kill is wrapped by the guard of
// src/cli/signal-guard-test-support.ts, which shares no code with src/process-tree.ts: a signal goes only to a
// descendant of this test process or to a pid registered below, whatever the code under test asks for. The one group
// signal goes through `guard.signalGroup`, for a group led by a child this file spawned. The interrupt row's parent
// script is another Node process and installs the same guard itself, before it imports probeExec.
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { probeExec } from "./probe-exec.js";
import { holdDeadline, lateStart } from "./cli/held-deadline-test-support.js";
import { killIfStillOwned, ownedNow, type OwnedPid } from "./cli/process-start-test-support.js";
import { installSignalGuard } from "./cli/signal-guard-test-support.js";
import { DescendantTree } from "./process-tree.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REAP_BOUND_MS = 10_000;
const READY_BOUND_MS = 20_000;

// Installed before any code under test runs: the real DescendantTree signals through this (GitLab#2604).
const guard = installSignalGuard();
// Registered first, so it runs after every other cleanup in this file.
afterAll(() => guard.restore());
beforeEach(() => { expect(guard.installed(), "the signal guard must wrap process.kill").toBe(true); });
afterEach(() => { expect(guard.takeRefused(), "a signal outside this test's own processes was attempted").toEqual([]); });

const alive = (pid: number): boolean => {
  try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; }
};
const gone = async (pids: number[]): Promise<boolean> => {
  const limit = performance.now() + REAP_BOUND_MS;
  while (pids.some(alive)) {
    if (performance.now() > limit) return false;
    await new Promise((done) => setTimeout(done, 50));
  }
  return true;
};

// The leader starts a grandchild that ignores SIGTERM and publishes both pids by rename. In "reparent" mode the
// leader itself leaves on SIGTERM (its default) and the grandchild holds no pipe, so the grandchild is re-parented
// and the child's close fires while it is still alive; in "hold" mode the leader ignores SIGTERM as well and the
// grandchild keeps the inherited pipes.
const STAND_IN = `
const { spawn } = require("node:child_process");
const { renameSync, writeFileSync } = require("node:fs");
const [pidFile, mode, lateMs] = process.argv.slice(2);
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(lateMs ?? 0));
if (mode === "hold") process.on("SIGTERM", () => {});
const grandchild = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setTimeout(() => {}, 40000)"], { stdio: ["ignore", mode === "hold" ? "inherit" : "ignore", mode === "hold" ? "inherit" : "ignore"] });
grandchild.once("spawn", () => {
  writeFileSync(pidFile + ".tmp", JSON.stringify({ leader: process.pid, grandchild: grandchild.pid }));
  renameSync(pidFile + ".tmp", pidFile);
});
setTimeout(() => process.exit(99), 20000);
`;

// The parent: holds a deadline-bound probeExec child and prints "ready" once that child's pids are published.
const PARENT = (guardPath: string, probeExecPath: string) => `
import { existsSync } from "node:fs";
import { installSignalGuard } from ${JSON.stringify(guardPath)};
installSignalGuard();
const { probeExec } = await import(${JSON.stringify(probeExecPath)});
const [pidFile, standIn] = process.argv.slice(2);
void probeExec(process.execPath, [standIn, pidFile, "hold"], { timeoutMs: 120000 });
const poll = setInterval(() => {
  if (!existsSync(pidFile)) return;
  clearInterval(poll);
  process.stdout.write("ready\\n");
}, 20);
`;

let root = "";
let standIn = "";
let parentScript = "";
const recorded: OwnedPid[] = [];
// Each pid is recorded with the start time of the process it names now, so cleanup can tell that process from a later one.
const record = (...pids: number[]): void => { for (const pid of pids) { guard.register(pid); const owned = ownedNow(pid); if (owned) recorded.push(owned); } };
const sentinels: ChildProcess[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-2604t-"));
  mkdirSync(join(root, "pids"));
  standIn = join(root, "stand-in.cjs");
  writeFileSync(standIn, STAND_IN);
  parentScript = join(root, "parent.mts");
  writeFileSync(parentScript, PARENT(join(REPO_ROOT, "src", "cli", "signal-guard-test-support.ts"), join(REPO_ROOT, "src", "probe-exec.ts")));
});
afterAll(() => {
  for (const owned of recorded) killIfStillOwned(owned);
  for (const sentinel of sentinels) sentinel.kill("SIGKILL");
  rmSync(root, { recursive: true, force: true });
});

// A process of THIS process's group that is not a descendant of the child under test.
function startSentinel(): ChildProcess {
  const sentinel = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  sentinels.push(sentinel);
  record(sentinel.pid!);
  return sentinel;
}

// Runs the stand-in to a 3000 ms deadline that is expired only once its pids are published. It starts later than that
// deadline, as on a loaded runner (GitLab#3930). The pids are recorded before the deadline signals them.
const runStandIn = async (pidFile: string, mode: "hold" | "reparent"): ReturnType<typeof probeExec> => {
  const deadline = holdDeadline(3_000);
  try {
    const pending = probeExec(process.execPath, [standIn, pidFile, mode, "3100"], { timeoutMs: 3_000 });
    await deadline.expire(() => {
      if (!existsSync(pidFile)) return false;
      readPids(pidFile);
      return true;
    });
    return await pending;
  } finally { deadline.restore(); }
};

const readPids = (file: string): { leader: number; grandchild: number } => {
  const pids = JSON.parse(readFileSync(file, "utf8")) as { leader: number; grandchild: number };
  record(pids.leader, pids.grandchild);
  return pids;
};

describe("the deadline ends the child's descendants by ancestry", () => {
  it("ends a leader and a SIGTERM-ignoring grandchild that holds the pipes, and leaves a same-group process that is no descendant", async () => {
    const sentinel = startSentinel();
    const pidFile = join(root, "pids", "hold.json");
    const result = await runStandIn(pidFile, "hold");
    expect(result.receipt?.outcome.state).toBe("timed-out");
    expect(result.descendantEnd, "a live child, its descendants found and none left at the last look").toBe("complete");
    const pids = readPids(pidFile);
    expect(await gone([pids.leader, pids.grandchild]), `still alive: ${[pids.leader, pids.grandchild].filter(alive).join(",")}`).toBe(true);
    expect(alive(sentinel.pid!), "a process of the same group that is not a descendant is left alone").toBe(true);
  });

  it("ends a grandchild that is re-parented when its parent leaves on SIGTERM, after the child has closed", async () => {
    const pidFile = join(root, "pids", "reparent.json");
    const result = await runStandIn(pidFile, "reparent");
    expect(result.receipt?.outcome.state).toBe("timed-out");
    const pids = readPids(pidFile);
    expect(await gone([pids.leader, pids.grandchild]), `still alive: ${[pids.leader, pids.grandchild].filter(alive).join(",")}`).toBe(true);
  });

  it("keeps the child in its caller's process group: an interrupt to the parent's group ends it with no handler of ours", async () => {
    const pidFile = join(root, "pids", "group.json");
    // The parent leads its own group, as a shell's foreground job does, so a signal to -parent.pid is a Ctrl-C.
    const parent = spawn(process.execPath, ["--import", "tsx", parentScript, pidFile, standIn], { cwd: REPO_ROOT, detached: true, stdio: ["ignore", "pipe", "inherit"] });
    record(parent.pid!);
    const ended = new Promise<NodeJS.Signals | null>((done) => parent.once("close", (_code, signal) => done(signal)));
    await new Promise<void>((ready, fail) => {
      const limit = setTimeout(() => fail(new Error("the parent never printed its ready byte")), READY_BOUND_MS);
      parent.stdout!.on("data", (chunk: Buffer) => { if (chunk.toString().includes("ready")) { clearTimeout(limit); ready(); } });
      parent.once("close", () => { clearTimeout(limit); fail(new Error("the parent ended before it was ready")); });
    });
    const pids = readPids(pidFile);
    guard.signalGroup(parent.pid, "SIGINT");
    expect(await ended).toBe("SIGINT");
    expect(await gone([pids.leader, pids.grandchild]), `still alive: ${[pids.leader, pids.grandchild].filter(alive).join(",")}`).toBe(true);
  });
});

describe("a child that has already exited when the deadline fires", () => {
  it("is not a root: nothing is signalled, and the stop is measured as partial", async () => {
    // The child exits 0 at once; a holder it started keeps the inherited pipes open, so probeExec's deadline fires
    // after the child has been reaped. The holder was re-parented before the first snapshot and is, by design, left
    // running (the header of src/process-tree.ts); the test ends it itself, by recorded pid and start time.
    const pidFile = join(root, "pids", "holder.json");
    // GitLab#3930: the child starts after the 1500 ms deadline would have passed, and the holder writes the marker once
    // the child has been reaped, which is when the deadline is expired.
    const reaped = `${pidFile}.reaped`;
    const holderScript = `
      const [child, marker] = process.argv.slice(1);
      const wait = setInterval(() => { try { process.kill(Number(child), 0); } catch { clearInterval(wait); require("node:fs").writeFileSync(marker, "1"); } }, 10);
      setTimeout(() => process.exit(0), 40000);
    `;
    const child = `
      ${lateStart(1_600)}
      const { spawn } = require("node:child_process");
      const { writeFileSync } = require("node:fs");
      const holder = spawn(process.execPath, ["-e", ${JSON.stringify(holderScript)}, String(process.pid), ${JSON.stringify(reaped)}], { stdio: ["ignore", "inherit", "inherit"], detached: true });
      holder.unref();
      writeFileSync(${JSON.stringify(pidFile)}, String(holder.pid));
      process.exit(0);
    `;
    const deadline = holdDeadline(1_500);
    let owned: OwnedPid | undefined;
    try {
      const pending = probeExec(process.execPath, ["-e", child], { timeoutMs: 1_500 });
      await deadline.expire(() => existsSync(reaped));
      const result = await pending;
      owned = ownedNow(Number(readFileSync(pidFile, "utf8")));
      expect(result.receipt?.outcome.state).toBe("timed-out");
      expect(result.receipt?.outcome.observedExitCode).toBe(0);
      expect(result.descendantEnd).toBe("partial");
      expect(owned, "the holder is still running: a reaped child's pid is not trusted as a root").toBeDefined();
    } finally {
      deadline.restore();
      // A run that failed before the line above still leaves a holder to end.
      if (!owned && existsSync(pidFile)) owned = ownedNow(Number(readFileSync(pidFile, "utf8")));
      // Registered only now, after the run: the holder is re-parented, and the code under test must not reach it.
      if (owned) { guard.register(owned.pid); killIfStillOwned(owned); }
    }
  });
});

describe("DescendantTree over the real process table", () => {
  it("reads the real process table of this platform and ends a real grandchild with it", async () => {
    const pidFile = join(root, "pids", "real.json");
    const leader = spawn(process.execPath, [standIn, pidFile, "reparent"], { stdio: "ignore" });
    record(leader.pid!);
    const limit = performance.now() + READY_BOUND_MS;
    while (!existsSync(pidFile)) {
      if (performance.now() > limit) throw new Error("the stand-in never published its pids");
      await new Promise((done) => setTimeout(done, 25));
    }
    const pids = readPids(pidFile);
    const tree = new DescendantTree(leader.pid!, true);
    expect(tree.enumerated, "ps output was read and listed this process").toBe(true);
    leader.kill("SIGKILL");
    await new Promise((done) => leader.once("close", done));
    expect(tree.killRemaining(false)).toBeGreaterThan(0);
    expect(await gone([pids.grandchild]), "the re-parented grandchild is ended through the real table").toBe(true);
  });
});

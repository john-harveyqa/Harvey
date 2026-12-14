// GitLab#2604 (review 123-R1-1, 123-S1-1): a probeExec child run under a deadline leads its own process group,
// so the parent's interrupt, termination, hang-up and exit have to be carried to that group.
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { probeExec } from "./probe-exec.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const REAP_BOUND_MS = 10_000;
const READY_BOUND_MS = 20_000;

// Never exits and ignores SIGTERM; starts a grandchild that does the same. The pids are published by rename once
// the grandchild exists, so a reader sees the whole file or none.
const STAND_IN = `
const { spawn } = require("node:child_process");
const { renameSync, writeFileSync } = require("node:fs");
process.on("SIGTERM", () => {});
const grandchild = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000)"], { stdio: ["ignore", "inherit", "inherit"] });
grandchild.once("spawn", () => {
  writeFileSync(process.argv[2] + ".tmp", JSON.stringify({ leader: process.pid, grandchild: grandchild.pid }));
  renameSync(process.argv[2] + ".tmp", process.argv[2]);
});
setInterval(() => {}, 1000);
`;

// The parent: holds a deadline-bound probeExec child and prints "ready" once that child's pids are published.
const PARENT = (probeExecPath: string) => `
import { existsSync } from "node:fs";
import { probeExec } from ${JSON.stringify(probeExecPath)};
const [pidFile, standIn, mode] = process.argv.slice(2);
void probeExec(process.execPath, [standIn, pidFile], { timeoutMs: 120000 });
const poll = setInterval(() => {
  if (!existsSync(pidFile)) return;
  clearInterval(poll);
  process.stdout.write("ready\\n");
  if (mode === "exit") process.exit(3);
}, 20);
`;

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

let root = "";
let standIn = "";
let parentScript = "";
const recorded: number[] = [];

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "harvey-2604i-"));
  standIn = join(root, "stand-in.cjs");
  writeFileSync(standIn, STAND_IN);
  parentScript = join(root, "parent.mts");
  writeFileSync(parentScript, PARENT(join(REPO_ROOT, "src", "probe-exec.ts")));
  mkdirSync(join(root, "pids"));
});
afterAll(() => {
  for (const pid of recorded) { try { process.kill(pid, "SIGKILL"); } catch { /* already gone */ } }
  rmSync(root, { recursive: true, force: true });
});

interface Run { parent: ChildProcess; pids: { leader: number; grandchild: number }; ended: Promise<{ code: number | null; signal: NodeJS.Signals | null }> }

// The parent leads its own process group, as a shell's foreground job does, so a signal to -parent.pid is a Ctrl-C.
async function startParent(name: string, mode: string): Promise<Run> {
  const pidFile = join(root, "pids", `${name}.json`);
  const parent = spawn(process.execPath, ["--import", "tsx", parentScript, pidFile, standIn, mode], { cwd: REPO_ROOT, detached: true, stdio: ["ignore", "pipe", "inherit"] });
  recorded.push(parent.pid!);
  const ended = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done) => parent.once("close", (code, signal) => done({ code, signal })));
  await new Promise<void>((ready, fail) => {
    const limit = setTimeout(() => fail(new Error("the parent never printed its ready byte")), READY_BOUND_MS);
    parent.stdout!.on("data", (chunk: Buffer) => { if (chunk.toString().includes("ready")) { clearTimeout(limit); ready(); } });
    parent.once("close", () => { clearTimeout(limit); fail(new Error("the parent ended before it was ready")); });
  });
  const pids = JSON.parse(readFileSync(pidFile, "utf8")) as { leader: number; grandchild: number };
  recorded.push(pids.leader, pids.grandchild);
  return { parent, pids, ended };
}

// A process of another group, which no signal of the parent's group may reach.
function startSentinel(): ChildProcess {
  const sentinel = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", detached: true });
  recorded.push(sentinel.pid!);
  return sentinel;
}

describe("a deadline-bound probeExec child follows its parent's death", () => {
  it.each(["SIGINT", "SIGTERM", "SIGHUP"] as const)("%s to the parent's group ends the child and its grandchild, and the parent still dies of it", async (signal) => {
    const sentinel = startSentinel();
    try {
      const run = await startParent(`signal-${signal}`, "wait");
      process.kill(-run.parent.pid!, signal);
      const end = await run.ended;
      expect(end.signal, "the parent's exit status is the signal's own").toBe(signal);
      expect(await gone([run.pids.leader, run.pids.grandchild]), `still alive: ${[run.pids.leader, run.pids.grandchild].filter(alive).join(",")}`).toBe(true);
      expect(alive(sentinel.pid!), "a process of another group is left alone").toBe(true);
    } finally {
      sentinel.kill("SIGKILL");
    }
  });

  it("an exit of the parent ends the child and its grandchild", async () => {
    const sentinel = startSentinel();
    try {
      const run = await startParent("exit", "exit");
      const end = await run.ended;
      expect(end.code).toBe(3);
      expect(await gone([run.pids.leader, run.pids.grandchild]), `still alive: ${[run.pids.leader, run.pids.grandchild].filter(alive).join(",")}`).toBe(true);
      expect(alive(sentinel.pid!)).toBe(true);
    } finally {
      sentinel.kill("SIGKILL");
    }
  });

  it("leaves no listener behind once its groups have settled, however many calls ran", async () => {
    const counts = () => [...["SIGINT", "SIGTERM", "SIGHUP", "exit"].map((name) => process.listenerCount(name))];
    const before = counts();
    const calls = Array.from({ length: 12 }, () => probeExec(process.execPath, ["-e", "setTimeout(() => {}, 150)"], { timeoutMs: 30_000 }));
    expect(counts(), "one set of listeners while groups are live, not one per call").toEqual(before.map((n) => n + 1));
    await Promise.all(calls);
    expect(counts()).toEqual(before);
    await probeExec(process.execPath, ["-e", ""]);
    expect(counts(), "a call without a deadline installs none").toEqual(before);
  });
});

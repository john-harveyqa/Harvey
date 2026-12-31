import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { killIfStillOwned, ownedNow, type OwnedPid } from "./cli/process-start-test-support.js";

// GitLab #2968 — client code Harvey starts as the leader of its own process group outlived Harvey when the operator
// stopped the audit. MEASURED 2026-12-26 at 6747f4a21 with the parents below: at both launch sites the stand-in leader and
// its grandchild were alive 3 s after SIGINT, SIGTERM or SIGHUP to the parent's group, and after the parent's exit.
//
// Each parent is a process this test starts through the guarded launcher, in a group of its own, running the production
// launch: the journey task runner (spawnBoundedJourneyTask), and the app server of the two stand-ups (startClientApp with
// the options src/pentest/live-standup.ts and src/pentest/prisma-standup.ts pass, then a synchronous wait, as those
// runners wait). The stand-ups themselves need Docker and a database, so they are not started here: the last test holds
// every launch in those two files to that one function. A signal goes only to a group this test started: the parent's,
// the leader's (by the pid the stand-in published) and the sentinel's own pid.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(ROOT, "src");
const WATCHER = join(SRC, "owned-group-watcher.mjs");
const created: string[] = [];
// What a test started, each pid with the start time read while it was running: the cleanup signals a pid, or the group
// it leads, only while the pid still names that process.
const leaders: OwnedPid[] = [];
const members: OwnedPid[] = [];
const own = (list: OwnedPid[], pid: number): void => { const owned = ownedNow(pid); if (owned) list.push(owned); };
afterEach(() => {
  for (const leader of leaders.splice(0)) {
    if (ownedNow(leader.pid)?.started === leader.started) { try { process.kill(-leader.pid, "SIGKILL"); } catch { /* already gone */ } }
  }
  for (const member of members.splice(0)) killIfStillOwned(member);
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
/** True once `pid` is gone; false when it is still there after `boundMs`. */
async function gone(pid: number, boundMs = 8_000): Promise<boolean> {
  for (const end = Date.now() + boundMs; alive(pid) && Date.now() < end;) await sleep(25);
  return !alive(pid);
}
// Every stand-in ends itself after a minute, so a failed assertion leaves nothing running past that.
const IDLE = "setTimeout(() => {}, 60000)";
// The client's code: a leader with one child of its own in its group. Both pids are published through a rename.
const LEADER = `const fs=require("node:fs");const dir=process.argv[1];const g=require("node:child_process").spawn(process.execPath,["-e",${JSON.stringify(IDLE)}],{stdio:"ignore"});fs.writeFileSync(dir+"/p.tmp",JSON.stringify({leader:process.pid,grandchild:g.pid}));fs.renameSync(dir+"/p.tmp",dir+"/pids.json");${IDLE}`;

type Site = "journey" | "app";
type Mode = "SIGINT" | "SIGTERM" | "SIGHUP" | "exit" | "released";
const PARENTS: Record<Site, (dir: string, mode: Mode) => string[]> = {
  journey: (dir, mode) => [
    `import { spawnBoundedJourneyTask } from ${JSON.stringify(join(SRC, "journey-run-exec.ts"))};`,
    `const run = spawnBoundedJourneyTask({ bin: process.execPath, args: ["-e", ${JSON.stringify(LEADER)}, ${JSON.stringify(dir)}], cwd: ${JSON.stringify(dir)}, env: { PATH: process.env.PATH ?? "" }, reportPath: null, outputDir: ${JSON.stringify(dir)} }, { timeoutMs: 50_000, killGraceMs: 1_000, retainBytes: 1024 });`,
    mode === "exit" ? "setTimeout(() => process.exit(0), 1_500);" : "await run;",
  ],
  app: (dir, mode) => [
    `import { startClientApp } from ${JSON.stringify(join(SRC, "client-app-run.ts"))};`,
    `const started = startClientApp({ kind: "none", reason: "a stand-in" }, { copy: ${JSON.stringify(dir)}, ports: { listen: [], connect: [] } }, process.execPath, ["-e", ${JSON.stringify(LEADER)}, ${JSON.stringify(dir)}], ${JSON.stringify(dir)}, {}, { detached: true, log: "file" });`,
    'if ("refused" in started) throw new Error(started.refused);',
    "const wait = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };",
    mode === "exit" ? "wait(1_500); process.exit(0);" : mode === "released" ? "wait(1_500); started.cleanup(); process.exit(0);" : "for (let i = 0; i < 100; i++) wait(500);",
  ],
};

async function launch(site: Site, mode: Mode): Promise<{ parent: number; leader: number; grandchild: number; sentinel: number; parentExited: () => boolean }> {
  const dir = mkdtempSync(join(tmpdir(), "harvey-owned-group-"));
  created.push(dir);
  const script = join(dir, "parent.mts");
  writeFileSync(script, `${PARENTS[site](dir, mode).join("\n")}\n`);
  const sentinel = spawn(process.execPath, ["-e", IDLE], { detached: true, stdio: "ignore" });
  own(leaders, sentinel.pid!);
  const parent = spawn(join(ROOT, "tools", "harvey-tsx"), [script], { cwd: ROOT, stdio: "ignore", detached: true });
  own(leaders, parent.pid!);
  let exited = false;
  parent.once("exit", () => { exited = true; });
  const pids = join(dir, "pids.json");
  for (const end = Date.now() + 10_000; !existsSync(pids) && !exited && Date.now() < end;) await sleep(25);
  expect(existsSync(pids), "the stand-in never published its pids").toBe(true);
  const { leader, grandchild } = JSON.parse(readFileSync(pids, "utf8")) as { leader: number; grandchild: number };
  own(leaders, leader);
  own(members, grandchild);
  return { parent: parent.pid!, leader, grandchild, sentinel: sentinel.pid!, parentExited: () => exited };
}

describe("a process group of client code is killed when Harvey ends first (GitLab #2968)", () => {
  const SITES: [string, Site][] = [["the journey task runner", "journey"], ["the stand-ups' app server", "app"]];
  const MODES: Mode[] = ["SIGINT", "SIGTERM", "SIGHUP", "exit"];
  it.each(SITES.flatMap(([name, site]) => MODES.map((mode) => [name, mode === "exit" ? "exits" : `gets ${mode}`, site, mode] as const)))("%s: the child and its grandchild are gone when the parent %s, and a sentinel in another group is untouched", async (_name, _how, site, mode) => {
    const run = await launch(site, mode);
    expect([alive(run.leader), alive(run.grandchild), alive(run.sentinel)]).toEqual([true, true, true]);
    // To the parent's group, as a terminal sends an interrupt: the leader is in a group of its own and gets none of it.
    if (mode !== "exit") {
      // Not yet reaped by this process, so the pid is still the parent's.
      expect(run.parentExited(), "the parent ended before it was signalled").toBe(false);
      process.kill(-run.parent, mode);
    }
    expect(await gone(run.leader), `the leader ${run.leader} outlived the parent`).toBe(true);
    expect(await gone(run.grandchild), `the grandchild ${run.grandchild} outlived the parent`).toBe(true);
    // The parent went as it did before the change: at once on the signal, by its own exit otherwise.
    expect(await gone(run.parent)).toBe(true);
    expect(alive(run.sentinel), "the sentinel, in a group the parent never started, was signalled").toBe(true);
  });

  it("leaves a group alone once the code that started it has let go of it", async () => {
    const run = await launch("app", "released");
    expect(await gone(run.parent)).toBe(true);
    // Long enough for a watcher that had not been released to have killed it (the rows above: well under a second).
    await sleep(1_500);
    expect([alive(run.leader), alive(run.grandchild)]).toEqual([true, true]);
  });
});

// The watcher alone, started as src/owned-group-watch.ts starts it, over a group this test leads.
describe("the watcher signals only a group that is still the one it was given", () => {
  const startedAt = (pid: number): Promise<string> => new Promise((done, fail) => {
    const ps = spawn("/bin/ps", ["-o", "lstart=", "-p", String(pid)], { env: { PATH: "/usr/bin:/bin", LC_ALL: "C" }, stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    ps.stdout.on("data", (chunk: Buffer) => { out += chunk.toString(); });
    ps.once("error", fail);
    ps.once("close", () => done(out.trim().replace(/\s+/g, " ")));
  });
  async function watched(started: (real: string) => string, say: string): Promise<{ leader: number; code: number | null }> {
    const leader = spawn(process.execPath, ["-e", IDLE], { detached: true, stdio: "ignore" });
    own(leaders, leader.pid!);
    const watcher = spawn(process.execPath, [WATCHER, String(leader.pid), started(await startedAt(leader.pid!))], { env: { PATH: "/usr/bin:/bin", LC_ALL: "C" }, stdio: ["pipe", "ignore", "ignore"] });
    const exit = new Promise<number | null>((done) => watcher.once("exit", (code) => done(code)));
    watcher.stdin.end(say);
    return { leader: leader.pid!, code: await exit };
  }

  it("kills the group when its input ends and the leader started when Harvey's child did", async () => {
    const run = await watched((real) => real, "");
    expect(run.code).toBe(0);
    expect(await gone(run.leader)).toBe(true);
  });

  it("signals nothing when another process has the leader's pid (a start time that is not the child's)", async () => {
    const run = await watched(() => "Thu Jan 1 00:00:00 1970", "");
    expect(run.code).toBe(0);
    await sleep(500);
    expect(alive(run.leader), "a process that was not Harvey's child was signalled").toBe(true);
  });

  it("signals nothing after the word release", async () => {
    const run = await watched((real) => real, "release\n");
    expect(run.code).toBe(0);
    await sleep(500);
    expect(alive(run.leader)).toBe(true);
  });

  it.each([["1", "x"], ["0", "x"], ["-5", "x"], ["abc", "x"], ["4242", ""]])("refuses group id %j with start time %j, signalling nothing", async (pgid, started) => {
    const watcher = spawn(process.execPath, [WATCHER, pgid, started], { env: { PATH: "/usr/bin:/bin", LC_ALL: "C" }, stdio: ["pipe", "ignore", "ignore"] });
    const code = await new Promise<number | null>((done) => { watcher.once("exit", (c) => done(c)); watcher.stdin.on("error", () => {}); watcher.stdin.end(); });
    expect(code).toBe(2);
  });
});

// The parents above run the function both stand-ups start their app server with. This holds every launch of client code
// in a group of its own, in those two files, to that function, so a launch added beside it is not left unwatched.
describe("every detached launch of the stand-ups goes through startClientApp", () => {
  it.each(["pentest/live-standup.ts", "pentest/prisma-standup.ts"])("%s", (file) => {
    const code = readFileSync(join(SRC, file), "utf8").split("\n").filter((line) => !line.trim().startsWith("//"));
    const detached = code.filter((line) => /detached:\s*true/.test(line));
    expect(detached.length).toBeGreaterThan(0);
    for (const line of detached) expect(line, "a detached launch that is not startClientApp's").toMatch(/startClientApp\(.*\{ detached: true, log: "file" \}\)/);
    expect(code.filter((line) => /\bspawn\(/.test(line))).toEqual([]);
  });
});

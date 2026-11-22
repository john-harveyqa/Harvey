import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { runInOwnGroup } from "./grouped-spawn.js";

// GitLab #1530. runInOwnGroup runs in a child this test starts (through the guarded launcher), so a
// signal is only ever sent to a process the test created, never to the vitest worker that runs it.
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const created: string[] = [];
const started: number[] = [];
afterEach(() => {
  for (const pid of started.splice(0)) for (const target of [-pid, pid]) { try { process.kill(target, "SIGKILL"); } catch { /* already gone */ } }
  for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const alive = (pid: number): boolean => { try { process.kill(pid, 0); return true; } catch { return false; } };
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

// Each leader publishes its pids through a temp file and a rename, so a reader never sees half a number.
const LEADERS = {
  // exits at once and leaves a child behind in its group
  orphan: `const fs=require('node:fs');const c=require('node:child_process').spawn(process.execPath,['-e','setInterval(()=>{},1000)'],{stdio:'ignore'});fs.writeFileSync(process.argv[1]+'/g.tmp',String(c.pid));fs.renameSync(process.argv[1]+'/g.tmp',process.argv[1]+'/grandchild.pid');process.exit(0)`,
  // ignores the signals the helper forwards, so only the SIGKILL escalation can end it
  stubborn: `const fs=require('node:fs');process.on('SIGTERM',()=>{});process.on('SIGINT',()=>{});fs.writeFileSync(process.argv[1]+'/l.tmp',String(process.pid));fs.renameSync(process.argv[1]+'/l.tmp',process.argv[1]+'/leader.pid');setInterval(()=>{},1000)`,
  exit3: "process.exit(3)",
} as const;

/** Runs `runInOwnGroup` over one leader in its own process group; resolves once the runner exits. */
function runner(mode: keyof typeof LEADERS): { dir: string; pid: number; exited: Promise<number | null>; hasExited: () => boolean } {
  const dir = mkdtempSync(join(tmpdir(), "harvey-grouped-spawn-"));
  created.push(dir);
  const script = join(dir, "runner.mts");
  writeFileSync(script, [
    'import { renameSync, writeFileSync } from "node:fs";',
    `import { runInOwnGroup } from ${JSON.stringify(join(ROOT, "src", "grouped-spawn.ts"))};`,
    `const result = await runInOwnGroup(process.execPath, ["-e", ${JSON.stringify(LEADERS[mode])}, ${JSON.stringify(dir)}], { stdio: "inherit" }, 300);`,
    `writeFileSync(${JSON.stringify(join(dir, "r.tmp"))}, JSON.stringify(result));`,
    `renameSync(${JSON.stringify(join(dir, "r.tmp"))}, ${JSON.stringify(join(dir, "result.json"))});`,
    "",
  ].join("\n"));
  const child = spawn(join(ROOT, "tools", "harvey-tsx"), [script], { cwd: ROOT, stdio: "ignore", detached: true });
  started.push(child.pid!);
  let done = false;
  const exited = new Promise<number | null>((resolveExit) => child.once("exit", (code) => { done = true; resolveExit(code); }));
  return { dir, pid: child.pid!, exited, hasExited: () => done };
}

/** Waits for a file the runner or its leader writes; stops waiting if the runner exits first. The suite's own test budget is the only wall clock. */
async function pidFrom(run: ReturnType<typeof runner>, name: string): Promise<number> {
  const path = join(run.dir, name);
  while (!existsSync(path) && !run.hasExited()) await sleep(25);
  expect(existsSync(path), `${name} was never written; the runner exited first`).toBe(true);
  const pid = Number(readFileSync(path, "utf8"));
  started.push(pid);
  return pid;
}

async function untilDead(pid: number): Promise<void> {
  while (alive(pid)) await sleep(25);
}

describe("runInOwnGroup (GitLab #1530)", () => {
  it("passes the leader's exit status through when nothing signalled it", async () => {
    const run = runner("exit3");
    expect(await run.exited).toBe(0);
    expect(JSON.parse(readFileSync(join(run.dir, "result.json"), "utf8"))).toEqual({ status: 3, received: null });
  });

  it("kills what the leader left in its group once the leader has exited", async () => {
    const run = runner("orphan");
    const grandchild = await pidFrom(run, "grandchild.pid");
    expect(await run.exited).toBe(0);
    // The sweep sends SIGKILL before the runner resolves; only the kernel's reaping is awaited here.
    await untilDead(grandchild);
    expect(alive(grandchild)).toBe(false);
  });

  it("escalates to SIGKILL when the group ignores the forwarded signal, and reports 128 + the signal", async () => {
    const run = runner("stubborn");
    const leader = await pidFrom(run, "leader.pid");
    process.kill(run.pid, "SIGTERM");
    expect(await run.exited).toBe(0);
    await untilDead(leader);
    expect(alive(leader)).toBe(false);
    expect(JSON.parse(readFileSync(join(run.dir, "result.json"), "utf8"))).toEqual({ status: 143, received: "SIGTERM" });
  });
});

// GitLab #1916: the runs above are children, which worker coverage never sees, so the weekly ratchet
// read this module as never executed. These drive it in this process. The only signal sent is to the
// leader's own process group (it is spawned detached), and the forwarding listener is invoked directly
// rather than by signalling the vitest worker.
describe("runInOwnGroup, driven in this process", () => {
  const FORWARDED = ["SIGTERM", "SIGINT", "SIGHUP"] as const;
  const counts = () => FORWARDED.map((signal) => process.listenerCount(signal));

  it("returns the leader's exit code and removes every listener it added", async () => {
    const before = counts();
    expect(await runInOwnGroup(process.execPath, ["-e", "process.exit(3)"], { stdio: "ignore" })).toEqual({ status: 3, received: null });
    expect(counts()).toEqual(before);
  });

  it("rejects a command that cannot start, and removes every listener it added", async () => {
    const before = counts();
    await expect(runInOwnGroup(join(ROOT, "no-such-launcher"), [], { stdio: "ignore" })).rejects.toThrow(/ENOENT/);
    expect(counts()).toEqual(before);
  });

  it("forwards a signal this process receives to the group, and reports it as 128 + the signal", async () => {
    const before = new Set(process.listeners("SIGTERM"));
    // The leader ends itself after 20 s, so a failing assertion leaves nothing running past that; the
    // grace period is longer still, so only the forwarded signal ends it sooner.
    const started = Date.now();
    const running = runInOwnGroup(process.execPath, ["-e", "setTimeout(() => {}, 20000)"], { stdio: "ignore" }, 60_000);
    const forward = process.listeners("SIGTERM").find((listener) => !before.has(listener));
    expect(forward).toBeDefined();
    (forward as () => void)();
    expect(await running).toEqual({ status: 143, received: "SIGTERM" });
    expect(Date.now() - started, "the leader outlived the forwarded SIGTERM").toBeLessThan(15_000);
    expect(process.listeners("SIGTERM").includes(forward!)).toBe(false);
  });
});

// Shared fixture for the tests that need a real darwin zombie-only process group (#1333/#1389/#1560).
// The spawn is injected so this shared module launches nothing itself: a spawn site under src/cli is
// audited by src/secret-spawn-policy.json, and the test files that pass `spawn` in are exempt from it.
import type { spawn } from "node:child_process";
import { readFileSync } from "node:fs";

// A real zombie-only group we own: bash's `set -m` gives the background job its own process group,
// and after `exec sleep` nothing ever reaps it, so it stays a zombie until its parent (the leader)
// dies. The job sleeps briefly so it outlives the exec: a `true` job could exit first and be reaped
// by bash itself, which on Linux left no zombie at all. bash, not /bin/sh: Debian's dash turns job control off without a tty, which leaves the job
// in the leader's group and the "zombie group" absent (MEASURED 2026-10-16, node:22-bookworm-slim).
export async function zombieGroup(leaders: number[], launch: typeof spawn): Promise<{ leader: number; zombie: number }> {
  const child = launch("/bin/bash", ["-c", "set -m; sleep 0.1 & echo $!; exec sleep 30"], { detached: true, stdio: ["ignore", "pipe", "ignore"] });
  if (!child.pid) throw new Error("zombie fixture did not start");
  leaders.push(child.pid);
  const zombie = Number(await new Promise<string>((done) => child.stdout.once("data", (chunk: Buffer) => done(String(chunk).trim()))));
  child.stdout.destroy();
  const deadline = performance.now() + 2_000;
  while (!exited(zombie) && performance.now() < deadline) await new Promise((done) => setTimeout(done, 5));
  if (!exited(zombie)) throw new Error(`zombie fixture job ${zombie} never exited`);
  return { leader: child.pid, zombie };
}

// darwin exposes no /proc; there the group's raw answer leaves OK once its only member has exited.
function exited(pid: number): boolean {
  if (process.platform !== "linux") return rawProbe(pid) !== "OK";
  return isZombie(pid);
}

// The one rule for "gone" on Linux (GitLab #2496): the command name sits in parentheses and may hold ") Z ", so the
// state is the field after the LAST ")"; Z is a zombie nobody has reaped, X (and x) a process init is reaping.
const goneState = (stat: string): boolean => /^[ZXx]/.test(stat.slice(stat.lastIndexOf(")") + 2));

/** Linux only: true when `pid` is dead but not yet gone from /proc (Z, X or x). Throws if /proc/<pid> is gone. */
export function isZombie(pid: number, readStat: (path: string) => string = (path) => readFileSync(path, "utf8")): boolean {
  return goneState(readStat(`/proc/${pid}/stat`));
}

export interface AliveProbe {
  kill?: (pid: number, signal: 0) => void;
  readStat?: (path: string) => string;
  platform?: NodeJS.Platform;
}

/**
 * True while `pid` is a live process; a killed orphan no init has reaped yet is a zombie and counts as gone, and so is
 * one the init is reaping, which reads `X` (EXIT_DEAD; `x` is read the same way but was not observed) while kill(pid, 0) still succeeds
 * (GitLab #2496: 68 such reads in 300 kills of a multithreaded node orphan, kernel 6.8.0, node:24.19.0-bookworm).
 * The reaper can remove the process between the kill probe and the open (ENOENT) or between the open and
 * the read (ESRCH, proc_single_show's answer for a task that is gone): both mean gone (GitLab #2106).
 */
export function isAlive(pid: number, probe: AliveProbe = {}): boolean {
  const { kill = (target: number, signal: 0) => { process.kill(target, signal); }, readStat = (path: string) => readFileSync(path, "utf8"), platform = process.platform } = probe;
  try { kill(pid, 0); } catch { return false; }
  if (platform !== "linux") return true;
  let stat: string;
  try { stat = readStat(`/proc/${pid}/stat`); }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ESRCH") return false;
    throw error;
  }
  return !goneState(stat);
}

export function rawProbe(pid: number): string {
  try { process.kill(-pid, 0); return "OK"; } catch (error) { return (error as NodeJS.ErrnoException).code ?? "unknown"; }
}


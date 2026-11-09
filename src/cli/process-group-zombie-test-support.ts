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

/** Linux only: true when `pid` is a zombie (dead, not yet reaped). Throws if /proc/<pid> is gone. */
export function isZombie(pid: number): boolean {
  return readFileSync(`/proc/${pid}/stat`, "utf8").split(") ")[1]!.startsWith("Z");
}

export function rawProbe(pid: number): string {
  try { process.kill(-pid, 0); return "OK"; } catch (error) { return (error as NodeJS.ErrnoException).code ?? "unknown"; }
}


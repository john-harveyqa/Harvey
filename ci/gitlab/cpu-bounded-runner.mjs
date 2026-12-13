// The CPU-progress bound the migration-contract tests run their child processes under (GitLab #1635, #1669).
// Shared by ci/gitlab/validate-migration.test.mjs (every change) and ci/gitlab/validate-migration-cpu.test.mjs
// (the heavy suite, GitLab #1673).
import { execFile, spawn } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { clearInterval, setInterval } from "node:timers";

// GitLab #1635 and #1669: the validator is a CPU-bound child, so a wall-clock timeout measures host
// load, not the validator. It is bounded by CPU progress instead: a child whose process group makes no
// CPU progress for STALL_MS is hung. Total CPU is NOT a bound: inside the gitlab-light VM, host
// contention is charged to the guest as CPU (steal reads 0), so the validator's ~13 s of CPU read as
// ~123 s under host load (MEASURED 2026-10-31, 2026-10-31-sweep-1669-vm-measure.log), and a 120 s
// CPU budget fired on healthy runs. A child that spins forever still makes CPU progress, so it is
// caught by WALL_CEILING_MS instead: a backstop far above any healthy run (the slowest healthy run
// observed took 241 s of wall time, in the VM under 80 host spinners), not a measure of speed.
const STALL_MS = 30_000;
const WALL_CEILING_MS = 1_200_000;
const CPU_SAMPLE_MS = 250;
/** Cumulative user+system CPU in ms of each live member of process group `pgid`. */
async function groupCpuMs(pgid) {
  const members = new Map();
  if (process.platform === "linux") {
    for (const entry of readdirSync("/proc")) {
      if (!/^\d+$/.test(entry)) continue;
      let stat;
      try { stat = readFileSync(`/proc/${entry}/stat`, "utf8"); } catch (error) { if (error.code === "ENOENT" || error.code === "ESRCH") continue; throw error; }
      // After the parenthesised name: state, ppid, pgrp, ..., then utime, stime, cutime, cstime (fields 11-14) in 100 Hz ticks.
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      if (Number(fields[2]) !== pgid) continue;
      members.set(Number(entry), fields.slice(11, 15).reduce((sum, ticks) => sum + Number(ticks), 0) * 10);
    }
    return members;
  }
  const stdout = await new Promise((done, fail) => execFile("ps", ["-Ao", "pid=,pgid=,time="], { encoding: "utf8", timeout: 5_000 }, (error, out) => (error ? fail(error) : done(out))));
  for (const line of stdout.split("\n")) {
    const match = /^\s*(\d+)\s+(\d+)\s+([\d:.]+)\s*$/.exec(line);
    if (match === null || Number(match[2]) !== pgid) continue;
    members.set(Number(match[1]), Math.round(match[3].split(":").reduce((total, part) => total * 60 + Number(part), 0) * 1000));
  }
  return members;
}
/** Runs a command in its own process group, bounded by CPU progress. `killed` names why it was stopped, else null. */
export function runCpuBounded(command, args, { cwd, stallMs = STALL_MS, wallCeilingMs = WALL_CEILING_MS, sampleMs = CPU_SAMPLE_MS }) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { cwd, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = ""; let stderr = ""; let killed = null; let totalCpuMs = 0; const started = performance.now(); let lastProgress = started; let sampling = false;
    const last = new Map();
    child.stdout.setEncoding("utf8").on("data", (chunk) => { stdout += chunk; });
    child.stderr.setEncoding("utf8").on("data", (chunk) => { stderr += chunk; });
    const stop = (reason) => { killed = reason; try { process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); } };
    const sampler = setInterval(() => {
      if (sampling || killed) return;
      sampling = true;
      groupCpuMs(child.pid).then((members) => {
        let gained = 0;
        for (const [pid, cpuMs] of members) { gained += Math.max(0, cpuMs - (last.get(pid) ?? 0)); last.set(pid, cpuMs); }
        totalCpuMs += gained;
        if (gained > 0) lastProgress = performance.now();
        if (performance.now() - started > wallCeilingMs) stop("wall-ceiling");
        else if (performance.now() - lastProgress > stallMs) stop("stall");
      }).catch(reject).finally(() => { sampling = false; });
    }, sampleMs);
    child.once("error", (error) => { clearInterval(sampler); reject(error); });
    child.once("close", (status, signal) => {
      clearInterval(sampler);
      try { process.kill(-child.pid, "SIGKILL"); } catch { /* group already gone */ }
      resolvePromise({ status, signal, stdout, stderr, killed, cpuMs: totalCpuMs });
    });
  });
}

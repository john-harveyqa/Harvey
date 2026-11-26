// GitLab #1872: light:site-build was ended by its container's memory limit and the job log said only
// `Killed` and exit 137. ci/gitlab/cgroup-memory-readout.sh puts the container's memory figures beside the
// command's result. These cases EXECUTE the shipped script against a directory of made-up cgroup files,
// so each states what a job log would now say.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const SCRIPT = join(process.cwd(), "ci", "gitlab", "cgroup-memory-readout.sh");
const MIB = 1048576;

// `oom` is the times the container reached its own limit; `oomKill` is processes ended by ANY out-of-memory killer
// (the machine's own included); `oom: null` leaves the line out of memory.events, as an older kernel would.
function cgroup(files: { max?: number | "max"; anon?: number; peak?: number; oom?: number | null; oomKill?: number }): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-cgroup-"));
  writeFileSync(join(dir, "memory.max"), `${files.max ?? 1200 * MIB}\n`);
  writeFileSync(join(dir, "memory.peak"), `${files.peak ?? 1200 * MIB}\n`);
  writeFileSync(join(dir, "memory.stat"), `anon ${files.anon ?? 100 * MIB}\nfile 5\nkernel 7\n`);
  const oomLine = files.oom === null ? "" : `oom ${files.oom ?? 0}\n`;
  writeFileSync(join(dir, "memory.events"), `low 0\nhigh 0\nmax 0\n${oomLine}oom_kill ${files.oomKill ?? 0}\noom_group_kill 0\n`);
  return dir;
}

function report(dir: string, anonPeak: number | null, status?: number): { out: string; exit: number } {
  const peakFile = join(dir, "anon-peak");
  if (anonPeak !== null) writeFileSync(peakFile, `${anonPeak}\n`);
  const args = ["report", "light:site-build", peakFile, ...(status === undefined ? [] : [String(status)])];
  const r = spawnSync("bash", [SCRIPT, ...args], { encoding: "utf8", env: { ...process.env, HARVEY_CGROUP_DIR: dir } });
  return { out: r.stdout + r.stderr, exit: r.status ?? -1 };
}

const withCgroup = (files: Parameters<typeof cgroup>[0], body: (dir: string) => void): void => {
  const dir = cgroup(files);
  try { body(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
};

describe("#1872 the memory readout names the figure the job ran at, not a bare Killed", () => {
  it("prints the limit, the unreclaimable peak, the headroom and both kernel counters for a healthy run", () => withCgroup({ oom: 0, oomKill: 0 }, (dir) => {
    const r = report(dir, 770 * MIB, 0);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("container memory limit 1200 MiB");
    expect(r.out).toContain("unreclaimable (anon) peak 770 MiB");
    expect(r.out).toContain("headroom 430 MiB");
    expect(r.out).toContain("container peak 1200 MiB (since the job started, page cache included");
    expect(r.out).toContain("times this container reached its own limit (oom) 0, processes ended by an out-of-memory killer (oom_kill) 0");
    expect(r.out).not.toContain("ended 1");
    expect(r.out).not.toContain("reached its own memory limit");
  }));

  it("says this job reached its own limit, and to raise it, only when oom is above 0 and a process was ended", () => withCgroup({ oom: 1, oomKill: 1 }, (dir) => {
    const r = report(dir, 1190 * MIB, 137);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("(oom) 1, processes ended by an out-of-memory killer (oom_kill) 1");
    expect(r.out).toContain("this job reached its own memory limit and the kernel ended 1 process(es) of it; the command exited 137. Raise the job's memory limit");
    expect(r.out).toContain("headroom 10 MiB");
    expect(r.out).not.toContain("machine as a whole");
  }));

  it("blames the machine, not the job, for a kill the container's own limit never saw (oom 0, oom_kill 1, ample headroom)", () => withCgroup({ oom: 0, oomKill: 1 }, (dir) => {
    const r = report(dir, 500 * MIB, 137);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("(oom) 0, processes ended by an out-of-memory killer (oom_kill) 1");
    expect(r.out).toContain("headroom 700 MiB");
    expect(r.out).toContain("never reached its own limit (oom 0), so the machine as a whole ran out of memory; raising this job's limit will not help");
    expect(r.out).not.toContain("this job reached its own memory limit");
    expect(r.out).not.toContain("Raise the job's memory limit");
  }));

  it("reports oom with no kill as a limit reached, prints the two counters apart, and does not invent a kill", () => withCgroup({ oom: 2, oomKill: 0 }, (dir) => {
    const r = report(dir, 1100 * MIB, 0);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("(oom) 2, processes ended by an out-of-memory killer (oom_kill) 0");
    expect(r.out).toContain("this job reached its own memory limit 2 time(s) but no process of it was ended by an out-of-memory killer");
    expect(r.out).not.toContain("the kernel ended");
    expect(r.out).not.toContain("machine as a whole");
    expect(r.out).not.toContain("exited 137");
    const killed = report(dir, 1100 * MIB, 137);
    expect(killed.out).toContain("something other than this container's out-of-memory killer ended it");
  }));

  it("does not guess the cause when memory.events has no oom line", () => withCgroup({ oom: null, oomKill: 1 }, (dir) => {
    const r = report(dir, 600 * MIB, 137);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("(oom) not reported, processes ended by an out-of-memory killer (oom_kill) 1");
    expect(r.out).toContain("memory.events has no oom line, so whether this container reached its own limit is not known");
    expect(r.out).not.toContain("this job reached its own memory limit");
    expect(r.out).not.toContain("machine as a whole");
    expect(r.out).not.toContain("Raise the job's memory limit");
  }));

  it("does not blame an out-of-memory kill for a 137 the container's counters never saw", () => withCgroup({ oom: 0, oomKill: 0 }, (dir) => {
    const r = report(dir, 600 * MIB, 137);
    expect(r.out).toContain("so it was not an out-of-memory kill of this container");
    expect(r.out).not.toContain("the kernel ended");
    expect(r.out).not.toContain("machine as a whole");
  }));

  it("says so, and still exits 0, when the container has no sampled figure or no limit", () => {
    withCgroup({ max: "max" }, (dir) => {
      const r = report(dir, null, 0);
      expect(r.exit).toBe(0);
      expect(r.out).toContain("container memory limit none set");
      expect(r.out).toContain("unreclaimable peak not sampled");
      expect(r.out).not.toContain("headroom");
    });
  });

  it("says no figure is readable, and still exits 0, when the container exposes no cgroup v2 files", () => {
    const empty = mkdtempSync(join(tmpdir(), "harvey-cgroup-empty-"));
    try {
      const r = report(empty, null, 0);
      expect(r.exit).toBe(0);
      expect(r.out).toContain("no readable cgroup v2 memory files");
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });

  it("sample keeps the highest unreclaimable figure it saw, not the latest", async () => {
    const dir = cgroup({ anon: 300 * MIB });
    const file = join(dir, "sampled");
    const child = spawn("bash", [SCRIPT, "sample", file], { env: { ...process.env, HARVEY_CGROUP_DIR: dir }, stdio: "ignore" });
    try {
      const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
      await wait(700);
      writeFileSync(join(dir, "memory.stat"), `anon ${900 * MIB}\n`);
      await wait(700);
      writeFileSync(join(dir, "memory.stat"), `anon ${200 * MIB}\n`);
      await wait(700);
      expect(Number(readFileSync(file, "utf8"))).toBe(900 * MIB);
    } finally {
      child.kill();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("GitLab #2216: oom-kills fails a job whose command exited 0 after the kernel ended one of its processes", () => {
  const oomKills = (dir: string): { out: string; exit: number } => {
    const r = spawnSync("bash", [SCRIPT, "oom-kills", "dependency:renovate"], { encoding: "utf8", env: { ...process.env, HARVEY_CGROUP_DIR: dir } });
    return { out: r.stdout + r.stderr, exit: r.status ?? -1 };
  };

  it("exits 1 and says so when oom_kill is above 0, whether or not oom moved", () => {
    for (const oom of [0, 1, null]) withCgroup({ oom, oomKill: 2 }, (dir) => {
      const r = oomKills(dir);
      expect(r.exit).toBe(1);
      expect(r.out).toContain("dependency:renovate: the kernel ended 2 process(es) of this container for memory (oom_kill 2)");
    });
  });

  it("exits 0 and prints nothing when no process was ended, when oom alone moved, and when no cgroup files are readable", () => {
    withCgroup({ oom: 0, oomKill: 0 }, (dir) => expect(oomKills(dir)).toEqual({ out: "", exit: 0 }));
    withCgroup({ oom: 3, oomKill: 0 }, (dir) => expect(oomKills(dir)).toEqual({ out: "", exit: 0 }));
    const empty = mkdtempSync(join(tmpdir(), "harvey-cgroup-empty-"));
    try { expect(oomKills(empty)).toEqual({ out: "", exit: 0 }); } finally { rmSync(empty, { recursive: true, force: true }); }
  });
});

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

function cgroup(files: { max?: number | "max"; anon?: number; peak?: number; oomKill?: number }): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-cgroup-"));
  writeFileSync(join(dir, "memory.max"), `${files.max ?? 1200 * MIB}\n`);
  writeFileSync(join(dir, "memory.peak"), `${files.peak ?? 1200 * MIB}\n`);
  writeFileSync(join(dir, "memory.stat"), `anon ${files.anon ?? 100 * MIB}\nfile 5\nkernel 7\n`);
  writeFileSync(join(dir, "memory.events"), `low 0\nhigh 0\nmax 0\noom 0\noom_kill ${files.oomKill ?? 0}\noom_group_kill 0\n`);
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
  it("prints the limit, the unreclaimable peak, the headroom and the kernel's kill count for a healthy run", () => withCgroup({ oomKill: 0 }, (dir) => {
    const r = report(dir, 770 * MIB, 0);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("container memory limit 1200 MiB");
    expect(r.out).toContain("unreclaimable (anon) peak 770 MiB");
    expect(r.out).toContain("headroom 430 MiB");
    expect(r.out).toContain("container peak 1200 MiB (since the job started, page cache included");
    expect(r.out).toContain("kernel out-of-memory kills in this container 0");
    expect(r.out).not.toContain("ended");
  }));

  it("says the container's own limit ended a process, with the figure, when the kernel counted a kill", () => withCgroup({ oomKill: 1 }, (dir) => {
    const r = report(dir, 1190 * MIB, 137);
    expect(r.exit).toBe(0);
    expect(r.out).toContain("kernel out-of-memory kills in this container 1");
    expect(r.out).toContain("the kernel ended 1 process(es) of this container for reaching its memory limit; the command exited 137");
    expect(r.out).toContain("headroom 10 MiB");
  }));

  it("does not blame the container's limit for a 137 the container's kill counter never saw", () => withCgroup({ oomKill: 0 }, (dir) => {
    const r = report(dir, 600 * MIB, 137);
    expect(r.out).toContain("the kill came from outside it");
    expect(r.out).not.toContain("the kernel ended");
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

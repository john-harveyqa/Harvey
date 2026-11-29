import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error: a plain ESM tool with no type declarations, imported for its one export.
import { run } from "./local-yield.mjs";

// GitLab #2375: local test runs yield to the hosted CI that shares this machine.
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TOOL = join(REPO_ROOT, "tools", "local-yield.mjs");
const scratch: string[] = [];
afterEach(() => {
  for (const path of scratch.splice(0)) rmSync(path, { recursive: true, force: true });
});

type Job = { id: number; name: string; ref?: string; pipeline?: { id: number } };
type Read = { jobs: Job[] } | { error: string };

function harness(options: { env?: Record<string, string>; platform?: string; reads?: Read[]; budgetMinutes?: number } = {}) {
  const logs: string[] = [];
  const execs: string[][] = [];
  const reads = [...(options.reads ?? [])];
  let clock = 0;
  let readsMade = 0;
  const deps = {
    env: { ...(options.budgetMinutes === undefined ? {} : { HARVEY_LOCAL_YIELD_WAIT_MINUTES: String(options.budgetMinutes) }), ...options.env },
    platform: options.platform ?? "darwin",
    log: (line: string) => logs.push(line),
    runningJobs: async () => {
      readsMade++;
      return reads.length > 1 ? reads.shift()! : (reads[0] ?? { jobs: [] });
    },
    sleep: async (ms: number) => {
      clock += ms;
    },
    now: () => clock,
    pollMs: 60_000,
    exec: async (command: string[]) => {
      execs.push(command);
      return 0;
    },
  };
  return { deps, logs, execs, readsMade: () => readsMade };
}

const verifyJob: Job = { id: 101, name: "light:verify", ref: "refs/merge-requests/7/head", pipeline: { id: 55 } };

describe("local-yield (GitLab #2375)", () => {
  it("runs the command untouched and silent under CI, so hosted light:verify neither waits on itself nor changes", async () => {
    for (const key of ["CI", "GITLAB_CI", "GITHUB_ACTIONS"]) {
      const h = harness({ env: { [key]: "true" }, reads: [{ jobs: [verifyJob] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-hosted", "--", "verify-guard", "pnpm", "verify:steps"], h.deps)).toBe(0);
      expect(h.execs).toEqual([["verify-guard", "pnpm", "verify:steps"]]);
      expect(h.logs).toEqual([]);
      expect(h.readsMade()).toBe(0);
    }
  });

  it("runs at macOS background priority (taskpolicy -b) and only reads GitLab when asked to wait", async () => {
    const h = harness({ reads: [{ jobs: [verifyJob] }] });
    expect(await run(["--", "vitest", "run", "src/a.test.ts"], h.deps)).toBe(0);
    expect(h.execs).toEqual([["taskpolicy", "-b", "vitest", "run", "src/a.test.ts"]]);
    expect(h.readsMade()).toBe(0);
    expect(h.logs.join("\n")).toMatch(/background priority \(taskpolicy -b\)/);
  });

  it("says so and runs at normal priority off macOS", async () => {
    const h = harness({ platform: "linux" });
    await run(["--", "vitest", "run"], h.deps);
    expect(h.execs).toEqual([["vitest", "run"]]);
    expect(h.logs.join("\n")).toMatch(/not macOS \(linux\)/);
  });

  it("prints that the opt-out was used, and then neither waits nor lowers priority", async () => {
    const h = harness({ env: { HARVEY_LOCAL_YIELD: "off" }, reads: [{ jobs: [verifyJob] }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(0);
    expect(h.execs).toEqual([["pnpm", "verify:steps"]]);
    expect(h.readsMade()).toBe(0);
    expect(h.logs).toEqual([expect.stringMatching(/HARVEY_LOCAL_YIELD=off is set, so this run neither waits for hosted CI nor lowers its priority/)]);
  });

  it("waits while a hosted light:verify runs, naming the job and the deadline, then starts when it clears", async () => {
    const h = harness({ reads: [{ jobs: [verifyJob] }, { jobs: [verifyJob] }, { jobs: [] }], budgetMinutes: 30 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(0);
    expect(h.readsMade()).toBe(3);
    const text = h.logs.join("\n");
    expect(text).toMatch(/waiting: light:verify \(job 101, pipeline 55, ref refs\/merge-requests\/7\/head\) is running/);
    expect(text).toMatch(/until 1970-01-01T00:30:00\.000Z \(30 min\); set HARVEY_LOCAL_YIELD=off to run now/);
    expect(text).toMatch(/hosted CI is clear after 120s; starting/);
    expect(h.logs.filter((line) => line.includes("waiting:"))).toHaveLength(1);
    expect(h.execs).toEqual([["taskpolicy", "-b", "pnpm", "verify:steps"]]);
  });

  it("waits for heavy jobs and the coverage run too, but not for the cheap jobs", async () => {
    for (const name of ["heavy:cli", "heavy:connected", "schedule:coverage-light"]) {
      const h = harness({ reads: [{ jobs: [{ id: 1, name }] }], budgetMinutes: 0 });
      expect(await run(["--wait-for-hosted", "--", "x"], h.deps)).toBe(75);
    }
    const cheap = harness({ reads: [{ jobs: ["ci:migration-contract", "light:delivery", "light:site-build", "ci:ready"].map((name, id) => ({ id, name })) }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "x"], cheap.deps)).toBe(0);
    expect(cheap.execs).toHaveLength(1);
  });

  it("refuses with exit 75 at the deadline rather than compete, and runs nothing", async () => {
    const h = harness({ reads: [{ jobs: [verifyJob] }], budgetMinutes: 2 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(75);
    expect(h.execs).toEqual([]);
    expect(h.logs.join("\n")).toMatch(/REFUSING to start: light:verify \(job 101.*still running after 120s, the 2 min deadline\. .*HARVEY_LOCAL_YIELD=off/);
  });

  it("fails open with a printed warning when GitLab cannot be read", async () => {
    const h = harness({ reads: [{ error: "glab api exited 1" }], budgetMinutes: 0 });
    expect(await run(["--wait-for-hosted", "--", "pnpm", "verify:steps"], h.deps)).toBe(0);
    expect(h.logs.join("\n")).toMatch(/WARNING: could not read hosted CI jobs \(glab api exited 1\); proceeding without waiting/);
    expect(h.execs).toEqual([["taskpolicy", "-b", "pnpm", "verify:steps"]]);
  });

  it("refuses a missing command or an unknown option with exit 2", async () => {
    for (const argv of [[], ["--"], ["vitest"], ["--wait", "--", "vitest"]]) {
      const h = harness();
      expect(await run(argv, h.deps)).toBe(2);
      expect(h.execs).toEqual([]);
    }
  });
});

describe("local-yield as launched (GitLab #2375)", () => {
  function fakeGlab(body: string): string {
    const bin = mkdtempSync(join(tmpdir(), "local-yield-bin-"));
    scratch.push(bin);
    writeFileSync(join(bin, "glab"), `#!/bin/sh\n${body}\n`);
    chmodSync(join(bin, "glab"), 0o755);
    return bin;
  }
  const launch = (args: string[], env: Record<string, string>) =>
    spawnSync(process.execPath, [TOOL, ...args], { cwd: REPO_ROOT, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", ...env } });

  it("passes the command's exit status through", () => {
    const result = launch(["--", process.execPath, "-e", "process.exit(3)"], {});
    expect(result.status).toBe(3);
  });

  it("reads running jobs through glab and refuses on a running light:verify (stub glab, no network)", () => {
    const bin = fakeGlab(`echo '[{"id":9,"name":"light:verify","ref":"main","pipeline":{"id":4}}]'`);
    const result = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], { PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" });
    expect(result.status).toBe(75);
    expect(result.stderr).toMatch(/REFUSING to start: light:verify \(job 9, pipeline 4, ref main\)/);
  });

  it("fails open, printing only glab's exit status, when glab fails", () => {
    const bin = fakeGlab(`echo 'secret-looking glab output' >&2; echo 'not json'; exit 4`);
    const result = launch(["--wait-for-hosted", "--", process.execPath, "-e", "process.exit(0)"], { PATH: `${bin}:${process.env.PATH}`, HARVEY_LOCAL_YIELD_WAIT_MINUTES: "0" });
    expect(result.status).toBe(0);
    expect(result.stderr).toMatch(/WARNING: could not read hosted CI jobs \(glab api exited 4\)/);
    expect(result.stderr).not.toMatch(/secret-looking/);
  });

  it("is what `pnpm verify`, `pnpm test` and `pnpm test:file` launch", () => {
    const scripts = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")).scripts as Record<string, string>;
    expect(scripts.verify).toBe("node tools/local-yield.mjs --wait-for-hosted -- pnpm verify:guarded");
    expect(scripts["verify:guarded"]).toBe("verify-guard pnpm verify:steps");
    expect(scripts.test).toBe("node tools/local-yield.mjs -- vitest run --passWithNoTests");
    expect(scripts["test:file"]).toBe("node tools/local-yield.mjs -- vitest run");
  });
});

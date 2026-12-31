// GitLab #4049 — an install into a run copy ends what it leaves running before anything else uses the copy, and an
// interrupt of Harvey leaves nothing of the run's process group. Real processes, under the client-code sandbox where this
// host has one.
//
// Signals: this file signals only the driver it started itself, or the group that driver leads, after checking that it is
// a group of its own. It never signals a process of the run: those are read with `ps`, and each ends by itself.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type OwnedPid, ownedNow } from "./cli/process-start-test-support.js";
import { installInRunCopy } from "./client-install.js";
import { ownedRunSync } from "./client-run-sync.js";
import { clientSandbox } from "./client-sandbox.js";
import { makeRunFolder } from "./mutation-sandbox.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function runCopy(): string {
  const dir = makeRunFolder(join(tmpdir(), "harvey-client-run-sync-"));
  dirs.push(dir);
  return dir;
}
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const running = (one: OwnedPid): boolean => ownedNow(one.pid)?.started === one.started;

// What an install's script leaves: a process of `lifeMs` that shares its output with the script when `holds` is set.
const leave = (detached: boolean, holds: boolean, lifeMs: number): string => `const fs = require("node:fs");
const c = require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, ${lifeMs})"], { stdio: ${holds ? '["ignore", "inherit", "inherit"]' : '"ignore"'}, detached: ${detached} });
c.unref();
fs.writeFileSync("left.pid", String(c.pid));
console.log("the script ran");
`;

describe("an install into a run copy (GitLab #4049)", () => {
  it("ends what the install's script leaves running before it returns, and says so", () => {
    const copy = runCopy();
    writeFileSync(join(copy, "package.json"), JSON.stringify({ name: "zq-4049", version: "1.0.0", private: true, scripts: { postinstall: "node leave.cjs" } }));
    writeFileSync(join(copy, "leave.cjs"), leave(false, false, 30_000));
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const result = installInRunCopy(clientSandbox(), copy, copy, "npm", ["install", "--no-audit", "--no-fund", "--foreground-scripts"]);
    const left = Number(readFileSync(join(copy, "left.pid"), "utf8"));
    expect(left).toBeGreaterThan(1);
    expect(ownedNow(left), "the process the script left is gone when the install returns").toBeUndefined();
    expect(result).toMatchObject({ ok: true, output: expect.stringContaining("the script ran"), leftover: "Harvey ended 1 process the install left running. A process that moved to a process group of its own is not found or ended" });
  });

  it("says nothing of leftovers when the install left none", () => {
    const copy = runCopy();
    writeFileSync(join(copy, "quiet.cjs"), 'console.log("on stdout"); console.error("on stderr"); process.exit(3);\n');
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    expect(installInRunCopy(clientSandbox(), copy, copy, process.execPath, ["quiet.cjs"])).toEqual({ ok: false, output: "on stdout\non stderr" });
  });

  // The stated limit, held so that the sentences about it stay true, and the bound on waiting for output it holds open.
  it("does not find a process that moved to a group of its own, and does not wait for the output it holds open", () => {
    const copy = runCopy();
    writeFileSync(join(copy, "leave.cjs"), leave(true, true, 12_000));
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const result = installInRunCopy(clientSandbox(), copy, copy, process.execPath, ["leave.cjs"]);
    expect(ownedNow(Number(readFileSync(join(copy, "left.pid"), "utf8"))), "it still runs, so its end was not what the install waited for").toBeDefined();
    expect(result).toEqual({ ok: true, output: "the script ran" });
  });
});

describe("the process Harvey starts a run through (GitLab #4049)", () => {
  // It is outside the sandbox: a preload the client can write, named by the run's NODE_OPTIONS, runs in the run alone.
  it("does not have the run's environment as its own", () => {
    const copy = runCopy();
    const preload = join(copy, "preload.cjs");
    const loaded = join(copy, "loaded");
    writeFileSync(preload, `require("node:fs").appendFileSync(${JSON.stringify(loaded)}, process.argv.slice(1).join(" ") + "\\n");\n`);
    writeFileSync(join(copy, "run.cjs"), 'console.log(process.env.ZQ_GRANT);\n');
    const run = ownedRunSync(process.execPath, ["run.cjs", "the-run"], { cwd: copy, env: { PATH: process.env.PATH, NODE_OPTIONS: `--require=${preload}`, ZQ_GRANT: "granted" } });
    expect(run).toEqual({ status: 0, output: "granted\n", end: { state: "none" } });
    expect(readFileSync(loaded, "utf8").trim().split("\n")).toEqual([`${realpathSync(join(copy, "run.cjs"))} the-run`]);
  });

  it("reports a program that does not start", () => {
    expect(ownedRunSync(join(runCopy(), "zq-no-such-program"), [], { cwd: ROOT, env: {} })).toEqual({ status: null, error: "ENOENT", output: "", end: { state: "none" } });
  });

  it("stops a run that writes more than it keeps, and says so", () => {
    const run = ownedRunSync(process.execPath, ["-e", 'const line = "x".repeat(1024 * 1024); const more = () => process.stdout.write(line, more); more(); setTimeout(() => process.exit(0), 30_000);'], { cwd: runCopy(), env: {} });
    expect(run).toMatchObject({ status: null, error: "ENOBUFS", end: { state: "none" } });
    expect(run.output.length).toBeLessThanOrEqual(32 * 1024 * 1024);
  });
});

describe("an interrupt of Harvey while an install runs (GitLab #4049)", () => {
  /** The process group of `pid`, a pid this test holds from its own spawn, or its own. */
  const groupOf = (pid: number): number => Number(spawnSync("/bin/ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }).stdout.trim());

  // The run and its child end by themselves after this, so a failed row leaves nothing for long.
  const LIFE_MS = 25_000;
  const CLIENT = `const fs = require("node:fs");
const c = require("node:child_process").spawn(process.execPath, ["-e", "setTimeout(() => {}, ${LIFE_MS})"], { stdio: "ignore" });
fs.writeFileSync("pids.tmp", JSON.stringify([process.pid, c.pid]));
fs.renameSync("pids.tmp", "pids.json");
setTimeout(() => {}, ${LIFE_MS});
`;

  // `the whole group`: as a terminal sends it, to Harvey and the runner alike. `Harvey alone`: the runner is told nothing.
  it.each([
    ["SIGINT", "the whole group"],
    ["SIGTERM", "Harvey alone"],
    ["SIGKILL", "Harvey alone"],
    ["SIGKILL", "the whole group"],
  ] as const)("%s to %s leaves nothing of the run's process group", async (signal, to) => {
    const copy = runCopy();
    writeFileSync(join(copy, "client.cjs"), CLIENT);
    const folder = realpathSync(mkdtempSync(join(tmpdir(), "harvey-client-run-driver-")));
    dirs.push(folder);
    const driver = join(folder, "driver.mts");
    writeFileSync(driver, `import { installInRunCopy } from ${JSON.stringify(join(ROOT, "src", "client-install.ts"))};
import { clientSandbox } from ${JSON.stringify(join(ROOT, "src", "client-sandbox.ts"))};
installInRunCopy(clientSandbox(), ${JSON.stringify(copy)}, ${JSON.stringify(copy)}, process.execPath, ["client.cjs"]);
`);
    const tsx = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
    const harvey = spawn(process.execPath, ["--import", tsx, driver], { cwd: ROOT, stdio: "ignore", detached: true });
    let exited = false;
    const ended = new Promise<void>((done) => harvey.once("exit", () => { exited = true; done(); }));
    const send = (target: "group" | "process"): void => {
      const pid = harvey.pid;
      if (exited || pid === undefined || !Number.isSafeInteger(pid) || pid <= 1 || pid === process.pid || groupOf(pid) !== pid || groupOf(process.pid) === pid) throw new Error("the test refuses to signal: the driver does not lead a group of its own");
      process.kill(target === "group" ? -pid : pid, signal);
    };
    try {
      const pids = join(copy, "pids.json");
      for (const by = Date.now() + 15_000; !existsSync(pids) && !exited && Date.now() < by;) await sleep(20);
      expect(existsSync(pids), "the run started").toBe(true);
      const run = (JSON.parse(readFileSync(pids, "utf8")) as number[]).map((pid) => ownedNow(pid));
      expect(run.every((one) => one !== undefined), "the run and its child are running").toBe(true);
      // The run is watched once its group is recorded, which takes the runner two reads of the process table.
      await sleep(1_000);
      send(to === "Harvey alone" ? "process" : "group");
      await ended;
      for (const by = Date.now() + 8_000; run.some((one) => running(one!)) && Date.now() < by;) await sleep(50);
      expect(run.map((one) => running(one!)), "the run and the child it started").toEqual([false, false]);
    } finally {
      if (!exited) harvey.kill("SIGKILL");
    }
  }, 40_000);
});

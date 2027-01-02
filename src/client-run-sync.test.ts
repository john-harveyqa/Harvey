// GitLab #4049 — an install into a run copy ends what it leaves running before anything else uses the copy, and an
// interrupt of Harvey leaves nothing of the run's process group. Real processes, under the client-code sandbox where this
// host has one.
//
// Signals: this file signals only the driver it started itself, or the group that driver leads, after checking that it is
// a group of its own. It never signals a process of the run: those are read with `ps`, and each ends by itself.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type OwnedPid, ownedNow } from "./cli/process-start-test-support.js";
import { installInRunCopy } from "./client-install.js";
import { ownedRunSync } from "./client-run-sync.js";
import { clientSandbox } from "./client-sandbox.js";
import { readNamesSafe } from "./fs-walk.js";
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

describe("a run of the client's suite (GitLab #4049)", () => {
  const MIB = 1024 * 1024;
  const suite = (copy: string, program: string, socketFd?: number, env: Record<string, string> = {}) => {
    writeFileSync(join(copy, "suite.cjs"), program);
    return ownedRunSync(process.execPath, ["suite.cjs"], { cwd: copy, env: { PATH: process.env.PATH, ...env }, suite: { socketFd } });
  };
  // Writes 1 MiB at a time until the reader closes the pipe.
  const FLOOD = 'process.stdout.on("error", () => {}); const line = "x".repeat(1024 * 1024); const more = () => process.stdout.write(line, (failed) => { if (!failed) more(); }); more(); setTimeout(() => {}, 25_000);';

  it("keeps the two streams apart, and names the exit code or the signal that ended it", () => {
    const copy = runCopy();
    expect(suite(copy, 'console.log("out"); console.error("err"); process.exitCode = 3;')).toEqual({ status: 3, signal: null, stdout: "out\n", stderr: "err\n", end: { state: "none" } });
    expect(suite(copy, "process.abort();")).toMatchObject({ status: null, signal: "SIGABRT" });
    expect(ownedRunSync(join(copy, "zq-no-such-program"), [], { cwd: copy, env: {}, suite: {} })).toEqual({ status: null, signal: null, errorCode: "ENOENT", stdout: "", stderr: "", end: { state: "none" } });
  });

  it("ends what the run left in its process group before it returns", () => {
    const copy = runCopy();
    const run = suite(copy, leave(false, true, 25_000));
    expect(ownedNow(Number(readFileSync(join(copy, "left.pid"), "utf8")))).toBeUndefined();
    expect(run).toMatchObject({ status: 0, stdout: "the script ran\n", end: { state: "ended", processes: 1 } });
  });

  it("keeps 64 MiB of a stream, and asks a run that writes more to stop", () => {
    const copy = runCopy();
    const whole = suite(copy, `process.stdout.write("x".repeat(${40 * MIB}));`);
    expect(whole.errorCode).toBeUndefined();
    expect(whole.stdout.length).toBe(40 * MIB);
    const flooded = suite(copy, `process.on("SIGTERM", () => process.exit(0)); ${FLOOD}`);
    expect(flooded).toMatchObject({ status: 0, signal: null, errorCode: "ENOBUFS", end: { state: "none" } });
    expect(flooded.stdout.length).toBeGreaterThan(40 * MIB);
    expect(flooded.stdout.length).toBeLessThanOrEqual(64 * MIB);
  });

  it("keeps no more of a stream than its caller asks for", () => {
    const limited = (bytes: number) => ownedRunSync(process.execPath, ["-e", `process.stdout.write("x".repeat(${bytes}))`], { cwd: runCopy(), env: {}, suite: { streamBytes: MIB } });
    expect(limited(MIB)).toMatchObject({ status: 0, stdout: "x".repeat(MIB) });
    const over = limited(4 * MIB);
    expect(over.errorCode).toBe("ENOBUFS");
    expect(over.stdout.length).toBeLessThanOrEqual(MIB);
  });

  it("kills a run that goes on after it was asked to stop", () => {
    expect(suite(runCopy(), `process.on("SIGTERM", () => {}); ${FLOOD}`)).toMatchObject({ status: null, signal: "SIGKILL", errorCode: "ENOBUFS" });
  });

  describe("and Stryker's logging socket", () => {
    const listening = async (use: (fd: number, port: number) => void): Promise<void> => {
      const server = createServer((socket) => socket.destroy());
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
      try {
        use((server as unknown as { _handle: { fd: number } })._handle.fd, (server.address() as { port: number }).port);
      } finally {
        await new Promise((done) => server.close(done));
      }
    };
    const HAS_SOCKET = 'const has = () => { try { return fs.fstatSync(3).isSocket(); } catch { return false; } };';

    it("gets it as descriptor 3 when Harvey passes one, can serve on it, and otherwise has none", async () => {
      await listening((fd, port) => {
        const copy = runCopy();
        const loaded = join(copy, "loaded");
        writeFileSync(join(copy, "preload.cjs"), `require("node:fs").appendFileSync(${JSON.stringify(loaded)}, process.argv.slice(1).join(" ") + "\\n");\n`);
        const served = suite(copy, `const fs = require("node:fs"), net = require("node:net"); ${HAS_SOCKET}
if (!has()) { console.log("no socket"); process.exit(0); }
const server = net.createServer((one) => one.end("served by the run")).listen({ fd: 3 }, () => net.connect(${port}, "127.0.0.1").on("data", (text) => { console.log(String(text)); process.exit(0); }));`, fd, { NODE_OPTIONS: `--require=${join(copy, "preload.cjs")}` });
        expect(served).toMatchObject({ status: 0, stdout: "served by the run\n" });
        // The client's preload ran in the run alone, not in the process that held the socket for it.
        expect(readFileSync(loaded, "utf8").trim().split("\n")).toEqual([realpathSync(join(copy, "suite.cjs"))]);
        expect(suite(copy, `const fs = require("node:fs"); ${HAS_SOCKET} console.log(has());`).stdout).toBe("false\n");
      });
    });

    // /proc names what each process holds open. The run looks once its group's watcher has started.
    it.runIf(process.platform === "linux")("is held by the run and by the process that started it, and not by the group's watcher", async () => {
      await listening((fd) => {
        const seen = suite(runCopy(), `const fs = require("node:fs");
const read = (use) => { try { return use(); } catch { return undefined; } };
const mine = fs.readlinkSync("/proc/self/fd/3");
setTimeout(() => {
  const all = fs.readdirSync("/proc").filter((name) => /^[0-9]+$/.test(name)).map((pid) => ({
    pid: Number(pid),
    args: read(() => fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").split("\\0")) ?? [],
    holds: (read(() => fs.readdirSync("/proc/" + pid + "/fd")) ?? []).some((fd) => read(() => fs.readlinkSync("/proc/" + pid + "/fd/" + fd)) === mine),
  }));
  const watcher = all.find((one) => one.args.some((arg) => arg.endsWith("owned-group-watcher.mjs")) && one.args.includes(String(process.pid)));
  console.log(JSON.stringify({ run: all.find((one) => one.pid === process.pid).holds, starter: all.find((one) => one.pid === process.ppid).holds, watcher: watcher && watcher.holds }));
}, 2_000);`, fd);
        expect(JSON.parse(seen.stdout)).toEqual({ run: true, starter: true, watcher: false });
      });
    });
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
  });
});

// GitLab #4258: the folder a run was given for its temporary files goes with its processes, also when Harvey is stopped.
describe("the temporary folder of a run, when Harvey is stopped during it", () => {
  // The runner works in Harvey's root, so a folder Harvey names from another working directory must reach it absolute.
  it.each([
    ["SIGINT", "the whole group", "by its full path"],
    ["SIGKILL", "Harvey alone", "by its full path"],
    ["SIGKILL", "Harvey alone", "relative to another working directory"],
  ] as const)("%s to %s removes it, named %s", async (signal, to, named) => {
    const copy = runCopy();
    const scratch = runCopy();
    const ready = join(copy, "ready");
    const folder = realpathSync(mkdtempSync(join(tmpdir(), "harvey-client-run-driver-")));
    dirs.push(folder);
    const driver = join(folder, "driver.mts");
    const program = `const fs = require("node:fs"); fs.writeFileSync(${JSON.stringify(join(scratch, "partial-clone"))}, "x"); fs.writeFileSync(${JSON.stringify(ready)}, "x"); setTimeout(() => {}, 25_000);`;
    writeFileSync(driver, `import { ownedRunSync } from ${JSON.stringify(join(ROOT, "src", "client-run-sync.ts"))};
ownedRunSync(process.execPath, ["-e", ${JSON.stringify(program)}], { cwd: ${JSON.stringify(copy)}, env: {}, removeAfter: ${JSON.stringify(named === "by its full path" ? scratch : relative(folder, scratch))} });
`);
    const tsx = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
    const harvey = spawn(process.execPath, ["--import", tsx, driver], { cwd: named === "by its full path" ? ROOT : folder, stdio: "ignore", detached: true });
    let exited = false;
    const ended = new Promise<void>((done) => harvey.once("exit", () => { exited = true; done(); }));
    try {
      for (const by = Date.now() + 15_000; !existsSync(ready) && !exited && Date.now() < by;) await sleep(20);
      expect(existsSync(ready), "the run started").toBe(true);
      const pid = harvey.pid;
      if (exited || pid === undefined || !Number.isSafeInteger(pid) || pid <= 1 || pid === process.pid) throw new Error("the test refuses to signal: no driver of its own");
      const pgid = Number(spawnSync("/bin/ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }).stdout.trim());
      if (to === "the whole group" && pgid !== pid) throw new Error("the test refuses to signal: the driver does not lead a group of its own");
      process.kill(to === "the whole group" ? -pid : pid, signal);
      await ended;
      for (const by = Date.now() + 8_000; existsSync(scratch) && Date.now() < by;) await sleep(50);
      expect(existsSync(scratch)).toBe(false);
    } finally {
      if (!exited) harvey.kill("SIGKILL");
    }
  });

  // GitLab #4339: the removal is a process of its own, which the interrupt Harvey's group gets must not end.
  it("SIGINT to the whole group while the folder is being removed still removes it", async () => {
    const scratch = runCopy();
    const parts = 80;
    for (let part = 0; part < parts; part++) {
      mkdirSync(join(scratch, `part-${part}`));
      for (let file = 0; file < 500; file++) writeFileSync(join(scratch, `part-${part}`, `${file}`), "");
    }
    const folder = realpathSync(mkdtempSync(join(tmpdir(), "harvey-client-run-driver-")));
    dirs.push(folder);
    const driver = join(folder, "driver.mts");
    writeFileSync(driver, `import { ownedRunSync } from ${JSON.stringify(join(ROOT, "src", "client-run-sync.ts"))};
ownedRunSync(process.execPath, ["-e", "0"], { cwd: ${JSON.stringify(folder)}, env: {}, removeAfter: ${JSON.stringify(scratch)} });
`);
    const tsx = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
    const harvey = spawn(process.execPath, ["--import", tsx, driver], { cwd: ROOT, stdio: "ignore", detached: true });
    let exited = false;
    const ended = new Promise<void>((done) => harvey.once("exit", () => { exited = true; done(); }));
    const left = (): number => readNamesSafe(scratch).length;
    try {
      // The removal has begun once a part is gone.
      for (const by = Date.now() + 30_000; left() === parts && !exited && Date.now() < by;) await sleep(1);
      const pid = harvey.pid;
      if (exited || pid === undefined || !Number.isSafeInteger(pid) || pid <= 1 || pid === process.pid) throw new Error("the test refuses to signal: no driver of its own");
      const pgid = Number(spawnSync("/bin/ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8", env: { PATH: "/usr/bin:/bin", LC_ALL: "C" } }).stdout.trim());
      if (pgid !== pid) throw new Error("the test refuses to signal: the driver does not lead a group of its own");
      const atSignal = left();
      process.kill(-pid, "SIGINT");
      expect(atSignal, "the signal arrived during the removal").toBeGreaterThan(0);
      expect(atSignal).toBeLessThan(parts);
      await ended;
      for (const by = Date.now() + 30_000; existsSync(scratch) && Date.now() < by;) await sleep(50);
      expect(existsSync(scratch)).toBe(false);
    } finally {
      if (!exited) harvey.kill("SIGKILL");
    }
  }, 90_000);
});

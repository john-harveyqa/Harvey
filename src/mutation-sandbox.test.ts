// GitLab #2448: the M8 sandbox helpers that hold on every host. The sandboxed children themselves are tested on macOS in
// src/cli/mutation-scan.test.ts ("M8's client-code children run in the sandbox").
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { afterEach, describe, expect, it, vi } from "vitest";
import { finishes, plantLinkPair, withOverlongPath } from "./__tests__/client-links.js";
import { seatbeltProfile } from "./client-sandbox.js";
import { readBytesInside, readNamesSafe, readRecursiveSafe, RefusedTargetFileError } from "./fs-walk.js";
import { constants as bufferLimits } from "node:buffer";
import { createCommandExecutionReceipt } from "./producer-execution-receipt.js";
import { CHILD_FILE_BYTE_LIMIT, checkRunFolder, childFileByteLimit, childFileRefusal, folderLinksLeftOutNote, installCopyModules, mirrorEveryNodeModules, strykerProjectInclude, openStrykerLoggingSocket, packagesOutsideAccess, readChildFile, recordRunFolder, removeRunFolder, replaceChildFile, retainedChildReport, RUN_FOLDER_MOVED, runFolderIntact, RunFolderMovedError, setRunFolderMovedHandler, STRYKER_COMMAND_FILE, STRYKER_COMMAND_PROGRAM, STRYKER_LOGGING_PRELOAD, STRYKER_PORT_HELD_MARKER, STRYKER_PORT_NOT_HELD, STRYKER_PORT_REFUSAL, strykerCommandInGroup, strykerMutates, strykerNetwork, strykerPortNotHeld, suiteReadAccess } from "./mutation-sandbox.js";

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function fresh(): { base: string; run: string; outside: string } {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-mutation-sandbox-")));
  dirs.push(base);
  const run = join(base, "run");
  mkdirSync(run);
  recordRunFolder(run);
  const outside = join(base, "outside.txt");
  writeFileSync(outside, "OUTSIDE-2448\n");
  return { base, run, outside };
}

// GitLab #2525: the install copy's node_modules folders a later M8 step may read, taken only as real folders at their own
// real paths inside the copy, never through a link the client's code could have left there.
describe("installCopyModules (GitLab #2525)", () => {
  function copyIn(run: string): string {
    const copy = join(run, "source");
    mkdirSync(join(copy, "apps", "web", "node_modules", "vitest"), { recursive: true });
    mkdirSync(join(copy, "node_modules", "vitest"), { recursive: true });
    return copy;
  }

  it("names the folder's own node_modules, then the copy's top one, and nothing when the copy holds none", () => {
    const { run } = fresh();
    const copy = copyIn(run);
    const web = join(copy, "apps", "web");
    expect(installCopyModules(copy, web, run)).toEqual({ folder: web, modules: [join(web, "node_modules"), join(copy, "node_modules")] });
    expect(installCopyModules(copy, copy, run)).toEqual({ folder: copy, modules: [join(copy, "node_modules")] });
    rmSync(join(copy, "node_modules"), { recursive: true });
    rmSync(join(web, "node_modules"), { recursive: true });
    expect(installCopyModules(copy, web, run)).toBeUndefined();
  });

  it.each([
    ["the copy's node_modules is a link out of it", (base: string, copy: string) => { rmSync(join(copy, "node_modules"), { recursive: true }); symlinkSync(join(base, "elsewhere"), join(copy, "node_modules"), "dir"); }],
    ["a folder on the way to a node_modules is a link", (base: string, copy: string) => { renameSync(join(copy, "apps"), join(base, "elsewhere", "apps")); symlinkSync(join(base, "elsewhere", "apps"), join(copy, "apps"), "dir"); }],
    ["the copy itself is a link", (base: string, copy: string) => { renameSync(copy, join(base, "elsewhere", "source")); symlinkSync(join(base, "elsewhere", "source"), copy, "dir"); }],
    ["a folder on the way is a link pair Node's own resolver never returns from (GitLab #3324)", (base: string, copy: string) => { rmSync(join(copy, "apps"), { recursive: true }); plantLinkPair(copy, join(base, "elsewhere"), "apps"); mkdirSync(join(base, "elsewhere", "apps", "web", "node_modules"), { recursive: true }); }],
  ])("refuses the copy's packages when %s", (_shape, plant) => {
    const { base, run } = fresh();
    const copy = copyIn(run);
    mkdirSync(join(base, "elsewhere"));
    plant(base, copy);
    expect(finishes(() => installCopyModules(copy, join(copy, "apps", "web"), run))).toEqual({ refused: expect.stringContaining("a link stands somewhere on the way to its node_modules") });
  });
});

// 431-S1-2 (operator ruling 2026-12-02): one Harvey-chosen port by default, all of loopback only on the operator's lever.
describe("Stryker's network (431-S1-2)", () => {
  it("is the logging port unless the operator sets HARVEY_CLIENT_SANDBOX_LOOPBACK=1", () => {
    expect(strykerNetwork({})).toBe("logging-port");
    expect(strykerNetwork({ HARVEY_CLIENT_SANDBOX_LOOPBACK: "0" })).toBe("logging-port");
    expect(strykerNetwork({ HARVEY_CLIENT_SANDBOX_LOOPBACK: "1" })).toBe("loopback");
  });

  it("opens one localhost port for accept and connect, no bind, and refuses a port that is not one", () => {
    const access = { readTrees: [], readFiles: [], writeTrees: [], writeFiles: [] };
    const rules = (profile: string): string[] => profile.split("\n").filter((line) => line.includes("network-"));
    expect(rules(seatbeltProfile({ ...access, network: { loopbackPort: 47811 } }))).toEqual(['(allow network-inbound (local ip "localhost:47811"))', '(allow network-outbound (remote ip "localhost:47811"))']);
    expect(rules(seatbeltProfile({ ...access, network: "none" }))).toEqual([]);
    expect(rules(seatbeltProfile({ ...access, network: "loopback" }))).toHaveLength(3);
    for (const loopbackPort of [0, 65536, 1.5, -1]) expect(() => seatbeltProfile({ ...access, network: { loopbackPort } })).toThrow("loopback port");
  });

  it("says in client-legible words that mutation testing was not assessed, with provenance and falsifier", () => {
    for (const reason of [STRYKER_PORT_REFUSAL, STRYKER_PORT_NOT_HELD]) {
      expect(reason).toContain("Mutation testing was therefore not assessed");
      expect(reason).toContain("Provenance: MEASURED");
      expect(reason).toContain("Falsifier:");
      expect(reason).toContain("HARVEY_CLIENT_SANDBOX_LOOPBACK=1");
    }
  });

  // The preload in a Node process given Harvey's socket as fd 3: the first listen() with no port takes the socket, a later
  // one is untouched, and its own --require leaves NODE_OPTIONS, so a process this one starts does not load it.
  it("holds the first portless listen() to the inherited socket, once, and leaves no trace for the processes it starts", async () => {
    const { base } = fresh();
    const preload = join(base, "preload.cjs");
    writeFileSync(preload, STRYKER_LOGGING_PRELOAD);
    const socket = await openStrykerLoggingSocket();
    if ("refused" in socket) throw new Error(socket.refused);
    const flag = `--require="${preload}"`;
    const script = `const net = require("node:net");
const first = net.createServer(); first.listen(() => {
  const second = net.createServer(); second.listen(() => {
    const child = require("node:child_process").spawnSync(process.execPath, ["-e", "process.stdout.write(JSON.stringify({ options: process.env.NODE_OPTIONS ?? null, flag: process.env.HARVEY_STRYKER_PRELOAD_FLAG ?? null, token: process.env.HARVEY_STRYKER_PRELOAD_TOKEN ?? null }))"], { encoding: "utf8" });
    process.stdout.write(JSON.stringify({ first: first.address().port, second: second.address().port, child: JSON.parse(child.stdout) }));
    first.close(); second.close();
  });
});`;
    const run = spawnSync(process.execPath, ["-e", script], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe", socket.fd], env: { PATH: process.env.PATH, NODE_OPTIONS: flag, HARVEY_STRYKER_PRELOAD_FLAG: flag, HARVEY_STRYKER_PRELOAD_TOKEN: "token-2448" } });
    expect(run.status, run.stderr).toBe(0);
    const seen = JSON.parse(run.stdout) as { first: number; second: number; child: { options: string | null; flag: string | null; token: string | null } };
    expect(seen.first).toBe(socket.port);
    expect(seen.second).not.toBe(socket.port);
    expect(seen.child).toEqual({ options: null, flag: null, token: null });
    // 431-R2-2: the preload says, once, that the port was held, with this run's token.
    expect(run.stderr.split(`${STRYKER_PORT_HELD_MARKER} token-2448`)).toHaveLength(2);
  });

  // 431-R2-2: a refused listen is Stryker's own only when the preload did not report holding the port.
  it("decides that the port was not held only from a refused listen with no held line for this run", () => {
    const refused = "Error: listen EPERM: operation not permitted 0.0.0.0";
    expect(strykerPortNotHeld(refused, "t1")).toBe(true);
    expect(strykerPortNotHeld(`${STRYKER_PORT_HELD_MARKER} t1\n${refused}`, "t1")).toBe(false);
    expect(strykerPortNotHeld(`${STRYKER_PORT_HELD_MARKER} forged\n${refused}`, "t1")).toBe(true);
    expect(strykerPortNotHeld("Something went wrong in the initial test run", "t1")).toBe(false);
  });
});

// 431-S1-1: a folder a sandboxed child could write is the child's after it ran.
// GitLab #3312: Stryker's command runner starts its command with a shell and ends a timed-out one by SIGKILL. In the
// client-code sandbox that signal reached the outer shell alone, so a looping test ran on and M8 never ended.
describe("the program that runs the command of Stryker's command runner (GitLab #3312)", () => {
  function commandIn(run: string, command: string): { line: string; env: NodeJS.ProcessEnv } {
    const program = join(run, STRYKER_COMMAND_FILE);
    writeFileSync(program, STRYKER_COMMAND_PROGRAM);
    const { commandRunner } = strykerCommandInGroup({ commandRunner: { command } }) as { commandRunner: { command: string } };
    return { line: commandRunner.command, env: { PATH: process.env.PATH, HARVEY_STRYKER_COMMAND: program } };
  }

  /** What the command printed before the kill, and after it if it outlived the program. */
  async function outputWhenKilled(nodeOptions?: string): Promise<string> {
    const { line, env } = commandIn(fresh().run, "echo started; sleep 10; echo ended-by-itself");
    const child = spawn(`exec ${line}`, { shell: true, env: { ...env, ...(nodeOptions ? { NODE_OPTIONS: nodeOptions } : {}) }, stdio: ["ignore", "pipe", "ignore"] });
    let output = "";
    child.stdout.on("data", (chunk: Buffer) => {
      output += chunk.toString();
      if (output.includes("started")) child.kill("SIGKILL");
    });
    // The pipe ends once no process holds it: at the kill, or, when the command outlives it, after its last line.
    await new Promise((done) => child.stdout.on("end", done));
    return output;
  }

  it("ends everything the command started when it is killed itself", async () => {
    expect(await outputWhenKilled()).toBe("started\n");
  });

  // The program is held for a moment after each child it starts, as a loaded host can hold it, so the kill lands before
  // anything the program would do next.
  it("ends the command also when the kill lands right after the command started", async () => {
    const hold = join(fresh().run, "hold.cjs");
    writeFileSync(hold, 'const cp = require("node:child_process"); const { spawn } = cp; cp.spawn = (...args) => { const child = spawn(...args); Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000); return child; };\n');
    expect(await outputWhenKilled(`--require=${hold}`)).toBe("started\n");
  });

  it("hands the command over unchanged, returns its exit code and keeps its own variable from the suite", () => {
    const { line, env } = commandIn(fresh().run, `printf '%s' "it's $((1 + 1)) \${HARVEY_STRYKER_COMMAND-unset}"; exit 7`);
    const run = spawnSync(line, { shell: true, env, encoding: "utf8" });
    expect(run.stdout).toBe("it's 2 unset");
    expect(run.status).toBe(7);
  });

  it("wraps Stryker's default command when the configuration names none, keeps the other options and turns incremental mode off (247-R1-1)", () => {
    expect(strykerCommandInGroup({ mutate: ["src/a.js"], incremental: true })).toEqual({ mutate: ["src/a.js"], incremental: false, commandRunner: { command: `node "$HARVEY_STRYKER_COMMAND" 'npm test'` } });
  });
});

describe("files in a folder a sandboxed child could write (431-S1-1)", () => {
  it("reads a regular file there, and refuses a link, even one that stays inside the folder", () => {
    const { run, outside } = fresh();
    writeFileSync(join(run, "report.json"), "{}");
    expect(readChildFile(run, join(run, "report.json"))).toBe("{}");
    symlinkSync(outside, join(run, "linked.json"));
    expect(() => readChildFile(run, join(run, "linked.json"))).toThrow(RefusedTargetFileError);
    symlinkSync(join(run, "report.json"), join(run, "inner.json"));
    expect(() => readChildFile(run, join(run, "inner.json"))).toThrow(RefusedTargetFileError);
    expect(() => readChildFile(run, join(run, "absent.json"))).toThrow(RefusedTargetFileError);
  });

  // !431 fix round 2 (item 5): a child can leave a file of any size; one over the bound is refused, not read. Sparse, so the
  // test writes no data.
  // A small bound stands in for the default, so the test reads kilobytes, never the default's half gigabyte.
  it("refuses a file larger than the bound and reads a smaller one read in several chunks", () => {
    const { run } = fresh();
    writeFileSync(join(run, "huge.json"), "");
    truncateSync(join(run, "huge.json"), 4097);
    expect(() => readChildFile(run, join(run, "huge.json"), 4096)).toThrow(expect.objectContaining({ limit: 4096 }));
    writeFileSync(join(run, "small.json"), "x".repeat(2 * 1024 * 1024 + 3));
    expect(readChildFile(run, join(run, "small.json"))).toHaveLength(2 * 1024 * 1024 + 3);
  });

  // 431-R3-2: the bound is the parse limit main's readFileSync had, so no report main could read is lost, and a file
  // refused for its size is told apart from one refused for what it is.
  it("bounds at the longest decodable text, reads a file at the bound and refuses one byte more, with its own reason", () => {
    expect(CHILD_FILE_BYTE_LIMIT).toBe(bufferLimits.MAX_STRING_LENGTH);
    expect(childFileByteLimit({})).toBe(CHILD_FILE_BYTE_LIMIT);
    expect(childFileByteLimit({ HARVEY_M8_CHILD_FILE_BYTE_LIMIT: "4096" })).toBe(4096);
    for (const value of ["0", "-1", "1.5", "lots", String(CHILD_FILE_BYTE_LIMIT + 1)]) expect(childFileByteLimit({ HARVEY_M8_CHILD_FILE_BYTE_LIMIT: value })).toBe(CHILD_FILE_BYTE_LIMIT);
    const { run } = fresh();
    writeFileSync(join(run, "edge.json"), "x".repeat(3 * 1024 * 1024));
    expect(readBytesInside(run, join(run, "edge.json"), 3 * 1024 * 1024)).toHaveLength(3 * 1024 * 1024);
    expect(() => readBytesInside(run, join(run, "edge.json"), 3 * 1024 * 1024 - 1)).toThrow(expect.objectContaining({ limit: 3 * 1024 * 1024 - 1 }));
    const planted = "is a link, a FIFO or a folder";
    // GitLab #2521 (item 6): a lowered bound names the setting that lowered it; the default does not.
    expect(childFileRefusal(Object.assign(new RefusedTargetFileError("x"), { limit: 4096 }), "Stryker's mutation report", planted)).toBe("Stryker's mutation report is larger than 4096 bytes, the most Harvey reads of one file a run produced as the operator set it with HARVEY_M8_CHILD_FILE_BYTE_LIMIT (by default the longest text Node.js can decode), so Harvey did not read it");
    expect(childFileRefusal(Object.assign(new RefusedTargetFileError("x"), { limit: CHILD_FILE_BYTE_LIMIT }), "Stryker's mutation report", planted)).toBe(`Stryker's mutation report is larger than ${CHILD_FILE_BYTE_LIMIT} bytes, the most Harvey reads of one file a run produced (by default the longest text Node.js can decode), so Harvey did not read it`);
    expect(childFileRefusal(new RefusedTargetFileError("x"), "Stryker's mutation report", planted)).toBe(`Stryker's mutation report ${planted}`);
  });

  it("refuses a regular file reached through a folder link that leads out of the run folder", () => {
    const { base, run } = fresh();
    mkdirSync(join(base, "elsewhere"));
    writeFileSync(join(base, "elsewhere", "report.json"), "{}");
    symlinkSync(join(base, "elsewhere"), join(run, "reports"));
    expect(() => readChildFile(run, join(run, "reports", "report.json"))).toThrow(RefusedTargetFileError);
  });

  it("replaces a link left at the path it writes instead of writing through it", () => {
    const { run, outside } = fresh();
    symlinkSync(outside, join(run, "add.ts"));
    replaceChildFile(run, join(run, "add.ts"), "export const add = 1;\n");
    expect(readFileSync(outside, "utf8")).toBe("OUTSIDE-2448\n");
    expect(lstatSync(join(run, "add.ts")).isFile()).toBe(true);
    expect(readFileSync(join(run, "add.ts"), "utf8")).toBe("export const add = 1;\n");
  });

  it("refuses to write into a folder that now leads out of the run folder", () => {
    const { base, run } = fresh();
    mkdirSync(join(base, "elsewhere"));
    symlinkSync(join(base, "elsewhere"), join(run, "src"));
    expect(() => replaceChildFile(run, join(run, "src", "add.ts"), "x")).toThrow(RefusedTargetFileError);
    expect(() => readFileSync(join(base, "elsewhere", "add.ts"))).toThrow();
  });

  // GitLab #3317: `<link>/..` read as text is the run folder; the system writes beside wherever the link leads.
  it("refuses to write into a folder the system follows out of the run folder, whatever its text says", () => {
    const { base, run } = fresh();
    mkdirSync(join(base, "elsewhere", "inner"), { recursive: true });
    symlinkSync(join(base, "elsewhere", "inner"), join(run, "hop"));
    symlinkSync("hop/..", join(run, "src"));
    expect(() => replaceChildFile(run, join(run, "src", "add.ts"), "x")).toThrow(RefusedTargetFileError);
    expect(readNamesSafe(join(base, "elsewhere"))).toEqual(["inner"]);
  });

  // GitLab #3324: the folder a child left on the way to its report, or to the file Harvey writes.
  it("finishes reading and writing through a link pair a child left, inside the run folder and out of it", () => {
    const { base, run } = fresh();
    plantLinkPair(run, join(run, "real"));
    writeFileSync(join(run, "real", "k", "report.json"), "{}");
    expect(finishes(() => readChildFile(run, join(run, "k", "report.json")))).toBe("{}");
    finishes(() => replaceChildFile(run, join(run, "k", "add.ts"), "x"));
    expect(readFileSync(join(run, "real", "k", "add.ts"), "utf8")).toBe("x");
    const other = join(run, "other");
    plantLinkPair(other, join(base, "elsewhere"));
    writeFileSync(join(base, "elsewhere", "k", "report.json"), "{}");
    expect(() => finishes(() => readChildFile(run, join(other, "k", "report.json")))).toThrow(RefusedTargetFileError);
    expect(() => finishes(() => replaceChildFile(run, join(other, "k", "add.ts"), "x"))).toThrow(RefusedTargetFileError);
  });
});

// GitLab #3317: whether the root's node_modules leads where the suite's sandbox opens, judged by the system's own answer.
describe("packagesOutsideAccess (GitLab #3317)", () => {
  function target(): { base: string; source: string; refusal: () => string | undefined } {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["source/installed", "source/vendor", "elsewhere/inner", "elsewhere/private-name"]) mkdirSync(join(base, dir), { recursive: true });
    return { base, source, refusal: () => packagesOutsideAccess(source, suiteReadAccess([source])) };
  }

  it("passes no node_modules, a real one, and a link inside the target or into a node_modules above it", () => {
    const { base, source, refusal } = target();
    expect(refusal()).toBeUndefined();
    mkdirSync(join(source, "node_modules"));
    expect(refusal()).toBeUndefined();
    mkdirSync(join(base, "node_modules"));
    for (const leadsTo of ["installed", "../node_modules"]) {
      rmSync(join(source, "node_modules"), { recursive: true });
      symlinkSync(leadsTo, join(source, "node_modules"));
      expect(refusal()).toBeUndefined();
    }
  });

  it("refuses a link that leads outside, one written as <link>/.., and one that leads through a link pair", () => {
    const { base, source, refusal } = target();
    symlinkSync(join(base, "elsewhere"), join(source, "node_modules"));
    expect(refusal()).toMatch(/is a link to a folder outside the target/);
    rmSync(join(source, "node_modules"));
    symlinkSync(join(base, "elsewhere", "inner"), join(source, "vendor", "hop"));
    symlinkSync("vendor/hop/..", join(source, "node_modules"));
    expect(readNamesSafe(join(source, "node_modules"))).toContain("private-name");
    expect(refusal()).toMatch(/is a link to a folder outside the target/);
    rmSync(join(source, "node_modules"));
    plantLinkPair(source, join(base, "elsewhere"), "node_modules");
    expect(finishes(refusal)).toMatch(/is a link to a folder outside the target/);
  });

  // The path-length limit this needs is macOS's (1024 bytes); Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("refuses a link whose real path does not resolve", () => {
    const { base, source, refusal } = target();
    withOverlongPath(source, join(base, "elsewhere"), (via) => {
      symlinkSync(via, join(source, "node_modules"));
      expect(readNamesSafe(join(source, "node_modules"))).toContain("private-name");
      expect(refusal()).toMatch(/is a link whose real path the operating system does not resolve/);
    });
  });
});

// 431-S2-1: a sandboxed child could replace the folder it was handed (GitLab #2506 now denies that in the profile). Harvey
// checks the folder it recorded before each use, so a replaced one is refused and nothing it leads to is read or written.
describe("a run folder that is no longer the folder Harvey recorded (431-S2-1)", () => {
  function swapped(): { run: string; victim: string } {
    const { base, run } = fresh();
    writeFileSync(join(run, "report.json"), "{}");
    const victim = join(base, "victim");
    mkdirSync(join(victim, "src"), { recursive: true });
    writeFileSync(join(victim, "report.json"), "VICTIM-2448");
    renameSync(run, join(base, "run.moved"));
    symlinkSync(victim, run);
    return { run, victim };
  }

  it("refuses a read, a write and the check itself once the folder is a link, and touches nothing the link leads to", () => {
    const { run, victim } = swapped();
    expect(runFolderIntact(run)).toBe(false);
    expect(() => checkRunFolder(run)).toThrow(RunFolderMovedError);
    expect(() => readChildFile(run, join(run, "report.json"))).toThrow(RUN_FOLDER_MOVED);
    expect(() => replaceChildFile(run, join(run, "src", "add.ts"), "x")).toThrow(RunFolderMovedError);
    expect(readNamesSafe(join(victim, "src"))).toEqual([]);
  });

  it("refuses another folder made at the recorded path", () => {
    const { base, run } = fresh();
    renameSync(run, join(base, "run.moved"));
    mkdirSync(run);
    expect(runFolderIntact(run)).toBe(false);
    expect(() => readChildFile(run, join(run, "report.json"))).toThrow(RunFolderMovedError);
  });

  it("passes the folder it recorded, and is never intact for a folder it did not record", () => {
    const { base, run } = fresh();
    expect(checkRunFolder(run)).toBe(run);
    const unrecorded = join(base, "unrecorded");
    mkdirSync(unrecorded);
    expect(runFolderIntact(unrecorded)).toBe(false);
    expect(() => recordRunFolder(join(base, "absent"))).toThrow();
  });

  it("hands the first moved folder to the handler once, then throws", () => {
    const { run } = swapped();
    setRunFolderMovedHandler(() => { throw new Error("handled-2448"); });
    expect(() => checkRunFolder(run)).toThrow("handled-2448");
    expect(() => checkRunFolder(run)).toThrow(RunFolderMovedError);
  });

  // GitLab #2524: the cleanup is a use like the others. A link left at the folder's path stays, as does what it leads to.
  it("removes the folder it recorded, and leaves a link or another folder at that path where it is", () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const intact = fresh().run;
      expect(removeRunFolder(intact)).toBe(true);
      expect(existsSync(intact)).toBe(false);
      const { run, victim } = swapped();
      expect(removeRunFolder(run)).toBe(false);
      expect(lstatSync(run).isSymbolicLink()).toBe(true);
      expect(readFileSync(join(victim, "report.json"), "utf8")).toBe("VICTIM-2448");
      const { base, run: replaced } = fresh();
      renameSync(replaced, join(base, "run.moved"));
      mkdirSync(replaced);
      writeFileSync(join(replaced, "kept.txt"), "KEPT-2524");
      expect(removeRunFolder(replaced)).toBe(false);
      expect(readFileSync(join(replaced, "kept.txt"), "utf8")).toBe("KEPT-2524");
    } finally {
      logged.mockRestore();
    }
  });
});

// GitLab #2524: every cleanup of a folder Harvey hands a sandboxed child checks first that it is still that folder. The
// ratchet reads every first-party module that records run folders: a variable that holds one (made by makeRunFolder or
// recordRunFolder, or passed to recordRunFolder) is removed only by removeRunFolder, or by an rmSync inside an `if` that
// calls runFolderIntact on it.
describe("cleanups of run folders check the folder first (GitLab #2524)", () => {
  const SRC = fileURLToPath(new URL(".", import.meta.url));

  function uncheckedRemovals(path: string, text: string): string[] {
    const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    const scopeOf = (node: ts.Node): ts.Node => {
      for (let at = node.parent; at; at = at.parent) if (ts.isFunctionLike(at)) return at;
      return source;
    };
    const recordsFolder = (node: ts.Node): boolean => {
      let found = false;
      const visit = (child: ts.Node): void => {
        if (ts.isCallExpression(child) && ts.isIdentifier(child.expression) && ["makeRunFolder", "recordRunFolder"].includes(child.expression.text)) found = true;
        else ts.forEachChild(child, visit);
      };
      visit(node);
      return found;
    };
    const folders: { name: string; scope: ts.Node }[] = [];
    const removals: { name: string; node: ts.CallExpression }[] = [];
    const visit = (node: ts.Node): void => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && recordsFolder(node.initializer)) folders.push({ name: node.name.text, scope: scopeOf(node) });
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
        const [first] = node.arguments;
        if (node.expression.text === "recordRunFolder" && first && ts.isIdentifier(first)) folders.push({ name: first.text, scope: scopeOf(node) });
        if (node.expression.text === "rmSync" && first && ts.isIdentifier(first)) removals.push({ name: first.text, node });
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    const checked = (removal: { name: string; node: ts.Node }): boolean => {
      for (let at = removal.node.parent; at; at = at.parent) {
        if (ts.isIfStatement(at) && at.expression.getText(source).includes(`runFolderIntact(${removal.name})`)) return true;
      }
      return false;
    };
    return removals
      .filter((removal) => folders.some((folder) => folder.name === removal.name && (folder.scope === source || removal.node.pos >= folder.scope.pos && removal.node.end <= folder.scope.end)))
      .filter((removal) => !checked(removal))
      .map((removal) => `${path}:${source.getLineAndCharacterOfPosition(removal.node.getStart(source)).line + 1} rmSync(${removal.name})`);
  }

  it("finds no first-party removal of a run folder that skips the check", () => {
    const modules = readRecursiveSafe(SRC).filter((rel) => /\.(?:ts|mts)$/.test(rel) && !/\.test\.ts$|(?:^|\/)__fixtures__\//.test(rel));
    const holders = modules.filter((rel) => /\b(?:makeRunFolder|recordRunFolder)\(/.test(readFileSync(join(SRC, rel), "utf8")));
    // The census is not empty: the modules that hand run folders to children are read.
    expect(holders).toEqual(expect.arrayContaining(["cli/mutation-scan.ts", "client-install.ts", "mutation-workspace-runner.ts"]));
    expect(holders.flatMap((rel) => uncheckedRemovals(rel, readFileSync(join(SRC, rel), "utf8")))).toEqual([]);
  });

  it("flags an unchecked removal and passes a checked one, in the shapes the modules use", () => {
    const made = "function f() {\n  const workDir = makeRunFolder(prefix);\n  const cleanUp = () => rmSync(workDir, { recursive: true });\n}\n";
    expect(uncheckedRemovals("made.ts", made)).toEqual(["made.ts:3 rmSync(workDir)"]);
    expect(uncheckedRemovals("made.ts", made.replace("rmSync(workDir, { recursive: true })", "removeRunFolder(workDir)"))).toEqual([]);
    const recorded = "function g() {\n  const child = recordRunFolder(realpathSync(p));\n  try {} finally { if (runFolderIntact(child)) rmSync(child, {}); }\n  rmSync(child, {});\n}\n";
    expect(uncheckedRemovals("recorded.ts", recorded)).toEqual(["recorded.ts:4 rmSync(child)"]);
    const passed = "function h(root) {\n  recordRunFolder(root);\n  rmSync(root, {});\n}\nfunction other(root) { rmSync(root, {}); }\n";
    expect(uncheckedRemovals("passed.ts", passed)).toEqual(["passed.ts:3 rmSync(root)"]);
  });
});

// GitLab #2510 (item 3): what M8 writes into Stryker's work folder goes through replaceChildFile, which follows no link,
// whether or not a sandboxed child has run there before. The CLI's own rows run only in the heavy lane.
describe("M8's writes into Stryker's work folder follow no link (GitLab #2510)", () => {
  const WRITERS = ["redirectStrykerWritesOffTree", "runStryker", "bypassTs7InRedirectedConfig"];

  /** The plain writes in those functions, but for the one to the incremental store, which no child is given. */
  function plainWrites(text: string): string[] {
    const source = ts.createSourceFile("mutation-scan.ts", text, ts.ScriptTarget.Latest, true);
    const found: string[] = [];
    const writers = source.statements.filter((node): node is ts.FunctionDeclaration => ts.isFunctionDeclaration(node) && WRITERS.includes(node.name?.text ?? ""));
    expect(writers.map((writer) => writer.name!.text).sort()).toEqual([...WRITERS].sort());
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && /^(?:writeFileSync|appendFileSync|copyFileSync|cpSync)$/.test(node.expression.text)) {
        const to = node.arguments[/^c/.test(node.expression.text) ? 1 : 0]!.getText(source);
        if (to !== "stored") found.push(`${node.expression.text} to ${to}`);
      }
      ts.forEachChild(node, visit);
    };
    writers.forEach(visit);
    return found;
  }

  it("holds in the M8 CLI, and names a plain write put back", () => {
    const cli = readFileSync(fileURLToPath(new URL("./cli/mutation-scan.ts", import.meta.url)), "utf8");
    expect(plainWrites(cli)).toEqual([]);
    const back = cli.replace("replaceChildFile(workFolder, preload, ", "writeFileSync(preload, ").replace("replaceChildFile(root, staged, readFileSync(stored))", "copyFileSync(stored, staged)");
    expect(plainWrites(back)).toEqual(["copyFileSync to staged", "writeFileSync to preload"]);
  });
});

// GitLab #2520 (431-S4-1): a report a sandboxed run left is bound in its command receipt without the receipt opening the
// run's path, even when the report was refused for its size and a process the run left behind swaps it afterwards.
describe("the report a command receipt binds for a run (GitLab #2520)", () => {
  const receiptOf = (cwd: string, artifact: ReturnType<typeof retainedChildReport>) => createCommandExecutionReceipt({
    invocationId: "receipt-2520", command: { executable: "stryker", argv: ["run"], cwd }, target: { identity: "target-2520", value: {} },
    toolchain: [{ name: "StrykerJS", version: "9.6.1" }], configuration: { identity: "config-2520", value: {} },
    startedAt: "2026-12-04T00:00:00.000Z", finishedAt: "2026-12-04T00:00:01.000Z", outcome: { state: "exited", exitCode: 0, signal: null },
    stdout: "", stderr: "", artifacts: [artifact],
  });
  const sha = (text: string): string => createHash("sha256").update(text).digest("hex");

  // An oversize report, refused for its size, then swapped for `swap` before the receipt is made.
  function refusedThenSwapped(swap: (report: string, outside: string) => void): { run: string; artifact: ReturnType<typeof retainedChildReport>; retained: string; outside: string } {
    const { base, run, outside } = fresh();
    const report = join(run, "mutation.json");
    writeFileSync(report, "x".repeat(11));
    const retained = join(base, "harvey-owned", "raw-stryker.json");
    const artifact = retainedChildReport(run, report, () => retained, 10);
    rmSync(report);
    swap(report, outside);
    return { run, artifact, retained, outside };
  }

  it("binds Harvey's own note of a size refusal, so a link swapped in afterwards is never followed", () => {
    const { run, artifact, retained } = refusedThenSwapped((report, outside) => symlinkSync(outside, report));
    const receipt = receiptOf(run, artifact);
    expect(receipt.artifacts.map((entry) => entry.sha256)).not.toContain(sha("OUTSIDE-2448\n"));
    expect(receipt.artifacts.map((entry) => entry.path)).toEqual([retained]);
    expect(receipt.artifactFailures).toEqual([]);
    expect(artifact).toEqual({ role: "report", path: retained });
    expect(readFileSync(retained, "utf8")).toContain("is larger than 10 bytes");
  });

  it("never opens a FIFO swapped in afterwards", async () => {
    const { run, artifact, retained } = refusedThenSwapped((report) => expect(spawnSync("mkfifo", [report]).status).toBe(0));
    // A writer waits on the FIFO, so a receipt that opened it would hash these bytes rather than block.
    const writer = spawn("/bin/sh", ["-c", `printf FIFO-2520 > '${join(run, "mutation.json")}'`], { stdio: "ignore" });
    try {
      await new Promise((ready) => setTimeout(ready, 200));
      const receipt = receiptOf(run, artifact);
      expect(receipt.artifacts.map((entry) => entry.sha256)).not.toContain(sha("FIFO-2520"));
      expect(receipt.artifacts.map((entry) => entry.path)).toEqual([retained]);
      expect(readFileSync(retained, "utf8")).toContain("is larger than 10 bytes");
    } finally {
      writer.kill("SIGKILL");
    }
  });

  it("copies a report it may read, and records an absent report, a folder and a link as failures without opening them", () => {
    const { base, run, outside } = fresh();
    const readable = join(run, "readable.json");
    writeFileSync(readable, "{}");
    const copied = retainedChildReport(run, readable, () => join(base, "copy.json"));
    expect(copied).toEqual({ role: "report", path: join(base, "copy.json") });
    expect(readFileSync(copied.path, "utf8")).toBe("{}");
    mkdirSync(join(run, "folder.json"));
    symlinkSync(outside, join(run, "link.json"));
    const never = (): string => { throw new Error("no copy is made for a report that was not read"); };
    expect(retainedChildReport(run, join(run, "absent.json"), never)).toEqual({ role: "report", path: join(run, "absent.json"), unread: { reason: "missing", errorCode: "ENOENT" } });
    expect(retainedChildReport(run, join(run, "folder.json"), never)).toEqual({ role: "report", path: join(run, "folder.json"), unread: { reason: "unreadable", errorCode: "EISDIR" } });
    const link = retainedChildReport(run, join(run, "link.json"), never);
    expect(link).toEqual({ role: "report", path: join(run, "link.json"), unread: { reason: "unreadable" } });
    const receipt = receiptOf(run, link);
    expect(receipt.artifacts).toEqual([]);
    expect(receipt.artifactFailures).toEqual([{ role: "report", path: join(run, "link.json"), reason: "unreadable" }]);
  });
});

// 431-R2-1: the copy staged for Stryker holds what Stryker 9.6.1's project reader reads in place.
describe("Stryker's own file set (431-R2-1)", () => {
  function tree(): string {
    const { base } = fresh();
    const root = join(base, "app");
    for (const dir of ["src", "dist", "node_modules/x", ".next", "docs", "packages/lib/build", ".stryker-tmp", "reports/mutation"]) mkdirSync(join(root, dir), { recursive: true });
    for (const file of ["src/a.ts", "dist/cli.js", "node_modules/x/i.js", ".next/b.js", "docs/d.md", "packages/lib/build/index.js", "app.tsbuildinfo", "stryker.log", ".stryker-tmp/t", "reports/mutation/mutation.json", "reports/keep.txt"]) writeFileSync(join(root, file), "");
    return root;
  }
  const kept = (root: string, include: (path: string) => boolean): string[] =>
    ["src", "src/a.ts", "dist", "dist/cli.js", "node_modules", ".next", "docs", "docs/d.md", "packages/lib/build/index.js", "app.tsbuildinfo", "stryker.log", ".stryker-tmp", "reports/mutation/mutation.json", "reports/keep.txt"]
      .filter((path) => path.split("/").every((_, index, parts) => include(parts.slice(0, index + 1).join("/"))));

  it("keeps declared build output and leaves out what Stryker leaves out", () => {
    const root = tree();
    expect(kept(root, strykerProjectInclude(root, undefined))).toEqual(["src", "src/a.ts", "dist", "dist/cli.js", "docs", "docs/d.md", "packages/lib/build/index.js", "reports/keep.txt"]);
  });

  it("applies the config's ignorePatterns, negations included, and turns a deprecated files list into them", () => {
    const root = tree();
    // As in Stryker, `dist/**` also matches the folder itself (`dist/`), so the folder is left out whole.
    expect(kept(root, strykerProjectInclude(root, { ignorePatterns: ["docs", "dist/**"] }))).toEqual(["src", "src/a.ts", "packages/lib/build/index.js", "reports/keep.txt"]);
    expect(kept(root, strykerProjectInclude(root, { ignorePatterns: ["**", "!src/**"] }))).toEqual(["src", "src/a.ts"]);
    expect(kept(root, strykerProjectInclude(root, { files: ["src/**"] }))).toEqual(["src", "src/a.ts"]);
    expect(kept(root, strykerProjectInclude(root, { tempDirName: "docs", jsonReporter: { fileName: "reports/keep.txt" } }))).toEqual(["src", "src/a.ts", "dist", "dist/cli.js", "packages/lib/build/index.js", ".stryker-tmp", "reports/mutation/mutation.json"]);
  });
});

// 431-R1-1: Stryker runs from a copy whose node_modules folders are mirrors, so tool caches land in the copy.
describe("mirrorEveryNodeModules (431-R1-1)", () => {
  it("mirrors the root's and each package's node_modules as real folders, leaving tool caches and nested installs out", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["node_modules/vitest", "node_modules/.vite-temp", "node_modules/.vite", "node_modules/.cache", "packages/a/node_modules/zod", "packages/a/node_modules/zod/node_modules/inner"]) mkdirSync(join(source, dir), { recursive: true });
    const copy = join(base, "copy");
    mkdirSync(join(copy, "packages", "a"), { recursive: true });
    mirrorEveryNodeModules(source, copy);
    expect(lstatSync(join(copy, "node_modules")).isDirectory()).toBe(true);
    expect(lstatSync(join(copy, "node_modules", "vitest")).isSymbolicLink()).toBe(true);
    for (const cache of [".vite-temp", ".vite", ".cache"]) expect(() => lstatSync(join(copy, "node_modules", cache))).toThrow();
    expect(lstatSync(join(copy, "packages", "a", "node_modules")).isDirectory()).toBe(true);
    expect(lstatSync(join(copy, "packages", "a", "node_modules", "zod")).isSymbolicLink()).toBe(true);
  });

  // 239-R1-1, 239-S1-3: judged against the root, a root-linked member with its own node_modules gets a mirror in the
  // copy; judged per folder, the root mirror linked the member's node_modules to the client's own and the walk wrote there.
  it("mirrors a root-linked member's own node_modules in the copy, and a member's sibling link into the copy", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["node_modules", "packages/foo/node_modules/dep", "packages/core/node_modules/@repo", "packages/kit"]) mkdirSync(join(source, dir), { recursive: true });
    symlinkSync("../packages/foo", join(source, "node_modules", "foo"));
    symlinkSync("../../../kit", join(source, "packages", "core", "node_modules", "@repo", "kit"));
    const copy = join(base, "copy");
    for (const dir of ["packages/foo", "packages/core", "packages/kit"]) mkdirSync(join(copy, dir), { recursive: true });
    expect(mirrorEveryNodeModules(source, copy)).toEqual([]);
    expect(lstatSync(join(copy, "packages", "foo", "node_modules")).isDirectory()).toBe(true);
    expect(realpathSync(join(copy, "node_modules", "foo"))).toBe(realpathSync(join(copy, "packages", "foo")));
    expect(realpathSync(join(copy, "packages", "core", "node_modules", "@repo", "kit"))).toBe(realpathSync(join(copy, "packages", "kit")));
    expect(readNamesSafe(join(source, "packages", "foo", "node_modules"))).toEqual(["dep"]);
  });

  // 239-R1-2: a member's link to a sibling the copy left out still leads to the original source, and the caller hears of it.
  it("returns the root's and a member's unresolved workspace links by their paths from the root", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["node_modules", "packages/core/node_modules/@repo", "packages/kit"]) mkdirSync(join(source, dir), { recursive: true });
    symlinkSync("../packages/kit", join(source, "node_modules", "kit"));
    symlinkSync("../../../kit", join(source, "packages", "core", "node_modules", "@repo", "kit"));
    const copy = join(base, "copy");
    mkdirSync(join(copy, "packages", "core"), { recursive: true });
    expect(mirrorEveryNodeModules(source, copy).sort()).toEqual([join("node_modules", "kit"), join("packages", "core", "node_modules", "@repo", "kit")]);
  });

  // 260-R1-1, 260-R1-2: a mirror made in a left-out folder gave it a place in the copy, so a link to it read as staged,
  // depending on which the walk met first; and a link inside it was reported although nothing in the copy reaches it.
  it("neither mirrors nor enters a folder the copy left out, and reports each link to one, met before it or after", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["packages/a-web/node_modules", "packages/ui/node_modules/dep", "packages/web/node_modules", ".next/standalone/node_modules", ".next/standalone/shared"]) mkdirSync(join(source, dir), { recursive: true });
    for (const member of ["a-web", "web"]) symlinkSync("../../ui", join(source, "packages", member, "node_modules", "ui"));
    symlinkSync("../shared", join(source, ".next", "standalone", "node_modules", "shared"));
    const copy = join(base, "copy");
    for (const dir of ["packages/a-web", "packages/web"]) mkdirSync(join(copy, dir), { recursive: true });
    const mirrored: string[] = [];
    expect(mirrorEveryNodeModules(source, copy, mirrored).sort()).toEqual(["a-web", "web"].map((member) => join("packages", member, "node_modules", "ui")));
    expect(mirrored.sort()).toEqual(["a-web", "web"].map((member) => join(source, "packages", member, "node_modules")));
    expect(readNamesSafe(copy)).toEqual(["packages"]);
    expect(readNamesSafe(join(copy, "packages")).sort()).toEqual(["a-web", "web"]);
  });

  // 239-R2-2: judged against the root, a member's node_modules is no longer linked from the original, so one that is
  // itself a link must be mirrored by the walk or the member loses its packages.
  it("mirrors a node_modules that is a link to a folder, the root's and a member's, only when asked", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["installed/root-dep", "shared/member-dep", "packages/foo"]) mkdirSync(join(source, dir), { recursive: true });
    symlinkSync("installed", join(source, "node_modules"));
    symlinkSync("../../shared", join(source, "packages", "foo", "node_modules"));
    const asked = join(base, "asked");
    mkdirSync(join(asked, "packages", "foo"), { recursive: true });
    mirrorEveryNodeModules(source, asked, [], { linked: true });
    expect(lstatSync(join(asked, "node_modules")).isDirectory()).toBe(true);
    expect(lstatSync(join(asked, "node_modules", "root-dep")).isSymbolicLink()).toBe(true);
    expect(lstatSync(join(asked, "packages", "foo", "node_modules", "member-dep")).isSymbolicLink()).toBe(true);
    expect(existsSync(join(asked, "installed", "node_modules"))).toBe(false);
    const plain = join(base, "plain");
    mirrorEveryNodeModules(source, plain);
    expect(existsSync(join(plain, "node_modules"))).toBe(false);
  });

  // 239-R2-3: an unreadable node_modules is not in the source copy's record, so the caller is told of it by name.
  it("hands a node_modules it may not list to the caller's recorder, and throws without one", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["packages/locked/node_modules/dep", "open/node_modules/dep"]) mkdirSync(join(source, dir), { recursive: true });
    const locked = join(source, "packages", "locked", "node_modules");
    chmodSync(locked, 0o000);
    for (const copy of ["copy", "copy2"]) for (const dir of ["packages/locked", "open"]) mkdirSync(join(base, copy, dir), { recursive: true });
    const seen: string[] = [];
    try {
      mirrorEveryNodeModules(source, join(base, "copy"), [], { unreadable: (folder) => seen.push(folder) });
      expect(() => mirrorEveryNodeModules(source, join(base, "copy2"))).toThrow(/EACCES/);
    } finally {
      chmodSync(locked, 0o700);
    }
    expect(seen).toEqual([locked]);
    expect(lstatSync(join(base, "copy", "open", "node_modules", "dep")).isSymbolicLink()).toBe(true);
  });

  // 239-R3-1: one unreadable scope folder used to abandon the whole node_modules, so every package after it in name
  // order was missing from the copy, and the node_modules itself was named as the unreadable folder.
  it("skips only a scope folder it may not list, naming that folder, and mirrors the packages beside it", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["packages/foo/node_modules/@locked/pkg", "packages/foo/node_modules/dep"]) mkdirSync(join(source, dir), { recursive: true });
    const locked = join(source, "packages", "foo", "node_modules", "@locked");
    chmodSync(locked, 0o000);
    const seen: string[] = [];
    const copy = join(base, "copy");
    mkdirSync(join(copy, "packages", "foo"), { recursive: true });
    try {
      mirrorEveryNodeModules(source, copy, [], { unreadable: (folder) => seen.push(folder) });
    } finally {
      chmodSync(locked, 0o700);
    }
    expect(seen).toEqual([locked]);
    expect(lstatSync(join(copy, "packages", "foo", "node_modules", "dep")).isSymbolicLink()).toBe(true);
  });

  // 239-S3-1: this process is not sandboxed. Mirroring a member's link that leads outside the target would list that
  // folder and show its names to the sandboxed suite through the copy.
  // GitLab #3317: the root's link too, which was mirrored wherever it led and only then refused.
  it("never lists a node_modules link that leads outside the source, the root's or a member's, and hands it to the caller", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["elsewhere/private-name", "elsewhere/@scope/inner-name", "source/packages/foo", "source/packages/bar/node_modules/bar-dep"]) mkdirSync(join(base, dir), { recursive: true });
    symlinkSync(join(base, "elsewhere"), join(source, "packages", "foo", "node_modules"));
    symlinkSync(join(base, "elsewhere"), join(source, "node_modules"));
    const copy = join(base, "copy");
    for (const dir of ["packages/foo", "packages/bar"]) mkdirSync(join(copy, dir), { recursive: true });
    const outside: string[] = [];
    mirrorEveryNodeModules(source, copy, [], { linked: true, outside: (folder) => outside.push(folder) });
    expect(outside.sort()).toEqual([join(source, "node_modules"), join(source, "packages", "foo", "node_modules")]);
    expect(existsSync(join(copy, "node_modules"))).toBe(false);
    expect(existsSync(join(copy, "packages", "foo", "node_modules"))).toBe(false);
    expect(readRecursiveSafe(copy).join("\n")).not.toMatch(/private-name|inner-name/);
    expect(lstatSync(join(copy, "packages", "bar", "node_modules", "bar-dep")).isSymbolicLink()).toBe(true);
  });

  // GitLab #3315: a member that links back to the package under test, beside one that links to a sibling.
  it("points a member's link back to the root at the copy's root", () => {
    const { base } = fresh();
    const source = join(base, "source");
    const copy = join(base, "copy");
    for (const dir of ["packages/kit/node_modules", "packages/testkit/node_modules"]) mkdirSync(join(source, dir), { recursive: true });
    for (const dir of ["packages/kit", "packages/testkit"]) mkdirSync(join(copy, dir), { recursive: true });
    symlinkSync("../../testkit", join(source, "packages", "kit", "node_modules", "testkit"));
    symlinkSync("../../..", join(source, "packages", "testkit", "node_modules", "mylib"));
    expect(mirrorEveryNodeModules(source, copy)).toEqual([]);
    expect(realpathSync(join(copy, "packages", "testkit", "node_modules", "mylib"))).toBe(copy);
    expect(realpathSync(join(copy, "packages", "kit", "node_modules", "testkit", "node_modules", "mylib"))).toBe(copy);
  });

  // GitLab #3324: the root's folder and two members' in one run, before and after an ordinary package.
  it("finishes on a link pair in the root's and in a member's node_modules, and mirrors the packages beside it", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const folder of ["node_modules", "packages/a/node_modules", "packages/z/node_modules"]) {
      mkdirSync(join(source, folder, "dep"), { recursive: true });
      plantLinkPair(join(source, folder), join(source, "x"));
      mkdirSync(join(source, folder, "zod"));
    }
    const copy = join(base, "copy");
    for (const dir of ["x/k", "x/y", "packages/a", "packages/z"]) mkdirSync(join(copy, dir), { recursive: true });
    expect(finishes(() => mirrorEveryNodeModules(source, copy, [], { linked: true, outside: () => {} }))).toEqual([]);
    for (const folder of ["node_modules", "packages/a/node_modules", "packages/z/node_modules"]) {
      expect(realpathSync.native(join(copy, folder, "k"))).toBe(join(copy, "x", "k"));
      for (const name of ["dep", "zod"]) expect(lstatSync(join(copy, folder, name)).isSymbolicLink()).toBe(true);
    }
  });

  // 239-R4-1: the rule is the sandbox's own read boundary, not "inside the target". A target inside a larger workspace
  // may read the node_modules of the folders above it, and a caller whose suite is not sandboxed has no boundary to keep.
  it("mirrors a member link into what the sandbox opens, and every member link when the caller passes no boundary", () => {
    const { base } = fresh();
    const source = join(base, "workspace", "app");
    for (const dir of ["workspace/node_modules/hoisted-dep", "workspace/app/packages/foo", "workspace/app/packages/bar", "elsewhere/other-dep"]) mkdirSync(join(base, dir), { recursive: true });
    symlinkSync("../../../node_modules", join(source, "packages", "foo", "node_modules"));
    symlinkSync(join(base, "elsewhere"), join(source, "packages", "bar", "node_modules"));
    const outside: string[] = [];
    const sandboxed = join(base, "sandboxed");
    for (const copy of ["sandboxed", "open"]) for (const dir of ["packages/foo", "packages/bar"]) mkdirSync(join(base, copy, dir), { recursive: true });
    mirrorEveryNodeModules(source, sandboxed, [], { linked: true, outside: (folder) => outside.push(folder) });
    expect(lstatSync(join(sandboxed, "packages", "foo", "node_modules", "hoisted-dep")).isSymbolicLink()).toBe(true);
    expect(outside).toEqual([join(source, "packages", "bar", "node_modules")]);
    const open = join(base, "open");
    mirrorEveryNodeModules(source, open, [], { linked: true });
    expect(lstatSync(join(open, "packages", "bar", "node_modules", "other-dep")).isSymbolicLink()).toBe(true);
  });

  // 239-S4-1: a link whose chain passes through a folder with an absolute path over the system's limit still lists,
  // but its real path does not resolve. Judging it by its own path, which is inside the source, would mirror it.
  // 239-S5-1: Node's own resolver reads `<link>/..` as the link's parent folder, inside the source; the system follows
  // the link first, so a listing reads the parent of wherever it leads.
  it("judges a member's node_modules link by where the system follows it, not by its text", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["source/packages/foo", "source/vendor/node_modules", "elsewhere/inner", "elsewhere/private-name"]) mkdirSync(join(base, dir), { recursive: true });
    symlinkSync(join(base, "elsewhere", "inner"), join(source, "vendor", "node_modules", "hop"));
    symlinkSync("../../vendor/node_modules/hop/..", join(source, "packages", "foo", "node_modules"));
    symlinkSync("vendor/node_modules/hop/..", join(source, "node_modules"));
    for (const folder of ["node_modules", "packages/foo/node_modules"]) expect(readNamesSafe(join(source, folder))).toContain("private-name");
    const outside: string[] = [];
    const copy = join(base, "copy");
    mkdirSync(join(copy, "packages", "foo"), { recursive: true });
    mirrorEveryNodeModules(source, copy, [], { linked: true, outside: (folder) => outside.push(folder) });
    expect(outside.sort()).toEqual([join(source, "node_modules"), join(source, "packages", "foo", "node_modules")]);
    for (const folder of ["node_modules", "packages/foo/node_modules"]) expect(existsSync(join(copy, folder))).toBe(false);
  });

  // The path-length limit this needs is macOS's (1024 bytes); Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("treats a node_modules link whose real path does not resolve as outside, the root's and a member's", () => {
    const { base } = fresh();
    const source = join(base, "source");
    mkdirSync(join(source, "packages", "foo"), { recursive: true });
    mkdirSync(join(base, "elsewhere", "private-name"), { recursive: true });
    withOverlongPath(source, join(base, "elsewhere"), (via) => {
      symlinkSync(`../../${via}`, join(source, "packages", "foo", "node_modules"));
      symlinkSync(via, join(source, "node_modules"));
      expect(() => realpathSync(join(source, "packages", "foo", "node_modules"))).toThrow(/ENAMETOOLONG/);
      const outside: string[] = [];
      const copy = join(base, "copy");
      mkdirSync(join(copy, "packages", "foo"), { recursive: true });
      mirrorEveryNodeModules(source, copy, [], { linked: true, outside: (folder) => outside.push(folder) });
      expect(outside.sort()).toEqual([join(source, "node_modules"), join(source, "packages", "foo", "node_modules")]);
      for (const folder of ["node_modules", "packages/foo/node_modules"]) expect(existsSync(join(copy, folder))).toBe(false);
    });
  });

  // 239-R1-4: one folder the auditor may not list used to end the walk with EACCES and the stub check with no artifact.
  it("skips a folder it may not list", () => {
    const { base } = fresh();
    const source = join(base, "source");
    for (const dir of ["private", "open/node_modules/dep"]) mkdirSync(join(source, dir), { recursive: true });
    chmodSync(join(source, "private"), 0o000);
    const copy = join(base, "copy");
    mkdirSync(join(copy, "open"), { recursive: true });
    try {
      mirrorEveryNodeModules(source, copy);
    } finally {
      chmodSync(join(source, "private"), 0o700);
    }
    expect(lstatSync(join(copy, "open", "node_modules", "dep")).isSymbolicLink()).toBe(true);
  });
});

// GitLab #4259: which sources a second copy through a folder link would be wrong for.
describe("strykerMutates", () => {
  it("follows the configuration's positive mutate patterns, erring towards yes", () => {
    const mutates = strykerMutates("/tree", { mutate: ["apps/web/src/**/*.ts", "!apps/web/src/gen/**", "./lib/a.js:1-4", "/tree/abs/b.js", "app/[id]/route.ts"] });
    for (const path of ["apps/web/src/a.ts", "apps/web/src/gen/g.ts", "lib/a.js", "abs/b.js", "app/[id]/route.ts"]) expect(mutates(path), path).toBe(true);
    for (const path of ["shared/a.ts", "docs/n.md", "lib/b.js"]) expect(mutates(path), path).toBe(false);
  });

  it("uses Stryker's default patterns when the configuration names none", () => {
    const mutates = strykerMutates("/tree", undefined);
    expect([mutates("src/a.ts"), mutates("lib/b.js"), mutates("src/a.test.ts"), mutates("shared/a.ts")]).toEqual([true, true, false, false]);
  });

  it("names at most five left-out links", () => {
    const note = folderLinksLeftOutNote(["a", "b", "c", "d", "e", "f", "g"].map((path) => ({ path, why: "bound" })));
    const why = "(the folder links hold more files than Harvey copies in their place)";
    expect(note).toContain(`d ${why}, e ${why}, and 2 more.`);
  });
});

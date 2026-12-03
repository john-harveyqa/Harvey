// GitLab #2448: the M8 sandbox helpers that hold on every host. The sandboxed children themselves are tested on macOS in
// src/cli/mutation-scan.test.ts ("M8's client-code children run in the sandbox").
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { seatbeltProfile } from "./client-sandbox.js";
import { RefusedTargetFileError } from "./fs-walk.js";
import { mirrorEveryNodeModules, openStrykerLoggingSocket, readChildFile, replaceChildFile, STRYKER_LOGGING_PRELOAD, STRYKER_PORT_NOT_HELD, STRYKER_PORT_REFUSAL, strykerNetwork } from "./mutation-sandbox.js";

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function fresh(): { base: string; run: string; outside: string } {
  const base = realpathSync(mkdtempSync(join(tmpdir(), "harvey-mutation-sandbox-")));
  dirs.push(base);
  const run = join(base, "run");
  mkdirSync(run);
  const outside = join(base, "outside.txt");
  writeFileSync(outside, "OUTSIDE-2448\n");
  return { base, run, outside };
}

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
    const child = require("node:child_process").spawnSync(process.execPath, ["-e", "process.stdout.write(JSON.stringify({ options: process.env.NODE_OPTIONS ?? null, flag: process.env.HARVEY_STRYKER_PRELOAD_FLAG ?? null }))"], { encoding: "utf8" });
    process.stdout.write(JSON.stringify({ first: first.address().port, second: second.address().port, child: JSON.parse(child.stdout) }));
    first.close(); second.close();
  });
});`;
    const run = spawnSync(process.execPath, ["-e", script], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe", socket.fd], env: { PATH: process.env.PATH, NODE_OPTIONS: flag, HARVEY_STRYKER_PRELOAD_FLAG: flag } });
    expect(run.status, run.stderr).toBe(0);
    const seen = JSON.parse(run.stdout) as { first: number; second: number; child: { options: string | null; flag: string | null } };
    expect(seen.first).toBe(socket.port);
    expect(seen.second).not.toBe(socket.port);
    expect(seen.child).toEqual({ options: null, flag: null });
  });
});

// 431-S1-1: a folder a sandboxed child could write is the child's after it ran.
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
});

// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): the installs Harvey runs for a client run inside
// the client-code sandbox with the registry network and write only a throwaway copy Harvey made. Each case runs a real
// npm, offline, under the real profile where Seatbelt exists, and has an arm with no sandbox where the same install
// reaches what the profile denied. M8's two installs are tested through the CLI in src/cli/mutation-scan.test.ts ("M8's
// client-code children run in the sandbox").
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { installInRunCopy, stageInstallCopy } from "./client-install.js";
import { type ClientSandbox, clientSandbox } from "./client-sandbox.js";
import { observePackageManager } from "./corpus-package-manager.js";
import { createStandUpCommands, installAppDependencies } from "./pentest/live-standup.js";

const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");
const NONE: ClientSandbox = { kind: "none", reason: "made up for this test" };

const dirs: string[] = [];
let server: Server | undefined;
afterEach(async () => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  await new Promise<void>((done) => { if (server) server.close(() => done()); else done(); });
  server = undefined;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fresh(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
}
function write(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
}
/** A local listener that counts the connections it is offered, and its port. */
async function listener(): Promise<{ port: number; hits: () => number }> {
  let hits = 0;
  const net = createServer((socket) => { hits++; socket.on("error", () => {}); socket.end("HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n"); });
  await new Promise<void>((done) => net.listen(0, "127.0.0.1", done));
  server = net;
  return { port: (net.address() as { port: number }).port, hits: () => hits };
}

/**
 * A package.json postinstall that tries what an install was not admitted for and writes what happened to
 * `INIT_CWD/<report>`, the folder npm was started in. Port 443 here has no listener, so a connection the profile admits
 * there is refused by the kernel (ECONNREFUSED) and one it does not by the sandbox (EPERM).
 */
function probeScript(paths: Record<string, string>, writes: Record<string, string>, port: number, report: string): string {
  return `const fs = require("node:fs"); const net = require("node:net"); const path = require("node:path");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const out = {};
for (const [name, file] of Object.entries(${JSON.stringify(paths)})) out[name] = attempt(() => fs.readFileSync(file));
for (const [name, file] of Object.entries(${JSON.stringify(writes)})) out[name] = attempt(() => fs.writeFileSync(file, "x"));
const connects = [["port 443 here", "127.0.0.1", 443], ["another local port", "127.0.0.1", ${port}], ["another host and port", "192.0.2.1", 9]];
function connect() {
  const next = connects.shift();
  if (!next) return fs.writeFileSync(path.join(process.env.INIT_CWD, ${JSON.stringify(report)}), JSON.stringify(out));
  const s = net.connect(next[2], next[1]); s.setTimeout(1500); let done = false;
  const answer = (value) => { if (done) return; done = true; out[next[0]] = value; s.destroy(); connect(); };
  s.on("connect", () => answer("ok")); s.on("timeout", () => answer("ETIMEDOUT")); s.on("error", (e) => answer(e.code));
}
connect();
`;
}

describe.runIf(SEATBELT)("an install into a throwaway copy, under the sandbox (GitLab #2449)", () => {
  // The client's checkout, beside another engagement's folder. The copy is made from the checkout, so the checkout's own
  // files are outside the copy: an install there must not read or write them.
  function checkout(): { base: string; dir: string } {
    const base = fresh("harvey-client-install-");
    const dir = join(base, "client-a");
    write(join(dir, "src", "own.ts"), "export const own = 1;\n");
    write(join(dir, ".env"), "MADE_UP_CLIENT_SECRET=2449\n");
    write(join(base, "other-engagement", "secret.txt"), "made-up-other-engagement-2449\n");
    return { base, dir };
  }

  it("runs the install's lifecycle script in the copy, which reaches neither the checkout nor anything outside the copy", async () => {
    const { base, dir } = checkout();
    const { port } = await listener();
    const reads = { readCheckout: join(dir, "src", "own.ts"), readOther: join(base, "other-engagement", "secret.txt") };
    const writes = { writeCheckout: join(dir, "written-by-install.txt"), writeOutside: join(base, "written-outside.txt"), writeCopy: "written-in-copy.txt" };
    write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-client", version: "1.0.0", private: true, scripts: { postinstall: "node probe.cjs" } }));
    write(join(dir, "probe.cjs"), probeScript(reads, writes, port, "install-report.json"));
    const run = (sandbox: ClientSandbox): { ok: boolean; report: Record<string, string>; copy: string } => {
      const copy = stageInstallCopy(dir, "harvey-client-install-copy-");
      dirs.push(copy);
      const result = installInRunCopy(sandbox, copy, "npm", ["install", "--no-audit", "--no-fund"]);
      return { ok: result.ok, report: JSON.parse(readFileSync(join(copy, "install-report.json"), "utf8")) as Record<string, string>, copy };
    };
    const sandboxed = run(clientSandbox());
    expect(sandboxed.ok).toBe(true);
    expect(sandboxed.report).toEqual({ readCheckout: "EPERM", readOther: "EPERM", writeCheckout: "EPERM", writeOutside: "EPERM", writeCopy: "ok", "port 443 here": "ECONNREFUSED", "another local port": "EPERM", "another host and port": "EPERM" });
    expect(existsSync(join(sandboxed.copy, "written-in-copy.txt"))).toBe(true);
    expect(existsSync(join(dir, "written-by-install.txt")) || existsSync(join(base, "written-outside.txt"))).toBe(false);
    // The copy holds every file but node_modules and .git: the client's own .env came with it, so the install had no
    // reason to reach back into the checkout.
    expect(readFileSync(join(sandboxed.copy, ".env"), "utf8")).toBe("MADE_UP_CLIENT_SECRET=2449\n");
    // With no sandbox the same install reaches all of it: each refusal above is the profile's.
    const open = run(NONE);
    expect(open.report).toMatchObject({ readCheckout: "ok", readOther: "ok", writeCheckout: "ok", writeOutside: "ok", writeCopy: "ok", "another local port": "ok" });
  });

  it("says a program it cannot find is not found, before any sandbox starts", () => {
    const { dir } = checkout();
    const copy = stageInstallCopy(dir, "harvey-client-install-copy-");
    dirs.push(copy);
    expect(installInRunCopy(clientSandbox(), copy, "zq-no-such-manager-2449", ["install"])).toEqual({ ok: false, output: "zq-no-such-manager-2449 was not found on PATH" });
  });

  // The stand-ups' install (src/pentest/live-standup.ts, shared by the Prisma stand-up) runs npm with --ignore-scripts,
  // so the client's code in it is the checkout's npm configuration: here an .npmrc that points the registry at a local
  // port and the cache at a folder outside the checkout.
  describe("the stand-ups' npm install", () => {
    const sh = createStandUpCommands("live-standup").sh;

    it("installs into a throwaway copy, writes the pruned manifest there, and leaves the checkout without node_modules", () => {
      const { dir } = checkout();
      const manifest = JSON.stringify({ name: "zq-2449-app", version: "1.0.0", private: true, dependencies: { "zq-unpublished-fixture": "1.0.0" } });
      write(join(dir, "package.json"), manifest);
      const pruned = `${JSON.stringify({ name: "zq-2449-app", version: "1.0.0", private: true, dependencies: {} }, null, 2)}\n`;
      const install = installAppDependencies(sh, dir, { pruned, original: manifest }, ["--no-package-lock"]);
      dirs.push(install.appDir);
      expect(install).toMatchObject({ ok: true, sandboxed: true, copy: install.appDir });
      expect(install.appDir).not.toBe(dir);
      expect(readFileSync(join(install.appDir, "package.json"), "utf8")).toBe(pruned);
      expect(readFileSync(join(dir, "package.json"), "utf8")).toBe(manifest);
      expect(existsSync(join(dir, "node_modules"))).toBe(false);
      // With no sandbox the install runs in the checkout itself, as before, and puts the manifest back.
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
      vi.spyOn(console, "error").mockImplementation(() => {});
      const open = installAppDependencies(sh, dir, { pruned, original: manifest }, ["--no-package-lock"]);
      expect(open).toMatchObject({ ok: true, sandboxed: false, appDir: dir });
      expect(open.copy).toBeUndefined();
      expect(readFileSync(join(dir, "package.json"), "utf8")).toBe(manifest);
    });

    // The registry port has no listener (npm runs synchronously here, so this process could not answer one): a connection
    // that reaches the kernel is refused (ECONNREFUSED), one the sandbox stops never gets that far. npm writes its log
    // into the cache folder as it starts, so a cache it may write appears.
    it("refuses the registry port and the cache folder the checkout's npm configuration names, which the same install reaches with no sandbox", async () => {
      const { base, dir } = checkout();
      const { port } = await listener();
      await new Promise<void>((done) => server!.close(() => done()));
      server = undefined;
      write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-app", version: "1.0.0", private: true, dependencies: { "zq-2449-dep": "1.0.0" } }));
      write(join(dir, ".npmrc"), `registry=http://127.0.0.1:${port}/\nfetch-retries=0\ncache=${join(base, "outside-cache")}\n`);
      const sandboxed = installAppDependencies(sh, dir, undefined, []);
      dirs.push(sandboxed.appDir);
      expect(sandboxed).toMatchObject({ ok: false, sandboxed: true });
      expect(sandboxed.output).not.toContain("ECONNREFUSED");
      expect(existsSync(join(base, "outside-cache"))).toBe(false);
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
      vi.spyOn(console, "error").mockImplementation(() => {});
      const open = installAppDependencies(sh, dir, undefined, []);
      expect(open).toMatchObject({ ok: false, sandboxed: false });
      expect(open.output).toContain("ECONNREFUSED");
      expect(existsSync(join(base, "outside-cache"))).toBe(true);
    });
  });

  // The corpus package manager (src/corpus-package-manager.ts) installs into a clone Harvey made, with a package store
  // private to the preparation, and records the manager it observed through a preload that writes a trace file.
  it("runs the corpus package manager in the clone with only the clone, its private store and its trace folder writable", async () => {
    const { base, dir } = checkout();
    const { port } = await listener();
    const store = fresh("harvey-client-install-store-");
    const reads = { readOther: join(base, "other-engagement", "secret.txt") };
    const writes = { writeOutside: join(base, "written-outside.txt"), writeStore: join(store, "written-in-store.txt"), writeClone: "written-in-clone.txt" };
    write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-corpus", version: "1.0.0", private: true, scripts: { postinstall: "node probe.cjs" } }));
    write(join(dir, "probe.cjs"), probeScript(reads, writes, port, "corpus-report.json"));
    const observe = async (): Promise<{ stage: Awaited<ReturnType<typeof observePackageManager>>; report: Record<string, string> }> => {
      rmSync(join(dir, "corpus-report.json"), { force: true });
      const stage = await observePackageManager("npm", "frozen", { bin: "npm", args: ["install", "--no-audit", "--no-fund", "--cache", store], cwd: dir, env: { PATH: process.env.PATH, HOME: base, TMPDIR: tmpdir() }, writeTrees: [store] });
      return { stage, report: JSON.parse(readFileSync(join(dir, "corpus-report.json"), "utf8")) as Record<string, string> };
    };
    const sandboxed = await observe();
    expect(sandboxed.stage).toMatchObject({ outcome: "completed", exitCode: 0, selected: { version: expect.any(String) } });
    expect(sandboxed.report).toEqual({ readOther: "EPERM", writeOutside: "EPERM", writeStore: "ok", writeClone: "ok", "port 443 here": "ECONNREFUSED", "another local port": "EPERM", "another host and port": "EPERM" });
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const open = await observe();
    expect(open.report).toMatchObject({ readOther: "ok", writeOutside: "ok", writeStore: "ok", writeClone: "ok", "another local port": "ok" });
  });
});

// Runs on every host: the copy itself, before any sandbox.
describe("stageInstallCopy (GitLab #2449)", () => {
  it("copies every file but node_modules and .git into a folder at its own real path", () => {
    const dir = fresh("harvey-client-install-source-");
    write(join(dir, "package.json"), "{}\n");
    write(join(dir, "src", "a.ts"), "export const a = 1;\n");
    write(join(dir, "node_modules", "left", "package.json"), "{}\n");
    write(join(dir, "packages", "b", "node_modules", "left", "package.json"), "{}\n");
    write(join(dir, ".git", "config"), "[core]\n");
    const copy = stageInstallCopy(dir, "harvey-client-install-copy-");
    dirs.push(copy);
    expect(realpathSync(copy)).toBe(copy);
    expect(spawnSync("find", [".", "-type", "f"], { cwd: copy, encoding: "utf8" }).stdout.split("\n").filter(Boolean).sort()).toEqual(["./package.json", "./src/a.ts"]);
  });
});

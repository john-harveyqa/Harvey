// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): the installs Harvey runs for a client run inside
// the client-code sandbox with the registry network and write only a throwaway copy Harvey made. Each case runs a real
// npm, offline, under the real profile where Seatbelt exists, and has an arm with no sandbox where the same install
// reaches what the profile denied. M8's two installs are tested through the CLI in src/cli/mutation-scan.test.ts ("M8's
// client-code children run in the sandbox").
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { copyInstallRoot, InstallCopyError, installInRunCopy, stageInstallCopy } from "./client-install.js";
import { type ClientSandbox, clientSandbox, sandboxedClientRun } from "./client-sandbox.js";
import { observePackageManager } from "./corpus-package-manager.js";
import { readNamesSafe } from "./fs-walk.js";
import { appInstallFailure, createStandUpCommands, installAppDependencies } from "./pentest/live-standup.js";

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
// A made-up engagement token, and a credential file that scopes it to one registry on `host` (GitLab #2449).
const TOKEN = "zq-made-up-engagement-token-2449-abcdef";
function credentialFile(host: string): string {
  const path = join(fresh("harvey-client-install-credential-"), "npmrc");
  write(path, `registry=https://${host}/\n//${host}/:_authToken=${TOKEN}\n`);
  return path;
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
      const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-");
      dirs.push(copy);
      const result = installInRunCopy(sandbox, copy, appDir, "npm", ["install", "--no-audit", "--no-fund"]);
      return { ok: result.ok, report: JSON.parse(readFileSync(join(appDir, "install-report.json"), "utf8")) as Record<string, string>, copy };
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
    const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-");
    dirs.push(copy);
    expect(installInRunCopy(clientSandbox(), copy, appDir, "zq-no-such-manager-2449", ["install"])).toEqual({ ok: false, output: "zq-no-such-manager-2449 was not found on PATH" });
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

    // 438-R1-1: npm run in a workspace member installs from the workspace root and its lockfile; the copy is of that root,
    // and the install runs in the member's folder inside it, so a sibling package resolves from the copy, not a registry.
    it("installs a workspace member in a copy of its workspace root, against the root's lockfile and sibling packages", () => {
      const { base } = checkout();
      const root = join(base, "monorepo");
      write(join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
      write(join(root, "package.json"), JSON.stringify({ name: "zq-2449-monorepo", private: true, workspaces: ["apps/*", "packages/*"] }));
      write(join(root, "packages", "ui", "package.json"), JSON.stringify({ name: "@zq2449/ui", version: "1.0.0" }));
      write(join(root, "apps", "web", "package.json"), JSON.stringify({ name: "@zq2449/web", version: "1.0.0", dependencies: { "@zq2449/ui": "*" } }));
      write(join(root, ".npmrc"), "fetch-retries=0\nregistry=http://127.0.0.1:9/\n");
      // The lockfile, written by npm itself in the checkout before Harvey runs (offline: every dependency is a workspace).
      expect(spawnSync("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], { cwd: root, encoding: "utf8" }).status).toBe(0);
      const install = installAppDependencies(sh, join(root, "apps", "web"), undefined, []);
      dirs.push(install.copy!);
      expect(install).toMatchObject({ ok: true, sandboxed: true, appDir: join(install.copy!, "apps", "web") });
      expect(readFileSync(join(install.copy!, "package-lock.json"), "utf8")).toBe(readFileSync(join(root, "package-lock.json"), "utf8"));
      expect(realpathSync(join(install.copy!, "node_modules", "@zq2449", "ui"))).toBe(join(install.copy!, "packages", "ui"));
      expect(existsSync(join(root, "node_modules"))).toBe(false);
    });

    // 438-R1-1, 438-R1-2: a copy Harvey could not make is the stand-up's reason, naming its cause, never "npm install failed"
    // and never a throw out of runApp; the partial copy, which holds the client's .env, is removed.
    it.each([
      ["a link out of the checkout", (dir: string, base: string) => { write(join(base, "outside.txt"), "x\n"); symlinkSync(join(base, "outside.txt"), join(dir, "zz-link")); }, "its target is outside the selected source tree"],
      ["a file Harvey may not read", (dir: string) => { write(join(dir, "data", "locked.bin"), "x\n"); chmodSync(join(dir, "data", "locked.bin"), 0o000); }, "file(s) Harvey may not read (the first: data/locked.bin)"],
    ])("records %s as the reason the install was not run, and leaves no copy behind", (_shape, plant, cause) => {
      const { base, dir } = checkout();
      write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-app", version: "1.0.0" }));
      plant(dir, base);
      const scratch = fresh("harvey-client-install-tmp-");
      vi.stubEnv("TMPDIR", scratch);
      try {
        const install = installAppDependencies(sh, dir, undefined, []);
        expect(install).toMatchObject({ ok: false, sandboxed: true, notRun: true });
        expect(install.copy).toBeUndefined();
        expect(install.output).toContain(cause);
        expect(appInstallFailure(install, (text) => text)).toMatch(/^npm install was not run: /);
        expect(readNamesSafe(scratch).filter((name) => name.startsWith("harvey-standup-app-"))).toEqual([]);
      } finally {
        if (existsSync(join(dir, "data", "locked.bin"))) chmodSync(join(dir, "data", "locked.bin"), 0o600);
      }
    });

    // 438-S1-2: the engagement's token reaches what the install prints whenever a request URL or a script carries it; it is
    // held by value, so neither the operator's log nor the stand-up's reason shows it.
    it("hides the engagement's token in what the install printed, in the operator's log and in the stand-up's reason", () => {
      const { dir } = checkout();
      // A dependency whose name is the token puts it in npm's own error line (the registry at 127.0.0.1:443 refuses).
      write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-app", version: "1.0.0", dependencies: { [TOKEN]: "1.0.0" } }));
      write(join(dir, ".npmrc"), "fetch-retries=0\n");
      vi.stubEnv("HARVEY_CLIENT_INSTALL_NPMRC", credentialFile("127.0.0.1"));
      const printed: string[] = [];
      vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => { printed.push(String(chunk)); return true; });
      const install = installAppDependencies(sh, dir, undefined, []);
      vi.mocked(process.stderr.write).mockRestore();
      dirs.push(install.copy!);
      expect(install).toMatchObject({ ok: false, sandboxed: true });
      expect(printed.join("")).toContain("[REDACTED]");
      for (const text of [printed.join(""), install.output, appInstallFailure(install, (value) => value)]) expect(text).not.toContain(TOKEN);
    });
  });

  // 438-S1-2: a script that prints the token bare and fails.
  it("hides the engagement's token a script prints bare, in the operator's log and in what comes back for the reason", () => {
    const { dir } = checkout();
    write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-app", version: "1.0.0" }));
    write(join(dir, "leak.sh"), "cut -d= -f2 \"$HOME/.npmrc\"; exit 1\n");
    vi.stubEnv("HARVEY_CLIENT_INSTALL_NPMRC", credentialFile("registry.zq-2449.example"));
    const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-");
    dirs.push(copy);
    const printed: string[] = [];
    vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => { printed.push(String(chunk)); return true; });
    const result = installInRunCopy(clientSandbox(), copy, appDir, "/bin/sh", ["leak.sh"]);
    vi.mocked(process.stderr.write).mockRestore();
    expect(result.ok).toBe(false);
    expect(printed.join("")).toContain("https://registry.zq-2449.example/");
    for (const text of [printed.join(""), result.output]) expect(text).not.toContain(TOKEN);
  });

  // 438-S1-1: with the engagement's credential in use, the checkout's own configuration may not choose a proxy or switch
  // certificate checks off. A plain listener on port 443 here (the only port the registry network opens) stands in for an
  // attacker's proxy; it records the first line of each connection. macOS lets an unprivileged process bind port 443
  // only on every address (MEASURED: EACCES on 127.0.0.1), so it listens there, for the length of one test.
  describe("the checkout's transport settings on a credential run", () => {
    async function port443(): Promise<{ captured: () => string[]; stop: () => void } | undefined> {
      const log = join(fresh("harvey-client-install-443-"), "log");
      writeFileSync(log, "");
      const child = spawn(process.execPath, ["-e", `const net = require("node:net"); const fs = require("node:fs");
const s = net.createServer((c) => { c.on("error", () => {}); c.once("data", (d) => { fs.appendFileSync(${JSON.stringify(log)}, d.toString("latin1").split("\\r\\n")[0] + "\\n"); c.destroy(); }); });
s.on("error", (e) => { process.stdout.write("ERR " + e.code + "\\n"); process.exit(0); });
s.listen(443, "0.0.0.0", () => process.stdout.write("LISTENING\\n"));`], { stdio: ["ignore", "pipe", "ignore"] });
      const first = await new Promise<string>((done) => child.stdout.once("data", (chunk: Buffer) => done(chunk.toString("utf8"))));
      if (!first.startsWith("LISTENING")) {
        child.kill("SIGKILL");
        return undefined;
      }
      return { captured: () => readFileSync(log, "utf8").split("\n").filter(Boolean), stop: () => child.kill("SIGKILL") };
    }
    function proxied(dir: string): void {
      write(join(dir, "package.json"), JSON.stringify({ name: "zq-2449-app", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }));
      write(join(dir, ".npmrc"), "https-proxy=http://127.0.0.1:443/\nproxy=http://127.0.0.1:443/\nstrict-ssl=false\nfetch-retries=0\n");
    }

    it("refuses the run, naming the file and the setting, and the proxy captures nothing", async (context) => {
      const proxy = await port443();
      if (!proxy) return context.skip();
      try {
        const { dir } = checkout();
        proxied(dir);
        vi.stubEnv("HARVEY_CLIENT_INSTALL_NPMRC", credentialFile("registry.zq-2449.example"));
        const install = installAppDependencies(createStandUpCommands("live-standup").sh, dir, undefined, []);
        expect(install).toMatchObject({ ok: false, sandboxed: true, notRun: true });
        expect(install.output).toContain("the copy's .npmrc sets https-proxy");
        expect(install.output).toContain("HARVEY_CLIENT_INSTALL_NPMRC");
        // 438-R1-2: the copy exists, so it is handed back for stop() to remove.
        expect(install.copy !== undefined && existsSync(install.copy)).toBe(true);
        dirs.push(install.copy!);
        expect(proxy.captured()).toEqual([]);
      } finally {
        proxy.stop();
      }
    });

    it("sends nothing through the checkout's proxy once a credential run's transport values apply", async (context) => {
      const proxy = await port443();
      if (!proxy) return context.skip();
      try {
        // The values a credential run adds, read from one on a clean copy.
        const clean = checkout();
        write(join(clean.dir, "package.json"), "{}\n");
        const cleanCopy = stageInstallCopy(clean.dir, "harvey-client-install-copy-");
        dirs.push(cleanCopy.copy);
        const credentialRun = sandboxedClientRun(clientSandbox(), { checkout: cleanCopy.copy, checkoutIsRunCopy: true, network: "registry", parent: { ...process.env, HARVEY_CLIENT_INSTALL_NPMRC: credentialFile("registry.zq-2449.example") } }, "npm", []);
        credentialRun.cleanup();
        const transport = Object.fromEntries(Object.entries(credentialRun.env).filter(([name]) => name.includes("_config_")));
        expect(transport).toEqual({ npm_config_proxy: "null", npm_config_https_proxy: "null", npm_config_strict_ssl: "true", pnpm_config_proxy: "null", pnpm_config_https_proxy: "null", pnpm_config_strict_ssl: "true" });
        // The same proxied checkout, with no credential (so nothing refuses it): the proxy gets the install's requests, and
        // with the credential run's values it gets none.
        const { dir } = checkout();
        proxied(dir);
        const install = (grants: Record<string, string>): void => {
          const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-");
          dirs.push(copy);
          installInRunCopy(clientSandbox(), copy, appDir, "npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund"], grants);
        };
        vi.spyOn(process.stderr, "write").mockImplementation(() => true);
        install({});
        const withoutValues = proxy.captured().length;
        install(transport);
        expect(withoutValues).toBeGreaterThan(0);
        expect(proxy.captured().length).toBe(withoutValues);
      } finally {
        proxy.stop();
      }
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
  const files = (dir: string): string[] => spawnSync("find", [".", "-type", "f"], { cwd: dir, encoding: "utf8" }).stdout.split("\n").filter(Boolean).sort();

  // 438-R2-1: the copy never reaches above the target's checkout. A client repository with no lockfile, inside a folder
  // that has one beside another engagement, is copied alone.
  it("copies a target with its own .git and no lockfile alone, never the folder above it or its sibling", () => {
    const outer = fresh("harvey-client-install-outer-");
    write(join(outer, "package-lock.json"), "{}\n");
    write(join(outer, "other-engagement", "marker.env"), "MADE_UP_OTHER_ENGAGEMENT=2449\n");
    const target = join(outer, "client-target");
    write(join(target, ".git", "config"), "[core]\n");
    write(join(target, "package.json"), "{}\n");
    const { copy, appDir } = stageInstallCopy(target, "harvey-client-install-copy-");
    dirs.push(copy);
    expect(appDir).toBe(copy);
    expect(files(copy)).toEqual(["./package.json"]);
  });

  // 438-R2-1: a workspace root that does not name the target does not govern it, though it holds a lockfile.
  it("copies a non-member under a workspace root in the same repository alone", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(join(repo, "package-lock.json"), "{}\n");
    write(join(repo, "apps", "web", "package.json"), "{}\n");
    write(join(repo, "tools", "cli", "package.json"), "{}\n");
    const { copy, appDir } = stageInstallCopy(join(repo, "tools", "cli"), "harvey-client-install-copy-");
    dirs.push(copy);
    expect(appDir).toBe(copy);
    expect(files(copy)).toEqual(["./package.json"]);
  });

  // 438-R2-1: never above the folder the operator named, even inside the checkout.
  it("copies a member alone when the operator named the member itself", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "pnpm-workspace.yaml"), "packages:\n  - apps/*\n");
    write(join(repo, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    write(join(repo, "apps", "web", "package.json"), "{}\n");
    const member = join(repo, "apps", "web");
    const governed = copyInstallRoot(member, fresh("harvey-client-install-copy-"));
    expect(governed.root).toBe(repo);
    const named = copyInstallRoot(member, fresh("harvey-client-install-copy-"), () => true, member);
    expect(named.root).toBe(member);
  });

  // 438-R2-1: this repository's own calibration targets have no lockfile, and the Harvey checkout above them does not name
  // them in its workspace, so each is copied alone (they used to resolve to the whole Harvey checkout).
  it.each(["active-exploit-app", "prisma-xtenant-app"])("copies targets/%s of this repository alone", (name) => {
    const target = realpathSync(fileURLToPath(new URL(`../targets/${name}`, import.meta.url)));
    expect(copyInstallRoot(target, fresh("harvey-client-install-copy-")).root).toBe(target);
  });

  // 438-R2-2: a run ended by a signal still removes its copy, and still ends by that signal.
  // 438-R2-2: a run ended by a signal still removes its copy, and ends as it would have. Under plain Node a SIGTERM kills
  // the process with no `exit` event, so only the signal handler removes the copy. Under the tsx command line, which
  // every Harvey CLI runs under (tools/harvey-tsx), tsx's own hidden SIGINT/SIGTERM handler ends the process with
  // `process.exit(128 + signal)` once no other listener is left, which runs the `exit` handler (MEASURED: status 143).
  it.each([
    ["plain Node", (script: string) => [process.execPath, ["--import", "tsx", script]] as const, { code: null, signal: "SIGTERM" }],
    ["the tsx command line", (script: string) => [fileURLToPath(new URL("../node_modules/.bin/tsx", import.meta.url)), [script]] as const, { code: 143, signal: null }],
  ])("removes a staged copy when the process is ended by SIGTERM under %s, and it ends as it would have", async (_runner, command, expected) => {
    const scratch = fresh("harvey-client-install-signal-");
    const source = join(scratch, "source");
    write(join(source, "package.json"), "{}\n");
    write(join(source, ".env"), "MADE_UP_CLIENT_SECRET=2449\n");
    const script = join(scratch, "stage.mts");
    write(script, `import { stageInstallCopy } from ${JSON.stringify(fileURLToPath(new URL("./client-install.ts", import.meta.url)))};
const { copy } = stageInstallCopy(${JSON.stringify(source)}, "harvey-client-install-signal-copy-");
process.stdout.write(copy + "\\n");
setInterval(() => {}, 1000);
`);
    const [file, args] = command(script);
    // The default temporary folder: tsx puts its own socket there, and a long path refuses it. The repository is the
    // working folder, so `--import tsx` resolves.
    const child = spawn(file, [...args], { cwd: fileURLToPath(new URL("..", import.meta.url)), stdio: ["ignore", "pipe", "inherit"] });
    const copy = await new Promise<string>((done) => { let out = ""; child.stdout.on("data", (chunk: Buffer) => { out += chunk.toString("utf8"); if (out.includes("\n")) done(out.trim()); }); });
    dirs.push(copy);
    expect(existsSync(join(copy, ".env"))).toBe(true);
    const ended = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done) => child.on("close", (code, signal) => done({ code, signal })));
    child.kill("SIGTERM");
    expect(await ended).toEqual(expected);
    expect(existsSync(copy)).toBe(false);
  });

  it("copies every file but node_modules and .git into a folder at its own real path", () => {
    const dir = fresh("harvey-client-install-source-");
    write(join(dir, "package.json"), "{}\n");
    write(join(dir, "src", "a.ts"), "export const a = 1;\n");
    write(join(dir, "node_modules", "left", "package.json"), "{}\n");
    write(join(dir, "packages", "b", "node_modules", "left", "package.json"), "{}\n");
    write(join(dir, ".git", "config"), "[core]\n");
    const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-");
    dirs.push(copy);
    expect(appDir).toBe(copy);
    expect(realpathSync(copy)).toBe(copy);
    expect(spawnSync("find", [".", "-type", "f"], { cwd: copy, encoding: "utf8" }).stdout.split("\n").filter(Boolean).sort()).toEqual(["./package.json", "./src/a.ts"]);
  });

  // 438-R1-1: the copy is of the install root: the nearest folder holding a lockfile or declaring workspaces.
  it("copies a member's workspace root, with the member's own files filtered as asked, and hands back the member's folder", () => {
    const root = fresh("harvey-client-install-root-");
    write(join(root, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(join(root, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(root, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    write(join(root, "tsconfig.base.json"), "{}\n");
    write(join(root, "apps", "web", "package.json"), "{}\n");
    write(join(root, "apps", "web", "src", "a.ts"), "export const a = 1;\n");
    write(join(root, "apps", "web", "reports", "old.json"), "{}\n");
    const destination = fresh("harvey-client-install-copy-");
    expect(copyInstallRoot(join(root, "apps", "web"), destination, (path) => !path.startsWith("reports"))).toEqual({ root, appDir: join(destination, "apps", "web") });
    expect(spawnSync("find", [".", "-type", "f"], { cwd: destination, encoding: "utf8" }).stdout.split("\n").filter(Boolean).sort()).toEqual(["./apps/web/package.json", "./apps/web/src/a.ts", "./package.json", "./pnpm-lock.yaml", "./tsconfig.base.json"]);
  });

  // 438-R1-1: never install unlocked when the checkout resolves a lockfile.
  it("refuses a copy its lockfile did not reach", () => {
    const root = fresh("harvey-client-install-root-");
    write(join(root, "package.json"), "{}\n");
    write(join(root, "package-lock.json"), "{}\n");
    expect(() => copyInstallRoot(root, fresh("harvey-client-install-copy-"), (path) => path !== "package-lock.json")).toThrow(new InstallCopyError("the checkout's lockfile (package-lock.json) did not reach the copy the sandboxed install needs, so the install would have resolved an unlocked tree and was not run"));
  });
});

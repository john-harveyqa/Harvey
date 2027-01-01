// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): the installs Harvey runs for a client run inside
// the client-code sandbox with the registry network and write only a throwaway copy Harvey made. Each case runs a real
// npm, offline, under the real profile where Seatbelt exists, and has an arm with no sandbox where the same install
// reaches what the profile denied. M8's two installs are tested through the CLI in src/cli/mutation-scan.test.ts ("M8's
// client-code children run in the sandbox").
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkoutRootCopyNote, checkoutRootProblem, copyInstallRoot, type InstallBound, InstallCopyError, installInRunCopy, stageInstallCopy, sweepDeadOwnerCopies, workspaceListsFolder } from "./client-install.js";
import { type ClientSandbox, clientSandbox, sandboxedClientRun } from "./client-sandbox.js";
import { observePackageManager } from "./corpus-package-manager.js";
import { readNamesSafe } from "./fs-walk.js";
import { appInstallFailure, createStandUpCommands, installAppDependencies } from "./pentest/live-standup.js";

const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");
/** What the operator named when it named `target` alone, with no --checkout-root. */
const alone = (target: string): InstallBound => ({ target, checkoutRoot: undefined });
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
 * `INIT_CWD/<report>`, the folder npm was started in. Port 443 is probed on the IPv6 loopback, which the IPv4 proxy
 * listener below (`0.0.0.0:443`) does not cover (GitLab#2566): nothing listens there, so a connection the profile admits
 * is refused by the kernel (ECONNREFUSED) and one it does not by the sandbox (EPERM).
 */
function probeScript(paths: Record<string, string>, writes: Record<string, string>, port: number, report: string): string {
  return `const fs = require("node:fs"); const net = require("node:net"); const path = require("node:path");
const attempt = (f) => { try { f(); return "ok"; } catch (e) { return e.code ?? "error"; } };
const out = {};
for (const [name, file] of Object.entries(${JSON.stringify(paths)})) out[name] = attempt(() => fs.readFileSync(file));
for (const [name, file] of Object.entries(${JSON.stringify(writes)})) out[name] = attempt(() => fs.writeFileSync(file, "x"));
const connects = [["port 443 here", "::1", 443], ["another local port", "127.0.0.1", ${port}], ["another host and port", "192.0.2.1", 9]];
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
      const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-", alone(dir));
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
    const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-", alone(dir));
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
      const install = installAppDependencies(sh, dir, { pruned, original: manifest }, ["--no-package-lock"], alone(dir));
      dirs.push(install.appDir);
      expect(install).toMatchObject({ ok: true, sandboxed: true, copy: install.appDir });
      expect(install.appDir).not.toBe(dir);
      expect(readFileSync(join(install.appDir, "package.json"), "utf8")).toBe(pruned);
      expect(readFileSync(join(dir, "package.json"), "utf8")).toBe(manifest);
      expect(existsSync(join(dir, "node_modules"))).toBe(false);
      // With no sandbox the install runs in the checkout itself, as before, and puts the manifest back.
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
      vi.spyOn(console, "error").mockImplementation(() => {});
      const open = installAppDependencies(sh, dir, { pruned, original: manifest }, ["--no-package-lock"], alone(dir));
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
      const sandboxed = installAppDependencies(sh, dir, undefined, [], alone(dir));
      dirs.push(sandboxed.appDir);
      expect(sandboxed).toMatchObject({ ok: false, sandboxed: true });
      expect(sandboxed.output).not.toContain("ECONNREFUSED");
      expect(existsSync(join(base, "outside-cache"))).toBe(false);
      vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
      vi.spyOn(console, "error").mockImplementation(() => {});
      const open = installAppDependencies(sh, dir, undefined, [], alone(dir));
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
      // dynamic-validate hands the stand-up the folder the operator named (here the monorepo) and the app's folder in it.
      const install = installAppDependencies(sh, join(root, "apps", "web"), undefined, [], alone(root));
      dirs.push(install.copy!);
      expect(install).toMatchObject({ ok: true, sandboxed: true, appDir: join(install.copy!, "apps", "web") });
      expect(readFileSync(join(install.copy!, "package-lock.json"), "utf8")).toBe(readFileSync(join(root, "package-lock.json"), "utf8"));
      expect(realpathSync(join(install.copy!, "node_modules", "@zq2449", "ui"))).toBe(join(install.copy!, "packages", "ui"));
      expect(existsSync(join(root, "node_modules"))).toBe(false);
      expect(install.installNote).toBeUndefined();
      // 438-S6-1: the member named as the target, with --checkout-root naming the monorepo: the same copy, and the stand-up
      // gets the line that says the copy took the root above the target.
      const member = installAppDependencies(sh, join(root, "apps", "web"), undefined, [], { target: join(root, "apps", "web"), checkoutRoot: root });
      dirs.push(member.copy!);
      expect(member).toMatchObject({ ok: true, sandboxed: true, installNote: "the install copy's limit was the folder named with --checkout-root; copied: the workspace root ../.. from the target, which is the folder named with --checkout-root" });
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
        const install = installAppDependencies(sh, dir, undefined, [], alone(dir));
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
      const install = installAppDependencies(sh, dir, undefined, [], alone(dir));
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
    const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-", alone(dir));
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
        const install = installAppDependencies(createStandUpCommands("live-standup").sh, dir, undefined, [], alone(dir));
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
        const cleanCopy = stageInstallCopy(clean.dir, "harvey-client-install-copy-", alone(clean.dir));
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
          const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-", alone(dir));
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
// GitLab #2532: M8's root-scoped run takes a workspace root above the named target only when the root's workspaces list it.
// GitLab #3432 (287-S1-2) — the reason keeps the last 400 characters of the output: here that cut falls inside the home folder.
describe("installInRunCopy cuts no folder of the operator's in two (GitLab #3432)", () => {
  // The second case's long made-up password is hidden after the first cut, so the last 400 characters of what is left reach
  // back to where the last-2000 cut fell.
  it.each([
    ["the last 400 characters", 400, "y "],
    ["the last 2000 characters", 2_000, "password="],
  ])("when the cut to %s falls inside the home folder", (_cut, keep, filler) => {
    const home = "/home/zq-operator-3432";
    vi.stubEnv("HOME", home);
    const tail = "/.npm/_logs/debug.log ";
    const length = keep - (home.length - 8) - tail.length;
    const rest = filler === "y " ? filler.repeat(length).slice(0, length) : `${filler}${"Zq9a".repeat(length)}`.slice(0, length);
    const appDir = fresh("harvey-client-install-copy-");
    // Printed so that keeping `keep` characters starts eight into the home folder.
    write(join(appDir, "leak.sh"), `printf '%s' '${home}${tail}${rest}'; exit 1\n`);
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const result = installInRunCopy(NONE, appDir, appDir, "/bin/sh", ["leak.sh"]);
    expect(result.ok).toBe(false);
    expect(result.output).not.toContain("operator-3432");
  });
});

describe("workspaceListsFolder (GitLab #2532)", () => {
  it.each([
    ["a package.json workspaces list", { "package.json": JSON.stringify({ workspaces: ["apps/*"] }) }, true],
    ["a pnpm-workspace.yaml packages list", { "pnpm-workspace.yaml": "packages:\n  - \"apps/**\"\n" }, true],
    ["a list that names other folders only", { "package.json": JSON.stringify({ workspaces: ["packages/*"] }), "pnpm-workspace.yaml": "packages:\n  - site\n" }, false],
    ["an exclusion of the folder", { "package.json": JSON.stringify({ workspaces: ["apps/*", "!apps/web"] }) }, false],
    ["no workspaces at all", { "package.json": JSON.stringify({ name: "zq-root" }) }, false],
  ])("answers for %s", (_shape, files, expected) => {
    const root = fresh("harvey-client-install-2532-");
    for (const [path, text] of Object.entries(files)) write(join(root, path), text);
    mkdirSync(join(root, "apps", "web"), { recursive: true });
    expect(workspaceListsFolder(root, join(root, "apps", "web"))).toBe(expected);
  });

  // 455-R1-1: a vitest workspace or projects list is what made the folder a root for M8, so it lists the target too. Read
  // from the file's syntax, never run; an entry it does not read leaves the answer unknown.
  it.each([
    ["a vitest.workspace.ts default export", { "vitest.workspace.ts": "export default [\"apps/*\"];\n" }, true],
    ["a defineWorkspace call naming the project's config file", { "vitest.workspace.mjs": "import { defineWorkspace } from \"vitest/config\";\nexport default defineWorkspace([\"./apps/web/vitest.config.ts\"]);\n" }, true],
    ["a vitest.workspace.json list", { "vitest.workspace.json": "[\"apps/**\"]" }, true],
    ["vitest.config test.projects", { "vitest.config.ts": "import { defineConfig } from \"vitest/config\";\nexport default defineConfig({ test: { projects: [\"apps/*\"] } });\n" }, true],
    ["a list naming other folders only", { "vitest.workspace.ts": "export default [\"packages/*\"];\n" }, false],
    ["an inline project object", { "vitest.workspace.ts": "export default [{ test: { name: \"zq\", include: [\"apps/**/*.test.ts\"] } }];\n" }, "one of its vitest workspace or projects entries is not a plain path Harvey reads without running the config, so whether it lists the target is unknown"],
    ["projects built by a function", { "vitest.config.ts": "export default defineConfig(() => ({ test: { projects: zqList() } }));\n" }, "one of its vitest workspace or projects entries is not a plain path Harvey reads without running the config, so whether it lists the target is unknown"],
  ])("reads %s", (_shape, files, expected) => {
    const root = fresh("harvey-client-install-455-");
    for (const [path, text] of Object.entries(files)) write(join(root, path), text);
    mkdirSync(join(root, "apps", "web"), { recursive: true });
    expect(workspaceListsFolder(root, join(root, "apps", "web"))).toBe(expected);
  });

  it("says a pattern it does not read leaves the answer unknown, quoting no pattern", () => {
    const root = fresh("harvey-client-install-2532-");
    write(join(root, "package.json"), JSON.stringify({ workspaces: ["apps/[zq]*"] }));
    expect(workspaceListsFolder(root, join(root, "apps", "web"))).toBe("one of its workspace patterns is in a form Harvey does not read, so whether it lists the target is unknown");
  });
});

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
    const { copy, appDir } = stageInstallCopy(target, "harvey-client-install-copy-", alone(target));
    dirs.push(copy);
    expect(appDir).toBe(copy);
    expect(files(copy)).toEqual(["./package.json"]);
  });

  // 438-R3-1 (round 3's (b), now a refusal): a workspace root that does not name the target does not govern it, and its
  // lockfile would not be used for the target, so nothing is installed and the reason names the lockfile's folder.
  it("refuses a non-member under a workspace root with a lockfile in the same repository, naming that folder", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(join(repo, "package-lock.json"), "{}\n");
    write(join(repo, "apps", "web", "package.json"), "{}\n");
    write(join(repo, "tools", "cli", "package.json"), "{}\n");
    expect(() => stageInstallCopy(join(repo, "tools", "cli"), "harvey-client-install-copy-", alone(repo))).toThrow(new InstallCopyError("the target folder holds package-lock.json, but its workspaces do not list the target's folder tools/cli, so an install in that folder alone would not use the client's locked versions and was not run; if the target was unpacked inside another repository, move it out of that repository and run again"));
    expect(() => stageInstallCopy(join(repo, "tools", "cli"), "harvey-client-install-copy-", alone(join(repo, "tools", "cli")))).toThrow(new InstallCopyError("the folder ../.. from the target holds package-lock.json, but its workspaces do not list the target folder, so an install in that folder alone would not use the client's locked versions and was not run; if the target was unpacked inside another repository, move it out of that repository and run again"));
  });

  // 438-R3-1, 438-S4-1, 438-R5-1: the bound is what the operator named, not the folder the step was handed. A member under
  // the named target is copied with its workspace root and lockfile (round 3 bounded the walk by the folder handed, and
  // copied the member alone, unlocked). A member named as the target itself is copied the same way when the operator
  // names the monorepo with --checkout-root (round 5 refused it, and its advice to name the root did not work for the
  // Prisma stand-up or M8 --install). Named alone, it is refused, the root named by `..` segments and the reason naming
  // --checkout-root, since nothing above the named folder is copied.
  it("copies a member's workspace root and lockfile when the operator named that root as target or checkout root, and refuses the member named alone", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(join(repo, "package-lock.json"), "{}\n");
    write(join(repo, "apps", "web", "package.json"), "{}\n");
    const member = join(repo, "apps", "web");
    for (const bound of [alone(repo), { target: member, checkoutRoot: repo }]) {
      const destination = fresh("harvey-client-install-copy-");
      expect(copyInstallRoot(member, destination, bound)).toMatchObject({ root: repo, appDir: join(destination, "apps", "web") });
      expect(readFileSync(join(destination, "package-lock.json"), "utf8")).toBe("{}\n");
    }
    const refused = fresh("harvey-client-install-copy-");
    expect(() => copyInstallRoot(member, refused, alone(member))).toThrow(new InstallCopyError("the workspace root that lists the target is ../.. from the folder named as the audit target, above that folder, so nothing was copied and the install was not run; if that workspace root is the client's checkout, rerun with --checkout-root naming it (../.. from the target) to install against its lockfile, or, if the target was unpacked inside another repository, move it out of that repository and run again"));
    expect(readNamesSafe(refused)).toEqual([]);
  });

  // GitLab #4259: Stryker walks the member's folder inside the copy, so only its links are replaced, named from it.
  it("replaces the folder links of the member alone, judging and naming each from the member's folder", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(join(repo, "package-lock.json"), "{}\n");
    write(join(repo, "apps", "web", "package.json"), "{}\n");
    write(join(repo, "apps", "web", "src", "a.ts"), "a\n");
    write(join(repo, "shared", "n.md"), "n\n");
    for (const [path, leadsTo] of [["apps/web/docs", "../../shared"], ["apps/web/again", "src"], ["tools", "shared"]] as const) symlinkSync(leadsTo, join(repo, path));
    const destination = fresh("harvey-client-install-copy-");
    const left: string[] = [];
    copyInstallRoot(join(repo, "apps", "web"), destination, alone(repo), () => true, { applies: () => true, mutates: (path) => path === "src/a.ts", leftOut: (path) => left.push(path) });
    expect(left).toEqual(["again"]);
    expect([lstatSync(join(destination, "apps", "web", "docs")).isDirectory(), lstatSync(join(destination, "tools")).isSymbolicLink()]).toEqual([true, true]);
  });

  // 438-S6-1: when --checkout-root lets the copy take a root above the target, the copy says so (its reach) and the line a
  // run record carries names the root by its `..` segments from the target, and whether it is the named folder itself.
  // A copy that stayed at the target, or that was the target named as the root, carries no line. Two checkouts share the
  // run, one named at its .git and one named a folder above it, in both orders.
  it("records when --checkout-root let the copy take a root above the target, and only then (438-S6-1)", () => {
    const layout = (): { repo: string; member: string } => {
      const repo = join(fresh("harvey-client-install-enclosing-"), "zq-client");
      write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
      write(join(repo, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
      write(join(repo, "package-lock.json"), "{}\n");
      write(join(repo, "apps", "web", "package.json"), "{}\n");
      return { repo, member: join(repo, "apps", "web") };
    };
    const atGit = layout();
    const above = layout();
    const cases = [
      { bound: { target: atGit.member, checkoutRoot: atGit.repo }, member: atGit.member, reach: { byCheckoutRoot: true, aboveTarget: "../..", topOfCheckout: true }, note: "the install copy's limit was the folder named with --checkout-root; copied: the workspace root ../.. from the target, which is the folder named with --checkout-root" },
      { bound: { target: above.member, checkoutRoot: dirname(above.repo) }, member: above.member, reach: { byCheckoutRoot: true, aboveTarget: "../..", topOfCheckout: false }, note: "the install copy's limit was the folder named with --checkout-root; copied: the workspace root ../.. from the target" },
      { bound: alone(atGit.repo), member: atGit.member, reach: { byCheckoutRoot: false, aboveTarget: undefined, topOfCheckout: false }, note: undefined },
      { bound: { target: atGit.repo, checkoutRoot: atGit.repo }, member: atGit.member, reach: { byCheckoutRoot: true, aboveTarget: undefined, topOfCheckout: true }, note: undefined },
    ];
    for (const entry of [...cases, ...[...cases].reverse()]) {
      const { reach } = copyInstallRoot(entry.member, fresh("harvey-client-install-copy-"), entry.bound);
      expect(reach).toEqual(entry.reach);
      expect(checkoutRootCopyNote(reach)).toBe(entry.note);
    }
    const staged = stageInstallCopy(above.member, "harvey-client-install-copy-", { target: above.member, checkoutRoot: dirname(above.repo) });
    dirs.push(staged.copy);
    expect(checkoutRootCopyNote(staged.reach)).toBe(cases[1]!.note);
  });

  // 438-R5-1: --checkout-root is the outer limit, not a way around it. A workspace root above the named checkout root is
  // refused as one above the target is, and a checkout root that does not hold the target is refused by every CLI that
  // takes it (checkoutRootProblem, in quality-scan's words).
  it("refuses a workspace root above the named checkout root, and a checkout root that does not hold the target", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    write(join(repo, "package-lock.json"), "{}\n");
    write(join(repo, "apps", "web", "package.json"), "{}\n");
    const member = join(repo, "apps", "web");
    expect(() => copyInstallRoot(member, fresh("harvey-client-install-copy-"), { target: member, checkoutRoot: join(repo, "apps") })).toThrow(new InstallCopyError("the workspace root that lists the target is ../.. from the folder named as the audit target, above the folder named with --checkout-root, so nothing was copied and the install was not run; if that workspace root is the client's checkout, rerun with --checkout-root naming it (../.. from the target) to install against its lockfile, or, if the target was unpacked inside another repository, move it out of that repository and run again"));
    expect(checkoutRootProblem(member, repo)).toBeUndefined();
    expect(checkoutRootProblem(member, member)).toBeUndefined();
    expect(checkoutRootProblem(repo, member)).toBe("--checkout-root must be a folder that holds the target");
    expect(checkoutRootProblem(member, fresh("harvey-client-install-other-"))).toBe("--checkout-root must be a folder that holds the target");
  });

  // 438-R4-1: a project with a lockfile of its own, in a checkout whose top folder has a different lockfile and no
  // workspace listing the project (a frontend/ beside root tooling), installs against its own lockfile, as npm does in
  // place (`npm prefix` there prints the project's folder). Round 4 refused it. A sibling with no lockfile is still refused.
  it("copies a non-member with its own lockfile alone, with that lockfile, under a top folder holding another one", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "package.json"), JSON.stringify({ private: true, devDependencies: { concurrently: "9.0.0" } }));
    write(join(repo, "package-lock.json"), "{\"root\":true}\n");
    write(join(repo, "frontend", "package.json"), JSON.stringify({ name: "zq-2449-frontend" }));
    write(join(repo, "frontend", "package-lock.json"), "{\"frontend\":true}\n");
    write(join(repo, "frontend", "src", "a.ts"), "export const a = 1;\n");
    write(join(repo, "backend", "package.json"), "{}\n");
    for (const bound of [alone(join(repo, "frontend")), alone(repo), { target: join(repo, "frontend"), checkoutRoot: repo }]) {
      const { copy, appDir } = stageInstallCopy(join(repo, "frontend"), "harvey-client-install-copy-", bound);
      dirs.push(copy);
      expect(appDir).toBe(copy);
      expect(files(copy)).toEqual(["./package-lock.json", "./package.json", "./src/a.ts"]);
      expect(readFileSync(join(copy, "package-lock.json"), "utf8")).toBe("{\"frontend\":true}\n");
    }
    expect(() => stageInstallCopy(join(repo, "backend"), "harvey-client-install-copy-", alone(repo))).toThrow("the target folder holds package-lock.json, but its workspaces do not list the target's folder backend");
  });

  // 438-R4-1: this repository's own targets/calibration (its own package-lock.json, under the checkout's pnpm-lock.yaml) and
  // targets/calibration/test-quality (its own, under targets/calibration's) are copied alone, each with its lockfile.
  it.each(["calibration", "calibration/test-quality"])("copies targets/%s of this repository alone, with its own lockfile", (name) => {
    const target = realpathSync(fileURLToPath(new URL(`../targets/${name}`, import.meta.url)));
    expect(copyInstallRoot(target, fresh("harvey-client-install-copy-"), alone(target), (path) => ["", "package.json", "package-lock.json"].includes(path)).root).toBe(target);
  });

  // 438-S4-1: a client unpacked with no .git of its own inside an unrelated repository whose workspaces name the client's
  // folder. That repository is not copied (its other folders hold another engagement's .env); nothing is installed, and the
  // reason names the root by its path relative to the folder the operator named. Two layouts share the run, in both orders.
  it.each([
    ["a top-level `*` pattern", ["*"], "client-target", ".."],
    ["a `clients/*` pattern, with a lockfile", ["clients/*"], "clients/acme", "../.."],
  ])("refuses a target named inside an enclosing repository whose workspaces list it through %s, and copies nothing", (_shape, workspaces, at, fromTarget) => {
    const scratch = fresh("harvey-client-install-tmp-");
    vi.stubEnv("TMPDIR", scratch);
    const outers = [fresh("harvey-client-install-enclosing-"), fresh("harvey-client-install-enclosing-")];
    for (const outer of outers) {
      write(join(outer, ".git", "HEAD"), "ref: refs/heads/main\n");
      write(join(outer, "package.json"), JSON.stringify({ private: true, workspaces }));
      if (at.startsWith("clients/")) write(join(outer, "package-lock.json"), "{}\n");
      write(join(outer, "other-engagement", ".env"), "MADE_UP_OTHER_ENGAGEMENT=2449\n");
      write(join(outer, ...at.split("/"), "package.json"), "{}\n");
    }
    for (const outer of [...outers, ...[...outers].reverse()]) {
      const target = join(outer, ...at.split("/"));
      expect(() => stageInstallCopy(target, "harvey-client-install-copy-", alone(target))).toThrow(new InstallCopyError(`the workspace root that lists the target is ${fromTarget} from the folder named as the audit target, above that folder, so nothing was copied and the install was not run; if that workspace root is the client's checkout, rerun with --checkout-root naming it (${fromTarget} from the target) to install against its lockfile, or, if the target was unpacked inside another repository, move it out of that repository and run again`));
    }
    expect(readNamesSafe(scratch).filter((name) => name.startsWith("harvey-client-install-copy-"))).toEqual([]);
  });

  // 438-R3-1: brace patterns are read; a pattern in a form Harvey does not read refuses rather than copying the target alone.
  it("reads a brace workspace pattern, and refuses one in a form it does not read", () => {
    const repo = fresh("harvey-client-install-repo-");
    write(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(repo, "pnpm-workspace.yaml"), "packages:\n  - apps/{web,api}\n");
    write(join(repo, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    write(join(repo, "apps", "api", "package.json"), "{}\n");
    expect(copyInstallRoot(join(repo, "apps", "api"), fresh("harvey-client-install-copy-"), alone(repo)).root).toBe(repo);
    write(join(repo, "pnpm-workspace.yaml"), "packages:\n  - apps/[aw]*\n");
    expect(() => copyInstallRoot(join(repo, "apps", "api"), fresh("harvey-client-install-copy-"), alone(repo))).toThrow("the workspace pattern \"apps/[aw]*\" in the target folder is in a form Harvey does not read");
  });

  // 438-R3-1: this repository's own calibration targets have no lockfile of their own, and the Harvey checkout above them
  // holds pnpm-lock.yaml and does not list them in its workspace, so (unlike round 3, which copied them alone) nothing is
  // installed for them, with the reason.
  it.each(["active-exploit-app", "prisma-xtenant-app"])("refuses targets/%s of this repository, naming the checkout's lockfile", (name) => {
    const target = realpathSync(fileURLToPath(new URL(`../targets/${name}`, import.meta.url)));
    expect(() => copyInstallRoot(target, fresh("harvey-client-install-copy-"), alone(target))).toThrow(`the folder ../.. from the target holds pnpm-lock.yaml, but its workspaces do not list the target folder`);
  });

  // 438-R3-1, the zip case: a client unpacked, with no .git of its own, inside another repository whose workspaces do not
  // name it. That repository is the checkout the walk stays in: with no lockfile there the target is copied alone; with
  // one, nothing is installed, and the reason tells the operator to move the target out.
  it("copies an unpacked target with no .git alone inside a repository without a lockfile, and refuses it inside one with a lockfile", () => {
    const outer = fresh("harvey-client-install-outer-repo-");
    write(join(outer, ".git", "HEAD"), "ref: refs/heads/main\n");
    write(join(outer, "package.json"), JSON.stringify({ private: true, workspaces: ["packages/*"] }));
    const target = join(outer, "engagements", "acme");
    write(join(target, "package.json"), "{}\n");
    expect(copyInstallRoot(target, fresh("harvey-client-install-copy-"), alone(target)).root).toBe(target);
    write(join(outer, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    expect(() => copyInstallRoot(target, fresh("harvey-client-install-copy-"), alone(target))).toThrow("the folder ../.. from the target holds pnpm-lock.yaml, but its workspaces do not list the target folder, so an install in that folder alone would not use the client's locked versions and was not run; if the target was unpacked inside another repository, move it out of that repository and run again");
  });

  // GitLab #2535: a refusal names a folder above the operator-named target only by its `..` segments from the target, and
  // quotes no workspace pattern declared there (one may spell those names), as src/scan/ignore-above-target.ts does for
  // M4. The named folder is two levels below the checkout's .git; every refusal is read for both intermediate names.
  const layout = (plant: (outer: string) => void): { outer: string; target: string } => {
    const outer = fresh("harvey-client-install-outer-repo-");
    write(join(outer, ".git", "HEAD"), "ref: refs/heads/main\n");
    const target = join(outer, "zq-other-client-ltd", "zq-acme");
    write(join(target, "package.json"), "{}\n");
    plant(outer);
    return { outer, target };
  };
  const refusal = (dir: string, target: string): string => {
    try {
      copyInstallRoot(dir, fresh("harvey-client-install-copy-"), alone(target));
    } catch (error) {
      if (error instanceof InstallCopyError) return error.message;
      throw error;
    }
    throw new Error("the copy was made");
  };
  const namesNone = (reasons: string[]): void => {
    for (const reason of reasons) {
      expect(reason).not.toContain("zq-other-client-ltd");
      expect(reason).not.toContain("zq-acme");
      expect(reason).not.toContain("zq-locked");
    }
  };

  it("names no folder above the target in a lockfile, pattern or workspace-root refusal (GitLab #2535)", () => {
    const lockfile = layout((outer) => write(join(outer, "zq-other-client-ltd", "package-lock.json"), "{}\n"));
    const pattern = layout((outer) => write(join(outer, "package.json"), JSON.stringify({ private: true, workspaces: ["zq-other-client-ltd/[z]q-acme"] })));
    const governing = layout((outer) => write(join(outer, "package.json"), JSON.stringify({ private: true, workspaces: ["zq-other-client-ltd/*"] })));
    const reasons = [
      refusal(lockfile.target, lockfile.target),
      refusal(pattern.target, pattern.target),
      refusal(governing.target, governing.target),
    ];
    expect(reasons[0]).toBe("the folder .. from the target holds package-lock.json, but its workspaces do not list the target folder, so an install in that folder alone would not use the client's locked versions and was not run; if the target was unpacked inside another repository, move it out of that repository and run again");
    expect(reasons[1]).toBe("a workspace pattern in the folder ../.. from the target is in a form Harvey does not read, so whether it includes the target is unknown and the install was not run");
    expect(reasons[2]).toMatch(/^the workspace root that lists the target is \.\.\/\.\. from the folder named as the audit target, above that folder/);
    namesNone(reasons);
  });

  // M8's root-scoped copy (GitLab #2532), a folder above the target, where the unreadable file is not named.
  it("names no folder above the target in an unreadable-file refusal (GitLab #2535)", (context) => {
    // Root reads a mode-000 file, so the refusal under test does not happen for it (GitLab#3483).
    context.skip(process.getuid?.() === 0, "root reads a mode-000 file");
    const unreadable = layout((outer) => {
      write(join(outer, "package.json"), JSON.stringify({ private: true, workspaces: ["packages/*"], scripts: { test: "vitest run" } }));
      write(join(outer, "zq-other-client-ltd", "zq-locked.bin"), "x\n");
      chmodSync(join(outer, "zq-other-client-ltd", "zq-locked.bin"), 0o000);
    });
    try {
      const reason = refusal(unreadable.outer, unreadable.target);
      expect(reason).toBe("the checkout holds 1 file(s) Harvey may not read, so the copy the sandboxed install needs is incomplete and the install was not run");
      namesNone([reason]);
    } finally {
      chmodSync(join(unreadable.outer, "zq-other-client-ltd", "zq-locked.bin"), 0o600);
    }
  });

  // 438-R3-2: no signal listener, so a SIGTERM during a blocking child ends the process at once (round 3's listener held it
  // until the child returned); the copy it leaves is swept by the next run, whose own copy stays.
  it("ends promptly on SIGTERM during a blocking child, and the next run's sweep removes the copy it left", async () => {
    const scratch = fresh("harvey-client-install-signal-");
    write(join(scratch, "source", "package.json"), "{}\n");
    write(join(scratch, "source", ".env"), "MADE_UP_CLIENT_SECRET=2449\n");
    const script = join(scratch, "stage.mts");
    write(script, `import { spawnSync } from "node:child_process";
import { stageInstallCopy } from ${JSON.stringify(fileURLToPath(new URL("./client-install.ts", import.meta.url)))};
const { copy } = stageInstallCopy(${JSON.stringify(join(scratch, "source"))}, "harvey-client-install-sweep-", { target: ${JSON.stringify(join(scratch, "source"))}, checkoutRoot: undefined });
process.stdout.write(copy + "\\n");
spawnSync("/bin/sleep", ["6"]);
`);
    // Plain Node with tsx's loader, and a temporary folder of this test's own (tsx's command line would put a socket there).
    const child = spawn(process.execPath, ["--import", "tsx", script], { cwd: fileURLToPath(new URL("..", import.meta.url)), env: { ...process.env, TMPDIR: scratch }, stdio: ["ignore", "pipe", "inherit"] });
    const left = await new Promise<string>((done) => { let out = ""; child.stdout.on("data", (chunk: Buffer) => { out += chunk.toString("utf8"); if (out.includes("\n")) done(out.trim()); }); });
    const ended = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((done) => child.on("close", (code, signal) => done({ code, signal })));
    const sent = Date.now();
    child.kill("SIGTERM");
    expect(await ended).toEqual({ code: null, signal: "SIGTERM" });
    expect(Date.now() - sent).toBeLessThan(2_000);
    expect(existsSync(join(left, ".env"))).toBe(true);
    vi.stubEnv("TMPDIR", scratch);
    const next = stageInstallCopy(join(scratch, "source"), "harvey-client-install-sweep-", alone(join(scratch, "source")));
    dirs.push(next.copy);
    expect(existsSync(left)).toBe(false);
    expect(existsSync(join(next.copy, ".env"))).toBe(true);
  });

  // 438-R3-2: the removal at exit tries every copy; a failed one is a line on stderr, and the exit status stays 0.
  it("removes the second copy at exit when the first cannot be removed, and exits 0", (context) => {
    // Root removes a file from a mode-555 folder, so the first removal does not fail for it (GitLab#3483).
    context.skip(process.getuid?.() === 0, "root removes from a mode-555 folder");
    const scratch = fresh("harvey-client-install-exit-");
    const script = join(scratch, "exit.mts");
    write(script, `import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { registerCopy } from ${JSON.stringify(fileURLToPath(new URL("./client-install.ts", import.meta.url)))};
import { makeRunFolder } from ${JSON.stringify(fileURLToPath(new URL("./mutation-sandbox.ts", import.meta.url)))};
const a = registerCopy(makeRunFolder(join(${JSON.stringify(scratch)}, "copy-a-")));
const b = registerCopy(makeRunFolder(join(${JSON.stringify(scratch)}, "copy-b-")));
mkdirSync(join(a, "stuck")); writeFileSync(join(a, "stuck", "f"), "x"); chmodSync(join(a, "stuck"), 0o555);
writeFileSync(join(b, ".env"), "MADE_UP_CLIENT_SECRET=2449");
process.stdout.write(JSON.stringify({ a, b }));
`);
    const run = spawnSync(process.execPath, ["--import", "tsx", script], { cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8" });
    const { a, b } = JSON.parse(run.stdout) as { a: string; b: string };
    try {
      expect(run.status).toBe(0);
      expect(existsSync(b)).toBe(false);
      expect(run.stderr.split("\n").filter((line) => line.startsWith("⚠ a copy of the client's files was not removed"))).toHaveLength(1);
    } finally {
      chmodSync(join(a, "stuck"), 0o755);
    }
  });

  // 438-R3-2: the sweep removes only a copy whose owner is gone, never one whose owner is alive (whatever that process is:
  // an id reused by another program counts as alive), and never follows a link named like a copy.
  it("sweeps a copy whose owner is gone, and leaves one whose owner is alive and a link named like one", () => {
    const scratch = fresh("harvey-client-install-sweep-");
    const alive = spawn("/bin/sleep", ["30"], { stdio: "ignore" });
    const dead = spawnSync("/usr/bin/true").pid!;
    try {
      write(join(scratch, `harvey-zq-copy-${alive.pid}-AbCdEf`, ".env"), "x\n");
      write(join(scratch, `harvey-zq-copy-${dead}-ZyXwVu`, ".env"), "x\n");
      write(join(scratch, "victim", "kept.txt"), "x\n");
      symlinkSync(join(scratch, "victim"), join(scratch, `harvey-zq-copy-${dead}-LnKLnK`), "dir");
      sweepDeadOwnerCopies(scratch, "harvey-zq-copy-", [""]);
      expect(readNamesSafe(scratch).sort()).toEqual([`harvey-zq-copy-${alive.pid}-AbCdEf`, `harvey-zq-copy-${dead}-LnKLnK`, "victim"].sort());
      expect(existsSync(join(scratch, "victim", "kept.txt"))).toBe(true);
    } finally {
      alive.kill("SIGKILL");
    }
  });

  // 438-R3-2: with no sandbox the stand-up installs in the checkout, as main did: no copy, and no listener of any kind.
  it("installs in the checkout with no copy and no process listener where the host has no sandbox", () => {
    const dir = fresh("harvey-client-install-nosandbox-");
    write(join(dir, "package.json"), "{}\n");
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const events = ["exit", "SIGINT", "SIGTERM", "SIGHUP"] as const;
    const before = events.map((event) => process.listenerCount(event));
    const calls: { cmd: string; cwd?: string }[] = [];
    const install = installAppDependencies((cmd, _args, cwd) => { calls.push({ cmd, cwd }); return { ok: true, output: "" }; }, dir, undefined, [], alone(dir));
    expect(install).toMatchObject({ ok: true, sandboxed: false, appDir: dir });
    expect(install.copy).toBeUndefined();
    expect(calls).toEqual([{ cmd: "npm", cwd: dir }]);
    expect(events.map((event) => process.listenerCount(event))).toEqual(before);
  });

  it("copies every file but node_modules and .git into a folder at its own real path", () => {
    const dir = fresh("harvey-client-install-source-");
    write(join(dir, "package.json"), "{}\n");
    write(join(dir, "src", "a.ts"), "export const a = 1;\n");
    write(join(dir, "node_modules", "left", "package.json"), "{}\n");
    write(join(dir, "packages", "b", "node_modules", "left", "package.json"), "{}\n");
    write(join(dir, ".git", "config"), "[core]\n");
    const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-", alone(dir));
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
    expect(copyInstallRoot(join(root, "apps", "web"), destination, alone(root), (path) => !path.startsWith("reports"))).toEqual({ root, appDir: join(destination, "apps", "web"), reach: { byCheckoutRoot: false, aboveTarget: undefined, topOfCheckout: false } });
    expect(spawnSync("find", [".", "-type", "f"], { cwd: destination, encoding: "utf8" }).stdout.split("\n").filter(Boolean).sort()).toEqual(["./apps/web/package.json", "./apps/web/src/a.ts", "./package.json", "./pnpm-lock.yaml", "./tsconfig.base.json"]);
  });

  // 438-R1-1: never install unlocked when the checkout resolves a lockfile.
  it("refuses a copy its lockfile did not reach", () => {
    const root = fresh("harvey-client-install-root-");
    write(join(root, "package.json"), "{}\n");
    write(join(root, "package-lock.json"), "{}\n");
    expect(() => copyInstallRoot(root, fresh("harvey-client-install-copy-"), alone(root), (path) => path !== "package-lock.json")).toThrow(new InstallCopyError("the checkout's lockfile (package-lock.json) did not reach the copy the sandboxed install needs, so the install would have resolved an unlocked tree and was not run"));
  });
});

// GitLab #2531: npm prepares a git dependency by running a nested `npm install` in a clone of it (pacote), which the
// security review of !438 read as not carrying --ignore-scripts. MEASURED 2026-12-05 (npm 11.17.0): with the stand-ups'
// arguments none of the dependency's lifecycle scripts runs, with no sandbox and under it; with --ignore-scripts dropped
// every one does, which is the arm that shows the marks below would be seen.
describe.runIf(SEATBELT)("a git dependency's lifecycle scripts do not run in the stand-ups' npm install (GitLab #2531)", () => {
  const SCRIPTS = ["preinstall", "install", "postinstall", "prepare"];
  // A git repository whose every lifecycle script writes `<marks>/<script>` (an absolute folder, which an unsandboxed run
  // can write) and `ran-<script>` in its own package folder (which travels into the installed package).
  function gitDependency(dir: string, marks: string): void {
    const mark = (name: string): string => `node -e "const f=require('fs');f.writeFileSync('ran-${name}','');try{f.writeFileSync('${marks}/${name}','')}catch{}"`;
    write(join(dir, "package.json"), JSON.stringify({ name: "zq-2531-dep", version: "1.0.0", main: "index.js", scripts: Object.fromEntries(SCRIPTS.map((name) => [name, mark(name)])) }));
    write(join(dir, "index.js"), "module.exports = 1;\n");
    const env = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.invalid", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.invalid", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
    for (const args of [["init", "-q"], ["add", "-A"], ["commit", "-qm", "dep"]]) expect(spawnSync("git", args, { cwd: dir, env, stdio: "ignore" }).status).toBe(0);
  }
  const app = (dir: string, dependency: string): void => write(join(dir, "package.json"), JSON.stringify({ name: "zq-2531-app", version: "1.0.0", private: true, dependencies: { "zq-2531-dep": `git+file://${dependency}` } }));
  const ran = (marks: string, installed: string): { marks: string[]; inPackage: string[] } => ({
    marks: readNamesSafe(marks).sort(),
    inPackage: existsSync(installed) ? readNamesSafe(installed).filter((name) => name.startsWith("ran-")).sort() : ["(not installed)"],
  });

  it("with no sandbox, in the checkout", () => {
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const base = fresh("harvey-client-install-2531-");
    const marks = join(base, "marks");
    mkdirSync(marks);
    gitDependency(join(base, "dep"), marks);
    const dir = join(base, "client");
    app(dir, join(base, "dep"));
    const sh = createStandUpCommands("live-standup").sh;
    const args: string[][] = [];
    const install = installAppDependencies((cmd, list, cwd, env) => { args.push(list); return sh(cmd, list, cwd, env); }, dir, undefined, ["--no-package-lock"], alone(dir));
    expect(install).toMatchObject({ ok: true, sandboxed: false });
    expect(ran(marks, join(dir, "node_modules", "zq-2531-dep"))).toEqual({ marks: [], inPackage: [] });
    // The same install without --ignore-scripts runs every script: the marks are seen when a script runs.
    rmSync(join(dir, "node_modules"), { recursive: true, force: true });
    expect(sh("npm", args[0]!.filter((arg) => arg !== "--ignore-scripts"), dir, { ...process.env, CI: "1" }).ok).toBe(true);
    expect(ran(marks, join(dir, "node_modules", "zq-2531-dep"))).toEqual({ marks: [...SCRIPTS].sort(), inPackage: SCRIPTS.map((name) => `ran-${name}`).sort() });
  });

  // The sandbox reads only the copy, so the dependency's repository is placed inside it and the copy's manifest names it
  // there, as installAppDependencies writes a manifest into the copy. The arguments are the ones the stand-up passed.
  it("under the sandbox, in the throwaway copy", () => {
    vi.stubEnv("HARVEY_CLIENT_SANDBOX", "unavailable");
    vi.spyOn(console, "error").mockImplementation(() => {});
    const probe = fresh("harvey-client-install-2531-args-");
    write(join(probe, "package.json"), "{}\n");
    const args: string[][] = [];
    installAppDependencies((_cmd, list) => { args.push(list); return { ok: true, output: "" }; }, probe, undefined, ["--no-package-lock"], alone(probe));
    vi.unstubAllEnvs();
    expect(args[0]).toContain("--ignore-scripts");
    const dir = fresh("harvey-client-install-2531-client-");
    write(join(dir, "package.json"), "{}\n");
    const run = (list: readonly string[]): { ok: boolean; ran: { marks: string[]; inPackage: string[] } } => {
      const { copy, appDir } = stageInstallCopy(dir, "harvey-client-install-copy-", alone(dir));
      dirs.push(copy);
      const marks = join(appDir, "marks");
      mkdirSync(marks);
      gitDependency(join(appDir, "dep"), marks);
      app(appDir, join(appDir, "dep"));
      vi.spyOn(process.stderr, "write").mockImplementation(() => true);
      const result = installInRunCopy(clientSandbox(), copy, appDir, "npm", list, { CI: "1" });
      return { ok: result.ok, ran: ran(marks, join(appDir, "node_modules", "zq-2531-dep")) };
    };
    expect(run(args[0]!)).toEqual({ ok: true, ran: { marks: [], inPackage: [] } });
    expect(run(args[0]!.filter((arg) => arg !== "--ignore-scripts"))).toEqual({ ok: true, ran: { marks: [...SCRIPTS].sort(), inPackage: SCRIPTS.map((name) => `ran-${name}`).sort() } });
  });
});

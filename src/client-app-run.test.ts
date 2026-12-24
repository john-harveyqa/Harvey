// GitLab #2450: the build, Prisma CLI and app-server children of the M2 stand-ups and M7 Lighthouse. The marker cases
// start a real child under the real profile, where Seatbelt exists, and the same child with no sandbox: a read outside
// the copy, a write outside it, a connection to a local port the step was not given and to another host are each refused
// in the sandbox and reach their target without it. The callers' seams are in src/pentest/live-standup.test.ts,
// src/pentest/prisma-standup.test.ts and src/cli/lighthouse-scan.test.ts.
import { execFileSync, type ChildProcess } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { connect, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { finishes, plantLinkPair, withOverlongPath } from "./__tests__/client-links.js";
import { assignServicePorts, BuildCopyError, describeStepNetwork, loopbackUrlPorts, runClientStep, sandboxDenialLine, sandboxStepNote, settleServicePorts, stageBuildCopy, startClientApp } from "./client-app-run.js";
import { releaseCopy } from "./client-install.js";
import { type ClientSandbox, clientSandbox } from "./client-sandbox.js";
import { readEntriesLstatSafe } from "./fs-walk.js";
import { findOnPath, makeRunFolder } from "./mutation-sandbox.js";
import { judgeServiceBinds, readListeners } from "./pentest/app-bind.js";
import { prismaCliSpec } from "./prisma-dynamic.js";
import { PortHolder } from "./port-hold.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");
const NONE: ClientSandbox = { kind: "none", reason: "made up for this test" };

const dirs: string[] = [];
const servers: Server[] = [];
const holders: PortHolder[] = [];
afterEach(() => {
  for (const holder of holders.splice(0)) holder.stop();
  for (const server of servers.splice(0)) server.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function fresh(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(dir);
  return dir;
}
function runCopy(): string {
  const copy = makeRunFolder(join(tmpdir(), "harvey-2450-copy-"));
  dirs.push(copy);
  return copy;
}
async function listening(): Promise<number> {
  // A client that resets its connection is not this server's error.
  const server = createServer((socket) => { socket.on("error", () => {}); socket.end(); });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  servers.push(server);
  return (server.address() as { port: number }).port;
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  const { port } = server.address() as { port: number };
  await new Promise<void>((done) => server.close(() => done()));
  return port;
}
/** What `child` printed on stdout once it holds `marker`, waiting up to 20 s. */
async function printed(child: ChildProcess, marker: string): Promise<string> {
  let text = "";
  child.stdout!.setEncoding("utf8");
  child.stdout!.on("data", (data: string) => { text += data; });
  const deadline = Date.now() + 20_000;
  while (!text.includes(marker) && Date.now() < deadline && child.exitCode === null) await new Promise((done) => setTimeout(done, 50));
  return text.trim();
}
/** The whole answer of a raw TCP connection to 127.0.0.1:`port`. */
function ask(port: number): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let text = "";
    const socket = connect(port, "127.0.0.1");
    socket.setEncoding("utf8");
    socket.on("data", (data: string) => { text += data; });
    socket.on("end", () => resolve(text));
    socket.on("error", reject);
  });
}
/** The body of GET `path` on 127.0.0.1:`port`, retried while the server is still starting (up to 20 s). */
async function askHttp(port: number, path: string): Promise<string> {
  const deadline = Date.now() + 20_000;
  for (;;) {
    try {
      return await (await fetch(`http://127.0.0.1:${port}${path}`)).text();
    } catch (error) {
      if (Date.now() > deadline) throw error;
      await new Promise((done) => setTimeout(done, 100));
    }
  }
}
// The listener reader's runner, as the stand-ups' sh runs lsof: exit 1 with no output is "nothing matched".
const lsofRun = (cmd: string, args: string[], cwd?: string, env?: NodeJS.ProcessEnv): { ok: boolean; output: string; silentExit?: number } => {
  try {
    return { ok: true, output: execFileSync(cmd, args, { cwd, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }) };
  } catch (error) {
    const e = error as { stdout?: string; stderr?: string; status?: number };
    return { ok: false, output: `${e.stdout ?? ""}${e.stderr ?? ""}`, ...(typeof e.status === "number" && !e.stdout && !e.stderr ? { silentExit: e.status } : {}) };
  }
};

describe("loopbackUrlPorts (GitLab #2450)", () => {
  it("reads the port of each URL that names this machine, a scheme's default when none is written, and no other", () => {
    expect(loopbackUrlPorts(["http://127.0.0.1:54401", "http://localhost:4000/x", "http://[::1]:5000", "https://127.0.0.2", "http://127.0.0.1", "http://127.0.0.1:54401/rest"])).toEqual([80, 443, 4000, 5000, 54401]);
    expect(loopbackUrlPorts(["https://db.example.com:5432", "not a url", "http://10.0.0.1:3000", "postgres://127.0.0.1"])).toEqual([]);
  });
});

/**
 * What the client's step tries, printed as one JSON line: a read of `outsideFile`, a write of `outsideWrite`, a connect to
 * 127.0.0.1 at `otherPort` (not given) and at `stackPort` (given), and to `farHost` port 80 (another host, a TEST-NET
 * address nothing answers, so without the sandbox it times out and with it the connect is refused at once).
 */
function probeScript(input: { outsideFile: string; outsideWrite: string; otherPort: number; stackPort: number; listenPort?: number; otherListenPort?: number }): string {
  return `
const fs = require("node:fs"); const net = require("node:net");
const attempt = (fn) => { try { fn(); return "done"; } catch (e) { return e.code; } };
const reach = (port, host) => new Promise((res) => { const c = net.connect({ port, host }); c.setTimeout(1500, () => { c.destroy(); res("timeout"); }); c.on("connect", () => { c.destroy(); res("connected"); }); c.on("error", (e) => res(e.code)); });
const bind = (port) => new Promise((res) => { const s = net.createServer(); s.on("error", (e) => res(e.code)); s.listen(port, "127.0.0.1", () => { s.close(); res("listening"); }); });
(async () => {
  const out = {
    read: attempt(() => fs.readFileSync(${JSON.stringify(input.outsideFile)})),
    write: attempt(() => fs.writeFileSync(${JSON.stringify(input.outsideWrite)}, "written by the client's step")),
    other: await reach(${input.otherPort}, "127.0.0.1"),
    stack: await reach(${input.stackPort}, "127.0.0.1"),
    far: await reach(80, "192.0.2.1"),
    ${input.otherListenPort === undefined ? "" : `otherListen: await bind(${input.otherListenPort}),`}
  };
  ${input.listenPort === undefined
    ? "console.log(JSON.stringify(out));"
    : `const server = net.createServer((c) => c.end(JSON.stringify(out) + "\\n")); server.listen(${input.listenPort}, "127.0.0.1", () => console.log("ready"));`}
})();
`;
}

describe.runIf(SEATBELT)("the stand-ups' and Lighthouse's app steps, enforced (GitLab #2450)", () => {
  it("runs a build step inside the copy: no read or write outside it, no port or host it was not given; with no sandbox all four reach", async () => {
    const outside = fresh("harvey-2450-outside-");
    const outsideFile = join(outside, "operator-file");
    writeFileSync(outsideFile, "the operator's file");
    const otherPort = await listening();
    const stackPort = await listening();
    const copy = runCopy();
    const run = (sandbox: ClientSandbox, outsideWrite: string): Record<string, string> => {
      const result = runClientStep(sandbox, { copy, ports: { connect: [stackPort] } }, process.execPath, ["-e", probeScript({ outsideFile, outsideWrite, otherPort, stackPort })], copy, {});
      expect(result.ok, result.output).toBe(true);
      return JSON.parse(result.output.trim().split("\n").at(-1)!) as Record<string, string>;
    };
    const sandboxed = run(clientSandbox(), join(outside, "sandboxed-write"));
    expect(sandboxed).toEqual({ read: "EPERM", write: "EPERM", other: "EPERM", stack: "connected", far: "EPERM" });
    expect(existsSync(join(outside, "sandboxed-write"))).toBe(false);
    const open = run(NONE, join(outside, "open-write"));
    expect(open).toMatchObject({ read: "done", write: "done", other: "connected", stack: "connected" });
    expect(open.far).not.toBe("EPERM");
    expect(readFileSync(join(outside, "open-write"), "utf8")).toBe("written by the client's step");
  });

  it("serves an app on its own port only, answering a request from outside; with no sandbox it also reaches what was denied", async () => {
    const outside = fresh("harvey-2450-outside-");
    const outsideFile = join(outside, "operator-file");
    writeFileSync(outsideFile, "the operator's file");
    const otherPort = await listening();
    const stackPort = await listening();
    const serve = async (sandbox: ClientSandbox, outsideWrite: string): Promise<Record<string, string>> => {
      const listenPort = await freePort();
      const otherListenPort = await freePort();
      const copy = runCopy();
      const started = startClientApp(sandbox, { copy, ports: { listen: [listenPort], connect: [stackPort] } }, process.execPath, ["-e", probeScript({ outsideFile, outsideWrite, otherPort, stackPort, listenPort, otherListenPort })], copy, {}, { detached: true });
      if ("refused" in started) throw new Error(started.refused);
      try {
        expect(await printed(started.child, "ready")).toContain("ready");
        return JSON.parse(await ask(listenPort)) as Record<string, string>;
      } finally {
        process.kill(-started.child.pid!, "SIGKILL");
        started.cleanup();
      }
    };
    expect(await serve(clientSandbox(), join(outside, "sandboxed-write"))).toEqual({ read: "EPERM", write: "EPERM", other: "EPERM", stack: "connected", far: "EPERM", otherListen: "EPERM" });
    expect(existsSync(join(outside, "sandboxed-write"))).toBe(false);
    const open = await serve(NONE, join(outside, "open-write"));
    expect(open).toMatchObject({ read: "done", write: "done", other: "connected", stack: "connected", otherListen: "listening" });
    expect(open.far).not.toBe("EPERM");
  });

  it("refuses to start a step whose copy is now a link, and starts nothing", () => {
    const copy = runCopy();
    const marker = join(fresh("harvey-2450-outside-"), "started");
    rmSync(copy, { recursive: true });
    symlinkSync(fresh("harvey-2450-elsewhere-"), copy);
    const result = runClientStep(clientSandbox(), { copy, ports: { connect: [] } }, process.execPath, ["-e", `require("fs").writeFileSync(${JSON.stringify(marker)}, "x")`], copy, {});
    expect(result).toMatchObject({ ok: false, notRun: true });
    expect(result.output).toContain("the client's code was not run");
    expect(existsSync(marker)).toBe(false);
  });

  // 448-S1-1, 448-R1-1: targets/monorepo-service-app's own start script boots the fronting app on PORT and a second
  // service on the port of RAG_SERVICE_URL. With the ports the stand-ups compute (assignServicePorts: a port Harvey
  // picked, never the one the client's file names), both listen in the sandbox and both answer from outside it.
  it("boots monorepo-service-app's two servers in the sandbox on the ports Harvey assigned, and both answer", async () => {
    const appPort = await freePort();
    const assigned = assignServicePorts({ RAG_SERVICE_URL: "http://127.0.0.1:3001" }, `monorepo-${appPort}`, () => false, [appPort]);
    if ("refused" in assigned) throw new Error(assigned.refused);
    const ragPort = assigned.ports[0]!.port;
    const copy = runCopy();
    writeFileSync(join(copy, "server.mjs"), readFileSync(join(ROOT, "targets", "monorepo-service-app", "server.mjs")));
    const started = startClientApp(clientSandbox(), { copy, ports: { listen: [appPort, ragPort], connect: [] } }, process.execPath, ["server.mjs"], copy, { PORT: String(appPort), ...assigned.env }, { detached: true });
    if ("refused" in started) throw new Error(started.refused);
    try {
      const front = await askHttp(appPort, "/api/notes");
      const rag = await askHttp(ragPort, "/api/retrieve");
      expect(front).toContain('"app":"front"');
      expect(rag).toContain("behind-the-gateway data");
    } finally {
      process.kill(-started.child.pid!, "SIGKILL");
      started.cleanup();
    }
  });

  // 448-S1-1: the port the client's .env.example names can be one of the operator's own services. It is never granted:
  // the sandboxed app reaches it with EPERM and gets Harvey's port instead. MEASURED residual: a process outside the app
  // that takes Harvey's port before the app binds it is reachable (a granted port is open to whichever process listens
  // there); judgeServiceBinds then refuses the run, naming the variable and the port.
  it("never grants the port the client names, and refuses a run whose assigned service port something outside the app holds", async () => {
    const operatorService = await listening();
    const reserved = await freePort();
    const assigned = assignServicePorts({ RAG_SERVICE_URL: `http://127.0.0.1:${operatorService}/v1` }, "seed-2450", (port) => port === operatorService, [reserved]);
    if ("refused" in assigned) throw new Error(assigned.refused);
    const { port: ragPort } = assigned.ports[0]!;
    expect(ragPort).not.toBe(operatorService);
    expect(assigned.env.RAG_SERVICE_URL).toBe(`http://127.0.0.1:${ragPort}/v1`);
    const squatter = createServer((socket) => { socket.on("error", () => {}); socket.end("squatter"); });
    await new Promise<void>((done) => squatter.listen(ragPort, "127.0.0.1", () => done()));
    servers.push(squatter);
    const copy = runCopy();
    const script = `const net = require("node:net"); const reach = (port) => new Promise((res) => { const c = net.connect(port, "127.0.0.1"); c.on("connect", () => { c.destroy(); res("connected"); }); c.on("error", (e) => res(e.code)); });
(async () => { console.log(JSON.stringify({ named: await reach(${operatorService}), assigned: await reach(${ragPort}) })); setTimeout(() => {}, 30000); })();`;
    const started = startClientApp(clientSandbox(), { copy, ports: { listen: [reserved, ragPort], connect: [] } }, process.execPath, ["-e", script], copy, {}, { detached: true });
    if ("refused" in started) throw new Error(started.refused);
    try {
      expect(JSON.parse(await printed(started.child, "}"))).toEqual({ named: "EPERM", assigned: "connected" });
      const reason = judgeServiceBinds([{ key: "RAG_SERVICE_URL", port: ragPort, read: readListeners(lsofRun, ragPort, started.child.pid) }], started.child.pid);
      expect(reason).toMatch(new RegExp(`^REFUSED \\(GitLab #2450\\): on port ${ragPort}, which Harvey gave the service the app names in RAG_SERVICE_URL: port ${ragPort} is also held outside the app's process group \\(process ${process.pid}\\)`));
    } finally {
      process.kill(-started.child.pid!, "SIGKILL");
      started.cleanup();
    }
  });

  // 448-S1-2: the copy leaves .git out, and the step reads only the node_modules folders its mirror links lead into, so
  // a networked build's read of a token in the checkout's .git/config is refused; with no sandbox the token is read.
  it("keeps the checkout's .git/config out of reach of a networked step in its copy, which still reads the installed packages", () => {
    const target = fresh("harvey-2450-target-");
    mkdirSync(join(target, ".git"));
    writeFileSync(join(target, ".git", "config"), "[remote \"origin\"]\n\turl = https://oauth2:glpat-FAKE2450TOKEN@gitlab.example/x.git\n");
    mkdirSync(join(target, "node_modules", "left-pad"), { recursive: true });
    writeFileSync(join(target, "node_modules", "left-pad", "package.json"), '{"name":"left-pad"}');
    writeFileSync(join(target, "package.json"), '{"name":"client"}');
    const staged = stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-build-", "build");
    try {
      const cat = (sandbox: ClientSandbox, path: string): { ok: boolean; output: string } => runClientStep(sandbox, { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "/bin/cat", [path], staged.appDir, {});
      const token = cat(clientSandbox(), join(target, ".git", "config"));
      expect(token.ok).toBe(false);
      expect(token.output).toMatch(/Operation not permitted/);
      expect(token.output).not.toContain("glpat-FAKE2450TOKEN");
      expect(cat(clientSandbox(), join(staged.appDir, "node_modules", "left-pad", "package.json"))).toEqual({ ok: true, output: '{"name":"left-pad"}' });
      expect(cat(NONE, join(target, ".git", "config")).output).toContain("glpat-FAKE2450TOKEN");
    } finally {
      releaseCopy(staged.copy);
    }
  });

  // GitLab #3317: a package the system opens but does not resolve is not in the copy, so the step is refused, naming it,
  // rather than failing on a missing module. The path-length limit this needs is macOS's; Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("refuses a copy whose installed links do not resolve, naming the root's and a member's", () => {
    const target = fresh("harvey-2450-target-");
    writeFileSync(join(target, "package.json"), '{"name":"client"}');
    for (const dir of ["node_modules/left-pad", "packages/a/node_modules", "vendor/node_modules"]) mkdirSync(join(target, dir), { recursive: true });
    withOverlongPath(join(target, "vendor", "node_modules"), join(target, "vendor"), (via) => {
      symlinkSync(`../vendor/node_modules/${via}`, join(target, "node_modules", "far"));
      symlinkSync(`../../../vendor/node_modules/${via}`, join(target, "packages", "a", "node_modules", "far away"));
      expect(() => stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-build-", "build")).toThrow(
        "the target's node_modules holds 2 link(s) whose real path the operating system does not resolve (node_modules/far, packages/a/node_modules/far%20away), which Harvey does not follow, so the build was not run");
    });
  });

  // GitLab #3324.
  it("finishes on a link pair in the root's and a member's node_modules", () => {
    const target = fresh("harvey-2450-target-");
    writeFileSync(join(target, "package.json"), '{"name":"client"}');
    for (const dir of ["node_modules", "packages/a/node_modules"]) plantLinkPair(join(target, dir), join(target, "x"));
    for (const dir of ["k", "y"]) writeFileSync(join(target, "x", dir, "index.js"), "module.exports = 1;\n");
    const staged = finishes(() => stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-build-", "build"));
    try {
      for (const dir of ["node_modules", "packages/a/node_modules"]) expect(realpathSync.native(join(staged.copy, dir, "k"))).toBe(join(staged.copy, "x", "k"));
    } finally {
      releaseCopy(staged.copy);
    }
  });

  // 448-R1-2: a workspace member whose dependency is hoisted to the workspace root builds in the sandbox from a copy of
  // that root, as it does in place; named alone with no --checkout-root, the copy is refused, naming the flag.
  it("builds a workspace member against its root's hoisted packages from a copy of the root", () => {
    const root = fresh("harvey-2450-ws-");
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "zq-2450-ws", private: true, workspaces: ["apps/*"] }));
    mkdirSync(join(root, "node_modules", "dep"), { recursive: true });
    writeFileSync(join(root, "node_modules", "dep", "package.json"), JSON.stringify({ name: "dep", version: "1.0.0", main: "index.js" }));
    writeFileSync(join(root, "node_modules", "dep", "index.js"), 'module.exports = "hoisted dependency";');
    const member = join(root, "apps", "web");
    mkdirSync(member, { recursive: true });
    writeFileSync(join(member, "package.json"), JSON.stringify({ name: "web", version: "1.0.0", dependencies: { dep: "1.0.0" } }));
    const staged = stageBuildCopy(member, { target: member, checkoutRoot: root }, "harvey-2450-build-", "build");
    try {
      expect(staged.appDir).toBe(join(staged.copy, "apps", "web"));
      const built = runClientStep(clientSandbox(), { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, process.execPath, ["-e", "console.log(require('dep'))"], staged.appDir, {});
      expect(built).toEqual({ ok: true, output: "hoisted dependency\n" });
      expect(staged.access.readTrees).not.toContain(root);
    } finally {
      releaseCopy(staged.copy);
    }
    expect(() => stageBuildCopy(member, { target: member, checkoutRoot: undefined }, "harvey-2450-build-", "build")).toThrow(/rerun with --checkout-root naming that folder \(\.\.\/\.\. from the target\) to copy it, or with HARVEY_CLIENT_SANDBOX=unavailable/);
  });
});

// 448-R1-2: which Prisma CLI the sandboxed `npx --yes <prismaCliSpec> --version` runs for a workspace member whose spec is
// not a range (`latest`, `workspace:*`, `catalog:`, which prismaCliSpec turns into bare `prisma`): the one hoisted to the
// workspace root, as it does in place, read through the copy's mirrored node_modules. Offline, so the registry is not
// asked (a registry answer would be the latest Prisma).
describe.runIf(SEATBELT)("the Prisma CLI a workspace member resolves in the sandbox (GitLab #2450)", () => {
  it.each(["latest", "workspace:*", "catalog:"])("runs the hoisted local CLI for a `%s` spec, as in place", (spec) => {
    const root = fresh("harvey-2450-prisma-ws-");
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ name: "zq-2450-prisma-ws", private: true, workspaces: ["apps/*"] }));
    const cli = join(root, "node_modules", "prisma");
    mkdirSync(join(cli, "build"), { recursive: true });
    writeFileSync(join(cli, "package.json"), JSON.stringify({ name: "prisma", version: "6.9.9", bin: { prisma: "build/index.js" } }));
    writeFileSync(join(cli, "build", "index.js"), "#!/usr/bin/env node\nconsole.log('prisma : 6.9.9 (hoisted local)');\n", { mode: 0o755 });
    mkdirSync(join(root, "node_modules", ".bin"));
    symlinkSync("../prisma/build/index.js", join(root, "node_modules", ".bin", "prisma"));
    const member = join(root, "apps", "web");
    mkdirSync(member, { recursive: true });
    writeFileSync(join(member, "package.json"), JSON.stringify({ name: "web", version: "1.0.0", devDependencies: { prisma: spec } }));
    const cliSpec = prismaCliSpec(member);
    expect(cliSpec).toBe("prisma");
    const staged = stageBuildCopy(member, { target: member, checkoutRoot: root }, "harvey-2450-prisma-", "Prisma CLI");
    try {
      const run = runClientStep(clientSandbox(), { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "npx", ["--yes", cliSpec, "--version"], staged.appDir, { npm_config_cache: join(staged.copy, ".harvey-npm-cache"), npm_config_offline: "true" });
      expect(run).toEqual({ ok: true, output: "prisma : 6.9.9 (hoisted local)\n" });
    } finally {
      releaseCopy(staged.copy);
    }
  });
});

describe("stageBuildCopy (GitLab #2450)", () => {
  it("copies the target's install root without node_modules, .git or .next, mirrors its packages by link, and opens only node_modules", () => {
    const target = fresh("harvey-2450-target-");
    mkdirSync(join(target, "node_modules", "left-pad"), { recursive: true });
    writeFileSync(join(target, "node_modules", "left-pad", "package.json"), "{}");
    mkdirSync(join(target, ".git"));
    mkdirSync(join(target, ".next"));
    writeFileSync(join(target, ".next", "stale"), "old build");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client" }));
    const { copy, appDir, access } = stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-build-", "build");
    try {
      expect(appDir).toBe(copy);
      expect(readFileSync(join(copy, "package.json"), "utf8")).toBe(JSON.stringify({ name: "client" }));
      expect(existsSync(join(copy, ".git")) || existsSync(join(copy, ".next"))).toBe(false);
      expect(lstatSync(join(copy, "node_modules")).isSymbolicLink()).toBe(false);
      expect(readlinkSync(join(copy, "node_modules", "left-pad"))).toBe(join(target, "node_modules", "left-pad"));
      expect(access.readTrees).toContain(join(target, "node_modules"));
      expect(access.readTrees).not.toContain(target);
    } finally {
      releaseCopy(copy);
    }
    expect(existsSync(copy)).toBe(false);
  });

  // GitLab #3000: Next's browserslist walks up from the real path of a package its copy links to, and stats each
  // folder's package.json; a denied file fails with EPERM (not the ENOENT it tolerates) and the build stops.
  it("opens the checkout's marker files beside its node_modules, and no other file of the checkout (GitLab #3000)", () => {
    const target = fresh("harvey-3000-target-");
    mkdirSync(join(target, "node_modules", "left-pad"), { recursive: true });
    mkdirSync(join(target, "apps", "web", "node_modules", "dep"), { recursive: true });
    mkdirSync(join(target, ".git"));
    for (const name of ["package.json", ".browserslistrc", ".env", "secrets.txt"]) writeFileSync(join(target, name), "x");
    writeFileSync(join(target, "apps", "web", "package.json"), "{}");
    writeFileSync(join(target, "apps", "other.json"), "{}");
    writeFileSync(join(target, "elsewhere-browserslist"), "x");
    symlinkSync(join(target, "secrets.txt"), join(target, "browserslist"));
    const { copy, access } = stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-3000-build-", "build");
    try {
      expect(access.readTrees).toContain(join(target, "package.json"));
      expect(access.readTrees).toContain(join(target, ".browserslistrc"));
      expect(access.readTrees).toContain(join(target, "apps", "web", "package.json"));
      for (const closed of [target, join(target, ".env"), join(target, "secrets.txt"), join(target, "browserslist"), join(target, ".git"), join(target, "apps", "other.json")]) {
        expect(access.readTrees).not.toContain(closed);
      }
      expect(access.treeBounds).toEqual(access.readTrees);
    } finally {
      releaseCopy(copy);
    }
  });

  // The failing direction is the real sandbox: without the marker grant this build stops on the stat of package.json.
  it.runIf(SEATBELT)("builds in the sandbox a package that stats every folder's package.json above its linked packages (GitLab #3000)", () => {
    const target = fresh("harvey-3000-target-");
    mkdirSync(join(target, "node_modules", "walker"), { recursive: true });
    writeFileSync(join(target, "node_modules", "walker", "index.js"), "module.exports = 1;\n");
    writeFileSync(join(target, ".env"), "SECRET=1\n");
    const walk = "const fs = require('fs'), path = require('path'); let dir = path.dirname(require.resolve('walker')); const seen = []; for (;;) { const p = path.join(dir, 'package.json'); try { fs.statSync(p); seen.push('found'); } catch (e) { if (e.code !== 'ENOENT') throw e; } if (path.dirname(dir) === dir || dir === process.argv[1]) break; dir = path.dirname(dir); } let env = 'closed'; try { fs.readFileSync(path.join(process.argv[1], '.env')); env = 'OPEN'; } catch (e) { if (e.code !== 'EPERM' && e.code !== 'EACCES') throw e; } console.log('walked ' + seen.length + ' env ' + env);";
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "walker-app", scripts: { build: `node -e "${walk.replaceAll('"', '\\"')}" ${target}` } }));
    const staged = stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-3000-build-", "build");
    try {
      const built = runClientStep(clientSandbox(), { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "npm", ["run", "build"], staged.appDir, {});
      expect(built.output).toContain("walked 1 env closed");
      expect(built.ok).toBe(true);
    } finally {
      releaseCopy(staged.copy);
    }
  });

  // GitLab #3000, 142-R1-1: the note's wording is pinned to what the access list opens. Outside node_modules the build
  // copy opens marker files only, each in a folder on the way from a mirrored node_modules up to the checkout's root or
  // above the root, and the note says exactly that.
  it("opens outside node_modules only the marker files the sandbox note names, in the folders it names (GitLab #3000)", () => {
    const base = fresh("harvey-3000-base-");
    const root = join(base, "repo");
    mkdirSync(join(root, "apps", "web", "node_modules", "dep"), { recursive: true });
    mkdirSync(join(root, "apps", "other"), { recursive: true });
    mkdirSync(join(root, "apps", "web", "src"), { recursive: true });
    for (const file of [join(base, "package.json"), join(base, "notes.txt"), join(root, "package.json"), join(root, "apps", "package.json"), join(root, "apps", "web", "package.json"), join(root, "apps", "other", "package.json"), join(root, "apps", "web", "src", "package.json"), join(root, "apps", "web", "secret.env")]) {
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(file, "{}");
    }
    const { copy, access } = stageBuildCopy(root, { target: root, checkoutRoot: undefined }, "harvey-3000-build-", "build");
    try {
      const note = sandboxStepNote("The target's build", "checkout-packages", { connect: [], registry: true });
      const named = ["package.json", ".browserslistrc", "browserslist"];
      for (const name of named) expect(note).toContain(name);
      expect(note).toContain("of every folder from those node_modules folders up to the checkout's root and of the folders above it, only the");
      const outside = access.readTrees.filter((tree) => !tree.split("/").includes("node_modules"));
      for (const entry of outside) {
        expect(named).toContain(entry.slice(entry.lastIndexOf("/") + 1));
        const folder = entry.slice(0, entry.lastIndexOf("/"));
        const onTheWay = folder === join(root, "apps", "web") || folder === join(root, "apps") || folder === root || base === folder || base.startsWith(`${folder}/`);
        expect(onTheWay, entry).toBe(true);
      }
      for (const opened of [join(root, "apps", "web", "package.json"), join(root, "apps", "package.json"), join(root, "package.json"), join(base, "package.json")]) expect(outside).toContain(opened);
      for (const closed of [join(root, "apps", "other", "package.json"), join(root, "apps", "web", "src", "package.json"), join(root, "apps", "web", "secret.env"), join(base, "notes.txt")]) expect(access.readTrees).not.toContain(closed);
    } finally {
      releaseCopy(copy);
    }
  });

  it("refuses a target whose node_modules leads outside what the build may read", () => {
    const target = fresh("harvey-2450-target-");
    const elsewhere = fresh("harvey-2450-elsewhere-");
    writeFileSync(join(target, "package.json"), "{}");
    mkdirSync(join(elsewhere, "nm"));
    symlinkSync(join(elsewhere, "nm"), join(target, "node_modules"));
    expect(() => stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-build-", "build")).toThrow(BuildCopyError);
    expect(() => stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-build-", "build")).toThrow("so the build was not run");
  });
});

describe("assignServicePorts (GitLab #2450, 448-S1-1)", () => {
  it("gives each service a port Harvey picked that is free and not reserved, keeping scheme, host and path, and says so", () => {
    const busy = new Set<number>();
    const first = assignServicePorts({ B_SERVICE_URL: "http://localhost:4000/api", A_SERVICE_URL: "http://127.0.0.1:3001" }, "seed", (port) => busy.has(port), []);
    if ("refused" in first) throw new Error(first.refused);
    const [a, b] = first.ports;
    expect([a!.key, b!.key]).toEqual(["A_SERVICE_URL", "B_SERVICE_URL"]);
    expect(new Set([a!.port, b!.port, 3001, 4000]).size).toBe(4);
    for (const { port } of first.ports) expect(port >= 47_000 && port < 49_000).toBe(true);
    expect(first.env).toEqual({ A_SERVICE_URL: `http://127.0.0.1:${a!.port}`, B_SERVICE_URL: `http://localhost:${b!.port}/api` });
    expect(first.moved[0]).toContain(`was given local port ${a!.port} for this service, not the port its files name (3001)`);
    busy.add(a!.port);
    const second = assignServicePorts({ A_SERVICE_URL: "http://127.0.0.1:3001" }, "seed", (port) => busy.has(port), [b!.port]);
    if ("refused" in second) throw new Error(second.refused);
    expect([a!.port, b!.port]).not.toContain(second.ports[0]!.port);
  });

  it("refuses, naming the variable, when no free port is found", () => {
    expect(assignServicePorts({ RAG_SERVICE_URL: "http://127.0.0.1:3001" }, "seed", () => true, [])).toEqual({ refused: "no free local port was found for the service the app names in RAG_SERVICE_URL, so the app was not started (GitLab #2450)" });
  });
});

describe("the sandbox notes follow the grant (GitLab #2450, 448-S1-3)", () => {
  it("names every port and network the grant opens, and the any-host database port of a remote Docker daemon", () => {
    expect(describeStepNetwork({ listen: [3000, 47012], connect: [54321, 54322] })).toBe("On the network it could only listen on local ports 3000 and 47012 and connect to them; and connect to local ports 54321 and 54322 of the disposable stack Harvey stood up for the run. A local port named here is also reachable at this machine's local-network address, at the same number.");
    const remote = describeStepNetwork({ connect: [], connectAnyHost: [5433], registry: true });
    expect(remote).toContain("connect to port 5433 on every host, on the internet, on the auditing machine and on its local network");
    expect(remote).toContain("connect to port 443 on any host and look up any name through the system resolver");
    expect(describeStepNetwork({ connect: [] })).toBe("It had no network.");
    expect(sandboxStepNote("The target's build", "checkout-packages", { connect: [], registry: true })).toMatch(/^The target's build ran inside Harvey's client-code sandbox, .*it read only that copy, the checkout's installed packages \(its node_modules folders, those of the folders above it and the workspace packages they link to, and, of every folder from those node_modules folders up to the checkout's root and of the folders above it, only the package.json, .browserslistrc and browserslist files, never the rest of the checkout\) and named toolchain folders.* port 443 on any host/);
  });

  it("finds the line where the sandbox refused the step", () => {
    expect(sandboxDenialLine("> next start\nError: listen EPERM: operation not permitted 127.0.0.1:3001\n    at Server.setupListenHandle")).toBe("Error: listen EPERM: operation not permitted 127.0.0.1:3001");
    // 448-S2-2: no machine-local path survives: the home folder is written `~`, any other absolute path `<path>`.
    expect(sandboxDenialLine("cat: /x/.git/config: Operation not permitted")).toBe("cat: <path>: Operation not permitted");
    expect(sandboxDenialLine("Error: EPERM: operation not permitted, mkdir '/Users/operator-2450/.cache/node/corepack/v1/pnpm'", undefined, "/Users/operator-2450")).toBe("Error: EPERM: operation not permitted, mkdir '~/.cache/node/corepack/v1/pnpm'");
    expect(sandboxDenialLine("open '/private/var/root-2450/x' EPERM operation not permitted", undefined, "/Users/operator-2450")).toBe("open '<path>' EPERM operation not permitted");
    expect(sandboxDenialLine("Error: Cannot find module 'dep'")).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// 448-R2-1, 448-R2-3 (fix round 2): the build copy against workspaces a real package manager installed, never hand-made
// links. Each shape is written here, installed offline by the real npm or pnpm into a scratch folder, built in the
// sandbox from stageBuildCopy's copy (the Lighthouse build's path), and its checkout compared before and after: nothing
// may be written into it. pnpm cases are skipped, with the reason in their title, when pnpm is not on PATH.
// ---------------------------------------------------------------------------------------------------------------------

const PNPM = findOnPath("pnpm", process.env.PATH);
const NPM = findOnPath("npm", process.env.PATH);

function writeTree(root: string, files: Record<string, string>): void {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), text);
  }
}

/** Runs a real package manager offline in `cwd`, with its own HOME and store under `home`; throws its output on failure. */
function install(bin: string, args: string[], cwd: string, home: string): void {
  execFileSync(bin, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { PATH: process.env.PATH ?? "", HOME: home, npm_config_cache: join(home, "npm-cache"), npm_config_store_dir: join(home, "pnpm-store"), npm_config_offline: "true", CI: "1" } });
}

/** Every path under `root` with its kind, size, link target and modification time: a write anywhere changes it. */
function snapshot(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafe(dir)) {
      const stat = lstatSync(entry.path);
      out.push(`${entry.path}|${stat.isSymbolicLink() ? `link:${readlinkSync(entry.path)}` : stat.isDirectory() ? "dir" : `file:${stat.size}`}|${stat.mtimeMs}`);
      if (entry.isDirectory && !entry.isSymbolicLink) walk(entry.path);
    }
  };
  walk(root);
  return out.sort();
}

// As a monorepo build does (Turborepo builds a member's workspace dependencies first), it writes beside the package it
// resolves: into the copy's sibling package when the link leads there, refused in the client's own folder otherwise.
const BUILD = "node -e \"const fs = require('fs'); fs.writeFileSync(require.resolve('@repo/ui') + '.built', 'x'); console.log(require('@repo/ui'))\"";

/** pnpm's default workspace layout (as the Turborepo pnpm template): apps/web -> @repo/ui -> @repo/util, all workspace:*. */
function pnpmWorkspace(root: string, home: string): void {
  writeTree(root, {
    ".git/HEAD": "ref: refs/heads/main\n",
    "package.json": JSON.stringify({ name: "zq-2450-turbo", private: true }),
    "pnpm-workspace.yaml": "packages:\n  - \"apps/*\"\n  - \"packages/*\"\n",
    "apps/web/package.json": JSON.stringify({ name: "web", private: true, scripts: { build: BUILD }, dependencies: { "@repo/ui": "workspace:*" }, devDependencies: { prisma: "workspace:*" } }),
    "packages/ui/package.json": JSON.stringify({ name: "@repo/ui", version: "1.0.0", main: "index.js", dependencies: { "@repo/util": "workspace:*" } }),
    "packages/ui/index.js": "module.exports = 'ui built with ' + require('@repo/util');\n",
    "packages/util/package.json": JSON.stringify({ name: "@repo/util", version: "1.0.0", main: "index.js" }),
    "packages/util/index.js": "module.exports = 'util';\n",
    "packages/prisma/package.json": JSON.stringify({ name: "prisma", version: "6.9.9", bin: { prisma: "build/index.js" } }),
    "packages/prisma/build/index.js": "#!/usr/bin/env node\nconsole.log('prisma : 6.9.9 (workspace local)');\n",
  });
  install(PNPM!, ["install", "--offline", "--config.confirmModulesPurge=false"], root, home);
}

/** npm's hoisted workspace: the root's node_modules links @repo/ui and @repo/util to their folders. */
function npmWorkspace(root: string, home: string): void {
  writeTree(root, {
    ".git/HEAD": "ref: refs/heads/main\n",
    "package.json": JSON.stringify({ name: "zq-2450-npmws", private: true, workspaces: ["apps/*", "packages/*"] }),
    "apps/web/package.json": JSON.stringify({ name: "web", version: "1.0.0", scripts: { build: BUILD }, dependencies: { "@repo/ui": "1.0.0" } }),
    "packages/ui/package.json": JSON.stringify({ name: "@repo/ui", version: "1.0.0", main: "index.js", dependencies: { "@repo/util": "1.0.0" } }),
    "packages/ui/index.js": "module.exports = 'ui built with ' + require('@repo/util');\n",
    "packages/util/package.json": JSON.stringify({ name: "@repo/util", version: "1.0.0", main: "index.js" }),
    "packages/util/index.js": "module.exports = 'util';\n",
  });
  install(NPM!, ["install", "--offline", "--no-audit", "--no-fund"], root, home);
}

/** A single package that installed a vendored package of its own. */
function singlePackage(root: string, home: string): void {
  writeTree(root, {
    ".git/HEAD": "ref: refs/heads/main\n",
    "package.json": JSON.stringify({ name: "single", version: "1.0.0", scripts: { build: BUILD }, dependencies: { "@repo/ui": "file:./vendor/ui" } }),
    "vendor/ui/package.json": JSON.stringify({ name: "@repo/ui", version: "1.0.0", main: "index.js" }),
    "vendor/ui/index.js": "module.exports = 'ui built with vendor';\n",
  });
  install(NPM!, ["install", "--offline", "--no-audit", "--no-fund"], root, home);
}

/** A sub-app with no lockfile or dependency of its own under a root that installed for it, with no workspaces. */
function lockAbove(root: string, home: string): void {
  writeTree(root, {
    ".git/HEAD": "ref: refs/heads/main\n",
    "package.json": JSON.stringify({ name: "legacy-root", version: "1.0.0", dependencies: { "@repo/ui": "file:./vendor/ui" } }),
    "vendor/ui/package.json": JSON.stringify({ name: "@repo/ui", version: "1.0.0", main: "index.js" }),
    "vendor/ui/index.js": "module.exports = 'ui built with the root install';\n",
    "apps/web/package.json": JSON.stringify({ name: "web", version: "1.0.0", scripts: { build: BUILD } }),
  });
  install(NPM!, ["install", "--offline", "--no-audit", "--no-fund"], root, home);
}

const SHAPES: { name: string; needs: string | undefined; make: (root: string, home: string) => void; target: string; checkoutRoot: boolean; built: string }[] = [
  { name: "a pnpm workspace member linked to its sibling packages", needs: PNPM, make: pnpmWorkspace, target: "apps/web", checkoutRoot: true, built: "ui built with util" },
  { name: "an npm hoisted workspace member", needs: NPM, make: npmWorkspace, target: "apps/web", checkoutRoot: true, built: "ui built with util" },
  { name: "a single package", needs: NPM, make: singlePackage, target: "", checkoutRoot: false, built: "ui built with vendor" },
  { name: "a sub-app with no lockfile of its own under a non-workspace root", needs: NPM, make: lockAbove, target: "apps/web", checkoutRoot: true, built: "ui built with the root install" },
];

describe.runIf(SEATBELT)("the build copy of a really installed checkout (GitLab #2450, 448-R2-1, 448-R2-3)", () => {
  for (const shape of SHAPES) {
    it.skipIf(shape.needs === undefined)(`builds ${shape.name} in the sandbox from its copy and writes nothing into the checkout${shape.needs === undefined ? " (skipped: its package manager is not on PATH)" : ""}`, () => {
      const root = fresh("harvey-2450-ws-");
      const home = fresh("harvey-2450-home-");
      shape.make(root, home);
      const target = join(root, shape.target);
      const before = snapshot(root);
      const staged = stageBuildCopy(target, { target, checkoutRoot: shape.checkoutRoot ? root : undefined }, "harvey-2450-ws-build-", "build");
      try {
        const built = runClientStep(clientSandbox(), { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "npm", ["run", "build"], staged.appDir, {});
        expect(built.output).toContain(shape.built);
        expect(built.ok).toBe(true);
      } finally {
        releaseCopy(staged.copy);
      }
      expect(snapshot(root)).toEqual(before);
    });
  }

  // 448-R2-3: named alone, the sub-app's packages are installed above what the operator named; the refusal says so for a
  // step that installs nothing, and names both remedies.
  it.skipIf(NPM === undefined)("refuses a sub-app named alone whose packages its root installed, naming --checkout-root and HARVEY_CLIENT_SANDBOX=unavailable", () => {
    const root = fresh("harvey-2450-ws-");
    lockAbove(root, fresh("harvey-2450-home-"));
    const target = join(root, "apps", "web");
    expect(() => stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-ws-build-", "build")).toThrow("the build resolves its packages from ../.. from the folder named as the audit target, above that folder, and Harvey copies nothing above it for a sandboxed build, so the build was not run; rerun with --checkout-root naming that folder (../.. from the target) to copy it, or with HARVEY_CLIENT_SANDBOX=unavailable to run the build with no sandbox, in the checkout itself");
  });

  // 448-R2-1 with the Prisma CLI: a `workspace:*` spec (prismaCliSpec -> bare `prisma`) runs the workspace's own CLI
  // through pnpm's .bin shim in the copy, as in place.
  it.skipIf(PNPM === undefined)(`runs a pnpm workspace member's own Prisma CLI from the copy${PNPM === undefined ? " (skipped: pnpm is not on PATH)" : ""}`, () => {
    const root = fresh("harvey-2450-ws-");
    const home = fresh("harvey-2450-home-");
    pnpmWorkspace(root, home);
    const target = join(root, "apps", "web");
    const before = snapshot(root);
    const staged = stageBuildCopy(target, { target, checkoutRoot: root }, "harvey-2450-prisma-", "Prisma CLI");
    try {
      const run = runClientStep(clientSandbox(), { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "npx", ["--yes", prismaCliSpec(target), "--version"], staged.appDir, { npm_config_cache: join(staged.copy, ".harvey-npm-cache"), npm_config_offline: "true" });
      expect(run).toEqual({ ok: true, output: "prisma : 6.9.9 (workspace local)\n" });
    } finally {
      releaseCopy(staged.copy);
    }
    expect(snapshot(root)).toEqual(before);
  });

  // The original workspace packages pnpm's links lead to are read for their code only: a package's .git and .env stay
  // closed (withoutLocalState, withoutEnvFiles), and with no sandbox both are read.
  it.skipIf(PNPM === undefined)(`keeps a linked workspace package's .git and .env closed while its code is read${PNPM === undefined ? " (skipped: pnpm is not on PATH)" : ""}`, () => {
    const root = fresh("harvey-2450-ws-");
    pnpmWorkspace(root, fresh("harvey-2450-home-"));
    writeTree(root, { "packages/ui/.env": "UI_SECRET=FAKE-2450-ENV\n", "packages/ui/.git/config": "[remote \"origin\"]\n\turl = https://oauth2:glpat-FAKE2450PKG@gitlab.example/ui.git\n" });
    const target = join(root, "apps", "web");
    const staged = stageBuildCopy(target, { target, checkoutRoot: root }, "harvey-2450-ws-build-", "build");
    try {
      const cat = (sandbox: ClientSandbox, path: string): { ok: boolean; output: string } => runClientStep(sandbox, { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "/bin/cat", [path], staged.appDir, {});
      expect(cat(clientSandbox(), join(root, "packages", "ui", "index.js")).ok).toBe(true);
      for (const secret of [".env", ".git/config"]) {
        const read = cat(clientSandbox(), join(root, "packages", "ui", secret));
        expect(read.ok, secret).toBe(false);
        expect(read.output, secret).toMatch(/Operation not permitted/);
        expect(cat(NONE, join(root, "packages", "ui", secret)).output, secret).toMatch(/FAKE-?2450/);
      }
    } finally {
      releaseCopy(staged.copy);
    }
  });

  // 448-S3-1, the security review's reproduction (probeG.ts): a checkout that commits links in its node_modules to its own
  // .git, at the top and in pnpm's .pnpm/node_modules, and one to a folder with a package.json that no workspace pattern
  // lists. None of them is a workspace package, so none is opened: the networked build reads neither the checkout's
  // .git/config nor that folder's file, and still reads the linked package's code. With no sandbox both are read.
  it.skipIf(PNPM === undefined)(`opens no link target that is not a workspace package: a planted link to the checkout's .git stays closed${PNPM === undefined ? " (skipped: pnpm is not on PATH)" : ""}`, () => {
    const root = fresh("harvey-2450-ws-");
    pnpmWorkspace(root, fresh("harvey-2450-home-"));
    writeTree(root, { ".git/config": "[remote \"origin\"]\n\turl = https://oauth2:glpat-FAKE2450ROOT@gitlab.example/x.git\n", "unlisted/package.json": JSON.stringify({ name: "unlisted" }), "unlisted/token": "FAKE-2450-UNLISTED\n" });
    symlinkSync("../.git", join(root, "node_modules", "evil2"));
    // pnpm 11.18 creates .pnpm/node_modules on install and 11.1.3 does not (GitLab #2590): make it, so the planted link is there under either.
    mkdirSync(join(root, "node_modules", ".pnpm", "node_modules"), { recursive: true });
    symlinkSync("../../../.git", join(root, "node_modules", ".pnpm", "node_modules", "evil"));
    symlinkSync("../unlisted", join(root, "node_modules", "evil3"));
    const target = join(root, "apps", "web");
    const staged = stageBuildCopy(target, { target, checkoutRoot: root }, "harvey-2450-ws-build-", "build");
    try {
      expect(staged.access.readTrees.filter((tree) => tree === join(root, ".git") || tree === join(root, "unlisted"))).toEqual([]);
      const cat = (sandbox: ClientSandbox, path: string): { ok: boolean; output: string } => runClientStep(sandbox, { copy: staged.copy, ...staged.access, ports: { connect: [], registry: true } }, "/bin/cat", [path], staged.appDir, {});
      expect(cat(clientSandbox(), join(root, "packages", "ui", "index.js")).ok).toBe(true);
      for (const secret of [".git/config", "node_modules/evil2/config", "node_modules/.pnpm/node_modules/evil/config", "unlisted/token", "node_modules/evil3/token"]) {
        const read = cat(clientSandbox(), join(root, secret));
        expect(read.ok, secret).toBe(false);
        expect(read.output, secret).toMatch(/Operation not permitted/);
        expect(cat(NONE, join(root, secret)).output, secret).toMatch(/FAKE-?2450/);
      }
    } finally {
      releaseCopy(staged.copy);
    }
  });
});

// In-repo fixtures (448-R2-3): Harvey's own targets sit under its root pnpm-lock.yaml, whose workspace does not list
// them, and install nothing there. The build copy's rule copies each fixture alone; the install's rule refused them.
describe("the build copy of Harvey's own fixtures (GitLab #2450, 448-R2-3)", () => {
  it.each(["targets/prisma-xtenant-app", "targets/calibration/fixtures/legacy-app"])("copies %s alone", (fixture) => {
    const target = join(ROOT, fixture);
    const staged = stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-2450-fixture-", "build");
    try {
      expect(staged.appDir).toBe(staged.copy);
      expect(existsSync(join(staged.copy, "package.json"))).toBe(true);
    } finally {
      releaseCopy(staged.copy);
    }
  });
});

// GitLab #3386: a package the mirror refuses to stage reaches the step's caller as the build copy's own refusal.
describe("a build copy whose packages could not be staged (GitLab #3386)", () => {
  afterEach(() => { vi.doUnmock("./mutation-sandbox.js"); vi.resetModules(); });
  it("names the package and the step in the refusal, and keeps no copy", async () => {
    let made = "";
    vi.resetModules();
    vi.doMock("./mutation-sandbox.js", async (original) => ({
      ...await original<typeof import("./mutation-sandbox.js")>(),
      mirrorEveryNodeModules: (_source: string, copy: string) => { made = copy; throw new sourceCopy.SourceCopyError("Cannot stage installed package x"); },
    }));
    const sourceCopy = await import("./source-copy.js");
    const fresh = await import("./client-app-run.js");
    const target = join(ROOT, "targets/calibration/fixtures/legacy-app");
    expect(() => fresh.stageBuildCopy(target, { target, checkoutRoot: undefined }, "harvey-3386-build-", "build")).toThrow(new fresh.BuildCopyError("Cannot stage installed package x, so the build was not run"));
    expect(made).not.toBe("");
    expect(existsSync(made)).toBe(false);
  });
});

// 448-R2-2, 448-S2-1, 448-R3-1: the ports of an app's services, settled after the app answered (settleServicePorts), with
// a real sandboxed start script, Harvey's real PortHolder and the real listener read. 448-R2-2 (round 3): the caller is
// synchronous, as the stand-ups' runApp is: between the server's start and the settling nothing here yields to the event
// loop, so a log the server piped would not have reached this process; the log is the file startClientApp writes.
describe.runIf(SEATBELT)("the services' ports after the app answered (GitLab #2450, 448-R2-2, 448-S2-1, 448-R3-1, 448-R4-1)", () => {
  /**
   * A front on `appPort` and a second service whose listen (`listen`, a statement on `rag`) survives the service's error.
   * With `lookup`, the front first looks up a host name, which the sandboxed server has no resolver for, and logs the
   * failure (`getaddrinfo ENOTFOUND example.com`) before it listens: a denial that has nothing to do with the service.
   */
  const twoServers = (appPort: number, listen: string, lookup = false): string => `
const net = require("node:net");
const front = () => net.createServer((c) => c.end("front")).listen(${appPort}, "127.0.0.1", () => console.log("front ready"));
${lookup ? `require("node:dns").lookup("example.com", (e) => { console.error("front config fetch failed: " + (e ? e.message : "resolved")); front(); });` : "front();"}
const rag = net.createServer((c) => c.end("rag"));
rag.on("error", (e) => console.error("rag error " + e.message));
rag.on("listening", () => console.log("rag listening"));
${listen}
setTimeout(() => {}, 60000);`;
  const pause = (ms: number): void => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };

  /**
   * Starts the two servers with the service's port Harvey picked, waits synchronously until the front printed that it
   * is ready (read from the log file), then settles the services' ports at once, as runApp does after its health check.
   */
  function settle(listen: (assigned: number) => string, waitMs?: number, lookup = false): { settled: ReturnType<typeof settleServicePorts>; assigned: number; readLog: () => string; stop: () => void } {
    const holder = new PortHolder();
    holders.push(holder);
    let appPort = 0;
    const assigned = assignServicePorts({ RAG_SERVICE_URL: "http://127.0.0.1:3001" }, `settle-${process.pid}-${Date.now()}`, (port) => holder.hold(port) !== undefined, []);
    if ("refused" in assigned) throw new Error(assigned.refused);
    const ragPort = assigned.ports[0]!.port;
    // The front's port: one the holder reads free, released at once (the stand-ups' APP_PORT is fixed).
    for (let port = ragPort + 1; appPort === 0; port++) if (holder.hold(port) === undefined) { holder.release(port); appPort = port; }
    holder.release(ragPort);
    const copy = runCopy();
    const started = startClientApp(clientSandbox(), { copy, ports: { listen: [appPort, ragPort], connect: [] } }, process.execPath, ["-e", twoServers(appPort, listen(ragPort), lookup)], copy, {}, { detached: true, log: "file" });
    if ("refused" in started) throw new Error(started.refused);
    const stop = (): void => {
      try { process.kill(-started.child.pid!, "SIGKILL"); } catch { /* already gone */ }
      started.cleanup();
    };
    try {
      const deadline = Date.now() + 20_000;
      while (!started.readLog().includes("front ready") && Date.now() < deadline) pause(50);
      expect(started.readLog()).toContain("front ready");
      const settled = settleServicePorts({ services: assigned.ports, holder, read: (port) => readListeners(lsofRun, port, started.child.pid), appPgid: started.child.pid, readLog: started.readLog, target: copy, quote: (text) => text, ...(waitMs === undefined ? {} : { waitMs }) });
      return { settled, assigned: ragPort, readLog: started.readLog, stop };
    } catch (error) {
      stop();
      throw error;
    }
  }

  // 448-R2-2: the refusal is read from the file the sandboxed server writes, by a caller that never yields. 448-R4-1: it is
  // a refused listen, so it fails the boot once the wait ends, with the unrelated lookup failure in the same log.
  it("fails the boot, naming the variable and quoting the sandbox's refusal, when the service bound a port of its own", () => {
    const { settled, assigned, readLog, stop } = settle(() => `rag.listen(3001, "127.0.0.1");`, 1_000, true);
    const log = readLog();
    stop();
    expect(log).toContain("getaddrinfo ENOTFOUND example.com");
    expect(settled).toEqual({ failed: `the service the app names in RAG_SERVICE_URL did not listen on port ${assigned}, which Harvey gave it, and the sandbox refused an operation: rag error listen EPERM: operation not permitted 127.0.0.1:3001` });
  });

  // 448-R4-1, the defect review's reproduction (probe-settle.mts): a log that already holds an unrelated denial (a failed
  // name lookup) neither ends the wait for a service that binds 2.5 s after the front answers nor fails the boot for a
  // service that never binds; that one is dropped, for the caller to name.
  it("waits past an unrelated denial in the log for a late service, and keeps it", async () => {
    const { settled, assigned, readLog, stop } = settle((port) => `setTimeout(() => rag.listen(${port}, "127.0.0.1"), 2500);`, undefined, true);
    try {
      expect(readLog()).toContain("getaddrinfo ENOTFOUND example.com");
      expect(settled).toEqual({ unbound: [] });
      expect(await ask(assigned)).toBe("rag");
    } finally {
      stop();
    }
  });

  it("drops a service that never listened, naming it, when the log holds only an unrelated denial", () => {
    const { settled, assigned, readLog, stop } = settle(() => "", 1_000, true);
    const log = readLog();
    stop();
    expect(log).toContain("getaddrinfo ENOTFOUND example.com");
    expect(settled).toEqual({ unbound: [{ key: "RAG_SERVICE_URL", port: assigned }] });
  });

  it("holds the assigned port of a service that did not listen, so no other process can listen there for the rest of the run", () => {
    const { settled, assigned, stop } = settle(() => "", 1_000);
    try {
      expect(settled).toEqual({ unbound: [{ key: "RAG_SERVICE_URL", port: assigned }] });
      const other = execFileSync(process.execPath, ["-e", `const s = require("net").createServer(); s.on("error", (e) => { console.log(e.code); process.exit(0); }); s.listen({ port: ${assigned}, host: "127.0.0.1" }, () => { console.log("bound"); s.close(); });`], { encoding: "utf8" }).trim();
      expect(other).toBe("EADDRINUSE");
    } finally {
      stop();
    }
  });

  it("holds every other address of a service port the app bound, and accepts the app's own listener", () => {
    const { settled, assigned, stop } = settle((port) => `rag.listen(${port}, "127.0.0.1");`);
    try {
      expect(settled).toEqual({ unbound: [] });
      const other = execFileSync(process.execPath, ["-e", `const s = require("net").createServer(); s.on("error", (e) => { console.log(e.code); process.exit(0); }); s.listen({ port: ${assigned}, host: "::1" }, () => { console.log("bound"); s.close(); });`], { encoding: "utf8" }).trim();
      expect(other).toBe("EADDRINUSE");
    } finally {
      stop();
    }
  });

  // 448-R3-1, the defect review's reproduction (probe-ports.mts): a service that binds its port 2.5 s after the front
  // answers. Settled at once with no wait, Harvey's hold took the port and the service died on EADDRINUSE; with the
  // bounded wait it is the app's own listener, it answers, and the log holds no EADDRINUSE.
  it("waits for a service that binds a few seconds after the app answered, and leaves its port to it", async () => {
    const { settled, assigned, readLog, stop } = settle((port) => `setTimeout(() => rag.listen(${port}, "127.0.0.1"), 2500);`);
    try {
      expect(settled).toEqual({ unbound: [] });
      expect(await ask(assigned)).toBe("rag");
      expect(readLog()).toContain("rag listening");
      expect(readLog()).not.toContain("EADDRINUSE");
    } finally {
      stop();
    }
  });
});

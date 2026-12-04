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
import { afterEach, describe, expect, it } from "vitest";
import { assignServicePorts, BuildCopyError, describeStepNetwork, loopbackUrlPorts, runClientStep, sandboxDenialLine, sandboxStepNote, stageBuildCopy, startClientApp } from "./client-app-run.js";
import { releaseCopy } from "./client-install.js";
import { type ClientSandbox, clientSandbox } from "./client-sandbox.js";
import { makeRunFolder } from "./mutation-sandbox.js";
import { judgeServiceBinds, readListeners } from "./pentest/app-bind.js";
import { prismaCliSpec } from "./prisma-dynamic.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

const SEATBELT = process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec");
const NONE: ClientSandbox = { kind: "none", reason: "made up for this test" };

const dirs: string[] = [];
const servers: Server[] = [];
afterEach(() => {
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
    expect(() => stageBuildCopy(member, { target: member, checkoutRoot: undefined }, "harvey-2450-build-", "build")).toThrow(/rerun with --checkout-root naming it \(\.\.\/\.\. from the target\)/);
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
    expect(sandboxStepNote("The target's build", "checkout-packages", { connect: [], registry: true })).toMatch(/^The target's build ran inside Harvey's client-code sandbox, .*it read only that copy, the checkout's installed packages \(its node_modules folders and those of the folders above it, never the rest of the checkout\) and named toolchain folders.* port 443 on any host/);
  });

  it("finds the line where the sandbox refused the step", () => {
    expect(sandboxDenialLine("> next start\nError: listen EPERM: operation not permitted 127.0.0.1:3001\n    at Server.setupListenHandle")).toBe("Error: listen EPERM: operation not permitted 127.0.0.1:3001");
    expect(sandboxDenialLine("cat: /x/.git/config: Operation not permitted")).toBe("cat: /x/.git/config: Operation not permitted");
    expect(sandboxDenialLine("Error: Cannot find module 'dep'")).toBeUndefined();
  });
});

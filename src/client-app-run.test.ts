// GitLab #2450: the build, Prisma CLI and app-server children of the M2 stand-ups and M7 Lighthouse. The marker cases
// start a real child under the real profile, where Seatbelt exists, and the same child with no sandbox: a read outside
// the copy, a write outside it, a connection to a local port the step was not given and to another host are each refused
// in the sandbox and reach their target without it. The callers' seams are in src/pentest/live-standup.test.ts,
// src/pentest/prisma-standup.test.ts and src/cli/lighthouse-scan.test.ts.
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { connect, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { BuildCopyError, loopbackUrlPorts, runClientStep, stageBuildCopy, startClientApp } from "./client-app-run.js";
import { releaseCopy } from "./client-install.js";
import { type ClientSandbox, clientSandbox } from "./client-sandbox.js";
import { makeRunFolder } from "./mutation-sandbox.js";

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
  const server = createServer((socket) => socket.end());
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
  servers.push(server);
  return (server.address() as { port: number }).port;
}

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
    const pick = async (): Promise<number> => {
      const server = createServer();
      await new Promise<void>((done) => server.listen(0, "127.0.0.1", () => done()));
      const { port } = server.address() as { port: number };
      await new Promise<void>((done) => server.close(() => done()));
      return port;
    };
    const serve = async (sandbox: ClientSandbox, outsideWrite: string): Promise<Record<string, string>> => {
      const listenPort = await pick();
      const otherListenPort = await pick();
      const copy = runCopy();
      const started = startClientApp(sandbox, { copy, ports: { listen: listenPort, connect: [stackPort] } }, process.execPath, ["-e", probeScript({ outsideFile, outsideWrite, otherPort, stackPort, listenPort, otherListenPort })], copy, {}, { detached: true });
      if ("refused" in started) throw new Error(started.refused);
      try {
        let printed = "";
        started.child.stdout!.setEncoding("utf8");
        started.child.stdout!.on("data", (data: string) => { printed += data; });
        const deadline = Date.now() + 20_000;
        while (!printed.includes("ready") && Date.now() < deadline && started.child.exitCode === null) await new Promise((done) => setTimeout(done, 50));
        expect(printed).toContain("ready");
        const answer = await new Promise<string>((resolve, reject) => {
          let text = "";
          const socket = connect(listenPort, "127.0.0.1");
          socket.setEncoding("utf8");
          socket.on("data", (data: string) => { text += data; });
          socket.on("end", () => resolve(text));
          socket.on("error", reject);
        });
        return JSON.parse(answer) as Record<string, string>;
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
});

describe("stageBuildCopy (GitLab #2450)", () => {
  it("copies the target without node_modules, .git or .next, mirrors its packages by link, and leaves the target unwritten", () => {
    const target = fresh("harvey-2450-target-");
    mkdirSync(join(target, "node_modules", "left-pad"), { recursive: true });
    writeFileSync(join(target, "node_modules", "left-pad", "package.json"), "{}");
    mkdirSync(join(target, ".git"));
    mkdirSync(join(target, ".next"));
    writeFileSync(join(target, ".next", "stale"), "old build");
    writeFileSync(join(target, "package.json"), JSON.stringify({ name: "client" }));
    const { copy, access } = stageBuildCopy(target, "harvey-2450-build-", "build");
    try {
      expect(readFileSync(join(copy, "package.json"), "utf8")).toBe(JSON.stringify({ name: "client" }));
      expect(existsSync(join(copy, ".git")) || existsSync(join(copy, ".next"))).toBe(false);
      expect(lstatSync(join(copy, "node_modules")).isSymbolicLink()).toBe(false);
      expect(readlinkSync(join(copy, "node_modules", "left-pad"))).toBe(join(target, "node_modules", "left-pad"));
      expect(access.readTrees).toContain(target);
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
    expect(() => stageBuildCopy(target, "harvey-2450-build-", "build")).toThrow(BuildCopyError);
    expect(() => stageBuildCopy(target, "harvey-2450-build-", "build")).toThrow("so the build was not run");
  });
});

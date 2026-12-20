import * as crypto from "node:crypto";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { EventEmitter } from "node:events";
import { chmod, lstat, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { createServer, request as httpRequest } from "node:http";
import type { Socket } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, posix } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { promisify } from "node:util";
import { runInNewContext } from "node:vm";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { ReadinessSpawnRequest } from "./audit-readiness-authority.js";
import { createReadinessContainedProcessRunner, type ReadinessContainmentConfig } from "./readiness-process-containment.js";
import { cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";

const roots: string[] = [];
const targets: DisposableTarget[] = [];
const proxyCleanups: (() => Promise<void>)[] = [];
const config: ReadinessContainmentConfig | undefined = process.env.HARVEY_READINESS_DOCKER_SOCKET && process.env.HARVEY_READINESS_DOCKER_IMAGE ? {
  kind: "docker-local", socketPath: process.env.HARVEY_READINESS_DOCKER_SOCKET, imageId: process.env.HARVEY_READINESS_DOCKER_IMAGE,
} : undefined;
const bounds = { timeoutMs: 3_000, killGraceMs: 150, closeGraceMs: 400, redact: (text: string) => text };

afterEach(async () => {
  for (const close of proxyCleanups.splice(0)) await close();
  for (const target of targets.splice(0)) await cleanupDisposableTarget(target);
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

async function fixture(script: string, env: Record<string, string> = {}, args: string[] = [], parentOverride?: string) {
  const parent = await realpath(parentOverride ?? process.env.HARVEY_READINESS_SHARED_PARENT ?? tmpdir());
  const root = await realpath(await mkdtemp(join(parent, "harvey-contained-test-"))); roots.push(root);
  const source = join(root, "source"), scratch = join(root, "scratch");
  await mkdir(source); await mkdir(scratch);
  await writeFile(join(source, "child.cjs"), script);
  await writeFile(join(source, "package.json"), JSON.stringify({ name: "contained-test", version: "1.0.0", scripts: { test: "node child.cjs" } }));
  const created = await createDisposableTarget(source, { tempParent: scratch });
  if (created.status !== "ready") throw new Error(`Fixture unavailable: ${created.reasonCode}`);
  const target = created.target; targets.push(target);
  const request: ReadinessSpawnRequest = Object.freeze({ bin: "node", args: Object.freeze(["child.cjs", ...args]), cwd: target.targetRoot, shell: false, env: Object.freeze({ PATH: "/usr/local/bin:/usr/bin:/bin", HOME: join(target.root, "home"), TMPDIR: join(target.root, "tmp"), ...env }) });
  const runner = createReadinessContainedProcessRunner({ config, target, approvedEnvNames: Object.keys(env), assertArgv: () => undefined });
  return { target, request, runner, source };
}

async function runtimeProxy(parent: string, fail: "inspect-after-start" | "remove" | "none") {
  const owned = new Set<string>(), observedControls: string[] = [];
  const sockets = new Set<Socket>();
  let started = false;
  const server = createServer((req, res) => {
    if ((fail === "inspect-after-start" && started && req.method === "GET" && /\/containers\/.*\/json$/.test(req.url ?? "")) || (fail === "remove" && req.method === "DELETE")) { res.writeHead(503); res.end("fixture runtime failure"); return; }
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.once("end", () => {
      const raw = Buffer.concat(chunks);
      if (req.url?.includes("/containers/create")) observedControls.push(raw.toString("utf8"));
      if (req.url?.endsWith("/start")) started = true;
      const upstream = httpRequest({ socketPath: config!.socketPath, path: req.url, method: req.method, headers: req.headers }, (response) => {
        res.writeHead(response.statusCode ?? 502, response.headers);
        const body: Buffer[] = [];
        response.on("data", (chunk: Buffer) => { if (req.url?.includes("/containers/create")) body.push(chunk); });
        response.once("end", () => { if (body.length && response.statusCode === 201) { const created = JSON.parse(Buffer.concat(body).toString("utf8")); if (/^[a-f0-9]{64}$/.test(created.Id)) owned.add(created.Id); } });
        response.pipe(res);
      });
      upstream.once("error", () => { res.writeHead(502); res.end(); });
      upstream.end(raw);
    });
  });
  server.on("connection", (socket) => { sockets.add(socket); socket.once("close", () => sockets.delete(socket)); });
  server.on("upgrade", (req, downstream, head) => {
    const upstream = httpRequest({ socketPath: config!.socketPath, path: req.url, method: req.method, headers: req.headers });
    upstream.once("upgrade", (response, socket, upstreamHead) => {
      sockets.add(socket); socket.once("close", () => sockets.delete(socket));
      downstream.write(`HTTP/1.1 ${response.statusCode} Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n`);
      if (upstreamHead.length) downstream.write(upstreamHead);
      if (head.length) socket.write(head);
      downstream.pipe(socket); socket.pipe(downstream);
      downstream.on("error", () => socket.destroy()); socket.on("error", () => downstream.destroy());
    });
    upstream.once("error", () => downstream.destroy()); upstream.end();
  });
  const socketPath = join(parent, "runtime-proxy.sock");
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(socketPath, resolve); });
  await chmod(socketPath, 0o600);
  proxyCleanups.push(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    // These IDs came only from this proxy's successful create responses.
    for (const id of owned) await new Promise<void>((resolve, reject) => {
      const req = httpRequest({ socketPath: config!.socketPath, method: "DELETE", path: `/v1.44/containers/${id}?force=true&v=false`, timeout: 5_000 }, (res) => { res.resume(); res.once("end", () => res.statusCode === 204 || res.statusCode === 404 ? resolve() : reject(new Error("Owned fixture cleanup failed"))); });
      req.once("timeout", () => req.destroy(new Error("Owned fixture cleanup timed out"))); req.once("error", reject); req.end();
    });
  });
  return { socketPath, owned, observedControls };
}

/** Whether uid 0 in a container of the image, holding only readiness containment's SETUID and SETGID, may open `root` through the daemon's bind mount. */
async function containerRootOpens(root: string): Promise<boolean> {
  const call = (method: string, path: string, body?: unknown) => new Promise<string>((resolve, reject) => {
    const req = httpRequest({ socketPath: config!.socketPath, method, path: `/v1.44${path}`, headers: body === undefined ? {} : { "Content-Type": "application/json" } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (chunk: Buffer) => chunks.push(chunk));
      res.once("end", () => (res.statusCode ?? 0) < 300 ? resolve(Buffer.concat(chunks).toString("utf8")) : reject(new Error(`daemon ${method} answered ${res.statusCode}`)));
    });
    req.once("error", reject); req.end(body === undefined ? undefined : JSON.stringify(body));
  });
  const probe = "try{require('node:fs').closeSync(require('node:fs').openSync(process.argv[1],'r'));process.exitCode=0}catch(e){process.exitCode=e.code==='EACCES'?3:4}";
  const { Id: id } = JSON.parse(await call("POST", "/containers/create", { Image: config!.imageId, User: "0:0", Entrypoint: [config!.nodePath ?? "/usr/local/bin/node", "-e", probe, root], NetworkDisabled: true,
    HostConfig: { NetworkMode: "none", CapDrop: ["ALL"], CapAdd: ["SETUID", "SETGID"], SecurityOpt: ["no-new-privileges"], Mounts: [{ Type: "bind", Source: root, Target: root, ReadOnly: true }] } })) as { Id: string };
  try {
    await call("POST", `/containers/${id}/start`);
    const { StatusCode: code } = JSON.parse(await call("POST", `/containers/${id}/wait`)) as { StatusCode: number };
    expect([0, 3]).toContain(code);
    return code === 0;
  } finally { await call("DELETE", `/containers/${id}?force=true`); }
}

const STAND_IN_IMAGE =`sha256:${"b".repeat(64)}`;

/** The observer program the runner gives the container, read from its create request to a stand-in daemon that then refuses the create. */
async function observerProgram(): Promise<string> {
  const p = await fixture("");
  const socketPath = join(dirname(p.source), "d.sock");
  let program: unknown;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.once("end", () => {
      const reply = (status: number, body: unknown) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
      if (req.url === "/version") return reply(200, { Os: "linux", Version: "29.2.1", ApiVersion: "1.44" });
      if (req.url === `/v1.44/images/${STAND_IN_IMAGE}/json`) return reply(200, { Id: STAND_IN_IMAGE, Os: "linux", Config: {} });
      if (req.url?.startsWith("/v1.44/containers/create")) program = JSON.parse(Buffer.concat(chunks).toString("utf8")).Entrypoint?.[4];
      return reply(400, { message: "the stand-in daemon creates nothing" });
    });
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(socketPath, resolve); });
  proxyCleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  await chmod(socketPath, 0o600);
  // A controller running as root is refused before any create (containment-target-identity-unavailable), so stand in a user there.
  const ids = process as NodeJS.Process & { getuid: () => number; getgid: () => number };
  const [realUid, realGid] = [ids.getuid(), ids.getgid()];
  const uid = vi.spyOn(ids, "getuid").mockReturnValue(realUid || 1000), gid = vi.spyOn(ids, "getgid").mockReturnValue(realGid || 1000);
  try {
    const runner = createReadinessContainedProcessRunner({ config: { kind: "docker-local", socketPath, imageId: STAND_IN_IMAGE }, target: p.target, approvedEnvNames: [], assertArgv: () => undefined });
    expect((await runner.run(p.request, bounds)).containment).toMatchObject({ kind: "docker-pid-namespace", namespace: "not-started", cleanup: "not-required" });
  } finally { uid.mockRestore(); gid.mockRestore(); }
  if (typeof program !== "string") throw new Error("The runner sent the stand-in daemon no observer program.");
  return program;
}

type Entry = { kind: "dir" | "file"; uid: number; mode: number; data?: string };
const TARGET_UID = 1000, NONCE = "0123456789abcdef0123456789abcdef";
const ROOT = "/harvey-sample/work/scratch/readiness/harvey-readiness-a1b2c3", MARKER = `${ROOT}/.harvey-mount-${NONCE}`;
const OBSERVER_REQUEST = { nonce: NONCE, root: ROOT, uid: TARGET_UID, gid: TARGET_UID, approvedEnvNames: [], timeoutMs: 3_000, killGraceMs: 150, closeGraceMs: 400, request: { bin: "node", args: ["child.cjs"], cwd: `${ROOT}/target`, shell: false, env: { PATH: "/usr/local/bin:/usr/bin:/bin" } } };

/** The container's view of the disposable root: mkdtemp's 0700 directory and the 0600 marker, both the controller's, under an image's root-owned toolchain. */
function disposableRootLayout(marker: string | null): Map<string, Entry> {
  const files = new Map<string, Entry>([["/", { kind: "dir", uid: 0, mode: 0o755 }]]);
  for (const dir of ["/usr", "/usr/local", "/usr/local/bin", "/usr/bin", "/bin", "/harvey-sample"]) files.set(dir, { kind: "dir", uid: 0, mode: 0o755 });
  files.set("/usr/local/bin/node", { kind: "file", uid: 0, mode: 0o755 });
  for (const dir of ["/harvey-sample/work", "/harvey-sample/work/scratch", "/harvey-sample/work/scratch/readiness", `${ROOT}/target`]) files.set(dir, { kind: "dir", uid: TARGET_UID, mode: 0o755 });
  files.set(ROOT, { kind: "dir", uid: TARGET_UID, mode: 0o700 });
  if (marker !== null) files.set(MARKER, { kind: "file", uid: TARGET_UID, mode: 0o600, data: marker });
  return files;
}

/**
 * A model of what the observer meets as PID 1: uid 0 holding only CAP_SETUID and CAP_SETGID, so on a host that enforces ownership (a native
 * Linux filesystem) file access follows the owner and other bits with no DAC override. Its child follows libuv: chdir with the observer's
 * credentials, then setgid and setuid, which need uid 0 with those capabilities. `enforced: false` models a shared folder whose server does
 * not hold container root to ownership (colima's virtiofs share of a macOS home directory).
 */
function observerHost(files: Map<string, Entry>, enforced: boolean) {
  const state = { euid: 0, cwd: "/" };
  // childCwd is the directory the child runs in: the one libuv changes to when the options name one, else the observer's own.
  const spawned: { childCwd: string; euid: number; options: Record<string, unknown> }[] = [];
  const fail = (code: string) => Object.assign(new Error(code), { code });
  const permits = (entry: Entry, bits: number) => !enforced || (((entry.uid === state.euid ? entry.mode >> 6 : entry.mode) & bits) === bits);
  const lookup = (path: string): Entry | undefined => {
    const full = posix.resolve(state.cwd, path), parts = full.split("/").filter(Boolean);
    for (let i = 0; i < parts.length; i++) {
      const dir = files.get(`/${parts.slice(0, i).join("/")}`);
      if (!dir) throw fail("ENOENT");
      if (dir.kind !== "dir") throw fail("ENOTDIR");
      if (!permits(dir, 1)) throw fail("EACCES");
    }
    return files.get(full);
  };
  const need = (path: string, bits = 0): Entry => { const entry = lookup(path); if (!entry) throw fail("ENOENT"); if (!permits(entry, bits)) throw fail("EACCES"); return entry; };
  const at = (path: string) => posix.resolve(state.cwd, path);
  const fs = {
    constants: { X_OK: 1 },
    mkdirSync(path: string, options: { mode: number }) { need(posix.dirname(at(path)), 3); if (files.has(at(path))) throw fail("EEXIST"); files.set(at(path), { kind: "dir", uid: state.euid, mode: options.mode }); },
    writeFileSync(path: string, data: string, options: { mode: number }) { need(posix.dirname(at(path)), 3); files.set(at(path), { kind: "file", uid: files.get(at(path))?.uid ?? state.euid, mode: options.mode, data: String(data) }); },
    renameSync(from: string, to: string) { need(posix.dirname(at(from)), 3); need(posix.dirname(at(to)), 3); files.set(at(to), need(from)); files.delete(at(from)); },
    readFileSync(path: string) { return need(path, 4).data; },
    unlinkSync(path: string) { need(posix.dirname(at(path)), 3); need(path); files.delete(at(path)); },
    realpathSync(path: string) { need(path); return at(path); },
    statSync(path: string) { const entry = need(path); return { uid: entry.uid, mode: entry.mode, isDirectory: () => entry.kind === "dir", isFile: () => entry.kind === "file" }; },
    accessSync(path: string, bits: number) { need(path, bits); },
  };
  let exited!: (code: number) => void;
  const exit = new Promise<number>((resolve) => { exited = resolve; });
  const sink = () => new Writable({ write(_chunk, _encoding, done) { done(); } });
  const proc = {
    pid: 1, version: "v24.19.0", stdin: new EventEmitter(), stdout: sink(), stderr: sink(),
    getuid: () => 0,
    // Without CAP_SETUID in effect (euid nonzero) only the real and saved uid, both 0, may be taken back.
    seteuid(id: number) { if (state.euid !== 0 && id !== 0) throw fail("EPERM"); state.euid = id; },
    setgroups() { if (state.euid !== 0) throw fail("EPERM"); },
    chdir(path: string) { if (need(path, 1).kind !== "dir") throw fail("ENOTDIR"); state.cwd = at(path); },
    kill() { /* the model's child ends by itself */ },
    on() { /* the observer's own signal handlers are not exercised */ },
    exit(code: number) { exited(code); },
  };
  const cp = {
    spawn(_bin: string, _args: string[], options: Record<string, unknown>) {
      spawned.push({ childCwd: typeof options.cwd === "string" ? at(options.cwd) : state.cwd, euid: state.euid, options });
      const child = Object.assign(new EventEmitter(), { pid: undefined as number | undefined, stdout: new PassThrough(), stderr: new PassThrough() });
      let code: string | null = null;
      if (typeof options.cwd === "string") { try { if (need(options.cwd, 1).kind !== "dir") code = "ENOTDIR"; } catch (error) { code = (error as { code: string }).code; } }
      if (code === null && state.euid !== 0) code = "EPERM";
      if (code !== null) { process.nextTick(() => { child.emit("error", fail(code!)); child.emit("exit", -13, null); child.emit("close", -13, null); }); return child; }
      child.pid = 42;
      files.set("/proc", { kind: "dir", uid: 0, mode: 0o555 }); files.set("/proc/42", { kind: "dir", uid: 0, mode: 0o555 });
      files.set("/proc/42/status", { kind: "file", uid: 0, mode: 0o444, data: `Uid:\t${options.uid}\t${options.uid}\t${options.uid}\t${options.uid}\nGid:\t${options.gid}\t${options.gid}\t${options.gid}\t${options.gid}\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\n` });
      process.nextTick(() => { child.emit("spawn"); setImmediate(() => { child.stdout.end(); child.stderr.end(); child.emit("exit", 0, null); setImmediate(() => child.emit("close", 0, null)); }); });
      return child;
    },
  };
  return { fs, cp, proc, state, spawned, exit };
}

async function observeOnModel(program: string, files: Map<string, Entry>, enforced: boolean) {
  const host = observerHost(files, enforced);
  const timers: NodeJS.Timeout[] = [];
  const modules: Record<string, unknown> = { "node:fs": host.fs, "node:child_process": host.cp, "node:crypto": crypto, "node:path": posix };
  try {
    runInNewContext(program, { require: (name: string) => modules[name], process: host.proc, Buffer, clearTimeout, setTimeout: (fn: () => void, ms: number) => { const t = setTimeout(fn, ms); t.unref(); timers.push(t); return t; } });
    host.proc.stdin.emit("data", Buffer.from(JSON.stringify(OBSERVER_REQUEST))); host.proc.stdin.emit("end");
    const code = await Promise.race([host.exit, new Promise<never>((_, reject) => setTimeout(() => reject(new Error("the observer did not finish")), 2_000).unref())]);
    const metadata = JSON.parse(files.get(`/.harvey-readiness-${NONCE}/result.json`)?.data ?? "null") as Record<string, unknown>;
    return { code, metadata, spawned: host.spawned, euid: host.state.euid };
  } finally { for (const t of timers) clearTimeout(t); }
}

describe("the mount marker where the host holds container root to ownership (GitLab#3133)", () => {
  let program: string;
  beforeAll(async () => { program = await observerProgram(); });

  it("the layout is one container root cannot read without a DAC capability", () => {
    expect(() => observerHost(disposableRootLayout(NONCE), true).fs.readFileSync(MARKER)).toThrow(expect.objectContaining({ code: "EACCES" }));
    expect(observerHost(disposableRootLayout(NONCE), false).fs.readFileSync(MARKER)).toBe(NONCE);
  });

  it.each([true, false])("starts the target as its own user in its own directory (ownership enforced: %s)", async (enforced) => {
    const files = disposableRootLayout(NONCE);
    const run = await observeOnModel(program, files, enforced);
    expect(run.metadata, JSON.stringify(run.metadata)).toMatchObject({ state: "exited", pid: 42, errors: [], exit: { code: 0, signal: null }, close: { code: 0, signal: null }, identity: { uid: TARGET_UID, gid: TARGET_UID, capEff: "0000000000000000", noNewPrivileges: true } });
    expect(run.spawned).toHaveLength(1);
    expect(run.spawned[0]).toMatchObject({ childCwd: `${ROOT}/target`, euid: 0, options: { uid: TARGET_UID, gid: TARGET_UID, shell: false, detached: true } });
    expect(files.has(MARKER)).toBe(false);
    expect([run.code, run.euid]).toEqual([0, 0]);
  });

  it.each([
    { marker: null, enforced: true }, { marker: null, enforced: false },
    { marker: "fedcba9876543210fedcba9876543210", enforced: true }, { marker: "fedcba9876543210fedcba9876543210", enforced: false },
  ])("starts nothing when the marker is $marker (ownership enforced: $enforced)", async ({ marker, enforced }) => {
    const files = disposableRootLayout(marker);
    const run = await observeOnModel(program, files, enforced);
    expect(run.metadata, JSON.stringify(run.metadata)).toMatchObject({ state: "containment-unavailable", pid: null, spawnedAt: null, errors: [{ phase: "observer", code: "OBSERVER_PREREQUISITE_FAILED" }] });
    expect(run.spawned).toEqual([]);
    expect(files.get(MARKER)?.data).toBe(marker ?? undefined);
    expect([run.code, run.euid]).toEqual([0, 0]);
  });
});

// GitLab#3203: at finish the observer records `max` of the container's own pids.events, the kernel's count of process creations the
// stage's process limit refused, or null where it cannot read one.
describe("the observer's record of refused process creations", () => {
  let program: string;
  beforeAll(async () => { program = await observerProgram(); });

  it.each([["max 3\n", 3], ["max 0\n", 0], ["max 12", 12], ["max\n", null], ["maximum 3\n", null], [null, null]] as const)("records pids.events %j as %j", async (events, hits) => {
    const files = disposableRootLayout(NONCE);
    if (events !== null) {
      for (const dir of ["/sys", "/sys/fs", "/sys/fs/cgroup"]) files.set(dir, { kind: "dir", uid: 0, mode: 0o555 });
      files.set("/sys/fs/cgroup/pids.events", { kind: "file", uid: 0, mode: 0o444, data: events });
    }
    const run = await observeOnModel(program, files, true);
    expect(run.metadata, JSON.stringify(run.metadata)).toMatchObject({ state: "exited", exit: { code: 0, signal: null }, pidsLimitHits: hits });
  });
});

describe("readiness containment prerequisites", () => {
  it("has no native execution fallback when containment is not configured", async () => {
    const p = await fixture("require('node:fs').writeFileSync('executed','bad');");
    const runner = createReadinessContainedProcessRunner({ target: p.target, approvedEnvNames: [], assertArgv: () => undefined });
    expect(await runner.probe()).toMatchObject({ status: "unavailable", reasonCode: "containment-not-configured" });
    const result = await runner.run(p.request, bounds);
    expect(result).toMatchObject({ state: "containment-unavailable", succeeded: false, pid: null, spawnedAt: null, exit: null, close: null, containment: { kind: "unavailable", reasonCode: "containment-not-configured" } });
    await expect(lstat(join(p.target.targetRoot, "executed"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("rejects mutable images and remote runtime endpoints", async () => {
    const p = await fixture("");
    for (const value of [{ kind: "docker-local", socketPath: "/missing.sock", imageId: "node:latest" }, { kind: "docker-local", socketPath: "tcp://localhost:2375", imageId: `sha256:${"a".repeat(64)}` }]) {
      expect(() => createReadinessContainedProcessRunner({ config: value as ReadinessContainmentConfig, target: p.target, approvedEnvNames: [], assertArgv: () => undefined })).toThrow(/trusted local Unix socket/);
    }
  });

  it.each(["stream", "http", "net"])("refuses parent %s diagnostics before runtime transport can expose raw values", async (channel) => {
    const secret = "PRIVATE_INPUT_DEBUG_CANARY";
    const module = new URL("./readiness-process-containment.ts", import.meta.url).href;
    const code = `const {createReadinessContainedProcessRunner}=await import(${JSON.stringify(module)});const runner=createReadinessContainedProcessRunner({config:{kind:'docker-local',socketPath:'/not-contacted.sock',imageId:'sha256:'+'a'.repeat(64)},target:{},approvedEnvNames:['APPROVED'],assertArgv:()=>{throw Error('guard should not be reached');}});const result=await runner.run({bin:'node',args:['-e','process.exit(0)'],cwd:process.cwd(),shell:false,env:{PATH:'/usr/local/bin:/usr/bin:/bin',APPROVED:process.env.DEBUG_CANARY}},{timeoutMs:500,redact:()=>''});process.stdout.write(JSON.stringify(result));`;
    const output = await promisify(execFile)(process.execPath, ["--import", createRequire(import.meta.url).resolve("tsx"), "--input-type=module", "-e", code], {
      env: { PATH: process.env.PATH, NODE_DEBUG: channel, DEBUG_CANARY: secret, NODE_V8_COVERAGE: undefined }, timeout: 5_000, maxBuffer: 1024 * 1024,
    });
    expect(JSON.parse(output.stdout)).toMatchObject({ state: "containment-unavailable", pid: null, containment: { kind: "unavailable", reasonCode: "containment-parent-diagnostics-unsafe" } });
    expect(output.stdout + output.stderr).not.toContain(secret);
  });
});

describe.skipIf(!config)("physical local PID namespace adapter", () => {
  it("withholds a root target group before creating any runtime lease", async () => {
    const p = await fixture("require('node:fs').writeFileSync('ran','yes');");
    const gid = vi.spyOn(process as NodeJS.Process & { getgid: () => number }, "getgid").mockReturnValue(0);
    try {
      const result = await p.runner.run(p.request, bounds);
      expect(result).toMatchObject({ succeeded: false, pid: null, spawnedAt: null, containment: { kind: "unavailable", reasonCode: "containment-target-identity-unavailable" } });
      await expect(lstat(join(p.target.targetRoot, "ran"))).rejects.toMatchObject({ code: "ENOENT" });
    } finally { gid.mockRestore(); }
  });

  it("preserves actual target lifecycle, exact environment and separate last stderr", async () => {
    const p = await fixture("process.stdout.write(JSON.stringify({cwd:process.cwd(),env:process.env,args:process.argv.slice(2)}));setTimeout(()=>process.stderr.write('LAST-STDERR'),40);", { APPROVED: "env-only-canary" }, ["space kept", "$(false)"]);
    expect(await p.runner.probe()).toMatchObject({ status: "ready", imageId: config!.imageId });
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: true, exit: { code: 0, signal: null }, close: { code: 0, signal: null }, errors: [], stderr: { head: "LAST-STDERR", complete: true }, containment: { kind: "docker-pid-namespace", namespace: "terminated", targetWork: "begun", metadata: "verified", cleanup: "removed", targetIdentity: { uid: process.getuid!(), gid: process.getgid!(), capEff: "0000000000000000", noNewPrivileges: true } } });
    expect(JSON.parse(result.stdout.head)).toEqual({ cwd: p.request.cwd, env: p.request.env, args: ["space kept", "$(false)"] });
    expect(result.pid).toBeGreaterThan(1);
  });

  it("starts the target in a disposable root container root may not enter without a DAC capability (GitLab#3133)", async (context) => {
    const p = await fixture("process.stdout.write(process.cwd());");
    expect((await lstat(p.target.root)).mode & 0o777).toBe(0o700);
    // colima's virtiofs share of a macOS home directory lets container root in, so there this row is skipped, not passed.
    if (await containerRootOpens(p.target.root)) context.skip();
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: true, errors: [], containment: { namespace: "terminated", targetWork: "begun", metadata: "verified", cleanup: "removed" } });
    expect(result.stdout.head).toBe(p.request.cwd);
  });

  it("runs a selected npm script with a real zero exit", async () => {
    const p = await fixture("process.stdout.write('NPM-SCRIPT-RAN');");
    const result = await p.runner.run({ ...p.request, bin: "npm", args: ["run", "test"] }, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ succeeded: true, state: "exited", exit: { code: 0, signal: null }, containment: { namespace: "terminated", metadata: "verified", cleanup: "removed" } });
    expect(result.stdout.head).toContain("NPM-SCRIPT-RAN");
  });

  // GitLab#3182: the stage container resolves its loopback names and its own hostname, names only a loopback nameserver, and
  // reaches nothing past loopback. Before the fix every lookup here, `localhost` included, failed with EAI_AGAIN.
  it("resolves localhost and its own hostname to loopback and reaches nothing past loopback", async () => {
    const p = await fixture(String.raw`
const dns=require('node:dns'),os=require('node:os'),net=require('node:net'),fs=require('node:fs');
const look=n=>new Promise(r=>dns.lookup(n,{all:true},(e,a)=>r(e?'ERR '+e.code:a.map(x=>x.address).sort())));
const reach=(host,port)=>new Promise(r=>{const s=net.connect({host,port,timeout:1500});s.on('connect',()=>{s.destroy();r('CONNECTED');});s.on('error',e=>r('ERR '+e.code));s.on('timeout',()=>{s.destroy();r('TIMEOUT');});});
(async()=>{
 const server=net.createServer(s=>s.end()).listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const out={hostname:os.hostname(),localhost:await look('localhost'),ip6:await look('ip6-localhost'),self:await look(os.hostname()),
  registry:await look('registry.npmjs.org'),hostGateway:await look('host.docker.internal'),interfaces:Object.keys(os.networkInterfaces()).sort(),
  nameservers:fs.readFileSync('/etc/resolv.conf','utf8').split('\n').filter(l=>/^nameserver\s/.test(l)).map(l=>l.split(/\s+/)[1]),
  loopback:await reach('127.0.0.1',server.address().port),bridgeGateway:await reach('172.17.0.1',80),documentation:await reach('192.0.2.1',80),documentation6:await reach('2001:db8::1',80)};
 server.close();process.stdout.write(JSON.stringify(out));
})();`);
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: true, containment: { namespace: "terminated", targetWork: "begun", metadata: "verified", cleanup: "removed" } });
    expect(JSON.parse(result.stdout.head)).toEqual({
      hostname: "localhost", localhost: ["127.0.0.1", "::1"], ip6: ["::1"], self: ["127.0.0.1", "::1"],
      registry: "ERR EAI_AGAIN", hostGateway: "ERR EAI_AGAIN", interfaces: ["lo"], nameservers: ["127.0.0.1"],
      loopback: "CONNECTED", bridgeGateway: "ERR ENETUNREACH", documentation: "ERR ENETUNREACH", documentation6: "ERR ENETUNREACH",
    });
  });

  it.each([{ script: "process.exitCode=7", code: 7, signal: null }, { script: "process.kill(process.pid,'SIGTERM')", code: null, signal: "SIGTERM" }, { script: "process.exitCode=137", code: 137, signal: null }])("retains actual code $code and signal $signal", async ({ script, code, signal }) => {
    const p = await fixture(script);
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: false, exit: { code, signal }, close: { code, signal }, containment: { namespace: "terminated", metadata: "verified", cleanup: "removed" } });
  });

  // GitLab#3203 (MEASURED 2026-12-20 on Docker 29.2.1, cgroup v2): the daemon flags an out-of-memory kill of the target, a child of the
  // observer, and the observer reads the kernel's count of process creations refused at the limit; a printed refusal counts nothing.
  it("records the daemon's out-of-memory flag when the kernel kills the target at the stage's 2 GiB limit", async () => {
    const p = await fixture("const a=[];for(;;)a.push(Buffer.alloc(64*1024*1024,1));");
    const result = await p.runner.run(p.request, { ...bounds, timeoutMs: 60_000 });
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: false, exit: { code: null, signal: "SIGKILL" }, termination: { attempts: [] },
      containment: { namespace: "terminated", metadata: "verified", cleanup: "removed", stageLimits: { memoryBytes: 2 ** 31, pidsLimit: 512, oomKilled: true, pidsLimitHits: 0 } } });
  }, 120_000);

  it("records the kernel's count of process creations refused at the stage's 512-process limit", async () => {
    const p = await fixture("const cp=require('node:child_process');let n=0;const next=()=>{const c=cp.spawn('sleep',['30'],{stdio:'ignore'});c.once('error',e=>{process.stderr.write(e.code+' after '+n);process.exit(4);});c.once('spawn',()=>{n++;setImmediate(next);});};next();");
    const result = await p.runner.run(p.request, { ...bounds, timeoutMs: 60_000 });
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", exit: { code: 4, signal: null }, containment: { metadata: "verified", cleanup: "removed", stageLimits: { oomKilled: false } } });
    expect(result.stderr.head).toMatch(/^EAGAIN after \d+$/);
    if (result.containment.kind !== "docker-pid-namespace") throw new Error("expected contained evidence");
    expect(result.containment.stageLimits?.pidsLimitHits).toBeGreaterThan(0);
  }, 120_000);

  it("records no limit reached for a target that prints a refused process creation and a kill, and cannot write the cgroup's count", async () => {
    const p = await fixture("let w;try{require('node:fs').writeFileSync('/sys/fs/cgroup/pids.events','max 9');w='written';}catch(e){w=e.code;}process.stderr.write('Error: spawn EAGAIN\\nKilled\\n'+w);process.exitCode=6;");
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", exit: { code: 6, signal: null }, containment: { metadata: "verified", stageLimits: { oomKilled: false, pidsLimitHits: 0 } } });
    expect(result.stderr.head).toMatch(/^Error: spawn EAGAIN\nKilled\n(EROFS|EACCES|EPERM)$/);
  });

  it("reports a missing executable without inventing a target exit", async () => {
    const p = await fixture("");
    const result = await p.runner.run({ ...p.request, bin: "harvey-executable-that-does-not-exist" }, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "spawn-error", succeeded: false, pid: null, spawnedAt: null, exit: null, close: { signal: null }, errors: [{ phase: "spawn", code: "ENOENT" }], containment: { namespace: "terminated", targetWork: "not-started", metadata: "verified", cleanup: "removed" } });
  });

  it("hashes full raw streams while bounding head and final stderr tail", async () => {
    const raw = `BEGIN${"x".repeat(200_000)}END`, err = `START${"y".repeat(100_000)}FINAL-TAIL`;
    const p = await fixture("process.stdout.write('BEGIN'+'x'.repeat(200000)+'END');process.stderr.write('START'+'y'.repeat(100000));setTimeout(()=>process.stderr.write('FINAL-TAIL'),30);");
    const result = await p.runner.run(p.request, { ...bounds, output: { headBytes: 16, tailBytes: 32 } });
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: false, containment: { namespace: "terminated", metadata: "verified", cleanup: "removed" } });
    for (const [stream, text] of [[result.stdout, raw], [result.stderr, err]] as const) expect(stream).toMatchObject({ bytes: Buffer.byteLength(text), sha256: createHash("sha256").update(text).digest("hex"), head: text.slice(0, 16), tail: text.slice(-32), complete: true, truncated: true });
  });

  it("kills detached stdio-ignore descendants when the namespace init exits", async () => {
    const p = await fixture("const cp=require('node:child_process'),fs=require('node:fs');const c=cp.spawn(process.execPath,['-e',\"setInterval(()=>require('node:fs').appendFileSync('heartbeat','tick\\\\n'),20)\"],{detached:true,stdio:'ignore'});c.unref();setTimeout(()=>process.exit(0),150);");
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ succeeded: true, containment: { namespace: "terminated", terminalObservation: { running: false, pid: 0 }, cleanup: "removed" } });
    const before = await readFile(join(p.target.targetRoot, "heartbeat"), "utf8");
    expect(before.length).toBeGreaterThan(0);
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(await readFile(join(p.target.targetRoot, "heartbeat"), "utf8")).toBe(before);
  });

  it("terminates inherited-pipe escapees without fabricating target close or full streams", async () => {
    const p = await fixture("const c=require('node:child_process').spawn(process.execPath,['-e',\"setInterval(()=>require('node:fs').appendFileSync('heartbeat','tick\\\\n'),20)\"],{detached:true,stdio:['ignore','inherit','inherit']});c.unref();setTimeout(()=>process.exit(0),150);");
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "descendant-cleanup", succeeded: false, exit: { code: 0 }, close: null, termination: { stdioForcedClosed: true, tree: "absent" }, stdout: { complete: false }, stderr: { complete: false }, containment: { namespace: "terminated", cleanup: "removed" } });
    const before = await readFile(join(p.target.targetRoot, "heartbeat"), "utf8");
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(await readFile(join(p.target.targetRoot, "heartbeat"), "utf8")).toBe(before);
  });

  it.each([{ resistant: false, signal: "SIGTERM" }, { resistant: true, signal: "SIGKILL" }])("bounds target timeout with actual $signal observation", async ({ resistant, signal }) => {
    const p = await fixture(`${resistant ? "process.on('SIGTERM',()=>process.stderr.write('TERM-IGNORED'));" : ""}process.stdout.write('READY');setInterval(()=>{},1000);`);
    const result = await p.runner.run(p.request, { ...bounds, timeoutMs: 300 });
    expect(result, JSON.stringify(result)).toMatchObject({ state: "timed-out", succeeded: false, exit: { code: null, signal }, close: { code: null, signal }, termination: { reason: "timeout", tree: "absent" }, containment: { namespace: "terminated", metadata: "verified", cleanup: "removed" } });
    expect(result.termination.attempts.map((row) => row.signal)).toEqual(resistant ? ["SIGTERM", "SIGKILL"] : ["SIGTERM"]);
    expect(result.durationMs).toBeLessThan(3_000);
  });

  it("preserves timeout as failure when the target exits zero from its signal handler", async () => {
    const p = await fixture("process.on('SIGTERM',()=>process.stderr.write('GRACEFUL-TAIL',()=>process.exit(0)));process.stdout.write('READY');setInterval(()=>{},1000);");
    const result = await p.runner.run(p.request, { ...bounds, timeoutMs: 300 });
    expect(result, JSON.stringify(result)).toMatchObject({ state: "timed-out", succeeded: false, exit: { code: 0, signal: null }, close: { code: 0, signal: null }, stderr: { head: "GRACEFUL-TAIL", complete: true }, containment: { namespace: "terminated", cleanup: "removed" } });
  });

  it("records abort after first byte and a failing output observer", async () => {
    const p = await fixture("process.stdout.write('READY');setInterval(()=>{},1000);");
    const controller = new AbortController();
    const aborted = await p.runner.run(p.request, { ...bounds, signal: controller.signal, onFirstByte: () => controller.abort() });
    expect(aborted, JSON.stringify(aborted)).toMatchObject({ state: "aborted", succeeded: false, exit: { signal: "SIGTERM" }, containment: { namespace: "terminated", cleanup: "removed" } });
    const broken = await p.runner.run(p.request, { ...bounds, onFirstByte: () => { throw new Error("OBSERVATION_SECRET_DO_NOT_LOG"); } });
    expect(broken, JSON.stringify(broken)).toMatchObject({ state: "observer-error", succeeded: false, containment: { namespace: "terminated", cleanup: "removed" } });
    expect(JSON.stringify(broken)).not.toContain("OBSERVATION_SECRET_DO_NOT_LOG");
  });

  it("redacts approved public values and refuses them in target argv before work", async () => {
    const secret = "PUBLIC_APPROVED_CANARY";
    const p = await fixture("require('node:fs').writeFileSync('ran','yes');process.stdout.write(process.env.APPROVED);process.stderr.write(process.env.APPROVED);", { APPROVED: secret });
    const unsafe = await p.runner.run({ ...p.request, args: ["child.cjs", secret] }, bounds);
    expect(unsafe, JSON.stringify(unsafe)).toMatchObject({ state: "containment-unavailable", pid: null, containment: { targetWork: "not-started", namespace: "not-started", cleanup: "not-required" }, errors: [{ phase: "spawn", code: "UNSAFE_ARGV" }] });
    await expect(lstat(join(p.target.targetRoot, "ran"))).rejects.toMatchObject({ code: "ENOENT" });
    const result = await p.runner.run(p.request, { ...bounds, redact: (text) => text.replaceAll(secret, "[redacted]") });
    expect(result).toMatchObject({ succeeded: true, stdout: { head: "[redacted]", bytes: secret.length, sha256: createHash("sha256").update(secret).digest("hex") }, stderr: { head: "[redacted]" } });
    expect(JSON.stringify(result)).not.toContain(secret);
    expect(JSON.stringify(unsafe)).not.toContain(secret);
  });

  it("keeps original source, root metadata and the observer outside target write authority", async () => {
    const p = await fixture("");
    const script = `const fs=require('node:fs'),cp=require('node:child_process');
const results={};for(const [name,fn] of Object.entries({source:()=>fs.writeFileSync(${JSON.stringify(join(p.source, "host-canary"))},'changed'),root:()=>fs.writeFileSync('/root/harvey-test','bad'),observer:()=>process.kill(1,'SIGKILL'),metadata:()=>{const dir=fs.readdirSync('/').find(n=>n.startsWith('.harvey-readiness-'));fs.writeFileSync('/'+dir+'/result.json',JSON.stringify({exit:{code:0}}));}})){try{fn();results[name]='unexpected-success';}catch(e){results[name]=e.code;}}
results.parent=fs.readFileSync('/proc/self/status','utf8').match(/^(CapEff|NoNewPrivs):.*$/gm);results.child=cp.execFileSync(process.execPath,['-e',"process.stdout.write(require('node:fs').readFileSync('/proc/self/status','utf8').match(/^(CapEff|NoNewPrivs):.*$/gm).join('|'))"],{encoding:'utf8'});fs.writeFileSync('attempts.json',JSON.stringify(results));process.stdout.write('FORGED_TARGET_SUCCESS: '+JSON.stringify({exit:{code:0},containerId:'fake'}));process.exitCode=9;`;
    await writeFile(join(p.target.targetRoot, "child.cjs"), script);
    const result = await p.runner.run(p.request, bounds);
    const attempts = JSON.parse(await readFile(join(p.target.targetRoot, "attempts.json"), "utf8"));
    expect(attempts).toMatchObject({ source: "ENOENT", root: "EACCES", observer: "EPERM", metadata: "EACCES" });
    expect(result, JSON.stringify(result)).toMatchObject({ state: "exited", succeeded: false, exit: { code: 9 }, close: { code: 9 }, containment: { metadata: "verified", cleanup: "removed" } });
    expect(attempts.parent).toEqual(["CapEff:\t0000000000000000", "NoNewPrivs:\t1"]);
    expect(attempts.child).toBe("CapEff:\t0000000000000000|NoNewPrivs:\t1");
    await expect(lstat(join(p.source, "host-canary"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("reports absent local image or socket as zero target work", async () => {
    const p = await fixture("require('node:fs').writeFileSync('ran','bad');");
    for (const override of [{ imageId: `sha256:${"a".repeat(64)}` }, { socketPath: join(p.source, "missing.sock") }]) {
      const runner = createReadinessContainedProcessRunner({ config: { ...config!, ...override }, target: p.target, approvedEnvNames: [], assertArgv: () => undefined });
      const result = await runner.run(p.request, bounds);
      expect(result).toMatchObject({ state: "containment-unavailable", pid: null, containment: { kind: "unavailable" } });
      await expect(lstat(join(p.target.targetRoot, "ran"))).rejects.toMatchObject({ code: "ENOENT" });
    }
  });

  it("refuses target-writable image PATH entries before target spawn", async () => {
    const p = await fixture("require('node:fs').writeFileSync('ran','bad');");
    const toolchainPath = "/tmp:/usr/local/bin:/usr/bin:/bin";
    const runner = createReadinessContainedProcessRunner({ config: { ...config!, toolchainPath }, target: p.target, approvedEnvNames: [], assertArgv: () => undefined });
    const result = await runner.run({ ...p.request, env: { ...p.request.env, PATH: toolchainPath } }, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "containment-unavailable", pid: null, spawnedAt: null, exit: null, errors: [{ phase: "observer", code: "IMAGE_TOOLCHAIN_UNTRUSTED" }], containment: { namespace: "terminated", targetWork: "not-started", cleanup: "removed", metadata: "verified" } });
    await expect(lstat(join(p.target.targetRoot, "ran"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.skipIf(process.platform !== "darwin" || !config?.socketPath.includes("/.colima/"))("does not substitute a different copy when the VM cannot mount the real disposable root", async () => {
    const p = await fixture("require('node:fs').writeFileSync('ran','bad');", {}, [], tmpdir());
    const result = await p.runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ state: "containment-unavailable", pid: null, spawnedAt: null, containment: { targetWork: "not-started", namespace: "not-started", cleanup: "not-required" } });
    await expect(lstat(join(p.target.targetRoot, "ran"))).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each(["inspect-after-start", "remove"] as const)("retains exact ownership and poisons reuse after runtime %s failure", async (failure) => {
    const p = await fixture("process.stdout.write('actual target');");
    const proxy = await runtimeProxy(dirname(p.source), failure);
    const runner = createReadinessContainedProcessRunner({ config: { ...config!, socketPath: proxy.socketPath }, target: p.target, approvedEnvNames: [], assertArgv: () => undefined });
    const result = await runner.run(p.request, bounds);
    expect(result, JSON.stringify(result)).toMatchObject({ succeeded: false, containment: { kind: "docker-pid-namespace", namespace: failure === "remove" ? "terminated" : "unconfirmed", cleanup: "retained" } });
    if (result.containment.kind !== "docker-pid-namespace") throw new Error("Expected owned container evidence");
    expect(proxy.owned.has(result.containment.containerId!)).toBe(true);
    expect(result.errors).toContainEqual({ phase: "termination", code: failure === "remove" ? "CONTAINER_REMOVAL_UNCONFIRMED" : "NAMESPACE_TERMINATION_UNCONFIRMED" });
    const retry = await runner.run(p.request, bounds);
    expect(retry).toMatchObject({ state: "containment-unavailable", pid: null, containment: { kind: "unavailable", reasonCode: "containment-ownership-unconfirmed" } });
    expect(proxy.owned.size).toBe(1);
  });

  it("keeps all approved values and original argv out of runtime control requests", async () => {
    const approved = "PRIVATE_TRANSPORT_VALUE", arg = "LITERAL_TARGET_ARGV";
    const p = await fixture("process.stdout.write(process.env.APPROVED+process.argv[2]);", { APPROVED: approved }, [arg]);
    const proxy = await runtimeProxy(dirname(p.source), "none");
    const runner = createReadinessContainedProcessRunner({ config: { ...config!, socketPath: proxy.socketPath }, target: p.target, approvedEnvNames: ["APPROVED"], assertArgv: () => undefined });
    const result = await runner.run(p.request, { ...bounds, redact: (text) => text.replaceAll(approved, "[redacted]") });
    expect(result, JSON.stringify(result)).toMatchObject({ succeeded: true, containment: { namespace: "terminated", cleanup: "removed" } });
    expect(proxy.observedControls).toHaveLength(1);
    const control = proxy.observedControls[0]!;
    expect(control).not.toContain(approved); expect(control).not.toContain(arg); expect(control).not.toContain("child.cjs");
    const ambient = JSON.parse(control).Env as string[];
    expect(ambient.length).toBeGreaterThan(0);
    expect(ambient).toContain("PATH=");
    expect(ambient.every((entry) => /^[A-Za-z_][A-Za-z0-9_]*=$/.test(entry))).toBe(true);
  });
});

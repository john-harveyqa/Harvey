// GitLab#3155 (operator ruling 2026-12-19): each readiness stage container is created with 2 GiB of memory, no swap (memory plus
// swap equal to memory, 187-S1-2) and 512 processes, and the runner's inspection of the created container refuses any other value before a target starts. MEASURED on the sample
// app: `npm ci --offline` was killed at the old 512 MiB, and `next build` stopped at the old 64 processes. A stand-in daemon on a
// private Unix socket answers the runner here, so no container runs: it records the create request and reports it back on
// inspection the way Docker 29.2.1 does (MEASURED 2026-12-20), with one setting changed per refusal row. The probe's platform, which chooses the install prefetch's optional
// packages, is read from the same stand-in image record.
// GitLab#3182: the stage has loopback names (no `NetworkDisabled`, which left /etc/hosts empty), the hostname `localhost` and only a
// loopback nameserver, and inspection refuses any route or name beyond loopback. GitLab#3192: inspection requires back every value
// the create request sets, the CPU limit and shared-memory mode among them.
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReadinessSpawnRequest } from "./audit-readiness-authority.js";
import { cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";
import { createReadinessContainedProcessRunner } from "./readiness-process-containment.js";

const IMAGE = `sha256:${"c".repeat(64)}`;
const CONTAINER = "d".repeat(64);
const GIB = 1024 * 1024 * 1024;
const roots: string[] = [];
const targets: DisposableTarget[] = [];
const servers: Server[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await new Promise<void>((resolve) => server.close(() => resolve()));
  for (const target of targets.splice(0)) await cleanupDisposableTarget(target);
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
  vi.restoreAllMocks();
});

interface Inspection { Config: Record<string, unknown>; HostConfig: Record<string, unknown>; Mounts: Record<string, unknown>[]; NetworkSettings: { Networks: Record<string, Record<string, unknown>> } }

/** How the stand-in daemon is set up: its image's environment, and its own default log driver and options (daemon.json). */
interface DaemonSetup { imageEnv?: readonly string[]; logDriver?: string; logOpts?: Readonly<Record<string, string>> }

/**
 * What moby docker-v29.2.1 stores for a create request, for the two values it merges (194-R1-1): the image's environment
 * (daemon/commit.go: an empty request list takes the image's list, null when the image has none; otherwise the image's other names
 * are appended) and the daemon's log options (daemon/logs.go mergeAndVerifyLogConfig: all of them when the request names the
 * daemon's default driver, and its cache-* keys whatever the driver).
 */
function mobyStores(config: Record<string, unknown>, host: Record<string, unknown>, setup: DaemonSetup): void {
  const sent = config.Env as string[];
  const image = setup.imageEnv ?? null;
  config.Env = sent.length === 0 ? image : [...sent, ...(image ?? []).filter((entry) => !sent.some((own) => own.split("=")[0] === entry.split("=")[0]))];
  const log = host.LogConfig as { Type: string; Config: Record<string, string> };
  for (const [key, value] of Object.entries(setup.logOpts ?? {})) {
    if (log.Type === (setup.logDriver ?? "json-file") || ["cache-disabled", "cache-max-file", "cache-max-size", "cache-compress"].includes(key)) log.Config[key] ??= value;
  }
}

/** A daemon that creates nothing real: its inspection reports the create request as Docker stores it, changed by `alter`. */
async function standInDaemon(root: string, options: { architecture?: string; alter?: (view: Inspection) => void; daemon?: DaemonSetup } = {}) {
  const socketPath = join(root, "d.sock");
  let created: Record<string, unknown> & { HostConfig: Record<string, unknown> & { Mounts: { Source: string; Target: string }[] } } | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.once("end", () => {
      const reply = (status: number, body?: unknown) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(body === undefined ? "" : JSON.stringify(body)); };
      const url = req.url ?? "";
      if (url === "/version") return reply(200, { Os: "linux", Version: "29.2.1", ApiVersion: "1.44" });
      if (url === `/v1.44/images/${IMAGE}/json`) return reply(200, { Id: IMAGE, Os: "linux", ...(options.architecture ? { Architecture: options.architecture } : {}), Config: options.daemon?.imageEnv ? { Env: options.daemon.imageEnv } : {} });
      if (url.startsWith("/v1.44/containers/create")) { created = JSON.parse(Buffer.concat(chunks).toString("utf8")); return reply(201, { Id: CONTAINER }); }
      if (created && req.method === "GET" && url.endsWith("/json")) {
        const { HostConfig: host, ...config } = structuredClone(created);
        mobyStores(config, host, options.daemon ?? {});
        // Docker 29.2.1 reports defaults beside what was set (a restart count, empty links and host names) and the `none` network
        // with no address; MEASURED for this create request on 2026-12-20.
        const view: Inspection = {
          Config: config, HostConfig: { ...host, RestartPolicy: { ...(host.RestartPolicy as object), MaximumRetryCount: 0 }, ExtraHosts: null, Links: null, PortBindings: {}, PublishAllPorts: false },
          Mounts: host.Mounts.map((mount) => ({ Type: "bind", Source: mount.Source, Destination: mount.Target, Mode: "", RW: true, Propagation: "rprivate" })),
          NetworkSettings: { Networks: { none: { NetworkID: "", EndpointID: "", Gateway: "", IPAddress: "", IPPrefixLen: 0, IPv6Gateway: "", GlobalIPv6Address: "", GlobalIPv6PrefixLen: 0, MacAddress: "" } } },
        };
        options.alter?.(view);
        return reply(200, { Id: CONTAINER, Image: IMAGE, ...view, State: { Running: false, Pid: 0, Paused: false, Restarting: false, Status: "created" } });
      }
      if (req.method === "DELETE") return reply(204);
      // Attach and everything else: the stand-in starts nothing, so the run stops before any target work.
      return reply(400, { message: "the stand-in daemon starts nothing" });
    });
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(socketPath, resolve); });
  servers.push(server);
  await chmod(socketPath, 0o600);
  return { socketPath, request: () => created };
}

async function standIn(options: Parameters<typeof standInDaemon>[1] = {}) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "hv-limits-")));
  roots.push(root);
  await mkdir(join(root, "s"));
  await mkdir(join(root, "p"));
  await writeFile(join(root, "s", "package.json"), JSON.stringify({ name: "limits-fixture", version: "1.0.0" }));
  const created = await createDisposableTarget(join(root, "s"), { tempParent: join(root, "p") });
  if (created.status !== "ready") throw new Error(`fixture target unavailable: ${created.reasonCode}`);
  targets.push(created.target);
  const daemon = await standInDaemon(root, options);
  // A controller running as root is refused before any create, so stand in a user there.
  const ids = process as NodeJS.Process & { getuid: () => number; getgid: () => number };
  vi.spyOn(ids, "getuid").mockReturnValue(ids.getuid() || 1000);
  vi.spyOn(ids, "getgid").mockReturnValue(ids.getgid() || 1000);
  const runner = createReadinessContainedProcessRunner({ config: { kind: "docker-local", socketPath: daemon.socketPath, imageId: IMAGE }, target: created.target, approvedEnvNames: [], assertArgv: () => undefined });
  const request: ReadinessSpawnRequest = Object.freeze({ bin: "node", args: Object.freeze(["child.cjs"]), cwd: created.target.targetRoot, shell: false, env: Object.freeze({ PATH: "/usr/local/bin:/usr/bin:/bin" }) });
  return { runner, request, daemon };
}

const bounds = { timeoutMs: 3_000, killGraceMs: 150, closeGraceMs: 400, redact: (text: string) => text };

describe("readiness stage container limits (GitLab#3155)", () => {
  it("creates each stage container with 2 GiB of memory, no swap, 512 processes and two CPUs, and verifies them before going on", async () => {
    const { runner, request, daemon } = await standIn();
    const result = await runner.run(request, bounds);
    expect(daemon.request()?.HostConfig).toMatchObject({ Memory: 2 * GIB, MemorySwap: 2 * GIB, PidsLimit: 512, NanoCpus: 2_000_000_000, NetworkMode: "none" });
    // The inspection matched, so the runner went on to attach, where the stand-in stops it; no target work began.
    expect(result.containment).toMatchObject({ kind: "docker-pid-namespace", isolationVerified: true, targetWork: "not-started", namespace: "not-started", cleanup: "removed" });
    expect(result.errors).toContainEqual({ phase: "spawn", code: "RUNTIME_ATTACH_FAILED" });
  });

  it.each([
    ["the earlier 512 MiB memory", "HostConfig.Memory", (view: Inspection) => { view.HostConfig.Memory = 512 * 1024 * 1024; }],
    ["more memory than ruled", "HostConfig.Memory", (view: Inspection) => { view.HostConfig.Memory = 4 * GIB; }],
    ["no memory limit", "HostConfig.Memory", (view: Inspection) => { view.HostConfig.Memory = 0; }],
    ["the earlier 64 processes", "HostConfig.PidsLimit", (view: Inspection) => { view.HostConfig.PidsLimit = 64; }],
    ["the daemon's default swap, as much again as memory", "HostConfig.MemorySwap", (view: Inspection) => { view.HostConfig.MemorySwap = 4 * GIB; }],
    ["unlimited swap", "HostConfig.MemorySwap", (view: Inspection) => { view.HostConfig.MemorySwap = -1; }],
    ["no swap setting", "HostConfig.MemorySwap", (view: Inspection) => { delete view.HostConfig.MemorySwap; }],
    ["no process limit", "HostConfig.PidsLimit", (view: Inspection) => { view.HostConfig.PidsLimit = -1; }],
  ])("refuses a created container that reports %s at %s, before any target work", async (_label, path, alter) => {
    const { runner, request } = await standIn({ alter });
    const result = await runner.run(request, bounds);
    expect(result.errors).toContainEqual({ phase: "spawn", code: `CONTAINER_ISOLATION_DIFFERS_AT ${path}` });
    expect(result.errors).toContainEqual({ phase: "spawn", code: "CONTAINER_ISOLATION_UNVERIFIED" });
    expect(result.containment).toMatchObject({ kind: "docker-pid-namespace", isolationVerified: false, targetWork: "not-started", cleanup: "removed" });
  });

  it.each([["arm64", "arm64"], ["amd64", "x64"], ["mips64le", null]] as const)("reports image architecture %s to the install prefetch as cpu %s", async (architecture, cpu) => {
    const { runner } = await standIn({ architecture });
    expect(await runner.probe()).toMatchObject({ status: "ready", platform: { os: "linux", cpu } });
  });
});

const ISOLATION_UNVERIFIED = { phase: "spawn", code: "CONTAINER_ISOLATION_UNVERIFIED" };
const NONE_NETWORK = { NetworkID: "", EndpointID: "", Gateway: "", IPAddress: "", IPPrefixLen: 0, IPv6Gateway: "", GlobalIPv6Address: "", GlobalIPv6PrefixLen: 0, MacAddress: "" };

describe("readiness stage container names and routes (GitLab#3182)", () => {
  it("creates each stage container with loopback names and no route out: network none without NetworkDisabled, hostname localhost, a loopback nameserver", async () => {
    const { runner, request, daemon } = await standIn();
    const result = await runner.run(request, bounds);
    const created = daemon.request();
    // NetworkDisabled made the daemon write no /etc/hosts, so `localhost` did not resolve in the stage (GitLab#3182).
    expect(created).not.toHaveProperty("NetworkDisabled");
    expect(created).toMatchObject({ Hostname: "localhost", HostConfig: { NetworkMode: "none", Dns: ["127.0.0.1"] } });
    for (const key of ["ExtraHosts", "Links", "PortBindings", "PublishAllPorts", "DnsSearch", "DnsOptions"]) expect(created?.HostConfig, key).not.toHaveProperty(key);
    expect(created).not.toHaveProperty("NetworkingConfig");
    expect(result.containment).toMatchObject({ kind: "docker-pid-namespace", isolationVerified: true, targetWork: "not-started", cleanup: "removed" });
  });

  it.each([
    ["networking disabled, which leaves the stage no /etc/hosts", "Config.NetworkDisabled", (view: Inspection) => { view.Config.NetworkDisabled = true; }],
    ["no network at all, as a NetworkDisabled container reports", "NetworkSettings.Networks", (view: Inspection) => { view.NetworkSettings.Networks = {}; }],
    ["the host gateway as a host name", "HostConfig.ExtraHosts", (view: Inspection) => { view.HostConfig.ExtraHosts = ["host.docker.internal:host-gateway"]; }],
    ["an added host name", "HostConfig.ExtraHosts", (view: Inspection) => { view.HostConfig.ExtraHosts = ["registry.npmjs.org:104.16.0.35"]; }],
    ["a link to another container", "HostConfig.Links", (view: Inspection) => { view.HostConfig.Links = ["/db:/harvey-readiness/db"]; }],
    ["a published port", "HostConfig.PortBindings", (view: Inspection) => { view.HostConfig.PortBindings = { "3000/tcp": [{ HostIp: "", HostPort: "3000" }] }; }],
    ["every port published", "HostConfig.PublishAllPorts", (view: Inspection) => { view.HostConfig.PublishAllPorts = true; }],
    ["the bridge network beside none", "NetworkSettings.Networks", (view: Inspection) => { view.NetworkSettings.Networks.bridge = { ...NONE_NETWORK, IPAddress: "172.17.0.2", Gateway: "172.17.0.1" }; }],
    ["the bridge network in place of none", "NetworkSettings.Networks", (view: Inspection) => { view.NetworkSettings.Networks = { bridge: { ...NONE_NETWORK, IPAddress: "172.17.0.2", Gateway: "172.17.0.1" } }; }],
    ["an address on the none network", "NetworkSettings.Networks.none.IPAddress", (view: Inspection) => { view.NetworkSettings.Networks.none!.IPAddress = "172.17.0.2"; }],
    ["an IPv6 address on the none network", "NetworkSettings.Networks.none.GlobalIPv6Address", (view: Inspection) => { view.NetworkSettings.Networks.none!.GlobalIPv6Address = "fd00::2"; }],
    ["a gateway on the none network", "NetworkSettings.Networks.none.Gateway", (view: Inspection) => { view.NetworkSettings.Networks.none!.Gateway = "172.17.0.1"; }],
    ["the daemon host's resolver as nameserver", "HostConfig.Dns[0]", (view: Inspection) => { view.HostConfig.Dns = ["192.168.5.4"]; }],
    ["a public nameserver beside loopback", "HostConfig.Dns", (view: Inspection) => { view.HostConfig.Dns = ["127.0.0.1", "1.1.1.1"]; }],
    ["no nameserver setting, so the daemon copies its host's resolvers", "HostConfig.Dns", (view: Inspection) => { view.HostConfig.Dns = null; }],
    ["a hostname other than localhost", "Config.Hostname", (view: Inspection) => { view.Config.Hostname = CONTAINER.slice(0, 12); }],
  ])("refuses a created container that reports %s at %s, before any target work", async (_label, path, alter) => {
    const { runner, request } = await standIn({ alter });
    const result = await runner.run(request, bounds);
    expect(result.errors).toContainEqual({ phase: "spawn", code: `CONTAINER_ISOLATION_DIFFERS_AT ${path}` });
    expect(result.errors).toContainEqual(ISOLATION_UNVERIFIED);
    expect(result.containment).toMatchObject({ kind: "docker-pid-namespace", isolationVerified: false, targetWork: "not-started", cleanup: "removed" });
  });
});

/** Every leaf the create request sets under Config and HostConfig, as a path of keys and indices. */
function leaves(value: unknown, path: (string | number)[] = []): (string | number)[][] {
  if (Array.isArray(value)) return value.length === 0 ? [path] : value.flatMap((item, index) => leaves(item, [...path, index]));
  if (value !== null && typeof value === "object") return Object.keys(value).length === 0 ? [path] : Object.entries(value).flatMap(([key, item]) => leaves(item, [...path, key]));
  return [path];
}

/** A different value in the same place: a string or number changed, a flag flipped, an element added to an empty list, a key added to an empty object. */
function changed(value: unknown): unknown {
  if (typeof value === "string") return `${value}-changed`;
  if (typeof value === "number") return value + 1;
  if (typeof value === "boolean") return !value;
  if (Array.isArray(value)) return [...value, "changed"];
  return { ...(value as object), changed: "changed" };
}

describe("stage container inspection requires every created value back (GitLab#3192)", () => {
  it.each([
    ["another CPU limit", "HostConfig.NanoCpus", (view: Inspection) => { view.HostConfig.NanoCpus = 4_000_000_000; }],
    ["no CPU limit", "HostConfig.NanoCpus", (view: Inspection) => { view.HostConfig.NanoCpus = 0; }],
    ["a shareable shared-memory mode", "HostConfig.IpcMode", (view: Inspection) => { view.HostConfig.IpcMode = "shareable"; }],
    ["the host's shared memory", "HostConfig.IpcMode", (view: Inspection) => { view.HostConfig.IpcMode = "host"; }],
    ["an unconfined seccomp profile beside no-new-privileges", "HostConfig.SecurityOpt", (view: Inspection) => { view.HostConfig.SecurityOpt = ["no-new-privileges", "seccomp=unconfined"]; }],
    ["a restart policy", "HostConfig.RestartPolicy.Name", (view: Inspection) => { view.HostConfig.RestartPolicy = { Name: "always", MaximumRetryCount: 0 }; }],
    ["a log driver that keeps the target's output", "HostConfig.LogConfig.Type", (view: Inspection) => { view.HostConfig.LogConfig = { Type: "json-file", Config: {} }; }],
    ["a read-only bind", "Mounts", (view: Inspection) => { view.Mounts[0]!.RW = false; }],
    ["a shared bind propagation", "Mounts", (view: Inspection) => { view.Mounts[0]!.Propagation = "rshared"; }],
    ["another program as PID 1", "Config.Entrypoint", (view: Inspection) => { view.Config.Entrypoint = ["/bin/sh"]; }],
    ["another user for PID 1", "Config.User", (view: Inspection) => { view.Config.User = "1000:1000"; }],
  ])("refuses a created container that reports %s at %s, before any target work", async (_label, path, alter) => {
    const { runner, request } = await standIn({ alter });
    const result = await runner.run(request, bounds);
    expect(result.errors).toContainEqual({ phase: "spawn", code: `CONTAINER_ISOLATION_DIFFERS_AT ${path}` });
    expect(result.errors).toContainEqual(ISOLATION_UNVERIFIED);
    expect(result.containment).toMatchObject({ kind: "docker-pid-namespace", isolationVerified: false, targetWork: "not-started", cleanup: "removed" });
  });

  it("refuses a container that reports any one value of its create request changed, one run per value, through one runner", async () => {
    let alter: ((view: Inspection) => void) | undefined;
    const { runner, request, daemon } = await standIn({ alter: (view) => alter?.(view) });
    expect((await runner.run(request, bounds)).containment).toMatchObject({ isolationVerified: true });
    // The owner label is held by the ownership check, which refuses a container that is not this run's before inspection.
    const sent = structuredClone(daemon.request()!);
    delete sent.Labels;
    const { HostConfig: host, ...config } = sent;
    const paths = [...leaves(config).map((path) => ["Config", ...path]), ...leaves(host).map((path) => ["HostConfig", ...path])];
    expect(paths.length).toBeGreaterThan(30);
    const accepted: string[] = [];
    const misnamed: string[] = [];
    for (const path of paths) {
      alter = (view) => {
        let parent = view as unknown as Record<string | number, unknown>;
        for (const key of path.slice(0, -1)) parent = parent[key] as Record<string | number, unknown>;
        const last = path.at(-1)!;
        parent[last] = changed(parent[last]);
      };
      const result = await runner.run(request, bounds);
      if (!result.errors.some((error) => error.code === "CONTAINER_ISOLATION_UNVERIFIED")) accepted.push(path.join("."));
      // The refusal names the very value that changed, in the request's own keys and indices (194-R1-1).
      const named = path.slice(1).reduce<string>((at, key) => typeof key === "number" ? `${at}[${key}]` : `${at}.${key}`, String(path[0]));
      if (!result.errors.some((error) => error.code === `CONTAINER_ISOLATION_DIFFERS_AT ${named}`)) misnamed.push(named);
    }
    expect(accepted).toEqual([]);
    expect(misnamed).toEqual([]);
  });
});

// 194-R1-1: values a healthy daemon stores differently from the request, modelled on moby docker-v29.2.1 by the stand-in (mobyStores),
// are accepted as DAEMON_EQUIVALENTS states; anything beyond them is still refused, naming the setting.
describe("stage container inspection on daemons that merge values at create", () => {
  it.each([
    ["an image with no environment, which the daemon reports as a null list", {}],
    ["an image with an environment, every name of which the request empties", { imageEnv: ["PATH=/usr/local/bin:/usr/bin", "NODE_VERSION=24.19.0"] }],
    ["a daemon whose log options disable the log cache", { logOpts: { "cache-disabled": "true", "max-size": "10m" } }],
    ["a daemon whose log options set every cache option", { logOpts: { "cache-disabled": "false", "cache-max-file": "2", "cache-max-size": "5m", "cache-compress": "true" } }],
  ] as const)("accepts %s", async (_label, daemon) => {
    const { runner, request } = await standIn({ daemon });
    const result = await runner.run(request, bounds);
    expect(result.containment).toMatchObject({ kind: "docker-pid-namespace", isolationVerified: true, targetWork: "not-started", cleanup: "removed" });
    expect(result.errors).toEqual([{ phase: "spawn", code: "RUNTIME_ATTACH_FAILED" }]);
  });

  it.each([
    ["a daemon whose default driver is none, which merges every log option", "HostConfig.LogConfig.Config", { daemon: { logDriver: "none", logOpts: { "max-size": "10m" } } }],
    ["a log option other than the cache's", "HostConfig.LogConfig.Config", { alter: (view: Inspection) => { (view.HostConfig.LogConfig as { Config: object }).Config = { "cache-disabled": "true", mode: "non-blocking" }; } }],
    ["a cache option that is not text", "HostConfig.LogConfig.Config", { alter: (view: Inspection) => { (view.HostConfig.LogConfig as { Config: object }).Config = { "cache-disabled": true }; } }],
    ["cache options under a driver that keeps output", "HostConfig.LogConfig.Type", { daemon: { logOpts: { "cache-disabled": "true" } }, alter: (view: Inspection) => { (view.HostConfig.LogConfig as { Type: string }).Type = "json-file"; } }],
    ["a null environment where the image has one", "Config.Env", { daemon: { imageEnv: ["NODE_VERSION=24.19.0"] }, alter: (view: Inspection) => { view.Config.Env = null; } }],
    ["no environment at all", "Config.Env", { alter: (view: Inspection) => { delete view.Config.Env; } }],
    ["an added name in the environment", "Config.Env", { alter: (view: Inspection) => { view.Config.Env = ["HTTP_PROXY=http://192.0.2.1:3128"]; } }],
  ] as const)("refuses %s, naming %s", async (_label, path, options) => {
    const { runner, request } = await standIn(options);
    const result = await runner.run(request, bounds);
    expect(result.errors).toEqual([ISOLATION_UNVERIFIED, { phase: "spawn", code: `CONTAINER_ISOLATION_DIFFERS_AT ${path}` }]);
    expect(result.containment).toMatchObject({ isolationVerified: false, targetWork: "not-started", cleanup: "removed" });
    // The path is Harvey's own key, never a value the daemon reported.
    expect(JSON.stringify(result.errors)).not.toMatch(/10m|non-blocking|192\.0\.2\.1|NODE_VERSION/);
  });
});

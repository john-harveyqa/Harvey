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

/** A daemon that creates nothing real: its inspection reports the create request back as Docker does, changed by `alter`. */
async function standInDaemon(root: string, options: { architecture?: string; alter?: (view: Inspection) => void } = {}) {
  const socketPath = join(root, "d.sock");
  let created: Record<string, unknown> & { HostConfig: Record<string, unknown> & { Mounts: { Source: string; Target: string }[] } } | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.once("end", () => {
      const reply = (status: number, body?: unknown) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(body === undefined ? "" : JSON.stringify(body)); };
      const url = req.url ?? "";
      if (url === "/version") return reply(200, { Os: "linux", Version: "29.2.1", ApiVersion: "1.44" });
      if (url === `/v1.44/images/${IMAGE}/json`) return reply(200, { Id: IMAGE, Os: "linux", ...(options.architecture ? { Architecture: options.architecture } : {}), Config: {} });
      if (url.startsWith("/v1.44/containers/create")) { created = JSON.parse(Buffer.concat(chunks).toString("utf8")); return reply(201, { Id: CONTAINER }); }
      if (created && req.method === "GET" && url.endsWith("/json")) {
        const { HostConfig: host, ...config } = structuredClone(created);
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
    ["the earlier 512 MiB memory", (view: Inspection) => { view.HostConfig.Memory = 512 * 1024 * 1024; }],
    ["more memory than ruled", (view: Inspection) => { view.HostConfig.Memory = 4 * GIB; }],
    ["no memory limit", (view: Inspection) => { view.HostConfig.Memory = 0; }],
    ["the earlier 64 processes", (view: Inspection) => { view.HostConfig.PidsLimit = 64; }],
    ["the daemon's default swap, as much again as memory", (view: Inspection) => { view.HostConfig.MemorySwap = 4 * GIB; }],
    ["unlimited swap", (view: Inspection) => { view.HostConfig.MemorySwap = -1; }],
    ["no swap setting", (view: Inspection) => { delete view.HostConfig.MemorySwap; }],
    ["no process limit", (view: Inspection) => { view.HostConfig.PidsLimit = -1; }],
  ])("refuses a created container that reports %s, before any target work", async (_label, alter) => {
    const { runner, request } = await standIn({ alter });
    const result = await runner.run(request, bounds);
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
    ["networking disabled, which leaves the stage no /etc/hosts", (view: Inspection) => { view.Config.NetworkDisabled = true; }],
    ["no network at all, as a NetworkDisabled container reports", (view: Inspection) => { view.NetworkSettings.Networks = {}; }],
    ["the host gateway as a host name", (view: Inspection) => { view.HostConfig.ExtraHosts = ["host.docker.internal:host-gateway"]; }],
    ["an added host name", (view: Inspection) => { view.HostConfig.ExtraHosts = ["registry.npmjs.org:104.16.0.35"]; }],
    ["a link to another container", (view: Inspection) => { view.HostConfig.Links = ["/db:/harvey-readiness/db"]; }],
    ["a published port", (view: Inspection) => { view.HostConfig.PortBindings = { "3000/tcp": [{ HostIp: "", HostPort: "3000" }] }; }],
    ["every port published", (view: Inspection) => { view.HostConfig.PublishAllPorts = true; }],
    ["the bridge network beside none", (view: Inspection) => { view.NetworkSettings.Networks.bridge = { ...NONE_NETWORK, IPAddress: "172.17.0.2", Gateway: "172.17.0.1" }; }],
    ["the bridge network in place of none", (view: Inspection) => { view.NetworkSettings.Networks = { bridge: { ...NONE_NETWORK, IPAddress: "172.17.0.2", Gateway: "172.17.0.1" } }; }],
    ["an address on the none network", (view: Inspection) => { view.NetworkSettings.Networks.none!.IPAddress = "172.17.0.2"; }],
    ["an IPv6 address on the none network", (view: Inspection) => { view.NetworkSettings.Networks.none!.GlobalIPv6Address = "fd00::2"; }],
    ["a gateway on the none network", (view: Inspection) => { view.NetworkSettings.Networks.none!.Gateway = "172.17.0.1"; }],
    ["the daemon host's resolver as nameserver", (view: Inspection) => { view.HostConfig.Dns = ["192.168.5.4"]; }],
    ["a public nameserver beside loopback", (view: Inspection) => { view.HostConfig.Dns = ["127.0.0.1", "1.1.1.1"]; }],
    ["no nameserver setting, so the daemon copies its host's resolvers", (view: Inspection) => { view.HostConfig.Dns = null; }],
    ["a hostname other than localhost", (view: Inspection) => { view.Config.Hostname = CONTAINER.slice(0, 12); }],
  ])("refuses a created container that reports %s, before any target work", async (_label, alter) => {
    const { runner, request } = await standIn({ alter });
    const result = await runner.run(request, bounds);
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
    ["another CPU limit", (view: Inspection) => { view.HostConfig.NanoCpus = 4_000_000_000; }],
    ["no CPU limit", (view: Inspection) => { view.HostConfig.NanoCpus = 0; }],
    ["a shareable shared-memory mode", (view: Inspection) => { view.HostConfig.IpcMode = "shareable"; }],
    ["the host's shared memory", (view: Inspection) => { view.HostConfig.IpcMode = "host"; }],
    ["an unconfined seccomp profile beside no-new-privileges", (view: Inspection) => { view.HostConfig.SecurityOpt = ["no-new-privileges", "seccomp=unconfined"]; }],
    ["a restart policy", (view: Inspection) => { view.HostConfig.RestartPolicy = { Name: "always", MaximumRetryCount: 0 }; }],
    ["a log driver that keeps the target's output", (view: Inspection) => { view.HostConfig.LogConfig = { Type: "json-file", Config: {} }; }],
    ["a read-only bind", (view: Inspection) => { view.Mounts[0]!.RW = false; }],
    ["a shared bind propagation", (view: Inspection) => { view.Mounts[0]!.Propagation = "rshared"; }],
    ["another program as PID 1", (view: Inspection) => { view.Config.Entrypoint = ["/bin/sh"]; }],
    ["another user for PID 1", (view: Inspection) => { view.Config.User = "1000:1000"; }],
  ])("refuses a created container that reports %s, before any target work", async (_label, alter) => {
    const { runner, request } = await standIn({ alter });
    const result = await runner.run(request, bounds);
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
    for (const path of paths) {
      alter = (view) => {
        let parent = view as unknown as Record<string | number, unknown>;
        for (const key of path.slice(0, -1)) parent = parent[key] as Record<string | number, unknown>;
        const last = path.at(-1)!;
        parent[last] = changed(parent[last]);
      };
      const result = await runner.run(request, bounds);
      if (!result.errors.some((error) => error.code === "CONTAINER_ISOLATION_UNVERIFIED")) accepted.push(path.join("."));
    }
    expect(accepted).toEqual([]);
  });
});

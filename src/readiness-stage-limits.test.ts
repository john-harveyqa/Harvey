// GitLab#3155 (operator ruling 2026-12-19): each readiness stage container is created with 2 GiB of memory, no swap (memory plus
// swap equal to memory, 187-S1-2) and 512 processes, and the runner's inspection of the created container refuses any other value before a target starts. MEASURED on the sample
// app: `npm ci --offline` was killed at the old 512 MiB, and `next build` stopped at the old 64 processes. A stand-in daemon on a
// private Unix socket answers the runner here, so no container runs: it records the create request and reports it back on
// inspection, with one setting changed per refusal row. The probe's platform, which chooses the install prefetch's optional
// packages, is read from the same stand-in image record.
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

/** A daemon that creates nothing real: its inspection repeats the create request's HostConfig, changed by `alter`. */
async function standInDaemon(root: string, options: { architecture?: string; alter?: (host: Record<string, unknown>) => void } = {}) {
  const socketPath = join(root, "d.sock");
  let created: { HostConfig: Record<string, unknown> & { Mounts: { Source: string; Target: string }[] }; Labels: Record<string, string> } | undefined;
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
        const host = structuredClone(created.HostConfig);
        options.alter?.(host);
        return reply(200, {
          Id: CONTAINER, Image: IMAGE, Config: { Labels: created.Labels, Healthcheck: { Test: ["NONE"] } }, HostConfig: host,
          Mounts: created.HostConfig.Mounts.map((mount) => ({ Type: "bind", Source: mount.Source, Destination: mount.Target })),
          State: { Running: false, Pid: 0, Paused: false, Restarting: false, Status: "created" },
        });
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
    ["the earlier 512 MiB memory", (host: Record<string, unknown>) => { host.Memory = 512 * 1024 * 1024; }],
    ["more memory than ruled", (host: Record<string, unknown>) => { host.Memory = 4 * GIB; }],
    ["no memory limit", (host: Record<string, unknown>) => { host.Memory = 0; }],
    ["the earlier 64 processes", (host: Record<string, unknown>) => { host.PidsLimit = 64; }],
    ["the daemon's default swap, as much again as memory", (host: Record<string, unknown>) => { host.MemorySwap = 4 * GIB; }],
    ["unlimited swap", (host: Record<string, unknown>) => { host.MemorySwap = -1; }],
    ["no swap setting", (host: Record<string, unknown>) => { delete host.MemorySwap; }],
    ["no process limit", (host: Record<string, unknown>) => { host.PidsLimit = -1; }],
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

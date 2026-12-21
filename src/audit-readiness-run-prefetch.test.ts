// GitLab#3155 (acceptance round): the controller's dependency prefetch is wired into the shipping run path. This LIGHT test
// drives executeBoundReadinessPlan end to end through a stand-in container daemon on a private Unix socket (the pattern of
// src/readiness-stage-limits.test.ts) and a stubbed global fetch, so no Docker and no network is used. The daemon creates
// nothing real and refuses to attach, so no target work begins; what is pinned is the ORDER and the RECORD: the registry
// fetch precedes the install container's creation, a lockfile the prefetch refuses creates no container at all, and a
// delivered execution carries the prefetch record. Deleting the prefetch call or its pass-through in
// src/audit-readiness-run.ts fails these rows.
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1 } from "./audit-readiness-authority.js";
import { executeBoundReadinessPlan } from "./audit-readiness-run.js";
import { captureSourceSentinel } from "./disposable-target.js";

// GitLab#3205: a run starts no stage, and fetches nothing, unless the filesystem holding its disposable copy is within Harvey's disk cap;
// this stand-in reading of an 8 GB filesystem replaces statfs, so the rows reach the prefetch (src/audit-readiness-clock.test.ts reads the cap).
vi.mock("./readiness-disk-limit.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./readiness-disk-limit.js")>(),
  readReadinessDisk: async () => ({ capacityBytes: 8_000_000_000, availableBytes: 6_000_000_000, blockBytes: 4_096 }),
}));

const IMAGE = `sha256:${"c".repeat(64)}`;
const CONTAINER = "d".repeat(64);
const roots: string[] = [];
const servers: Server[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await new Promise<void>((resolve) => server.close(() => resolve()));
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const TARBALL = Buffer.from("tarball bytes of left-pad@1.3.0");
const INTEGRITY = `sha512-${createHash("sha512").update(TARBALL).digest("base64")}`;
const registryEntry = { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", integrity: INTEGRITY };

/** Everything the controller does that this test orders: a registry fetch, then each container create the daemon sees. */
type Event = string;

async function standInDaemon(root: string, events: Event[]) {
  const socketPath = join(root, "d.sock");
  let created: { HostConfig: Record<string, unknown> & { Mounts: { Source: string; Target: string }[] }; Labels: Record<string, string> } | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.once("end", () => {
      const reply = (status: number, body?: unknown) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(body === undefined ? "" : JSON.stringify(body)); };
      const url = req.url ?? "";
      if (url === "/version") return reply(200, { Os: "linux", Version: "29.2.1", ApiVersion: "1.44" });
      if (url === `/v1.44/images/${IMAGE}/json`) return reply(200, { Id: IMAGE, Os: "linux", Architecture: "arm64", Config: {} });
      if (url.startsWith("/v1.44/containers/create")) { events.push("container-create"); created = JSON.parse(Buffer.concat(chunks).toString("utf8")); return reply(201, { Id: CONTAINER }); }
      if (created && req.method === "GET" && url.endsWith("/json")) {
        // What the daemon reports for the create request: its settings back, the bind as a writable private mount, and the `none` network.
        const { HostConfig: host, ...config } = created;
        return reply(200, {
          Id: CONTAINER, Image: IMAGE, Config: config, HostConfig: structuredClone(host),
          Mounts: host.Mounts.map((mount) => ({ Type: "bind", Source: mount.Source, Destination: mount.Target, RW: true, Propagation: "rprivate" })),
          NetworkSettings: { Networks: { none: { IPAddress: "", GlobalIPv6Address: "", Gateway: "", IPv6Gateway: "" } } },
          State: { Running: false, Pid: 0, Paused: false, Restarting: false, Status: "created" },
        });
      }
      if (req.method === "DELETE") return reply(204);
      return reply(400, { message: "the stand-in daemon starts nothing" });
    });
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(socketPath, resolve); });
  servers.push(server);
  await chmod(socketPath, 0o600);
  return socketPath;
}

async function run(packages: Record<string, unknown>) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "hv-prefetch-run-")));
  roots.push(root);
  const source = join(root, "s");
  await mkdir(source);
  await mkdir(join(root, "p"));
  const pkg = { name: "prefetch-run-fixture", version: "1.0.0", private: true, packageManager: "npm@10.9.2", scripts: { build: "node build.js" } };
  await writeFile(join(source, "package.json"), JSON.stringify(pkg));
  await writeFile(join(source, "package-lock.json"), JSON.stringify({ name: pkg.name, version: pkg.version, lockfileVersion: 3, packages: { "": pkg, ...packages } }));
  const plan = discoverReadinessPlan(source);
  const binding = bindReadinessPlanV1(plan, await captureSourceSentinel(source));
  const events: Event[] = [];
  const socketPath = await standInDaemon(root, events);
  const fetched: string[] = [];
  vi.stubGlobal("fetch", async (input: string | URL | Request) => {
    const url = String(input);
    events.push(`registry-fetch ${url}`);
    fetched.push(url);
    return url === registryEntry.resolved ? new Response(TARBALL, { status: 200 }) : new Response("missing", { status: 404 });
  });
  // A controller running as root is refused before any create, so stand in a user there.
  const ids = process as NodeJS.Process & { getuid: () => number; getgid: () => number };
  vi.spyOn(ids, "getuid").mockReturnValue(ids.getuid() || 1000);
  vi.spyOn(ids, "getgid").mockReturnValue(ids.getgid() || 1000);
  const result = await executeBoundReadinessPlan({
    sourceRoot: source, plan, binding, allowTargetInstall: true,
    stageAuthorizations: plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
      stageId: stage.id, effect: stage.kind === "install" ? "target-install" as const : "disposable-local" as const,
      source: "operator-reviewed stand-in", reason: "A stand-in daemon starts nothing.", falsifier: "A stage starts a real container.",
    })),
    approvedEnvNames: [], environment: {}, containment: { kind: "docker-local", socketPath, imageId: IMAGE },
    disposableTempParent: join(root, "p"), limits: { timeoutMs: 3_000, killGraceMs: 150, closeGraceMs: 400 },
  });
  return { result, plan, events, fetched };
}

const stage = (result: Awaited<ReturnType<typeof run>>["result"], kind: string) => result.execution.stages.find((row) => row.kind === kind)!;

describe("the shipping run path prefetches before the install container exists (GitLab#3155)", () => {
  it("fetches the pinned registry tarball first, then creates the install container, and closes with a passed prefetch record", async () => {
    const { result, events, fetched } = await run({ "node_modules/left-pad": registryEntry });
    expect(fetched).toEqual([registryEntry.resolved]);
    expect(events[0]).toBe(`registry-fetch ${registryEntry.resolved}`);
    expect(events.indexOf("container-create")).toBeGreaterThan(events.findIndex((event) => event.startsWith("registry-fetch")));
    expect(events).toContain("container-create");
    expect(result.execution.dependencyPrefetch).toMatchObject({
      status: "passed", reasonCode: "prefetch-verified", manager: "npm", lockfile: "package-lock.json", registryHost: "registry.npmjs.org",
      platform: { os: "linux", cpu: "arm64" }, packages: { entries: 1, planned: 1, verified: 1 },
    });
    expect(result.execution.dependencyPrefetch?.stageId).toBe(stage(result, "install").stageId);
    // The stand-in daemon refuses to attach, so the install was created but did no target work.
    expect(stage(result, "install").execution).toMatchObject({ kind: "process", process: { containment: { targetWork: "not-started" } } });
  });

  it("reads the install not assessed, before any container is created or package fetched, for a lockfile pinning a git source", async () => {
    const { result, events } = await run({
      "node_modules/left-pad": registryEntry,
      "node_modules/gitdep": { version: "1.0.0", resolved: "git+ssh://git@github.com/acme/gitdep.git#0123456789abcdef0123456789abcdef01234567", integrity: INTEGRITY },
    });
    expect(events).toEqual([]);
    expect(stage(result, "install")).toMatchObject({ status: "not-assessed", diagnostic: { reasonCode: "prefetch-entry-not-registry" }, execution: { kind: "not-run" } });
    expect(result.execution.dependencyPrefetch).toMatchObject({ status: "not-assessed", reasonCode: "prefetch-entry-not-registry", packages: { verified: 0 } });
  });

  it("gives a lockfile key with a NUL a not-assessed install and an execution that still classifies every other stage", async () => {
    const { result, plan, events } = await run({ "node_modules/a\u0000b": { version: "1.0.0", resolved: "git+ssh://git@github.com/acme/a.git" } });
    expect(events).toEqual([]);
    expect(stage(result, "install")).toMatchObject({ status: "not-assessed", diagnostic: { reasonCode: "prefetch-lockfile-unreadable" } });
    expect(result.execution.dependencyPrefetch).toMatchObject({ status: "not-assessed", reasonCode: "prefetch-lockfile-unreadable" });
    expect(result.execution.stages.map((row) => row.stageId).sort()).toEqual(plan.stages.map((row) => row.id).sort());
    for (const row of result.execution.stages) expect(["passed", "failed", "not-assessed"]).toContain(row.status);
    expect(stage(result, "build")).toMatchObject({ status: "not-assessed" });
    expect(result.json).not.toContain("\\u0000");
  });
});

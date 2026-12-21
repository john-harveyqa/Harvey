// GitLab#3215: a contained readiness stage's times come from two clocks, Harvey's controller and the container runtime's host, which
// on macOS is a virtual machine running ahead of or behind the controller (MEASURED 2026-12-20: Colima's VM stood 88 ms ahead). A stand-in
// daemon on a private Unix socket answers the runner here, so no container runs. It keeps a clock of its own, the controller's plus a
// skew, and stamps on it what the real daemon and observer stamp: its `GET /info` SystemTime (with a UTC offset, as Colima reports it),
// the container's StartedAt and FinishedAt, and the observer's spawn, exit and close. Rows run the stage through the runner, and through
// the whole readiness plan to its receipts, artifacts and report section.
// The same stand-in serves two neighbours of the clock record on that path. GitLab#3218: a stage that prints past the kept head and tail
// keeps its own result and reason. GitLab#3205: the run reads the size of the filesystem holding the disposable copy before any stage,
// and its free space after each; a stand-in reading replaces statfs here (src/readiness-disk-limit.test.ts reads the real one).
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readinessSection, reconcileReadinessHtml } from "../report-template/sections.mjs";
import { discoverReadinessPlan } from "./audit-readiness.js";
import { bindReadinessPlanV1, type ReadinessSpawnRequest } from "./audit-readiness-authority.js";
import { parseReadinessArtifactsV1 } from "./audit-readiness-artifacts.js";
import { DAEMON_CLOCK_OFFSET_BOUND_MS, daemonClockEvidence, daemonInstant, type DaemonClockEvidence } from "./audit-readiness-clock.js";
import { assembleReadinessDelivery } from "./audit-readiness-delivery.js";
import type { ReadinessExecutionV1, StageReceiptV1 } from "./audit-readiness-receipts.js";
import { executeBoundReadinessPlan } from "./audit-readiness-run.js";
import { captureSourceSentinel, cleanupDisposableTarget, createDisposableTarget, type DisposableTarget } from "./disposable-target.js";
import { createReadinessContainedProcessRunner } from "./readiness-process-containment.js";
import { toSarif } from "./sarif.js";
import type { ReadinessDiskReading } from "./readiness-disk-limit.js";

/**
 * The stand-in filesystem: by default 8 GB with 6 GB free in 4,096-byte blocks, inside the cap. `read` answers each statfs, numbered
 * in the order the run asks; `paths` keeps the path each one named.
 */
const disk = vi.hoisted(() => ({
  within: { capacityBytes: 8_000_000_000, availableBytes: 6_000_000_000, blockBytes: 4_096 },
  read: null as null | ((call: number) => { capacityBytes: number; availableBytes: number; blockBytes: number } | null),
  calls: 0,
  paths: [] as string[],
}));
vi.mock("./readiness-disk-limit.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("./readiness-disk-limit.js")>(),
  readReadinessDisk: async (path: string) => { disk.paths.push(path); disk.calls++; return disk.read ? disk.read(disk.calls) : disk.within; },
}));
const WITHIN_CAP: ReadinessDiskReading = disk.within;

const IMAGE = `sha256:${"c".repeat(64)}`;
const roots: string[] = [];
const targets: DisposableTarget[] = [];
const servers: Server[] = [];
afterEach(async () => {
  for (const server of servers.splice(0)) await new Promise<void>((resolve) => server.close(() => resolve()));
  for (const target of targets.splice(0)) await cleanupDisposableTarget(target);
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
  vi.restoreAllMocks();
  disk.read = null; disk.calls = 0; disk.paths = [];
});

/** A time as Docker writes it: nine fractional digits, in UTC (container state) or with a UTC offset (Colima's SystemTime). */
function dockerTime(ms: number, zone: "Z" | "-06:00"): string {
  const shifted = new Date(ms + (zone === "Z" ? 0 : -6 * 3_600_000)).toISOString();
  return `${shifted.slice(0, 23)}417305${zone}`;
}
const ZERO_TIME = "0001-01-01T00:00:00Z";

interface Clocks {
  /**
   * The daemon's clock minus the controller's, read again at every stamp, given the number of stage containers created so far (the
   * container IDs count from 1), so a row can move the clock between stages.
   */
  skewMs: (container: number) => number;
  /** The observer's clock minus the daemon's: zero on a real runtime, where both read the same kernel clock. */
  observerSkewMs?: number;
  /** The daemon refuses `GET /info`. */
  infoFails?: boolean;
}

/** How the stand-in's command ends, and what Harvey's limits recorded: by default it exits 0 within them and prints nothing. */
interface Outcome {
  /** One ending for every stage container, or one per container (IDs count from 1). */
  exit?: { code: number | null; signal: string | null } | ((container: number) => { code: number | null; signal: string | null });
  oomKilled?: boolean;
  pidsLimitHits?: number;
  stderr?: string;
  stdout?: string;
}

const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * A daemon that runs no container: it answers create, inspect, attach, start, the observer's record and removal for one stage container
 * at a time, and stamps each event on its own clock when it happens.
 */
async function standInDaemon(root: string, clocks: Clocks, outcome: Outcome = {}) {
  const socketPath = join(root, "d.sock");
  const ids = process as NodeJS.Process & { getuid: () => number; getgid: () => number };
  let serial = 0;
  const daemonNow = () => Date.now() + clocks.skewMs(serial);
  let container: { id: string; request: Record<string, unknown> & { HostConfig: Record<string, unknown> & { Mounts: { Source: string; Target: string }[] } };
    startedAt?: number; finishedAt?: number; record?: Record<string, unknown> } | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.once("end", () => {
      const reply = (status: number, body?: unknown) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(body === undefined ? "" : JSON.stringify(body)); };
      const url = req.url ?? "";
      if (url === "/version") return reply(200, { Os: "linux", Version: "29.2.1", ApiVersion: "1.44" });
      if (url === "/v1.44/info") return clocks.infoFails ? reply(500, { message: "stand-in info refused" }) : reply(200, { SystemTime: dockerTime(daemonNow(), "-06:00") });
      if (url === `/v1.44/images/${IMAGE}/json`) return reply(200, { Id: IMAGE, Os: "linux", Architecture: "arm64", Config: {} });
      if (url.startsWith("/v1.44/containers/create")) {
        container = { id: (++serial).toString(16).padStart(64, "0"), request: JSON.parse(Buffer.concat(chunks).toString("utf8")) };
        return reply(201, { Id: container.id });
      }
      if (!container || !url.includes(container.id)) return reply(404, { message: "no such container" });
      if (req.method === "POST" && url.endsWith("/start")) { container.startedAt = daemonNow(); return reply(204); }
      if (req.method === "GET" && url.includes("/archive?path=") && container.record) {
        const body = Buffer.from(JSON.stringify(container.record));
        const header = Buffer.alloc(512);
        const put = (text: string, offset: number) => header.write(text, offset, "ascii");
        put("result.json", 0); put("0000600\0", 100); put("0000000\0", 108); put("0000000\0", 116); put(`${body.length.toString(8).padStart(11, "0")}\0`, 124); put("0", 156);
        res.writeHead(200, { "Content-Type": "application/x-tar" });
        return res.end(Buffer.concat([header, body, Buffer.alloc(512 - (body.length % 512))]));
      }
      if (req.method === "GET" && url.endsWith("/json")) {
        const { HostConfig: host, ...config } = structuredClone(container.request);
        // What Docker 29.2.1 reports for this create request beside what was set (MEASURED 2026-12-20; readiness-stage-limits.test.ts).
        const ended = container.finishedAt !== undefined;
        return reply(200, {
          Id: container.id, Image: IMAGE, Config: { ...config, Env: (config.Env as string[]).length === 0 ? null : config.Env },
          HostConfig: { ...host, RestartPolicy: { ...(host.RestartPolicy as object), MaximumRetryCount: 0 }, ExtraHosts: null, Links: null, PortBindings: {}, PublishAllPorts: false },
          Mounts: host.Mounts.map((mount) => ({ Type: "bind", Source: mount.Source, Destination: mount.Target, Mode: "", RW: true, Propagation: "rprivate" })),
          NetworkSettings: { Networks: { none: { NetworkID: "", EndpointID: "", Gateway: "", IPAddress: "", IPPrefixLen: 0, IPv6Gateway: "", GlobalIPv6Address: "", GlobalIPv6PrefixLen: 0, MacAddress: "" } } },
          State: { Running: false, Pid: 0, Paused: false, Restarting: false, Status: ended ? "exited" : "created", OOMKilled: outcome.oomKilled ?? false, ExitCode: 0,
            StartedAt: container.startedAt === undefined ? ZERO_TIME : dockerTime(container.startedAt, "Z"), FinishedAt: ended ? dockerTime(container.finishedAt!, "Z") : ZERO_TIME },
        });
      }
      if (req.method === "DELETE") { container = undefined; return reply(204); }
      return reply(400, { message: "the stand-in daemon does not answer this" });
    });
  });
  // Attach: the runner sends the observer's request on stdin and half-closes. The observer then spawns, the command exits and closes, and
  // the container ends, each a few milliseconds apart and each stamped when it happens.
  server.on("upgrade", (_req, socket: Socket) => {
    socket.write("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n");
    const stdin: Buffer[] = [];
    socket.on("data", (chunk: Buffer) => stdin.push(chunk));
    socket.once("end", () => void (async () => {
      const owned = container!;
      const observed = () => new Date(daemonNow() + (clocks.observerSkewMs ?? 0)).toISOString();
      const spawnedAt = observed();
      for (const [stream, text] of [[1, outcome.stdout], [2, outcome.stderr]] as const) {
        if (!text) continue;
        const bytes = Buffer.from(text);
        const header = Buffer.alloc(8); header[0] = stream; header.writeUInt32BE(bytes.length, 4);
        socket.write(Buffer.concat([header, bytes]));
      }
      await delay(3);
      const ending = typeof outcome.exit === "function" ? outcome.exit(serial) : outcome.exit ?? { code: 0, signal: null };
      const exit = { at: observed(), ...ending }; await delay(1);
      const close = { at: observed(), ...ending }; await delay(2);
      owned.record = { version: 1, requestSha256: createHash("sha256").update(Buffer.concat(stdin)).digest("hex"), pid: 7, spawnedAt, exit, close, state: "exited", errors: [], reason: null,
        attempts: [], stdoutEnded: true, stderrEnded: true, forced: false, identity: { uid: ids.getuid(), gid: ids.getgid(), capEff: "0000000000000000", noNewPrivileges: true },
        nodeVersion: "v24.19.0", pidsLimitHits: outcome.pidsLimitHits ?? 0 };
      owned.finishedAt = daemonNow();
      socket.end();
    })());
  });
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(socketPath, resolve); });
  servers.push(server);
  await chmod(socketPath, 0o600);
  return socketPath;
}

async function scratch(): Promise<string> {
  const root = await realpath(await mkdtemp(join(tmpdir(), "hv-clock-")));
  roots.push(root);
  // A controller running as root is refused before any create, so stand in a user there.
  const ids = process as NodeJS.Process & { getuid: () => number; getgid: () => number };
  vi.spyOn(ids, "getuid").mockReturnValue(ids.getuid() || 1000);
  vi.spyOn(ids, "getgid").mockReturnValue(ids.getgid() || 1000);
  return root;
}

async function standInRunner(clocks: Clocks) {
  const root = await scratch();
  await mkdir(join(root, "s"));
  await mkdir(join(root, "p"));
  await writeFile(join(root, "s", "package.json"), JSON.stringify({ name: "clock-fixture", version: "1.0.0" }));
  const created = await createDisposableTarget(join(root, "s"), { tempParent: join(root, "p") });
  if (created.status !== "ready") throw new Error(`fixture target unavailable: ${created.reasonCode}`);
  targets.push(created.target);
  const socketPath = await standInDaemon(root, clocks);
  const runner = createReadinessContainedProcessRunner({ config: { kind: "docker-local", socketPath, imageId: IMAGE }, target: created.target, approvedEnvNames: [], assertArgv: () => undefined });
  const request: ReadinessSpawnRequest = Object.freeze({ bin: "node", args: Object.freeze(["child.cjs"]), cwd: created.target.targetRoot, shell: false, env: Object.freeze({ PATH: "/usr/local/bin:/usr/bin:/bin" }) });
  return { runner, request };
}

const bounds = { timeoutMs: 3_000, killGraceMs: 150, closeGraceMs: 400, redact: (text: string) => text };

function clockOf(result: Awaited<ReturnType<Awaited<ReturnType<typeof standInRunner>>["runner"]["run"]>>) {
  if (result.containment.kind !== "docker-pid-namespace" || !result.containment.daemonClock) throw new Error("expected a daemon clock record");
  return result.containment.daemonClock;
}

describe("daemon times (GitLab#3215)", () => {
  it.each([
    ["a container state time in UTC with nine fractional digits", "2026-12-20T15:26:37.271661438Z", "2026-12-20T15:26:37.271Z"],
    ["Colima's SystemTime with a UTC offset", "2026-12-20T09:20:19.881594547-06:00", "2026-12-20T15:20:19.881Z"],
    ["a time with no fraction", "2026-12-20T15:26:37Z", "2026-12-20T15:26:37.000Z"],
    ["a time with one fractional digit", "2026-12-20T15:26:37.9+01:00", "2026-12-20T14:26:37.900Z"],
    ["Docker's zero time, which means not set", ZERO_TIME, null],
    ["a time with no zone", "2026-12-20T15:26:37.271", null],
    ["ten fractional digits", "2026-12-20T15:26:37.2716614381Z", null],
    ["a number", 1797780019881, null],
  ])("reads %s", (_label, value, expected) => {
    expect(daemonInstant(value)).toBe(expected);
  });

  it("bounds the offset by the controller's readings either side of the daemon's, each widened by the millisecond it falls in", () => {
    const offset = (sample: NonNullable<DaemonClockEvidence["samples"]["beforeStart"]>) => daemonClockEvidence(null, { beforeStart: sample, afterEnd: null }, []).offsetMs.beforeStart;
    expect(offset({ requestedAt: "2026-12-20T15:00:00.000Z", daemonAt: "2026-12-20T15:00:00.250Z", answeredAt: "2026-12-20T15:00:00.003Z" })).toEqual({ low: 246, high: 251 });
    expect(offset({ requestedAt: "2026-12-20T15:00:00.300Z", daemonAt: "2026-12-20T15:00:00.050Z", answeredAt: "2026-12-20T15:00:00.304Z" })).toEqual({ low: -255, high: -249 });
  });

  const container = { startedAt: "2026-12-20T15:00:01.000Z", finishedAt: "2026-12-20T15:00:02.000Z" };
  const sample = (daemonAt: string, controller = daemonAt) => ({ requestedAt: controller, daemonAt, answeredAt: controller });
  const inside = ["2026-12-20T15:00:01.010Z", "2026-12-20T15:00:01.990Z", "2026-12-20T15:00:02.000Z", null];
  it.each([
    ["every daemon time in order", { container, samples: { beforeStart: sample("2026-12-20T15:00:00.990Z"), afterEnd: sample("2026-12-20T15:00:02.010Z") } }, inside, "verified"],
    ["an observer time before the container started", { container, samples: { beforeStart: sample("2026-12-20T15:00:00.990Z"), afterEnd: sample("2026-12-20T15:00:02.010Z") } }, ["2026-12-20T15:00:00.999Z"], "daemon-times-out-of-order"],
    ["an observer time after the container ended", { container, samples: { beforeStart: sample("2026-12-20T15:00:00.990Z"), afterEnd: sample("2026-12-20T15:00:02.010Z") } }, ["2026-12-20T15:00:02.001Z"], "daemon-times-out-of-order"],
    ["a reading before the start that is later than the start", { container, samples: { beforeStart: sample("2026-12-20T15:00:01.001Z"), afterEnd: sample("2026-12-20T15:00:02.010Z") } }, inside, "daemon-times-out-of-order"],
    ["a reading after the end that is earlier than the end", { container, samples: { beforeStart: sample("2026-12-20T15:00:00.990Z"), afterEnd: sample("2026-12-20T15:00:01.999Z") } }, inside, "daemon-times-out-of-order"],
    ["no container times", { container: null, samples: { beforeStart: sample("2026-12-20T15:00:00.990Z"), afterEnd: sample("2026-12-20T15:00:02.010Z") } }, inside, "container-times-unread"],
    ["no reading after the end", { container, samples: { beforeStart: sample("2026-12-20T15:00:00.990Z"), afterEnd: null } }, inside, "offset-unread"],
    ["no reading before the start", { container, samples: { beforeStart: null, afterEnd: sample("2026-12-20T15:00:02.010Z") } }, inside, "offset-unread"],
  ] as const)("reads %s", (_label, record, times, status) => {
    expect(daemonClockEvidence(record.container, record.samples, [...times]).status).toBe(status);
  });

  it("refuses an offset past the bound either way, and only past it", () => {
    const at = (ms: number) => new Date(Date.parse("2026-12-20T15:00:00.000Z") + ms).toISOString();
    const status = (skew: number) => daemonClockEvidence({ startedAt: at(1_000 + skew), finishedAt: at(2_000 + skew) },
      { beforeStart: { requestedAt: at(0), daemonAt: at(skew), answeredAt: at(0) }, afterEnd: { requestedAt: at(3_000), daemonAt: at(3_000 + skew), answeredAt: at(3_000) } }, [at(1_500 + skew)]).status;
    // The reading's own millisecond widens each side by one.
    expect(status(DAEMON_CLOCK_OFFSET_BOUND_MS - 1)).toBe("verified");
    expect(status(-(DAEMON_CLOCK_OFFSET_BOUND_MS - 1))).toBe("verified");
    expect(status(DAEMON_CLOCK_OFFSET_BOUND_MS)).toBe("offset-beyond-bound");
    expect(status(-DAEMON_CLOCK_OFFSET_BOUND_MS)).toBe("offset-beyond-bound");
  });
});

describe("a contained stage on a daemon whose clock is not the controller's (GitLab#3215)", () => {
  it.each([
    ["250 ms ahead", 250],
    ["250 ms behind", -250],
    ["1.5 s ahead", 1_500],
    ["1.5 s behind", -1_500],
    ["on the controller's clock", 0],
  ])("keeps the stage's real outcome on a daemon %s, and records the measured offset", async (_label, skew) => {
    const { runner, request } = await standInRunner({ skewMs: () => skew });
    const result = await runner.run(request, bounds);
    expect(result.errors).toEqual([]);
    expect(result).toMatchObject({ state: "exited", succeeded: true, exit: { code: 0, signal: null }, close: { code: 0, signal: null } });
    const clock = clockOf(result);
    expect(clock).toMatchObject({ status: "verified", offsetBoundMs: DAEMON_CLOCK_OFFSET_BOUND_MS });
    for (const offset of [clock.offsetMs.beforeStart!, clock.offsetMs.afterEnd!]) {
      expect(offset.low).toBeLessThanOrEqual(skew);
      expect(offset.high).toBeGreaterThanOrEqual(skew);
    }
    // The observer's times are on the daemon's clock, inside the container's own start and end.
    expect(Date.parse(result.spawnedAt!)).toBeGreaterThanOrEqual(Date.parse(clock.container!.startedAt));
    expect(Date.parse(result.close!.at)).toBeLessThanOrEqual(Date.parse(clock.container!.finishedAt));
  });

  it.each([
    ["2.5 s ahead", 2_500],
    ["2.5 s behind", -2_500],
  ])("does not pass a stage on a daemon %s, beyond the bound, and says so", async (_label, skew) => {
    const { runner, request } = await standInRunner({ skewMs: () => skew });
    const result = await runner.run(request, bounds);
    expect(result).toMatchObject({ state: "exited", succeeded: false, exit: { code: 0, signal: null } });
    expect(clockOf(result).status).toBe("offset-beyond-bound");
  });

  it("does not pass a stage whose daemon would not tell its time", async () => {
    const { runner, request } = await standInRunner({ skewMs: () => 250, infoFails: true });
    const result = await runner.run(request, bounds);
    expect(result).toMatchObject({ state: "exited", succeeded: false });
    expect(clockOf(result)).toMatchObject({ status: "offset-unread", samples: { beforeStart: null, afterEnd: null }, offsetMs: { beforeStart: null, afterEnd: null } });
  });

  it("does not pass a stage whose observer's times fall outside its own container's start and end on the daemon's clock", async () => {
    // A runtime whose containers keep a clock other than its daemon's, as a separate guest kernel would.
    const { runner, request } = await standInRunner({ skewMs: () => 0, observerSkewMs: 400 });
    const result = await runner.run(request, bounds);
    expect(result).toMatchObject({ state: "exited", succeeded: false });
    expect(clockOf(result).status).toBe("daemon-times-out-of-order");
  });

  // One runner, several stages in turn, the daemon's clock moving between them and in two orders: each stage is read on its own readings.
  it.each([
    [[250, 2_500, -250, 0]],
    [[2_500, -250, 250, -2_500, 250]],
  ] as const)("reads each stage on its own clock readings through one runner, in the order %j", async (skews) => {
    let skew = 0;
    const { runner, request } = await standInRunner({ skewMs: () => skew });
    for (const next of skews) {
      skew = next;
      const result = await runner.run(request, bounds);
      const beyond = Math.abs(next) > DAEMON_CLOCK_OFFSET_BOUND_MS;
      expect({ skew: next, succeeded: result.succeeded, status: clockOf(result).status }).toEqual({ skew: next, succeeded: !beyond, status: beyond ? "offset-beyond-bound" : "verified" });
    }
  });
});

/** The readiness plan of a small npm package with codegen, build and lint scripts, run to its artifacts against the stand-in. */
async function planRun(clocks: Clocks, outcome?: Outcome) {
  const root = await scratch();
  const source = join(root, "source");
  await mkdir(source);
  const pkg = { name: "readiness-clock", version: "1.0.0", private: true, packageManager: "npm@10.9.2", scripts: { codegen: "node generate.cjs", build: "node build.cjs", lint: "node lint.cjs" } };
  await writeFile(join(source, "package.json"), JSON.stringify(pkg));
  await writeFile(join(source, "package-lock.json"), JSON.stringify({ name: pkg.name, version: pkg.version, lockfileVersion: 3, packages: { "": pkg } }));
  const sentinel = await captureSourceSentinel(source);
  const plan = discoverReadinessPlan(source);
  const binding = bindReadinessPlanV1(plan, sentinel);
  const socketPath = await standInDaemon(root, clocks, outcome);
  const result = await executeBoundReadinessPlan({
    sourceRoot: source, plan, binding, allowTargetInstall: true,
    stageAuthorizations: plan.stages.filter((stage) => stage.assessment === "planned").map((stage) => ({
      stageId: stage.id, effect: stage.kind === "install" ? "target-install" : "disposable-local",
      source: "operator-reviewed stand-in fixture", reason: "The stand-in daemon runs nothing.", falsifier: "A stage reaches a real container.",
    })),
    approvedEnvNames: [], environment: {}, containment: { kind: "docker-local", socketPath, imageId: IMAGE }, disposableTempParent: root,
    limits: { timeoutMs: 5_000, killGraceMs: 150, closeGraceMs: 400, headBytes: 2_048, tailBytes: 512 },
  });
  const digest = (text: string) => createHash("sha256").update(text).digest("hex");
  const delivery = assembleReadinessDelivery({
    artifacts: { descriptorJson: result.descriptorJson, executionJson: result.json },
    bindings: { descriptorSha256: digest(result.descriptorJson), executionSha256: digest(result.json), originalPlanSha256: binding.planSha256, sourceContentSha256: binding.source.contentSha256 },
  });
  return { result, delivery, plan, root };
}

function stage(execution: ReadinessExecutionV1, kind: StageReceiptV1["kind"]): StageReceiptV1 {
  const found = execution.stages.find((row) => row.kind === kind);
  if (!found) throw new Error(`missing ${kind} stage`);
  return found;
}

// The stages the package runs; it has no typecheck or test script.
const RUN_STAGES = ["install", "codegen", "build", "lint"] as const;

describe("a readiness plan on a daemon whose clock is not the controller's (GitLab#3215)", () => {
  it.each([
    ["250 ms ahead", 250],
    ["250 ms behind", -250],
  ])("passes every stage on a daemon %s, with receipts that validate and reach the report", async (_label, skew) => {
    const { result, delivery } = await planRun({ skewMs: () => skew });
    for (const kind of RUN_STAGES) {
      expect(stage(result.execution, kind), kind).toMatchObject({ status: "passed", execution: { kind: "process", process: { succeeded: true,
        containment: { namespace: "terminated", metadata: "verified", cleanup: "removed", daemonClock: { status: "verified" } } } } });
    }
    // The package has no typecheck or test script, so those stages are not assessed and the run as a whole is not called passed.
    expect(result.execution.status).toBe("not-assessed");
    expect(parseReadinessArtifactsV1({ descriptorJson: result.descriptorJson, executionJson: result.json }).execution).toEqual(result.execution);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain("daemon Clock / status");
  });

  it("fails the install on a daemon 2.5 s ahead with its own reason, withholds what depends on it, and carries the reason to the report", async () => {
    const { result, delivery } = await planRun({ skewMs: () => 2_500 });
    const install = stage(result.execution, "install");
    expect(install).toMatchObject({ status: "failed", execution: { kind: "process", process: { state: "exited", succeeded: false, exit: { code: 0 },
      containment: { daemonClock: { status: "offset-beyond-bound" } } } }, diagnostic: { reasonCode: "containment-clock-unverified" } });
    if (install.status !== "failed") throw new Error("expected a failed install");
    expect(install.diagnostic.reason).toMatch(/differed from Harvey's by more than the 2.000 s Harvey accepts either way: Harvey measured it at between 2\.\d{3} s and 2\.\d{3} s from its own/);
    for (const kind of ["codegen", "build", "lint"] as const) expect(stage(result.execution, kind), kind).toMatchObject({ status: "not-assessed", diagnostic: { reasonCode: "prerequisite-not-passed" } });
    expect(parseReadinessArtifactsV1({ descriptorJson: result.descriptorJson, executionJson: result.json }).execution).toEqual(result.execution);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain("containment-clock-unverified");
  });

  // Several stages share one run and one runner; the daemon's clock moves between their containers, in more than one order. Each
  // stage's container is matched to the skew it ran under by the container ID the stand-in gave it.
  it.each([
    [[250, -250, 250, -250]],
    [[-250, 250, 2_500, 250]],
    [[250, 2_500, -250, -2_500]],
  ] as const)("reads every stage of one plan on its own readings, the daemon's clock moving %j between stage containers", async (skews) => {
    const { result, plan } = await planRun({ skewMs: (container) => skews[Math.max(0, container - 1)] ?? 0 });
    const ran = result.execution.stages.filter((row) => row.execution.kind === "process");
    expect(ran.length).toBeGreaterThan(1);
    for (const row of ran) {
      if (row.execution.kind !== "process" || row.execution.process.containment.kind !== "docker-pid-namespace") throw new Error("expected a contained stage");
      const skew = skews[Number.parseInt(row.execution.process.containment.containerId!, 16) - 1]!;
      const beyond = Math.abs(skew) > DAEMON_CLOCK_OFFSET_BOUND_MS;
      expect({ kind: row.kind, skew, status: row.status, reasonCode: row.status === "passed" ? null : row.diagnostic.reasonCode })
        .toEqual({ kind: row.kind, skew, status: beyond ? "failed" : "passed", reasonCode: beyond ? "containment-clock-unverified" : null });
    }
    // Every planned stage either ran or was withheld behind one that failed; none reached a container it did not record.
    const withheld = result.execution.stages.filter((row) => row.status === "not-assessed" && row.diagnostic.reasonCode === "prerequisite-not-passed");
    expect(ran.length + withheld.length).toBe(plan.stages.filter((row) => row.assessment === "planned").length);
    const failed = ran.some((row) => row.status === "failed");
    for (const row of withheld) {
      if (row.status !== "not-assessed") throw new Error("expected a withheld stage");
      expect(row.blockedByStageIds.every((id) => ran.find((candidate) => candidate.stageId === id)?.status === "failed"), row.kind).toBe(true);
    }
    if (!failed) expect(withheld).toEqual([]);
    expect(result.execution.status).toBe(failed ? "failed" : "not-assessed");
  });
});

/** The execution artifact changed by `edit`, with its descriptor's digest rebound, so only the receipt checks can refuse it. */
function reimport(result: Awaited<ReturnType<typeof planRun>>["result"], edit: (execution: ReadinessExecutionV1) => void) {
  const execution = structuredClone(result.execution) as ReadinessExecutionV1;
  edit(execution);
  const executionJson = JSON.stringify(execution, null, 2) + "\n";
  const descriptor = JSON.parse(result.descriptorJson) as { execution: { sha256: string; bytes: number } };
  descriptor.execution.sha256 = createHash("sha256").update(executionJson).digest("hex");
  descriptor.execution.bytes = Buffer.byteLength(executionJson);
  return () => parseReadinessArtifactsV1({ descriptorJson: JSON.stringify(descriptor), executionJson }).execution;
}

/** Every contained stage's daemon clock record, for a row to change. */
function clocks(execution: ReadinessExecutionV1) {
  return execution.stages.flatMap((row) => row.execution.kind === "process" && row.execution.process.containment.kind === "docker-pid-namespace" && row.execution.process.containment.daemonClock
    ? [{ row, process: row.execution.process, clock: row.execution.process.containment.daemonClock }] : []);
}

describe("receipts before and beside the daemon clock record (GitLab#3215)", () => {
  it("validates a delivery made before the record, whose times were all read as the controller's", async () => {
    const { result } = await planRun({ skewMs: () => 0 });
    const legacy = reimport(result, (execution) => { for (const { process } of clocks(execution)) delete (process.containment as { daemonClock?: unknown }).daemonClock; });
    const execution = legacy();
    expect(execution.stages.filter((row) => row.status === "passed")).toHaveLength(4);
    expect(JSON.stringify(execution)).not.toContain("daemonClock");
  });

  it("still refuses, as before, a delivery with no record whose observer times fall outside the controller's window", async () => {
    const { result } = await planRun({ skewMs: () => 250 });
    expect(clocks(result.execution)).toHaveLength(4);
    expect(reimport(result, (execution) => { for (const { process } of clocks(execution)) delete (process.containment as { daemonClock?: unknown }).daemonClock; }))
      .toThrow(/exit\/close time|process observation time|terminal namespace observation/);
  });

  it.each([
    ["a status the readings do not give", (entry: ReturnType<typeof clocks>[number]) => { entry.clock.status = "offset-beyond-bound"; }, /daemon clock record/],
    ["a wider offset than the reading gives", (entry: ReturnType<typeof clocks>[number]) => { entry.clock.offsetMs.afterEnd!.high += 1; }, /daemon clock record/],
    ["another bound", (entry: ReturnType<typeof clocks>[number]) => { entry.clock.offsetBoundMs = 60_000; }, /daemon clock record/],
    ["a container end before the command closed", (entry: ReturnType<typeof clocks>[number]) => { entry.clock.container!.finishedAt = new Date(Date.parse(entry.process.close!.at) - 1).toISOString(); }, /daemon clock record/],
    ["a reading after the end taken before the end was observed", (entry: ReturnType<typeof clocks>[number]) => {
      if (entry.process.containment.kind !== "docker-pid-namespace") throw new Error("expected a contained stage");
      entry.clock.samples.afterEnd!.requestedAt = new Date(Date.parse(entry.process.containment.terminalObservation!.at) - 1).toISOString();
    }, /daemon clock readings outside the stage/],
    ["a reading before the start taken before the stage began", (entry: ReturnType<typeof clocks>[number]) => { entry.clock.samples.beforeStart!.requestedAt = new Date(Date.parse(entry.process.startedAt) - 1).toISOString(); }, /daemon clock readings outside the stage/],
    ["an unknown field", (entry: ReturnType<typeof clocks>[number]) => { Object.assign(entry.clock, { trusted: true }); }, /object fields/],
  ])("refuses a record with %s", async (_label, edit, refusal) => {
    const { result } = await planRun({ skewMs: () => 250 });
    expect(reimport(result, () => undefined)()).toEqual(result.execution);
    expect(reimport(result, (execution) => edit(clocks(execution)[0]!))).toThrow(refusal);
  });

  it("refuses a beyond-bound stage that claims to have passed", async () => {
    const { result } = await planRun({ skewMs: () => 2_500 });
    expect(reimport(result, (execution) => {
      const { clock } = clocks(execution)[0]!;
      clock.status = "verified";
    })).toThrow(/daemon clock record/);
  });
});

// The rule in createReadinessProcessReceipt: a limit or withheld-network reason is read from records that carry no time, so it is given
// whether or not the clocks were joined, and a clock record of any other status than verified is added to its provenance; the clock reason is given to any
// other command that ran and ended. Each row runs with the daemon's clock inside the bound and then beyond it.
describe("a failed stage's reason beside its daemon clock record (GitLab#3215 with GitLab#3203 and GitLab#3182)", () => {
  const CLOCK_LINE = /the container runtime's clock record, status offset-beyond-bound: the container runtime's clock differed from Harvey's/;
  async function install(skew: number, outcome: Outcome) {
    const { result } = await planRun({ skewMs: () => skew }, outcome);
    expect(parseReadinessArtifactsV1({ descriptorJson: result.descriptorJson, executionJson: result.json }).execution).toEqual(result.execution);
    const row = stage(result.execution, "install");
    if (row.execution.kind !== "process" || row.execution.process.containment.kind !== "docker-pid-namespace") throw new Error("expected a contained install");
    return { row, clock: row.execution.process.containment.daemonClock?.status };
  }

  it.each([
    ["ended on SIGKILL after an out-of-memory kill", { oomKilled: true, exit: { code: null, signal: "SIGKILL" } }, "process-failed-memory-limit-likely"],
    ["exited 137 after an out-of-memory kill", { oomKilled: true, exit: { code: 137, signal: null } }, "process-failed-memory-limit"],
    ["exited 1 after the kernel refused process creations at the limit", { pidsLimitHits: 3, exit: { code: 1, signal: null } }, "process-failed-process-limit"],
    ["exited 1 after a lookup the stage's network withheld", { stderr: "npm error getaddrinfo EAI_AGAIN registry.npmjs.org\n", exit: { code: 1, signal: null } }, "process-failed-network-withheld"],
  ] as const)("keeps the limit or network reason of a command that %s, and adds an unverified clock to its provenance", async (_label, outcome, reasonCode) => {
    for (const skew of [250, 2_500]) {
      const { row, clock } = await install(skew, outcome);
      if (row.status !== "failed") throw new Error(`expected a failed install at ${skew} ms`);
      const beyond = skew > DAEMON_CLOCK_OFFSET_BOUND_MS;
      expect({ skew, clock, reasonCode: row.diagnostic.reasonCode, clockLine: row.diagnostic.provenance.some((line) => CLOCK_LINE.test(line)) })
        .toEqual({ skew, clock: beyond ? "offset-beyond-bound" : "verified", reasonCode, clockLine: beyond });
    }
  });

  it.each([
    ["exited 1 with no limit or network sign", { exit: { code: 1, signal: null } }, "failed", "process-failed"],
    ["exited 0", {}, "passed", null],
  ] as const)("gives the clock reason to a command that %s only once the clock is beyond the bound", async (_label, outcome, within, reasonCode) => {
    for (const skew of [250, 2_500]) {
      const { row, clock } = await install(skew, outcome);
      const beyond = skew > DAEMON_CLOCK_OFFSET_BOUND_MS;
      expect({ skew, clock, status: row.status, reasonCode: row.status === "passed" ? null : row.diagnostic.reasonCode })
        .toEqual({ skew, clock: beyond ? "offset-beyond-bound" : "verified", status: beyond ? "failed" : within, reasonCode: beyond ? "containment-clock-unverified" : reasonCode });
    }
  });
});

/** The output note the report carries beside a stage whose streams each printed 20000 bytes, kept as 2048 from the start and 512 from the end. */
const OUTPUT_NOTE = "The stage's output is shortened in this receipt (standard output: the first 2048 and the last 512 of its 20000 bytes are kept; standard error: the first 2048 and the last 512 of its 20000 bytes are kept). Each stream's byte count and SHA-256 cover all of it, and shortening it does not change the stage's result.";
const CHATTY = { stdout: "o".repeat(20_000), stderr: "e".repeat(20_000) };
const sarifStageMessages = (delivery: ReturnType<typeof assembleReadinessDelivery>): string[] => {
  const log = toSarif([], { coverage: [{ module: "M1", name: "Multi-tenant security", status: "ran" }] }, { readiness: delivery }) as { runs: { invocations: { toolExecutionNotifications: { descriptor: { id: string }; message: { text: string } }[] }[] }[] };
  return log.runs[0]!.invocations[0]!.toolExecutionNotifications.filter((row) => row.descriptor.id === "harvey/readiness/stage").map((row) => row.message.text);
};

describe("a readiness plan whose stages print past the kept head and tail (GitLab#3218)", () => {
  it("passes every stage that exits 0, keeps each stream's count and digest, and notes each shortened output in the report", async () => {
    const { result, delivery } = await planRun({ skewMs: () => 0 }, CHATTY);
    for (const kind of RUN_STAGES) {
      expect(stage(result.execution, kind), kind).toMatchObject({ status: "passed", execution: { process: { succeeded: true,
        stdout: { bytes: 20_000, truncated: true, complete: true, omittedBytes: 20_000 - 2_048 - 512 }, stderr: { bytes: 20_000, truncated: true, complete: true } } } });
    }
    expect(parseReadinessArtifactsV1({ descriptorJson: result.descriptorJson, executionJson: result.json }).execution).toEqual(result.execution);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html.split(OUTPUT_NOTE).length - 1).toBe(4);
    expect(html).not.toContain("output-truncated");
    const notes = sarifStageMessages(delivery);
    expect(RUN_STAGES.map((kind) => notes.find((text) => text.startsWith(`Readiness stage ${stage(result.execution, kind).stageId}: passed.`))?.endsWith(OUTPUT_NOTE))).toEqual(RUN_STAGES.map(() => true));
  });

  it.each([
    ["ended on a SIGKILL Harvey did not send after an out-of-memory kill", 0, { ...CHATTY, oomKilled: true, exit: { code: null, signal: "SIGKILL" } }, "process-failed-memory-limit-likely"],
    ["exited 1 after refused process creations", 0, { ...CHATTY, pidsLimitHits: 2, exit: { code: 1, signal: null } }, "process-failed-process-limit"],
    ["exited 1 after a lookup the stage's network withheld, printed last", 0, { ...CHATTY, stderr: `${CHATTY.stderr}\nnpm error getaddrinfo EAI_AGAIN registry.npmjs.org\n`, exit: { code: 1, signal: null } }, "process-failed-network-withheld"],
    ["exited 0 on a daemon 2.5 s ahead", 2_500, CHATTY, "containment-clock-unverified"],
  ] as const)("gives an install that %s and printed past the kept output its own reason, with the note beside it in the report", async (_label, skew, outcome, reasonCode) => {
    const { result, delivery } = await planRun({ skewMs: () => skew }, outcome);
    expect(stage(result.execution, "install")).toMatchObject({ status: "failed", diagnostic: { reasonCode }, execution: { process: { stderr: { truncated: true } } } });
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain(reasonCode);
    expect(html).toContain("The stage's output is shortened in this receipt");
    const install = sarifStageMessages(delivery).find((text) => text.startsWith(`Readiness stage ${stage(result.execution, "install").stageId}: failed.`));
    expect(install).toContain("The stage's output is shortened in this receipt");
  });
});

// The size APFS gave a volume made with `-quota 10g` (MEASURED 2026-12-20): 10 GB rounded up to whole 4,096-byte blocks.
const QUOTA_10G = 10_000_003_072;

describe("the disk cap of a readiness run (GitLab#3205)", () => {
  it.each([
    ["one block larger than the cap", { capacityBytes: QUOTA_10G + 4_096, availableBytes: 9_000_000_000, blockBytes: 4_096 }, "readiness-disk-unbounded", "the filesystem that holds this run's disposable copy is 10.0 GB (10000007168 bytes)"],
    ["of 500 GB, a machine's own disk", { capacityBytes: 500_000_000_000, availableBytes: 40_000_000_000, blockBytes: 4_096 }, "readiness-disk-unbounded", "is 500.0 GB (500000000000 bytes)"],
    ["that reports no blocks", { capacityBytes: 0, availableBytes: 0, blockBytes: 4_096 }, "readiness-disk-unproven", "reported a size of 0 bytes, less than one block, which shows no size limit"],
    ["that reports more free than its size", { capacityBytes: 5_000_000_000, availableBytes: 6_000_000_000, blockBytes: 4_096 }, "readiness-disk-unproven", "reported 6000000000 bytes free on a size of 5000000000 bytes, which shows no size limit"],
    ["smaller than the mark Harvey reads as full", { capacityBytes: 40_960_000, availableBytes: 40_000_000, blockBytes: 4_096 }, "readiness-disk-too-small", "is 40960000 bytes, less than the 67108864 bytes below which Harvey reads it as full"],
    ["whose size Harvey could not read", null, "readiness-disk-unread", "it could not read the size of the filesystem that holds this run's disposable copy"],
  ] as const)("runs no stage on a filesystem %s, and carries the reason to every receipt and to the report", async (_label, reading, reasonCode, text) => {
    disk.read = () => reading;
    const { result, delivery, plan } = await planRun({ skewMs: () => 0 });
    // One read, before any stage: no container was created and nothing was fetched.
    expect(disk.calls).toBe(1);
    expect(result.execution.dependencyPrefetch).toBeUndefined();
    expect(result.execution.stages).toHaveLength(plan.stages.length);
    expect(result.execution.stages.map((row) => [row.kind, row.execution.kind, row.status === "passed" ? null : row.diagnostic.reasonCode]))
      .toEqual(result.execution.stages.map((row) => [row.kind, "not-run", reasonCode]));
    expect(result.execution.cleanup).toMatchObject({ status: "passed", removal: { status: "removed" } });
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain(text);
    expect(html).toContain("are not yet bounded (GitLab #3244)");
  });

  it("runs every stage on a -quota 10g APFS volume, the cap rounded up to its block, reads only the run's disposable root, and records what each stage left free", async () => {
    let free = 5_000_000_000;
    disk.read = (call) => ({ capacityBytes: QUOTA_10G, availableBytes: call === 1 ? free : free -= 1_000_000, blockBytes: 4_096 });
    const { result, root } = await planRun({ skewMs: () => 0 });
    // Every read names the one disposable root the run made under disposableTempParent, never the source or the parent itself.
    expect(new Set(disk.paths).size).toBe(1);
    expect(dirname(disk.paths[0]!)).toBe(await realpath(root));
    expect(basename(disk.paths[0]!)).toMatch(/^harvey-readiness-/);
    const ran = result.execution.stages.filter((row) => row.execution.kind === "process");
    expect(ran.map((row) => row.status)).toEqual(ran.map(() => "passed"));
    expect(ran).toHaveLength(4);
    expect(disk.calls).toBe(1 + ran.length);
    for (const row of ran) {
      if (row.execution.kind !== "process" || row.execution.process.containment.kind !== "docker-pid-namespace") throw new Error("expected a contained stage");
      const container = Number.parseInt(row.execution.process.containment.containerId!, 16);
      expect(row.execution.process.containment.stageLimits?.disk, row.kind).toEqual({ capacityBytes: QUOTA_10G, availableBytes: 5_000_000_000 - container * 1_000_000, blockBytes: 4_096 });
    }
  });

  // Several stages share one run and one capped filesystem: the stage that leaves it all but full and fails reads the cap, the stages
  // before it pass, and what depends on it is withheld. The full stage moves between containers, so each order is read on its own.
  it.each([1, 2, 3, 4])("reads the stage in container %i, which failed with the capped filesystem all but full, as stopped by Harvey's disk limit", async (full) => {
    disk.read = (call) => call === full + 1 ? { capacityBytes: QUOTA_10G, availableBytes: 4_096, blockBytes: 4_096 } : WITHIN_CAP;
    const { result, delivery } = await planRun({ skewMs: () => 0 }, { exit: (container) => ({ code: container === full ? 1 : 0, signal: null }) });
    const ran = result.execution.stages.filter((row) => row.execution.kind === "process");
    expect(ran.length).toBeGreaterThanOrEqual(full);
    for (const row of ran) {
      if (row.execution.kind !== "process" || row.execution.process.containment.kind !== "docker-pid-namespace") throw new Error("expected a contained stage");
      const container = Number.parseInt(row.execution.process.containment.containerId!, 16);
      expect({ container, status: row.status, reasonCode: row.status === "passed" ? null : row.diagnostic.reasonCode })
        .toEqual({ container, status: container === full ? "failed" : "passed", reasonCode: container === full ? "process-failed-disk-limit" : null });
    }
    const failed = ran.find((row) => row.status === "failed")!;
    for (const row of result.execution.stages.filter((candidate) => candidate.status === "not-assessed" && candidate.diagnostic.reasonCode === "prerequisite-not-passed")) {
      if (row.status !== "not-assessed") throw new Error("expected a withheld stage");
      expect(row.blockedByStageIds).toContain(failed.stageId);
    }
    expect(parseReadinessArtifactsV1({ descriptorJson: result.descriptorJson, executionJson: result.json }).execution).toEqual(result.execution);
    const html = readinessSection(delivery);
    expect(reconcileReadinessHtml(delivery, html)).toMatchObject({ ok: true, errors: [] });
    expect(html).toContain("ended with exit code 1 with 4096 bytes left free on the 10000003072-byte filesystem that holds the run's disposable copy, which Harvey requires to be at most 10 GB");
  });
});

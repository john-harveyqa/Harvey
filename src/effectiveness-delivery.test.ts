import { spawn, type ChildProcessByStdio } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Readable } from "node:stream";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { ValidationWorker, type PendingValidation } from "./__fixtures__/effectiveness-delivery/validation-worker.mjs";
import { CENSUS_SLICE_COUNT, censusCpuBound, enforceCensusCpuBound, type CensusBoundedRun } from "./cli/census-cpu-bound-test-support.js";
import { ownGroupUntilExit } from "./cli/cpu-bound-child-test-support.js";
import { serializeEffectivenessInventory } from "./effectiveness-registry.js";
import { REQUIRED_RUNTIME_EDGE, type EffectivenessInventory } from "./effectiveness-schema.js";
import { HEAVY_CLI_TESTS } from "./heavy-cli-tests.js";
import { signalOwnedGroup } from "./process-group-signal.js";
import { createProducerExecutionReceipt, extendProducerExecutionReceipt } from "./producer-execution-receipt.js";

const REPO_ROOT = new URL("..", import.meta.url).pathname;
// Binds the semantic producer/family/venue inventory, including OSV selected-input
// assessment routes and the aggregate calibration disclosure positive (#2033),
// plus the scheduled venue times (#2002). The optional audit snapshot adds one
// existing-adapter validation route; declaration reachability is not execution.
// Both census owners read ONE pin: two hand-kept copies drifted apart (#1406).
const EXPECTED_INVENTORY_SHA = (JSON.parse(readFileSync(new URL("./__fixtures__/effectiveness-delivery/inventory-digest.json", import.meta.url), "utf8")) as { sha256: string }).sha256;
const CENSUS_SLICE_MS = 10_000;
// Route discovery is CPU-bound and emits its canonical JSON only when complete. The census child's
// bounds are CPU bounds, shared with effectiveness-registry.test.ts (GitLab #1539, #1820).
const COLD_DELIVERY_SLICE_COUNT = 8;

type CensusRun = {
  child: ChildProcessByStdio<null, Readable, Readable>;
  close: Promise<void>;
  closed: boolean;
  code: number | null | undefined;
  signal: NodeJS.Signals | null | undefined;
  error: Error | undefined;
  stdout: string;
  stderr: string;
  startedAt: number;
  firstByteAt?: number;
  exitedAt?: number;
  closedAt?: number;
  heartbeatTicks: number;
  heartbeatTicksAtClose?: number;
  cpu?: CensusBoundedRun["cpu"];
};

function startDetectorCensus(command = "node", args = ["--import", "tsx", "src/cli/detector-census.ts", "--effectiveness-json"]): CensusRun {
  const startedAt = Date.now();
  const child = spawn(command, args, {
    cwd: REPO_ROOT,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let resolveClose!: () => void;
  const untrack = ownGroupUntilExit(child.pid ?? 0);
  const run: CensusRun = {
    child,
    close: new Promise<void>((resolve) => { resolveClose = resolve; }),
    closed: false,
    code: undefined,
    signal: undefined,
    error: undefined,
    stdout: "",
    stderr: "",
    startedAt,
    heartbeatTicks: 0,
  };
  const heartbeat = setInterval(() => { run.heartbeatTicks++; }, 100);
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk: string) => { run.firstByteAt ??= Date.now(); run.stdout += chunk; });
  child.stderr.on("data", (chunk: string) => { run.stderr += chunk; });
  child.once("exit", () => { run.exitedAt = Date.now(); });
  child.once("error", (error) => {
    run.error = error;
    if (child.pid === undefined) {
      clearInterval(heartbeat); untrack();
      run.closed = true;
      run.closedAt = Date.now();
      run.heartbeatTicksAtClose = run.heartbeatTicks;
      resolveClose();
    }
  });
  child.once("close", (code, signal) => {
    clearInterval(heartbeat); untrack();
    run.closed = true;
    run.code = code;
    run.signal = signal;
    run.closedAt = Date.now();
    run.heartbeatTicksAtClose = run.heartbeatTicks;
    resolveClose();
  });
  return run;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForClose(run: CensusRun, ms: number): Promise<boolean> {
  if (run.closed) return true;
  await Promise.race([run.close, delay(ms)]);
  return run.closed;
}

async function terminateAndReap(run: CensusRun): Promise<void> {
  if (run.closed) return;
  run.child.kill("SIGTERM");
  if (await waitForClose(run, 2_000)) return;
  // The group, not only the leader: a detached descendant would otherwise outlive it (#1831).
  // GitLab#4346: no pid means no group to signal; the fallback to 0 would have handed a broadcast pid to the real kill.
  if (run.child.pid !== undefined) await signalOwnedGroup(run.child.pid, "SIGKILL").catch(() => undefined);
  if (!(await waitForClose(run, 5_000))) {
    throw new Error(`failed to reap child process ${run.child.pid ?? "without-pid"}`);
  }
}

async function waitForCensusSlice(run: CensusRun, sliceMs = CENSUS_SLICE_MS): Promise<void> {
  const startedAt = Date.now();
  const beforeTicks = run.heartbeatTicks;
  await waitForClose(run, sliceMs);
  if (Date.now() - startedAt >= 1_000 && run.heartbeatTicks === beforeTicks) {
    throw new Error("parent event loop did not service a heartbeat while the census child ran");
  }
  if (run.error !== undefined && !run.closed) {
    await terminateAndReap(run);
    throw run.error;
  }
  if (!run.closed) await enforceCensusCpuBound(run, "default detector-census", () => terminateAndReap(run));
  if (run.closed && (run.error !== undefined || run.code !== 0)) {
    throw new Error(`detector-census exited ${run.code ?? run.signal ?? "before-spawn"}: ${run.error?.message ?? run.stderr}`);
  }
}

async function assertCensusCompleted(run: CensusRun, remainingMs: number): Promise<void> {
  if (!run.closed && !(await waitForClose(run, remainingMs))) {
    await terminateAndReap(run);
    throw new Error(`default detector-census exceeded ${remainingMs}ms remaining bounded window`);
  }
  await waitForCensusSlice(run);
}

function canonicalCensusOutput(run: CensusRun): string {
  if (!run.closed || run.code !== 0) throw new Error("default detector-census did not close successfully");
  return serializeEffectivenessInventory(JSON.parse(run.stdout) as EffectivenessInventory);
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const nested of Object.values(value)) deepFreeze(nested);
    Object.freeze(value);
  }
  return value;
}

let censusRun: CensusRun | undefined;
let censusInventory: EffectivenessInventory | undefined;
let validationWorker: ValidationWorker | undefined;
let coldDelivery: PendingValidation | undefined;

beforeAll(() => {
  censusRun = startDetectorCensus();
  censusCpuBound(censusRun);
});
afterEach(() => new Promise<void>((resolve) => setImmediate(resolve)));
afterAll(async () => {
  if (censusRun !== undefined) await terminateAndReap(censusRun);
});
afterAll(async () => { await validationWorker?.stop(); });

function deliveredFixture(): { inventory: EffectivenessInventory; observation: { findingId: string; producerId: string; familyId: string; venueId: string } } {
  if (censusInventory === undefined) throw new Error("default detector-census did not produce the shared delivery fixture");
  const base = JSON.parse(JSON.stringify(censusInventory)) as EffectivenessInventory;
  const producer = base.producers.find((candidate) => candidate.findingFamilies.some((family) => family.venueIds.length > 0))!;
  const family = producer.findingFamilies.find((candidate) => candidate.venueIds.length > 0)!;
  const venueId = family.venueIds[0]!;
  const implementation = producer.implementations[0]!;
  let receipt = createProducerExecutionReceipt({
    executionId: "delivery-1",
    producerId: producer.id,
    implementationId: `${implementation.file}#${implementation.symbol}`,
    module: family.module,
    tier: producer.tiers[0]!,
    findingFamilyIds: [family.id],
    findingIds: ["DELIVERED-1"],
    edges: [{ kind: REQUIRED_RUNTIME_EDGE[producer.deliveryKind], from: "runtime", to: "audit-assembly" }],
  });
  receipt = extendProducerExecutionReceipt(receipt, { kind: "client-delivery", from: "audit-assembly", to: `venue:${venueId}` });
  const inventory: EffectivenessInventory = {
    ...base,
    producers: base.producers.map((candidate) => candidate.id === producer.id ? { ...candidate, executionReceiptIds: [receipt.executionId] } : candidate),
    receipt: { ...base.receipt, producerExecutions: [receipt] },
  };
  return { inventory, observation: { findingId: "DELIVERED-1", producerId: producer.id, familyId: family.id, venueId } };
}

describe("awaited detector-census integration", () => {
  it("remains on the required serial heavy-test route", () => {
    expect(HEAVY_CLI_TESTS).toContain("src/effectiveness-delivery.test.ts");
  });

  it.each(Array.from({ length: CENSUS_SLICE_COUNT }, (_, index) => index + 1))(
    "yields while awaiting the one default census child (slice %i)",
    async () => { await waitForCensusSlice(censusRun!); },
  );

  it("preserves the exact default schema-v4 inventory bytes", async () => {
    if (censusRun === undefined) throw new Error("default detector-census child did not start");
    await assertCensusCompleted(censusRun, 0);
    expect(censusRun.heartbeatTicksAtClose).toBeGreaterThan(0);
    // The real child must carry the CPU bound and have been sampled: the controls install their own,
    // so deleting the beforeAll call would otherwise be silent (#1811's class).
    expect(censusRun.cpu, "beforeAll must install censusCpuBound(censusRun)").toBeDefined();
    if (censusRun.closedAt! - censusRun.startedAt > 2 * CENSUS_SLICE_MS) expect(censusRun.cpu!.meter.total).toBeGreaterThan(0);
    console.info(`default detector-census child ${censusRun.child.pid ?? "no-pid"} on ${process.version}: first byte ${censusRun.firstByteAt! - censusRun.startedAt}ms, exit ${censusRun.exitedAt! - censusRun.startedAt}ms, close ${censusRun.closedAt! - censusRun.startedAt}ms, ${censusRun.heartbeatTicksAtClose} parent heartbeat ticks`);
    const output = censusRun.stdout;
    const canonical = canonicalCensusOutput(censusRun);
    expect(output).toBe(`${canonical}\n`);
    // Bind the fixture before the pin check: a stale pin fails here alone instead of
    // skipping every dependent control that needs the inventory (#1406).
    censusInventory = deepFreeze(JSON.parse(output) as EffectivenessInventory);
    validationWorker = new ValidationWorker(REPO_ROOT);
    const { inventory, observation } = deliveredFixture();
    coldDelivery = validationWorker.start({ kind: "delivery", inventory, delivered: [observation] });
    expect(createHash("sha256").update(output).digest("hex")).toBe(EXPECTED_INVENTORY_SHA);
  });
});

describe("default census child failure controls", () => {
  it("bounds and reaps a silent child rather than accepting an empty inventory", async () => {
    const run = startDetectorCensus(process.execPath, ["-e", "setInterval(() => {}, 1000)"]);
    try {
      await expect(assertCensusCompleted(run, 150)).rejects.toThrow(/exceeded 150ms remaining bounded window/);
      expect(run.closed).toBe(true);
      expect(run.code).not.toBe(0);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("reaps a hung child that ignores the graceful termination signal", async () => {
    const run = startDetectorCensus(process.execPath, ["-e", "process.on('SIGTERM', () => {}); process.stdout.write('ready'); setInterval(() => {}, 1000)"]);
    try {
      for (let attempt = 0; attempt < 100 && run.stdout !== "ready"; attempt++) await delay(20);
      expect(run.stdout).toBe("ready");
      await expect(assertCensusCompleted(run, 150)).rejects.toThrow(/exceeded 150ms remaining bounded window/);
      expect(run.closed).toBe(true);
      expect(run.signal).toBe("SIGKILL");
    } finally {
      await terminateAndReap(run);
    }
  });

  it.each([
    ["kills a census child that gains no CPU, however short the wall time", "setInterval(() => {}, 1000)", 600_000, 1_500, /made no CPU progress for \d+ms \(stall bound 1500ms\)/],
    ["kills a census child that spends its CPU budget", "for (;;) {}", 1_000, 90_000, /used its 1000ms CPU budget/],
  ] as const)("%s", async (_name, script, budgetMs, stallMs, cause) => {
    const run = startDetectorCensus(process.execPath, ["-e", script]);
    censusCpuBound(run, budgetMs, stallMs);
    try {
      let failure: unknown;
      for (let slice = 0; slice < 40 && failure === undefined; slice++) await waitForCensusSlice(run, 500).catch((error: unknown) => { failure = error; });
      expect(String(failure)).toMatch(cause);
      expect(run.closed).toBe(true);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("keeps a census child that is still working, past the stall window", async () => {
    const run = startDetectorCensus(process.execPath, ["-e", "const end = process.cpuUsage().user + 3_000_000; while (process.cpuUsage().user < end) {}"]);
    censusCpuBound(run, 600_000, 1_500);
    try {
      for (let slice = 0; slice < 60 && !run.closed; slice++) await waitForCensusSlice(run, 500);
      expect(run.closed).toBe(true);
      expect(run.code).toBe(0);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("rejects a nonzero child and retains its stderr", async () => {
    const run = startDetectorCensus(process.execPath, ["-e", "process.stderr.write('census failed'); process.exit(7)"]);
    await expect(waitForCensusSlice(run)).rejects.toThrow(/exited 7: census failed/);
    expect(run.closed).toBe(true);
  });

  it("rejects a signaled child even if it emitted plausible JSON first", async () => {
    const run = startDetectorCensus(process.execPath, ["-e", "process.stdout.write('{}'); process.kill(process.pid, 'SIGTERM')"]);
    await expect(waitForCensusSlice(run)).rejects.toThrow(/exited SIGTERM/);
    expect(run.stdout).toBe("{}");
  });

  it("rejects malformed JSON after an otherwise successful child exit", async () => {
    const run = startDetectorCensus(process.execPath, ["-e", "process.stdout.write('{not-json')"]);
    await waitForCensusSlice(run);
    expect(() => canonicalCensusOutput(run)).toThrow(SyntaxError);
  });
});

describe("producer-specific client delivery", () => {
  beforeAll(() => {
    if (coldDelivery === undefined) throw new Error("delivery validation unavailable after default census failure");
  });
  it.each(Array.from({ length: COLD_DELIVERY_SLICE_COUNT }, (_, index) => index + 1))(
    "yields while awaiting cold source validation in a separate child (slice %i)",
    async () => { await validationWorker!.waitSlice(coldDelivery!, CENSUS_SLICE_MS); },
  );

  it("traces one actual execution through its exact family and venue with cold source evidence", async () => {
    const result = await validationWorker!.finish(coldDelivery!);
    expect(result.pid).not.toBe(process.pid);
    expect(result.problems).toEqual([]);
    console.info(`cold delivery source validation: ${Math.round(result.elapsedMs)}ms in child ${result.pid}`);
  });

  it("fails when delivery is deleted while accounting remains", async () => {
    const { inventory, observation } = deliveredFixture();
    const receipt = inventory.receipt.producerExecutions[0]!;
    const withoutDelivery = createProducerExecutionReceipt({
      executionId: receipt.executionId,
      producerId: receipt.producerId,
      implementationId: receipt.implementationId,
      module: receipt.module,
      tier: receipt.tier,
      findingFamilyIds: receipt.findingFamilyIds,
      findingIds: receipt.findingIds,
      edges: receipt.edges.filter((edge) => edge.kind !== "client-delivery").map(({ kind, from, to }) => ({ kind, from, to })),
    });
    const planted = { ...inventory, receipt: { ...inventory.receipt, producerExecutions: [withoutDelivery] } };
    expect(await validationWorker!.validate({ kind: "delivery", inventory: planted, delivered: [observation] })).toContain("DELIVERED-1: expected one exact producer-to-client delivery receipt, found 0");
  });

  it("rejects venue-wide unrelated calls and duplicate observations", async () => {
    const { inventory, observation } = deliveredFixture();
    const wrong = { ...observation, venueId: "unrelated-venue" };
    expect((await validationWorker!.validate({ kind: "delivery", inventory, delivered: [wrong] })).some((problem) => problem.includes("not bound") || problem.includes("found 0"))).toBe(true);
    expect(await validationWorker!.validate({ kind: "delivery", inventory, delivered: [observation, observation] })).toContain("client delivery observations contain duplicates");
  });
});

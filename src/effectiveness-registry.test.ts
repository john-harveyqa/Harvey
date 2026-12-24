import { execFileSync, spawn, type ChildProcessByStdio } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { AUDIT_MODULES } from "./audit-coverage.js";
import { CORPUS } from "./scan/calibration.js";
import { buildEffectivenessInventory, effectivenessRegistryProjection, serializeEffectivenessInventory } from "./effectiveness-registry.js";
import { ownGroupUntilExit } from "./cli/cpu-bound-child-test-support.js";
import { signalOwnedGroup } from "./process-group-signal.js";
import { createCpuBoundJudge, GroupCpuMeter, type CpuBoundJudge, type CpuBoundKind } from "./process-group-cpu.js";
import { ValidationWorker, type PendingValidation } from "./__fixtures__/effectiveness-delivery/validation-worker.mjs";
import { SCORED_GATES, type ScoredGate } from "./scored-gates.js";
import { discoverEffectivenessRouteGraph } from "./effectiveness-route-graph.js";
import type { EffectivenessInventory, EffectivenessProducer } from "./effectiveness-schema.js";
import { HEAVY_CLI_TESTS, shardHeavyTests } from "./heavy-cli-tests.js";
import { loadHeavyRegistry, selectHeavyWorkloads } from "./heavy-test-plan.mjs";
import { createProducerExecutionReceipt, type ProducerExecutionReceipt } from "./producer-execution-receipt.js";

const REPO_ROOT = new URL("..", import.meta.url).pathname;
// Binds the semantic producer/family/venue inventory, including OSV selected-input
// assessment routes and the aggregate calibration disclosure positive (#2033),
// plus the scheduled venue times (#2002). The optional audit snapshot adds one
// existing-adapter validation route; declaration reachability is not execution.
// Both census owners read ONE pin: two hand-kept copies drifted apart (#1406).
const EXPECTED_INVENTORY_SHA = (JSON.parse(readFileSync(new URL("./__fixtures__/effectiveness-delivery/inventory-digest.json", import.meta.url), "utf8")) as { sha256: string }).sha256;
const CENSUS_SLICE_MS = 10_000;
// Both input orders build and validate the complete source graph before emitting JSON.
// GitLab #1539: the census child is CPU-bound, so a wall window measured the host, not the child.
// MEASURED 2026-11-08 (darwin arm64, `time -l`, load 31-43): 291.6 s wall for 166 s user + 13 s sys,
// while the hosted heavy runner took 60.2 s (job 17797552580) and 62.7 s (job 17828747519) to close.
// So the wall window is only a ceiling (CENSUS_SLICE_COUNT slices of 10 s, each returning at once
// once the child has closed), and the child is judged by the CPU it consumes: killed when it gains
// none for CENSUS_CPU_STALL_MS (hung, not starved) or spends CENSUS_CPU_BUDGET_MS (broken, not slow;
// 3.4x the loaded 179 s above). Each slice stays far under vitest's 60 s worker acknowledgement.
const CENSUS_SLICE_COUNT = 90;
const CENSUS_CPU_BUDGET_MS = 600_000;
const CENSUS_CPU_STALL_MS = 90_000;
const COLD_SOURCE_SLICE_COUNT = 8;
const PARENT_INVENTORY_GETTER = ["get", "Effectiveness", "Inventory"].join("");

type ManagedChild = {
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
  cpu?: { meter: GroupCpuMeter; judge: CpuBoundJudge; bound: { kind: CpuBoundKind; cause: string } | undefined };
};

function startManagedChild(command: string, args: readonly string[]): ManagedChild {
  const startedAt = Date.now();
  const child = spawn(command, [...args], {
    cwd: REPO_ROOT,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let resolveClose!: () => void;
  const untrack = ownGroupUntilExit(child.pid ?? 0);
  const run: ManagedChild = {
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

async function waitForClose(run: ManagedChild, ms: number): Promise<boolean> {
  if (run.closed) return true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([run.close, new Promise<void>((resolve) => { timer = setTimeout(resolve, ms); })]);
    return run.closed;
  } finally {
    clearTimeout(timer);
  }
}

// Detached so the child leads its own process group: GroupCpuMeter's default sampler reads /proc on
// Linux (10 ms ticks) and `ps` on macOS, and `ps -o time=` alone prints whole seconds on Linux, which
// made a 1.5 s stall window a wall-time bound in disguise (MEASURED in node:24.19.0-bookworm).
function censusCpuBound(run: ManagedChild, budgetMs = CENSUS_CPU_BUDGET_MS, stallMs = CENSUS_CPU_STALL_MS, sample?: ConstructorParameters<typeof GroupCpuMeter>[1]): void {
  const meter = new GroupCpuMeter(run.child.pid ?? 0, sample);
  // The wall bound here is the slice count, so the judge has no ceiling of its own. Its decisions (a failed
  // or empty sample is never a stall, the budget, the stall window) are the shared ones (GitLab #1684).
  const cpu: NonNullable<ManagedChild["cpu"]> = { meter, bound: undefined, judge: createCpuBoundJudge({
    limits: { budgetMs, stallMs, wallCeilingMs: Number.POSITIVE_INFINITY }, meter, live: () => cpu.bound === undefined,
    onBound: (kind, cause) => { cpu.bound = { kind, cause }; },
  }) };
  run.cpu = cpu;
}

async function terminateAndReap(run: ManagedChild): Promise<void> {
  if (run.closed) return;
  run.child.kill("SIGTERM");
  if (await waitForClose(run, 2_000)) return;
  // The group, not only the leader: a detached descendant would otherwise outlive it (#1831).
  await signalOwnedGroup(run.child.pid ?? 0, "SIGKILL").catch(() => undefined);
  if (!await waitForClose(run, 5_000)) {
    throw new Error(`failed to reap child process ${run.child.pid ?? "without-pid"}`);
  }
}

async function waitForCensusSlice(run: ManagedChild, sliceMs = CENSUS_SLICE_MS): Promise<void> {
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
  if (!run.closed && run.cpu !== undefined) {
    await run.cpu.judge.tick();
    if (run.cpu.bound !== undefined) {
      await terminateAndReap(run);
      throw new Error(`reversed detector-census ${run.cpu.bound.cause}: ${Date.now() - run.startedAt}ms elapsed, ${run.cpu.meter.total}ms CPU, ${run.stdout.length} stdout characters; stderr: ${run.stderr}`);
    }
  }
  if (run.closed && (run.error !== undefined || run.code !== 0)) {
    throw new Error(`detector-census exited ${run.code ?? run.signal ?? "before-spawn"}: ${run.error?.message ?? run.stderr}`);
  }
}

async function assertCensusCompleted(run: ManagedChild, remainingMs: number): Promise<void> {
  if (!run.closed && !(await waitForClose(run, remainingMs))) {
    await terminateAndReap(run);
    throw new Error(`reversed detector-census exceeded ${remainingMs}ms remaining bounded window: ${Date.now() - run.startedAt}ms elapsed, ${run.stdout.length} stdout characters, ${run.heartbeatTicksAtClose} parent heartbeat ticks; stderr: ${run.stderr}`);
  }
  await waitForCensusSlice(run);
}

function canonicalCensusOutput(run: ManagedChild): string {
  if (!run.closed || run.code !== 0) throw new Error("reversed detector-census did not close successfully");
  return serializeEffectivenessInventory(JSON.parse(run.stdout) as EffectivenessInventory);
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const nested of Object.values(value)) deepFreeze(nested);
    Object.freeze(value);
  }
  return value;
}

let censusRun: ManagedChild | undefined;
let censusInventory: EffectivenessInventory | undefined;
let validationWorker: ValidationWorker | undefined;

beforeAll(() => {
  censusRun = startManagedChild("node", [
    "--import",
    "tsx",
    "src/cli/detector-census.ts",
    "--effectiveness-json",
    "--reverse-effectiveness-inputs",
  ]);
  censusCpuBound(censusRun);
});
afterEach(() => new Promise<void>((resolve) => setImmediate(resolve)));
afterAll(async () => {
  if (censusRun !== undefined) await terminateAndReap(censusRun);
});
afterAll(async () => { await validationWorker?.stop(); });

async function validateEffectivenessInventory(
  inventory: EffectivenessInventory,
  options: { root?: string; scoredGates?: readonly ScoredGate[] } = {},
): Promise<string[]> {
  if (!validationWorker) throw new Error("source validation child unavailable");
  return validationWorker.validate({ kind: "inventory", inventory, options });
}

function coldSourceValidation(label: string): void {
  describe(label, () => {
    let request: PendingValidation;
    beforeAll(() => {
      if (!validationWorker) throw new Error("source validation child unavailable");
      request = validationWorker.start({ kind: "inventory", inventory: freshInventory() });
    });
    it.each(Array.from({ length: COLD_SOURCE_SLICE_COUNT }, (_, index) => index + 1))(
      "yields while independently deriving cold source evidence (slice %i)",
      async () => { await validationWorker!.waitSlice(request, CENSUS_SLICE_MS); },
    );
    it("validates the hash-bound inventory against the complete source graph", async () => {
      const result = await validationWorker!.finish(request);
      expect(result.pid).not.toBe(process.pid);
      expect(result.pid).toBe(validationWorker!.pid);
      expect(result.problems).toEqual([]);
      console.info(`${label}: ${Math.round(result.elapsedMs)}ms in child ${result.pid}`);
    });
  });
}

const immutableInventory = (): EffectivenessInventory => {
  if (censusInventory === undefined) throw new Error("reversed detector-census did not produce the shared inventory fixture");
  return censusInventory;
};

const freshInventory = (): EffectivenessInventory =>
  JSON.parse(JSON.stringify(immutableInventory())) as EffectivenessInventory;

function withExecutionReceipts(
  inventory: EffectivenessInventory,
  receipts: readonly ProducerExecutionReceipt[],
): EffectivenessInventory {
  const idsFor = (producerId: string): string[] => receipts
    .filter((receipt) => receipt.producerId === producerId)
    .map((receipt) => receipt.executionId)
    .sort();
  return {
    ...inventory,
    producers: inventory.producers.map((row) => ({ ...row, executionReceiptIds: idsFor(row.id) })),
    receipt: {
      ...inventory.receipt,
      conservation: inventory.receipt.conservation.map((row) => ({
        ...row,
        executionReceiptIds: idsFor(row.producerId),
      })),
      producerExecutions: [...receipts],
    },
  };
}

/** What the exemptions say about the detections of a producer: one claim per kind, its notices left out. */
function detectionClaims(inventory: EffectivenessInventory, id: string): string[] {
  const claims = producer(inventory, id).findingFamilies.filter((family) => family.kind === "finding").map((family) => inventory.exemptions.find((row) => row.id === family.exemptionId)?.claim ?? "none");
  return [...new Set(claims)].sort();
}

function producer(inventory: EffectivenessInventory, id: string): EffectivenessProducer {
  const row = inventory.producers.find((candidate) => candidate.id === id);
  expect(row, `missing producer ${id}`).toBeDefined();
  return row!;
}

function withProducer(
  inventory: EffectivenessInventory,
  id: string,
  update: (row: EffectivenessProducer) => EffectivenessProducer,
): EffectivenessInventory {
  return {
    ...inventory,
    producers: inventory.producers.map((row) => (row.id === id ? update(row) : row)),
  };
}

const expectRestoredBaseline = async (): Promise<void> => {
  expect(await validateEffectivenessInventory(freshInventory())).toEqual([]);
};

describe("awaited reversed detector-census integration", () => {
  it.each(Array.from({ length: CENSUS_SLICE_COUNT }, (_, index) => index + 1))(
    "yields while awaiting the one reversed census child (slice %i)",
    async () => { await waitForCensusSlice(censusRun!); },
  );

  it("preserves the exact schema-v4 inventory bytes under reversed inputs", async () => {
    if (censusRun === undefined) throw new Error("reversed detector-census child did not start");
    await assertCensusCompleted(censusRun, 0);
    expect(censusRun.heartbeatTicksAtClose).toBeGreaterThan(0);
    // The real child must carry the CPU bound and have been sampled: the controls install their own,
    // so deleting the beforeAll call would otherwise be silent (#1811's class).
    expect(censusRun.cpu, "beforeAll must install censusCpuBound(censusRun)").toBeDefined();
    if (censusRun.closedAt! - censusRun.startedAt > 2 * CENSUS_SLICE_MS) expect(censusRun.cpu!.meter.total).toBeGreaterThan(0);
    console.info(`reversed detector-census child ${censusRun.child.pid ?? "no-pid"} on ${process.version}: first byte ${censusRun.firstByteAt! - censusRun.startedAt}ms, exit ${censusRun.exitedAt! - censusRun.startedAt}ms, close ${censusRun.closedAt! - censusRun.startedAt}ms, ${censusRun.heartbeatTicksAtClose} parent heartbeat ticks`);
    const output = censusRun.stdout;
    const canonical = canonicalCensusOutput(censusRun);
    expect(output).toBe(`${canonical}\n`);
    // Bind the fixture before the pin check: a stale pin fails here alone instead of
    // skipping every dependent control that needs the inventory (#1406).
    censusInventory = deepFreeze(JSON.parse(output) as EffectivenessInventory);
    validationWorker = new ValidationWorker(REPO_ROOT);
    expect(createHash("sha256").update(output).digest("hex")).toBe(EXPECTED_INVENTORY_SHA);
  });

  it("routes both census owners once and requires their afterAll terminate-and-reap teardown", () => {
    const detectorCensusTests = execFileSync("git", ["ls-files", "*.test.ts"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    })
      .trim()
      .split("\n")
      .filter((file) => {
        const source = readFileSync(join(REPO_ROOT, file), "utf8");
        return source.includes("src/cli/detector-census.ts") && /\bspawn\s*\(/.test(source);
      })
      .sort();
    expect(detectorCensusTests).toEqual([
      "src/effectiveness-delivery.test.ts",
      "src/effectiveness-registry.test.ts",
    ]);
    expect(detectorCensusTests.every((file) => HEAVY_CLI_TESTS.includes(file))).toBe(true);
    const afterAllCleanup = /afterAll\(\s*async\s*\(\)\s*=>\s*\{\s*if\s*\(\s*censusRun\s*!==\s*undefined\s*\)\s*await\s+terminateAndReap\(\s*censusRun\s*\);\s*\}\s*\);/;
    for (const file of detectorCensusTests) {
      const source = readFileSync(join(REPO_ROOT, file), "utf8");
      expect(source, `${file} must bound each child wait below the global timeout`).toContain("waitForCensusSlice");
      expect(source, `${file} must terminate and reap an unfinished child`).toContain("terminateAndReap");
      expect(source, `${file} must escalate cleanup when graceful termination stalls`).toContain("SIGKILL");
      expect(source, `${file} must yield between child and unit assertions`).toContain("setImmediate");
      expect(source, `${file} must not start a second parent inventory build`).not.toContain(PARENT_INVENTORY_GETTER);
      expect(source, `${file} must run independent source validation outside the Vitest worker`).not.toMatch(
        /import\s*\{[^}]*\bvalidateEffectiveness(?:Inventory|Delivery)\b[^}]*\}\s*from\s*["']\.\/effectiveness-registry\.js["']/,
      );
      expect(source, `${file} must reap its retained source-validation child`).toContain("afterAll(async () => { await validationWorker?.stop(); });");
      expect(source, `${file} must not directly await the unbounded child lifetime`).not.toMatch(
        /await\s+(?:runDetectorCensus\s*\(|censusRun!?\.close)/,
      );
      expect(source, `${file} must clean up its retained census child in afterAll`).toMatch(afterAllCleanup);
      const censusJsonArg = new RegExp(["--effectiveness", "json"].join("-"), "g");
      expect(source.match(censusJsonArg), `${file} must start exactly one real census`).toHaveLength(1);
    }

    const routed = shardHeavyTests(3).flat();
    expect([...routed].sort()).toEqual([...HEAVY_CLI_TESTS].sort());
    for (const file of detectorCensusTests) {
      expect(routed.filter((candidate) => candidate === file), `${file} must run exactly once`).toHaveLength(1);
    }
    const inventory = immutableInventory();
    const inputFiles = new Set([
      ...inventory.producers.flatMap((row) => row.implementations.map((item) => item.file)),
      ...inventory.receipt.productionRoots,
      ...inventory.receipt.calls.flatMap((call) => [call.consumerFile, call.targetFile]),
      ...inventory.venues.map((venue) => venue.rootId),
    ]);
    const registry = loadHeavyRegistry();
    for (const file of inputFiles) {
      expect(selectHeavyWorkloads(registry, [file]).selected, file).toEqual(expect.arrayContaining([
        "effectiveness-registry", "effectiveness-delivery",
      ]));
    }
  });

  it("bounds and reaps a silent child before publishing an inventory fixture", async () => {
    const run = startManagedChild(process.execPath, ["-e", "setInterval(() => {}, 1000)"]);
    const pid = run.child.pid;
    expect(pid).toBeDefined();
    try {
      await expect(assertCensusCompleted(run, 150)).rejects.toThrow(/exceeded 150ms remaining bounded window/);
      expect(run.closed).toBe(true);
      expect(run.code).not.toBe(0);
      expect(() => process.kill(pid!, 0)).toThrow();
      expect(() => canonicalCensusOutput(run)).toThrow("did not close successfully");
    } finally {
      if (!run.closed) {
        run.child.kill("SIGKILL");
        await waitForClose(run, 5_000);
      }
    }
  });

  it("reaps a child that ignores graceful termination before rejecting its partial output", async () => {
    const run = startManagedChild(process.execPath, ["-e", "process.on('SIGTERM', () => {}); process.stdout.write('{}'); setInterval(() => {}, 1000)"]);
    const pid = run.child.pid;
    expect(pid).toBeDefined();
    try {
      for (let attempt = 0; attempt < 100 && run.stdout !== "{}"; attempt++) await delay(20);
      expect(run.stdout).toBe("{}");
      expect(() => canonicalCensusOutput(run)).toThrow("did not close successfully");
      await expect(assertCensusCompleted(run, 150)).rejects.toThrow(/exceeded 150ms remaining bounded window/);
      expect(run.closed).toBe(true);
      expect(run.signal).toBe("SIGKILL");
      expect(() => process.kill(pid!, 0)).toThrow();
    } finally {
      if (!run.closed) {
        run.child.kill("SIGKILL");
        await waitForClose(run, 5_000);
      }
    }
  });

  it("kills a census child that gains no CPU, however short the wall time", async () => {
    const run = startManagedChild(process.execPath, ["-e", "setInterval(() => {}, 1000)"]);
    censusCpuBound(run, 600_000, 1_500);
    try {
      let failure: unknown;
      for (let slice = 0; slice < 20 && failure === undefined; slice++) await waitForCensusSlice(run, 500).catch((error: unknown) => { failure = error; });
      expect(String(failure)).toMatch(/made no CPU progress for \d+ms \(stall bound 1500ms\)/);
      expect(run.closed).toBe(true);
    } finally {
      await terminateAndReap(run);
    }
  });

  // #1830: the rule that a failed or empty sample is no evidence of a stall, held at this call site too.
  it.each([
    ["throws", async (): Promise<Map<number, number>> => { throw new Error("ps timed out"); }],
    ["lists no member of the group", async (): Promise<Map<number, number>> => new Map()],
  ])("does not kill a census child that keeps working while its CPU sample %s", async (_name, sample) => {
    const run = startManagedChild(process.execPath, ["-e", "const end = process.cpuUsage().user + 3_000_000; while (process.cpuUsage().user < end) {}"]);
    censusCpuBound(run, 600_000, 1_000, sample);
    try {
      for (let slice = 0; slice < 60 && !run.closed; slice++) await waitForCensusSlice(run, 500);
      expect(run.closed).toBe(true);
      expect(run.code).toBe(0);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("kills a census child that spends its CPU budget", async () => {
    const run = startManagedChild(process.execPath, ["-e", "for (;;) {}"]);
    censusCpuBound(run, 1_000, 90_000);
    try {
      let failure: unknown;
      for (let slice = 0; slice < 40 && failure === undefined; slice++) await waitForCensusSlice(run, 500).catch((error: unknown) => { failure = error; });
      expect(String(failure)).toMatch(/used its 1000ms CPU budget/);
      expect(run.closed).toBe(true);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("lets a census child that keeps gaining CPU outlast the stall window", async () => {
    const run = startManagedChild(process.execPath, ["-e", "const end = Date.now() + 10000; while (Date.now() < end) {}"]);
    censusCpuBound(run, 600_000, 5_000);
    try {
      for (let slice = 0; slice < 60 && !run.closed; slice++) await waitForCensusSlice(run, 500);
      expect(run.closed).toBe(true);
      expect(run.code).toBe(0);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("rejects a nonzero census child and retains its stderr despite plausible output", async () => {
    const run = startManagedChild(process.execPath, ["-e", "process.stdout.write('{}'); process.stderr.write('census failed'); process.exit(7)"]);
    try {
      await expect(waitForCensusSlice(run)).rejects.toThrow(/exited 7: census failed/);
      expect(run.closed).toBe(true);
      expect(run.stdout).toBe("{}");
      expect(() => canonicalCensusOutput(run)).toThrow("did not close successfully");
    } finally {
      await terminateAndReap(run);
    }
  });

  it("rejects a signaled census child even after it emitted plausible JSON", async () => {
    const run = startManagedChild(process.execPath, ["-e", "process.stdout.write('{}'); process.kill(process.pid, 'SIGTERM')"]);
    try {
      await expect(waitForCensusSlice(run)).rejects.toThrow(/exited SIGTERM/);
      expect(run.stdout).toBe("{}");
      expect(() => canonicalCensusOutput(run)).toThrow("did not close successfully");
    } finally {
      await terminateAndReap(run);
    }
  });

  it("rejects malformed census JSON after an otherwise successful child exit", async () => {
    const run = startManagedChild(process.execPath, ["-e", "process.stdout.write('{not-json')"]);
    try {
      await waitForCensusSlice(run);
      expect(() => canonicalCensusOutput(run)).toThrow(SyntaxError);
    } finally {
      await terminateAndReap(run);
    }
  });

  it("terminates and reaps an unfinished child before another test can run", async () => {
    const run = startManagedChild(process.execPath, ["-e", "setInterval(() => {}, 1000)"]);
    const pid = run.child.pid;
    expect(pid).toBeDefined();
    try {
      await terminateAndReap(run);
      expect(run.closed).toBe(true);
      expect(() => process.kill(pid!, 0)).toThrow();
    } finally {
      if (!run.closed) {
        run.child.kill("SIGKILL");
        await waitForClose(run, 5_000);
      }
    }
  });

  it("rejects an unfinished source validation at the final checkpoint and reaps its child", async () => {
    const worker = new ValidationWorker(REPO_ROOT);
    const pid = worker.pid;
    expect(pid).toBeDefined();
    try {
      const request = worker.start({ kind: "inventory", inventory: freshInventory() });
      await expect(worker.finish(request)).rejects.toThrow("source validation exceeded its bounded wait budget");
      expect(() => process.kill(pid!, 0)).toThrow();
    } finally {
      await worker.stop();
    }
  });

  it("propagates validation exceptions instead of accepting missing evidence", async () => {
    const worker = new ValidationWorker(REPO_ROOT);
    const pid = worker.pid;
    expect(pid).toBeDefined();
    try {
      const request = worker.start({ kind: "inventory", inventory: {} as EffectivenessInventory });
      await expect(worker.waitSlice(request)).rejects.toThrow();
      await expect(worker.finish(request)).rejects.toThrow();
    } finally {
      await worker.stop();
    }
    expect(() => process.kill(pid!, 0)).toThrow();
  });
});

describe("literal taxonomy source facts", () => {
  it("bounds requested source reads per build and observes edits, deletion, and restoration", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-literal-facts-"));
    // Observe file I/O through the public builder in its own process. The full
    // default/reversed census tests above and in delivery retain shipping parity.
    const script = `
      import fs, { cpSync, rmSync, writeFileSync } from "node:fs";
      import { syncBuiltinESMExports } from "node:module";
      import { join } from "node:path";
      import { buildEffectivenessInventory } from "./src/effectiveness-registry.ts";
      import { AUDIT_RUNNERS } from "./src/audit-runners.ts";
      import { SCORED_GATES } from "./src/scored-gates.ts";
      const root = ${JSON.stringify(root)};
      const repo = process.cwd();
      cpSync(join(repo, "src"), join(root, "src"), { recursive: true });
      cpSync(join(repo, "tools"), join(root, "tools"), { recursive: true });
      // The scored-gate cadence venues (#1480): .gitlab-ci.yml and the ci/gitlab helpers its jobs call.
      cpSync(join(repo, ".gitlab-ci.yml"), join(root, ".gitlab-ci.yml"));
      cpSync(join(repo, "ci", "gitlab"), join(root, "ci", "gitlab"), { recursive: true });
      for (const id of ["run-audit", ...SCORED_GATES.map(gate => gate.id)]) {
        rmSync(join(root, "src", "cli", id + ".ts"), { force: true });
      }
      const manifest = JSON.parse(fs.readFileSync(join(repo, "package.json"), "utf8"));
      delete manifest.packageManager;
      writeFileSync(join(root, "package.json"), JSON.stringify(manifest));
      const literalFile = "src/detectors/hook-deps.ts";
      const explicitFile = "src/opaque.ts";
      const explicitId = "disclosure:source-extension";
      const writeLiteral = taxonomy => writeFileSync(join(root, literalFile),
        "export const findings = [{ taxonomy: " + JSON.stringify(taxonomy) + " }];\\n");
      writeLiteral("M7 — before");
      writeFileSync(join(root, explicitFile), "export const opaque = true;\\n");
      const inputs = {
        root, scoredGates: [],
        auditRunners: AUDIT_RUNNERS.map(runner => ({ ...runner, producers: runner.producers.map(binding =>
          binding.id === explicitId
            ? { ...binding, implementations: [{ ...binding.implementations[0], file: explicitFile, symbol: "opaque" }] }
            : binding),
        })),
      };
      const originalRead = fs.readFileSync;
      let reads = 0;
      fs.readFileSync = (path, ...args) => {
        if (path === join(root, explicitFile)) throw new Error("explicit taxonomy triggered an unnecessary implementation read");
        if (path === join(root, literalFile)) reads += 1;
        return originalRead(path, ...args);
      };
      syncBuiltinESMExports();
      try {
        const build = () => {
          const inventory = buildEffectivenessInventory(inputs);
          return {
            families: inventory.producers.filter(row => ["detector:hook-deps", explicitId].includes(row.id))
              .map(row => [row.id, row.findingFamilies.map(family => family.taxonomyPattern)]),
            reads,
          };
        };
        const before = build();
        writeLiteral("M7 — after");
        const after = build();
        rmSync(join(root, literalFile));
        let deleted;
        try { build(); } catch (error) { deleted = error.message; }
        writeLiteral("M7 — restored");
        const restored = build();
        console.log(JSON.stringify({ before, after, deleted, restored }));
      } finally {
        fs.readFileSync = originalRead;
        syncBuiltinESMExports();
      }
    `;
    const run = startManagedChild(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script]);
    try {
      if (!(await waitForClose(run, 20_000))) throw new Error("literal source fixture exceeded its bounded wait");
      expect(run.error).toBeUndefined();
      expect(run.code, run.stderr).toBe(0);
      const result = JSON.parse(run.stdout) as {
        before: { families: [string, string[]][]; reads: number };
        after: { families: [string, string[]][]; reads: number };
        restored: { families: [string, string[]][]; reads: number };
        deleted?: string;
      };
      const families = (taxonomy: string): [string, string[]][] => [
        ["detector:hook-deps", [taxonomy]],
        ["disclosure:source-extension", ["Coverage — source files not read*"]],
      ];
      expect(result.before).toEqual({ families: families("M7 — before"), reads: 1 });
      expect(result.after).toEqual({ families: families("M7 — after"), reads: 2 });
      expect(result.deleted).toBe("detector:hook-deps: @literal-taxonomies resolved no M7 taxonomy");
      expect(result.restored).toEqual({ families: families("M7 — restored"), reads: 3 });
    } finally {
      await terminateAndReap(run);
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("a failed inventory build names a symlinked node_modules (#1508, seam of #1606)", () => {
  // The helper has its own unit test (effectiveness-route-graph.test.ts); this drives the one production use, the
  // throw in buildEffectivenessInventory. An unknown-producer receipt makes validation fail whatever the install looks like.
  function failingBuild(linkModules: boolean): string {
    const root = mkdtempSync(join(tmpdir(), "harvey-symlink-note-"));
    const install = mkdtempSync(join(tmpdir(), "harvey-symlink-note-install-"));
    try {
      cpSync(join(REPO_ROOT, "src"), join(root, "src"), { recursive: true });
      cpSync(join(REPO_ROOT, "tools"), join(root, "tools"), { recursive: true });
      cpSync(join(REPO_ROOT, ".gitlab-ci.yml"), join(root, ".gitlab-ci.yml"));
      cpSync(join(REPO_ROOT, "ci", "gitlab"), join(root, "ci", "gitlab"), { recursive: true });
      // scoredGates: [] leaves these CLIs unclassified, so the scored-venue registry check would throw first.
      for (const id of ["run-audit", ...SCORED_GATES.map((gate) => gate.id)]) rmSync(join(root, "src", "cli", `${id}.ts`), { force: true });
      const manifest = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { packageManager?: string };
      delete manifest.packageManager;
      writeFileSync(join(root, "package.json"), JSON.stringify(manifest));
      if (linkModules) symlinkSync(install, join(root, "node_modules"));
      const unknown = createProducerExecutionReceipt({
        executionId: "symlink-note:unknown",
        producerId: "unknown",
        implementationId: "src/unknown.ts#unknown",
        module: "M1",
        tier: "free",
        findingFamilyIds: ["UNKNOWN"],
        findingIds: [],
        edges: [{ kind: "conservation-consume", from: "unknown", to: "symlink-note:unknown" }],
      });
      try {
        buildEffectivenessInventory({ root, scoredGates: [], producerExecutionReceipts: [unknown] });
      } catch (error) {
        return (error as Error).message;
      }
      throw new Error("the inventory build accepted a receipt for an unknown producer");
    } finally {
      rmSync(root, { recursive: true, force: true });
      rmSync(install, { recursive: true, force: true });
    }
  }

  it("appends the symlink note to the thrown message, and only when node_modules is a symlink", () => {
    const linked = failingBuild(true);
    expect(linked).toContain("effectiveness inventory is invalid:");
    expect(linked).toContain("unknown producer unknown");
    expect(linked).toContain("is a symlink to");
    expect(linked).toContain("environment problem, not a source defect");
    const plain = failingBuild(false);
    expect(plain).toContain("unknown producer unknown");
    expect(plain).not.toContain("is a symlink to");
  }, 120_000);
});

describe("effectiveness producer inventory (#1910)", () => {
  beforeAll(() => {
    if (censusInventory === undefined) throw new Error("unit inventory unavailable after reversed census failure");
  });
  coldSourceValidation("cold source validation before runtime receipt assertions");
  it("binds actual runtime receipts to their exact producer and rejects unknown or forged ownership", async () => {
    const receipt = createProducerExecutionReceipt({
      executionId: "conservation:M7",
      producerId: "plant:M7",
      implementationId: "src/audit-conservation.ts#CALIBRATION_PLANTS",
      module: "M7",
      tier: "free",
      findingFamilyIds: ["@conservation-plant:M7"],
      findingIds: ["M7-plant"],
      edges: [{ kind: "conservation-consume", from: "plant:M7", to: "conservation:M7" }],
    });
    const rule = "javascript.express.security.audit.xss.direct-response-write.direct-response-write";
    const directResponseReceipt = createProducerExecutionReceipt({
      executionId: "semgrep:direct-response",
      producerId: `semgrep:registry:${rule}`,
      implementationId: `src/scan/semgrep.ts#${rule}`,
      module: "M1",
      tier: "free",
      findingFamilyIds: [rule],
      findingIds: [],
      edges: [{ kind: "semgrep-family", from: "semgrep-family:registry-singleton-direct-response-write", to: `producer:semgrep:registry:${rule}` }],
    });
    const inventory = withExecutionReceipts(freshInventory(), [receipt, directResponseReceipt]);
    expect(producer(inventory, "plant:M7").executionReceiptIds).toEqual(["conservation:M7"]);
    expect(producer(inventory, `semgrep:registry:${rule}`).executionReceiptIds).toEqual(["semgrep:direct-response"]);
    expect(await validateEffectivenessInventory(inventory)).toEqual([]);
    const unknown = createProducerExecutionReceipt({
      executionId: receipt.executionId,
      producerId: "unknown",
      implementationId: receipt.implementationId,
      module: receipt.module,
      tier: receipt.tier,
      findingFamilyIds: receipt.findingFamilyIds,
      findingIds: receipt.findingIds,
      edges: receipt.edges.map(({ kind, from, to }) => ({ kind, from, to })),
    });
    expect((await validateEffectivenessInventory(withExecutionReceipts(freshInventory(), [unknown]))).join("\n")).toMatch(/unknown producer/);
  });
  it("closes the production registries and preserves the current exact populations", async () => {
    const inventory = freshInventory();
    expect(await validateEffectivenessInventory(inventory)).toEqual([]);
    // 77: GitLab #1373 added configuration:path-identity-coverage (M1-PATH-00); #1498/#1499 added the runtime interpreter version producer; #1503 added dependency-advisory:manifest-osv-advisories.
    // 78: GitLab #1001 (6694dd318, 2026-11-04) added structural-ast:mw-sole-authz (M1 cross-file middleware-sole-authz).
    // 79: GitLab #1719 (2d82c8b0d, authored 2026-11-07, on main 2026-11-08) added dependency-advisory:lockfile-sync.
    // 80: GitLab !324 (#2020, a4c43068a, merged 2026-11-24 as e8d109572) added structural-ast:unwalkable-source-disclosure.
    // The exact counts are pinned once, in the light suite (src/effectiveness-pin.test.ts, GitLab #3225), so a change that adds a row
    // fails the hosted verify there. This file checks that the reversed census child's inventory agrees with the in-process registry
    // projection on every one of them, so it holds no second copy that can go stale. A census child that dropped or added a producer fails here.
    // 128 local Semgrep rules: GitLab !310 (#1767, 1253f3746, merged 2026-11-23 as 2a05dc7f7) added harvey-csp-nonce-constant and
    // harvey-route-revalidate-no-caller-check (headers.yml) = 128, confirmed by diffing the inventory's own rule list at 3f50cd306 (126 ids) and e11ab392f (128 ids).
    // 126 local Semgrep rules before them: GitLab !295 (#1889) added harvey-next-dev-pm2-production and harvey-next-dev-production-command (headers.yml) = 126.
    // 124 before them: GitLab !235 (cd3119cd3, 2026-11-10, #1893) added harvey-serveractions-origin-env (headers.yml) = 124,
    // confirmed from the inventory's own rule list (d8f829c4 123 ids vs be77cff92 124 ids; the one id in the difference).
    // 123 before it: GitLab #1517 added harvey-jsx-prop-allowlist-admits-type (xss.yml) = 119; 123d83fe3 (2026-10-30)
    // added harvey-secret-in-router-state, harvey-json-state-injection, harvey-unvalidated-resource-origin; 305c0b50a (2026-10-31)
    // added harvey-vite-config-env-exposure.
    const projected = effectivenessRegistryProjection().source.receipt;
    expect(inventory.receipt.mechanicalDefinitions).toBe(projected.mechanicalDefinitions);
    expect(inventory.receipt.mechanicalProducerIds).toEqual(projected.mechanicalProducerIds);
    expect(inventory.receipt.localSemgrepFamilies).toBe(projected.localSemgrepFamilies);
    expect(inventory.receipt.localSemgrepRuleIds).toBe(projected.localSemgrepRuleIds);
    expect(inventory.receipt.registrySemgrepPacks).toBe(projected.registrySemgrepPacks);
    expect(projected.mechanicalDefinitions).toBeGreaterThan(0);
    expect(inventory.receipt.mechanicalProducerIds).toContain("configuration:path-identity-coverage");
    expect(inventory.receipt.mechanicalProducerIds).toContain("structural-ast:mw-sole-authz");
    expect(inventory.receipt.mechanicalProducerIds).toContain("structural-ast:unwalkable-source-disclosure");
    expect(inventory.receipt.mechanicalProducerIds).toContain("configuration:compose-misconfiguration");
    expect(inventory.receipt.mechanicalProducerIds.some((id: string) => id.endsWith(":lockfile-sync"))).toBe(true);
    expect(inventory.receipt.localSemgrepFamilyIds).toEqual(projected.localSemgrepFamilyIds);
    expect(inventory.receipt.localSemgrepRules).toEqual(projected.localSemgrepRules);
    expect(inventory.receipt.localSemgrepRules).toEqual(expect.arrayContaining(["harvey-csp-nonce-constant", "harvey-route-revalidate-no-caller-check"]));
    expect(inventory.receipt.registrySemgrepPackIds).toEqual([
      "p/nextjs",
      "p/owasp-top-ten",
      "p/react",
      "p/secrets",
      "p/security-audit",
      "p/typescript",
    ]);
    expect(producer(inventory, "mechanical:dependency-advisory:dependency-pinning").implementations).toContainEqual({
      file: "src/sbom.ts", symbol: "dependencyRangeEdge", kind: "function",
    });
    expect(inventory.receipt.calls).toEqual(expect.arrayContaining([
      expect.objectContaining({ consumerFile: "src/cli/static-detect.ts", targetFile: "src/scan/path-scope.ts", targetSymbol: "pathScopeNotAssessedRows" }),
      ...["src/sbom.ts", "src/scan/mechanical-dependency-registry.ts", "src/scan/supply-chain.ts"].map((consumerFile) =>
        expect.objectContaining({ consumerFile, targetFile: "src/sbom.ts", targetSymbol: "dependencyRangeEdge" })),
    ]));
    expect(inventory.venues.find((venue) => venue.id === "validate-calibration")?.corpusIds).toEqual(expect.arrayContaining([
      "N-TRANSITIVE-DEP-PINNED", "N-TRANSITIVE-DEP-REGISTRY", "P-NONREGISTRY-DEP-TRANSITIVE",
      "P-UNPINNED-DEP-TRANSITIVE", "P-UNPINNED-LOCK-NATURAL",
    ]));
  });

  it("keeps each producer class disjoint and excludes controls from the true-family count", () => {
    const inventory = freshInventory();
    const summary = inventory.summary;
    expect(
      summary.trueFindingProducers
        + summary.disclosureOnly
        + summary.typedNotAssessed
        + summary.conservationPlants
        + summary.adapters
        + summary.synthesizers,
    ).toBe(summary.producers);
    expect(summary.denominatorConserved).toBe(true);

    const trueFindingFamilies = inventory.producers
      .filter((row) => row.populationClass === "true-finding-producer")
      .flatMap((row) => row.findingFamilies)
      .filter((row) => row.kind === "finding");
    const allFindingShapedFamilies = inventory.producers
      .flatMap((row) => row.findingFamilies)
      .filter((row) => row.kind === "finding");
    expect(summary.findingFamilies).toBe(trueFindingFamilies.length);
    expect(allFindingShapedFamilies.length).toBeGreaterThan(summary.findingFamilies);
    for (const row of inventory.producers) {
      expect(row.executionReceiptIds, `${row.id} runtime evidence must be explicit`).toEqual([]);
      for (const family of row.findingFamilies) {
        expect((family.venueIds.length > 0) !== (family.exemptionId !== undefined), family.id).toBe(true);
      }
    }
  });

  it("keeps inventory construction lazy and the default census on one memoized build", () => {
    const registrySource = readFileSync(join(REPO_ROOT, "src", "effectiveness-registry.ts"), "utf8");
    const censusSource = readFileSync(join(REPO_ROOT, "src", "cli", "detector-census.ts"), "utf8");
    expect(registrySource).not.toMatch(/^(?:export )?const \w+\s*=\s*buildEffectivenessInventory\(\);$/m);
    expect(registrySource).toContain("defaultEffectivenessInventory ??= buildEffectivenessInventory()");
    expect(censusSource).toContain(`producerExecutionReceipts.length === 0 && producerAssessmentReceipts.length === 0\n      ? ${PARENT_INVENTORY_GETTER}()`);
    expect(serializeEffectivenessInventory(immutableInventory())).not.toContain(process.cwd());
    expect(new Set(immutableInventory().receipt.calls.map((receipt) => receipt.kind))).toEqual(new Set(["call", "command"]));
    expect(immutableInventory().receipt.producerExecutions).toEqual([]);
  });

  it("retains one handrolled, one SFC, and one M5 hardcoded producer across their multiple consumers", () => {
    const inventory = freshInventory();
    const owners = (symbol: string): EffectivenessProducer[] => inventory.producers.filter((row) =>
      row.implementations.some((item) => item.symbol === symbol));
    expect(owners("detectHandrolledFindings").map((row) => row.id)).toEqual([
      "mechanical:structural-ast:handrolled-indicators",
    ]);
    expect(owners("checkUnassessedSfcFiles").map((row) => row.id)).toEqual([
      "mechanical:configuration:sfc-coverage",
    ]);
    expect(owners("detectM5HardcodedDeploymentFindings").map((row) => row.id)).toEqual([
      "mechanical:structural-ast:m5-hardcoded-deployment",
    ]);
    expect(inventory.receipt.routes.filter((row) => row.producerId === "mechanical:structural-ast:handrolled-indicators").length).toBeGreaterThan(0);
    expect(producer(inventory, "mechanical:structural-ast:handrolled-indicators").routeIds.length).toBeGreaterThan(0);
    expect(inventory.receipt.routes.filter((row) => row.producerId === "mechanical:structural-ast:m5-hardcoded-deployment").length).toBeGreaterThan(0);
    expect(producer(inventory, "mechanical:structural-ast:m5-hardcoded-deployment").routeIds.length).toBeGreaterThan(0);
  });

  it("admits only executable production routes, never registry evidence or falsifier paths", () => {
    const inventory = freshInventory();
    const isTestFile = (path: string): boolean => /\.test\.[cm]?[jt]sx?$/.test(path);
    expect(inventory.receipt.calls.filter((receipt) =>
      isTestFile(receipt.consumerFile) || isTestFile(receipt.targetFile))).toEqual([]);
    expect(inventory.receipt.routes.filter((route) =>
      isTestFile(route.rootId)
      || isTestFile(route.implementationId.split("#")[0]!)
      || route.callReceiptIds.some((id) => /\.test\.[cm]?[jt]sx?(?:->|$)/.test(id)))).toEqual([]);

    expect(inventory.receipt.calls).toEqual(expect.arrayContaining([
      expect.objectContaining({ kind: "command", consumerFile: "src/audit-runners.ts", targetFile: "src/cli/quick-scan.ts" }),
      expect.objectContaining({ kind: "command", consumerFile: "src/audit-runners.ts", targetFile: "src/cli/static-detect.ts" }),
      expect.objectContaining({ kind: "command", consumerFile: "src/audit-runners.ts", targetFile: "tools/pii-classify.mjs" }),
    ]));
    const appRouterRoutes = inventory.receipt.routes.filter((route) => route.producerId === "detector:app-router");
    expect(new Set(appRouterRoutes.flatMap((route) => route.callReceiptIds))).toEqual(new Set([
      "command:src/audit-runners.ts->src/cli/quick-scan.ts",
      "command:src/audit-runners.ts->src/cli/static-detect.ts",
      "call:src/cli/static-detect.ts->src/detectors/app-router.ts#detectAppRouterFindings",
      "call:src/health-scorecard.ts->src/detectors/app-router.ts#detectAppRouterFindings",
    ]));
  });

  it("fails when the sole registry invoke is deleted even if its evidence names a real test caller", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-effectiveness-registry-route-"));
    try {
      mkdirSync(join(root, "src", "cli"), { recursive: true });
      mkdirSync(join(root, "src", "scan"), { recursive: true });
      writeFileSync(join(root, "package.json"), JSON.stringify({ packageManager: "pnpm@10", scripts: { audit: "tsx src/cli/run-audit.ts" } }));
      writeFileSync(join(root, "src", "scan", "bola-owner.ts"), [
        "export interface Finding { id: string; taxonomy: string; severity: string; location: string }",
        "export function detectBolaOwnerFindings(): Finding[] { return []; }",
        "",
      ].join("\n"));
      writeFileSync(join(root, "src", "scan", "path-scope.test.ts"), [
        'import { detectBolaOwnerFindings } from "./bola-owner.js";',
        "export const testOnly = detectBolaOwnerFindings();",
        "",
      ].join("\n"));
      const registry = (invoke: string): string => [
        'import { detectBolaOwnerFindings } from "./bola-owner.js";',
        "const evidence = (_path: string): void => {};",
        'evidence("src/scan/path-scope.test.ts");',
        `export const detector = { invoke: ${invoke} };`,
        "",
      ].join("\n");
      writeFileSync(join(root, "src", "scan", "mechanical-detector-registry.ts"), registry("() => detectBolaOwnerFindings()"));
      writeFileSync(join(root, "src", "cli", "run-audit.ts"), 'import { detector } from "../scan/mechanical-detector-registry.js";\nexport const findings = detector.invoke();\n');
      const implementation = { producerId: "bola-owner", file: "src/scan/bola-owner.ts", symbol: "detectBolaOwnerFindings", kind: "function" as const };
      const live = discoverEffectivenessRouteGraph(root, [implementation]);
      expect(live.routes).toHaveLength(1);
      expect(live.calls.some((receipt) => receipt.consumerFile.endsWith(".test.ts") || receipt.targetFile.endsWith(".test.ts"))).toBe(false);

      writeFileSync(join(root, "src", "scan", "mechanical-detector-registry.ts"), registry("() => []"));
      expect(discoverEffectivenessRouteGraph(root, [implementation]).routes).toEqual([]);
      writeFileSync(join(root, "src", "scan", "mechanical-detector-registry.ts"), registry("() => detectBolaOwnerFindings()"));
      expect(discoverEffectivenessRouteGraph(root, [implementation])).toEqual(live);
      await expectRestoredBaseline();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("expands App Router into M1/M9 finding, disclosure, and not-assessed families", () => {
    const appRouter = producer(freshInventory(), "detector:app-router");
    expect(appRouter.modules).toEqual(["M1", "M9"]);
    expect(new Set(appRouter.findingFamilies.map((row) => row.module))).toEqual(new Set(["M1", "M9"]));
    expect(new Set(appRouter.findingFamilies.map((row) => row.kind))).toEqual(
      new Set(["finding", "coverage-disclosure", "not-assessed"]),
    );
  });

  it("reconciles #1948 producers without manufacturing scored venue coverage", () => {
    const inventory = freshInventory();
    const unvenued = [
      "mechanical:structural-ast:m5-exception-flow",
      "mechanical:structural-ast:m5-hardcoded-deployment",
      "mechanical:structural-ast:m5-polyglot-quality",
      "mechanical:structural-ast:m5-type-escape",
      "mechanical:structural-ast:m8-vacuous-assertion",
    ];
    for (const id of unvenued) {
      expect(producer(inventory, id)).toMatchObject({ populationClass: "true-finding-producer", venueIds: [] });
      expect(detectionClaims(inventory, id), id).toEqual(["scored-outside-gates"]);
    }

    // d9ba3e2eb (2026-10-29) scores the M1EXC-* rows live in validate-calibration, so the M1 exception-flow
    // producer is the one #1948 producer with a real venue; it carries no exemption.
    expect(producer(inventory, "mechanical:structural-ast:m1-exception-flow")).toMatchObject({
      populationClass: "true-finding-producer",
      venueIds: ["validate-calibration"],
    });
    expect(producer(inventory, "mechanical:structural-ast:m1-exception-flow").exemptionId).toBeUndefined();

    const m5Polyglot = producer(inventory, "mechanical:structural-ast:m5-polyglot-quality");
    expect(new Set(m5Polyglot.findingFamilies.map((row) => row.kind))).toEqual(
      new Set(["finding", "coverage-disclosure"]),
    );
    expect(new Set(producer(inventory, "mechanical:structural-ast:m5-hardcoded-deployment").findingFamilies.map((row) => row.kind))).toEqual(
      new Set(["finding", "not-assessed"]),
    );
    expect(producer(inventory, "mechanical:structural-ast:m6-polyglot-coverage")).toMatchObject({
      populationClass: "disclosure-only",
      venueIds: [],
      exemptionId: "exemption:not-a-producer:disclosure-only",
    });
  });

  // GitLab #1731 / #1605. The linkage rule is documented once, on familyCorpusIds in effectiveness-registry.ts. Each producer
  // below has calibration rows validate-calibration scores, and gained its venue (and lost its exemption) when the
  // rule learned to read them. MEASURED 2026-11-09: the census inventory built before and after the rule change.
  const NOW_SCORED: Readonly<Record<string, readonly string[]>> = {
    "mechanical:structural-ast:bola-cross-file": ["validate-calibration"],
    "mechanical:structural-ast:bola-owner": ["validate-calibration", "validate-source-recall"],
    "mechanical:structural-ast:cache-tenant-scope": ["validate-calibration"],
    "mechanical:structural-ast:counter-race": ["validate-calibration"],
    "mechanical:structural-ast:dedup-unique": ["validate-calibration"],
    "mechanical:structural-ast:drizzle-tenant-scope": ["validate-calibration"],
    "mechanical:structural-ast:emitter-error": ["validate-calibration"],
    "mechanical:structural-ast:express-powered-by": ["validate-calibration"],
    "mechanical:structural-ast:express-security-headers": ["validate-calibration"],
    "mechanical:structural-ast:handrolled-indicators": ["validate-calibration"],
    "mechanical:structural-ast:job-tenant-scope": ["validate-calibration"],
    "mechanical:structural-ast:leftover-auth": ["validate-calibration"],
    "mechanical:structural-ast:mw-sole-authz": ["validate-calibration"],
    "mechanical:structural-ast:pg-idor": ["validate-calibration", "validate-source-recall"],
    "mechanical:structural-ast:pg-response-exposure": ["validate-calibration"],
    "mechanical:structural-ast:prisma-tenant-scope": ["validate-calibration", "validate-precision"],
    "mechanical:structural-ast:prop-overshare": ["validate-calibration"],
    "mechanical:structural-ast:service-role-literal": ["validate-calibration"],
    "mechanical:structural-ast:ssr-sanitizer": ["validate-calibration"],
    "mechanical:structural-ast:ssrf-wrapper": ["validate-calibration"],
    "mechanical:structural-ast:webhook-signature": ["validate-calibration"],
    "quality:knip": ["validate-calibration"],
  };

  it("pins the producers whose calibration rows link to validate-calibration, and fails if a venue is removed", () => {
    const inventory = freshInventory();
    for (const [id, venues] of Object.entries(NOW_SCORED)) {
      const row = producer(inventory, id);
      expect(row.venueIds, id).toEqual(venues);
      expect(row.exemptionId, id).toBeUndefined();
    }
    // Exact-name linkage, never substring: each producer below already has a call receipt in validate-calibration and
    // validate-source-recall (the registry calls its detector), but no scored calibration row links to it by finding id,
    // taxonomy, or detector name, so it stays exempt rather than inherit another producer's row through a generic keyword.
    // A producer missing the call receipt is exempt for a different reason: leftover-auth was, until !260 made its registry
    // entry call classifyLeftoverAuth directly, and it now sits in NOW_SCORED above.
    // Two of them are scored all the same, from the committed scan; the other two are scored nowhere (GitLab #3420).
    for (const [id, claim] of [
      ["mechanical:structural-ast:client-supplied-tenant", "scored-outside-gates"],
      ["mechanical:structural-ast:raw-body-limit", "unscored"],
      ["mechanical:structural-ast:secret-rotation", "unscored"],
      ["mechanical:structural-ast:stale-quota-read", "scored-outside-gates"],
    ] as const) {
      expect(producer(inventory, id).venueIds, id).toEqual([]);
      expect(detectionClaims(inventory, id), id).toEqual([claim]);
    }
  });

  it("binds the five M5 knip rows and the quality:knip producer to the validate-calibration venue (#1605)", () => {
    const inventory = freshInventory();
    const venue = inventory.venues.find((row) => row.id === "validate-calibration");
    expect(venue?.corpusIds).toEqual(expect.arrayContaining(["M5-P-DEAD-EXPORT", "M5-P-DEAD-FILE", "M5-N-NEXT-MAGIC", "M5-N-DYNAMIC-REF", "M5-N-PUBLIC-API"]));
    const knip = producer(inventory, "quality:knip");
    expect(knip.venueIds).toEqual(["validate-calibration"]);
    const coverage = inventory.receipt.familyCoverage.filter((row) => row.producerId === "quality:knip");
    expect(coverage.length).toBeGreaterThan(0);
    for (const row of coverage) {
      expect(row.kind).toBe("scored-family-binding");
      expect(row.scoredBindings.flatMap((binding) => binding.corpusIds)).toEqual(expect.arrayContaining(["M5-P-DEAD-EXPORT", "M5-P-DEAD-FILE"]));
    }
  });

  it("every corpus row that declares producerIds names a producer the inventory holds, linked to a venue", () => {
    const inventory = freshInventory();
    const declared = CORPUS.filter((row) => (row.producerIds ?? []).length > 0);
    expect(declared.length).toBeGreaterThan(0);
    for (const row of declared) {
      for (const id of row.producerIds ?? []) {
        const owner = inventory.producers.find((candidate) => candidate.id === id);
        expect(owner, `${row.id} names ${id}`).toBeDefined();
        expect(owner?.venueIds, `${row.id} names ${id}`).toContain("validate-calibration");
      }
    }
  });

  it("does not infer hardcoded-tenant runtime liveness from scored-corpus registration", () => {
    const m1 = producer(freshInventory(), "mechanical:structural-ast:m1-hardcoded-tenant");
    expect(m1).toMatchObject({
      modules: ["M1"],
      populationClass: "true-finding-producer",
      venueIds: [],
    });
    expect(m1.exemptionId).toBe("exemption:scored-outside-gates:M1");
    expect(m1.findingFamilies).toEqual([
      expect.objectContaining({
        module: "M1",
        kind: "finding",
        taxonomyPattern: "M1 — Hardcoded tenant identifier at client/request boundary",
      }),
    ]);
  });

  it("exempts each M2 detector for a reason of its own, and M3, M4 and M10 only where nothing scores them (GitLab #3420)", () => {
    const inventory = freshInventory();
    const expected = inventory.producers
      .filter((row) => row.populationClass === "true-finding-producer" && row.modules.includes("M2") && row.venueIds.length === 0)
      .map((row) => row.id)
      .sort();
    const unscored = inventory.exemptions.filter((row) => row.claim === "unscored" && row.applicableProducerIds.some((id) => id.startsWith("m2:")));
    const outside = inventory.exemptions.find((row) => row.id === "exemption:scored-outside-gates:M2");
    expect(outside).toMatchObject({ kind: "structural", cadence: "verify" });
    expect(expected).not.toHaveLength(0);
    expect([...new Set([...unscored.flatMap((row) => row.applicableProducerIds), ...(outside?.applicableProducerIds ?? [])])].sort()).toEqual(expected);
    expect(unscored.every((row) => row.cadence === "none" && row.applicableProducerIds.length === 1)).toBe(true);
    expect(new Set(unscored.map((row) => row.reason)).size).toBe(unscored.length);
    expect(detectionClaims(inventory, "analytics:m3-facts")).toEqual(["scored-outside-gates", "unscored"]);
    expect(detectionClaims(inventory, "quality:jscpd")).toEqual(["scored-outside-gates"]);
    expect(detectionClaims(inventory, "m10:data-map")).toEqual(["scored-outside-gates"]);
  });

  it("keeps normalization and applyVerifyResults outside the true-producer denominator", () => {
    const inventory = freshInventory();
    const normalization = inventory.producers.filter((row) => row.id.startsWith("mechanical:normalization:"));
    expect(normalization).toHaveLength(1);
    expect(normalization.every((row) => row.populationClass === "synthesizer")).toBe(true);
    const applyOwner = inventory.producers.find((row) =>
      row.implementations.some((item) => item.symbol === "applyVerifyResults"));
    expect(applyOwner).toMatchObject({
      id: "synthesizer:m2-apply-verify-results",
      populationClass: "synthesizer",
    });
  });

  it("classifies the calibration failing-direction control without weakening finding discovery", () => {
    const inventory = freshInventory();
    const control = producer(inventory, "adapter:calibration-negative-control");
    expect(control).toMatchObject({
      populationClass: "adapter",
      findingFamilies: [],
    });
    expect(new Set(control.modules)).toEqual(new Set(AUDIT_MODULES));
    expect(control.implementations).toEqual([{
      file: "src/scan/calibration/scoring.ts",
      symbol: "darkenEntry",
      kind: "adapter",
    }]);
    expect(control.routeIds).toEqual([
      "route:adapter:calibration-negative-control:call:src/cli/validate-calibration.ts->src/scan/calibration/scoring.ts#darkenEntry",
      "route:adapter:calibration-negative-control:call:src/scan/calibration/graduation.ts->src/scan/calibration/scoring.ts#darkenEntry",
    ]);
    expect(inventory.exemptions.find((row) => row.id === "exemption:not-a-producer:adapter")?.applicableProducerIds)
      .toContain(control.id);
    expect(inventory.receipt.unresolvedFindingDispatches).toEqual([]);
    expect(inventory.summary.adapters).toBeGreaterThan(0);
    expect(inventory.summary.denominatorConserved).toBe(true);
  });

  it("discovers a neutral-name producer through aliases and fails when its real call is deleted", async () => {
    const root = mkdtempSync(join(tmpdir(), "harvey-effectiveness-discovery-"));
    try {
      mkdirSync(join(root, "src", "cli"), { recursive: true });
      writeFileSync(join(root, "package.json"), JSON.stringify({ scripts: { audit: "tsx src/cli/run-audit.ts" } }));
      writeFileSync(
        join(root, "src", "cli", "static-detect.ts"),
        'export { ordinary as aliased } from "../ghost.js";\n',
      );
      writeFileSync(
        join(root, "src", "ghost.ts"),
        'export interface Row { id: string; taxonomy: string; severity: string; location: string }\nexport function ordinary(): Row[] { return []; }\n',
      );
      const liveEntry = 'import { aliased as renamed } from "./static-detect.js";\nconst registry = { produce: renamed };\nconst apply = (callback: typeof renamed) => callback();\nexport const findings = apply(registry.produce);\n';
      writeFileSync(join(root, "src", "cli", "run-audit.ts"), liveEntry);
      const implementation = { producerId: "neutral", file: "src/ghost.ts", symbol: "ordinary", kind: "function" as const };
      const live = discoverEffectivenessRouteGraph(root, [implementation]);
      expect(live.routes.map((route) => route.producerId)).toContain("neutral");
      expect(live.unresolvedFindingDispatches).toEqual([]);

      const unregistered = discoverEffectivenessRouteGraph(root, []);
      expect(unregistered.unresolvedFindingDispatches.length).toBeGreaterThan(0);
      expect(unregistered.unresolvedFindingDispatches.every((problem) => problem.includes("finding-bearing call target"))).toBe(true);

      writeFileSync(join(root, "src", "cli", "run-audit.ts"), 'import { aliased as renamed } from "./static-detect.js";\nexport const retainedText = "ordinary";\nvoid renamed;\n');
      const deleted = discoverEffectivenessRouteGraph(root, [implementation]);
      expect(deleted.routes).toEqual([]);
      writeFileSync(join(root, "src", "cli", "run-audit.ts"), liveEntry);
      expect(discoverEffectivenessRouteGraph(root, [implementation])).toEqual(live);
      await expectRestoredBaseline();
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails a deleted scored venue and passes when it is restored", async () => {
    const baseline = freshInventory();
    const planted: EffectivenessInventory = {
      ...baseline,
      venues: baseline.venues.filter((row) => row.id !== "validate-calibration"),
    };
    expect((await validateEffectivenessInventory(planted)).some((problem) =>
      problem.includes("scored venue validate-calibration no longer exists"))).toBe(true);
    await expectRestoredBaseline();
  });

  it("fails a module-mismatched venue and passes when it is restored", async () => {
    const baseline = freshInventory();
    const planted: EffectivenessInventory = {
      ...baseline,
      venues: baseline.venues.map((row) => row.id === "validate-precision"
        ? { ...row, modules: ["M2"] as const }
        : row),
    };
    expect(await validateEffectivenessInventory(planted)).toContain(
      "validate-precision: module claims do not match the live venue population",
    );
    await expectRestoredBaseline();
  });

  it("fails a duplicate producer id and passes when the duplicate is removed", async () => {
    const baseline = freshInventory();
    const duplicate = producer(baseline, "detector:app-router");
    const planted: EffectivenessInventory = {
      ...baseline,
      producers: [...baseline.producers, duplicate],
    };
    expect(await validateEffectivenessInventory(planted)).toContain("detector:app-router: duplicate producer id");
    await expectRestoredBaseline();
  });

  it("does not treat a renamed implementation declaration as runtime evidence", async () => {
    const baseline = freshInventory();
    const id = "detector:app-router";
    const planted = withProducer(baseline, id, (row) => ({
      ...row,
      implementations: row.implementations.map((item, index) => index === 0
        ? { ...item, symbol: "removedAppRouterProducer" }
        : item),
    }));
    expect((await validateEffectivenessInventory(planted)).some((problem) => problem.includes("removedAppRouterProducer") && problem.includes("live route"))).toBe(false);
    expect(producer(planted, id).executionReceiptIds).toEqual([]);
    await expectRestoredBaseline();
  });

  it("fails a deleted semantic route receipt and passes when it is restored", async () => {
    const baseline = freshInventory();
    const id = "detector:app-router";
    const planted = withProducer(baseline, id, (row) => ({
      ...row,
      routeIds: row.routeIds.slice(1),
    }));
    expect(await validateEffectivenessInventory(planted)).toContain(
      `${id}: producer route ids do not close on the semantic route graph`,
    );
    await expectRestoredBaseline();
  });

  it("fails a stale exemption after a real venue is assigned and passes when restored", async () => {
    const baseline = freshInventory();
    const id = "detector:hook-deps";
    expect(producer(baseline, id).venueIds).toEqual([]);
    expect(producer(baseline, id).findingFamilies[0]!.exemptionId).toEqual(expect.any(String));
    const planted = withProducer(baseline, id, (row) => ({
      ...row,
      venueIds: ["validate-precision"],
      findingFamilies: row.findingFamilies.map((family, index) => index === 0
        ? { ...family, venueIds: ["validate-precision"] }
        : family),
    }));
    const family = producer(baseline, id).findingFamilies[0]!;
    expect(await validateEffectivenessInventory(planted)).toContain(
      `${family.id}: stale exemption ${family.exemptionId} remains after a scored venue was assigned`,
    );
    await expectRestoredBaseline();
  });

  it("fails scored-family and exemption pair loss in either receipt direction", async () => {
    const baseline = freshInventory();
    const venue = baseline.venues.find((row) => row.coveredFamilyIds.length > 0)!;
    const scoredFamily = venue.coveredFamilyIds[0]!;
    const missingVenuePair: EffectivenessInventory = {
      ...baseline,
      venues: baseline.venues.map((row) => row.id === venue.id
        ? { ...row, coveredFamilyIds: row.coveredFamilyIds.slice(1) }
        : row),
    };
    expect(await validateEffectivenessInventory(missingVenuePair)).toContain("scored family/venue pair sets do not conserve exactly");

    const exemption = baseline.exemptions.find((row) => row.applicableFamilyIds.length > 0)!;
    const exemptFamily = exemption.applicableFamilyIds[0]!;
    const missingExemptionPair: EffectivenessInventory = {
      ...baseline,
      exemptions: baseline.exemptions.map((row) => row.id === exemption.id
        ? { ...row, applicableFamilyIds: row.applicableFamilyIds.filter((id) => id !== exemptFamily) }
        : row),
    };
    expect(await validateEffectivenessInventory(missingExemptionPair)).toContain("exempt family pair sets do not conserve exactly");
    expect(scoredFamily).not.toBe(exemptFamily);
    await expectRestoredBaseline();
  });

  it("rejects correlated deletion of venue calls and their family-binding copies", async () => {
    const baseline = freshInventory();
    const intactBytes = serializeEffectivenessInventory(baseline);
    const removedVenueReferences = baseline.venues.reduce((sum, venue) => sum + venue.callReceiptIds.length, 0);
    const removedBindingReferences = baseline.receipt.familyCoverage
      .flatMap((receipt) => receipt.scoredBindings)
      .reduce((sum, binding) => sum + binding.callReceiptIds.length, 0);
    expect(removedVenueReferences).toBeGreaterThan(0);
    expect(removedBindingReferences).toBeGreaterThan(0);

    const planted: EffectivenessInventory = {
      ...baseline,
      venues: baseline.venues.map((venue) => ({ ...venue, callReceiptIds: [] })),
      receipt: {
        ...baseline.receipt,
        familyCoverage: baseline.receipt.familyCoverage.map((receipt) => ({
          ...receipt,
          scoredBindings: receipt.scoredBindings.map((binding) => ({ ...binding, callReceiptIds: [] })),
        })),
      },
    };
    const problems = await validateEffectivenessInventory(planted);
    expect(problems.filter((problem) => problem.includes("static source reachability call receipts do not close"))).toHaveLength(baseline.venues.length);
    expect(problems.some((problem) => problem.includes("scorer call path does not close"))).toBe(false);
    expect(problems.every((problem) => problem.includes("runtime client delivery requires producer execution receipts"))).toBe(true);

    expect(await validateEffectivenessInventory(baseline)).toEqual([]);
    expect(serializeEffectivenessInventory(baseline)).toBe(intactBytes);
  });

  it.each([
    ["import", 'import "./unobserved-boundary/new-worker.js";\n'],
    ["Node command", 'import { spawnSync } from "node:child_process";\nspawnSync("node", ["--import", "tsx", "src/cli/unobserved-boundary/new-worker.ts"]);\n'],
    ["package script", 'import { spawnSync } from "node:child_process";\nspawnSync("pnpm", ["run", "boundary-worker"]);\n'],
  ])("invalidates source-derived venue evidence when an unresolved %s target appears", async (_kind, caller) => {
    const root = mkdtempSync(join(tmpdir(), "harvey-effectiveness-source-boundary-"));
    try {
      cpSync(join(REPO_ROOT, "src"), join(root, "src"), { recursive: true });
      cpSync(join(REPO_ROOT, "package.json"), join(root, "package.json"));
      const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { packageManager: string; scripts: Record<string, string> };
      manifest.scripts["boundary-worker"] = "node --import tsx src/cli/unobserved-boundary/new-worker.ts";
      writeFileSync(join(root, "package.json"), JSON.stringify(manifest));
      symlinkSync(join(REPO_ROOT, "node_modules"), join(root, "node_modules"), "dir");
      const absentDirectory = join(root, "src", "cli", "unobserved-boundary");
      mkdirSync(absentDirectory);
      const gate = {
        id: "validate-boundary-census",
        script: "validate:boundary-census",
        measures: "source-cache invalidation",
        cadence: { kind: "verify" as const, description: "bounded source-cache invalidation proof" },
      };
      writeFileSync(join(root, "src", "cli", `${gate.id}.ts`), caller);
      const baseline = freshInventory();
      const inventory: EffectivenessInventory = {
        ...baseline,
        venues: [{
          ...baseline.venues[0]!,
          id: gate.id,
          gateId: gate.id,
          rootId: `src/cli/${gate.id}.ts`,
          command: `pnpm ${gate.script}`,
          cadence: gate.cadence,
          callReceiptIds: [],
        }],
      };
      const sourceProblems = async (): Promise<string[]> => (await validateEffectivenessInventory(inventory, {
        root,
        scoredGates: [gate],
      })).filter((problem) => problem.includes("static source reachability call receipts do not close"));

      expect(await sourceProblems()).toEqual([]);
      writeFileSync(
        join(absentDirectory, "new-worker.ts"),
        'import { detectHookDepFindings } from "../../detectors/hook-deps.js";\ndetectHookDepFindings([]);\n',
      );
      expect(await sourceProblems()).toEqual([
        expect.stringContaining("validate-boundary-census: static source reachability call receipts do not close"),
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  // The temporary-root requests above replace the production cache. Exercise the
  // real default-root rebuild in the same process instead of concealing it.
  coldSourceValidation("cold source validation after temporary-root cache replacement");

  it("fails an incomplete structured exemption, and one that contradicts its claim or a gate's cadence, and passes when restored", async () => {
    const baseline = freshInventory();
    const id = "exemption:unscored:m2:graphql";
    const planted: EffectivenessInventory = {
      ...baseline,
      exemptions: baseline.exemptions.map((row) => row.id === id ? { ...row, owner: "", cadence: "verify" as const, reason: "validate-connected is the named scorer and has cadence none." } : row),
    };
    const problems = await validateEffectivenessInventory(planted);
    expect(problems).toContain(`${id}: exemption metadata is incomplete`);
    expect(problems).toContain(`${id}: exemption cadence verify does not follow from its claim unscored`);
    expect(problems.join("\n")).toContain(`${id}: says validate-connected has no cadence, and it has one`);
    await expectRestoredBaseline();
  });

  it("fails a wrongly classified synthesizer and passes when it is restored", async () => {
    const baseline = freshInventory();
    const id = "synthesizer:m2-apply-verify-results";
    const planted = withProducer(baseline, id, (row) => ({
      ...row,
      populationClass: "true-finding-producer",
    }));
    expect(await validateEffectivenessInventory(planted)).toContain(
      `${id}: synthesizer implementation is wrongly classified as true-finding-producer`,
    );
    await expectRestoredBaseline();
  });
});

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { GroupCpuMeter } from "./process-group-cpu.js";
import { signalOwnedGroup } from "./process-group-signal.js";

export interface GuardCommandResult {
  command: string[];
  startedAt: string;
  firstByteAt: string | null;
  finishedAt: string;
  elapsedMs: number;
  fromFirstByteMs: number | null;
  maxParentBlockMs: number;
  exitCode: number | null;
  signal: string | null;
  state: "exited" | "timed-out" | "aborted" | "spawn-error" | "output-limited";
  /** Which bound ended a `timed-out` group; null for every other state. */
  boundReached: "wall-deadline" | "cpu-budget" | "cpu-stall" | "wall-ceiling" | null;
  /** The CPU bound's record; null without `cpuBound`. */
  cpu: GuardCpuRecord | null;
  terminationAcknowledged: boolean;
  error: string | null;
  stdout: GuardOutput;
  stderr: GuardOutput;
}

interface GuardCpuRecord {
  budgetMs: number;
  stallMs: number;
  wallCeilingMs: number;
  /** CPU the meter read while the group was live: a lower bound (process-group-cpu.ts). */
  usedMs: number;
  /** A sample that failed, or that did not see the group at all, is `sampler-unavailable`: it is
   * evidence of nothing, so it never counts toward a stall (#1734). */
  samples: { read: number; "sampler-unavailable": number };
  lastSamplerError: string | null;
}

interface GuardOutput {
  path: string;
  /** Digest and tail describe only the retained prefix when complete is false. */
  sha256: string;
  bytes: number;
  retainedBytes: number;
  truncatedBytes: number;
  complete: boolean;
  tail: string;
}

const TAIL_BYTES = 16 * 1024;
const HEARTBEAT_MS = 50;
const CPU_SAMPLE_MS = 250;
// #1734: the default wall ceiling of a CPU-bounded group, as a multiple of its CPU budget. It is the
// one bound that does read host load, so it is set far past what load does to a child that is making
// progress: the policy child needs ~1 s of its 10 s CPU budget (scan-scope.ts) and gets 100 s of wall.
const WALL_CEILING_PER_CPU_BUDGET = 10;

/** All potentially long work runs outside the caller's event loop. Deadlines cover silent
 * children and terminate abandoned Vitest workers through their process groups. */
export async function runGuardCommand(options: {
  command: string[];
  cwd: string;
  bundleDir: string;
  outputPrefix: string;
  /** Wall-clock deadline. Required unless `cpuBound` replaces it. */
  timeoutMs?: number;
  /**
   * Bound the owned group by its own CPU instead of wall time (#1497): terminate it once it has used
   * `budgetMs` of CPU, or once two reads of its CPU `stallMs` apart show no advance (blocked on
   * something that never answers, such as a FIFO). A child starved by a busy host keeps advancing,
   * only more slowly, so it is never cut off for the host's load. A sample that could not be taken is
   * not a read and proves no stall (#1734). `wallCeilingMs` (default 10x `budgetMs`) ends a group that
   * trickles CPU forever, or whose every CPU sample fails. Supplying this disarms the wall deadline.
   */
  cpuBound?: { budgetMs: number; stallMs: number; wallCeilingMs?: number };
  killGraceMs: number;
  signal?: AbortSignal;
  onFirstByte?: () => void;
  /** When supplied, this is the entire child environment, not an inherited overlay. */
  env?: NodeJS.ProcessEnv;
  /** Combined stdout/stderr retained-byte cap. Overflow terminates the owned group. */
  maxOutputBytes?: number;
  /** Undefined ignores stdin, null keeps it open, and a string sends those exact bytes then EOF. */
  stdin?: string | null;
}): Promise<GuardCommandResult> {
  const { command, cwd, bundleDir, outputPrefix, timeoutMs, cpuBound, killGraceMs, signal } = options;
  const positive = (value: number | undefined): boolean => value !== undefined && Number.isFinite(value) && value > 0;
  const bounded = cpuBound === undefined ? positive(timeoutMs)
    : timeoutMs === undefined && positive(cpuBound.budgetMs) && positive(cpuBound.stallMs) && (cpuBound.wallCeilingMs === undefined || positive(cpuBound.wallCeilingMs));
  if (!command[0] || !bounded || !positive(killGraceMs)) throw new Error("guard command requires a command and finite positive time bounds (a wall deadline or a CPU bound, not both)");
  if (options.maxOutputBytes !== undefined && (!Number.isSafeInteger(options.maxOutputBytes) || options.maxOutputBytes <= 0)) throw new Error("guard command output limit must be a positive safe integer");
  if (process.platform === "win32") throw new Error("guard mutation process-group isolation requires Linux or macOS");
  await mkdir(dirname(join(bundleDir, outputPrefix)), { recursive: true });
  const outputs = ["stdout", "stderr"].map((name) => {
    const path = `${outputPrefix}.${name}.log`;
    const stream = createWriteStream(join(bundleDir, path), { flags: "wx" });
    const hash = createHash("sha256");
    return { path, stream, hash, bytes: 0, retainedBytes: 0, failed: false, tail: Buffer.alloc(0) };
  });
  const startedAt = new Date().toISOString();
  const started = performance.now();
  let firstByteAt: string | null = null;
  let firstByte: number | null = null;
  let lastTick = started;
  let maxParentBlockMs = 0;
  let state: GuardCommandResult["state"] = "exited";
  let boundReached: GuardCommandResult["boundReached"] = null;
  let error: string | null = null;
  let acknowledged = true;
  let retainedBytes = 0;
  let outputLimited = false;
  const sample = () => {
    const now = performance.now();
    if (firstByte !== null) maxParentBlockMs = Math.max(maxParentBlockMs, now - lastTick - HEARTBEAT_MS);
    lastTick = now;
  };
  const heartbeat = setInterval(sample, HEARTBEAT_MS);
  const child = spawn(command[0], command.slice(1), {
    cwd, detached: true, stdio: [options.stdin === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    // Dependencies are already installed and linked into private cache directories. Never let
    // pnpm's opportunistic verifier rewrite the shared installed package store.
    env: options.env ?? { ...process.env, pnpm_config_verify_deps_before_run: "false" },
  });
  let forceTimer: NodeJS.Timeout | undefined;
  let acknowledgmentTimer: NodeJS.Timeout | undefined;
  const killGroup = async (kind: NodeJS.Signals): Promise<void> => {
    if (!child.pid) return;
    try { await signalOwnedGroup(child.pid, kind); } catch (cause) { error ??= `process-group ${kind}: ${String(cause)}`; }
  };
  let resolveClose!: (result: { code: number | null; signal: string | null }) => void;
  const closed = new Promise<{ code: number | null; signal: string | null }>((done) => { resolveClose = done; });
  const terminate = (reason: "timed-out" | "aborted" | "output-limited") => {
    if (state !== "exited") return;
    state = reason;
    void killGroup("SIGTERM");
    forceTimer = setTimeout(() => void killGroup("SIGKILL"), killGraceMs);
    acknowledgmentTimer = setTimeout(() => {
      acknowledged = false;
      error ??= "process group did not acknowledge termination before the cleanup deadline";
      child.stdout!.destroy(); child.stderr!.destroy(); child.unref();
      resolveClose({ code: null, signal: null });
    }, killGraceMs + 1_000);
  };
  const deadline = timeoutMs === undefined ? undefined : setTimeout(() => { boundReached = "wall-deadline"; terminate("timed-out"); }, timeoutMs);
  let cpuSampler: NodeJS.Timeout | undefined;
  let cpu: GuardCpuRecord | null = null;
  if (cpuBound !== undefined && child.pid !== undefined) {
    const record: GuardCpuRecord = cpu = {
      budgetMs: cpuBound.budgetMs, stallMs: cpuBound.stallMs, wallCeilingMs: cpuBound.wallCeilingMs ?? WALL_CEILING_PER_CPU_BUDGET * cpuBound.budgetMs,
      usedMs: 0, samples: { read: 0, "sampler-unavailable": 0 }, lastSamplerError: null,
    };
    const meter = new GroupCpuMeter(child.pid);
    // When a read last saw the group's CPU advance (spawn, before the first read). A stall is the
    // span from there to a later read that saw no advance: the counters are cumulative, so two reads
    // bracket every unit a live member used between them, however many samples failed in between.
    let progressAt = started;
    let samplingSince: number | null = null;
    const end = (bound: "cpu-budget" | "cpu-stall" | "wall-ceiling", why: string) => {
      const unavailable = record.samples["sampler-unavailable"];
      const inFlight = samplingSince === null ? "" : `; a CPU sample has been in flight for ${Math.round(performance.now() - samplingSince)}ms`;
      error ??= `${bound}: ${why}${unavailable === 0 ? "" : `; ${unavailable} CPU sample(s) sampler-unavailable, last: ${record.lastSamplerError}`}${inFlight}`;
      boundReached = bound;
      terminate("timed-out");
    };
    cpuSampler = setInterval(() => {
      if (state !== "exited") return;
      // Judged on every tick, so a sampler that hangs or keeps failing still meets this bound.
      const wallMs = performance.now() - started;
      if (wallMs >= record.wallCeilingMs) {
        end("wall-ceiling", `process group ran ${Math.round(wallMs)}ms of wall time, past its ${record.wallCeilingMs}ms ceiling, having used ${record.usedMs}ms of its ${cpuBound.budgetMs}ms CPU budget`);
        return;
      }
      if (samplingSince !== null) return;
      samplingSince = performance.now();
      meter.advance().then((gained) => {
        samplingSince = null;
        const readAt = performance.now();
        if (meter.members === 0) {
          // The leader is live until "close", so a sample without it did not see the group.
          record.samples["sampler-unavailable"]++;
          record.lastSamplerError = "the sample listed no member of the process group";
          return;
        }
        record.samples.read++;
        record.usedMs = meter.total;
        if (gained > 0) progressAt = readAt;
        if (state !== "exited") return;
        if (meter.total >= cpuBound.budgetMs) end("cpu-budget", `process group used its ${cpuBound.budgetMs}ms CPU budget`);
        else if (readAt - progressAt >= cpuBound.stallMs) end("cpu-stall", `process group made no CPU progress for ${Math.round(readAt - progressAt)}ms (stall bound ${cpuBound.stallMs}ms)`);
      }, (cause: unknown) => {
        samplingSince = null;
        record.samples["sampler-unavailable"]++;
        record.lastSamplerError = String(cause);
      });
    }, CPU_SAMPLE_MS);
  }
  const abort = () => terminate("aborted");
  signal?.addEventListener("abort", abort, { once: true });
  child.stdin?.on("error", (cause: NodeJS.ErrnoException) => {
    // A command may reject its arguments before consuming stdin; retain its native exit result.
    if (cause.code !== "EPIPE") { error ??= `stdin: ${cause.message}`; terminate("aborted"); }
  });
  if (options.stdin !== null) child.stdin?.end(options.stdin);
  for (const [index, stream] of [child.stdout!, child.stderr!].entries()) {
    const output = outputs[index]!;
    stream.on("data", (chunk: Buffer) => {
      if (firstByte === null) {
        firstByte = performance.now(); firstByteAt = new Date().toISOString(); lastTick = firstByte;
        options.onFirstByte?.();
      }
      output.bytes += chunk.length;
      const available = options.maxOutputBytes === undefined ? chunk.length : Math.max(0, options.maxOutputBytes - retainedBytes);
      const retained = chunk.subarray(0, available);
      retainedBytes += retained.length; output.retainedBytes += retained.length;
      output.hash.update(retained);
      output.tail = Buffer.concat([output.tail, retained]).subarray(-TAIL_BYTES);
      if (retained.length < chunk.length) {
        outputLimited = true;
        error ??= `command output exceeded the combined ${options.maxOutputBytes}-byte limit; only the retained prefix is available`;
        terminate("output-limited");
      }
      if (retained.length && !output.stream.write(retained)) {
        stream.pause(); output.stream.once("drain", () => stream.resume());
      }
    });
    output.stream.on("error", (cause) => { output.failed = true; error ??= `cannot retain ${output.path}: ${cause.message}`; terminate("aborted"); stream.resume(); });
  }
  child.once("error", (cause) => { state = "spawn-error"; error ??= cause.message; });
  child.once("close", (code, endingSignal) => resolveClose({ code, signal: endingSignal }));
  if (signal?.aborted) abort();
  const terminal = await closed;
  clearInterval(cpuSampler);
  // Even a normally exiting group leader must not leave background descendants behind.
  await killGroup("SIGKILL");
  clearTimeout(deadline); clearTimeout(forceTimer); clearTimeout(acknowledgmentTimer);
  signal?.removeEventListener("abort", abort);
  await Promise.all(outputs.map(({ stream }) => new Promise<void>((done) => {
    if (stream.destroyed) { done(); return; }
    stream.once("error", () => done()); stream.end(done);
  })));
  // Let the timer observe a block ending in the final output/close callback.
  await new Promise<void>((done) => setTimeout(done, HEARTBEAT_MS));
  sample(); clearInterval(heartbeat);
  const finished = performance.now();
  const outputReceipt = (output: typeof outputs[number]): GuardOutput => ({
    path: output.path, sha256: output.hash.digest("hex"), bytes: output.bytes,
    retainedBytes: output.retainedBytes, truncatedBytes: output.bytes - output.retainedBytes,
    complete: !outputLimited && acknowledged && !output.failed, tail: output.tail.toString("utf8"),
  });
  return {
    command, startedAt, firstByteAt, finishedAt: new Date().toISOString(),
    elapsedMs: finished - started, fromFirstByteMs: firstByte === null ? null : finished - firstByte,
    maxParentBlockMs: Math.max(0, maxParentBlockMs), exitCode: terminal.code, signal: terminal.signal,
    state, boundReached, cpu, terminationAcknowledged: acknowledged, error,
    stdout: outputReceipt(outputs[0]!), stderr: outputReceipt(outputs[1]!),
  };
}

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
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
  terminationAcknowledged: boolean;
  error: string | null;
  stdout: GuardOutput;
  stderr: GuardOutput;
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

/** All potentially long work runs outside the caller's event loop. Deadlines cover silent
 * children and terminate abandoned Vitest workers through their process groups. */
export async function runGuardCommand(options: {
  command: string[];
  cwd: string;
  bundleDir: string;
  outputPrefix: string;
  timeoutMs: number;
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
  const { command, cwd, bundleDir, outputPrefix, timeoutMs, killGraceMs, signal } = options;
  if (!command[0] || !Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isFinite(killGraceMs) || killGraceMs <= 0) throw new Error("guard command requires a command and finite positive time bounds");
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
  const deadline = setTimeout(() => terminate("timed-out"), timeoutMs);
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
    state, terminationAcknowledged: acknowledged, error,
    stdout: outputReceipt(outputs[0]!), stderr: outputReceipt(outputs[1]!),
  };
}

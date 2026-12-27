// M8 Journey Coverage — bounded native runner for one admitted task (GitLab #1159).
//
// One detached process group per task, a hard deadline that escalates SIGTERM -> SIGKILL through
// signalOwnedGroup (which knows the macOS EPERM-while-exiting shape), and complete stdout/stderr
// capture up to a byte budget with the overflow disclosed rather than dropped silently. It owns no
// network boundary and proves nothing about descendants outside the group it signals; the artifact says so.
import { spawn } from "node:child_process";
import { clientChildEnv } from "./client-child-env.js";
import type { JourneySpawnRequest } from "./journey-run-admission.js";
import { watchOwnedGroup } from "./owned-group-watch.js";
import { signalOwnedGroup } from "./process-group-signal.js";

interface BoundedSpawnOptions {
  timeoutMs: number;
  killGraceMs: number;
  /** Bytes retained per stream before the capture switches to head + tail with the gap counted. */
  retainBytes: number;
}

export interface CapturedStream {
  head: Buffer;
  tail: Buffer;
  totalBytes: number;
  truncated: boolean;
}

export interface BoundedSpawnObservation {
  state: "exited" | "signaled" | "timed-out" | "spawn-failed";
  pid: number | null;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  errorCode?: string;
  startedAt: string;
  spawnedAt: string | null;
  firstByteAt: string | null;
  endedAt: string;
  durationMs: number;
  fromFirstByteMs: number | null;
  stdout: CapturedStream;
  stderr: CapturedStream;
  termination: { reason: "deadline" | null; attempts: { at: string; signal: "SIGTERM" | "SIGKILL"; status: "signalled" | "gone" | "failed" }[] };
}

const TAIL_BYTES = 256 * 1024;

class StreamCapture {
  private chunks: Buffer[] = [];
  private retained = 0;
  private tailChunks: Buffer[] = [];
  private tailBytes = 0;
  totalBytes = 0;
  truncated = false;

  constructor(private readonly retainBytes: number) {}

  write(chunk: Buffer): void {
    this.totalBytes += chunk.length;
    if (!this.truncated) {
      const room = this.retainBytes - this.retained;
      if (chunk.length <= room) { this.chunks.push(chunk); this.retained += chunk.length; return; }
      if (room > 0) { this.chunks.push(chunk.subarray(0, room)); this.retained += room; }
      this.truncated = true;
      chunk = chunk.subarray(room);
    }
    this.tailChunks.push(chunk);
    this.tailBytes += chunk.length;
    while (this.tailBytes > TAIL_BYTES && this.tailChunks.length > 0) {
      const first = this.tailChunks[0]!;
      const excess = this.tailBytes - TAIL_BYTES;
      if (first.length <= excess) { this.tailChunks.shift(); this.tailBytes -= first.length; }
      else { this.tailChunks[0] = first.subarray(excess); this.tailBytes -= excess; }
    }
  }

  finish(): CapturedStream {
    return { head: Buffer.concat(this.chunks), tail: Buffer.concat(this.tailChunks), totalBytes: this.totalBytes, truncated: this.truncated };
  }
}

function timestamp(): string {
  return new Date().toISOString();
}

export function spawnBoundedJourneyTask(request: JourneySpawnRequest, options: BoundedSpawnOptions): Promise<BoundedSpawnObservation> {
  if (!Number.isSafeInteger(options.timeoutMs) || options.timeoutMs < 1 || !Number.isSafeInteger(options.killGraceMs) || options.killGraceMs < 1 || !Number.isSafeInteger(options.retainBytes) || options.retainBytes < 1) {
    throw new Error("Bounded journey spawn requires positive integer timeout, kill grace and retain budget.");
  }
  return new Promise((resolve) => {
    const started = performance.now();
    const startedAt = timestamp();
    const stdout = new StreamCapture(options.retainBytes);
    const stderr = new StreamCapture(options.retainBytes);
    const attempts: BoundedSpawnObservation["termination"]["attempts"] = [];
    let firstByte: number | null = null;
    let firstByteAt: string | null = null;
    let timedOut = false;
    let errorCode: string | undefined;
    let settled = false;
    let killTimer: NodeJS.Timeout | undefined;
    let child: ReturnType<typeof spawn>;
    try {
      // GitLab #2350: admission built the suite's whole environment from its own allowlist, so nothing more is inherited.
      // Its lever is the authorization's approved names, so HARVEY_CLIENT_ENV_PASSTHROUGH does not apply here.
      child = spawn(request.bin, [...request.args], { cwd: request.cwd, env: clientChildEnv({}, request.env), detached: true, shell: false, stdio: ["ignore", "pipe", "pipe"] });
    } catch (error) {
      const endedAt = timestamp();
      resolve({
        state: "spawn-failed", pid: null, exitCode: null, signal: null, errorCode: (error as NodeJS.ErrnoException).code ?? "ESPAWN",
        startedAt, spawnedAt: null, firstByteAt: null, endedAt, durationMs: performance.now() - started, fromFirstByteMs: null,
        stdout: stdout.finish(), stderr: stderr.finish(), termination: { reason: null, attempts },
      });
      return;
    }
    const spawnedAt = child.pid === undefined ? null : timestamp();
    // GitLab #2968: the task's group is killed if this process ends while the task runs.
    const releaseWatch = watchOwnedGroup(child);
    const observe = (): void => {
      if (firstByte !== null) return;
      firstByte = performance.now();
      firstByteAt = timestamp();
    };
    child.stdout?.on("data", (chunk: Buffer) => { observe(); stdout.write(chunk); });
    child.stderr?.on("data", (chunk: Buffer) => { observe(); stderr.write(chunk); });
    const signalGroup = async (signal: "SIGTERM" | "SIGKILL"): Promise<void> => {
      const at = timestamp();
      if (child.pid === undefined) { attempts.push({ at, signal, status: "failed" }); return; }
      try {
        const status = await signalOwnedGroup(child.pid, signal);
        attempts.push({ at, signal, status });
      } catch {
        attempts.push({ at, signal, status: "failed" });
        try { child.kill(signal); } catch { /* the leader is already gone; close will settle */ }
      }
    };
    const deadline = setTimeout(() => {
      timedOut = true;
      void signalGroup("SIGTERM").then(() => {
        killTimer = setTimeout(() => { if (!settled) void signalGroup("SIGKILL"); }, options.killGraceMs);
      });
    }, options.timeoutMs);
    child.once("error", (error) => {
      errorCode = (error as NodeJS.ErrnoException).code ?? "ESPAWN";
      if (child.pid === undefined) {
        // No process exists, so no `close` follows; settle from here.
        clearTimeout(deadline);
        releaseWatch();
        settled = true;
        resolve({
          state: "spawn-failed", pid: null, exitCode: null, signal: null, errorCode,
          startedAt, spawnedAt: null, firstByteAt: null, endedAt: timestamp(), durationMs: performance.now() - started, fromFirstByteMs: null,
          stdout: stdout.finish(), stderr: stderr.finish(), termination: { reason: null, attempts },
        });
      }
    });
    child.once("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      if (killTimer) clearTimeout(killTimer);
      releaseWatch();
      const ended = performance.now();
      const state: BoundedSpawnObservation["state"] = timedOut ? "timed-out" : signal ? "signaled" : code === null ? "spawn-failed" : "exited";
      resolve({
        state, pid: child.pid ?? null, exitCode: code, signal, ...(state === "spawn-failed" && errorCode ? { errorCode } : {}),
        startedAt, spawnedAt, firstByteAt, endedAt: timestamp(), durationMs: ended - started,
        fromFirstByteMs: firstByte === null ? null : ended - firstByte,
        stdout: stdout.finish(), stderr: stderr.finish(),
        termination: { reason: timedOut ? "deadline" : null, attempts },
      });
    });
  });
}

/** Render a captured stream for the retained log, naming the omitted span instead of hiding it. */
export function renderCapturedStream(stream: CapturedStream): Buffer {
  if (!stream.truncated) return stream.head;
  const omitted = stream.totalBytes - stream.head.length - stream.tail.length;
  return Buffer.concat([stream.head, Buffer.from(`\n[harvey: ${omitted} byte(s) omitted between head and tail; total ${stream.totalBytes}]\n`), stream.tail]);
}

// The ONE real implementation of RunContext.exec — how a probe shells out to its module's CLI.
//
// #1109: it lived twice, copy-pasted into src/cli/run-audit.ts and src/cli/validate-conservation.ts,
// and the copies drifted the moment one of them learned to keep stderr: the orchestrator handed M4
// and M5 their scope counts while the conservation gate — running the same probes over the same
// fixture — did not, so the gate failed on a difference between two spellings of "run the tool".
// A probe's view of the outside world has to be identical in both, so there is one of these.
//
// Await both child streams: quality-scan prints the jscpd/knip scope counts M4 and M5 need on
// stderr, and the event loop must remain available while a module CLI runs. Keep stderr separate
// from `output`: M4/M5 parse stdout as bare Finding[] JSON, so merging the streams would break it.

import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import type { RunContext } from "./audit-runner.js";
import {
  commandReceiptSucceeded,
  createCommandExecutionReceipt,
  type CommandExecutionReceipt,
  type CommandTerminalState,
} from "./producer-execution-receipt.js";
import { signalOwnedGroup, waitForGroupGone } from "./process-group-signal.js";
import { socketSafeTmpdir } from "./socket-safe-tmpdir.js";

type ProbeExecOptions = NonNullable<Parameters<RunContext["exec"]>[2]>;

// Match spawnSync's default combined output budget without retaining an unbounded stream. A probe
// whose child's REPORT can outgrow this has that child write the report to a file instead (#1593:
// quick-scan's M1 report passed 1 MiB on targets/calibration); the cap bounds what is held in memory.
export const MAX_OUTPUT_BYTES = 1024 * 1024;
const KILL_GRACE_MS = 500;
const STREAM_CLOSE_GRACE_MS = 500;
// After a deadline the owned group is signalled again until the kernel says no member is left, for at most this long.
const GROUP_REAP_BOUND_MS = 2_000;

// GitLab#2604 (review 123-R1-1, 123-S1-1): a group started detached is no longer in the terminal's foreground
// group, so Ctrl-C, a hang-up or a kill of the audit's group no longer reaches it, and its deadline timer dies with
// the parent. While any owned group is live, these handlers pass the signal to every one, kill what is left after the
// grace, and re-raise the signal with its default action so the parent's exit status is unchanged; an `exit` hook kills
// what is left synchronously. src/grouped-spawn.ts runInOwnGroup does the same for a child that needs no captured
// streams; probeExec's child is read through its own pipes, so the registry lives here.
const FORWARDED_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
const ownedGroups = new Set<number>();
let forwarding: { handlers: [NodeJS.Signals, () => void][]; onExit: () => void } | undefined;

function killOwnedGroups(signal: NodeJS.Signals): void {
  for (const pgid of ownedGroups) {
    try { process.kill(-pgid, signal); } catch { /* the group is already gone */ }
  }
}

function removeForwarding(): void {
  if (!forwarding) return;
  for (const [signal, handler] of forwarding.handlers) process.off(signal, handler);
  process.off("exit", forwarding.onExit);
  forwarding = undefined;
}

function forwardInterrupt(signal: NodeJS.Signals): void {
  killOwnedGroups(signal);
  const groups = [...ownedGroups];
  void Promise.all(groups.map((pgid) => waitForGroupGone(pgid, KILL_GRACE_MS).catch(() => "timeout"))).then(() => {
    killOwnedGroups("SIGKILL");
    removeForwarding();
    // Another listener decides for itself; with none, the default action ends this process as the signal would have.
    if (process.listenerCount(signal) === 0) process.kill(process.pid, signal);
  });
}

function registerOwnedGroup(pgid: number): void {
  ownedGroups.add(pgid);
  if (forwarding) return;
  const handlers = FORWARDED_SIGNALS.map((signal): [NodeJS.Signals, () => void] => [signal, () => forwardInterrupt(signal)]);
  const onExit = () => killOwnedGroups("SIGKILL");
  for (const [signal, handler] of handlers) process.on(signal, handler);
  process.on("exit", onExit);
  forwarding = { handlers, onExit };
}

function releaseOwnedGroup(pgid: number): void {
  ownedGroups.delete(pgid);
  if (ownedGroups.size === 0) removeForwarding();
}

type OutputCompleteness = { stdout: "complete" | "truncated" | "unknown"; stderr: "complete" | "truncated" | "unknown" };

interface ChildResult {
  stdout: Buffer;
  stderr: Buffer;
  status: number | null;
  signal: NodeJS.Signals | null;
  error?: NodeJS.ErrnoException;
  completeness: OutputCompleteness;
}

function terminalState(result: ChildResult): CommandTerminalState {
  if (result.error?.code === "ETIMEDOUT") return "timed-out";
  if (result.error?.code === "ENOBUFS") return "output-limit-exceeded";
  if (result.error) return "spawn-failed";
  if (typeof result.status === "number") return "exited";
  if (result.signal) return "signaled";
  return "unknown-exit";
}

function executeChild(command: string, argv: string[], options: ProbeExecOptions): Promise<ChildResult> {
  if (options.timeoutMs !== undefined && (!Number.isInteger(options.timeoutMs) || options.timeoutMs < 1)) {
    return Promise.reject(new RangeError("command timeoutMs must be a positive integer"));
  }
  return new Promise((resolve, reject) => {
    const began = performance.now();
    // GitLab#2604: a child run under a deadline leads its own process group, so the deadline can end every
    // descendant it started (pnpm, then node, then anything node started) and not only the direct child.
    // Without a deadline the child stays in the caller's group, as before.
    const ownGroup = options.timeoutMs !== undefined;
    const child = spawn(command, argv, {
      stdio: ["ignore", "pipe", "pipe"],
      detached: ownGroup,
      cwd: options.cwd,
      // Overlay per-project credentials without changing the parent or another invocation.
      ...(options.env ? { env: { ...process.env, ...options.env } } : {}),
    });
    if (ownGroup && child.pid !== undefined) registerOwnedGroup(child.pid);
    const chunks: Record<"stdout" | "stderr", Buffer[]> = { stdout: [], stderr: [] };
    const completeness: OutputCompleteness = { stdout: "complete", stderr: "complete" };
    let capturedBytes = 0;
    let outputLimited = false;
    let timedOut = false;
    let error: NodeJS.ErrnoException | undefined;
    let streamError: Error | undefined;
    let deadline: NodeJS.Timeout | undefined;
    let escalation: NodeJS.Timeout | undefined;
    let streamDeadline: NodeJS.Timeout | undefined;

    // Only the group this spawn created: its id is the child's pid, so no process of another run is signalled.
    const signalChild = (signal: NodeJS.Signals) => {
      if (!ownGroup || child.pid === undefined) { child.kill(signal); return; }
      signalOwnedGroup(child.pid, signal).catch(() => { child.kill(signal); });
    };
    const terminate = () => {
      if (escalation) return;
      signalChild("SIGTERM");
      // A handler may ignore SIGTERM or exit zero. Keep the interruption as the outcome and
      // wait for actual process termination; never finalize from the deadline callback alone.
      escalation = setTimeout(() => {
        // The leader may have left on SIGTERM while a descendant ignores it, so an owned group is killed regardless.
        if (ownGroup || (child.exitCode === null && child.signalCode === null)) signalChild("SIGKILL");
        streamDeadline = setTimeout(() => {
          // Descendants can inherit these descriptors after the owned child exits. Closing our
          // read ends bounds cleanup without claiming that an incomplete stream was complete.
          for (const name of ["stdout", "stderr"] as const) {
            if (!child[name].readableEnded) {
              if (completeness[name] === "complete") completeness[name] = "unknown";
              child[name].destroy();
            }
          }
        }, STREAM_CLOSE_GRACE_MS);
      }, KILL_GRACE_MS);
    };

    for (const name of ["stdout", "stderr"] as const) {
      child[name].on("error", (cause: Error) => {
        streamError = new Error(`command ${name} stream failed: ${cause.message}`, { cause });
        completeness[name] = "unknown";
        terminate();
      });
      child[name].on("data", (chunk: Buffer) => {
        const available = Math.max(0, MAX_OUTPUT_BYTES - capturedBytes);
        const retained = chunk.subarray(0, available);
        if (retained.length) {
          chunks[name].push(retained);
          capturedBytes += retained.length;
        }
        if (retained.length < chunk.length) {
          outputLimited = true;
          completeness[name] = "truncated";
          terminate();
        }
      });
    }
    child.on("error", (cause: NodeJS.ErrnoException) => { error = cause; });
    child.once("close", (status, signal) => { void settle(status, signal); });
    const settle = async (status: number | null, signal: NodeJS.Signals | null) => {
      clearTimeout(deadline);
      clearTimeout(escalation);
      clearTimeout(streamDeadline);
      // The leader's close can precede a descendant's exit: re-kill the group until none is left.
      if (ownGroup && child.pid !== undefined && (timedOut || outputLimited)) {
        await waitForGroupGone(child.pid, GROUP_REAP_BOUND_MS, "SIGKILL").catch(() => "timeout");
      }
      if (outputLimited) {
        for (const name of ["stdout", "stderr"] as const) {
          if (completeness[name] === "complete") completeness[name] = "unknown";
        }
      }
      if (ownGroup && child.pid !== undefined) releaseOwnedGroup(child.pid);
      if (streamError) { reject(streamError); return; }
      resolve({
        stdout: Buffer.concat(chunks.stdout),
        stderr: Buffer.concat(chunks.stderr),
        status,
        signal,
        completeness,
        ...(timedOut
          ? { error: Object.assign(new Error(`command timed out after ${options.timeoutMs}ms`), { code: "ETIMEDOUT" }) }
          : outputLimited
            ? { error: Object.assign(new Error("command exceeded the output buffer limit"), { code: "ENOBUFS" }) }
            : error ? { error } : {}),
      });
    };
    const timeoutMs = options.timeoutMs;
    if (timeoutMs !== undefined) {
      const checkDeadline = () => {
        const remaining = timeoutMs - (performance.now() - began);
        if (remaining > 0) deadline = setTimeout(checkDeadline, Math.min(remaining, 2_147_483_647));
        else { timedOut = true; terminate(); }
      };
      checkDeadline();
    }
  });
}

function finalizeReceipt(
  command: string,
  argv: string[],
  opts: ProbeExecOptions,
  startedAt: string,
  finishedAt: string,
  stdout: string | Buffer,
  stderr: string | Buffer,
  state: CommandTerminalState,
  observedStatus: number | null,
  signal: string | null,
  errorCode?: string,
  outputCompleteness?: {
    stdout: "complete" | "truncated" | "unknown";
    stderr: "complete" | "truncated" | "unknown";
  },
): CommandExecutionReceipt {
  const cwd = opts.cwd ?? process.cwd();
  return createCommandExecutionReceipt({
    invocationId: opts.receipt?.invocationId ?? randomUUID(),
    attempt: opts.receipt?.attempt,
    command: { executable: command, argv, cwd },
    target: opts.receipt?.target ?? { identity: "working-directory", value: cwd },
    toolchain: opts.receipt?.toolchain ?? [{ name: command, version: process.version }],
    configuration: opts.receipt?.configuration ?? { identity: "sanitized-argv", value: argv },
    startedAt,
    finishedAt,
    outcome: {
      state,
      exitCode: state === "exited" ? observedStatus : null,
      ...(["timed-out", "output-limit-exceeded"].includes(state) && typeof observedStatus === "number" ? { observedExitCode: observedStatus } : {}),
      signal,
      ...(errorCode ? { errorCode } : {}),
    },
    timeoutPolicy: { timeoutMs: opts.timeoutMs ?? null, killSignal: "SIGTERM" },
    cancellationPolicy: "pre-start-only",
    stdout,
    stderr,
    ...(outputCompleteness ? { outputCompleteness } : {}),
    artifacts: opts.receipt?.artifacts,
    measurements: opts.receipt?.measurements,
    secretValues: opts.receipt?.secretValues,
  });
}

// GitLab #1828: every probe runs through `pnpm <script>` and so through tsx, whose launcher
// socket path overflows under a long TMPDIR. Only the child's launch environment changes; the
// receipt still describes the options the caller gave.
function withSocketSafeTmpdir(options: ProbeExecOptions): ProbeExecOptions {
  const inherited = options.env?.TMPDIR ?? process.env.TMPDIR ?? tmpdir();
  const safe = socketSafeTmpdir(inherited);
  return safe === inherited ? options : { ...options, env: { ...options.env, TMPDIR: safe } };
}

export const probeExec: RunContext["exec"] = async (command, argv, opts) => {
  // Receipt inputs must describe the launched invocation even if its caller changes shared
  // arrays, metadata, or the process cwd while this function yields. Keep only the live signal
  // and clock callback outside the value snapshot; neither belongs in persisted metadata.
  const args = [...argv];
  const { signal, receipt: metadata, ...execution } = opts ?? {};
  const { now: receiptNow, ...receiptValues } = metadata ?? {};
  const options: ProbeExecOptions = {
    ...structuredClone(execution),
    cwd: resolve(execution.cwd ?? process.cwd()),
    ...(signal ? { signal } : {}),
    ...(metadata ? { receipt: { ...structuredClone(receiptValues), ...(receiptNow ? { now: receiptNow } : {}) } } : {}),
  };
  const now = receiptNow ?? (() => new Date().toISOString());
  const startedAt = now();
  if (options.receipt?.policyAllowed === false) {
    const receipt = finalizeReceipt(
      command, args, options, startedAt, now(), "", options.receipt.policyReason ?? "command denied by policy",
      "policy-denied", null, null, "POLICY_DENIED",
    );
    return { ok: false, output: options.receipt.policyReason ?? "command denied by policy", stderr: options.receipt.policyReason ?? "command denied by policy", receipt };
  }
  // Cancellation remains pre-start-only. Yielding does not authorize late aborts to kill a child
  // or relabel the actual exit; callers retain the same cancellation contract.
  if (options.signal?.aborted) {
    const receipt = finalizeReceipt(command, args, options, startedAt, now(), "", "command cancelled before start", "cancelled", null, null, "ABORT_ERR");
    return { ok: false, output: "command cancelled before start", stderr: "command cancelled before start", receipt };
  }
  const r = await executeChild(command, args, withSocketSafeTmpdir(options));
  const stdout = r.stdout.toString("utf8");
  const stderr = r.stderr.toString("utf8");
  const state = terminalState(r);
  const receipt = finalizeReceipt(
    command,
    args,
    options,
    startedAt,
    now(),
    r.stdout,
    r.stderr,
    state,
    r.status,
    r.signal,
    r.error?.code,
    r.completeness,
  );
  // A tool that exits non-zero or is not installed is a real outcome the probe must judge, not an
  // orchestrator crash — hand it back and let the module's probe describe it.
  if (!commandReceiptSucceeded(receipt)) {
    const artifactError = receipt.artifactFailures.map((artifact) => `declared ${artifact.role} artifact ${artifact.reason}: ${artifact.path}`).join("; ");
    return { ok: false, output: [stderr || stdout || r.error?.message || "", artifactError].filter(Boolean).join("\n"), stderr, receipt };
  }
  return { ok: true, output: stdout, stderr, receipt };
};

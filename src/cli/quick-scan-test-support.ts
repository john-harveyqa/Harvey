import { accessSync, constants, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runGuardCommand } from "../guard-mutation-process.js";
import { statSafe } from "../fs-walk.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const CLI = join(REPO_ROOT, "src", "cli", "quick-scan.ts");
export const CALIBRATION = join(REPO_ROOT, "targets", "calibration");

// The real mechanical scan keeps the same binary gate as the original heavy suite.
export const MECHANICAL_BINARIES_PRESENT = ["semgrep", "trufflehog", "gitleaks"].every((name) =>
  (process.env.PATH ?? "").split(delimiter).some((directory) => {
    try {
      const path = join(directory, name);
      accessSync(path, constants.X_OK);
      return statSafe(path)?.isFile() ?? false;
    } catch { return false; }
  }),
);

// #1691: a fixed 110 s spawn-to-close deadline measured host load, not quick-scan. The scan is CPU-bound.
// MEASURED 2026-11-07 on darwin arm64 (semgrep 1.173.0, `quick-scan --dir targets/calibration`):
//   idle (load 1.7-3):     75.0 / 75.4 / 81.7 s wall at 54-57 s user + 8.4-8.8 s system CPU (~65 s);
//   loaded (load 25-54, other sessions' work):
//                          312 / 394 / 295 s wall at 163.9 / 169.6 / 152.2 s CPU (`/usr/bin/time -l`,
//                          user + sys, children included), i.e. up to 2.6x the idle CPU; two more
//                          loaded scans (load 38-60, the verifier) read 161.4 and 164.9 s CPU.
// A one-file target still takes ~25 s (semgrep) and a cold tsx transform cache made no difference (25 s
// cold vs 25 s warm), so the cold-start hypothesis did not hold. Under host load 15-96 the two calibration
// tests took 222-272 s each and passed, which the old deadline would have killed.
// The child is therefore bounded by its own CPU (`cpuBound`, GitLab #1497): a loaded host only slows it,
// while a child blocked on something that never answers makes no CPU progress and is ended.
// The budget is 1.5x the highest loaded figure measured (169.6 s, taken as 170 s); the 1.5 is an ASSUMED
// margin, so the multiple is not a measured limit. The stall window and the wall ceiling are ASSUMED too.
// MEASURED slowest loaded wall: 394 s for one calibration scan (above), and 660.7 s for one TEST, the
// quick-scan.test.ts "never folds a filtered spread" case, at load ~50 (repro log 2026-11-07, which may
// drive more than one child, so it is an upper bound on one child's wall). The 900 s ceiling is therefore
// only ~1.4x the slowest wall seen, a thin margin that a heavier load than 50 could cross; a child that
// does is ended with `wall-ceiling` and its CPU use in the failure message, so the cause is readable.
// The ceiling is the only wall bound and the vitest per-test timeout sits just above it.
const CPU_BUDGET_MS = 255_000;
const CPU_STALL_MS = 90_000;
const WALL_CEILING_MS = 900_000;
/** Per-test timeout for a test that drives the real quick-scan CLI: above the child's wall ceiling so the child's bound fires first. */
export const QUICK_SCAN_TEST_TIMEOUT_MS = WALL_CEILING_MS + 30_000;

/** One owner per test file. Cleanup cancels and reaps children before touching fixtures. */
export function createQuickScanTestHarness(options: { timeoutMs?: number; afterFirstByteMs?: number; killGraceMs?: number; cpuBound?: { budgetMs: number; stallMs: number; wallCeilingMs?: number } } = {}) {
  const dirs: string[] = [];
  const invocations = new Map<AbortController, Promise<unknown>>();
  let cleanupFailure: Error | undefined;
  let cleaning = false;

  async function run(args: string[], onFirstByte?: () => void): Promise<{ stdout: string; stderr: string }> {
    if (cleaning) throw new Error("quick-scan fixture cleanup has already started");
    const outputDir = mkdtempSync(join(tmpdir(), "harvey-quick-child-"));
    dirs.push(outputDir);
    const controller = new AbortController();
    // `afterFirstByteMs` is a deadline that starts when the child first speaks, so it bounds the
    // behaviour under test and not how fast the host cold-starts node. The group is ended through
    // the same abort path as a spawn-to-close timeout; only the reported state differs.
    let afterFirstByteTimer: NodeJS.Timeout | undefined;
    let timedOutAfterFirstByte = false;
    const firstByte = options.afterFirstByteMs === undefined ? onFirstByte : () => {
      afterFirstByteTimer = setTimeout(() => { timedOutAfterFirstByte = true; controller.abort(); }, options.afterFirstByteMs);
      onFirstByte?.();
    };
    const invocation = (async () => {
      // Bounded by the group's CPU progress unless a test names its own wall `timeoutMs`; first-byte
      // callbacks let tests measure responsiveness without conflating it with startup.
      const result = await runGuardCommand({
        command: [process.execPath, "--import", "tsx", ...args], cwd: REPO_ROOT,
        bundleDir: outputDir, outputPrefix: "scan",
        ...(options.timeoutMs === undefined ? { cpuBound: options.cpuBound ?? { budgetMs: CPU_BUDGET_MS, stallMs: CPU_STALL_MS, wallCeilingMs: WALL_CEILING_MS } } : { timeoutMs: options.timeoutMs }),
        killGraceMs: options.killGraceMs ?? 500, signal: controller.signal, onFirstByte: firstByte,
      }).finally(() => clearTimeout(afterFirstByteTimer));
      if (!result.terminationAcknowledged) {
        cleanupFailure = new Error(`quick-scan process group did not acknowledge termination; retained ${outputDir}`);
        throw cleanupFailure;
      }
      if (timedOutAfterFirstByte && result.state === "aborted") {
        throw new Error(`quick-scan timed-out ${options.afterFirstByteMs}ms after its first byte (signal ${result.signal})`);
      }
      if (result.state !== "exited" || result.exitCode !== 0 || result.error) {
        throw new Error(`quick-scan ${result.state} (exit ${result.exitCode}, signal ${result.signal}, bound ${result.boundReached ?? "none"}, ${result.cpu === null ? "no CPU record" : `${result.cpu.usedMs}ms CPU`}): ${result.error ?? ""}\n${result.stderr.tail}`);
      }
      // Decode the complete byte stream once, preserving characters split across pipe chunks.
      return { stdout: readFileSync(join(outputDir, result.stdout.path), "utf8"), stderr: readFileSync(join(outputDir, result.stderr.path), "utf8") };
    })();
    invocations.set(controller, invocation);
    try { return await invocation; } finally { invocations.delete(controller); }
  }

  async function cleanup(): Promise<void> {
    cleaning = true;
    try {
      for (const controller of invocations.keys()) controller.abort();
      await Promise.allSettled(invocations.values());
      if (cleanupFailure) throw cleanupFailure;
      for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
    } finally { cleaning = false; }
  }

  return { dirs, run, cleanup };
}

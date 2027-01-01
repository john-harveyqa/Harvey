// GitLab #1539, #1820: the one bound for the real detector-census child that effectiveness-registry.test.ts
// and effectiveness-delivery.test.ts each start. The child is CPU-bound, so a wall window measured the host,
// not the child. MEASURED 2026-11-08 (darwin arm64, `time -l`, load 31-43): 291.6 s wall for 166 s user +
// 13 s sys, while the hosted heavy runner took 60.2 s (job 17797552580) and 62.7 s (job 17828747519) to close.
// So the wall window is only a ceiling (CENSUS_SLICE_COUNT slices of 10 s, each returning at once once the
// child has closed), and the child is judged by the CPU it consumes: killed when it gains none for
// CENSUS_CPU_STALL_MS (hung, not starved) or spends CENSUS_CPU_BUDGET_MS (broken, not slow; 3.4x the loaded
// 179 s above). The decisions (a failed or empty sample is never a stall, the budget, the stall window) are
// createCpuBoundJudge's (GitLab #1684). The child must be spawned detached, so that GroupCpuMeter reads its
// process group: /proc on Linux (10 ms ticks) and `ps` on macOS, where `ps -o time=` alone prints whole
// seconds on Linux, which made a 1.5 s stall window a wall-time bound in disguise (MEASURED in
// node:24.19.0-bookworm).
import { createCpuBoundJudge, GroupCpuMeter, type CpuBoundJudge, type CpuBoundKind } from "../process-group-cpu.js";

export const CENSUS_SLICE_COUNT = 90;
const CENSUS_CPU_BUDGET_MS = 600_000;
const CENSUS_CPU_STALL_MS = 90_000;

/** What the bound reads from a census child; each heavy file's own child record satisfies it. */
export interface CensusBoundedRun {
  child: { pid?: number | undefined };
  startedAt: number;
  stdout: string;
  stderr: string;
  cpu?: { meter: GroupCpuMeter; judge: CpuBoundJudge; bound: { kind: CpuBoundKind; cause: string } | undefined };
}

export function censusCpuBound(
  run: CensusBoundedRun, budgetMs = CENSUS_CPU_BUDGET_MS, stallMs = CENSUS_CPU_STALL_MS,
  sample?: ConstructorParameters<typeof GroupCpuMeter>[1], now?: () => number,
): void {
  const meter = new GroupCpuMeter(run.child.pid ?? 0, sample);
  // The wall bound is the caller's slice count, so the judge has no ceiling of its own.
  const cpu: NonNullable<CensusBoundedRun["cpu"]> = { meter, bound: undefined, judge: createCpuBoundJudge({
    limits: { budgetMs, stallMs, wallCeilingMs: Number.POSITIVE_INFINITY }, meter, now, live: () => cpu.bound === undefined,
    onBound: (kind, cause) => { cpu.bound = { kind, cause }; },
  }) };
  run.cpu = cpu;
}

/** Takes one CPU reading of a still-running census child; at a bound, ends it and throws. A run with no bound installed is left alone. */
export async function enforceCensusCpuBound(run: CensusBoundedRun, label: string, terminate: () => Promise<void>): Promise<void> {
  if (run.cpu === undefined) return;
  await run.cpu.judge.tick();
  if (run.cpu.bound === undefined) return;
  await terminate();
  throw new Error(`${label} ${run.cpu.bound.cause}: ${Date.now() - run.startedAt}ms elapsed, ${run.cpu.meter.total}ms CPU, ${run.stdout.length} stdout characters; stderr: ${run.stderr}`);
}

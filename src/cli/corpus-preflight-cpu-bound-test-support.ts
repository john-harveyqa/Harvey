// GitLab #1757: the CPU bound the corpus-cache-preflight test puts on each CLI invocation, kept out of
// the heavy test file so a light test can drive its decisions with a fake meter and clock.
//
// It follows the semantics of runGuardCommand's cpuBound (src/guard-mutation-process.ts, #1734) without
// being able to reuse it: that helper owns the child's whole lifecycle, and this test's teardown, first
// byte and cancel seams (corpus-preflight-teardown-test-support.ts) sit on a spawn of its own. A copy of
// the stall-plus-ceiling runner is noted on GitLab #1684, which asks for one shared helper.
//
// A stall is called only at a SUCCESSFUL read that finds no CPU advance for `stallMs`. A sample that
// throws, or that lists no member of the group, is `unavailable`: evidence of nothing, never a stall.
// The wall backstop ends a group that trickles CPU or whose every sample fails.
import type { GroupCpuMeter } from "../process-group-cpu.js";

export interface CpuBoundLimits { budgetMs: number; stallMs: number; wallBackstopMs: number }
export type CpuMeterReading = Pick<GroupCpuMeter, "advance" | "total" | "members">;
export type CpuBoundKind = "cpu-budget" | "cpu-stall" | "wall-backstop";

export interface CpuBoundJudge {
  tick(): Promise<void>;
  readonly samples: { read: number; unavailable: number };
  readonly lastSamplerError: string | null;
}

export function createCpuBoundJudge(options: {
  limits: CpuBoundLimits;
  meter: CpuMeterReading;
  onBound: (kind: CpuBoundKind, cause: string) => void;
  now?: () => number;
}): CpuBoundJudge {
  const { limits, meter, onBound } = options;
  const now = options.now ?? Date.now;
  const startedAt = now();
  let progressAt = startedAt;
  let sampling = false;
  let ended = false;
  let lastSamplerError: string | null = null;
  const samples = { read: 0, unavailable: 0 };
  const end = (kind: CpuBoundKind, cause: string): void => {
    ended = true;
    const note = samples.unavailable === 0 ? "" : `; ${samples.unavailable} CPU sample(s) unavailable, last: ${lastSamplerError}`;
    onBound(kind, `${cause}${note}`);
  };
  const unavailable = (why: string): void => { samples.unavailable++; lastSamplerError = why; };
  return {
    samples,
    get lastSamplerError() { return lastSamplerError; },
    async tick() {
      if (ended) return;
      // Judged on every tick, so a sampler that hangs or keeps failing still meets this bound.
      const wallMs = now() - startedAt;
      if (wallMs >= limits.wallBackstopMs) return end("wall-backstop", `ran ${Math.round(wallMs)} ms of wall time, past its ${limits.wallBackstopMs} ms backstop, having read ${meter.total} ms of CPU`);
      if (sampling) return;
      sampling = true;
      let gained: number;
      try { gained = await meter.advance(); } catch (cause) { unavailable(String(cause)); return; } finally { sampling = false; }
      const readAt = now();
      if (meter.members === 0) return unavailable("the sample listed no member of the process group");
      samples.read++;
      if (gained > 0) progressAt = readAt;
      if (ended) return;
      if (meter.total >= limits.budgetMs) end("cpu-budget", `used its ${limits.budgetMs} ms CPU budget`);
      else if (readAt - progressAt >= limits.stallMs) end("cpu-stall", `made no CPU progress for ${limits.stallMs} ms`);
    },
  };
}

/** Runs the judge on a timer; returns the function that stops it. */
export function watchCpuBound(options: Parameters<typeof createCpuBoundJudge>[0] & { sampleMs?: number }): () => void {
  const judge = createCpuBoundJudge(options);
  const timer = setInterval(() => { void judge.tick(); }, options.sampleMs ?? 1_000);
  return () => clearInterval(timer);
}

/**
 * The hang-cost cap: once `max` invocations have been ended by a bound, the next ones are refused at
 * once instead of each spending its own bound, so a hang-every-invocation regression fails test by test
 * inside the job timeout (arithmetic beside MAX_BOUND_HITS in corpus-cache-preflight.test.ts).
 */
export function createBoundHitCap(max: number) {
  let hits = 0;
  return {
    hit(): void { hits += 1; },
    assertRoom(): void {
      if (hits >= max) throw new Error(`not run: ${hits} earlier corpus CLI invocations were ended by their CPU or wall bound, so this one is not started (the hang-cost cap, GitLab #1757); read the first failures`);
    },
  };
}

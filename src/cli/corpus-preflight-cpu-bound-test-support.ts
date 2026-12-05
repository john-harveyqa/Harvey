// GitLab #1757: the hang-cost cap of the corpus-cache-preflight test, kept out of the heavy test file so a
// light test can drive it. The CPU bound on each invocation (stall only at a successful read, budget, wall
// ceiling) is createCpuBoundJudge in src/process-group-cpu.ts, shared with every other stall-plus-ceiling
// runner (GitLab #1684).

/**
 * The hang-cost cap: once `max` invocations have been ended by a bound, the next ones are refused at
 * once instead of each spending its own bound, so a hang-every-invocation regression fails test by test
 * inside the job timeout (arithmetic beside MAX_BOUND_HITS in corpus-cache-preflight.test.ts).
 */
export function createBoundHitCap(max: number, subject = "corpus CLI invocations") {
  let hits = 0;
  return {
    hit(): void { hits += 1; },
    assertRoom(): void {
      if (hits >= max) throw new Error(`not run: ${hits} earlier ${subject} were ended by their CPU or wall bound, so this one is not started (the hang-cost cap, GitLab #1757); read the first failures`);
    },
  };
}

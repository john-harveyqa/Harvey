// GitLab #2848, #2091, #2051: the CPU-time instrument the timing rows of src/pentest/report.test.ts and
// src/secret-redact-wide-shapes.test.ts share. It measures the CPU time of this thread (`process.threadCpuUsage`), not
// the wall clock, because a loaded host pauses the thread between two clock reads and inflates the wall time of the
// sample it hit while the CPU time the thread was given moves far less.
//
// The thread clock is not fine everywhere: on Linux (the hosted runner, node 24.19.0 in Docker) it advances in whole
// scheduler ticks of about 1 ms (MEASURED: smallest step 1 ms there, 1 us on macOS; job 18250771052 read 0.00, 3.00,
// 4.00 ms for passes of 0.1 to 3 ms). So the tick is measured here, and a reading repeats whole passes until the clock
// has advanced by at least 100 ticks (and 25 ms) and reports the CPU time per pass: a tick is then at most one percent
// of a reading, and no fixed floor stands in for a reading.
const threadCpuMs = (): number => {
  const { user, system } = process.threadCpuUsage();
  return (user + system) / 1_000;
};

/** The median step of the thread clock, in milliseconds. The median, not the smallest: an odd 6 us step was seen among 1 ms ones. */
export const clockTickMs: number = (() => {
  const steps: number[] = [];
  for (let last = threadCpuMs(); steps.length < 9; ) {
    const now = threadCpuMs();
    if (now === last) continue;
    steps.push(now - last);
    last = now;
  }
  return steps.sort((a, b) => a - b)[4]!;
})();

const minimumSpanMs = Math.max(25, 100 * clockTickMs);

/** CPU milliseconds per pass of `run`, over a span of at least `minimumSpanMs` of thread CPU time. */
export const cpuMsPerPass = (run: () => void): number => {
  const started = threadCpuMs();
  let passes = 0;
  do {
    run();
    passes++;
  } while (threadCpuMs() - started < minimumSpanMs);
  return (threadCpuMs() - started) / passes;
};

import { describe, expect, it } from "vitest";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { redactedLines } from "./scan/source-excerpt.js";
import { redactSecrets } from "./secret-redact.js";
import { GROWTH_SHAPES } from "./secret-redact-growth-shapes-test-support.js";

// GitLab #2394 (177-R1-1, 177-S1-1): one coarse absolute ceiling on the CPU time of a 100 kB text of each growth shape, in the
// redactor and in the source excerpt. It guards what no counted row can: the time inside ONE call of a built-in, which a count
// of blocks (src/secret-redact-work-growth.test.ts) sees as one step and the search counter of
// src/secret-redact-wide-shapes.test.ts charges only by the characters an exec call spans, never by its backtracking steps.
// A regular expression that backtracks over a run (`/\\+=/` added to redactAsWritten) reads 3,400 ms here at default priority (29,000 to 42,000 under background priority) against
// 2 ms; the deleted clock rows would have failed it too, and so does this ceiling.
//
// It is a ceiling, not a ratio and not an exponent, so a loaded runner moves it little: the reading is CPU time of this
// thread (src/cli/thread-cpu-test-support.ts; a busy neighbour does not add to it), taken once, and the unmutated code reads
// at least 50 times below the ceiling. MEASURED 2026-12-19 at 100 kB, milliseconds per pass, default priority, with and
// without a one-core busy loop beside it (the two ranges agree): redactor 2.0 to 2.6 (backslash shapes), 5.8 to 8.4 (-p), 10
// to 15.5 (heredocs, long flags); excerpt 1.5 (backslash), 3.5 (-p), 14 and 39 (the two heredocs), 10 (long flags). The ceiling
// is 2,000 ms: 51 times the slowest reading (the credential heredoc's excerpt), 770 times the backslash shapes'.
//
// What it does not guard, said plainly: a regression that adds under about 2,000 ms of CPU to a 100 kB text. A loop that copies
// and upper-cases the rest of the text every 8 characters adds about 55 ms at 100 kB (0.9 s at 400 kB, where the shapes read
// 30 to 900 ms), which no ceiling 50 times above the readings can separate, so that class is charged in the counted rows
// instead (string copies by length, src/secret-redact-work-growth.test.ts).
const SIZE = 100_000;
const CEILING_MS = 2_000;

describe("a 100 kB text of each growth shape is read within a coarse CPU-time ceiling (GitLab #2394)", () => {
  it.each(GROWTH_SHAPES)("%s", (_name, make) => {
    const text = make(SIZE);
    const readings = {
      redactSecrets: cpuMsPerPass(() => void redactSecrets(text)),
      redactedLines: cpuMsPerPass(() => void redactedLines(text)),
    };
    console.info(`cpu-ceiling ${_name}: redactSecrets ${readings.redactSecrets.toFixed(2)} ms, redactedLines ${readings.redactedLines.toFixed(2)} ms, ceiling ${CEILING_MS} ms`);
    expect(readings.redactSecrets, `redactSecrets read ${readings.redactSecrets.toFixed(1)} ms of CPU for ${SIZE} characters`).toBeLessThan(CEILING_MS);
    expect(readings.redactedLines, `redactedLines read ${readings.redactedLines.toFixed(1)} ms of CPU for ${SIZE} characters`).toBeLessThan(CEILING_MS);
  });
});

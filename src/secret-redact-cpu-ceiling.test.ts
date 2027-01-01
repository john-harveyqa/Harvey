import { describe, expect, it } from "vitest";
import { cpuMsPerPass } from "./cli/thread-cpu-test-support.js";
import { redactedLines } from "./scan/source-excerpt.js";
import { redactSecrets } from "./secret-redact.js";
import { GROWTH_SHAPES } from "./cli/secret-redact-growth-shapes-test-support.js";

// GitLab #2394 (177-R1-1, 177-S1-1): one coarse absolute ceiling on the CPU time of a 100 kB text of each growth shape, in the
// redactor and in the source excerpt. It guards what no counted row can: the time inside ONE call of a built-in, which a count
// of blocks (src/secret-redact-work-growth.test.ts) sees as one step and the search counter of
// src/secret-redact-wide-shapes.test.ts charges only by the characters an exec call spans, never by its backtracking steps.
// A regular expression that backtracks over a run (`/\\+=/` added to redactAsWritten) reads 3,400 ms here at default priority (29,000 to 42,000 under background priority) against
// 2 ms; the deleted clock rows would have failed it too, and so does this ceiling.
//
// It is a ceiling, not a ratio and not an exponent, so a loaded runner moves it little: the reading is CPU time of this
// thread (src/cli/thread-cpu-test-support.ts; a busy neighbour does not add to it), taken once, and the unmutated code reads
// at least 50 times below its shape's ceiling on the hosted runner. MEASURED 2026-12-19 at 100 kB, milliseconds per pass,
// redactor / excerpt, the larger of two hosted runs (50529938044 and 50533773850, load peak 2.1 to 2.2 times the runner's
// cores): 13 / 7 and 7 / 6 (the backslash shapes), 50 / 14 (-p), 59 / 152 (the credential heredoc), 38 / 62 (the unterminated
// one), 73 / 52 (long flags); on a developer machine at default priority, with and without a one-core busy loop (the ranges
// agree), a quarter of that. The ceilings are 1,000 ms for the backslash shapes (77 times the hosted reading), 3,000 for -p
// (60), 8,000 for the credential heredoc (53), 4,000 for the unterminated heredoc (65) and for long flags (55).
// GitLab #3849's blank runs after a quoted value read 9 to 20 ms on a loaded cloud machine (MEASURED 2026-12-29), so theirs is
// 1,000 too: with two adjacent blank runs in SQL_REVERSED they read several seconds.
//
// What it does not guard, said plainly: a regression that adds under about a ceiling of CPU to a 100 kB text. A loop that
// copies and upper-cases the rest of the text every 8 characters adds about 55 ms at 100 kB (0.9 s at 400 kB, where the shapes
// read 30 to 900 ms), which no ceiling 50 times above the readings can separate, so that class is charged in the counted rows
// instead (string copies by length, src/secret-redact-work-growth.test.ts).
const SIZE = 100_000;
const CEILINGS_MS = [1_000, 1_000, 3_000, 8_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 1_000, 1_000, 1_000, 1_000, 1_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000, 4_000];

describe("a 100 kB text of each growth shape is read within a coarse CPU-time ceiling (GitLab #2394)", () => {
  it("has a ceiling for each shape", () => {
    expect(CEILINGS_MS).toHaveLength(GROWTH_SHAPES.length);
  });
  it.each(GROWTH_SHAPES.map(([name, make], i) => [name, make, CEILINGS_MS[i]!] as const))("%s", (_name, make, ceiling) => {
    const text = make(SIZE);
    const readings = {
      redactSecrets: cpuMsPerPass(() => void redactSecrets(text)),
      redactedLines: cpuMsPerPass(() => void redactedLines(text)),
      asSql: cpuMsPerPass(() => void redactSecrets(text, [], { sql: "statements" })),
    };
    console.info(`cpu-ceiling ${_name}: redactSecrets ${readings.redactSecrets.toFixed(2)} ms, redactedLines ${readings.redactedLines.toFixed(2)} ms, as SQL ${readings.asSql.toFixed(2)} ms, ceiling ${ceiling} ms`);
    expect(readings.redactSecrets, `redactSecrets read ${readings.redactSecrets.toFixed(1)} ms of CPU for ${SIZE} characters`).toBeLessThan(ceiling);
    expect(readings.asSql, `redactSecrets as SQL read ${readings.asSql.toFixed(1)} ms of CPU for ${SIZE} characters`).toBeLessThan(ceiling);
    expect(readings.redactedLines, `redactedLines read ${readings.redactedLines.toFixed(1)} ms of CPU for ${SIZE} characters`).toBeLessThan(ceiling);
  });
  // GitLab #3893: comparing a text with an equal copy of itself at each match is one step to a count, and reads about 13,000 ms
  // here where one comparison a pass reads 500 (MEASURED 2026-12-30 on a cloud machine). It shows only on a long text.
  // A search of the whole text for each dollar-quote mark reads over 7,000 ms at this length where one pass over all marks reads
  // under 1,000 (review 492-R2-2, MEASURED 2026-12-30 on the same machine).
  it.each<[string, () => string]>([
    ["comparisons", () => `select 1 where ${"(token = invite_code) and ".repeat(31_000)}true`],
    ["assignments of a DO block", () => `do $$ begin ${"token := winter_fell; ".repeat(36_000)}end $$`],
    ...GROWTH_SHAPES.filter(([name]) => name.endsWith("each with a mark of its own")).map(([name, make]): [string, () => string] => [name, () => make(800_000)]),
  ])("reads 800 kB as SQL within a ceiling: %s", (_name, make) => {
    const text = make();
    const reading = cpuMsPerPass(() => void redactSecrets(text, [], { sql: "statements" }));
    console.info(`cpu-ceiling 800 kB ${_name}: ${reading.toFixed(0)} ms`);
    expect(reading, `${reading.toFixed(0)} ms of CPU for ${text.length} characters`).toBeLessThan(5_000);
  });
});

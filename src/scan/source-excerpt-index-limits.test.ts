import { describe, expect, it } from "vitest";
import { redactedLines } from "./source-excerpt.js";

// GitLab#2875: a file of many hidden values is checked against an index (GitLab#2861, GitLab#2881) with limits, and past a limit the reference stays hidden: a limit that
// stopped holding would show a reference the redactor hid. The row below shows the answer under the limit and past it, on the same shape.
//
// Every value is built from a seeded generator, so a run is the same on every host. The hidden values are `password = "…"` lines.
const seeded = (seed: number) => () => (seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32;
/** `length` characters drawn from `alphabet`. */
const draw = (next: () => number, alphabet: string, length: number): string => Array.from({ length }, () => alphabet[Math.floor(next() * alphabet.length)]).join("");

describe("a name whose thirds are in more runs than the index follows stays hidden (GitLab#2875)", () => {
  // The name's three thirds are `qwertyu`, `iopaszx` and `cvbnkey`. Digits that leet maps to a letter (0, 1, 3, 4, 5) are left out of the filler, so no
  // stretch of the name longer than a third can form by chance.
  const NAME = "QWERTYUIOPAS_ZXCVBN_KEY";
  const THIRDS = ["qwertyu", "iopaszx"];
  const FILLER = "26789";
  const file = (perThird: number): string => {
    const next = seeded(7);
    const lines: string[] = [];
    for (const third of THIRDS) for (let i = 0; i < perThird; i++) lines.push(`password = "${draw(next, FILLER, 9)}${third}${draw(next, FILLER, 12)}"`);
    lines.push(`token = env(${NAME})`);
    return lines.join("\n");
  };

  it("shows the reference when its thirds are in few runs, and hides it when the runs of its thirds together pass the index's limit", () => {
    const small = redactedLines(file(100))!;
    expect(small[small.length - 1], "in a file of 200 runs no third is near a limit").toContain("env(");
    const flooded = redactedLines(file(600))!;
    expect(flooded.slice(0, -1).every((line) => line.includes("[REDACTED]")), "every value line is hidden").toBe(true);
    expect(flooded[flooded.length - 1], "1,200 runs hold a third: past the limit the reference is hidden, not judged").not.toContain("env(");
  });
});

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

// GitLab#2887: the budgets of the index itself. A reference the index has no room for stays hidden, so each row shows a file just under a budget and the same file
// one step over it, with the same reference shown in the first and hidden in the second. `shows` reads the one reference the file is built around.
const CAPITALS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const TARGET = "SENDGRID_API_" + "KEY";
const shows = (lines: readonly string[], target: string): boolean => {
  const at = lines.findIndex((line) => line.startsWith(`token = env(${target})`));
  return redactedLines(lines.join("\n"))![at]!.includes("env(");
};

describe("what the index may hold is counted in characters (GitLab#2887)", () => {
  // Forty hidden values put the file on the index; the names after the target are filler, each its own distinct string of capitals, so each adds the characters of its pieces.
  const file = (names: number, folded: number): string[] => {
    const next = seeded(11);
    const lines = Array.from({ length: 40 }, (_, i) => `password = "Zq9wX7vB${i}n${draw(next, CAPITALS, 6)}"`);
    lines.push(`token = env(${TARGET})`);
    for (let i = 0; i < names; i++) lines.push(`x = env(${draw(next, CAPITALS, folded - 3)}_KEY)`);
    return lines;
  };

  it("hides the reference when the last name is the one that passes the budget of piece characters, and shows it one name before", () => {
    // 1,779 names of 100 characters fit; the 1,780th is the one the budget stops at, after the loop over the names has read it.
    expect(shows(file(1779, 100), TARGET), "1,779 names are within the budget").toBe(true);
    expect(shows(file(1780, 100), TARGET), "the 1,780th name passes it").toBe(false);
  });

  it("leaves a name of over 200 characters out of the index, so its pieces are not counted", () => {
    // The same 1,000 names: at 200 folded characters each one is indexed and together their pieces pass the budget; at 201 each is left out and the reference is shown.
    expect(shows(file(1000, 200), TARGET), "names of 200 characters are indexed").toBe(false);
    expect(shows(file(1000, 201), TARGET), "names of 201 characters are not").toBe(true);
  });
});

describe("the lists handed to names are counted across the file (GitLab#2887)", () => {
  // Every name starts with the same third (`qwertyu`, shorter than the window of 8, so no window of a name is in a run) and that third is in 1,000 runs, 70 times in each,
  // so each name is handed the 67,000 numbers of that third's list and is then hidden for the 65 places it holds in the first run. A last name whose own thirds are in
  // no run has nothing to be handed: it is hidden only when what the names before it were handed has passed the file's budget.
  const FILLER = "26789";
  const LAST = "MNBVCXZLKJHGPLOIUY_KEY";
  const file = (names: number): string[] => {
    const next = seeded(5);
    const lines = Array.from({ length: 1000 }, () => `password = "${Array.from({ length: 70 }, () => `qwertyu${draw(next, FILLER, 3)}`).join("")}"`);
    for (let i = 0; i < names; i++) {
      const tail = [Math.floor(i / 676), Math.floor(i / 26) % 26, i % 26].map((n) => CAPITALS[n]).join("");
      lines.push(`token = env(QWERTYU${tail}ZZZZ_ABCD_KEY)`);
    }
    lines.push(`token = env(${LAST})`);
    return lines;
  };

  it("shows a reference after 250 names that were handed 16,750,000 numbers, and hides it after 320 that were handed 21,440,000", () => {
    expect(shows(file(250), LAST), "under the budget the reference is judged and free").toBe(true);
    expect(shows(file(320), LAST), "past it the reference is hidden, not judged").toBe(false);
  });
});

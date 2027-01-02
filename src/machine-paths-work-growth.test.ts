import { homedir } from "node:os";
import { describe, expect, it } from "vitest";
import { workOf } from "./cli/counted-work-test-support.js";
import { MACHINE_PATH_GROWTH_SHAPES } from "./cli/machine-paths-growth-shapes-test-support.js";
import { scannedBy } from "./cli/scanned-work-test-support.js";
import { withholdReportMachinePaths, withholdRunMachinePaths } from "./machine-paths.js";

// GitLab #4313: both machine-path passes read punctuation and repeated starts after a path in work linear in the text,
// counted, not timed (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"). Two counts, each held to its own
// bound so that neither hides the other: the blocks that ran and what was copied (`workOf`), and the characters the regular
// expressions and searches covered (`scannedBy`). Neither sees the backtracking inside one expression; the CPU-time ceiling
// of src/machine-paths-corpus.test.ts holds that.

// Two folder lists, each held to the bound on its own. With `/Users/op` named, the exact-folder step replaces the shapes'
// paths before the report pass looks for paths by their shape; without it, that reading by shape runs.
const FOLDER_LISTS = [
  ["only this machine's home", [homedir()]],
  ["the shapes' account folder too", [homedir(), "/Users/op"]],
] as const;
const passWith = (folders: readonly string[]) => (text: string): void => {
  for (const withhold of [withholdReportMachinePaths, withholdRunMachinePaths]) withhold({ evidence: text }, { treeRoots: ["/app"], folders });
};

// A text four times as long may do at most 1.5 times the work per input character, and each doubling at most 1.3 times: a
// rule that reads the rest of the text again from each start grows it two times a doubling.
const SIZES = [12_500, 25_000, 50_000] as const;
const GROWTH_LIMIT = 1.5;
const DOUBLING_LIMIT = 1.3;
const count = (text: string, run: (text: string) => void): { blocks: number; scanned: number } => {
  let scanned = 0;
  const blocks = workOf(() => { scanned = scannedBy(() => run(text)); });
  return { blocks, scanned };
};
const growthOf = (make: (n: number) => string, run: (text: string) => void): { flat: boolean; note: string } => {
  const readings = SIZES.map((n) => {
    const text = make(n);
    const work = count(text, run);
    // A count lost to a faster tier of the engine reads as nearly nothing.
    expect(work.blocks + work.scanned, `no work was counted for ${n} characters`).toBeGreaterThan(text.length / 2);
    return { blocks: work.blocks / text.length, scanned: work.scanned / text.length };
  });
  const flat = (["blocks", "scanned"] as const).every((kind) => {
    const work = readings.map((reading) => reading[kind]);
    // A kind a shape barely uses (under one unit in a hundred characters) has no growth to read.
    if (work.at(-1)! < 0.01) return true;
    return work.at(-1)! < GROWTH_LIMIT * work[0]! && work.slice(1).every((w, i) => w < DOUBLING_LIMIT * work[i]!);
  });
  return { flat, note: readings.map((r) => `${r.blocks.toFixed(3)} blocks and ${r.scanned.toFixed(3)} scanned per character`).join("; ") };
};

describe("the machine-path passes read in work linear in the text, counted, not timed (GitLab #4313)", () => {
  describe.each(FOLDER_LISTS)("with %s", (_list, folders) => {
    const pass = passWith(folders);
    it.each(MACHINE_PATH_GROWTH_SHAPES)("%s", (_name, make) => {
      const { flat, note } = growthOf(make, pass);
      expect(flat, note).toBe(true);
    });

    // A memo or position kept across paths would show where the shapes meet in one text and not in a row that holds one.
    it("does when the shapes share one text, in either order", () => {
      for (const order of [MACHINE_PATH_GROWTH_SHAPES, [...MACHINE_PATH_GROWTH_SHAPES].reverse()]) {
        const { flat, note } = growthOf((n) => order.map(([, make]) => make(Math.floor(n / order.length))).join("\n"), pass);
        expect(flat, note).toBe(true);
      }
    });
  });

  it("counts a loop and a search that read the text again from each start as growing (the instrument's own failing direction)", () => {
    const looping = (text: string): void => {
      let sink = 0;
      for (let at = 0; at < text.length; at += 8) for (let i = at; i < text.length; i += 64) sink += text.charCodeAt(i);
      if (sink < 0) throw new Error("unreachable");
    };
    const searching = (text: string): void => {
      for (let at = 0; at < text.length; at += 64) /z/.test(text.slice(at));
    };
    for (const run of [looping, searching]) expect(growthOf((n) => "a".repeat(n), run).flat).toBe(false);
  });
});

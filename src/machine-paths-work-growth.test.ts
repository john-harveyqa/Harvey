import { homedir } from "node:os";
import { describe, expect, it } from "vitest";
import { workPartsOf } from "./cli/counted-work-test-support.js";
import { MACHINE_PATH_GROWTH_SHAPES } from "./cli/machine-paths-growth-shapes-test-support.js";
import { scannedBy } from "./cli/scanned-work-test-support.js";
import { withholdReportMachinePaths, withholdRunMachinePaths } from "./machine-paths.js";

// GitLab #4313: both machine-path passes read punctuation and repeated starts after a path in work linear in the text,
// counted, not timed (docs/runbooks/flaky-test-policy.md, "Growth (linearity) rows"). Three counts, each held to its own
// bound so that none hides another: the blocks that ran and what was copied (`workPartsOf`), and the characters the regular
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
// V8 counts almost no blocks for a function that ran before counting started, and neither of the other two counts shows
// that. So the blocks alone have a floor per character at every size, about nine tenths of the smallest cold reading
// (MEASURED 2027-01-02, node 22: 0.67 to 5.4), under each folder list in the order of FOLDER_LISTS. With a module that ran
// both passes 300 times imported ahead of the counter, rows read from 0.01 to 2.1 and fail here. V8 may start counting a
// function again, so a floor says the count of a shape is not lost as a whole, not that every function in it is counted.
// `null`: a shape whose text is read by a few searches, so it runs almost no blocks (under 0.02 a character) and has no floor.
const BLOCK_FLOORS: Readonly<Record<string, readonly [number, number] | null>> = {
  "dots after a path and a space": null,
  "mixed punctuation after a path, then a letter": [1.8, 3.6],
  "dots after this machine's home, then a letter": [3.6, 3.6],
  "a temporary root at every start": null,
  "a quoted path at every start": [0.6, 0.6],
  "line numbers after a path": [1.8, 3.6],
  "the one-segment tree root at every start of one token": [4.8, 4.8],
  "a route under the one-segment tree root, repeated": [1.95, 1.95],
};
const SHARED_FLOORS = [2.1, 2.6] as const;

const count = (text: string, run: (text: string) => void): { blocks: number; copied: number; scanned: number } => {
  let scanned = 0;
  const { ran, copied } = workPartsOf(() => { scanned = scannedBy(() => run(text)); });
  return { blocks: ran, copied, scanned };
};
const growthOf = (make: (n: number) => string, run: (text: string) => void, blockFloor: number): { flat: boolean; note: string } => {
  const readings = SIZES.map((n) => {
    const text = make(n);
    const work = count(text, run);
    expect(work.blocks / text.length, `the block count for ${n} characters reads as lost`).toBeGreaterThanOrEqual(blockFloor);
    return { blocks: work.blocks / text.length, copied: work.copied / text.length, scanned: work.scanned / text.length };
  });
  const flat = (["blocks", "copied", "scanned"] as const).every((kind) => {
    const work = readings.map((reading) => reading[kind]);
    // A kind a shape barely uses (under one unit in a hundred characters) has no growth to read.
    if (work.at(-1)! < 0.01) return true;
    return work.at(-1)! < GROWTH_LIMIT * work[0]! && work.slice(1).every((w, i) => w < DOUBLING_LIMIT * work[i]!);
  });
  return { flat, note: readings.map((r) => `${r.blocks.toFixed(3)} blocks, ${r.copied.toFixed(3)} copied and ${r.scanned.toFixed(3)} scanned per character`).join("; ") };
};

describe("the machine-path passes read in work linear in the text, counted, not timed (GitLab #4313)", () => {
  it("names a block floor, or none, for each shape", () => {
    expect(Object.keys(BLOCK_FLOORS)).toEqual(MACHINE_PATH_GROWTH_SHAPES.map(([name]) => name));
  });

  describe.each(FOLDER_LISTS.map(([list, folders], index) => [list, folders, index] as const))("with %s", (_list, folders, index) => {
    const pass = passWith(folders);
    it.each(MACHINE_PATH_GROWTH_SHAPES)("%s", (name, make) => {
      const { flat, note } = growthOf(make, pass, BLOCK_FLOORS[name]?.[index] ?? 0);
      expect(flat, note).toBe(true);
    });

    // A memo or position kept across paths would show where the shapes meet in one text and not in a row that holds one.
    it("does when the shapes share one text, in either order", () => {
      for (const order of [MACHINE_PATH_GROWTH_SHAPES, [...MACHINE_PATH_GROWTH_SHAPES].reverse()]) {
        const { flat, note } = growthOf((n) => order.map(([, make]) => make(Math.floor(n / order.length))).join("\n"), pass, SHARED_FLOORS[index]!);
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
    for (const run of [looping, searching]) expect(growthOf((n) => "a".repeat(n), run, 0).flat).toBe(false);
  });
});

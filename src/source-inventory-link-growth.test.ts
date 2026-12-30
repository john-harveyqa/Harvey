// GitLab #3908: how the inventory's work grows with links today, counted, never timed. TO BE INVERTED by the change
// that records each real folder once: every row here asserts growth that is the defect, so that change makes these rows
// fail, and its author replaces each bound with one that holds work to the real entries plus the links. They pass rather
// than being skipped, so the counts stay measured until then (docs/runbooks/flaky-test-policy.md gives a skip 7 days).

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { doublingChain, flatProduct, linkMesh, writeShape, type TreeShape } from "./source-inventory-shapes.js";
import { productSourceInventory } from "./source-inventory.js";

const calls = vi.hoisted(() => ({ realpath: 0 }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const native = (path: string): string => {
    calls.realpath++;
    return actual.realpathSync.native(path);
  };
  return { ...actual, realpathSync: Object.assign((path: string) => actual.realpathSync(path), { native }) };
});

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function workOf(shape: TreeShape): { written: number; realpath: number } {
  const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
  dirs.push(base);
  const { root } = writeShape(base, shape);
  calls.realpath = 0;
  const inventory = productSourceInventory(root);
  return { written: inventory.excludedDirectories.length + inventory.unresolvedConfigurations.length, realpath: calls.realpath };
}

describe("today's growth with links (GitLab #3908), to be inverted", () => {
  it("writes the product of links and declared folders", () => {
    const small = workOf(flatProduct(20, 20));
    const large = workOf(flatProduct(80, 80));

    // Every link and the folder itself each get every declared output, after the two fixed boundaries. At 800 by 800
    // the same sum is the 640,802 the issue measured.
    expect([small.written, large.written]).toEqual([21 * 20 + 2, 81 * 80 + 2]);
    // Four times the real entries and links, fifteen times the entries written and the real-path calls.
    expect(large.written).toBeGreaterThan(small.written * 14);
    expect(large.realpath).toBeGreaterThan(small.realpath * 12);
  });

  it("walks a mesh of linked folders once per route, and copies each route's exclusions to the others", () => {
    const small = workOf(linkMesh(4));
    const large = workOf(linkMesh(5));

    // 5 folders hold 5 declarations and 20 links. The 6-folder mesh the change is held to does not finish on today's
    // code in a 512 MB heap, so these rows stop at 5.
    expect(large.written).toBeGreaterThan(60_000);
    expect(large.written).toBeGreaterThan(small.written * 25);
    expect(large.realpath).toBeGreaterThan(small.realpath * 5);
  });

  it("doubles its work with each level of a doubling chain", () => {
    // Two levels below the 14 the change is held to: there 16,385 exclusions and 81,899 real-path calls (measured on
    // this code), and seconds of work that a loaded runner can stretch past the suite's test timeout.
    const [eight, ten, twelve] = [8, 10, 12].map((levels) => workOf(doublingChain(levels)));

    // Each level adds three entries and two links, and doubles what is written and resolved.
    expect(twelve!.written).toBeGreaterThanOrEqual(2 ** 12);
    for (const [before, after] of [[eight!, ten!], [ten!, twelve!]] as const) {
      expect(after.written).toBeGreaterThan(before.written * 3.8);
      expect(after.realpath).toBeGreaterThan(before.realpath * 3.8);
    }
  });
});

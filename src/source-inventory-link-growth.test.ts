// GitLab #3908: the inventory's work grows with the folders, files and links a tree holds, and not with the number of
// names links give them. Counted, never timed: the entries written, and the real-path calls.

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createQuickScanTestHarness } from "./cli/quick-scan-test-support.js";
import { doublingChain, flatProduct, linkMesh, writeShape, type TreeShape } from "./source-inventory-shapes.js";
import { productSourceInventory, type ProductSourceInventory } from "./source-inventory.js";

const calls = vi.hoisted(() => ({ realpath: 0 }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const native = (path: string): string => {
    calls.realpath++;
    return actual.realpathSync.native(path);
  };
  return { ...actual, realpathSync: Object.assign((path: string) => actual.realpathSync(path), { native }) };
});

const bounded = createQuickScanTestHarness({ cpuBound: { budgetMs: 20_000, stallMs: 15_000, wallCeilingMs: 27_000 } });
const dirs: string[] = [];
afterEach(async () => {
  await bounded.cleanup();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(shape: TreeShape): string {
  const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
  dirs.push(base);
  return writeShape(base, shape).root;
}

function workOf(shape: TreeShape): { written: number; realpath: number; inventory: ProductSourceInventory } {
  const root = write(shape);
  calls.realpath = 0;
  const inventory = productSourceInventory(root);
  return { written: inventory.excludedDirectories.length + inventory.unresolvedConfigurations.length, realpath: calls.realpath, inventory };
}

const leftOut = (inventory: ProductSourceInventory, path: string): string | undefined => inventory.excludedDirectoryFor(path)?.reason;

describe("growth with links (GitLab #3908)", () => {
  it("writes each declared folder once, however many links lead to it", () => {
    const small = workOf(flatProduct(20, 20));
    const large = workOf(flatProduct(80, 80));

    // The declared folders and the two fixed boundaries. Under every name they are 21 * 20 + 2 and 81 * 80 + 2.
    expect([small.written, large.written]).toEqual([20 + 2, 80 + 2]);
    // Four times the links and folders: work that follows them is at most four times as much, and their product sixteen.
    expect(large.realpath).toBeLessThan(small.realpath * 4.5);
    expect(leftOut(large.inventory, "l79/p79/dist/a.js")).toBe("Vite build output declared by real/p79/package.json");
    expect(large.inventory.exclusionsByName()).toHaveLength(81 * 80 + 2);
  });

  it("names a link that leaves the tree once, however many links lead to its folder", () => {
    const each = (count: number): number[] => Array.from({ length: count }, (_, index) => index);
    const shape = (count: number): TreeShape => ({
      files: { "package.json": "{}", "real/a.ts": "", "../outside/lib.ts": "" },
      links: [...each(count).map((index) => [`real/away${index}`, "../../outside"] as const), ...each(count).map((index) => [`l${index}`, "real"] as const)],
    });
    const small = workOf(shape(20));
    const large = workOf(shape(80));

    // An exclusion and a gap for each such link, and the two fixed boundaries.
    expect([small.written, large.written]).toEqual([2 * 20 + 2, 2 * 80 + 2]);
    expect(large.realpath).toBeLessThan(small.realpath * 4.5);
    expect(leftOut(large.inventory, "l79/away79")).toContain("Source alias real/away79 resolves outside");
  });

  it("walks folders that all link to one another once each", () => {
    let inventory!: ProductSourceInventory;
    // The smallest first: work that follows the names fails there, before the larger ones use up the memory.
    for (const folders of [4, 5, 6]) {
      const links = folders * (folders - 1);
      const { written, realpath, ...work } = workOf(linkMesh(folders));
      inventory = work.inventory;
      // Each folder's vendor, an exclusion and a gap for each link, since each closes a cycle, and the two boundaries.
      expect(written, `${folders} folders`).toBe(folders + 2 * links + 2);
      // Each folder is listed once: one call for the root, one for each entry, and one for each link's target asked about.
      expect(realpath, `${folders} folders`).toBeLessThanOrEqual(3 * (folders + links) + 5);
    }
    expect(leftOut(inventory, "m0/to1/to2/to3/to4/to5/vendor")).toBe("Composer dependency directory declared by m5/composer.json");
    expect(leftOut(inventory, "m0/to1/to2/to3/to4/to5")).toBeUndefined();
    expect(leftOut(inventory, "m0/to1/to2/to3/to4/to5/to0")).toContain("forms a cycle");
  });

  // Before GitLab #3908 this used up its heap, or its processor time collecting garbage in it.
  it("finishes on six folders that all link to one another in a 512 MB heap", async () => {
    const root = write(linkMesh(6));
    const script = join(root, "..", "count.mjs");
    const inventory = pathToFileURL(join(import.meta.dirname, "source-inventory.ts")).href;
    writeFileSync(script, `const { productSourceInventory } = await import(${JSON.stringify(inventory)});\nconsole.log(productSourceInventory(process.argv[2]).excludedDirectories.length);\n`);

    const { stdout } = await bounded.run(["--max-old-space-size=512", script, root]);

    expect(Number(stdout)).toBe(6 + 30 + 2);
  });

  it("does not double its work with each level of a doubling chain", () => {
    const [ten, twelve, fourteen] = [10, 12, 14].map((levels) => workOf(doublingChain(levels)));

    expect([ten!.written, twelve!.written, fourteen!.written]).toEqual([3, 3, 3]);
    // Each level adds a folder, a file and two links, so two levels add the same work wherever they are added.
    expect(fourteen!.realpath - twelve!.realpath).toBe(twelve!.realpath - ten!.realpath);
    expect(leftOut(fourteen!.inventory, `d0${"/b".repeat(13)}/vendor`)).toBe("Composer dependency directory declared by d13/composer.json");
  });
});

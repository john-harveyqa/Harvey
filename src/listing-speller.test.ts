import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import type * as Fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { listingSpeller } from "./fs-walk.js";

// `folds` gives lstat the lookup of a disk that takes a name under either letter case, for a tree written all lower case.
const disk = vi.hoisted(() => ({ stats: 0, folds: false }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof Fs>();
  return {
    ...fs,
    lstatSync: ((path: string, options: { bigint: true }) => {
      disk.stats++;
      return fs.lstatSync(disk.folds && !fs.existsSync(path) ? path.replace(/(?<=harvey-speller-[^/]+\/).*/, (rest) => rest.toLowerCase()) : path, options);
    }) as typeof fs.lstatSync,
  };
});

const roots: string[] = [];
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});
function tree(paths: string[]): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-speller-")));
  roots.push(root);
  for (const path of paths) {
    mkdirSync(join(root, path, ".."), { recursive: true });
    writeFileSync(join(root, path), "");
  }
  return root;
}

describe("listingSpeller (GitLab #3998)", () => {
  it("folds nothing where the disk keeps two spellings apart, and leaves a name the disk does not hold", () => {
    const root = tree(["src/Button.ts"]);
    const spell = listingSpeller(root);
    expect(spell("src/button.ts")).toBe(existsSync(join(root, "src/button.ts")) ? "src/Button.ts" : "src/button.ts");
    expect(spell("src/Button.ts")).toBe("src/Button.ts");
    expect(spell("gone/x.ts")).toBe("gone/x.ts");
  });

  it("stats each folder entry once, however many names the listing lacks", () => {
    const names = Array.from({ length: 50 }, (_, i) => `src/deep/f${i}.ts`);
    const spell = listingSpeller(tree(names));
    Object.assign(disk, { stats: 0, folds: true });
    try {
      for (const name of names) expect(spell(name.toUpperCase())).toBe(name);
    } finally {
      disk.folds = false;
    }
    // One stat for each missed segment of each asked name (3 x 50), and one for each entry of the three folders, listed once.
    expect(disk.stats).toBe(3 * 50 + 1 + 1 + 50);
  });
});

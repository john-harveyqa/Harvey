import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import type * as Fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type * as Path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { listingSpeller, readNamesSafe } from "./fs-walk.js";

// `folds` gives lstat the lookup of a disk that takes a name under either letter case, for a tree written all lower case.
const disk = vi.hoisted(() => ({ stats: 0, folds: false, pathWork: 0, realPaths: 0 }));
// The characters of folder path handed to the path functions: what a step down a path would cost again if it were redone.
vi.mock("node:path", async (original) => {
  const path = await original<typeof Path>();
  const charged = <A extends string[]>(call: (...args: A) => string) => (...args: A): string => {
    disk.pathWork += args.reduce((sum, arg) => sum + arg.length, 0);
    return call(...args);
  };
  return { ...path, join: charged(path.join), relative: charged(path.relative), resolve: charged(path.resolve) };
});
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof Fs>();
  return {
    ...fs,
    realpathSync: Object.assign((path: string) => fs.realpathSync(path), {
      native: (path: string) => {
        disk.realPaths++;
        return fs.realpathSync.native(path);
      },
    }),
    lstatSync: ((path: string, options: { bigint: true }) => {
      // Below a test's tree only: the folders above it are stat-ed once each, and their number is the machine's.
      if (/harvey-speller-[^/]+\//.test(path)) disk.stats++;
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
    // One stat for each missed name asked of a folder (SRC, DEEP and the 50 files), one for each entry of the three folders,
    // and one for each of the two folders stepped into.
    expect(disk.stats).toBe(1 + 1 + 50 + 1 + 1 + 50 + 2);
  });

  // Each listing the speller takes, by the folder it asked for.
  const counted = (root: string) => {
    const listed: string[] = [];
    return { listed, spell: listingSpeller(root, (folder) => (listed.push(folder), readNamesSafe(folder))) };
  };
  const folded = (run: () => void): void => {
    Object.assign(disk, { stats: 0, folds: true });
    try {
      run();
    } finally {
      disk.folds = false;
    }
  };

  it("never lists a folder that a link puts outside the root", () => {
    const outer = tree(["outside/deep/a.ts", "target/src/b.ts"]);
    const root = join(outer, "target");
    symlinkSync("../outside", join(root, "lib"));
    const { listed, spell } = counted(root);
    let spelled: string[] = [];
    folded(() => {
      spelled = ["lib/A.ts", "lib/deep/A.ts", "LIB/deep/A.ts"].map((path) => spell(path));
    });
    expect(listed).toEqual([root]);
    expect(spelled).toEqual(["lib/A.ts", "lib/deep/A.ts", "lib/deep/A.ts"]);
  });

  it("lists and stats a folder once however a link back to it spells the path", () => {
    const names = Array.from({ length: 20 }, (_, i) => `f${i}.ts`);
    const root = tree(names);
    symlinkSync(".", join(root, "l1"));
    symlinkSync(".", join(root, "l2"));
    const { listed, spell } = counted(root);
    const loops = ["l1", "l2", "l1/l1", "l1/l2", "l2/l1", "l2/l2", "l1/l2/l1", "l2/l1/l2"];
    folded(() => {
      for (const loop of loops) for (const name of names) expect(spell(`${loop}/${name.toUpperCase()}`)).toBe(`${loop}/${name}`);
    });
    expect(listed).toEqual([root]);
    // One stat for each name the listing lacks, however many links ask for it, one for each of the folder's 22 entries, and
    // one for each of the two links stepped into, and two more for each to ask how long its chain is (GitLab#4079): one by
    // the listing and one by the step into it.
    expect(disk.stats).toBe(names.length + names.length + 2 + 2 + 2 * 2);
  });

  // GitLab #3998 (489-S3-1): many index entries under one deep chain of folders.
  it.each([
    ["names as the folders spell them", (name: string) => name],
    ["folder names in another case", (name: string) => name.toUpperCase()],
  ])("works on a deep folder chain once, however many names lie beneath it: %s", (_label, asked) => {
    const chain = Array.from({ length: 60 }, () => "d").join("/");
    const names = Array.from({ length: 200 }, (_, i) => `f${i}.ts`);
    const root = tree(names.map((name) => `${chain}/${name}`));
    const work = (count: number): { path: number; stats: number } => {
      const { listed, spell } = counted(root);
      let spent = { path: 0, stats: 0 };
      folded(() => {
        disk.pathWork = 0;
        for (const name of names.slice(0, count)) expect(spell(`${asked(chain)}/${name}`)).toBe(`${chain}/${name}`);
        spent = { path: disk.pathWork, stats: disk.stats };
      });
      expect(listed).toHaveLength(61);
      return spent;
    };
    const one = work(1);
    expect(work(200)).toEqual(one);
  });

  // GitLab #3998 (489-S4-1): a real-path call costs about the square of the depth, so none may be made for a step.
  const chain = Array.from({ length: 60 }, () => "d").join("/");
  const many = Array.from({ length: 100 }, (_, i) => i);
  it.each([
    ["many sibling folders", () => ({ files: many.map((i) => `${chain}/f${i}/x.ts`), links: [], asked: many.map((i) => `${chain}/f${i}/x.ts`) })],
    ["many links to one folder", () => ({ files: [`${chain}/one/x.ts`], links: many.map((i) => [`${chain}/l${i}`, "one"]), asked: many.map((i) => `${chain}/l${i}/x.ts`) })],
    ["many links, each to its own folder", () => ({ files: many.map((i) => `${chain}/f${i}/x.ts`), links: many.map((i) => [`l${i}`, `${chain}/f${i}`]), asked: many.map((i) => `l${i}/x.ts`) })],
  ])("asks for one real path, the root's, under a deep folder chain: %s", (_label, shape) => {
    const { files, links, asked } = shape();
    const root = tree(files);
    for (const [path, target] of links) symlinkSync(target!, join(root, path!));
    disk.realPaths = 0;
    const spell = listingSpeller(root);
    folded(() => {
      for (const path of asked) expect(spell(path.replace("x.ts", "X.TS"))).toBe(path);
    });
    expect(disk.realPaths).toBe(1);
  });

  it("follows relative, absolute, chained and `..` link targets to the folder they lead to, and stops at a loop", () => {
    const outer = tree(["outside/a.ts", "target/src/deep/b.ts"]);
    const root = join(outer, "target");
    const links: [string, string][] = [
      ["relative", "src/deep"],
      ["absolute", join(root, "src/deep")],
      ["chained", "relative"],
      ["up", "src/deep/../deep"],
      ["out-and-back", "../outside/../target/src/deep"],
      ["out", "../outside"],
      ["through-out", "out/../target/src"],
      ["self", "self"],
      ["ping", "pong"],
      ["pong", "ping"],
      ["gone", "no-such"],
    ];
    for (const [name, to] of links) symlinkSync(to, join(root, name));
    const { listed, spell } = counted(root);
    let spelled: string[] = [];
    folded(() => {
      spelled = ["relative", "absolute", "chained", "up", "out-and-back", "through-out/deep", "out", "self", "ping", "gone"].map((folder) => spell(`${folder}/B.ts`));
    });
    expect(spelled).toEqual(["relative/b.ts", "absolute/b.ts", "chained/b.ts", "up/b.ts", "out-and-back/b.ts", "through-out/deep/b.ts", "out/B.ts", "self/B.ts", "ping/B.ts", "gone/B.ts"]);
    expect(listed).toEqual([root, join(root, "src/deep"), join(root, "src")]);
  });
});

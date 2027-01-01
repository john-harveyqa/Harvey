// GitLab #4098: the copy compared every link with every other link, so a few thousand short links held a scan for minutes.
// The work is counted, never timed; the other rows hold what the faster lookup must still stage and refuse.
import { lstatSync, mkdirSync, mkdtempSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, relative } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DIRECTORY_ENTRY_LIMIT, readEntriesSafe, readNamesBounded } from "./fs-walk.js";
import { copyFilteredSourceTree, SourceCopyError } from "./source-copy.js";

const work = vi.hoisted(() => ({ paths: 0 }));
vi.mock("node:path", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:path")>();
  const counted = <A extends unknown[], R>(call: (...args: A) => R) => (...args: A): R => { work.paths++; return call(...args); };
  return { ...original, join: counted(original.join), relative: counted(original.relative) };
});

const roots: string[] = [];
const temp = (): string => {
  const dir = mkdtempSync(join(tmpdir(), "harvey-link-work-"));
  roots.push(dir);
  return dir;
};
afterEach(() => { vi.restoreAllMocks(); for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true }); });

const write = (root: string, path: string, text = "export const x = 1;\n"): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), text);
};
const link = (root: string, path: string, target: string): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  symlinkSync(target, join(root, path));
};

/** Every entry below `root`, one line each: `dir/`, `file`, or `link -> stored target`. */
function listing(root: string, dir = ""): string[] {
  return readNamesBounded(join(root, dir), DIRECTORY_ENTRY_LIMIT, () => new Error(`too many entries in ${dir}`)).flatMap((name) => {
    const path = dir ? `${dir}/${name}` : name;
    const info = lstatSync(join(root, path));
    if (info.isSymbolicLink()) return [`${path} -> ${readlinkSync(join(root, path))}`];
    return info.isDirectory() ? [`${path}/`, ...listing(root, path)] : [path];
  });
}

const refusedLinks = (root: string, tracked?: readonly string[]): readonly string[] | undefined => {
  try {
    copyFilteredSourceTree(root, temp(), () => true, tracked);
    return undefined;
  } catch (error) {
    if (error instanceof SourceCopyError && error.loopLinks !== undefined) return error.loopLinks;
    throw error;
  }
};

describe("the copy's work grows with the number of links, not its square (GitLab #4098)", () => {
  const shapes: ReadonlyArray<readonly [string, (root: string, n: number) => void]> = [
    ["links to one folder", (root, n) => { write(root, "d/a.ts"); for (let i = 0; i < n; i++) link(root, `l${i}`, "d"); }],
    ["links each to its own folder", (root, n) => { for (let i = 0; i < n; i++) { write(root, `d${i}/a.ts`); link(root, `l${i}`, `d${i}`); } }],
    ["links to one file", (root, n) => { write(root, "a.ts"); for (let i = 0; i < n; i++) link(root, `l${i}.ts`, "a.ts"); }],
    // The refusal walks the link graph a second time to name the loop, over the same unconnected links.
    ["links beside one refused loop", (root, n) => { write(root, "d/a.ts"); for (let i = 0; i < n; i++) link(root, `l${i}`, "d"); link(root, "z/self", "."); }],
  ];

  it.each(shapes)("%s", (_name, build) => {
    const count = (n: number): number => {
      const root = temp();
      build(root, n);
      const dest = temp();
      // The refusal's own containment test is a string prefix, which no path call shows.
      const prefixes = vi.spyOn(String.prototype, "startsWith");
      work.paths = 0;
      try {
        copyFilteredSourceTree(root, dest, () => true);
      } catch (error) {
        expect((error as SourceCopyError).loopLinks).toEqual(["z/self"]);
      }
      const total = work.paths + prefixes.mock.calls.length;
      prefixes.mockRestore();
      return total;
    };
    const small = count(100);
    const large = count(200);
    expect(small).toBeGreaterThan(100);
    expect(large / small).toBeLessThan(2.2);
  });
});

describe("the copy stages the same entries as the pairwise comparison did (GitLab #4098)", () => {
  // Linked packages as a package manager lays them out, and a second name for one package outside node_modules.
  const workspace = (): string => {
    const root = temp();
    write(root, "package.json", "{}\n");
    write(root, "packages/a/index.ts");
    write(root, "packages/a/src/secret.ts");
    write(root, "packages/ab/index.ts");
    write(root, "packages/b/index.ts");
    write(root, "apps/web/page.ts");
    link(root, "node_modules/@acme/a", "../../packages/a");
    link(root, "node_modules/@acme/b", "../../packages/b");
    link(root, "apps/web/node_modules/@acme/a", "../../../../packages/a");
    link(root, "packages/a/node_modules/@acme/b", "../../../b");
    link(root, "vendor/a", "../packages/a");
    link(root, "vendor/ab", "../packages/ab");
    link(root, "vendor/index.ts", "../packages/b/index.ts");
    return root;
  };
  const source = [
    "apps/", "apps/web/", "apps/web/page.ts", "package.json", "packages/", "packages/a/", "packages/a/index.ts",
    "packages/a/src/", "packages/a/src/secret.ts", "packages/ab/", "packages/ab/index.ts", "packages/b/", "packages/b/index.ts",
  ];
  const staged = (include: (path: string) => boolean): string[] => {
    const dest = temp();
    copyFilteredSourceTree(workspace(), dest, include);
    return listing(dest).sort();
  };

  it("keeps every linked package as a link when nothing is excluded", () => {
    expect(staged(() => true)).toEqual([
      ...source,
      "apps/web/node_modules/", "apps/web/node_modules/@acme/", "apps/web/node_modules/@acme/a -> ../../../../packages/a",
      "node_modules/", "node_modules/@acme/", "node_modules/@acme/a -> ../../packages/a", "node_modules/@acme/b -> ../../packages/b",
      "packages/a/node_modules/", "packages/a/node_modules/@acme/", "packages/a/node_modules/@acme/b -> ../../../b",
      "vendor/", "vendor/a -> ../packages/a", "vendor/ab -> ../packages/ab", "vendor/index.ts -> ../packages/b/index.ts",
    ].sort());
  });

  it("stages no installed package when node_modules is excluded", () => {
    expect(staged((path) => !path.split("/").includes("node_modules"))).toEqual([
      ...source, "vendor/", "vendor/a -> ../packages/a", "vendor/ab -> ../packages/ab", "vendor/index.ts -> ../packages/b/index.ts",
    ].sort());
  });

  // The one decision that reads a target's population: an exclusion that holds at the alias path only.
  it.each([
    ["a file of the target", "vendor/a/src/secret.ts", ["vendor/a/index.ts", "vendor/a/node_modules/", "vendor/a/node_modules/@acme/", "vendor/a/node_modules/@acme/b/", "vendor/a/node_modules/@acme/b/index.ts", "vendor/a/src/"]],
    ["a link inside the target", "vendor/a/node_modules/@acme/b", ["vendor/a/index.ts", "vendor/a/node_modules/", "vendor/a/node_modules/@acme/", "vendor/a/src/", "vendor/a/src/secret.ts"]],
  ])("copies an alias out file by file when its path excludes %s", (_what, excluded, beneath) => {
    expect(staged((path) => path !== excluded && !path.startsWith("node_modules") && !path.startsWith("apps/web/node_modules"))).toEqual([
      ...source,
      "packages/a/node_modules/", "packages/a/node_modules/@acme/", "packages/a/node_modules/@acme/b -> ../../../b",
      "vendor/", "vendor/a/", ...beneath, "vendor/ab -> ../packages/ab", "vendor/index.ts -> ../packages/b/index.ts",
    ].sort());
  });

  it.each(readEntriesSafe("targets").entries.filter((entry) => entry.isDirectory).map((entry) => entry.name))("stages targets/%s entry for entry", (name) => {
    const dest = temp();
    copyFilteredSourceTree(join("targets", name), dest, () => true);
    expect(listing(dest)).toEqual(listing(join("targets", name)));
  });
});

describe("every directory-link loop is still refused, with the same links named (GitLab #4098, #2617)", () => {
  // `a` and `ab` share a prefix without either holding the other; "" is the tree itself.
  const FOLDERS = ["a", "a/in", "a/in/deep", "ab", "b", "c"];
  const HOMES = ["", ...FOLDERS];
  const holds = (folder: string, path: string): boolean => folder === "" || path === folder || path.startsWith(`${folder}/`);

  /** The links a walk can come back to, by comparing every link with every other: the relation the copy is held to. */
  const onLoops = (links: readonly { path: string; target: string }[]): string[] => links.filter((start) => {
    const seen = new Set<string>();
    const pending = [start];
    while (pending.length > 0) {
      const from = pending.pop()!;
      for (const child of links) {
        if (!holds(from.target, child.path)) continue;
        if (child.path === start.path) return true;
        if (!seen.has(child.path)) { seen.add(child.path); pending.push(child); }
      }
    }
    return false;
  }).map((item) => item.path).sort();

  it("agrees with a pairwise search over 300 generated trees that hold several links each", () => {
    let seed = 4098;
    const pick = (size: number): number => { seed = (seed * 48271) % 2147483647; return seed % size; };
    const outcomes = { staged: 0, refused: 0 };
    for (let tree = 0; tree < 300; tree++) {
      const root = temp();
      for (const folder of FOLDERS) write(root, `${folder}/f.ts`);
      const links = Array.from({ length: 2 + pick(5) }, (_, index) => {
        // The index first in one half of the trees and last in the other, so one shape is met in different orders.
        const path = posix.join(HOMES[pick(HOMES.length)]!, tree % 2 ? `l${index}` : `l${9 - index}`);
        const target = pick(12) === 0 ? "" : FOLDERS[pick(FOLDERS.length)]!;
        link(root, path, relative(join(root, dirname(path)), join(root, target)) || ".");
        return { path, target };
      });
      const expected = onLoops(links);
      expect(refusedLinks(root), JSON.stringify(links)).toEqual(expected.length > 0 ? expected : undefined);
      outcomes[expected.length > 0 ? "refused" : "staged"]++;
    }
    expect(outcomes.refused).toBeGreaterThan(50);
    expect(outcomes.staged).toBeGreaterThan(50);
  });

  it("still refuses a loop whose tracked paths are not spelled in normal form", () => {
    const root = temp();
    write(root, "d/a.ts");
    link(root, "d/back", ".");
    expect(refusedLinks(root, ["d/a.ts", "./d/back"])).toEqual(["./d/back"]);
  });
});

// GitLab #3908: the inventory's work grows with the folders, files and links a tree holds, and not with the number of
// names links give them. Counted, never timed: the entries written, and the real-path calls.

import { mkdirSync, mkdtempSync, rmdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createQuickScanTestHarness } from "./cli/quick-scan-test-support.js";
import { pathIsTooLong } from "./fs-walk.js";
import { loadSourceInventory } from "./detectors/load-sources.js";
import { measureCodebaseSize } from "./scan/codebase-size.js";
import { nonNextWorkspaces } from "./scan/framework-detect.js";
import { doublingChain, flatProduct, linkMesh, writeShape, type TreeShape } from "./source-inventory-shapes.js";
import { productSourceInventory, type ProductSourceInventory, withUnlistedNames } from "./source-inventory.js";
import { FolderNames, type TreeFolder } from "./source-links.js";

const calls = vi.hoisted(() => ({ realpath: 0, tried: 0, trying: "", refused: "" }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const native = (path: string): string => {
    calls.realpath++;
    return actual.realpathSync.native(path);
  };
  return { ...actual, realpathSync: Object.assign((path: string) => actual.realpathSync(path), { native }) };
});
vi.mock("./fs-walk.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./fs-walk.js")>();
  const statSafe: typeof actual.statSafe = (path) => {
    if (calls.trying && String(path).endsWith(calls.trying)) calls.tried++;
    // Every name of the links whose own names hold this.
    if (calls.refused && String(path).includes(calls.refused)) calls.tried++;
    return actual.statSafe(path);
  };
  return { ...actual, statSafe };
});

// The limit on the search for shorter names, lowered so that a tree of this size reaches it.
const LOWER = 10_000;

const bounded = createQuickScanTestHarness({ cpuBound: { budgetMs: 20_000, stallMs: 15_000, wallCeilingMs: 27_000 } });
const dirs: string[] = [];
// Thousands of folders whose own paths are too long to remove them by. Removed here, so a test is not timed for it.
const shortNames: string[] = [];
afterEach(async () => {
  for (const name of shortNames.splice(0)) rmdirSync(name);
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

// Links to the deep folder. What each but the last says it leads to is made longer, so names of more than 33 bytes in the
// folder open by the last alone.
const longThenShort = (base: string, long = 1): TreeShape["links"] => [
  ...Array.from({ length: long }, (_, index) => [`${index}/l`, `../${"./".repeat(Math.floor((Buffer.byteLength(join(base, "root")) + 18) / 2))}<deep>`] as const),
  ["y/l", "../<deep>"],
];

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

  // 504-S1-1: a folder's names are tried until one opens what its own path is too long for. On this chain the last folder
  // has over a million, so the walk that tries them ends at the number it is given and says it did.
  it("stops trying the names of a folder at the bound it is given", () => {
    const folders = Array.from({ length: 21 }, (_, index): TreeFolder => ({ path: index === 0 ? "." : `d${index}`, home: index === 0 ? "." : `d${index}`, base: ".", entries: new Map() }));
    for (const [index, folder] of folders.slice(0, -1).entries()) for (const name of ["a", "b"]) folder.entries.set(name, { name, link: true, folder: folders[index + 1]! });
    let tried = 0;
    const walk = (most: number): number => new FolderNames(folders[0]!, folders, () => false).each(new Set([folders.at(-1)!]), () => { tried++; }, most);

    expect(walk(1_000)).toBe(1_001);
    expect(tried).toBeLessThan(1_000);
  });

  // GitLab #4092: a name turned down costs a system call, and uncounted, every name of one folder cost one for each folder in it.
  it("counts the names it turns down towards the bound", () => {
    const folder = (path: string): TreeFolder => ({ path, home: path, base: ".", entries: new Map() });
    const [root, hub] = [folder("."), folder("hub")];
    const wide = Array.from({ length: 50 }, (_, index) => folder(`w${index}`));
    for (let index = 0; index < 100; index++) root.entries.set(`l${index}`, { name: `l${index}`, link: true, folder: hub });
    for (const held of wide) hub.entries.set(held.path, { name: held.path, link: false, folder: held });
    let asked = 0;
    // The names of the folders in the hub are refused, and no other.
    const names = new FolderNames(root, [root, hub, ...wide], (name) => { asked++; return name.includes("/"); });

    expect(names.each(new Set(wide), () => {}, 200)).toBe(201);
    // The root, four names of the hub, and no more refusals than the bound. Uncounted, 5,100 were asked.
    expect(asked).toBeLessThan(210);
  });

  // What such a search leaves unsettled is left out and named, not dropped. macOS alone counts a link's text with the
  // rest of the name, which is what makes every name here too long.
  it.runIf(process.platform === "darwin")("leaves out what it did not get to try, and names it", () => {
    const long = `out${"k".repeat(60)}`;
    const deep = Array.from({ length: 9 }, () => "a".repeat(98)).join("/");
    const chain = doublingChain(15);
    const root = write({
      files: { ...chain.files, "../outside/lib.ts": "", [`${deep}/z.ts`]: "" },
      links: [...chain.links!, ["short", deep], [`short/${long}`, `${"../".repeat(9)}../outside`], ["d14/end", `../${"./".repeat(40)}${deep}`]],
    });
    // The one name that opens the link is gone while the inventory looks, and back to remove the tree by.
    rmSync(join(root, "short"));
    const inventory = productSourceInventory(root, [], [], LOWER);
    symlinkSync(deep, join(root, "short"));
    rmSync(join(root, "short", long));

    expect(leftOut(inventory, `d14/end/${long}/lib.ts`)).toContain("resolves outside");
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.path.endsWith(long)).map((gap) => gap.kind)).toEqual(["source-alias"]);
  });

  // 504-S2-2: the first name tried opens one link of the deep folder, and more names than the search tries open nothing.
  // The search then ended with that link found and not opened, and the inventory failed on it. Built to the macOS limit:
  // on Linux the first link's own text is longer than a link may hold.
  it.runIf(process.platform === "darwin")("opens the links it found before it stops, and leaves out what it did not get to try", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const longerRoot = 42;
    const before = Buffer.byteLength(join(base, "root")) + longerRoot + 1;
    const longest = 1023;
    // Too long in the deep folder by the root as given and not by the real one, so the system says where it leads.
    const inward = `in${"k".repeat(30)}`;
    const outward = `out${"k".repeat(110)}`;
    // Room for the inward link and not for the outward one.
    const first = `a/${"p".repeat(longest).slice(0, longest - before - inward.length - 13).replace(/p{100}(?=p)/g, `${"p".repeat(99)}/`)}`;
    // Folders that each link to the next twice, with names so long that the last leaves room for neither.
    const levels = 12;
    const wide = Math.floor((longest - before - 40) / levels) - 1;
    const mesh = Array.from({ length: levels }, (_, index) => ["a", "b"].map((name) => [`c${index}/${name.repeat(wide)}`, index === levels - 1 ? "../<deep>" : `../c${index + 1}`] as const)).flat();
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "src/a.ts": "", "../outside/lib.ts": "", "<deep>/z.ts": "" }, longerRoot,
      links: [[first, `${"../".repeat(first.split("/").length - 1)}<deep>`], ...mesh, ["y/l", "../<deep>"], [`y/l/${inward}`, "<up>src"], [`y/l/${outward}`, "<up>../outside"]],
    });
    Object.assign(calls, { tried: 0, trying: `/${outward}` });
    let inventory!: ProductSourceInventory;
    try {
      expect(() => { inventory = productSourceInventory(root, [], [], LOWER); }).not.toThrow();
    } finally {
      calls.trying = "";
      for (const name of [inward, outward]) rmSync(join(root, "y/l", name));
    }

    expect(inventory.exclusionsFor(`y/l/${inward}/a.ts`)).toEqual([]);
    expect(leftOut(inventory, `y/l/${outward}/lib.ts`)).toContain("resolves outside");
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.path.endsWith(outward)).map((gap) => gap.kind)).toEqual(["source-alias"]);
    // Thousands of names were tried, and no more than the search may try.
    expect(calls.tried).toBeGreaterThan(1_000);
    expect(calls.tried).toBeLessThan(10_000);
  });

  // 504-S3-1: the entries that did not open were not taken off the limit, so a search it stopped was taken for one that tried every
  // name, and what was left was neither left out nor named. These rows are built to the macOS limit on a path.
  it.runIf(process.platform === "darwin")("counts each entry that does not open, and leaves out a link beside many files", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const levels = 5;
    const wide = Math.floor((1023 - Buffer.byteLength(join(base, "root")) - 41) / levels) - 4;
    const mesh = Array.from({ length: levels }, (_, index) => ["a", "b"].map((name) => [`c${index}/${name.repeat(wide)}`, index === levels - 1 ? "../<deep>" : `../c${index + 1}`] as const)).flat();
    const outward = `out${"k".repeat(60)}`;
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "../outside/lib.ts": "", "<deep>/z.ts": "" },
      links: [...mesh, ["y/l", "../<deep>"], [`y/l/${outward}`, "<up>../outside"]],
    });
    const files = Array.from({ length: 400 }, (_, index) => `${"n".repeat(60)}${index}`);
    for (const name of files) writeFileSync(join(root, "y/l", name), "");
    Object.assign(calls, { tried: 0, trying: `/${outward}` });
    let inventory: ProductSourceInventory;
    try {
      inventory = productSourceInventory(root, [], [], LOWER);
    } finally {
      calls.trying = "";
      for (const name of [outward, ...files]) rmSync(join(root, "y/l", name));
    }

    expect(inventory.exclusionsFor(`y/l/${outward}/lib.ts`)).not.toEqual([]);
    expect(leftOut(inventory, `y/l/${outward}/lib.ts`)).toContain("resolves outside");
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.path.endsWith(outward)).map((gap) => gap.kind)).toEqual(["source-alias"]);
    // 401 entries do not open by each name, so 25 names use up the 10,000.
    expect(calls.tried).toBeLessThan(30);
  });

  it.runIf(process.platform === "darwin")("leaves out a folder it found and did not get to open", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    // By a root 42 bytes longer nothing in the deep folder opens at its own path. What `0/l` says it leads to is made longer,
    // so by that name `inner` opens and the 10,050 files with longer names do not. They use up the limit in the visit that
    // finds `inner`, before anything in it is listed.
    const inner = "s".repeat(40);
    const padding = "./".repeat(Math.floor((Buffer.byteLength(join(base, "root")) - 13) / 2));
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "../outside/lib.ts": "", "<deep>/z.ts": "" }, longerRoot: 42,
      links: [["0/l", `../${padding}<deep>`], ["y/l", "../<deep>"]],
    });
    const files = Array.from({ length: 10_050 }, (_, index) => `${"f".repeat(84)}${String(index).padStart(6, "0")}`);
    mkdirSync(join(root, "y/l", inner));
    symlinkSync(join(base, "outside"), join(root, "y/l", inner, "out"));
    for (const name of files) writeFileSync(join(root, "y/l", name), "");
    let inventory: ProductSourceInventory;
    let ignored: readonly string[];
    try {
      inventory = productSourceInventory(root, [], [], LOWER);
      ignored = inventory.jscpdIgnoreGlobs;
    } finally {
      for (const name of [inner, ...files]) rmSync(join(root, "y/l", name), { recursive: true });
    }

    expect(inventory.exclusionsFor(`y/l/${inner}/out/lib.ts`)).not.toEqual([]);
    expect(ignored).toContain(`y/l/${inner}/**`);
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.path.endsWith(inner)).map((gap) => gap.kind)).toContain("source-alias");
  });

  // 504-R4-1: tries that opened their entry were taken off the limit too, so a large tree lost files it could read.
  it.runIf(process.platform === "darwin")("leaves nothing out where more entries than the limit all open", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    // By a root 42 bytes longer none of these opens at the deep folder's own path. By the link they all do.
    const inner = "s".repeat(40);
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "<deep>/z.ts": "" }, longerRoot: 42,
      links: [["0/l", "../<deep>"]],
    });
    const files = Array.from({ length: 10_050 }, (_, index) => `${"f".repeat(20)}${String(index).padStart(6, "0")}.ts`);
    mkdirSync(join(root, "0/l", inner));
    writeFileSync(join(root, "0/l", inner, "a.ts"), "");
    for (const name of files) writeFileSync(join(root, "0/l", name), "");
    let inventory: ProductSourceInventory;
    try {
      inventory = productSourceInventory(root, [], [], LOWER);
    } finally {
      for (const name of [inner, ...files]) rmSync(join(root, "0/l", name), { recursive: true });
    }

    expect([...files, `${inner}/a.ts`].filter((name) => inventory.exclusionsFor(`0/l/${name}`).length > 0)).toEqual([]);
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias")).toEqual([]);
  });

  it.runIf(process.platform === "darwin")("leaves nothing out where more folders than the limit all open", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    // As above, with folders: each is entered, and opened by the name it is entered by.
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "<deep>/z.ts": "" }, longerRoot: 42,
      links: [["0/l", "../<deep>"]],
    });
    const folders = Array.from({ length: 2_100 }, (_, index) => `${"d".repeat(20)}${String(index).padStart(6, "0")}`);
    for (const name of folders) {
      mkdirSync(join(root, "0/l", name));
      shortNames.push(join(root, "0/l", name));
    }

    const inventory = productSourceInventory(root, [], [], 2_000);

    expect(folders.filter((name) => inventory.exclusionsFor(`0/l/${name}/a.ts`).length > 0)).toEqual([]);
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias")).toEqual([]);
  });

  // By `0/l` the files open and the link out of the tree does not. The names from `c00` are too long to reach the deep folder,
  // so thousands of folders are entered by them and no try fails there: only the folders entered can end the search.
  const meshThatOpensNothing = (levels: number): { root: string; outward: string; files: string[]; meshLink: string; remove: () => void } => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const longerRoot = 42;
    const before = Buffer.byteLength(join(base, "root")) + longerRoot + 1;
    const padding = "./".repeat(Math.floor((Buffer.byteLength(join(base, "root")) - 13) / 2));
    const outward = `out${"k".repeat(110)}`;
    const wide = Math.floor((1023 - before - 7) / levels);
    const folder = (index: number): string => `c${String(index).padStart(2, "0")}`;
    const mesh = Array.from({ length: levels }, (_, index) => ["a", "b"].map((name) => [`${folder(index)}/${name.repeat(wide)}`, `../${folder(index + 1)}`] as const)).flat();
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "../outside/lib.ts": "", "<deep>/z.ts": "" }, longerRoot,
      links: [["0/l", `../${padding}<deep>`], ...mesh, [`${folder(levels)}/end`, `../${padding}<deep>`], ["y/l", "../<deep>"], [`y/l/${outward}`, "<up>../outside"]],
    });
    const files = Array.from({ length: 200 }, (_, index) => `${"f".repeat(20)}${String(index).padStart(6, "0")}.ts`);
    for (const name of files) writeFileSync(join(root, "y/l", name), "");
    return { root, outward, files, meshLink: `/${"b".repeat(wide)}`, remove: () => { for (const name of [outward, ...files]) rmSync(join(root, "y/l", name)); } };
  };

  it.runIf(process.platform === "darwin")("still stops among folders that open nothing, after others opened", () => {
    const { root, outward, files, meshLink, remove } = meshThatOpensNothing(12);
    Object.assign(calls, { tried: 0, trying: meshLink });
    // The search is the first walk over the names. A later one names a link left out under each name of its folder.
    const walks: Array<{ entered: number; tried: number }> = [];
    const each = FolderNames.prototype.each;
    const spy = vi.spyOn(FolderNames.prototype, "each").mockImplementation(function (this: FolderNames, ...given) {
      const entered = each.apply(this, given);
      walks.push({ entered, tried: calls.tried });
      return entered;
    });
    let inventory: ProductSourceInventory;
    try {
      inventory = productSourceInventory(root, [], [], 2_000);
    } finally {
      spy.mockRestore();
      calls.trying = "";
      remove();
    }

    expect(walks[0]!.tried).toBeGreaterThan(200);
    expect(walks[0]!.tried).toBeLessThan(2_000);
    expect(walks[0]!.entered).toBe(2_001);
    expect(files.filter((name) => inventory.exclusionsFor(`0/l/${name}`).length > 0)).toEqual([]);
    expect(leftOut(inventory, `y/l/${outward}/lib.ts`)).toContain("resolves outside");
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.path.endsWith(outward)).map((gap) => gap.kind)).toEqual(["source-alias"]);
  });

  it.runIf(process.platform === "darwin")("stops a scan's own search at 50,000, and takes no higher limit", () => {
    const { root, remove } = meshThatOpensNothing(14);
    const entered: number[] = [];
    const each = FolderNames.prototype.each;
    // Ended after the search: what follows it here is a row for each of 65,000 names.
    const spy = vi.spyOn(FolderNames.prototype, "each").mockImplementation(function (this: FolderNames, ...given) {
      entered.push(each.apply(this, given));
      throw new Error("the search has ended");
    });
    try {
      expect(() => productSourceInventory(root)).toThrow("the search has ended");
      expect(() => productSourceInventory(root, [], [], Infinity)).toThrow("the search has ended");
    } finally {
      spy.mockRestore();
      remove();
    }

    expect(entered).toEqual([50_001, 50_001]);
  });

  // GitLab #4092. Every name of `<deep>` that the mesh gives is short enough to enter it by, and too long for any folder
  // in it. Each holds a file that only `y/l` opens, which the search meets last.
  it.runIf(process.platform === "darwin")("tries no more names than its limit where each is too long to open", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const levels = 12;
    const wide = Math.floor((1023 - 10 - Buffer.byteLength(join(base, "root")) - 8) / levels) - 1;
    const folder = (index: number): string => `c${String(index).padStart(2, "0")}`;
    const mesh = Array.from({ length: levels }, (_, index) => ["a", "b"].map((name) => [`${folder(index)}/${name.repeat(wide)}`, `../${folder(index + 1)}`] as const)).flat();
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "<deep>/z.ts": "" },
      links: [...mesh, [`${folder(levels)}/end`, "../<deep>"], ["y/l", "../<deep>"]],
    });
    const suffix = "s".repeat(34);
    const inner = Array.from({ length: 100 }, (_, index) => `${String(index).padStart(6, "0")}${suffix}`);
    for (const name of inner) {
      mkdirSync(join(root, "y/l", name));
      writeFileSync(join(root, "y/l", name, `${"f".repeat(60)}.ts`), "");
    }
    Object.assign(calls, { tried: 0, trying: suffix });
    const each = FolderNames.prototype.each;
    // Ended after the search: what follows it names every name that is too long.
    const spy = vi.spyOn(FolderNames.prototype, "each").mockImplementation(function (this: FolderNames, ...given) {
      each.apply(this, given);
      throw new Error("the search has ended");
    });
    try {
      expect(() => productSourceInventory(root, [], [], 2_000)).toThrow("the search has ended");
    } finally {
      spy.mockRestore();
      calls.trying = "";
      for (const name of inner) rmSync(join(root, "y/l", name), { recursive: true });
    }

    expect(calls.tried).toBeGreaterThan(1_000);
    expect(calls.tried).toBeLessThan(2_000);
  });

  // The limit a scan has. Each of these is read by `main`, and was left out while the limit was 10,000.
  it.runIf(process.platform === "darwin")("reads more than ten thousand files that only the second link opens", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const files = Array.from({ length: 10_500 }, (_, index) => `${"f".repeat(30)}${String(index).padStart(6, "0")}.ts`);
    const { root } = writeShape(base, { files: { "package.json": "{}", "<deep>/z.ts": "" }, longerRoot: 42, links: longThenShort(base) });
    for (const name of files) writeFileSync(join(root, "y/l", name), "");
    let inventory: ProductSourceInventory;
    try {
      inventory = productSourceInventory(root);
    } finally {
      for (const name of files) rmSync(join(root, "y/l", name));
    }

    expect(files.filter((name) => inventory.exclusionsFor(`y/l/${name}`).length > 0)).toEqual([]);
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias")).toEqual([]);
  });

  it.runIf(process.platform === "darwin")("reads a file that only the last link opens, after more than ten thousand folders entered", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    // Opened by the first link and entered again by each of the next five, where nothing is left to open.
    const folders = Array.from({ length: 2_100 }, (_, index) => `${"d".repeat(16)}${String(index).padStart(6, "0")}`);
    const last = `${folders.at(-1)}/${"g".repeat(14)}.ts`;
    const { root } = writeShape(base, { files: { "package.json": "{}", "<deep>/z.ts": "" }, longerRoot: 42, links: longThenShort(base, 6) });
    for (const name of folders) {
      mkdirSync(join(root, "y/l", name));
      shortNames.push(join(root, "y/l", name));
    }
    writeFileSync(join(root, "y/l", last), "");
    let inventory: ProductSourceInventory;
    try {
      inventory = productSourceInventory(root);
    } finally {
      rmSync(join(root, "y/l", last));
    }

    expect([...folders.map((name) => `${name}/a.ts`), last].filter((name) => inventory.exclusionsFor(`y/l/${name}`).length > 0)).toEqual([]);
    expect(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias")).toEqual([]);
  });

  it("does not double its work with each level of a doubling chain", () => {
    const [ten, twelve, fourteen] = [10, 12, 14].map((levels) => workOf(doublingChain(levels)));

    expect([ten!.written, twelve!.written, fourteen!.written]).toEqual([3, 3, 3]);
    // Each level adds a folder, a file and two links, so two levels add the same work wherever they are added.
    expect(fourteen!.realpath - twelve!.realpath).toBe(twelve!.realpath - ten!.realpath);
    expect(leftOut(fourteen!.inventory, `d0${"/b".repeat(13)}/vendor`)).toBe("Composer dependency directory declared by d13/composer.json");
  });
});

// `levels` folders in a line, each linked to the next twice, the links deep enough in their folder that the folder the last
// leads to opens by their names and nothing in it does. Every level doubles the names, on macOS and Linux alike.
function longNamedMesh(base: string, levels: number): { links: NonNullable<TreeShape["links"]> } {
  const longest = pathIsTooLong(`${base}/root/${"./".repeat(700)}`) ? 1023 : 4095;
  const wide = Math.floor((longest - 10 - Buffer.byteLength(join(base, "root")) - 8) / levels) - 1;
  const parts = Math.ceil((wide + 1) / 200);
  const part = Math.floor((wide + 1) / parts) - 1;
  const folder = (index: number): string => `c${String(index).padStart(2, "0")}`;
  const before = `${"p".repeat(part)}/`.repeat(parts - 1);
  return {
    links: [
      ...Array.from({ length: levels }, (_, index) => ["a", "b"].map((name) => [`x/.pnpm-store/${folder(index)}/${before}${name.repeat(part)}`, `${"../".repeat(parts)}${folder(index + 1)}`] as const)).flat(),
      ["s", "x/.pnpm-store/c00"],
      [`x/.pnpm-store/${folder(levels)}/end`, "../real"],
    ],
  };
}

describe("more too-long names than can be listed (GitLab #4104)", () => {
  // The names of the one folder at the end of a chain that doubles at each of `levels` folders.
  const chain = (levels: number): TreeFolder[] => {
    const folders = Array.from({ length: levels + 2 }, (_, index): TreeFolder => ({ path: `d${index}`, home: `d${index}`, base: ".", entries: new Map() }));
    for (const [index, folder] of folders.slice(0, levels).entries()) for (const name of ["a", "b"]) folder.entries.set(name, { name, link: true, folder: folders[index + 1]! });
    folders[levels]!.entries.set("x", { name: "x", link: false, folder: folders[levels + 1]! });
    return folders;
  };

  it("lists the first of them, counts the others, and stops looking at the number of entries it is given", () => {
    let asked = 0;
    const overlong = (levels: number, look: number): { names: string[]; more: number; all: boolean } => {
      const folders = chain(levels);
      asked = 0;
      return new FolderNames(folders[0]!, folders, (name) => { asked++; return name.endsWith("/x"); }).overlong(0, 5, look);
    };

    const few = overlong(3, 1_000);
    expect([few.names.length, few.more, few.all]).toEqual([5, 3, true]);
    // Over a million names, of which the walk meets no more than the entries it may look at.
    const many = overlong(20, 1_000);
    expect([many.names.length, many.all]).toEqual([5, false]);
    expect(many.more).toBeGreaterThan(300);
    expect(asked).toBeLessThanOrEqual(1_000);
  });

  // A file's own path is already named by the scratch copy and by quality-scan's reader, and no link gave it its length.
  it("lists a file only by a name that passes a link", () => {
    const leaf: TreeFolder = { path: "d", home: "d", base: ".", entries: new Map(), files: new Set(["deep"]) };
    const root: TreeFolder = { path: ".", home: ".", base: ".", entries: new Map([["l", { name: "l", link: true, folder: leaf }]]), files: new Set(["deep"]) };

    expect(new FolderNames(root, [root, leaf], (name) => name.endsWith("deep")).overlong(0, 5, 100).names).toEqual(["l/deep"]);
  });

  const INNER = "s".repeat(34);

  function tooLongNames(levels: number, inner: number): { root: string; names: string[] } {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "pnpm-lock.yaml": "", "x/.pnpm-store/real/z.ts": "" },
      links: longNamedMesh(base, levels).links,
    });
    const names = Array.from({ length: inner }, (_, index) => `${String(index).padStart(6, "0")}${INNER}`);
    for (const name of names) mkdirSync(join(root, "x/.pnpm-store/real", name));
    return { root, names };
  }

  // 9 levels into 500 folders: 256,000 names. One call was given 128,000 of them as arguments and threw `RangeError`.
  it("finishes where there are more than a call takes as arguments, and says how many it did not list", () => {
    const { root } = tooLongNames(9, 500);
    Object.assign(calls, { tried: 0, trying: INNER });
    let inventory!: ProductSourceInventory;
    try {
      expect(() => { inventory = productSourceInventory(root); }).not.toThrow();
    } finally {
      calls.trying = "";
    }

    const unreadable = inventory.unresolvedConfigurations.filter((gap) => gap.kind === "unreadable");
    const [rollup, ...others] = unreadable.filter((gap) => gap.path.startsWith("("));
    expect([unreadable.length, others.length]).toEqual([1_001, 0]);
    expect(Number(/^\(at least (\d+) more names too long to open, not listed/.exec(rollup!.path)?.[1])).toBeGreaterThan(100_000);
    expect(rollup!.reason).toContain("1000 of those names are listed");
    // GitLab#4165: the one row whose path is not a path says so, which is how the report knows not to encode or count it.
    expect(unreadable.filter((gap) => gap.unlisted)).toEqual([rollup]);
    expect(rollup!.reason).toContain("stopped looking for them after 200000 entries");
    expect(calls.tried).toBeGreaterThan(1_000);
    expect(calls.tried).toBeLessThanOrEqual(200_000);
  });

  // The scan's own walks end on a folder they may not list unless it is disclosed, so those only counted have to be.
  it("lets a walk that follows the links pass the names that were counted and not listed", () => {
    const { root } = tooLongNames(5, 40);
    const inventory = productSourceInventory(root);
    const listed = (): Set<string> => new Set(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "unreadable").map((gap) => gap.path));

    expect([...listed()].filter((path) => path.startsWith("("))).toEqual(["(280 more names too long to open, not listed)"]);
    expect(() => measureCodebaseSize(root, inventory, listed())).toThrow("ENAMETOOLONG");
    const disclosed = withUnlistedNames(inventory, root, listed());
    expect(() => measureCodebaseSize(root, inventory, disclosed)).not.toThrow();
    expect(disclosed.has("package.json")).toBe(false);
  });

  const listedUnreadable = (inventory: ProductSourceInventory): Set<string> => new Set(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "unreadable").map((gap) => gap.path));

  // 536-R1-1: the member scopes copied the listed paths, so this walk met a counted name undisclosed.
  it("lets each workspace member's walk pass the names that were counted and not listed", () => {
    const { root } = tooLongNames(5, 40);
    const inventory = productSourceInventory(root);
    const disclosedUnreadable = withUnlistedNames(inventory, root, listedUnreadable(inventory));

    expect(nonNextWorkspaces(root, { root, inventory, disclosedUnreadable })).toEqual([]);
  });

  // The size walk counts excluded files by the store's own names, which the inventory does not walk and so never names.
  // Linux opened `end` by that name in the tree above and refused the folder under it; this tree does so on both platforms.
  it("goes on past a folder in an excluded store that is too long to open, and says the count leaves it out", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const longest = pathIsTooLong(`${base}/root/${"./".repeat(700)}`) ? 1023 : 4095;
    const deep = "d".repeat(100);
    // Room for the link `l` under the limit, and none for the folder below it.
    let room = longest - 40 - Buffer.byteLength(join(base, "root/x/.pnpm-store"));
    const padding: string[] = [];
    for (; room > 0; room -= padding.at(-1)!.length + 1) padding.push("p".repeat(Math.max(1, Math.min(200, room - 1))));
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "pnpm-lock.yaml": "", [`x/.pnpm-store/real/${deep}/a.ts`]: "" },
      links: [[`x/.pnpm-store/${padding.join("/")}/l`, `${"../".repeat(padding.length)}real`]],
    });

    const size = measureCodebaseSize(root, productSourceInventory(root));
    expect(size.excludedFiles).toBe(1);
    expect(size.definition).toContain("leaves out what is under 1 folder name(s)");
  });

  // 536-R2-1: the search lists such a file again by the name that opens it, and each long name of the folder was then met twice.
  it.each([
    [600, 600, []],
    [1_100, 1_000, ["(100 more names too long to open, not listed)"]],
  ])("lists or counts each of %i files once, however often its entry was listed", (count, shown, rollup) => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const longest = pathIsTooLong(`${base}/root/${"./".repeat(700)}`) ? 1023 : 4095;
    const given = join(base, "r".repeat(124));
    // Folders that end 30 bytes under the limit of a path from `given`, so a name of 50 bytes in them is too long.
    const padding = (letter: string): string => {
      const parts: string[] = [];
      for (let room = longest - 30 - Buffer.byteLength(given) - 1; room > 0; room -= parts.at(-1)!.length + 1) parts.push(letter.repeat(Math.max(1, Math.min(200, room - 1))));
      return parts.join("/");
    };
    const deep = padding("d");
    const long = padding("q");
    const names = Array.from({ length: count }, (_, index) => `${String(index).padStart(4, "0")}${"f".repeat(46)}.ts`);
    const { root } = writeShape(base, {
      files: { "package.json": "{}", ...Object.fromEntries(names.map((name) => [`${deep}/${name}`, ""])) },
      links: [["s", deep], [`${long}/l`, `${"../".repeat(long.split("/").length)}${deep}`]],
    });
    symlinkSync(root, given);

    const rows = productSourceInventory(given).unresolvedConfigurations.filter((gap) => gap.kind === "unreadable").map((gap) => gap.path);
    const listed = rows.filter((path) => path.startsWith(`${long}/l/`));
    expect([listed.length, new Set(listed).size]).toEqual([shown, shown]);
    expect(rows.filter((path) => path.startsWith("("))).toEqual(rollup);
  });

  // 536-R1-2: a file passed over has to be in the rows, by name or in the count, or the report leaves it out silently.
  it.each([
    // 32 names each for the file and for the link to a file beside it.
    ["names each file and file link too long to open", 3, 64, undefined],
    // 1,280 folders and 64 files, of which 1,000 are listed.
    ["counts the files past the names it lists", 40, undefined, "(344 more names too long to open, not listed)"],
  ])("%s and reads the rest of the tree", (_title, folders, named, counted) => {
    const { root } = tooLongNames(5, folders);
    writeFileSync(join(root, "x/.pnpm-store/real", `${"f".repeat(60)}.ts`), "export const a = 1;\n");
    symlinkSync("z.ts", join(root, "x/.pnpm-store/real", `${"l".repeat(60)}.ts`));
    const inventory = productSourceInventory(root);
    const rows = [...listedUnreadable(inventory)];
    const disclosedUnreadable = withUnlistedNames(inventory, root, new Set(rows));

    if (named !== undefined) expect(rows.filter((path) => /\/(f{60}|l{60})\.ts$/.test(path))).toHaveLength(named);
    if (counted !== undefined) expect(rows).toContain(counted);
    expect(() => measureCodebaseSize(root, inventory, disclosedUnreadable)).not.toThrow();
    expect(() => loadSourceInventory(root, { root, inventory, disclosedUnreadable })).not.toThrow();
  });
});

// GitLab #4103: the folder is listed by its real path, and no name of it is short enough to open the links in it.
describe("the search for a name that opens a link (GitLab #4103)", () => {
  it("counts each name it asks about towards its limit, and asks nothing of a name too long as written", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-growth-"));
    dirs.push(base);
    const out = "o".repeat(110);
    const count = 100;
    const { root } = writeShape(base, {
      files: { "package.json": "{}", "pnpm-lock.yaml": "", "x/.pnpm-store/real/z.ts": "", "../outside/lib.ts": "" },
      links: [...longNamedMesh(base, 7).links, ...Array.from({ length: count }, (_, index) => [`x/.pnpm-store/real/${out}${String(index).padStart(3, "0")}`, "../../../../outside"] as const)],
    });
    Object.assign(calls, { tried: 0, trying: "", refused: out });
    let inventory: ProductSourceInventory;
    try {
      inventory = productSourceInventory(root, [], [], 2_000);
      const searched = calls.tried;
      // 128 names each asking about 100 links is 12,800. Each link is also asked about once at the name it is recorded at.
      expect(searched).toBeGreaterThan(1_000);
      expect(searched).toBeLessThanOrEqual(2_000 + 2 * count);
      inventory.exclusionsByName();
      expect(calls.tried - searched).toBeLessThanOrEqual(count);
    } finally {
      calls.refused = "";
    }

    expect(inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias" && gap.path.includes(out))).toHaveLength(count);
  });
});

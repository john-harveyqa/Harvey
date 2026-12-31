import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { pathIsTooLong, readRecursiveSafe } from "./fs-walk.js";
import { CYCLE_NAMES, LEFT_OUT_NAMES, linkedDirectoryGlobs, productInventoryKnipIgnore, productSourceInventory, productSourceInventoryForScope } from "./source-inventory.js";
import { deepFolder, firstNameTooLong, generatedShapes, linkedLine, linkMesh, writeShape, type TreeShape } from "./source-inventory-shapes.js";
import { logicalPaths } from "./source-inventory-superset.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// An audited root and a folder beside it, so a link from one to the other leaves the root.
function tree(files: Record<string, string>, links: ReadonlyArray<readonly [string, string]>): string {
  const base = mkdtempSync(join(tmpdir(), "harvey-inventory-links-"));
  dirs.push(base);
  for (const [path, content] of Object.entries({ ...files, "../outside/lib.ts": "export {};\n" })) {
    const absolute = join(base, "root", path);
    mkdirSync(dirname(absolute), { recursive: true });
    writeFileSync(absolute, content);
  }
  for (const [at, to] of links) {
    const absolute = join(base, "root", at);
    mkdirSync(dirname(absolute), { recursive: true });
    symlinkSync(to, absolute);
  }
  return join(base, "root");
}

// GitLab #3902: the rows of the exclusion table read back, and the string comparisons made, while the inventory is
// built. Assigned by hand because a vi.spyOn keeps every value it saw alive (GitLab #1573).
function workOf(root: string): { rows: number; comparisons: number; gaps: number } {
  const { entries } = Object;
  const { startsWith } = String.prototype;
  let rows = 0;
  let comparisons = 0;
  Object.entries = ((value: object) => {
    const result = entries(value);
    rows += result.length;
    return result;
  }) as typeof Object.entries;
  String.prototype.startsWith = function (this: string, search: string, position?: number) {
    comparisons++;
    return startsWith.call(this, search, position);
  };
  try {
    const gaps = productSourceInventory(root).unresolvedConfigurations.length;
    return { rows, comparisons, gaps };
  } finally {
    Object.entries = entries;
    String.prototype.startsWith = startsWith;
  }
}

function linked(count: number): string {
  const each = Array.from({ length: count }, (_, index) => index);
  return tree(
    { "package.json": "{}", "member/composer.json": "{}", "real/a.ts": "export {};\n" },
    [
      ...each.map((index) => [`away/o${index}`, "../../outside"] as const),
      ...each.map((index) => [`near/i${index}`, "../real"] as const),
    ],
  );
}

describe("work on links as their number grows (GitLab #3902)", () => {
  it("grows no faster than the number of links leaving the root and staying in it", () => {
    const small = workOf(linked(50));
    const large = workOf(linked(200));

    expect([small.gaps, large.gaps]).toEqual([50, 200]);
    // Four times the links: linear work at most quadruples, and the square of the count is sixteen times.
    expect(large.rows, "exclusion rows read").toBeLessThan(small.rows * 4.5);
    expect(large.comparisons, "string comparisons").toBeLessThan(small.comparisons * 4.5);
  });
});

// The entries written into a Map and the strings sliced while the inventory is built: what indexing an exclusion by
// every folder above it costs, which the counts above do not see.
function indexingWorkOf(root: string): { writes: number; slices: number; exclusions: number } {
  const { set } = Map.prototype;
  const { slice } = String.prototype;
  let writes = 0;
  let slices = 0;
  Map.prototype.set = function (this: Map<unknown, unknown>, key: unknown, value: unknown) {
    writes++;
    return set.call(this, key, value);
  };
  String.prototype.slice = function (this: string, start?: number, end?: number) {
    slices++;
    return slice.call(this, start, end);
  };
  try {
    // Under every name, so the work of writing that list is counted too.
    const exclusions = productSourceInventory(root).exclusionsByName().length;
    return { writes, slices, exclusions };
  } finally {
    Map.prototype.set = set;
    String.prototype.slice = slice;
  }
}

describe("work on a folder path written in the client's settings (GitLab #3902)", () => {
  // The store folder need not exist, so nothing bounds how deep the settings say it is.
  const declared = (levels: number, links: ReadonlyArray<readonly [string, string]>) =>
    tree({ "package.json": "{}", "pkg/.npmrc": `store-dir=${"a/".repeat(levels)}store\n` }, links);

  it.each([
    ["no link at all", []],
    ["one link to the folder that declares it", [["inside", "pkg"]]],
  ] as const)("does not grow with its depth, with %s", (_name, links) => {
    // The first inventory a process builds fills tables the later ones read.
    productSourceInventory(declared(1, links));
    const small = indexingWorkOf(declared(50, links));
    const large = indexingWorkOf(declared(2000, links));

    expect(large).toEqual(small);
    // The link repeats the declared folder under its own name.
    expect(small.exclusions).toBe(3 + links.length);
  });
});

describe("what is excluded and named with links leaving the root, links inside it and excluded folders", () => {
  it("is this, for all of them in one inventory", () => {
    const root = tree(
      {
        "package.json": "{}",
        "stryker.config.json": JSON.stringify({ tempDirName: "pkg/dist/tmp" }),
        "pkg/package.json": JSON.stringify({ devDependencies: { vite: "1" } }),
        "pkg/composer.json": "{}",
        "other/composer.json": "{}",
        "pkg/index.ts": "export {};\n",
        "pkg/vendor/dep.ts": "export {};\n",
        "pkg/dist/tmp/t.ts": "export {};\n",
      },
      [
        ["pkg/vendor/escape", "../../../outside"],
        ["other/vendor", "../../outside"],
        ["links/away", "../../outside"],
        ["links/away.ts", "../../outside/lib.ts"],
        ["links/pkg", "../pkg"],
        ["links/tmp", "../pkg/dist/tmp"],
        ["links/dep.ts", "../pkg/vendor/dep.ts"],
        ["links/keep.ts", "../pkg/index.ts"],
      ],
    );

    const inventory = productSourceInventory(root);
    const left = (path: string) => `Source alias ${path} resolves outside the selected source tree; its external population is not assessed`;
    const composer = (member: string) => `Composer dependency directory declared by ${member}/composer.json`;
    const vite = "Vite build output declared by pkg/package.json";
    const stryker = "Stryker temporary directory declared by stryker.config.json";

    const written = (entries: typeof inventory.excludedDirectories) => entries.map((entry) => `${entry.match} ${entry.path}: ${entry.reason}`);

    expect(written(inventory.exclusionsByName())).toEqual([
      "any-depth .git: Git metadata is repository history, not product source",
      `anchored links/away: ${left("links/away")}`,
      `exact links/away.ts: ${left("links/away.ts")}`,
      `exact links/dep.ts: ${composer("pkg")}`,
      `anchored links/pkg/dist: ${vite}`,
      `anchored links/pkg/dist/tmp: ${stryker}`,
      `anchored links/pkg/vendor: ${composer("pkg")}`,
      `anchored links/tmp: ${stryker}`,
      "any-depth node_modules: installed package dependencies are not product source",
      `anchored other/vendor: ${composer("other")}`,
      `anchored pkg/dist: ${vite}`,
      `anchored pkg/dist/tmp: ${stryker}`,
      `anchored pkg/vendor: ${composer("pkg")}`,
    ]);
    // Once each: what links/pkg leads to is recorded at pkg, and links/pkg asks for it there (GitLab #3908).
    expect(written(inventory.excludedDirectories)).toEqual(written(inventory.exclusionsByName()).filter((entry) => !entry.includes(" links/pkg/")));
    expect(inventory.exclusionsFor("links/pkg/dist/tmp/t.ts").map((entry) => `${entry.path}: ${entry.reason}`)).toEqual([`links/pkg/dist: ${vite}`, `links/pkg/dist/tmp: ${stryker}`]);
    // Neither link under a dependency folder is named: other/vendor, and pkg/vendor/escape.
    expect(inventory.unresolvedConfigurations.map((gap) => `${gap.kind} ${gap.path}: ${gap.reason}`)).toEqual([
      `source-alias links/away: ${left("links/away")}`,
      `source-alias links/away.ts: ${left("links/away.ts")}`,
    ]);
  });
});

describe("one row for a link that several names lead to (GitLab #3908)", () => {
  const others = LEFT_OUT_NAMES;
  const rows = (root: string) => productSourceInventory(root).unresolvedConfigurations.filter((gap) => gap.kind === "source-alias");

  it("says so at the link's own path, and still leaves every name out and keeps knip's walk out of it", () => {
    const root = tree({ "web/a.ts": "" }, [["web/away", "../../outside"], ["web/self", "."], ["near", "web"], ["far", "near"]]);
    const inventory = productSourceInventory(root);

    expect(rows(root).map((gap) => [gap.path, gap.reason.endsWith(`. ${others}`)])).toEqual([["web/away", true], ["web/self", true]]);
    for (const name of ["web", "near", "far"]) {
      expect(inventory.excludedDirectoryFor(`${name}/away`)?.reason, name).toContain("Source alias web/away resolves outside");
      expect(inventory.excludedDirectoryFor(`${name}/self`)?.reason, name).toContain("Source directory alias web/self forms a cycle");
      expect(linkedDirectoryGlobs(inventory)).toEqual(expect.arrayContaining([`${name}/away/**`, `${name}/self/**`]));
      expect(inventory.exclusionsFor(`${name}/a.ts`), name).toEqual([]);
    }
  });

  it("does not say it of a link with one name", () => {
    const gaps = rows(tree({ "web/a.ts": "" }, [["web/away", "../../outside"], ["web/self", "."]]));

    expect(gaps.map((gap) => gap.path)).toEqual(["web/away", "web/self"]);
    expect(gaps.filter((gap) => gap.reason.includes(others))).toEqual([]);
  });

  it("names every link of a cycle between folders, each at a name a walk stops at", () => {
    const root = tree({ "a/x.ts": "", "b/d/x.ts": "", "c/x.ts": "" }, [["a/toB", "../b"], ["b/d/toC", "../../c"], ["c/toA", "../a"]]);
    const inventory = productSourceInventory(root);

    expect(rows(root).map((gap) => gap.path)).toEqual(["a/toB/d/toC/toA", "b/d/toC/toA/toB", "c/toA/toB/d/toC"]);
    for (const { path } of rows(root)) expect(inventory.excludedDirectoryFor(path)?.path).toBe(path);
    expect(inventory.exclusionsFor("a/toB/d/toC/x.ts")).toEqual([]);
  });

  // 504-R1-2: two folders that link to each other. a/toB/toA is cut, and b/toA, the same link, is followed and read.
  it("does not say a cycle between folders is left out by the names it is read by", () => {
    const root = tree({ "a/x.ts": "", "b/y.ts": "" }, [["a/toB", "../b"], ["b/toA", "../a"]]);
    const inventory = productSourceInventory(root);

    expect(rows(root).map((gap) => [gap.path, gap.reason.endsWith(CYCLE_NAMES)])).toEqual([["a/toB/toA", true], ["b/toA/toB", true]]);
    expect(inventory.exclusionsFor("b/toA/x.ts")).toEqual([]);
    expect(inventory.exclusionsFor("a/toB/toA/x.ts")).not.toEqual([]);
  });

  // What each row says of the link's other names, held to what the inventory answers for every one of them.
  it("says only what holds at every other name, over generated trees of links and loops", () => {
    const said = { leftOut: 0, cycle: 0, readElsewhere: 0 };
    const wrong: string[] = [];
    // The meshes are nothing but loops; the seeds mix loops with links out, links to files and links to nothing.
    const shapes: ReadonlyArray<readonly [string, TreeShape]> = [["mesh of 3", linkMesh(3)], ["mesh of 4", linkMesh(4)], ...generatedShapes(25).filter(([name]) => name.startsWith("random"))];
    for (const [shape, written] of shapes) {
      const base = mkdtempSync(join(tmpdir(), "harvey-inventory-said-"));
      dirs.push(base);
      const { root } = writeShape(base, written);
      const inventory = productSourceInventory(root);
      const names = logicalPaths(root);
      for (const { kind, path, reason } of inventory.unresolvedConfigurations) {
        if (kind !== "source-alias") continue;
        const others = names.paths.filter((name) => name !== path && names.entryAt.get(name) === names.entryAt.get(path));
        const read = others.filter((name) => inventory.exclusionsFor(name).length === 0);
        const comesBack = (name: string): boolean => names.insideOf.get(dirname(name))!.includes(names.folderAt(name)!);
        if (reason.endsWith(LEFT_OUT_NAMES)) {
          said.leftOut++;
          if (read.length > 0) wrong.push(`${shape}: ${path} is read as ${read[0]}`);
        } else if (reason.endsWith(CYCLE_NAMES)) {
          said.cycle++;
          said.readElsewhere += read.length > 0 ? 1 : 0;
          if (read.some(comesBack)) wrong.push(`${shape}: ${path} is read as ${read.find(comesBack)}`);
        } else {
          // A name beneath a link that is left out needs no word of its own: that link has its row.
          const also = others.find((name) => inventory.exclusionsFor(dirname(name)).length === 0);
          if (also !== undefined) wrong.push(`${shape}: ${path} does not say it is also ${also}`);
        }
      }
    }

    expect(wrong).toEqual([]);
    // Each sentence was written, and the loops are read by other names, which is what the first one denied.
    for (const count of Object.values(said)) expect(count).toBeGreaterThan(10);
  });
});

// 504-S1-1: a folder is listed once, at its own path. Near the longest path the system allows, nothing with a long name
// in it opens there, while a short link to the folder opens the same entries, so a link out of the tree went unseen.
describe("a folder whose own path is too long for what it holds", () => {
  const unlocks: Array<() => void> = [];
  afterEach(() => {
    for (const unlock of unlocks.splice(0)) unlock();
  });
  const at = (shape: TreeShape, within = tmpdir()): string => {
    const base = mkdtempSync(join(within, "harvey-inventory-deep-"));
    dirs.push(base);
    const { root, unlock } = writeShape(base, shape);
    unlocks.push(unlock);
    return root;
  };

  it.each([
    ["an ordinary folder", deepFolder("")],
    ["a folder in a nested package store, which only links reach", deepFolder("x/.pnpm-store/")],
    ["a folder first linked at a very long name", firstNameTooLong],
    // 504-S2-1: the root given by a link longer than the folder it leads to. 30 bytes leave the deep folder itself open
    // and nothing in it; 90 close the folder too, and only its other name lists it.
    ["an ordinary folder, by a root 30 bytes longer", { ...deepFolder(""), longerRoot: 30 }],
    ["an ordinary folder, by a root 90 bytes longer", { ...deepFolder(""), longerRoot: 90 }],
    ["a folder in a nested package store, by a root 90 bytes longer", { ...deepFolder("x/.pnpm-store/"), longerRoot: 90 }],
  ])("leaves out and names a link out of the tree by the name that opens it, in %s", (_name, shape) => {
    const root = at(shape);
    const inventory = productSourceInventory(root);
    const out = `b/l/out${"k".repeat(60)}`;

    // The link is really there, and opens the file outside the root.
    expect(readRecursiveSafe(join(root, out))).toEqual(["lib.ts"]);
    expect(inventory.exclusionsFor(`${out}/lib.ts`)).not.toEqual([]);
    expect(inventory.jscpdIgnoreGlobs).toContain(`${out}/**`);
    expect(productInventoryKnipIgnore(inventory)).toContain(`${out}/**`);
    expect(linkedDirectoryGlobs(inventory)).toContain(`${out}/**`);
    // Knip ends with an error on a pattern longer than a path may be.
    for (const glob of [...inventory.jscpdIgnoreGlobs, ...linkedDirectoryGlobs(inventory)]) expect(pathIsTooLong(join(root, glob)), glob).toBe(false);
    expect(inventory.unfollowedLinks.at(`${out}/lib.ts`)?.path).toBe(out);
    expect(inventory.unresolvedConfigurations).toContainEqual(expect.objectContaining({ kind: "source-alias", path: out, reason: expect.stringContaining(`Source alias ${out} resolves outside`) }));
  });

  it("says a folder a short name lists is unread by its own name alone, by a longer root", () => {
    const inventory = productSourceInventory(at({ ...deepFolder(""), longerRoot: 90 }));
    const unread = inventory.unresolvedConfigurations.filter((gap) => gap.kind === "unreadable").map((gap) => gap.path);

    expect(unread).toEqual([expect.stringMatching(/^a{100}\/.*a\/$/)]);
    expect(inventory.exclusionsFor("b/l/z.ts")).toEqual([]);
  });

  it("names a link back to the folder by the name that opens it", () => {
    // Too long by the root as given and not by the real one, so the system says where it leads.
    const back = `b/l/back${"k".repeat(30)}`;
    const shape = deepFolder("");
    const inventory = productSourceInventory(at({ ...shape, links: [...shape.links!, [back, "."]], longerRoot: 30 }));

    expect(inventory.unresolvedConfigurations).toContainEqual(expect.objectContaining({ kind: "source-alias", path: back, reason: expect.stringContaining("forms a cycle") }));
  });

  // One byte past the limit macOS still resolves a path it no longer opens: `z.ts` in the deep folder by a root 50 bytes
  // longer, where no link lies above the root. The inventory ended on it with an uncaught ENAMETOOLONG.
  it.each([49, 50, 51])("reads the tree by a root %i bytes longer, around the longest path there is", (longerRoot) => {
    const root = at({ ...deepFolder(""), longerRoot }, realpathSync.native(tmpdir()));

    expect(() => productSourceInventory(root)).not.toThrow();
    expect(productSourceInventory(root).exclusionsFor(`b/l/out${"k".repeat(60)}/lib.ts`)).not.toEqual([]);
  });

  it("leaves out nothing for a folder no other name leads to", () => {
    const shape = deepFolder("");
    const root = at({ files: shape.files });

    expect(productSourceInventory(root).unresolvedConfigurations).toEqual([]);
  });
});

// 504-S1-2: the system follows 32 links in one path on macOS and 40 on Linux, so every walk on disk ends there. The names
// a list is written for have to end there too, or their number doubles with each pair of links on a line.
describe("names through more links than the system follows", () => {
  it("are not written: as many names as a walk on disk meets, on a line of folders longer than that", () => {
    const base = mkdtempSync(join(tmpdir(), "harvey-inventory-line-"));
    dirs.push(base);
    const { root } = writeShape(base, linkedLine(48));
    const inventory = productSourceInventory(root);
    const walked = new Set<string>();
    // The walk's own names for the last folder, which holds the one declaration.
    for (const name of logicalPaths(root).paths) if (name.endsWith("/composer.json")) walked.add(name.replace(/composer\.json$/, "vendor"));

    expect(walked.size).toBeGreaterThan(20);
    expect(inventory.exclusionsByName().filter((entry) => entry.path.endsWith("/vendor")).map((entry) => entry.path).sort()).toEqual([...walked].sort());
  });
});

describe("what a link leads to is read where the tree is in doubt (GitLab #3908)", () => {
  const vite = JSON.stringify({ devDependencies: { vite: "1" } });

  it("leaves out what a folder only links reach declares, under each of their names", () => {
    const root = tree(
      { "package.json": "{}", "pnpm-lock.yaml": "", "x/.pnpm-store/real/package.json": vite, "x/.pnpm-store/real/dist/o.js": "", "x/.pnpm-store/real/a.ts": "" },
      [["app", "x/.pnpm-store/real"], ["zed", "x/.pnpm-store/real"]],
    );
    const inventory = productSourceInventory(root);

    for (const name of ["app", "zed"]) {
      expect(inventory.exclusionsFor(`${name}/a.ts`)).toEqual([]);
      expect(inventory.excludedDirectoryFor(`${name}/dist/o.js`)).toMatchObject({ path: `${name}/dist`, reason: "Vite build output declared by app/package.json" });
    }
  });

  it("takes an output that climbs out of the package from the package's own folder, not from the link's", () => {
    const root = tree(
      { "package.json": "{}", "deep/web/package.json": "{}", "deep/web/vite.config.js": "export default { build: { outDir: '../out' } };\n", "deep/out/o.js": "", "out/authored.ts": "" },
      [["near", "deep/web"]],
    );
    const inventory = productSourceInventory(root);

    expect(inventory.excludedDirectoryFor("deep/out/o.js")?.path).toBe("deep/out");
    expect(inventory.exclusionsFor("out/authored.ts")).toEqual([]);
  });

  it("keeps a staged overlay folder that holds a link to a folder, whose files no copy line names", () => {
    const script = [
      'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      ...["a", "b"].flatMap((name) => [`cp $ROOT/live/${name}.ts $ROOT/bak/${name}.ts`, `cp $ROOT/staged/${name}.ts $ROOT/live/${name}.ts`]),
    ].join("\n");
    const files = { "install.sh": script, ...Object.fromEntries(["live/a.ts", "live/b.ts", "staged/a.ts", "staged/b.ts", "src/pay.ts"].map((path) => [path, ""])) };

    expect(productSourceInventory(tree(files, [])).excludedDirectoryFor("staged/a.ts")?.path).toBe("staged");
    expect(productSourceInventory(tree(files, [["staged/more", "../src"]])).exclusionsFor("staged/more/pay.ts")).toEqual([]);
  });

  it("scopes to a package named through a link as to the package itself", () => {
    const root = tree(
      { "package.json": "{}", "stryker.config.json": JSON.stringify({ tempDirName: "web/tmp" }), "web/package.json": vite, "web/tmp/t.ts": "", "web/a.ts": "" },
      [["near", "web"]],
    );
    const paths = (name: string) => productSourceInventoryForScope(root, join(root, name)).excludedDirectories.map((entry) => entry.path);

    expect(paths("web")).toEqual([".git", "dist", "node_modules", "tmp"]);
    expect(paths("near")).toEqual(paths("web"));
  });

  // A walk through links can reach a folder by a name the system refuses for its length, where the folder's own path is
  // well inside it. The readers of the tree fail on such a folder unless the inventory names it, so the walk they share is
  // asked which those are.
  it("names each folder whose name through links is longer than the system allows", () => {
    const each = Array.from({ length: 24 }, (_, index) => index);
    const hop = "h".repeat(200);
    const root = tree(
      Object.fromEntries(each.map((index) => [`f${index}/${"d".repeat(200)}/a.ts`, ""])),
      each.slice(1).map((index) => [`f${index - 1}/${hop}`, `../f${index}`] as const),
    );
    const refused: string[] = [];
    readRecursiveSafe(root, (path) => refused.push(path));

    expect(refused).not.toEqual([]);
    expect(productSourceInventory(root).unresolvedConfigurations.map((gap) => `${gap.kind} ${gap.path}`).sort()).toEqual(refused.map((path) => `unreadable ${path}`).sort());
  });
});

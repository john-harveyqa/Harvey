// GitLab #3908: the comparison a change to the source inventory's link handling is held to. These rows show it reports
// each difference that matters and is quiet when there is none; src/cli/inventory-superset.ts runs it between two
// checkouts over every fixture target and generated tree.

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import * as real from "./source-inventory.js";
import { flatProduct, generatedShapes, linkMesh, writeShape, type TreeShape } from "./source-inventory-shapes.js";
import { compareInventories, logicalPaths, type InventoryModule } from "./source-inventory-superset.js";

const REPO = join(import.meta.dirname, "..");
const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "harvey-inventory-superset-test-"));
  dirs.push(dir);
  return dir;
}

const tree = (shape: TreeShape): string => writeShape(scratch(), shape).root;

// A package whose declared output is reached by two names, a workspace member and a link that leaves the root.
const linked: TreeShape = {
  files: {
    "package.json": JSON.stringify({ workspaces: ["web"] }),
    "web/package.json": JSON.stringify({ devDependencies: { vite: "1" } }),
    "web/dist/out.js": "1;\n",
    "web/index.ts": "export {};\n",
    "../outside/lib.ts": "export {};\n",
  },
  links: [["near", "web"], ["away", "../outside"], ["web/self", "."]],
};

type Inventory = ReturnType<InventoryModule["productSourceInventory"]>;

/** The real module, with `edit` applied to the inventories one entry point returns. Edited in place: the scoped and
 *  as-declared forms are looked up by the object itself. */
function edited(entry: "productSourceInventory" | "productSourceInventoryForScope", edit: (inventory: Inventory) => void): InventoryModule {
  return {
    ...real,
    [entry]: (...args: [string, ...never[]]) => {
      const inventory = (real[entry] as (...given: unknown[]) => Inventory)(...args);
      edit(inventory);
      return inventory;
    },
  };
}

const answersAt = (path: string, answer: (inventory: Inventory) => ReturnType<Inventory["exclusionsFor"]>) => (inventory: Inventory): void => {
  const lookup = inventory.exclusionsFor;
  inventory.exclusionsFor = (asked) => asked === path ? answer({ ...inventory, exclusionsFor: lookup }) : lookup(asked);
};

describe("the names compared", () => {
  it("are every name a walk gives, through links, stopping only at a loop", () => {
    const names = logicalPaths(tree(linked));

    expect(names.paths).toEqual(expect.arrayContaining(["away/lib.ts", "near/dist/out.js", "near/index.ts", "web/dist/out.js", "web/self"]));
    expect(names.paths.filter((path) => path.startsWith("web/self/"))).toEqual([]);
    expect(names.members).toEqual(["web", "near"]);
  });

  it("include more names than there are files, once per route through a mesh", () => {
    expect(logicalPaths(tree(linkMesh(3))).paths.length).toBeGreaterThan(25);
  });
});

describe("the comparison", () => {
  const root = () => tree(linked);
  // A scope inside the root asks the root's inventory, so an edit to one shows in both (GitLab #3908).
  const plain = (lines: readonly string[]) => lines.filter((line) => line.startsWith("[plain]"));

  it("finds nothing between a module and itself, over every way an inventory is asked for", () => {
    const found = compareInventories(real, real, root());

    // Target, plain and the two members, over the names beneath each.
    expect(found.compared).toBeGreaterThan(found.names * 2);
    expect([found.readsLess, found.readsMore, found.reasonChanged, found.disclosures]).toEqual([[], [], [], []]);
  });

  it("refuses a name that is now left out", () => {
    const head = edited("productSourceInventory", answersAt("near/index.ts", () => [{ path: "near", match: "anchored", reason: "new" }]));

    expect(compareInventories(real, head, root()).readsLess).toEqual(["[plain] near/index.ts: now left out: new", "[member near] index.ts: now left out: new"]);
  });

  it("allows a name that is no longer left out, and says which", () => {
    const head = edited("productSourceInventory", answersAt("near/dist/out.js", () => []));

    const found = compareInventories(real, head, root());

    expect(found.readsMore).toEqual(["[plain] near/dist/out.js: no longer left out: Vite build output declared by web/package.json"]);
    expect([plain(found.readsLess), plain(found.reasonChanged)]).toEqual([[], []]);
  });

  it("sees what knip's ignore list newly covers", () => {
    const head = edited("productSourceInventory", (inventory) => {
      const written = inventory.exclusionsByName();
      inventory.exclusionsByName = () => [...written, { path: "web/index.ts", match: "exact", reason: "new" }];
    });

    expect(compareInventories(real, head, root()).readsLess).toContain("[plain] web/index.ts: knipIgnored by the tools' globs false -> true");
  });

  // A change that leaves out what a linked configuration declares, whatever that folder holds. Only names on disk are
  // asked, so it is seen only where a generated tree has something in the folder.
  const losesLinkedOutput = (folder: string): InventoryModule => edited("productSourceInventory", (inventory) => {
    const lookup = inventory.exclusionsFor;
    inventory.exclusionsFor = (asked) => new RegExp(`(^|/)l\\w*/(.*/)?${folder}/`).test(asked) ? [{ path: folder, match: "any-depth", reason: "new" }] : lookup(asked);
  });
  // Six seeds keep the row inside the test budget.
  const refusedOver = (head: InventoryModule, wanted: (name: string) => boolean): string[] => generatedShapes(6)
    .filter(([name]) => wanted(name))
    .flatMap(([name, shape]) => compareInventories(real, head, tree(shape)).readsLess.map((line) => `${name}: ${line}`));

  it("refuses product code under a linked TypeScript output that is newly left out", () => {
    expect(refusedOver(losesLinkedOutput("gen"), (name) => name.startsWith("linked outputs"))).toContain(
      "linked outputs: compilerInputsInTsOutput: [plain] app/lib/gen/api.ts: now left out: new",
    );
  });

  // What an unread tsconfig keeps as source, and what only a tsconfig.json that is itself a link says is compiled.
  it.each(["unreadTsconfig", "tsconfigIsALink"])("refuses product code under a linked output that only a tsconfig keeps, when it is newly left out: %s", (tree) => {
    expect(refusedOver(losesLinkedOutput("dist"), (name) => name === `linked outputs: ${tree}`)).toContain(
      `linked outputs: ${tree}: [plain] app/lib/dist/api.ts: now left out: new`,
    );
  });

  it("asks about source in each kind of linked output in the random trees too", () => {
    const refused = refusedOver(losesLinkedOutput("(gen|built|dist)"), (name) => name.startsWith("random"));

    for (const folder of ["gen", "built", "dist"]) expect(refused.filter((line) => line.includes(`/${folder}/api.ts: now left out`)), folder).not.toEqual([]);
  });

  it("refuses another reason for the same answer", () => {
    const head = edited("productSourceInventory", answersAt("near/dist/out.js", () => [{ path: "near/dist", match: "anchored", reason: "other" }]));

    expect(plain(compareInventories(real, head, root()).reasonChanged)).toEqual(["[plain] near/dist/out.js: Vite build output declared by web/package.json -> other"]);
  });

  it("sees what the tools' ignore globs stop covering, and what they newly cover", () => {
    const withGlobs = (edit: (globs: readonly string[]) => readonly string[]) => edited("productSourceInventory", (inventory) => {
      Object.defineProperty(inventory, "jscpdIgnoreGlobs", { value: edit(inventory.jscpdIgnoreGlobs) });
    });
    const fewer = withGlobs((globs) => globs.filter((glob) => glob !== "near/dist/**"));
    const more = withGlobs((globs) => [...globs, "web/**/*.ts"]);

    expect(compareInventories(real, fewer, root()).readsMore).toContain("[plain] near/dist/out.js: ignored by the tools' globs true -> false");
    expect(compareInventories(real, more, root()).readsLess).toContain("[plain] web/index.ts: ignored by the tools' globs false -> true");
  });

  it("refuses a disclosure that is gone", () => {
    const head = edited("productSourceInventory", (inventory) => { inventory.unresolvedConfigurations = inventory.unresolvedConfigurations.filter((gap) => gap.path !== "away"); });

    expect(compareInventories(real, head, root()).disclosures).toEqual([expect.stringContaining("[plain] gap gone: source-alias away:")]);
  });

  it("refuses a name outside the tree that is no longer left out", () => {
    const head = edited("productSourceInventory", answersAt("away/lib.ts", () => []));

    const found = compareInventories(real, head, root());

    expect(plain(found.readsOutside)).toEqual([expect.stringContaining("[plain] away/lib.ts: no longer left out: Source alias away resolves outside")]);
    expect(found.readsMore).toEqual([]);
  });

  it("compares the inventory scoped to each package", () => {
    const head = edited("productSourceInventoryForScope", answersAt("index.ts", () => [{ path: "index.ts", match: "exact", reason: "scoped" }]));

    expect(compareInventories(real, head, root()).readsLess).toEqual([
      "[member web] index.ts: now left out: scoped",
      "[member near] index.ts: now left out: scoped",
    ]);
  });

  // Several units in one tree: a fact recorded once must still answer for every one of its names, in any order asked.
  it.each([["flat product", flatProduct(3, 3)], ["mesh", linkMesh(3)]])("is quiet on a %s with many names for one folder", (_name, shape) => {
    const found = compareInventories(real, real, tree(shape));

    expect(found.compared).toBeGreaterThan(found.names);
    expect([found.readsLess, found.readsMore, found.reasonChanged, found.disclosures]).toEqual([[], [], [], []]);
  });
});

// 504 round 1: one row for a link where main wrote one for each name. Expected differences hid two defects among 574, so
// each such row is held to what the inventory answers, and what the rule does not cover is still refused.
describe("a link's rows that became one", () => {
  const plain = (lines: readonly string[]) => lines.filter((line) => line.startsWith("[plain]"));
  type Row = Inventory["unresolvedConfigurations"][number];
  const bare = (path: string, link: string): Row => ({ kind: "source-alias", path, reason: real.productSourceInventory(tree(linked)).unfollowedLinks.at(link)!.reason.replace(link, path) });
  /** The base as main was: `rows` in place of this version's rows for links. */
  const wrote = (rows: readonly Row[]): InventoryModule => edited("productSourceInventory", (inventory) => {
    inventory.unresolvedConfigurations = [...inventory.unresolvedConfigurations.filter((gap) => gap.kind !== "source-alias"), ...rows];
  });
  const main = () => wrote([bare("away", "away"), bare("web/self", "web/self"), bare("near/self", "near/self")]);

  it("are accepted where every name still answers and the row says so of each", () => {
    const found = compareInventories(main(), real, tree(linked));

    expect(plain(found.disclosures)).toEqual([]);
    expect(plain(found.linkRows).map((line) => line.split(":")[0] + line.split(":")[1]!)).toEqual(["[plain] link row gone source-alias web/self", "[plain] link row gone source-alias near/self", "[plain] link row new source-alias web/self"]);
  });

  it("are refused from a version that does not answer for a link by its name", () => {
    const without = edited("productSourceInventory", (inventory) => { (inventory as { unfollowedLinks?: unknown }).unfollowedLinks = undefined; });

    expect(plain(compareInventories(main(), without, tree(linked)).disclosures)).toHaveLength(3);
  });

  it("are refused where one name no longer answers", () => {
    const head = edited("productSourceInventory", (inventory) => {
      const { at, below } = inventory.unfollowedLinks;
      inventory.unfollowedLinks = { below, at: (path) => path === "near/self" ? undefined : at(path) };
    });

    expect(plain(compareInventories(main(), head, tree(linked)).disclosures)).toEqual([expect.stringMatching(/gap gone: source-alias near\/self: .*\(asked by this name, the link is not one/)]);
  });

  it.each([
    ["does not say the link has other names", (reason: string) => reason.replace(`. ${real.LEFT_OUT_NAMES}`, ""), [["gone: source-alias near/self", "no link on this name has a row that says it has other names"]]],
    // Such a row speaks for no other name either, so main's own rows are missed too.
    ["says something the rule does not know", (reason: string) => `${reason}. More`, [
      ["gone: source-alias web/self", "no link on this name has a row that says it has other names"],
      ["gone: source-alias near/self", "no link on this name has a row that says it has other names"],
      ["new: source-alias web/self", "its reason is not the one the link has"],
    ]],
  ] as const)("are refused where the one row %s", (_name, reword, refused) => {
    const head = edited("productSourceInventory", (inventory) => {
      inventory.unresolvedConfigurations = inventory.unresolvedConfigurations.map((gap) => gap.path === "web/self" ? { ...gap, reason: reword(gap.reason) } : gap);
    });

    expect(plain(compareInventories(main(), head, tree(linked)).disclosures)).toEqual(refused.map(([row, why]) => expect.stringMatching(new RegExp(`gap ${row}: .*\\(${why}\\)$`))));
  });

  // Two folders that link to each other: a/toB/toA is cut, and the same link is read as b/toA.
  const loop: TreeShape = { files: { "a/x.ts": "", "b/y.ts": "" }, links: [["a/toB", "../b"], ["b/toA", "../a"]] };
  const asMain = () => edited("productSourceInventory", (inventory) => {
    inventory.unresolvedConfigurations = inventory.unresolvedConfigurations.map((gap) => ({ ...gap, reason: gap.reason.replace(`. ${real.CYCLE_NAMES}`, "") }));
  });

  it("are accepted on a loop, and refused there when they say every other name is left out", () => {
    const claims = edited("productSourceInventory", (inventory) => {
      inventory.unresolvedConfigurations = inventory.unresolvedConfigurations.map((gap) => ({ ...gap, reason: gap.reason.replace(real.CYCLE_NAMES, real.LEFT_OUT_NAMES) }));
    });

    expect(plain(compareInventories(asMain(), real, tree(loop)).disclosures)).toEqual([]);
    expect(plain(compareInventories(asMain(), claims, tree(loop)).disclosures)).toEqual([
      expect.stringContaining("(it says every other name is left out, and b/toA is not)"),
      expect.stringContaining("(it says every other name is left out, and a/toB is not)"),
    ]);
  });

  it("are refused on a loop where a name that comes back is read", () => {
    const three: TreeShape = { files: { "a/x.ts": "", "b/y.ts": "", "c/z.ts": "" }, links: [["a/toB", "../b"], ["b/toA", "../a"], ["c/toA", "../a"]] };
    const head = edited("productSourceInventory", answersAt("c/toA/toB/toA", () => []));

    expect(plain(compareInventories(asMain(), real, tree(three)).disclosures)).toEqual([]);
    expect(plain(compareInventories(asMain(), head, tree(three)).disclosures)).toEqual([expect.stringContaining("(it says a name that comes back is left out, and c/toA/toB/toA is not)")]);
  });
});

// 504-R2-1: a package's rows were judged a second time by the whole tree's, which say nothing of the package.
describe("a link's rows in a package's own inventory", () => {
  /** As main wrote them: a row says nothing of the link's other names. */
  const asMain = (): InventoryModule => {
    const bare = (inventory: Inventory): void => {
      inventory.unresolvedConfigurations = inventory.unresolvedConfigurations.map((gap) => ({ ...gap, reason: gap.reason.replace(`. ${real.LEFT_OUT_NAMES}`, "").replace(`. ${real.CYCLE_NAMES}`, "") }));
    };
    return { ...edited("productSourceInventory", bare), productSourceInventoryForScope: edited("productSourceInventoryForScope", bare).productSourceInventoryForScope };
  };
  const withoutRows = edited("productSourceInventoryForScope", (inventory) => {
    inventory.unresolvedConfigurations = inventory.unresolvedConfigurations.filter((gap) => gap.kind !== "source-alias");
  });

  it.each<[string, TreeShape, string[]]>([
    ["though the whole tree still has them", { files: { "package.json": "{}", "web/package.json": "{}", "../outside/lib.ts": "" }, links: [["near", "web"], ["web/away", "../../outside"]] },
      ["[member web] gap gone: source-alias away", "[member near] gap gone: source-alias away"]],
    // The whole tree follows this link, so it has no row for it.
    ["where the link leaves the package for another part of the tree", { files: { "package.json": "{}", "web/package.json": "{}", "web/e/a.ts": "", "lib/b.ts": "" }, links: [["web/also", "e"], ["web/e/lib", "../../lib"]] },
      ["[member web] gap gone: source-alias e/lib"]],
  ])("may not be lost, %s", (_name, shape, lost) => {
    expect(compareInventories(asMain(), real, tree(shape)).disclosures).toEqual([]);
    // The package `web` has the row twice, from its own walk and from the whole tree's.
    expect([...new Set(compareInventories(asMain(), withoutRows, tree(shape)).disclosures.map((line) => line.split(": Source")[0]))]).toEqual(lost);
  });

  // Random tree 6 has a package reached through a loop, whose row spells the link from the package's real folder. Which
  // spelling it is depends on whether the way to the tree passes a link, as macOS's own temporary folder does.
  it("are judged alike whether or not a link leads to the tree", () => {
    const shape = generatedShapes(6).at(-1)![1];
    const plain = join(realpathSync.native(scratch()), "at");
    mkdirSync(plain);
    const { root } = writeShape(plain, shape);
    const through = join(realpathSync.native(scratch()), "elsewhere", "through");
    mkdirSync(join(through, ".."));
    symlinkSync(plain, through);

    for (const named of [root, join(through, "root")]) {
      const found = compareInventories(asMain(), real, named);
      expect(found.linkRows.filter((line) => line.startsWith("[member")).length, named).toBeGreaterThan(0);
      expect(found.disclosures, named).toEqual([]);
    }
  });
});

describe("src/cli/inventory-superset.ts", () => {
  // A base checkout that is this inventory, or one that leaves nothing out, so this one reads less than it.
  function base(body: string): string {
    const checkout = scratch();
    mkdirSync(join(checkout, "src"));
    const here = JSON.stringify(pathToFileURL(join(REPO, "src", "source-inventory.ts")).href);
    writeFileSync(join(checkout, "package.json"), JSON.stringify({ type: "module" }));
    writeFileSync(join(checkout, "src", "source-inventory.ts"), `export * from ${here};\nimport * as real from ${here};\n${body}`);
    return checkout;
  }

  const run = (checkout: string, ...rest: string[]) => spawnSync(process.execPath, ["--import", "tsx", join(REPO, "src", "cli", "inventory-superset.ts"), "--base", checkout, "--root", tree(linked), ...rest], {
    cwd: REPO, encoding: "utf8", timeout: 25_000,
  });

  it("exits 0 when the answers match", () => {
    const result = run(base(""));

    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("0 differences refused");
  });

  it("exits 1, naming the path, when this checkout leaves out what the base read", () => {
    const result = run(base([
      "export function productSourceInventory(root) {",
      "  const inventory = real.productSourceInventory(root);",
      "  inventory.exclusionsFor = () => [];",
      "  return inventory;",
      "}",
    ].join("\n")));

    expect(result.status, result.stderr).toBe(1);
    expect(result.stdout).toContain("[plain] near/dist/out.js: now left out");
  });

  it("judges the checkout --head names", () => {
    const result = run(base(""), "--head", base("export function productSourceInventory(root) {\n  const inventory = real.productSourceInventory(root);\n  inventory.unresolvedConfigurations = [];\n  return inventory;\n}\n"));

    expect(result.status, result.stderr).toBe(1);
    expect(result.stdout).toContain("[plain] gap gone: source-alias away");
  });

  it("exits 2 rather than compare this checkout with itself", () => {
    const result = run(REPO);

    expect(result.status).toBe(2);
    expect(result.stderr).toContain("nothing was compared");
  });
});

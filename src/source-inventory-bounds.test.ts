import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { linkedDirectoryGlobs, productInventoryKnipIgnore, productSourceInventory, productSourceInventoryForScope } from "./source-inventory.js";

// Work is counted at the module boundary, not timed: the real-path calls and the relative-path computations.
const calls = vi.hoisted(() => ({ realpath: 0, relative: 0 }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const native = (path: string): string => {
    calls.realpath++;
    return actual.realpathSync.native(path);
  };
  return { ...actual, realpathSync: Object.assign((path: string) => actual.realpathSync(path), { native }) };
});

vi.mock("node:path", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:path")>();
  return {
    ...actual,
    relative: (from: string, to: string): string => {
      calls.relative++;
      return actual.relative(from, to);
    },
  };
});

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// An audited root and a folder beside it, so a link from one to the other leaves the root.
function tree(files: Record<string, string>, links: ReadonlyArray<readonly [string, string]> = []): string {
  const base = mkdtempSync(join(tmpdir(), "harvey-inventory-bounds-"));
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

const count = (length: number): number[] => Array.from({ length }, (_, index) => index);

function workOf(root: string): { realpath: number; relative: number } {
  calls.realpath = 0;
  calls.relative = 0;
  productSourceInventory(root);
  return { ...calls };
}

describe("work on a shell script's copy lines (GitLab #3907)", () => {
  // Each live file is backed up, then overwritten from a staged one.
  function overlay(files: number): string {
    const each = count(files);
    const script = [
      'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      ...each.flatMap((index) => [`cp $ROOT/live/f${index}.ts $ROOT/bak/f${index}.ts`, `cp $ROOT/staged/f${index}.ts $ROOT/live/f${index}.ts`]),
    ].join("\n");
    return tree({
      "package.json": "{}",
      "install.sh": script,
      ...Object.fromEntries(each.flatMap((index) => [[`live/f${index}.ts`, "export {};\n"], [`staged/f${index}.ts`, "export {};\n"]])),
    });
  }

  it("resolves each path once", () => {
    expect(productSourceInventory(overlay(3)).excludedDirectories.map((entry) => entry.path)).toContain("staged");

    const small = workOf(overlay(50));
    const large = workOf(overlay(200));

    // Four times the lines. One call per earlier line for each line is sixteen times.
    expect(large.realpath).toBeLessThan(small.realpath * 4.5);
  });
});

describe("work on configured output folders against compiler inputs (GitLab #3909)", () => {
  function packages(size: number): string {
    const each = count(size);
    return tree({
      "package.json": "{}",
      "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true, types: [] }, include: ["src"] }),
      ...Object.fromEntries(each.flatMap((index) => [
        [`src/f${index}.ts`, "export {};\n"],
        [`pkg/p${index}/package.json`, JSON.stringify({ devDependencies: { vite: "1" } })],
      ])),
    });
  }

  it("does not test every input for every folder", () => {
    const small = workOf(packages(25));
    const large = workOf(packages(100));

    expect(large.relative).toBeLessThan(small.relative * 4.5);
  });

  it("still keeps a folder that holds an input, under the path the compiler spells or the real one, counting it once", () => {
    const vite = (output: string) => `export default { build: { outDir: "${output}" } };\n`;
    const root = tree(
      {
        "package.json": "{}",
        "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true, types: [] }, files: ["out/a.ts", "linked/b.ts", "other/c.ts", "out-2/d.ts"] }),
        "real/package.json": JSON.stringify({ devDependencies: { vite: "1" } }),
        "real/b.ts": "export {};\n",
        "out/a.ts": "export {};\n",
        "out-2/d.ts": "export {};\n",
        "other/c.ts": "export {};\n",
        "a/vite.config.ts": vite("../out"),
        "b/vite.config.ts": vite("../linked"),
        "c/vite.config.ts": vite("../real"),
        "d/vite.config.ts": vite("../missing"),
        "a/package.json": "{}", "b/package.json": "{}", "c/package.json": "{}", "d/package.json": "{}",
      },
      [["linked", "real"]],
    );
    // The root declares `linked` a second time, through Stryker's report folder.
    writeFileSync(join(root, "stryker.config.json"), JSON.stringify({ jsonReporter: { fileName: "linked/report.json" } }));

    const overlaps = productSourceInventory(root).unresolvedConfigurations
      .filter((gap) => gap.reason.startsWith("Configured output"))
      .map((gap) => `${gap.path}: ${/overlaps (\d+)/.exec(gap.reason)?.[1]}`);

    // `out-2/` is beside `out/`, not in it. `linked/b.ts` is spelled under one name of the folder and real under the
    // other, so each name finds it once.
    expect(overlaps).toEqual(["linked: 1", "out: 1", "real: 1"]);
  });
});

describe("a link named __proto__ at the root (GitLab #3910)", () => {
  it.each([
    ["a folder", "../outside", "anchored", ["__proto__/**"]],
    ["a file", "../outside/lib.ts", "exact", []],
  ])("to %s that leaves the root is excluded and reaches knip", (_kind, to, match, linked) => {
    const inventory = productSourceInventory(tree({ "package.json": "{}" }, [["__proto__", to]]));

    expect(inventory.excludedDirectories.filter((entry) => entry.path === "__proto__").map((entry) => entry.match)).toEqual([match]);
    expect(productInventoryKnipIgnore(inventory)).toContain(match === "exact" ? "__proto__" : "__proto__/**");
    expect(linkedDirectoryGlobs(inventory)).toEqual(linked);
  });

  it("is an ordinary name for a staged overlay folder too", () => {
    const script = [
      'ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
      ...["a", "b"].flatMap((name) => [`cp $ROOT/live/${name}.ts $ROOT/bak/${name}.ts`, `cp $ROOT/__proto__/${name}.ts $ROOT/live/${name}.ts`]),
    ].join("\n");
    const files = ["live/a.ts", "live/b.ts", "__proto__/a.ts", "__proto__/b.ts"];
    const inventory = productSourceInventory(tree({ "package.json": "{}", "install.sh": script, ...Object.fromEntries(files.map((path) => [path, "export {};\n"])) }));

    expect(inventory.excludedDirectories.map((entry) => entry.path)).toContain("__proto__");
  });
});

describe("a folder name that reads like a dependency folder's reason (GitLab #3911)", () => {
  it.each(["plain", "package store", "dependency directory", "pnpm store-dir declared"])("does not decide what is one: declared by %j", (name) => {
    const inventory = productSourceInventory(tree(
      { "package.json": "{}", [`${name}/package.json`]: JSON.stringify({ devDependencies: { vite: "1" } }) },
      [[`${name}/dist/away`, "../../../outside"]],
    ));

    expect(inventory.excludedDirectories.map((entry) => entry.path)).toContain(`${name}/dist/away`);
    expect(inventory.unresolvedConfigurations.map((gap) => `${gap.kind} ${gap.path}`)).toContain(`source-alias ${name}/dist/away`);
  });

  it.each(["plain", "output declared"])("nor what is a configured output: a dependency folder declared by %j stays one", (name) => {
    const inventory = productSourceInventory(tree({
      "package.json": "{}",
      "tsconfig.json": JSON.stringify({ compilerOptions: { noEmit: true, types: [] }, files: [`${name}/vendor/a.ts`] }),
      [`${name}/composer.json`]: "{}",
      [`${name}/vendor/a.ts`]: "export {};\n",
    }));

    expect(inventory.excludedDirectories.map((entry) => entry.path)).toContain(`${name}/vendor`);
  });
});

describe("a configured path of 300,000 folders (GitLab #3932)", () => {
  // Past the number of arguments a call takes: MEASURED on Node 24.19.0, 50,000 spread segments passed and 300,000 threw.
  const deep = `${"a/".repeat(300_000)}out`;
  const vite = `export default { build: { outDir: "${deep}" } };\n`;
  const report = JSON.stringify({ jsonReporter: { fileName: `${deep}/report.json` } });

  it.each<[string, Record<string, string>, string | undefined]>([
    ["Stryker's report file", { "stryker.config.json": report }, deep],
    ["a member's Stryker report file", { "m/package.json": "{}", "m/stryker.config.mjs": `export default ${report};\n` }, `m/${deep}`],
    ["Stryker's temporary folder", { "stryker.config.json": JSON.stringify({ tempDirName: deep }) }, deep],
    ["Vite's output folder", { "vite.config.ts": vite }, deep],
    ["a member's Vite output folder", { "m/package.json": "{}", "m/vite.config.ts": vite }, `m/${deep}`],
    // The store folder is read but never resolved, so this row passed before the fix too.
    ["the pnpm store", { ".npmrc": `store-dir=${deep}\n` }, deep],
  ])("set as %s is returned as an exclusion", (_setting, files, excluded) => {
    const inventory = productSourceInventory(tree({ "package.json": "{}", ...files }));

    expect(inventory.excludedDirectories.some((entry) => entry.path === excluded)).toBe(true);
  });

  // No file system holds a folder this deep, so the input inside it is handed over, as a workspace's root hands its
  // inputs to a member. That is what makes the inventory write the path into a gap and rebase it.
  it("is named in a gap when a compiler input lies inside it, and rebased onto a folder inside the root", () => {
    const root = tree({ "package.json": "{}", "vite.config.ts": vite, "a/index.ts": "export {};\n" });

    const inventory = productSourceInventory(root, [`${root}/${deep}/x.ts`]);
    const scoped = productSourceInventoryForScope(root, join(root, "a"), inventory);

    expect(inventory.unresolvedConfigurations.map((gap) => gap.path === deep && gap.reason.startsWith("Configured output"))).toEqual([true]);
    expect(scoped.unresolvedConfigurations.map((gap) => gap.path === deep.slice("a/".length))).toEqual([true]);
  });
});

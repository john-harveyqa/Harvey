import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { productSourceInventory } from "./source-inventory.js";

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

    expect(inventory.excludedDirectories.map((entry) => `${entry.match} ${entry.path}: ${entry.reason}`)).toEqual([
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
    // Neither link under a dependency folder is named: other/vendor, and pkg/vendor/escape.
    expect(inventory.unresolvedConfigurations.map((gap) => `${gap.kind} ${gap.path}: ${gap.reason}`)).toEqual([
      `source-alias links/away: ${left("links/away")}`,
      `source-alias links/away.ts: ${left("links/away.ts")}`,
    ]);
  });
});

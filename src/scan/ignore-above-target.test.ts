import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ignoreFilesAboveTarget } from "./ignore-above-target.js";

// GitLab #2395: which `.gitignore` files inside the client's checkout M4 leaves unapplied. The walk never goes above the
// checkout root; a `.git` folder is irrelevant to it.
describe("ignoreFilesAboveTarget (#2395)", () => {
  const roots: string[] = [];
  afterEach(() => {
    while (roots.length) rmSync(roots.pop()!, { recursive: true, force: true });
  });
  function tree(files: readonly string[]): string {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-ignore-above-")));
    roots.push(root);
    for (const file of files) {
      mkdirSync(join(root, file, ".."), { recursive: true });
      writeFileSync(join(root, file), "");
    }
    return root;
  }
  const dir = (root: string, rel: string): string => {
    mkdirSync(join(root, rel), { recursive: true });
    return join(root, rel);
  };

  it("names the checkout root's .gitignore for a per-app target, with or without a .git", () => {
    const plain = tree([".gitignore", "apps/web/app.ts"]);
    expect(ignoreFilesAboveTarget(dir(plain, "apps/web"), plain)).toEqual([".gitignore"]);
    const repo = tree([".git/HEAD", ".gitignore", "apps/web/app.ts"]);
    expect(ignoreFilesAboveTarget(dir(repo, "apps/web"), repo)).toEqual([".gitignore"]);
  });

  it("names every .gitignore between the target and the checkout root, root first, for several targets in one run", () => {
    const root = tree([".gitignore", "apps/.gitignore", "apps/web/.gitignore", "tools/cli/x.ts"]);
    const web = dir(root, "apps/web");
    const cli = dir(root, "tools/cli");
    // The target's own .gitignore is applied by M4, so it is not listed; a folder with no file of its own is skipped.
    expect(ignoreFilesAboveTarget(web, root)).toEqual([".gitignore", "apps/.gitignore"]);
    expect(ignoreFilesAboveTarget(cli, root)).toEqual([".gitignore"]);
    expect(ignoreFilesAboveTarget(web, root)).toEqual([".gitignore", "apps/.gitignore"]);
  });

  it("never looks above the checkout root, even when a Git repository and ignore files sit there", () => {
    const outer = tree([".git/HEAD", ".gitignore", "work/clients/.gitignore", "work/clients/acme/app.ts"]);
    const checkout = join(outer, "work", "clients", "acme");
    expect(ignoreFilesAboveTarget(checkout, checkout)).toEqual([]);
    expect(ignoreFilesAboveTarget(dir(outer, "work/clients/acme/apps/web"), checkout)).toEqual([]);
    // With the root one folder up, that folder's file is the checkout's own and is named relative to it.
    expect(ignoreFilesAboveTarget(checkout, join(outer, "work", "clients"))).toEqual([".gitignore"]);
  });

  it("walks nothing when no checkout root is known", () => {
    const outer = tree([".git/HEAD", ".gitignore", "work/acme/app.ts"]);
    expect(ignoreFilesAboveTarget(join(outer, "work", "acme"), undefined)).toEqual([]);
  });

  it("names nothing for a root the target is not inside", () => {
    const root = tree([".gitignore", "a/x.ts", "b/y.ts"]);
    expect(ignoreFilesAboveTarget(join(root, "a"), join(root, "b"))).toEqual([]);
  });
});

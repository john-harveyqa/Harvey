import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ignoreFilesAboveTarget } from "./ignore-above-target.js";

// GitLab #2395: which of the enclosing repository's .gitignore files M4 leaves unapplied. Fake repositories: a `.git` folder
// is all the walk looks for.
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

  it("names the repository root's .gitignore for a subfolder target", () => {
    const root = tree([".git/HEAD", ".gitignore", "apps/web/app.ts"]);
    expect(ignoreFilesAboveTarget(dir(root, "apps/web"))).toEqual([".gitignore"]);
  });

  it("names every .gitignore between the target and the root, root first, in the same run as a sibling target", () => {
    const root = tree([".git/HEAD", ".gitignore", "apps/.gitignore", "apps/web/.gitignore", "tools/cli/x.ts"]);
    const web = dir(root, "apps/web");
    const cli = dir(root, "tools/cli");
    // The target's own .gitignore is applied by M4, so it is not listed; a folder with no file of its own is skipped.
    expect(ignoreFilesAboveTarget(web)).toEqual([".gitignore", "apps/.gitignore"]);
    expect(ignoreFilesAboveTarget(cli)).toEqual([".gitignore"]);
    expect(ignoreFilesAboveTarget(web)).toEqual([".gitignore", "apps/.gitignore"]);
  });

  it("names nothing for a target that is its own repository root, even inside another repository", () => {
    const outer = tree([".git/HEAD", ".gitignore"]);
    const inner = dir(outer, "vendor/inner");
    mkdirSync(join(inner, ".git"));
    expect(ignoreFilesAboveTarget(inner)).toEqual([]);
  });

  it("treats a .git file (a worktree or submodule checkout) as a repository root", () => {
    const root = tree([".git", ".gitignore", "pkg/a.ts"]);
    expect(ignoreFilesAboveTarget(dir(root, "pkg"))).toEqual([".gitignore"]);
  });

  it("names nothing when no folder above the target is a repository root, or none above holds a .gitignore", () => {
    const loose = tree([".gitignore", "apps/web/a.ts"]);
    expect(ignoreFilesAboveTarget(dir(loose, "apps/web"))).toEqual([]);
    const bare = tree([".git/HEAD", "apps/web/a.ts"]);
    expect(ignoreFilesAboveTarget(dir(bare, "apps/web"))).toEqual([]);
  });
});

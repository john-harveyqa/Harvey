// #607: on a workspace monorepo, node_modules/<pkg> is a symlink to the target's own packages/*
// source. A wholesale node_modules symlink resolves those workspace packages back to the ORIGINAL
// (unstubbed) source, so a stub applied to packages/foo is bypassed by a cross-package import.
// mirrorNodeModules must re-point workspace-package symlinks at the COPY instead — these tests
// prove the re-pointed link resolves inside the copy (not the original), while ordinary
// third-party entries still resolve to the original install.

import { cpSync, existsSync, mkdirSync, mkdtempSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { finishes, plantLinkPair, withOverlongPath } from "./__tests__/client-links.js";
import { isDirectorySafe, readNamesSafe } from "./fs-walk.js";
import { afterEach, describe, expect, it } from "vitest";
import { SourceCopyError } from "./source-copy.js";
import { mirrorNodeModules } from "./stub-worktree.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const EXCLUDED = /^(node_modules|\.next|\.git|dist|build|coverage|out|reports|stryker-tmp)$/;

// Builds a target monorepo with two workspace packages symlinked into node_modules (one under an
// @scope dir, one top-level) plus a third-party real-dir package, then a copy that mirrors the
// tree with node_modules excluded — exactly what src/cli/mutation-scan.ts --stub-check produces.
function buildMonorepo(): { target: string; copy: string } {
  const target = mkdtempSync(join(tmpdir(), "harvey-ws-target-"));
  dirs.push(target);
  for (const pkg of ["foo", "bar", "baz"]) {
    mkdirSync(join(target, "packages", pkg), { recursive: true });
    writeFileSync(join(target, "packages", pkg, "index.js"), `module.exports = "${pkg}";\n`);
  }
  // foo ships its own (non-hoisted) node_modules — mirrorNodeModules must relink it into the copy.
  mkdirSync(join(target, "packages", "foo", "node_modules", "left-pad"), { recursive: true });
  writeFileSync(join(target, "packages", "foo", "node_modules", "left-pad", "index.js"), "");

  mkdirSync(join(target, "node_modules", "@scope"), { recursive: true });
  symlinkSync(join(target, "packages", "foo"), join(target, "node_modules", "@scope", "foo"), "dir");
  symlinkSync(join(target, "packages", "bar"), join(target, "node_modules", "bar"), "dir");
  symlinkSync(join(target, "packages", "baz"), join(target, "node_modules", "baz"), "dir");
  // a third-party real-dir package — must keep resolving to the original install
  mkdirSync(join(target, "node_modules", "lodash"), { recursive: true });
  writeFileSync(join(target, "node_modules", "lodash", "index.js"), "");

  const copy = mkdtempSync(join(tmpdir(), "harvey-ws-copy-"));
  dirs.push(copy);
  cpSync(target, copy, {
    recursive: true,
    filter: (src) => !(EXCLUDED.test(basename(src)) && isDirectorySafe(src)),
  });
  return { target, copy };
}

describe("mirrorNodeModules (#607)", () => {
  it("re-points workspace-package symlinks (scoped and top-level) at the COPY, not the original source", () => {
    const { target, copy } = buildMonorepo();
    const mirror = mirrorNodeModules(target, copy);

    // The scoped and top-level workspace packages now resolve INSIDE the copy — a stub written to
    // copy/packages/foo is what a cross-package `require("@scope/foo")` sees.
    expect(realpathSync(join(copy, "node_modules", "@scope", "foo"))).toBe(realpathSync(join(copy, "packages", "foo")));
    expect(realpathSync(join(copy, "node_modules", "bar"))).toBe(realpathSync(join(copy, "packages", "bar")));
    // ...and specifically NOT back at the original (the pre-#607 wholesale-symlink behavior).
    expect(realpathSync(join(copy, "node_modules", "@scope", "foo"))).not.toBe(realpathSync(join(target, "packages", "foo")));

    expect(mirror.repointed).toContain("@scope/foo");
    expect(mirror.repointed).toContain("bar");
    expect(mirror.unresolvedWorkspacePkgs).toHaveLength(0);
  });

  it("keeps ordinary third-party packages resolving to the original install", () => {
    const { target, copy } = buildMonorepo();
    mirrorNodeModules(target, copy);
    expect(realpathSync(join(copy, "node_modules", "lodash"))).toBe(realpathSync(join(target, "node_modules", "lodash")));
  });

  it("relinks a workspace package's own node_modules so its non-hoisted deps still resolve", () => {
    const { target, copy } = buildMonorepo();
    mirrorNodeModules(target, copy);
    expect(realpathSync(join(copy, "packages", "foo", "node_modules", "left-pad"))).toBe(
      realpathSync(join(target, "packages", "foo", "node_modules", "left-pad")),
    );
  });

  it("discloses (never silently drops) a workspace package whose source is not in the copy", () => {
    const { target, copy } = buildMonorepo();
    // Simulate the source having been excluded from the copy — the symlink must fall back to the
    // original AND be reported, not silently point at stale source with no disclosure.
    rmSync(join(copy, "packages", "baz"), { recursive: true, force: true });
    const mirror = mirrorNodeModules(target, copy);
    expect(mirror.unresolvedWorkspacePkgs).toContain("baz");
    expect(realpathSync(join(copy, "node_modules", "baz"))).toBe(realpathSync(join(target, "packages", "baz")));
  });

  // GitLab #3315: a helper package that links back to the package under test. Linked to the original root, a test that
  // went through it never met the stub, and the function was reported as surviving its own deletion.
  it("points a link back to the target's root at the copy's root, scoped or not", () => {
    const { target, copy } = buildMonorepo();
    symlinkSync("..", join(target, "node_modules", "mylib"));
    symlinkSync("../..", join(target, "node_modules", "@scope", "mylib"));
    const mirror = mirrorNodeModules(target, copy);
    for (const name of ["mylib", "@scope/mylib"]) {
      expect(realpathSync(join(copy, "node_modules", name))).toBe(realpathSync(copy));
      expect(mirror.repointed).toContain(name);
    }
  });

  it("treats a first-party folder whose name starts with two dots as inside the target", () => {
    const { target, copy } = buildMonorepo();
    for (const root of [target, copy]) mkdirSync(join(root, "..lib"));
    symlinkSync("../..lib", join(target, "node_modules", "lib"));
    mirrorNodeModules(target, copy);
    expect(realpathSync(join(copy, "node_modules", "lib"))).toBe(realpathSync(join(copy, "..lib")));
  });

  // GitLab #3386: a place in the copy counts as the copy's own only when it is inside it.
  it("writes only inside the copy, and treats a package whose place in the copy leads elsewhere as not in the copy", () => {
    const { target, copy } = buildMonorepo();
    const elsewhere = mkdtempSync(join(tmpdir(), "harvey-ws-elsewhere-"));
    dirs.push(elsewhere);
    rmSync(join(copy, "packages", "foo"), { recursive: true });
    symlinkSync(elsewhere, join(copy, "packages", "foo"));
    const mirror = mirrorNodeModules(target, copy);
    expect(readNamesSafe(elsewhere)).toEqual([]);
    expect(mirror.unresolvedWorkspacePkgs).toEqual(["@scope/foo"]);
    expect(mirror.repointed.sort()).toEqual(["bar", "baz"]);
    expect(realpathSync(join(copy, "node_modules", "@scope", "foo"))).toBe(realpathSync(join(target, "packages", "foo")));
  });

  it("refuses a package whose folder in the copy is not inside the copy, naming it", () => {
    const { target, copy } = buildMonorepo();
    const elsewhere = mkdtempSync(join(tmpdir(), "harvey-ws-elsewhere-"));
    dirs.push(elsewhere);
    mkdirSync(join(copy, "node_modules"));
    symlinkSync(elsewhere, join(copy, "node_modules", "@scope"));
    let refused: unknown;
    try {
      mirrorNodeModules(target, copy);
    } catch (error) {
      refused = error;
    }
    expect(readNamesSafe(elsewhere)).toEqual([]);
    expect(refused).toEqual(new SourceCopyError("Cannot stage installed package node_modules/%40scope/foo: its folder in the copy is not inside the copy"));
  });

  // GitLab #3323: the client-code sandbox opens real paths only, so a link written through the target's own link is refused.
  it("writes its links from the target's real path when the target is named by a link", () => {
    const { target, copy } = buildMonorepo();
    const named = `${target}-link`;
    dirs.push(named);
    symlinkSync(target, named);
    mirrorNodeModules(named, copy);
    expect(readlinkSync(join(copy, "node_modules", "lodash"))).toBe(join(realpathSync(target), "node_modules", "lodash"));
    expect(realpathSync(join(copy, "node_modules", "bar"))).toBe(realpathSync(join(copy, "packages", "bar")));
  });

  // GitLab #3324.
  it("finishes on a committed link pair Node's own resolver never returns from, and follows it as the system does", () => {
    const { target, copy } = buildMonorepo();
    plantLinkPair(join(target, "node_modules"), join(target, "packages", "x"));
    mkdirSync(join(copy, "packages", "x", "k"), { recursive: true });
    finishes(() => mirrorNodeModules(target, copy));
    expect(realpathSync.native(join(copy, "node_modules", "k"))).toBe(realpathSync.native(join(copy, "packages", "x", "k")));
    expect(realpathSync(join(copy, "node_modules", "bar"))).toBe(realpathSync(join(copy, "packages", "bar")));
  });

  // GitLab #3317: the path-length limit this needs is macOS's; Linux resolves the same chain.
  it.runIf(process.platform === "darwin")("leaves out and names a link that opens but whose real path does not resolve", () => {
    const { target, copy } = buildMonorepo();
    withOverlongPath(target, join(target, "packages", "foo"), (via) => {
      symlinkSync(`../${via}`, join(target, "node_modules", "far"));
      expect(isDirectorySafe(join(target, "node_modules", "far"))).toBe(true);
      expect(mirrorNodeModules(target, copy).unresolvedWorkspacePkgs).toEqual(["far"]);
      expect(existsSync(join(copy, "node_modules", "far"))).toBe(false);
      expect(existsSync(join(copy, "node_modules", "bar"))).toBe(true);
    });
  });

  // GitLab #3401.
  it("makes its folder only inside the copy", () => {
    const { target, copy } = buildMonorepo();
    const outside = mkdtempSync(join(tmpdir(), "harvey-ws-outside-"));
    dirs.push(outside);
    rmSync(join(copy, "packages", "foo"), { recursive: true, force: true });
    symlinkSync(outside, join(copy, "packages", "foo"), "dir");
    expect(() => mirrorNodeModules(join(target, "packages", "foo"), join(copy, "packages", "foo"), { source: target, copy })).toThrow(SourceCopyError);
    expect(readNamesSafe(outside)).toEqual([]);
  });
});

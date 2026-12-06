import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { readNamesSafe } from "../fs-walk.js";
import { walkBreadthTree } from "./breadth-walk.js";

// A runner that lists a mode-000 folder anyway (root) shows no defect, so the locked rows skip with a warning that says so.
const canListMode000 = (() => {
  const probe = mkdtempSync(join(tmpdir(), "harvey-breadth-mode000-probe-"));
  try {
    chmodSync(probe, 0);
    try { readNamesSafe(probe); return true; } catch { return false; }
  } finally {
    chmodSync(probe, 0o755);
    rmSync(probe, { recursive: true, force: true });
  }
})();
if (canListMode000) console.warn("breadth-walk unreadable-folder rows skipped: this runner can list a mode-000 folder (running as root)");

const SKIP = new Set(["node_modules", ".git"]);

describe("walkBreadthTree (GitLab #2571)", () => {
  const roots: string[] = [];
  const locked: string[] = [];
  afterEach(() => {
    for (const dir of locked.splice(0)) chmodSync(dir, 0o755);
    for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function tree(files: string[], lockedFolders: string[] = []): string {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-breadth-walk-")));
    roots.push(root);
    for (const file of files) {
      mkdirSync(join(root, file, ".."), { recursive: true });
      writeFileSync(join(root, file), "x\n");
    }
    for (const folder of lockedFolders) {
      mkdirSync(join(root, folder), { recursive: true });
      chmodSync(join(root, folder), 0);
      locked.push(join(root, folder));
    }
    return root;
  }

  it("lists every file outside the skipped folders, relative to the root, and reports no unlisted folder", () => {
    const root = tree(["a.ts", "src/b.tsx", "node_modules/skipped/c.ts", "db/schema.sql"]);
    const walked = walkBreadthTree(root, SKIP);
    expect([...walked.files].sort()).toEqual(["a.ts", "db/schema.sql", "src/b.tsx"]);
    expect(walked.unlisted).toEqual([]);
  });

  it.skipIf(canListMode000)("names a folder it could not list and still lists the files beside it", () => {
    const root = tree(["a.ts", "src/b.ts"], ["locked"]);
    const walked = walkBreadthTree(root, SKIP);
    expect([...walked.files].sort()).toEqual(["a.ts", "src/b.ts"]);
    expect(walked.unlisted).toEqual(["locked/"]);
  });

  // Several unreadable folders in one run, in either creation order and at different depths: each is counted once.
  for (const order of [["x-locked", "src/deep/y-locked"], ["src/deep/y-locked", "x-locked"]]) {
    it.skipIf(canListMode000)(`counts every unlisted folder in one walk (${order.join(" then ")})`, () => {
      const root = tree(["a.ts", "src/deep/ok.ts"], order);
      const walked = walkBreadthTree(root, SKIP);
      expect([...walked.unlisted].sort()).toEqual(["src/deep/y-locked/", "x-locked/"]);
      expect([...walked.files].sort()).toEqual(["a.ts", "src/deep/ok.ts"]);
    });
  }

  it.skipIf(canListMode000)("does not report an unlistable folder that sits inside a skipped one", () => {
    const root = tree(["a.ts"], ["node_modules"]);
    expect(walkBreadthTree(root, SKIP).unlisted).toEqual([]);
  });
});

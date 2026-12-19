import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { readEntriesSafe } from "./fs-walk.js";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { VitalsReport } from "./hotspot-scan.js";
import { buildRawVitalsExport, prepareVitalsRun, vitalsAvailability, vitalsAvailabilityFinding, type VitalsHistoryBinding } from "./vitals-history.js";
import type { AiAuthorshipHistory } from "./ai-authorship-history.js";
import { buildResidualScopeInventory } from "./residual-scope.js";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

const digest = (path: string) => createHash("sha256").update(readFileSync(path)).digest("hex");

describe("prepareVitalsRun source boundary", () => {
  it.each(["unstaged", "staged", "rename", "directory", "spaced", "cached", "recreated", "rename-recreated"])("preserves the live checkout after %s deletion without refreshing the client index", mode => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-source-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(repo, cache);
    execFileSync("git", ["init", "-q"], { cwd: repo });
    execFileSync("git", ["config", "user.email", "fixture@example.test"], { cwd: repo });
    execFileSync("git", ["config", "user.name", "Fixture"], { cwd: repo });
    mkdirSync(join(repo, "src"));
    const deletedPath = mode === "spaced" ? " deleted.ts" : mode === "directory" ? "src/deleted/file.ts" : "src/deleted.ts";
    if (mode === "directory") mkdirSync(join(repo, "src/deleted"));
    writeFileSync(join(repo, deletedPath), "export const deleted = true;\n");
    writeFileSync(join(repo, "src", "modified.ts"), "export const modified = 1;\n");
    writeFileSync(join(repo, "src", "unchanged.ts"), "export const unchanged = true;\n");
    execFileSync("git", ["add", "."], { cwd: repo });
    execFileSync("git", ["commit", "-qm", "fixture"], { cwd: repo });
    if (mode === "rename" || mode === "rename-recreated") {
      execFileSync("git", ["mv", deletedPath, "src/moved.ts"], { cwd: repo });
      if (mode === "rename-recreated") writeFileSync(join(repo, deletedPath), "export const recreated = true;\n");
    }
    else if (mode === "cached") execFileSync("git", ["rm", "--cached", "--", deletedPath], { cwd: repo });
    else if (mode === "recreated") {
      execFileSync("git", ["rm", "--", deletedPath], { cwd: repo });
      writeFileSync(join(repo, deletedPath), "export const recreated = true;\n");
    }
    else if (mode === "staged" || mode === "spaced") execFileSync("git", ["rm", "--", deletedPath], { cwd: repo });
    else if (mode === "directory") execFileSync("git", ["rm", "-r", "--", "src/deleted"], { cwd: repo });
    else rmSync(join(repo, deletedPath));
    writeFileSync(join(repo, "src", "modified.ts"), "export const modified = 2;\n");
    writeFileSync(join(repo, "src", "added.ts"), "export const added = true;\n");
    // A copied checkout retains index stat data from another filesystem instance.
    // Keep bytes unchanged while forcing Git to reconsider its cached timestamps.
    utimesSync(join(repo, "src", "unchanged.ts"), new Date(0), new Date(0));
    const before = digest(join(repo, ".git", "index"));

    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      if (mode === "cached" || mode === "recreated" || mode === "rename-recreated") expect(readFileSync(join(prepared.targetDir, deletedPath), "utf8")).toBe(readFileSync(join(repo, deletedPath), "utf8"));
      else expect(() => readFileSync(join(prepared.targetDir, deletedPath))).toThrow();
      if (mode === "rename" || mode === "rename-recreated") expect(readFileSync(join(prepared.targetDir, "src/moved.ts"), "utf8")).toContain("deleted");
      expect(readFileSync(join(prepared.targetDir, "src", "modified.ts"), "utf8")).toContain("= 2");
      expect(readFileSync(join(prepared.targetDir, "src", "added.ts"), "utf8")).toContain("added");
      expect(digest(join(repo, ".git", "index"))).toBe(before);
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab #2218: a mode-000 file or directory made the copy throw and M3 fail with "Vitals scratch preflight failed".
  // Each is left out and returned for M3-UNREAD-00, and a Git target's HEAD copy of it is not scored as current.
  it.skipIf(process.getuid?.() === 0).each([true, false])("leaves out and names a mode-000 file and directory (Git checkout: %s)", (withGit) => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-unreadable-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(repo, cache);
    mkdirSync(join(repo, "src"));
    mkdirSync(join(repo, "locked"));
    writeFileSync(join(repo, "src", "kept.ts"), "export const kept = 1;\n");
    writeFileSync(join(repo, "src", "secret.ts"), "export const secret = 1;\n");
    writeFileSync(join(repo, "locked", "hidden.ts"), "export const hidden = 1;\n");
    if (withGit) {
      const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
      git("init", "-q");
      git("add", ".");
      git("commit", "-qm", "fixture");
    }
    chmodSync(join(repo, "src", "secret.ts"), 0);
    chmodSync(join(repo, "locked"), 0);
    try {
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.unreadablePaths).toEqual(["locked/", "src/secret.ts"]);
        expect(readFileSync(join(prepared.targetDir, "src", "kept.ts"), "utf8")).toContain("kept");
        expect(existsSync(join(prepared.targetDir, "src", "secret.ts"))).toBe(false);
        expect(existsSync(join(prepared.targetDir, "locked"))).toBe(false);
      } finally {
        prepared.cleanup();
      }
    } finally {
      chmodSync(join(repo, "locked"), 0o755);
    }
  });
});

// GitLab !348 348-S1-1: HEAD can commit a path as a symbolic link to a directory outside the scratch clone while the
// working tree holds a real directory there. The copy wrote the working tree's files through that link, and the
// cleanup of a mode-000 child removed the link target's files recursively. The victim is a temp directory.
describe("prepareVitalsRun never writes or removes through a link in the scratch clone", () => {
  const snapshot = (dir: string): string => JSON.stringify(readRecursive(dir));
  const readRecursive = (dir: string, prefix = ""): [string, string][] => readEntriesSafe(dir).entries.sort((a, b) => a.name.localeCompare(b.name)).flatMap((entry): [string, string][] => {
    return entry.isDirectory ? [[`${prefix}${entry.name}/`, ""], ...readRecursive(entry.path, `${prefix}${entry.name}/`)] : [[`${prefix}${entry.name}`, readFileSync(entry.path, "utf8")]];
  });

  it.skipIf(process.getuid?.() === 0)("leaves a directory a committed link points to byte-for-byte unchanged", () => {
    const victim = mkdtempSync(join(tmpdir(), "harvey-vitals-victim-"));
    const victimVitals = mkdtempSync(join(tmpdir(), "harvey-vitals-victim-db-"));
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-linked-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(victim, victimVitals, repo, cache);
    for (const name of ["store.db", "store.db-wal", "store.db-shm"]) writeFileSync(join(victimVitals, name), `operator ${name}\n`);
    const beforeVitals = snapshot(victimVitals);
    writeFileSync(join(victim, "precious.txt"), "operator data\n");
    mkdirSync(join(victim, "sub"));
    writeFileSync(join(victim, "sub", "keep.txt"), "operator data too\n");
    writeFileSync(join(victim, "file.ts"), "operator original\n");
    const before = snapshot(victim);
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
    git("init", "-q");
    writeFileSync(join(repo, "kept.ts"), "export const kept = 1;\n");
    symlinkSync(victim, join(repo, "a"));
    symlinkSync(join(victim, "file.ts"), join(repo, "g.ts"));
    // GitLab !348 348-S2-1: HEAD's .vitals is where the audit writes its history database.
    symlinkSync(victimVitals, join(repo, ".vitals"));
    git("add", ".");
    git("commit", "-qm", "HEAD commits a directory and a file as links out");
    rmSync(join(repo, "g.ts"));
    writeFileSync(join(repo, "g.ts"), "working tree g\n");
    // The working tree replaces the link with a real directory holding a readable file and two unreadable entries.
    rmSync(join(repo, "a"));
    mkdirSync(join(repo, "a"));
    writeFileSync(join(repo, "a", "file.ts"), "working tree\n");
    writeFileSync(join(repo, "a", "precious.txt"), "working tree\n");
    mkdirSync(join(repo, "a", "sub"));
    chmodSync(join(repo, "a", "precious.txt"), 0);
    chmodSync(join(repo, "a", "sub"), 0);
    // A prior history cache, so the run copies a history database into the scratch clone's .vitals.
    const cacheDb = join(cache, createHash("sha256").update(realpathSync(repo)).digest("hex"), "store.db");
    mkdirSync(dirname(cacheDb), { recursive: true });
    execFileSync("python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('create table h(v text)'); c.commit(); c.close()", cacheDb]);
    let prepared: ReturnType<typeof prepareVitalsRun> | undefined;
    try {
      prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      expect(snapshot(victim)).toBe(before);
      expect(prepared.unreadablePaths).toEqual(["a/precious.txt", "a/sub/"]);
      // The working tree's directory is in the scratch clone as a directory, not as HEAD's link.
      expect(lstatSync(join(prepared.targetDir, "a")).isDirectory()).toBe(true);
      expect(readFileSync(join(prepared.targetDir, "a", "file.ts"), "utf8")).toBe("working tree\n");
      expect(lstatSync(join(prepared.targetDir, "g.ts")).isFile()).toBe(true);
      expect(readFileSync(join(prepared.targetDir, "g.ts"), "utf8")).toBe("working tree g\n");
      expect(prepared.binding.history.status).toBe("usable");
      prepared.removeScratchHistory();
      expect(snapshot(victimVitals)).toBe(beforeVitals);
    } finally {
      prepared?.cleanup();
      chmodSync(join(repo, "a", "sub"), 0o755);
    }
    expect(snapshot(victim)).toBe(before);
    expect(snapshot(victimVitals)).toBe(beforeVitals);
  });

  // GitLab !348 348-R2-2: the working tree replaced a tracked directory with a link (lib/ moved, `lib -> pkg` left in
  // its place). Copying the link over the clone's directory failed with EEXIST and M3 with it.
  it("copies a working-tree link over the directory HEAD has at that path", () => {
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-dir-to-link-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(repo, cache);
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
    git("init", "-q");
    mkdirSync(join(repo, "lib"));
    writeFileSync(join(repo, "lib", "x.ts"), "export const x = 1;\n");
    git("add", ".");
    git("commit", "-qm", "lib is a directory");
    renameSync(join(repo, "lib"), join(repo, "pkg"));
    symlinkSync("pkg", join(repo, "lib"));
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(lstatSync(join(prepared.targetDir, "lib")).isSymbolicLink()).toBe(true);
      expect(readFileSync(join(prepared.targetDir, "pkg", "x.ts"), "utf8")).toBe("export const x = 1;\n");
    } finally {
      prepared.cleanup();
    }
  });
});

// GitLab #2259: the scratch copy keeps a working-tree link as a link, and Vitals reads a tracked path through it (a
// measured real run scored `src/app.py` with the complexity of a file outside the target). A link whose real path is outside
// the target is left out of the copy, HEAD's bytes for the path with it, and is named for M3-ALIAS-00.
describe("prepareVitalsRun and a working-tree link out of the target (#2259)", () => {
  const fixture = () => {
    const outside = mkdtempSync(join(tmpdir(), "harvey-vitals-outside-"));
    const repo = mkdtempSync(join(tmpdir(), "harvey-vitals-link-out-"));
    const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
    roots.push(outside, repo, cache);
    const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
    git("init", "-q");
    return { outside, repo, cache, git };
  };

  it("leaves out a link to a file outside the target, and HEAD's bytes for that path, and names it", () => {
    const { outside, repo, cache, git } = fixture();
    writeFileSync(join(outside, "marker.ts"), "export const outsideMarkerQ7 = 1;\n");
    mkdirSync(join(repo, "src"));
    writeFileSync(join(repo, "src", "app.ts"), "export const app = 1;\n");
    writeFileSync(join(repo, "src", "kept.ts"), "export const kept = 1;\n");
    writeFileSync(join(repo, "src", "inner-target.ts"), "export const inner = 1;\n");
    git("add", ".");
    git("commit", "-qm", "fixture");
    rmSync(join(repo, "src", "app.ts"));
    symlinkSync(join(outside, "marker.ts"), join(repo, "src", "app.ts"));
    // A link that stays inside the target is a link to a file Harvey may read, so it is kept.
    symlinkSync(join(repo, "src", "kept.ts"), join(repo, "src", "alias-inside.ts"));
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(prepared.declinedLinks).toEqual([{ path: "src/app.ts", reason: "symbolic link resolves outside the scanned tree" }]);
      expect(lstatSync(join(prepared.targetDir, "src", "app.ts"), { throwIfNoEntry: false })).toBeUndefined();
      expect(lstatSync(join(prepared.targetDir, "src", "alias-inside.ts")).isSymbolicLink()).toBe(true);
      expect(readFileSync(join(prepared.targetDir, "src", "kept.ts"), "utf8")).toBe("export const kept = 1;\n");
    } finally {
      prepared.cleanup();
    }
  });

  it("names a link in a sub-target relative to that target", () => {
    const { outside, repo, cache, git } = fixture();
    mkdirSync(join(repo, "pkg", "src"), { recursive: true });
    writeFileSync(join(repo, "pkg", "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(repo, "sibling.ts"), "export const sibling = 1;\n");
    git("add", ".");
    git("commit", "-qm", "fixture");
    symlinkSync(outside, join(repo, "pkg", "out"));
    symlinkSync(join(repo, "sibling.ts"), join(repo, "pkg", "to-sibling.ts"));
    git("add", ".");
    git("commit", "-qm", "links");
    const prepared = prepareVitalsRun({ targetDir: join(repo, "pkg"), cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["out", "to-sibling.ts"]);
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab !348 348-R2-2 leftover: `lib -> pkg` replaced a tracked lib/ and a tracked file under it was deleted, so
  // removing it from the clone resolved through the link and failed the preflight.
  it("completes when a tracked directory became a link and a file beneath it is deleted", () => {
    const { outside, repo, cache, git } = fixture();
    mkdirSync(join(repo, "lib"));
    writeFileSync(join(repo, "lib", "x.ts"), "export const x = 1;\n");
    writeFileSync(join(repo, "lib", "y.ts"), "export const y = 1;\n");
    git("add", ".");
    git("commit", "-qm", "lib is a directory");
    writeFileSync(join(outside, "x.ts"), "export const outsideX = 1;\n");
    rmSync(join(repo, "lib"), { recursive: true });
    symlinkSync(outside, join(repo, "lib"));
    const before = readFileSync(join(outside, "x.ts"), "utf8");
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(readFileSync(join(outside, "x.ts"), "utf8")).toBe(before);
      expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["lib"]);
      expect(lstatSync(join(prepared.targetDir, "lib"), { throwIfNoEntry: false })).toBeUndefined();
    } finally {
      prepared.cleanup();
    }
  });

  it("completes over a link kept inside the target with a tracked file deleted beneath it", () => {
    const { repo, cache, git } = fixture();
    mkdirSync(join(repo, "lib"));
    writeFileSync(join(repo, "lib", "x.ts"), "export const x = 1;\n");
    writeFileSync(join(repo, "lib", "y.ts"), "export const y = 1;\n");
    git("add", ".");
    git("commit", "-qm", "lib is a directory");
    renameSync(join(repo, "lib"), join(repo, "pkg"));
    symlinkSync(join(repo, "pkg"), join(repo, "lib"));
    rmSync(join(repo, "pkg", "x.ts"));
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(prepared.declinedLinks).toEqual([]);
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab #2259, 362-R1-2: a link Vitals never reads (ignored, or not in git) is left out of the copy but is no gap.
  it("names no link on a path git does not list for the clone (ignored or untracked)", () => {
    const { outside, repo, cache, git } = fixture();
    writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
    writeFileSync(join(repo, ".gitignore"), ".venv/\n");
    git("add", ".");
    git("commit", "-qm", "fixture");
    mkdirSync(join(repo, ".venv", "bin"), { recursive: true });
    symlinkSync(join(outside, "python3"), join(repo, ".venv", "bin", "python"));
    symlinkSync(join(outside, "new.ts"), join(repo, "untracked-link.ts"));
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(prepared.declinedLinks).toEqual([]);
      expect(lstatSync(join(prepared.targetDir, ".venv", "bin", "python"), { throwIfNoEntry: false })).toBeUndefined();
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab #2259, 362-S2-1: git's output passed execFileSync's 1 MiB default, the failure read as an empty file list, and the
  // seal checked nothing while the declined links vanished from the row. A failed listing now ends the run, and a long one is read.
  describe("the file listing the seal depends on", () => {
    const padded = (repo: string, git: (...args: string[]) => void) => {
      // 9,500 paths of about 140 bytes: well over 1 MiB of `git ls-files -z` output (counted below, no clock involved).
      const dir = join(repo, "d".repeat(100));
      mkdirSync(dir);
      for (let i = 0; i < 9500; i++) writeFileSync(join(dir, `${"f".repeat(30)}${i}.txt`), "x");
      git("add", ".");
    };

    it("reads a listing past 1 MiB and still seals and names a link on a path in it", () => {
      const { outside, repo, cache, git } = fixture();
      writeFileSync(join(outside, "marker.ts"), "export const outsideMarkerQ7 = 1;\n");
      mkdirSync(join(repo, "node_modules", "pkg"), { recursive: true });
      symlinkSync(join(outside, "marker.ts"), join(repo, "node_modules", "pkg", "evil.ts"));
      padded(repo, git);
      git("add", "-f", ".");
      git("commit", "-qm", "fixture");
      expect(execFileSync("git", ["ls-files", "-z"], { cwd: repo, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).length).toBeGreaterThan(1024 * 1024);
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["node_modules/pkg/evil.ts"]);
        expect(lstatSync(join(prepared.targetDir, "node_modules", "pkg", "evil.ts"), { throwIfNoEntry: false })).toBeUndefined();
        expect(prepared.binding.sourceDirty).toBe(false);
      } finally {
        prepared.cleanup();
      }
    });

    // A `git` that fails for one subcommand, found first on PATH.
    const withFailingGit = (subcommand: string, run: () => void) => {
      const bin = mkdtempSync(join(tmpdir(), "harvey-fakegit-"));
      roots.push(bin);
      const real = execFileSync("which", ["git"], { encoding: "utf8" }).trim();
      writeFileSync(join(bin, "git"), `#!/bin/bash\nfor a in "$@"; do if [ "$a" = "${subcommand}" ]; then echo boom >&2; exit 1; fi; done\nexec ${real} "$@"\n`, { mode: 0o755 });
      const previous = process.env.PATH;
      process.env.PATH = `${bin}:${previous ?? ""}`;
      try {
        run();
      } finally {
        process.env.PATH = previous;
      }
    };

    it("ends the run, with a path-free reason and no scratch folder, when git cannot list the clone's files", () => {
      const { repo, cache, git } = fixture();
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", ".");
      git("commit", "-qm", "fixture");
      const tmp = mkdtempSync(join(tmpdir(), "harvey-vitals-tmp-"));
      roots.push(tmp);
      const previousTmp = process.env.TMPDIR;
      process.env.TMPDIR = tmp;
      try {
        withFailingGit("ls-files", () => {
          expect(() => prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" })).toThrow(/git could not list the files of the scratch clone/);
        });
      } finally {
        if (previousTmp === undefined) delete process.env.TMPDIR;
        else process.env.TMPDIR = previousTmp;
      }
      expect(readEntriesSafe(tmp).entries.map((entry) => entry.name).filter((name) => name.startsWith("harvey-vitals-"))).toEqual([]);
    });

    it("does not read a status it could not obtain as a clean tree", () => {
      const { repo, cache, git } = fixture();
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", ".");
      git("commit", "-qm", "fixture");
      withFailingGit("status", () => {
        const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
        try {
          expect(prepared.binding.sourceDirty).toBe(true);
        } finally {
          prepared.cleanup();
        }
      });
    });
  });

  // GitLab #2259, 362-R2-2: a link into a folder the copy leaves out would dangle in the scratch.
  describe("a link into node_modules, .git or .vitals", () => {
    it("copies a linked regular file to the link's path and names a linked directory", () => {
      const { repo, cache, git } = fixture();
      mkdirSync(join(repo, "node_modules", "pk", "sub"), { recursive: true });
      writeFileSync(join(repo, "node_modules", "pk", "i.ts"), "export const inner = 1;\n");
      mkdirSync(join(repo, "src"));
      symlinkSync(join(repo, "node_modules", "pk", "i.ts"), join(repo, "src", "l6.ts"));
      symlinkSync(join(repo, "node_modules", "pk", "sub"), join(repo, "src", "ldir"));
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", "-f", ".");
      git("commit", "-qm", "fixture");
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(readFileSync(join(prepared.targetDir, "src", "l6.ts"), "utf8")).toBe("export const inner = 1;\n");
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["src/ldir"]);
        expect(prepared.declinedLinks[0]!.reason).toMatch(/^symbolic link into a folder the audit copy leaves out/);
      } finally {
        prepared.cleanup();
      }
    });
  });

  // GitLab #2259, 362-R1-2: for a target that is not a Git checkout, the links named are the ones Vitals' own walk reads.
  describe("a target that is not a Git checkout", () => {
    const script = join(homedir(), ".claude", "plugins", "marketplaces", "vitals", "scripts", "vitals_cli.py");
    const build = () => {
      const outside = mkdtempSync(join(tmpdir(), "harvey-vitals-outside-"));
      const target = mkdtempSync(join(tmpdir(), "harvey-vitals-nogit-"));
      const cache = mkdtempSync(join(tmpdir(), "harvey-vitals-cache-"));
      roots.push(outside, target, cache);
      writeFileSync(join(outside, "tool.py"), "x = 1\n");
      writeFileSync(join(outside, "python3"), "binary\n");
      mkdirSync(join(target, ".venv", "bin"), { recursive: true });
      symlinkSync(join(outside, "python3"), join(target, ".venv", "bin", "python"));
      symlinkSync(join(outside, "tool.py"), join(target, "tool.py"));
      symlinkSync(join(outside, "python3"), join(target, "noext"));
      symlinkSync(outside, join(target, "dirlink"));
      writeFileSync(join(target, "a.py"), "y = 2\n");
      return { target, cache };
    };

    it.skipIf(!existsSync(script))("names only the links Vitals' own is_source_file accepts (not hidden, extensionless or directory links)", () => {
      const { target, cache } = build();
      const prepared = prepareVitalsRun({ targetDir: target, cacheRoot: cache, toolVersion: "0.2.0", vitalsScriptPath: script });
      try {
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["tool.py"]);
      } finally {
        prepared.cleanup();
      }
    });

    it("names every link when Vitals could not be asked", () => {
      const { target, cache } = build();
      const prepared = prepareVitalsRun({ targetDir: target, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual([".venv/bin/python", "dirlink", "noext", "tool.py"]);
      } finally {
        prepared.cleanup();
      }
    });
  });

  // GitLab #2259, 362-R2-3: the target is canonicalised once, by the same resolver the links use.
  describe("a target path typed in a different case", () => {
    const caseFlipped = (path: string): string | undefined => {
      const parent = dirname(path);
      const swapped = join(parent, path.slice(parent.length + 1).replace(/[a-z]/g, (c) => c.toUpperCase()));
      return swapped !== path && existsSync(swapped) ? swapped : undefined;
    };

    it.each(["git", "non-git"])("keeps an in-target link and its relative target for a %s target", (kind) => {
      const root = realpathSync(mkdtempSync(join(tmpdir(), "harvey-vitals-case-")));
      roots.push(root);
      const repo = join(root, "target-dir");
      const cache = join(root, "cache");
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(join(repo, "src", "kept.ts"), "export const kept = 1;\n");
      writeFileSync(join(repo, "src", "kept2.ts"), "export const kept2 = 1;\n");
      if (kind === "git") {
        const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "ignore" });
        git("init", "-q");
        git("add", ".");
        git("commit", "-qm", "fixture");
      }
      symlinkSync(join(repo, "src", "kept.ts"), join(repo, "src", "alias.ts"));
      const flipped = caseFlipped(repo);
      // Skipped where the volume is case-sensitive: `TARGET-DIR` is then a different, absent path.
      if (!flipped) return;
      const prepared = prepareVitalsRun({ targetDir: flipped, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.declinedLinks).toEqual([]);
        expect(lstatSync(join(prepared.targetDir, "src", "alias.ts")).isSymbolicLink()).toBe(true);
        expect(readFileSync(join(prepared.targetDir, "src", "kept.ts"), "utf8")).toBe("export const kept = 1;\n");
      } finally {
        prepared.cleanup();
      }
    });
  });

  // GitLab #2259: a tracked directory the working tree replaced with a link to an in-target FILE made the seal throw ENOTDIR.
  it("completes, naming the link, when a tracked directory became a link to an in-target file", () => {
    const { repo, cache, git } = fixture();
    mkdirSync(join(repo, "lib"));
    writeFileSync(join(repo, "lib", "x.ts"), "export const x = 1;\n");
    writeFileSync(join(repo, "other.ts"), "export const other = 1;\n");
    git("add", ".");
    git("commit", "-qm", "lib is a directory");
    rmSync(join(repo, "lib"), { recursive: true });
    symlinkSync(join(repo, "other.ts"), join(repo, "lib"));
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(prepared.declinedLinks).toEqual([{ path: "lib", reason: "a directory the working tree replaced with a link to a file, so no file beneath it was read" }]);
      expect(readFileSync(join(prepared.targetDir, "other.ts"), "utf8")).toBe("export const other = 1;\n");
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab #2259, 362-S1-1: the kernel applies `..` to a link's target; Node's lexical realpath applies it to the text.
  it("declines an absolute link whose text goes through a directory link and `..`", () => {
    const { outside, repo, cache, git } = fixture();
    mkdirSync(join(outside, "odir"));
    writeFileSync(join(outside, "marker.ts"), "export const outsideMarkerQ7 = 1;\n");
    mkdirSync(join(repo, "src"));
    writeFileSync(join(repo, "src", "abslex.ts"), "export const a = 1;\n");
    git("add", ".");
    git("commit", "-qm", "fixture");
    symlinkSync(join(outside, "odir"), join(repo, "src", "olnk"));
    rmSync(join(repo, "src", "abslex.ts"));
    symlinkSync(`${repo}/src/olnk/../marker.ts`, join(repo, "src", "abslex.ts"));
    const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
    try {
      expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["src/abslex.ts"]);
      expect(lstatSync(join(prepared.targetDir, "src", "abslex.ts"), { throwIfNoEntry: false })).toBeUndefined();
    } finally {
      prepared.cleanup();
    }
  });

  // GitLab #2259, 362-S1-2: the tree Vitals reads is checked after the copy, not only what the copy visits.
  describe("the assembled scratch tree", () => {
    const linkTargets = (dir: string): string[] => readEntriesSafe(dir).entries.flatMap((entry) => {
      if (lstatSync(entry.path).isSymbolicLink()) return [entry.path];
      return entry.isDirectory ? linkTargets(entry.path) : [];
    });

    it("drops a committed link under node_modules, which the copy skips, and names it", () => {
      const { outside, repo, cache, git } = fixture();
      writeFileSync(join(outside, "marker.ts"), "export const outsideMarkerQ7 = 1;\n");
      mkdirSync(join(repo, "node_modules", "pkg"), { recursive: true });
      symlinkSync(join(outside, "marker.ts"), join(repo, "node_modules", "pkg", "evil.ts"));
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", "-f", ".");
      git("commit", "-qm", "fixture");
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["node_modules/pkg/evil.ts"]);
        expect(lstatSync(join(prepared.targetDir, "node_modules", "pkg", "evil.ts"), { throwIfNoEntry: false })).toBeUndefined();
      } finally {
        prepared.cleanup();
      }
    });

    it("drops a skip-worktree link the deletion list does not report, and names it", () => {
      const { outside, repo, cache, git } = fixture();
      writeFileSync(join(outside, "marker.ts"), "export const outsideMarkerQ7 = 1;\n");
      mkdirSync(join(repo, "sparse"));
      symlinkSync(join(outside, "marker.ts"), join(repo, "sparse", "hidden.ts"));
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", ".");
      git("commit", "-qm", "fixture");
      git("update-index", "--skip-worktree", "sparse/hidden.ts");
      rmSync(join(repo, "sparse"), { recursive: true });
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["sparse/hidden.ts"]);
        expect(lstatSync(join(prepared.targetDir, "sparse", "hidden.ts"), { throwIfNoEntry: false })).toBeUndefined();
      } finally {
        prepared.cleanup();
      }
    });

    it("leaves no link in the clone that points back into the client's checkout, and nothing readable beneath an in-target directory link", () => {
      const { outside, repo, cache, git } = fixture();
      writeFileSync(join(outside, "marker.ts"), "export const outsideMarkerQ7 = 1;\n");
      mkdirSync(join(repo, "src", "indir"), { recursive: true });
      mkdirSync(join(repo, "lib"));
      writeFileSync(join(repo, "src", "indir", "out.ts"), "export const o = 1;\n");
      symlinkSync(join(outside, "marker.ts"), join(repo, "lib", "out.ts"));
      writeFileSync(join(repo, "src", "kept.ts"), "export const kept = 1;\n");
      git("add", ".");
      git("commit", "-qm", "fixture");
      rmSync(join(repo, "src", "indir"), { recursive: true });
      symlinkSync(join(repo, "lib"), join(repo, "src", "indir"));
      symlinkSync(join(repo, "src", "kept.ts"), join(repo, "src", "alias-inside.ts"));
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.declinedLinks.map((alias) => alias.path)).toEqual(["lib/out.ts"]);
        expect(lstatSync(join(prepared.targetDir, "src", "indir", "out.ts"), { throwIfNoEntry: false })).toBeUndefined();
        const clone = realpathSync(prepared.targetDir);
        for (const link of linkTargets(join(clone, "src"))) expect(realpathSync(link).startsWith(`${clone}/`), link).toBe(true);
        expect(readFileSync(join(clone, "src", "alias-inside.ts"), "utf8")).toBe("export const kept = 1;\n");
      } finally {
        prepared.cleanup();
      }
    });
  });

  // GitLab #2259, 362-S1-3 and 362-R1-1: an error while examining the client's history is a disclosed missing or failed
  // history, and the scratch copy of the client's code never outlives the run.
  describe.skipIf(process.getuid?.() === 0)("a client history the audit may not open", () => {
    const withScratchTmp = (run: (tmp: string) => void) => {
      const tmp = mkdtempSync(join(tmpdir(), "harvey-vitals-tmp-"));
      roots.push(tmp);
      const previous = process.env.TMPDIR;
      process.env.TMPDIR = tmp;
      try {
        run(tmp);
      } finally {
        if (previous === undefined) delete process.env.TMPDIR;
        else process.env.TMPDIR = previous;
      }
    };

    it.each(["directory", "file"])("reports history missing or failed, and leaves no scratch folder, when the %s is mode 000", (shape) => {
      const { repo, cache, git } = fixture();
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      mkdirSync(join(repo, ".vitals"));
      execFileSync("python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('create table h(v text)'); c.commit(); c.close()", join(repo, ".vitals", "store.db")]);
      git("add", "a.ts");
      git("commit", "-qm", "fixture");
      const locked = shape === "directory" ? join(repo, ".vitals") : join(repo, ".vitals", "store.db");
      chmodSync(locked, 0);
      try {
        withScratchTmp((tmp) => {
          const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
          try {
            expect(prepared.binding.history.status).toBe(shape === "directory" ? "missing" : "failed");
            expect(prepared.binding.history.sha256).toBeUndefined();
            expect(prepared.binding.history.reason).toBeTruthy();
          } finally {
            prepared.cleanup();
          }
          expect(readEntriesSafe(tmp).entries.map((entry) => entry.name).filter((name) => name.startsWith("harvey-vitals-"))).toEqual([]);
        });
      } finally {
        chmodSync(locked, 0o755);
      }
    });
  });

  // GitLab !348 348-S3-1: `.vitals -> <outside>` with no audit cache made the run hash and copy the outside store.db.
  describe("the client's own history database", () => {
    const sqlite = (path: string) => execFileSync("python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('create table h(v text)'); c.commit(); c.close()", path]);

    it("is used when it is a regular file inside the checkout", () => {
      const { repo, cache, git } = fixture();
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      mkdirSync(join(repo, ".vitals"));
      sqlite(join(repo, ".vitals", "store.db"));
      git("add", "a.ts");
      git("commit", "-qm", "fixture");
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.binding.history).toMatchObject({ status: "usable", source: "client-checkout" });
      } finally {
        prepared.cleanup();
      }
    });

    // GitLab #2259, 362-S1-1: `store.db -> lnk/../x.db` with `lnk` pointing outside. Lexically that is `.vitals/x.db`
    // (absent); the kernel reads the outside database.
    it("is treated as absent and disclosed when a link goes through a directory link and `..`", () => {
      const { outside, repo, cache, git } = fixture();
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", "a.ts");
      git("commit", "-qm", "fixture");
      mkdirSync(join(outside, "odir"));
      sqlite(join(outside, "x.db"));
      mkdirSync(join(repo, ".vitals"));
      symlinkSync(join(outside, "odir"), join(repo, ".vitals", "lnk"));
      symlinkSync("lnk/../x.db", join(repo, ".vitals", "store.db"));
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.binding.history).toMatchObject({ status: "missing", source: "none" });
        expect(prepared.binding.history.sha256).toBeUndefined();
        expect(prepared.binding.history.reason).toMatch(/^the client checkout's \.vitals\/store\.db was not read: it is not a regular file inside the checkout/);
      } finally {
        prepared.cleanup();
      }
    });

    it.each(["directory", "file", "wal"])("is treated as absent and disclosed when a %s link leads out of the checkout", (shape) => {
      const { outside, repo, cache, git } = fixture();
      writeFileSync(join(repo, "a.ts"), "export const a = 1;\n");
      git("add", "a.ts");
      git("commit", "-qm", "fixture");
      sqlite(join(outside, "store.db"));
      writeFileSync(join(outside, "store.db-wal"), "outside wal\n");
      if (shape === "directory") symlinkSync(outside, join(repo, ".vitals"));
      else {
        mkdirSync(join(repo, ".vitals"));
        if (shape === "file") symlinkSync(join(outside, "store.db"), join(repo, ".vitals", "store.db"));
        else {
          sqlite(join(repo, ".vitals", "store.db"));
          symlinkSync(join(outside, "store.db-wal"), join(repo, ".vitals", "store.db-wal"));
        }
      }
      const prepared = prepareVitalsRun({ targetDir: repo, cacheRoot: cache, toolVersion: "0.2.0" });
      try {
        expect(prepared.binding.history.status).toBe("missing");
        expect(prepared.binding.history.source).toBe("none");
        expect(prepared.binding.history.sha256).toBeUndefined();
        expect(prepared.binding.history.reason).toMatch(/^the client checkout's \.vitals\/store\.db(-wal)? was not read: it is not a regular file inside the checkout/);
        expect(existsSync(prepared.historyDbPath)).toBe(false);
        // The reason reaches the M3 availability row's history-trend line (M3-AVAILABILITY-00), not only the binding.
        expect(vitalsAvailability({} as VitalsReport, prepared.binding).historyTrend.reason).toBe(prepared.binding.history.reason);
      } finally {
        prepared.cleanup();
      }
    });
  });
});

describe("buildRawVitalsExport (#2206)", () => {
  const binding = (over: Partial<VitalsHistoryBinding> = {}): VitalsHistoryBinding => ({
    sourceRevision: "abc", sourceDirty: false, capturedAt: "2026-10-16T02:00:00.000Z", toolVersion: "0.2.0",
    windows: { churnDays: 90, couplingDays: 180, knowledgeDays: 730, provenanceDays: 30 }, history: { status: "missing", source: "none" }, cacheKey: "k", ...over,
  });
  const raw = JSON.stringify({ mode: "full", hotspots: [], coupling: [], knowledge_risk: [], file_health: { "src/a.ts": 6, "src/b.ts": 7 }, files_analyzed: 2 });

  it("binds the whole file_health population to a clean revision and the exact command, and residual-scope certifies it", () => {
    const out = buildRawVitalsExport(raw, binding(), ["python3", "vitals_cli.py", "report", "--json", "/scratch"]);
    expect(out).toMatchObject({ captureKind: "fresh-rerun", sourceRevision: "abc", sourceDirty: false, filesScored: 2, command: ["python3", "vitals_cli.py", "report", "--json", "/scratch"] });
    expect(out.rawReportSha256).toBe(createHash("sha256").update(raw).digest("hex"));
    expect(Object.keys(out.file_health!)).toEqual(["src/a.ts", "src/b.ts"]);
    const root = mkdtempSync(join(tmpdir(), "harvey-raw-export-target-")); roots.push(root);
    mkdirSync(join(root, "src")); writeFileSync(join(root, "src", "a.ts"), "export {}"); writeFileSync(join(root, "src", "b.ts"), "export {}");
    const row = buildResidualScopeInventory(root, { revision: "abc", vitalsArtifact: JSON.parse(JSON.stringify(out)) }).rows.find((r) => r.domain === "vitals")!;
    expect(row.status).toBe("implemented");
    expect(row.population).toMatchObject({ examined: 2, unresolved: 0, binding: { revision: "abc", declared: 2 } });
    // Changed-revision and empty-population controls reject a false complete result.
    expect(buildResidualScopeInventory(root, { revision: "other", vitalsArtifact: JSON.parse(JSON.stringify(out)) }).rows.find((r) => r.domain === "vitals")!.status).toBe("owned-follow-up");
    const empty = buildRawVitalsExport(JSON.stringify({ hotspots: [], coupling: [], knowledge_risk: [], file_health: {} }), binding(), []);
    expect(buildResidualScopeInventory(root, { revision: "abc", vitalsArtifact: JSON.parse(JSON.stringify(empty)) }).rows.find((r) => r.domain === "vitals")!.status).toBe("owned-follow-up");
  });

  it("refuses to bind a dirty tree or a non-git target to a revision", () => {
    const dirty = buildRawVitalsExport(raw, binding({ sourceDirty: true }), []);
    expect(dirty.sourceRevision).toBeUndefined();
    expect(dirty.unboundReason).toContain("dirty");
    const noGit = buildRawVitalsExport(raw, binding({ sourceRevision: undefined }), []);
    expect(noGit.sourceRevision).toBeUndefined();
    expect(noGit.unboundReason).toContain("not a git checkout");
  });
});

describe("vitalsAvailability measured populations", () => {
  const report: VitalsReport = {
    hotspots: [], coupling: [], knowledge_risk: [], mode: "full", files_analyzed: 7,
    file_health: Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`src/${i}.ts`, 7])),
    trends: { previous_overall: 7, previous_timestamp: 1, days_since: 1, overall_delta: 0, degrading: [], improving: [] },
    provenance: { has_data: true, summary: { total_events: 4, unique_files: 2, total_sessions: 1, first_event: 1, last_event: 2 }, ai_files: [] },
  };

  it("reports only comparable history and current-window signal populations", () => {
    const availability = vitalsAvailability(report, undefined, false, {
      historyComparableFiles: 1,
      knowledgeCandidateFiles: 7,
      knowledgeFilesWithAuthorship: 0,
      aiFilesInWindow: 0,
    });
    expect(availability.historyTrend).toEqual({ status: "examined", unitsExamined: 1 });
    expect(availability.knowledgeRisk).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
    expect(availability.aiProvenance).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
  });

  it("does not label a trend examined when prior and current files do not overlap", () => {
    const availability = vitalsAvailability(report, undefined, false, {
      historyComparableFiles: 0,
      knowledgeCandidateFiles: 7,
      knowledgeFilesWithAuthorship: 7,
      aiFilesInWindow: 2,
    });
    expect(availability.historyTrend).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
    expect(availability.knowledgeRisk).toEqual({ status: "examined", unitsExamined: 7 });
    expect(availability.aiProvenance).toEqual({ status: "examined", unitsExamined: 2 });
  });

  // GitLab#3094: the AI-provenance signal from the delivered git history, reconciled with the hook log.
  describe("AI provenance from the git history", () => {
    const populations = (aiFilesInWindow: number) => ({ historyComparableFiles: 1, knowledgeCandidateFiles: 7, knowledgeFilesWithAuthorship: 7, aiFilesInWindow });
    const read = (attributedCommits: number): AiAuthorshipHistory => ({ outcome: "read", commitsExamined: 9, commitsTotal: 9, complete: true, shallow: false, limitedToTarget: false, messagesCut: 0, messagesUnscanned: 0, messageScanLimit: 1000, totalScanLimit: 10_000, attributedCommits, byTool: {}, windowCommits: 9, attributedWindowCommits: 0, automationCommits: 0 });
    const unread: AiAuthorshipHistory = { outcome: "not-read", cause: "no-git", reason: "the target is not inside a git repository", commitsExamined: 0 };
    const signal = (hook: number, history: AiAuthorshipHistory | undefined) => vitalsAvailability(report, undefined, false, populations(hook), history).aiProvenance;

    it("a history read in full is examined in commits, with or without attribution and with or without a hook log", () => {
      expect(signal(0, read(0))).toMatchObject({ status: "examined", unitsExamined: 9 });
      expect(signal(0, read(0)).reason).toContain("no commit carries AI attribution, which does not show that no AI tool was used");
      expect(signal(0, read(3)).reason).toContain("3 commit(s) carry AI attribution");
      expect(signal(2, read(0)).reason).toContain("the Vitals hook log names 2 file(s)");
    });

    it("a history that was not read fails the signal unless the hook log supplied files, and says which", () => {
      expect(signal(0, unread)).toMatchObject({ status: "failed", unitsExamined: 0 });
      expect(signal(0, unread).reason).toContain("git history was not read (the target is not inside a git repository)");
      expect(signal(2, unread)).toMatchObject({ status: "examined", unitsExamined: 2 });
      expect(signal(2, unread).reason).toContain("git history was not read");
    });

    it("a shallow clone is not assessed, not failed, and does not make the availability row core", () => {
      const shallow: AiAuthorshipHistory = { outcome: "not-read", cause: "shallow", reason: "the repository is a shallow clone", commitsExamined: 1 };
      expect(signal(0, shallow)).toMatchObject({ status: "not-assessed", unitsExamined: 0 });
      expect(vitalsAvailabilityFinding(vitalsAvailability(report, undefined, false, populations(0), shallow)).coverageClass).toBe("optional-scope");
    });

    it("without a history read (a pre-captured report) the hook log alone speaks, as before", () => {
      expect(signal(0, undefined)).toEqual({ status: "not-assessed", unitsExamined: 0, reason: "no Vitals AI provenance files were present inside the 30-day window" });
      expect(signal(2, undefined)).toEqual({ status: "examined", unitsExamined: 2 });
    });

    it("moves the availability row's class: an unread history is core, a read one adds no scope to the row", () => {
      const row = (history: AiAuthorshipHistory | undefined) => vitalsAvailabilityFinding(vitalsAvailability(report, undefined, false, populations(0), history)).coverageClass;
      expect(row(unread)).toBe("core-not-run");
      // The trend and knowledge-risk signals here are examined, so a read history with none found no longer leaves "not assessed" scope on the row.
      expect(row(read(0))).toBe("method-limit");
      expect(row(undefined)).toBe("optional-scope");
    });
  });
});

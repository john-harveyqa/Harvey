import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, truncateSync, unlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { checkUnassessedAliases } from "./path-identity-coverage.js";
import { relativizeScanScope, resolveScanScope, resolveVerifiedScanScope } from "./scan-scope.js";
import { gitHistoryInput } from "./git-probe.js";
import { gitHistoryRootDisclosure } from "./secrets.js";
import { readNamesSafe } from "../fs-walk.js";
import { SourceCopyError } from "../source-copy.js";
import { runGuardCommand } from "../guard-mutation-process.js";

const hooks = vi.hoisted(() => ({
  beforeOpen: undefined as ((path: string) => void) | undefined,
  beforeLstat: undefined as ((path: string) => void) | undefined,
  beforeRename: undefined as ((source: string, destination: string) => void) | undefined,
}));
vi.mock("node:fs", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs")>();
  const openSync: typeof original.openSync = (path, flags, mode) => {
    hooks.beforeOpen?.(String(path));
    return original.openSync(path, flags, mode);
  };
  const renameSync: typeof original.renameSync = (source, destination) => {
    hooks.beforeRename?.(String(source), String(destination));
    return original.renameSync(source, destination);
  };
  const lstatSync = ((...args: Parameters<typeof original.lstatSync>) => {
    hooks.beforeLstat?.(String(args[0]));
    return original.lstatSync(...args);
  }) as typeof original.lstatSync;
  return { ...original, openSync, renameSync, lstatSync };
});

const workerEnvironments = vi.hoisted((): Record<string, string | undefined>[] => []);
vi.mock("../guard-mutation-process.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../guard-mutation-process.js")>();
  const runGuardCommand: typeof original.runGuardCommand = (options) => {
    workerEnvironments.push({ ...options.env });
    return original.runGuardCommand(options);
  };
  return { ...original, runGuardCommand };
});

const scratches: string[] = [];
afterEach(() => {
  hooks.beforeOpen = undefined; hooks.beforeRename = undefined; hooks.beforeLstat = undefined;
  vi.unstubAllEnvs();
  for (const s of scratches.splice(0)) rmSync(s, { recursive: true, force: true });
});

function tmp(prefix: string): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  scratches.push(dir);
  return dir;
}

// GitLab #1829: the links the copy could not hold travel with the scope, so a producer can name them.
describe("resolveScanScope reports the links it refused (#1829)", () => {
  function target(git: boolean): { repo: string; outside: string } {
    const container = tmp("harvey-scope-alias-");
    const repo = join(container, "repo");
    const outside = join(container, "outside");
    mkdirSync(repo);
    mkdirSync(outside);
    writeFileSync(join(outside, "package.json"), "{}");
    writeFileSync(join(repo, "index.ts"), "export const x = 1;");
    if (git) execFileSync("git", ["init", "-q", repo]);
    return { repo, outside };
  }
  const aliases = (repo: string): string[] => {
    const scope = resolveScanScope(repo);
    scope.cleanup();
    return scope.unassessedAliases.map((alias) => alias.path);
  };

  it("names a link that resolves outside a non-repository target, files and directories alike", () => {
    const { repo, outside } = target(false);
    symlinkSync(join(outside, "package.json"), join(repo, "linked.json"), "file");
    symlinkSync(outside, join(repo, "linkedDir"), "dir");
    expect(aliases(repo).sort()).toEqual(["linked.json", "linkedDir"]);
  });

  it("names none when every link stays inside the target", () => {
    const { repo } = target(false);
    mkdirSync(join(repo, "real"));
    symlinkSync("real", join(repo, "alias"), "dir");
    expect(aliases(repo)).toEqual([]);
  });

  // MR !252 review, 252-R1-2: a member of a non-repository workspace inherits its root's gaps, remapped to `../../name`.
  it("a non-repository workspace member does not report a link that lives in its root", () => {
    const { repo, outside } = target(false);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"] }));
    symlinkSync(join(outside, "package.json"), join(repo, "shared-package.json"), "file");
    mkdirSync(join(repo, "packages", "a", "src"), { recursive: true });
    writeFileSync(join(repo, "packages", "a", "package.json"), JSON.stringify({ name: "a" }));
    writeFileSync(join(repo, "packages", "a", "src", "i.ts"), "export const b = 2;");
    expect(aliases(join(repo, "packages", "a"))).toEqual([]);
    expect(aliases(repo)).toEqual(["shared-package.json"]);
  });

  // MR !252 review, 252-R2-1: the filter that drops an inherited `../../name` gap must not also drop a real link whose
  // NAME the identity contract refuses (a control character): that one is in the target, and nothing else names it.
  it("a link in the target whose name holds a tab is still reported, and the row carries the encoded name", () => {
    const { repo, outside } = target(false);
    symlinkSync(join(outside, "package.json"), join(repo, "linked\tpackage.json"), "file");
    const scope = resolveScanScope(repo);
    scope.cleanup();
    expect(scope.unassessedAliases.map((alias) => alias.path)).toEqual(["linked\tpackage.json"]);
    const [row] = checkUnassessedAliases(scope.unassessedAliases);
    expect(row!.evidence).toContain("linked%09package.json (");
    expect(row!.evidence).not.toContain("\t");
  });

  it("a member's own link is still named, relative to the member", () => {
    const { repo, outside } = target(false);
    writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "root", workspaces: ["packages/*"] }));
    mkdirSync(join(repo, "packages", "a"), { recursive: true });
    writeFileSync(join(repo, "packages", "a", "package.json"), JSON.stringify({ name: "a" }));
    symlinkSync(join(outside, "package.json"), join(repo, "packages", "a", "own.json"), "file");
    expect(aliases(join(repo, "packages", "a"))).toEqual(["own.json"]);
  });

  it("in a repository names a tracked link that leaves the tree and ignores an untracked one the copy never had", () => {
    const { repo, outside } = target(true);
    symlinkSync(join(outside, "package.json"), join(repo, "tracked.json"), "file");
    symlinkSync(join(outside, "package.json"), join(repo, "untracked.json"), "file");
    execFileSync("git", ["-C", repo, "add", "index.ts", "tracked.json"]);
    expect(aliases(repo)).toEqual(["tracked.json"]);
  });
});

describe("resolveScanScope — git repo target", () => {
  it("scopes to git-tracked files, excluding an untracked artifact (N-UNTRACKED-ENV intent)", () => {
    const repo = tmp("harvey-scope-git-");
    execFileSync("git", ["init", "-q", repo]);
    writeFileSync(join(repo, "index.ts"), "export const x = 1;");
    execFileSync("git", ["-C", repo, "add", "index.ts"]);

    // Untracked/gitignored local artifact — the case issue #101 was filed about. Must NOT
    // reach the scoped copy.
    writeFileSync(join(repo, ".env.local"), "SECRET=live-value-should-not-be-scanned");

    const { scanDir, cleanup } = resolveScanScope(repo);
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, "index.ts"))).toBe(true);
      expect(existsSync(join(scanDir, ".env.local"))).toBe(false);
    } finally {
      cleanup();
    }
  });

  // Measured 2026-07-23 on zenstackhq/zenstack (packages/ide/vscode/res is a tracked symlink to a
  // directory): plain cpSync followed the link, found a directory and threw "Recursive option not
  // enabled", killing the ENTIRE scan of a real repo. The scan must survive it, and must copy the
  // link rather than the tree it points at.
  it("survives a tracked symlink to a directory instead of aborting the whole scan", () => {
    const repo = tmp("harvey-scope-symlink-");
    execFileSync("git", ["init", "-q", repo]);
    mkdirSync(join(repo, "res"));
    writeFileSync(join(repo, "res", "stdlib.txt"), "content");
    writeFileSync(join(repo, "index.ts"), "export const x = 1;");
    symlinkSync("res", join(repo, "link-to-res"));
    execFileSync("git", ["-C", repo, "add", "-A"]);

    const { scanDir, cleanup } = resolveScanScope(repo);
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, "index.ts"))).toBe(true);
      expect(lstatSync(join(scanDir, "link-to-res")).isSymbolicLink()).toBe(true);
    } finally {
      cleanup();
    }
  });

  it("keeps a fixture that's force-added despite being gitignored (mirrors B1's committed .env.local)", () => {
    const repo = tmp("harvey-scope-git-forced-");
    execFileSync("git", ["init", "-q", repo]);
    writeFileSync(join(repo, ".gitignore"), ".env.local\n");
    execFileSync("git", ["-C", repo, "add", ".gitignore"]);
    writeFileSync(join(repo, ".env.local"), "FAKE_SECRET=calibration-fixture");
    execFileSync("git", ["-C", repo, "add", "-f", ".env.local"]);

    const { scanDir, cleanup } = resolveScanScope(repo);
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, ".env.local"))).toBe(true);
      expect(readFileSync(join(scanDir, ".env.local"), "utf8")).toContain("calibration-fixture");
    } finally {
      cleanup();
    }
  });

  it("excludes an untracked worktree-style directory nested inside the repo", () => {
    const repo = tmp("harvey-scope-git-worktree-");
    execFileSync("git", ["init", "-q", repo]);
    writeFileSync(join(repo, "app.ts"), "export const a = 1;");
    execFileSync("git", ["-C", repo, "add", "app.ts"]);
    mkdirSync(join(repo, ".claude", "worktrees", "agent-1"), { recursive: true });
    writeFileSync(join(repo, ".claude", "worktrees", "agent-1", "app.ts"), "export const leak = 'noise';");

    const { scanDir, cleanup } = resolveScanScope(repo);
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, "app.ts"))).toBe(true);
      expect(existsSync(join(scanDir, ".claude"))).toBe(false);
    } finally {
      cleanup();
    }
  });
});

// GitLab #3763: a `.git` that names another repository made git list that repository's files, so the copy held none of the
// delivered ones and no row said so. MEASURED 2026-12-27 on git 2.43.0: an empty copy for the first four shapes below.
describe("a folder whose repository is not its own is never an empty scan copy (GitLab #3763)", () => {
  const git = (cwd: string, ...args: string[]): string => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const folder = (path: string, ...files: string[]): string => {
    mkdirSync(path, { recursive: true });
    for (const file of files) writeFileSync(join(path, file), `export const at = ${JSON.stringify(path.split("/").at(-1))};\n`);
    return path;
  };
  const repository = (path: string, ...files: string[]): string => {
    folder(path, ...files);
    git(path, "init", "-q");
    git(path, "add", "-A");
    git(path, "commit", "-qm", "c");
    return path;
  };
  const world = (): { root: string; other: string } => {
    const root = tmp("harvey-pointer-");
    return { root, other: repository(join(root, "other"), "theirs.ts") };
  };
  const pointer = (path: string, other: string): void => writeFileSync(join(path, ".git"), `gitdir: ${join(other, ".git")}\n`);
  const REDIRECTED = /^client-git: the audited folder's git directory, its common directory or an object store it names lies outside the folder/;
  const NESTED = /^client-git: the list of tracked files git keeps for the audited folder is that of another folder in the delivery/;
  const nested = (root: string): { dir: string; docs: string } => ({ dir: folder(join(root, "app"), "own.ts"), docs: repository(join(root, "app", "z-docs"), "theirs.ts") });
  const copied = (target: string): { files: string[]; refusal?: string } => {
    const scope = resolveScanScope(target);
    scratches.push(scope.scanDir);
    return { files: readNamesSafe(scope.scanDir), ...(scope.gitRefusal === undefined ? {} : { refusal: scope.gitRefusal }) };
  };

  const POINTERS: Record<string, { refusal: RegExp; files: string[]; build: (root: string, other: string) => string }> = {
    "a .git file naming another repository": { refusal: REDIRECTED, files: ["own.ts"], build: (root, other) => { const dir = folder(join(root, "file"), "own.ts"); pointer(dir, other); return dir; } },
    "a .git link to another repository's git directory": { refusal: REDIRECTED, files: ["own.ts"], build: (root, other) => { const dir = folder(join(root, "link"), "own.ts"); symlinkSync(join(other, ".git"), join(dir, ".git")); return dir; } },
    "a sub-folder of a folder with such a .git file": { refusal: REDIRECTED, files: ["own.ts"], build: (root, other) => { pointer(folder(join(root, "above")), other); return folder(join(root, "above", "sub"), "own.ts"); } },
    "its own .git with an index that is a link to another's": { refusal: /^client-git: a link inside the audited folder's git directory or object store leads outside/, files: ["own.ts"], build: (root, other) => {
      const dir = repository(join(root, "index"), "own.ts");
      rmSync(join(dir, ".git", "index"));
      symlinkSync(join(other, ".git", "index"), join(dir, ".git", "index"));
      return dir;
    } },
    // The other repository is delivered inside the folder, as its documentation often is.
    "a .git file naming the repository of a folder inside it": { refusal: NESTED, files: ["own.ts", "z-docs"], build: (root) => { const { dir, docs } = nested(root); pointer(dir, docs); return dir; } },
    "a .git link to the git directory of a folder inside it": { refusal: NESTED, files: ["own.ts", "z-docs"], build: (root) => { const { dir, docs } = nested(root); symlinkSync(join(docs, ".git"), join(dir, ".git")); return dir; } },
    "a sub-folder beside the folder its parent's .git file names": { refusal: NESTED, files: ["own.ts"], build: (root) => { const { dir, docs } = nested(root); pointer(dir, docs); return folder(join(dir, "sub"), "own.ts"); } },
    "its own .git with an index that is a link to that of a folder inside it": { refusal: NESTED, files: ["own.ts", "z-docs"], build: (root) => {
      const { dir, docs } = nested(root);
      git(dir, "init", "-q");
      symlinkSync(join(docs, ".git", "index"), join(dir, ".git", "index"));
      return dir;
    } },
    // Not empty before: git listed the one file whose name both hold, and the other was left out.
    "a .git file naming a repository that holds a file of the same name": { refusal: REDIRECTED, files: ["own.ts", "theirs.ts"], build: (root, other) => { const dir = folder(join(root, "same"), "own.ts", "theirs.ts"); pointer(dir, other); return dir; } },
    // Legitimate, and not empty before: refused like any repository outside the folder, and scanned from its working tree.
    "a linked worktree": { refusal: REDIRECTED, files: ["theirs.ts", "untracked.ts"], build: (root, other) => { git(other, "worktree", "add", "-q", "--detach", join(root, "tree")); return folder(join(root, "tree"), "untracked.ts"); } },
    "a submodule checkout on its own": { refusal: REDIRECTED, files: ["theirs.ts"], build: (root, other) => { const outer = repository(join(root, "outer"), "outer.ts"); git(outer, "submodule", "add", "-q", other, "sub"); return join(outer, "sub"); } },
  };
  it.each(Object.entries(POINTERS))("%s: the copy holds the files that are there, and the refusal reaches the git-history row", async (_name, { refusal, files, build }) => {
    const { root, other } = world();
    const target = build(root, other);
    const scope = copied(target);
    expect(scope.files).toEqual(files);
    expect(readFileSync(join(scratches.at(-1)!, files[0]!), "utf8")).toBe(readFileSync(join(target, files[0]!), "utf8"));
    expect(scope.refusal).toMatch(refusal);
    expect(scope.refusal).not.toContain(root);
    const row = gitHistoryRootDisclosure(gitHistoryInput(target), scope.refusal, target);
    expect(row).toMatchObject({ id: "SEC-TH-GH-00", coverageClass: "core-not-run" });
    expect(row?.evidence).toContain("the scan scope fell back from tracked files to the working tree, so untracked files may be included");
    await expect(resolveVerifiedScanScope(target)).rejects.toThrow(/policy-observation-unavailable/);
  });

  it("asks a named repository, a repository above the folder and a linked worktree above it which files they track", () => {
    const { root, other } = world();
    folder(join(other, "app"), "app.ts");
    git(other, "add", "-A");
    git(other, "commit", "-qm", "app");
    git(other, "worktree", "add", "-q", "--detach", join(root, "tree"));
    folder(join(other, "app"), "untracked.ts");
    folder(join(root, "tree", "app"), "untracked.ts");
    expect(copied(join(other, "app"))).toEqual({ files: ["app.ts"] });
    expect(copied(join(root, "tree", "app"))).toEqual({ files: ["app.ts"] });
    vi.stubEnv("HARVEY_REVIEWED_REPOSITORY", other);
    expect(copied(join(root, "tree"))).toEqual({ files: ["app", "theirs.ts"] });
    vi.unstubAllEnvs();
    // A .git file that names a registered worktree is not that worktree: the registration names another folder.
    const claimed = folder(join(root, "claimed", "app"), "own.ts");
    writeFileSync(join(root, "claimed", ".git"), readFileSync(join(root, "tree", ".git")));
    expect(copied(claimed)).toMatchObject({ files: ["own.ts"], refusal: expect.stringMatching(REDIRECTED) });
    // Nor is a registered worktree whose index is a link to another repository's.
    const index = join(other, ".git", "worktrees", "tree", "index");
    rmSync(index);
    symlinkSync(join(repository(join(root, "third"), "third.ts"), ".git", "index"), index);
    expect(copied(join(root, "tree", "app"))).toMatchObject({ files: ["app.ts", "untracked.ts"], refusal: expect.stringMatching(REDIRECTED) });
  });
});

describe("a repository kept inside the folder, and a named one through the verified route (GitLab #3763)", () => {
  const git = (cwd: string, ...args: string[]): string => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null", ...args], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const committed = (path: string, ...init: string[]): string => {
    mkdirSync(join(path, "app"), { recursive: true });
    writeFileSync(join(path, "app", "own.ts"), "export const own = 1;\n");
    git(path, "init", "-q", ...init);
    git(path, "add", "app");
    git(path, "commit", "-qm", "c");
    return path;
  };
  const listed = (target: string): { files: string[]; refusal?: string } => {
    writeFileSync(join(target, "untracked.ts"), "export const at = 1;\n");
    const scope = resolveScanScope(target);
    scratches.push(scope.scanDir);
    return { files: readNamesSafe(scope.scanDir), refusal: scope.gitRefusal };
  };

  it("still lists what is tracked when the folder's git directory is kept inside it and is no other folder's", () => {
    const root = tmp("harvey-separate-");
    const separate = committed(join(root, "separate"), "--separate-git-dir", join(root, "separate", "kept"));
    expect(lstatSync(join(separate, ".git")).isFile()).toBe(true);
    expect(listed(join(separate, "app"))).toEqual({ files: ["own.ts"], refusal: undefined });
    expect(listed(separate)).toEqual({ files: ["app"], refusal: undefined });
    // A registered worktree that holds its main repository: that repository's own `.git` keeps the worktree's list.
    git(committed(join(root, "main")), "worktree", "add", "-q", "--detach", join(root, "tree"));
    renameSync(join(root, "main"), join(root, "tree", "main"));
    git(join(root, "tree", "main"), "worktree", "repair", join(root, "tree"));
    expect(listed(join(root, "tree", "app"))).toEqual({ files: ["own.ts"], refusal: undefined });
    expect(listed(join(root, "tree"))).toEqual({ files: ["app"], refusal: undefined });
  });

  it("resolves a linked worktree through the verified route when its repository is named, and passes the worker no other variable", async () => {
    const root = tmp("harvey-named-");
    const main = committed(join(root, "main")), tree = join(root, "tree");
    git(main, "worktree", "add", "-q", "--detach", tree);
    writeFileSync(join(tree, "untracked.ts"), "export const at = 1;\n");
    const fixed = { PATH: "/usr/bin:/bin:/usr/local/bin", TSX_DISABLE_CACHE: "1", LC_ALL: "C" };
    vi.stubEnv("HARVEY_MADE_UP_VALUE", "not for the worker");
    workerEnvironments.length = 0;
    await expect(resolveVerifiedScanScope(tree)).rejects.toThrow(/policy-observation-unavailable/);
    vi.stubEnv("HARVEY_REVIEWED_REPOSITORY", main);
    const scope = await resolveVerifiedScanScope(tree);
    try {
      expect(scope.policy.trackedPaths).toEqual(["app/own.ts"]);
    } finally { scope.cleanup(); }
    // A resolved scope is observed twice, before and after its copy.
    const named = { ...fixed, HARVEY_REVIEWED_REPOSITORY: main };
    expect(workerEnvironments).toEqual([fixed, named, named]);
  });
});

describe("verified scope policy and owned scratch lifecycle", () => {
  it("binds exact tracked membership while keeping force-added fixtures and excluding untracked files", async () => {
    const root = tmp("harvey-verified-scope-git-");
    execFileSync("git", ["init", "-q", root]);
    writeFileSync(join(root, ".gitignore"), ".env.local\n");
    writeFileSync(join(root, ".env.local"), "committed-fixture");
    writeFileSync(join(root, "untracked.ts"), "not committed");
    execFileSync("git", ["-C", root, "add", ".gitignore"]);
    execFileSync("git", ["-C", root, "add", "-f", ".env.local"]);
    const scope = await resolveVerifiedScanScope(root);
    try {
      expect(scope.policy.mode).toBe("tracked");
      expect(scope.policy.trackedPaths).toEqual([".env.local", ".gitignore"]);
      expect(scope.receipt.selection.trackedPaths).toEqual(scope.policy.trackedPaths);
      expect(scope.receipt.files.map((file) => file.path)).toEqual([".env.local", ".gitignore"]);
      expect(scope.policy.sha256).toMatch(/^[a-f0-9]{64}$/);
      expect(Object.isFrozen(scope.policy.exclusions)).toBe(true);
      await scope.assertStable();
      expect(readFileSync(join(scope.scanDir, ".env.local"), "utf8")).toBe("committed-fixture");
    } finally { scope.cleanup(); }
    scope.cleanup();
    expect(existsSync(scope.scanDir)).toBe(false);
    await expect(scope.assertStable()).rejects.toThrow(/closed/);
  });

  it("uses the existing non-Git selector and records each observed excluded boundary", async () => {
    const root = tmp("harvey-verified-scope-tree-");
    writeFileSync(join(root, "package.json"), JSON.stringify({ devDependencies: { vite: "1" } }));
    writeFileSync(join(root, ".env.local"), "source fixture");
    writeFileSync(join(root, "debug.log"), "debug");
    for (const name of ["dist", "node_modules", "worktrees", "authored"]) {
      mkdirSync(join(root, name)); writeFileSync(join(root, name, "code.ts"), name);
    }
    const scope = await resolveVerifiedScanScope(root);
    try {
      expect(scope.policy.mode).toBe("tree");
      expect(scope.policy.trackedPaths).toBeNull();
      expect(scope.receipt.files.map((file) => file.path)).toEqual([".env.local", "authored/code.ts", "package.json"]);
      expect(scope.receipt.selection.excludedPaths.map((entry) => entry.path)).toEqual(["debug.log", "dist", "node_modules", "worktrees"]);
      await scope.assertStable();
    } finally { scope.cleanup(); }
  });

  it("retains parent effective configuration as separate provenance, including whole-workspace exclusion", async () => {
    const root = tmp("harvey-verified-parent-policy-");
    mkdirSync(join(root, "apps/web/src"), { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "apps" } }));
    writeFileSync(join(root, "apps/web/package.json"), JSON.stringify({ name: "web", private: true }));
    writeFileSync(join(root, "apps/web/src/generated.ts"), "export const generated = true;");
    const scope = await resolveVerifiedScanScope(join(root, "apps/web"));
    try {
      expect(scope.receipt.fileCount).toBe(0);
      expect(scope.policy.exclusions).toContainEqual(expect.objectContaining({ path: ".", match: "anchored" }));
      expect(scope.policy.inheritedConfiguration).toMatchObject({
        observation: "effective-policy-output-before-and-after", coveredByOriginalTargetSentinel: false,
      });
      expect(scope.policy.inheritedConfiguration.limitations.join(" ")).toContain("complete byte dependency graph is not exposed");
      await scope.assertStable();
      writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "different" } }));
      await expect(scope.assertStable()).rejects.toThrow(/policy or tracked membership changed/);
    } finally { scope.cleanup(); }
  });

  it("retains unresolved static configuration limitations with the conservatively retained source population", async () => {
    const root = tmp("harvey-verified-unresolved-policy-");
    writeFileSync(join(root, "vite.config.ts"), "export default () => ({build: {outDir: process.env.OUTPUT}});");
    mkdirSync(join(root, "dist")); writeFileSync(join(root, "dist/authored.ts"), "retained candidate");
    const scope = await resolveVerifiedScanScope(root);
    try {
      expect(scope.policy.unresolvedConfigurations).toContainEqual(expect.objectContaining({ path: "vite.config.ts" }));
      expect(existsSync(join(scope.scanDir, "dist/authored.ts"))).toBe(true);
    } finally { scope.cleanup(); }
  });

  it("refuses external aliases even when the legacy inventory turns them into exclusions", async () => {
    const root = tmp("harvey-verified-alias-policy-"), external = tmp("harvey-verified-alias-external-");
    writeFileSync(join(external, "file.ts"), "foreign"); symlinkSync(external, join(root, "external"));
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/source-alias-incomplete/);
    expect(readFileSync(join(external, "file.ts"), "utf8")).toBe("foreign");
  });

  it("refuses deleted tracked source and untracked alias targets instead of returning an incomplete receipt", async () => {
    const root = tmp("harvey-verified-deleted-tracked-");
    execFileSync("git", ["init", "-q", root]);
    writeFileSync(join(root, "source.ts"), "source"); execFileSync("git", ["-C", root, "add", "source.ts"]);
    unlinkSync(join(root, "source.ts"));
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow();
    writeFileSync(join(root, "source.ts"), "restored"); writeFileSync(join(root, "untracked.ts"), "untracked");
    symlinkSync("untracked.ts", join(root, "alias.ts")); execFileSync("git", ["-C", root, "add", "alias.ts"]);
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/alias-target-not-admitted/);
  });

  it("refuses tracked membership changed while copying even when source bytes are unchanged", async () => {
    const root = tmp("harvey-verified-membership-race-");
    execFileSync("git", ["init", "-q", root]);
    writeFileSync(join(root, "source.ts"), "source"); writeFileSync(join(root, "new.ts"), "already present");
    execFileSync("git", ["-C", root, "add", "source.ts"]);
    hooks.beforeOpen = (path) => {
      if (path !== join(root, "source.ts")) return;
      hooks.beforeOpen = undefined; execFileSync("git", ["-C", root, "add", "new.ts"]);
    };
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/policy or tracked membership changed/);
  });

  it("refuses an effective exclusion changed while copying", async () => {
    const root = tmp("harvey-verified-selector-race-");
    writeFileSync(join(root, "package.json"), JSON.stringify({ devDependencies: { vite: "1" } }));
    writeFileSync(join(root, "source.ts"), "source");
    hooks.beforeOpen = (path) => {
      if (path !== join(root, "source.ts")) return;
      hooks.beforeOpen = undefined; writeFileSync(join(root, "package.json"), JSON.stringify({ devDependencies: {} }));
    };
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/changed/);
  });

  it("refuses redirected Git membership instead of treating a failed lookup as a non-Git export", async () => {
    const root = tmp("harvey-verified-git-env-");
    writeFileSync(join(root, "source.ts"), "source");
    vi.stubEnv("GIT_INDEX_FILE", join(root, "different-index"));
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/ambient GIT_INDEX_FILE/);
  });

  it("invalidates mutated scratch content and deletes only its owned root", async () => {
    const root = tmp("harvey-verified-content-");
    writeFileSync(join(root, "notes.txt"), "original");
    const scope = await resolveVerifiedScanScope(root);
    writeFileSync(join(scope.scanDir, "notes.txt"), "modified");
    await expect(scope.assertStable()).rejects.toThrow(/population or content changed/);
    scope.cleanup();
    expect(readFileSync(join(root, "notes.txt"), "utf8")).toBe("original");
  });

  it("never deletes a foreign scratch root substituted before cleanup", async () => {
    const root = tmp("harvey-verified-root-replacement-");
    writeFileSync(join(root, "source.ts"), "source");
    const scope = await resolveVerifiedScanScope(root);
    const saved = `${scope.scanDir}-saved`; scratches.push(saved, scope.scanDir);
    renameSync(scope.scanDir, saved); mkdirSync(scope.scanDir);
    writeFileSync(join(scope.scanDir, "foreign.txt"), "preserve");
    await expect(scope.assertStable()).rejects.toThrow(/root identity changed/);
    expect(() => scope.cleanup()).toThrow(/root identity changed/);
    expect(readFileSync(join(scope.scanDir, "foreign.txt"), "utf8")).toBe("preserve");
    expect(readFileSync(join(saved, "source.ts"), "utf8")).toBe("source");
  });

  it("preserves a root substituted between the cleanup identity check and rename", async () => {
    const root = tmp("harvey-verified-cleanup-race-");
    writeFileSync(join(root, "source.ts"), "source");
    const scope = await resolveVerifiedScanScope(root);
    let preserved = "";
    hooks.beforeRename = (source, destination) => {
      if (source !== scope.scanDir) return;
      hooks.beforeRename = undefined;
      const saved = `${source}-saved`; scratches.push(saved);
      renameSync(source, saved); mkdirSync(source); writeFileSync(join(source, "foreign.txt"), "preserve");
      preserved = destination; scratches.push(destination.slice(0, destination.lastIndexOf("/")));
    };
    expect(() => scope.cleanup()).toThrow(/replacement; preserved/);
    expect(readFileSync(join(preserved, "foreign.txt"), "utf8")).toBe("preserve");
  });

  it.each(["initial", "admission", "assertStable"])("refuses an identical source root substituted during %s policy observation", async (phase) => {
    const root = tmp("harvey-verified-original-root-race-");
    writeFileSync(join(root, "source.ts"), "identical source and selector");
    const scope = phase === "assertStable" ? await resolveVerifiedScanScope(root) : undefined;
    let observations = 0, replaced = false;
    hooks.beforeOpen = (path) => {
      if (!path.endsWith("/policy.stdout.log") || ++observations !== (phase === "admission" ? 2 : 1)) return;
      hooks.beforeOpen = undefined;
      const saved = `${root}-saved`; scratches.push(saved);
      renameSync(root, saved); mkdirSync(root); writeFileSync(join(root, "source.ts"), "identical source and selector");
      replaced = true;
    };
    try {
      await expect(scope ? scope.assertStable() : resolveVerifiedScanScope(root)).rejects.toThrow(/Original source root identity changed/);
      expect(replaced).toBe(true);
      expect(readFileSync(join(root, "source.ts"), "utf8")).toBe("identical source and selector");
    } finally { scope?.cleanup(); }
  });

  it("preserves a foreign policy transport root substituted at cleanup rename", async () => {
    const root = tmp("harvey-verified-transport-cleanup-race-");
    writeFileSync(join(root, "source.ts"), "source");
    let preserved = "";
    hooks.beforeRename = (source, destination) => {
      if (!source.includes("/harvey-source-policy-") || source.includes("/harvey-source-policy-cleanup-")) return;
      hooks.beforeRename = undefined;
      const saved = `${source}-saved`; scratches.push(saved);
      renameSync(source, saved); mkdirSync(source); writeFileSync(join(source, "foreign.txt"), "preserve");
      preserved = destination; scratches.push(dirname(destination));
    };
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/transport cleanup encountered a replacement; preserved/);
    expect(readFileSync(join(preserved, "foreign.txt"), "utf8")).toBe("preserve");
  });

  it.each(["stdout", "stderr"])("rejects oversized %s transport before opening or allocating its contents", async (stream) => {
    const root = tmp("harvey-verified-transport-size-");
    writeFileSync(join(root, "source.ts"), "source");
    let replaced = false, opened = false;
    hooks.beforeLstat = (path) => {
      if (!path.endsWith(`/policy.${stream}.log`)) return;
      hooks.beforeLstat = undefined; truncateSync(path, 64 * 1024 * 1024 + 1); replaced = true;
    };
    hooks.beforeOpen = (path) => { if (path.endsWith(`/policy.${stream}.log`)) opened = true; };
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/transport is not an admitted bounded regular file/);
    expect(replaced).toBe(true); expect(opened).toBe(false);
  });

  it.each(["stdout", "stderr"])("rejects same-length changed %s transport using the retained byte digest", async (stream) => {
    const root = tmp("harvey-verified-transport-digest-");
    writeFileSync(join(root, "source.ts"), "source");
    let replaced = false;
    hooks.beforeLstat = (path) => {
      if (!path.endsWith(`/policy.${stream}.log`)) return;
      hooks.beforeLstat = undefined;
      const bytes = readFileSync(path); bytes[0] = bytes[0]! ^ 1; writeFileSync(path, bytes); replaced = true;
    };
    await expect(resolveVerifiedScanScope(root)).rejects.toThrow(/transport bytes changed/);
    expect(replaced).toBe(true);
  });

  it.each(["before-stat", "at-open"])("bounds actual transport FIFO replacement %s in an owned outer process", async (phase) => {
    const root = tmp("harvey-verified-transport-fifo-"), driver = tmp("harvey-verified-transport-driver-");
    writeFileSync(join(root, "source.ts"), "source");
    const script = join(driver, "transport-race.mjs");
    writeFileSync(script, `import fs from 'node:fs';
import {execFileSync} from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
const original = {open: fs.openSync, lstat: fs.lstatSync, read: fs.readFileSync};
let attacked = false, flags = null;
const attack = path => {
  if (attacked || !String(path).endsWith('/policy.stdout.log')) return;
  attacked = true; fs.unlinkSync(path); execFileSync('mkfifo', [path]); process.stderr.write('TRANSPORT_FIFO_READY\\n');
};
fs.lstatSync = function(...args) { if (${JSON.stringify(phase)} === 'before-stat') attack(args[0]); return original.lstat.apply(this, args); };
fs.openSync = function(...args) { if (String(args[0]).endsWith('/policy.stdout.log')) { flags = args[1]; if (${JSON.stringify(phase)} === 'at-open') attack(args[0]); } return original.open.apply(this, args); };
// Retain a failing direction if an unsafe pathname read is reintroduced.
fs.readFileSync = function(...args) { attack(args[0]); return original.read.apply(this, args); };
syncBuiltinESMExports();
const {resolveVerifiedScanScope} = await import(${JSON.stringify(new URL("./scan-scope.ts", import.meta.url).href)});
let admitted = false, reason = null, kind = null;
try { const scope = await resolveVerifiedScanScope(${JSON.stringify(root)}); admitted = true; scope.cleanup(); }
catch (error) { reason = error.message; kind = error.constructor.name; }
process.stdout.write(JSON.stringify({pid: process.pid, attacked, admitted, reason, kind, flags, nofollow: fs.constants.O_NOFOLLOW, nonblock: fs.constants.O_NONBLOCK}));
`);
    let ticks = 0;
    const heartbeat = setInterval(() => { ticks++; }, 20);
    try {
      const result = await runGuardCommand({
        command: [process.execPath, "--import", pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href, script],
        cwd: fileURLToPath(new URL("../../", import.meta.url)), bundleDir: driver, outputPrefix: "transport-race",
        timeoutMs: 5_000, killGraceMs: 150, maxOutputBytes: 16 * 1024,
        env: { PATH: "/usr/bin:/bin:/usr/local/bin", TSX_DISABLE_CACHE: "1", LC_ALL: "C" },
      });
      expect(result.state).toBe("exited"); expect(result.exitCode).toBe(0);
      expect(result.terminationAcknowledged).toBe(true); expect(result.stdout.complete).toBe(true);
      expect(result.stderr.tail).toContain("TRANSPORT_FIFO_READY");
      const observation = JSON.parse(result.stdout.tail) as { pid: number; attacked: boolean; admitted: boolean; kind: string; reason: string; flags: number | null; nofollow: number; nonblock: number };
      expect(observation).toMatchObject({ attacked: true, admitted: false, kind: "SourceCopyError" });
      expect(observation.reason).toMatch(/transport.*(?:bounded regular file|changed at open)/);
      if (phase === "at-open") {
        expect(Number(observation.flags) & observation.nofollow).toBe(observation.nofollow);
        expect(Number(observation.flags) & observation.nonblock).toBe(observation.nonblock);
      }
      expect(() => process.kill(observation.pid, 0)).toThrow();
      expect(ticks).toBeGreaterThan(0); expect(result.maxParentBlockMs).toBeLessThan(500);
    } finally { clearInterval(heartbeat); }
  });

  // GitLab #2218/#2219: the source inventory no longer blocks on a FIFO configuration (its reads are non-blocking), so
  // a FIFO `.npmrc` is refused at once. That was this test's hang until then; the blocking read the bound still has to
  // end is Git's: `git ls-files` waits on a FIFO index (MEASURED 2026-11-26: killed at 8 s, rev-parse returns).
  it("refuses a FIFO configuration at once as a special file", async () => {
    const root = tmp("harvey-verified-policy-fifo-config-");
    execFileSync("mkfifo", [join(root, ".npmrc")]);
    const started = performance.now();
    await expect(resolveVerifiedScanScope(root, { policyStallMs: 5_000 })).rejects.toThrow(/source-special-file/);
    expect(performance.now() - started).toBeLessThan(5_000);
  });

  it("bounds an actual FIFO read in the worker and keeps the parent responsive", async () => {
    const root = tmp("harvey-verified-policy-fifo-");
    writeFileSync(join(root, "a.ts"), "export const a = 1;\n");
    execFileSync("git", ["init", "-q"], { cwd: root });
    execFileSync("git", ["add", "a.ts"], { cwd: root });
    // A pipe the client's configuration includes: client-git refuses a pipe at the metadata names themselves before it
    // starts git (GitLab #4029), so this one is what still leaves git waiting.
    const pipe = join(tmp("harvey-verified-policy-include-"), "pipe");
    execFileSync("mkfifo", [pipe]);
    execFileSync("git", ["config", "include.path", pipe], { cwd: root });
    let ticks = 0;
    const heartbeat = setInterval(() => { ticks++; }, 20);
    let failure: unknown;
    try { await resolveVerifiedScanScope(root, { policyStallMs: 5_000 }); }
    catch (error) { failure = error; }
    finally { clearInterval(heartbeat); }
    expect(failure).toBeInstanceOf(SourceCopyError);
    expect((failure as Error).message).toContain("timed-out");
    // #1734: which bound ended the child reaches the refusal the caller sees, not only the runner's result.
    expect((failure as Error).message).toMatch(/error=cpu-stall: process group made no CPU progress for \d+ms \(stall bound 5000ms\)/);
    expect((failure as Error).cause).toMatchObject({ state: "timed-out", terminationAcknowledged: true, firstByteAt: expect.any(String) });
    expect(ticks).toBeGreaterThan(20);
  });

  it("refuses overflowing policy output and never falls back to a widened selector", async () => {
    const root = tmp("harvey-verified-policy-overflow-");
    writeFileSync(join(root, "source.ts"), "source");
    await expect(resolveVerifiedScanScope(root, { policyMaxOutputBytes: 128 })).rejects.toThrow(/output-limited/);
  });

  it("names which predicate failed, not only the terminal state (#1389)", async () => {
    const root = tmp("harvey-verified-policy-predicate-");
    writeFileSync(join(root, "source.ts"), "source");
    const failure = await resolveVerifiedScanScope(root, { policyMaxOutputBytes: 128 }).then(() => { throw new Error("expected a refusal"); }, (error: unknown) => error as Error);
    expect(failure.message).toMatch(/: output-limited; error=command output exceeded the combined 128-byte limit.*; stdout incomplete \(\d+\/\d+ bytes retained\); stderr incomplete \(\d+\/\d+ bytes retained\); exit=/);
    expect(failure.cause).toMatchObject({ error: expect.stringContaining("128-byte"), stdout: { complete: false }, stderr: { complete: false } });
  });

  it("does not evaluate executable target configuration or inherit Node loader injection", async () => {
    const root = tmp("harvey-verified-policy-injection-");
    const marker = join(root, "executed");
    writeFileSync(join(root, "vite.config.js"), `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(marker)}, 'target code ran'); export default {build: {outDir: 'dist'}};`);
    const preload = join(root, "preload.cjs");
    writeFileSync(preload, `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'loader ran');`);
    vi.stubEnv("NODE_OPTIONS", `--require=${preload}`);
    const scope = await resolveVerifiedScanScope(root);
    try { expect(existsSync(marker)).toBe(false); }
    finally { scope.cleanup(); }
  });
});

describe("resolveScanScope — non-git target (zip export fallback)", () => {
  it("excludes only dependency and configured output directories, retaining authored output-like paths", () => {
    const dir = tmp("harvey-scope-plain-");
    writeFileSync(join(dir, "app.ts"), "export const a = 1;");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ devDependencies: { vite: "1" }, scripts: { test: "vitest --coverage" } }));
    writeFileSync(join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    for (const excluded of ["node_modules", "dist", "coverage", ".pnpm-store"]) {
      mkdirSync(join(dir, excluded, "nested"), { recursive: true });
      writeFileSync(join(dir, excluded, "nested", "f.ts"), "noise");
    }
    for (const retained of ["reports", "build", "generated", "vendor"]) {
      mkdirSync(join(dir, retained, "nested"), { recursive: true });
      writeFileSync(join(dir, retained, "nested", "f.ts"), "export const authored = true;");
    }

    const { scanDir, cleanup } = resolveScanScope(dir);
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, "app.ts"))).toBe(true);
      for (const excluded of ["node_modules", "dist", "coverage", ".pnpm-store"]) {
        expect(existsSync(join(scanDir, excluded))).toBe(false);
      }
      for (const retained of ["reports", "build", "generated", "vendor"]) {
        expect(existsSync(join(scanDir, retained, "nested", "f.ts"))).toBe(true);
      }
    } finally {
      cleanup();
    }
  });

  it("does NOT exclude .env files — without git history a zip can carry a legitimately-committed .env", () => {
    const dir = tmp("harvey-scope-plain-env-");
    writeFileSync(join(dir, ".env"), "COMMITTED=value");
    writeFileSync(join(dir, ".env.local"), "ALSO_KEPT=value");

    const { scanDir, cleanup } = resolveScanScope(dir);
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, ".env"))).toBe(true);
      expect(existsSync(join(scanDir, ".env.local"))).toBe(true);
    } finally {
      cleanup();
    }
  });

  it("copies no flat or nested artifacts when an ancestor config excludes the whole workspace", () => {
    const root = tmp("harvey-scope-whole-workspace-");
    mkdirSync(join(root, "apps/web/src"), { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ private: true, workspaces: ["apps/*"] }));
    writeFileSync(join(root, "tsconfig.json"), JSON.stringify({ compilerOptions: { outDir: "apps" } }));
    writeFileSync(join(root, "apps/web/package.json"), JSON.stringify({ name: "web", private: true }));
    writeFileSync(join(root, "apps/web/generated.ts"), "export const direct = true;\n");
    writeFileSync(join(root, "apps/web/src/generated.ts"), "export const nested = true;\n");

    const { scanDir, cleanup } = resolveScanScope(join(root, "apps/web"));
    scratches.push(scanDir);
    try {
      expect(existsSync(join(scanDir, "generated.ts"))).toBe(false);
      expect(existsSync(join(scanDir, "src/generated.ts"))).toBe(false);
    } finally {
      cleanup();
    }
  });
});

describe("source alias boundaries in mechanical scratch copies", () => {
  it.each([false, true])("rebases absolute internal aliases and excludes external and generated targets (git %s)", (git) => {
    const root = tmp("harvey-scope-alias-"), external = tmp("harvey-scope-external-");
    mkdirSync(join(root, "src"));
    mkdirSync(join(root, "dist"));
    writeFileSync(join(root, "package.json"), JSON.stringify({ devDependencies: { vite: "1" } }));
    writeFileSync(join(root, "src/live.ts"), "export const live = true;\n");
    writeFileSync(join(root, "dist/excluded.ts"), "export const generated = true;\n");
    writeFileSync(join(external, "outside.ts"), "external");
    symlinkSync(join(root, "src"), join(root, "live-alias"));
    symlinkSync(join(root, "dist"), join(root, "generated-alias"));
    symlinkSync(external, join(root, "external-alias"));
    if (git) {
      execFileSync("git", ["init", "-q", root]);
      execFileSync("git", ["-C", root, "add", "-A"]);
    }
    const scope = resolveScanScope(root);
    try {
      expect(realpathSync(join(scope.scanDir, "live-alias/live.ts"))).toBe(realpathSync(join(scope.scanDir, "src/live.ts")));
      expect(existsSync(join(scope.scanDir, "generated-alias/excluded.ts"))).toBe(false);
      expect(existsSync(join(scope.scanDir, "external-alias/outside.ts"))).toBe(false);
      writeFileSync(join(scope.scanDir, "live-alias/live.ts"), "mutated");
      expect(readFileSync(join(root, "src/live.ts"), "utf8")).toContain("live = true");
    } finally { scope.cleanup(); }
  });
});

describe("relativizeScanScope", () => {
  // The whole point (#285): the same finding scanned twice, under two different mkdtemp roots,
  // must serialize to one identical location — otherwise the committed artifact churns.
  it("collapses two different scratch roots to the same target-relative location", () => {
    const a = relativizeScanScope("/var/folders/vp/T/harvey-scan-scope-JJ0Vim/pages/api/search.js:9");
    const b = relativizeScanScope("/tmp/harvey-scan-scope-Zq91aa/pages/api/search.js:9");
    expect(a).toBe("pages/api/search.js:9");
    expect(b).toBe(a);
  });

  it("strips the scratch root while keeping a [source] prefix and a (pkg) suffix", () => {
    expect(relativizeScanScope("[source] /var/folders/vp/T/harvey-scan-scope-JJ0Vim/.npmrc:4")).toBe("[source] .npmrc:4");
    expect(relativizeScanScope("/var/folders/vp/T/harvey-scan-scope-JJ0Vim/package-lock.json (braces@2.3.2)")).toBe(
      "package-lock.json (braces@2.3.2)",
    );
  });

  it("leaves an already-relative location untouched", () => {
    expect(relativizeScanScope("supabase/migrations/20260708000001_schema.sql:35")).toBe(
      "supabase/migrations/20260708000001_schema.sql:35",
    );
    expect(relativizeScanScope("package.json (next)")).toBe("package.json (next)");
  });
});

// #1104 — SEC-GL-ALLOW-00 shipped an absolute mkdtemp path inside `evidence`, and every guard the
// repo had watched `location` only: the CLI seams relativize f.location, and this file's tests
// covered relativizeScanScope in isolation. The result was a committed artifact no other machine
// could reproduce (dry-run-drift red forever) AND, worse, a client-facing report disclosing the
// auditor's temp-dir layout. Assert it over EVERY row of the committed artifact rather than the one
// row CI happened to diff, so the next finding that puts a path in prose is caught by the same test.
//
// Only machine-rooted prefixes count. A regex literal in evidence (`/.../g`) and a URL path
// (`/api/*`) are legitimate leading-slash text and must not trip this.
const MACHINE_ABSOLUTE_PATH = /(?:^|[\s(["'])(?:[A-Za-z]:[/\\]|\/(?:Users|home|var|private|tmp|opt|mnt|root)\/)|harvey-scan-scope-/;

describe("committed dry-run artifact carries no machine-local absolute path (#1104)", () => {
  const findings = JSON.parse(readFileSync(new URL("../../dry-run/findings.json", import.meta.url), "utf8")) as Record<
    string,
    unknown
  >[];

  it("has findings to check — an empty artifact would make this test vacuous", () => {
    expect(findings.length).toBeGreaterThan(100);
  });

  it("leaks no scan-scope or user-home path through any finding's prose", () => {
    const leaks = findings.flatMap((f) =>
      ["location", "evidence", "impact", "fix", "title"]
        .filter((k) => typeof f[k] === "string" && MACHINE_ABSOLUTE_PATH.test(f[k] as string))
        .map((k) => `${String(f.id)}.${k}: ${String(f[k]).slice(0, 120)}`),
    );
    expect(leaks).toEqual([]);
  });
});

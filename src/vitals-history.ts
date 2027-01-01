import { createHash } from "node:crypto";
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  copyFileSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  symlinkSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { cloneClientRepository, gitDeadlinePassed, gitMetadataRefusal, lazyFetchRefusal, runClientGit } from "./client-git.js";
import type { CoverageClass, Finding } from "./findings.js";
import { isUnreadablePathError, pathIsTooLong, realPathUnanswered, statSafe } from "./fs-walk.js";
import { runIsolatedPython } from "./python-child.js";
import { gitProbeRefusal } from "./scan/git-probe.js";
import { gitRefusalSummary } from "./scan/git-refusal.js";
import type { UnassessedAlias } from "./scan/scan-scope.js";
import { vitalsScope, type VitalsReport } from "./hotspot-scan.js";
import { AI_AUTHORSHIP_ID, historyShortfall, type AiAuthorshipHistory } from "./ai-authorship-history.js";

type VitalsAvailabilityStatus = "examined" | "not-assessed" | "failed";

interface VitalsSignalAvailability {
  status: VitalsAvailabilityStatus;
  unitsExamined: number;
  reason?: string;
}

interface VitalsAvailability {
  currentHealth: VitalsSignalAvailability;
  historyTrend: VitalsSignalAvailability;
  knowledgeRisk: VitalsSignalAvailability;
  aiProvenance: VitalsSignalAvailability;
  /** GitLab #2348: why some changed paths were not compared with the bound revision, when any were not. */
  sourceComparison?: string;
  /** GitLab #2418: why no source revision was bound, when git refused to read the target. */
  sourceRevision?: string;
}

interface VitalsMeasuredPopulations {
  historyComparableFiles: number;
  knowledgeCandidateFiles: number;
  knowledgeFilesWithAuthorship: number;
  /** GitLab #4089: why the authorship history was not read, when git passed its deadline on it. */
  knowledgeUnread?: string;
  aiFilesInWindow: number;
}

export interface VitalsHistoryBinding {
  sourceRevision?: string;
  sourceDirty: boolean;
  /** Tracked paths the checkout reports changed that carry a git filter attribute, left out of sourceDirty (GitLab #2348). */
  filteredPathsNotCompared?: number;
  /** Git's or the launcher's reason, with no machine-local path, when git refused to read the target (GitLab #2418). */
  gitRefusal?: string;
  capturedAt: string;
  toolVersion: string;
  windows: { churnDays: 90; couplingDays: 180; knowledgeDays: 730; provenanceDays: 30 };
  history: {
    status: "usable" | "missing" | "failed";
    source: "audit-cache" | "client-checkout" | "none";
    sha256?: string;
    reason?: string;
  };
  cacheKey: string;
  populations?: VitalsMeasuredPopulations;
}

export interface PreparedVitalsRun {
  targetDir: string;
  /** Target-relative paths left out of the scratch copy because the audit may not read them (GitLab #2218). */
  unreadablePaths: readonly string[];
  /** Target-relative working-tree links whose real path is outside the target, left out of the scratch copy (GitLab #2259). */
  declinedLinks: readonly UnassessedAlias[];
  historyDbPath: string;
  cacheDbPath: string;
  binding: VitalsHistoryBinding;
  markHistoryFailed(reason: string): void;
  removeScratchHistory(): void;
  measurePopulations(report: VitalsReport): VitalsMeasuredPopulations;
  publishHistory(report: VitalsReport): "published" | "retained";
  cleanup(): void;
}

interface HistoryFiles {
  db: string;
  wal?: string;
  shm?: string;
}

const NOT_READ = (name: string, why: string): string => `the client checkout's ${name} was not read: ${why}`;

/**
 * The client's `.vitals/store.db`, `-wal` and `-shm` as the operating system resolves them, or the reason they may not be
 * read (GitLab #2259, 348-S3-1, 362-S1-1). Each is resolved physically (`realpathSync.native` asks the kernel, so a `..`
 * after a link is applied to the link's target, not to its text), must be a regular file inside the checkout, and the
 * RESOLVED path is what is read afterwards, so the check and the read are one object. A path that does not exist is absent;
 * any other error is "not read" with a fixed, path-free reason, never a throw (362-S1-3).
 */
function resolveClientHistory(root: string): { files?: HistoryFiles; problem?: string } {
  const db = join(root, ".vitals", "store.db");
  const resolved: Array<string | undefined> = [];
  try {
    const realRoot = realpathSync.native(root);
    for (const path of [db, `${db}-wal`, `${db}-shm`]) {
      let real: string;
      try {
        real = realpathSync.native(path);
      } catch (error) {
        if (["ENOENT", "ENOTDIR", "ELOOP"].includes((error as NodeJS.ErrnoException).code ?? "")) {
          resolved.push(undefined);
          continue;
        }
        throw error;
      }
      if (isOutside(realRoot, real) || !lstatSync(real).isFile()) {
        return { problem: NOT_READ(relative(root, path).split(sep).join("/"), "it is not a regular file inside the checkout (a symbolic link out of it, or a special file)") };
      }
      resolved.push(real);
    }
  } catch {
    return { problem: NOT_READ(".vitals/store.db", "the audit could not examine it (permission denied or unresolvable)") };
  }
  const [realDb, wal, shm] = resolved;
  return realDb ? { files: { db: realDb, ...(wal ? { wal } : {}), ...(shm ? { shm } : {}) } } : {};
}

const digestFile = (path: string): string => createHash("sha256").update(readFileSync(path)).digest("hex");

const SQLITE_BACKUP = [
  "import sqlite3, sys",
  "src = sqlite3.connect(sys.argv[1])",
  "dst = sqlite3.connect(sys.argv[2])",
  "src.backup(dst)",
  "dst.close()",
  "src.close()",
].join("\n");

const PRIOR_HISTORY_FILES = [
  "import json, sqlite3, sys",
  "from datetime import datetime",
  "scope = None if sys.argv[2] == '__NULL__' else sys.argv[2]",
  "conn = sqlite3.connect(sys.argv[1])",
  "conn.row_factory = sqlite3.Row",
  "today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()",
  "row = conn.execute('SELECT snapshot_id FROM health_snapshots WHERE timestamp < ? AND (scope IS ? OR scope = ?) ORDER BY timestamp DESC LIMIT 1', (today, scope, scope)).fetchone()",
  "files = [] if row is None else [r['file_path'] for r in conn.execute('SELECT file_path FROM file_snapshots WHERE snapshot_id = ?', (row['snapshot_id'],)).fetchall()]",
  "print(json.dumps(files))",
  "conn.close()",
].join("\n");

function backupSqlite(source: HistoryFiles, destination: string): void {
  rmSync(destination, { force: true });
  const stagedSource = `${destination}.source`;
  rmSync(stagedSource, { force: true });
  rmSync(`${stagedSource}-wal`, { force: true });
  rmSync(`${stagedSource}-shm`, { force: true });
  try {
    // Copy the main DB and any WAL sidecars into audit scratch first. SQLite may need to create a
    // shared-memory file even for a read-only WAL source; opening this local copy guarantees that
    // recovery/checkpoint work can never touch the client checkout.
    copyFileSync(source.db, stagedSource);
    if (source.wal) copyFileSync(source.wal, `${stagedSource}-wal`);
    if (source.shm) copyFileSync(source.shm, `${stagedSource}-shm`);
    chmodSync(stagedSource, 0o600);
    runIsolatedPython(["-c", SQLITE_BACKUP, stagedSource, destination]);
  } catch (error) {
    // sqlite3 creates the destination before discovering a malformed/read-only source. Leaving
    // that empty file would make Vitals take its migration path instead of initializing a new DB.
    rmSync(destination, { force: true });
    throw error;
  } finally {
    rmSync(stagedSource, { force: true });
    rmSync(`${stagedSource}-wal`, { force: true });
    rmSync(`${stagedSource}-shm`, { force: true });
  }
}

// GitLab #2259, 362-S2-1: execFileSync's default 1 MiB limit made a long file list fail, and the failure read as an empty
// answer. The limit is explicit (a repository can list far more than 1 MiB of paths), and a caller whose answer decides what
// is read or whether the tree is clean uses gitRequired, which never turns a failure into an empty list.
const GIT_OUTPUT_LIMIT = 256 * 1024 * 1024;

// GitLab #2348: the status, check-attr and diff-index below read the client's own checkout, whose .git/config can name
// commands (fsmonitor, a clean filter, hooks); src/client-git.ts runs none of them.
const gitText = (cwd: string, args: string[], input?: string): string | undefined => {
  try {
    const output = runClientGit(cwd, args, { maxBuffer: GIT_OUTPUT_LIMIT, ...(input === undefined ? {} : { input }) });
    return args.includes("-z") ? output : output.trim();
  } catch (error) {
    // GitLab #4089: a status that passed its deadline is no dirty tree; the run ends with the launcher's own reason.
    if (gitDeadlinePassed(error)) throw error;
    return undefined;
  }
};

/**
 * GitLab #2418: the target's repository root, or git's refusal to name one. "Not a git repository" (and no git at all)
 * is an answer, the same rule as the M1 probe's gitProbeRefusal; anything else, such as dubious ownership or the
 * launcher's own refusal of a moved core.worktree or an old git, is a refusal, with its first line and no machine-local
 * path. A partial clone that this git would lazy-fetch from is refused the same way before it is cloned (GitLab #2421).
 */
function gitRoot(target: string): { root?: string; refusal?: string } {
  let root: string;
  try {
    root = runClientGit(target, ["rev-parse", "--show-toplevel"]).trim();
  } catch (error) {
    const refusal = gitProbeRefusal(error);
    return refusal === undefined ? {} : { refusal: gitRefusalSummary(refusal, target) };
  }
  if (root === "") return {};
  // Vitals needs the history, a clone and the work tree's state together, so any entry that stops one stops all of them.
  const special = gitMetadataRefusal(root, []);
  if (special !== undefined) return { refusal: gitRefusalSummary(special, target) };
  let lazyFetch: string | undefined;
  try {
    lazyFetch = lazyFetchRefusal(root);
  } catch (error) {
    // The launcher's refusal to clone (408-S1-1: a git directory holding a .git of its own) is a refusal like any other.
    if (!(error instanceof Error && error.message.startsWith("client-git: "))) throw error;
    lazyFetch = error.message;
  }
  return lazyFetch === undefined ? { root } : { refusal: gitRefusalSummary(lazyFetch, target) };
}

/**
 * Whether the checkout differs from HEAD, judged only on what Harvey can compare. A tracked path that carries a git
 * `filter` attribute (git-lfs, a client's own clean filter) is compared through that filter's program, which Harvey does
 * not run on client content (GitLab #2348): without it every such file reads as modified. Those paths are left out and
 * counted, and the count reaches M3-AVAILABILITY-00. A status or attribute read that failed is a dirty tree (362-S2-1).
 */
function compareWithHead(sourceRoot: string, requestedTarget: string): { dirty: boolean; filtered: number } {
  const status = gitText(requestedTarget, ["status", "--porcelain", "-z", "--untracked-files=normal"]);
  if (status === undefined) return { dirty: true, filtered: 0 };
  const entries = status.split("\0");
  const changed: string[] = [];
  let untracked = false;
  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index]!;
    if (entry.length < 4) continue;
    const code = entry.slice(0, 2);
    if (code === "??") untracked = true;
    else changed.push(entry.slice(3));
    // A rename or copy is followed by its source path, which is not an entry of its own.
    if (code[0] === "R" || code[0] === "C") index++;
  }
  if (changed.length === 0) return { dirty: untracked, filtered: 0 };
  // Porcelain paths are relative to the repository root, and check-attr reads paths relative to its directory.
  const attributes = gitText(sourceRoot, ["check-attr", "-z", "--stdin", "filter"], `${changed.join("\0")}\0`);
  if (attributes === undefined) return { dirty: true, filtered: 0 };
  const values = attributes.split("\0");
  const filtered = new Set<string>();
  for (let index = 0; index + 2 < values.length; index += 3) {
    if (values[index + 1] === "filter" && !["unspecified", "unset"].includes(values[index + 2]!)) filtered.add(values[index]!);
  }
  return { dirty: untracked || changed.some((path) => !filtered.has(path)), filtered: filtered.size };
}

function gitRequired(cwd: string, args: string[], what: string): string {
  const output = gitText(cwd, args);
  if (output === undefined) throw new Error(`git could not ${what} (it failed or its output passed the audit's size limit), so the scratch tree could not be checked`);
  return output;
}

const EMPTY_TREE: Readonly<Record<string, string>> = {
  sha1: "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
  sha256: "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
};

const VITALS_READ_SET = [
  "import json, sys",
  "sys.path.insert(0, sys.argv[1])",
  "import git_analysis",
  "paths = json.load(sys.stdin)",
  "print(json.dumps([path for path in paths if git_analysis.is_source_file(path)]))",
].join("\n");

/** The subset of `paths` Vitals' own `is_source_file` accepts; undefined when it could not be asked. */
function vitalsReadSet(scriptPath: string, paths: readonly string[]): Set<string> | undefined {
  if (paths.length === 0) return new Set();
  try {
    const raw = runIsolatedPython(["-c", VITALS_READ_SET, dirname(scriptPath)], { input: JSON.stringify(paths) });
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) && parsed.every((value) => typeof value === "string") ? new Set(parsed) : undefined;
  } catch {
    return undefined;
  }
}

function priorHistoryFiles(dbPath: string, scope: string): string[] {
  if (!existsSync(dbPath)) return [];
  try {
    const raw = runIsolatedPython(["-c", PRIOR_HISTORY_FILES, dbPath, scope || "__NULL__"]);
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) && parsed.every((value) => typeof value === "string") ? parsed : [];
  } catch {
    return [];
  }
}

function knowledgePopulations(repoRoot: string, report: VitalsReport): Pick<VitalsMeasuredPopulations, "knowledgeCandidateFiles" | "knowledgeFilesWithAuthorship" | "knowledgeUnread"> {
  const candidates = Object.keys(report.file_health ?? {}).slice(0, 50);
  if (!candidates.length) return { knowledgeCandidateFiles: 0, knowledgeFilesWithAuthorship: 0 };
  try {
    const raw = runClientGit(repoRoot, ["log", "--format=", "--name-only", "--no-merges", "--no-renames", "--since=2.years.ago", "--", ...candidates], { maxBuffer: 64 * 1024 * 1024 });
    const observed = new Set(raw.split("\n").map((line) => line.trim()).filter(Boolean));
    return { knowledgeCandidateFiles: candidates.length, knowledgeFilesWithAuthorship: candidates.filter((path) => observed.has(path)).length };
  } catch (error) {
    return { knowledgeCandidateFiles: candidates.length, knowledgeFilesWithAuthorship: 0, ...(gitDeadlinePassed(error) ? { knowledgeUnread: gitRefusalSummary((error as Error).message, repoRoot) } : {}) };
  }
}

// GitLab #2218: one file the audit may not read (mode 000), or one directory it may not list or search, ended M3
// with "Vitals scratch preflight failed: EACCES". Such a path is left out of the copy and returned (a directory with a
// trailing `/`), so the caller removes any committed copy of it and names it in M3-UNREAD-00.
// GitLab #2259: Vitals reads a tracked path through a link (complexity reads the file the link opens), so a working-tree link
// whose real path is outside `boundary` is left out too, and the clone's own entry for it is removed (HEAD's bytes are not
// the current file). It is returned, rel to `sourceRoot`, for M3-ALIAS-00.
// GitLab #2259, 362-S1-1: cpSync copies no link. Each one is resolved by the kernel (`realpathSync.native`, which applies a
// `..` after a link to the link's target) and, when it resolves inside `boundary`, re-created pointing at the same place in the
// scratch copy; one that does not resolve (dangling, looping) reads nothing and is left out. Nothing in the clone points
// back into the client's checkout.
function isOutside(boundary: string, real: string): boolean {
  const rel = relative(boundary, real);
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

const OUTSIDE_REASON = "symbolic link resolves outside the scanned tree";
const EXCLUDED_REASON = "symbolic link into a folder the audit copy leaves out (node_modules, .git or .vitals), so its content was not read";
const UNDER_FILE_LINK_REASON = "a directory the working tree replaced with a link to a file, so no file beneath it was read";
const LEFT_OUT_FOLDERS = new Set([".git", ".vitals", "node_modules"]);

interface DeclinedLink extends UnassessedAlias {
  /** A link to a directory: Vitals' own walk of a non-Git target does not descend it. */
  directory?: true;
}

function copyCurrentCheckout(sourceRoot: string, scratchRoot: string, boundary: string): { unreadable: string[]; declinedLinks: DeclinedLink[] } {
  const unreadable: string[] = [];
  const declinedLinks: DeclinedLink[] = [];
  cpSync(sourceRoot, scratchRoot, {
    recursive: true,
    force: true,
    filter: (source, destination) => {
      const rel = relative(sourceRoot, source);
      if (!rel) return true;
      const first = rel.split(sep)[0];
      if (first !== undefined && LEFT_OUT_FOLDERS.has(first)) return false;
      // GitLab #3379: the scratch path is longer than the source path, so it can pass the system's limit first.
      if (pathIsTooLong(destination)) {
        unreadable.push(`${rel.split(sep).join("/")}${!pathIsTooLong(source) && lstatSync(source).isDirectory() ? "/" : ""}`);
        return false;
      }
      // GitLab !348 348-S1-1: the clone holds HEAD's entries, and HEAD can commit this path as a symbolic link out of the
      // scratch. Copying onto it wrote the working tree's file through the link, to the operator's file at its target.
      // The link itself is removed first (unlink does not follow it); the copy is top-down, so no parent is a link.
      if (lstatSync(destination, { throwIfNoEntry: false })?.isSymbolicLink()) unlinkSync(destination);
      const entry = lstatSync(source);
      // A link is copied as a link, so nothing behind it is read here. GitLab !348 348-R2-2: where the working tree put a
      // link in place of a directory or file HEAD has, cpSync failed with EEXIST creating it over the clone's entry, so
      // that entry is removed first (it is no link, so nothing is followed; its parent is the clone's, top-down).
      if (entry.isSymbolicLink()) {
        if (lstatSync(destination, { throwIfNoEntry: false })) rmSync(destination, { recursive: true, force: true });
        let real: string;
        try {
          real = realpathSync.native(source);
        } catch (error) {
          if (realPathUnanswered(error, source)) declinedLinks.push({ path: rel.split(sep).join("/"), reason: OUTSIDE_REASON });
          else if (isUnreadablePathError(error)) unreadable.push(rel.split(sep).join("/"));
          return false;
        }
        const path = rel.split(sep).join("/");
        const linked = statSafe(real);
        const isDirectory = linked?.isDirectory() ?? false;
        if (isOutside(boundary, real)) {
          declinedLinks.push({ path, reason: OUTSIDE_REASON, ...(isDirectory ? { directory: true as const } : {}) });
          return false;
        }
        const inside = relative(sourceRoot, real);
        if (LEFT_OUT_FOLDERS.has(inside.split(sep)[0] ?? "")) {
          // Its real path is inside the target, so a regular file is copied to the link's path (a link to it would dangle: that
          // folder is never filled in the scratch); anything else is named, never dropped silently (GitLab #2259, 362-R2-2).
          if (isDirectory || !linked?.isFile()) {
            declinedLinks.push({ path, reason: EXCLUDED_REASON, ...(isDirectory ? { directory: true as const } : {}) });
            return false;
          }
          try {
            copyFileSync(real, destination);
          } catch (error) {
            if (!isUnreadablePathError(error)) throw error;
            unreadable.push(path);
          }
          return false;
        }
        symlinkSync(join(scratchRoot, inside), destination);
        return false;
      }
      try {
        accessSync(source, entry.isDirectory() ? fsConstants.R_OK | fsConstants.X_OK : fsConstants.R_OK);
        return true;
      } catch (error) {
        if (!isUnreadablePathError(error)) throw error;
        unreadable.push(`${rel.split(sep).join("/")}${entry.isDirectory() ? "/" : ""}`);
        return false;
      }
    },
  });
  return { unreadable, declinedLinks };
}

/**
 * GitLab #2259, 362-S1-2: the structural check. Vitals reads the paths git lists for the clone, so after the clone is
 * assembled every one of them must physically resolve inside the clone. Where one does not (a committed link under
 * node_modules the copy skips, a skip-worktree path the deletion list does not report, a path beneath a link the clone made),
 * the first link on its way that leaves the clone is removed and returned, clone-relative. The checks in the copy are a
 * second line; this one covers what the copy never visits.
 */
function sealScratchTree(scratchRepo: string, tracked: readonly string[]): UnassessedAlias[] {
  const realClone = realpathSync.native(scratchRepo);
  const removed = new Map<string, string>();
  const insideDirs = new Set<string>(["."]);
  const resolvesOutside = (path: string): boolean => {
    try {
      return isOutside(realClone, realpathSync.native(path));
    } catch (error) {
      if (realPathUnanswered(error, path)) return true;
      if (["ENOENT", "ENOTDIR", "ELOOP"].includes((error as NodeJS.ErrnoException).code ?? "")) return false;
      throw error;
    }
  };
  // A component that is absent, or a file where a directory is expected (ENOTDIR), reads nothing.
  const lstatAt = (path: string, follow = false) => {
    try {
      return follow ? statSafe(path) : lstatSync(path);
    } catch (error) {
      if (["ENOENT", "ENOTDIR", "ELOOP"].includes((error as NodeJS.ErrnoException).code ?? "")) return undefined;
      throw error;
    }
  };
  const cut = (path: string): void => {
    let current = scratchRepo;
    const parts: string[] = [];
    for (const part of path.split("/")) {
      current = join(current, part);
      parts.push(part);
      const entry = lstatAt(current);
      if (!entry) return;
      if (entry.isSymbolicLink() && resolvesOutside(current)) {
        unlinkSync(current);
        removed.set(parts.join("/"), OUTSIDE_REASON);
        return;
      }
    }
  };
  // GitLab #2259: a tracked directory the working tree replaced with a link to a file. The paths beneath it do not exist, so
  // the first component on the way that is not a directory is named.
  const nameFirstNonDirectory = (path: string): void => {
    let current = scratchRepo;
    const parts: string[] = [];
    for (const part of path.split("/")) {
      current = join(current, part);
      parts.push(part);
      const entry = lstatAt(current, true);
      if (entry && !entry.isDirectory() && parts.length < path.split("/").length) {
        removed.set(parts.join("/"), UNDER_FILE_LINK_REASON);
        return;
      }
    }
  };
  for (const path of tracked) {
    // GitLab #3379: left in the clone under a folder the copy does not fill; nothing checks or reads it by that name.
    if (pathIsTooLong(join(scratchRepo, path))) {
      removeFromScratch(scratchRepo, path);
      continue;
    }
    const dir = dirname(path);
    if (!insideDirs.has(dir)) {
      if (resolvesOutside(join(scratchRepo, dir))) cut(path);
      else insideDirs.add(dir);
    }
    const entry = lstatAt(join(scratchRepo, path));
    if (entry?.isSymbolicLink() && resolvesOutside(join(scratchRepo, path))) cut(path);
    else if (!entry) nameFirstNonDirectory(path);
  }
  return [...removed].map(([path, reason]) => ({ path, reason }));
}

/**
 * Remove `path` (target-relative, a directory with a trailing `/`) from the scratch clone without going through a link
 * (GitLab !348 348-S1-1): the trailing `/` is dropped so the last component is not resolved, its parent must resolve
 * inside the clone, and the entry is removed as itself, so a committed link is unlinked and its target untouched. A
 * parent outside the clone (a link the working tree put above it) is skipped, never removed through (GitLab #2259).
 */
function removeFromScratch(scratchRepo: string, path: string): void {
  const entry = join(scratchRepo, path.replace(/\/+$/, ""));
  // GitLab #3379: the clone holds a path the system takes no absolute name for; git names it from the clone's own folder.
  if (pathIsTooLong(entry)) {
    const empty = EMPTY_TREE[gitRequired(scratchRepo, ["rev-parse", "--show-object-format"], "name the object format of the scratch clone")];
    if (empty === undefined) throw new Error("git names an object format with no known empty tree, so the scratch tree could not be checked");
    // A path the clone does not hold matches nothing and makes git fail, so it is asked for first.
    if (gitRequired(scratchRepo, ["ls-files", "-z", "--", `:(literal)${path}`], "list a path of the scratch clone") !== "") {
      gitRequired(scratchRepo, ["checkout", "-q", "--no-overlay", empty, "--", `:(literal)${path}`], "remove a path from the scratch clone");
    }
    return;
  }
  const scratch = realpathSync.native(scratchRepo);
  let parent: string;
  try {
    parent = realpathSync.native(dirname(entry));
  } catch (error) {
    // Nothing is removed through a parent whose place did not resolve, as for one outside the clone.
    if (["ENOENT", "ENOTDIR", "ENAMETOOLONG"].includes((error as NodeJS.ErrnoException).code ?? "")) return;
    throw error;
  }
  // GitLab #2259 (348-R2-2): a directory above it that the working tree replaced with a link leaves nothing of the clone's
  // tree at this path, so there is nothing to remove, and nothing is removed through the link.
  if (parent !== scratch && !parent.startsWith(`${scratch}${sep}`)) return;
  rmSync(join(parent, basename(entry)), { recursive: true, force: true });
}

/**
 * Prepare a writable, audit-owned Vitals checkout. Vitals 0.2.0 always changes SQLite's journal
 * mode and saves a snapshot, so it must never receive the client checkout as its working tree.
 */
export function prepareVitalsRun(input: {
  targetDir: string;
  toolVersion: string;
  cacheRoot?: string;
  now?: Date;
  /** The Vitals plugin's `vitals_cli.py`: its own `is_source_file` decides which links of a non-Git target are read. */
  vitalsScriptPath?: string;
}): PreparedVitalsRun {
  // GitLab #2259, 362-R2-3: one resolver for every path compared below. realpathSync keeps the case the operator typed;
  // link targets come back in on-disk case, so mixing them put every in-target link "outside" on a case-insensitive volume.
  const requestedTarget = realpathSync.native(input.targetDir);
  const { root: gitRootText, refusal: gitRefusal } = gitRoot(requestedTarget);
  const sourceRoot = gitRootText ? realpathSync.native(gitRootText) : requestedTarget;
  const targetRelative = gitRootText ? relative(sourceRoot, requestedTarget) : "";
  const sourceRevision = gitRootText ? gitText(requestedTarget, ["rev-parse", "HEAD"]) : undefined;
  // A status that could not be read is not a clean tree (362-S2-1): the population is then not bound to the revision.
  const comparison = gitRootText ? compareWithHead(sourceRoot, requestedTarget) : { dirty: false, filtered: 0 };
  const sourceDirty = comparison.dirty;
  const cacheKey = createHash("sha256").update(sourceRoot).digest("hex");
  const cacheRoot = resolve(input.cacheRoot ?? process.env.HARVEY_VITALS_HISTORY_DIR ?? join(homedir(), ".cache", "harvey", "vitals-history"));
  const cacheDbPath = join(cacheRoot, cacheKey, "store.db");

  // Publication is part of the live M3 prerequisite, not a best-effort epilogue after Vitals has
  // already run. Prove the exact cache directory writable before creating the analysis scratch.
  try {
    const cacheDir = dirname(cacheDbPath);
    mkdirSync(cacheDir, { recursive: true });
    const probe = join(cacheDir, `.harvey-write-probe-${process.pid}-${Date.now()}`);
    writeFileSync(probe, "ok", { flag: "wx" });
    rmSync(probe);
  } catch (error) {
    throw new Error(`Vitals history cache preflight failed for ${cacheDbPath}: ${error instanceof Error ? error.message : String(error)}`);
  }

  // macOS exposes $TMPDIR through /var -> /private/var. Vitals compares its handed target path
  // literally with git's resolved toplevel, so hand it the canonical path from the start.
  const scratch = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-vitals-")));
  const scratchRepo = join(scratch, "checkout");
  let unreadable: string[] = [];
  let declined: DeclinedLink[] = [];
  try {
    if (gitRootText) {
      cloneClientRepository(sourceRoot, scratchRepo);
      ({ unreadable, declinedLinks: declined } = copyCurrentCheckout(sourceRoot, scratchRepo, requestedTarget));
      // The clone holds HEAD's bytes for a path the checkout would not let the audit read. Those are not the current
      // file, so they are removed rather than scored as if they were.
      for (const path of unreadable) removeFromScratch(scratchRepo, path);
      // Overlaying additions/modifications onto a HEAD clone is insufficient: a tracked file
      // deleted in the live checkout otherwise survives from HEAD and is audited as current code.
      // diff-index avoids porcelain diff refreshing cached stat data in the client index.
      const deleted = gitText(sourceRoot, ["diff-index", "--name-only", "--no-renames", "--diff-filter=D", "-z", "HEAD", "--"]);
      if (deleted === undefined) throw new Error("Could not resolve HEAD-to-checkout deletions for the Vitals snapshot");
      for (const path of deleted.split("\0").filter(Boolean)) {
        if (!existsSync(join(sourceRoot, path))) removeFromScratch(scratchRepo, path);
      }
      // Fail closed (362-S2-1): a listing that failed or passed the size limit ends the run; it is never an empty list.
      const tracked = gitRequired(scratchRepo, ["ls-files", "-z"], "list the files of the scratch clone").split("\0").filter(Boolean);
      // GitLab #2259, 362-R1-2: only a link on a path Vitals would read is a gap (M1's row does the same): a tracked path, or
      // a directory above one. An ignored or untracked link (.venv/bin/python) is left out of the copy and not named.
      const readable = new Set<string>(tracked);
      for (const path of tracked) for (let dir = dirname(path); dir !== "."; dir = dirname(dir)) readable.add(dir);
      declined = declined.filter((link) => readable.has(link.path));
      declined.push(...sealScratchTree(scratchRepo, tracked));
    } else {
      mkdirSync(scratchRepo, { recursive: true });
      ({ unreadable, declinedLinks: declined } = copyCurrentCheckout(sourceRoot, scratchRepo, requestedTarget));
      // GitLab #2259, 362-R1-2: Vitals' own walk of a non-Git target reads a file link whose path its own `is_source_file`
      // accepts, and descends no directory link. The read set is asked of Vitals, not re-implemented; without its script every
      // link is named (over-naming, never under-naming).
      const files = declined.filter((link) => !link.directory);
      const read = input.vitalsScriptPath ? vitalsReadSet(input.vitalsScriptPath, files.map((link) => link.path)) : undefined;
      declined = read ? files.filter((link) => read.has(link.path)) : declined;
    }
    const probe = join(scratch, ".write-probe");
    writeFileSync(probe, "ok");
    rmSync(probe);
  } catch (error) {
    rmSync(scratch, { recursive: true, force: true });
    throw new Error(`Vitals scratch preflight failed: ${error instanceof Error ? error.message : String(error)}`);
  }

  const scratchTarget = targetRelative ? join(scratchRepo, targetRelative) : scratchRepo;
  // Named relative to the target. One outside a target that is a subdirectory of its repository is not the target's.
  const targetPrefix = targetRelative ? `${targetRelative.split(sep).join("/")}/` : "";
  const unreadablePaths = unreadable.filter((path) => path.startsWith(targetPrefix)).map((path) => path.slice(targetPrefix.length)).sort();
  const declinedLinks: UnassessedAlias[] = declined
    .filter((link) => link.path.startsWith(targetPrefix))
    .map((link) => ({ path: link.path.slice(targetPrefix.length), reason: link.reason }))
    .sort((a, b) => a.path.localeCompare(b.path));
  const scratchVitals = join(scratchRepo, ".vitals");
  const scratchDb = join(scratchVitals, "store.db");
  // GitLab !348 348-S2-1: the copy leaves the clone's .git, .vitals and node_modules as HEAD made them. The audit writes
  // into .vitals only (the history database, its backup and Vitals' own snapshot); .git is the clone's own directory and
  // nothing writes into node_modules. HEAD's .vitals, a link out of the clone included, is removed (never through it)
  // before the audit builds its own; before, the history backup and removeScratchHistory deleted and wrote through it.
  try {
    removeFromScratch(scratchRepo, ".vitals");
    mkdirSync(scratchVitals, { recursive: true });
  } catch (error) {
    rmSync(scratch, { recursive: true, force: true });
    throw error;
  }

  // GitLab #2259 (348-S3-1, 362-S1-3): the client's history is read only where it, its -wal and -shm are regular files inside
  // the checkout; any error choosing or reading it is a disclosed missing/failed history, never a throw past the scratch.
  let history: VitalsHistoryBinding["history"];
  let historySource: HistoryFiles | undefined;
  let historyKind: "audit-cache" | "client-checkout" = "audit-cache";
  let clientProblem: string | undefined;
  if (existsSync(cacheDbPath)) {
    historySource = { db: cacheDbPath, ...(existsSync(`${cacheDbPath}-wal`) ? { wal: `${cacheDbPath}-wal` } : {}), ...(existsSync(`${cacheDbPath}-shm`) ? { shm: `${cacheDbPath}-shm` } : {}) };
  } else {
    const client = resolveClientHistory(sourceRoot);
    historySource = client.files;
    historyKind = "client-checkout";
    clientProblem = client.problem;
  }
  if (!historySource) {
    history = { status: "missing", source: "none", reason: clientProblem ?? "no prior Vitals history cache or client snapshot was found" };
  } else {
    try {
      const sha256 = digestFile(historySource.db);
      // SQLite backup reads a transactionally consistent view, including a live WAL, without
      // changing the client's journal mode or checkpointing its database.
      backupSqlite(historySource, scratchDb);
      chmodSync(scratchDb, 0o600);
      history = { status: "usable", source: historyKind, sha256 };
    } catch (error) {
      history = {
        status: "failed",
        source: historyKind,
        reason: `prior Vitals history could not be copied into audit scratch: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  }
  const priorFiles = history.status === "usable" ? priorHistoryFiles(scratchDb, targetRelative) : [];

  let cleaned = false;
  const binding: VitalsHistoryBinding = {
    ...(sourceRevision ? { sourceRevision } : {}),
    sourceDirty,
    ...(comparison.filtered > 0 ? { filteredPathsNotCompared: comparison.filtered } : {}),
    ...(gitRefusal ? { gitRefusal } : {}),
    capturedAt: (input.now ?? new Date()).toISOString(),
    toolVersion: input.toolVersion,
    windows: { churnDays: 90, couplingDays: 180, knowledgeDays: 730, provenanceDays: 30 },
    history,
    cacheKey,
  };

  return {
    targetDir: scratchTarget,
    unreadablePaths,
    declinedLinks,
    historyDbPath: scratchDb,
    cacheDbPath,
    binding,
    markHistoryFailed(reason) {
      binding.history = { ...binding.history, status: "failed", reason };
    },
    removeScratchHistory() {
      rmSync(scratchDb, { force: true });
      rmSync(`${scratchDb}-wal`, { force: true });
      rmSync(`${scratchDb}-shm`, { force: true });
    },
    measurePopulations(report) {
      const currentFiles = new Set(Object.keys(report.file_health ?? {}));
      const knowledge = knowledgePopulations(scratchRepo, report);
      const populations: VitalsMeasuredPopulations = {
        historyComparableFiles: priorFiles.filter((path) => currentFiles.has(path)).length,
        ...knowledge,
        aiFilesInWindow: report.provenance?.ai_files?.length ?? 0,
      };
      binding.populations = populations;
      return populations;
    },
    publishHistory(report) {
      const currentUnits = report.file_health ? Object.keys(report.file_health).length : (report.files_analyzed ?? 0);
      if (currentUnits <= 0 || !existsSync(scratchDb)) return "retained";
      mkdirSync(dirname(cacheDbPath), { recursive: true });
      const pending = `${cacheDbPath}.${process.pid}.tmp`;
      backupSqlite({ db: scratchDb, ...(existsSync(`${scratchDb}-wal`) ? { wal: `${scratchDb}-wal` } : {}), ...(existsSync(`${scratchDb}-shm`) ? { shm: `${scratchDb}-shm` } : {}) }, pending);
      renameSync(pending, cacheDbPath);
      return "published";
    },
    cleanup() {
      if (cleaned) return;
      cleaned = true;
      rmSync(scratch, { recursive: true, force: true });
    },
  };
}

// #2206 — the complete scored-file population, bound to the revision it was measured at. Vitals
// truncates every LIST it prints, but `file_health` is one entry per scored file; this export keeps
// that whole map beside the binding the residual-scope inventory checks (`sourceRevision`,
// `filesScored`, `captureKind`, `capturedAt`), so a client-visible "N files scored" can be traced
// to N retained paths at one commit. A dirty working tree does NOT get `sourceRevision`: the
// examined bytes are then not the commit's bytes, and the consumer must read it as unbound.
interface RawVitalsExport {
  captureKind: "fresh-rerun";
  capturedAt: string;
  toolVersion: string;
  sourceRevision?: string;
  sourceDirty: boolean;
  unboundReason?: string;
  command: string[];
  rawReportSha256: string;
  filesScored?: number;
  historyBinding: VitalsHistoryBinding;
  report: VitalsReport;
  file_health?: Record<string, number>;
}

// GitLab #2418: a refusal is not "not a git checkout"; the reason that follows is git's or the launcher's own.
const REFUSED_BINDING = "git refused to read the target, so no source revision was bound and its files were read as a directory without git history";

export function buildRawVitalsExport(raw: string, binding: VitalsHistoryBinding, command: string[]): RawVitalsExport {
  const report = JSON.parse(raw) as VitalsReport;
  const bound = binding.sourceRevision !== undefined && !binding.sourceDirty;
  return {
    captureKind: "fresh-rerun",
    capturedAt: binding.capturedAt,
    toolVersion: binding.toolVersion,
    ...(bound ? { sourceRevision: binding.sourceRevision } : { unboundReason: binding.sourceRevision === undefined ? binding.gitRefusal ? `${REFUSED_BINDING}: ${binding.gitRefusal}` : "the target is not a git checkout, so no source revision exists to bind to" : `the working tree at ${binding.sourceRevision} was dirty, so the examined bytes are not that revision's bytes` }),
    sourceDirty: binding.sourceDirty,
    command,
    rawReportSha256: createHash("sha256").update(raw).digest("hex"),
    ...(report.file_health ? { filesScored: Object.keys(report.file_health).length, file_health: report.file_health } : {}),
    historyBinding: binding,
    report,
  };
}

/**
 * The AI-provenance signal from its two sources (GitLab#3094). Without a history read (a pre-captured report) only the hook
 * log speaks, as before. With one, the signal is examined when the history was read, or when the hook log named files; it
 * failed only when neither source gave anything, because the history could not be read.
 */
function aiProvenanceSignal(hookFiles: number, history: AiAuthorshipHistory | undefined): VitalsSignalAvailability {
  if (history === undefined) {
    return hookFiles > 0
      ? { status: "examined", unitsExamined: hookFiles }
      : { status: "not-assessed", unitsExamined: 0, reason: "no Vitals AI provenance files were present inside the 30-day window" };
  }
  const hook = hookFiles > 0 ? `the Vitals hook log names ${hookFiles} file(s) in its 30-day window` : "the Vitals hook log names no file in its 30-day window";
  if (history.outcome === "not-read") {
    // A shallow clone is listed as not assessed in this run, not as a step that failed (operator ruling 2026-12-18).
    if (history.cause === "shallow" && hookFiles === 0) return { status: "not-assessed", unitsExamined: 0, reason: `git history was not assessed (${history.reason}) and ${hook}, see ${AI_AUTHORSHIP_ID}` };
    return hookFiles > 0
      ? { status: "examined", unitsExamined: hookFiles, reason: `${hook}; git history was not read (${history.reason}), see ${AI_AUTHORSHIP_ID}` }
      : { status: "failed", unitsExamined: 0, reason: `git history was not read (${history.reason}) and ${hook}, see ${AI_AUTHORSHIP_ID}` };
  }
  // Found in a history that was not read whole: the wording matches the row's class (not assessed for a shallow delivery, failed for a passed bound).
  const shortfall = historyShortfall(history);
  if (shortfall) {
    const found = history.attributedCommits > 0 ? `${history.attributedCommits} commit(s) carry AI attribution, a lower bound` : "no commit carries AI attribution in what was read, which does not show that no AI tool was used";
    return { status: shortfall.shallowOnly ? "not-assessed" : "failed", unitsExamined: history.commitsExamined, reason: `git history was read in part (${shortfall.cause}); ${found}; ${hook}; see ${AI_AUTHORSHIP_ID}` };
  }
  const attribution = history.attributedCommits > 0 ? `${history.attributedCommits} commit(s) carry AI attribution` : "no commit carries AI attribution, which does not show that no AI tool was used";
  return { status: "examined", unitsExamined: history.commitsExamined, reason: `unit = commit examined in git history; ${attribution}; ${hook}; see ${AI_AUTHORSHIP_ID}` };
}

export function vitalsAvailability(report: VitalsReport, binding?: VitalsHistoryBinding, reduced = false, measured?: VitalsMeasuredPopulations, aiHistory?: AiAuthorshipHistory): VitalsAvailability {
  const scope = vitalsScope(report);
  const currentUnits = scope.scored ?? report.files_analyzed ?? 0;
  const historyFailure = binding?.history.status === "failed" ? binding.history.reason : undefined;
  return {
    currentHealth: reduced
      ? { status: "not-assessed", unitsExamined: 0, reason: "the reduced tier does not compute Vitals file health" }
      : currentUnits > 0
        ? { status: "examined", unitsExamined: currentUnits }
        : { status: "failed", unitsExamined: 0, reason: "Vitals reported no files for current health" },
    historyTrend: report.trends && (measured?.historyComparableFiles ?? 0) > 0
      ? { status: "examined", unitsExamined: measured!.historyComparableFiles }
      : {
          status: historyFailure ? "failed" : "not-assessed",
          unitsExamined: 0,
          reason: historyFailure ?? (binding?.history.status === "missing"
            ? binding.history.reason
            : report.trends && measured
              ? "the prior snapshot and current file-health population have no comparable files"
              : "no measured comparable prior snapshot population was available"),
        },
    knowledgeRisk: !reduced && report.mode !== "complexity-only" && (measured?.knowledgeFilesWithAuthorship ?? 0) > 0
      ? { status: "examined", unitsExamined: measured!.knowledgeFilesWithAuthorship }
      : measured?.knowledgeUnread
        ? { status: "failed", unitsExamined: 0, reason: measured.knowledgeUnread }
        : { status: "not-assessed", unitsExamined: 0, reason: measured?.knowledgeCandidateFiles
          ? `none of ${measured.knowledgeCandidateFiles} knowledge-risk candidate file(s) had authorship inside Vitals' 730-day window`
          : "full Git history knowledge-risk population was unavailable" },
    aiProvenance: aiProvenanceSignal(measured?.aiFilesInWindow ?? report.provenance?.ai_files?.length ?? 0, aiHistory),
    ...(binding?.filteredPathsNotCompared
      ? { sourceComparison: `${binding.filteredPathsNotCompared} changed tracked path(s) carry a git filter attribute (such as Git LFS) and were not compared with ${binding.sourceRevision ?? "HEAD"}: the comparison runs the filter's own program, which Harvey does not run on client content. Whether the measured files are that revision's was judged on the other paths.` }
      : {}),
    ...(binding?.gitRefusal ? { sourceRevision: `${REFUSED_BINDING}: ${binding.gitRefusal}` } : {}),
  };
}

/**
 * What the four signals say about the module's row (GitLab #3046). File health is M3's own measurement: when it was not
 * examined the step did not run. The history trend, knowledge risk and AI provenance are sub-signals whose inputs a target
 * may simply not hold (a first run has no prior snapshot, a repository may have no authorship in the window, no AI files),
 * so one of them not examined is scope listed as not assessed in this run, never a reason to demote the module. With every
 * signal examined the row only states what was examined.
 */
function vitalsAvailabilityClass(availability: VitalsAvailability): CoverageClass {
  if (availability.currentHealth.status !== "examined") return "core-not-run";
  const subSignals = [availability.historyTrend, availability.knowledgeRisk, availability.aiProvenance];
  // A step that was attempted and failed (a history snapshot that could not be copied or was rejected, git refused) did not run.
  if (subSignals.some((signal) => signal.status === "failed")) return "core-not-run";
  return subSignals.some((signal) => signal.status !== "examined") ? "optional-scope" : "method-limit";
}

export function vitalsAvailabilityFinding(availability: VitalsAvailability): Finding {
  const line = (label: string, value: VitalsSignalAvailability) =>
    `${label}: ${value.status}; ${value.unitsExamined} unit(s) examined${value.reason ? `; ${value.reason}` : ""}.`;
  return {
    id: "M3-AVAILABILITY-00",
    coverageClass: vitalsAvailabilityClass(availability),
    taxonomy: "M3 — Signal availability",
    title: "M3 signal availability and examined populations",
    severity: "Info",
    confidence: "Confirmed",
    category: "Maintainability",
    status: "Open",
    evidence: [
      line("Current health", availability.currentHealth),
      line("History trend", availability.historyTrend),
      line("Knowledge risk", availability.knowledgeRisk),
      line("AI provenance", availability.aiProvenance),
      ...(availability.sourceComparison ? [`Source comparison: ${availability.sourceComparison}`] : []),
      ...(availability.sourceRevision ? [`Source revision: ${availability.sourceRevision}.`] : []),
    ].join("\n"),
    impact: "Separates an examined clean result from a signal that was unavailable or failed.",
    fix: "Restore the named history or runtime prerequisite before treating an unavailable signal as assessed.",
    location: "(repository-wide)",
    value: 1,
    ease: 5,
    safety: 5,
    mechanical: true,
  };
}

// Scopes a scan target down to the files that should actually be scanned, so untracked/
// local working-tree artifacts never reach the mechanical tools (issue #101). The scanner
// walks a scratch copy of the target instead of the raw directory:
//
//   - git repo target: copy the git-TRACKED files only (`git ls-files`). This naturally
//     excludes anything gitignored/untracked — `.env.local`, `.claude/worktrees/`,
//     `node_modules`, `.next` — while still keeping a fixture that's deliberately committed
//     despite being gitignored (e.g. targets/calibration/.env.local, force-added for
//     calibration; see targets/calibration/GROUND-TRUTH.md). This is also what makes the
//     primary access path (git clone / collaborator invite) safe by construction: a clone
//     only ever has tracked files to begin with — the noise in issue #101 came from scanning
//     a local working checkout, not a clone.
//   - non-git target (a zip export or plain directory, per the runbook's zip-export access
//     option): no git index to consult, so fall back to a hard exclude list. This is
//     best-effort — without git history we can't tell a legitimately-committed `.env` from a
//     leaked working-tree one, so `.env*` is deliberately NOT excluded here (see issue #101's
//     scope-correction comment). Prefer git-clone access; this path exists for when a zip is
//     unavoidable.
//
// The scratch copy has no `.git` directory, so the git-history secret scan (which needs a
// real, clonable repo) must keep operating on the ORIGINAL directory — callers pass both.

import { createHash } from "node:crypto";
import { closeSync, constants, copyFileSync, existsSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readSync, realpathSync, renameSync, rmdirSync, rmSync, type BigIntStats } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ownRepositoryRefusalKind, REVIEWED_REPOSITORY_VARIABLE, runClientGit } from "../client-git.js";
import { runGuardCommand, type GuardCommandResult } from "../guard-mutation-process.js";
import {
  assertVerifiedSourceProjection, copyFilteredSourceTree, copyFilteredSourceTreeVerified, SourceCopyError,
  type VerifiedSourceCopyLimits, type VerifiedSourceProjectionReceipt,
} from "../source-copy.js";
import { findEntriesNamed, isCostlyLink, isUnreadablePathError, readEntriesSafe, type SafeDirEntry } from "../fs-walk.js";
import { aliasReason } from "../source-links.js";
import { linkedWorkspaceMembers, outOfWork, printedSearchGap, type WorkBudget } from "../workspaces.js";
import { gitProbeRefusal } from "./git-probe.js";
import { gitRefusalSummary } from "./git-refusal.js";
import { printedPath } from "./evidence-label.js";
import { productSourceInventoryForTarget, type SourceExclusion, type SourceInventoryGap, type UnfollowedLink, type UnfollowedLinks, unreadConfigurations } from "../source-inventory.js";

const NON_GIT_EXCLUDE_FILE = /\.log$/;
// Also read by the M6 packet (src/cli/simplify-scan.ts), which has to know what this copy holds.
export const WORKTREE_DIR = /worktrees?$/i;

interface ScanScope {
  // Configurations the original tree's inventory did not read in full, relative to it. The copy may not hold them, so an
  // inventory built on the copy is told (GitLab #3941).
  unreadConfigurations: readonly string[];
  scanDir: string; // scratch dir to point filesystem-walking tools at
  cleanup: () => void;
  // Set when git refused to answer (e.g. dubious ownership): the scope fell back to the working
  // tree, so untracked files may be in it. Callers that emit findings must disclose it (#1663).
  gitRefusal?: string;
  // GitLab #1829, #3892: links the scratch copy does not hold (one that resolves outside the target, loops, or names
  // something absent, excluded or not copied). The copy omits them, so nothing downstream can see them: they travel
  // with the scope and the configuration phase names them in M1-ALIAS-00.
  unassessedAliases: readonly UnassessedAlias[];
  // GitLab #3908: M1-ALIAS-00 names each such link once. A reader that looks for one path among them asks here, where a
  // link answers by every name the target gives it. For a repository, only names whose links are all tracked.
  unfollowedLinks: UnfollowedLinks;
  // GitLab #1800: target-relative paths the process could not read (EACCES/EPERM). The copy skips each one
  // instead of aborting, and the configuration phase names them in M1-UNREAD-00.
  unreadablePaths: readonly string[];
  // GitLab #1440: directories wider than the per-directory enumeration bound, which the copy left out with this reason.
  // Empty unless the caller passed `leaveOutWideDirectories`; the mechanical scan names them in M1-WIDE-00 and
  // detect-static in M1-WIDE-STATIC-00.
  wideDirectories: readonly WideDirectory[];
}

export interface WideDirectory {
  /** Target-relative, with a trailing `/`; the target root is `./`. */
  readonly path: string;
  readonly reason: string;
}

export interface UnassessedAlias {
  path: string;
  reason: string;
  /**
   * `special-file`: a FIFO, socket or device (or a link to one), which M1-ALIAS-00 must not call a link (GitLab #2129,
   * #2180). `left-out`: a link the copy leaves out for what it names (GitLab #3892), which a reader must not report as
   * leading out of the target. Absent: a link the source inventory refused.
   */
  readonly kind?: "special-file" | "left-out";
}

// GitLab #3114: which files git tracks under the folder is asked of whatever repository holds it (a target is often a
// sub-folder of one); no history is read through these calls. The launcher refuses a repository the folder only points to
// (a `.git` file or link, a linked worktree) unless the run names it, and the copy then falls back to the working tree (GitLab #3763).
const INVENTORY = { repository: "work-tree-inventory" } as const;

// "Not a repository" is an answer. Any other git failure is a refusal: the scan still completes,
// over the working tree, and the refusal travels with the scope so it is disclosed (#1663).
function gitWorkTreeState(dir: string): { workTree: boolean; refusal?: string } {
  try {
    return { workTree: runClientGit(dir, ["rev-parse", "--is-inside-work-tree"], INVENTORY).trim() === "true" };
  } catch (error) {
    const refusal = gitProbeRefusal(error);
    if (refusal === undefined) return { workTree: false };
    const summary = gitRefusalSummary(refusal, dir);
    process.stderr.write(`${summary}\n`);
    return { workTree: false, refusal: summary };
  }
}

// `git -C dir ls-files -z` (no pathspec) lists tracked files with paths relative to `dir`
// itself, not the repo root — exactly what we need to mirror into the scratch copy.
// GitLab #4029: the launcher can let the rev-parse above through and refuse this read, so its refusal is carried the same way.
function listedFiles(dir: string): { tracked?: string[]; refusal?: string } {
  try {
    return { tracked: trackedFiles(dir) };
  } catch (error) {
    if (ownRepositoryRefusalKind(error) === undefined) throw error;
    const summary = gitRefusalSummary((error as Error).message, dir);
    process.stderr.write(`${summary}\n`);
    return { refusal: summary };
  }
}

function trackedFiles(dir: string): string[] {
  const out = runClientGit(dir, ["ls-files", "-z"], { maxBuffer: 1024 * 1024 * 64, ...INVENTORY });
  return out.split("\0").filter(Boolean);
}

// A gap path names a link in THIS target unless it climbs out (`../../name`, inherited from a workspace root) or is
// absolute. Only that is dropped: a name the identity contract refuses (a tab, a leading `c:`) is a real link, and
// checkUnassessedAliases percent-encodes it, so it must still be reported.
function isPathInTarget(path: string): boolean {
  return !path.startsWith("/") && !path.split("/").includes("..");
}

/** The rule the copy and the linked-member staging share for what of the target is in scope. */
interface CopyRule {
  /** The paths git lists; undefined for a target with no index. */
  readonly tracked: ReadonlySet<string> | undefined;
  /** The part of `include` that reads a path's own name, which applies only to a target with no index. */
  readonly named: (path: string) => boolean;
  readonly include: (path: string) => boolean;
}

/** A target-relative path and each folder above it, the root left out. */
const prefixes = (path: string): string[] => path.split("/").map((_, index, parts) => parts.slice(0, index + 1).join("/"));

// Whether a tracked path is `folder` or lies under it. The sorted paths are searched, because a list of every folder
// above every tracked path grows with the square of their depth and aborted the scan (486-S1-1).
function holdingTracked(tracked: ReadonlySet<string>): (folder: string) => boolean {
  const sorted = [...tracked].sort();
  return (folder) => {
    const under = `${folder}/`;
    let low = 0;
    let high = sorted.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (sorted[middle]! < under) low = middle + 1;
      else high = middle;
    }
    return tracked.has(folder) || (sorted[low]?.startsWith(under) ?? false);
  };
}

// One budget for the whole search, however many folders declare members, in the units of workspace expansion (a folder
// visit is 100). It covers about 2,000 member folders; past it nothing is staged and the links are named (364-S3-1).
const LINKED_MEMBER_WORK = 5_000_000;
const STEP_WORK = 100;
// A backstop for work the units miss. In a hostile checkout the outcome then depends on the machine's load; the links are
// named as not assessed either way (364-S4-1).
const LINKED_MEMBER_DEADLINE_MS = 60_000;
const DECLARING_FILES = ["package.json", "pnpm-workspace.yaml"];
// How many unread declarations a row names; each named link repeats them.
const UNREAD_SHOWN = 3;

// GitLab #3669: the copy holds nothing under node_modules, so a workspace member linked into it lost its manifest and the
// dependency checks never read it. That one manifest is copied to the first path in scope that the declaration reaches the
// member by, which is where a lockfile records it. Every folder of the copy that could declare members is asked, nested
// roots too. Only declared paths are followed, a step at a time: folders under node_modules can link to each other, so
// listing the paths that lead into them has no practical end (364-R2-1).
function stageLinkedMemberManifests(
  target: string, scratch: string, rule: CopyRule,
  onUnreadable: ((path: string) => void) | undefined, refused: UnassessedAlias[],
  { work, now }: { work: number; now: () => number },
): void {
  const root = realpathSync.native(target);
  const walk = (dir: string, names: string[]) => findEntriesNamed(dir, names, { skipFolders: ["node_modules", ".git"], keepGoing: true });
  const resolved = (path: string): string | undefined => {
    let real: string;
    try {
      if (isCostlyLink(join(root, path))) return undefined;
      real = realpathSync.native(join(root, path));
    } catch {
      return undefined;
    }
    const rel = relative(root, real);
    return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel) ? undefined : rel.split(sep).join("/");
  };
  const installed = (path: string): boolean => path.split("/").includes("node_modules");
  // Each folder is listed once, with where each name sits in that listing.
  const listings = new Map<string, { entries: readonly SafeDirEntry[]; byName: ReadonlyMap<string, number> }>();
  const listed = (folder: string): { entries: readonly SafeDirEntry[]; byName: ReadonlyMap<string, number> } => {
    let listing = listings.get(folder);
    if (!listing) {
      let entries: readonly SafeDirEntry[];
      try {
        entries = outOfWork(budget) ? [] : readEntriesSafe(join(root, folder)).entries;
      } catch {
        entries = [];
      }
      budget.work -= entries.length * STEP_WORK;
      listings.set(folder, (listing = { entries, byName: new Map(entries.map((entry, position) => [entry.name, position])) }));
    }
    return listing;
  };
  // A link into node_modules is left out of the inventory for where it points, so only the folders above it are asked.
  const dependencyLinks = walk(root, []).links.flatMap((link) => {
    const real = resolved(link);
    const inScope = (rule.tracked?.has(link) ?? true) && prefixes(link).every(rule.named) && prefixes(link).slice(0, -1).every(rule.include);
    return real !== undefined && installed(real) && inScope ? [{ link, real }] : [];
  });
  if (dependencyLinks.length === 0) return;
  const deadline = now() + LINKED_MEMBER_DEADLINE_MS;
  const budget: WorkBudget = { work, expired: () => now() > deadline };
  // GitLab#3813: the copy leaves out a declaring file it may not read or follow, so the target is asked which folders
  // hold one, under the copy's own scope.
  // Each folder is answered once and each new answer charged, so declaring folders down one deep chain cost the chain's
  // folders and not their number times its depth.
  const scoped = new Map<string, boolean>([[".", true]]);
  const inScope = (folder: string): boolean => {
    if (outOfWork(budget)) return scoped.get(folder) ?? false;
    const unasked: string[] = [];
    for (let at = folder; !scoped.has(at); at = posix.dirname(at)) unasked.push(at);
    for (const at of unasked.reverse()) {
      budget.work -= STEP_WORK;
      if (outOfWork(budget)) return false;
      scoped.set(at, scoped.get(posix.dirname(at))! && rule.include(at));
    }
    return scoped.get(folder)!;
  };
  const inTarget = walk(root, DECLARING_FILES);
  const declarers = new Set([
    ".",
    ...walk(scratch, DECLARING_FILES).found.map((path) => posix.dirname(path)),
    ...inTarget.found.filter((path) => (rule.tracked?.has(path) ?? true) && inScope(posix.dirname(path))).map((path) => posix.dirname(path)),
  ]);
  // A folder that was not listed may hold a declaration, so the search is not complete. With an index, only a folder
  // that holds a tracked path is in scope.
  const unread: string[] = [];
  const holdsTracked = rule.tracked && inTarget.skipped.length > 0 ? holdingTracked(rule.tracked) : undefined;
  for (const gap of inTarget.skipped.concat(inTarget.stopped ?? [])) {
    const { folder, why } = printedSearchGap(gap, (name) => name);
    budget.work -= STEP_WORK;
    if (gap !== inTarget.stopped && folder !== "." && !((holdsTracked?.(folder) ?? true) && inScope(folder))) continue;
    budget.incomplete = true;
    unread.push(`the folder ${printedPath(folder)} was not searched (${why})`);
  }
  const declared = new Set<string>();
  // The names the declared paths hold below each folder of theirs.
  const declaredBelow = new Map<string, Set<string>>();
  const unstaged = new Set<string>();
  const memberFolders = new Set<string>();
  for (const declarer of declarers) {
    if (outOfWork(budget)) break;
    const found = linkedWorkspaceMembers(root, declarer, budget);
    for (const { file, why } of found.unread ?? []) unread.push(`${printedPath(posix.join(declarer, file))} was not read (${why})`);
    for (const member of found.linked) {
      const path = posix.join(declarer, member.path);
      declared.add(path);
      let above = "";
      for (const name of path.split("/")) {
        let names = declaredBelow.get(above);
        if (!names) declaredBelow.set(above, (names = new Set()));
        names.add(name);
        above = posix.join(above, name);
      }
      unstaged.add(posix.join(declarer, member.dir));
      memberFolders.add(posix.join(declarer, member.dir));
    }
  }

  // Each declared path is followed as folder listings spell it, one entry at a time, while its steps in the target are in
  // scope. A path is met only from the folder above it, so there are no more steps than the declared paths have prefixes.
  const steps: { path: string; at: string }[] = [{ path: "", at: "" }];
  const members: { path: string; at: string }[] = [];
  for (const step of steps) {
    if (outOfWork(budget)) break;
    for (const name of declaredBelow.get(step.path) ?? []) {
      budget.work -= STEP_WORK;
      if (outOfWork(budget)) break;
      const { entries, byName } = listed(step.at);
      // A declared name picks a position only, so the path is spelled from the listing.
      const position = byName.get(name);
      if (position === undefined) continue;
      const entry = entries[position]!;
      const path = posix.join(step.path, entry.name);
      if (!rule.named(path)) continue;
      const here = posix.join(step.at, entry.name);
      const at = entry.isLink ? resolved(here) : here;
      if (at === undefined) continue;
      if (!installed(step.at)) {
        // The scope tests read every folder above the path, so a deeper one costs more.
        budget.work -= STEP_WORK * here.split("/").length;
        const linkInScope = (): boolean => (rule.tracked?.has(here) ?? true)
          && (installed(at) ? prefixes(here).slice(0, -1).every(rule.include) : rule.include(here));
        if (!(entry.isLink ? linkInScope() : rule.include(here))) continue;
      }
      steps.push({ path, at });
      if (declared.has(path)) members.push({ path, at });
    }
  }
  // One path for each member, chosen now so that nothing is staged until the whole search has finished in time.
  const chosen = members.sort((a, b) => (a.path < b.path ? -1 : 1)).filter(({ at }) => unstaged.delete(at));

  // A member left over that an in-scope link reaches, at once or through a link inside it, is named at that link.
  const unreached: UnassessedAlias[] = [];
  const notRead = unread.sort().slice(0, UNREAD_SHOWN).join("; ") + (unread.length > UNREAD_SHOWN ? `; and ${unread.length - UNREAD_SHOWN} more` : "");
  // Said only of a link that no declaration read so far names as a member (486-R1-1).
  const unassessed = ({ link, real }: { link: string; real: string }): UnassessedAlias => {
    const known = declared.has(link) || memberFolders.has(real);
    const limit = outOfWork(budget) ? "the search stopped at its limit of work or time" : "";
    const causes = [limit, notRead].filter(Boolean).join("; ");
    const cause = known || !causes ? "" : `. The search for workspace members was not complete, so whether this link is one is not known: ${causes}`;
    return { path: link, reason: `Source alias ${link} resolves outside the selected source tree; its external population is not assessed${cause}` };
  };
  const linksInside = new Map<string, ReadonlySet<string>>();
  for (const { link, real } of dependencyLinks) {
    if (unstaged.size === 0 || outOfWork(budget)) break;
    let inner = linksInside.get(real);
    if (!inner) {
      linksInside.set(real, (inner = new Set(listed(real).entries.flatMap((entry) => (entry.isLink ? (resolved(posix.join(real, entry.name)) ?? []) : [])))));
    }
    const left = [...unstaged].filter((dir) => dir === real || dir.startsWith(`${real}/`) || inner.has(dir));
    if (left.length === 0) continue;
    for (const dir of left) unstaged.delete(dir);
    unreached.push(unassessed({ link, real }));
  }

  if (!outOfWork(budget)) {
    for (const { path } of chosen) stageManifest(root, scratch, `${path}/package.json`, rule, onUnreadable, refused);
  }
  // A search that stopped does not know what it missed, so every link in scope that gave no manifest is named.
  if (budget.incomplete || budget.work <= 0) {
    for (const { link, real } of dependencyLinks) {
      if (!existsSync(join(scratch, link, "package.json"))) refused.push(unassessed({ link, real }));
    }
    return;
  }
  refused.push(...unreached);
}

function stageManifest(
  root: string, scratch: string, manifest: string, rule: CopyRule,
  onUnreadable: ((path: string) => void) | undefined, refused: UnassessedAlias[],
): void {
  try {
    if (isCostlyLink(join(root, manifest))) {
      refused.push({ path: manifest, reason: aliasReason("costly", manifest).join("") });
      return;
    }
    const real = realpathSync.native(join(root, manifest));
    const rel = relative(root, real).split(sep).join("/");
    const inside = rel !== ".." && !rel.startsWith("../") && !isAbsolute(rel);
    // A package.json installed under node_modules, or a file the copy would take on its own. Anything else a manifest
    // links to, an ignored .env for one, stays out of the copy and so out of the report.
    const installedManifest = basename(rel) === "package.json" && rel.split("/").includes("node_modules");
    const selected = (rule.tracked?.has(rel) ?? true) && prefixes(rel).every(rule.include);
    if (!inside || !(installedManifest || selected)) {
      refused.push({ path: manifest, reason: `Source alias ${manifest} resolves outside the selected source tree; its external population is not assessed` });
    } else if (!lstatSync(real).isFile()) {
      refused.push({ path: manifest, reason: "not a regular file (a FIFO, socket or device)", kind: "special-file" });
    } else if (!existsSync(join(scratch, manifest))) {
      mkdirSync(dirname(join(scratch, manifest)), { recursive: true });
      copyFileSync(real, join(scratch, manifest));
    }
  } catch (error) {
    if (!onUnreadable || !isUnreadablePathError(error)) throw error;
    onUnreadable(manifest);
  }
}

/** The paths the target has and its copy does not hold. A link is one by every name, though its row has only one (GitLab #3908). */
export function unheldByCopy(scope: Pick<ScanScope, "unreadablePaths" | "unassessedAliases" | "unfollowedLinks">): Pick<ReadonlySet<string>, "has"> {
  const named = new Set([...scope.unreadablePaths, ...scope.unassessedAliases.map((alias) => alias.path)]);
  return { has: (path) => named.has(path) || scope.unfollowedLinks.at(path) !== undefined };
}

// Builds the scratch copy and returns it plus a cleanup callback. Callers MUST call cleanup()
// (e.g. in a finally block) once scanning is done. An unreadable file aborts the copy unless the caller passes
// `skipUnreadable`: only a caller that carries `unreadablePaths` to a client-visible row may turn it on (#1800),
// so a caller that would drop the file silently keeps failing loud. A directory wider than the per-directory bound ends
// the copy the same way (a SourceCopyError naming it) unless the caller passes `leaveOutWideDirectories`, which only a
// caller that carries `wideDirectories` to a client-visible row may pass (GitLab #1440, 39-R1-1).
export function resolveScanScope(
  dir: string,
  options: { readonly skipUnreadable?: boolean; readonly leaveOutWideDirectories?: boolean; readonly linkedMemberWork?: number; readonly linkedMemberNow?: () => number } = {},
): ScanScope {
  const scratch = mkdtempSync(join(tmpdir(), "harvey-scan-scope-"));
  const inventory = productSourceInventoryForTarget(dir);
  let refusal: string | undefined;
  let tracked: string[] | undefined;
  const unreadablePaths: string[] = [];
  // GitLab #2180: a FIFO, socket or device never reaches the copy, so the copy names it here or nothing would.
  const specialFiles: UnassessedAlias[] = [];
  const wideDirectories: WideDirectory[] = [];
  const leftOutLinks: UnassessedAlias[] = [];
  // A link excluded by its own name (node_modules, a worktree folder or a log in a plain folder) is outside the scope.
  const excludedByName = (path: string): boolean => inventory.excludedDirectoryFor(path)?.match === "any-depth"
    || (tracked === undefined && (WORKTREE_DIR.test(basename(path)) || NON_GIT_EXCLUDE_FILE.test(path)));
  try {
    const state = gitWorkTreeState(dir);
    refusal = state.refusal;
    const listed = state.workTree ? listedFiles(dir) : {};
    refusal ??= listed.refusal;
    tracked = listed.tracked;
    const onUnreadable = options.skipUnreadable ? (path: string) => { unreadablePaths.push(path); } : undefined;
    const named = (path: string): boolean => tracked !== undefined || (!WORKTREE_DIR.test(basename(path)) && !NON_GIT_EXCLUDE_FILE.test(path));
    const rule: CopyRule = { tracked: tracked && new Set(tracked), named, include: (path) => !inventory.excludedDirectoryFor(path) && named(path) };
    copyFilteredSourceTree(dir, scratch, rule.include, tracked, onUnreadable,
      (path, reason) => specialFiles.push({ path, reason, kind: "special-file" }),
      options.leaveOutWideDirectories ? (path, reason) => wideDirectories.push({ path, reason }) : undefined,
      undefined, (path, reason) => { if (!excludedByName(path)) leftOutLinks.push({ path, reason, kind: "left-out" }); });
    stageLinkedMemberManifests(dir, scratch, rule, onUnreadable, specialFiles,
      { work: options.linkedMemberWork ?? LINKED_MEMBER_WORK, now: options.linkedMemberNow ?? (() => performance.now()) });
  } catch (error) {
    rmSync(scratch, { recursive: true, force: true });
    throw error;
  }
  // GitLab #3669 reads a linked workspace member's manifest and names what it could not; a link into node_modules is
  // that step's to name or pass over, so it is not also named here as left out (review finding 481-R3-1). A workflow
  // link stays named: the workflow check must say which file it did not read.
  const root = realpathSync.native(dir);
  const intoInstalled = (path: string): boolean => {
    try {
      return !isCostlyLink(join(dir, path)) && relative(root, realpathSync.native(join(dir, path))).split(sep).includes("node_modules");
    } catch {
      return false;
    }
  };
  const handledByStaging = (path: string): boolean => !`${path}/`.startsWith(".github/")
    && (existsSync(join(scratch, path)) || specialFiles.some((alias) => alias.path.startsWith(`${path}/`)) || intoInstalled(path));
  // For a repository only a tracked link was ever in scope; an untracked or ignored one the copy would have left out anyway.
  const trackedPaths = tracked === undefined ? undefined : new Set(tracked);
  const unassessedAliases = inventory.unresolvedConfigurations
    // A member of a non-repository workspace inherits its root's gaps, remapped to `../../name`: not a link in this target.
    .filter((gap) => gap.kind === "source-alias" && isPathInTarget(gap.path) && (trackedPaths === undefined || trackedPaths.has(gap.path)))
    .map(({ path, reason }): UnassessedAlias => ({ path, reason }))
    .concat(specialFiles, leftOutLinks.filter((alias) => !handledByStaging(alias.path)))
    // A member's own link is found by both its inventory and its workspace root's, so one path can arrive twice.
    .filter((alias, index, all) => all.findIndex((other) => other.path === alias.path) === index);
  const inScope = (link: UnfollowedLink): boolean => link.links.every((path) => isPathInTarget(path) && (trackedPaths === undefined || trackedPaths.has(path)));
  const unfollowedLinks: UnfollowedLinks = {
    at: (path) => {
      const link = inventory.unfollowedLinks.at(path);
      return link && inScope(link) ? link : undefined;
    },
    below: (folder, enters) => inventory.unfollowedLinks.below(folder, enters).filter(inScope),
  };
  const unread = unreadConfigurations(inventory).map((path) => relative(resolve(dir), path).split(sep).join("/"));
  return { scanDir: scratch, unreadConfigurations: Object.freeze(unread), cleanup: () => rmSync(scratch, { recursive: true, force: true }), unassessedAliases, unfollowedLinks, unreadablePaths: Object.freeze([...new Set(unreadablePaths)].sort()),
    wideDirectories: Object.freeze(wideDirectories.map((row) => Object.freeze(row))), ...(refusal !== undefined ? { gitRefusal: refusal } : {}) };
}

export interface VerifiedScanScopePolicy {
  readonly revision: "product-source-inventory/tracked-or-fallback/v1";
  readonly mode: "tracked" | "tree";
  readonly trackedPaths: readonly string[] | null;
  readonly exclusions: readonly Readonly<SourceExclusion>[];
  readonly unresolvedConfigurations: readonly Readonly<SourceInventoryGap>[];
  readonly compilerInputs: readonly string[];
  readonly selectionSha256: string;
  readonly inheritedConfiguration: {
    readonly observation: "effective-policy-output-before-and-after";
    readonly coveredByOriginalTargetSentinel: false;
    readonly limitations: readonly string[];
  };
  readonly sha256: string;
}

export interface VerifiedScanScope {
  readonly scanDir: string;
  readonly receipt: VerifiedSourceProjectionReceipt;
  readonly policy: VerifiedScanScopePolicy;
  /** Recheck the full projection and effective selector. The owner separately checks original-source sentinels. */
  readonly assertStable: () => Promise<void>;
  readonly cleanup: () => void;
}

export interface VerifiedScanScopeOptions extends Partial<VerifiedSourceCopyLimits> {
  /** CPU the policy child's process group may use in total (#1497: CPU, not wall time). */
  readonly policyCpuBudgetMs?: number;
  /** How long the policy child's group may go without any CPU progress, e.g. blocked on a FIFO. */
  readonly policyStallMs?: number;
  readonly policyMaxOutputBytes?: number;
}

type PolicyObservation = { policy: VerifiedScanScopePolicy; selection: VerifiedSourceProjectionReceipt["selection"] };

function sameDirectory(left: BigIntStats, right: BigIntStats): boolean {
  return right.isDirectory() && !right.isSymbolicLink() && left.dev === right.dev && left.ino === right.ino
    && left.birthtimeNs === right.birthtimeNs && left.mode === right.mode;
}

function observeDirectoryIdentity(root: string, label: string) {
  const chain: Array<{ path: string; info: BigIntStats }> = [];
  for (let path = root;; path = dirname(path)) {
    const info = lstatSync(path, { bigint: true });
    if (!info.isDirectory() || info.isSymbolicLink()) throw new SourceCopyError(`${label} has an unsafe directory ancestor`);
    chain.push({ path, info });
    if (dirname(path) === path) break;
  }
  const assertIdentity = (): void => {
    for (const entry of chain) {
      const reason = `${label} ${entry.path === root ? "root" : "ancestor"} identity changed`;
      try {
        if (!sameDirectory(entry.info, lstatSync(entry.path, { bigint: true }))) throw new SourceCopyError(reason);
      } catch (cause) {
        if (cause instanceof SourceCopyError) throw cause;
        throw new SourceCopyError(reason, { cause });
      }
    }
    if (realpathSync.native(root) !== root) throw new SourceCopyError(`${label} root identity changed`);
  };
  assertIdentity();
  return { root, info: chain[0]!.info, assertIdentity };
}

function removeOwnedDirectory(owned: ReturnType<typeof observeDirectoryIdentity>, label: string, prefix: string): void {
  owned.assertIdentity();
  // A replacement at the original pathname is moved into quarantine and checked before
  // deletion; a foreign replacement is retained there instead of recursively removed.
  const quarantine = realpathSync.native(mkdtempSync(join(dirname(owned.root), prefix)));
  const parent = observeDirectoryIdentity(quarantine, `${label} cleanup parent`);
  const moved = join(quarantine, "source");
  renameSync(owned.root, moved);
  parent.assertIdentity();
  if (!sameDirectory(owned.info, lstatSync(moved, { bigint: true })) || realpathSync.native(moved) !== moved) {
    throw new SourceCopyError(`${label} cleanup encountered a replacement; preserved at ${quarantine}`);
  }
  rmSync(moved, { recursive: true });
  parent.assertIdentity();
  rmdirSync(quarantine);
}

function samePolicyFile(left: BigIntStats, right: BigIntStats): boolean {
  return right.isFile() && right.nlink === 1n && left.dev === right.dev && left.ino === right.ino
    && left.mode === right.mode && left.birthtimeNs === right.birthtimeNs && left.size === right.size
    && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

function readPolicyOutput(transport: ReturnType<typeof observeDirectoryIdentity>, name: "stdout" | "stderr",
  observed: GuardCommandResult["stdout"], maxOutputBytes: number) {
  if (observed.path !== `policy.${name}.log` || !Number.isSafeInteger(observed.retainedBytes)
    || observed.retainedBytes < 0 || observed.retainedBytes > maxOutputBytes) throw new SourceCopyError("Invalid verified source policy transport bounds");
  const path = join(transport.root, observed.path);
  let descriptor: number | undefined, bytes: Buffer | undefined;
  try {
    transport.assertIdentity();
    const expected = lstatSync(path, { bigint: true });
    if (!expected.isFile() || expected.nlink !== 1n || expected.size !== BigInt(observed.retainedBytes)
      || expected.size > BigInt(maxOutputBytes)) throw new SourceCopyError("Verified source policy transport is not an admitted bounded regular file");
    if (typeof constants.O_NOFOLLOW !== "number" || typeof constants.O_NONBLOCK !== "number") {
      throw new SourceCopyError("Verified source policy transport requires no-follow nonblocking descriptors");
    }
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    if (!samePolicyFile(expected, fstatSync(descriptor, { bigint: true }))) throw new SourceCopyError("Verified source policy transport changed at open");
    transport.assertIdentity();
    // Admission precedes allocation and read, including when an ordinary leaf becomes a FIFO.
    bytes = Buffer.alloc(observed.retainedBytes);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count === 0) throw new SourceCopyError("Verified source policy transport truncated during read");
      offset += count;
    }
    const extra = Buffer.alloc(1);
    try {
      if (readSync(descriptor, extra, 0, 1, bytes.length) !== 0) throw new SourceCopyError("Verified source policy transport grew during read");
    } finally { extra.fill(0); }
    if (!samePolicyFile(expected, fstatSync(descriptor, { bigint: true })) || !samePolicyFile(expected, lstatSync(path, { bigint: true }))) {
      throw new SourceCopyError("Verified source policy transport changed during read");
    }
    transport.assertIdentity();
    if (createHash("sha256").update(bytes).digest("hex") !== observed.sha256) throw new SourceCopyError("Verified source policy transport bytes changed");
    return { path, bytes, info: expected };
  } catch (cause) {
    bytes?.fill(0);
    if (cause instanceof SourceCopyError) throw cause;
    throw new SourceCopyError("Verified source policy transport could not be read safely", { cause });
  } finally { if (descriptor !== undefined) closeSync(descriptor); }
}

function policyRecord(value: unknown, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)
    || Object.keys(value).sort().join(",") !== [...keys].sort().join(",")) throw new SourceCopyError("Invalid verified source policy response shape");
  return value as Record<string, unknown>;
}

function policyString(value: unknown): string {
  if (typeof value !== "string" || value.length > 32_768 || value.includes("\0")) throw new SourceCopyError("Invalid verified source policy string");
  return value;
}

function policyArray<T>(value: unknown, parse: (entry: unknown) => T): readonly T[] {
  if (!Array.isArray(value) || value.length > 200_000) throw new SourceCopyError("Invalid verified source policy population");
  return Object.freeze(value.map(parse));
}

function parsePolicyObservation(text: string, root: string): PolicyObservation {
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch { throw new SourceCopyError("Verified source policy returned invalid JSON"); }
  const row = policyRecord(parsed, ["schemaVersion", "status", "sourceRoot", "selection", "exclusions", "unresolvedConfigurations", "compilerInputs"]);
  if (row.schemaVersion !== 1 || row.status !== "observed" || row.sourceRoot !== root) throw new SourceCopyError("Verified source policy root or protocol changed");
  const raw = policyRecord(row.selection, ["mode", "trackedPaths", "selectedSourcePaths", "decisions", "excludedPaths", "sha256"]);
  if (raw.mode !== "tracked" && raw.mode !== "tree") throw new SourceCopyError("Invalid verified source selector mode");
  const relativePath = (value: unknown): string => {
    const path = policyString(value);
    if (path !== "" && (isAbsolute(path) || path.includes("\\") || path.split("/").some((part) => !part || part === "." || part === ".."))) throw new SourceCopyError("Invalid verified source selection path");
    return path;
  };
  const ordered = <T>(rows: readonly T[], path: (entry: T) => string): readonly T[] => {
    for (let index = 1; index < rows.length; index++) if (path(rows[index - 1]!) >= path(rows[index]!)) throw new SourceCopyError("Duplicate or unsorted verified selector population");
    return rows;
  };
  const trackedPaths = raw.mode === "tracked" ? ordered(policyArray(raw.trackedPaths, relativePath), (path) => path) : null;
  if (raw.mode === "tree" && raw.trackedPaths !== null) throw new SourceCopyError("Unexpected tracked membership in a tree selector");
  const selectedSourcePaths = ordered(policyArray(raw.selectedSourcePaths, relativePath), (path) => path);
  const decisions = ordered(policyArray(raw.decisions, (entry) => {
    const decision = policyRecord(entry, ["path", "included"]);
    if (typeof decision.included !== "boolean") throw new SourceCopyError("Invalid verified selector decision");
    return Object.freeze({ path: relativePath(decision.path), included: decision.included });
  }), (entry) => entry.path);
  const excludedPaths = ordered(policyArray(raw.excludedPaths, (entry) => {
    const exclusion = policyRecord(entry, ["path", "excludedBy"]);
    return Object.freeze({ path: relativePath(exclusion.path), excludedBy: relativePath(exclusion.excludedBy) });
  }), (entry) => entry.path);
  const selectionValue: Omit<VerifiedSourceProjectionReceipt["selection"], "sha256"> = {
    mode: raw.mode, trackedPaths, selectedSourcePaths, decisions, excludedPaths,
  };
  const selectionSha256 = createHash("sha256").update("harvey-source-projection-selection-v1\0").update(JSON.stringify(selectionValue)).digest("hex");
  if (raw.sha256 !== selectionSha256) throw new SourceCopyError("Verified source selector digest mismatch");
  const selection = Object.freeze({ ...selectionValue, sha256: selectionSha256 });
  const exclusions = policyArray(row.exclusions, (entry): Readonly<SourceExclusion> => {
    const exclusion = policyRecord(entry, ["path", "reason", "match"]);
    if (!["anchored", "any-depth", "exact"].includes(String(exclusion.match))) throw new SourceCopyError("Invalid verified source exclusion mode");
    return Object.freeze({ path: policyString(exclusion.path), reason: policyString(exclusion.reason), match: exclusion.match as SourceExclusion["match"] });
  });
  const unresolvedConfigurations = policyArray(row.unresolvedConfigurations, (entry): Readonly<SourceInventoryGap> => {
    const gap = policyRecord(entry, ["path", "reason"]);
    return Object.freeze({ path: policyString(gap.path), reason: policyString(gap.reason) });
  });
  const value = {
    revision: "product-source-inventory/tracked-or-fallback/v1" as const,
    mode: selection.mode, trackedPaths: selection.trackedPaths, selectionSha256,
    exclusions, unresolvedConfigurations, compilerInputs: ordered(policyArray(row.compilerInputs, policyString), (path) => path),
    inheritedConfiguration: Object.freeze({
      observation: "effective-policy-output-before-and-after" as const,
      coveredByOriginalTargetSentinel: false as const,
      limitations: Object.freeze([
        "The inventory can inherit parent workspace configuration and external compiler inputs. Their complete byte dependency graph is not exposed by the inventory API.",
        "This receipt binds the separately observed effective selector and its retained configuration gaps. It does not claim parent configuration bytes are covered by an original-target sentinel.",
      ]),
    }),
  };
  const sha256 = createHash("sha256").update("harvey-source-scope-policy-v1\0").update(JSON.stringify(value)).digest("hex");
  return { policy: Object.freeze({ ...value, sha256 }), selection };
}

async function policyObservation(root: string, limits: Partial<VerifiedSourceCopyLimits>, cpuBound: { budgetMs: number; stallMs: number }, maxOutputBytes: number): Promise<PolicyObservation> {
  const transport = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-source-policy-")));
  const owned = observeDirectoryIdentity(transport, "Verified source policy transport");
  const outputs: ReturnType<typeof readPolicyOutput>[] = [];
  let acknowledged = true;
  // GitLab #3763: the one operator value the worker needs, or a named linked worktree is refused there and nowhere else.
  const reviewed = process.env[REVIEWED_REPOSITORY_VARIABLE];
  try {
    const result = await runGuardCommand({
      command: [process.execPath, "--import", pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href, fileURLToPath(new URL("../cli/verified-source-policy.ts", import.meta.url))],
      cwd: fileURLToPath(new URL("../../", import.meta.url)), bundleDir: transport, outputPrefix: "policy",
      cpuBound, killGraceMs: 250, maxOutputBytes, stdin: JSON.stringify({ schemaVersion: 1, sourceRoot: root, limits }),
      env: { PATH: "/usr/bin:/bin:/usr/local/bin", TSX_DISABLE_CACHE: "1", LC_ALL: "C", ...(reviewed ? { [REVIEWED_REPOSITORY_VARIABLE]: reviewed } : {}) },
    });
    acknowledged = result.terminationAcknowledged;
    if (!acknowledged) throw new SourceCopyError(`Verified source policy process termination was not acknowledged; transport retained at ${transport}`);
    if (result.state !== "exited" || result.error || !result.stdout.complete || !result.stderr.complete) {
      // #1389: `exited` alone does not name the failed part, so the error and each incomplete stream are listed.
      const failed = [
        result.error === null ? undefined : `error=${result.error}`,
        ...(["stdout", "stderr"] as const).map((name) => result[name].complete ? undefined : `${name} incomplete (${result[name].retainedBytes}/${result[name].bytes} bytes retained)`),
      ].filter((entry) => entry !== undefined);
      throw new SourceCopyError(`Verified source policy observation failed: ${result.state}${failed.length ? `; ${failed.join("; ")}` : ""}; exit=${result.exitCode} signal=${result.signal} elapsed=${Math.round(result.elapsedMs)}ms`, { cause: {
        state: result.state, terminationAcknowledged: result.terminationAcknowledged, error: result.error,
        exitCode: result.exitCode, signal: result.signal, elapsedMs: result.elapsedMs,
        stdout: { complete: result.stdout.complete, bytes: result.stdout.bytes, retainedBytes: result.stdout.retainedBytes },
        stderr: { complete: result.stderr.complete, bytes: result.stderr.bytes, retainedBytes: result.stderr.retainedBytes },
        firstByteAt: result.firstByteAt, fromFirstByteMs: result.fromFirstByteMs,
      } });
    }
    if (result.stdout.retainedBytes + result.stderr.retainedBytes > maxOutputBytes) throw new SourceCopyError("Verified source policy combined transport limit exceeded");
    outputs.push(readPolicyOutput(owned, "stdout", result.stdout, maxOutputBytes));
    outputs.push(readPolicyOutput(owned, "stderr", result.stderr, maxOutputBytes));
    for (const output of outputs) {
      if (!samePolicyFile(output.info, lstatSync(output.path, { bigint: true }))) throw new SourceCopyError("Verified source policy transport changed after read");
    }
    owned.assertIdentity();
    const text = outputs[0]!.bytes.toString("utf8"), diagnostics = outputs[1]!.bytes.toString("utf8");
    if (result.exitCode !== 0) {
      let refusal: unknown;
      try { refusal = JSON.parse(text); } catch { throw new SourceCopyError("Verified source policy observer failed without a complete refusal"); }
      const row = policyRecord(refusal, ["schemaVersion", "status", "reason"]);
      const reasons = ["source-alias-incomplete", "source-alias-cycle", "alias-target-not-admitted", "source-special-file", "source-unreadable", "selected-source-missing", "policy-resource-limit", "policy-observation-unavailable"];
      if (row.schemaVersion !== 1 || row.status !== "refused" || !reasons.includes(String(row.reason))) throw new SourceCopyError("Invalid verified source policy refusal");
      throw new SourceCopyError(`Verified source policy refused: ${row.reason}`);
    }
    if (diagnostics !== "verified-source-policy-ready\n") throw new SourceCopyError("Verified source policy emitted unexpected diagnostics");
    return parsePolicyObservation(text, root);
  } finally {
    for (const output of outputs) output.bytes.fill(0);
    if (acknowledged) removeOwnedDirectory(owned, "Verified source policy transport", "harvey-source-policy-cleanup-");
  }
}

/** An owned verified projection is opt-in; existing scanner entry points keep their legacy scope. */
export async function resolveVerifiedScanScope(dir: string, options: VerifiedScanScopeOptions = {}): Promise<VerifiedScanScope> {
  // #1497: the policy child used to have 10 s of WALL time. MEASURED 2026-10-22 it needs ~1 s of CPU,
  // and on a contended CI runner it still overran 10 s (`policy observation failed: timed-out;
  // elapsed=10208ms`, ~/.cache/claude-raw-logs/Harvey/2026-10-21-mr50-job-17353317247.log) without
  // being wrong. The same 10 s now bounds its CPU, and a child that stops consuming CPU for 10 s
  // (blocked on a FIFO or a lock) is still terminated, so neither bound reads the host's load.
  // #1734: runGuardCommand adds a wall ceiling of 10x the CPU budget (100 s here) for a child that
  // trickles CPU or whose CPU no sample manages to read; it reads load, but only at ten times the budget.
  const { policyCpuBudgetMs = 10_000, policyStallMs = 10_000, policyMaxOutputBytes = 16 * 1024 * 1024, ...limits } = options;
  const withinBound = (value: number): boolean => Number.isSafeInteger(value) && value > 0 && value <= 10_000;
  if (!withinBound(policyCpuBudgetMs) || !withinBound(policyStallMs)
    || !Number.isSafeInteger(policyMaxOutputBytes) || policyMaxOutputBytes <= 0 || policyMaxOutputBytes > 64 * 1024 * 1024) throw new SourceCopyError("Invalid verified source policy process bounds");
  for (const name of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"]) if (process.env[name]) throw new SourceCopyError(`Cannot verify source membership with ambient ${name}`);
  const originalRoot = realpathSync.native(dir);
  const original = observeDirectoryIdentity(originalRoot, "Original source");
  const scratch = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-scan-scope-")));
  const owned = observeDirectoryIdentity(scratch, "Verified scope scratch");
  let closed = false;
  const cleanup = (): void => {
    if (closed) return;
    closed = true;
    removeOwnedDirectory(owned, "Verified scope", "harvey-scan-scope-cleanup-");
  };
  try {
    const relation = relative(originalRoot, scratch);
    if (relation === "" || (!isAbsolute(relation) && relation !== ".." && !relation.startsWith(`..${sep}`))) throw new SourceCopyError("Verified source scratch must be outside the source tree");
    const before = await policyObservation(originalRoot, limits, { budgetMs: policyCpuBudgetMs, stallMs: policyStallMs }, policyMaxOutputBytes);
    original.assertIdentity();
    owned.assertIdentity();
    const decisions = new Map(before.selection.decisions.map((entry) => [entry.path, entry.included]));
    const include = (path: string): boolean => {
      const decision = decisions.get(path);
      if (decision === undefined) throw new SourceCopyError("Source membership changed beyond the observed selector decisions");
      return decision;
    };
    const receipt = copyFilteredSourceTreeVerified(originalRoot, scratch, include, before.selection.trackedPaths ?? undefined, limits);
    original.assertIdentity();
    if (receipt.selection.sha256 !== before.selection.sha256) throw new SourceCopyError("Source selection changed after bounded policy observation");
    const assertStable = async (): Promise<void> => {
      if (closed) throw new SourceCopyError("Verified source scope is closed");
      original.assertIdentity();
      owned.assertIdentity();
      const current = await policyObservation(originalRoot, limits, { budgetMs: policyCpuBudgetMs, stallMs: policyStallMs }, policyMaxOutputBytes);
      if (closed) throw new SourceCopyError("Verified source scope closed during policy observation");
      original.assertIdentity();
      owned.assertIdentity();
      if (before.policy.sha256 !== current.policy.sha256) throw new SourceCopyError("Effective source policy or tracked membership changed");
      if (current.selection.sha256 !== receipt.selection.sha256) throw new SourceCopyError("Effective source selector decision changed");
      assertVerifiedSourceProjection(receipt);
      original.assertIdentity();
      owned.assertIdentity();
    };
    await assertStable();
    original.assertIdentity();
    owned.assertIdentity();
    return Object.freeze({ scanDir: scratch, receipt, policy: before.policy, assertStable, cleanup });
  } catch (error) {
    try { cleanup(); }
    catch (cleanupError) { throw new AggregateError([error, cleanupError], "Verified source scope failed and safe cleanup was refused"); }
    throw error;
  }
}

// The scratch root is a fresh mkdtemp dir on every run, so any finding location that names it
// carries a path that is unique per-run and per-machine. That is invisible for a throwaway scan,
// but poisons a COMMITTED scan artifact: every location differs on every regeneration, burying
// the real diff (issue #285). Strip the scratch prefix wherever it appears so locations come out
// target-relative. Not anchored at the string start: locations may carry a "[source] " prefix or
// a " (pkg@version)" suffix around the path.
const SCAN_SCOPE_PREFIX = /\S*[/\\]harvey-scan-scope-[^/\\]+[/\\]/g;

export function relativizeScanScope(location: string): string {
  return location.replace(SCAN_SCOPE_PREFIX, "");
}

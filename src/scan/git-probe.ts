import { lstatSync } from "node:fs";
import { join } from "node:path";
import { ownRepositoryRefusalKind, runClientGit } from "../client-git.js";
import { findEntriesNamed, statSafe } from "../fs-walk.js";
import { gitRefusalSummary } from "./git-refusal.js";

// A probe that asks git "is this a repository?" expects exactly one failure: git's own
// "fatal: not a git repository" (exit 128), or no git binary at all. Anything else (dubious
// ownership, a corrupt .git, a permissions error) is git REFUSING to answer, and reading that as
// "not a repository" silently changes what is scanned (GitLab #1663).
export function gitProbeRefusal(error: unknown): string | undefined {
  const failure = error as { status?: number | null; code?: string; stderr?: string | Buffer; message?: string };
  if (failure.code === "ENOENT") return undefined;
  const stderr = String(failure.stderr ?? "").trim();
  if (failure.status === 128 && stderr.startsWith("fatal: not a git repository")) return undefined;
  return stderr || failure.message || "git failed without a diagnostic";
}

// The refusal text for `dir` when git refuses to answer, else undefined (a repository root, or an
// ordinary "not a repository root"). run-audit hands it to the M1 probe's history-gap note.
export function gitRefusalOf(dir: string): string | undefined {
  const input = gitHistoryInput(dir);
  if (input.state === "refused") return gitRefusalSummary(input.reason, dir);
  return input.state === "unusable" ? `${GIT_HISTORY_UNUSABLE_PREFIX}${input.reason}` : undefined;
}

/** Leads the text gitRefusalOf returns for history that is in the tree and was not scanned, so the paid note can word it apart from a refusal. */
export const GIT_HISTORY_UNUSABLE_PREFIX = "git history is in the target and was not scanned: ";

/**
 * GitLab#3216 (fail-safe first): what the target holds for the git-history secret pass.
 *   root      a repository root git accepts: the pass runs.
 *   absent    git says "not a repository root" AND a finished no-follow walk met no `.git` entry of any kind (directory, file or
 *             link) at the root or below it: an archive export, or a folder inside a repository. An input the run was never given.
 *   refused   git refused to answer, or could not be started: a step that did not run.
 *   unusable  git says "not a repository root" but the tree holds a `.git` entry (damaged HEAD, missing objects, an empty folder, a link
 *             that points nowhere, a gitfile to a missing folder, a repository nested below the root), or the walk could not finish:
 *             history that is there and was not scanned, or whose absence is not shown. A step that did not run.
 * Both the free scan and the paid runner decide from this one function.
 */
export type GitHistoryInput = Exclude<GitRepoRootStatus, { state: "not-root" }> | { state: "absent" } | { state: "unusable"; reason: string };

// A client path is printed percent-encoded (controls, bidi and other format characters stay unambiguous) and cut to 120 characters. The
// print is written inline, spelled as encodedTargetPath spells it: calling that helper made the source-text discovery check join every
// caller's argument into the row, because it follows a first-party helper's parameter from every call site.
export function gitHistoryInput(dir: string): GitHistoryInput {
  const status = gitRepoRootStatus(dir);
  if (status.state !== "not-root") return status;
  const walk = findEntriesNamed(dir, [".git"]);
  if (!walk.complete) return { state: "unusable", reason: `whether the tree holds a \`.git\` entry could not be established (the search stopped at ${JSON.stringify((walk.stopped ?? "an unknown place").split("/").map(encodeURIComponent).join("/").replace(/^(.{117}).+$/s, "$1..."))}), so history may be there` };
  if (walk.found.length === 0) return { state: "absent" };
  const named = walk.found.slice(0, 5).map((path) => JSON.stringify(path.split("/").map(encodeURIComponent).join("/").replace(/^(.{117}).+$/s, "$1..."))).join(", ");
  return { state: "unusable", reason: `the tree holds ${walk.found.length} \`.git\` entr${walk.found.length === 1 ? "y" : "ies"} (${named}${walk.found.length > 5 ? `, and ${walk.found.length - 5} more` : ""}) that git does not accept as the repository root of this target, so that history was not scanned` };
}

/** Whether none of `tracked`, the paths git lists for `dir`, is in `dir`: that list then describes no file of the folder (GitLab #3763). */
export function tracksNothingIn(dir: string, tracked: readonly string[]): boolean {
  return !tracked.some((path) => {
    try {
      return lstatSync(join(dir, path), { throwIfNoEntry: false }) !== undefined;
    } catch {
      // A path the audit may not look at is there: the copy that follows names it.
      return true;
    }
  });
}

export type GitRepoRootStatus = { state: "root" } | { state: "not-root" } | { state: "refused"; reason: string };

// "Not a repository" and "a subdirectory of one" are answers; any other git failure (dubious
// ownership, a corrupt .git) is git refusing to answer, which the caller must not report as
// "an archive export or a subdirectory" (#1663).
export function gitRepoRootStatus(dir: string): GitRepoRootStatus {
  let top: string;
  try {
    top = runClientGit(dir, ["rev-parse", "--show-toplevel"]).trim();
  } catch (error) {
    // No git at all is not "not a repository": a checkout would read as an input the run was never given.
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { state: "refused", reason: "git could not be started (not installed, or the target folder is missing)" };
    const refusal = gitProbeRefusal(error);
    // GitLab #3114: a folder inside a repository whose top level is above it is not that repository's root, as before.
    if (refusal === undefined || ownRepositoryRefusalKind(error) === "enclosing") return { state: "not-root" };
    process.stderr.write(`${gitRefusalSummary(refusal, dir)}\n`);
    return { state: "refused", reason: refusal };
  }
  // Compare by filesystem identity (device + inode), not realpath string equality (#619): on a
  // case-insensitive filesystem (macOS default) git reports the toplevel in the case it recorded
  // for the work tree, which can differ from the caller's `dir` (e.g. .../atc vs .../ATC). Two
  // realpath strings differing only in case then compare unequal and false-negative a valid repo
  // root — silently skipping the git-history secret scan on a full checkout. dev+ino identity is
  // case-insensitive and symlink-safe: the same file has one (dev, ino) regardless of path case.
  const a = statSafe(top);
  const b = statSafe(dir);
  return a !== undefined && b !== undefined && a.dev === b.dev && a.ino === b.ino ? { state: "root" } : { state: "not-root" };
}

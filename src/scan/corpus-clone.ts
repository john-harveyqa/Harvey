// Clone helper for jobs that measure the pinned external corpus. Extracted from
// src/cli/corpus-drift.ts when handrolled-frequency.ts (#406) became a second consumer.
//
// Fetch by exact commit rather than clone + checkout: baselines and measurements are only
// meaningful against the pinned tree, and `fetch --depth 1 <sha>` refuses rather than silently
// landing on HEAD if the pin ever disappears upstream (a force-push or a deleted repo must fail
// loudly, not re-baseline).

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, renameSync, rmSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { readNamesSafe, statSafe } from "../fs-walk.js";
import { SecretInArgvError } from "../secret-argv.js";

// Copying and scanning read the fetched object store immediately. Suppress automatic
// maintenance at both fetch sites to avoid detached object-store writers (#1870).
const PINNED_FETCH_ARGS = ["fetch", "--no-auto-maintenance", "-q", "--depth", "1"] as const;

function assertCorpusRepoSlug(repo: string): void {
  // CLI URL normalization and cache callers share this boundary before logging or Git I/O.
  const name = repo.slice(repo.indexOf("/") + 1);
  if (!/^[A-Za-z0-9][A-Za-z0-9-]*\/[A-Za-z0-9_.-]+$/.test(repo) || name === "." || name === "..") {
    throw new SecretInArgvError("corpus clone: expected a bare GitHub owner/repository slug; URL credentials and suffixes are refused");
  }
}

/** A pin that could not be fetched: a setup failure naming the host-side cause, not target drift. */
export class CorpusCloneError extends Error {}

// GitLab #1399: execFileSync's own error carries the git stderr only as a Buffer, so an unreachable
// pin (a suspended account, a deleted repository) used to surface as a byte dump. Say which cause it
// was, so a counted-baseline diagnostic reads it as setup, not as drift.
function pinnedFetchFailure(repo: string, commit: string, error: unknown): CorpusCloneError {
  const raw = (error as { stderr?: Buffer | string } | null)?.stderr;
  const decoded = (raw === undefined ? "" : raw.toString()).trim().replace(/\s+/g, " ");
  const stderr = decoded.length > 400 ? `${decoded.slice(0, 400)}...` : decoded;
  const cause = /account is suspended/i.test(stderr) ? "the host reports the account that owns this repository is suspended"
    : /\b403\b/.test(stderr) ? "the host refused access (HTTP 403)"
      : /couldn't find remote ref|not our ref|did not match any/i.test(stderr) ? "the repository no longer serves this commit"
        : /\b404\b|not found/i.test(stderr) ? "the host has no such repository, or it is private (not found)"
          : "git fetch failed";
  return new CorpusCloneError(`corpus pin ${repo}@${commit.slice(0, 8)} is not fetchable from https://github.com/${repo}: ${cause}${stderr ? ` (git said: ${stderr})` : ""}. This is a setup failure of the pin, not drift in the target.`);
}

export function cloneAtPin(repo: string, commit: string, into: string): void {
  assertCorpusRepoSlug(repo);
  const git = (...a: string[]): void => void execFileSync("git", ["-C", into, ...a], { stdio: ["ignore", "ignore", "pipe"] });
  execFileSync("git", ["init", "-q", into], { stdio: "inherit" });
  git("remote", "add", "origin", `https://github.com/${repo}`);
  try {
    git(...PINNED_FETCH_ARGS, "origin", commit);
  } catch (error) {
    throw pinnedFetchFailure(repo, commit, error);
  }
  git("checkout", "-q", "FETCH_HEAD");
}

// A pin never changes without an edit to src/scan/external-corpus.ts, so its clone is safe to
// reuse across runs (GitHub #1571's corpus-clone-cache). `cacheDir`, when set (CI:
// $HARVEY_CORPUS_CACHE_DIR, restored by the GitHub-era corpus-clone-cache action, removed in #1480; no GitLab job restores it), holds one pristine
// checkout per repo; corpus-drift's own working copies are still disposable mkdtemp dirs that COPY
// from here rather than fetch over the network, so --install/scanning can mutate or delete them
// exactly as before.
//
// Never trusts a cache entry blindly: `isFreshClone` checks it is AT the pinned commit with a
// clean working tree, and anything else — missing, wrong commit, a partial/corrupted checkout —
// is re-cloned fresh into the cache dir rather than used. That makes a broken cache cost network
// time for the one affected target, never a silently smaller corpus. CI's own preflight
// (corpus-clone-cache's verify step) already hard-fails on this shape before any target is
// scored; this check is what keeps a direct/local use of the cache dir just as safe.
export function cloneAtPinCached(repo: string, commit: string, into: string, cacheDir?: string, verifyRemote = false): void {
  assertCorpusRepoSlug(repo);
  if (!cacheDir) {
    cloneAtPin(repo, commit, into);
    return;
  }
  const cached = ensureCorpusCloneCache(repo, commit, cacheDir);
  cpSync(cached, into, { recursive: true, verbatimSymlinks: true });
  if (verifyRemote) {
    // A cache proves only that we fetched this commit once. Corpus drift must also prove the
    // declared origin still serves it, otherwise a deleted/private upstream can look healthy.
    // Fetch in the disposable copy to keep the shared cache read-only during scoring.
    try {
      execFileSync("git", ["-C", into, ...PINNED_FETCH_ARGS, `https://github.com/${repo}`, commit], { stdio: ["ignore", "ignore", "pipe"] });
    } catch (error) {
      throw pinnedFetchFailure(repo, commit, error);
    }
  }
}

/** Populate one pristine cache slot without an unused working copy during whole-pin seeding. */
export function ensureCorpusCloneCache(repo: string, commit: string, cacheDir: string): string {
  assertCorpusRepoSlug(repo);
  const cached = join(cacheDir, repo.replace(/\//g, "__"));
  restoreOrphanedSlot(cached);
  if (!isFreshClone(cached, commit)) {
    console.error(`  corpus-clone-cache: ${repo}@${commit.slice(0, 8)} not cached (or stale) — cloning fresh`);
    // The slot may be the only local copy of a pin whose upstream is gone (private, suspended
    // account, deleted repo), so nothing may touch it until a replacement has fully landed
    // (GitLab #1739). Clone into a sibling directory (same filesystem, so renames are cheap),
    // then move the old slot aside and the new one in. A failed clone throws with the slot intact;
    // a failed swap puts the old slot back.
    mkdirSync(cacheDir, { recursive: true });
    const swap = mkdtempSync(`${cached}.swap-`);
    try {
      const fresh = join(swap, "new");
      cloneAtPin(repo, commit, fresh);
      const old = join(swap, "old");
      const hadSlot = existsSync(cached);
      if (hadSlot) renameSync(cached, old);
      try {
        renameSync(fresh, cached);
      } catch (error) {
        if (hadSlot) {
          try {
            renameSync(old, cached);
          } catch (restoreError) {
            throw new Error(`corpus-clone-cache: swap and restore both failed; the only copy of ${repo} is at ${old}`, { cause: restoreError });
          }
        }
        throw error;
      }
    } finally {
      // Never delete the aside copy while no slot exists: it may be the only local copy.
      if (existsSync(cached) || !existsSync(join(swap, "old"))) rmSync(swap, { recursive: true, force: true });
    }
  }
  sweepLeftoverSwaps(cached);
  return cached;
}

// GitLab #1745: the slot is now a complete clone of the pin, so every `<slot>.swap-*` directory
// still beside it is a crash leftover: a partial clone (killed during the clone, no `old`) or a
// superseded aside copy (killed after the rename-in). Neither is a copy anyone needs, and left
// alone they accumulate forever because a present slot makes every later call skip them. Each is
// named before it goes. Callers are sequential; a second process sharing one cache directory
// could lose an in-flight swap here, and the cache was never safe for that.
function sweepLeftoverSwaps(cached: string): void {
  for (const swap of swapDirsFor(cached)) {
    const shape = existsSync(join(swap, "old")) ? "a superseded aside copy" : "a partial clone";
    rmSync(swap, { recursive: true, force: true });
    console.error(`  corpus-clone-cache: removed leftover swap directory ${swap} (${shape} from an interrupted refresh)`);
  }
}

function swapDirsFor(cached: string): string[] {
  if (!existsSync(dirname(cached))) return [];
  const prefix = `${basename(cached)}.swap-`;
  // The slug check allows dots, so `owner/repo.swap-x` is a valid slug whose own SLOT matches this
  // prefix. A swap directory holds only `new` and `old`; a slot holds a checkout (`.git`), and a
  // sibling target's slot must never be swept or restored from.
  const isSwapShape = (swap: string): boolean => readNamesSafe(swap).every((entry) => entry === "new" || entry === "old");
  return readNamesSafe(dirname(cached)).filter((name) => name.startsWith(prefix)).map((name) => join(dirname(cached), name)).filter(isSwapShape);
}

// A crash between moving the slot aside and moving its replacement in leaves no slot and the only
// copy in a sibling `<slot>.swap-*/old`. Put it back before anything decides whether to clone.
function restoreOrphanedSlot(cached: string): void {
  if (existsSync(cached) || !existsSync(dirname(cached))) return;
  // Two aside copies can exist (a stale one from a crash after a rename-in, then a crash between
  // the two renames of a later refresh). The swap directory's mtime is when its last entry moved,
  // so the newest is the later aside move; ties break on name so the choice is deterministic.
  const candidates = swapDirsFor(cached).filter((swap) => existsSync(join(swap, "old")))
    .map((swap) => ({ swap, mtimeMs: statSafe(swap)?.mtimeMs ?? 0 }))
    .sort((a, b) => b.mtimeMs - a.mtimeMs || b.swap.localeCompare(a.swap));
  const [newest, ...others] = candidates;
  if (!newest) return;
  renameSync(join(newest.swap, "old"), cached);
  rmSync(newest.swap, { recursive: true, force: true });
  console.error(`  corpus-clone-cache: restored ${cached} from interrupted swap ${newest.swap}`);
  for (const other of others) console.error(`  corpus-clone-cache: older aside copy ${join(other.swap, "old")} was not restored; it is removed once the slot is verified`);
}

// Exported so the validity check itself is directly testable without a network clone (see
// corpus-clone.test.ts) — cloneAtPinCached is the only production caller.
export function isFreshClone(dir: string, commit: string): boolean {
  if (!existsSync(join(dir, ".git"))) return false;
  try {
    const head = execFileSync("git", ["-C", dir, "rev-parse", "HEAD"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    if (head !== commit) return false;
    const status = execFileSync("git", ["-C", dir, "status", "--porcelain"], { stdio: ["ignore", "pipe", "ignore"] }).toString();
    return status.trim() === "";
  } catch {
    return false;
  }
}

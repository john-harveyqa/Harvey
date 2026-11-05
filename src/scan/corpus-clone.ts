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
import { readNamesSafe } from "../fs-walk.js";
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

export function cloneAtPin(repo: string, commit: string, into: string): void {
  assertCorpusRepoSlug(repo);
  const git = (...a: string[]): void => void execFileSync("git", ["-C", into, ...a], { stdio: ["ignore", "ignore", "pipe"] });
  execFileSync("git", ["init", "-q", into], { stdio: "inherit" });
  git("remote", "add", "origin", `https://github.com/${repo}`);
  git(...PINNED_FETCH_ARGS, "origin", commit);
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
    execFileSync("git", ["-C", into, ...PINNED_FETCH_ARGS, `https://github.com/${repo}`, commit], { stdio: ["ignore", "ignore", "pipe"] });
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
  return cached;
}

// A crash between moving the slot aside and moving its replacement in leaves no slot and the only
// copy in a sibling `<slot>.swap-*/old`. Put it back before anything decides whether to clone.
function restoreOrphanedSlot(cached: string): void {
  if (existsSync(cached) || !existsSync(dirname(cached))) return;
  const prefix = `${basename(cached)}.swap-`;
  for (const name of readNamesSafe(dirname(cached))) {
    const swap = join(dirname(cached), name);
    if (!name.startsWith(prefix) || !existsSync(join(swap, "old"))) continue;
    renameSync(join(swap, "old"), cached);
    rmSync(swap, { recursive: true, force: true });
    console.error(`  corpus-clone-cache: restored ${cached} from interrupted swap ${swap}`);
    return;
  }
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

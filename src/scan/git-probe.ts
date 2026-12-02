import { realpathSync } from "node:fs";
import { runClientGit } from "../client-git.js";
import { statSafe } from "../fs-walk.js";
import { redactSecrets } from "../secret-redact.js";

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

// The first line of git's refusal, safe to quote in a client-facing reason: the target path is
// named "(repo-wide)" (a real path would differ per machine and run) and credentials are redacted.
// Git quotes the path it resolved, which is the realpath (`/private/var/...` on macOS), not the
// string the caller passed, so every single-quoted absolute path is rewritten, not only `dir`.
// 408-S1-3: git also prints paths outside the target unquoted (a linked worktree's shared config: "bad config line 8 in
// file /abs/main/.git/config"), so every remaining absolute path is rewritten too: a run that starts with `/` or a drive
// letter where no word, URL or relative path continues into it, never ending on punctuation. GitLab #2444: a folder name
// can hold a space, and git does not quote it, so the run goes on through spaces up to a quote, a colon and space (git's
// "<path>: <reason>"), or the end of the line; words after an unquoted path are lost with it, and no part of the path is
// left. `/dev/null`, which a launcher message names, is not a local path.
const LOCAL_PATH = /(?<![\w.~:/\\)-])(?!\/dev\/null(?![\w/-]|\.\w))(?:\/|[A-Za-z]:[\\/])(?:(?!:\s)[^'"\n])*[^\s'".,:;)]/g;

export function gitRefusalSummary(text: string, dir: string): string {
  const first = text.split("\n").map((line) => line.trim()).find(Boolean) ?? "no diagnostic";
  const known = [...new Set([dir, statSafe(dir) ? realpathSync(dir) : dir])].sort((a, b) => b.length - a.length);
  const named = known.reduce((line, path) => line.replaceAll(path, "(repo-wide)"), first);
  return redactSecrets(named.replace(/'(?:\/|[A-Za-z]:[\\/])[^']*'/g, "'(repo-wide)'").replace(LOCAL_PATH, "(local path)"));
}

// The refusal text for `dir` when git refuses to answer, else undefined (a repository root, or an
// ordinary "not a repository root"). run-audit hands it to the M1 probe's history-gap note.
export function gitRefusalOf(dir: string): string | undefined {
  const status = gitRepoRootStatus(dir);
  return status.state === "refused" ? gitRefusalSummary(status.reason, dir) : undefined;
}

type GitRepoRootStatus = { state: "root" } | { state: "not-root" } | { state: "refused"; reason: string };

// "Not a repository" and "a subdirectory of one" are answers; any other git failure (dubious
// ownership, a corrupt .git) is git refusing to answer, which the caller must not report as
// "an archive export or a subdirectory" (#1663).
export function gitRepoRootStatus(dir: string): GitRepoRootStatus {
  let top: string;
  try {
    top = runClientGit(dir, ["rev-parse", "--show-toplevel"]).trim();
  } catch (error) {
    const refusal = gitProbeRefusal(error);
    if (refusal === undefined) return { state: "not-root" };
    process.stderr.write(`${refusal}\n`);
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

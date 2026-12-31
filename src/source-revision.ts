import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { isDirectorySafe, readRegularFileText } from "./fs-walk.js";

/**
 * The checked-out revision, read from the git metadata on disk rather than by spawning git — the
 * effectiveness CLI runs inside `pnpm verify` paths and spawns nothing. `.git` is a directory in an
 * ordinary clone and a file naming the gitdir in a worktree (whose `commondir` holds the shared
 * refs); packed refs are honoured. Undefined when the tree is not a git checkout, which the artifact
 * then says rather than inventing a value. Returns the full 40-character sha, the same shape as
 * CI's `CI_COMMIT_SHA` (#1707).
 */
export function readSourceRevision(root: string): string | undefined {
  const revision = readRevisionText(root);
  if (revision === undefined) return undefined;
  if (!/^[0-9a-f]{40}$/.test(revision)) throw new Error(`source revision read from ${root}/.git is not a 40-character hex sha: ${JSON.stringify(revision.slice(0, 80))}`);
  return revision;
}

function readRevisionText(root: string): string | undefined {
  const dotGit = join(root, ".git");
  if (!existsSync(dotGit)) return undefined;
  const gitDir = isDirectorySafe(dotGit) ? dotGit : resolveGitDirFile(root, readRegularFileText(dotGit));
  if (!existsSync(join(gitDir, "HEAD"))) return undefined;
  const head = readRegularFileText(join(gitDir, "HEAD")).trim();
  if (!head.startsWith("ref:")) return head;
  const ref = head.slice("ref:".length).trim();
  const commonDirFile = join(gitDir, "commondir");
  const commonDir = existsSync(commonDirFile) ? resolve(gitDir, readRegularFileText(commonDirFile).trim()) : gitDir;
  const loose = join(commonDir, ref);
  if (existsSync(loose)) return readRegularFileText(loose).trim();
  const packed = join(commonDir, "packed-refs");
  if (!existsSync(packed)) return undefined;
  const line = readRegularFileText(packed).split("\n").find((l) => l.endsWith(` ${ref}`));
  return line?.split(" ")[0];
}

function resolveGitDirFile(root: string, raw: string): string {
  return raw.startsWith("gitdir:") ? resolve(root, raw.slice("gitdir:".length).trim()) : join(root, ".git");
}

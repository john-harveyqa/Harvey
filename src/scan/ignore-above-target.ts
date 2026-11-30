// GitLab #2395: M4 applies only the audited folder's own ignore rules (GitLab #2315, src/scan/duplication.ts). When the
// folder is a subfolder of a Git repository, the repository's `.gitignore` files above it are therefore not applied, and the
// build output they name can be compared. This names those files so the deliverable can say so. It reads nothing from them:
// they are outside the audit target, and their paths relative to the repository root are all the disclosure needs.

import { existsSync, realpathSync } from "node:fs";
import { dirname, join, relative } from "node:path";

/**
 * The `.gitignore` files above `dir`, up to and including the root of the Git repository that encloses it, as paths relative
 * to that root (root first). Empty when `dir` is itself a repository root (it holds `.git`) or no folder above it does, which
 * is where jscpd's own walk upward stopped before GitLab #2315.
 */
export function ignoreFilesAboveTarget(dir: string): string[] {
  const start = realpathSync(dir);
  if (existsSync(join(start, ".git"))) return [];
  const between: string[] = [];
  for (let current = dirname(start); ; current = dirname(current)) {
    between.push(current);
    if (existsSync(join(current, ".git"))) {
      return between.reverse()
        .filter((folder) => existsSync(join(folder, ".gitignore")))
        .map((folder) => relative(current, join(folder, ".gitignore")).split("\\").join("/"));
    }
    if (dirname(current) === current) return [];
  }
}

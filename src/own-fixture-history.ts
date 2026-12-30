// GitLab#4037: the conservation gate's default target, targets/calibration, is a sub-folder of Harvey's own repository,
// and the own-repository rule (src/client-git.ts, GitLab #3114) reads no repository above the audited folder unless the
// run names it. The gate names one for that one folder, decided from where its own code lies and never from what the
// operator or a target says. Every other target keeps the rule unchanged.

import { lstatSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { REVIEWED_REPOSITORY_VARIABLE, runClientGit } from "./client-git.js";

const realFolder = (path: string): string | undefined => {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
};

/**
 * When `targetDir` is the calibration fixture of the checkout at `checkoutRoot` (compared by real path, so a
 * `targets/calibration` that is a link elsewhere is not it), names that checkout as the reviewed repository for this
 * process and its children. `checkoutRoot` must be derived from the running code's own location. Returns why the
 * fixture's history still is not read, or undefined when it is read, or when `targetDir` is anything else.
 */
export function openOwnFixtureHistory(targetDir: string, checkoutRoot: string): string | undefined {
  const root = realFolder(checkoutRoot);
  if (root === undefined || realFolder(targetDir) !== join(root, "targets", "calibration")) return undefined;
  if (!lstatSync(join(root, ".git"), { throwIfNoEntry: false })?.isDirectory()) {
    return "this Harvey checkout keeps no git directory of its own (a linked worktree or a submodule, whose .git is a file that points elsewhere, or a source export), and Harvey reads no repository a folder only points to. M3 has no git history here: run from a plain clone.";
  }
  process.env[REVIEWED_REPOSITORY_VARIABLE] = root;
  try {
    runClientGit(targetDir, ["log", "-1", "--format=%H"]);
  } catch (error) {
    return `git did not read the history of this Harvey checkout, so M3 has none: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`;
  }
  return undefined;
}

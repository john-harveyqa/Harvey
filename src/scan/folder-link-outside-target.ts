// GitLab #2618: a free-scan walk that follows a folder link out of the client's tree lists, and fails on, a folder the
// audit has no business in (a link to /etc ended quick-scan with EACCES from inside /etc). The walks below the
// mechanical scan descend a folder link through WalkedFolders, which only declines a link back to an ancestor, so each
// asks this first and does not descend a link whose real path is not provably inside the target. The link is named in
// M1-ALIAS-00 by the source inventory, which refuses it too. Nothing outside the target is listed or read to decide:
// only the link itself is resolved. A shared predicate in src/fs-walk.ts is GitLab #2921.

import { realpathSync } from "node:fs";
import { isAbsolute, relative, sep } from "node:path";
import type { SafeDirEntry } from "../fs-walk.js";

/** True for a path whose real path is outside `root`; one that does not resolve counts as outside. */
export function pathLeavesTarget(root: string, path: string): boolean {
  try {
    const rel = relative(realpathSync.native(root), realpathSync.native(path));
    return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
  } catch {
    return true;
  }
}

/** True for a folder link outside `root`; one that does not resolve counts as outside. */
export function folderLinkLeavesTarget(root: string, entry: SafeDirEntry): boolean {
  return entry.isLink === true && pathLeavesTarget(root, entry.path);
}

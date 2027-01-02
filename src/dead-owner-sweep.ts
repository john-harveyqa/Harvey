// The folders runs ended by a signal leave behind, removed by a later run (438-R3-2, GitLab #4258). Imports only
// node: modules, src/fs-walk.ts and the bounded removal, so the secret scan can use it without bringing the client-code sandbox into its graph.
import { lstatSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { removalDeadlineMs, removalFailure } from "./bounded-removal.js";
import { readNamesVolatile } from "./fs-walk.js";

/** A mkdtemp prefix that records this process: `<prefix><pid>-`, which sweepDeadOwnerCopies reads back. */
export function ownedPrefix(prefix: string): string {
  return `${prefix}${process.pid}-`;
}

/** Whether the process `pid` exists. One that exists but is not Harvey (a reused id) counts as alive: its copy is left. */
function ownerAlive(pid: number): boolean {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

/** A real folder at `path`: not a link, owned by this user, at its own real path. */
function ownFolder(path: string): boolean {
  try {
    const entry = lstatSync(path);
    return entry.isDirectory() && !entry.isSymbolicLink() && entry.uid === process.getuid?.() && realpathSync.native(path) === path;
  } catch {
    return false;
  }
}

function realOrSelf(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
}

/**
 * Removes the folders runs ended by a signal left in `parent`: one named `<prefix><pid>-<6 characters>` (ownedPrefix and
 * mkdtemp) whose owner process no longer exists, and inside it each of `inside` (relative; "" is the folder itself). Only
 * real folders this user owns, at their own real paths, are entered or removed, never a link, so nothing is deleted through
 * a path a client's code could have replaced; anything else is left. A removal that fails is one line on stderr, and the
 * others still go. The listing takes names only, so an entry that vanishes while a shared temporary folder is read ends
 * nothing.
 */
export function sweepDeadOwnerCopies(parent: string, prefix: string, inside: readonly string[]): void {
  const named = new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(\\d+)-[A-Za-z0-9]{6}$`);
  const root = realOrSelf(parent);
  let names: string[];
  try {
    names = readNamesVolatile(root, Number.POSITIVE_INFINITY, () => new Error("unbounded"));
  } catch {
    return;
  }
  for (const name of names) {
    const owner = named.exec(name)?.[1];
    if (owner === undefined || ownerAlive(Number(owner))) continue;
    for (const relativePath of inside) {
      let path = join(root, name);
      let safe = ownFolder(path);
      for (const part of relativePath.split("/").filter(Boolean)) {
        path = join(path, part);
        safe = safe && ownFolder(path);
      }
      if (!safe) continue;
      const why = removalFailure(path, removalDeadlineMs());
      if (why !== undefined) console.error(`⚠ a folder an earlier run left was not removed (${why}): ${path}`);
    }
  }
}

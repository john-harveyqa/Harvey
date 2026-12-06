// The breadth sweep's one tree walk (GitLab #2571). The file count and the M10 schema search both used to catch every
// directory error and move on, so a folder the sweep could not list vanished from both without a word. It is returned
// here instead, relative to the root with a trailing `/`, for the artifact and the sweep's output to name.
import { join, relative, sep } from "node:path";
import { readEntriesSafe } from "../fs-walk.js";

export interface BreadthWalk {
  /** Every file outside the skipped folders, as a path relative to the root with `/` separators. */
  files: string[];
  /** Folders the walk could not list (any error), so nothing beneath them is in `files`. */
  unlisted: string[];
}

export function walkBreadthTree(root: string, skip: ReadonlySet<string>): BreadthWalk {
  const files: string[] = [];
  const unlisted: string[] = [];
  const walk = (dir: string): void => {
    let entries: ReturnType<typeof readEntriesSafe>["entries"];
    try {
      entries = readEntriesSafe(dir).entries;
    } catch {
      unlisted.push(`${relative(root, dir).split(sep).join("/") || "."}/`);
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory) {
        if (!skip.has(entry.name)) walk(join(dir, entry.name));
      } else {
        files.push(relative(root, join(dir, entry.name)).split(sep).join("/"));
      }
    }
  };
  walk(root);
  return { files, unlisted };
}

import { isUnreadablePathError } from "../fs-walk.js";

// GitLab #2597: the one read of a target file that tells "the operating system refused this process" (EACCES, EPERM)
// from every other failure. A refusal gives `undefined`, so the caller can name the file as not assessed and go on;
// any other error (a read that fails for another reason) still ends the run, so a defect is never read as "unreadable".
export function readUnlessUnreadable<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch (error) {
    if (!isUnreadablePathError(error)) throw error;
    return undefined;
  }
}

/**
 * How a list of unreadable paths is worded: a name ending in `/` is a folder the audit was not permitted to list, any
 * other name a file it was not permitted to read. `clause` reads "list 1 folder and read 2 files".
 */
export function unreadableClause(paths: readonly string[]): { folders: number; files: number; clause: string } {
  const folders = paths.filter((path) => path.endsWith("/")).length;
  const files = paths.length - folders;
  const plural = (count: number, word: string): string => `${count} ${word}${count === 1 ? "" : "s"}`;
  const clause = [folders ? `list ${plural(folders, "folder")}` : undefined, files ? `read ${plural(files, "file")}` : undefined].filter(Boolean).join(" and ");
  return { folders, files, clause };
}

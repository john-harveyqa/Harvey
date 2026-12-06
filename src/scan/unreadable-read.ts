import { isPermissionError } from "../fs-walk.js";

// GitLab #2597: the one read of a target file that tells "the operating system refused this process" (EACCES, EPERM)
// from every other failure. A refusal gives `undefined`, so the caller can name the file as not assessed and go on;
// any other error (a read that fails for another reason) still ends the run, so a defect is never read as "unreadable".
export function readUnlessUnreadable<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch (error) {
    if (!isPermissionError(error)) throw error;
    return undefined;
  }
}

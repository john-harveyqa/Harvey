// What Harvey does with the file paths a knip report names. The report is the audited project's to write (GitLab #2371),
// so one file can be named many ways (`.yarnrc.yml`, `./.yarnrc.yml`, `x/../.yarnrc.yml`, and on a file system that ignores
// case or Unicode form `.YARNRC.yml`) and a read or a parse that is keyed by the string as written is paid once per
// spelling (414-R4-2, 414-S4-1). The paths are rewritten to one written form, and the texts are keyed by file identity.

import { isAbsolute, relative, resolve, sep } from "node:path";
import { statSafe } from "../fs-walk.js";

/**
 * Rewrites every path of `report` that resolves inside `runDir` to its one canonical spelling: relative to `runDir`,
 * with `/` separators and no `.` or `..` parts. A path that resolves outside `runDir` is left as written for
 * refuseKnipReportOutside, which runs first and refuses it.
 */
export function normalizeKnipReportPaths(report: { files: string[]; issues: Array<{ file: string }> }, runDir: string): void {
  const canonical = (path: string): string => {
    const rel = relative(runDir, resolve(runDir, path));
    if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return path;
    return rel === "" ? path : rel.split(sep).join("/");
  };
  report.files = report.files.map(canonical);
  for (const issue of report.issues) issue.file = canonical(issue.file);
}

/**
 * The key of a file's identity: its device and inode. A file system that ignores case or Unicode form (APFS), a link
 * inside the target, a hard link and a path written another way all stat to the same pair, which no spelling can fake.
 */
export function fileIdentityKey(info: { dev: number | bigint; ino: number | bigint }): string {
  return `${info.dev}:${info.ino}`;
}

/** A cited file's identity (see fileIdentityKey) and its text, which is undefined when it was not kept or could not be read. */
export interface CitedFile {
  identity: string;
  text: string | undefined;
}

/**
 * The one place a cited file is statted, keyed by identity and read (414-R6-1): both CLI sites call it, so a test of it
 * runs the lines production runs. `path` must be a resolved path. A path that is not a regular file, or is larger than
 * `sizeLimit`, gives undefined without a read. Otherwise the text is loaded by `load(path)` only the first time this
 * reader meets the file's identity, and no more than `totalLimit` characters are held in all.
 */
export function createCitedFileReader(totalLimit: number): {
  read: (path: string, sizeLimit: number, load: (path: string) => string | undefined) => CitedFile | undefined;
  loads: () => number;
} {
  const cache = boundedTextCache(totalLimit);
  return {
    read(path, sizeLimit, load) {
      let info: ReturnType<typeof statSafe>;
      try {
        info = statSafe(path);
      } catch {
        return undefined;
      }
      if (!info?.isFile() || info.size > sizeLimit) return undefined;
      const identity = fileIdentityKey(info);
      return { identity, text: cache.get(identity, () => load(path)) };
    },
    loads: cache.loads,
  };
}

/**
 * Text of cited files, loaded once per key, and no more than `totalLimit` characters held in all. The caller keys by
 * fileIdentityKey, so one file is loaded once however it is named. A text that would take the total past the limit is
 * not kept and reads as undefined, as does a file `load` could not read; either way the caller names no manager and
 * redacts rather than quoting. `loads` counts the calls to `load`.
 */
export function boundedTextCache(totalLimit: number): { get: (key: string, load: () => string | undefined) => string | undefined; loads: () => number } {
  const texts = new Map<string, string | undefined>();
  let held = 0;
  let loads = 0;
  return {
    get(key, load) {
      if (!texts.has(key)) {
        loads += 1;
        const text = load();
        if (text !== undefined && held + text.length <= totalLimit) {
          held += text.length;
          texts.set(key, text);
        } else {
          texts.set(key, undefined);
        }
      }
      return texts.get(key);
    },
    loads: () => loads,
  };
}

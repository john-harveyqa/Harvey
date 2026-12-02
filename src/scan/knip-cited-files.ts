// What Harvey does with the file paths a knip report names. The report is the audited project's to write (GitLab #2371),
// so one file can be named many ways (`.yarnrc.yml`, `./.yarnrc.yml`, `x/../.yarnrc.yml`, and on a file system that ignores
// case or Unicode form `.YARNRC.yml`) and a read or a parse that is keyed by the string as written is paid once per
// spelling (414-R4-2, 414-S4-1). The paths are rewritten to one written form, and the texts are keyed by file identity.

import { isAbsolute, relative, resolve, sep } from "node:path";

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

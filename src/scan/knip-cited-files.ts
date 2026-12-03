// What Harvey does with the file paths a knip report names. The report is the audited project's to write (GitLab #2371),
// so one file can be named many ways (`.yarnrc.yml`, `./.yarnrc.yml`, `x/../.yarnrc.yml`, and on a file system that ignores
// case or Unicode form `.YARNRC.yml`) and a read or a parse that is keyed by the string as written is paid once per
// spelling (414-R4-2, 414-S4-1). The paths are rewritten to one written form, and the texts are keyed by file identity.

import { isAbsolute, relative, resolve, sep } from "node:path";
import { statSafe } from "../fs-walk.js";

/** How many `..` parts a relative path starts with. */
function climbs(rel: string): number {
  let count = 0;
  for (const part of rel.split(sep)) {
    if (part !== "..") break;
    count += 1;
  }
  return count;
}

/**
 * Rewrites every path of `report` to its one canonical spelling: relative to the run folder, with `/` separators and no
 * `.` parts, and `..` parts only at the start. refuseKnipReportOutside runs first, so a path that reaches here is inside
 * the boundary as written or by its real path; it is written relative to whichever of `runDir` and its real path
 * `realRunDir` it climbs least from. That is all this function guarantees: it is a spelling, not a containment check.
 * The form it picks can still climb above the boundary when the run folder or a member is reached through a link (a
 * probe in !423's round-2 security review: a target given through a link, with a member that is itself a link), and the
 * check that a result names a file in the project is verifiedKnipReport's, which runs after this and drops and counts
 * what fails it (GitLab #2490).
 * 423-S1-1, 423-R1-1: a report path naming a project file by the run folder's real path (a target given through a link,
 * or any target under macOS's /tmp or /var/folders) was left absolute, and the audited folder's absolute path became an
 * M5 row's title; it is now relative. verifiedKnipReport drops any path still absolute.
 */
export function normalizeKnipReportPaths(report: { files: string[]; issues: Array<{ file: string }> }, runDir: string, realRunDir: string = runDir): void {
  const canonical = (path: string): string => {
    const forms = [runDir, realRunDir].map((base) => relative(base, resolve(base, path))).filter((rel) => !isAbsolute(rel));
    if (forms.length === 0) return path;
    const rel = forms.reduce((best, form) => (climbs(form) < climbs(best) ? form : best));
    return rel === "" ? path : rel.split(sep).join("/");
  };
  report.files = report.files.map(canonical);
  for (const issue of report.issues) issue.file = canonical(issue.file);
}

/**
 * The key of a file's identity: its device and inode. A file system that ignores case or Unicode form (APFS), a link
 * inside the target, a hard link and a path written another way all stat to the same pair, which no spelling can fake.
 */
function fileIdentityKey(info: { dev: number | bigint; ino: number | bigint }): string {
  return `${info.dev}:${info.ino}`;
}

/** A cited file's identity (see fileIdentityKey) and its text, which is undefined when it was not kept or could not be read. */
interface CitedFile {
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


const PACKAGE_NAME = /^(?:@[\w.-]+\/)?[\w.-]+$/;

/** The package names under `dependencies` and `devDependencies`, or undefined when the text is not a JSON object. */
function declaredPackageNames(manifestText: string): string[] | undefined {
  let manifest: unknown;
  try {
    manifest = JSON.parse(manifestText);
  } catch {
    return undefined;
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return undefined;
  const section = (value: unknown): string[] =>
    value && typeof value === "object" && !Array.isArray(value) ? Object.keys(value).filter((name) => PACKAGE_NAME.test(name)) : [];
  const { dependencies, devDependencies } = manifest as Record<string, unknown>;
  return [...section(dependencies), ...section(devDependencies)];
}

function within(parent: string, child: string): boolean {
  return child === parent || child.startsWith(parent.endsWith(sep) ? parent : `${parent}${sep}`);
}

/**
 * GitLab #2463: whether the knip workspace that owns a cited file, or an ancestor workspace of it up to the run folder,
 * declares a dependency that is not installed. Knip learns which program a package provides from the installed package
 * (`node_modules/<name>/package.json` in the workspace folder, else the run folder: loadPackageManifest), and looks a
 * binary up in the workspace that owns the file it is cited at and then in that workspace's ancestors
 * (DependencyDeputy.maybeAddReferencedBinary, knip 5.88.1). So a declared package that is not installed there makes its
 * programs "unlisted", and a package.json in a folder that is not a knip workspace decides nothing, either way.
 * `workspaceDirs` is the run's workspace set; the run folder is always one.
 * The answer is false (main's row, a Confirmed one) whenever it is not certain: a manifest that is unread or not a JSON
 * object declares nothing here, and a run that spent its `statLimit` node_modules lookups stops asking. Each lookup is
 * made once per (folder, package name) for the run, so hoisted lookups are shared; each manifest is parsed once per file
 * identity however many names it has, and judged once per workspace folder (436-S1-1, 436-R2-2).
 */
export function createInstallCheck(options: {
  runDir: string;
  workspaceDirs: readonly string[];
  /** The manifest at an absolute path, with its file identity, or undefined when there is none; text is undefined when it was not read. */
  readManifest: (path: string) => CitedFile | undefined;
  statLimit: number;
}): { declaresUninstalled: (file: string) => boolean; parses: () => number } {
  const runDir = resolve(options.runDir);
  const workspaces = [...new Set([runDir, ...options.workspaceDirs.map((dir) => resolve(dir))].filter((dir) => within(runDir, dir)))]
    .sort((left, right) => right.length - left.length);
  const lookups = new Map<string, boolean>();
  let left = options.statLimit;
  const names = new Map<string, string[] | undefined>();
  let parses = 0;
  const answers = new Map<string, boolean | undefined>();

  // true / false once looked up; undefined when the run has no lookups left.
  const probe = (base: string, name: string): boolean | undefined => {
    const key = `${base}\0${name}`;
    const known = lookups.get(key);
    if (known !== undefined) return known;
    if (left <= 0) return undefined;
    left -= 1;
    let found = false;
    try {
      found = statSafe(resolve(base, "node_modules", name, "package.json"))?.isFile() === true;
    } catch {
      found = false;
    }
    lookups.set(key, found);
    return found;
  };
  const installed = (workspace: string, name: string): boolean | undefined => {
    for (const base of new Set([workspace, runDir])) {
      const found = probe(base, name);
      if (found === undefined || found) return found;
    }
    return false;
  };
  const judge = (workspace: string): boolean | undefined => {
    if (answers.has(workspace)) return answers.get(workspace);
    const file = options.readManifest(resolve(workspace, "package.json"));
    let declared: string[] | undefined;
    if (file?.text !== undefined) {
      if (!names.has(file.identity)) {
        parses += 1;
        names.set(file.identity, declaredPackageNames(file.text));
      }
      declared = names.get(file.identity);
    }
    let answer: boolean | undefined = false;
    for (const name of declared ?? []) {
      const found = installed(workspace, name);
      if (found === false) {
        answer = true;
        break;
      }
      if (found === undefined) {
        answer = undefined;
        break;
      }
    }
    answers.set(workspace, answer);
    return answer;
  };

  return {
    declaresUninstalled(file) {
      const owner = workspaces.find((workspace) => within(workspace, resolve(runDir, file)));
      if (owner === undefined) return false;
      return workspaces.filter((workspace) => within(workspace, owner)).some((workspace) => judge(workspace) === true);
    },
    parses: () => parses,
  };
}

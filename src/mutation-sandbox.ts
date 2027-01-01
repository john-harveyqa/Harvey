// GitLab #2448: what the client-code sandbox (src/client-sandbox.ts) opens to an M8 child that runs the client's suite:
// the stub check, Stryker, the line-coverage run, the native vitest comparison and the workspace runner's vitest. Each
// child writes only into a folder Harvey made for it (a disposable copy, Stryker's redirected work folder, a work folder
// holding a copy and its output, or a workspace's storage folder), which is the checkout it is handed as a run copy,
// and reads the client's tree and its installed packages from here.
import { constants as bufferLimits } from "node:buffer";
import { randomUUID } from "node:crypto";
import { accessSync, constants, existsSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer, type Server } from "node:net";
import { homedir } from "node:os";
import { basename, dirname, join, relative, isAbsolute, sep } from "node:path";
import { ClientSandboxRefusal, linkFreePath, realOrSelf, realPathOf } from "./client-sandbox.js";
import { isUnreadablePathError, readBytesInside, readEntriesSafe, RefusedTargetFileError, statSafe } from "./fs-walk.js";
import { printedPath } from "./scan/evidence-label.js";
import { mirrorNodeModules } from "./stub-worktree.js";

function within(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function kindOf(path: string): "folder" | "file" | undefined {
  try {
    const entry = lstatSync(path);
    return entry.isDirectory() ? "folder" : entry.isFile() ? "file" : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Files a tool in the suite looks for in every folder above the file it handles. MEASURED 2026-12-02 (macOS 27, real
 * Stryker 9.6.1 on the src/__fixtures__/mutation-runner-validity project): Stryker's TypeScript parser loads Babel,
 * whose browserslist lookup visits each parent folder up to `/`; where a parent held a package.json the profile did
 * not open, `existsSync` answered true, `statSync` failed with EPERM (which browserslist does not tolerate, as it does
 * ENOENT and EACCES) and Stryker stopped with no report. These are browserslist's own names; a parent's package.json
 * is also a workspace root's manifest.
 */
const ANCESTOR_MARKERS = ["package.json", ".browserslistrc", "browserslist"];

/**
 * The folders a suite rooted at each of `roots` reads: the root itself (its real path, resolved once here), the
 * node_modules folder of every folder above it, where Node looks for a hoisted package (a workspace root's), and the
 * ANCESTOR_MARKERS files in those folders, up to but not including the operator's home folder and the folders that
 * hold it. A node_modules or marker that is itself a link is not opened: the client can commit one, and it can lead
 * anywhere (410-S1-1). Anything a link inside these folders leads to elsewhere stays closed, because the profile
 * matches the real path of what is read.
 */
export function suiteReadAccess(roots: readonly string[]): { readTrees: string[]; treeBounds: string[] } {
  const home = realOrSelf(homedir());
  const trees = new Set<string>();
  for (const root of roots) {
    const real = realOrSelf(root);
    trees.add(real);
    for (let dir = dirname(real); !within(dir, home) && dirname(dir) !== dir; dir = dirname(dir)) {
      if (kindOf(join(dir, "node_modules")) === "folder") trees.add(join(dir, "node_modules"));
      for (const name of ANCESTOR_MARKERS) if (kindOf(join(dir, name)) === "file") trees.add(join(dir, name));
    }
  }
  const list = [...trees];
  return { readTrees: list, treeBounds: list };
}

/**
 * GitLab #3000: the ANCESTOR_MARKERS files of every folder from the one holding each of `modules` (node_modules folders
 * of `root`) up to `root` itself. A build in a copy reads the checkout's packages through links, so a tool that looks for
 * a config from the real path of a package (Next's browserslist) visits these folders, where a package.json the profile
 * did not open fails with EPERM, not the ENOENT it tolerates. Only the marker files, never the folder: the checkout's
 * `.git`, its local files and its sources stay closed. A marker that is itself a link is not opened (410-S1-1).
 */
export function checkoutMarkerFiles(root: string, modules: readonly string[]): string[] {
  const top = realOrSelf(root);
  const found = new Set<string>();
  for (const folder of modules) {
    for (let dir = realOrSelf(dirname(folder)); within(top, dir); dir = dirname(dir)) {
      for (const name of ANCESTOR_MARKERS) if (kindOf(join(dir, name)) === "file") found.add(join(dir, name));
      if (dir === top || dirname(dir) === dir) break;
    }
  }
  return [...found].sort();
}

/** Whether what the operating system opens at `path` is inside one of `trees`, real paths; false when it does not resolve (realPathOf). */
export function opensInside(trees: readonly string[], path: string): boolean {
  const real = realPathOf(path);
  return real !== undefined && trees.some((tree) => within(tree, real));
}

/** The client-facing sentence for node_modules links left out of a copy because opensInside is false for them. */
export function linksNotMirroredNote(names: readonly string[]): string {
  return `Not mirrored into the copy the tests run in, because these node_modules links lead outside what the client-code sandbox opens, or their real path does not resolve: ${encodedNames(names)}.`;
}

/** The first five of `names`, paths a client chose, each encoded for a sentence that prints them, and how many more there are. */
export function encodedNames(names: readonly string[]): string {
  return `${names.slice(0, 5).map(printedPath).join(", ")}${names.length > 5 ? `, and ${names.length - 5} more` : ""}`;
}

/**
 * Why the suite in `root` would not find its installed packages under the sandbox, or undefined when it would: its
 * node_modules leads (as a link) out of every folder `access` opens. Said before the run, so that a suite the sandbox
 * would break is not reported as a suite that fails on its own. GitLab #3317: judged by the operating system's own answer
 * (opensInside), and a link that does not resolve is refused. `access.readTrees` are taken as written, real paths the
 * caller resolved: resolving them here would follow the very link being judged when a caller names it (stageBuildCopy).
 */
export function packagesOutsideAccess(root: string, access: { readTrees: readonly string[] }): string | undefined {
  const modules = join(root, "node_modules");
  if (!existsSync(modules)) return undefined;
  if (opensInside(access.readTrees, modules)) return undefined;
  if (realPathOf(modules) === undefined) return "the target's node_modules is a link whose real path the operating system does not resolve (the client can commit such a link, and it can lead to any folder on this machine), which Harvey's client-code sandbox does not open, so the client's tests were not run; HARVEY_CLIENT_SANDBOX=unavailable runs them with no sandbox";
  return "the target's node_modules is a link to a folder outside the target and outside every node_modules folder above it, which Harvey's client-code sandbox does not open (the client can commit such a link, and it can lead to any folder on this machine), so the client's tests were not run; HARVEY_CLIENT_SANDBOX=unavailable runs them with no sandbox";
}

/**
 * Said beside every M8 result a sandboxed suite failure produced, client-facing: the suite ran with fewer rights than
 * the client's own machines give it, and Harvey does not tell which of the two caused the failure. 431-S1-2: what the
 * one network grant reaches is said plainly (strykerNetwork). GitLab #2510 (item 4), MEASURED 2026-12-30 with Stryker core
 * 9.6.1's own logging server: one message that is not JSON ends the process that runs it (an uncaught SyntaxError, exit
 * 1). The sentence on processes a run leaves is about src/client-run-group.ts.
 */
export const SANDBOXED_SUITE_NOTE = "The client's tests ran inside Harvey's client-code sandbox: only the checkout, its installed packages and named toolchain folders readable, only a folder Harvey made for the run writable, and no network, except that Stryker's run may use one local port Harvey chose and holds Stryker's own logging server to; through it a test reaches only that logging server, no other service on the auditing machine and no outside host (unless the operator set HARVEY_CLIENT_SANDBOX_LOOPBACK=1, which opens the whole loopback interface to the test runs). While Stryker runs, a test or any other program on the auditing machine can connect to that port, add lines to Stryker's log, or stop Stryker with a malformed message, which leaves the run without a mutation result. Harvey ends the processes each test run leaves in its process group; a process that moved to a process group of its own is not found or ended. A failure the sandbox caused is not told apart from one the tests have on their own; HARVEY_CLIENT_SANDBOX=unavailable reruns them with no sandbox.";

/**
 * GitLab #2525 (operator ruling 2026-12-04, option A): the node_modules folders --install filled in M8's install copy
 * (`copy`, made inside the recorded run folder `workFolder`) that a later step's runner reads, for the checkout folder whose
 * place in the copy is `folder`: the folder's own node_modules, then the copy's top one, where a workspace hoists its
 * packages. The client's code has already run in that copy (the install's scripts, Stryker and the suite it ran), so each
 * folder is taken only as a real folder at its own real path inside the copy, never through a link, and the run folder is
 * checked first (checkRunFolder). Read-only: the caller opens these to the step's child with no write grant, and with their
 * `.git` contents and `.env` files closed (withoutLocalState and withoutEnvFiles in src/client-sandbox.ts). Undefined when the copy holds none of them.
 */
export function installCopyModules(copy: string, folder: string, workFolder: string): { folder: string; modules: string[] } | { refused: string } | undefined {
  checkRunFolder(workFolder);
  const refused = { refused: "the copy of the install root Harvey made for Stryker, where --install put the client's packages, is no longer a folder at the path Harvey made it (a link stands somewhere on the way to its node_modules), so its packages were not read" };
  if (!within(workFolder, copy) || !within(copy, folder) || kindOf(copy) !== "folder" || !linkFreePath(copy)) return refused;
  const modules: string[] = [];
  for (const candidate of [...new Set([join(folder, "node_modules"), join(copy, "node_modules")])]) {
    let entry: ReturnType<typeof lstatSync>;
    try {
      entry = lstatSync(candidate);
    } catch {
      continue;
    }
    if (!entry.isDirectory() || !linkFreePath(candidate)) return refused;
    modules.push(candidate);
  }
  return modules.length === 0 ? undefined : { folder, modules };
}

/**
 * 431-S2-1: M8's reason when a run folder is no longer the folder Harvey recorded for it. Client-facing; names no path.
 */
export const RUN_FOLDER_MOVED = "Mutation testing was not assessed: a folder Harvey made for a sandboxed run of the client's tests is no longer the folder Harvey recorded when it made it (it is gone, it is a link, or another folder stands at its path), so a command the client's code ran may have replaced it; Harvey read, wrote and deleted nothing through it. Provenance: MEASURED, Harvey's check of the folder before each use. Falsifier: rerun M8; a run whose folders stay where Harvey made them is assessed";

export class RunFolderMovedError extends ClientSandboxRefusal {
  constructor() {
    super(RUN_FOLDER_MOVED);
  }
}

/**
 * 431-S2-1 (GitLab #2506 is the profile's half): every folder Harvey hands a sandboxed child to write is recorded here when
 * Harvey makes it, before any child runs there: its real path and its device and inode. Every later use by Harvey (a read
 * of what the child produced, a write, the cleanup) checks first that the path is still that folder, so a child that
 * replaced it with a link, or a run whose profile let one through, never has Harvey act on whatever it now names.
 */
const recordedRunFolders = new Map<string, { dev: number; ino: number }>();
let onRunFolderMoved: (() => never) | undefined;

/** `mkdtempSync(prefix)` at its real path, recorded as a run folder. */
export function makeRunFolder(prefix: string): string {
  return recordRunFolder(realpathSync.native(mkdtempSync(prefix)));
}

/** Records `path`, a folder Harvey just made at its real path, as a run folder. */
export function recordRunFolder(path: string): string {
  const entry = lstatSync(path);
  if (!entry.isDirectory() || !linkFreePath(path)) throw new Error(`a run folder is recorded at its own real path, as a folder (${path})`);
  recordedRunFolders.set(path, { dev: entry.dev, ino: entry.ino });
  return path;
}

/** Whether `path` is still the folder recorded for it: a folder, not a link, at the same real path, device and inode. */
export function runFolderIntact(path: string): boolean {
  const identity = recordedRunFolders.get(path);
  if (identity === undefined) return false;
  try {
    const entry = lstatSync(path);
    return entry.isDirectory() && entry.dev === identity.dev && entry.ino === identity.ino && linkFreePath(path);
  } catch {
    return false;
  }
}

/**
 * GitLab #2524: the cleanup of a run folder, which removes it only while it is still the folder recorded for it
 * (runFolderIntact); a moved one is left in place, with one line on stderr, so nothing is deleted through a path a child
 * could have replaced. True when it was removed.
 */
export function removeRunFolder(path: string): boolean {
  if (!runFolderIntact(path)) {
    console.error(`⚠ M8: the run folder ${path} is no longer the folder Harvey made, so nothing was deleted through it`);
    return false;
  }
  rmSync(path, { recursive: true, force: true });
  return true;
}

/**
 * The M8 CLI's answer to a moved run folder: it records mutation testing as not assessed with RUN_FOLDER_MOVED and exits,
 * whatever step found it. Without one (a library caller), checkRunFolder throws RunFolderMovedError.
 */
export function setRunFolderMovedHandler(handler: (() => never) | undefined): void {
  onRunFolderMoved = handler;
}

/**
 * GitLab #2521 (item 1): `run` with the handler switched off, so a moved run folder throws RunFolderMovedError to `run`'s
 * own handling instead of ending the process. The workspace runner records it as that one workspace's state and keeps
 * the other workspaces' results; the M8 CLI's handler would have ended the whole run. The handler is restored after.
 */
export function withoutRunFolderMovedHandler<T>(run: () => T): T {
  const saved = onRunFolderMoved;
  onRunFolderMoved = undefined;
  try {
    return run();
  } finally {
    onRunFolderMoved = saved;
  }
}

/** `path` when it is still the folder recorded for it; otherwise the handler's not-assessed exit, or RunFolderMovedError. */
export function checkRunFolder(path: string): string {
  if (runFolderIntact(path)) return path;
  const handler = onRunFolderMoved;
  onRunFolderMoved = undefined;
  if (handler) handler();
  throw new RunFolderMovedError();
}

/** The recorded run folder that holds `path` (the innermost), or undefined. */
function holdingRunFolder(path: string): string | undefined {
  let holder: string | undefined;
  for (const folder of recordedRunFolders.keys()) if (within(folder, path) && (holder === undefined || folder.length > holder.length)) holder = folder;
  return holder;
}

/**
 * !431 fix round 2 (item 5), 431-R3-2: the most Harvey reads of one file a child produced (a Stryker report or incremental
 * file, a coverage summary, a vitest result, a workspace report): V8's longest string,
 * `buffer.constants.MAX_STRING_LENGTH` (536,870,888 on Node v24.19.0, MEASURED 2026-12-03). Decoding a larger file
 * fails anyway (readFileSync with "utf8" throws ERR_STRING_TOO_LONG past it, the way main read the report), so the bound
 * loses nothing main could read, and a larger file is refused before it fills Harvey's memory.
 */
export const CHILD_FILE_BYTE_LIMIT = bufferLimits.MAX_STRING_LENGTH;

/**
 * The bound in force: CHILD_FILE_BYTE_LIMIT, or a lower one the operator sets in HARVEY_M8_CHILD_FILE_BYTE_LIMIT (a positive
 * whole number of bytes; anything else, or a value at or above the default, leaves the default). It can only lower the
 * bound, so the tests that cross it read a few KiB, not half a gigabyte.
 */
export function childFileByteLimit(env: Readonly<Record<string, string | undefined>> = process.env): number {
  const asked = Number(env.HARVEY_M8_CHILD_FILE_BYTE_LIMIT);
  return Number.isSafeInteger(asked) && asked > 0 && asked < CHILD_FILE_BYTE_LIMIT ? asked : CHILD_FILE_BYTE_LIMIT;
}

/**
 * 431-R3-2: the client-legible reason a child's file was not read. `subject` names it ("Stryker's mutation report"); a
 * file refused for its size gets its own reason, and only a refusal for what the file is (a link, a FIFO, a folder, or a
 * path out of the run folder) gets `planted`.
 */
export function childFileRefusal(error: RefusedTargetFileError, subject: string, planted: string): string {
  if (error.limit === undefined) return `${subject} ${planted}`;
  // GitLab #2521 (item 6): a bound the operator lowered names the setting that lowered it.
  const bound = error.limit < CHILD_FILE_BYTE_LIMIT
    ? "the most Harvey reads of one file a run produced as the operator set it with HARVEY_M8_CHILD_FILE_BYTE_LIMIT (by default the longest text Node.js can decode)"
    : "the most Harvey reads of one file a run produced (by default the longest text Node.js can decode)";
  return `${subject} is larger than ${error.limit} bytes, ${bound}, so Harvey did not read it`;
}

/**
 * 431-S1-1: once a sandboxed child has run, every folder it could write is the client's: it can leave a link, a FIFO or a
 * folder at any path there. Harvey reads a file the child produced only when it is a regular file (not a link) whose real
 * path is inside the run folder that holds `root`, opened without following a link and without blocking, and no larger
 * than CHILD_FILE_BYTE_LIMIT (src/fs-walk.ts readBytesInside). 431-S2-1: that run folder is checked first (checkRunFolder),
 * and the real path is held to the folder Harvey recorded, not to `root` resolved again, which the child could have
 * replaced. A `root` no run folder holds (a file the child never wrote) is held to `root` itself.
 */
export function readChildBytes(root: string, path: string, maxBytes = childFileByteLimit()): Buffer {
  const folder = holdingRunFolder(root);
  if (folder !== undefined) checkRunFolder(folder);
  if (!within(root, path) || kindOf(path) !== "file") throw new RefusedTargetFileError("not read: it is not a regular file inside the run folder");
  return readBytesInside(folder ?? root, path, maxBytes);
}

export function readChildFile(root: string, path: string, maxBytes = childFileByteLimit()): string {
  return readChildBytes(root, path, maxBytes).toString("utf8");
}

/** A report artifact for createCommandExecutionReceipt (src/producer-execution-receipt.ts). */
export interface ChildReportArtifact {
  readonly role: "report";
  readonly path: string;
  readonly unread?: { readonly reason: "missing" | "unreadable"; readonly errorCode?: string };
}

/**
 * 431-S1-1, GitLab #2520: the report artifact a command receipt binds for `path`, a report a sandboxed run left in the run
 * folder holding `root`, so that the receipt never opens a path the run could write, where a process the run left behind
 * can put a link or a FIFO at any time. A report read as a regular file there (readChildBytes) is copied to `retained()`,
 * a path Harvey owns, which the receipt binds. A report refused for its size is not read: `retained()` holds Harvey's note
 * of the refusal instead, so the receipt records no artifact failure and M8's row keeps the size reason (431-R3-2). Any
 * other report (absent, a folder, a link, a FIFO) is named at its declared path with its failure, which the receipt
 * records without opening it.
 */
export function retainedChildReport(root: string, path: string, retained: () => string, maxBytes = childFileByteLimit()): ChildReportArtifact {
  let bytes: Buffer;
  try {
    bytes = readChildBytes(root, path, maxBytes);
  } catch (error) {
    if (error instanceof RefusedTargetFileError && error.limit !== undefined) {
      bytes = Buffer.from(`${JSON.stringify({ notRetained: childFileRefusal(error, "The report this run left in its run folder", "") })}\n`);
    } else {
      try {
        return { role: "report", path, unread: lstatSync(path).isDirectory() ? { reason: "unreadable", errorCode: "EISDIR" } : { reason: "unreadable" } };
      } catch {
        return { role: "report", path, unread: { reason: "missing", errorCode: "ENOENT" } };
      }
    }
  }
  const destination = retained();
  mkdirSync(dirname(destination), { recursive: true });
  writeFileSync(destination, bytes);
  return { role: "report", path: destination };
}

/**
 * Writes `data` at `path` inside a folder a sandboxed child could write (431-S1-1): into a new file beside it, then renamed
 * over it, so a link the child left at `path` is replaced, never followed. 431-S2-1: refused unless a recorded run folder
 * holds `root` and is still that folder, and the folder holding `path` is inside it.
 *
 * GitLab #2510: a process the client's code left running can swap that folder for a link at any moment, between the check
 * and the write or the rename too. So this process steps into the folder first, checks the folder it is then in (the
 * system's own answer for `.`, not the path's), and names both files relative to it: a later swap of the path changes
 * nothing. MEASURED 2026-12-30 (macOS 27), folder swapped between two steps: written by path, the temporary file landed
 * outside; with the temporary file at the run folder's own path instead, the rename replaced a file outside. The step is
 * synchronous, so nothing else in this process runs in that folder.
 */
export function replaceChildFile(root: string, path: string, data: string | Buffer): void {
  const holder = holdingRunFolder(root);
  if (holder === undefined) throw new RefusedTargetFileError("not written: it is not inside a run folder Harvey recorded");
  checkRunFolder(holder);
  if (!within(root, path)) throw new RefusedTargetFileError("not written: it is not inside the run folder");
  const temporary = `.harvey-${randomUUID()}.tmp`;
  const back = process.cwd();
  process.chdir(dirname(path));
  try {
    if (!within(holder, realpathSync.native("."))) throw new RefusedTargetFileError("not written: its folder no longer resolves inside the run folder");
    try {
      writeFileSync(temporary, data, { flag: "wx" });
      renameSync(temporary, basename(path));
    } catch (error) {
      rmSync(temporary, { force: true });
      throw error;
    }
  } finally {
    process.chdir(back);
  }
}

/**
 * 431-R2-1: what Stryker itself reads from the folder it runs in, so the copy Harvey stages for it holds what a run in
 * place would have had, declared build output (dist/, a TypeScript outDir) included. Mirrors @stryker-mutator/core 9.6.1
 * (read 2026-12-03): dist/src/fs/project-reader.js leaves out ALWAYS_IGNORE, then the config's tempDirName,
 * incrementalFile, htmlReporter.fileName and jsonReporter.fileName, then its ignorePatterns, matched entry by entry with
 * its own minimatch (dot, flipNegate, nocase; a folder also matches its trailing-slash forms and, for a `!` rule, a
 * partial match), a left-out folder not entered; dist/src/config/options-validator.js turns a deprecated `files` list into
 * `["**", "!<file>", ...]` ahead of ignorePatterns. The defaults are the installed schema's. The matcher is the one that
 * Stryker core resolves, so a pattern means here what it means to Stryker. `config` is the configuration Stryker would
 * read in place (before Harvey redirects its outputs).
 */
const STRYKER_ALWAYS_IGNORE = ["node_modules", ".git", "*.tsbuildinfo", "/stryker.log", ".next", ".nuxt", ".svelte-kit"];

interface StrykerRule { negate: boolean; match(path: string, partial?: boolean): boolean }

export function strykerProjectInclude(root: string, config: Record<string, unknown> | undefined): (relativePath: string) => boolean {
  const core = createRequire(import.meta.url).resolve("@stryker-mutator/core/package.json");
  const { Minimatch } = createRequire(core)("minimatch") as { Minimatch: new (pattern: string, options: Record<string, boolean>) => StrykerRule };
  const text = (value: unknown, fallback: string): string => (typeof value === "string" ? value : fallback);
  const reporter = (key: string, fallback: string): string => text((config?.[key] as { fileName?: unknown } | undefined)?.fileName, fallback);
  const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : []);
  const files = Array.isArray(config?.files) ? ["**", ...strings(config.files).map((file) => (file.startsWith("!") ? file.slice(1) : `!${file}`))] : [];
  const patterns = [
    ...STRYKER_ALWAYS_IGNORE,
    text(config?.tempDirName, ".stryker-tmp"),
    text(config?.incrementalFile, "reports/stryker-incremental.json"),
    reporter("htmlReporter", "reports/mutation/mutation.html"),
    reporter("jsonReporter", "reports/mutation/mutation.json"),
    ...files,
    ...strings(config?.ignorePatterns),
  ];
  const rules = patterns.map((pattern) => new Minimatch(pattern, { dot: true, flipNegate: true, nocase: true }));
  const matchesFile = (name: string, path: string, rule: StrykerRule): boolean => rule.match(name) || rule.match(path) || rule.match(`/${path}`);
  const matchesFolder = (name: string, path: string, rule: StrykerRule): boolean =>
    matchesFile(name, path, rule) || rule.match(`/${path}/`) || rule.match(`${path}/`) || (rule.negate && (rule.match(`/${path}`, true) || rule.match(path, true)));
  return (relativePath) => {
    if (relativePath === "") return true;
    const folder = kindOf(join(root, relativePath)) === "folder";
    const name = basename(relativePath);
    let included = true;
    for (const rule of rules) {
      if (rule.negate !== included && (folder ? matchesFolder(name, relativePath, rule) : matchesFile(name, relativePath, rule))) included = rule.negate;
    }
    return included;
  };
}

// The installed schema's default `mutate`, without its negation.
const STRYKER_DEFAULT_MUTATE = "{src,lib}/**/!(*.+(s|S)pec|*.+(t|T)est).+(cjs|mjs|js|ts|mts|cts|jsx|tsx|html|vue|svelte)";

/**
 * GitLab #4259: whether a run of `config` in `root` may mutate the file at `relativePath`. A `!` rule is not applied and a
 * line range counts as its whole file, so the answer errs towards yes.
 */
export function strykerMutates(root: string, config: Record<string, unknown> | undefined): (relativePath: string) => boolean {
  const core = createRequire(import.meta.url).resolve("@stryker-mutator/core/package.json");
  const { Minimatch } = createRequire(core)("minimatch") as { Minimatch: new (pattern: string, options: Record<string, boolean>) => StrykerRule };
  const declared = Array.isArray(config?.mutate) ? config.mutate.filter((entry): entry is string => typeof entry === "string") : [STRYKER_DEFAULT_MUTATE];
  const rules = declared.filter((entry) => !entry.startsWith("!")).map((entry) => {
    const file = entry.replace(/:\d+(?::\d+)?-\d+(?::\d+)?$/, "");
    const pattern = isAbsolute(file) ? relative(root, file) : file.replace(/^(?:\.\/)+/, "");
    return { pattern, rule: new Minimatch(pattern, { dot: true }) };
  });
  // The literal comparison covers a path that holds pattern characters, such as a `[id]` route folder.
  return (path) => rules.some(({ pattern, rule }) => pattern === path || rule.match(path));
}

/** GitLab #4259: the folder links the copy Stryker ran in does not hold, named from the folder Stryker ran in. */
export function folderLinksLeftOutNote(links: readonly { path: string; why: string }[]): string {
  const named = links.slice(0, 5).map(({ path, why }) => `${printedPath(path)} (${why === "mutated" ? "it leads to source the run mutates, and a second copy of that source would not be mutated" : "the folder links hold more files than Harvey copies in their place"})`).join(", ");
  return `Stryker cannot copy a folder link, and the copy it ran in does not hold ${links.length === 1 ? "this one" : "these"}, so a test that imports through ${links.length === 1 ? "it" : "them"} cannot load there: ${named}${links.length > 5 ? `, and ${links.length - 5} more` : ""}.`;
}

/**
 * GitLab #2521 (item 4): the version of the Stryker core whose file rules strykerProjectInclude applies: Harvey's own (a dev
 * dependency of Harvey), not the client's installed Stryker, which the M8 record names beside it.
 */
export function strykerRulesVersion(): string {
  const manifest = createRequire(import.meta.url)("@stryker-mutator/core/package.json") as { version?: unknown };
  return typeof manifest.version === "string" ? manifest.version : "unknown";
}

/**
 * 431-R1-1: every node_modules folder of `source` (its own and its packages', never one inside another node_modules or a
 * link), mirrored into the same place in `copy` by mirrorNodeModules, which leaves tool caches out. A runner that writes a
 * cache or a bundled config next to its packages then writes into the copy's mirror, not through a link into the
 * client's node_modules. Every link is judged against `source` itself (mirrorNodeModules `workspace`, 448-R2-1). GitLab
 * #3313: judged per folder, a root link to a member with a node_modules of its own made the member's mirror lead into the
 * client's own folder. Returns the links the copy could not stage (mirrorNodeModules `unresolvedWorkspacePkgs`), each by its
 * path from `source`, for the caller to disclose. `also` is the stub check's and Stryker's (GitLab #3307, #3313): see the
 * walk. GitLab #2450: `mirrored` collects each node_modules folder of `source` it mirrored, the folders the mirror's links
 * lead into.
 */
export function mirrorEveryNodeModules(source: string, copy: string, mirrored: string[] = [], also: { linked?: boolean; unreadable?: (folder: string) => void; outside?: (folder: string) => void } = {}): string[] {
  const unresolved: string[] = [];
  // 239-R1-4: a folder the auditor may not list holds nothing to mirror; the copy step has already recorded it as unread.
  const list = (dir: string): ReturnType<typeof readEntriesSafe>["entries"] => {
    try {
      return readEntriesSafe(dir).entries;
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return [];
    }
  };
  let trees: string[] | undefined;
  const opened = (): string[] => (trees ??= suiteReadAccess([source]).readTrees);
  const walk = (rel: string): void => {
    // 260-R1-1, 260-R1-2: a folder the copy left out is neither entered nor mirrored. Nothing in the copy reaches a link
    // inside it, and a mirror there would give the folder a place in the copy, so a link to it would read as staged. The
    // source copy makes a folder for every one it took, an empty one too, so a missing folder is one it left out.
    if (rel !== "" && !existsSync(join(copy, rel))) return;
    for (const entry of list(join(source, rel))) {
      // 239-R1-3, 239-R2-2: with `also.linked`, a node_modules that is a link to a folder, the root's or a member's, is
      // mirrored like a real one (mirrorNodeModules reads through it); it is never descended into.
      let linkedModules = also.linked === true && entry.name === "node_modules" && entry.isLink === true;
      // 239-S3-1, 239-R4-1: with `also.outside` (the caller's suite runs sandboxed), a link whose real path the suite's
      // sandbox does not open is never listed: this process is not sandboxed, and its mirror would show the suite the
      // names in a folder closed to it. It is handed to `also.outside` and left out. A link into what the sandbox opens
      // (the target, or the node_modules of a folder above it) is mirrored, and so is every link when the caller passes
      // no `outside`. GitLab #3317: the root's link is held to the same rule; the sandboxed run is then refused with its
      // reason before any suite starts (packagesOutsideAccess).
      // 239-S4-1, 239-S5-1: the link is judged by the operating system's own answer (opensInside), which is the folder a
      // listing would read, and one that does not resolve is judged outside.
      if (linkedModules && also.outside !== undefined && !opensInside(opened(), entry.path)) {
        also.outside(entry.path);
        linkedModules = false;
      }
      if (entry.name === ".git" || (kindOf(entry.path) !== "folder" && !linkedModules)) continue;
      if (entry.name === "node_modules") {
        mirrored.push(entry.path);
        let mirror: ReturnType<typeof mirrorNodeModules>;
        try {
          mirror = mirrorNodeModules(join(source, rel), join(copy, rel), { source, copy }, also.unreadable);
        } catch (error) {
          // 239-R2-3: a node_modules, or a scope folder in it, the auditor may not list. The source copy leaves
          // node_modules out and so never records it; the caller that passes `also.unreadable` records it here.
          if (also.unreadable === undefined || !isUnreadablePathError(error)) throw error;
          also.unreadable(entry.path);
          continue;
        }
        // 239-S1-3: a member's link can be unresolved too, and the caller must hear of it.
        unresolved.push(...mirror.unresolvedWorkspacePkgs.map((pkg) => join(rel, "node_modules", pkg)));
      } else walk(rel === "" ? entry.name : join(rel, entry.name));
    }
  };
  walk("");
  return unresolved;
}

/**
 * GitLab #2448 (431-S1-2, operator ruling 2026-12-02), the one place Stryker's network is decided. Stryker core's logging
 * server listens on a random port on every interface (`server.listen()` with no port, logging-server.js in 9.6.1) and its
 * worker processes connect back to it on localhost, so the run needs a socket. It gets one localhost port Harvey chose
 * (`logging-port`: openStrykerLoggingSocket and STRYKER_LOGGING_PRELOAD hold the server to it), or the whole loopback
 * interface only when the operator sets HARVEY_CLIENT_SANDBOX_LOOPBACK=1. Never all of loopback by default.
 */
export function strykerNetwork(parent: Readonly<Record<string, string | undefined>> = process.env): "loopback" | "logging-port" {
  return parent.HARVEY_CLIENT_SANDBOX_LOOPBACK === "1" ? "loopback" : "logging-port";
}

/** M8's partial reason when Harvey could not open the port it holds Stryker's logging server to. */
export const STRYKER_PORT_REFUSAL = "Stryker was not run: Harvey's client-code sandbox opens to Stryker only one local port, which Harvey chooses and holds Stryker's logging server to, and that port could not be opened on this machine. Mutation testing was therefore not assessed. Provenance: MEASURED, Harvey's attempt to listen on a local port before the run. Falsifier: rerun M8 once a local port can be opened, or with HARVEY_CLIENT_SANDBOX_LOOPBACK=1, which opens the whole loopback interface to the client's tests";

/**
 * 431-R2-2: whether Stryker's logging server did not take the port Harvey held for it. Decided from the preload's own
 * line (STRYKER_PORT_HELD_MARKER with this run's `token`): absent, and the one-port rule refused a listen (`listen EPERM`),
 * the port was not held. With the line present, a refused listen is the client's own test opening a server, which the
 * dry-run path reports.
 */
export function strykerPortNotHeld(output: string, token: string): boolean {
  return !output.includes(`${STRYKER_PORT_HELD_MARKER} ${token}`) && /\blisten EPERM\b/.test(output);
}

/** M8's partial reason when Stryker's logging server did not take the port Harvey held for it (the preload did not apply). */
export const STRYKER_PORT_NOT_HELD = "Stryker did not run to completion: its logging server did not listen on the one local port Harvey's client-code sandbox opens to it (the sandbox refused the listen with EPERM), which happens when Stryker starts its logging server in a way Harvey's preload does not recognise, for example an unfamiliar Stryker version or a launcher that starts Stryker from another Node process. Mutation testing was therefore not assessed. Provenance: MEASURED, Stryker's own output. Falsifier: rerun M8 with HARVEY_CLIENT_SANDBOX_LOOPBACK=1, which opens the whole loopback interface to the client's tests; a run that completes there was stopped by the port rule";

/**
 * Loaded with `--require` (through NODE_OPTIONS) into the first Node process the Stryker command starts, which is Stryker
 * itself. It patches net.Server.prototype.listen once: the first listen() called with no port (Stryker's logging server)
 * listens on the socket Harvey passes as file descriptor 3 instead of a random port, and every later call is untouched.
 * It takes its own --require out of process.env.NODE_OPTIONS when it loads, so Stryker's worker processes (forked with
 * their own execArgv and a copy of process.env) and the client's test processes never load it.
 *
 * 431-R2-2: once that server is listening on Harvey's socket, it writes STRYKER_PORT_HELD_MARKER and the run's token
 * (HARVEY_STRYKER_PRELOAD_TOKEN, which it removes from the environment like its flag, so no test sees it) to Stryker's
 * stderr. That line is the positive signal that the port was held (strykerPortNotHeld).
 */
export const STRYKER_PORT_HELD_MARKER = "harvey-stryker-logging-port-held";

export const STRYKER_LOGGING_PRELOAD = [
  "\"use strict\";",
  "// Harvey (GitLab #2448): holds Stryker's logging server to the one localhost port the client-code sandbox opens.",
  "const fs = require(\"node:fs\");",
  "const net = require(\"node:net\");",
  "process.env.NODE_OPTIONS = (process.env.NODE_OPTIONS ?? \"\").split(process.env.HARVEY_STRYKER_PRELOAD_FLAG ?? \"\\0\").join(\"\").trim();",
  "if (process.env.NODE_OPTIONS === \"\") delete process.env.NODE_OPTIONS;",
  "delete process.env.HARVEY_STRYKER_PRELOAD_FLAG;",
  "const token = process.env.HARVEY_STRYKER_PRELOAD_TOKEN ?? \"\";",
  "delete process.env.HARVEY_STRYKER_PRELOAD_TOKEN;",
  "let inherited = false;",
  "try { inherited = fs.fstatSync(3).isSocket(); } catch { inherited = false; }",
  "if (inherited) {",
  "  const listen = net.Server.prototype.listen;",
  "  net.Server.prototype.listen = function (...args) {",
  "    if (args.length > 0 && typeof args[0] !== \"function\") return listen.apply(this, args);",
  "    net.Server.prototype.listen = listen;",
  `    this.once("listening", () => process.stderr.write("${STRYKER_PORT_HELD_MARKER} " + token + "\\n"));`,
  "    return listen.call(this, { fd: 3 }, ...args);",
  "  };",
  "}",
  "",
].join("\n");

/**
 * GitLab #3312: the program that runs the command of Stryker's command test runner (strykerCommandInGroup), so that a
 * mutant which loops for ever is ended with everything it started. Stryker ends a timed-out command with tree-kill, which
 * lists the command's child processes with pgrep. MEASURED 2026-12-22 (Stryker 9.6.1, macOS): the client-code sandbox
 * refuses that listing, so only the outer shell was killed; the looping `node --test` kept running at full CPU and held
 * Stryker's output pipe open, and M8 never ended. This program starts the command in a process group of its own. The
 * group's shell first starts a watchdog that waits on a pipe from this program, and only then becomes the command: when
 * this program ends, by Stryker's SIGKILL too, the pipe closes and the watchdog kills the whole group. The order matters:
 * a kill that landed between the command's start and a watchdog started after it left the command running (seen on a
 * loaded hosted runner, 2026-12-23).
 */
export const STRYKER_COMMAND_FILE = "harvey-stryker-command.cjs";
export const STRYKER_COMMAND_PROGRAM = [
  "\"use strict\";",
  "// Harvey (GitLab #3312): runs the test command of Stryker's command runner in a process group that ends with it.",
  "const { spawn } = require(\"node:child_process\");",
  "delete process.env.HARVEY_STRYKER_COMMAND;",
  "const group = '{ read _ <&3; kill -s KILL 0; } >/dev/null 2>&1 & exec 3<&-; exec /bin/sh -c \"$1\"';",
  "const suite = spawn(\"/bin/sh\", [\"-c\", group, \"sh\", process.argv[2]], { detached: true, stdio: [\"ignore\", \"inherit\", \"inherit\", \"pipe\"] });",
  "suite.on(\"error\", () => process.exit(1));",
  "suite.on(\"exit\", (code) => process.exit(code ?? 1));",
  "",
].join("\n");

/**
 * `config` with its command runner's command run through STRYKER_COMMAND_PROGRAM. The program is named by the variable the
 * Stryker run is given, not by its path, so the configuration two runs are compared by does not change with the run folder.
 * Incremental mode is off whatever the client set (247-R1-1): the command runner reports no coverage, and Stryker then
 * repeats every earlier result on unchanged source, whatever changed in the tests.
 */
export function strykerCommandInGroup(config: Record<string, unknown>): Record<string, unknown> {
  const own = (config.commandRunner ?? {}) as { command?: unknown };
  const command = typeof own.command === "string" ? own.command : "npm test";
  return { ...config, incremental: false, commandRunner: { ...own, command: `node "$HARVEY_STRYKER_COMMAND" '${command.replaceAll("'", "'\\''")}'` } };
}

/**
 * The socket Stryker's logging server is held to: listening on 127.0.0.1 at a port the kernel picks, opened here in
 * Harvey's process and passed to the Stryker command as file descriptor 3. Passing the listening socket, not a port number
 * to bind later, leaves no window in which another process could take the port. Kept open (and unreferenced, so it does
 * not hold the process) until Harvey exits; Harvey's own event loop is blocked while Stryker runs, so only Stryker
 * accepts on it.
 */
let held: { port: number; fd: number } | undefined;
const sockets: Server[] = [];
export async function openStrykerLoggingSocket(): Promise<{ port: number; fd: number } | { refused: string }> {
  if (held) return held;
  const server = createServer((socket) => socket.destroy());
  try {
    await new Promise<void>((done, fail) => {
      server.once("error", fail);
      server.listen(0, "127.0.0.1", () => done());
    });
  } catch {
    return { refused: STRYKER_PORT_REFUSAL };
  }
  const fd = (server as unknown as { _handle?: { fd?: number } })._handle?.fd;
  const address = server.address();
  if (typeof fd !== "number" || fd < 0 || address === null || typeof address === "string") {
    server.close();
    return { refused: STRYKER_PORT_REFUSAL };
  }
  server.unref();
  sockets.push(server);
  held = { port: address.port, fd };
  return held;
}

/**
 * `name` as execvp finds it on `path` (absolute entries only), or undefined. Under the sandbox a program that is not
 * found is sandbox-exec's own failure (exit 71), not the child's ENOENT, so a caller that tells "not installed" apart
 * looks first.
 */
export function findOnPath(name: string, path: string | undefined): string | undefined {
  if (name.includes("/")) return name;
  for (const dir of (path ?? "").split(":")) {
    if (!isAbsolute(dir)) continue;
    const candidate = join(dir, name);
    try {
      accessSync(candidate, constants.X_OK);
      if (statSafe(candidate)?.isFile()) return candidate;
    } catch {
      // Not here.
    }
  }
  return undefined;
}

/** The network a suite run other than Stryker gets: none, or loopback when the operator asks (as for the fix tier). */
export function suiteNetwork(): "none" | "loopback" {
  return process.env.HARVEY_CLIENT_SANDBOX_LOOPBACK === "1" ? "loopback" : "none";
}

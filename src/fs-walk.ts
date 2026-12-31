// The one place in Harvey allowed to call a link-following stat or a directory enumerator. Every
// directory read routes through here.
//
// WHY A BAN AND NOT JUST A HELPER: `statSync(p).isDirectory()` FOLLOWS symlinks and throws on one
// that does not resolve. Committed dangling links are routine in real repos — a link into a
// gitignored file (`.env`), an EE `LICENSE.md` — and #944 fixed exactly this in mutation-scan on
// 2026-07-24, after which src/scan/codebase-size.ts landed a fresh unguarded copy on 2026-07-25,
// one day later. #766 had already extracted `walkSourceFiles` "so a fix/hardening lands once, not
// three times" and it drifted anyway: an extracted helper is an AVAILABILITY, and nothing obliges
// new code to reach for it. What changes here is that the raw primitive is a CONSTRAINT —
// `src/fs-walk.test.ts` fails `pnpm verify` on any banned token (BOUND below) outside this file, over a
// discovery-backed sweep of src/ and tools/. A walker written next month is in scope the day it is
// written, so landing one unguarded takes deleting a gate rather than forgetting a helper.
//
// The crash matters more than a crash usually does: these walkers run near the END of a scan, so
// the throw discards a COMPLETED pass. MEASURED 2026-07-28 over the 15 #899 breadth targets — M1
// went 336→10 (liam), 1625→9 (dub), 1951→0 (cal-diy) after 118–235 s of semgrep, secret and
// dependency work, with `--findings-out` never written.
//
// BOUND (stated because a rule that declares one must say so, #1317). The gate in
// src/fs-walk-guard.ts bans two families of call outside this file:
//   - the link-following stats, `statSync` and `stat`/`fs.promises.stat`: they throw on a link that
//     does not resolve;
//   - the directory enumerators, `readdirSync`, `readdir` (promise and callback) and
//     `opendir`/`opendirSync`: the crash has a shape that never stats at all (a names-only walk
//     keeps the unresolvable link, and the readFileSync after it throws; MEASURED 2026-07-28, six
//     live sites of that shape), and an unbounded listing is the #1375 memory exposure.
// What is NOT banned, and why, is a per-token table in src/fs-walk-guard.ts (UNBANNED), and the
// population each row rests on is RE-DERIVED by src/fs-walk.test.ts on every `pnpm verify`. This
// comment deliberately carries no population figure: the version before it said "none is in the
// tree today" of `await readdir()` while nine live sites existed (MEASURED 2026-10-17, and again
// 2026-10-20 on 8243a389; GitLab #1418).

import { closeSync, constants, type Dirent, fstatSync, lstatSync, openSync, opendirSync, readdirSync, readFileSync, readlinkSync, readSync, realpathSync, statSync, type Stats, type BigIntStats } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export interface SafeDirEntry {
  name: string;
  path: string;
  isDirectory: boolean;
  /** Set only on a link that resolves to a folder: the entry the walkers below must not descend without WalkedFolders. */
  isLink?: true;
}

interface SafeLstatDirEntry extends SafeDirEntry {
  isFile: boolean;
  isSymbolicLink: boolean;
  size: number;
}

// The per-directory enumeration bound (#1375), independent of every traversal or alias budget. Those
// budgets count entries as they are VISITED, which is after a directory's whole listing has been
// allocated, so a single very wide directory cost unbounded memory before any budget could fire.
// MEASURED 2026-10-20: the widest directory across 91,940 directories in six real trees (ATC, AoP,
// Errin, this repo with node_modules, ~/.cache/harvey, ~/.cache/harvey-corpus-mirror) holds 3,928
// entries (lucide-react's icon directory). This default is 25x that, and below both readiness
// traversal budgets (200,000 and 250,000), so it is the limit a single wide directory trips first.
export const DIRECTORY_ENTRY_LIMIT = 100_000;

/**
 * Names in `dir`, read incrementally and stopped when the (limit+1)th name arrives: the bound is
 * applied BEFORE the listing exists, where `readdirSync(dir).length > limit` applies it after. Nothing is
 * statted, so a dangling link is still a name here (no-follow, and visible to the caller). Returned
 * in UTF-8 byte order, the order libuv's `readdirSync` returns: `opendir` yields filesystem order
 * (hash order on APFS, MEASURED 2026-10-20) and an admitted population must not depend on it.
 */
export function readNamesBounded(dir: string, limit: number, exceeded: () => Error): string[] {
  const handle = opendirSync(dir);
  const names: string[] = [];
  try {
    for (let entry = handle.readSync(); entry !== null; entry = handle.readSync()) {
      if (names.length >= limit) throw exceeded();
      names.push(entry.name);
    }
  } finally {
    handle.closeSync();
  }
  return names.map((name) => ({ name, key: Buffer.from(name) })).sort((a, b) => Buffer.compare(a.key, b.key)).map(({ name }) => name);
}

/** A directory entry whose name is not valid UTF-8, with the name as it reads (U+FFFD for each byte that does not decode). */
export interface UndecodableEntry {
  name: string;
  isDirectory: boolean;
}

interface ListedEntry {
  name: string;
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
}

/**
 * A directory's entries. `undecodable` (GitLab #3740): a name whose bytes are not valid UTF-8 (Linux allows any byte but `/` and
 * NUL) reads as a string that names no entry, or names a sibling whose name holds a real U+FFFD. Without the list such an entry
 * is returned as it reads, as before. With it, the entry goes to the list and not to the result, for the caller to disclose.
 */
function listEntries(dir: string, undecodable?: UndecodableEntry[]): ListedEntry[] {
  if (undecodable === undefined) return readdirSync(dir, { withFileTypes: true });
  const listed: ListedEntry[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true, encoding: "buffer" })) {
    const name = entry.name.toString("utf8");
    if (Buffer.from(name, "utf8").equals(entry.name)) listed.push({ name, isDirectory: () => entry.isDirectory(), isSymbolicLink: () => entry.isSymbolicLink() });
    else undecodable.push({ name, isDirectory: entry.isDirectory() });
  }
  return listed;
}

/** Read directory entries without following links, for transport/shape validation. `undecodable`: see listEntries. */
export function readEntriesLstatSafe(dir: string, undecodable?: UndecodableEntry[]): SafeLstatDirEntry[] {
  return listEntries(dir, undecodable).map((entry) => {
    const path = join(dir, entry.name);
    const stat = lstatSync(path);
    return {
      name: entry.name,
      path,
      isDirectory: stat.isDirectory(),
      isFile: stat.isFile(),
      isSymbolicLink: stat.isSymbolicLink(),
      size: stat.size,
    };
  });
}

/** readEntriesLstatSafe with each name as its bytes: a name that is not UTF-8 decodes to another file's name, or to none (390-S2-1). */
export function readByteEntriesSafe(dir: Buffer): { name: Buffer; isDirectory: boolean; isSymbolicLink: boolean }[] {
  return readdirSync(dir, { encoding: "buffer" }).map((name) => {
    const stat = lstatSync(Buffer.concat([dir, Buffer.from(sep), name]));
    return { name, isDirectory: stat.isDirectory(), isSymbolicLink: stat.isSymbolicLink() };
  });
}

// MEASURED 2026-07-28 (node 24, darwin) against the three ways a committed link fails to resolve:
// a link to a missing path throws ENOENT, a link THROUGH a non-directory throws ENOTDIR, and a link
// cycle throws ELOOP. `{ throwIfNoEntry: false }` absorbs the first two and returns undefined; it
// does NOT absorb ELOOP, which is why the explicit catch is here — the `existsSync` guard this
// replaces (#944, a91c2f9) survived all three, and a straight port to `throwIfNoEntry` alone would
// have quietly narrowed it. Anything else (EACCES on an unreadable tree) still throws: swallowing
// that would turn a permissions problem into a silently unscanned file, which is the inversion the
// disclosure-row family exists to prevent.
export function statSafe(path: string | Buffer): Stats | undefined {
  try {
    return statSync(path, { throwIfNoEntry: false });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ELOOP") return undefined;
    throw err;
  }
}

// GitLab#4079: a repository under 1 MB can hold links whose targets are chains of thousands of path steps, and every system
// call that follows one walks the whole chain again (Node's realpath, about the square of it). A link is followed only when
// the whole chain is short; a longer one is left unfollowed by every walk, and named. A real link takes a handful of steps.
export const LINK_STEP_LIMIT = 256;
// The kernel's own limit on the links in one resolution: past it the stat fails with ELOOP, so the chain names nothing.
const LINK_HOP_LIMIT = 40;
export const COSTLY_LINK_REASON = `its link chain is longer than ${LINK_STEP_LIMIT} path steps, the most Harvey follows, so nothing was read through it`;

/**
 * Whether `path` is a symbolic link whose chain takes more than LINK_STEP_LIMIT path steps to follow: every step of every
 * target on the way, links inside a target included. Answered with lstat and readlink alone, at most that many of each, and
 * a first target longer than the limit answers after one read. A chain that fails part-way is as short as it got. Only the
 * last name of `path` is judged: a walk never goes below a link it did not follow. Names are held as bytes (latin1).
 * For a path that client text names, step by step, use namedThroughCostlyLink.
 */
export function isCostlyLink(path: string | Buffer, judge?: LinkJudge): boolean {
  const at = Buffer.from(path).toString("latin1");
  try {
    if (judge !== undefined) return judgedLink(at, lstatSync(Buffer.from(at, "latin1"), { bigint: true }), judge);
    return lstatSync(Buffer.from(at, "latin1")).isSymbolicLink() && costlyChain(at);
  } catch {
    // The call that follows fails the same way, and reports it.
    return false;
  }
}

// `own` is the lstat of `at` (latin1). A link with one name is one link in one folder, so its verdict holds for as long as
// the judge does.
function judgedLink(at: string, own: BigIntStats, judge: LinkJudge): boolean {
  if (!own.isSymbolicLink()) return false;
  const key = own.nlink === 1n ? `${own.dev}:${own.ino}` : undefined;
  const known = key === undefined ? undefined : judge.links.get(key);
  if (known !== undefined) return known;
  const costly = costlyChain(at);
  if (key !== undefined) judge.links.set(key, costly);
  return costly;
}

// Whether following the link `at` (latin1) passes the limit.
function costlyChain(at: string): boolean {
  const call = (name: string): Buffer => Buffer.from(name, "latin1");
  let link = at;
  let folder = dirname(at);
  let folderIsReal = false;
  let steps = 0;
  const pending: string[] = [];
  try {
    for (let hops = 1; hops <= LINK_HOP_LIMIT; hops++) {
      const target = readlinkSync(call(link), { encoding: "buffer" }).toString("latin1");
      const parts = target.split("/");
      steps += parts.length;
      if (steps > LINK_STEP_LIMIT) return true;
      pending.push(...parts.reverse());
      if (isAbsolute(target)) {
        folder = sep;
        folderIsReal = true;
      }
      let next: string | undefined;
      while (next === undefined) {
        const part = pending.pop();
        if (part === undefined) return false;
        if (part === "" || part === ".") continue;
        if (part === "..") {
          // `..` leaves the real folder, not the spelling the caller reached it by.
          if (!folderIsReal) folder = realpathSync.native(call(folder), { encoding: "buffer" }).toString("latin1");
          folderIsReal = true;
          folder = dirname(folder);
          continue;
        }
        const child = join(folder, part);
        // Past PATH_MAX lstat answers nothing, and the system would still follow what is there.
        if (child.length >= 4096) return true;
        if (lstatSync(call(child)).isSymbolicLink()) next = child;
        else folder = child;
      }
      link = next;
    }
    return false;
  } catch {
    return false;
  }
}

/** What one piece of work has already judged: links by identity, and path prefixes by spelling. Never kept beyond that work. */
export interface LinkJudge {
  readonly links: Map<string, boolean>;
  readonly steps: Map<string, "plain" | "absent" | "costly">;
}
export const linkJudge = (): LinkJudge => ({ links: new Map(), steps: new Map() });

/**
 * The first step of `rel` below `root` that is a link too long to follow, or undefined. It stops at the first step the
 * system answers nothing for, since nothing can be followed past it, so a long name that is not there costs one look.
 */
function costlyStepOf(root: string, rel: string, judge: LinkJudge): string | undefined {
  const base = root.endsWith(sep) ? root : `${root}${sep}`;
  for (let from = 0; ;) {
    const slash = rel.indexOf(sep, from);
    const end = slash === -1 ? rel.length : slash;
    const prefix = `${base}${rel.slice(0, end)}`;
    let known = judge.steps.get(prefix);
    if (known === undefined) {
      try {
        // Looked at as bytes, as every look of this judge is.
        const at = Buffer.from(prefix);
        known = judgedLink(at.toString("latin1"), lstatSync(at, { bigint: true }), judge) ? "costly" : "plain";
      } catch {
        known = "absent";
      }
      judge.steps.set(prefix, known);
    }
    if (known === "costly") return prefix;
    if (known === "absent" || slash === -1) return undefined;
    from = slash + 1;
  }
}

/** Whether `path`, as the system would be handed it, runs through or ends at a link too long to follow. */
export function namedThroughCostlyLink(root: string, path: string, judge: LinkJudge = linkJudge()): boolean {
  const base = root.endsWith(sep) ? root : `${root}${sep}`;
  // Sliced, not `relative()`: that drops a link written before a `..`. Outside the root only the last name is judged.
  return path.startsWith(base) ? costlyStepOf(root, path.slice(base.length), judge) !== undefined : isCostlyLink(path, judge);
}

/** EACCES or EPERM: the operating system refused the process access (GitLab #1800, #2152). */
function isPermissionError(error: unknown): boolean {
  return ["EACCES", "EPERM"].includes((error as NodeJS.ErrnoException).code ?? "");
}

/**
 * A path the audit does not get to read: refused (isPermissionError), or longer than the system allows (ENAMETOOLONG, past 1024
 * bytes on macOS). A tree walk records either one and goes on (GitLab #3379).
 */
export function isUnreadablePathError(error: unknown): boolean {
  return isPermissionError(error) || (error as NodeJS.ErrnoException).code === "ENAMETOOLONG";
}

/** Whether the system refuses `path` itself for its length. */
export function pathIsTooLong(path: string): boolean {
  try {
    lstatSync(path);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENAMETOOLONG";
  }
}

/**
 * Its message names no path: a caller names the file target-relative, and the message can reach client text (GitLab
 * !335 335-S1-1). src/client-path-text.ts builds that text for this and for every other read failure.
 */
export class RefusedTargetFileError extends Error {
  /**
   * Set only when the file was refused for its size alone (431-R3-2): the bound it crossed. A field, not a subclass: the
   * environment census reads this file's top level, and its grammar admits a class that extends Error directly.
   */
  limit?: number;
  /**
   * Why a read was refused, for a reader that words the three apart. A reader asks this field, never the message: it leads
   * out of the root (or nothing says where), it is not a regular file, or its link chain is too long to follow.
   */
  kind?: "outside" | "not-regular" | "costly";
}

/**
 * Text of `path`, read only if it is a regular file whose real path is inside `root` (GitLab #2174). The path is checked
 * before it is opened, so a special file is not opened at all (GitLab #4036), and again on the descriptor: the real path is
 * opened without following a link (O_NOFOLLOW), without blocking (O_NONBLOCK, so a FIFO swapped in between the two checks
 * returns at once), and the open descriptor must be a regular file. A link that
 * resolves outside `root`, a FIFO, socket or device, or a file swapped for any of them after an earlier check,
 * throws RefusedTargetFileError; an absent or unreadable file throws its own error, as readFileSync does.
 */
export function readFileInside(root: string, path: string): string {
  return readBytesInside(root, path).toString("utf8");
}

/**
 * Text of a file a tool's own report names (GitLab #2438, 414-S2-1), or undefined. The report is the audited project's
 * to write, so `relPath` is joined to `root` and judged there the way every other check on that file is: an absolute
 * path, a path that resolves outside `root`, anything that is not a regular file (a FIFO is not opened) and a file
 * larger than `limit` bytes all give undefined, as does a file that fails to open.
 */
export function readCitedTextInside(root: string, relPath: string, limit: number): string | undefined {
  if (isAbsolute(relPath)) return undefined;
  const path = resolve(root, relPath);
  try {
    const info = statSafe(path);
    if (!info?.isFile() || info.size > limit) return undefined;
    return readFileInside(root, path);
  } catch {
    return undefined;
  }
}

/**
 * readCitedTextInside over several files, keeping the reason each one left out was not read (GitLab #2146, PR 47 review
 * 47-R2-1: the Prisma schemas the M4 tenant-key check reads, so a schema it ran without is disclosed): not a regular file,
 * larger than `limit` bytes, a link that resolves outside `root`, or not permitted.
 */
export function readTextsInside(root: string, relPaths: readonly string[], limit: number): { texts: string[]; skipped: { path: string; reason: string }[] } {
  const texts: string[] = [];
  const skipped: { path: string; reason: string }[] = [];
  for (const path of relPaths) {
    const text = readCitedTextInside(root, path, limit);
    if (text !== undefined) texts.push(text);
    else skipped.push({ path, reason: unreadTextReason(root, path, limit) });
  }
  return { texts, skipped };
}

function unreadTextReason(root: string, relPath: string, limit: number): string {
  try {
    const path = resolve(root, relPath);
    const info = statSafe(path);
    if (!info?.isFile()) return "it is not a regular file";
    if (info.size > limit) return `it is larger than the ${limit / (1024 * 1024)} MiB bound`;
    const inside = relative(realpathSync.native(root), realpathSync.native(path));
    if (inside === ".." || inside.startsWith(`..${sep}`) || isAbsolute(inside)) return "it is a link that resolves outside the target";
  } catch {
    // A stat or realpath the operating system refused: the same answer as the read.
  }
  return "the audit could not read it";
}

/**
 * Whether a failed real-path call on `path` leaves open where it leads, so a containment check treats it as leaving the
 * tree. A missing path, a loop, a refused permission and a path that is itself too long open nothing through it.
 */
export function realPathUnanswered(error: unknown, path: string): boolean {
  return !["ENOENT", "ENOTDIR", "ELOOP", "EACCES", "EPERM"].includes((error as NodeJS.ErrnoException).code ?? "") && !pathIsTooLong(path);
}

// GitLab #3428: the client settings files Harvey reads whole and then splits or parses. Splitting a very large one aborts
// the process, which no catch handles, so every reader here refuses these names above the bound.
export const SETTINGS_FILE_BYTE_LIMIT = 1024 * 1024;
const SETTINGS_FILES: ReadonlySet<string> = new Set([".npmrc", "pnpm-workspace.yaml"]);

export const isSettingsFile = (path: string): boolean => SETTINGS_FILES.has(basename(path).toLowerCase());

const settingsBound = (path: string): number | undefined => (isSettingsFile(path) ? SETTINGS_FILE_BYTE_LIMIT : undefined);

// Whether the real path `real` is outside the folder whose real path is `realRoot`.
function leavesRoot(realRoot: string, real: string): boolean {
  const rel = relative(realRoot, real);
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

/**
 * readFileInside's bytes, for a caller that hashes them. GitLab #3324: `native`, the system's own resolution, because on a
 * link pair such as `hop -> ../x/y`, `k -> hop/../k` in the client's tree Node's resolver never returns.
 */
export function readBytesInside(root: string, path: string, maxBytes = settingsBound(path)): Buffer {
  const realRoot = realpathSync.native(root);
  const outside = (): RefusedTargetFileError => Object.assign(new RefusedTargetFileError("not read: it resolves outside the scanned target"), { kind: "outside" as const });
  if (namedThroughCostlyLink(root, path)) throw Object.assign(new RefusedTargetFileError(`not read: ${COSTLY_LINK_REASON}`), { kind: "costly" as const });
  let real: string;
  try {
    real = realpathSync.native(path);
  } catch (error) {
    if (realPathUnanswered(error, path)) throw outside();
    throw error;
  }
  if (leavesRoot(realRoot, real)) throw outside();
  return readOpenedRegularFile(real, constants.O_NOFOLLOW, maxBytes);
}

/**
 * Text of `path` if what it opens is a regular file, for a reader with no single root to hold it to (the source
 * inventory also reads the package.json files above a workspace member). Opened without blocking, so a FIFO throws
 * RefusedTargetFileError instead of hanging the read (GitLab #2174).
 */
export function readRegularFileText(path: string): string {
  return readRegularFileBytes(path).toString("utf8");
}

/** For a hash of whatever the tree holds: no settings bound, so a large settings file is hashed, not refused (GitLab #4000). */
export const readAnySizeRegularFileBytes = (path: string): Buffer => readOpenedRegularFile(path, 0);

/** readRegularFileText's bytes, for a caller that decodes them itself. */
export function readRegularFileBytes(path: string): Buffer {
  return readOpenedRegularFile(path, 0, settingsBound(path));
}

const NOT_REGULAR = "not read: it is not a regular file (a FIFO, socket or device)";

/**
 * A FIFO, socket or device, or a link to one (GitLab #4000): an open by name can wait on it for ever, so a walk sets it aside.
 * A link too long to follow (GitLab#4079) is answered the same way: what it leads to was not asked, so it is not to be opened.
 */
export function isSpecialFile(path: string): boolean {
  if (isCostlyLink(path)) return true;
  let info: Stats | undefined;
  try {
    info = statSafe(path);
  } catch (error) {
    // A link whose target may not be reached: the read's own refusal names it.
    if (!isUnreadablePathError(error)) throw error;
  }
  return info !== undefined && !info.isFile() && !info.isDirectory();
}

/**
 * GitLab #4000: Node's resolver reads package.json files itself and waits for ever on a FIFO. The first one that is not a
 * regular file among those it may read to resolve the package `name` from `fromDir`: the folder's package scope, as far
 * as the first package.json that is a regular file, and `node_modules/<name>` in every folder up to the root. Node goes
 * past a nearer entry that gives it no package (a folder of that name, no entry point), so none ends that half early;
 * refusing a lookup Node would have settled sooner is the safe direction.
 */
export function specialManifestOnLookup(fromDir: string, name: string): string | undefined {
  let scope = false;
  for (let dir = resolve(fromDir); ; dir = dirname(dir)) {
    const own = join(dir, "package.json"), installed = join(dir, "node_modules", name, "package.json");
    if (!scope && isSpecialFile(own)) return own;
    // Where `installed` is a folder, a request for that subpath makes Node read the package.json inside it.
    for (const manifest of [installed, join(installed, "package.json")]) if (isSpecialFile(manifest)) return manifest;
    scope ||= isRegularFile(own);
    if (dirname(dir) === dir) return undefined;
  }
}

function isRegularFile(path: string): boolean {
  try {
    return statSafe(path)?.isFile() === true;
  } catch (error) {
    if (!isUnreadablePathError(error)) throw error;
    return false;
  }
}

/**
 * A manifest the lookup for the package `name` refused, as a row names it: its path under `root`, held against the real
 * path of `root` too because Node answers with real paths. Outside it, `above`, and no folder name read from the disk is
 * kept (GitLab #4041): `node_modules/<name>/package.json` for the package asked for, else (a scope manifest) `package.json`.
 */
export function manifestUnder(root: string, manifest: string, name: string): { path: string; above: boolean; longLink?: true } {
  const longLink = isCostlyLink(manifest) ? { longLink: true as const } : {};
  const under = (from: string, to: string): string | undefined => {
    const named = relative(from, to).split(sep).join("/");
    return named === ".." || named.startsWith("../") || isAbsolute(named) ? undefined : named;
  };
  const real = (path: string): string => {
    try {
      return realpathSync.native(path);
    } catch {
      return path;
    }
  };
  const inside = under(root, manifest) ?? under(real(root), manifest) ?? under(real(root), join(real(dirname(manifest)), basename(manifest)));
  if (inside !== undefined) return { path: inside, above: false, ...longLink };
  const asked = join("node_modules", name, "package.json");
  const installed = [asked, join(asked, "package.json")].some((end) => manifest.endsWith(`${sep}${end}`));
  return { path: installed ? asked.split(sep).join("/") : "package.json", above: true, ...longLink };
}

const notRegular = (): RefusedTargetFileError => Object.assign(new RefusedTargetFileError(NOT_REGULAR), { kind: "not-regular" as const });

// `maxBytes`: a file larger than this is refused, counted as it is read too, so one that grows while it is read is
// refused as well (!431 fix round 2: a file a sandboxed child wrote).
function readOpenedRegularFile(openPath: string, extraFlags: number, maxBytes?: number): Buffer {
  // GitLab #4036: an open alone can wake a FIFO's writer or start a device, so what is not a regular file is not opened.
  // A stat that fails is left to the open, which reports it.
  let before: Stats | undefined;
  try {
    before = statSync(openPath, { throwIfNoEntry: false });
  } catch {
    before = undefined;
  }
  if (before && !before.isFile()) throw notRegular();
  let descriptor: number;
  try {
    descriptor = openSync(openPath, constants.O_RDONLY | constants.O_NONBLOCK | extraFlags);
  } catch (error) {
    // GitLab #4000: a socket is refused at the open itself (ENXIO on Linux, EOPNOTSUPP on macOS), before fstat can say so.
    if (["ENXIO", "EOPNOTSUPP"].includes((error as NodeJS.ErrnoException).code ?? "")) throw notRegular();
    throw error;
  }
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile()) throw notRegular();
    if (maxBytes === undefined) return readFileSync(descriptor);
    const tooLarge = (): RefusedTargetFileError => Object.assign(new RefusedTargetFileError(`not read: it is larger than ${maxBytes} bytes`), { limit: maxBytes });
    if (stat.size > maxBytes) throw tooLarge();
    // GitLab #2521 (item 10): read into one buffer of the size fstat gave (plus a byte, to see the file grow), not chunks
    // that a final concat copies, which held about twice the file at the peak. A file that grows while it is read gets a
    // larger buffer, up to one byte over the bound.
    let buffer = Buffer.allocUnsafe(Math.min(maxBytes, stat.size) + 1);
    let total = 0;
    for (let read = readSync(descriptor, buffer, total, buffer.length - total, null); read > 0; read = readSync(descriptor, buffer, total, buffer.length - total, null)) {
      total += read;
      if (total > maxBytes) throw tooLarge();
      if (total === buffer.length) {
        const larger = Buffer.allocUnsafe(Math.min(maxBytes + 1, buffer.length * 2));
        buffer.copy(larger, 0, 0, total);
        buffer = larger;
      }
    }
    return buffer.subarray(0, total);
  } finally {
    closeSync(descriptor);
  }
}

export function isDirectorySafe(path: string): boolean {
  return statSafe(path)?.isDirectory() ?? false;
}

// Default-safe by construction: unresolvable links land in `dangling`, not `entries`, so a caller
// has nothing to remember before `readFileSync`. `dangling` carries those names out rather
// than dropping them, because a skipped link named `foo.ts` is a source file that went unscanned —
// M1-EXT-00 counts them so the omission is stated instead of chosen silently. A link whose target the audit may not
// reach (EACCES through a directory it may not search) is one too (GitLab #2218): before, that one link's error failed
// the listing of the whole directory, and every readable sibling went unread under it.
// `costly` (GitLab#4079): the names among `dangling` that were not followed because their chain is over LINK_STEP_LIMIT,
// for a caller that says why.
// `undecodable`: see listEntries.
export function readEntriesSafe(dir: string, undecodable?: UndecodableEntry[]): { entries: SafeDirEntry[]; dangling: string[]; costly: string[] } {
  const entries: SafeDirEntry[] = [];
  const dangling: string[] = [];
  const costly: string[] = [];
  for (const e of listEntries(dir, undecodable)) {
    const path = join(dir, e.name);
    if (!e.isSymbolicLink()) {
      entries.push({ name: e.name, path, isDirectory: e.isDirectory() });
      continue;
    }
    if (isCostlyLink(path)) {
      dangling.push(e.name);
      costly.push(e.name);
      continue;
    }
    let st: Stats | undefined;
    try {
      st = statSafe(path);
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
    }
    if (st) entries.push({ name: e.name, path, isDirectory: st.isDirectory(), ...(st.isDirectory() ? { isLink: true as const } : {}) });
    else dangling.push(e.name);
  }
  return { entries, dangling, costly };
}

// The names-only form, for the call sites that filter by extension and then read. Those are just as
// exposed as a stat-based walk — the entry is not a directory, so the walker keeps it, and the
// readFileSync is what throws. MEASURED 2026-07-28: six live crash sites of exactly that shape
// (supabase-static's three migration/auth walkers, gha-permissions, bundle-stats' Vite pass), none
// of which contained a `statSync` and so none of which the first half of this guard would have seen.
export function readNamesSafe(dir: string): string[] {
  return readEntriesSafe(dir).entries.map((e) => e.name);
}

// `path`, below `root`, as the folder listings spell it: git can spell a name in another letter case or Unicode form than the
// listing does (macOS). Only the disk says the two are one file, so nothing is folded where it keeps them apart. A folder
// is listed, and its entries stat-ed, once, known by its device and inode, so a link back into the tree adds no listing
// however a path spells it. A folder whose real path leaves `root` is not listed, and the rest of the name stays as asked.
// Each folder remembers what each name asked of it came to, so a step down a path is one lookup of that name.
// GitLab #3998 (489-S4-1): no step asks the system for a real path, which costs about the square of the depth. A child that
// is not a link has its parent's real path joined with its name; a link leads to a folder already known by device and
// inode, or its target is followed one name at a time through the same memory.
export function listingSpeller(root: string, list: (folder: string) => string[] = (folder) => readdirSync(folder)): (path: string) => string {
  type Step = { name: string; held: boolean };
  type Folder = { path: string; inside: boolean; steps: Map<string, Step>; below: Map<string, Folder | undefined>; names?: Set<string>; byObject?: Map<string, string[]> };
  const realRoot = realOrSelfPath(resolve(root));
  const folders = new Map<string, Folder>();
  const objectOf = ({ dev, ino }: { dev: bigint; ino: bigint }): string => `${dev}:${ino}`;
  const objectAt = (path: string): string | undefined => {
    try {
      return objectOf(lstatSync(path, { bigint: true }));
    } catch {
      return undefined;
    }
  };
  // `path` must be a real path: it says whether the folder is inside the root.
  const folderFor = (object: string, path: string): Folder => {
    let folder = folders.get(object);
    if (!folder) folders.set(object, (folder = { path, inside: !leavesRoot(realRoot, path), steps: new Map(), below: new Map() }));
    return folder;
  };
  // The root and the folders above it, so that a link naming one of them in another spelling is known as it.
  let rootFolder: Folder | undefined;
  for (let path = realRoot; ; path = dirname(path)) {
    const object = objectAt(path);
    if (object !== undefined) {
      const folder = folderFor(object, path);
      if (path === realRoot) rootFolder = folder;
    }
    if (dirname(path) === path) break;
  }
  // The folder `name` in `folder` leads to; an error gives undefined. A link is followed one name at a time after the
  // system's stat of it succeeded, so the system's own link limit bounds the recursion.
  const under = (folder: Folder, name: string): Folder | undefined => {
    if (folder.below.has(name)) return folder.below.get(name);
    const path = join(folder.path, name);
    let below: Folder | undefined;
    try {
      const entry = lstatSync(path, { bigint: true });
      if (!entry.isSymbolicLink()) below = folderFor(objectOf(entry), path);
      else if (!isCostlyLink(path)) {
        below = folders.get(objectOf(statSync(path, { bigint: true })));
        if (!below) {
          const target = readlinkSync(path);
          const top = resolve(sep);
          below = isAbsolute(target) ? folderFor(objectOf(lstatSync(top, { bigint: true })), top) : folder;
          for (const part of target.split(sep)) if (below && part !== "" && part !== ".") below = under(below, part);
        }
      }
    } catch {
      below = undefined;
    }
    folder.below.set(name, below);
    return below;
  };
  const fold = (name: string): string => name.normalize("NFC").toLowerCase();
  const namesIn = (folder: Folder): Set<string> => {
    if (folder.names) return folder.names;
    let names: string[] = [];
    try {
      names = list(folder.path);
    } catch {
      // Left unlisted, so each name here stays as asked.
    }
    return (folder.names = new Set(names));
  };
  const stepTo = (folder: Folder, asked: string): Step => {
    const names = namesIn(folder);
    if (names.has(asked)) return { name: asked, held: true };
    const wanted = objectAt(join(folder.path, asked));
    if (wanted === undefined) return { name: asked, held: false };
    if (!folder.byObject) {
      folder.byObject = new Map();
      for (const name of names) {
        const object = objectAt(join(folder.path, name));
        if (object !== undefined) folder.byObject.set(object, [...(folder.byObject.get(object) ?? []), name]);
      }
    }
    return { name: folder.byObject.get(wanted)?.find((name) => fold(name) === fold(asked)) ?? asked, held: true };
  };
  return (path) => {
    const parts = path.split("/");
    let folder = rootFolder;
    for (const [i, asked] of parts.entries()) {
      if (!folder?.inside) break;
      let step = folder.steps.get(asked);
      if (!step) folder.steps.set(asked, (step = stepTo(folder, asked)));
      if (!step.held) break;
      parts[i] = step.name;
      if (i < parts.length - 1) folder = under(folder, step.name);
    }
    return parts.join("/");
  };
}

// GitLab #2470: the lister above returns every entry it always did, because most callers only list a folder and must
// see each of its links (a pnpm node_modules holds `app -> ..` on purpose). A link back to a folder the walk is already
// inside of is the one thing that makes a WALK repeat itself without end: the folder behind it resolves, so it looks
// like any other directory, and each descent finds the link again. A walk asks WalkedFolders before descending:
//   - it declines a link ONLY when the link's real folder is one of the folders on the current descent chain (`up -> ..`,
//     `self -> .`, a two-step loop, an absolute link to an ancestor, a spelling in another case);
//   - everything else is descended exactly as before, including a second link to a folder walked elsewhere, because a
//     path that maps to meaning (a route `/api/v2/users` under `app/api/v2 -> v1`) is not a duplicate;
//   - the answer depends on the chain, not on listing order, and no file is lost by it: the declined link leads to a
//     folder the walk is already inside, whose files it reaches by their own path.
// A declined link is named in `aliases` (walk-relative, `/`-separated); the inventory discloses it as a source alias.
export class WalkedFolders {
  readonly aliases: string[] = [];
  private readonly root: string;
  private readonly keys = new Map<string, string>();

  constructor(root: string) {
    this.root = resolve(root);
    this.keys.set(this.root, realOrSelfPath(this.root));
  }

  /** Whether the walk descends `entry` (a directory the lister returned); false names it in `aliases`. */
  enter(entry: SafeDirEntry): boolean {
    const logical = resolve(entry.path);
    const parentKey = this.keys.get(dirname(logical));
    const key = entry.isLink || parentKey === undefined ? realOrSelfPath(logical) : join(parentKey, entry.name);
    if (entry.isLink) {
      for (let folder = dirname(logical); ; folder = dirname(folder)) {
        if (this.keys.get(folder) === key) {
          this.aliases.push(relative(this.root, logical).split(sep).join("/"));
          return false;
        }
        if (dirname(folder) === folder) break;
      }
    }
    this.keys.set(logical, key);
    return true;
  }
}

// `native`: on a case-insensitive disk it returns the case the folder was created with, so a link spelled `../abc` to a
// folder listed as `Abc` is the folder the walk is already in.
function realOrSelfPath(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
}

// Replaces `readdirSync(dir, { recursive: true })`. Deliberately re-implemented on readEntriesSafe
// rather than filtering node's recursive listing afterwards: filtering would stat every entry, and
// this way an unresolvable link costs nothing extra and a directory below one is simply not
// descended into. Paths come back relative to `dir`, matching what the recursive flag returns.
// `onUnreadable`, when given, receives a directory the process may not list (its relative path with a trailing `/`)
// and the walk goes on; without it that EACCES/EPERM throws, as before (GitLab #2152).
export function readRecursiveSafe(dir: string, onUnreadable?: (relativePath: string) => void, walked: WalkedFolders = new WalkedFolders(dir)): string[] {
  const out: string[] = [];
  const walk = (current: string, prefix: string): void => {
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = readEntriesSafe(current);
    } catch (error) {
      if (!onUnreadable || !isUnreadablePathError(error)) throw error;
      onUnreadable(`${prefix}/`);
      return;
    }
    for (const entry of listing.entries) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      out.push(rel);
      if (entry.isDirectory && walked.enter(entry)) walk(entry.path, rel);
    }
  };
  walk(dir, "");
  return out;
}

/** What a boundedGlobFileSystem listing met, for its caller to act on and say. */
interface BoundedGlobListing {
  /** Set once the listing passed a limit; every later directory read throws, so the glob ends with a partial list. */
  stopped?: "entries" | "time";
  /** Directories below the root that could not be listed, relative to the root with a trailing `/`. */
  unreadable: string[];
}

/**
 * GitLab #2455: the directory reader of a fast-glob `fs` option for a listing that must end. It counts the entries of
 * every directory it reads and the time since it was made; past `limits.entries` or `limits.milliseconds` it records
 * which and throws for every directory after, and it records and throws for a directory it may not list. The caller
 * passes fast-glob `suppressErrors: true`, so each throw skips one directory where it would otherwise end the glob.
 * A directory below `root` whose listing holds a `.git` entry (a nested checkout or worktree) is read as empty. The
 * entry count is taken after a directory is read whole, so one very wide directory is held in memory before it counts
 * (readNamesBounded bounds that for a single listing). No link is followed here:
 * the caller also passes `followSymbolicLinks: false`.
 */
export function boundedGlobFileSystem(root: string, limits: { entries: number; milliseconds: number }, now: () => number = () => performance.now()): { fs: { readdirSync: (path: string) => Dirent[] }; listing: BoundedGlobListing } {
  const listing: BoundedGlobListing = { unreadable: [] };
  const started = now();
  let entries = 0;
  const below = (path: string): string => relative(root, path).split(sep).join("/");
  const readdir = (path: string): Dirent[] => {
    if (listing.stopped === undefined && now() - started >= limits.milliseconds) listing.stopped = "time";
    if (listing.stopped !== undefined) throw new Error("the listing passed its limit");
    let dirents: Dirent[];
    try {
      dirents = readdirSync(path, { withFileTypes: true });
    } catch (error) {
      listing.unreadable.push(`${below(path)}/`);
      throw error;
    }
    entries += dirents.length;
    if (entries > limits.entries) {
      listing.stopped = "entries";
      throw new Error("the listing passed its limit");
    }
    if (resolve(path) !== resolve(root) && dirents.some((dirent) => dirent.name === ".git")) return [];
    return dirents;
  };
  return { fs: { readdirSync: readdir }, listing };
}

/**
 * Names in a directory whose entries come and go while it is listed (`/proc`: a process exits between
 * the listing and the next read), sorted like `readNamesBounded` (#1807). `opendir` resolves an entry
 * the kernel left untyped with an lstat inside the batch read; that lstat throws ENOENT for a process
 * that just exited and loses the whole batch of up to 32 live entries with it, so retrying would skip
 * live names silently. A names-only listing stats nothing. The bound applies after the listing, which
 * the caller accepts because the kernel bounds the directory.
 */
export function readNamesVolatile(dir: string, limit: number, exceeded: () => Error): string[] {
  const all = readdirSync(dir);
  if (all.length > limit) throw exceeded();
  return all.map((name) => ({ name, key: Buffer.from(name) })).sort((a, b) => Buffer.compare(a.key, b.key)).map(({ name }) => name);
}

/** The most entries `findEntriesNamed` visits before it stops and says it did not finish. */
const NAMED_ENTRY_WALK_LIMIT = 500_000;

interface NamedEntryWalk {
  /** Target-relative POSIX paths of every entry called `name`, of any kind (a link included), in walk order. */
  found: string[];
  /** False when the walk did not meet every entry: `found` may then be missing some. */
  complete: boolean;
  /** Why the walk stopped: a raw target-relative folder, then ": " and the cause (a caller prints the folder encoded). */
  stopped?: string;
  /** With `keepGoing`: the folders the walk passed over, each written as `stopped` is. */
  skipped: string[];
  /** Target-relative POSIX paths of the links met that match no name and no skipped folder name. */
  links: string[];
}

/**
 * Every entry called one of `names` at or below `root`, of any kind and found without following a link (a link to a folder is not
 * entered). A name counts when it matches in any letter case, and again when lstat of the name in the folder finds an entry: the volume
 * decides which spellings are one name, and a spelling git reads as the repository on that volume (`.GIT` on a case-insensitive one) must
 * not read as absent. A case variant counts as present on a case-sensitive volume too, the safe direction. Limit: the other spellings git
 * recognises on NTFS and HFS+ (short names, ignorable characters) are not modelled beyond what the volume's own lstat answers.
 * A folder the process is refused a listing of, a folder wider than the per-directory bound or a tree past `limit` entries ends the walk as
 * incomplete instead of being skipped, so "none found" is only read from a walk that finished. A folder called one of `skipFolders` is
 * not entered (its own name still matches when it is one of `names`).
 * With `keepGoing` (GitLab #3554), an unlisted or over-wide folder is named in `skipped` and the walk goes on; an over-wide folder
 * is still asked for each of `names`. Only the `limit` then ends the walk.
 */
export function findEntriesNamed(root: string, names: readonly string[], options: { limit?: number; width?: number; skipFolders?: readonly string[]; keepGoing?: boolean } = {}): NamedEntryWalk {
  const limit = options.limit ?? NAMED_ENTRY_WALK_LIMIT;
  const width = options.width ?? DIRECTORY_ENTRY_LIMIT;
  const skip = new Set(options.skipFolders ?? []);
  const found: string[] = [];
  const wanted = new Set(names.map((name) => name.toLowerCase()));
  let visited = 0;
  const pending: string[] = [""];
  const skipped: string[] = [];
  const links: string[] = [];
  const ended = (stopped?: string): NamedEntryWalk => ({ found, complete: stopped === undefined && skipped.length === 0, stopped, skipped, links });
  // The reason to end the walk on, or nothing when the folder is named and passed over.
  const passOver = (gap: string): string | undefined => {
    if (!options.keepGoing) return gap;
    skipped.push(gap);
    return undefined;
  };
  while (pending.length > 0) {
    const prefix = pending.pop()!;
    const dir = prefix === "" ? root : join(root, prefix);
    const where = prefix === "" ? "." : prefix;
    let entries: Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      const stopped = passOver(`${where}: ${(error as NodeJS.ErrnoException).code ?? "unreadable"}`);
      if (stopped) return ended(stopped);
      continue;
    }
    if (entries.length > width) {
      const stopped = passOver(`${where}: wider than ${width} entries`);
      if (stopped) return ended(stopped);
      entries = [];
    }
    const listed = new Set<string>();
    for (const entry of entries) {
      visited += 1;
      if (visited > limit) return ended(`${where}: more than ${limit} entries`);
      const path = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
      const lower = entry.name.toLowerCase();
      if (wanted.has(lower)) {
        // Its inside is the entry's own business: a match is not entered.
        found.push(path);
        listed.add(lower);
        continue;
      }
      // A link is not entered, whether or not it resolves: the type comes from the entry itself, not from following it.
      if (entry.isDirectory() && !skip.has(entry.name)) pending.push(path);
      else if (entry.isSymbolicLink() && !skip.has(entry.name)) links.push(path);
    }
    for (const name of names) {
      if (listed.has(name.toLowerCase())) continue;
      try {
        if (lstatSync(join(dir, name), { throwIfNoEntry: false }) !== undefined) found.push(prefix === "" ? name : `${prefix}/${name}`);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
        const stopped = passOver(`${where}: ${(error as NodeJS.ErrnoException).code ?? "unreadable"}`);
        if (stopped) return ended(stopped);
        break;
      }
    }
  }
  return ended();
}

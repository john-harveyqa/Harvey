import { createHash } from "node:crypto";
import {
  closeSync, constants, copyFileSync, existsSync, fstatSync, lstatSync, mkdirSync, openSync,
  readlinkSync, readSync, realpathSync, symlinkSync, writeSync, type BigIntStats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { DIRECTORY_ENTRY_LIMIT, isUnreadablePathError, pathIsTooLong, readNameBytesBounded, readNamesBounded } from "./fs-walk.js";
import { printedPath } from "./scan/evidence-label.js";

export class SourceCopyError extends Error {
  /**
   * Set only on the refusal of a directory-link loop: every staged link that lies on a loop, target-relative, sorted and
   * already masked and encoded by printedPath, so a caller that can carry a not-assessed row names them instead of exiting with
   * no output (GitLab #2617). Declared, not initialized, so no other SourceCopyError gains a property; set non-enumerable,
   * so no print or inspection of the error lists client-chosen names (GitLab !481 481-S1-1).
   */
  declare readonly loopLinks?: readonly string[];
}

/** The loop refusal: main's message, plus the encoded links on the loop in a property no default print shows. */
const loopRefusal = (path: string, loopLinks: readonly string[]): SourceCopyError =>
  Object.defineProperty(new SourceCopyError(`Cannot stage cyclic source directory alias ${path}`), "loopLinks", {
    value: Object.freeze(loopLinks.map(printedPath)), enumerable: false,
  });

const inside = (root: string, path: string): boolean => {
  const rel = relative(root, path);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
};
const posix = (path: string): string => path.split(sep).join("/");

/**
 * For each of `folders` (target-relative POSIX, "" the tree itself), the items at or under it, in their given order. Built
 * in one pass over the items' own ancestors, so a lookup costs what it returns: comparing every link with every other
 * held a few thousand links for minutes (GitLab #4098).
 */
function itemsUnder<T>(folders: ReadonlySet<string>, items: readonly T[], pathOf: (item: T) => string): Map<string, T[]> {
  const under = new Map<string, T[]>([...folders].map((folder) => [folder, []]));
  for (const item of items) {
    const path = pathOf(item);
    under.get("")?.push(item);
    for (let end = path.indexOf("/"); end !== -1; end = path.indexOf("/", end + 1)) under.get(path.slice(0, end))?.push(item);
    under.get(path)?.push(item);
  }
  return under;
}

/**
 * Every link that lies on a loop of the copy's link graph, sorted: a directory link leads to each link inside the folder it
 * names (the relation the copy's cycle check walks), and a link is on a loop when it shares a strongly connected group with
 * another link or leads into its own folder. Tarjan's algorithm, iterative so a long chain of links does not exhaust the stack.
 * `under` holds, for each directory link's target, the indices of the links inside it.
 */
function linksOnLoops(links: readonly { path: string; target: string; directory: boolean }[], under: ReadonlyMap<string, readonly number[]>): string[] {
  const next = links.map((link) => link.directory ? under.get(link.target)! : []);
  const order = new Array<number>(links.length).fill(-1);
  const low = new Array<number>(links.length).fill(0);
  const onStack = new Array<boolean>(links.length).fill(false);
  const stack: number[] = [];
  const looping: string[] = [];
  let counter = 0;
  const enter = (node: number, frames: Array<[number, number]>): void => {
    order[node] = low[node] = counter++;
    stack.push(node);
    onStack[node] = true;
    frames.push([node, 0]);
  };
  for (let start = 0; start < links.length; start++) {
    if (order[start] !== -1) continue;
    const frames: Array<[number, number]> = [];
    enter(start, frames);
    while (frames.length > 0) {
      const frame = frames[frames.length - 1]!;
      const [node, edge] = frame;
      if (edge < next[node]!.length) {
        frame[1]++;
        const child = next[node]![edge]!;
        if (order[child] === -1) enter(child, frames);
        else if (onStack[child]) low[node] = Math.min(low[node]!, order[child]!);
        continue;
      }
      frames.pop();
      if (frames.length > 0) {
        const parent = frames[frames.length - 1]![0];
        low[parent] = Math.min(low[parent]!, low[node]!);
      }
      if (low[node] !== order[node]) continue;
      const group: number[] = [];
      let member: number;
      do {
        member = stack.pop()!;
        onStack[member] = false;
        group.push(member);
      } while (member !== node);
      if (group.length > 1 || next[node]!.includes(node)) looping.push(...group.map((index) => links[index]!.path));
    }
  }
  return looping.sort();
}

/** The reason a directory wider than the per-directory bound is left out of the copy (GitLab #1440), for a disclosure row. */
const wideDirectoryReason = (limit: number): string =>
  `it holds more than ${limit} entries, the per-directory enumeration bound; Harvey stopped reading it at the bound and left it out of the scratch copy, so no file beneath it was examined`;

/** An entry not reached by its name as text, with that name as it reads. */
type Unread = { name: string; isDirectory: boolean; bytes?: Buffer };

/** One listing's names that are UTF-8, in byte order; every other one goes to `unread`. */
function textNames(dir: string, limit: number, exceeded: () => Error, unread: Unread[]): string[] {
  return readNameBytesBounded(dir, limit, exceeded).flatMap(({ bytes, isDirectory }) => {
    const name = bytes.toString("utf8");
    if (Buffer.from(name, "utf8").equals(bytes)) return [name];
    unread.push({ name, isDirectory, bytes });
    return [];
  });
}

/**
 * One directory's entries, read no further than `limit` names (GitLab #1440): undefined when it holds more. GitLab #4294:
 * an entry that was listed and then is not found by its name as text goes to `unread`, never to the result: one whose
 * bytes are not UTF-8 (its decoded name names nothing, or a sibling holding a real U+FFFD), or one no longer there.
 */
function boundedEntries(dir: string, limit: number, unread: Unread[]): { name: string; path: string }[] | undefined {
  const wide = new SourceCopyError("wide directory");
  try {
    // Each entry is statted here, as readEntriesLstatSafe did: a directory the process may list but not search (mode 644)
    // fails as a whole and is named with its trailing `/` (GitLab #2152), not through its first child.
    return textNames(dir, limit, () => wide, unread).flatMap((name) => {
      const path = join(dir, name);
      try {
        lstatSync(path);
      } catch (error) {
        if (!["ENOENT", "ENOTDIR"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error;
        unread.push({ name, isDirectory: false });
        return [];
      }
      return [{ name, path }];
    });
  } catch (error) {
    if (error === wide) return undefined;
    throw error;
  }
}

/** Copy selected source while keeping resolvable source aliases inside the disposable tree. */
export function copyFilteredSourceTree(
  source: string,
  destination: string,
  include: (relativePath: string) => boolean,
  tracked?: readonly string[],
  /**
   * Called for a file the process may not read, and for an entry not found by its name (GitLab #4294, `undecodable`
   * true when its name is not UTF-8, which then reads with U+FFFD); without it either one aborts the copy.
   */
  onUnreadable?: (path: string, unreachable?: "name" | "gone", bytes?: Buffer) => void,
  /**
   * Called for a FIFO, socket or device the copy leaves out, and for a link to one (GitLab #2180). Neither is
   * opened: a FIFO would block the copy. Without it they are still left out, unreported.
   */
  onSpecialFile?: (path: string, reason: string) => void,
  /**
   * Called for a directory holding more than `maxDirectoryEntries` entries (GitLab #1440, operator ruling 2026-12-10),
   * named with a trailing `/` (the root as `./`): it is left out of the copy, and the caller discloses it. Without it such
   * a directory ends the copy with a SourceCopyError, so no caller can leave one out unreported.
   */
  onWideDirectory?: (path: string, reason: string) => void,
  maxDirectoryEntries: number = DIRECTORY_ENTRY_LIMIT,
  /**
   * Called for a link whose own folder is in scope and which the copy leaves out because of what it names: nothing,
   * itself, or a file or folder that is excluded or not in the copy (GitLab #3892). A link out of the tree still refuses
   * the copy unless the selector excludes it, and then whoever excluded it names it. A link left out under a copied
   * directory link is named at that path too, up to `maxDirectoryEntries` such names; past that the directory link
   * itself is named. Without it these links are still left out, unreported.
   */
  onLeftOutLink?: (path: string, reason: string) => void,
  /**
   * GitLab #4259: called for each folder link the selection holds, with the folder it names; true keeps the link, and any
   * copy of that folder, out of the destination. Only links that stay inside the tree reach it.
   */
  onFolderLink?: (path: string, target: string) => boolean,
): void {
  // GitLab #2656: native, as the inventory and the folder walker resolve a path, so a link spelled in another letter case
  // on a case-insensitive disk resolves to the folder it names and the cycle check below sees the loop.
  const root = realpathSync.native(source);
  const dest = realpathSync.native(destination);
  if (inside(root, dest)) throw new SourceCopyError("Source scratch destination must be outside the target tree");
  const included = (path: string): boolean => {
    const parts = posix(path).split("/");
    return include("") && parts.every((_, index) => include(parts.slice(0, index + 1).join("/")));
  };
  const links: Array<{ path: string; target: string; directory: boolean }> = [];
  const files = new Map<string, string>();
  const selected = tracked ? new Set(tracked) : undefined;
  const leftOut = new Map<string, string>();
  const excludedTarget = "symbolic link to a file or folder the scan excludes";
  const canonicalTarget = (src: string, path: string, onMissing?: (reason: string) => void): string | undefined => {
    let real: string;
    try {
      real = realpathSync.native(src);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "";
      if (["ENOENT", "ENOTDIR", "ELOOP"].includes(code)) {
        onMissing?.(code === "ELOOP" ? "symbolic link that leads back to itself, so it names no file or folder" : "symbolic link to a file or folder that is not there");
        return undefined;
      }
      // GitLab #2218: a link whose target sits under a directory the audit may not search is named and skipped, as
      // that target is; before, its EACCES ended the whole copy.
      skipUnreadable(path, () => { throw error; });
      return undefined;
    }
    if (!inside(root, real)) throw new SourceCopyError(`Cannot stage source alias ${path}: its target is outside the selected source tree`);
    // GitLab #4294: the system's answer is text too, so a target whose name is not UTF-8 reads as a path that is not there.
    if (real.includes("\uFFFD") && !existsSync(real)) {
      onMissing?.("symbolic link to a file or folder whose name is not valid UTF-8 text");
      return undefined;
    }
    return real;
  };
  // EACCES/EPERM on one entry must not cost every other file (#1800). Only a caller that will disclose the path opts in.
  const skipUnreadable = (path: string, action: () => void): boolean => {
    try {
      action();
      return true;
    } catch (error) {
      if (!onUnreadable || !isUnreadablePathError(error)) throw error;
      onUnreadable(path);
      return false;
    }
  };
  // GitLab #3379: a destination is longer than its source, so it can pass the system's limit first.
  const fits = (path: string, named: string): boolean => {
    if (!onUnreadable || !pathIsTooLong(join(dest, path))) return true;
    onUnreadable(named);
    return false;
  };
  // GitLab #1440: undefined for a directory wider than the bound, which is left out and named, or refuses the copy.
  const listed = (dir: string, path: string): { name: string; path: string }[] | undefined => {
    const unread: Unread[] = [];
    const entries = boundedEntries(dir, maxDirectoryEntries, unread);
    for (const entry of unread) {
      const child = `${path ? `${path}/` : ""}${entry.name}`;
      if (!included(child)) continue;
      const named = entry.isDirectory ? `${child}/` : child;
      const cause = entry.bytes ? "name" : "gone";
      if (!onUnreadable) throw new SourceCopyError(`Cannot stage source entry ${printedPath(named)}: ${cause === "name" ? "its name is not valid UTF-8 text" : "it was listed and then could not be read"}`);
      onUnreadable(named, cause, entry.bytes);
    }
    if (entries) return entries;
    const named = path ? `${path}/` : "./";
    if (!onWideDirectory) throw new SourceCopyError(`Cannot stage source directory ${named}: ${wideDirectoryReason(maxDirectoryEntries)}`);
    onWideDirectory(named, wideDirectoryReason(maxDirectoryEntries));
    return undefined;
  };
  // The source inventory excludes a link together with the excluded target it names, so an excluded path can be a link
  // left out for its target. Anything else about an excluded path is the selector's own boundary.
  const noteExcludedLink = (src: string, path: string): void => {
    if (!onLeftOutLink || !included(path.split("/").slice(0, -1).join("/"))) return;
    let real: string;
    try {
      if (!lstatSync(src).isSymbolicLink()) return;
      real = realpathSync.native(src);
    } catch {
      // The selector already leaves this path out, so failing to resolve it (a missing, looping, refused or over-long
      // target, or any other system error) must not end the copy or print the system's message, which holds a local path.
      return;
    }
    if (inside(root, real) && !included(posix(relative(root, real)))) leftOut.set(path, excludedTarget);
  };
  const copyEntry = (src: string, path: string): void => {
    if (!included(path)) return noteExcludedLink(src, path);
    const stat = lstatSync(src);
    if (stat.isSymbolicLink()) {
      const target = canonicalTarget(src, path, (reason) => leftOut.set(path, reason));
      if (!target) return;
      const targetPath = posix(relative(root, target));
      const targetStat = lstatSync(target);
      if (!targetStat.isFile() && !targetStat.isDirectory()) onSpecialFile?.(path, "symbolic link to something that is not a regular file");
      else if (included(targetPath)) links.push({ path, target: targetPath, directory: targetStat.isDirectory() });
      else leftOut.set(path, excludedTarget);
    } else if (stat.isDirectory()) {
      // A directory the process may not list (mode 000) or search (mode 444) is reported with a trailing `/` (GitLab #2152).
      let entries: { name: string; path: string }[] | undefined = [];
      skipUnreadable(`${path}/`, () => { entries = listed(src, path); });
      if (!entries || !fits(path, `${path}/`)) return;
      mkdirSync(join(dest, path), { recursive: true });
      for (const entry of entries) copyEntry(entry.path, path ? `${path}/${entry.name}` : entry.name);
    } else if (stat.isFile()) {
      if (!fits(path, path)) return;
      mkdirSync(dirname(join(dest, path)), { recursive: true });
      if (skipUnreadable(path, () => copyFileSync(src, join(dest, path)))) files.set(path, src);
    } else {
      onSpecialFile?.(path, "not a regular file (a FIFO, socket or device)");
    }
  };
  // GitLab #4294: git's text of a name that is not UTF-8 names nothing. The folder's own listing holds the bytes, and two
  // names that read alike are both there.
  const spelledAs = (path: string): Buffer[] => {
    const parent = posix(dirname(path));
    const unread: Unread[] = [];
    try {
      textNames(join(root, parent), maxDirectoryEntries, () => wideDirectory(parent), unread);
    } catch {
      return [];
    }
    return unread.filter((entry) => entry.name === basename(path)).map((entry) => entry.bytes!);
  };
  if (tracked) {
    const unreadNames = new Set<string>();
    for (const path of tracked) {
      const src = resolve(root, path);
      if (!inside(root, src)) throw new SourceCopyError(`Tracked source path leaves the selected tree: ${path}`);
      // GitLab #2152 (309-R1-2): existsSync read a tracked file under a directory the process may list but not
      // search (mode 644) as absent, and the file left the scan unnamed. Only a path that is not there is absent.
      let present = true;
      try {
        lstatSync(src);
      } catch (error) {
        if (!["ENOENT", "ENOTDIR", "ELOOP"].includes((error as NodeJS.ErrnoException).code ?? "")) skipUnreadable(path, () => { throw error; });
        present = false;
        // GitLab #4294: git's text of a name that is not UTF-8 names nothing, which is not a file that is gone.
        if (path.includes("\uFFFD") && included(path)) {
          if (!onUnreadable) throw new SourceCopyError(`Cannot stage source entry ${printedPath(path)}: its name is not valid UTF-8 text`);
          if (unreadNames.has(path)) continue;
          unreadNames.add(path);
          const spellings = spelledAs(path);
          if (spellings.length === 0) onUnreadable(path, "name");
          for (const bytes of spellings) onUnreadable(path, "name", bytes);
        }
      }
      if (present) copyEntry(src, path);
    }
  } else {
    copyEntry(root, "");
  }

  // A link to an ancestor or a cycle through sibling directories would send scanner walks
  // around the staged tree repeatedly. Check the link graph before creating any of its edges.
  const visited = new Set<string>();
  const ancestors = new Set<string>();
  const targets = new Set(links.filter((link) => link.directory).map((link) => link.target));
  // A tracked path can be spelled `./a` or `a//b`, so containment is judged on the normalized spelling.
  const normalized = (path: string): string => posix(relative(root, join(root, path)));
  const linksUnder = itemsUnder(targets, [...links.keys()], (index) => normalized(links[index]!.path));
  const checkCycle = (link: typeof links[number]): void => {
    if (ancestors.has(link.path)) throw loopRefusal(link.path, linksOnLoops(links, linksUnder));
    if (visited.has(link.path) || !link.directory) return;
    ancestors.add(link.path);
    for (const child of linksUnder.get(link.target)!) checkCycle(links[child]!);
    ancestors.delete(link.path);
    visited.add(link.path);
  };
  for (const link of links) checkCycle(link);

  const materialize = (src: string, path: string, ancestors: Set<string>): void => {
    if (!included(path)) return;
    const real = canonicalTarget(src, path);
    if (!real) return;
    const target = posix(relative(root, real));
    if (!included(target)) return;
    const stat = lstatSync(real);
    if (stat.isDirectory()) {
      if (ancestors.has(real)) throw loopRefusal(path, [path]);
      const entries = listed(real, path);
      if (!entries || !fits(path, `${path}/`)) return;
      mkdirSync(join(dest, path), { recursive: true });
      for (const entry of entries) materialize(entry.path, `${path}/${entry.name}`, new Set([...ancestors, real]));
    } else if (stat.isFile() && (!selected || selected.has(target))) {
      if (!fits(path, path)) return;
      mkdirSync(dirname(join(dest, path)), { recursive: true });
      skipUnreadable(path, () => copyFileSync(real, join(dest, path)));
    } else if (!stat.isFile()) {
      onSpecialFile?.(path, "not a regular file (a FIFO, socket or device)");
    }
  };
  const directoryLinks = new Map<string, string[]>();
  // The files and links each directory link's target holds: what its alias path has to admit for a plain link to do.
  const populations = itemsUnder(targets, [...files.keys(), ...links.map((link) => link.path)], normalized);
  for (const link of links) {
    const target = join(dest, link.target);
    if (!existsSync(target)) { // A tracked alias does not pull an untracked target into scope.
      leftOut.set(link.path, `symbolic link to a file or folder the scan copy does not hold${selected ? ", for example one git does not track" : ""}`);
      continue;
    }
    if (link.directory) {
      const aliases = directoryLinks.get(link.target);
      if (aliases) aliases.push(link.path);
      else directoryLinks.set(link.target, [link.path]);
    }
    if (link.directory && onFolderLink?.(link.path, link.target)) continue;
    if (link.directory && populations.get(link.target)!.some((path) => !included(posix(join(link.path, relative(link.target, path)))))) {
      // Different exclusions at the alias path need their own filtered directory population.
      materialize(join(root, link.target), link.path, new Set());
      continue;
    }
    if (!fits(link.path, link.directory ? `${link.path}/` : link.path)) continue;
    mkdirSync(dirname(join(dest, link.path)), { recursive: true });
    symlinkSync(relative(dirname(join(dest, link.path)), target), join(dest, link.path), link.directory ? "dir" : "file");
  }
  if (!onLeftOutLink) return;
  // A reader also reaches a left-out link through every copied directory link above it (`.github/workflows` naming a
  // folder that holds it). Directory links form no cycle here, but their alias paths can multiply, hence the bound.
  const named = [...leftOut.keys()];
  let aliased = 0;
  for (let index = 0; index < named.length; index++) {
    const parts = named[index]!.split("/");
    for (let depth = 1; depth < parts.length; depth++) {
      for (const alias of directoryLinks.get(parts.slice(0, depth).join("/")) ?? []) {
        const path = `${alias}/${parts.slice(depth).join("/")}`;
        if (leftOut.has(path)) continue;
        if (aliased >= maxDirectoryEntries) {
          if (!leftOut.has(alias)) leftOut.set(alias, "symbolic link to a folder with more left-out links beneath it than are listed one by one");
          continue;
        }
        aliased++;
        leftOut.set(path, leftOut.get(named[index]!)!);
        named.push(path);
      }
    }
  }
  for (const [path, reason] of leftOut) onLeftOutLink(path, reason);
}

export interface VerifiedSourceCopyLimits {
  readonly maxEntries: number;
  readonly maxDepth: number;
  readonly maxFileBytes: number;
  readonly maxTotalBytes: number;
  /** Per-directory enumeration bound (#1375), checked while a listing is read, before maxEntries can see it. */
  readonly maxDirectoryEntries: number;
}

export interface VerifiedSourceRootIdentity {
  readonly realPath: string;
  readonly device: string;
  readonly inode: string;
  readonly birthtimeNs: string;
}

export interface VerifiedSourceProjectionFile {
  readonly path: string;
  readonly originPath: string;
  readonly bytes: number;
  readonly sha256: string;
  readonly materializedFrom: string | null;
}

export interface VerifiedSourceProjectionAlias {
  readonly path: string;
  readonly originPath: string;
  readonly kind: "file" | "directory";
  readonly disposition: "rebased" | "materialized";
  readonly linkTarget: string | null;
}

/** Internal provenance, not a live-session capability or a public source-content artifact. */
export interface VerifiedSourceProjectionReceipt {
  readonly schemaVersion: 1;
  readonly digestDomain: "harvey-source-projection-tree-v1";
  readonly sourceRoot: VerifiedSourceRootIdentity;
  readonly destinationRoot: VerifiedSourceRootIdentity;
  readonly limits: VerifiedSourceCopyLimits;
  readonly selection: {
    readonly mode: "tracked" | "tree";
    readonly trackedPaths: readonly string[] | null;
    readonly selectedSourcePaths: readonly string[];
    readonly decisions: readonly { readonly path: string; readonly included: boolean }[];
    readonly excludedPaths: readonly { readonly path: string; readonly excludedBy: string }[];
    readonly sha256: string;
  };
  readonly directories: readonly string[];
  readonly files: readonly VerifiedSourceProjectionFile[];
  readonly aliases: readonly VerifiedSourceProjectionAlias[];
  readonly sourceAliases: readonly { readonly path: string; readonly linkTarget: string; readonly originPath: string }[];
  readonly fileCount: number;
  readonly byteCount: number;
  readonly treeSha256: string;
}

const comparePath = (left: string, right: string): number => left < right ? -1 : left > right ? 1 : 0;
const wideDirectory = (path: string): SourceCopyError =>
  new SourceCopyError(`Verified source projection directory exceeds its per-directory enumeration limit; reading stopped at the limit: ${path || "."}`);
const digest = (domain: string, value: unknown): string => createHash("sha256").update(domain).update("\0").update(JSON.stringify(value)).digest("hex");
const identity = (path: string, info: BigIntStats): VerifiedSourceRootIdentity => Object.freeze({
  realPath: path, device: String(info.dev), inode: String(info.ino), birthtimeNs: String(info.birthtimeNs),
});
const sameObject = (left: BigIntStats, right: BigIntStats): boolean => left.dev === right.dev && left.ino === right.ino
  && left.mode === right.mode && left.birthtimeNs === right.birthtimeNs;
const sameEntry = (left: BigIntStats, right: BigIntStats): boolean => sameObject(left, right)
  && left.nlink === right.nlink && left.size === right.size && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;

function verifiedLimits(overrides: Partial<VerifiedSourceCopyLimits>): VerifiedSourceCopyLimits {
  const limits = {
    maxEntries: 200_000, maxDepth: 128, maxFileBytes: 64 * 1024 * 1024, maxTotalBytes: 2 * 1024 * 1024 * 1024, maxDirectoryEntries: DIRECTORY_ENTRY_LIMIT,
    ...overrides,
  };
  for (const [name, value] of Object.entries(limits)) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new SourceCopyError(`Invalid verified source limit: ${name}`);
  }
  return Object.freeze(limits);
}

function sourcePath(path: string, limits: VerifiedSourceCopyLimits, allowRoot = false): void {
  if (allowRoot && path === "") return;
  if (path.length > 4096 || path.includes("\\") || path.includes("\0") || isAbsolute(path)
    || path.split("/").some((part) => !part || part === "." || part === "..")
    || path.split("/").length > limits.maxDepth) throw new SourceCopyError(`Invalid or over-depth selected source path: ${path}`);
}

function directoryChain(path: string): Array<{ path: string; info: BigIntStats }> {
  const chain: Array<{ path: string; info: BigIntStats }> = [];
  for (let current = path;; current = dirname(current)) {
    const info = lstatSync(current, { bigint: true });
    if (!info.isDirectory() || info.isSymbolicLink()) throw new SourceCopyError(`Source projection directory is not a regular directory: ${current}`);
    chain.push({ path: current, info });
    if (dirname(current) === current) return chain;
  }
}

function assertChain(chain: ReturnType<typeof directoryChain>): void {
  for (const entry of chain) {
    const info = lstatSync(entry.path, { bigint: true });
    if (!info.isDirectory() || !sameObject(entry.info, info)) throw new SourceCopyError(`Source projection ancestor changed: ${entry.path}`);
  }
}

function assertRoot(root: VerifiedSourceRootIdentity): void {
  const info = lstatSync(root.realPath, { bigint: true });
  if (!info.isDirectory() || info.isSymbolicLink() || realpathSync.native(root.realPath) !== root.realPath
    || String(info.dev) !== root.device || String(info.ino) !== root.inode || String(info.birthtimeNs) !== root.birthtimeNs) {
    throw new SourceCopyError("Verified source projection root identity changed");
  }
}

function readVerifiedFile(path: string, expected: BigIntStats, limits: VerifiedSourceCopyLimits, singleLink: boolean): Buffer {
  if (!expected.isFile() || (singleLink && expected.nlink !== 1n) || expected.size > BigInt(limits.maxFileBytes)) {
    throw new SourceCopyError(`Selected source is not a bounded regular file: ${path}`);
  }
  if (typeof constants.O_NOFOLLOW !== "number") throw new SourceCopyError("Verified source projection requires no-follow file descriptors");
  const chain = directoryChain(dirname(path));
  const bytes = Buffer.alloc(Number(expected.size));
  let descriptor: number | undefined;
  try {
    if (!sameEntry(expected, lstatSync(path, { bigint: true }))) throw new SourceCopyError(`Selected source changed before open: ${path}`);
    try {
      descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (error) {
      // GitLab #2152: the projection refuses rather than skips. Its receipt, selection digest and assertStable all
      // bind the complete selected population, so a skipped file would make the receipt claim bytes it never held.
      if (["EACCES", "EPERM"].includes((error as NodeJS.ErrnoException).code ?? "")) {
        throw new SourceCopyError(`Selected source is not readable by the audit process (the operating system refused read access), so no verified projection was made: ${path}`, { cause: error });
      }
      throw error;
    }
    const opened = fstatSync(descriptor, { bigint: true });
    if (!opened.isFile() || !sameEntry(expected, opened)) throw new SourceCopyError(`Selected source changed at open: ${path}`);
    assertChain(chain);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
      if (count === 0) throw new SourceCopyError(`Selected source truncated during read: ${path}`);
      offset += count;
    }
    const extra = Buffer.alloc(1);
    try {
      if (readSync(descriptor, extra, 0, 1, bytes.length) !== 0) throw new SourceCopyError(`Selected source grew during read: ${path}`);
    } finally { extra.fill(0); }
    if (!sameEntry(expected, fstatSync(descriptor, { bigint: true })) || !sameEntry(expected, lstatSync(path, { bigint: true }))) {
      throw new SourceCopyError(`Selected source changed during read: ${path}`);
    }
    assertChain(chain);
    return bytes;
  } catch (error) { bytes.fill(0); throw error; }
  finally { if (descriptor !== undefined) closeSync(descriptor); }
}

type SourceNode = { path: string; info: BigIntStats; kind: "file" | "directory" | "alias"; target?: string };
type PlannedFile = { path: string; originPath: string; materializedFrom: string | null };
interface SourceProjectionPlan {
  files: PlannedFile[];
  directories: string[];
  aliases: VerifiedSourceProjectionAlias[];
  sourceAliases: VerifiedSourceProjectionReceipt["sourceAliases"];
  observations: Map<string, BigIntStats>;
  state: string;
  selection: VerifiedSourceProjectionReceipt["selection"];
}

/** Freeze both positive and negative selector decisions and the complete admitted alias graph. */
function sourceProjectionPlan(root: string, include: (path: string) => boolean, tracked: readonly string[] | undefined,
  limits: VerifiedSourceCopyLimits): SourceProjectionPlan {
  const observations = new Map<string, BigIntStats>();
  const linkTargets = new Map<string, string>();
  const decisions = new Map<string, boolean>();
  const excludedPaths = new Map<string, string>();
  const aliasTraversals = new Set<string>();
  const nodes = new Map<string, SourceNode>();
  const selected = tracked === undefined ? undefined : new Set(tracked);
  const rootChain = directoryChain(root);
  let work = 0;
  const budget = (): void => {
    if (++work > limits.maxEntries) throw new SourceCopyError("Verified source projection exceeds its entry/alias expansion limit");
  };
  const included = (path: string): boolean => {
    sourcePath(path, limits, true);
    const parts = path === "" ? [] : path.split("/");
    for (let index = 0; index <= parts.length; index++) {
      const prefix = parts.slice(0, index).join("/");
      if (!decisions.has(prefix)) { budget(); decisions.set(prefix, include(prefix)); }
      if (!decisions.get(prefix)) { excludedPaths.set(path, prefix); return false; }
    }
    return true;
  };
  const observe = (path: string): BigIntStats => {
    sourcePath(path, limits, true);
    assertChain(rootChain);
    const chain = directoryChain(dirname(join(root, path)));
    const info = lstatSync(join(root, path), { bigint: true });
    assertChain(chain);
    const previous = observations.get(path);
    if (previous && !sameEntry(previous, info)) throw new SourceCopyError(`Selected source graph changed: ${path}`);
    if (!previous) { budget(); observations.set(path, info); }
    return info;
  };
  const targetOf = (path: string): string => {
    let pending = path.split("/");
    let resolved: string[] = [];
    const visited = new Set<string>();
    while (pending.length) {
      budget();
      const part = pending.shift()!;
      if (part === "" || part === ".") continue;
      if (part === "..") {
        if (!resolved.length) throw new SourceCopyError(`Cannot verify source alias ${path}: its target is outside the selected source tree`);
        resolved.pop();
        continue;
      }
      const prefix = [...resolved, part].join("/");
      const info = observe(prefix);
      if (info.isSymbolicLink()) {
        const state = JSON.stringify([prefix, pending]);
        if (visited.has(state)) throw new SourceCopyError(`Cannot verify cyclic source alias: ${path}`);
        visited.add(state);
        if (visited.size > limits.maxDepth) throw new SourceCopyError(`Source alias graph exceeds depth limit: ${path}`);
        if (!included(prefix) || (selected && !selected.has(prefix))) throw new SourceCopyError(`Source alias traverses an excluded or untracked alias: ${prefix}`);
        const raw = readlinkSync(join(root, prefix));
        if (!sameEntry(info, observe(prefix))) throw new SourceCopyError(`Source alias changed: ${prefix}`);
        if (raw.length > 4096 || raw.includes("\\") || raw.includes("\0")) throw new SourceCopyError(`Invalid source alias target: ${prefix}`);
        linkTargets.set(prefix, raw);
        let components = raw.split("/");
        if (isAbsolute(raw)) {
          if (raw !== root && !raw.startsWith(root === "/" ? root : `${root}/`)) {
            throw new SourceCopyError(`Cannot verify source alias ${path}: its target is outside the selected source tree`);
          }
          resolved = [];
          components = raw.slice(root.length).split("/");
        }
        // Expand links before consuming '..'. Lexical resolve() would erase a link or a
        // missing/non-directory component and could silently select different source bytes.
        pending = [...components, ...pending];
      } else {
        if (!included(prefix)) throw new SourceCopyError(`Source alias target is excluded, untracked or not admitted: ${path} -> ${prefix}`);
        aliasTraversals.add(prefix);
        if (pending.length && !info.isDirectory()) throw new SourceCopyError(`Source alias has a non-directory ancestor: ${path}`);
        resolved.push(part);
      }
    }
    return resolved.join("/");
  };
  const addParents = (path: string): void => {
    for (let parent = posix(dirname(path)); parent !== "."; parent = posix(dirname(parent))) {
      const info = observe(parent);
      if (!info.isDirectory()) throw new SourceCopyError(`Tracked source ancestor is not a directory: ${parent}`);
      nodes.set(parent, { path: parent, info, kind: "directory" });
    }
  };
  const visit = (path: string): void => {
    budget();
    if (!included(path)) return;
    const info = observe(path);
    if (info.isFile()) {
      if (info.size > BigInt(limits.maxFileBytes)) throw new SourceCopyError(`Selected source exceeds the file byte limit: ${path}`);
      nodes.set(path, { path, info, kind: "file" });
    } else if (info.isSymbolicLink()) {
      nodes.set(path, { path, info, kind: "alias", target: targetOf(path) });
    } else if (info.isDirectory()) {
      if (selected && path !== "") throw new SourceCopyError(`Tracked directory has no exact regular-file membership: ${path}`);
      nodes.set(path, { path, info, kind: "directory" });
      const undecodable: Unread[] = [];
      const names = textNames(join(root, path), limits.maxDirectoryEntries, () => wideDirectory(path), undecodable);
      // GitLab #4294: the receipt binds the complete selected population, so an entry with no text name ends it.
      for (const entry of undecodable) {
        const child = path ? `${path}/${entry.name}` : entry.name;
        if (included(child)) throw new SourceCopyError(`Selected source has an entry whose name is not valid UTF-8 text, so no verified projection was made: ${printedPath(child)}`);
      }
      for (const name of names.sort(comparePath)) {
        visit(path ? `${path}/${name}` : name);
      }
      observe(path);
    } else throw new SourceCopyError(`Selected source has an unsupported special-file type: ${path}`);
    if (selected) addParents(path);
  };
  const rootInfo = observe("");
  nodes.set("", { path: "", info: rootInfo, kind: "directory" });
  if (tracked === undefined) visit("");
  else for (const path of tracked) visit(path);

  for (const path of aliasTraversals) if (!nodes.has(path)) {
    throw new SourceCopyError(`Source alias target is excluded, untracked or not admitted: ${path}`);
  }
  for (const node of nodes.values()) {
    if (node.kind !== "alias") continue;
    const target = node.target!;
    if (!included(target) || !nodes.has(target) || nodes.get(target)!.kind === "alias") {
      throw new SourceCopyError(`Source alias target is excluded, untracked or not admitted: ${node.path} -> ${target}`);
    }
    if (nodes.get(target)!.kind === "file" && selected && !selected.has(target)) {
      throw new SourceCopyError(`Source alias file target is untracked: ${node.path} -> ${target}`);
    }
  }

  type LogicalEntry = { path: string; originPath: string; kind: "file" | "directory" };
  const children = new Map<string, SourceNode[]>();
  for (const node of nodes.values()) {
    if (node.path === "") continue;
    const parent = posix(dirname(node.path)) === "." ? "" : posix(dirname(node.path));
    const list = children.get(parent) ?? [];
    list.push(node); children.set(parent, list);
  }
  const logical = (origin: string, output: string, ancestors: ReadonlySet<string>): LogicalEntry[] => {
    budget();
    if (!included(output)) return [];
    const node = nodes.get(origin)!;
    if (node.kind === "file") return [{ path: output, originPath: origin, kind: "file" }];
    if (node.kind === "alias") return logical(node.target!, output, ancestors);
    if (ancestors.has(origin)) throw new SourceCopyError(`Cannot verify cyclic source directory alias: ${output}`);
    const next = new Set([...ancestors, origin]);
    return [{ path: output, originPath: origin, kind: "directory" }, ...(children.get(origin) ?? []).flatMap((child) => {
      const name = child.path.slice(origin ? origin.length + 1 : 0);
      return logical(child.path, output ? `${output}/${name}` : name, next);
    })];
  };
  const files: PlannedFile[] = [...nodes.values()].filter((node) => node.kind === "file")
    .map(({ path }) => ({ path, originPath: path, materializedFrom: null }));
  const directories = new Set([...nodes.values()].filter((node) => node.kind === "directory").map((node) => node.path));
  const aliases: VerifiedSourceProjectionAlias[] = [];
  for (const node of [...nodes.values()].filter((node) => node.kind === "alias").sort((a, b) => comparePath(a.path, b.path))) {
    const target = node.target!;
    const population = logical(target, target, new Set());
    const remapped = population.map((entry) => ({ ...entry, path: entry.path === target ? node.path : `${node.path}/${entry.path.slice(target ? target.length + 1 : 0)}` }));
    const materialized = remapped.some((entry) => !included(entry.path));
    const directory = nodes.get(target)!.kind === "directory";
    if (materialized) {
      for (const entry of remapped) {
        if (!included(entry.path)) continue;
        if (entry.kind === "directory") directories.add(entry.path);
        else files.push({ path: entry.path, originPath: entry.originPath, materializedFrom: node.path });
      }
    }
    aliases.push(Object.freeze({ path: node.path, originPath: target, kind: directory ? "directory" : "file",
      disposition: materialized ? "materialized" : "rebased",
      linkTarget: materialized ? null : posix(relative(dirname(join(root, node.path)), join(root, target))),
    }));
  }
  // Walk the root as well: a directory cycle is invalid even when the alias's exclusions hide it.
  logical("", "", new Set());
  assertChain(rootChain);
  for (const [path, before] of observations) if (!sameEntry(before, lstatSync(join(root, path), { bigint: true }))) {
    throw new SourceCopyError(`Selected source graph changed during observation: ${path}`);
  }
  const selectionValue = {
    mode: tracked === undefined ? "tree" as const : "tracked" as const,
    trackedPaths: tracked === undefined ? null : Object.freeze([...tracked]),
    selectedSourcePaths: Object.freeze([...nodes.keys()].filter(Boolean).sort(comparePath)),
    decisions: Object.freeze([...decisions].sort(([a], [b]) => comparePath(a, b)).map(([path, value]) => Object.freeze({ path, included: value }))),
    excludedPaths: Object.freeze([...excludedPaths].sort(([a], [b]) => comparePath(a, b)).map(([path, excludedBy]) => Object.freeze({ path, excludedBy }))),
  };
  const selection = Object.freeze({ ...selectionValue, sha256: digest("harvey-source-projection-selection-v1", selectionValue) });
  const observationState = [...observations].sort(([a], [b]) => comparePath(a, b)).map(([path, info]) => ({
    path, device: String(info.dev), inode: String(info.ino), mode: String(info.mode), size: String(info.size),
    links: String(info.nlink), mtime: String(info.mtimeNs), ctime: String(info.ctimeNs), birthtime: String(info.birthtimeNs),
    linkTarget: linkTargets.get(path) ?? null,
  }));
  const sourceAliases = Object.freeze([...linkTargets].sort(([a], [b]) => comparePath(a, b))
    .map(([path, linkTarget]) => Object.freeze({ path, linkTarget, originPath: nodes.get(path)!.target! })));
  return { files: files.sort((a, b) => comparePath(a.path, b.path)), directories: [...directories].sort(comparePath), aliases, sourceAliases,
    observations, selection, state: JSON.stringify({ selection, observations: observationState, aliases }) };
}

function projectionTreeDigest(directories: readonly string[], files: readonly VerifiedSourceProjectionFile[],
  aliases: readonly VerifiedSourceProjectionAlias[]): string {
  return digest("harvey-source-projection-tree-v1", [
    ...directories.map((path) => ({ path, kind: "directory" })),
    ...files.map(({ path, bytes, sha256 }) => ({ path, kind: "file", bytes, sha256 })),
    ...aliases.filter((alias) => alias.disposition === "rebased").map(({ path, linkTarget }) => ({ path, kind: "alias", linkTarget })),
  ].sort((a, b) => comparePath(a.path, b.path)));
}

/** Used by the bounded policy worker to expose the actual selector's complete decision set. */
export function observeFilteredSourceSelection(source: string, include: (path: string) => boolean,
  tracked?: readonly string[], overrides: Partial<VerifiedSourceCopyLimits> = {}): VerifiedSourceProjectionReceipt["selection"] {
  const limits = verifiedLimits(overrides);
  const selected = tracked === undefined ? undefined : [...tracked].sort(comparePath);
  if (selected) {
    if (selected.length > limits.maxEntries || new Set(selected).size !== selected.length) throw new SourceCopyError("Invalid tracked source membership");
    for (const path of selected) sourcePath(path, limits);
  }
  return sourceProjectionPlan(realpathSync.native(source), include, selected, limits).selection;
}

/** Validate the entire projection, including entries absent from a typed scanner's content digest. */
export function assertVerifiedSourceProjection(receipt: VerifiedSourceProjectionReceipt): void {
  assertRoot(receipt.destinationRoot);
  const root = receipt.destinationRoot.realPath;
  const chain = directoryChain(root);
  const actualDirectories: string[] = [];
  const actualFiles: VerifiedSourceProjectionFile[] = [];
  const actualAliases: VerifiedSourceProjectionAlias[] = [];
  const expectedFiles = new Map(receipt.files.map((file) => [file.path, file]));
  const expectedAliases = new Map(receipt.aliases.filter((alias) => alias.disposition === "rebased").map((alias) => [alias.path, alias]));
  const observations = new Map<string, BigIntStats>();
  const observedChildren = new Map<string, string[]>();
  let entries = 0, totalBytes = 0;
  const visit = (path: string): void => {
    if (++entries > receipt.limits.maxEntries) throw new SourceCopyError("Verified projection entry limit exceeded");
    sourcePath(path, receipt.limits, true);
    assertChain(chain);
    const absolute = join(root, path);
    const info = lstatSync(absolute, { bigint: true });
    observations.set(path, info);
    if (info.isDirectory()) {
      actualDirectories.push(path);
      const children = readNamesBounded(absolute, receipt.limits.maxDirectoryEntries, () => wideDirectory(path)).sort(comparePath);
      observedChildren.set(path, children);
      for (const name of children) visit(path ? `${path}/${name}` : name);
      if (!sameEntry(info, lstatSync(absolute, { bigint: true }))) throw new SourceCopyError(`Verified projection directory changed: ${path}`);
    } else if (info.isSymbolicLink()) {
      const expected = expectedAliases.get(path);
      if (!expected || readlinkSync(absolute) !== expected.linkTarget || !inside(root, realpathSync.native(absolute))) {
        throw new SourceCopyError(`Verified projection alias changed: ${path}`);
      }
      if (!sameEntry(info, lstatSync(absolute, { bigint: true }))) throw new SourceCopyError(`Verified projection alias changed: ${path}`);
      actualAliases.push(expected);
    } else {
      const expected = expectedFiles.get(path);
      if (!expected || !info.isFile() || info.nlink !== 1n) throw new SourceCopyError(`Verified projection file population changed: ${path}`);
      totalBytes += Number(info.size);
      if (totalBytes > receipt.limits.maxTotalBytes) throw new SourceCopyError("Verified projection byte limit exceeded");
      const bytes = readVerifiedFile(absolute, info, receipt.limits, true);
      try {
        actualFiles.push({ ...expected, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") });
      } finally { bytes.fill(0); }
    }
  };
  visit("");
  const observedFiles = new Map(actualFiles.map((file) => [file.path, file]));
  for (const [path, info] of observations) {
    const absolute = join(root, path);
    const parentChain = directoryChain(dirname(absolute));
    assertChain(parentChain);
    if (!sameEntry(info, lstatSync(absolute, { bigint: true }))) throw new SourceCopyError(`Verified projection changed during validation: ${path}`);
    if (info.isDirectory()) {
      // Read no further than the population already admitted: one name more is already a change.
      const changed = (): SourceCopyError => new SourceCopyError(`Verified projection directory population changed during validation: ${path}`);
      const observed = observedChildren.get(path)!;
      const children = readNamesBounded(absolute, observed.length, changed).sort(comparePath);
      if (children.length !== observed.length || children.some((name, index) => name !== observed[index])) throw changed();
    } else if (info.isSymbolicLink()) {
      const expected = expectedAliases.get(path)!;
      if (readlinkSync(absolute) !== expected.linkTarget || !inside(root, realpathSync.native(absolute))) {
        throw new SourceCopyError(`Verified projection alias changed during validation: ${path}`);
      }
    }
    const observed = observedFiles.get(path);
    if (observed) {
      // Same-size rewrites can share timestamps. Recheck content after later entries were read;
      // the caller must still own a quiescent projection rather than assume an atomic snapshot.
      const bytes = readVerifiedFile(absolute, info, receipt.limits, true);
      try {
        if (bytes.length !== observed.bytes || createHash("sha256").update(bytes).digest("hex") !== observed.sha256) {
          throw new SourceCopyError(`Verified projection content changed during validation: ${path}`);
        }
      } finally { bytes.fill(0); }
    }
    if (!sameEntry(info, lstatSync(absolute, { bigint: true }))) throw new SourceCopyError(`Verified projection changed during validation: ${path}`);
    assertChain(parentChain);
  }
  assertChain(chain);
  assertRoot(receipt.destinationRoot);
  if (actualFiles.length !== receipt.fileCount || totalBytes !== receipt.byteCount
    || projectionTreeDigest(actualDirectories, actualFiles, actualAliases) !== receipt.treeSha256) {
    throw new SourceCopyError("Verified source projection population or content changed");
  }
}

/**
 * Opt-in copy: failure refuses a complete receipt; legacy best-effort callers keep their behavior.
 * The caller must keep the source and owned destination quiescent: these bounded checks do not
 * provide an atomic filesystem snapshot against concurrent writers.
 */
export function copyFilteredSourceTreeVerified(source: string, destination: string, include: (path: string) => boolean,
  tracked?: readonly string[], overrides: Partial<VerifiedSourceCopyLimits> = {}): VerifiedSourceProjectionReceipt {
  const limits = verifiedLimits(overrides);
  const root = realpathSync.native(source), dest = realpathSync.native(destination);
  if (inside(root, dest) || inside(dest, root)) throw new SourceCopyError("Source scratch destination must be outside and disjoint from the target tree");
  const sourceChain = directoryChain(root), destChain = directoryChain(dest);
  const sourceRoot = identity(root, lstatSync(root, { bigint: true }));
  const destinationRoot = identity(dest, lstatSync(dest, { bigint: true }));
  readNamesBounded(dest, 0, () => new SourceCopyError("Verified source destination must be an empty owned directory"));
  const selected = tracked === undefined ? undefined : [...tracked].sort(comparePath);
  if (selected) {
    if (selected.length > limits.maxEntries || new Set(selected).size !== selected.length) throw new SourceCopyError("Invalid tracked source membership");
    for (const path of selected) sourcePath(path, limits);
  }
  const plan = sourceProjectionPlan(root, include, selected, limits);
  const destinationDirectories = new Map<string, BigIntStats>([["", lstatSync(dest, { bigint: true })]]);
  const assertDestination = (path: string): void => {
    assertRoot(destinationRoot); assertChain(destChain);
    for (let parent = posix(dirname(path));; parent = posix(dirname(parent))) {
      if (parent === ".") parent = "";
      const expected = destinationDirectories.get(parent);
      const current = lstatSync(join(dest, parent), { bigint: true });
      if (!expected || !current.isDirectory() || !sameObject(expected, current)) throw new SourceCopyError("Verified source destination ancestor changed");
      if (parent === "") break;
    }
  };
  for (const path of plan.directories.filter(Boolean).sort((a, b) => a.split("/").length - b.split("/").length || comparePath(a, b))) {
    assertDestination(path);
    mkdirSync(join(dest, path), { mode: 0o700 });
    destinationDirectories.set(path, lstatSync(join(dest, path), { bigint: true }));
    assertDestination(path);
  }
  const files: VerifiedSourceProjectionFile[] = [];
  let totalBytes = 0;
  for (const file of plan.files) {
    const expected = plan.observations.get(file.originPath)!;
    totalBytes += Number(expected.size);
    if (totalBytes > limits.maxTotalBytes) throw new SourceCopyError("Verified source projection exceeds its total byte limit");
    assertChain(sourceChain);
    const bytes = readVerifiedFile(join(root, file.originPath), expected, limits, false);
    let descriptor: number | undefined;
    try {
      assertDestination(file.path);
      descriptor = openSync(join(dest, file.path), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      const created = fstatSync(descriptor, { bigint: true });
      if (!created.isFile() || created.nlink !== 1n) throw new SourceCopyError("Verified source destination is not an exclusive regular file");
      assertDestination(file.path);
      let offset = 0;
      while (offset < bytes.length) {
        const written = writeSync(descriptor, bytes, offset, bytes.length - offset, offset);
        if (written === 0) throw new SourceCopyError("Verified source destination made no write progress");
        offset += written;
      }
      const written = fstatSync(descriptor, { bigint: true });
      if (!sameObject(created, written) || written.nlink !== 1n || written.size !== BigInt(bytes.length)
        || !sameEntry(written, lstatSync(join(dest, file.path), { bigint: true }))) throw new SourceCopyError("Verified source destination changed during write");
      assertDestination(file.path);
      files.push(Object.freeze({ ...file, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") }));
    } finally { bytes.fill(0); if (descriptor !== undefined) closeSync(descriptor); }
  }
  for (const alias of plan.aliases) {
    if (alias.disposition !== "rebased") continue;
    assertDestination(alias.path);
    symlinkSync(alias.linkTarget!, join(dest, alias.path), alias.kind === "directory" ? "dir" : "file");
    assertDestination(alias.path);
  }
  for (const file of files) {
    assertChain(sourceChain);
    const bytes = readVerifiedFile(join(root, file.originPath), plan.observations.get(file.originPath)!, limits, false);
    try {
      // Timestamps can hide same-size rewrites. Compare every copy, including materialized aliases
      // of an origin copied more than once; a last-digest-per-origin map would lose earlier bytes.
      if (bytes.length !== file.bytes || createHash("sha256").update(bytes).digest("hex") !== file.sha256) {
        throw new SourceCopyError(`Selected source content changed during copy: ${file.path}`);
      }
    } finally { bytes.fill(0); }
  }
  const after = sourceProjectionPlan(root, include, selected, limits);
  if (plan.state !== after.state) throw new SourceCopyError("Selected source membership, exclusions or alias graph changed during copy");
  assertChain(sourceChain); assertChain(destChain); assertRoot(sourceRoot); assertRoot(destinationRoot);
  const receipt: VerifiedSourceProjectionReceipt = Object.freeze({
    schemaVersion: 1, digestDomain: "harvey-source-projection-tree-v1", sourceRoot, destinationRoot, limits,
    selection: plan.selection, directories: Object.freeze(plan.directories), files: Object.freeze(files), aliases: Object.freeze(plan.aliases), sourceAliases: plan.sourceAliases,
    fileCount: files.length, byteCount: totalBytes, treeSha256: projectionTreeDigest(plan.directories, files, plan.aliases),
  });
  assertVerifiedSourceProjection(receipt);
  return receipt;
}

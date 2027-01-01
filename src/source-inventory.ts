// Product-source inventory shared by scanners that need to distinguish authored paths from
// dependency stores and configured build output. Directory names such as `reports`, `dist`, and
// `vendor` are not evidence by themselves: a product can legitimately author code below each.

import { accessSync, constants as fsConstants, existsSync, lstatSync, readlinkSync, realpathSync } from "node:fs";
import { basename, dirname, extname, isAbsolute, join, normalize, relative, resolve, sep } from "node:path";
import { createRequire } from "node:module";
import type * as TS from "typescript";
import { errorCause, foreignText, renderClientText, reportFrame, type ClientText, type ReportFrame } from "./client-path-text.js";
import { COSTLY_LINK_REASON, isCostlyLink, isSpecialFile, isUnreadablePathError, pathIsTooLong, readBytesInside, readEntriesSafe, readFileInside, readRegularFileBytes, readRegularFileText, realPathUnanswered, RefusedTargetFileError, statSafe } from "./fs-walk.js";
import { isStackOverflow, jsonNestingReason } from "./json-nesting.js";
import { lineRest } from "./line-rest.js";
import { aliasReason, childName, FolderNames, leadsUp, linkLookup, spellings, type Step, type TreeEntry, type TreeFolder } from "./source-links.js";
import { discoverWorkspaceInventory } from "./workspaces.js";

// GitLab #1408: the compiler is loaded on first use, not at import. Only a target's TypeScript or
// JavaScript config files need it, while every verified scan scope imports this module through two
// policy children; loading typescript under tsx cost each child ~0.7 s of CPU (MEASURED 2026-10-21,
// TSX_DISABLE_CACHE=1 as the policy child runs: 0.85 s for this module, 0.7 s of it typescript).
// A const holder and a function, not a module-level `let` or a Proxy: the environment census
// evaluates module declarations of files a registry imports and models neither.
const compilerModule: { loaded?: typeof TS } = {};
function typescript(): typeof TS {
  return compilerModule.loaded ??= createRequire(import.meta.url)("typescript") as typeof TS;
}

export interface SourceExclusion {
  path: string;
  reason: string;
  match: "anchored" | "any-depth" | "exact";
}

export interface SourceInventoryGap {
  /** `unreadable`: a directory the audit was not permitted to list, its path ending in `/` (GitLab #2152). */
  kind?: "source-alias" | "unreadable";
  path: string;
  reason: string;
}

// A gap as the inventory holds it: the reason's paths are still values, so one cause is one RawGap whichever
// inventory found it, and it is written for a directory only when an inventory is returned (GitLab !335 335-R2-1,
// 335-R3-1).
interface RawGap {
  kind?: SourceInventoryGap["kind"];
  path: string;
  cause: ClientText;
  /** Stands for names too long to open that have no gap of their own. */
  unlisted?: true;
}

/** A link a walk stops at, because it leads out of the tree or back, at one of its names. */
export interface UnfollowedLink {
  path: string;
  reason: string;
  /** GitLab#4079: its chain is too long to follow, so where it leads was not asked. */
  costly?: true;
  /** The path of every link on that name where it lies on disk, this one last: the paths Git may track. */
  links: readonly string[];
}

/**
 * Asks about the links that are not followed by any name. `unresolvedConfigurations` has a row for each at one name only,
 * so a reader that looks for a path of its own among the rows misses a link that another link leads to (504-R1-1).
 */
export interface UnfollowedLinks {
  /** The first such link on a name, the name itself included. */
  at(path: string): UnfollowedLink | undefined;
  /**
   * Each such link that a walk from `folder` meets, at one name. `enters` says which folder names the walk goes into. A
   * link that closes a cycle only by a longer way round is among them at the shorter name.
   */
  below(folder: string, enters: (name: string) => boolean): readonly UnfollowedLink[];
}

export interface ProductSourceInventory {
  /**
   * What is left out, each entry once, at one name. A folder that links inside the tree reach has other names too, and
   * `exclusionsFor` answers for every one of them (GitLab #3908).
   */
  excludedDirectories: readonly SourceExclusion[];
  /**
   * The same entries under every name links give them, for a reader that takes a list and does not ask. As long as the
   * names times the entries, so it is written only when asked for.
   */
  exclusionsByName(): readonly SourceExclusion[];
  unresolvedConfigurations: readonly SourceInventoryGap[];
  unfollowedLinks: UnfollowedLinks;
  compilerInputs: readonly string[];
  exclusionsFor(path: string): readonly SourceExclusion[];
  excludedDirectoryFor(path: string): SourceExclusion | undefined;
  jscpdIgnoreGlobs: readonly string[];
}

const FIXED_BOUNDARIES: readonly SourceExclusion[] = [
  { path: ".git", match: "any-depth", reason: "Git metadata is repository history, not product source" },
  { path: "node_modules", match: "any-depth", reason: "installed package dependencies are not product source" },
];

const VITE_CONFIG_NAMES = ["vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.cjs", "vite.config.mts", "vite.config.cts"];
const STRYKER_CONFIG_NAMES = [
  "stryker.config.json", "stryker.config.jsonc", "stryker.config.js", "stryker.config.ts",
  "stryker.config.mjs", "stryker.config.cjs", "stryker.config.mts", "stryker.config.cts",
];

const alwaysExcluded = Object.fromEntries(FIXED_BOUNDARIES.map((entry) => [entry.path, entry.reason]));

// GitLab #3911: what a configured exclusion is, recorded where it is added. A reason ends with a path the client
// chose, so no decision reads it.
type BoundaryKind = "dependency" | "declared-output";
/** `folder`: the folder of the configuration that declared it, whose other names give it other names. */
interface Boundary { reason: string; kind?: BoundaryKind; folder?: TreeFolder }

// Client-chosen paths key these: in an ordinary object a key named __proto__ is silently not stored (GitLab #3910).
// No prototype, rather than a Map, keeps the key order that decides which of two covering exclusions names the reason.
function pathTable<T>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

function posix(path: string): string {
  return normalize(path).replaceAll(sep, "/").replace(/^\.\//, "").replace(/\/$/, "");
}

// A repo-relative path, joined to its root as one argument: spread as one argument per folder, a path from a client's
// settings overflowed the call stack (GitLab #3932). The "./" keeps a leading slash under the root.
function under(root: string, path: string): string {
  return resolve(root, `./${path}`);
}

// TypeScript keeps no arguments on a diagnostic, only the finished message, and a message names absolute paths
// (TS5083 quotes the operator's full path to the file it did not read). The compiler does hold the template each
// code's message was built from, so the arguments are read back with it and a path argument is taken whole, whatever
// characters it holds (GitLab !335 335-R3-2, GitLab #2223). The table is compiler-internal: a message with no
// template, or one its template does not fit, is treated as text nothing is known about.
const diagnosticTemplates: { byCode?: Map<number, string> } = {};
function diagnosticTemplate(code: number): string | undefined {
  if (!diagnosticTemplates.byCode) {
    const table = (typescript() as unknown as { Diagnostics?: Record<string, { code?: unknown; message?: unknown } | undefined> }).Diagnostics ?? {};
    diagnosticTemplates.byCode = new Map(Object.values(table).flatMap((entry): [number, string][] => {
      return typeof entry?.code === "number" && typeof entry.message === "string" ? [[entry.code, entry.message]] : [];
    }));
  }
  return diagnosticTemplates.byCode.get(code);
}

// One left-to-right pass with indexOf: an include list or a path is client-sized text, and a backtracking pattern
// over several arguments would not be linear in it.
function messageArguments(template: string, message: string): { literals: string[]; values: string[] } | undefined {
  const literals = template.split(/\{\d+\}/);
  if (!message.startsWith(literals[0]!)) return undefined;
  const values: string[] = [];
  let position = literals[0]!.length;
  for (let index = 1; index < literals.length; index++) {
    const literal = literals[index]!;
    const last = index === literals.length - 1;
    const at = last ? message.length - literal.length : literal === "" ? -1 : message.indexOf(literal, position);
    if (at < position || !message.startsWith(literal, at)) return undefined;
    values.push(message.slice(position, at));
    position = at + literal.length;
  }
  return position === message.length ? { literals, values } : undefined;
}

function messageCause(code: number, message: string): ClientText {
  const source = `TS${code}`;
  const template = diagnosticTemplate(code);
  const parsed = template === undefined ? undefined : messageArguments(template, message);
  if (!parsed) return [foreignText(message, source)];
  const cause: (string | { absolutePath: string })[] = [parsed.literals[0]!];
  for (const [index, value] of parsed.values.entries()) {
    if (isAbsolute(value)) {
      // A path label is not searched for the operator's folders (client-path-text.ts), so it must be the argument and
      // nothing more. An argument ends at the first match of the literal after it, so only one that starts early, after
      // a path that held that literal, runs on over the message's next literal and argument (GitLab #2233). Such a value
      // goes back to being text: foreignText withholds it, and whatever it shows is searched like any other text.
      if (index > 0 && parsed.literals[index] && value.includes(parsed.literals[index])) return [foreignText(value, source)];
      cause.push({ absolutePath: value });
    } else {
      // TS5012 carries the operating system's own sentence as an argument, path and all.
      const shown = foreignText(value, source);
      if (shown !== value) return [shown];
      cause.push(value);
    }
    cause.push(parsed.literals[index + 1]!);
  }
  return cause;
}

/** A diagnostic as flattenDiagnosticMessageText(messageText, " ") lays it out, each message read with its own code. */
function diagnosticCause(diagnostic: Pick<TS.Diagnostic, "code" | "messageText">): ClientText {
  const chained = (chain: TS.DiagnosticMessageChain, indent: number): ClientText => [
    ...(indent ? [` ${"  ".repeat(indent)}`] : []),
    ...messageCause(chain.code, chain.messageText),
    ...(chain.next ?? []).flatMap((next) => chained(next, indent + 1)),
  ];
  return typeof diagnostic.messageText === "string" ? messageCause(diagnostic.code, diagnostic.messageText) : chained(diagnostic.messageText, 0);
}

function diagnosticCauses(diagnostics: readonly TS.Diagnostic[]): ClientText {
  return diagnostics.flatMap((diagnostic, index) => [...(index ? ["; "] : []), ...diagnosticCause(diagnostic)]);
}

/**
 * The inventory's reads of a target file (GitLab #2219). A file inside `boundary` (the target, or the workspace root
 * that declares it a member) is opened by readBytesInside, so a link out of the boundary, a FIFO or a device is refused
 * where it is opened. A path above the boundary is not the target's: it is a file the client's own configuration names
 * (`extends: "../../tsconfig.base.json"`) or an ancestor package.json productSourceInventoryForTarget probes, and is
 * read as a regular file with no root to hold it to; a gap reason names it as outside the target.
 */
/**
 * What a path is to the compiler's reads:
 * - `outside`: spelled outside the boundary; read as a regular file (#2257 records whether it should be read at all);
 * - `inside`: the target's own file, read through readBytesInside;
 * - `dependency`: inside by its spelling, and the first component that leaves the boundary is a dependency folder: a
 *   package entry, `node_modules/<name>` or `node_modules/@scope/<name>` (npm link, a `file:` dependency, a store
 *   outside the root), or a `node_modules` folder itself at any depth (a shared or cached install; operator ruling on
 *   GitLab #2354, which narrowed !348's hold). Read as a regular file, as main read it (GitLab !348 348-R1-1). Every
 *   `node_modules` is already a fixed dependency boundary of the inventory, so reading through one adds no product
 *   source; a directory above it that leaves the target is not one, and stays a `link`;
 * - `link`: inside by its spelling, leaving through any other link; absent to the compiler, and the link is named;
 * - `unreadable`: inside, and the audit may not read it (GitLab #2218); absent, named by M1-UNREAD-00.
 */
type CompilerPathKind = "outside" | "inside" | "dependency" | "link" | "unreadable";

interface TargetReads {
  text(path: string): string;
  /** Bytes of a file inside the boundary, for TypeScript's decoding. */
  insideBytes(path: string): Buffer;
  inside(path: string): boolean;
  classify(path: string): CompilerPathKind;
  /** The first component of `path` that is a link out of the boundary, if any. */
  escapingLink(path: string): string | undefined;
  /** Set once the walk of the tree meets a costly link (GitLab#4079); the compiler's file listings then go through Harvey's. */
  holdsCostlyLink?: true;
}

function targetReads(boundary: string): TargetReads {
  const root = resolve(boundary);
  // The native form for both sides of `leaves`: on a case-insensitive volume it spells a path as the disk does, and a
  // root given in another case must not make every file in it look outside.
  let realRoot = root;
  try {
    realRoot = realpathSync.native(root);
  } catch { /* an absent root: every read below reports it */ }
  const inside = (path: string): boolean => {
    const absolute = resolve(path);
    return pathIsInside(root, absolute) || pathIsInside(realRoot, absolute);
  };
  const unreadable = (path: string): boolean => {
    try {
      accessSync(path, fsConstants.R_OK);
      return false;
    } catch (error) {
      return isUnreadablePathError(error);
    }
  };
  // TypeScript asks whether a file exists many times per module it resolves, so each component's answer is kept.
  // "absent": the system does not answer for this component, so nothing beneath it can lead out and the walk ends.
  // Walking on kept a string for every folder of a client-configured path: 40,000 took 2 GB (GitLab #3941).
  const leavesBoundary = new Map<string, boolean | "absent">();
  const escapingLink = (path: string): string | undefined => {
    const absolute = resolve(path);
    const base = pathIsInside(root, absolute) ? root : realRoot;
    let current = base;
    for (const part of relative(base, absolute).split(sep).filter(Boolean)) {
      current = join(current, part);
      let leaves = leavesBoundary.get(current);
      if (leaves === undefined) {
        leaves = false;
        try {
          if (lstatSync(current).isSymbolicLink()) leaves = isCostlyLink(current) || !pathIsInside(realRoot, realpathSync.native(current));
        } catch (error) {
          leaves = realPathUnanswered(error, current) || "absent";
        }
        leavesBoundary.set(current, leaves);
      }
      if (leaves === "absent") return undefined;
      if (leaves) return current;
    }
    return undefined;
  };
  const dependencyFolder = (link: string): boolean => {
    const parent = dirname(link);
    return basename(link) === "node_modules" || basename(parent) === "node_modules"
      || (basename(parent).startsWith("@") && basename(dirname(parent)) === "node_modules");
  };
  const kinds = new Map<string, CompilerPathKind>();
  const classify = (path: string): CompilerPathKind => {
    let kind = kinds.get(path);
    if (kind === undefined) {
      const link = inside(path) ? escapingLink(path) : undefined;
      kind = !inside(path) ? "outside" : link ? (dependencyFolder(link) ? "dependency" : "link") : unreadable(path) ? "unreadable" : "inside";
      kinds.set(path, kind);
    }
    return kind;
  };
  return {
    insideBytes: (path) => readBytesInside(boundary, path),
    // A link out of the target that is not a package entry stays refused by readFileInside, which names why.
    text: (path) => ["outside", "dependency"].includes(classify(path)) ? readRegularFileText(path) : readFileInside(boundary, path),
    inside,
    escapingLink,
    classify,
  };
}

// TypeScript's own sys.readFile decoding (byte-order marks for UTF-16 and UTF-8), for the bytes a held read returns.
function compilerText(buffer: Buffer): string {
  if (buffer.length >= 2 && buffer[0] === 0xfe && buffer[1] === 0xff) {
    const swapped = Buffer.from(buffer.subarray(0, buffer.length & ~1));
    swapped.swap16();
    return swapped.toString("utf16le", 2);
  }
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.toString("utf16le", 2);
  if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) return buffer.toString("utf8", 3);
  return buffer.toString("utf8");
}

// GitLab #3941: what a client's configuration can make TypeScript do with one of its paths. It builds a regular
// expression from the file patterns (MEASURED, Node 24.19.0: an `include` 4,000 folders deep ended the process, which
// no catch handles; 2,000 did not), and under `nodenext` it looks for a package.json in every folder above each file,
// keeping each folder's path. 4,096 is Linux's PATH_MAX; 256 folders and 512 characters are far above a real tree.
const PATTERN_MAX_CHARS = 4096;
const PATTERN_MAX_FOLDERS = 256;
const LONG_PROBE_CHARS = 512;
const LONG_PROBE_BUDGET = 16 * 1024 * 1024;

/** A configuration Harvey will not let TypeScript finish reading. The message is Harvey's own words only. */
class RefusedConfigurationError extends Error {}

/**
 * What was kept from TypeScript: the file whose over-long setting was taken out, every pattern at once, or a
 * configuration file that is there and was not read as written.
 */
type Unapplied = { holder: string | undefined } | { unread: string } | { unexamined: string } | "too-large";

// Anything but "there is no such file" counts as there: a path the system refuses to answer about may well exist.
function onDisk(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch (error) {
    return !["ENOENT", "ENOTDIR", "ENAMETOOLONG"].includes((error as NodeJS.ErrnoException).code ?? "");
  }
}

// Bounded by the length test: a longer pattern is judged without being split.
function patternFits(pattern: string): boolean {
  return pattern.length <= PATTERN_MAX_CHARS && pattern.split(/[/\\]/, PATTERN_MAX_FOLDERS + 2).length <= PATTERN_MAX_FOLDERS + 1;
}

/**
 * A configuration's text with each over-long include, exclude and output folder taken out, or undefined where it holds
 * none. TypeScript builds a regular expression from these while it parses, before it lists any file, so they are taken
 * out of the text it is given: the file that holds one is named, and the rest of it, and every configuration that
 * extends or references it, is still read.
 */
function withoutLongPatterns(text: string): string | undefined {
  // Too little text to hold one, however it is escaped, or nested past what is parsed (the nesting screen and the
  // overflow catch answer that).
  if (text.length <= PATTERN_MAX_CHARS && (text.match(/[/\\]/g)?.length ?? 0) < PATTERN_MAX_FOLDERS) return undefined;
  // A setting is spelled out or written with an escape; a data file with neither is not parsed a second time.
  if (!/include|exclude|outDir|declarationDir|\\/.test(text) || jsonNestingReason(text)) return undefined;
  const config = typescript().parseConfigFileTextToJson("tsconfig.json", text).config as Record<string, unknown> | undefined;
  if (typeof config !== "object" || config === null) return undefined;
  const top = config.compilerOptions as Record<string, unknown> | null | undefined;
  const tooLong = (value: unknown): boolean => typeof value === "string" && !patternFits(value);
  const inList = [config.include, config.exclude].some((list) => Array.isArray(list) && list.some(tooLong));
  if (!inList && !tooLong(top?.outDir) && !tooLong(top?.declarationDir)) return undefined;
  // Written by a replacer, which leaves the parsed configuration itself as it was read.
  return JSON.stringify(config, function (this: unknown, key: string, value: unknown) {
    if (this === config && (key === "include" || key === "exclude") && Array.isArray(value)) return value.filter((item) => !tooLong(item));
    return this === top && (key === "outDir" || key === "declarationDir") && tooLong(value) ? undefined : value;
  });
}

/** Counts the characters of the long paths one configuration makes the compiler look for, and stops it at the budget. */
function longProbeMeter(): (path: string) => void {
  let spent = 0;
  return (path) => {
    if (path.length <= LONG_PROBE_CHARS) return;
    spent += path.length;
    if (spent > LONG_PROBE_BUDGET) {
      throw new RefusedConfigurationError(`this configuration, or a file it reaches, names paths so long that TypeScript's search of the folders above them was stopped before it exhausted memory (over ${LONG_PROBE_BUDGET} characters of paths longer than ${LONG_PROBE_CHARS})`);
    }
  };
}

/**
 * TypeScript's file reads for one configuration, held to the boundary (GitLab #2219): before, the compiler followed an
 * `extends` or a `references` entry through a link out of the target and applied that file's outDir. A file inside the
 * boundary is read through readBytesInside; one that leaves it is absent to the compiler (it is named by the
 * inventory's source-alias gap instead), and the compiler's realpath does not move a path out of the boundary. A
 * source file the audit may not read is absent too (GitLab #2218): before, the compiler listed it, failed to read it
 * and called the whole configuration incomplete, which left M4 ungraded over one file M1-UNREAD-00 already names.
 */
function heldCompilerReads(reads: TargetReads, meter: (path: string) => void, unapplied?: (what: Unapplied) => void, refusedLinks?: Set<string>, records: (path: string) => boolean = () => true): Pick<TS.System, "readFile" | "fileExists" | "directoryExists" | "readDirectory" | "realpath"> {
  const sys = typescript().sys;
  // A link a configuration reaches (`extends`, `references`) is recorded so its gap names it. A source file the program
  // imports through a link is not: it is no configuration, and the inventory's source-alias gap names a link in the
  // tree (GitLab !348 348-R1-1).
  const absent = (path: string): boolean => {
    const kind = reads.classify(path);
    if (kind === "link" && records(path)) refusedLinks?.add(reads.escapingLink(path)!);
    return kind === "link" || kind === "unreadable";
  };
  // GitLab #3941: TypeScript takes a configuration it is not given as one that is not there. One that is there and was
  // not delivered, whatever stopped it, is noted, so its compiled files are not taken to be none.
  const undelivered = (path: string): undefined => {
    if (/\.json$/i.test(path) && onDisk(path)) unapplied?.({ unread: path });
    return undefined;
  };
  return {
    readFile: (path) => {
      if (absent(path)) return undelivered(path);
      let text: string;
      try {
        // Above the boundary (an `extends` the client names, the compiler's own lib files) and beneath a linked package a
        // file is still opened without blocking: TypeScript's own read hung the inventory on a FIFO there.
        text = compilerText(reads.classify(path) === "inside" ? reads.insideBytes(path) : readRegularFileBytes(path));
      } catch {
        return undelivered(path);
      }
      if (!/\.json$/i.test(path)) return text;
      try {
        const shortened = withoutLongPatterns(text);
        if (shortened !== undefined) {
          unapplied?.({ holder: path });
          return shortened;
        }
      } catch {
        // The text as it is may hold what ends the process, so it is not handed on.
        unapplied?.({ unexamined: path });
        return undefined;
      }
      // The compiler reads past a syntax error and keeps what it can, so what it compiles is not what was written.
      try {
        if (unapplied && typescript().parseConfigFileTextToJson(path, text).error) unapplied({ unread: path });
      } catch {
        unapplied?.({ unread: path });
      }
      return text;
    },
    fileExists: (path) => {
      meter(path);
      const found = sys.fileExists(path) && !absent(path);
      // TypeScript asks before it reads an `extends` written without its ending, and reads nothing when told no.
      if (!found) undelivered(path);
      return found;
    },
    directoryExists: (path) => {
      meter(path);
      return sys.directoryExists(path);
    },
    // The default exclude TypeScript builds from an output folder is absolute, so it can pass the limit where the
    // setting did not. It is left out and the rest are listed, which lists more. With no include left the answer is
    // nothing: TypeScript reads an empty list as every file.
    readDirectory: (directory, extensions, excludes, includes, depth) => {
      const keptExcludes = excludes?.filter(patternFits);
      const keptIncludes = includes?.filter(patternFits);
      if ((keptIncludes?.length ?? 0) < (includes?.length ?? 0) || (keptExcludes?.length ?? 0) < (excludes?.length ?? 0)) unapplied?.({ holder: undefined });
      if (keptIncludes?.length === 0 && includes!.length > 0) return [];
      try {
        const listed = reads.holdsCostlyLink
          ? listedByPattern(reads, directory, extensions, keptExcludes, keptIncludes, depth)
          : sys.readDirectory(directory, extensions, keptExcludes, keptIncludes, depth);
        return listed.filter((path) => !["link", "unreadable"].includes(reads.classify(path)));
      } catch (error) {
        // Many patterns together can pass what a regular expression holds; the error quotes every one, under the
        // operator's absolute path (GitLab #3941).
        if (!(error instanceof SyntaxError) || !error.message.startsWith("Invalid regular expression")) throw error;
        unapplied?.("too-large");
        return [];
      }
    },
    realpath: (path) => {
      const real = sys.realpath ? sys.realpath(path) : path;
      return reads.classify(path) !== "dependency" && reads.inside(path) && !reads.inside(real) ? path : real;
    },
  };
}

// GitLab#4079: TypeScript's own `readDirectory` follows every link its patterns reach, whatever following it costs. This is
// the same matcher (`matchFiles`, which `sys.readDirectory` calls; not in the public types) over listings that leave a
// costly link out.
function listedByPattern(reads: TargetReads, directory: string, extensions: readonly string[] | undefined, excludes: readonly string[] | undefined, includes: readonly string[] | undefined, depth: number | undefined): string[] {
  const compiler = typescript() as typeof TS & {
    matchFiles: (path: string, extensions: readonly string[] | undefined, excludes: readonly string[] | undefined, includes: readonly string[] | undefined, useCaseSensitiveFileNames: boolean, currentDirectory: string, depth: number | undefined, entries: (path: string) => { files: string[]; directories: string[] }, realpath: (path: string) => string) => string[];
  };
  const entries = (path: string): { files: string[]; directories: string[] } => {
    const found = { files: [] as string[], directories: [] as string[] };
    try {
      // Nothing listed through a refused link is kept, and each step through it walks its whole chain (GitLab#4094).
      if (reads.classify(path || ".") === "link") return found;
      for (const entry of readEntriesSafe(path || ".").entries) {
        if (entry.isDirectory) found.directories.push(entry.name);
        else if (!isSpecialFile(entry.path)) found.files.push(entry.name);
      }
    } catch {
      return { files: [], directories: [] };
    }
    found.files.sort();
    found.directories.sort();
    return found;
  };
  const sys = compiler.sys;
  return compiler.matchFiles(directory, extensions, excludes, includes, sys.useCaseSensitiveFileNames, process.cwd(), depth, entries, (path) => sys.realpath?.(path) ?? path);
}

function readJsonc(path: string, read: (path: string) => string): { value?: Record<string, unknown>; cause?: ClientText } {
  let text: string;
  try {
    // Read before touching `ts`: an absent file (most ancestor package.json probes) must not load the compiler.
    text = read(path);
  } catch (err) {
    return { cause: errorCause(err) };
  }
  const deep = jsonNestingReason(text);
  if (deep) return { cause: [`not read, because ${deep}`] };
  try {
    const parsed = typescript().parseConfigFileTextToJson(path, text);
    if (parsed.error) return { cause: diagnosticCause(parsed.error) };
    return typeof parsed.config === "object" && parsed.config !== null
      ? { value: parsed.config as Record<string, unknown> }
      : { cause: ["configuration root is not an object"] };
  } catch (err) {
    return { cause: errorCause(err) };
  }
}

function readJson(path: string, read: (path: string) => string): Record<string, unknown> | undefined {
  return readJsonc(path, read).value;
}

function unwrapExpression(node: TS.Expression): TS.Expression {
  let current = node;
  while (
    typescript().isParenthesizedExpression(current)
    || typescript().isAsExpression(current)
    || typescript().isSatisfiesExpression(current)
    || typescript().isTypeAssertionExpression(current)
  ) current = current.expression;
  if (
    typescript().isCallExpression(current)
    && current.arguments.length === 1
    && ((typescript().isIdentifier(current.expression) && current.expression.text === "defineConfig")
      || (typescript().isPropertyAccessExpression(current.expression) && current.expression.name.text === "defineConfig"))
  ) return unwrapExpression(current.arguments[0]!);
  return current;
}

function staticValue(node: TS.Expression): unknown | undefined {
  const value = unwrapExpression(node);
  if (typescript().isStringLiteralLike(value)) return value.text;
  if (typescript().isNumericLiteral(value)) return Number(value.text);
  if (value.kind === typescript().SyntaxKind.TrueKeyword) return true;
  if (value.kind === typescript().SyntaxKind.FalseKeyword) return false;
  if (value.kind === typescript().SyntaxKind.NullKeyword) return null;
  if (typescript().isArrayLiteralExpression(value)) {
    const items: unknown[] = [];
    for (const element of value.elements) {
      if (typescript().isSpreadElement(element)) return undefined;
      const item = staticValue(element as TS.Expression);
      if (item === undefined) return undefined;
      items.push(item);
    }
    return items;
  }
  if (!typescript().isObjectLiteralExpression(value)) return undefined;
  const object: Record<string, unknown> = {};
  for (const property of value.properties) {
    if (!typescript().isPropertyAssignment(property)) return undefined;
    const name = typescript().isIdentifier(property.name) || typescript().isStringLiteralLike(property.name) || typescript().isNumericLiteral(property.name)
      ? property.name.text
      : undefined;
    if (name === undefined) return undefined;
    const child = staticValue(property.initializer);
    if (child === undefined) return undefined;
    object[name] = child;
  }
  return object;
}

/** Read only a literal exported object. Imports, spreads, identifiers and computed values stay unresolved. */
function readConfigExportExpression(path: string, read: (path: string) => string = readRegularFileText): { expression?: TS.Expression; cause?: ClientText; executable?: boolean } {
  let text: string;
  try {
    text = read(path);
  } catch (err) {
    return { cause: errorCause(err) };
  }
  try {
    const source = typescript().createSourceFile(path, text, typescript().ScriptTarget.Latest, true,
      path.endsWith(".ts") || path.endsWith(".mts") || path.endsWith(".cts") ? typescript().ScriptKind.TS : typescript().ScriptKind.JS);
    let expression: TS.Expression | undefined;
    let executable = false;
    for (const statement of source.statements) {
      if (typescript().isExportAssignment(statement) && !statement.isExportEquals) {
        expression = statement.expression;
        continue;
      }
      if (
        typescript().isExpressionStatement(statement)
        && typescript().isBinaryExpression(statement.expression)
        && statement.expression.operatorToken.kind === typescript().SyntaxKind.EqualsToken
        && statement.expression.left.getText(source) === "module.exports"
      ) {
        expression = statement.expression.right;
        continue;
      }
      // Even an import used only to wrap the object can execute module initialization. Consumers
      // that replace a JS/TS config must preserve that behavior through a wrapper rather than
      // serializing the literal object and silently dropping the import.
      if (!(typescript().isImportDeclaration(statement) && statement.importClause?.isTypeOnly)) executable = true;
    }
    return expression ? { expression, executable } : { cause: ["no static default/module.exports object"] };
  } catch (err) {
    return { cause: errorCause(err) };
  }
}

function staticConfigObject(path: string, read: (path: string) => string = readRegularFileText): { value?: Record<string, unknown>; cause?: ClientText; executable?: boolean } {
  if ([".json", ".jsonc"].includes(extname(path))) return { ...readJsonc(path, read), executable: false };
  const parsed = readConfigExportExpression(path, read);
  if (!parsed.expression) return { cause: parsed.cause };
  try {
    const value = staticValue(parsed.expression);
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? { value: value as Record<string, unknown>, executable: parsed.executable }
      : { cause: ["export is not a fully static object"] };
  } catch (err) {
    return { cause: errorCause(err) };
  }
}

/** A caller names the configuration file itself, so an error names it relative to its own directory. */
export function readStaticConfigObject(path: string): { value?: Record<string, unknown>; error?: string; executable?: boolean } {
  const { cause, ...parsed } = staticConfigObject(path);
  return cause ? { ...parsed, error: renderClientText(cause, reportFrame(dirname(path))) } : parsed;
}

function objectProperty(expression: TS.Expression, name: string): { expression?: TS.Expression; unresolved?: boolean } {
  const object = unwrapExpression(expression);
  if (!typescript().isObjectLiteralExpression(object)) return { unresolved: true };
  let found: TS.Expression | undefined;
  let unresolved = false;
  for (const property of object.properties) {
    if (typescript().isSpreadAssignment(property)) {
      unresolved = true;
      continue;
    }
    const propertyName = "name" in property && property.name
      && (typescript().isIdentifier(property.name) || typescript().isStringLiteralLike(property.name) || typescript().isNumericLiteral(property.name))
      ? property.name.text
      : undefined;
    if (propertyName === undefined) {
      unresolved = true;
      continue;
    }
    if (propertyName !== name) continue;
    if (typescript().isPropertyAssignment(property)) found = property.initializer;
    else unresolved = true;
  }
  return { ...(found ? { expression: found } : {}), ...(unresolved ? { unresolved: true } : {}) };
}

// Vite's output remains `dist` when unrelated config fields are dynamic. Reading the whole object
// would conflate an executable lib-entry/plugin expression with an unknown output boundary and
// make quality-scan reject findings that Knip produced successfully.
function readViteOutputDirectory(path: string, read: (path: string) => string): { output?: string; cause?: ClientText } {
  const parsed = readConfigExportExpression(path, read);
  if (!parsed.expression) return { cause: parsed.cause };
  const build = objectProperty(parsed.expression, "build");
  if (build.unresolved) return { cause: ["Vite build output is obscured by a spread or computed property"] };
  if (!build.expression) return { output: "dist" };
  const outDir = objectProperty(build.expression, "outDir");
  if (outDir.unresolved) return { cause: ["Vite build.outDir is obscured by a spread or computed property"] };
  if (!outDir.expression) return { output: "dist" };
  const value = staticValue(outDir.expression);
  return typeof value === "string"
    ? { output: value }
    : { cause: ["Vite build.outDir is not a static string"] };
}

function hasDependency(pkg: Record<string, unknown> | undefined, name: string): boolean {
  if (!pkg) return false;
  return ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"].some((key) => {
    const entries = pkg[key];
    return typeof entries === "object" && entries !== null && name in entries;
  });
}

function addRelativeDirectory(exclusions: Record<string, Boundary>, value: unknown, reason: string, kind?: BoundaryKind, folder?: TreeFolder): void {
  if (typeof value !== "string" || value.length === 0) return;
  const normalized = normalize(value).replaceAll(sep, "/").replace(/^\.\//, "").replace(/\/$/, "");
  if (!normalized || normalized === "." || normalized.startsWith("../") || normalized.startsWith("/")) return;
  exclusions[normalized] = { reason, kind, folder };
}

function resolveTsOutput(configPath: string, read: (path: string) => string, seen = new Set<string>()): { output?: string; declaredAt?: string } {
  const absolute = resolve(configPath);
  if (seen.has(absolute)) return {};
  seen.add(absolute);
  const config = readJson(absolute, read);
  const compiler = config?.compilerOptions;
  const output = typeof compiler === "object" && compiler !== null ? (compiler as Record<string, unknown>).outDir : undefined;
  if (typeof output === "string") return { output, declaredAt: absolute };
  const inherited = config?.extends;
  if (typeof inherited !== "string" || (!inherited.startsWith(".") && !inherited.startsWith("/"))) return {};
  let parent = resolve(dirname(absolute), inherited);
  if (!extname(parent)) parent += ".json";
  return existsSync(parent) ? resolveTsOutput(parent, read, seen) : {};
}

interface TypeScriptOutputPlan {
  configPath: string;
  outputDirectories: readonly string[];
  outputDeclaredAt?: string;
  inputFiles: readonly string[];
  emittedFiles: readonly string[];
  referencedConfigs: readonly string[];
  emissionDisabled?: string;
  cause?: ClientText;
  /** Links out of the boundary the configuration itself reaches, each named in a source-alias gap (GitLab !348 348-R1-1). */
  refusedLinks?: readonly string[];
  /** A limit kept part of this configuration from TypeScript, so the files it compiles are not all known. */
  inputsUnknown?: boolean;
}

// Plans contain only filenames and diagnostics. They live for one synchronous inventory
// request, so workspace rebasing reuses work without retaining Programs or stale source state.
type TypeScriptOutputPlans = Map<string, TypeScriptOutputPlan>;

function compilerEmittedFiles(program: TS.Program, options: TS.CompilerOptions): string[] | undefined {
  if (options.noEmit || options.noEmitOnError || options.declaration || options.composite || options.emitDeclarationOnly) return undefined;
  // This compiler-native enumerator uses the same input closure, project-reference redirects,
  // common source directory and output paths as emit, without creating its type/transform graph.
  // Its internal contract is verified against this exact version; upgrades use real emit until
  // parity is re-established. Option diagnostics must already be empty (including collisions).
  const compiler = typescript() as typeof TS & {
    forEachEmittedFile?: (
      host: TS.Program,
      action: (paths: Record<string, unknown>) => void,
      sourceFile: undefined,
      forceDtsEmit: false,
      onlyBuildInfo: false,
      includeBuildInfo: true,
    ) => unknown;
  };
  if (typescript().version !== "5.9.3" || typeof compiler.forEachEmittedFile !== "function") return undefined;
  const emittedFiles: string[] = [];
  const pathKeys = new Set(["jsFilePath", "sourceMapFilePath", "declarationFilePath", "declarationMapPath", "buildInfoPath"]);
  try {
    compiler.forEachEmittedFile(program, (paths) => {
      for (const [key, path] of Object.entries(paths)) {
        if (!pathKeys.has(key) || (path !== undefined && typeof path !== "string")) throw new Error("Unsupported TypeScript output-path contract");
        if (typeof path === "string") emittedFiles.push(resolve(path));
      }
    }, undefined, false, false, true);
    return emittedFiles;
  } catch {
    // Never turn an unavailable or changed compiler adapter into false output exclusions.
    return undefined;
  }
}

function pathIsInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !rel.startsWith("/"));
}

function unresolvedPlan(configPath: string, cause: ClientText): TypeScriptOutputPlan {
  return { configPath, outputDirectories: [], inputFiles: [], emittedFiles: [], referencedConfigs: [], cause };
}

// Compiler inputs are what keep authored source in the scan when a configuration calls its folder build output, so
// whatever hides inputs must not let any such folder be left out (configuredOutputDirectories reads the mark, and says
// what it retained).
function withUnknownInputs(plan: TypeScriptOutputPlan): TypeScriptOutputPlan {
  return { ...plan, inputsUnknown: true };
}

// GitLab #2205: a tsconfig nested past what TypeScript's recursive configuration parser survives ended the whole
// scan with RangeError before any depth screen ran. It is screened before the parse and, for an `extends` or
// `references` chain the screen did not read, caught: either way the inventory records it as an unresolved
// configuration and runs with its defaults for that input.
function typescriptOutputPlan(configPath: string, reads: TargetReads): TypeScriptOutputPlan {
  let text: string | undefined;
  try {
    text = reads.text(configPath);
  } catch (error) {
    // A FIFO would block TypeScript's own read (GitLab #2174), and a link out of the target is not read (GitLab
    // #2219). Unreadable or absent: that read reports it below.
    if (error instanceof RefusedTargetFileError) {
      const refused = unresolvedPlan(configPath, [error.message]);
      return onDisk(configPath) ? withUnknownInputs(refused) : refused;
    }
  }
  const deep = text === undefined ? undefined : jsonNestingReason(text);
  if (deep) return withUnknownInputs(unresolvedPlan(configPath, [`not read, because ${deep}`]));
  try {
    return typescriptOutputPlanUnscreened(configPath, reads);
  } catch (error) {
    if (isStackOverflow(error)) return withUnknownInputs(unresolvedPlan(configPath, ["not read, because TypeScript overflowed the call stack on the nesting of this configuration or one it extends or references"]));
    if (error instanceof RefusedConfigurationError) return withUnknownInputs(unresolvedPlan(configPath, [`not read, because ${error.message}`]));
    if (error instanceof SyntaxError && error.message.startsWith("Invalid regular expression")) {
      return withUnknownInputs(unresolvedPlan(configPath, ["not read, because the file patterns of this configuration, or one it extends or references, are together too large for TypeScript's file matching"]));
    }
    throw error;
  }
}

function typescriptOutputPlanUnscreened(configPath: string, reads: TargetReads): TypeScriptOutputPlan {
  const diagnostics: TS.Diagnostic[] = [];
  const refusedLinks = new Set<string>();
  const meter = longProbeMeter();
  const unapplied = new Set<Unapplied>();
  const parsed = typescript().getParsedCommandLineOfConfigFile(configPath, {}, {
    ...typescript().sys,
    ...heldCompilerReads(reads, meter, (what) => unapplied.add(what), refusedLinks),
    onUnRecoverableConfigFileDiagnostic: (diagnostic) => diagnostics.push(diagnostic),
  });
  // A file the configuration reaches through a link out is absent to the compiler, which then reports it missing. The
  // link is the cause, so TypeScript's missing-file diagnostics for it (TS5058, TS5083, TS6053) give way to a sentence
  // naming the link.
  const withoutMissing = (found: readonly TS.Diagnostic[]): TS.Diagnostic[] => refusedLinks.size === 0 ? [...found] : found.filter((diagnostic) => ![5058, 5083, 6053].includes(diagnostic.code));
  const causeOf = (found: readonly TS.Diagnostic[]): ClientText | undefined => {
    const kept = withoutMissing(found);
    const linkCause: ClientText = [...refusedLinks].sort().flatMap((link, index) => [
      ...(index ? ["; "] : []), "it reaches ", { absolutePath: link }, ", a symbolic link out of the target, which was not followed",
    ]);
    const parts = [...(kept.length > 0 ? [diagnosticCauses(kept)] : []), ...(linkCause.length > 0 ? [linkCause] : [])];
    return parts.length === 0 ? undefined : parts.flatMap((part, index) => [...(index ? ["; "] : []), ...part]);
  };
  const linksOf = (): { refusedLinks?: string[] } => refusedLinks.size ? { refusedLinks: [...refusedLinks].sort() } : {};
  if (!parsed) {
    return withUnapplied({ ...unresolvedPlan(configPath, causeOf(diagnostics) ?? ["TypeScript could not resolve the effective configuration"]), ...linksOf() }, unapplied);
  }
  // TS18002/TS18003 describe an empty project population, not an unreadable output boundary.
  // They are common in solution configs and must not turn an otherwise exact inventory partial.
  const errors = withoutMissing([...diagnostics, ...parsed.errors.filter((diagnostic) => ![18002, 18003].includes(diagnostic.code))]);
  const declared = resolveTsOutput(configPath, reads.text);
  const emittedFiles: string[] = [];
  // Config fileNames are entry points, not the compiler's complete input population. Resolve
  // imports, triple-slash references and project references before classifying any output path.
  const host = Object.assign(typescript().createCompilerHost(parsed.options), heldCompilerReads(reads, meter, undefined, refusedLinks, (file) => /\.json$/i.test(file)));
  const program = typescript().createProgram({ rootNames: parsed.fileNames, options: parsed.options, projectReferences: parsed.projectReferences, host });
  const inputFiles = program.getSourceFiles()
    .filter((file) => !program.isSourceFileDefaultLibrary(file))
    .map((file) => resolve(file.fileName));
  for (const diagnostic of program.getOptionsDiagnostics()) errors.push(diagnostic);
  const plannedFiles = errors.length === 0 ? compilerEmittedFiles(program, parsed.options) : undefined;
  // Diagnostics-sensitive emission still runs the exact compiler, without writing to the tree.
  // This preserves semantic-error blocking and per-file declaration diagnostics.
  const emission = plannedFiles === undefined
    ? program.emit(undefined, (file) => emittedFiles.push(resolve(file)))
    : { emitSkipped: false, diagnostics: [] };
  for (const file of plannedFiles ?? []) emittedFiles.push(file);
  for (const diagnostic of emission.diagnostics) errors.push(diagnostic);
  const outputDirectories = [parsed.options.outDir, parsed.options.declarationDir]
    .filter((path): path is string => typeof path === "string").map((path) => resolve(path));
  const plan: TypeScriptOutputPlan = {
    configPath,
    outputDirectories: [...new Set(outputDirectories)],
    ...(declared.declaredAt ? { outputDeclaredAt: declared.declaredAt } : {}),
    inputFiles,
    emittedFiles: [...new Set(emittedFiles)],
    referencedConfigs: (parsed.projectReferences ?? []).map(typescript().resolveProjectReferencePath),
    ...(parsed.options.noEmit ? { emissionDisabled: "noEmit is enabled" }
      : emission.emitSkipped && emittedFiles.length === 0 ? { emissionDisabled: "the compiler blocked emission" } : {}),
    ...(causeOf(errors) ? { cause: causeOf(errors) } : {}),
    ...linksOf(),
  };
  return withUnapplied(plan, unapplied);
}

/** The plan as it is, or marked and saying what was kept from TypeScript. */
function withUnapplied(plan: TypeScriptOutputPlan, unapplied: ReadonlySet<Unapplied>): TypeScriptOutputPlan {
  if (unapplied.size === 0) return plan;
  const named = (pick: (what: Exclude<Unapplied, "too-large">) => string | undefined): string[] =>
    [...new Set([...unapplied].flatMap((what) => what === "too-large" ? [] : pick(what) ?? []))].sort();
  const holders = named((what) => "holder" in what ? what.holder : undefined);
  const unread = named((what) => "unread" in what ? what.unread : undefined);
  const unexamined = named((what) => "unexamined" in what ? what.unexamined : undefined);
  const unnamed = [...unapplied].some((what) => what !== "too-large" && "holder" in what && what.holder === undefined);
  const left: ClientText[] = [
    ...unexamined.map((path): ClientText => ["a configuration file could not be examined for over-long values, so TypeScript was not given it: ", { absolutePath: path }]),
    ...holders.map((holder): ClientText => [
      `a file pattern or output folder longer than ${PATTERN_MAX_CHARS} characters or ${PATTERN_MAX_FOLDERS} folders was not applied, the limit set because TypeScript's file matching ends the process on a much longer one; it is set in `,
      { absolutePath: holder },
    ]),
    ...(holders.length === 0 && unnamed ? [[`a file pattern or excluded folder of this configuration, or one it extends, is longer than ${PATTERN_MAX_CHARS} characters or ${PATTERN_MAX_FOLDERS} folders once resolved, and was not applied`]] : []),
    ...(unapplied.has("too-large") ? [["the file patterns of this configuration, or one it extends, are together too large for TypeScript's file matching, so none was applied"]] : []),
  ];
  // A configuration that was not read already has TypeScript's own sentence or the link's; it is named here only when
  // nothing else says the plan is incomplete.
  if (left.length === 0 && !plan.cause) for (const path of unread) left.push(["a configuration file is there and was not read as written: ", { absolutePath: path }]);
  const cause = [...(plan.cause ? [plan.cause] : []), ...left].flatMap((part, index) => [...(index ? ["; "] : []), ...part]);
  return withUnknownInputs({ ...plan, ...(cause.length > 0 ? { cause } : {}) });
}

function npmrcStoreDir(path: string, read: (path: string) => string): string | undefined {
  try {
    for (const raw of read(path).split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      // GitLab #2220: `\s*=\s*(.+)$` retried every split of a blank run before a line terminator (MEASURED: 2.3 s at
      // 40,000 blanks); lineRest reads the same value linearly.
      const stored = lineRest(line, /^(?:store-dir|storeDir)\s*=/, true);
      if (!stored) continue;
      const value = stored.value.replace(/^['"]|['"]$/g, "");
      return /\$\{|%[^%]+%/.test(value) ? undefined : value;
    }
  } catch { /* unreadable configuration remains unresolved */ }
  return undefined;
}

interface ConfiguredSourceBoundaries extends InventoryAnswers {
  /** Every file, at the name its folder's facts are recorded at. */
  sourceFiles: string[];
  /** The other names links give these files. */
  otherNames(files: readonly string[]): string[];
  gaps: RawGap[];
  compilerInputs: readonly string[];
  /** Configurations whose compiled files are not all known, here or in the inventory this one is scoped from. */
  unread: readonly string[];
}

/** What is left out, in the forms its readers ask for it. */
interface InventoryAnswers {
  entries: readonly SourceExclusion[];
  exclusionsFor(path: string): readonly SourceExclusion[];
  byName(): readonly SourceExclusion[];
  /** Every name at which a walk meets a folder link that leads out of the tree or back, and stops. */
  unfollowedFolders(): readonly string[];
  /** The other spellings of a path through links, the last link first. */
  spellingsOf(path: string): readonly string[];
  links: UnfollowedLinks;
}

// How much the search for shorter names does that opens nothing before what is left is taken for a link out of the tree: a
// chain of links can give a folder more names than can be tried. A folder entered is counted unless something was opened
// in it or beneath it, a try at an entry unless it opened (504-R4-1), and each name of a folder that the system turns
// down (GitLab #4092). The later search for a name that opens a link counts each link it asks a name about (GitLab #4103).
// What is not counted is bounded by the tree: an entry is opened once, a real folder is listed and
// reopened at most once, and each of those leaves no more folders uncounted than are on one path.
// The longest search measured (macOS, 2026-12-31) took 17 s: links that give one folder of 40,000 folders many names,
// which it reads through once for each name, so a wider folder takes longer. 17 levels of paired links into a folder of
// 500 folders took 0.3 s, and 61 s while the names turned down were not counted.
const UNTOLD_NAMES = 50_000;

// GitLab #4104: links that double at each level give folders more too-long names than can each be listed: 8 levels of
// paired links into 500 folders give 128,000, and each level more doubles them. The first LISTED_NAMES are listed, the
// rest counted in one row, and the walk that meets them stops after LOOKED_ENTRIES entries.
const LISTED_NAMES = 1_000;
const LOOKED_ENTRIES = 200_000;

function unlistedLabel(more: number, all: boolean): string {
  if (all) return `(${more} more names too long to open, not listed)`;
  return more > 0 ? `(at least ${more} more names too long to open, not listed; not all looked for)` : "(names too long to open, not all looked for)";
}

function unlistedGap(path: string, listed: number, more: number, all: boolean): RawGap {
  return {
    kind: "unreadable",
    unlisted: true,
    path,
    cause: [`links give folders or files names too long for the system to open. ${listed} of those names are listed, each in its own row, and ${all
      ? `${more} more were counted and are not listed`
      : `${more > 0 ? `at least ${more} more were met and are not listed; ` : ""}the audit stopped looking for them after ${LOOKED_ENTRIES} entries, so there may be more, and how many is not known`}. Nothing was read by any name that is not listed, and the inventory used its defaults for whatever it holds`],
  };
}

interface StaticCopyStep {
  source: string;
  destination: string;
  order: number;
}

// What a link's one row says of its other names. Each has to hold at every name: src/source-inventory-superset.ts asks.
export const LEFT_OUT_NAMES = "Where links inside the tree give it other names, those are left out in the same way and are not listed";
export const CYCLE_NAMES = "Links inside the tree can lead to it by other names, which are not listed. It is left out under every name that comes back to a folder already on it; under any other it may be followed";

const TSCONFIG_NAME = /^tsconfig(?:\.[\w.-]+)?\.json$/;

// A value longer than any path a filesystem accepts (PATH_MAX is 4,096 bytes on Linux) names nothing, so it stays
// unresolved. The bound also stops a client script that grows a variable by a segment per line, or repeats one
// reference across a line, from building values quadratic in its length (GitLab #2220: MEASURED, a 20,000-line chain of
// `V<i>=$V<i+1>/d` ran the inventory out of memory).
const SHELL_PATH_MAX = 4096;

function staticShellPath(token: string, variables: ReadonlyMap<string, string>): string | undefined {
  let value = token.trim();
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    value = value.slice(1, -1);
  }
  let substituted = 0;
  value = value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_match, braced: string | undefined, plain: string | undefined) => {
    const resolved = variables.get(braced ?? plain ?? "") ?? "\0";
    substituted += resolved.length;
    return substituted > SHELL_PATH_MAX ? "\0" : resolved;
  });
  if (value.includes("\0") || value.length > SHELL_PATH_MAX || /[$`*?{}[\]]/.test(value)) return undefined;
  return resolve(value);
}

// The directory operand of `$(cd <dir> && pwd)`, the capture `^\$\(cd\s+["']?(.+?)["']?\s+&&\s+pwd\)$` takes, read with
// string operations (GitLab #2220): that pattern retried every split of a long blank run in a client script's value,
// quadratic in its length (MEASURED: 1.3 s at 40,000 blanks).
function physicalDirOperand(expression: string): string | undefined {
  const PWD = "pwd)";
  if (!expression.startsWith("$(cd") || !expression.endsWith(PWD)) return undefined;
  const and = expression.lastIndexOf("&&", expression.length - PWD.length - 3);
  if (and === -1 || !/^\s+$/.test(expression.slice(and + 2, -PWD.length))) return undefined;
  const head = expression.slice("$(cd".length, and);
  if (!/^\s/.test(head) || !/\s$/.test(head)) return undefined;
  let operand = head.trim();
  if (operand.length > 1 && `"'`.includes(operand[0]!)) operand = operand.slice(1);
  if (operand.length > 1 && `"'`.includes(operand.at(-1)!)) operand = operand.slice(0, -1);
  return operand !== "" && !/[\n\r\u2028\u2029]/.test(operand) ? operand : undefined;
}

/** A binary min-heap of numbers, for the (pass, line) order staticCopySteps reads assignments in. */
function numberHeap(initial: readonly number[]): { push(value: number): void; pop(): number | undefined } {
  const items: number[] = [];
  const push = (value: number): void => {
    let at = items.push(value) - 1;
    while (at > 0 && items[(at - 1) >> 1]! > value) {
      items[at] = items[(at - 1) >> 1]!;
      at = (at - 1) >> 1;
    }
    items[at] = value;
  };
  for (const value of initial) push(value);
  return {
    push,
    pop: () => {
      const top = items[0];
      const last = items.pop();
      if (items.length === 0 || last === undefined) return top;
      let at = 0;
      for (;;) {
        const child = 2 * at + 1;
        if (child >= items.length) break;
        const least = child + 1 < items.length && items[child + 1]! < items[child]! ? child + 1 : child;
        if (items[least]! >= last) break;
        items[at] = items[least]!;
        at = least;
      }
      items[at] = last;
      return top;
    },
  };
}

// Read only the narrow shell shape needed to prove that a committed tree is an install-time
// overlay: static `cp source destination` commands plus literal path variables. The script is never
// executed. An arbitrary directory name (including `patches`) is not evidence on its own.
function staticCopySteps(scriptPath: string, read: (path: string) => string): StaticCopyStep[] {
  let text: string;
  try {
    text = read(scriptPath);
  } catch {
    // A script the inventory may not open proves no overlay. The scan names the file itself: M1-UNREAD-00 for one it
    // may not read, M1-ALIAS-00 for a FIFO or a link out of the target (GitLab #2219), which before hung or ended
    // the inventory.
    return [];
  }
  const lines = text.split(/\r?\n/);
  const variables = new Map<string, string>();
  const scriptDir = dirname(scriptPath);
  const assignments = lines.flatMap((line) => {
    const assignment = lineRest(line, /^\s*([A-Za-z_][A-Za-z0-9_]*)=/, false);
    if (!assignment) return [];
    let expression = assignment.value.trim();
    if (expression.startsWith('"') && expression.endsWith('"')) expression = expression.slice(1, -1);
    const operand = physicalDirOperand(expression) ?? expression;
    const bashSource = /dirname\s+["']?\$\{?BASH_SOURCE\[0\]\}?/.test(assignment.value);
    return [{
      name: assignment.head[1]!,
      bashSource,
      operand,
      // A BASH_SOURCE line resolves without reading its operand, so it waits on nothing.
      references: bashSource ? [] : [...new Set([...operand.matchAll(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g)].map((match) => match[1] ?? match[2]!))],
    }];
  });
  // GitLab #2220: the passes this replaces read every line again until one resolved nothing, so N assignments chained in
  // reverse order took N passes over N lines (MEASURED: 4.5 s at N = 4,000). The result is unchanged: assignments are
  // still read in (pass, line) order, where a variable set at a line serves every later line in the same pass and the
  // earlier ones in the next.
  //
  // A variable is set once and never changes, and staticShellPath fails while any reference is unset, so an assignment
  // can succeed only once all its distinct references are set, and then gives the same answer whenever it is read. It is
  // therefore read once, at the (pass, line) slot the passes would first have read it with its last reference set. An
  // earlier read could only fail. Requeueing it on every reference instead read an assignment of k references k times,
  // quadratic in its length (MEASURED: 9.1 s for one line of 10,000 references, 13 ms read once).
  //
  // Work: one regex scan of each line; one dependents entry and at most one decrement per distinct reference; at most
  // one heap entry and one staticShellPath per assignment, each linear in its operand plus the SHELL_PATH_MAX it may
  // substitute. So O(L log A + A * SHELL_PATH_MAX) for L characters and A assignments.
  const dependents = new Map<string, number[]>();
  const unset = assignments.map(({ references }) => references.length);
  for (const [index, { references }] of assignments.entries()) {
    for (const reference of references) {
      const list = dependents.get(reference);
      if (list) list.push(index);
      else dependents.set(reference, [index]);
    }
  }
  const count = assignments.length;
  const queue = numberHeap(assignments.flatMap((_, index) => unset[index] === 0 ? [index] : []));
  for (let key = queue.pop(); key !== undefined; key = queue.pop()) {
    const pass = Math.floor(key / count);
    const index = key % count;
    const { name, bashSource, operand } = assignments[index]!;
    if (variables.has(name)) continue;
    const resolved = bashSource ? scriptDir : staticShellPath(operand, variables);
    if (!resolved) continue;
    variables.set(name, resolved);
    for (const dependent of dependents.get(name) ?? []) {
      unset[dependent] = unset[dependent]! - 1;
      if (unset[dependent] === 0) queue.push((dependent > index ? pass : pass + 1) * count + dependent);
    }
  }

  const steps: StaticCopyStep[] = [];
  for (const [order, line] of lines.entries()) {
    const command = /^\s*cp((?:\s+-[^\s]+)*)\s+(\S+)\s+(\S+)\s*$/.exec(line);
    if (!command) continue;
    const flags = command[1]!.trim().split(/\s+/).filter(Boolean);
    // Interactive, no-clobber, update-only, dereference and other unmodelled modes do not prove
    // that the destination is overwritten. Preserve source unless every supplied short flag has
    // simple file-copy semantics that this narrow parser understands.
    if (flags.some((flag) => !/^-[afprRvT]+$/.test(flag))) continue;
    const source = staticShellPath(command[2]!, variables);
    const destination = staticShellPath(command[3]!, variables);
    if (source && destination) steps.push({ source, destination, order });
  }
  return steps;
}

function relativeInside(root: string, path: string): string | undefined {
  const rel = posix(relative(root, path));
  return rel === ".." || rel.startsWith("../") || under(root, rel) !== resolve(path) ? undefined : rel;
}

function filesBelow(sourceFiles: readonly string[], relativeDirectory: string): string[] {
  return sourceFiles.filter((path) => path.startsWith(`${relativeDirectory}/`));
}

// GitLab #2656: native, as the inventory's root (above) and the folder walker (src/fs-walk.ts) resolve a path. JS
// realpathSync keeps the spelling a link used, so on a case-insensitive disk `src/l1 -> ../SRC` read as a new folder,
// the cycle check missed it, and jscpd read every copy.
function canonicalExistingPath(path: string): string | undefined {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
}

function canonicalPathIsInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith(`..${sep}`) && rel !== ".." && !rel.startsWith("/"));
}

function configuredInactiveOverlays(root: string, files: readonly string[], linkedFolders: readonly string[], read: (path: string) => string): Record<string, { evidence: string; script: string }> {
  const scripts = files.filter((path) => path.endsWith(".sh")).map((path) => join(root, path));
  const sourceFiles = [...files, ...linkedFolders];

  const exclusions = pathTable<{ evidence: string; script: string }>();
  // GitLab #3907: each path is resolved once. Resolving every earlier line's source for each line made the work the
  // square of the number of lines in a client script.
  const identities = new Map<string, string | undefined>();
  const identityOf = (path: string): string | undefined => {
    if (!identities.has(path)) identities.set(path, canonicalExistingPath(path));
    return identities.get(path);
  };
  for (const scriptPath of scripts) {
    const steps = staticCopySteps(scriptPath, read);
    const overlayDestinations = new Map<string, Set<string>>();
    const backedUp = new Set<string>();
    let earlier = 0;
    for (const [index, step] of steps.entries()) {
      const source = relativeInside(root, step.source);
      const destination = relativeInside(root, step.destination);
      if (!source || !destination || !existsSync(step.source) || !existsSync(step.destination)) continue;
      const sourceIdentity = identityOf(step.source);
      const destinationIdentity = identityOf(step.destination);
      if (!sourceIdentity || !destinationIdentity || sourceIdentity === destinationIdentity) continue;
      for (; earlier < index; earlier++) {
        const identity = identityOf(steps[earlier]!.source);
        if (identity) backedUp.add(identity);
      }
      if (!backedUp.has(destinationIdentity)) continue;
      const destinations = overlayDestinations.get(source) ?? new Set<string>();
      destinations.add(destinationIdentity);
      overlayDestinations.set(source, destinations);
    }
    if (overlayDestinations.size < 2) continue;

    const candidateDirectories = new Set<string>();
    // Whether a folder is all staged files is the same answer from every file beneath it, so it is worked out once.
    const staged = new Map<string, boolean>();
    const allStaged = (candidate: string): boolean => {
      let answer = staged.get(candidate);
      if (answer === undefined) {
        const population = filesBelow(sourceFiles, candidate);
        const identity = population.length < 2 || population.some((file) => !overlayDestinations.has(file)) ? undefined : identityOf(join(root, candidate));
        answer = identity !== undefined && !population.some((file) => {
          return [...(overlayDestinations.get(file) ?? [])].some((destination) => canonicalPathIsInside(identity, destination));
        });
        staged.set(candidate, answer);
      }
      return answer;
    };
    for (const source of overlayDestinations.keys()) {
      let candidate = posix(dirname(source));
      let accepted: string | undefined;
      while (candidate !== "." && candidate !== "") {
        if (!allStaged(candidate)) break;
        accepted = candidate;
        candidate = posix(dirname(candidate));
      }
      if (accepted) candidateDirectories.add(accepted);
    }
    const maximal = [...candidateDirectories].filter((candidate) => {
      return ![...candidateDirectories].some((other) => candidate !== other && candidate.startsWith(`${other}/`));
    });
    const script = posix(relative(root, scriptPath));
    for (const directory of maximal) {
      const count = filesBelow(sourceFiles, directory).length;
      exclusions[directory] = { evidence: `${count} staged overlay files are copied over backed-up live product files by `, script };
    }
  }
  return exclusions;
}

// The first position in the sorted range [from, to) that does not come before `value`.
function lowerBound<T extends string | number>(sorted: ArrayLike<T>, value: T, from = 0, to = sorted.length): number {
  while (from < to) {
    const middle = (from + to) >> 1;
    if (sorted[middle]! < value) from = middle + 1;
    else to = middle;
  }
  return from;
}

// GitLab #3909: how many compiler inputs a folder holds, by the path the compiler spells or by the real one, each input
// counted once. Testing every input for every configured folder was the product of the two. Only the inputs are
// indexed: a folder is client text of any depth, and is only compared with them.
function compilerInputCounter(inputs: ReadonlyArray<{ path: string; canonical: string | undefined }>): (directory: string, canonical: string | undefined) => number {
  // With a separator after each path, a folder and everything beneath it are one run of the sorted keys.
  const key = (path: string): string => path.endsWith("/") ? path : `${path}/`;
  const order = (a: string, b: string): number => a < b ? -1 : a > b ? 1 : 0;
  const spelled = inputs.map(({ path, canonical }) => ({ path: key(path), canonical: canonical === undefined ? undefined : key(canonical) }))
    .sort((a, b) => order(a.path, b.path));
  const paths = spelled.map((input) => input.path);
  const realPaths = spelled.flatMap((input) => input.canonical === undefined ? [] : [input.canonical]).sort(order);
  const run = (sorted: readonly string[], directory: string): [number, number] => {
    const prefix = key(directory);
    return [lowerBound(sorted, prefix), lowerBound(sorted, `${prefix.slice(0, -1)}0`)]; // "0" follows "/"
  };
  // Those counted under both names are taken off once: levels[k] holds, in blocks of 2^k inputs in spelled order, the
  // sorted ranks of their real paths.
  const levels = [Int32Array.from(spelled, (input) => input.canonical === undefined ? realPaths.length : lowerBound(realPaths, input.canonical))];
  for (let size = 2; size / 2 < spelled.length; size *= 2) {
    const level = levels.at(-1)!.slice();
    for (let at = 0; at < level.length; at += size) level.subarray(at, at + size).sort();
    levels.push(level);
  }
  return (directory, canonical) => {
    const [start, to] = run(paths, directory);
    if (canonical === undefined) return to - start;
    const [low, high] = run(realPaths, canonical);
    let count = to - start + high - low;
    let from = start;
    while (from < to) {
      let k = 0;
      while (k + 1 < levels.length && from % (2 << k) === 0 && from + (2 << k) <= to) k++;
      const end = from + (1 << k);
      count -= lowerBound(levels[k]!, high, from, end) - lowerBound(levels[k]!, low, from, end);
      from = end;
    }
    return count;
  };
}

// GitLab #3945: `runner[^\n]*\s--coverage` rescanned the rest of the line from every runner name, the square of the
// script text. This reads it once: a runner name, then the flag before the next line break (the blank before the flag
// may itself be that break).
function declaresCoverage(scriptText: string): boolean {
  let runner = false;
  for (const [found] of scriptText.matchAll(/\b(?:vitest|jest|c8|nyc)\b|\s--coverage\b|\n/g)) {
    if (!found.endsWith("--coverage")) runner = found !== "\n";
    else if (runner) return true;
  }
  return false;
}

function configuredOutputDirectories(root: string, pkg: Record<string, unknown> | undefined, inheritedInputs: readonly string[], inheritedUnread: readonly string[], plans: TypeScriptOutputPlans, reads: TargetReads, asDeclared: boolean, untoldNames: number): ConfiguredSourceBoundaries {
  const exclusions = pathTable<Boundary>();
  const exactFiles = pathTable<string>();
  const gaps: RawGap[] = [];
  // A path this function computed goes into a gap's cause as a path value, not as words: client text is searched for
  // the operator's folders and a path value is not, so a client folder that repeats those names still prints (GitLab
  // !359 359-R1-1).
  const at = (rel: string): { absolutePath: string } => ({ absolutePath: under(root, rel) });
  // TypeScript output directories already disclosed as overlapping compiler inputs, so a configured output at the same
  // path is not disclosed twice.
  const disclosedOutputs = new Set<string>();
  const pnpm = existsSync(join(root, "pnpm-lock.yaml")) || existsSync(join(root, "pnpm-workspace.yaml"))
    || (typeof pkg?.packageManager === "string" && pkg.packageManager.startsWith("pnpm@"));
  if (pnpm) {
    exclusions[".pnpm-store"] = { reason: "pnpm package store declared by workspace/package-manager metadata", kind: "dependency" };
    exclusions[".pnpm"] = { reason: "pnpm package store declared by workspace/package-manager metadata", kind: "dependency" };
  }

  if (existsSync(join(root, "composer.json"))) exclusions.vendor = { reason: "Composer dependency directory declared by composer.json", kind: "dependency" };
  if (existsSync(join(root, "go.mod"))) exclusions.vendor = { reason: "Go dependency vendor directory declared by go.mod", kind: "dependency" };

  const scripts = pkg?.scripts;
  const scriptText = typeof scripts === "object" && scripts !== null ? Object.values(scripts).filter((v): v is string => typeof v === "string").join("\n") : "";
  if (declaresCoverage(scriptText)) {
    exclusions.coverage = { reason: "test coverage output declared by package scripts", kind: "declared-output" };
  }

  const viteConfig = VITE_CONFIG_NAMES
    .map((name) => join(root, name))
    .find(existsSync);
  if (viteConfig || hasDependency(pkg, "vite")) {
    let output: string | undefined = "dist";
    if (viteConfig) {
      output = readViteOutputDirectory(viteConfig, reads.text).output;
    }
    addRelativeDirectory(exclusions, output, "Vite build output declared by Vite configuration", "declared-output");
  }

  const listedConfigs = new Map<string, string>();
  const composerConfigs: string[] = [];
  const goModules: string[] = [];
  const npmrcConfigs: string[] = [];
  const candidateFiles: string[] = [];
  // Folders the audit may not list, those that hold a tsconfig, and each name in a folder that may hide one.
  const unlisted = new Set<TreeFolder>();
  const configured = new Set<TreeFolder>();
  const unheld = new Map<TreeFolder, string[]>();
  const canonicalRoot = canonicalExistingPath(root) ?? resolve(root);
  // GitLab #3908: each real folder is listed once. Walking it again under every name links give it multiplied the work
  // and what was written by those names, without bound where folders link to one another.
  const folders = new Map<string, TreeFolder>();
  const openedByLink: Array<{ entry: TreeEntry; target: string; home: string; from: TreeFolder }> = [];
  const linkTargets = new Set<string>();
  let anyLink = false;
  const packages: Array<{ path: string; folder: TreeFolder }> = [];
  // Entries the system opens nothing by at their folder's own path, because it is too long. A link can give the folder a
  // shorter name that opens them, so what each one is stays open until the folder's other names are known (504-S1-1).
  const untold = new Map<TreeFolder, Map<string, "folder" | "file" | "link">>();
  const leaveOpen = (folder: TreeFolder, name: string, kind: "folder" | "file" | "link"): void => {
    const open = untold.get(folder) ?? new Map<string, "folder" | "file" | "link">();
    untold.set(folder, open.set(name, kind));
  };
  // Folders neither their own path nor the name a link gave opens, because the root was given by a link that is longer
  // than the folder it leads to. Another of their names may (504-S2-1).
  const closed = new Set<TreeFolder>();
  const opens = (name: string): boolean => {
    try {
      return statSafe(join(root, name)) !== undefined;
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      return false;
    }
  };
  let longestLink = 0;
  const openFolder = (path: string, home: string, base: string): TreeFolder => {
    const folder: TreeFolder = { path, home, base, entries: new Map() };
    folders.set(path, folder);
    if (home === ".") packages.push({ path: join(root, "package.json"), folder });
    // By its real path, which passes no link, so no link before it uses up what the system allows.
    if (!pathIsTooLong(join(root, path))) collectConfigs(folder, path);
    else if (opens(home)) collectConfigs(folder, home);
    else closed.add(folder);
    return folder;
  };
  const reopen = (folder: TreeFolder, home: string, base: string): void => {
    closed.delete(folder);
    folder.home = home;
    folder.base = base;
    collectConfigs(folder, home);
  };
  // `within` is the name the folder is opened by, and `home` the one what it declares is recorded at. `only` is an entry
  // that just this name opens.
  const collectConfigs = (folder: TreeFolder, within: string, only?: { name: string; path: string; isDirectory: boolean }): void => {
    const { home, base } = only ? { home: within, base: baseOf(within) } : folder;
    // GitLab #2152: one directory the audit may not list (mode 000) ended the inventory, and every scan built on
    // it, with EACCES. It is recorded as unreadable and the walk goes on; scan-scope names it in M1-UNREAD-00.
    let listing: ReturnType<typeof readEntriesSafe>;
    try {
      listing = only ? { entries: [only], dangling: [], costly: [] } : readEntriesSafe(join(root, within));
    } catch (error) {
      if (!isUnreadablePathError(error)) throw error;
      unlisted.add(folder);
      return;
    }
    // A link to nothing is not among the entries, so a tsconfig that is one would be taken for none.
    // GitLab#4079: not followed, so what it names is not known and no walk below reads through it. It may lead into a
    // folder a config names as output, whose files would then be taken for compiler output, so it is unheld too.
    for (const name of listing.costly) {
      // GitLab#4079: first, whatever the name: TypeScript's own listing follows every link a config's include reaches.
      reads.holdsCostlyLink = true;
      // The names the entry loop below leaves out.
      if (Object.hasOwn(alwaysExcluded, name)
        || exclusions[childName(home, name)]?.kind === "dependency"
        || (pnpm && [".pnpm-store", ".pnpm"].includes(name))) continue;
      appendTo(unheld, folder, name);
      // An entry, as a link that leaves the tree is, so every name the folder has answers for it.
      folder.entries.set(name, { name, link: false, outside: "folder", costly: true });
    }
    const unfollowedCostly = new Set(listing.costly);
    for (const held of listing.dangling) {
      if (unfollowedCostly.has(held)) continue;
      if (TSCONFIG_NAME.test(held)) appendTo(unheld, folder, held);
      if (pathIsTooLong(join(root, childName(within, held)))) leaveOpen(folder, held, "link");
    }
    for (const entry of home === within ? listing.entries : listing.entries.map((found) => ({ ...found, path: join(root, childName(home, found.name)) }))) {
      const { name, isDirectory } = entry;
      const own = join(root, childName(within, name));
      const rel = childName(home, name);
      if (Object.hasOwn(alwaysExcluded, name)
        || exclusions[rel]?.kind === "dependency"
        || (pnpm && [".pnpm-store", ".pnpm"].includes(name))) continue;
      let identity: string | undefined;
      let unanswered = false;
      let link = false;
      try {
        // First, because it alone refuses a path one byte too long.
        link = lstatSync(own).isSymbolicLink();
        identity = realpathSync.native(own);
      } catch (error) {
        unanswered = realPathUnanswered(error, own);
        if (!unanswered && pathIsTooLong(own)) leaveOpen(folder, name, isDirectory ? "folder" : "file");
      }
      const outside = identity === undefined ? unanswered : !canonicalPathIsInside(canonicalRoot, identity);
      const held: TreeEntry = { name, link: false };
      if (outside) {
        folder.entries.set(name, { ...held, outside: isDirectory ? "folder" : "file" });
        // A folder the system gave no answer for may hold a tsconfig of this tree.
        if (isDirectory ? unanswered : TSCONFIG_NAME.test(name)) appendTo(unheld, folder, name);
        continue;
      }
      const target = identity === undefined ? childName(folder.path, name) : posix(relative(canonicalRoot, identity));
      held.link = identity !== undefined && link;
      if (held.link) longestLink = Math.max(longestLink, Buffer.byteLength(readlinkSync(own)));
      anyLink ||= held.link;
      if (isDirectory) {
        folder.entries.set(name, held);
        if (held.link) {
          openedByLink.push({ entry: held, target, home: rel, from: folder });
          linkTargets.add(target);
        } else held.folder = folders.get(target) ?? openFolder(target, rel, base);
        continue;
      }
      candidateFiles.push(entry.path);
      if (held.link) held.file = target;
      else (folder.files ??= new Set()).add(name);
      if (TSCONFIG_NAME.test(name)) {
        held.tsconfig = true;
        listedConfigs.set(rel, entry.path);
        configured.add(folder);
      } else if (name === "package.json" && entry.path !== join(root, "package.json")) {
        packages.push({ path: entry.path, folder });
      } else if (name === "composer.json") {
        composerConfigs.push(entry.path);
      } else if (name === "go.mod") {
        goModules.push(entry.path);
      } else if (name === ".npmrc") {
        npmrcConfigs.push(entry.path);
      }
      if (held.link || held.tsconfig) folder.entries.set(name, held);
    }
  };
  const tree = openFolder(".", ".", ".");
  // Last, so a folder has its own path for a name unless only links reach it (one under a nested package store).
  let opened = 0;
  const openLinks = (): void => {
    for (; opened < openedByLink.length; opened++) {
      const { entry, target, home } = openedByLink[opened]!;
      const known = folders.get(target);
      entry.folder = known ?? openFolder(target, home, target);
      if (known && closed.has(known) && opens(home)) reopen(known, home, target);
    }
  };
  openLinks();
  const rootBytes = Math.max(Buffer.byteLength(resolve(root)), Buffer.byteLength(canonicalRoot)) + 1;
  // The shortest path, in bytes, the system may refuse: macOS takes 1,024 and Linux 4,096. Asked of the system, since a
  // path is refused for its length before anything on it is looked up.
  const pathRoom = openedByLink.length > 0 && pathIsTooLong(`${resolve(root)}/${"./".repeat(700)}`) ? 1000 : 4000;
  // Only the system knows where a name ends: macOS counts what a link says it leads to with the rest of the name, and
  // what one link leads to can pass others. It is asked wherever a name could be refused.
  const refused = (name: string, links: number, look: (path: string) => unknown = statSafe): boolean => {
    if (links < 2 && Math.max(rootBytes, longestLink) + Buffer.byteLength(name) < pathRoom) return false;
    try {
      return look(join(root, name)) === undefined;
    } catch (error) {
      return (error as NodeJS.ErrnoException).code === "ENAMETOOLONG";
    }
  };
  const leaveOut = (folder: TreeFolder, name: string, kind: "folder" | "file" | "link", at: string, outside: "folder" | "file"): void => {
    const held = folder.entries.get(name);
    // A folder that a link leads to is still one of the tree's.
    if (held?.folder && !linkTargets.has(held.folder.path)) {
      folders.delete(held.folder.path);
      unlisted.delete(held.folder);
      closed.delete(held.folder);
    }
    const entry: TreeEntry = { name, link: false, outside, at, ...(held?.tsconfig ? { tsconfig: true as const } : {}), ...(kind === "folder" ? { overlong: true as const } : {}) };
    folder.entries.set(name, entry);
    if (outside === "file" && TSCONFIG_NAME.test(name)) appendTo(unheld, folder, name);
  };
  // The real folder the last link on a name leads to, or the root.
  const baseOf = (name: string): string => {
    let folder: TreeFolder | undefined = tree;
    let base = tree.path;
    for (const part of name.split("/")) {
      const entry: TreeEntry | undefined = folder?.entries.get(part);
      folder = entry?.folder;
      if (entry?.link && folder) base = folder.path;
    }
    return base;
  };
  let namesLeft = untoldNames;
  const settle = (): boolean => {
    // Each name a walk gives the folder, as a walk on disk would try them, until one opens it.
    const ask = (folder: TreeFolder, name: string, kind: "folder" | "file" | "link", within: string): boolean => {
      const at = childName(within, name);
      const path = join(root, at);
      const isFolder = statSafe(path)?.isDirectory();
      if (isFolder === undefined) return false;
      let identity: string | undefined;
      try {
        identity = realpathSync.native(path);
      } catch {
        // Something is there and nothing says where, so it is not followed.
      }
      if (identity === undefined || !canonicalPathIsInside(canonicalRoot, identity)) {
        leaveOut(folder, name, kind, at, isFolder ? "folder" : "file");
        // As in the walk above: a folder the system gave no answer for may hold a tsconfig of this tree.
        if (isFolder && identity === undefined) appendTo(unheld, folder, name);
        return true;
      }
      collectConfigs(folder, within, { name, path, isDirectory: isFolder });
      const taken = folder.entries.get(name);
      if (taken?.link) taken.at = at;
      return true;
    };
    const names = new FolderNames(tree, [...folders.values()], refused);
    const wanted = new Set([...untold.keys(), ...closed]);
    let stopped = false;
    let opened = 0;
    const allowed = namesLeft;
    // Kept apart from `namesLeft`, which each failed try takes from while this counts the folders (504-S3-1).
    const entered = openedByLink.length === 0 ? 0 : names.each(wanted, (folder, at, entry) => {
      if (entry) return;
      if (closed.has(folder) && opens(at)) {
        reopen(folder, at, baseOf(at));
        opened++;
      }
      const open = untold.get(folder);
      for (const [name, kind] of open ?? []) {
        try {
          if (!ask(folder, name, kind, at)) {
            namesLeft--;
            continue;
          }
        } catch (error) {
          if (!isUnreadablePathError(error)) throw error;
          namesLeft--;
          continue;
        }
        opened++;
        open!.delete(name);
      }
      if (open?.size === 0) untold.delete(folder);
      if (untold.size + closed.size === 0) return false;
      stopped = namesLeft <= 0;
      return !stopped;
    }, allowed, () => opened);
    namesLeft -= entered;
    if (!stopped && entered <= allowed) return opened > 0;
    // The search stopped before it tried every name. The links it found are opened, each folder once (504-S2-2), and what
    // is left is taken for a link out of the tree.
    openLinks();
    for (const [folder, open] of untold) for (const [name, kind] of open) {
      const held = folder.entries.get(name)?.folder;
      // What a folder holds is known once one of its names has listed it.
      if (held && !closed.has(held) && !unlisted.has(held)) continue;
      leaveOut(folder, name, kind, childName(folder.home, name), kind === "file" ? "file" : "folder");
      if (kind !== "file") appendTo(unheld, folder, name);
    }
    untold.clear();
    // Another name may open a folder that is still closed, so it is left out where it lies too, not only at each link to it.
    for (const folder of folders.values()) for (const { name, link, folder: held } of folder.entries.values()) {
      if (link || !held || !closed.has(held)) continue;
      leaveOut(folder, name, "folder", childName(folder.home, name), "folder");
      appendTo(unheld, folder, name);
    }
    return false;
  };
  while (untold.size + closed.size > 0 && settle()) openLinks();
  // What no name was found to open is said to be unread, and so is each link to it left out.
  for (const folder of closed) unlisted.add(folder);
  for (const { entry, home, from } of closed.size > 0 ? openedByLink : []) {
    if (!closed.has(entry.folder!)) continue;
    leaveOut(from, entry.name, "link", home, "folder");
    appendTo(unheld, from, entry.name);
  }
  // Links to a folder from outside it, which give it and all it holds another name. One from inside only closes a cycle.
  const renaming = openedByLink.filter(({ entry, from }) => !leadsUp(from, entry.folder!));
  const allFolders = [...folders.values()];
  const names = new FolderNames(tree, allFolders, refused);
  // A tsconfig is still planned, and a folder the audit may not list still named, under every name (GitLab #3908 leaves
  // both to later changes).
  const tsconfigs: string[] = [];
  const unheldConfigs: string[] = [];
  const unreadableDirectories: string[] = [];
  names.each(new Set([...configured, ...unlisted, ...unheld.keys()]), (folder, name, entry) => {
    // The path the listing gave, where it gave one: src/evidence-source-text.test.ts follows it into the rows.
    if (entry?.tsconfig) tsconfigs.push(listedConfigs.get(name) ?? join(root, name));
    if (entry) return;
    if (unlisted.has(folder)) unreadableDirectories.push(`${name}/`);
    for (const held of unheld.get(folder) ?? []) unheldConfigs.push(join(root, childName(name, held)));
  });
  const overlong = openedByLink.length + closed.size > 0 ? names.overlong(pathRoom - Math.max(rootBytes, longestLink), LISTED_NAMES, LOOKED_ENTRIES) : undefined;
  const unopenedFiles: string[] = [];
  for (const name of overlong?.names ?? []) (name.endsWith("/") ? unreadableDirectories : unopenedFiles).push(name);
  const unlistedPath = overlong && (overlong.more > 0 || !overlong.all) ? unlistedLabel(overlong.more, overlong.all) : undefined;
  // What is said of a folder's configuration is said again under each other name of the folder.
  const perName = new Map<TreeFolder, Array<(name: string) => void>>();
  const alsoUnder = (folder: TreeFolder | undefined, path: string, say: (path: string, name: string) => void): void => {
    if (!folder || folder.home === "." || !path.startsWith(`${folder.home}/`)) return;
    const rest = path.slice(folder.home.length);
    appendTo(perName, folder, (name) => say(name + rest, name));
  };
  const tsPlans: TypeScriptOutputPlan[] = [];
  const seenConfigs = new Set<string>();
  for (let index = 0; index < tsconfigs.length; index++) {
    const configPath = resolve(tsconfigs[index]!);
    if (seenConfigs.has(configPath)) continue;
    seenConfigs.add(configPath);
    const plan = plans.get(configPath) ?? typescriptOutputPlan(configPath, reads);
    plans.set(configPath, plan);
    tsPlans.push(plan);
    // One at a time: spread, 125,000 `references` overflowed the call stack (GitLab #3941).
    for (const referenced of plan.referencedConfigs) tsconfigs.push(referenced);
  }
  const compilerInputs = [...new Set([...inheritedInputs, ...tsPlans.flatMap((plan) => plan.inputFiles)])];
  const inputIdentities = compilerInputs.map((path) => ({ path, canonical: canonicalExistingPath(path) }));
  const compilerInputPaths = new Set(inputIdentities.flatMap(({ path, canonical }) => canonical ? [path, canonical] : [path]));
  const isCompilerInput = (path: string): boolean => compilerInputPaths.has(path)
    || compilerInputPaths.has(canonicalExistingPath(path) ?? path);
  const countInputs = compilerInputCounter(inputIdentities);
  const inputsWithin = (directory: string): number => countInputs(directory, canonicalExistingPath(directory));
  // GitLab #3941: while any configuration's inputs are not all known, "no compiler input lies inside it" shows nothing,
  // for that configuration's package or any other. Nothing is then left out on that ground.
  // So does a tsconfig that links out of the tree or to nothing, and a directory that could not be listed for one.
  const unread = asDeclared ? [] : [...new Set([
    ...inheritedUnread, ...tsPlans.filter((plan) => plan.inputsUnknown).map((plan) => plan.configPath),
    ...unheldConfigs, ...unreadableDirectories.map((directory) => under(root, directory)),
    ...(unlistedPath ? [under(root, unlistedPath)] : []),
  ])].sort();
  // Said at the end, once it is known that nothing else leaves the folder out.
  const retained: Array<{ path: string; what: string; folder: string }> = [];
  const keptAsSource = (path: string, what: string, folder: string): void => {
    retained.push({ path, what, folder });
  };
  for (const plan of tsPlans) {
    const configLabel = posix(relative(root, plan.configPath));
    if (plan.cause) gaps.push({ path: configLabel, cause: ["TypeScript effective configuration is incomplete: ", ...plan.cause] });
    for (const link of plan.refusedLinks ?? []) {
      const linkLabel = posix(relative(root, link));
      const why = isCostlyLink(link) ? ` was not followed: ${COSTLY_LINK_REASON}` : " resolves outside the selected source tree; its external population is not assessed";
      gaps.push({ kind: "source-alias", path: linkLabel, cause: ["Source alias ", at(linkLabel), why] });
    }
    const declaredAt = plan.outputDeclaredAt ? posix(relative(root, plan.outputDeclaredAt)) : configLabel;
    const reason = `TypeScript compiler output declared by ${declaredAt}`;
    for (const emitted of unread.length > 0 ? [] : plan.emittedFiles) {
      if (!pathIsInside(root, emitted) || isCompilerInput(emitted)) continue;
      const emittedPath = posix(relative(root, emitted));
      if (emittedPath && emittedPath !== ".") exactFiles[emittedPath] = `${reason}; exact emitted artifact derived from the effective compiler inputs`;
    }
    for (const outputDirectory of plan.outputDirectories) {
      if (!pathIsInside(root, outputDirectory)) continue;
      const outputPath = posix(relative(root, outputDirectory));
      if (unread.length > 0) {
        if (!outputPath || !existsSync(outputDirectory)) continue;
        disclosedOutputs.add(outputPath);
        keptAsSource(configLabel, "TypeScript output", outputPath);
        continue;
      }
      const overlappingInputs = inputsWithin(outputDirectory);
      if (!plan.emissionDisabled && !plan.cause && overlappingInputs === 0) {
        addRelativeDirectory(exclusions, outputPath, reason);
        continue;
      }
      // Preserve inputs selected by another config and limit exclusions to observed emitted files.
      // Disabled emission leaves output-shaped filenames without generated-artifact provenance.
      if (overlappingInputs > 0) disclosedOutputs.add(outputPath);
      gaps.push({
        path: configLabel,
        cause: ["TypeScript output ", at(outputPath), overlappingInputs > 0
          ? ` overlaps ${overlappingInputs} effective compiler input file(s); ${plan.emissionDisabled ? `${plan.emissionDisabled}, so no emitted artifacts are excluded` : "exact emitted artifacts that are not compiler inputs are excluded"} and other paths are retained as candidate source`
          : ` cannot establish an exclusion because ${plan.emissionDisabled ?? "the effective configuration is incomplete"}; candidate source is retained`],
      });
    }
  }

  for (const configPath of composerConfigs) {
    const base = relative(root, dirname(configPath));
    addRelativeDirectory(exclusions, join(base, "vendor"), `Composer dependency directory declared by ${relative(root, configPath).split(sep).join("/")}`, "dependency");
  }
  for (const configPath of goModules) {
    const base = relative(root, dirname(configPath));
    addRelativeDirectory(exclusions, join(base, "vendor"), `Go dependency vendor directory declared by ${relative(root, configPath).split(sep).join("/")}`, "dependency");
  }
  for (const configPath of npmrcConfigs) {
    const configuredStore = npmrcStoreDir(configPath, reads.text);
    if (configuredStore) addRelativeDirectory(exclusions, join(relative(root, dirname(configPath)), configuredStore), `pnpm store-dir declared by ${relative(root, configPath).split(sep).join("/")}`, "dependency");
  }

  // Workspace packages can own their own Vite build directory or coverage command. Apply the
  // same evidence rules at each manifest rather than treating a root-level package.json as the
  // entire product configuration.
  for (const { path: packagePath, folder } of packages) {
    const workspacePkg = readJson(packagePath, reads.text);
    if (!workspacePkg) continue;
    const packageDir = dirname(packagePath);
    const base = relative(root, packageDir);
    const prefix = base === "" ? "" : `${base}/`;
    const workspacePnpm = pnpm || existsSync(join(packageDir, "pnpm-lock.yaml")) || existsSync(join(packageDir, "pnpm-workspace.yaml"))
      || (typeof workspacePkg.packageManager === "string" && workspacePkg.packageManager.startsWith("pnpm@"));
    if (workspacePnpm) {
      addRelativeDirectory(exclusions, `${prefix}.pnpm-store`, `pnpm package store declared by ${base === "" ? "package.json" : `${base}/package.json`}`, "dependency");
      addRelativeDirectory(exclusions, `${prefix}.pnpm`, `pnpm package store declared by ${base === "" ? "package.json" : `${base}/package.json`}`, "dependency");
    }
    const npmrc = join(packageDir, ".npmrc");
    const configuredStore = existsSync(npmrc) ? npmrcStoreDir(npmrc, reads.text) : undefined;
    if (configuredStore) addRelativeDirectory(exclusions, join(base, configuredStore), `pnpm store-dir declared by ${base === "" ? ".npmrc" : `${base}/.npmrc`}`, "dependency");
    if (existsSync(join(packageDir, "composer.json"))) addRelativeDirectory(exclusions, `${prefix}vendor`, `Composer dependency directory declared by ${base === "" ? "composer.json" : `${base}/composer.json`}`, "dependency");
    if (existsSync(join(packageDir, "go.mod"))) addRelativeDirectory(exclusions, `${prefix}vendor`, `Go dependency vendor directory declared by ${base === "" ? "go.mod" : `${base}/go.mod`}`, "dependency");
    const workspaceScripts = workspacePkg.scripts;
    const workspaceScriptText = typeof workspaceScripts === "object" && workspaceScripts !== null
      ? Object.values(workspaceScripts).filter((v): v is string => typeof v === "string").join("\n")
      : "";
    if (declaresCoverage(workspaceScriptText)) {
      addRelativeDirectory(exclusions, `${prefix}coverage`, `test coverage output declared by ${base === "" ? "package.json" : `${base}/package.json`}`, "declared-output", folder);
    }
    const workspaceViteConfig = VITE_CONFIG_NAMES
      .map((name) => join(packageDir, name))
      .find(existsSync);
    if (workspaceViteConfig || hasDependency(workspacePkg, "vite")) {
      let output: string | undefined = "dist";
      if (workspaceViteConfig) {
        output = readViteOutputDirectory(workspaceViteConfig, reads.text).output;
      }
      if (output) {
        const source = workspaceViteConfig
          ? relative(root, workspaceViteConfig).split(sep).join("/")
          : base === "" ? "package.json" : `${base}/package.json`;
        addRelativeDirectory(exclusions, join(base, output), `Vite build output declared by ${source}`, "declared-output", folder);
      }
    }
  }

  // A Stryker temporary folder has no kind, so it stays excluded even when it holds compiler inputs, as before kinds
  // were recorded (GitLab #3926).
  const stryker = readJson(join(root, "stryker.config.json"), reads.text);
  if (stryker) {
    addRelativeDirectory(exclusions, stryker.tempDirName, "Stryker temporary directory declared by stryker.config.json");
    const reporter = stryker.jsonReporter;
    if (typeof reporter === "object" && reporter !== null) {
      const fileName = (reporter as Record<string, unknown>).fileName;
      if (typeof fileName === "string") addRelativeDirectory(exclusions, dirname(fileName), "Stryker JSON report directory declared by stryker.config.json", "declared-output");
    }
  }
  for (const { path: packagePath, folder } of packages) {
    const packageDir = dirname(packagePath);
    const configPath = STRYKER_CONFIG_NAMES.map((name) => join(packageDir, name)).find(existsSync);
    if (!configPath || configPath === join(root, "stryker.config.json")) continue;
    const config = staticConfigObject(configPath, reads.text).value;
    if (!config) continue;
    const base = relative(root, packageDir);
    const label = relative(root, configPath).split(sep).join("/");
    if (typeof config.tempDirName === "string") {
      addRelativeDirectory(exclusions, join(base, config.tempDirName), `Stryker temporary directory declared by ${label}`);
    }
    const reporter = config.jsonReporter;
    if (typeof reporter === "object" && reporter !== null && typeof (reporter as Record<string, unknown>).fileName === "string") {
      addRelativeDirectory(exclusions, join(base, dirname((reporter as Record<string, unknown>).fileName as string)), `Stryker JSON report directory declared by ${label}`, "declared-output", folder);
    }
  }
  // Prefer observed compiler inputs over a configured output directory's inferred role.
  // Retaining mixed directories keeps those source files available to the scanner population.
  // A TypeScript output folder has no kind: the loop above already held it to the compiler inputs. Nor has a Stryker
  // temporary folder (GitLab #3926).
  for (const [path, { kind, folder }] of Object.entries(exclusions)) {
    if (kind !== "declared-output") continue;
    const absolute = under(root, path);
    if (unread.length > 0) {
      // A folder that is not there holds nothing to lose, and stays as it was.
      if (!existsSync(absolute)) continue;
      delete exclusions[path];
      const kept = (named: string): void => {
        if (!disclosedOutputs.has(named)) keptAsSource(named, "Configured output", named);
      };
      kept(path);
      alsoUnder(folder, path, kept);
      continue;
    }
    const overlappingInputs = inputsWithin(absolute);
    if (overlappingInputs === 0) continue;
    delete exclusions[path];
    const overlaps = (named: string): void => {
      if (!disclosedOutputs.has(named)) gaps.push({
        path: named,
        cause: ["Configured output ", at(named), ` overlaps ${overlappingInputs} effective TypeScript compiler input file(s); the ambiguous directory is retained as candidate source`],
      });
    };
    overlaps(path);
    alsoUnder(folder, path, overlaps);
  }
  let aliasesByIdentity: Map<string, string[]> | undefined;
  const sourceFiles = candidateFiles.map((path) => posix(relative(root, path)));
  const byHome = new Map(allFolders.map((folder) => [folder.home, folder]));
  const folderOf = (file: string): TreeFolder | undefined => byHome.get(posix(dirname(file)));
  // A folder link leads to files this walk does not list beneath it and no copy line is seen to name, so a folder that
  // holds one is not all staged files.
  const linkedFolders = renaming.map(({ home }) => `${home}/`);
  for (const [path, { evidence, script }] of Object.entries(configuredInactiveOverlays(root, sourceFiles, linkedFolders, reads.text))) {
    const reason = `${evidence}${script}`;
    if (unread.length > 0) {
      const kept = (named: string): void => keptAsSource(named, "Staged install overlay", named);
      kept(path);
      alsoUnder(folderOf(script), path, kept);
      continue;
    }
    const population = filesBelow(sourceFiles, path);
    const liveFiles = population.filter((file) => isCompilerInput(resolve(root, file)));
    if (liveFiles.length === 0) {
      exclusions[path] = { reason };
      continue;
    }
    // Imported overlay files serve the current program as well as the installer. Keep their
    // ancestors traversable and narrow the inactive population to individually evidenced files.
    const inactiveFiles = population.filter((file) => !liveFiles.includes(file));
    if (inactiveFiles.length > 0 && !aliasesByIdentity) {
      aliasesByIdentity = new Map<string, string[]>();
      for (const file of candidateFiles) {
        const identity = canonicalExistingPath(file) ?? file;
        const aliases = aliasesByIdentity.get(identity) ?? [];
        aliases.push(posix(relative(root, file)));
        aliasesByIdentity.set(identity, aliases);
      }
    }
    for (const file of inactiveFiles) {
      const identity = canonicalExistingPath(resolve(root, file)) ?? resolve(root, file);
      for (const alias of aliasesByIdentity?.get(identity) ?? [file]) exactFiles[alias] = reason;
    }
    const overlaps = (named: string, installer: string): void => {
      gaps.push({
        path: named,
        cause: ["Staged install overlay ", at(named), ` overlaps ${liveFiles.length} effective TypeScript compiler input file(s); those live inputs are retained and ${inactiveFiles.length} inactive staged file(s) are excluded individually. Installer evidence: ${evidence}`, at(installer)],
      });
    };
    overlaps(path, script);
    alsoUnder(folderOf(script), path, (named, folder) => overlaps(named, childName(folder, basename(script))));
  }
  names.each(new Set(perName.keys()), (folder, name, entry) => {
    if (!entry && name !== folder.home) for (const say of perName.get(folder)!) say(name);
  });
  // A configuration planned under a link's name declares what it declared where it is: that entry answers for both.
  for (const table of [exclusions, exactFiles] as const) {
    for (const path of openedByLink.length > 0 ? Object.keys(table) : []) {
      if (spellings(tree, path).some((spelled) => spelled !== path && spelled in table)) delete table[path];
    }
  }
  const declared: SourceExclusion[] = [
    ...FIXED_BOUNDARIES,
    ...Object.entries(exclusions).map(([path, { reason }]): SourceExclusion => ({ path, reason, match: "anchored" })),
    ...Object.entries(exactFiles).map(([path, reason]): SourceExclusion => ({ path, reason, match: "exact" })),
  ];
  // GitLab #3902: built once. A lookup walks the folders above what it is asked for, so only a link's target is asked:
  // an exclusion's own path can be text from the client's settings, millions of folders deep.
  const declaredFor = exclusionLookup(anyLink ? declared : []);
  // Of several exclusions covering a link's target, the last in order names the reason.
  const covering = new Map<string, string | undefined>();
  const lookup = linkLookup(tree, {
    directories: exclusions,
    files: exactFiles,
    covering: (path) => {
      if (!covering.has(path)) covering.set(path, declaredFor(path).at(-1)?.reason);
      return covering.get(path);
    },
  });
  const anyDepth = [...FIXED_BOUNDARIES, ...[".pnpm-store", ".pnpm"].flatMap((path): SourceExclusion[] => exclusions[path] ? [{ path, reason: exclusions[path].reason, match: "any-depth" }] : [])];
  const isAnyDepth = (path: string): boolean => anyDepth.some((entry) => entry.path === path);
  const exclusionsFor = (path: string): readonly SourceExclusion[] => {
    const normalized = posix(path);
    const step = lookup.at(normalized);
    const parts = normalized.split("/");
    const found: SourceExclusion[] = [
      ...anyDepth.filter((entry) => parts.includes(entry.path)),
      ...step.leftOut.filter((entry) => !isAnyDepth(entry.path)).map((entry): SourceExclusion => ({ ...entry, match: "anchored" })),
      ...(step.file === undefined ? [] : [{ path: step.name, reason: step.file, match: "exact" as const }]),
    ];
    return found.length > 1 ? found.sort(inListOrder) : found;
  };
  const listed = (directories: Readonly<Record<string, string>>, files: Readonly<Record<string, string>>): SourceExclusion[] => [
    ...anyDepth,
    ...Object.entries(directories).filter(([path]) => !isAnyDepth(path)).map(([path, reason]): SourceExclusion => ({ path, reason, match: "anchored" })),
    ...Object.entries(files).map(([path, reason]): SourceExclusion => ({ path, reason, match: "exact" })),
  ].sort(inListOrder);
  const declaredTables = (): { directories: Record<string, string>; files: Record<string, string> } => {
    const directories = pathTable<string>();
    for (const [path, { reason }] of Object.entries(exclusions)) directories[path] = reason;
    return { directories, files: Object.assign(pathTable<string>(), exactFiles) };
  };
  // A link that is not followed is one row, at one name, and so is one whose target is left out.
  const compact = declaredTables();
  const record = (step: Step): void => {
    if (step.directory !== undefined) compact.directories[step.name] = step.directory;
    if (step.file !== undefined) compact.files[step.name] = step.file;
    if (!step.alias) return;
    const [lead, name, rest] = aliasReason(step.alias, step.name);
    gaps.push({ kind: "source-alias", path: step.name, cause: [lead, at(name), rest + otherNamesNote(step)] });
  };
  const linkedTo = new Map<string, number>();
  for (const { entry } of renaming) linkedTo.set(entry.folder!.path, (linkedTo.get(entry.folder!.path) ?? 0) + 1);
  const otherNamesNote = (step: Step): string => {
    // A cycle between folders is cut at the name that comes back; by another name the same link is followed (504-R1-2).
    if (step.alias === "cycle" && !leadsUp(step.up!.folder!, step.folder!)) return `. ${CYCLE_NAMES}`;
    return otherwiseNamed(step.up!.folder!) ? `. ${LEFT_OUT_NAMES}` : "";
  };
  const otherwiseNamed = (holder: TreeFolder): boolean => {
    // The first link to a folder only links reach gave it the name it is recorded at.
    for (let path = holder.path; path !== "."; path = posix(dirname(path))) {
      if (path === holder.base) return linkedTo.get(path)! > 1;
      if (linkedTo.has(path)) return true;
    }
    return false;
  };
  // A name that ends at an over-long link is looked at, not followed.
  const refusedAt = (entry: TreeEntry, name: string, links: number): boolean =>
    refused(name, links, entry.costly ? (path) => lstatSync(path, { throwIfNoEntry: false }) : statSafe);
  for (const folder of allFolders) {
    // A folder only links reach can be recorded at a name too long for what it holds, where another name opens it.
    const unseen = folder.home === folder.path ? [] : [...folder.entries.values()].filter((entry) => entry.outside && !entry.at && refusedAt(entry, childName(folder.home, entry.name), 2));
    if (unseen.length > 0) {
      // Each link asked about by a name counts with the folders entered (GitLab #4103): uncounted, 400 links under 2,048
      // names of one folder were 819,200 asks while the search counted 12,310.
      let wanted = unseen;
      let asked = 0;
      const allowed = Math.max(0, namesLeft);
      const entered = names.each(new Set([folder]), (_, name, entry) => {
        if (entry) return true;
        for (const each of wanted) {
          if (asked >= allowed) return false;
          asked++;
          if (!refusedAt(each, childName(name, each.name), 2)) each.at = childName(name, each.name);
        }
        wanted = wanted.filter((each) => !each.at);
        return wanted.length > 0;
      }, allowed);
      namesLeft -= entered + asked;
    }
    for (const entry of folder.entries.values()) {
      if (!entry.link && !entry.outside) continue;
      const step = lookup.at(entry.at ?? childName(folder.home, entry.name));
      if (step.alias !== "cycle") record(step);
    }
  }
  for (const name of names.cycles()) record(lookup.at(name));
  for (const path of unreadableDirectories) {
    gaps.push({ kind: "unreadable", path, cause: ["the audit could not list this directory, so no configuration or source file beneath it was read and the inventory used its defaults for whatever it holds"] });
  }
  for (const path of unopenedFiles) {
    gaps.push({ kind: "unreadable", path, cause: ["links give this file a name too long for the system to open, so the audit did not read it"] });
  }
  if (unlistedPath) gaps.push(unlistedGap(unlistedPath, overlong!.names.length, overlong!.more, overlong!.all));
  for (const { path, what, folder } of retained) {
    if (exclusionsFor(folder).length > 0) continue;
    gaps.push({
      path,
      cause: [`${what} `, at(folder), " is retained as candidate source: ", at(posix(relative(root, unread[0]!))), ` was not read in full, so which files are compiled is not known. Checks that leave out folders by name or by ignore rules may still not read it`],
    });
  }
  let everyName: { entries: readonly SourceExclusion[]; unfollowed: readonly string[] } | undefined;
  const underEveryName = (): { entries: readonly SourceExclusion[]; unfollowed: readonly string[] } => {
    if (everyName) return everyName;
    const { directories, files } = declaredTables();
    const unfollowed: string[] = [];
    // An exclusion's own path is tested only at the lengths link targets have, never indexed by each folder above it.
    const targets = new Set(openedByLink.map(({ entry }) => entry.folder!.home));
    const lengths = [...new Set([...targets].map((target) => target.length))];
    const beneath = new Map<string, SourceExclusion[]>();
    for (const exclusion of declared) {
      for (const length of lengths) {
        if (exclusion.path[length] !== "/") continue;
        const folder = exclusion.path.slice(0, length);
        if (targets.has(folder)) appendTo(beneath, folder, exclusion);
      }
    }
    // The system refuses a path this long before it looks at anything on it, so such a name is asked of nothing
    // (GitLab #4103: the walk asked 819,200 times where every name was this long).
    const pathMax = pathRoom === 1000 ? 1024 : 4096;
    const beforeName = Buffer.byteLength(join(root, "x")) - 1;
    const walk = (step: Step): void => {
      for (const entry of step.folder!.entries.values()) {
        if (entry.tsconfig && !entry.link) continue;
        if (beforeName + Buffer.byteLength(childName(step.name, entry.name)) >= pathMax) continue;
        const reached = lookup.next(step, entry.name);
        // Each link a followed name passes has added a route to it. A name the system opens nothing by is not listed: knip
        // stops with an error on a pattern that is too long for a path.
        if (refusedAt(entry, reached.name, reached.routes.length - (entry.outside ? 0 : 1))) continue;
        if (entry.link || entry.outside || reached.alias) {
          if (reached.directory !== undefined) directories[reached.name] = reached.directory;
          if (reached.file !== undefined) files[reached.name] = reached.file;
        }
        if (reached.alias && entry.outside !== "file") unfollowed.push(reached.name);
        if (!entry.folder || !reached.routes[0]!.walked) continue;
        if (entry.link) for (const { path, reason, match } of beneath.get(entry.folder.home) ?? []) {
          (match === "exact" ? files : directories)[reached.name + path.slice(entry.folder.home.length)] = reason;
        }
        walk(reached);
      }
    };
    if (openedByLink.length > 0) walk(lookup.start);
    else {
      // No folder has a second name, so the entries are the ones already recorded.
      Object.assign(directories, compact.directories);
      Object.assign(files, compact.files);
      for (const folder of allFolders) for (const entry of folder.entries.values()) {
        if (entry.outside === "folder" && lookup.at(childName(folder.home, entry.name)).alias) unfollowed.push(childName(folder.home, entry.name));
      }
    }
    return everyName = { entries: listed(directories, files), unfollowed };
  };
  const unfollowedAt = (step: Step, alias = step.alias!): UnfollowedLink => {
    const links: string[] = [];
    for (let part = step; part.up; part = part.up) {
      const name = basename(part.name);
      const entry = part.up.folder?.entries.get(name);
      if (part === step || entry?.link) links.unshift(childName(part.up.folder!.path, name));
    }
    return { path: step.name, reason: aliasReason(alias, step.name).join(""), links, ...(alias === "costly" ? { costly: true as const } : {}) };
  };
  const links: UnfollowedLinks = {
    at: (path) => {
      let first: Step | undefined;
      for (let step: Step | undefined = lookup.at(posix(path)); step; step = step.up) if (step.alias) first = step;
      return first && unfollowedAt(first);
    },
    below: (folder, enters) => {
      const from = lookup.at(posix(folder));
      if (!from.folder || !from.routes[0]!.walked) return [];
      const found: UnfollowedLink[] = [];
      const met = new Set<TreeFolder>([from.folder]);
      const steps = [from];
      for (const step of steps) {
        for (const entry of step.folder!.entries.values()) {
          if (!entry.folder && !entry.outside) continue;
          const reached = lookup.next(step, entry.name);
          if (reached.alias) found.push(unfollowedAt(reached));
          else if (!entry.folder || !reached.routes[0]!.walked || !enters(entry.name)) continue;
          else if (!met.has(entry.folder)) {
            met.add(entry.folder);
            steps.push(reached);
          } else if (entry.link && names.loops(step.folder!, entry.folder)) found.push(unfollowedAt(reached, "cycle"));
        }
      }
      return found;
    },
  };
  return {
    entries: listed(compact.directories, compact.files), exclusionsFor, links,
    byName: () => underEveryName().entries, unfollowedFolders: () => underEveryName().unfollowed,
    spellingsOf: (path) => spellings(tree, posix(path)),
    otherNames: (files) => {
      const held = new Map<TreeFolder, string[]>();
      for (const file of files) appendTo(held, folderOf(file)!, basename(file));
      const others: string[] = [];
      names.each(new Set(held.keys()), (folder, name, entry) => {
        // One at a time: spread, a folder of 125,000 such files would overflow the call stack (GitLab #4104).
        if (!entry && name !== folder.home) for (const file of held.get(folder)!) others.push(childName(name, file));
      });
      return others;
    },
    gaps, compilerInputs, sourceFiles, unread,
  };
}

// The order the entries of an inventory are listed in, and so the order a lookup gives those covering one path.
function inListOrder(a: SourceExclusion, b: SourceExclusion): number {
  return a.path.localeCompare(b.path) || a.match.localeCompare(b.match);
}

// One gap per configuration and cause. The key is the cause with its paths as values, the same text for the
// repository root's inventory and a member's (GitLab !335 335-R2-1).
function uniqueGaps(gaps: readonly RawGap[]): RawGap[] {
  const keyed = gaps.map((gap) => ({ gap, key: `${gap.path}\0${JSON.stringify(gap.cause)}` }));
  return [...new Map(keyed.map(({ gap, key }) => [key, { gap, key }])).values()]
    .sort((a, b) => a.gap.path.localeCompare(b.gap.path) || a.key.localeCompare(b.key))
    .map(({ gap }) => gap);
}

function configurationGaps(root: string, sourceFiles: readonly string[], reads: TargetReads): RawGap[] {
  const gaps: RawGap[] = [];
  for (const rel of sourceFiles) {
    const entry = { path: join(root, rel), name: basename(rel) };
    if (VITE_CONFIG_NAMES.includes(entry.name) || STRYKER_CONFIG_NAMES.includes(entry.name)) {
      if (VITE_CONFIG_NAMES.includes(entry.name)) {
        const parsed = readViteOutputDirectory(entry.path, reads.text);
        if (!parsed.output) gaps.push({ path: rel, cause: ["configuration output paths are unresolved: ", ...(parsed.cause ?? [])] });
      } else {
        const parsed = staticConfigObject(entry.path, reads.text);
        if (!parsed.value) gaps.push({ path: rel, cause: ["configuration output paths are unresolved: ", ...(parsed.cause ?? [])] });
      }
    } else if (TSCONFIG_NAME.test(entry.name)) {
      const parsed = readJsonc(entry.path, reads.text);
      if (!parsed.value) gaps.push({ path: rel, cause: ["TypeScript configuration is not statically readable: ", ...(parsed.cause ?? [])] });
    } else if (entry.name === ".npmrc") {
      let text: string;
      try {
        text = reads.text(entry.path);
      } catch (error) {
        gaps.push({ path: rel, cause: ["pnpm configuration is not statically readable: ", ...errorCause(error)] });
        continue;
      }
      const storeLine = text.split(/\r?\n/).map((line) => line.trim()).find((line) => /^(?:store-dir|storeDir)\s*=/.test(line));
      if (storeLine && /\$\{|%[^%]+%/.test(storeLine)) gaps.push({ path: rel, cause: ["pnpm store-dir contains a dynamic environment reference"] });
    }
  }
  return gaps;
}

/**
 * A literal path as a glob that matches only it (GitLab !348 348-R1-3, 348-R2-1): each glob character backslash-escaped.
 * Next.js routes put them in real paths (`app/(marketing)`, `app/[...slug]`, `app/@modal/(.)photo`); left as they were,
 * an ignore entry matched nothing (jscpd then opened the very file it was told to skip) or, in knip, `[a]` matched
 * `a` too. MEASURED with real jscpd and knip: the escaped entry matches the path and no sibling. runJscpd anchors a
 * relative entry at the escaped scan directory, because its earlier `../` rebasing lost the escapes; Harvey's own
 * matchesGlob reads them too.
 */
export function literalGlob(path: string): string {
  return path.replace(/[()[\]{}*?!+@|\\]/g, "\\$&");
}

export function sourceExclusionGlob(exclusion: SourceExclusion): string {
  if (exclusion.match === "exact") return literalGlob(exclusion.path);
  if (exclusion.path === ".") return "**/*";
  return exclusion.match === "any-depth" ? `**/${literalGlob(exclusion.path)}/**` : `${literalGlob(exclusion.path)}/**`;
}

/** What knip's `ignore` is given for an inventory. */
export function productInventoryKnipIgnore(inventory: ProductSourceInventory): string[] {
  return inventory.exclusionsByName()
    .filter((entry) => entry.path !== "node_modules" && entry.path !== ".git")
    .map(sourceExclusionGlob);
}

// GitLab #2470: knip's `ignore` only filters the files it has listed; its listing follows directory links, so a link the
// inventory excluded as a cycle (or as leaving the target) is still walked, through every nested copy of the tree, past
// the 120 s limit with two such links. MEASURED 2026-12-06 on knip 5.88.1: `ignoreWorkspaces` is the setting knip hands
// to its glob as a negated pattern for every walk (project, entry and plugin entries), and `ignore`, `ignoreFiles` and
// negated `project` patterns each left a plugin's entry walk running. Every name of such a link is given, not only the one
// its gap has: knip walks each. The `/**` is not decoration: knip drops an ignoreWorkspaces value ending in `!`, and a link's name is the client's to choose.
export function linkedDirectoryGlobs(inventory: ProductSourceInventory): string[] {
  const linked = new Set(inventoryOrigins().get(inventory)?.unfollowedFolders());
  return inventory.exclusionsByName().filter((entry) => entry.match === "anchored" && linked.has(entry.path)).map((entry) => `${literalGlob(entry.path)}/**`);
}

// What an inventory was built from, for a scoped inventory derived from it: its gaps before any path was written for
// a directory, and how far the client's own tree reaches around it. A holder and a function, as the compiler is
// above: the environment census does not model a module-level `new`.
type InventoryOrigin = Pick<InventoryAnswers, "unfollowedFolders" | "spellingsOf"> & { gaps: readonly RawGap[]; boundary: string; unread: readonly string[]; asDeclared?: () => ProductSourceInventory };
type InventoryOrigins = WeakMap<ProductSourceInventory, InventoryOrigin>;
const inventoryOriginHolder: { byInventory?: InventoryOrigins } = {};
function inventoryOrigins(): InventoryOrigins {
  return inventoryOriginHolder.byInventory ??= new WeakMap();
}

function appendTo<K, T>(index: Map<K, T[]>, key: K, value: T): void {
  const values = index.get(key);
  if (values) values.push(value);
  else index.set(key, [value]);
}

// Every entry that covers a path, in the order given. A lookup slices every folder above the path, so ask only real ones.
function exclusionLookup(entries: readonly SourceExclusion[]): (path: string) => readonly SourceExclusion[] {
  type IndexedExclusion = { entry: SourceExclusion; order: number };
  const exact = new Map<string, IndexedExclusion[]>();
  const anchored = new Map<string, IndexedExclusion[]>();
  const anyDepth = new Map<string, IndexedExclusion[]>();
  entries.forEach((entry, order) => {
    const indexed = { entry, order };
    if (entry.match === "exact") appendTo(exact, entry.path, indexed);
    else if (entry.match === "anchored") appendTo(anchored, entry.path, indexed);
    else appendTo(anyDepth, entry.path, indexed);
  });
  return (path: string): readonly SourceExclusion[] => {
    const normalized = posix(path);
    const matches = [...(exact.get(normalized) ?? [])];
    for (let ancestor = normalized;;) {
      matches.push(...(anchored.get(ancestor) ?? []));
      if (ancestor === ".") break;
      const separator = ancestor.lastIndexOf("/");
      ancestor = separator === -1 ? "." : ancestor.slice(0, separator);
    }
    const seenAnyDepth = new Set<number>();
    for (const segment of normalized.split("/")) {
      for (const indexed of anyDepth.get(segment) ?? []) {
        if (seenAnyDepth.has(indexed.order)) continue;
        seenAnyDepth.add(indexed.order);
        matches.push(indexed);
      }
    }
    if (matches.length === 0) return [];
    if (matches.length === 1) return [matches[0]!.entry];
    return matches.sort((left, right) => left.order - right.order).map(({ entry }) => entry);
  };
}

function inventoryFrom(
  answers: InventoryAnswers,
  gaps: readonly RawGap[],
  compilerInputs: readonly string[],
  frame: ReportFrame,
  boundary: string,
  unread: readonly string[],
): ProductSourceInventory {
  // Each reason is written here, once, for the directory this inventory is about: the directory its gap paths are
  // relative to (GitLab !335 335-R3-1). Two causes that read the same to a client are one line.
  const written = gaps.map((gap): SourceInventoryGap => ({ ...(gap.kind ? { kind: gap.kind } : {}), path: gap.path, reason: renderClientText(gap.cause, frame) }));
  const unresolvedConfigurations = [...new Map(written.map((gap) => [`${gap.path}\0${gap.reason}`, gap])).values()]
    .sort((a, b) => a.path.localeCompare(b.path) || a.reason.localeCompare(b.reason));
  const { exclusionsFor, unfollowedFolders, spellingsOf } = answers;
  const inventory: ProductSourceInventory = {
    excludedDirectories: answers.entries,
    exclusionsByName: answers.byName,
    unresolvedConfigurations,
    compilerInputs,
    unfollowedLinks: answers.links,
    exclusionsFor,
    excludedDirectoryFor: (path: string) => exclusionsFor(path)[0],
    get jscpdIgnoreGlobs() {
      return answers.byName().map(sourceExclusionGlob);
    },
  };
  inventoryOrigins().set(inventory, { gaps, boundary, unread, unfollowedFolders, spellingsOf });
  return inventory;
}

/**
 * The paths a walk of `root` may leave out as disclosed: those `listed` by name and, where the inventory counted too-long
 * names without listing them (GitLab #4104), each path the system refuses for its length. Without it a walk meets a name
 * that has no row of its own and ends the scan. A scope on a member asks through this rather than copying what is listed.
 */
export function withUnlistedNames(inventory: ProductSourceInventory, root: string, listed: ReadonlySet<string>): Pick<ReadonlySet<string>, "has"> & Iterable<string> {
  if (!inventoryOrigins().get(inventory)?.gaps.some((gap) => gap.unlisted)) return listed;
  return {
    has: (path) => listed.has(path) || pathIsTooLong(join(root, path)),
    [Symbol.iterator]: () => listed[Symbol.iterator](),
  };
}

/** The configurations this inventory did not read in full, as absolute paths. */
export function unreadConfigurations(inventory: ProductSourceInventory): readonly string[] {
  return inventoryOrigins().get(inventory)?.unread ?? [];
}

/**
 * The boundary with every declaration taken at its word, where an unread configuration made `inventory` keep what one
 * declares as output. Undefined when nothing was unread. For the size a client is quoted on, not for what is scanned.
 */
export function inventoryAsDeclared(inventory: ProductSourceInventory): ProductSourceInventory | undefined {
  return inventoryOrigins().get(inventory)?.asDeclared?.();
}

/** Build the explicit product boundary from package and tool configuration. A scan copy passes what its original tree did not read in full, relative to that tree. */
/** `fewerNames` lets a test reach the limit on the search for shorter names in a small tree. It can lower the limit and not raise it, and src/source-inventory-search-limit.test.ts fails on a caller outside the tests that gives it. */
export function productSourceInventory(root: string, inheritedInputs: readonly string[] = [], unreadInOriginal: readonly string[] = [], fewerNames = UNTOLD_NAMES): ProductSourceInventory {
  return buildProductSourceInventory(root, inheritedInputs, new Map(), root, unreadInOriginal.map((path) => under(root, path)), false, fewerNames < UNTOLD_NAMES ? fewerNames : UNTOLD_NAMES);
}

// `boundary` is the outermost directory known to be the client's: this root, or the workspace root that declares it as
// a member. A gap reason names a file above `root` by a `../` chain only inside it (GitLab #2223, 335-S3-3). Every
// read of a file inside it is held to it (GitLab #2219).
function buildProductSourceInventory(root: string, inheritedInputs: readonly string[], plans: TypeScriptOutputPlans, boundary = root, inheritedUnread: readonly string[] = [], asDeclared = false, untoldNames = UNTOLD_NAMES): ProductSourceInventory {
  const reads = targetReads(boundary);
  const pkg = readJson(join(root, "package.json"), reads.text);
  const configured = configuredOutputDirectories(root, pkg, inheritedInputs, inheritedUnread, plans, reads, asDeclared, untoldNames);
  // A file read under one name is read under the others, so only one with a gap is tried under each.
  const withGaps = configured.sourceFiles.filter((file) => configurationGaps(root, [file], reads).length > 0);
  const gaps = configurationGaps(root, [...withGaps, ...configured.otherNames(withGaps)], reads);
  const inventory = inventoryFrom(configured, uniqueGaps([...gaps, ...configured.gaps]), configured.compilerInputs, reportFrame(root, boundary), boundary, configured.unread);
  if (configured.unread.length > 0) {
    inventoryOrigins().get(inventory)!.asDeclared = () => buildProductSourceInventory(root, inheritedInputs, plans, boundary, [], true, untoldNames);
  }
  return inventory;
}

/** Rebase the authoritative root inventory for a workspace-scoped scanner invocation. */
export function productSourceInventoryForScope(
  root: string,
  scope: string,
  rootInventory?: ProductSourceInventory,
): ProductSourceInventory {
  const plans: TypeScriptOutputPlans = new Map();
  return inventoryForScope(root, scope, rootInventory ?? buildProductSourceInventory(root, [], plans), plans);
}

function inventoryForScope(
  root: string,
  scope: string,
  rootInventory: ProductSourceInventory,
  plans: TypeScriptOutputPlans,
  asDeclared = false,
): ProductSourceInventory {
  const absoluteRoot = resolve(root);
  const absoluteScope = resolve(scope);
  const relativeScope = relative(absoluteRoot, absoluteScope);
  if (relativeScope === "") return rootInventory;
  const scopePath = posix(relativeScope);
  if (scopePath === ".." || scopePath.startsWith("../") || resolve(absoluteRoot, scopePath) !== absoluteScope) {
    throw new Error(`Source inventory scope must be inside its root: ${absoluteScope}`);
  }

  // The root's gaps as causes, not as the text already written for the root's own directory.
  const origin = inventoryOrigins().get(rootInventory);
  if (!origin) throw new Error("Source inventory scope needs a root inventory built by this module");
  const local = buildProductSourceInventory(absoluteScope, rootInventory.compilerInputs, plans, origin.boundary, origin.unread, asDeclared);
  const built = inventoryOrigins().get(local)!;
  const inScope = (own: readonly SourceExclusion[], ofRoot: readonly SourceExclusion[]): SourceExclusion[] => {
    const inherited = ofRoot.flatMap((entry): SourceExclusion[] => {
      if (entry.match === "any-depth") return [entry];
      if (entry.path === ".") return entry.match === "anchored" ? [entry] : [];
      if (entry.match === "anchored" && (entry.path === scopePath || scopePath.startsWith(`${entry.path}/`))) return [{ ...entry, path: "." }];
      if (!entry.path.startsWith(`${scopePath}/`)) return [];
      return [{ ...entry, path: entry.path.slice(scopePath.length + 1) }];
    });
    const byPath = new Map<string, SourceExclusion>();
    for (const entry of [...own, ...inherited]) {
      const key = entry.match === "exact" ? `exact\0${entry.path}` : entry.path;
      const prior = byPath.get(key);
      if (!prior || prior.match === entry.match || entry.match === "any-depth") byPath.set(key, entry);
    }
    return [...byPath.values()].sort(inListOrder);
  };
  // A scope named through a link has the root's entries at the folder the link leads to. The last to name a path wins.
  const rootEntries = [
    ...rootInventory.excludedDirectories,
    ...[...origin.spellingsOf(scopePath)].reverse().flatMap((folder) => rootInventory.excludedDirectories.flatMap((entry) =>
      entry.path.startsWith(`${folder}/`) ? [{ ...entry, path: scopePath + entry.path.slice(folder.length) }] : [])),
    ...rootInventory.exclusionsFor(scopePath),
  ];
  let everyName: readonly SourceExclusion[] | undefined;
  const ofScope = (link: UnfollowedLink | undefined): UnfollowedLink | undefined => {
    if (!link?.path.startsWith(`${scopePath}/`)) return undefined;
    const path = link.path.slice(scopePath.length + 1);
    return { path, reason: link.reason.replace(link.path, () => path), links: link.links.map((at) => posix(relative(absoluteScope, under(absoluteRoot, at)))) };
  };
  const answers: InventoryAnswers = {
    entries: inScope(local.excludedDirectories, rootEntries),
    exclusionsFor: (path) => {
      const asked = posix(path);
      const parts = asked.split("/");
      return inScope(local.exclusionsFor(asked), rootInventory.exclusionsFor(`${scopePath}/${asked}`))
        .filter((entry) => entry.match !== "any-depth" || parts.includes(entry.path));
    },
    byName: () => everyName ??= inScope(local.exclusionsByName(), rootInventory.exclusionsByName()),
    unfollowedFolders: () => [
      ...built.unfollowedFolders(),
      ...origin.unfollowedFolders().flatMap((path) => path.startsWith(`${scopePath}/`) ? [path.slice(scopePath.length + 1)] : []),
    ],
    spellingsOf: built.spellingsOf,
    // The member's own answer first: a link out of the member is one, wherever in the root it leads.
    links: {
      at: (path) => local.unfollowedLinks.at(path) ?? ofScope(rootInventory.unfollowedLinks.at(childName(scopePath, posix(path)))),
      below: (folder, enters) => {
        const own = local.unfollowedLinks.below(folder, enters);
        const known = new Set(own.map((link) => link.links.at(-1)));
        return [...own, ...rootInventory.unfollowedLinks.below(posix(folder) === "." ? scopePath : childName(scopePath, posix(folder)), enters)
          .flatMap((link) => ofScope(link) ?? []).filter((link) => !known.has(link.links.at(-1)))];
      },
    },
  };

  const rootGaps = origin.gaps.flatMap((gap): RawGap[] => {
    const absoluteGap = under(absoluteRoot, gap.path);
    const gapRelativeToScope = relative(absoluteScope, absoluteGap);
    const scopeRelativeToConfigDir = relative(dirname(absoluteGap), absoluteScope);
    const gapIsInsideScope = gapRelativeToScope === "" || (!gapRelativeToScope.startsWith(`..${sep}`) && gapRelativeToScope !== ".." && !gapRelativeToScope.startsWith("/"));
    const configCanGovernScope = scopeRelativeToConfigDir === "" || (!scopeRelativeToConfigDir.startsWith(`..${sep}`) && scopeRelativeToConfigDir !== ".." && !scopeRelativeToConfigDir.startsWith("/"));
    // The row for names not listed is not a path, and it can stand for names inside any member.
    if (gap.unlisted) return [gap];
    if (!gapIsInsideScope && !configCanGovernScope) return [];
    return [{ ...gap, path: posix(gapRelativeToScope) }];
  });
  // The member's own gaps and the root's are merged as causes, then written for the member (GitLab !335 335-R2-1, 335-R3-1).
  const inventory = inventoryFrom(answers, uniqueGaps([...built.gaps, ...rootGaps]), [...new Set([...rootInventory.compilerInputs, ...local.compilerInputs])],
    reportFrame(absoluteScope, origin.boundary), origin.boundary, built.unread);
  if (origin.asDeclared || built.asDeclared) {
    inventoryOrigins().get(inventory)!.asDeclared = () => inventoryForScope(root, scope, origin.asDeclared?.() ?? rootInventory, plans, true);
  }
  return inventory;
}

/**
 * Find an explicitly declared workspace root and retain its inventory when scanning one member.
 * Without a `.git` in the scope this reads package.json in every ancestor up to the filesystem
 * root, so a mechanical scan copy uses productSourceInventory instead (GitLab #2115).
 */
export function productSourceInventoryForTarget(scope: string, unreadInOriginal: readonly string[] = []): ProductSourceInventory {
  return inventoryForTarget(scope, new Map(), unreadInOriginal.map((path) => under(resolve(scope), path)));
}

function inventoryForTarget(scope: string, plans: TypeScriptOutputPlans, inheritedUnread: readonly string[] = []): ProductSourceInventory {
  const absoluteScope = resolve(scope);
  if (existsSync(join(absoluteScope, ".git"))) return buildProductSourceInventory(absoluteScope, [], plans, absoluteScope, inheritedUnread);
  let candidate = dirname(absoluteScope);
  for (;;) {
    // The ancestor package.json probes (GitLab #2219): each sits above the scope, outside what the scope bounds, so each
    // is held to its own directory instead. One that is a link out of that directory, or not a regular file, declares no
    // workspace; the workspace root it would have named is then not found, and the scope is inventoried alone.
    const hasWorkspaceDeclaration = existsSync(join(candidate, "pnpm-workspace.yaml"))
      || existsSync(join(candidate, "pnpm-workspace.yml"))
      || (() => {
        const pkg = readJson(join(candidate, "package.json"), targetReads(candidate).text);
        return pkg?.workspaces !== undefined;
      })();
    if (hasWorkspaceDeclaration) {
      const inventory = discoverWorkspaceInventory(candidate);
      const ownsScope = inventory.packages.some((workspace) => workspace.dir !== "."
        && under(candidate, workspace.dir) === absoluteScope);
      if (ownsScope) {
        const rootInventory = inventoryForTarget(candidate, plans, inheritedUnread);
        return inventoryForScope(candidate, absoluteScope, rootInventory, plans);
      }
    }
    if (existsSync(join(candidate, ".git"))) break;
    const parent = dirname(candidate);
    if (parent === candidate) break;
    candidate = parent;
  }
  return buildProductSourceInventory(absoluteScope, [], plans, absoluteScope, inheritedUnread);
}

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { constants, fstatSync, lstatSync, mkdirSync, readlinkSync, realpathSync, rmSync, rmdirSync, type BigIntStats } from "node:fs";
import { lstat, mkdtemp, open, readlink, realpath, rename, symlink, type FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep, win32 } from "node:path";
import { debuglog, promisify } from "node:util";
import { DIRECTORY_ENTRY_LIMIT, readNamesBounded } from "./fs-walk.js";

const execFileAsync = promisify(execFile);
const DEFAULT_LIMITS = { maxEntries: 250_000, maxBytes: 2 * 1024 ** 3, maxDepth: 100, maxDirectoryEntries: DIRECTORY_ENTRY_LIMIT } as const;
const EXCLUDED_NAMES = new Set([
  ".git", ".hg", ".svn", ".bzr", "node_modules", ".pnpm-store", ".next", ".nuxt",
  ".output", ".svelte-kit", ".astro", ".turbo", ".cache", ".parcel-cache", ".vite",
  "dist", "build", "coverage", ".nyc_output", ".vercel", ".netlify", ".yarn-cache",
  ".pnp.cjs", ".pnp.loader.mjs", ".pnp.data.json", ".npmrc", ".yarnrc", ".yarnrc.yml",
]);

interface DisposableTargetLimits {
  maxEntries?: number;
  maxBytes?: number;
  maxDepth?: number;
  /** Per-directory enumeration bound (#1375), checked while a listing is read, before maxEntries can see it. */
  maxDirectoryEntries?: number;
}

type Limits = Required<DisposableTargetLimits>;

/** Source entries, including excluded copy artifacts, are hashed; Git internals use HEAD/status evidence. */
export interface SourceSentinelV1 {
  schemaVersion: 1;
  sourceRoot: string;
  contentSha256: string;
  entries: number;
  bytes: number;
  git: { status: "present"; head: string | null; statusSha256: string } | { status: "absent" };
}

export type SourcePreservationReceipt =
  | { status: "passed"; before: SourceSentinelV1; after: SourceSentinelV1 }
  | { status: "failed"; before: SourceSentinelV1; after?: SourceSentinelV1; reasonCode: "source-changed" | "source-unreadable"; reason: string; falsifier: string };

export type DisposableCleanupReceipt =
  | { status: "not-required"; root: null; reason: string }
  | { status: "failed"; root: string | null; reasonCode: "unbound-temporary-root" | "unrecognized-target"; reason: string; falsifier: string }
  | {
      status: "passed" | "failed";
      root: string;
      startedAt: string;
      endedAt: string;
      durationMs: number;
      removal: { status: "removed" } | { status: "failed"; reasonCode: string; reason: string; falsifier: string };
      source: SourcePreservationReceipt;
    };

/**
 * A source path the disposable copy left out, and why. GitLab #1439 (operator ruling 2026-12-10, option b): a committed
 * link whose target does not resolve is left out with its own reason rather than refusing the whole readiness tier.
 */
type DisposableCopyExclusion =
  | { readonly path: string; readonly reasonCode: "excluded-artifact"; readonly reason: string }
  | { readonly path: string; readonly reasonCode: "unresolvable-source-link"; readonly reason: string; readonly falsifier: string };

export interface DisposableTarget {
  readonly root: string;
  readonly targetRoot: string;
  readonly sourceRoot: string;
  readonly sourceBefore: SourceSentinelV1;
  readonly copy: { readonly files: number; readonly bytes: number; readonly excluded: readonly DisposableCopyExclusion[] };
}

type DisposableTargetCreation =
  | { status: "ready"; target: DisposableTarget }
  | { status: "not-assessed"; reasonCode: string; reason: string; falsifier: string; cleanup: DisposableCleanupReceipt };

type RunRootVerification =
  | { status: "verified"; root: string; cwd: string }
  | { status: "not-assessed"; reasonCode: string; reason: string; falsifier: string };

interface TargetState {
  rootIdentity: BigIntStats;
  rootChain: DirectoryChain;
  targetIdentity?: BigIntStats;
  limits: Limits;
  cleanup?: Promise<DisposableCleanupReceipt>;
}

const targets = new WeakMap<DisposableTarget, TargetState>();
type DirectoryChain = readonly { path: string; info: BigIntStats }[];
type EntryObservation = { path: string; info: BigIntStats; children?: readonly string[]; link?: string };
type SourceObservation = { chain: DirectoryChain; entries: readonly EntryObservation[]; assertGitStable: () => void };
type OwnedDirectory = { root: string; chain: DirectoryChain; info: BigIntStats; directories: Map<string, BigIntStats> };
const sourceObservations = new WeakMap<SourceSentinelV1, SourceObservation>();

class BoundaryError extends Error {
  /** GitLab #4020: the source-relative entry refused for not being a regular file. Not in the message: it is the client's name, for a caller to redact. */
  specialEntry?: string | null;
  constructor(readonly code: string, message: string) { super(message); }
}
// A `.git` pointer, `commondir` or `include.path` can lead these reads out of the source, where a name is not the target's to print: null.
const namingSpecial = (error: BoundaryError, sourceRoot: string, path: string): BoundaryError =>
  Object.assign(error, { specialEntry: within(sourceRoot, path) ? relative(sourceRoot, path).split(sep).join("/") : null });
/** The source-relative entry `error` refused because it is not a regular file, null for one outside the source, or undefined. */
export const refusedSpecialEntry = (error: unknown): string | null | undefined => (error instanceof BoundaryError ? error.specialEntry : undefined);
const wideDirectory = (code: string) => (): BoundaryError =>
  new BoundaryError(code, "A directory holds more entries than the per-directory enumeration bound; reading stopped at the bound instead of listing the rest.");
// Revalidation reads no further than the admitted child count: one name more is already a change.
const heldEntryChanged = (): BoundaryError => new BoundaryError("source-changed", "A held filesystem entry changed during observation.");

function limitsFor(value: DisposableTargetLimits = {}): Limits {
  const limits = { ...DEFAULT_LIMITS, ...value };
  for (const limit of Object.values(limits)) {
    if (!Number.isSafeInteger(limit) || limit <= 0) throw new BoundaryError("invalid-limits", "Disposable target limits must be positive safe integers.");
  }
  return limits;
}

function within(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
}

function sameIdentity(a: BigIntStats, b: BigIntStats): boolean {
  return a.dev === b.dev && a.ino === b.ino && a.mode === b.mode && a.birthtimeNs === b.birthtimeNs;
}
function unchanged(a: BigIntStats, b: BigIntStats): boolean {
  return sameIdentity(a, b) && a.nlink === b.nlink && a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

function directoryChain(path: string): DirectoryChain {
  const paths: string[] = [];
  for (let current = path;; current = dirname(current)) {
    paths.push(current);
    if (dirname(current) === current) break;
  }
  const chain = paths.reverse().map((entry) => {
    const info = lstatSync(entry, { bigint: true });
    if (!info.isDirectory() || info.isSymbolicLink()) throw new BoundaryError("directory-escape", "A required directory has an unsafe ancestor.");
    return { path: entry, info };
  });
  assertChain(chain);
  return chain;
}

function assertChain(chain: DirectoryChain): void {
  for (const entry of chain) {
    const current = lstatSync(entry.path, { bigint: true });
    if (!current.isDirectory() || current.isSymbolicLink() || !sameIdentity(entry.info, current)) {
      throw new BoundaryError("directory-escape", "A held directory or ancestor was replaced.");
    }
  }
  const root = chain.at(-1)!.path;
  if (realpathSync.native(root) !== root) throw new BoundaryError("directory-escape", "A held directory no longer resolves to its admitted path.");
}

function assertEntries(entries: readonly EntryObservation[]): void {
  for (const entry of entries) {
    if (!unchanged(entry.info, lstatSync(entry.path, { bigint: true }))
      || (entry.link !== undefined && readlinkSync(entry.path) !== entry.link)
      || (entry.children && JSON.stringify(readNamesBounded(entry.path, entry.children.length, heldEntryChanged).sort()) !== JSON.stringify(entry.children))) {
      throw heldEntryChanged();
    }
  }
}

/** No streaming past admission, including a regular-file-to-FIFO replacement at open. */
async function readRegular(path: string, expected: BigIntStats, maxBytes: number,
  consume: (bytes: Buffer, offset: number) => void | Promise<void>, chain = directoryChain(dirname(path))): Promise<number> {
  if (!expected.isFile() || expected.size < 0n || expected.size > BigInt(maxBytes)
    || expected.size > BigInt(Number.MAX_SAFE_INTEGER)) throw new BoundaryError("source-limit", "A regular file exceeds its admitted byte bound.");
  if (typeof constants.O_NOFOLLOW !== "number" || typeof constants.O_NONBLOCK !== "number") {
    throw new BoundaryError("unsupported-file-descriptors", "Source observation requires no-follow nonblocking file descriptors.");
  }
  assertChain(chain);
  if (!unchanged(expected, lstatSync(path, { bigint: true }))) throw new BoundaryError("source-changed", "A file changed before open.");
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  let buffer: Buffer | undefined;
  const size = Number(expected.size);
  try {
    const opened = await file.stat({ bigint: true });
    if (!opened.isFile() || !unchanged(expected, opened)) throw new BoundaryError("source-changed", "A file changed at open.");
    assertChain(chain);
    buffer = Buffer.alloc(Math.min(64 * 1024, Math.max(1, size)));
    let offset = 0;
    while (offset < size) {
      const requested = Math.min(buffer.length, size - offset);
      const { bytesRead } = await file.read(buffer, 0, requested, offset);
      if (!Number.isSafeInteger(bytesRead) || bytesRead <= 0 || bytesRead > requested) {
        throw new BoundaryError("source-changed", "A file truncated or made invalid read progress.");
      }
      assertChain(chain);
      await consume(buffer.subarray(0, bytesRead), offset);
      offset += bytesRead;
    }
    if ((await file.read(buffer, 0, 1, size)).bytesRead !== 0) throw new BoundaryError("source-changed", "A file grew beyond its admitted size.");
    if (!unchanged(expected, await file.stat({ bigint: true })) || !unchanged(expected, lstatSync(path, { bigint: true }))) {
      throw new BoundaryError("source-changed", "A file changed during its bounded read.");
    }
    assertChain(chain);
  } finally { buffer?.fill(0); await file.close(); }
  assertChain(chain);
  if (!unchanged(expected, lstatSync(path, { bigint: true }))) throw new BoundaryError("source-changed", "A file changed before its read settled.");
  return size;
}

function ownedDirectory(root: string): OwnedDirectory {
  const chain = directoryChain(root);
  const info = chain.at(-1)!.info;
  return { root, chain, info, directories: new Map([[root, info]]) };
}

function assertDestination(owner: OwnedDirectory, path: string): void {
  assertChain(owner.chain);
  if (!within(owner.root, path) || path === owner.root) throw new BoundaryError("destination-escape", "A destination is outside its owned root.");
  for (let parent = dirname(path);; parent = dirname(parent)) {
    const expected = owner.directories.get(parent);
    const actual = lstatSync(parent, { bigint: true });
    if (!expected || !actual.isDirectory() || actual.isSymbolicLink() || !sameIdentity(expected, actual)) {
      throw new BoundaryError("directory-escape", "A destination directory changed before a write.");
    }
    if (parent === owner.root) break;
  }
}

function makeDirectory(owner: OwnedDirectory, path: string): void {
  assertDestination(owner, path);
  mkdirSync(path, { mode: 0o700 });
  const info = lstatSync(path, { bigint: true });
  if (!info.isDirectory() || info.isSymbolicLink()) throw new BoundaryError("directory-escape", "A created destination directory was replaced.");
  owner.directories.set(path, info);
  assertDestination(owner, path);
}

async function withOutput(owner: OwnedDirectory, path: string, mode: number,
  produce: (file: FileHandle, check: () => void) => Promise<void>, indexModified?: bigint): Promise<void> {
  assertDestination(owner, path);
  const file = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW | constants.O_NONBLOCK, mode);
  try {
    const created = await file.stat({ bigint: true });
    if (!created.isFile() || created.nlink !== 1n) throw new BoundaryError("destination-changed", "An exclusive destination is not a regular single-link file.");
    let authorizedIndexBirthtime: bigint | undefined;
    const check = (): void => {
      assertDestination(owner, path);
      const current = fstatSync(file.fd, { bigint: true });
      const identity = sameIdentity(created, current) || (authorizedIndexBirthtime !== undefined
        && created.dev === current.dev && created.ino === current.ino && created.mode === current.mode && current.birthtimeNs === authorizedIndexBirthtime);
      if (!identity || current.nlink !== 1n || !unchanged(current, lstatSync(path, { bigint: true }))) {
        throw new BoundaryError("destination-changed", "A destination file changed before a write.");
      }
    };
    check();
    await produce(file, check);
    check();
    if (indexModified !== undefined) {
      // Git uses the index timestamp to detect racy-clean entries. A whole-second
      // floor is exact across timestamp APIs and can only request more content reads.
      const intended = indexModified / 1_000_000_000n * 1_000_000_000n;
      const milliseconds = Number(intended / 1_000_000n);
      if (!Number.isSafeInteger(milliseconds) || milliseconds < 1000 || !Number.isFinite(new Date(milliseconds).getTime())) {
        throw new BoundaryError("git-control-unsupported", "The Git index timestamp cannot be preserved conservatively.");
      }
      const before = fstatSync(file.fd, { bigint: true });
      await file.utimes(new Date(milliseconds), new Date(milliseconds));
      const after = await file.stat({ bigint: true });
      assertDestination(owner, path);
      // Darwin clamps birthtime to a deliberately earlier mtime. Authorize only
      // that observed transition on this owned descriptor, never a general rebase.
      const expectedBirthtime = after.birthtimeNs === before.birthtimeNs || (process.platform === "darwin"
        && after.birthtimeNs === intended && intended < before.birthtimeNs);
      if (before.dev !== after.dev || before.ino !== after.ino || before.mode !== after.mode || before.size !== after.size
        || after.nlink !== 1n || after.mtimeNs !== intended || after.atimeNs !== intended || after.mtimeNs > indexModified
        || !expectedBirthtime || !unchanged(after, lstatSync(path, { bigint: true }))) {
        throw new BoundaryError("destination-changed", "The private Git index changed outside its authorized timestamp transition.");
      }
      authorizedIndexBirthtime = after.birthtimeNs;
      check();
    }
  } finally { await file.close(); }
  assertDestination(owner, path);
}

async function writeChunk(file: FileHandle, check: () => void, bytes: Buffer, offset: number): Promise<void> {
  let written = 0;
  while (written < bytes.length) {
    check();
    const count = (await file.write(bytes, written, bytes.length - written, offset + written)).bytesWritten;
    if (!Number.isSafeInteger(count) || count <= 0 || count > bytes.length - written) {
      throw new BoundaryError("destination-changed", "A destination made invalid write progress.");
    }
    written += count;
  }
  check();
}

async function putFile(owner: OwnedDirectory, path: string, bytes: Buffer, indexModified?: bigint): Promise<void> {
  await withOutput(owner, path, 0o600, async (file, check) => { await writeChunk(file, check, bytes, 0); }, indexModified);
}

async function removeOwnedDirectory(owner: OwnedDirectory): Promise<void> {
  assertChain(owner.chain);
  const parentChain = directoryChain(dirname(owner.root));
  const quarantinePath = await mkdtemp(join(dirname(owner.root), "harvey-readiness-quarantine-"));
  assertChain(parentChain);
  const quarantine = ownedDirectory(quarantinePath);
  const moved = join(quarantine.root, "retained");
  await rename(owner.root, moved);
  assertChain(quarantine.chain);
  const actual = lstatSync(moved, { bigint: true });
  if (!actual.isDirectory() || actual.isSymbolicLink() || !sameIdentity(owner.info, actual) || realpathSync.native(moved) !== moved) {
    throw new BoundaryError("cleanup-root-replaced", `Cleanup preserved a replacement in ${quarantine.root}; no replacement contents were removed.`);
  }
  try {
    // After the awaited move, the admitted identity is checked in the private
    // quarantine before synchronous removal; no further pathname await intervenes.
    rmSync(moved, { recursive: true, force: false, maxRetries: 0 });
    assertChain(quarantine.chain);
    try { lstatSync(moved); throw new BoundaryError("cleanup-incomplete", "The quarantined owned root still exists after cleanup."); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    rmdirSync(quarantine.root);
    assertChain(parentChain);
  } catch (error) {
    if (error instanceof BoundaryError) throw error;
    throw new BoundaryError("cleanup-removal-failed", `The owned cleanup tree could not be removed and remains in ${quarantine.root}.`);
  }
}

function canonicalRelative(path: string): boolean {
  return path === "." || (path !== "" && !path.includes("\0") && !path.includes("\\") && !isAbsolute(path) && !win32.isAbsolute(path)
    && path.split("/").every((part) => part !== "" && part !== "." && part !== ".."));
}

function excluded(path: string): boolean {
  const parts = path.split("/");
  return parts.some((part) => EXCLUDED_NAMES.has(part) || part === ".env" || part.startsWith(".env."))
    || parts.some((part, index) => part === ".yarn" && ["cache", "unplugged", "install-state.gz", "build-state.yml"].includes(parts[index + 1] ?? ""));
}

const EXCLUDED_ARTIFACT_REASON = "A dependency, build output, version-control or credential-configuration path is never copied into the disposable target.";
const UNRESOLVED_LINK_CAUSES: Readonly<Record<string, string>> = {
  ENOENT: "its target does not exist (ENOENT)",
  ENOTDIR: "a component of its target is not a directory (ENOTDIR)",
  ELOOP: "it resolves through a link cycle (ELOOP)",
};

function unresolvableLink(path: string, code: string): DisposableCopyExclusion {
  return {
    path, reasonCode: "unresolvable-source-link",
    reason: `The committed source link ${path} was left out of the disposable copy because ${UNRESOLVED_LINK_CAUSES[code]}; no readiness stage could read it.`,
    falsifier: `Commit the target of ${path} inside the source tree, or remove the link, then rerun readiness.`,
  };
}

function refusal(error: unknown): { reasonCode: string; reason: string; falsifier: string } {
  const boundary = error instanceof BoundaryError;
  return {
    reasonCode: boundary ? error.code : "filesystem-unavailable",
    reason: boundary ? error.message : "The filesystem operation could not be verified; no target command is authorized.",
    falsifier: boundary && error.code === "parent-raw-diagnostics"
      ? "Restart Harvey with Node child_process and stream debug logging disabled, then retry."
      : "Provide an unchanged readable source and an independent writable temporary directory with only confined regular files, directories, and links, then retry.",
  };
}

async function assertDirectory(path: string, root: string, identity?: BigIntStats): Promise<BigIntStats> {
  const chain = directoryChain(path);
  const info = chain.at(-1)!.info;
  if (!within(root, await realpath(path)) || (identity && !sameIdentity(info, identity))) {
    throw new BoundaryError("directory-escape", "A required directory was replaced or resolves outside its admitted root.");
  }
  assertChain(chain);
  return info;
}

const GIT_CONTROL_MAX_BYTES = 64 * 1024 ** 2;
const GIT_CONTROL_MAX_FILES = 1024;
const GIT_CONFIG_MAX_BYTES = 1024 ** 2;
type GitSetting = { key: string; value: string };

function supportedGitRef(ref: string): boolean {
  return ref.startsWith("refs/") && ![...ref].some((character) => character.charCodeAt(0) <= 32 || character.charCodeAt(0) === 127)
    && !/[~^:?*[\\]/.test(ref) && !ref.includes("..") && !ref.includes("@{")
    && ref.split("/").every((part) => part !== "" && !part.startsWith(".") && !part.endsWith(".") && !part.endsWith(".lock"));
}

function textBytes(bytes: Buffer): string {
  const text = bytes.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(bytes) || text.includes("\0")) throw new BoundaryError("git-control-unsupported", "Git control text is not valid bounded UTF-8.");
  return text;
}

function configText(settings: readonly GitSetting[]): Buffer {
  const quote = (text: string): string => `"${text.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("\n", "\\n").replaceAll("\t", "\\t").replaceAll("\b", "\\b")}"`;
  return Buffer.from(settings.map(({ key, value }) => {
    const first = key.indexOf("."), last = key.lastIndexOf(".");
    const section = key.slice(0, first), variable = key.slice(last + 1), subsection = key.slice(first + 1, last);
    if (!/^[a-z][a-z0-9-]*$/i.test(section) || !/^[a-z][a-z0-9-]*$/i.test(variable)
      || /[\r\n]/.test(subsection) || value.includes("\r")) throw new BoundaryError("git-control-unsupported", "Git configuration cannot be flattened without changing its meaning.");
    return `[${section}${first === last ? "" : ` ${quote(subsection)}`}]\n${variable}=${quote(value)}\n`;
  }).join(""));
}

/** Every Git child reads a private control view. Original config is never its repository config. */
async function gitSentinel(sourceRoot: string, maxDirectoryEntries: number): Promise<{ git: SourceSentinelV1["git"]; assertStable: () => void }> {
  const observations: EntryObservation[] = [];
  const chains: DirectoryChain[] = [];
  const absent = new Set<string>();
  const held = new Map<string, Buffer>();
  const extraChecks: Array<() => void> = [];
  let bytes = 0;
  const holdAbsent = (path: string): void => {
    absent.add(path);
    let parent = dirname(path);
    while (!lstatSync(parent, { throwIfNoEntry: false })) parent = dirname(parent);
    chains.push(directoryChain(parent));
  };
  const assertStable = (): void => {
    for (const chain of chains) assertChain(chain);
    assertEntries(observations);
    for (const path of absent) {
      if (lstatSync(path, { throwIfNoEntry: false })) throw new BoundaryError("source-changed", "Previously absent Git control metadata appeared during observation.");
    }
    for (const check of extraChecks) check();
  };
  const readControl = async (path: string, maxBytes = GIT_CONTROL_MAX_BYTES, optional = false): Promise<Buffer | undefined> => {
    if (held.has(path)) return held.get(path)!;
    const info = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (!info) {
      if (!optional) throw new BoundaryError("git-control-unavailable", "Required Git control metadata is absent.");
      holdAbsent(path);
      return undefined;
    }
    if (!info.isFile() || info.isSymbolicLink() || info.size > BigInt(maxBytes) || info.size > BigInt(GIT_CONTROL_MAX_BYTES - bytes)
      || held.size + absent.size >= GIT_CONTROL_MAX_FILES) {
      const refused = new BoundaryError("git-control-unsupported", "Git control metadata is not a bounded regular-file population.");
      throw info.isFile() || info.isDirectory() || info.isSymbolicLink() ? refused : namingSpecial(refused, sourceRoot, path);
    }
    const chain = directoryChain(dirname(path));
    chains.push(chain);
    const chunks: Buffer[] = [];
    let value: Buffer;
    try {
      bytes += await readRegular(path, info, maxBytes, (chunk) => { chunks.push(Buffer.from(chunk)); }, chain);
      value = Buffer.concat(chunks);
    } finally { for (const chunk of chunks) chunk.fill(0); }
    held.set(path, value);
    observations.push({ path, info });
    return value;
  };
  const noMetadata = (path: string): void => {
    if (lstatSync(path, { throwIfNoEntry: false })) throw new BoundaryError("git-control-unsupported", "This Git metadata layout cannot be observed with a frozen control view.");
    holdAbsent(path);
  };
  const controlPath = (base: string, value: string, optional = false): string => {
    if (!value || value.startsWith("~") || value.includes("\0") || value.length > 4096) throw new BoundaryError("git-control-unsupported", "A Git control path cannot be pinned without changing its meaning.");
    const raw = isAbsolute(value) ? value : `${base}${sep}${value}`;
    const components = raw.split(sep).filter((part) => part !== "" && part !== ".");
    if (components.length > 100) throw new BoundaryError("git-control-unsupported", "A Git control path exceeds its component bound.");
    let current: string = sep;
    for (const [index, part] of components.entries()) {
      if (part === "..") { current = dirname(current); continue; }
      current = join(current, part);
      const info = lstatSync(current, { bigint: true, throwIfNoEntry: false });
      if (!info && optional && index === components.length - 1) { holdAbsent(current); return current; }
      if (!info || info.isSymbolicLink() || (index < components.length - 1 && !info.isDirectory())) {
        throw new BoundaryError("git-control-unsupported", "Git control paths require held regular ancestors and no symbolic-link indirection.");
      }
      if (info.isDirectory()) chains.push(directoryChain(current));
    }
    chains.push(directoryChain(dirname(current)));
    return current;
  };
  let top = sourceRoot;
  let metadata: BigIntStats | undefined;
  for (;;) {
    const candidate = join(top, ".git");
    metadata = lstatSync(candidate, { bigint: true, throwIfNoEntry: false });
    if (metadata) break;
    holdAbsent(candidate);
    if (dirname(top) === top) { assertStable(); return { git: { status: "absent" }, assertStable }; }
    top = dirname(top);
  }
  const metadataPath = join(top, ".git");
  let privateRoot: OwnedDirectory | undefined;
  try {
    if (metadata.isSymbolicLink() || (!metadata.isDirectory() && !metadata.isFile())) throw new BoundaryError("git-control-unsupported", "Git metadata is not a regular directory or pointer file.");
    let gitDir = metadataPath;
    if (metadata.isFile()) {
      const pointer = textBytes((await readControl(metadataPath, 16 * 1024))!);
      const match = /^gitdir: ([^\r\n]+)\r?\n?$/.exec(pointer);
      if (!match) throw new BoundaryError("git-control-unsupported", "The worktree Git pointer is malformed.");
      gitDir = controlPath(top, match[1]!);
    }
    chains.push(directoryChain(gitDir));
    let commonDir = gitDir;
    const commonPointer = await readControl(join(gitDir, "commondir"), 16 * 1024, true);
    if (commonPointer) {
      const pointer = textBytes(commonPointer).replace(/\r?\n$/, "");
      if (!pointer || /[\r\n]/.test(pointer)) throw new BoundaryError("git-control-unsupported", "The common Git directory pointer is malformed.");
      commonDir = controlPath(gitDir, pointer);
      chains.push(directoryChain(commonDir));
    }
    const objects = join(commonDir, "objects");
    chains.push(directoryChain(objects));
    noMetadata(join(objects, "info", "alternates"));
    noMetadata(join(objects, "info", "http-alternates"));
    noMetadata(join(commonDir, "info", "grafts"));
    noMetadata(join(commonDir, "refs", "replace"));
    const parent = await realpath(tmpdir());
    const parentChain = directoryChain(parent);
    if (within(sourceRoot, parent)) throw new BoundaryError("git-control-overlap", "Git control scratch space must be outside the observed source.");
    const allocated = await mkdtemp(join(parent, "harvey-git-observation-"));
    assertChain(parentChain);
    privateRoot = ownedDirectory(allocated);
    const owner = privateRoot;
    for (const dir of ["objects", "refs", "info"]) makeDirectory(owner, join(owner.root, dir));
    const headBytes = (await readControl(join(gitDir, "HEAD"), 16 * 1024))!;
    const initialHead = textBytes(headBytes).trim();
    if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(initialHead) && !(initialHead.startsWith("ref: ") && supportedGitRef(initialHead.slice(5)))) {
      throw new BoundaryError("git-control-unsupported", "Git HEAD is not a supported object identity.");
    }
    await putFile(owner, join(owner.root, "HEAD"), headBytes);
    const args = ["--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=/dev/null", "-c", "status.submoduleSummary=false"];
    const environment: NodeJS.ProcessEnv = { PATH: "/usr/bin:/bin:/usr/local/bin", GIT_OPTIONAL_LOCKS: "0", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", GIT_NO_LAZY_FETCH: "1", LC_ALL: "C",
      GIT_DIR: owner.root, GIT_WORK_TREE: top, GIT_OBJECT_DIRECTORY: objects };
    const options = { cwd: sourceRoot, env: environment, timeout: 10_000, maxBuffer: 4 * 1024 ** 2, encoding: "utf8" as const };
    let configInputs = 0;
    const flatten = async (path: string, depth = 0): Promise<GitSetting[]> => {
      if (depth > 10 || configInputs >= 128) throw new BoundaryError("git-control-unsupported", "Git configuration includes exceed the bounded control view.");
      const input = (await readControl(path, GIT_CONFIG_MAX_BYTES))!;
      textBytes(input);
      const name = `config-input-${configInputs++}`;
      await putFile(owner, join(owner.root, name), input);
      const result = await execFileAsync("git", [...args, "config", "--null", "--list", "--no-includes", "--file", name], { ...options, cwd: owner.root });
      const settings: GitSetting[] = [];
      for (const row of result.stdout.split("\0").filter(Boolean)) {
        const separator = row.indexOf("\n");
        if (separator < 1) throw new BoundaryError("git-control-unsupported", "Valueless Git configuration cannot be flattened without changing its meaning.");
        const key = row.slice(0, separator), value = row.slice(separator + 1), lower = key.toLowerCase();
        if (lower.startsWith("includeif.")) throw new BoundaryError("git-control-unsupported", "Conditional Git includes require an independently frozen condition context.");
        if (lower === "include.path") {
          if (!value || value.startsWith("~")) throw new BoundaryError("git-control-unsupported", "This Git include path cannot be frozen without changing its meaning.");
          const included = controlPath(dirname(path), value);
          settings.push(...await flatten(included, depth + 1));
        } else settings.push({ key, value });
      }
      assertStable();
      return settings;
    };
    const settings = await flatten(join(commonDir, "config"));
    const effective = (key: string): string | undefined => settings.findLast((setting) => setting.key.toLowerCase() === key)?.value;
    const boolean = (key: string): boolean | undefined => {
      let result: boolean | undefined;
      for (const setting of settings) {
        if (setting.key.toLowerCase() !== key) continue;
        if (/^(?:true|yes|on|1)$/i.test(setting.value)) result = true;
        else if (/^(?:false|no|off|0|)$/i.test(setting.value)) result = false;
        else throw new BoundaryError("git-control-unsupported", `Git boolean setting ${key} must use true/yes/on/1 or false/no/off/0/empty.`);
      }
      return result;
    };
    const governingBooleans = ["extensions.worktreeconfig", "core.bare", "core.sparsecheckout", "index.sparse"];
    // Git validates every occurrence before a later value overrides it.
    for (const key of governingBooleans) boolean(key);
    if (boolean("extensions.worktreeconfig")) {
      const worktreeConfig = join(gitDir, "config.worktree");
      if (await readControl(worktreeConfig, GIT_CONFIG_MAX_BYTES, true)) settings.push(...await flatten(worktreeConfig));
    }
    for (const key of governingBooleans) boolean(key);
    if (boolean("core.bare") || boolean("core.sparsecheckout") || boolean("index.sparse")) {
      throw new BoundaryError("git-control-unsupported", "Bare and sparse Git layouts require a separately supported observation contract.");
    }
    const configuredWorktree = effective("core.worktree");
    if (configuredWorktree !== undefined) {
      if (!configuredWorktree || configuredWorktree.startsWith("~")) throw new BoundaryError("git-control-unsupported", "The configured Git worktree cannot be pinned safely.");
      const worktree = controlPath(gitDir, configuredWorktree);
      if (!within(worktree, sourceRoot)) throw new BoundaryError("git-worktree-escape", "Git configuration redirects the observation outside the source worktree.");
      chains.push(directoryChain(worktree));
      top = worktree;
      environment.GIT_WORK_TREE = worktree;
    }
    for (const setting of settings) {
      const key = setting.key.toLowerCase();
      if ((key.startsWith("extensions.") && !["extensions.worktreeconfig", "extensions.objectformat", "extensions.refstorage", "extensions.preciousobjects"].includes(key))
        || (key === "extensions.refstorage" && setting.value !== "files")
        || (key === "extensions.objectformat" && !["sha1", "sha256"].includes(setting.value))) {
        throw new BoundaryError("git-control-unsupported", "This Git repository extension cannot be safely observed by the frozen control view.");
      }
    }
    const filterKeys = [...new Set(settings.map(({ key }) => key).filter((key) => /^filter\..*\.(?:clean|smudge|process|required)$/i.test(key)))];
    for (const [index, key] of filterKeys.entries()) {
      environment[`GIT_CONFIG_KEY_${index}`] = key;
      environment[`GIT_CONFIG_VALUE_${index}`] = key.toLowerCase().endsWith(".required") ? "false" : "";
    }
    environment.GIT_CONFIG_COUNT = String(filterKeys.length);
    const inert = settings.filter(({ key }) => !/^(?:filter\.|include\.|includeif\.|remote\.|url\.|protocol\.|credential\.|submodule\.|pager\.)/i.test(key)
      && !/^(?:extensions\.worktreeconfig|core\.(?:worktree|fsmonitor|hookspath|alternaterefscommand|sshcommand|askpass|pager)|diff\..*\.(?:command|textconv)|diff\.external)$/i.test(key));
    for (const key of ["core.attributesfile", "core.excludesfile"]) {
      const value = effective(key);
      if (value === undefined) continue;
      if (!value || value.startsWith("~")) throw new BoundaryError("git-control-unsupported", "A Git support-file path cannot be frozen without changing its meaning.");
      // Git resolves these relative paths against its worktree invocation cwd.
      const path = controlPath(sourceRoot, value, true);
      const info = await readControl(path, GIT_CONFIG_MAX_BYTES, true);
      const frozen = join(owner.root, key === "core.attributesfile" ? "attributes" : "excludes");
      await putFile(owner, frozen, info ?? Buffer.alloc(0));
      inert.push({ key, value: frozen });
    }
    for (const name of ["attributes", "exclude"]) {
      const input = await readControl(join(commonDir, "info", name), GIT_CONFIG_MAX_BYTES, true);
      if (input) await putFile(owner, join(owner.root, "info", name), input);
    }
    const packed = await readControl(join(commonDir, "packed-refs"), 8 * GIT_CONFIG_MAX_BYTES, true);
    if (packed) {
      if (/^[a-f0-9]+ refs\/replace\//m.test(textBytes(packed))) throw new BoundaryError("git-control-unsupported", "Replacement Git objects cannot be silently omitted from status evidence.");
      await putFile(owner, join(owner.root, "packed-refs"), packed);
    }
    let headText = textBytes(headBytes).trim();
    const refs = new Set<string>();
    while (headText.startsWith("ref: ")) {
      const ref = headText.slice(5);
      if (refs.size >= 16 || refs.has(ref) || !supportedGitRef(ref)) {
        throw new BoundaryError("git-control-unsupported", "The symbolic Git HEAD cannot be pinned safely.");
      }
      refs.add(ref);
      const perWorktree = /^refs\/(?:bisect|worktree|rewritten)\//.test(ref);
      const input = await readControl(join(perWorktree ? gitDir : commonDir, ref), 16 * 1024, true);
      if (!input) break;
      const parts = ref.split("/");
      for (let index = 1; index < parts.length; index++) {
        const dir = join(owner.root, ...parts.slice(0, index));
        if (!owner.directories.has(dir)) makeDirectory(owner, dir);
      }
      await putFile(owner, join(owner.root, ref), input);
      headText = textBytes(input).trim();
    }
    if (!headText.startsWith("ref: ") && !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(headText)) throw new BoundaryError("git-control-unsupported", "Git HEAD is not a supported object identity.");
    const index = await readControl(join(gitDir, "index"), GIT_CONTROL_MAX_BYTES, true);
    if (index) await putFile(owner, join(owner.root, "index"), index, observations.find((entry) => entry.path === join(gitDir, "index"))!.info.mtimeNs);
    const sharedIndexes = (): string[] => readNamesBounded(gitDir, maxDirectoryEntries, wideDirectory("source-limit")).filter((name) => /^sharedindex\.(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(name)).sort();
    const shared = sharedIndexes();
    extraChecks.push(() => { if (JSON.stringify(sharedIndexes()) !== JSON.stringify(shared)) throw new BoundaryError("source-changed", "Git shared-index dependencies changed during observation."); });
    for (const name of shared) {
      const input = (await readControl(join(gitDir, name)))!;
      await putFile(owner, join(owner.root, name), input, observations.find((entry) => entry.path === join(gitDir, name))!.info.mtimeNs);
    }
    for (let parentPath = sourceRoot;; parentPath = dirname(parentPath)) {
      for (const name of [".gitattributes", ".gitignore"]) await readControl(join(parentPath, name), GIT_CONFIG_MAX_BYTES, true);
      if (parentPath === top) break;
    }
    const config = configText(inert);
    try { await putFile(owner, join(owner.root, "config"), config); }
    finally { config.fill(0); }
    assertStable();
    const head = await execFileAsync("git", [...args, "rev-parse", "--verify", "--quiet", "HEAD"], options)
      .then((result) => result.stdout.trim())
      .catch((error: unknown) => { if ((error as { code?: unknown }).code === 1) return null; throw error; });
    if (head !== null && !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(head)) throw new BoundaryError("git-control-unsupported", "Git returned an invalid pinned HEAD identity.");
    const status = await execFileAsync("git", [...args, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", "."], options);
    assertStable();
    return { git: { status: "present", head, statusSha256: createHash("sha256").update(status.stdout).digest("hex") }, assertStable };
  } finally {
    for (const value of held.values()) value.fill(0);
    held.clear();
    if (privateRoot) await removeOwnedDirectory(privateRoot);
    assertStable();
  }
}

/** Does not follow source symlinks or execute target code. Git observation disables optional writes and fsmonitor. */
export async function captureSourceSentinel(source: string, requestedLimits: DisposableTargetLimits = {}): Promise<SourceSentinelV1> {
  // Native diagnostics print cwd and private environment values before our
  // capture/redaction boundary. Check the active logger, including startup state,
  // before reading either Git or non-Git sources or allocating their copy.
  if (debuglog("child_process").enabled || debuglog("stream").enabled) throw new BoundaryError("parent-raw-diagnostics", "Source observation is unavailable while raw parent process diagnostics are enabled.");
  const limits = limitsFor(requestedLimits);
  const sourceRoot = await realpath(source);
  const chain = directoryChain(sourceRoot);
  const observations: EntryObservation[] = [];
  const hash = createHash("sha256");
  let entries = 0;
  let bytes = 0;
  const visit = async (path: string, rel: string, depth: number): Promise<void> => {
    if (++entries > limits.maxEntries || depth > limits.maxDepth) throw new BoundaryError("source-limit", "Source sentinel entry/depth limit was exceeded.");
    assertChain(chain);
    const info = await lstat(path, { bigint: true });
    const observation: EntryObservation = { path, info };
    observations.push(observation);
    hash.update(JSON.stringify([rel, Number(info.mode)]));
    if (info.isSymbolicLink()) {
      observation.link = await readlink(path);
      hash.update(JSON.stringify(["symlink", observation.link]));
    } else if (info.isDirectory()) {
      await assertDirectory(path, sourceRoot, info);
      // Git status and HEAD cover repository state without hashing mutable Git caches/locks.
      if (rel.split("/").at(-1) !== ".git") {
        observation.children = readNamesBounded(path, limits.maxDirectoryEntries, wideDirectory("source-limit")).sort();
        for (const name of observation.children) await visit(join(path, name), rel === "." ? name : `${rel}/${name}`, depth + 1);
      }
    } else if (info.isFile()) {
      if (info.size > BigInt(limits.maxBytes - bytes)) throw new BoundaryError("source-limit", "Source sentinel byte limit was exceeded.");
      bytes += Number(info.size);
      if (bytes > limits.maxBytes) throw new BoundaryError("source-limit", "Source sentinel byte limit was exceeded.");
      if (!within(sourceRoot, await realpath(path))) throw new BoundaryError("source-escape", "A source file resolves outside the source root.");
      const digest = createHash("sha256");
      await readRegular(path, info, limits.maxBytes, (chunk) => { digest.update(chunk); });
      hash.update(JSON.stringify(["file", Number(info.size), digest.digest("hex")]));
    } else {
      throw namingSpecial(new BoundaryError("unsupported-source-entry", "The source contains a device, socket, or other unsupported special file."), sourceRoot, path);
    }
    assertEntries([observation]);
    assertChain(chain);
  };
  await visit(sourceRoot, ".", 0);
  const gitObservation = await gitSentinel(sourceRoot, limits.maxDirectoryEntries);
  const git = Object.freeze(gitObservation.git);
  // No await follows this whole-operation check: earlier entries and ancestors remain
  // admitted through later reads, Git observation, and private-control cleanup.
  assertEntries(observations);
  assertChain(chain);
  const sentinel: SourceSentinelV1 = Object.freeze({ schemaVersion: 1, sourceRoot, contentSha256: hash.digest("hex"), entries, bytes, git });
  sourceObservations.set(sentinel, { chain, entries: observations, assertGitStable: gitObservation.assertStable });
  return sentinel;
}

function sameSentinel(a: SourceSentinelV1, b: SourceSentinelV1): boolean {
  return a.sourceRoot === b.sourceRoot && a.contentSha256 === b.contentSha256 && a.entries === b.entries && a.bytes === b.bytes && JSON.stringify(a.git) === JSON.stringify(b.git);
}

async function preservation(target: DisposableTarget, limits: Limits): Promise<SourcePreservationReceipt> {
  try {
    const after = await captureSourceSentinel(target.sourceRoot, limits);
    const beforeObservation = sourceObservations.get(target.sourceBefore);
    const afterObservation = sourceObservations.get(after)!;
    const sameRoot = beforeObservation && beforeObservation.chain.length === afterObservation.chain.length
      && beforeObservation.chain.every((entry, index) => entry.path === afterObservation.chain[index]!.path && sameIdentity(entry.info, afterObservation.chain[index]!.info));
    if (sameRoot && sameSentinel(target.sourceBefore, after)) return { status: "passed", before: target.sourceBefore, after };
    return { status: "failed", before: target.sourceBefore, after, reasonCode: "source-changed", reason: "The original target content or Git state changed during readiness execution.", falsifier: "Repeat with a disposable-only writer and reproduce identical before/after source content and Git sentinels." };
  } catch {
    return { status: "failed", before: target.sourceBefore, reasonCode: "source-unreadable", reason: "The original target could not be re-observed after readiness execution.", falsifier: "Restore readable original source state and reproduce identical before/after sentinels." };
  }
}

export async function createDisposableTarget(source: string, options: { tempParent?: string; limits?: DisposableTargetLimits } = {}): Promise<DisposableTargetCreation> {
  let target: DisposableTarget | undefined;
  let allocatedRoot: string | undefined;
  try {
    const limits = limitsFor(options.limits);
    const before = await captureSourceSentinel(source, limits);
    const sourceObservation = sourceObservations.get(before)!;
    const parent = await realpath(options.tempParent ?? tmpdir());
    const parentChain = directoryChain(parent);
    if (within(before.sourceRoot, parent)) throw new BoundaryError("temp-inside-source", "The disposable temporary parent is inside the original target.");
    allocatedRoot = await mkdtemp(join(parent, "harvey-readiness-"));
    assertChain(parentChain);
    const root = await realpath(allocatedRoot);
    assertChain(parentChain);
    if (within(before.sourceRoot, root) || within(root, before.sourceRoot)) throw new BoundaryError("source-run-overlap", "The source and disposable roots overlap.");
    const copy = { files: 0, bytes: 0, excluded: [] as DisposableCopyExclusion[] };
    target = Object.freeze({ root, targetRoot: join(root, "target"), sourceRoot: before.sourceRoot, sourceBefore: before, copy });
    const destination = ownedDirectory(root);
    const state: TargetState = { rootIdentity: destination.info, rootChain: destination.chain, limits };
    targets.set(target, state);
    makeDirectory(destination, target.targetRoot);
    state.targetIdentity = destination.directories.get(target.targetRoot)!;
    for (const name of ["home", "tmp", "cache"]) makeDirectory(destination, join(root, name));
    let copiedEntries = 0;
    const copyEntry = async (from: string, to: string, rel: string): Promise<void> => {
      if (++copiedEntries > limits.maxEntries || rel.split("/").length > limits.maxDepth) throw new BoundaryError("copy-limit", "Disposable copy entry/depth bound was exceeded.");
      if (excluded(rel)) { copy.excluded.push({ path: rel, reasonCode: "excluded-artifact", reason: EXCLUDED_ARTIFACT_REASON }); return; }
      assertChain(sourceObservation.chain);
      assertDestination(destination, to);
      const info = await lstat(from, { bigint: true });
      if (info.isSymbolicLink()) {
        let resolved: string | undefined;
        try { resolved = await realpath(from); } catch (error) {
          // Only a link that resolves to nothing is left out: it reaches nothing outside the copy. Any other failure
          // (EACCES on the way to its target) leaves the boundary unchecked and refuses the tier.
          const code = (error as NodeJS.ErrnoException).code ?? "";
          if (!Object.hasOwn(UNRESOLVED_LINK_CAUSES, code)) throw error;
          copy.excluded.push(unresolvableLink(rel, code));
        }
        if (resolved !== undefined) {
          const linkRelative = relative(before.sourceRoot, resolved).split(sep).join("/");
          if (!within(before.sourceRoot, resolved) || excluded(linkRelative)) {
            throw new BoundaryError("source-link-escape", "A retained source link escapes the source or points to an excluded dependency/build artifact.");
          }
          // Rebase absolute internal links into the copy, removing their original source path.
          assertChain(sourceObservation.chain);
          assertDestination(destination, to);
          await symlink(relative(dirname(to), join(target!.targetRoot, linkRelative)) || ".", to);
          assertDestination(destination, to);
        }
      } else if (info.isDirectory()) {
        await assertDirectory(from, before.sourceRoot, info);
        assertChain(sourceObservation.chain);
        makeDirectory(destination, to);
        for (const name of readNamesBounded(from, limits.maxDirectoryEntries, wideDirectory("copy-limit")).sort()) await copyEntry(join(from, name), join(to, name), rel === "." ? name : `${rel}/${name}`);
      } else if (info.isFile()) {
        if (!within(before.sourceRoot, await realpath(from))) throw new BoundaryError("source-escape", "A copied source file resolves outside the original root.");
        if (info.size > BigInt(limits.maxBytes - copy.bytes)) throw new BoundaryError("copy-limit", "Disposable copy byte bound was exceeded.");
        copy.bytes += Number(info.size);
        if (copy.bytes > limits.maxBytes) throw new BoundaryError("copy-limit", "Disposable copy byte bound was exceeded.");
        await withOutput(destination, to, Number(info.mode & 0o777n), async (output, check) => {
          await readRegular(from, info, limits.maxBytes, async (bytes, offset) => {
            assertChain(sourceObservation.chain);
            await writeChunk(output, check, bytes, offset);
          });
        });
        copy.files++;
      } else throw new BoundaryError("unsupported-source-entry", "Only regular files, directories, and confined links can enter the disposable copy.");
      if (!unchanged(info, lstatSync(from, { bigint: true }))) throw new BoundaryError("source-changed", "Source content changed while the disposable copy was created.");
      assertChain(sourceObservation.chain);
      assertDestination(destination, to);
    };
    for (const name of readNamesBounded(before.sourceRoot, limits.maxDirectoryEntries, wideDirectory("copy-limit")).sort()) await copyEntry(join(before.sourceRoot, name), join(target.targetRoot, name), name);
    const sourceCheck = await preservation(target, limits);
    if (sourceCheck.status !== "passed") throw new BoundaryError("source-changed", "The original source changed while the disposable copy was created.");
    const runCheck = await verifyRunRoot(target);
    if (runCheck.status !== "verified") throw new BoundaryError(runCheck.reasonCode, runCheck.reason);
    assertEntries(sourceObservation.entries);
    sourceObservation.assertGitStable();
    assertChain(sourceObservation.chain);
    assertChain(destination.chain);
    Object.freeze(copy.excluded);
    Object.freeze(copy);
    return { status: "ready", target };
  } catch (error) {
    let cleanup: DisposableCleanupReceipt;
    if (target && targets.has(target)) cleanup = await cleanupDisposableTarget(target);
    else if (allocatedRoot) {
      // An allocation whose identity was not retained is never guessed safe to remove.
      cleanup = { status: "failed", root: allocatedRoot, reasonCode: "unbound-temporary-root", reason: "The allocated temporary root could not be bound safely for removal.", falsifier: "Verify and remove the retained allocation manually, then use a stable temporary parent." };
      return { status: "not-assessed", reasonCode: "unbound-temporary-root", reason: "Temporary allocation identity could not be verified; manual cleanup may be required.", falsifier: "Provide a stable realpathed temporary parent and retry.", cleanup };
    } else cleanup = { status: "not-required", root: null, reason: "Admission failed before a disposable root was allocated." };
    return { status: "not-assessed", ...refusal(error), cleanup };
  }
}

/** Recheck immediately before every spawn, including links produced by an admitted install. */
export async function verifyRunRoot(target: DisposableTarget, relativeCwd = "."): Promise<RunRootVerification> {
  try {
    const state = targets.get(target);
    if (!state || state.cleanup) throw new BoundaryError("inactive-target", "The disposable handle is unknown or cleanup has already begun.");
    if (!canonicalRelative(relativeCwd)) throw new BoundaryError("cwd-escape", "The stage cwd must be a canonical target-relative directory.");
    assertChain(state.rootChain);
    const sourceObservation = sourceObservations.get(target.sourceBefore)!;
    assertChain(sourceObservation.chain);
    await assertDirectory(target.root, target.root, state.rootIdentity);
    if (await realpath(target.root) !== target.root) throw new BoundaryError("root-replaced", "The disposable root no longer resolves to its recorded path.");
    await assertDirectory(target.targetRoot, target.root, state.targetIdentity);
    if (await realpath(target.sourceRoot) !== target.sourceRoot || within(target.root, target.sourceRoot) || within(target.sourceRoot, target.root)) {
      throw new BoundaryError("source-run-overlap", "The original source root changed or overlaps the disposable root.");
    }
    let entries = 0;
    const observations: EntryObservation[] = [];
    const inodes = new Map<string, { seen: bigint; links: bigint }>();
    const visit = async (path: string, depth: number): Promise<void> => {
      if (++entries > state.limits.maxEntries || depth > state.limits.maxDepth) throw new BoundaryError("run-root-limit", "Disposable root verification exceeded its entry/depth bound.");
      const info = await lstat(path, { bigint: true });
      const observation: EntryObservation = { path, info };
      observations.push(observation);
      if (info.isSymbolicLink()) {
        observation.link = await readlink(path);
        if (!within(target.root, await realpath(path))) throw new BoundaryError("run-link-escape", "A disposable link resolves outside the disposable root.");
      } else if (info.isDirectory()) {
        await assertDirectory(path, target.root, info);
        observation.children = readNamesBounded(path, state.limits.maxDirectoryEntries, wideDirectory("run-root-limit")).sort();
        for (const name of observation.children) await visit(join(path, name), depth + 1);
      } else if (info.isFile()) {
        const key = `${info.dev}:${info.ino}`;
        const row = inodes.get(key) ?? { seen: 0n, links: info.nlink };
        row.seen++;
        inodes.set(key, row);
      } else throw new BoundaryError("unsupported-run-entry", "A disposable root contains an unsupported special file.");
    };
    await visit(target.root, 0);
    if ([...inodes.values()].some((row) => row.seen !== row.links)) throw new BoundaryError("run-hardlink-escape", "A disposable file has a hard link outside the disposable root.");
    const cwd = await realpath(resolve(target.targetRoot, relativeCwd));
    if (!within(target.targetRoot, cwd) || !(await lstat(cwd)).isDirectory()) throw new BoundaryError("cwd-escape", "The stage cwd resolves outside the disposable target tree.");
    assertEntries(observations);
    assertChain(state.rootChain);
    assertChain(sourceObservation.chain);
    if (!state.targetIdentity || !sameIdentity(state.targetIdentity, lstatSync(target.targetRoot, { bigint: true }))) {
      throw new BoundaryError("directory-escape", "The disposable target changed during verification.");
    }
    return { status: "verified", root: target.root, cwd };
  } catch (error) { return { status: "not-assessed", ...refusal(error) }; }
}

/** Unresolved ownership prevents deletion even if a later caller asks for unconditional cleanup. */
export async function retainDisposableTarget(target: DisposableTarget, reason: { reasonCode: string; reason: string; falsifier: string }): Promise<DisposableCleanupReceipt> {
  const state = targets.get(target);
  if (!state) return { status: "failed", root: null, reasonCode: "unrecognized-target", reason: "Retention refused an unrecognized disposable target handle.", falsifier: "Retain only the authentic target handle created by this run." };
  if (state.cleanup) return state.cleanup;
  state.cleanup = (async () => {
    const startedAt = new Date().toISOString();
    const start = performance.now();
    const source = await preservation(target, state.limits);
    return { status: "failed" as const, root: target.root, startedAt, endedAt: new Date().toISOString(), durationMs: Math.max(0, performance.now() - start), removal: { status: "failed" as const, ...reason }, source };
  })();
  return state.cleanup;
}

/** Delete only after every owned workload has a terminal observation. */
export function cleanupDisposableTarget(target: DisposableTarget): Promise<DisposableCleanupReceipt> {
  const state = targets.get(target);
  if (!state) return Promise.resolve({ status: "failed", root: null, reasonCode: "unrecognized-target", reason: "Cleanup refused an unrecognized disposable target handle; no path was removed.", falsifier: "Pass the authentic handle returned by createDisposableTarget to cleanup." });
  if (state.cleanup) return state.cleanup;
  state.cleanup = (async (): Promise<DisposableCleanupReceipt> => {
    const start = performance.now();
    const startedAt = new Date().toISOString();
    let removal: Extract<DisposableCleanupReceipt, { startedAt: string }>["removal"];
    try {
      assertChain(state.rootChain);
      await assertDirectory(target.root, target.root, state.rootIdentity);
      if (await realpath(target.root) !== target.root || within(target.sourceRoot, target.root) || within(target.root, target.sourceRoot)) {
        throw new BoundaryError("cleanup-root-replaced", "Cleanup root identity or source confinement changed.");
      }
      await removeOwnedDirectory({ root: target.root, info: state.rootIdentity, chain: state.rootChain, directories: new Map() });
      try { await lstat(target.root); throw new BoundaryError("cleanup-incomplete", "The disposable root still exists after cleanup."); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
      removal = { status: "removed" };
    } catch (error) { removal = { status: "failed", ...refusal(error) }; }
    const source = await preservation(target, state.limits);
    return { status: removal.status === "removed" && source.status === "passed" ? "passed" : "failed", root: target.root, startedAt, endedAt: new Date().toISOString(), durationMs: Math.max(0, performance.now() - start), removal, source };
  })();
  return state.cleanup;
}

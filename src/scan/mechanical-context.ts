import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import { accessSync, constants as fsConstants, lstatSync, realpathSync } from "node:fs";
import { basename, join, sep } from "node:path";
import { performance } from "node:perf_hooks";
import {
  buildImportGraphFromSources,
  collectPathAliases,
} from "../detectors/app-router.js";
import {
  parseFresh,
  readonlySourceFile,
  withSourceParseCache,
  type AstMembraneMetrics,
  type SourceParseCache,
  type SourceInput,
} from "../detectors/common.js";
import {
  CONFIG_FILE,
  EXCLUDED_DIR,
  IDENTIFIED_SOURCE_FILE,
  isGeneratedSource,
  isTestSourcePath,
  MARKUP_FILE,
  carriesClassAttribute,
  unreadClassBearingCandidate,
  SOURCE_FILE,
  STYLESHEET_FILE,
  type SourceInventoryScope,
} from "../detectors/load-sources.js";
import { isSettingsFile, isUnreadablePathError, readFileInside, readRecursiveSafe, realPathUnanswered, RefusedTargetFileError, SETTINGS_FILE_BYTE_LIMIT, statSafe } from "../fs-walk.js";
import { collectWorkspaceManifests, type SearchGaps } from "../workspaces.js";
import { inBuildTree } from "./build-output.js";
import { resolvedTree } from "./dependencies.js";
import { productSourceInventory, type UnfollowedLinks } from "../source-inventory.js";
import { detectOrm, detectTargetFramework, supabaseSigns, type ScannedSupabaseSign, type SupabaseSign, type TargetFramework, type TargetOrm } from "./framework-detect.js";
import type { UnassessedAlias, WideDirectory } from "./scan-scope.js";
import { targetPathIdentityProblem } from "./target-path-identity.js";
import { jsonNestingReason } from "../json-nesting.js";
import { unwalkableReason, type UnwalkableSource } from "./walk-depth.js";

const WALK_SOURCE = /\.(ts|tsx|js|jsx|mjs|cjs)$/;
const SQL_FILE = /\.sql$/;
const PRISMA_SCHEMA = /(^|\/)schema\.prisma$/;
const SNAPSHOT_SCHEMA = /^(schema\.sql|supabase\/schema\.sql|db\/schema\.sql)$/;
const ORDERED_MIGRATION_ROOTS = ["supabase/migrations/", "prisma/migrations/", "migrations/"] as const;
// A class-attribute probe of an unread file type; larger files are data, not templates.
const UNREAD_CLASS_SCAN_MAX_BYTES = 1024 * 1024;
const CONTEXT_IDENTITY_FILE = /(^|\/)(?:package\.json|pnpm-workspace\.yaml|pnpm-lock\.yaml|package-lock\.json|yarn\.lock|bun\.lockb?|npm-shrinkwrap\.json)$/;

interface SchemaInventory {
  orderedMigrations: readonly { file: string; sql: string }[];
  snapshots: readonly { file: string; sql: string }[];
  prisma: readonly { file: string; schema: string }[];
}

export interface MechanicalContextMetrics {
  filesPresent: number;
  filesRead: number;
  filesParsed: number;
  astsBuilt: number;
  astCacheHits: number;
  importGraphNodes: number;
  importGraphEdges: number;
  inventoryBuildMs: number;
  astBuildMs: number;
  importGraphBuildMs: number;
  aggregateRunnerMs: number;
  criticalPathMs: number;
  legacyEquivalentFileReads: number;
  avoidedFileReads: number;
  astMembraneObjects: number;
  astMembraneMethodWrappers: number;
  astMembraneCallbacks: number;
  astMembraneIteratorResults: number;
  astMembraneRejectedMutations: number;
  astCacheMaxEntries: number;
  astCacheMaxSourceBytes: number;
  astCachePeakEntries: number;
  astCachePeakSourceBytes: number;
  astCacheRejectedEntries: number;
  astCacheEntriesAtRelease: number;
  astCacheEntriesAfterRelease: number;
  astWorkingSetReleased: boolean;
}

type MutableMetrics = MechanicalContextMetrics;

// A whole-target AST cache exceeded the hosted runner's 4.23 GB heap on Carbon (6,127 source
// files). Keep a useful, deterministic shared working set without making target size the retention
// policy. Entries are admitted in stable source-walk order; once the byte or entry budget is full,
// later parses remain protected by the readonly membrane but are not retained between consumers.
const AST_CACHE_MAX_ENTRIES = 64;
const AST_CACHE_MAX_SOURCE_BYTES = 8 * 1024 * 1024;

interface MechanicalContextIdentity {
  /** Reading this inside a producer that is not a declared legacy root adapter throws (GitLab #1143). */
  readonly root: string;
  contentDigest: string;
  lifetime: "one-mechanical-scan";
  invalidation: "dispose-after-scan-or-content-digest-change";
}

function frozenSource(path: string, text: string): SourceInput {
  return Object.freeze({ path, text });
}

function readonlyMap<K, V>(entries: Iterable<readonly [K, V]>): ReadonlyMap<K, V> {
  const target = new Map(entries);
  return Object.freeze(new Proxy(target, {
    get(map, property) {
      if (property === "set" || property === "delete" || property === "clear") {
        return () => { throw new TypeError("mechanical scan context maps are immutable"); };
      }
      const value = Reflect.get(map, property, map) as unknown;
      return typeof value === "function" ? value.bind(map) : value;
    },
  }));
}

interface FreezeFrame {
  kind: "array" | "map" | "object";
  keys: string[];
  items: unknown[];
  results: unknown[];
}

function freezeFrame(value: object): FreezeFrame {
  if (Array.isArray(value)) return { kind: "array", keys: [], items: [...value], results: [] };
  // A map's keys are frozen too: its entries are walked as key, value, key, value.
  if (value instanceof Map) return { kind: "map", keys: [], items: [...value].flat(), results: [] };
  const entries = Object.entries(value);
  return { kind: "object", keys: entries.map(([key]) => key), items: entries.map(([, entry]) => entry), results: [] };
}

function frozen(frame: FreezeFrame): unknown {
  if (frame.kind === "array") return Object.freeze(frame.results);
  if (frame.kind === "map") {
    const pairs: (readonly [unknown, unknown])[] = [];
    for (let index = 0; index < frame.results.length; index += 2) pairs.push([frame.results[index], frame.results[index + 1]]);
    return readonlyMap(pairs);
  }
  return Object.freeze(Object.fromEntries(frame.keys.map((key, index) => [key, frame.results[index]])));
}

/**
 * A deep-frozen copy of `value`. Iterative: a recursive copy overflowed the call stack on a package.json nested
 * 3000 levels deep and took the whole context down (GitLab #2205).
 */
function immutable<T>(value: T): T {
  if (!value || typeof value !== "object") return value;
  const stack: FreezeFrame[] = [freezeFrame(value)];
  for (;;) {
    const frame = stack.at(-1)!;
    if (frame.results.length === frame.items.length) {
      stack.pop();
      const built = frozen(frame);
      if (stack.length === 0) return built as T;
      stack.at(-1)!.results.push(built);
      continue;
    }
    const next = frame.items[frame.results.length];
    if (next && typeof next === "object") stack.push(freezeFrame(next));
    else frame.results.push(next);
  }
}

function hasExcludedSegment(path: string): boolean {
  return path.split("/").slice(0, -1).some((part) => EXCLUDED_DIR.test(part));
}

function digest(files: readonly SourceInput[]): string {
  const hash = createHash("sha256");
  for (const file of [...files].sort((a, b) => a.path.localeCompare(b.path))) {
    hash.update(String(file.path.length));
    hash.update("\0");
    hash.update(file.path);
    hash.update(String(file.text.length));
    hash.update("\0");
    hash.update(file.text);
  }
  return hash.digest("hex");
}

function migrationOrder(path: string): number {
  const root = ORDERED_MIGRATION_ROOTS.findIndex((candidate) => path.startsWith(candidate));
  return root < 0 ? Number.MAX_SAFE_INTEGER : root;
}

/**
 * The context's admitted files, for a configuration producer that selects its own surface from them
 * instead of listing a directory (GitLab #2116): a file the context declined is in neither `paths`
 * nor readable through `readAdmittedText`, so a producer that reads only through this type does not open it.
 */
export type AdmittedFiles = Pick<MechanicalScanContext, "paths" | "readAdmittedText" | "admittedFileSize">;

/** The context's record of what it left out of `paths`, for a producer that concludes something from what it did not find (GitLab #2117). */
export type LeftOutEntries = Pick<MechanicalScanContext, "unadmittedPaths" | "unreadablePaths" | "unassessedAliases" | "unfollowedLinks" | "wideDirectories">;

/** An entry the scan did not follow or open; `special-file` marks a FIFO or device, which M1-ALIAS-00 must not call a link (GitLab #2129). */
export type ContextAlias = UnassessedAlias;

/**
 * Entries a detector must never open on the target as given (GitLab #2129): a FIFO or device (an open
 * would block), and a symbolic link, to a file or a directory, that resolves outside the root. The
 * scan scope's copy already omits both, so on a scan this finds nothing; on an uncopied directory it keeps
 * the shared reader safe by construction instead of by call order. Each is returned so the context
 * discloses it through M1-ALIAS-00 rather than dropping it silently.
 */
function refusedUnreadable(root: string, present: readonly string[]): ContextAlias[] {
  const refused: ContextAlias[] = [];
  let rootReal: string | undefined;
  for (const path of present) {
    let stat;
    try {
      stat = lstatSync(join(root, path));
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) {
      let real: string;
      let target;
      try {
        rootReal ??= realpathSync.native(root);
        real = realpathSync.native(join(root, path));
        target = lstatSync(real);
      } catch (error) {
        if (realPathUnanswered(error, join(root, path))) refused.push({ path, reason: "symbolic link resolves outside the scanned tree" });
        continue;
      }
      if (real !== rootReal && !real.startsWith(`${rootReal}${sep}`)) refused.push({ path, reason: "symbolic link resolves outside the scanned tree" });
      else if (!target.isFile() && !target.isDirectory()) refused.push({ path, reason: "symbolic link to something that is not a regular file", kind: "special-file" });
    } else if (!stat.isFile() && !stat.isDirectory()) {
      refused.push({ path, reason: "not a regular file (a FIFO, socket or device)", kind: "special-file" });
    }
  }
  return refused;
}

export class MechanicalScanContext {
  readonly identity: MechanicalContextIdentity;
  readonly sourceFiles: readonly SourceInput[];
  /** Full load-sources extension surface for detectors whose legacy walker included .mts/.cts. */
  readonly envSourceFiles: readonly SourceInput[];
  readonly loadedSources: readonly SourceInput[];
  /** Exact polyglot population identified before detector-specific applicability filters. */
  readonly identifiedSourceFiles: readonly SourceInput[];
  /** Product-only subset of identifiedSourceFiles used by M5/M6 source consumers. */
  readonly productSourceFiles: readonly SourceInput[];
  /** Every stylesheet (#1184): the M5 unused-CSS selector decides which plain-CSS sheets are admitted. */
  readonly styleSheetFiles: readonly SourceInput[];
  /** HTML, single-file components and MDX, read only as class/id reference text (#1184). */
  readonly markupFiles: readonly SourceInput[];
  /** Paths of files no reference inventory reads that still carry a class attribute (GitLab #1414). */
  readonly unreadClassBearingFiles: readonly string[];
  readonly sourceAndRootManifest: readonly SourceInput[];
  readonly serviceRoleSources: readonly SourceInput[];
  readonly workspace: ReturnType<typeof collectWorkspaceManifests>;
  readonly dependencyTree: ReturnType<typeof resolvedTree>;
  readonly schemas: SchemaInventory;
  readonly framework: TargetFramework;
  readonly paths: readonly string[];
  /** Regular files present in the target whose path the identity contract refuses (target-path-identity.ts). */
  readonly unadmittedPaths: readonly string[];
  /** Links the scan scope could not copy (outside the target, or a directory loop), named by M1-ALIAS-00 (#1829). */
  readonly unassessedAliases: readonly ContextAlias[];
  /** The scope's links again, answering by any name: `unassessedAliases` holds each at one (GitLab #3908). Absent without a scope, whose own listing names each. */
  readonly unfollowedLinks?: UnfollowedLinks;
  /** Paths the scan scope could not read and so did not copy, named by M1-UNREAD-00 (#1800). */
  readonly unreadablePaths: readonly string[];
  /** Directories wider than the per-directory bound, which the scan scope left out, named by M1-WIDE-00 (GitLab #1440). */
  readonly wideDirectories: readonly WideDirectory[];
  /** GitLab #3554: what a tree search of the target could not read, asked of the target and not of the scan's copy. */
  readonly targetSearchGaps?: SearchGaps;
  /** Admitted settings files over the byte bound, which the constructor does not read, named by M1-UNREAD-SIZE-00 (GitLab #3428). */
  readonly oversizeSettingsFiles: readonly string[];
  readonly pathAliases: ReturnType<typeof collectPathAliases>;
  /** JS/TS files too deeply nested for the in-process tree walks: in no source view, named by MECH-DEEP-NESTING-00 (GitLab #2020). */
  readonly unwalkableSources: readonly UnwalkableSource[];

  readonly #metrics: MutableMetrics;
  readonly #toolResults = new Map<string, unknown>();
  #parseCache?: SourceParseCache & { readonly size: number; readonly sourceBytes: number; clear(): void };
  #importGraph?: ReadonlyMap<string, readonly string[]>;
  #astMembraneMetrics?: AstMembraneMetrics;
  readonly #parsedPaths = new Set<string>();
  readonly #admittedPaths: ReadonlySet<string>;
  readonly #root: string;
  readonly #sourceScope: SourceInventoryScope;
  #orm?: TargetOrm;
  readonly #supabaseSigns?: readonly SupabaseSign[];
  // GitLab #2117: who is asking, kept per asynchronous call chain. A field held one producer for the whole context, so
  // a read made outside any producer while an asynchronous producer was pending was refused as that producer's.
  readonly #scope = new AsyncLocalStorage<{ readonly owner: string; readonly rootAdapter: boolean; readonly kind: "producer" | "preparation" }>();
  readonly #rootAccesses = new Set<string>();
  readonly #producerScopes: string[] = [];
  #disposed = false;

  constructor(root: string, options: { readonly unassessedAliases?: readonly UnassessedAlias[]; readonly unfollowedLinks?: UnfollowedLinks; readonly unreadablePaths?: readonly string[]; readonly wideDirectories?: readonly WideDirectory[]; readonly supabaseSigns?: readonly SupabaseSign[]; readonly targetSearchGaps?: SearchGaps; readonly unreadConfigurations?: readonly string[] } = {}) {
    const started = performance.now();
    this.#supabaseSigns = options.supabaseSigns;
    // GitLab #2152: on a directory the scan scope did not copy first, a file or directory the process may not read
    // is skipped and named in M1-UNREAD-00 instead of ending the construction with EACCES.
    const unreadable: string[] = [];
    const present = readRecursiveSafe(root, (path) => unreadable.push(path));
    const statOf = (path: string) => {
      try {
        return statSafe(join(root, path));
      } catch (error) {
        if (!isUnreadablePathError(error)) throw error;
        unreadable.push(path);
        return undefined;
      }
    };
    // Admission enforces the same identity contract phase evidence validates (GitLab #1373). A
    // refused path is declined here, never read by a detector, and disclosed by path-identity-coverage.
    const refused = refusedUnreadable(root, present);
    const refusedPrefixes = refused.map((entry) => `${entry.path}/`);
    const paths = present.filter((path) => !targetPathIdentityProblem(path) && !refused.some((entry) => entry.path === path) && !refusedPrefixes.some((prefix) => path.startsWith(prefix)));
    this.unadmittedPaths = Object.freeze(present.filter((path) => targetPathIdentityProblem(path) && statOf(path)?.isFile()));
    // GitLab #2174: every read the constructor makes opens the admitted path through readFileInside, which refuses a
    // link out of the root and anything not a regular file at the moment of opening, so an entry swapped after the
    // admission check above is refused and disclosed too rather than read.
    const read = (path: string): string | undefined => {
      try {
        return readFileInside(root, join(root, path));
      } catch (error) {
        if (error instanceof RefusedTargetFileError) refused.push({ path, reason: "changed after admission into an entry that is not a regular file inside the scanned tree", kind: "special-file" });
        else if (isUnreadablePathError(error)) unreadable.push(path);
        else throw error;
        return undefined;
      }
    };
    const inventory: SourceInput[] = [];
    const identityInputs: SourceInput[] = [];
    const unreadClassBearing: string[] = [];
    const oversizeSettings: string[] = [];
    for (const path of paths) {
      const stat = statOf(path);
      if (!stat?.isFile()) continue;
      if (isSettingsFile(path) && stat.size > SETTINGS_FILE_BYTE_LIMIT) {
        oversizeSettings.push(path);
        continue;
      }
      const name = basename(path);
      const sourceFile = WALK_SOURCE.test(name) || SOURCE_FILE.test(name) || IDENTIFIED_SOURCE_FILE.test(name) || CONFIG_FILE.test(name) || SQL_FILE.test(name) || PRISMA_SCHEMA.test(path)
        || STYLESHEET_FILE.test(name) || MARKUP_FILE.test(name);
      const classProbe = !sourceFile && unreadClassBearingCandidate(name) && !inBuildTree(path) && stat.size <= UNREAD_CLASS_SCAN_MAX_BYTES;
      if (!sourceFile && !classProbe && !CONTEXT_IDENTITY_FILE.test(path)) {
        // GitLab !335 335-R1-2: a file the constructor does not pre-read (workflow or Kubernetes YAML) is still read
        // later through readAdmittedText, which answers undefined for one the process may not read, and a producer
        // took that for absent. Checking readability here names it in M1-UNREAD-00 and keeps it out of `paths`.
        try {
          accessSync(join(root, path), fsConstants.R_OK);
        } catch (error) {
          if (!isUnreadablePathError(error)) throw error;
          unreadable.push(path);
        }
        continue;
      }
      const text = read(path);
      if (text === undefined) continue;
      if (CONTEXT_IDENTITY_FILE.test(path)) identityInputs.push(frozenSource(path, text));
      if (sourceFile) inventory.push(frozenSource(path, text));
      else if (classProbe && carriesClassAttribute(text)) unreadClassBearing.push(path);
    }
    this.unassessedAliases = Object.freeze([...(options.unassessedAliases ?? []), ...refused].map((alias) => Object.freeze({ ...alias })));
    this.unfollowedLinks = options.unfollowedLinks && Object.freeze({ ...options.unfollowedLinks });
    this.unreadablePaths = Object.freeze([...new Set([...(options.unreadablePaths ?? []), ...unreadable])].sort());
    this.wideDirectories = Object.freeze((options.wideDirectories ?? []).map((row) => Object.freeze({ ...row })));
    this.targetSearchGaps = options.targetSearchGaps;
    this.oversizeSettingsFiles = Object.freeze(oversizeSettings);
    // A path the process could not read, one beneath a directory it could not list, or one refused when it was opened
    // is not admitted: no detector may read it, and M1-UNREAD-00 or M1-ALIAS-00 names it instead.
    const admitted = paths.filter((path) => !refused.some((entry) => entry.path === path)
      && !unreadable.some((entry) => entry === path || (entry.endsWith("/") && path.startsWith(entry))));
    this.paths = Object.freeze([...admitted]);
    this.#admittedPaths = new Set(admitted);
    Object.freeze(inventory);
    // GitLab #2020: a file whose tree the parser or a detector's recursive walk would overflow on is
    // taken out of every source view here, so no detector, the import graph or fix-verify parses it,
    // and none counts it as examined. Every JS/TS inventory file is screened, build output and committed
    // node_modules/ or .git/ files included: serviceRoleSources reads those (GitLab !324 324-R1-1).
    // GitLab #2205: a JSON configuration (package.json, tsconfig.json) nested past what TypeScript's configuration
    // parser survives is screened the same way and named in the same row.
    const unwalkable = inventory.flatMap((file): UnwalkableSource[] => {
      const name = basename(file.path);
      const reason = SOURCE_FILE.test(name) ? unwalkableReason(file) : CONFIG_FILE.test(name) ? jsonNestingReason(file.text) : undefined;
      return reason === undefined ? [] : [Object.freeze({ path: file.path, text: file.text, reason })];
    });
    this.unwalkableSources = Object.freeze(unwalkable);
    const walkable = unwalkable.length === 0 ? inventory : inventory.filter((file) => !unwalkable.some((entry) => entry.path === file.path));
    this.sourceFiles = Object.freeze(walkable.filter((file) => WALK_SOURCE.test(basename(file.path)) && !inBuildTree(file.path)));
    this.envSourceFiles = Object.freeze(walkable.filter((file) => SOURCE_FILE.test(basename(file.path)) && !inBuildTree(file.path)));
    this.loadedSources = Object.freeze(walkable.filter((file) => {
      const name = basename(file.path);
      if (hasExcludedSegment(file.path) || (!SOURCE_FILE.test(name) && !CONFIG_FILE.test(name))) return false;
      return CONFIG_FILE.test(name) || !isGeneratedSource(name, file.text);
    }));
    this.identifiedSourceFiles = Object.freeze(walkable.filter((file) => {
      const name = basename(file.path);
      if (hasExcludedSegment(file.path) || !IDENTIFIED_SOURCE_FILE.test(name)) return false;
      return !SOURCE_FILE.test(name) || !isGeneratedSource(name, file.text);
    }));
    this.productSourceFiles = Object.freeze(this.identifiedSourceFiles.filter((file) => !isTestSourcePath(file.path)));
    this.styleSheetFiles = Object.freeze(inventory.filter((file) => STYLESHEET_FILE.test(basename(file.path)) && !inBuildTree(file.path)));
    this.markupFiles = Object.freeze(inventory.filter((file) => MARKUP_FILE.test(basename(file.path)) && !inBuildTree(file.path)));
    this.unreadClassBearingFiles = Object.freeze(unreadClassBearing);
    const rootManifest = walkable.find((file) => file.path === "package.json");
    this.sourceAndRootManifest = Object.freeze(rootManifest ? [...this.sourceFiles, rootManifest] : [...this.sourceFiles]);
    this.serviceRoleSources = Object.freeze(walkable.filter((file) => WALK_SOURCE.test(basename(file.path)) || /^(tsconfig|jsconfig)\.json$/.test(basename(file.path))));
    this.workspace = immutable(collectWorkspaceManifests(root));
    const dependencyTree = resolvedTree(root);
    this.dependencyTree = dependencyTree ? Object.freeze({ source: dependencyTree.source, versions: readonlyMap(dependencyTree.versions), candidates: dependencyTree.candidates && readonlyMap(dependencyTree.candidates), rootVersions: dependencyTree.rootVersions && readonlyMap(dependencyTree.rootVersions) }) : undefined;
    // GitLab #2115: the target's own inventory, never one climbed to from its ancestors. A scan copy
    // has no .git, and productSourceInventoryForTarget would read package.json in every directory
    // above it up to the filesystem root, which is not the target.
    // GitLab #2117: the framework and data-layer detection load the tree's sources themselves; they leave a declined
    // file unopened, as every producer does.
    this.#sourceScope = Object.freeze({ root, inventory: productSourceInventory(root, [], options.unreadConfigurations), disclosedUnreadable: new Set(this.unreadablePaths), declinedPaths: new Set(this.unadmittedPaths) });
    this.framework = detectTargetFramework(root, this.#sourceScope);
    this.pathAliases = immutable(collectPathAliases([...this.loadedSources]));
    const orderedMigrations = inventory
      .filter((file) => SQL_FILE.test(file.path) && migrationOrder(file.path) < Number.MAX_SAFE_INTEGER)
      .map((file) => Object.freeze({ file: file.path, sql: file.text }))
      .sort((a, b) => migrationOrder(a.file) - migrationOrder(b.file) || a.file.localeCompare(b.file));
    const snapshots = inventory.filter((file) => SNAPSHOT_SCHEMA.test(file.path)).map((file) => Object.freeze({ file: file.path, sql: file.text }));
    const prisma = inventory.filter((file) => PRISMA_SCHEMA.test(file.path)).map((file) => Object.freeze({ file: file.path, schema: file.text }));
    this.schemas = Object.freeze({ orderedMigrations: Object.freeze(orderedMigrations), snapshots: Object.freeze(snapshots), prisma: Object.freeze(prisma) });
    this.#root = root;
    const rootOf = (): string => this.#grantRoot("identity.root");
    this.identity = Object.freeze({
      get root(): string { return rootOf(); },
      contentDigest: digest([...inventory, ...identityInputs.filter((candidate) => !inventory.some((file) => file.path === candidate.path))]),
      lifetime: "one-mechanical-scan",
      invalidation: "dispose-after-scan-or-content-digest-change",
    });
    this.#metrics = {
      filesPresent: present.length,
      filesRead: inventory.length,
      filesParsed: 0,
      astsBuilt: 0,
      astCacheHits: 0,
      importGraphNodes: 0,
      importGraphEdges: 0,
      inventoryBuildMs: performance.now() - started,
      astBuildMs: 0,
      importGraphBuildMs: 0,
      aggregateRunnerMs: 0,
      criticalPathMs: 0,
      legacyEquivalentFileReads: 0,
      avoidedFileReads: 0,
      astMembraneObjects: 0,
      astMembraneMethodWrappers: 0,
      astMembraneCallbacks: 0,
      astMembraneIteratorResults: 0,
      astMembraneRejectedMutations: 0,
      astCacheMaxEntries: AST_CACHE_MAX_ENTRIES,
      astCacheMaxSourceBytes: AST_CACHE_MAX_SOURCE_BYTES,
      astCachePeakEntries: 0,
      astCachePeakSourceBytes: 0,
      astCacheRejectedEntries: 0,
      astCacheEntriesAtRelease: 0,
      astCacheEntriesAfterRelease: 0,
      astWorkingSetReleased: false,
    };
  }

  #sourceParseCache(): SourceParseCache & { readonly size: number; readonly sourceBytes: number; clear(): void } {
    this.#assertLive();
    if (!this.#parseCache) {
      const membraneMetrics: AstMembraneMetrics = {
        objectsWrapped: 0,
        methodWrappersCreated: 0,
        callbacksWrapped: 0,
        iteratorResultsWrapped: 0,
        rejectedMutations: 0,
      };
      this.#astMembraneMetrics = membraneMetrics;
      const entries = new Map<string, { text: string; sourceFile: ReturnType<typeof parseFresh>; sourceBytes: number }>();
      let sourceBytes = 0;
      const metrics = this.#metrics;
      const parsedPaths = this.#parsedPaths;
      this.#parseCache = {
        get size() { return entries.size; },
        get sourceBytes() { return sourceBytes; },
        parse(path, text, create) {
          const cached = entries.get(path);
          if (cached?.text === text) {
            metrics.astCacheHits += 1;
            return cached.sourceFile;
          }
          const started = performance.now();
          const bytes = Buffer.byteLength(text, "utf8");
          const retain = entries.size < AST_CACHE_MAX_ENTRIES && sourceBytes + bytes <= AST_CACHE_MAX_SOURCE_BYTES;
          // Only retained trees cross a consumer boundary and therefore need the immutable
          // membrane. A non-retained tree is fresh for this call and becomes unreachable with its
          // consumer; returning it raw avoids constructing a corpus-sized transient proxy graph
          // while preserving isolation because the next consumer parses a different tree.
          const raw = create();
          const sourceFile = retain ? readonlySourceFile(raw, membraneMetrics) : raw;
          metrics.astBuildMs += performance.now() - started;
          metrics.astsBuilt += 1;
          parsedPaths.add(path);
          metrics.filesParsed = parsedPaths.size;
          if (retain) {
            entries.set(path, { text, sourceFile, sourceBytes: bytes });
            sourceBytes += bytes;
            metrics.astCachePeakEntries = Math.max(metrics.astCachePeakEntries, entries.size);
            metrics.astCachePeakSourceBytes = Math.max(metrics.astCachePeakSourceBytes, sourceBytes);
          } else {
            metrics.astCacheRejectedEntries += 1;
          }
          return sourceFile;
        },
        clear() {
          entries.clear();
          sourceBytes = 0;
        },
      };
    }
    return this.#parseCache;
  }

  get importGraph(): ReadonlyMap<string, readonly string[]> {
    this.#assertLive();
    if (!this.#importGraph) {
      const started = performance.now();
      const graph = this.withAstCache(() => buildImportGraphFromSources(this.envSourceFiles, [...this.pathAliases]));
      this.#importGraph = readonlyMap([...graph].map(([path, edges]) => [path, Object.freeze([...edges])] as const));
      this.#metrics.importGraphNodes = graph.size;
      this.#metrics.importGraphEdges = [...graph.values()].reduce((sum, edges) => sum + edges.length, 0);
      this.#metrics.importGraphBuildMs = performance.now() - started;
    }
    return this.#importGraph;
  }

  withAstCache<T>(run: () => T): T {
    this.#assertLive();
    return withSourceParseCache(this.#sourceParseCache(), run);
  }

  releaseAstWorkingSet(): void {
    this.#assertLive();
    const cache = this.#parseCache;
    if (this.#astMembraneMetrics) {
      this.#metrics.astMembraneObjects = this.#astMembraneMetrics.objectsWrapped;
      this.#metrics.astMembraneMethodWrappers = this.#astMembraneMetrics.methodWrappersCreated;
      this.#metrics.astMembraneCallbacks = this.#astMembraneMetrics.callbacksWrapped;
      this.#metrics.astMembraneIteratorResults = this.#astMembraneMetrics.iteratorResultsWrapped;
      this.#metrics.astMembraneRejectedMutations = this.#astMembraneMetrics.rejectedMutations;
    }
    this.#metrics.astCacheEntriesAtRelease = cache?.size ?? 0;
    cache?.clear();
    this.#metrics.astCacheEntriesAfterRelease = cache?.size ?? 0;
    this.#metrics.astWorkingSetReleased = true;
    this.#parseCache = undefined;
    this.#astMembraneMetrics = undefined;
  }

  /**
   * The one way a registry hands the target root to a producer that still reads the tree itself
   * (GitLab #1143). The root is this context's own, so such a producer reads the tree the shared
   * inventory was built from and no other, and a grant after the scan lifetime is refused. Every
   * grant site is discovered and held to the declared list in mechanical-context-membrane.ts.
   */
  legacyAdapterRoot(): string {
    this.#assertLive();
    return this.#grantRoot("legacyAdapterRoot");
  }

  /** The target's data layer (framework-detect.ts), read over the target's own inventory like `framework` (GitLab #2115). */
  get orm(): TargetOrm {
    this.#assertLive();
    return this.#orm ??= detectOrm(this.#root, this.#sourceScope);
  }

  /**
   * Why a Supabase project may sit anywhere in the tree (framework-detect.ts), which `orm`, the root alone, does not say.
   * A caller that scans a copy passes the signs found in the audited tree, since the copy leaves things out;
   * `signOpened` is false for a sign this context did not open.
   */
  get supabaseSigns(): ScannedSupabaseSign[] {
    this.#assertLive();
    return (this.#supabaseSigns ?? supabaseSigns(this.#root)).map(({ path, signPhrase, followed }) => ({ signPhrase, signOpened: followed && path !== undefined && this.#admittedPaths.has(path) }));
  }

  /**
   * Run one registered producer. While it runs, the context knows who is asking: a producer that is
   * not a declared legacy root adapter is refused the target root however it asks (the grant method
   * by any spelling, or `identity.root`, from the registry or from its implementation file), and
   * every root access is recorded against the producer that made it. The scope follows the producer's
   * own asynchronous work and nothing else, so producers may run side by side. Entering a scope from
   * inside a producer is an error: it would let the producer borrow a declared adapter's grant.
   */
  asProducer<T>(owner: string, rootAdapter: boolean, run: () => T): T {
    this.#assertLive();
    const active = this.#scope.getStore();
    if (active) throw new Error(`${owner}: producer started inside ${active.owner} on this scan context; a scope is not entered from inside a producer or a preparation`);
    this.#producerScopes.push(owner);
    return this.#scope.run({ owner, rootAdapter, kind: "producer" }, run);
  }

  /**
   * Run phase preparation that belongs to no single producer (GitLab #2117), under the name its root
   * grants are declared by (`fn:<function>`). It is refused the root unless declared, and its accesses
   * are recorded against that name. A preparation may run inside another preparation, where the inner
   * name answers; it is refused inside a producer.
   */
  asPreparation<T>(owner: string, rootAdapter: boolean, run: () => T): T {
    this.#assertLive();
    const active = this.#scope.getStore();
    if (active?.kind === "producer") throw new Error(`${owner}: preparation started inside ${active.owner} on this scan context; a scope is not entered from inside a producer`);
    return this.#scope.run({ owner, rootAdapter, kind: "preparation" }, run);
  }

  /** Who was handed the target root on this context, and how: `<producer, fn:<preparation> or (outside a producer)>|<access>`, sorted. */
  rootAccesses(): readonly string[] {
    return [...this.#rootAccesses].sort();
  }

  /** The producers run on this context through asProducer, in run order. */
  producerScopes(): readonly string[] {
    return [...this.#producerScopes];
  }

  #grantRoot(access: "legacyAdapterRoot" | "identity.root"): string {
    const producer = this.#scope.getStore();
    if (producer && !producer.rootAdapter) {
      throw new Error(`${producer.owner}: ${producer.kind} asked for the target root (${access}) but is not a declared legacy root adapter; consume a context-owned selection, or declare it in src/scan/mechanical-root-grants.ts`);
    }
    this.#rootAccesses.add(`${producer?.owner ?? "(outside a producer)"}|${access}`);
    return this.#root;
  }

  /**
   * Text of one admitted target file the inventory does not hold (a lockfile, for one). A path the
   * context did not admit, or a file that fails to read, yields nothing rather than an error.
   */
  readAdmittedText(path: string): string | undefined {
    this.#assertLive();
    if (!this.#admittedPaths.has(path)) return undefined;
    try {
      // GitLab #2174: admission was checked at construction; readFileInside checks again where it opens, so a file
      // swapped since for a link out of the root, or for a FIFO, is not read.
      return readFileInside(this.#root, join(this.#root, path));
    } catch {
      return undefined;
    }
  }

  /** Size in bytes of an admitted regular file; undefined for a directory, a path the context did not admit, or a failed stat. */
  admittedFileSize(path: string): number | undefined {
    this.#assertLive();
    if (!this.#admittedPaths.has(path)) return undefined;
    const stat = statSafe(join(this.#root, path));
    return stat?.isFile() ? stat.size : undefined;
  }

  recordToolResult(name: string, value: unknown): void {
    this.#assertLive();
    if (this.#toolResults.has(name)) throw new Error(`tool result ${name} was recorded twice in one scan context`);
    this.#toolResults.set(name, immutable(value));
  }

  toolResult<T>(name: string): T | undefined {
    this.#assertLive();
    return this.#toolResults.get(name) as T | undefined;
  }

  recordDetectorRun(durationMs: number, legacyEquivalentFileReads: number): void {
    this.#assertLive();
    this.#metrics.aggregateRunnerMs += durationMs;
    this.#metrics.criticalPathMs = Math.max(this.#metrics.criticalPathMs, durationMs);
    this.#metrics.legacyEquivalentFileReads += legacyEquivalentFileReads;
    this.#metrics.avoidedFileReads = Math.max(0, this.#metrics.legacyEquivalentFileReads - this.#metrics.filesRead);
  }

  metrics(): MechanicalContextMetrics {
    this.#assertLive();
    return Object.freeze({
      ...this.#metrics,
      ...(this.#astMembraneMetrics ? {
        astMembraneObjects: this.#astMembraneMetrics.objectsWrapped,
        astMembraneMethodWrappers: this.#astMembraneMetrics.methodWrappersCreated,
        astMembraneCallbacks: this.#astMembraneMetrics.callbacksWrapped,
        astMembraneIteratorResults: this.#astMembraneMetrics.iteratorResultsWrapped,
        astMembraneRejectedMutations: this.#astMembraneMetrics.rejectedMutations,
      } : {}),
    });
  }

  dispose(): void {
    this.#toolResults.clear();
    this.#parseCache?.clear();
    this.#parseCache = undefined;
    this.#importGraph = undefined;
    this.#astMembraneMetrics = undefined;
    this.#disposed = true;
  }

  #assertLive(): void {
    if (this.#disposed) throw new Error("mechanical scan context used after its scan lifetime ended");
  }
}

// Workspace resolution — which package.json manifests a target actually OWNS.
//
// #1231/#1232: the supply-chain checks read the root manifest alone, so in a monorepo every
// workspace member's declared dependencies were invisible to the range-based checks and were
// labelled transitive-only in the license scope. The members have to come from the DECLARED GLOBS
// (`pnpm-workspace.yaml` `packages:`, or `package.json#workspaces` as an array or `{ packages }`).
// A blind filesystem sweep for "every package.json not under node_modules" is the trap: it pulls in
// examples/, templates/ and standalone fixture roots — targets/calibration/fixtures/* is exactly
// that shape, deliberately pinning vulnerable versions — and reports their dependencies as the
// application's own.
//
// The glob expander here was already in src/pentest/targets.ts, where #548 fixed it to handle `**`;
// it is moved rather than reimplemented so M2 target discovery and the supply-chain scope can never
// disagree about what a workspace member is.

import { existsSync, lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join, posix, relative, resolve, sep, win32 } from "node:path";
import { errorCause, renderClientText, reportFrame, type ClientText } from "./client-path-text.js";
import { readWorkspaceYaml } from "./client-workspace-yaml.js";
import { findEntriesNamed, linkJudge, namedThroughCostlyLink, readEntriesSafe, readFileInside, RefusedTargetFileError, statSafe, type LinkJudge } from "./fs-walk.js";

interface WorkspaceManifest {
  /** Path relative to the target root — "package.json" for the root manifest. */
  label: string;
  /** The package's own name — how sibling members depend on it (#1344). */
  name?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
}

interface WorkspaceScope {
  /** Root manifest first, then members in glob order. */
  manifests: WorkspaceManifest[];
  /** Where the globs came from, for the disclosure row. */
  source: string;
  /** Declared globs that matched no directory holding a package.json. */
  unresolvedGlobs: string[];
  /** GitLab#3428: the root declaration was not read or not usable, which is not a glob that matched nothing. */
  declarationUnread?: true;
  /** It was refused for its size, so members were looked for in the tree. */
  treeSearch?: true;
  /** GitLab#3554: what that search did not read. */
  searchGaps?: SearchGaps;
  /** Manifests that exist but could not be parsed — counted, never silently treated as empty. */
  unreadable: string[];
}

/** A workspace member as an IMPORT TARGET: the package name a sibling writes, and its directory. */
interface WorkspacePackage {
  name: string;
  /** Repo-relative directory holding the manifest ("" for the root package). */
  dir: string;
  /** Entry-module bases to try for a bare `import … from "<name>"`, best guess first. */
  entryBases: string[];
  /**
   * Subpath prefixes for `import … from "<name>/<sub>"`, most specific first: the specifier prefix
   * to strip and the repo-relative dir the remainder resolves under. A wildcard `exports` entry is
   * why this is not simply the package dir — `"./*": "./src/*.ts"` (rallly's @rallly/utils) puts
   * `@rallly/utils/encryption` at packages/utils/SRC/encryption.ts, and resolving it against the
   * package dir finds nothing at all.
   */
  subpaths: { prefix: string; baseDir: string }[];
}

/** Stable, repository-relative identity shared by readiness and downstream discovery. */
export type WorkspaceId = `workspace:${string}`;

export interface WorkspaceDiscoveryEvidence {
  kind: "root-manifest" | "workspace-glob";
  /** Repository-relative POSIX path. */
  sourcePath: string;
  /** The declaration surface within sourcePath; deliberately independent of array order. */
  sourceField: "root" | "packages" | "workspaces" | "workspaces.packages";
  glob?: string;
}

export interface WorkspaceScriptEvidence {
  name: string;
  /** Retained only as provenance. Consumers must not parse or execute this shell body. */
  body: string;
  source: { path: string; pointer: string };
}

export interface WorkspaceInventoryPackage {
  id: WorkspaceId;
  /** Repository-relative POSIX directory; "." is the repository root. */
  dir: string;
  /** Repository-relative POSIX manifest path. */
  manifestPath: string;
  name?: string;
  scripts: WorkspaceScriptEvidence[];
  discoveredBy: WorkspaceDiscoveryEvidence[];
}

export type WorkspaceInventoryObservation =
  | {
      kind: "excluded";
      path: string;
      glob: string;
      sourcePath: string;
      reason: "implicit-directory-policy" | "negative-workspace-glob";
    }
  | {
      kind: "unresolved-glob" | "invalid-glob";
      glob: string;
      sourcePath: string;
      reason: string;
    }
  | {
      kind: "unreadable-manifest";
      path: string;
      reason: string;
    };

/**
 * The single evidence-bearing workspace census.
 *
 * `packages` includes a readable root manifest exactly once plus every declared member.
 * `applicationWorkspaceIds` preserves the existing audit-app view: it contains packages reached
 * by positive workspace globs (the root only for a single-package repo or an explicit `.` glob).
 */
export interface WorkspaceInventoryV1 {
  schemaVersion: 1;
  repoRootId: "workspace:root";
  declarationSource: string;
  packages: WorkspaceInventoryPackage[];
  applicationWorkspaceIds: WorkspaceId[];
  observations: WorkspaceInventoryObservation[];
}

// #1353: the import-graph side of the same question collectWorkspaceManifests answers from disk.
// M7/M9 reachability runs over an in-memory SourceInput[] (the loader already reads every
// package.json — see CONFIG_FILE in src/detectors/load-sources.ts), so it has no repo root to walk, and
// the two must not grow separate ideas of what a member is. `workspacePackagesTest` in
// src/workspaces.test.ts pins them to the same answer on a real two-member tree.
//
// Deliberate difference from collectWorkspaceManifests, which gates on the DECLARED globs: that
// discipline exists to stop a fixtures/ or examples/ package's dependencies being counted as the
// application's own. Resolution has no such exposure — a manifest is only ever reached here because
// some file in the tree imports it BY NAME, which is exactly the edge the reachability graph wants
// to follow. Gating on globs would also mean reading pnpm-workspace.yaml, which the source loader
// does not load, so every pnpm monorepo (rallly, documenso — the targets #1353 measured) would
// silently resolve nothing.
// A target repository's JSON is untrusted input: syntactically invalid text throws, and valid JSON
// can still be `null`, `42` or `[]` where a detector expects an object (GitLab #1681). Callers
// that read a manifest get `undefined` for every one of those and decide how to disclose it,
// instead of dereferencing a value that was never an object.
export function parseJsonObject(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  } catch {
    return undefined;
  }
}

export function workspacePackages(manifests: { path: string; text: string }[]): WorkspacePackage[] {
  const out: WorkspacePackage[] = [];
  for (const m of manifests) {
    if (!/(^|\/)package\.json$/.test(m.path)) continue;
    let pkg: { name?: string; main?: string; module?: string; exports?: unknown };
    try {
      const parsed: unknown = JSON.parse(m.text);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) continue;
      pkg = parsed as typeof pkg;
    } catch {
      continue;
    }
    if (typeof pkg.name !== "string" || !pkg.name) continue;
    const dir = m.path.includes("/") ? m.path.slice(0, m.path.lastIndexOf("/")) : "";
    const subpaths = [
      ...exportsWildcards(pkg.exports).map((w) => ({ prefix: `${pkg.name}/${w.from}`, baseDir: joinRepoPath(dir, w.to) })),
      // #1501: EXACT (non-wildcard) exports subpaths. #1353 shipped the wildcard form because that
      // is what rallly declares; an exports map made of literal keys is at least as common and was
      // skipped entirely. MEASURED 2026-07-31 on crbnos/carbon @92e19c04, whose `packages/auth`
      // declares eleven `exports` entries — TEN literal subpaths such as
      // `"./auth.server": "./src/services/auth.server.ts"`, plus `"."`, which exportsExact skips
      // because entryBasesFor already handles the package entry:
      // `resolveImport(…, "@carbon/auth/auth.server")` returned UNRESOLVED while
      // packages/auth/src/services/auth.server.ts was present in the loaded tree, so every route
      // action gated by `requirePermissions` imported from there read as ungated — 113 High
      // `route action missing authorization check` rows, of which #1501's triage records 107 false
      // for this cause and 4 true-to-shape (see carbon's M1-boundary note in external-corpus.ts).
      ...exportsExact(pkg.exports).map((e) => ({ prefix: `${pkg.name}/${e.from}`, baseDir: joinRepoPath(dir, e.to) })),
    ]
      // Longest specifier prefix first, so `./server-only/*` beats a catch-all `./*`, and an exact
      // key beats a wildcard that also covers it.
      .sort((a, b) => b.prefix.length - a.prefix.length);
    // A package with no wildcard exports still takes `<name>/<file>` against its own directory —
    // the pre-exports convention, and what a `"files"`-only internal package relies on.
    subpaths.push({ prefix: `${pkg.name}/`, baseDir: dir });
    out.push({ name: pkg.name, dir, entryBases: entryBasesFor(pkg, dir).bases, subpaths });
  }
  return out;
}

// The declared entry (main/module/exports["."], PLUS every literal — non-wildcard — exports
// subpath), extension-stripped, plus the src/index / index / src/main fallbacks a source-only
// view of a built package needs — candidatePaths() appends the extensions and /index, so a
// literal `main: "./dist/index.js"` never matches a source tree that only has src/index.ts.
// Shared by workspacePackages above (import resolution, where the fallback always applies — a
// bare workspace import has to resolve to SOMETHING) and by perf-code.ts's own-declared-entry
// exclusion (#1526/#1542/#1554), which gates its USE of `bases` on whether `declared` is
// non-empty: import resolution and "is this script building the package's own entry" are
// different questions, and only the first wants a guess when nothing was declared.
//
// #1641 — a package that declares ONLY subpath exports (no `"."` key, and often no main/module —
// a `"files"`-only internal workspace member, e.g. `@carbon/dev`'s `{"./vite": "./src/vite.ts"}`)
// used to read as `declared: []` here, because `exportsDot` only ever reads the `"."` key. That
// silently reintroduced #1526's tooling-mask defect for exactly that shape: a `dev`/`build` script
// building one of the package's own subpath targets was not recognised as "the package building
// itself" and its whole import closure was wrongly swept into `devToolingModules`, dropping real
// findings. MEASURED 2026-07-31 over the pinned M5-slop corpus (17 targets, every package.json,
// not just `targets/**`, which had zero): 14 packages across 4 targets (saas-lite 6, carbon 5,
// rallly 2, inbox-zero 1) declare `exports` with no `"."` key — non-zero, so this is restored
// rather than left as a recorded gap. Every literal (non-wildcard) subpath target now joins
// `declared` via `exportsExact`; a WILDCARD-only subpath (`@rallly/utils`'s `"./*": "./src/*.ts"`,
// 1 of the 14) names a directory prefix, not a single file, so it still contributes nothing here —
// there is no one entry for a script to "be building".
export function entryBasesFor(pkg: { main?: unknown; module?: unknown; exports?: unknown }, dir: string): { declared: string[]; bases: string[] } {
  const declared = [pkg.main, pkg.module, exportsDot(pkg.exports), ...exportsExact(pkg.exports).map((e) => e.to)].filter((e): e is string => typeof e === "string" && e.length > 0);
  const bases = [...declared.map((e) => e.replace(/\.[cm]?[jt]sx?$/, "")), "src/index", "index", "src/main"];
  return { declared, bases: [...new Set(bases.map((b) => joinRepoPath(dir, b)))] };
}

// `exports` keys carrying a `*`, reduced to the literal prefix on each side: `"./*": "./src/*.ts"`
// → { from: "", to: "src/" }, `"./server-only/*": "./dist/server-only/*.js"` →
// { from: "server-only/", to: "dist/server-only/" }. Everything after the `*` is dropped, because
// candidatePaths() re-adds the extension set — a `.js` target in an internal TypeScript package
// names a file that only exists after a build, and the source tree has the `.ts`.
function exportsWildcards(exp: unknown): { from: string; to: string }[] {
  if (!exp || typeof exp !== "object") return [];
  const out: { from: string; to: string }[] = [];
  for (const [key, value] of Object.entries(exp as Record<string, unknown>)) {
    if (!key.startsWith("./") || !key.includes("*")) continue;
    const target = typeof value === "string" ? value : exportsDot(value);
    if (typeof target !== "string" || !target.includes("*")) continue;
    out.push({ from: key.slice(2, key.indexOf("*")), to: target.slice(0, target.indexOf("*")) });
  }
  return out;
}

// `exports` keys with NO `*` — `"./auth.server": "./src/services/auth.server.ts"` →
// { from: "auth.server", to: "src/services/auth.server" }. The extension is stripped for the same
// reason exportsWildcards drops everything after the `*`: candidatePaths() re-adds the extension
// set, so a `.js` target in an internal TypeScript package still finds the `.ts` source. `"."` is
// excluded — that is the package entry, handled by entryBasesFor.
function exportsExact(exp: unknown): { from: string; to: string }[] {
  if (!exp || typeof exp !== "object") return [];
  const out: { from: string; to: string }[] = [];
  for (const [key, value] of Object.entries(exp as Record<string, unknown>)) {
    if (!key.startsWith("./") || key.includes("*")) continue;
    const target = typeof value === "string" ? value : exportsDot(value);
    if (typeof target !== "string" || target.includes("*")) continue;
    out.push({ from: key.slice(2), to: target.replace(/^\.\//, "").replace(/\.[cm]?[jt]sx?$/, "") });
  }
  return out;
}

function exportsDot(exp: unknown): string | undefined {
  if (typeof exp === "string") return exp;
  if (!exp || typeof exp !== "object") return undefined;
  const dot = (exp as Record<string, unknown>)["."] ?? exp;
  if (typeof dot === "string") return dot;
  if (!dot || typeof dot !== "object") return undefined;
  const c = dot as Record<string, unknown>;
  for (const key of ["import", "default", "require"]) if (typeof c[key] === "string") return c[key] as string;
  return undefined;
}

function joinRepoPath(dir: string, rest: string): string {
  return `${dir}/${rest}`
    .split("/")
    .filter((p) => p !== "" && p !== ".")
    .join("/");
}

interface DeclaredGlobs {
  globs: string[];
  source: string;
  sourceField: WorkspaceDiscoveryEvidence["sourceField"];
  declarationError?: string;
  declarationGlob?: string;
  treeSearch?: true;
  /** Each declaring file that is there and whose declaration was not taken, and why, in Harvey's own words. */
  unread?: UnreadDeclaration[];
  /** package.json's error, where `declarationError` carries the one for pnpm-workspace.yaml beside it. */
  manifestError?: string;
}

/** GitLab#3813: `why` never quotes the file or an error message, so a row can print it. */
interface UnreadDeclaration {
  file: "pnpm-workspace.yaml" | "package.json";
  why: string;
}

function unreadWhy(error: unknown): string {
  if (error instanceof RefusedTargetFileError) return error.message.replace(/^not read: /, "");
  const code = (error as NodeJS.ErrnoException).code;
  if (code === "EACCES" || code === "EPERM") return "the audit was not permitted to read it";
  if (code === "ENOENT") return "it is a link to a target that is not there";
  if (code === "ELOOP") return "it is a link that loops";
  return code ? `the audit could not read it, ${code}` : "it could not be parsed";
}

// GitLab#3813: existsSync also answers no for a link that leads nowhere or loops, and such a file is there, so it is
// reported. Only a path with no entry counts as absent.
function presentButUnread(path: string): string | undefined {
  try {
    lstatSync(path);
    // The system's own resolution throws for a link that leads nowhere, loops or passes through a folder not searched.
    realpathSync.native(path);
    return undefined;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    try {
      lstatSync(path);
    } catch {
      if (code === "ENOENT" || code === "ENOTDIR") return undefined;
    }
    return unreadWhy(error);
  }
}

// `boundary` is the audited tree: a declaration is read through no link that leaves it.
function parseWorkspaceGlobs(repoRoot: string, admit?: (units: number) => boolean, boundary = repoRoot): DeclaredGlobs {
  const pnpm = join(repoRoot, "pnpm-workspace.yaml");
  if (!existsSync(pnpm)) {
    const fromManifest = manifestGlobs(repoRoot, admit, boundary);
    const why = presentButUnread(pnpm);
    // pnpm takes such a file for absent, so package.json's patterns are still followed and the file is reported.
    if (why === undefined) return fromManifest;
    return {
      ...fromManifest,
      declarationError: `pnpm-workspace.yaml could not be read: ${why}`,
      declarationGlob: PNPM_DECLARATION,
      manifestError: fromManifest.declarationError,
      unread: [{ file: "pnpm-workspace.yaml", why }, ...(fromManifest.unread ?? [])],
    };
  }
  // The declaration error reaches client rows. A read error names the operator's absolute path and is rebuilt from
  // its fields; the YAML parser saw only the file's text, so its message is the client's own (GitLab !335 335-S1-1).
  const unparsed = (cause: ClientText, why: string): DeclaredGlobs => ({
    globs: [],
    source: "pnpm-workspace.yaml",
    sourceField: "packages",
    declarationError: `pnpm-workspace.yaml could not be parsed: ${renderClientText(cause, reportFrame(repoRoot))}`,
    unread: [{ file: "pnpm-workspace.yaml", why }],
  });
  let text: string;
  try {
    text = readFileInside(boundary, pnpm);
  } catch (err) {
    // GitLab#3428: a file refused for its size may name any member, so none is assumed absent.
    const oversize = err instanceof RefusedTargetFileError && err.limit !== undefined;
    return { ...unparsed(errorCause(err), unreadWhy(err)), ...(oversize ? { treeSearch: true as const } : {}) };
  }
  // Charged by length before the parse: the parse is the cost, and a search with no work left starts none.
  if (admit && !admit(text.length * YAML_CHAR_WORK)) return { globs: [], source: "pnpm-workspace.yaml", sourceField: "packages" };
  const parsed = readWorkspaceYaml(text, ["packages"]);
  // GitLab#3801: so may a file that is YAML and was refused for what reading it would cost.
  if (parsed.refused) return { ...unparsed([parsed.cause ?? `refused (${parsed.refused})`], "it could not be parsed"), ...(parsed.refused === "syntax" ? {} : { treeSearch: true as const }) };
  // GitLab#3384: a file with no `packages` key holds settings only and declares no members; package.json is read.
  if (parsed.entries && !("packages" in parsed.entries)) return manifestGlobs(repoRoot, admit, boundary);
  const packages = parsed.entries?.packages;
  if (Array.isArray(packages) && packages.every((entry) => typeof entry === "string")) {
    return { globs: packages, source: "pnpm-workspace.yaml", sourceField: "packages" };
  }
  return {
    globs: [],
    source: "pnpm-workspace.yaml",
    sourceField: "packages",
    declarationError: "pnpm-workspace.yaml#packages must be a string array",
    unread: [{ file: "pnpm-workspace.yaml", why: "its packages entry is not a list of strings" }],
  };
}

function manifestGlobs(repoRoot: string, admit: ((units: number) => boolean) | undefined, boundary: string): DeclaredGlobs {
  const single: DeclaredGlobs = { globs: ["."], source: "no workspace globs declared", sourceField: "root" }; // single-package repo
  const pkgPath = join(repoRoot, "package.json");
  if (!existsSync(pkgPath)) {
    const why = presentButUnread(pkgPath);
    return why === undefined ? single : { ...single, unread: [{ file: "package.json", why }] };
  }
  try {
    const manifest = readFileInside(boundary, pkgPath);
    if (admit && !admit(manifest.length >> 3)) return { globs: [], source: "package.json#workspaces", sourceField: "workspaces" };
    const pkg = JSON.parse(manifest) as { workspaces?: string[] | { packages?: string[] } };
    const ws: unknown = Array.isArray(pkg.workspaces) ? pkg.workspaces : pkg.workspaces?.packages;
    // #1681: a manifest whose `workspaces` is not a string array is target input to disclose,
    // not a value to hand to string methods.
    if (Array.isArray(ws) && !ws.every((entry) => typeof entry === "string")) {
      return {
        globs: [],
        source: "package.json#workspaces",
        sourceField: Array.isArray(pkg.workspaces) ? "workspaces" : "workspaces.packages",
        declarationError: "package.json#workspaces must be a string array",
        declarationGlob: MANIFEST_DECLARATION,
        unread: [{ file: "package.json", why: "its workspaces entry is not a list of strings" }],
      };
    }
    if (Array.isArray(ws) && ws.length) {
      return {
        globs: ws as string[],
        source: "package.json#workspaces",
        sourceField: Array.isArray(pkg.workspaces) ? "workspaces" : "workspaces.packages",
      };
    }
  } catch (error) {
    return { ...single, unread: [{ file: "package.json", why: unreadWhy(error) }] };
  }
  return single;
}

// Dirs a glob walk never descends into — build output, deps, VCS internals — so a `**` can't
// wander into node_modules and enumerate every dependency as a "workspace".
const GLOB_SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", "coverage", ".turbo", ".vercel",
]);
const IMPLICIT_WORKSPACE_EXCLUDE_DIRS = new Set(["generated", "vendor", "fixtures", "fixture", "examples"]);

/** What discovery records as the pattern of a declaration it could not use. */
const PNPM_DECLARATION = "pnpm-workspace.yaml#packages";
const MANIFEST_DECLARATION = "package.json#workspaces";

export const isUnusedDeclaration = (scope: string): boolean => scope === PNPM_DECLARATION || scope === MANIFEST_DECLARATION;

/** The sentence, without its period, for a root declaration that was not read or not usable. */
export function declarationNotUsed(treeSearch: boolean | undefined): string {
  return "the workspace declaration at the audited root was not used, so the packages enumerated may differ from the ones the declaration names"
    + (treeSearch ? " (packages were taken from the audited root and the repository's folders instead)" : "");
}

/** Folders a tree search passed over, and why it ended early, each a raw `<folder>: <why>`. */
export interface SearchGaps {
  skipped: string[];
  stopped?: string;
}

/** A search gap as a row prints it: the folder is the repository's text. */
export function printedSearchGap(gap: string, print: (name: string) => string): { folder: string; why: string } {
  const at = gap.lastIndexOf(": ");
  return { folder: print(gap.slice(0, at)), why: gap.slice(at + 2) };
}

/** GitLab#3554: what a row says, each sentence without its period, about what the tree search did not read. */
export function treeSearchSentences(gaps: SearchGaps | undefined, print: (name: string) => string): string[] {
  const named = (gap: string): string => {
    const { folder, why } = printedSearchGap(gap, print);
    return `\`${folder}\` (${why})`;
  };
  return [
    "That search did not enter `node_modules` or `.git` folders",
    ...(gaps?.skipped.length ? [`Folders that search could not read in full, so a package inside them may not be a target: ${gaps.skipped.map(named).join(", ")}`] : []),
  ];
}

const LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];
// GitLab#3308: beside build output, dependencies and the implicit workspace excludes, test and vendored folders.
const TEST_AND_VENDORED_DIRS = ["test", "tests", "__tests__", "__fixtures__", "vendored", "third_party"];

interface UndeclaredPackage {
  dir: string;
  lockfile: string;
}

// Dependencies and git's own folder: nothing in them is a package of this repository.
const NEVER_SEARCHED_DIRS = ["node_modules", ".git"];
/** GitLab#3387: the folder names whose packages are listed apart, beside every name that starts with a dot. */
export function leftOutFolderNames(): string[] {
  const names = TEST_AND_VENDORED_DIRS.concat(Array.from(GLOB_SKIP_DIRS), Array.from(IMPLICIT_WORKSPACE_EXCLUDE_DIRS));
  return names.filter((name) => !NEVER_SEARCHED_DIRS.includes(name)).sort();
}

interface UndeclaredPackages {
  packages: UndeclaredPackage[];
  /** Packages under a folder left out by name. A search that did not finish may hold only some of them. */
  leftOut?: UndeclaredPackage[];
  /** Why the search did not finish. */
  stopped?: string;
  /** Why the search inside the left-out folders did not finish, when the search outside them did. */
  leftOutStopped?: string;
  /** Root workspace patterns that were not expanded. */
  unreadPatterns?: { glob: string; reason: string }[];
  declarationUnread?: true;
  treeSearch?: true;
  searchGaps?: SearchGaps;
}

// GitLab#3554: the targets of an unread declaration, with the packages a link in the source tree names inside a
// dependency folder.
function searchPackageTree(repoRoot: string): { dirs: string[]; gaps: SearchGaps } {
  const search = (skipFolders: string[]) => findEntriesNamed(repoRoot, ["package.json"], { skipFolders, keepGoing: true });
  const everywhere = search(NEVER_SEARCHED_DIRS);
  const walks = everywhere.stopped ? [everywhere, search(NEVER_SEARCHED_DIRS.concat(leftOutFolderNames()))] : [everywhere];
  const dirs = new Set(walks.flatMap((walk) => walk.found).map((path) => posix.dirname(path)));
  const judge = linkJudge();
  for (const link of walks.flatMap((walk) => walk.links)) {
    const dir = canonicalWorkspaceDir(repoRoot, join(repoRoot, link), judge);
    if (dir?.split("/").includes("node_modules")) dirs.add(link);
  }
  const skipped = new Set(walks.flatMap((walk) => walk.skipped));
  // A folder that lists but is not entered still shows its package.json by name.
  for (const dir of dirs) {
    try {
      statSafe(join(repoRoot, dir, "package.json"));
    } catch (error) {
      skipped.add(`${dir}: ${(error as NodeJS.ErrnoException).code ?? "unreadable"}`);
    }
  }
  return { dirs: [...dirs].sort(), gaps: { skipped: [...skipped].sort(), stopped: everywhere.stopped } };
}

/** The gaps of a tree search of `repoRoot`; undefined when its declaration is read. Asked of the target, not a scan's copy. */
export function treeSearchGaps(repoRoot: string): SearchGaps | undefined {
  return parseWorkspaceGlobs(resolve(repoRoot)).treeSearch ? searchPackageTree(resolve(repoRoot)).gaps : undefined;
}

function findPackageEntries(repoRoot: string, names: readonly string[]) {
  const everywhere = findEntriesNamed(repoRoot, names, { skipFolders: NEVER_SEARCHED_DIRS });
  // A walk that stops inside a left-out folder must not cost the packages outside them.
  const outside = everywhere.complete ? everywhere : findEntriesNamed(repoRoot, names, { skipFolders: NEVER_SEARCHED_DIRS.concat(leftOutFolderNames()) });
  return { everywhere, outside, found: new Set([...everywhere.found, ...outside.found]) };
}

/**
 * GitLab#3308: folders below the root that hold their own package.json and lockfile and that no workspace declaration
 * names, so nothing enumerates them as a target. Those under a dot folder or one of leftOutFolderNames() are listed
 * apart (GitLab#3387). Dependency folders and linked folders are not searched.
 */
export function findUndeclaredPackages(repoRoot: string): UndeclaredPackages {
  const leftOutNames = new Set(leftOutFolderNames());
  const { everywhere, outside, found } = findPackageEntries(repoRoot, ["package.json", ...LOCKFILES]);
  const { inventory, declarationUnread, treeSearch, searchGaps } = discoverWorkspaceRecords(repoRoot);
  const declared = new Set(inventory.packages.map((entry) => entry.dir));
  const byName = (dir: string): boolean => dir.split("/").some((segment) => segment.startsWith(".") || leftOutNames.has(segment));
  const undeclared = [...found]
    .filter((path) => posix.basename(path) === "package.json")
    .map((path) => posix.dirname(path))
    .filter((dir) => dir !== "." && !declared.has(dir))
    .flatMap((dir) => {
      const lockfile = LOCKFILES.find((name) => found.has(`${dir}/${name}`));
      return lockfile ? [{ dir, lockfile }] : [];
    })
    .sort((a, b) => (a.dir < b.dir ? -1 : 1));
  const leftOut = undeclared.filter((entry) => byName(entry.dir));
  const unreadPatterns = inventory.observations.flatMap((row) => row.kind === "invalid-glob" && UNEXPANDED_REASONS.has(row.reason) ? [{ glob: row.glob, reason: row.reason }] : []);
  return {
    packages: undeclared.filter((entry) => !byName(entry.dir)),
    ...(leftOut.length ? { leftOut } : {}),
    ...(unreadPatterns.length ? { unreadPatterns } : {}),
    ...(declarationUnread ? { declarationUnread } : {}),
    ...(treeSearch ? { treeSearch, searchGaps } : {}),
    // Under the tree search every package it met is a target, so what bounds the list is what that search did not read.
    ...(!existsSync(repoRoot) ? {} : treeSearch ? { stopped: searchGaps?.stopped } : !outside.complete ? { stopped: outside.stopped } : everywhere.complete ? {} : { leftOutStopped: everywhere.stopped }),
  };
}

// GitLab#4079: a declaration can name an over-long link, or a path through one, and it is then not there.
function physicalPathWithin(root: string, candidate: string, judge: LinkJudge, logicalRoot = root): string | undefined {
  try {
    const under = candidate.startsWith(logicalRoot + sep) ? logicalRoot : root;
    if (candidate !== logicalRoot && namedThroughCostlyLink(under, candidate, judge)) return undefined;
    const physical = realpathSync.native(candidate);
    const rel = relative(root, physical);
    return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)) ? physical : undefined;
  } catch {
    return undefined;
  }
}

function globSegments(glob: string): string[] | undefined {
  // Workspace declarations are repository-relative on every host. Treat both platform separators
  // as separators, but fail closed on rooted paths or any parent segment rather than normalizing an
  // attacker-controlled escape back into (or beyond) the target.
  const normalized = glob.replaceAll("\\", "/");
  if (posix.isAbsolute(normalized) || win32.isAbsolute(glob)) return undefined;
  const segments = normalized.split("/").filter((segment) => segment !== "" && segment !== ".");
  return segments.includes("..") ? undefined : segments;
}

function childDirs(dir: string, physicalRoot: string, logicalRoot: string, judge: LinkJudge, listedEntries?: (count: number) => void): string[] {
  try {
    const { entries } = readEntriesSafe(dir);
    listedEntries?.(entries.length);
    return entries
      .filter((e) => e.isDirectory && !GLOB_SKIP_DIRS.has(e.name))
      // readEntriesSafe deliberately follows resolvable directory symlinks. A workspace walk has
      // the stronger constraint that their physical targets remain inside this repository.
      .filter((e) => physicalPathWithin(physicalRoot, e.path, judge, logicalRoot) !== undefined)
      // Declared glob order is semantic; the filesystem's encounter order within one glob is not.
      .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
      .map((e) => join(dir, e.name));
  } catch {
    return [];
  }
}

// GitLab#3372: a workspace pattern is the audited repository's text, so matching it is bounded, as are its length, the
// number of patterns and the work of expanding them.
const MAX_GLOB_LENGTH = 512;
const MAX_GLOBS = 1_000;
const EXPANSION_WORK_LIMIT = 200_000_000;
const FOLDER_VISIT_WORK = 100;
// What a search under a shared budget also pays for: a candidate's path checks, a declaring folder, a listed entry.
const CANDIDATE_WORK = 500;
const DECLARER_WORK = 1_000;
// Parsing a declaration costs about a unit a character for YAML. Each declared pattern, a refused one included, is recorded
// and sorted.
const YAML_CHAR_WORK = 1;
const PATTERN_WORK = 100;
const ENTRY_WORK = 20;
// A search of the folder tree is not counted entry by entry, so each one costs this much.
const TREE_SEARCH_WORK = 500_000;
const BAD_CLASS = "it holds a character class that cannot be compiled";
const TOO_LONG = `it is longer than ${MAX_GLOB_LENGTH} characters`;
const TOO_MANY = `more than ${MAX_GLOBS} workspace patterns are declared`;
const TOO_MUCH_WORK = "expanding the workspace patterns reached the work limit";
const UNEXPANDED_REASONS: ReadonlySet<string> = new Set([BAD_CLASS, TOO_LONG, TOO_MANY, TOO_MUCH_WORK]);

/** One step of a segment pattern: any run, one character, or a choice between sequences. */
type SegmentToken = "*" | ((char: string) => boolean) | SegmentToken[][];

/** Translate one path segment using the wildcard forms npm/pnpm workspace globs accept. Throws on a bad class. */
function segmentTokens(value: string): SegmentToken[] {
  const out: SegmentToken[] = [];
  const literal = (text: string): void => {
    for (const char of text.split("")) out.push((candidate) => candidate === char);
  };
  for (let index = 0; index < value.length; index += 1) {
    const char = value[index]!;
    const closer = char === "[" ? "]" : char === "{" ? "}" : undefined;
    const close = closer === undefined ? -1 : value.indexOf(closer, index + 1);
    if (char === "*") out.push("*");
    else if (char === "?") out.push(() => true);
    else if (close < 0) literal(char);
    else {
      const raw = value.slice(index + 1, close);
      if (char === "[") {
        if (raw.length === 0) literal("[]");
        else {
          const set = new RegExp(`^[${(raw.startsWith("!") ? `^${raw.slice(1)}` : raw).replace(/\\/g, "\\\\")}]$`);
          out.push((candidate) => set.test(candidate));
        }
      } else {
        const alternatives = raw.split(",");
        if (alternatives.length < 2) literal(value.slice(index, close + 1));
        else out.push(alternatives.map(segmentTokens));
      }
      index = close;
    }
  }
  return out;
}

/** `reached[i]` is 1 when the tokens read so far can have consumed the first i characters of `name`. */
function advance(tokens: readonly SegmentToken[], name: string, reached: Uint8Array): Uint8Array {
  let current = reached;
  for (const token of tokens) {
    const next = new Uint8Array(current.length);
    if (token === "*") {
      let open = 0;
      for (let at = 0; at < current.length; at += 1) next[at] = open ||= current[at]!;
    } else if (typeof token === "function") {
      for (let at = 0; at < name.length; at += 1) if (current[at] && token(name[at]!)) next[at + 1] = 1;
    } else {
      for (const alternative of token) advance(alternative, name, current).forEach((hit, at) => { if (hit) next[at] = 1; });
    }
    current = next;
  }
  return current;
}

function segmentMatches(tokens: readonly SegmentToken[], name: string): boolean {
  const start = new Uint8Array(name.length + 1);
  start[0] = 1;
  return advance(tokens, name, start)[name.length] === 1;
}

/** A segment is `**`, a literal name, or a wildcard with the tokens to match it by. */
type GlobSegment = { text: string; tokens?: SegmentToken[] };

function compileGlob(segments: readonly string[], glob: string): GlobSegment[] | string {
  if (glob.length > MAX_GLOB_LENGTH) return TOO_LONG;
  try {
    return segments
      // Adjacent `**` segments match what one does.
      .filter((segment, index) => !(segment === "**" && segments[index - 1] === "**"))
      .map((text) => text !== "**" && /[*?[{]/.test(text) ? { text, tokens: segmentTokens(text) } : { text });
  } catch {
    return BAD_CLASS;
  }
}

/** What one inventory has left to spend, and the folder listings its patterns share. */
interface Expansion {
  work: number;
  children: Map<string, string[]>;
  judge: LinkJudge;
  /** Set when the work left is one budget shared by several inventories, which also pays for what each reads. */
  shared?: boolean;
  expired?: () => boolean;
}

/** GitLab #3669: the work left for one search across every folder that declares members. */
export interface WorkBudget {
  work: number;
  /** Set once a declaration was not read through, for the work or for another limit. */
  incomplete?: boolean;
  /** True once the search has run past its deadline, which spends whatever work is left. */
  expired?: () => boolean;
}

/** Whether a search has to stop here. */
export function outOfWork(budget: { work: number; expired?: () => boolean }): boolean {
  if (budget.expired?.()) budget.work = 0;
  return budget.work <= 0;
}

// Expand a pnpm/npm workspace glob into candidate directories, matching fast-glob's segment
// semantics: a literal segment descends into that name, `*` matches exactly one path segment (any
// dir), and `**` matches zero or more segments (recursive). This is what lets `packages/**` reach a
// nested workspace like packages/features/auth — the single-level `/*`-only expansion dropped every
// `**` glob (#548), silently under-enumerating both M5-knip workspaces and M2 pentest targets.
// Callers filter the candidates to those carrying a package.json. Lexical parent/root escapes and
// physical symlink escapes are rejected here before a candidate directory is enumerated.
function expandGlob(repoRoot: string, segments: readonly GlobSegment[], expansion: Expansion): string[] {
  const logicalRoot = resolve(repoRoot);
  let physicalRoot: string;
  try {
    physicalRoot = realpathSync.native(logicalRoot);
  } catch {
    return [];
  }
  if (segments.length === 0) return existsSync(logicalRoot) ? [logicalRoot] : [];
  const out = new Set<string>();
  // A folder met again with the same segments left adds nothing, whichever way it was reached: each folder is visited
  // once per remaining segment, and link loops end.
  const seen = new Set<string>();
  const walk = (dir: string, at: number): void => {
    if (outOfWork(expansion)) return;
    expansion.work -= FOLDER_VISIT_WORK;
    const physical = physicalPathWithin(physicalRoot, dir, expansion.judge, logicalRoot);
    if (!physical) return;
    const segment = segments[at];
    // Every path that reaches a match is kept, two links to one folder included; only the descent is made once.
    if (segment === undefined) {
      if (existsSync(dir)) out.add(dir);
      return;
    }
    const state = `${physical}\0${at}`;
    if (seen.has(state)) return;
    seen.add(state);
    if (segment.text !== "**" && !segment.tokens) {
      walk(join(dir, segment.text), at + 1);
      return;
    }
    let children = expansion.children.get(dir);
    if (!children) {
      const charge = expansion.shared ? (count: number): void => { expansion.work -= count * ENTRY_WORK; } : undefined;
      expansion.children.set(dir, (children = childDirs(dir, physicalRoot, logicalRoot, expansion.judge, charge)));
    }
    if (segment.text === "**") {
      walk(dir, at + 1); // ** matches zero segments here
      for (const child of children) walk(child, at); // …or one-plus, keeping ** for depth
      return;
    }
    for (const child of children) {
      if (expansion.work <= 0) return;
      const name = child.slice(child.lastIndexOf(sep) + 1);
      expansion.work -= segment.text.length * (name.length + 1);
      if (segmentMatches(segment.tokens!, name)) walk(child, at + 1);
    }
  };
  walk(logicalRoot, 0);
  return [...out];
}

function implicitlyExcludedWorkspace(dir: string, glob: string): boolean {
  const pathSegments = dir.split("/");
  const patternSegments = globSegments(glob) ?? [];
  const firstWildcard = patternSegments.findIndex((segment) => segment.includes("*") || segment.includes("?") || segment.includes("[") || segment.includes("{"));
  const literalPrefix = firstWildcard < 0 ? patternSegments : patternSegments.slice(0, firstWildcard);
  return pathSegments.some((segment, index) => IMPLICIT_WORKSPACE_EXCLUDE_DIRS.has(segment)
    && (index >= literalPrefix.length || literalPrefix[index] !== segment));
}

// pnpm and npm both let a workspace subtract with a leading "!". expandGlob has no notion of one, so
// a `!examples/**` entry would otherwise be walked as a literal directory named "!examples" — a
// no-op that silently keeps the excluded members in scope.
interface WorkspaceRecord extends WorkspaceInventoryPackage {
  manifest: WorkspaceManifest;
}

function workspaceSourceDetails(
  source: string,
  sourceField: WorkspaceDiscoveryEvidence["sourceField"],
): Pick<WorkspaceDiscoveryEvidence, "sourcePath" | "sourceField"> {
  return { sourcePath: source === "pnpm-workspace.yaml" ? source : "package.json", sourceField };
}

function canonicalWorkspaceDir(logicalRoot: string, candidate: string, judge: LinkJudge): string | undefined {
  let physicalRoot: string;
  try {
    physicalRoot = realpathSync.native(logicalRoot);
  } catch {
    return undefined;
  }
  const physical = physicalPathWithin(physicalRoot, candidate, judge, logicalRoot);
  if (!physical) return undefined;
  const rel = relative(physicalRoot, physical).split(sep).join("/");
  return rel || ".";
}

export function workspaceIdForDir(dir: string): WorkspaceId {
  return `workspace:${dir === "." ? "root" : dir}`;
}

function scriptEvidence(manifestPath: string, scripts: WorkspaceManifest["scripts"]): WorkspaceScriptEvidence[] {
  if (!scripts || typeof scripts !== "object" || Array.isArray(scripts)) return [];
  return Object.entries(scripts)
    .filter((entry): entry is [string, string] => typeof entry[1] === "string")
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, body]) => ({
      name,
      body,
      source: { path: manifestPath, pointer: `/scripts/${name.replaceAll("~", "~0").replaceAll("/", "~1")}` },
    }));
}

function discoverWorkspaceRecords(repoRoot: string, budget?: WorkBudget, nested?: boolean, boundary?: string): {
  inventory: WorkspaceInventoryV1;
  records: WorkspaceRecord[];
  unresolvedGlobs: string[];
  unreadable: string[];
  declarationUnread?: true;
  treeSearch?: true;
  searchGaps?: SearchGaps;
  linked: { path: string; dir: string }[];
  /** Set where an unread declaration left the members unknown. */
  unread?: UnreadDeclaration[];
} {
  const logicalRoot = resolve(repoRoot);
  const expansion: Expansion = { work: budget?.work ?? EXPANSION_WORK_LIMIT, children: new Map(), judge: linkJudge(), shared: budget !== undefined, expired: budget?.expired };
  const charge = (units: number): void => {
    if (budget) expansion.work -= units;
  };
  const spent = (): boolean => budget !== undefined && outOfWork(expansion);
  charge(DECLARER_WORK);
  const admit = (units: number): boolean => {
    charge(units);
    return !spent();
  };
  const { globs, source, sourceField, declarationError, declarationGlob = PNPM_DECLARATION, manifestError, treeSearch, unread } = parseWorkspaceGlobs(logicalRoot, budget && admit, boundary);
  const sourceDetails = workspaceSourceDetails(source, sourceField);
  const observations: WorkspaceInventoryObservation[] = [];
  if (declarationError) {
    observations.push({
      kind: "invalid-glob",
      glob: declarationGlob,
      sourcePath: declarationGlob === PNPM_DECLARATION ? "pnpm-workspace.yaml" : sourceDetails.sourcePath,
      reason: declarationError,
    });
  }
  if (manifestError) observations.push({ kind: "invalid-glob", glob: MANIFEST_DECLARATION, sourcePath: "package.json", reason: manifestError });
  const excluded = new Set<string>();
  const unresolvedGlobs: string[] = [];
  const refuse = (glob: string, reason: string): void => {
    observations.push({ kind: "invalid-glob", glob, sourcePath: sourceDetails.sourcePath, reason });
  };
  // Every candidate directory of one declared pattern, or undefined with the reason recorded.
  const expand = (declared: string, position: number): string[] | undefined => {
    charge(PATTERN_WORK);
    const glob = declared.replace(/^!/, "");
    const segments = globSegments(glob);
    const compiled = !segments ? "workspace glob is rooted or escapes through a parent segment"
      : position >= MAX_GLOBS ? TOO_MANY : compileGlob(segments, glob);
    if (typeof compiled === "string") {
      refuse(declared, compiled);
      return undefined;
    }
    const candidates = expandGlob(logicalRoot, compiled, expansion);
    // What was found before the limit is kept.
    if (expansion.work <= 0) refuse(declared, TOO_MUCH_WORK);
    return candidates;
  };
  // Exclusions first, so no member is admitted before the pattern that removes it has been read.
  const exclusions = globs.filter((glob) => glob.startsWith("!"));
  for (const [position, declared] of exclusions.entries()) {
    if (spent()) break;
    for (const candidate of expand(declared, position) ?? []) {
      charge(CANDIDATE_WORK + observations.length);
      if (spent()) break;
      if (!existsSync(join(candidate, "package.json"))) continue;
      const dir = canonicalWorkspaceDir(logicalRoot, candidate, expansion.judge);
      if (!dir) continue;
      excluded.add(dir);
      const path = dir === "." ? "package.json" : `${dir}/package.json`;
      if (!observations.some((row) => row.kind === "excluded" && row.path === path && row.glob === declared)) {
        observations.push({ kind: "excluded", path, glob: declared, sourcePath: sourceDetails.sourcePath, reason: "negative-workspace-glob" });
      }
    }
  }
  const records: WorkspaceRecord[] = [];
  const inventoryPackages: WorkspaceInventoryPackage[] = [];
  const unreadable: string[] = [];
  const byId = new Map<WorkspaceId, WorkspaceInventoryPackage>();
  const applicationWorkspaceIds = new Set<WorkspaceId>();
  const observedUnreadable = new Set<string>();
  const linked: { path: string; dir: string }[] = [];

  const read = (candidate: string, discoveredBy: WorkspaceDiscoveryEvidence, application: boolean): boolean => {
    const dir = canonicalWorkspaceDir(logicalRoot, candidate, expansion.judge);
    if (!dir) return false;
    const id = workspaceIdForDir(dir);
    const manifestPath = dir === "." ? "package.json" : `${dir}/package.json`;
    // Before the duplicate check: each path that reaches the folder is one a scan may hold it by.
    if (dir.split("/").includes("node_modules")) linked.push({ path: relative(logicalRoot, candidate).split(sep).join("/"), dir });
    const existing = byId.get(id);
    if (existing) {
      charge(existing.discoveredBy.length);
      if (!existing.discoveredBy.some((entry) => JSON.stringify(entry) === JSON.stringify(discoveredBy))) existing.discoveredBy.push(discoveredBy);
      if (application) applicationWorkspaceIds.add(id);
      return true;
    }
    try {
      const text = readFileInside(logicalRoot, join(candidate, "package.json"));
      charge(text.length >> 3);
      if (spent()) return false;
      const manifest = parseJsonObject(text) as WorkspaceManifest | undefined;
      // A dependency section that is not an object of string ranges would reach the range-edge hash as a non-string.
      const stringRanges = (section: unknown): boolean => section === undefined || (typeof section === "object" && section !== null && !Array.isArray(section) && Object.values(section).every((range) => typeof range === "string"));
      if (!manifest || !(["dependencies", "devDependencies", "optionalDependencies"] as const).every((section) => stringRanges(manifest[section]))) throw new Error("manifest is not an object of string dependency ranges");
      const inventoryPackage: WorkspaceInventoryPackage = {
        id,
        dir,
        manifestPath,
        ...(typeof manifest.name === "string" ? { name: manifest.name } : {}),
        scripts: scriptEvidence(manifestPath, manifest.scripts),
        discoveredBy: [discoveredBy],
      };
      const record: WorkspaceRecord = { ...inventoryPackage, manifest: { ...manifest, label: manifestPath } };
      inventoryPackages.push(inventoryPackage);
      records.push(record);
      byId.set(id, inventoryPackage);
      if (application) applicationWorkspaceIds.add(id);
      return true;
    } catch {
      const inventoryPackage: WorkspaceInventoryPackage = {
        id,
        dir,
        manifestPath,
        scripts: [],
        discoveredBy: [discoveredBy],
      };
      inventoryPackages.push(inventoryPackage);
      byId.set(id, inventoryPackage);
      if (application) applicationWorkspaceIds.add(id);
      if (!observedUnreadable.has(manifestPath)) {
        observedUnreadable.add(manifestPath);
        unreadable.push(manifestPath);
        observations.push({ kind: "unreadable-manifest", path: manifestPath, reason: "manifest could not be read as a JSON object whose dependency sections map names to string ranges" });
      }
      return true;
    }
  };

  if (existsSync(join(logicalRoot, "package.json"))) {
    read(logicalRoot, { kind: "root-manifest", sourcePath: "package.json", sourceField: "root" }, false);
  } else {
    const rootPackage: WorkspaceInventoryPackage = {
      id: workspaceIdForDir("."),
      dir: ".",
      manifestPath: "package.json",
      scripts: [],
      discoveredBy: [{ kind: "root-manifest", sourcePath: "package.json", sourceField: "root" }],
    };
    inventoryPackages.push(rootPackage);
    byId.set(rootPackage.id, rootPackage);
    observations.push({ kind: "unreadable-manifest", path: "package.json", reason: "root manifest is missing" });
  }
  for (const [position, glob] of globs.filter((entry) => !entry.startsWith("!")).entries()) {
    if (spent()) break;
    const candidates = expand(glob, exclusions.length + position);
    if (!candidates) {
      unresolvedGlobs.push(glob);
      continue;
    }
    let matched = 0;
    for (const candidate of candidates) {
      charge(CANDIDATE_WORK + observations.length);
      if (spent()) break;
      if (!existsSync(join(candidate, "package.json"))) continue;
      const dir = canonicalWorkspaceDir(logicalRoot, candidate, expansion.judge);
      if (!dir) continue;
      matched += 1;
      if (implicitlyExcludedWorkspace(dir, glob)) {
        const path = dir === "." ? "package.json" : `${dir}/package.json`;
        if (!observations.some((row) => row.kind === "excluded" && row.path === path && row.glob === glob)) {
          observations.push({ kind: "excluded", path, glob, sourcePath: sourceDetails.sourcePath, reason: "implicit-directory-policy" });
        }
        continue;
      }
      const id = workspaceIdForDir(dir);
      if (excluded.has(dir)) continue;
      applicationWorkspaceIds.add(id);
      const discoveredBy: WorkspaceDiscoveryEvidence = source === "no workspace globs declared"
        ? { kind: "root-manifest", sourcePath: "package.json", sourceField: "root" }
        : { kind: "workspace-glob", ...sourceDetails, glob };
      read(candidate, discoveredBy, true);
    }
    if (matched === 0) {
      unresolvedGlobs.push(glob);
      observations.push({ kind: "unresolved-glob", glob, sourcePath: sourceDetails.sourcePath, reason: "glob matched no included directory containing package.json" });
    }
  }
  // GitLab#3428: what the unread file names is not known, so the root and every folder with a package.json are targets.
  // A nested declaration that was not read marks the search incomplete below instead, at no walk for each such file.
  let searchGaps: SearchGaps | undefined;
  if (treeSearch && !nested && !spent()) {
    charge(TREE_SEARCH_WORK);
    const searched = searchPackageTree(logicalRoot);
    searchGaps = searched.gaps;
    for (const dir of searched.dirs) {
      charge(CANDIDATE_WORK);
      if (spent()) break;
      if (dir === "." || !existsSync(join(logicalRoot, dir, "package.json"))) continue;
      read(join(logicalRoot, dir), { kind: "workspace-glob", ...sourceDetails, glob: "**" }, true);
    }
    applicationWorkspaceIds.add(workspaceIdForDir("."));
  }
  // A tree search at the audited root reads what the unread file would have named; no other case knows what it names.
  const unknownMembers = nested || !treeSearch ? unread : undefined;
  if (budget) {
    spent();
    budget.work = expansion.work;
    const unexpanded = observations.some((row) => row.kind === "invalid-glob" && UNEXPANDED_REASONS.has(row.reason));
    if (expansion.work <= 0 || unexpanded || unknownMembers || searchGaps?.stopped !== undefined) budget.incomplete = true;
  }
  const packages = inventoryPackages.map((entry) => ({
    id: entry.id,
    dir: entry.dir,
    manifestPath: entry.manifestPath,
    ...(entry.name ? { name: entry.name } : {}),
    scripts: entry.scripts,
    discoveredBy: [...entry.discoveredBy].sort((a, b) => `${a.sourcePath}\0${a.sourceField}\0${a.glob ?? ""}`.localeCompare(`${b.sourcePath}\0${b.sourceField}\0${b.glob ?? ""}`)),
  }));
  return {
    inventory: {
      schemaVersion: 1,
      repoRootId: "workspace:root",
      declarationSource: source,
      packages,
      applicationWorkspaceIds: [...applicationWorkspaceIds].sort(),
      observations: observations.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    },
    records,
    unresolvedGlobs,
    unreadable,
    linked,
    ...(unknownMembers ? { unread: unknownMembers } : {}),
    ...(declarationError ? { declarationUnread: true as const } : {}),
    ...(treeSearch ? { treeSearch, searchGaps } : {}),
  };
}

/**
 * GitLab #3669: the members whose folder is under `node_modules`, with every path the declaration reaches each one by. A
 * scan's copy holds nothing under `node_modules`, so it asks the target which manifests it has to carry across.
 */
export function linkedWorkspaceMembers(auditedRoot: string, declarer: string, budget: WorkBudget): { linked: { path: string; dir: string }[]; unread?: UnreadDeclaration[] } {
  const { linked, unread } = discoverWorkspaceRecords(join(auditedRoot, declarer), budget, declarer !== ".", auditedRoot);
  return { linked, unread };
}

export function discoverWorkspaceInventory(repoRoot: string): WorkspaceInventoryV1 {
  return discoverWorkspaceRecords(repoRoot).inventory;
}

export function collectWorkspaceManifests(repoRoot: string): WorkspaceScope {
  // Each field is written by name: the finding-text guard follows a value by its write, which a spread hides.
  const { inventory, records, unresolvedGlobs, unreadable, declarationUnread, treeSearch, searchGaps } = discoverWorkspaceRecords(repoRoot);
  return { manifests: records.map((record) => record.manifest), source: inventory.declarationSource, unresolvedGlobs, unreadable, declarationUnread, treeSearch, searchGaps };
}

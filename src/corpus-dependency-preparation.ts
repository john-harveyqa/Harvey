import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire, isBuiltin } from "node:module";
import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync, type Stats } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, posix, relative, resolve } from "node:path";
import ts from "typescript";
import { parse as parseYaml } from "yaml";
import { readWorkspaceYaml, resolvePnpmLockfileMerges, type WorkspaceYaml } from "./client-workspace-yaml.js";
import { readEntriesLstatSafe, readEntriesSafe } from "./fs-walk.js";
import { lineValue } from "./line-rest.js";
import { detectPackageManager, installExtraCommand, npmOnlyFlags, resolvePackageManagerEvidence, withRestoredManifestAsync, type PackageManager, type PackageManagerResolution } from "./package-manager.js";
import { clientSandbox } from "./client-sandbox.js";
import { describePreparationStages, matchesSelectedPackageManager, observePackageManager, selectPackageManager, type DependencyPreparationStage, type InstallInvocation, type SelectedPackageManager } from "./corpus-package-manager.js";
import { DEFAULT_TERMINATION_GRACE_MS, boundChildTermination, describeTermination } from "./bounded-child-termination.js";
import type { CorpusInstallationPolicy } from "./scan/external-corpus.js";

const DEPENDENCY_PREPARATION_SCHEMA = 3;

const PNPM_PORTABLE_STORE_FLAGS = ["--config.enableGlobalVirtualStore=false"] as const;

export type DependencyPreparationStatus = "hit" | "miss" | "non-cacheable" | "incomplete";

export interface DependencyPreparationResult {
  status: DependencyPreparationStatus;
  complete: boolean;
  cacheable: boolean;
  key?: string;
  packageManager: PackageManager;
  packageManagerVersion: string;
  lockfileDigest?: string;
  reason: string;
  /** False when install lifecycle code could have rewritten target-owned source/configuration. */
  sourceTreeCacheable?: boolean;
  sourceTreeReason?: string;
  installation?: {
    sourceRoot: string;
    stages: DependencyPreparationStage[];
    dependencyStore: string;
    operatorPolicy?: {
      policy: CorpusInstallationPolicy;
      admission: "accepted" | "rejected";
      sourceResolution: PackageManagerResolution;
      installConfigurationSha256: string;
      lockfiles: { path: string; sha256: string }[];
    };
    managerProvisioning: {
      kind: "installation-setup";
      isolation: "not-guaranteed";
      reason: string;
      selectorEnvironment: Record<string, string>;
    };
  };
}

interface PreparationIdentity {
  targetRevision: string;
  targetTree: string;
  sourceRoot: string;
  lockfile: { path: string; digest: string };
  installConfiguration: string;
  packageManager: PackageManager;
  packageManagerVersion: string;
  selectedPackageManager?: SelectedPackageManager;
  node: string;
  abi: string;
  platform: string;
  architecture: string;
  installFlags: string[];
  environment: Record<string, string>;
}

interface PreparationReceipt {
  schema: 3;
  key: string;
  identity: PreparationIdentity;
  payloadDigest: string;
  stages: DependencyPreparationStage[];
}

interface DependencyPreparationOptions {
  targetDir: string;
  sourceRoot?: string;
  cacheDir?: string;
  targetSlug?: string;
  targetRevision: string;
  targetTree: string;
  installFlags?: readonly string[];
  onEvent?: (message: string) => void;
  runInstall?: (invocation: InstallInvocation) => unknown | Promise<unknown>;
  packageManagerVersion?: string;
  environment?: NodeJS.ProcessEnv;
  installationPolicy?: CorpusInstallationPolicy;
  /** Test overrides of the Knip discovery deadline and termination grace (#1366); production keeps 30s / DEFAULT_TERMINATION_GRACE_MS. */
  childBounds?: ChildBounds;
}

interface ChildBounds {
  knipDiscoveryTimeoutMs?: number;
  terminationGraceMs?: number;
}

interface DependencyInstallationSession {
  targetDir: string;
  environment: NodeJS.ProcessEnv;
  manager: PackageManager;
  selected?: SelectedPackageManager;
  storeDir: string;
  scratch?: string;
}

// Serialized preparation evidence does not grant a new process permission to reuse live state.
const installationSessions = new WeakMap<DependencyPreparationResult, DependencyInstallationSession>();

const INSTALL_INPUT_NAMES = new Set([
  "package.json",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "pnpm-workspace.yaml",
  "yarn.lock",
  ".npmrc",
  ".yarnrc",
  ".yarnrc.yml",
  ".pnpmfile.mjs",
  ".pnpmfile.cjs",
  "pnpmfile.cjs",
]);

// A pnpmfile is target code that pnpm runs inside the install, so every file pnpm may load as one
// is an install input. MEASURED 2026-10-30 (GitLab #1473), one marker-writing hook per shape:
// pnpm 11.1.3 loads a root .pnpmfile.mjs, else .pnpmfile.cjs, and the files named by the
// `pnpmfile` (string or list) and `globalPnpmfile` settings of pnpm-workspace.yaml, which replace
// the default; it ignores those settings in .npmrc. pnpm 10.33.4 loads .pnpmfile.cjs and honours
// the settings in both files, including each `pnpmfile[]=` list entry of .npmrc. Neither version
// loads pnpmfile.cjs/.mjs, .pnpmfile.js or a workspace member's pnpmfile. Both expand a leading `~`
// to HOME and read pnpm-workspace.yaml with js-yaml, whose `<<` merge keys yaml's `merge: true`
// reproduces (single, list and override cases measured). The union of versions is kept: the cache
// path runs the target's own declared version.
const PNPMFILE_SETTINGS = ["pnpmfile", "globalPnpmfile", "global-pnpmfile"] as const;
const DEFAULT_PNPMFILES = [".pnpmfile.mjs", ".pnpmfile.cjs"] as const;

// Which file pnpm opens for a name is the volume's decision, not a string comparison: on this
// case-insensitive APFS host pnpm loads .PNPMFILE.MJS, .pnpmfile.mjſ (long s), .pnpmﬁle.mjs (fi
// ligature), pnpm-workſpace.yaml, an NFD-stored file for an NFC setting and hooks/xß.cjs for
// `hooks/xss.cjs` (MEASURED 2026-10-30, #1473 re-verification). A second round of name folding in
// code was still short of the volume, so inputs are identified by asking it: lstat the candidate
// name and hold the walked entry with the same dev+ino, keyed by its real on-disk name. On a
// case-sensitive volume the same lstat finds only the exact name, exactly as pnpm does.
function fileIdentity(path: string): string | undefined {
  try {
    const stat = lstatSync(path, { throwIfNoEntry: false });
    return stat ? `${stat.dev}:${stat.ino}` : undefined;
  } catch (error) {
    if (["ENOTDIR", "ELOOP", "ENAMETOOLONG", "EILSEQ"].includes((error as NodeJS.ErrnoException).code ?? "")) return undefined;
    throw error;
  }
}

/** One walk's view: is this entry the file the volume resolves an input name or configured path to? */
function inputMatcher(root: string, configured: Iterable<string>): (dir: string, path: string) => boolean {
  const configuredIds = new Set([...configured].map((path) => fileIdentity(join(root, path))).filter((id): id is string => id !== undefined));
  const byDir = new Map<string, Set<string>>();
  return (dir, path) => {
    let ids = byDir.get(dir);
    if (!ids) {
      ids = new Set([...INSTALL_INPUT_NAMES].map((name) => fileIdentity(join(dir, name))).filter((id): id is string => id !== undefined));
      byDir.set(dir, ids);
    }
    if (ids.size === 0 && configuredIds.size === 0) return false;
    const id = fileIdentity(path);
    return id !== undefined && (ids.has(id) || configuredIds.has(id));
  };
}

interface PnpmfileShape {
  /** Target-relative files a pnpmfile loads (named by a setting or imported by a pnpmfile), as written; install inputs alongside INSTALL_INPUT_NAMES. */
  configured: Set<string>;
  /** Settings and imports naming code no snapshot can hold, so an operator-authorized install fails closed. */
  uncovered: string[];
  /** Held pnpmfile modules the reader did not return, so their own imports are not followed yet. */
  unread: string[];
  /** Config-dependency plugins whose pnpmfile pnpm fetches into node_modules/.pnpm-config. */
  plugins: string[];
}

const MODULE_EXTENSION = /\.(?:[cm]?js|json)$/;

/** Why a normalised target-relative module path is not holdable as an install input, else undefined. */
function heldPathProblem(root: string, path: string, skip: SkipMatcher): string | undefined {
  if (path === "." || path === ".." || path.startsWith("../")) return "resolves outside the target";
  let dir = root;
  for (const segment of path.split("/").slice(0, -1)) {
    if (skip(dir, join(dir, segment), segment)) return "is inside a directory the install-input walk skips";
    dir = join(dir, segment);
  }
  if (!MODULE_EXTENSION.test(path)) return "has no .cjs/.mjs/.js/.json extension, so Node module resolution may load a different file";
  // pnpm hands an absent path to Node's require, which then loads <path>.js (MEASURED 2026-10-30 on
  // pnpm 11.1.3 and 10.33.4, GitLab #1650): code no snapshot keyed by the configured name holds.
  if (fileIdentity(join(root, path)) === undefined) return "resolves to no file in the target, so Node module resolution may load a different one (<path>.js, <path>/index.js)";
  return undefined;
}

/**
 * The static module specifiers of one pnpmfile module, and the loads no static specifier names.
 * A pnpmfile's imports run inside every pnpm install exactly as the pnpmfile does (GitLab #1631).
 */
function moduleSpecifiers(path: string, text: string): { specifiers: string[]; problems: string[] } {
  const specifiers: string[] = [];
  const problems: string[] = [];
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const literal = (node: ts.Node | undefined): string | undefined =>
    node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) ? node.text : undefined;
  const visit = (node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      const specifier = literal(node.moduleSpecifier);
      if (specifier !== undefined) specifiers.push(specifier);
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const loads = callee.kind === ts.SyntaxKind.ImportKeyword
        || (ts.isIdentifier(callee) && callee.text === "require")
        || (ts.isPropertyAccessExpression(callee) && callee.name.text === "require" && ts.isIdentifier(callee.expression) && callee.expression.text === "module");
      if (loads) {
        const specifier = literal(node.arguments[0]);
        if (specifier === undefined) problems.push(`loads a computed specifier (${node.getText(source).slice(0, 80)})`);
        else specifiers.push(specifier);
      }
    } else if (ts.isIdentifier(node) && (node.text === "require" || node.text === "createRequire")) {
      // `require` passed around as a value, or a fresh require function, loads modules no literal names.
      const parent = node.parent;
      const called = ts.isCallExpression(parent) && parent.expression === node;
      const propertyName = (ts.isPropertyAccessExpression(parent) || ts.isPropertyAssignment(parent)) && parent.name === node;
      const inert = ts.isPropertyAccessExpression(parent) && parent.expression === node && ["resolve", "cache", "main"].includes(parent.name.text);
      if (node.text === "createRequire" ? !propertyName : !(called || propertyName || inert)) problems.push(`uses ${node.text} other than as a direct call with a literal specifier`);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return { specifiers, problems };
}

/** A refusal the YAML library has no words for adds none: these sentences reach the client. */
const causeSuffix = (refusal: Extract<WorkspaceYaml, { cause?: string }>): string => (refusal.cause ? `: ${refusal.cause}` : "");

function pnpmfileShape(root: string, read: (path: string) => string | undefined, skip: SkipMatcher = skipMatcher()): PnpmfileShape {
  const shape: PnpmfileShape = { configured: new Set(), uncovered: [], unread: [], plugins: [] };
  const settings: Array<[string, unknown]> = [];
  const workspace = read("pnpm-workspace.yaml");
  if (workspace !== undefined) {
    const parsed = readWorkspaceYaml(workspace, [...PNPMFILE_SETTINGS, "configDependencies"]);
    if (parsed.refused) shape.uncovered.push(`pnpm-workspace.yaml could not be parsed for pnpmfile settings${causeSuffix(parsed)}`);
    const entries = parsed.refused ? {} : parsed.entries ?? {};
    for (const key of PNPMFILE_SETTINGS) if (entries[key] !== undefined && entries[key] !== null) settings.push([`pnpm-workspace.yaml ${key}`, entries[key]]);
    const { configDependencies } = entries;
    if (configDependencies && typeof configDependencies === "object") {
      // pnpm 11.1.3 calcPnpmfilePathsOfPluginDeps: these names load pnpmfile.mjs/.cjs from the plugin.
      shape.plugins = Object.keys(configDependencies).filter((name) => name.startsWith("pnpm-plugin-") || name.startsWith("@pnpm/plugin-") || name.includes("/pnpm-plugin-")).sort();
    }
  }
  for (const line of read(".npmrc")?.split(/\r?\n/) ?? []) {
    // GitLab #2220: `=\s*(.*?)\s*$` retried every split of a blank run followed by anything (MEASURED: 1.0 s at 40,000
    // blanks); lineValue reads the same value, an empty one included, linearly.
    const setting = lineValue(line.trimEnd(), /^\s*(pnpmfile|global-pnpmfile|globalPnpmfile)(\[\])?\s*=/);
    if (setting) settings.push([`.npmrc ${setting.head[1]}${setting.head[2] ?? ""}`, setting.value]);
  }
  for (const [source, value] of settings) {
    for (const item of Array.isArray(value) ? value : [value]) {
      const text = typeof item === "string" ? item.replace(/^(["'])(.*)\1$/, "$2") : undefined;
      const path = text === undefined ? undefined : posix.normalize(text);
      const problem = text === undefined || path === undefined ? "is not a path string"
        // pnpm on POSIX loads a root file whose name literally contains the backslash (MEASURED).
        : text.includes("\\") ? "contains a backslash, which pnpm on POSIX reads as part of a file name the snapshot does not key"
          : text.includes("${") ? "expands an environment variable"
            : text.startsWith("~") ? "resolves outside the target (pnpm expands ~ to HOME)"
              : posix.isAbsolute(text) || /^[A-Za-z]:/.test(text) || path === "." || path === ".." || path.startsWith("../") ? "resolves outside the target"
                : path.split("/").some((segment) => SKIP_DIRS.has(segment)) ? "is inside a directory the install-input walk skips"
                  : !/\.[cm]?js$/.test(path) ? "has no .cjs/.mjs/.js extension, so Node module resolution may load a different file"
                    : heldPathProblem(root, path, skip);
      if (problem) shape.uncovered.push(`${source} ${JSON.stringify(item)} ${problem}`);
      else shape.configured.add(path!);
    }
  }
  // Hold each pnpmfile's static relative imports, transitively, as the pnpmfile itself is held.
  // A load no static relative specifier names is uncovered, never silently dropped (GitLab #1631).
  const pending = [...DEFAULT_PNPMFILES.filter((name) => fileIdentity(join(root, name)) !== undefined), ...shape.configured];
  const followed = new Set<string>();
  while (pending.length > 0) {
    const from = pending.shift()!;
    const id = fileIdentity(join(root, from));
    if (id === undefined || followed.has(id) || from.endsWith(".json")) continue;
    followed.add(id);
    const text = read(from);
    if (text === undefined) {
      shape.unread.push(from);
      continue;
    }
    const { specifiers, problems } = moduleSpecifiers(from, text);
    for (const problem of problems) shape.uncovered.push(`${from} ${problem}`);
    for (const specifier of specifiers) {
      if (isBuiltin(specifier)) continue;
      const relativeSpecifier = specifier.startsWith("./") || specifier.startsWith("../");
      const path = relativeSpecifier ? posix.normalize(posix.join(posix.dirname(from), specifier)) : undefined;
      const problem = path === undefined
        ? specifier.startsWith("/") || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(specifier) ? "resolves outside the target" : "loads a package or import-map entry the install-input walk does not hold"
        : /[%?#\\]/.test(specifier) ? "has URL syntax or a backslash the snapshot path does not key"
          : heldPathProblem(root, path, skip);
      if (problem) shape.uncovered.push(`${from} imports ${JSON.stringify(specifier)}, which ${problem}`);
      else if (!shape.configured.has(path!)) {
        shape.configured.add(path!);
        pending.push(path!);
      }
    }
  }
  return shape;
}

/** Read a target file under whatever on-disk name the volume resolves it to, as pnpm and Node do. */
function readTargetText(root: string): (name: string) => string | undefined {
  return (name) => fileIdentity(join(root, name)) !== undefined && lstatSync(join(root, name)).isFile() ? readFileSync(join(root, name), "utf8") : undefined;
}

/** Disclose target pnpmfile code a pnpm install may run, and the shapes no install input covers. */
function pnpmfileExecutionReason(root: string, manager: PackageManager): string | undefined {
  if (manager !== "pnpm") return undefined;
  const shape = pnpmfileShape(root, readTargetText(root));
  // Name only what the install-input walk holds, by its on-disk spelling. A configured path the
  // volume resolves to nothing is an uncovered setting (GitLab #1650), named below.
  const wanted = new Set([...DEFAULT_PNPMFILES, ...shape.configured].map((path) => fileIdentity(join(root, path))).filter((id): id is string => id !== undefined));
  const files = installInputs(root).filter((path) => wanted.has(fileIdentity(path) ?? "")).map((path) => relative(root, path)).sort();
  const uncovered = [...shape.uncovered, ...shape.unread.map((path) => `${path} could not be read to follow its imports`)];
  const parts = [
    // Held: the pnpmfiles and every module they statically import. A pnpmfile can still read a
    // file through fs, or a path it computes, that no import names.
    ...(files.length > 0 ? [`target pnpmfile code may execute during pnpm install and rewrite source/configuration: ${files.join(", ")}; files a pnpmfile reads other than through a static import or require are not install inputs`] : []),
    ...(uncovered.length > 0 ? [`pnpmfile settings or imports not covered as install inputs: ${uncovered.join("; ")}`] : []),
    ...(shape.plugins.length > 0 ? [`config-dependency plugin pnpmfiles execute from node_modules/.pnpm-config, pinned by pnpm-workspace.yaml rather than held as target files: ${shape.plugins.join(", ")}`] : []),
  ];
  return parts.length > 0 ? parts.join("; ") : undefined;
}

const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "build", "coverage", ".yarn-cache"]);

/** The SKIP_DIRS name a directory entry is, by its exact name or by the volume's answer; else undefined. */
type SkipMatcher = (dir: string, path: string, name: string) => string | undefined;

// A directory is skipped when it is the entry the volume resolves a SKIP_DIRS name to, for the
// reason install inputs are identified by asking it (fileIdentity): on a case- and Unicode-folding
// volume a shipped `NODE_MODULES` is the directory pnpm installs into as `node_modules` (GitLab #1647).
function skipMatcher(): SkipMatcher {
  const byDir = new Map<string, Map<string, string>>();
  return (dir, path, name) => {
    if (SKIP_DIRS.has(name)) return name;
    let ids = byDir.get(dir);
    if (!ids) {
      ids = new Map();
      for (const skipped of SKIP_DIRS) {
        const id = fileIdentity(join(dir, skipped));
        if (id !== undefined) ids.set(id, skipped);
      }
      byDir.set(dir, ids);
    }
    const id = ids.size === 0 ? undefined : fileIdentity(path);
    return id === undefined ? undefined : ids.get(id);
  };
}

const INSTALL_LIFECYCLE_HOOKS = new Set(["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"]);

interface KnipExecutableConfigDiscovery {
  executable: string[];
  unknown: string[];
}

// Knip's provider catalog is the authority on which framework/tool configuration files it may
// load. Keeping another filename list here is unsafe: that is exactly how vite.config.js escaped
// the first quality-cache guard. The trusted child imports Harvey's installed Knip version, asks
// every resolver plugin for its real config globs, adds static per-scope Knip overrides, and uses
// Knip's own glob implementation to resolve them. A future Knip layout or plugin-shape enumeration
// failure is returned to the caller, which records the uncertainty and keeps quality fresh.
const KNIP_CONFIG_DISCOVERY_SCRIPT = String.raw`
import { existsSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const dist = process.env.HARVEY_KNIP_DIST;
const requestText = process.env.HARVEY_KNIP_CONFIG_REQUEST;
if (!dist || !requestText) throw new Error("missing Knip config discovery request");
const request = JSON.parse(requestText);
const requestedRoot = resolve(request.root);
const [{ PluginEntries }, { KNIP_CONFIG_LOCATIONS }, { _dirGlob, _glob }, { parseJSONC }] = await Promise.all([
  import(pathToFileURL(join(dist, "plugins.js")).href),
  import(pathToFileURL(join(dist, "constants.js")).href),
  import(pathToFileURL(join(dist, "util", "glob.js")).href),
  import(pathToFileURL(join(dist, "util", "fs.js")).href),
]);
const executableExtension = new Set([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"]);
const resolverPlugins = new Map(PluginEntries.filter(([, plugin]) => typeof plugin.resolveConfig === "function"));
const roots = new Set([requestedRoot]);
const unknown = [...request.workspaceUnknown];
const staticConfigs = new Map();

// Package-manager workspaces are part of Knip's config-loading surface. Resolve their complete glob
// language with Knip's own implementation, rather than Harvey's intentionally small source-loader
// glob helper; otherwise a valid brace/extglob can hide an executable provider config from the
// quality cacheability decision while Knip itself still loads it.
try {
  for (const workspace of await _dirGlob({ cwd: requestedRoot, patterns: request.workspacePatterns, gitignore: false })) {
    const absolute = resolve(requestedRoot, workspace);
    if (existsSync(join(absolute, "package.json"))) roots.add(absolute);
  }
} catch (error) {
  unknown.push("package-manager workspace globs could not be resolved with Knip's glob implementation: " + (error instanceof Error ? error.message : String(error)));
}

const readStaticConfig = (root) => {
  const configs = [];
  for (const name of ["knip.json", "knip.jsonc", ".knip.json", ".knip.jsonc"]) {
    const path = join(root, name);
    if (!existsSync(path)) continue;
    try {
      const text = readFileSync(path, "utf8");
      configs.push(name.endsWith("jsonc") ? parseJSONC(path, text) : JSON.parse(text));
    } catch (error) {
      unknown.push(relative(requestedRoot, path) + " could not be parsed: " + (error instanceof Error ? error.message : String(error)));
    }
  }
  const manifestPath = join(root, "package.json");
  if (existsSync(manifestPath)) {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
      if (manifest && typeof manifest === "object" && manifest.knip !== undefined) configs.push(manifest.knip);
    } catch (error) {
      unknown.push(relative(requestedRoot, manifestPath) + " could not be parsed while enumerating Knip inputs: " + (error instanceof Error ? error.message : String(error)));
    }
  }
  return configs;
};

// Static Knip configuration may declare Knip-only workspaces beyond the package-manager roots.
// Add those scopes before resolving provider defaults so their local configs remain visible.
for (;;) {
  let added = false;
  for (const root of [...roots]) {
    const configs = staticConfigs.get(root) ?? readStaticConfig(root);
    staticConfigs.set(root, configs);
    for (const config of configs) {
      const workspacePatterns = config && typeof config === "object" && config.workspaces && typeof config.workspaces === "object"
        ? Object.keys(config.workspaces)
        : [];
      if (workspacePatterns.length === 0) continue;
      try {
        for (const workspace of await _dirGlob({ cwd: root, patterns: workspacePatterns, gitignore: false })) {
          const absolute = resolve(root, workspace);
          if (!roots.has(absolute)) {
            roots.add(absolute);
            added = true;
          }
        }
      } catch (error) {
        unknown.push(relative(requestedRoot, root) + " has workspace config globs Knip input discovery could not resolve: " + (error instanceof Error ? error.message : String(error)));
      }
    }
  }
  if (!added) break;
}

const customPatterns = (value, patterns, trail = "knip config") => {
  if (!value || typeof value !== "object") return;
  for (const [key, item] of Object.entries(value)) {
    if (resolverPlugins.has(key) && item !== true && item !== false && item !== null) {
      const configured = typeof item === "string" || Array.isArray(item)
        ? item
        : typeof item === "object" && "config" in item
          ? item.config
          : undefined;
      if (configured !== undefined && configured !== null) {
        const values = Array.isArray(configured) ? configured : [configured];
        if (values.every((entry) => typeof entry === "string")) patterns.push(...values);
        else unknown.push(trail + " has a non-string " + key + ".config pattern");
      }
    }
    customPatterns(item, patterns, trail + "." + key);
  }
};

const executable = new Set();
for (const root of roots) {
  const patterns = [];
  for (const [name, plugin] of resolverPlugins) {
    try {
      const configured = typeof plugin.config === "function" ? plugin.config({ cwd: root }) : plugin.config;
      if (configured === undefined || configured === null) continue;
      if (!Array.isArray(configured) || !configured.every((entry) => typeof entry === "string")) {
        unknown.push(name + " exposes an unrecognized Knip config pattern shape");
        continue;
      }
      patterns.push(...configured);
    } catch (error) {
      unknown.push(name + " config pattern discovery failed: " + (error instanceof Error ? error.message : String(error)));
    }
  }
  for (const config of staticConfigs.get(root) ?? []) customPatterns(config, patterns);
  try {
    for (const path of await _glob({ cwd: root, dir: root, patterns: [...new Set(patterns)], gitignore: false, label: "Knip executable config discovery" })) {
      if (executableExtension.has(extname(path))) executable.add(resolve(path));
    }
  } catch (error) {
    unknown.push(relative(requestedRoot, root) + " provider config globs could not be resolved: " + (error instanceof Error ? error.message : String(error)));
  }
  for (const name of KNIP_CONFIG_LOCATIONS) {
    const path = join(root, name);
    if (existsSync(path) && executableExtension.has(extname(path))) executable.add(resolve(path));
  }
}
process.stdout.write(JSON.stringify({ executable: [...executable].sort(), unknown: [...new Set(unknown)].sort() }));
`;

function stable(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>).filter(([, item]) => item !== undefined).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => `${JSON.stringify(key)}:${stable(item)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function digest(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function digestValue(value: unknown): string {
  return digest(stable(value));
}

const SELECTOR_ENVIRONMENT = [
  "COREPACK_HOME", "COREPACK_DEFAULT_TO_LATEST", "COREPACK_ENABLE_PROJECT_SPEC",
  "COREPACK_ENABLE_STRICT", "COREPACK_ENABLE_NETWORK", "COREPACK_ENABLE_AUTO_PIN",
  "COREPACK_NPM_REGISTRY", "COREPACK_INTEGRITY_KEYS", "PNPM_HOME",
  "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "LOCALAPPDATA",
] as const;

function preparationEnvironment(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  // The install subprocess receives only this bounded environment. That makes the receipt cover
  // every environment value the package manager can observe without binding it to GitHub run ids,
  // checkout paths, or unrelated secrets. PATH/HOME/TMPDIR are retained because the package-manager
  // shims and native package selection need them; platform/ABI are separate identity components.
  return {
    CI: "true",
    HOME: source.HOME ?? "",
    PATH: source.PATH ?? "",
    TMPDIR: source.TMPDIR ?? tmpdir(),
    // A target .corepack.env must not expand this bounded selector environment from disk.
    COREPACK_ENV_FILE: "0",
    ...Object.fromEntries(SELECTOR_ENVIRONMENT.filter((name) => source[name] !== undefined).map((name) => [name, source[name]])),
  };
}

function preparationEnvironmentIdentity(environment: NodeJS.ProcessEnv): Record<string, string> {
  return Object.fromEntries(Object.entries(environment).filter((entry): entry is [string, string] => entry[1] !== undefined));
}

function qualityWorkspaceRequest(root: string): { root: string; workspacePatterns: string[]; workspaceUnknown: string[] } {
  const pnpmWorkspace = join(root, "pnpm-workspace.yaml");
  if (existsSync(pnpmWorkspace)) {
    const unparsed = (cause: string) => ({ root: resolve(root), workspacePatterns: ["."], workspaceUnknown: [`pnpm-workspace.yaml could not be parsed while enumerating package-manager workspaces${cause}`] });
    let text: string;
    try {
      text = readFileSync(pnpmWorkspace, "utf8");
    } catch (error) {
      return unparsed(`: ${error instanceof Error ? error.message : String(error)}`);
    }
    const parsed = readWorkspaceYaml(text, ["packages"]);
    if (parsed.refused) return unparsed(causeSuffix(parsed));
    const packages = parsed.entries?.packages;
    if (!Array.isArray(packages) || !packages.every((pattern) => typeof pattern === "string")) {
      return { root: resolve(root), workspacePatterns: ["."], workspaceUnknown: ["pnpm-workspace.yaml does not contain a statically enumerable string packages array"] };
    }
    return { root: resolve(root), workspacePatterns: packages, workspaceUnknown: [] };
  }

  const manifestPath = join(root, "package.json");
  if (!existsSync(manifestPath)) return { root: resolve(root), workspacePatterns: ["."], workspaceUnknown: [] };
  try {
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { workspaces?: unknown };
    const value = manifest.workspaces;
    if (value === undefined) return { root: resolve(root), workspacePatterns: ["."], workspaceUnknown: [] };
    const patterns = Array.isArray(value)
      ? value
      : value && typeof value === "object" && Array.isArray((value as { packages?: unknown }).packages)
        ? (value as { packages: unknown[] }).packages
        : undefined;
    if (!patterns || !patterns.every((pattern) => typeof pattern === "string")) {
      return { root: resolve(root), workspacePatterns: ["."], workspaceUnknown: ["package.json#workspaces is not a statically enumerable string array"] };
    }
    return { root: resolve(root), workspacePatterns: patterns as string[], workspaceUnknown: [] };
  } catch (error) {
    return { root: resolve(root), workspacePatterns: ["."], workspaceUnknown: [`package.json could not be parsed while enumerating package-manager workspaces: ${error instanceof Error ? error.message : String(error)}`] };
  }
}

function knipDiscoveryFailure(error: unknown): string {
  if (!error || typeof error !== "object") return String(error);
  const failure = error as { code?: number | string; signal?: string; status?: number; stderr?: Buffer | string; termination?: string };
  const status = failure.status ?? (typeof failure.code === "number" ? failure.code : undefined);
  const code = typeof failure.code === "string" ? failure.code : undefined;
  const terminal = [`discovery process failed (status ${status ?? "unknown"}, signal ${failure.signal ?? "none"}, code ${code ?? "none"})`, failure.termination].filter(Boolean).join("; ");
  const stderr = failure.stderr?.toString().trim();
  if (stderr) {
    const lines = stderr.split("\n").map((line) => line.trim()).filter(Boolean);
    const detail = lines.slice(-3).join(" ");
    return (code === "ENOBUFS" || code === "ETIMEDOUT" ? `${terminal}; ${detail}` : detail).slice(0, 600);
  }
  return terminal;
}

async function discoverKnipExecutableConfigs(root: string, bounds: ChildBounds = {}): Promise<KnipExecutableConfigDiscovery> {
  const timeoutMs = bounds.knipDiscoveryTimeoutMs ?? 30_000;
  const graceMs = bounds.terminationGraceMs ?? DEFAULT_TERMINATION_GRACE_MS;
  let terminationNote: string | undefined;
  try {
    const require = createRequire(import.meta.url);
    const knipDist = dirname(require.resolve("knip"));
    const stdout = await new Promise<string>((resolveRun, rejectRun) => {
      let stdinFailure: Error | undefined;
      let limitFailure: NodeJS.ErrnoException | undefined;
      const maxBuffer = 1024 * 1024 * 8;
      let remaining = maxBuffer;
      const retained = { stdout: 0, stderr: 0 };
      const child = execFile(process.execPath, ["--input-type=module", "--eval", KNIP_CONFIG_DISCOVERY_SCRIPT], {
        encoding: "buffer",
        maxBuffer,
        windowsHide: true,
        env: {
          ...process.env,
          HARVEY_KNIP_DIST: knipDist,
          HARVEY_KNIP_CONFIG_REQUEST: JSON.stringify(qualityWorkspaceRequest(root)),
        },
      }, (error, childStdout, childStderr) => {
        clearTimeout(deadline);
        terminationNote = describeTermination(termination.receipt, graceMs);
        const stdout = childStdout.subarray(0, retained.stdout);
        const stderr = childStderr.subarray(0, retained.stderr);
        const failure = limitFailure ?? error ?? stdinFailure;
        if (failure) {
          rejectRun(Object.assign(failure, { status: child.exitCode !== null && child.exitCode >= 0 ? child.exitCode : null, signal: child.signalCode ?? undefined, stdout, stderr, termination: terminationNote }));
          return;
        }
        resolveRun(stdout.toString("utf8"));
      });
      // #1366: SIGTERM escalates to SIGKILL after `graceMs`, and stdio a descendant inherited is
      // abandoned `graceMs` after exit, so this promise always settles. Same contract as
      // observePackageManager; the owned child is the only process signalled.
      const termination = boundChildTermination(child, graceMs);
      // Keep the original combined native budget and deadline as failures independently of
      // callback errors: a signal handler can exit zero after either limit interrupted discovery.
      for (const name of ["stdout", "stderr"] as const) {
        child[name]?.on("data", (chunk: Buffer) => {
          const accepted = Math.min(remaining, chunk.length);
          retained[name] += accepted;
          remaining -= accepted;
          if (accepted < chunk.length) {
            limitFailure ??= Object.assign(new Error("Knip discovery output exceeded the combined 8 MiB limit"), { code: "ENOBUFS" });
            child.stdout?.destroy();
            child.stderr?.destroy();
            termination.terminate("SIGTERM");
          }
        });
      }
      const deadline = setTimeout(() => {
        limitFailure ??= Object.assign(new Error(`Knip discovery exceeded its ${timeoutMs}ms deadline`), { code: "ETIMEDOUT" });
        termination.terminate("SIGTERM");
      }, timeoutMs);
      const stdin = child.stdin;
      if (!stdin) {
        stdinFailure = new Error("Knip discovery child stdin pipe was unavailable");
        termination.terminate();
        return;
      }
      stdin.on("error", (error: NodeJS.ErrnoException) => {
        if (error.code === "EPIPE" || error.code === "ERR_STREAM_DESTROYED") return;
        stdinFailure = error;
        termination.terminate();
      });
      try {
        stdin.end();
      } catch (error) {
        stdinFailure = error instanceof Error ? error : new Error(String(error));
        termination.terminate();
      }
    });
    const parsed = JSON.parse(stdout) as Partial<KnipExecutableConfigDiscovery>;
    if (!Array.isArray(parsed.executable) || !parsed.executable.every((path) => typeof path === "string")) {
      throw new Error("discovery returned no executable-input list");
    }
    if (!Array.isArray(parsed.unknown) || !parsed.unknown.every((reason) => typeof reason === "string")) {
      throw new Error("discovery returned no unknown-input list");
    }
    // A clean exit whose stdio had to be abandoned is a complete-looking document of uncertain
    // completeness, so it is reported as an unproven input set rather than cached as benign.
    return { executable: parsed.executable, unknown: terminationNote ? [...parsed.unknown, `Knip discovery ${terminationNote}`] : parsed.unknown };
  } catch (error) {
    return {
      executable: [],
      unknown: [`Knip's installed provider/config catalog could not be enumerated (${knipDiscoveryFailure(error)})`],
    };
  }
}

async function qualityNonCacheableReason(root: string, bounds?: ChildBounds): Promise<string | undefined> {
  const lifecycle: string[] = [];
  const skip = skipMatcher();
  const walk = (dir: string): void => {
    for (const entry of readEntriesSafe(dir).entries) {
      if (entry.isDirectory) {
        if (!skip(dir, entry.path, entry.name)) walk(entry.path);
        continue;
      }
      const rel = relative(root, entry.path).replaceAll("\\", "/");
      if (entry.name !== "package.json") continue;
      try {
        const pkg = JSON.parse(readFileSync(entry.path, "utf8")) as { scripts?: Record<string, unknown> };
        const hooks = Object.keys(pkg.scripts ?? {}).filter((name) => INSTALL_LIFECYCLE_HOOKS.has(name));
        if (hooks.length > 0) lifecycle.push(`${rel} (${hooks.sort().join(", ")})`);
      } catch {
        // The package manager owns malformed-manifest failure. Installation then stays
        // non-cacheable, so this preflight need not invent a second parse verdict.
      }
    }
  };
  walk(root);
  const knipInputs = await discoverKnipExecutableConfigs(root, bounds);
  const executableConfigs = knipInputs.executable.map((path) => relative(root, path).replaceAll("\\", "/"));
  const reasons = [
    ...(lifecycle.length > 0 ? [`install lifecycle scripts can observe time/network state: ${lifecycle.sort().join(", ")}`] : []),
    ...(executableConfigs.length > 0 ? [`executable framework/plugin configuration Knip may load can observe time/network/unkeyed state: ${executableConfigs.sort().join(", ")}`] : []),
    ...(knipInputs.unknown.length > 0 ? [`Knip's complete executable configuration input set could not be proven: ${knipInputs.unknown.join("; ")}`] : []),
  ];
  return reasons.length > 0 ? reasons.join("; ") : undefined;
}

function projectLifecycleReason(root: string): string | undefined {
  const lifecycle: string[] = [];
  const skip = skipMatcher();
  const walk = (dir: string): void => {
    for (const entry of readEntriesSafe(dir).entries) {
      if (entry.isDirectory) {
        if (!skip(dir, entry.path, entry.name)) walk(entry.path);
        continue;
      }
      if (entry.name !== "package.json") continue;
      try {
        const pkg = JSON.parse(readFileSync(entry.path, "utf8")) as { scripts?: Record<string, unknown> };
        const hooks = Object.keys(pkg.scripts ?? {}).filter((name) => INSTALL_LIFECYCLE_HOOKS.has(name));
        if (hooks.length > 0) lifecycle.push(`${relative(root, entry.path).replaceAll("\\", "/")} (${hooks.sort().join(", ")})`);
      } catch {
        return;
      }
    }
  };
  walk(root);
  return lifecycle.length > 0 ? `target install lifecycle scripts may rewrite source/configuration: ${lifecycle.sort().join(", ")}` : undefined;
}

function lockfileLifecycleReason(manager: PackageManager, text: string): string | undefined {
  try {
    if (manager === "npm") {
      const lock = JSON.parse(text) as { packages?: Record<string, { hasInstallScript?: boolean; name?: string }> };
      const scripted = Object.entries(lock.packages ?? {})
        .filter(([, pkg]) => pkg.hasInstallScript === true)
        .map(([path, pkg]) => pkg.name ?? path)
        .sort();
      return scripted.length > 0 ? `resolved npm packages declare lifecycle execution in the lockfile: ${scripted.join(", ")}` : undefined;
    }
    if (manager === "pnpm") {
      const lock = parseYaml(resolvePnpmLockfileMerges(text)) as { packages?: Record<string, { requiresBuild?: boolean }>; snapshots?: Record<string, { requiresBuild?: boolean }> };
      const scripted = [...Object.entries(lock.packages ?? {}), ...Object.entries(lock.snapshots ?? {})]
        .filter(([, pkg]) => pkg.requiresBuild === true)
        .map(([name]) => name)
        .sort();
      return scripted.length > 0 ? `resolved pnpm packages declare lifecycle execution in the lockfile: ${[...new Set(scripted)].join(", ")}` : undefined;
    }
  } catch {
    return "resolved dependency lifecycle metadata could not be read from the lockfile";
  }
  return undefined;
}

function lockfileHasInstalledPackages(manager: PackageManager, text: string): boolean {
  try {
    if (manager === "npm") {
      const lock = JSON.parse(text) as { packages?: Record<string, { link?: boolean }> };
      return Object.entries(lock.packages ?? {}).some(([path, pkg]) => path.includes("node_modules/") && pkg.link !== true);
    }
    if (manager === "pnpm") {
      const lock = parseYaml(resolvePnpmLockfileMerges(text)) as { packages?: Record<string, unknown> };
      return Object.keys(lock.packages ?? {}).length > 0;
    }
    return (/^[^\s#][^\n]*:\n(?:[ \t].*(?:\n|$))*/gm.exec(text) ?? []).length > 0;
  } catch {
    return true;
  }
}

// Inspect package metadata only; this never imports installed code or target/provider config.
// Physical packages are visited through each package manager's node_modules layout. Workspace
// symlinks are covered by qualityNonCacheableReason's project-tree walk, while pnpm's backing
// .pnpm packages are inspected here.
function installedLifecycleReason(root: string, manager: PackageManager, lockText: string): string | undefined {
  const lifecycle: string[] = [];
  const skip = skipMatcher();
  const unknown: string[] = [];
  let manifests = 0;

  const inspectPackage = (dir: string): void => {
    const manifest = join(dir, "package.json");
    if (!existsSync(manifest)) {
      unknown.push(`${relative(root, dir).replaceAll("\\", "/")} has no readable package.json`);
      return;
    }
    manifests += 1;
    try {
      const pkg = JSON.parse(readFileSync(manifest, "utf8")) as { name?: string; version?: string; scripts?: Record<string, unknown> };
      const hooks = Object.keys(pkg.scripts ?? {}).filter((name) => INSTALL_LIFECYCLE_HOOKS.has(name));
      const label = `${pkg.name ?? relative(root, dir).replaceAll("\\", "/")}${pkg.version ? `@${pkg.version}` : ""}`;
      if (hooks.length > 0) lifecycle.push(`${label} (${hooks.sort().join(", ")})`);
      if (existsSync(join(dir, "binding.gyp")) && !hooks.includes("install")) lifecycle.push(`${label} (implicit node-gyp install from binding.gyp)`);
    } catch (error) {
      unknown.push(`${relative(root, manifest).replaceAll("\\", "/")} could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
    }
    const nested = join(dir, "node_modules");
    if (existsSync(nested)) scanNodeModules(nested);
  };

  const scanPnpmStore = (dir: string): void => {
    for (const slot of readEntriesLstatSafe(dir)) {
      if (!slot.isDirectory || slot.isSymbolicLink) continue;
      const nested = join(slot.path, "node_modules");
      if (existsSync(nested)) scanNodeModules(nested);
    }
  };

  const scanNodeModules = (dir: string): void => {
    for (const entry of readEntriesLstatSafe(dir)) {
      if (!entry.isDirectory || entry.isSymbolicLink || entry.name === ".bin") continue;
      if (entry.name === ".pnpm") {
        scanPnpmStore(entry.path);
      } else if (entry.name.startsWith("@")) {
        for (const scoped of readEntriesLstatSafe(entry.path)) {
          if (scoped.isDirectory && !scoped.isSymbolicLink) inspectPackage(scoped.path);
        }
      } else if (!entry.name.startsWith(".")) {
        inspectPackage(entry.path);
      }
    }
  };

  const findInstallRoots = (dir: string): void => {
    for (const entry of readEntriesLstatSafe(dir)) {
      if (!entry.isDirectory || entry.isSymbolicLink) continue;
      const skipped = skip(dir, entry.path, entry.name);
      if (skipped === "node_modules") scanNodeModules(entry.path);
      else if (!skipped) findInstallRoots(entry.path);
    }
  };

  try {
    findInstallRoots(root);
  } catch (error) {
    unknown.push(`installed dependency lifecycle surface could not be enumerated: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (manifests === 0 && lockfileHasInstalledPackages(manager, lockText)) {
    unknown.push("lockfile resolves installed packages but no physical installed package manifests were enumerable");
  }
  const reasons = [
    ...(lifecycle.length > 0 ? [`installed dependency lifecycle scripts can observe or mutate project state: ${[...new Set(lifecycle)].sort().join(", ")}`] : []),
    ...(unknown.length > 0 ? [`installed dependency lifecycle reachability could not be proven: ${[...new Set(unknown)].sort().join("; ")}`] : []),
  ];
  return reasons.length > 0 ? reasons.join("; ") : undefined;
}

function combineReasons(...reasons: (string | undefined)[]): string | undefined {
  const present = reasons.filter((reason): reason is string => Boolean(reason));
  return present.length > 0 ? present.join("; ") : undefined;
}

function installInputs(root: string): string[] {
  const files: string[] = [];
  const skip = skipMatcher();
  const held = inputMatcher(root, pnpmfileShape(root, readTargetText(root), skip).configured);
  const walk = (dir: string): void => {
    for (const entry of readEntriesSafe(dir).entries) {
      if (entry.isDirectory) {
        if (!skip(dir, entry.path, entry.name)) walk(entry.path);
        continue;
      }
      const rel = relative(root, entry.path).replaceAll("\\", "/");
      if (held(dir, entry.path) || isPrefixInput(rel)) files.push(entry.path);
    }
  };
  walk(root);
  return files.sort();
}

function digestInstallInputs(root: string): string {
  const hash = createHash("sha256");
  for (const path of installInputs(root)) {
    hash.update(relative(root, path).replaceAll("\\", "/"));
    hash.update("\0");
    hash.update(readFileSync(path));
    hash.update("\0");
  }
  return hash.digest("hex");
}

function lockfilePath(dir: string, manager: PackageManager): string | undefined {
  if (manager === "pnpm") return existsSync(join(dir, "pnpm-lock.yaml")) ? join(dir, "pnpm-lock.yaml") : undefined;
  if (manager === "yarn") return existsSync(join(dir, "yarn.lock")) ? join(dir, "yarn.lock") : undefined;
  if (existsSync(join(dir, "npm-shrinkwrap.json"))) return join(dir, "npm-shrinkwrap.json");
  return existsSync(join(dir, "package-lock.json")) ? join(dir, "package-lock.json") : undefined;
}

function packageManagerEvidenceReason(dir: string, detected: PackageManager, actualVersion: string): string | undefined {
  const locks = [
    ...(existsSync(join(dir, "pnpm-lock.yaml")) ? ["pnpm"] : []),
    ...(existsSync(join(dir, "yarn.lock")) ? ["yarn"] : []),
    ...(existsSync(join(dir, "package-lock.json")) || existsSync(join(dir, "npm-shrinkwrap.json")) ? ["npm"] : []),
  ] as PackageManager[];
  const reasons: string[] = [];
  if (new Set(locks).size > 1) reasons.push(`multiple package-manager lockfile families are present (${[...new Set(locks)].sort().join(", ")})`);
  const manifestPath = join(dir, "package.json");
  if (existsSync(manifestPath)) {
    try {
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { packageManager?: unknown };
      if (manifest.packageManager !== undefined) {
        if (typeof manifest.packageManager !== "string" || !/^(npm|pnpm|yarn)@[^\s]+$/.test(manifest.packageManager)) {
          reasons.push("package.json#packageManager is not an exact supported manager declaration");
        } else {
          const [declaredManager, declaredRaw] = manifest.packageManager.split("@") as [PackageManager, string];
          const declaredVersion = declaredRaw.split("+")[0]!;
          if (declaredManager !== detected) reasons.push(`package.json declares ${declaredManager} but lockfile detection selected ${detected}`);
          if (actualVersion !== "unavailable" && declaredVersion !== actualVersion) reasons.push(`package.json declares ${declaredManager}@${declaredVersion} but the executable is ${actualVersion}`);
        }
      }
    } catch (error) {
      reasons.push(`package.json could not be parsed while validating package-manager identity: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return reasons.length > 0 ? reasons.join("; ") : undefined;
}

export function inspectCorpusDependencyInputs(
  dir: string,
  detected: PackageManager,
  actualVersion: string,
): { installConfiguration: string; packageManagerReason?: string } {
  return {
    installConfiguration: digestInstallInputs(dir),
    packageManagerReason: packageManagerEvidenceReason(dir, detected, actualVersion),
  };
}

function npmLockIsReproducible(text: string): boolean {
  try {
    const lock = JSON.parse(text) as { lockfileVersion?: number; packages?: Record<string, { link?: boolean; integrity?: string; resolved?: string }> };
    if (!lock.lockfileVersion || !lock.packages) return false;
    return Object.entries(lock.packages).every(([path, value]) => {
      if (path === "" || value.link || !path.includes("node_modules/")) return true;
      if (typeof value.integrity === "string" && value.integrity.length > 0) return true;
      const resolved = value.resolved ?? "";
      return resolved.startsWith("file:") || /#[0-9a-f]{7,}$/i.test(resolved);
    });
  } catch {
    return false;
  }
}

function pnpmLockIsReproducible(text: string): boolean {
  try {
    const lock = parseYaml(resolvePnpmLockfileMerges(text)) as { lockfileVersion?: string | number; packages?: Record<string, { resolution?: Record<string, unknown> }> };
    if (lock.lockfileVersion === undefined || !lock.packages) return false;
    return Object.values(lock.packages).every((value) => {
      const resolution = value.resolution;
      if (!resolution) return false;
      return typeof resolution.integrity === "string"
        || typeof resolution.commit === "string"
        || (typeof resolution.tarball === "string" && (resolution.tarball.startsWith("file:") || /#[0-9a-f]{7,}$/i.test(resolution.tarball)));
    });
  } catch {
    return false;
  }
}

function yarnLockIsReproducible(text: string): boolean {
  if (!/^# yarn lockfile v1/m.test(text)) return false;
  const blocks = text.match(/^[^\s#][^\n]*:\n(?:[ \t].*(?:\n|$))*/gm) ?? [];
  return blocks.every((block) => /\n\s+integrity\s+\S+/.test(block) || /\n\s+resolved\s+"?(?:file:|[^"\n]*#[0-9a-f]{7,})/i.test(block));
}

function reproducibleLock(manager: PackageManager, text: string): boolean {
  if (manager === "npm") return npmLockIsReproducible(text);
  if (manager === "pnpm") return pnpmLockIsReproducible(text);
  return yarnLockIsReproducible(text);
}

function managerArgs(manager: PackageManager, storeDir: string, flags: readonly string[], offline: boolean): string[] {
  if (manager === "pnpm") return ["install", "--frozen-lockfile", "--store-dir", storeDir, offline ? "--offline" : "--prefer-offline", ...flags];
  if (manager === "yarn") return ["install", "--frozen-lockfile", "--non-interactive", "--cache-folder", storeDir, ...(offline ? ["--offline"] : [])];
  return ["ci", "--no-audit", "--no-fund", "--cache", storeDir, ...(offline ? ["--offline"] : []), ...flags];
}

/**
 * pnpm's content store is relocatable, but pnpm 10/11 also writes a versioned `projects` symlink
 * back to each checkout. A target can additionally opt into the global virtual store, whose
 * versioned `links`
 * tree is an installed dependency graph rather than content-addressed package bytes. Neither is
 * needed for a subsequent `--offline` materialization. Remove both after every attempt so the
 * Actions transport contains only the portable content/index store and never an archived install.
 */
function sanitizePnpmStore(storeDir: string): number {
  let removed = 0;
  if (!existsSync(storeDir)) return removed;
  for (const entry of readEntriesSafe(storeDir).entries) {
    if (!entry.isDirectory || !/^v\d+$/.test(entry.name)) continue;
    for (const name of ["projects", "links"] as const) {
      const path = join(entry.path, name);
      if (!existsSync(path)) continue;
      rmSync(path, { recursive: true, force: true });
      removed += 1;
    }
  }
  return removed;
}

function removeInstalledTrees(root: string): void {
  const walk = (dir: string): void => {
    for (const entry of readEntriesLstatSafe(dir)) {
      if (entry.name === ".git") continue;
      if (entry.name === "node_modules") rmSync(entry.path, { recursive: true, force: true });
      else if (entry.isDirectory) walk(entry.path);
    }
  };
  walk(root);
}

function parseReceipt(text: string, expectedKey: string, expectedIdentity: PreparationIdentity): PreparationReceipt {
  const receipt = JSON.parse(text) as Partial<PreparationReceipt>;
  if (receipt.schema !== DEPENDENCY_PREPARATION_SCHEMA || receipt.key !== expectedKey || stable(receipt.identity) !== stable(expectedIdentity)) {
    throw new Error("receipt identity/schema mismatch");
  }
  if (receipt.payloadDigest !== digestValue({ schema: receipt.schema, key: receipt.key, identity: receipt.identity, stages: receipt.stages })) {
    throw new Error("receipt checksum mismatch");
  }
  return receipt as PreparationReceipt;
}

function writeReceipt(path: string, key: string, identity: PreparationIdentity, stages: DependencyPreparationStage[]): void {
  const receipt: PreparationReceipt = {
    schema: DEPENDENCY_PREPARATION_SCHEMA,
    key,
    identity,
    stages,
    payloadDigest: digestValue({ schema: DEPENDENCY_PREPARATION_SCHEMA, key, identity, stages }),
  };
  mkdirSync(dirname(path), { recursive: true });
  const temp = `${path}.${process.pid}.tmp`;
  writeFileSync(temp, `${JSON.stringify(receipt, null, 2)}\n`);
  renameSync(temp, path);
  parseReceipt(readFileSync(path, "utf8"), key, identity);
}

interface OperatorInputSnapshot {
  root: string;
  ancestors: Map<string, Stats>;
  directories: Map<string, Stats>;
  files: Map<string, { content: Buffer; mode: number }>;
  captured: boolean;
  /** Configured pnpmfile paths fixed from the captured inputs, so an install that rewrites the setting leaves the checked set intact. */
  pnpmfiles: ReadonlySet<string>;
  resolution?: PackageManagerResolution;
  configuration?: string;
  failure?: DependencyPreparationResult;
}

function assertOperatorBoundary(snapshot: OperatorInputSnapshot): void {
  for (const [path, original] of snapshot.ancestors) {
    const current = lstatSync(path, { throwIfNoEntry: false });
    if (!current?.isDirectory() || current.dev !== original.dev || current.ino !== original.ino) {
      throw new Error(`operator install-input boundary changed outside the owned target: ${path}`);
    }
  }
}

function regularInput(path: string): { content: Buffer; mode: number } {
  const descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(descriptor);
    if (!stat.isFile() || stat.nlink !== 1) throw new Error(`operator install input must be a regular, unshared file: ${path}`);
    return { content: readFileSync(descriptor), mode: stat.mode & 0o777 };
  } finally {
    closeSync(descriptor);
  }
}

function isPrefixInput(path: string): boolean {
  return [".yarn/patches/", ".yarn/plugins/", ".yarn/releases/", "patches/"].some((prefix) => path.startsWith(prefix));
}

function readOperatorInputs(snapshot: OperatorInputSnapshot, files: OperatorInputSnapshot["files"] = new Map(), checkTopology = true): OperatorInputSnapshot["files"] {
  assertOperatorBoundary(snapshot);
  const held = inputMatcher(snapshot.root, snapshot.pnpmfiles);
  const skip = skipMatcher();
  const walk = (dir: string): void => {
    const current = lstatSync(dir);
    const original = snapshot.directories.get(dir);
    if (!current.isDirectory() || (checkTopology && original && (current.dev !== original.dev || current.ino !== original.ino))) throw new Error(`operator install-input directory topology changed: ${dir}`);
    if (!snapshot.captured) snapshot.directories.set(dir, current);
    for (const entry of readEntriesLstatSafe(dir)) {
      if (skip(dir, entry.path, entry.name)) continue;
      const path = relative(snapshot.root, entry.path).replaceAll("\\", "/");
      if (entry.isSymbolicLink) throw new Error(`operator install-input topology contains a symbolic link: ${path}`);
      const input = held(dir, entry.path);
      if (input && !entry.isFile) throw new Error(`operator install input is not a regular file: ${path}`);
      if (input && process.platform !== "win32" && entry.name.includes("\\")) throw new Error(`operator install input name contains a backslash the snapshot path does not key: ${JSON.stringify(entry.name)}`);
      if (entry.isDirectory) walk(entry.path);
      else if (input || isPrefixInput(path)) files.set(path, regularInput(entry.path));
    }
  };
  walk(snapshot.root);
  return files;
}

function assertOperatorInputsUnchanged(snapshot: OperatorInputSnapshot, checkTopology = true): void {
  const current = readOperatorInputs(snapshot, new Map(), checkTopology);
  if (current.size !== snapshot.files.size || [...snapshot.files].some(([path, original]) => {
    const file = current.get(path);
    return !file || !file.content.equals(original.content) || file.mode !== original.mode;
  })) throw new Error("operator-authorized installation changed original install inputs");
}

/** Restore only through real directories inside the original, still-owned target boundary. */
function restoreOperatorInputs(snapshot: OperatorInputSnapshot): string[] {
  const failures: string[] = [];
  const attempt = (action: () => void): void => {
    try { action(); } catch (error) { failures.push(error instanceof Error ? error.message : String(error)); }
  };
  const directory = (path: string): void => {
    assertOperatorBoundary(snapshot);
    const current = lstatSync(path, { throwIfNoEntry: false });
    if (current?.isDirectory()) return;
    if (current) rmSync(path, { recursive: true, force: true });
    mkdirSync(path);
  };
  const parents = (path: string): void => {
    directory(snapshot.root);
    let dir = snapshot.root;
    for (const part of dirname(path).split("/").filter((part) => part !== ".")) {
      dir = join(dir, part);
      directory(dir);
    }
  };
  attempt(() => {
    directory(snapshot.root);
    for (const path of snapshot.files.keys()) parents(path);
    const held = inputMatcher(snapshot.root, snapshot.pnpmfiles);
    const skip = skipMatcher();
    const walk = (dir: string): void => {
      assertOperatorBoundary(snapshot);
      if (!lstatSync(dir).isDirectory()) throw new Error(`operator restoration refuses a non-directory: ${dir}`);
      for (const entry of readEntriesLstatSafe(dir)) {
        if (skip(dir, entry.path, entry.name)) continue;
        const path = relative(snapshot.root, entry.path).replaceAll("\\", "/");
        const input = held(dir, entry.path);
        if (entry.isSymbolicLink || ((input || isPrefixInput(path)) && !snapshot.files.has(path) && !entry.isDirectory)) rmSync(entry.path, { force: true });
        else if (input && !snapshot.files.has(path)) rmSync(entry.path, { recursive: true, force: true });
        else if (entry.isDirectory) walk(entry.path);
      }
    };
    walk(snapshot.root);
  });
  for (const [path, original] of snapshot.files) attempt(() => {
    parents(path);
    const destination = join(snapshot.root, path);
    const current = lstatSync(destination, { throwIfNoEntry: false });
    if (current?.isFile() && current.nlink === 1) {
      try {
        const file = regularInput(destination);
        if (file.content.equals(original.content) && file.mode === original.mode) return;
      } catch { /* Replace the owned leaf; never write through an unreadable link or shared inode. */ }
    }
    if (current) rmSync(destination, { recursive: true, force: true });
    writeFileSync(destination, original.content, { flag: "wx", mode: original.mode });
  });
  attempt(() => assertOperatorInputsUnchanged(snapshot, false));
  return failures;
}

function operatorPreparationFailure(options: DependencyPreparationOptions, snapshot: OperatorInputSnapshot | undefined, store: string, reason: string): DependencyPreparationResult {
  const policy = options.installationPolicy!;
  const prior = snapshot?.failure;
  return {
    ...prior, status: "incomplete", complete: false, cacheable: false, sourceTreeCacheable: false,
    packageManager: prior?.packageManager ?? "pnpm", packageManagerVersion: prior?.packageManagerVersion ?? "unavailable",
    reason: combineReasons(prior?.reason, reason, `operator policy: ${policy.provenance}`)!,
    sourceTreeReason: "operator preparation or input restoration failed; the installed population is rejected",
    installation: prior?.installation ?? {
      sourceRoot: options.sourceRoot ?? ".", stages: [], dependencyStore: store,
      operatorPolicy: {
        policy, admission: "rejected", installConfigurationSha256: snapshot?.configuration ?? "unavailable",
        sourceResolution: snapshot?.resolution ?? { status: "not-assessed", reason: "unreadable-manifest", detail: reason, evidence: [] },
        lockfiles: ["package-lock.json", "pnpm-lock.yaml"].flatMap((path) => {
          const original = snapshot?.files.get(path);
          return original ? [{ path, sha256: digest(original.content) }] : [];
        }),
      },
      managerProvisioning: { kind: "installation-setup", isolation: "not-guaranteed", reason: "Package-manager provisioning did not complete.", selectorEnvironment: {} },
    },
  };
}

export async function prepareCorpusDependencies(options: DependencyPreparationOptions): Promise<DependencyPreparationResult> {
  // No target code runs until every operator input has a restorable, contained snapshot.
  const environment = preparationEnvironment(options.environment);
  let scratch: string | undefined;
  let snapshot: OperatorInputSnapshot | undefined;
  let result: DependencyPreparationResult;
  try {
    if (options.installationPolicy) {
      const parent = realpathSync.native(dirname(resolve(options.targetDir)));
      snapshot = { root: join(parent, basename(resolve(options.targetDir))), ancestors: new Map(), directories: new Map(), files: new Map(), captured: false, pnpmfiles: new Set() };
      for (let dir = parent; ; dir = dirname(dir)) {
        snapshot.ancestors.set(dir, lstatSync(dir));
        if (dirname(dir) === dir) break;
      }
      snapshot.files = readOperatorInputs(snapshot, snapshot.files);
      // Parse settings and pnpmfile imports from the contained snapshot, never by following target
      // topology again. Each newly held module is captured, then its own imports are parsed from
      // the capture, until the held set stops growing (GitLab #1631).
      for (;;) {
        const captured = snapshot.files;
        const pnpmfiles = pnpmfileShape(snapshot.root, (name) => {
          const id = fileIdentity(join(snapshot!.root, name));
          const hit = id === undefined ? undefined : [...captured.keys()].find((path) => fileIdentity(join(snapshot!.root, path)) === id);
          return hit === undefined ? undefined : captured.get(hit)!.content.toString("utf8");
        });
        if (pnpmfiles.uncovered.length > 0) {
          throw new Error(`target pnpmfile settings or imports name code no install-input snapshot can hold: ${pnpmfiles.uncovered.join("; ")}`);
        }
        if ([...pnpmfiles.configured].every((path) => snapshot!.pnpmfiles.has(path))) {
          if (pnpmfiles.unread.length > 0) throw new Error(`target pnpmfile modules were held but not captured, so their imports are not followed: ${pnpmfiles.unread.join(", ")}`);
          break;
        }
        snapshot.pnpmfiles = pnpmfiles.configured;
        snapshot.files = readOperatorInputs(snapshot, new Map());
      }
      snapshot.resolution = resolvePackageManagerEvidence(snapshot.root);
      const hash = createHash("sha256");
      for (const [path, file] of [...snapshot.files].sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)) hash.update(path).update("\0").update(file.content).update("\0");
      snapshot.configuration = hash.digest("hex");
      snapshot.captured = true;
      options = { ...options, targetDir: snapshot.root };
    }
    // Keep successful private stores live until the final consumer releases its session. GitLab #2449 (operator ruling
    // 2026-12-03): an install under the client-code sandbox never writes a store shared between runs, so it always gets a
    // private one, at its real path (the sandbox opens a folder only at its real path).
    const sandboxed = clientSandbox().kind !== "none";
    scratch = options.cacheDir && !options.installationPolicy && !sandboxed ? undefined : mkdtempSync(join(tmpdir(), "harvey-dependency-store-"));
    if (scratch && sandboxed) scratch = realpathSync.native(scratch);
    result = await prepareDependencies(options, resolve(scratch ?? options.cacheDir!), environment, snapshot);
  } catch (error) {
    if (!options.installationPolicy) {
      if (scratch) rmSync(scratch, { recursive: true, force: true });
      throw error;
    }
    result = operatorPreparationFailure(options, snapshot, scratch ?? "unavailable", `operator dependency preparation failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (snapshot?.captured) {
    snapshot.failure = result;
    let changed: string | undefined;
    try { assertOperatorInputsUnchanged(snapshot); } catch (error) { changed = error instanceof Error ? error.message : String(error); }
    const restoration = restoreOperatorInputs(snapshot);
    if (changed || restoration.length) result = operatorPreparationFailure(options, snapshot, scratch ?? "unavailable", combineReasons(changed, restoration.length ? `operator input restoration incomplete: ${restoration.join("; ")}` : undefined)!);
    if (!result.complete) {
      try {
        assertOperatorBoundary(snapshot);
        if (lstatSync(snapshot.root, { throwIfNoEntry: false })?.isDirectory()) removeInstalledTrees(snapshot.root);
      } catch (error) {
        result.reason = combineReasons(result.reason, `rejected installed-tree cleanup failed: ${error instanceof Error ? error.message : String(error)}`)!;
      }
    }
  }
  if (options.installationPolicy && !result.complete) {
    if (scratch) {
      try { rmSync(scratch, { recursive: true, force: true }); } catch (error) {
        result.reason = combineReasons(result.reason, `private dependency-store cleanup failed: ${error instanceof Error ? error.message : String(error)}`)!;
      }
    }
    return result;
  }
  installationSessions.set(result, {
    targetDir: resolve(options.targetDir), environment, manager: result.packageManager,
    selected: result.installation?.stages.findLast((stage) => stage.stage === "version-probe")?.selected,
    storeDir: result.installation!.dependencyStore, scratch,
  });
  return result;
}

export function releaseCorpusDependencies(preparation: DependencyPreparationResult, keepStore = false): void {
  const session = installationSessions.get(preparation);
  if (!session) return;
  if (session.scratch && !keepStore) rmSync(session.scratch, { recursive: true, force: true });
  installationSessions.delete(preparation);
}

export async function installCorpusDependencyExtras(preparation: DependencyPreparationResult, options: {
  appDir: string;
  packages: readonly string[];
  installFlags?: readonly string[];
  onEvent?: (message: string) => void;
}): Promise<void> {
  if (!preparation.complete) throw new Error(`dependency preparation incomplete; tool installation rejected: ${preparation.reason}`);
  const session = installationSessions.get(preparation);
  if (!session?.selected) throw new Error("tool installation requires an active preparation with an observed package manager");
  if (!existsSync(session.storeDir)) throw new Error(`dependency content store was removed before tool installation: ${session.storeDir}`);
  const { manager, selected, storeDir, environment } = session;
  const { bin, args } = installExtraCommand(manager, options.packages);
  args.push(...(manager === "pnpm"
    ? ["--store-dir", storeDir, ...PNPM_PORTABLE_STORE_FLAGS]
    : manager === "yarn"
      ? ["--cache-folder", storeDir, "--non-interactive"]
      : ["--cache", storeDir, ...npmOnlyFlags(manager, options.installFlags ?? [])]));
  preparation.cacheable = false;
  preparation.sourceTreeCacheable = false;
  preparation.sourceTreeReason = "additional tool installation can change the installed population and execute lifecycle code";
  try {
    const observation = await withRestoredManifestAsync([session.targetDir, options.appDir], manager, () => observePackageManager(manager, "tool-install", {
      bin, args, cwd: options.appDir, root: session.targetDir, env: environment, writeTrees: [storeDir],
    }, selected));
    if (!matchesSelectedPackageManager(observation.selected, selected)) {
      observation.outcome = "failed";
      observation.reason = combineReasons(observation.reason, "selected package-manager identity changed after dependency preparation; tool installation rejected");
    }
    preparation.installation!.stages.push(observation);
    options.onEvent?.(`DEPENDENCY PREP TOOL ${describePreparationStages(manager, [observation])}`);
    if (observation.outcome === "failed") {
      preparation.complete = false;
      preparation.status = "incomplete";
      preparation.reason = combineReasons(preparation.reason, describePreparationStages(manager, [observation]))!;
      removeInstalledTrees(session.targetDir);
      throw new Error(`tool installation failed: ${preparation.reason}`);
    }
  } finally {
    if (manager === "pnpm") sanitizePnpmStore(storeDir);
  }
}

function operatorPolicyRejection(options: DependencyPreparationOptions, resolution: PackageManagerResolution, installConfiguration: string): string | undefined {
  const policy = options.installationPolicy;
  if (!policy) return undefined;
  if (policy.kind !== "operator-selected" || policy.packageManager !== "pnpm" || policy.lockfile !== "pnpm-lock.yaml"
    || !/^\d+\.\d+\.\d+$/.test(policy.packageManagerVersion) || !policy.provenance?.trim()
    || !/^[a-f0-9]{40}$/.test(policy.targetRevision) || !/^[a-f0-9]{64}$/.test(policy.installConfigurationSha256)) {
    return "operator installation policy has an unsupported manager, version, lockfile or identity";
  }
  if (options.targetSlug !== policy.targetSlug || options.targetRevision !== policy.targetRevision
    || policy.sourceRoot !== "." || (options.sourceRoot ?? ".") !== policy.sourceRoot) {
    return "operator installation policy does not match this target, revision or source root";
  }
  if (options.installFlags?.length) return "operator installation policy does not authorize additional install flags";
  if (installConfiguration !== policy.installConfigurationSha256) return "operator installation policy does not match the original install-input identity";
  if (resolution.status !== "not-assessed" || resolution.reason !== "conflicting-evidence"
    || resolution.evidence.some((entry) => entry.kind !== "lockfile")
    || resolution.evidence.map((entry) => entry.path).sort().join(",") !== "package-lock.json,pnpm-lock.yaml") {
    return "operator installation policy applies only to undeclared, conflicting npm and pnpm locks";
  }
  try {
    const manifest = JSON.parse(readFileSync(join(options.targetDir, "package.json"), "utf8")) as { packageManager?: unknown; devEngines?: { packageManager?: unknown } } | null;
    if (!manifest || manifest.packageManager !== undefined || manifest.devEngines?.packageManager !== undefined) return "operator installation policy cannot override a target manager declaration";
  } catch {
    return "operator installation policy requires a readable root manifest";
  }
  return undefined;
}

async function prepareDependencies(options: DependencyPreparationOptions, cacheDir: string, environment: NodeJS.ProcessEnv, operatorInputs?: OperatorInputSnapshot): Promise<DependencyPreparationResult> {
  const resolution = operatorInputs?.resolution ?? resolvePackageManagerEvidence(options.targetDir);
  const originalInstallConfiguration = operatorInputs?.configuration ?? digestInstallInputs(options.targetDir);
  const policy = options.installationPolicy;
  const policyRejection = operatorPolicyRejection(options, resolution, originalInstallConfiguration);
  const manager = policy && !policyRejection ? policy.packageManager : resolution.status === "selected" ? resolution.manager : detectPackageManager(options.targetDir);
  const lockPath = lockfilePath(options.targetDir, manager);
  const lockText = lockPath ? readFileSync(lockPath, "utf8") : undefined;
  const lockDigest = lockText ? digest(lockText) : undefined;
  const originalLockfiles = policy ? resolution.evidence.filter((entry) => entry.kind === "lockfile")
    .map((entry) => ({ path: entry.path, sha256: digest(readFileSync(join(options.targetDir, entry.path))) })) : [];
  const stages: DependencyPreparationStage[] = policyRejection ? [] : options.runInstall && options.packageManagerVersion
    ? [{ stage: "version-probe", outcome: "completed", exitCode: 0, command: [manager, "--version"] }]
    : await selectPackageManager(manager, options.targetDir, environment, policy?.packageManagerVersion ?? (resolution.status === "selected" ? resolution.requestedVersion : undefined), policy ? "operator-policy" : "target-declaration");
  const probe = stages.at(-1);
  const version = probe?.selected?.version ?? (options.runInstall ? options.packageManagerVersion : undefined) ?? "unavailable";
  const storeDir = join(cacheDir, "dependency-preparation", "stores", `${process.platform}-${process.arch}`, manager);
  const installation: NonNullable<DependencyPreparationResult["installation"]> = {
    sourceRoot: options.sourceRoot ?? ".",
    stages,
    dependencyStore: storeDir,
    ...(policy ? { operatorPolicy: {
      policy,
      admission: policyRejection ? "rejected" as const : "accepted" as const,
      sourceResolution: resolution,
      installConfigurationSha256: originalInstallConfiguration,
      lockfiles: originalLockfiles,
    } } : {}),
    managerProvisioning: {
      kind: "installation-setup",
      isolation: "not-guaranteed",
      reason: "The target-cwd version probe can select/download a manager. Corepack/native-pnpm manager state is separate from the explicit dependency content store; retained selector settings and HOME defaults may be shared across shards. Per-shard manager provisioning isolation is not asserted.",
      selectorEnvironment: Object.fromEntries(SELECTOR_ENVIRONMENT.filter((name) => environment[name] !== undefined).map((name) => [name, `sha256:${digest(environment[name]!)}`])),
    },
  };
  if (operatorInputs) operatorInputs.failure = {
    status: "incomplete", complete: false, cacheable: false, packageManager: manager,
    packageManagerVersion: version, lockfileDigest: lockDigest, installation, reason: describePreparationStages(manager, stages),
    sourceTreeCacheable: false,
  };
  let identityRejected = false;
  const runInstall = async (invocation: InstallInvocation, stage: DependencyPreparationStage["stage"]): Promise<void> => {
    let observation: DependencyPreparationStage;
    if (options.runInstall) {
      observation = { stage, outcome: "completed", exitCode: 0, command: [invocation.bin, ...invocation.args], selected: probe?.selected };
      try {
        await options.runInstall(invocation);
      } catch (error) {
        observation.outcome = "failed";
        observation.exitCode = null;
        observation.reason = error instanceof Error ? error.message : String(error);
      }
    } else {
      observation = await observePackageManager(manager, stage, invocation, probe?.selected);
      const selected = observation.selected;
      if (selected && !matchesSelectedPackageManager(selected, probe?.selected)) {
        identityRejected = true;
        observation.outcome = "failed";
        observation.reason = combineReasons(observation.reason, `selected package-manager identity changed after version-probe (${manager}@${version}, executable ${probe?.selected?.executable}); this attempt cannot share its preparation receipt`);
      } else if (!observation.selected) identityRejected = true;
    }
    stages.push(observation);
    options.onEvent?.(`DEPENDENCY PREP ATTEMPT ${describePreparationStages(manager, [observation])}`);
    if (observation.outcome === "failed") throw new Error(observation.reason ?? `${stage} install failed`);
  };
  options.onEvent?.(`DEPENDENCY PREP SETUP ${describePreparationStages(manager, stages)}; ${installation.managerProvisioning.reason}`);
  const incomplete = (reason: string): DependencyPreparationResult => {
    if (!policy) removeInstalledTrees(options.targetDir);
    const failure = `${combineReasons(reason, policy ? `operator policy: ${policy.provenance}; original source resolution: ${resolution.status === "not-assessed" ? resolution.detail : resolution.status}` : undefined)}\n${describePreparationStages(manager, stages)}`;
    options.onEvent?.(`DEPENDENCY PREP INCOMPLETE ${manager}: ${failure}; M5-knip will preserve its did-not-run/degraded semantics`);
    return {
      status: "incomplete", complete: false, cacheable: false, packageManager: manager,
      packageManagerVersion: version, lockfileDigest: lockDigest, installation, reason: failure,
      sourceTreeCacheable: false, sourceTreeReason: `failed ${manager} preparation may have executed lifecycle code before rejection`,
    };
  };
  if (policyRejection) return incomplete(policyRejection);
  if (probe?.outcome !== "completed") return incomplete("package-manager selection/provisioning failed");
  if (policy && (!probe.selected || version !== policy.packageManagerVersion)) return incomplete(`operator installation policy requires observed ${policy.packageManager}@${policy.packageManagerVersion}, but the executable is ${version}`);
  const installFlags = manager === "npm"
    ? [...(options.installFlags ?? [])]
    : manager === "pnpm"
      ? [...PNPM_PORTABLE_STORE_FLAGS]
      : [];
  if (operatorInputs) assertOperatorInputsUnchanged(operatorInputs);
  const inputInspection = inspectCorpusDependencyInputs(options.targetDir, manager, version);
  if (inputInspection.installConfiguration !== originalInstallConfiguration) {
    return incomplete("package-manager selection/provisioning changed target-owned install inputs; the original input identity cannot be admitted");
  }

  if (policy) {
    // A conflict was resolved by the operator, so no receipt, content store or scanner result may
    // be reused. Frozen-only execution rejects a failed install without a legacy fallback to a
    // different dependency population. Retain and enforce both original lock inputs.
    removeInstalledTrees(options.targetDir);
    try {
      mkdirSync(storeDir, { recursive: true });
      await runInstall({ bin: manager, args: managerArgs(manager, storeDir, installFlags, false), cwd: options.targetDir, env: environment, writeTrees: [storeDir] }, "frozen");
      assertOperatorInputsUnchanged(operatorInputs!);
      const reason = `operator-selected ${manager}@${version} using ${policy.lockfile}; ${policy.provenance}; original source conflict retained: ${resolution.status === "not-assessed" ? resolution.detail : resolution.status}; frozen installation completed; cache reuse disabled`;
      options.onEvent?.(`DEPENDENCY PREP OPERATOR ${reason}`);
      return { status: "non-cacheable", complete: true, cacheable: false, packageManager: manager, packageManagerVersion: version, lockfileDigest: lockDigest, installation, reason, sourceTreeCacheable: false, sourceTreeReason: combineReasons("operator-selected mixed-lock installation is never cacheable", pnpmfileExecutionReason(options.targetDir, manager))! };
    } catch (error) {
      return incomplete(`operator-authorized frozen installation failed: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  const legacyInstall = async (reason: string): Promise<DependencyPreparationResult> => {
    if (identityRejected) return incomplete(reason);
    try {
      const args = manager === "pnpm"
        ? ["install", "--store-dir", storeDir, ...installFlags]
        : manager === "yarn"
          ? ["install", "--cache-folder", storeDir, "--non-interactive"]
          : ["install", "--no-audit", "--no-fund", "--cache", storeDir, ...installFlags];
      mkdirSync(storeDir, { recursive: true });
      await runInstall({ bin: manager, args, cwd: options.targetDir, env: environment, writeTrees: [storeDir] }, "legacy");
      options.onEvent?.(`DEPENDENCY PREP BYPASS ${manager}: ${reason}; legacy install completed and quality-scan remains non-cacheable`);
      return { status: "non-cacheable", complete: true, cacheable: false, packageManager: manager, packageManagerVersion: version, lockfileDigest: lockDigest, installation, reason, sourceTreeCacheable: false, sourceTreeReason: combineReasons(`unkeyed legacy ${manager} install may execute lifecycle code`, pnpmfileExecutionReason(options.targetDir, manager))! };
    } catch (error) {
      return incomplete(`${reason}; ${manager} install failed: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      if (manager === "pnpm") sanitizePnpmStore(storeDir);
    }
  };

  const managerEvidence = inputInspection.packageManagerReason;
  if (managerEvidence) return incomplete(managerEvidence);
  if (version === "unavailable") return incomplete("exact package-manager version is unavailable");
  if (resolution.status === "not-assessed" && resolution.reason !== "missing-evidence") return incomplete(resolution.detail);
  if (!options.cacheDir) return await legacyInstall("dependency phase cache disabled");
  if (!lockPath || !lockText) return await legacyInstall("target has no package-manager lockfile");
  if (!reproducibleLock(manager, lockText)) return await legacyInstall(`${basename(lockPath)} has no reproducible integrity identity for every installed package`);

  const identity: PreparationIdentity = {
    targetRevision: digest(options.targetRevision),
    targetTree: digest(options.targetTree),
    sourceRoot: options.sourceRoot ?? ".",
    lockfile: { path: basename(lockPath), digest: lockDigest! },
    installConfiguration: inputInspection.installConfiguration,
    packageManager: manager,
    packageManagerVersion: version,
    selectedPackageManager: probe.selected,
    node: process.version,
    abi: `${process.versions.modules ?? "unknown"}/${process.versions.napi ?? "unknown"}`,
    platform: process.platform,
    architecture: process.arch,
    installFlags,
    environment: preparationEnvironmentIdentity(environment),
  };
  const key = digestValue({ schema: DEPENDENCY_PREPARATION_SCHEMA, identity });
  const receiptPath = join(cacheDir, "dependency-preparation", "receipts", `${key}.json`);
  const preInstallNonCacheableQuality = combineReasons(
    await qualityNonCacheableReason(options.targetDir, options.childBounds),
    lockfileLifecycleReason(manager, lockText),
  );
  const preInstallSourceTreeReason = combineReasons(
    projectLifecycleReason(options.targetDir),
    pnpmfileExecutionReason(options.targetDir, manager),
    lockfileLifecycleReason(manager, lockText),
  );
  let hit: PreparationReceipt | undefined;
  if (existsSync(receiptPath)) {
    try {
      hit = parseReceipt(readFileSync(receiptPath, "utf8"), key, identity);
    } catch (error) {
      options.onEvent?.(`DEPENDENCY PREP REJECT ${manager} ${key.slice(0, 12)}: ${error instanceof Error ? error.message : String(error)}; performing clean install`);
      rmSync(receiptPath, { force: true });
    }
  }

  mkdirSync(storeDir, { recursive: true });
  if (hit) {
    try {
      await runInstall({ bin: manager, args: managerArgs(manager, storeDir, installFlags, true), cwd: options.targetDir, env: environment, writeTrees: [storeDir] }, "offline");
      if (manager === "pnpm") {
        const removed = sanitizePnpmStore(storeDir);
        if (removed > 0) options.onEvent?.(`DEPENDENCY PREP SANITIZE pnpm ${key.slice(0, 12)}: removed ${removed} path-bound project/global-link tree(s) after offline materialization`);
      }
      const nonCacheableQuality = combineReasons(
        preInstallNonCacheableQuality,
        installedLifecycleReason(options.targetDir, manager, lockText),
      );
      const sourceTreeReason = combineReasons(preInstallSourceTreeReason, installedLifecycleReason(options.targetDir, manager, lockText));
      options.onEvent?.(`DEPENDENCY PREP HIT ${manager} ${key.slice(0, 12)}: receipt, lockfile, manager ${version}, and offline materialization verified`);
      return {
        status: "hit", complete: true, cacheable: !nonCacheableQuality, key, packageManager: manager,
        packageManagerVersion: version, lockfileDigest: lockDigest, installation,
        reason: nonCacheableQuality ? `validated receipt and offline materialization; quality-scan remains non-cacheable because ${nonCacheableQuality}` : "validated receipt and offline materialization",
        sourceTreeCacheable: !sourceTreeReason,
        sourceTreeReason,
      };
    } catch {
      options.onEvent?.(`DEPENDENCY PREP REJECT ${manager} ${key.slice(0, 12)}: offline materialization failed from restored store; performing clean install`);
      rmSync(receiptPath, { force: true });
      removeInstalledTrees(options.targetDir);
      if (identityRejected) return incomplete("offline materialization selected a different or unobserved manager");
    }
  }

  try {
    await runInstall({ bin: manager, args: managerArgs(manager, storeDir, installFlags, false), cwd: options.targetDir, env: environment, writeTrees: [storeDir] }, "frozen");
    if (manager === "pnpm") {
      const removed = sanitizePnpmStore(storeDir);
      if (removed > 0) options.onEvent?.(`DEPENDENCY PREP SANITIZE pnpm ${key.slice(0, 12)}: removed ${removed} path-bound project/global-link tree(s) after clean materialization`);
    }
    const nonCacheableQuality = combineReasons(
      preInstallNonCacheableQuality,
      installedLifecycleReason(options.targetDir, manager, lockText),
    );
    const sourceTreeReason = combineReasons(preInstallSourceTreeReason, installedLifecycleReason(options.targetDir, manager, lockText));
    writeReceipt(receiptPath, key, identity, stages);
    options.onEvent?.(`DEPENDENCY PREP MISS ${manager} ${key.slice(0, 12)}: clean install completed; receipt stored and reread`);
    return {
      status: "miss", complete: true, cacheable: !nonCacheableQuality, key, packageManager: manager,
      packageManagerVersion: version, lockfileDigest: lockDigest, installation,
      reason: nonCacheableQuality ? `clean content-addressed preparation; quality-scan remains non-cacheable because ${nonCacheableQuality}` : "clean content-addressed preparation",
      sourceTreeCacheable: !sourceTreeReason,
      sourceTreeReason,
    };
  } catch {
    rmSync(receiptPath, { force: true });
    if (manager === "pnpm") sanitizePnpmStore(storeDir);
    // A manager can fail after it has populated part of node_modules (pnpm's ignored-builds error
    // is one real corpus example). Do not let quality-scan mistake that rejected population for a
    // complete preparation; restore the same explicit no-dependencies degraded tier the caller had
    // before content-addressed preparation.
    removeInstalledTrees(options.targetDir);
    options.onEvent?.(`DEPENDENCY PREP REJECT ${manager} ${key.slice(0, 12)}: content-addressed clean install failed; no receipt written; restoring the legacy install/degradation path`);
    return await legacyInstall("content-addressed clean install failed after rejecting its partial installed tree");
  }
}

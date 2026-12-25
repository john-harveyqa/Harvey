// GitLab #2324: what a client's knip configuration may change in Harvey's M5 dead-code pass. On main a `project` glob of
// "../knip-sibling/**/*.ts" made knip read a folder next to the target and name its file in the client's M5 findings, and a
// plugin `config` glob naming a file outside the target made knip load and run it.
//
// Read from knip 5.88.1 itself, not from its documentation. createOptions (dist/util/create-options.js) reads the first of
// KNIP_CONFIG_LOCATIONS in its cwd, or the -c file, and shallow-merges it over package.json#knip; knipConfigurationSchema
// (dist/schema/configuration.js) is a strict object, so these are every key it reads. ConfigurationChief and
// WorkspaceWorker read them: entry, project and every plugin's config/entry/project are globs, each prefixed with its
// workspace's folder by prependDirToPattern (dist/util/glob.js, path.posix.join, which keeps an absolute pattern as written)
// and read with knip's fast-glob 3.3.3; a plugin's config files are then LOADED, so a JavaScript or TypeScript one runs;
// `paths` prefixes become TypeScript path mappings (ProjectPrincipal.addPaths, toAbsolute: no glob expansion); a
// `workspaces` key holding "*" is globbed for folders (_dirGlob), and every key, literal or not, is globbed again as
// join(key, "package.json") by mapWorkspaces (dist/util/map-workspaces.js), so a literal key is brace-expanded too
// (!367 367-S1-1). Every other key only subtracts files or issues, or chooses which issue types are reported, and is
// honoured as on main. `treatConfigHintsAsErrors` makes knip exit 1 despite --no-exit-code whenever it has a
// configuration hint (dist/cli.js), which on main sent the scan to the reduced retry tier with the client's settings
// dropped, so Harvey writes its own value and names the setting (M5-CONFIG-00).
//
// A location-bearing setting is checked as knip itself will read it: its own prependDirToPattern and the fast-glob copy it
// loads, after a length and spelling bound that holds before anything is expanded (GitLab !363's lessons: a model of
// brace expansion was bypassed with quote marks, and an undercounting bound let the expansion exhaust memory). Every
// spelling fast-glob makes of it is read from its static base, and fast-glob never walks above a base, so a spelling stays
// inside as written when its base does; the base must also resolve inside the boundary through any symbolic link
// (367-S1-4). That does NOT cover a link a wildcard segment below the base passes through ("*/vite.config.ts" or
// "[l]inked/vite.config.ts" with an in-target link out): fast-glob follows it (!367 367-S2-3). GitLab #2352 closes that
// route, with the routes no setting names, before any setting is read: quality-scan refuses a knip run while a link in
// its folder leads outside the boundary (src/scan/knip-sandbox.ts outwardKnipLinks). The boundary is the audit target, or the repository root when knip runs from an ancestor graph root that owns
// the target (367-R1-1); knip's cwd only anchors the relative spellings. A setting that would leave it is refused, and M5
// is then not assessed for that knip run, with a sentence naming the setting. The sentence quotes a value only when it is
// the client's own relative text with no ".." step and no brace, from a configuration inside the audit target; anything
// else is named by its place in the configuration, never by a path or a value, because an executable configuration
// computes its values on the operator's machine (367-S1-2) and a configuration above the target is not the client's to
// read in their report (367-S2-1). This module imports nothing of Harvey's but the spelling bound, because a client's executable configuration
// is checked inside the knip child, after it resolves (src/cli/quality-scan.ts, execKnip).

import { existsSync, realpathSync } from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { braceSpellingBound, MAX_PATTERN_SPELLINGS } from "./glob-spelling-bound.js";

const KNIP_PACKAGE_JSON = join(resolve(dirname(fileURLToPath(import.meta.url)), "..", ".."), "node_modules", "knip", "package.json");

/** Harvey's own sentence about a client's knip configuration or knip's result, so it reaches the client as written. */
export class KnipConfigRefusal extends Error {}

type Decision = "honoured" | "checked" | "harvey-value";

/** Every top-level key knip 5.88.1's knipConfigurationSchema declares, besides plugin names, and what Harvey does with it. */
export const KNIP_ROOT_SETTINGS: Readonly<Record<string, Decision>> = {
  $schema: "honoured",
  rules: "honoured",
  include: "honoured",
  exclude: "honoured",
  entry: "checked",
  project: "checked",
  paths: "checked",
  workspaces: "checked",
  ignore: "honoured",
  ignoreFiles: "honoured",
  ignoreBinaries: "honoured",
  ignoreDependencies: "honoured",
  ignoreMembers: "honoured",
  ignoreUnresolved: "honoured",
  ignoreExportsUsedInFile: "honoured",
  ignoreIssues: "honoured",
  ignoreWorkspaces: "honoured",
  includeEntryExports: "honoured",
  tags: "honoured",
  // From a JSON configuration these can only switch on a compiler knip ships (`true`); a function comes only from an
  // executable configuration, which is the client's own code and runs as on main.
  compilers: "honoured",
  syncCompilers: "honoured",
  asyncCompilers: "honoured",
  treatConfigHintsAsErrors: "harvey-value",
};

/** Every key of knip 5.88.1's workspaceConfigurationSchema besides plugin names. */
export const KNIP_WORKSPACE_SETTINGS: Readonly<Record<string, Decision>> = {
  entry: "checked",
  project: "checked",
  paths: "checked",
  ignore: "honoured",
  ignoreFiles: "honoured",
  ignoreBinaries: "honoured",
  ignoreDependencies: "honoured",
  ignoreMembers: "honoured",
  ignoreUnresolved: "honoured",
  includeEntryExports: "honoured",
};

/** Settings Harvey writes itself, over the client's file and package.json#knip alike. */
export const KNIP_HARVEY_VALUES: Readonly<Record<string, unknown>> = { treatConfigHintsAsErrors: false };

/** The client's settings Harvey wrote its own value over, for M5-CONFIG-00. A client value equal to Harvey's is applied. */
export function knipSettingsNotApplied(config: Record<string, unknown>): string[] {
  return Object.keys(KNIP_HARVEY_VALUES).filter((key) => Object.hasOwn(config, key) && config[key] !== KNIP_HARVEY_VALUES[key]).sort();
}

interface KnipOwnGlob {
  prependDirToPattern: (dir: string, pattern: string) => string;
  removeProductionSuffix: (pattern: string) => string;
  generateTasks: (patterns: string[], options: { cwd: string; dot: boolean }) => Array<{ base: string; patterns: string[] }>;
  pluginNames: readonly string[];
}

/** knip's own pattern helpers, fast-glob copy and plugin list, from Harvey's installed knip; undefined when that fails. */
function knipOwnGlob(): KnipOwnGlob | undefined {
  try {
    const knipRequire = createRequire(realpathSync.native(KNIP_PACKAGE_JSON));
    const glob = knipRequire("./dist/util/glob.js") as Partial<KnipOwnGlob>;
    const fastGlob = knipRequire("fast-glob") as Partial<KnipOwnGlob>;
    const { pluginNames } = knipRequire("./dist/types/PluginNames.js") as { pluginNames?: unknown };
    if (typeof glob.prependDirToPattern !== "function" || typeof glob.removeProductionSuffix !== "function"
      || typeof fastGlob.generateTasks !== "function" || !Array.isArray(pluginNames)) return undefined;
    return {
      prependDirToPattern: glob.prependDirToPattern, removeProductionSuffix: glob.removeProductionSuffix,
      generateTasks: fastGlob.generateTasks, pluginNames: pluginNames as string[],
    };
  } catch {
    return undefined;
  }
}

// The same limits as the jscpd check (src/scan/duplication.ts): MEASURED there with fast-glob 3.3.3, the worst
// 512-character shapes with 256 spellings took at most 48 ms; the check runs before knip's timeout starts.
const MAX_ENTRY_LENGTH = 512;

const WHERE = "the project's knip configuration";
const ADVICE = `so the dead-code pass was not run; write it inside the project, or remove it, in ${WHERE}`;
const OUTSIDE = "reaches outside the project once the dead-code engine expands it";
const BRACE_PARENT = 'holds ".." inside a brace expression, which this scan does not apply';

function quotedHead(value: string, limit = 60): string {
  const quoted = JSON.stringify(value);
  return quoted.length <= limit ? quoted : `${quoted.slice(0, limit - 4)}..."`;
}

/**
 * The only form a sentence may quote: relative text with no ".." step and no brace, since a brace list can build either
 * ("{/,}<folder>" spells an absolute path: !367 round 1). An executable configuration computes its values on the
 * operator's machine, so anything else could carry the operator's folders (367-S1-2).
 */
function quotable(value: string): boolean {
  return !isAbsolute(value) && !/^[A-Za-z]:/.test(value) && !value.split(/[\\/]/).includes("..") && !value.includes("{");
}

interface Place {
  label: string;
  /** The entry's position in a list, for a value the sentence does not quote. */
  position?: number;
  /** !367 367-S2-1: false for a configuration above the audit target, whose values and keys are never quoted. */
  quote: boolean;
}

/** The setting, and the client's value when it may be quoted, else the value's position in its list. */
function subject(place: Place, value: string): string {
  if (place.quote && quotable(value)) return `${place.label} ${quotedHead(value)}`;
  return place.position === undefined ? place.label : `${place.label} (entry ${place.position})`;
}

function refuse(place: Place, value: string, why: string): never {
  throw new KnipConfigRefusal(`the knip setting ${subject(place, value)} ${why}, ${ADVICE}`);
}

function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || !(rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel));
}

interface Context {
  glob: KnipOwnGlob;
  /** knip's cwd: relative spellings are read from here. */
  runDir: string;
  /** The folder every read must stay in: as given, and as the operating system resolves it. */
  boundary: string;
  physicalBoundary: string;
  /** Whether a refusal may quote the configuration's values and keys (false above the audit target). */
  quote: boolean;
}

/** Whether a path knip reads from (relative to its cwd, or absolute) stays inside the boundary, through any link. */
function contained(ctx: Pick<Context, "runDir" | "boundary" | "physicalBoundary">, path: string): boolean {
  const absolute = resolve(ctx.runDir, path);
  if (!isInside(ctx.boundary, absolute) && !isInside(ctx.physicalBoundary, absolute)) return false;
  // The deepest part that exists decides where the rest would be read from; a missing tail adds nothing.
  let existing = absolute;
  while (!existsSync(existing) && dirname(existing) !== existing) existing = dirname(existing);
  try {
    return isInside(ctx.physicalBoundary, realpathSync.native(existing));
  } catch {
    return false;
  }
}

const unescaped = (pattern: string): string => pattern.replace(/\\(.)/g, "$1");

/**
 * Every spelling knip's fast-glob makes of `pattern` (relative to knip's cwd, or absolute) is read from its task's static
 * base, so the pattern is contained exactly when every base is. The pattern is also read with its escapes removed: a
 * reading that leaves is refused even if fast-glob would treat the escape as a literal (MEASURED: real knip read nothing
 * for "\.\./knip-sibling/**", which is therefore refused more cautiously than knip reads it).
 */
function checkSpellings(ctx: Context, place: Place, value: string, pattern: string): void {
  for (const candidate of new Set([pattern, unescaped(pattern)])) {
    // braces skips U+00A0 and U+FEFF while parsing, so "1.<U+00A0>.9" inside a brace is a range to it. A range is the one
    // brace expansion the spelling bound does not count, and only a "{" can open one.
    const plain = candidate.replace(/[\u00a0\ufeff]/g, "");
    const firstBrace = plain.indexOf("{");
    if (firstBrace >= 0 && plain.indexOf("..", firstBrace) >= 0) refuse(place, value, BRACE_PARENT);
    if (braceSpellingBound(candidate) > MAX_PATTERN_SPELLINGS) {
      throw new KnipConfigRefusal(`the knip setting ${subject(place, value)} can expand to more than ${MAX_PATTERN_SPELLINGS} spellings, the most this scan checks, so the dead-code pass was not run; use fewer or shorter brace lists in ${WHERE}`);
    }
    let tasks: Array<{ base: string; patterns: string[] }> | undefined;
    try {
      tasks = ctx.glob.generateTasks([candidate], { cwd: ctx.runDir, dot: true });
    } catch {
      tasks = undefined;
    }
    if (!tasks) refuse(place, value, "could not be checked against the dead-code engine's own pattern handling");
    for (const task of tasks!) if (!contained(ctx, task.base)) refuse(place, value, OUTSIDE);
  }
}

function checkGlob(ctx: Context, place: Place, pattern: string, workspaceDir: string): void {
  // A negated entry is passed to fast-glob as an ignore pattern: it removes files and reads nothing (glob-core.js).
  if (pattern.startsWith("!")) return;
  const written = ctx.glob.removeProductionSuffix(pattern);
  if (written.length > MAX_ENTRY_LENGTH) refuse(place, pattern, `is ${written.length} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies`);
  checkSpellings(ctx, place, pattern, isAbsolute(written) ? written : ctx.glob.prependDirToPattern(workspaceDir, written));
}

/** A setting's place in the configuration: `project`, `vite.config`, `workspaces["apps/*"].entry`. */
function labelOf(ctx: Context, workspace: string | undefined, key: string): string {
  if (workspace === undefined) return key;
  if (!ctx.quote) return `workspaces[a key].${key}`;
  return `workspaces[${quotable(workspace) ? quotedHead(workspace, 40) : 'a key holding "..", "{" or an absolute path'}].${key}`;
}

function eachEntry(value: unknown, visit: (entry: string, position?: number) => void): void {
  // A value of another type is knip's own schema error, which ends its run as on main.
  if (typeof value === "string") visit(value);
  else if (Array.isArray(value)) value.forEach((entry, index) => typeof entry === "string" && visit(entry, index + 1));
}

function checkGlobs(ctx: Context, label: string, value: unknown, workspaceDirs: readonly string[]): void {
  eachEntry(value, (entry, position) => {
    for (const dir of workspaceDirs) checkGlob(ctx, { label, position, quote: ctx.quote }, entry, dir);
  });
}

// ProjectPrincipal.addPaths: each prefix is toAbsolute(prefix, workspace folder), a plain path with at most one "*", which
// TypeScript substitutes and never globs.
function checkPaths(ctx: Context, label: string, value: unknown, workspaceDirs: readonly string[]): void {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return;
  for (const prefixes of Object.values(value as Record<string, unknown>)) {
    eachEntry(prefixes, (prefix, position) => {
      const place = { label, position, quote: ctx.quote };
      if (prefix.length > MAX_ENTRY_LENGTH) refuse(place, prefix, `is ${prefix.length} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies`);
      for (const dir of workspaceDirs) {
        if (!contained(ctx, isAbsolute(prefix) ? prefix : posix.join(dir, prefix))) refuse(place, prefix, "leads outside the project");
      }
    });
  }
}

// normalizePluginConfig (dist/util/plugin.js): a boolean switches the plugin; a string or list is its config files; an
// object carries config, entry and project.
function checkPlugin(ctx: Context, label: string, value: unknown, workspaceDirs: readonly string[]): void {
  if (typeof value === "boolean") return;
  if (typeof value === "string" || Array.isArray(value)) {
    checkGlobs(ctx, `${label}.config`, value, workspaceDirs);
    return;
  }
  if (typeof value !== "object" || value === null) return;
  for (const key of ["config", "entry", "project"]) checkGlobs(ctx, `${label}.${key}`, (value as Record<string, unknown>)[key], workspaceDirs);
}

function checkWorkspaceConfig(ctx: Context, config: Record<string, unknown>, workspace: string | undefined, workspaceDirs: readonly string[]): void {
  for (const [key, value] of Object.entries(config)) {
    if (key === "entry" || key === "project") checkGlobs(ctx, labelOf(ctx, workspace, key), value, workspaceDirs);
    else if (key === "paths") checkPaths(ctx, labelOf(ctx, workspace, key), value, workspaceDirs);
    else if (ctx.glob.pluginNames.includes(key)) checkPlugin(ctx, labelOf(ctx, workspace, key), value, workspaceDirs);
  }
}

/**
 * The folders a `workspaces` key can stand for, relative to knip's cwd. knip globs a key holding "*" (_dirGlob), globs
 * every key again as join(key, "package.json") (mapWorkspaces), and joins a literal one to its cwd; all three readings
 * are checked. A folder it matches is at least as deep as each spelling with its "**" segments (which may match nothing)
 * left out, and keeping a "*" segment as a name makes knip's own posix join let a "../" in a workspace entry climb only
 * as far as the shallowest real match could (367-R1-2: "apps/*" with "../../scripts/seed.ts" stays inside).
 */
function workspaceDirsOf(ctx: Context, key: string): string[] {
  if (key === ".") return [""];
  const place = { label: "workspaces", quote: ctx.quote };
  if (key.length > MAX_ENTRY_LENGTH) refuse(place, key, `is ${key.length} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies`);
  checkSpellings(ctx, place, key, key);
  checkSpellings(ctx, place, key, posix.join(key, "package.json"));
  if (!contained(ctx, key)) refuse(place, key, "leads outside the project");
  const spellings = ctx.glob.generateTasks([key], { cwd: ctx.runDir, dot: true }).flatMap((task) => task.patterns);
  return [...new Set(spellings.map((spelling) => spelling.split("/").filter((segment) => segment !== "**").join("/")))];
}

function physicalOf(boundary: string): string {
  try {
    return realpathSync.native(boundary);
  } catch {
    // An unresolvable boundary is knip's own failure to report; the written form still bounds the check.
    return resolve(boundary);
  }
}

/**
 * Throws a KnipConfigRefusal naming the first setting that would make knip, run from `runDir`, read or load outside
 * `boundary` (the audit target, or the graph root knip runs from when that is an ancestor of the target). `config` is
 * the configuration knip will see: package.json#knip under the configuration file. `quote` is false for a configuration
 * that lies above the audit target: its sentence then names settings only, never a value or a key (367-S2-1).
 */
const UNCHECKED_CHILD_REFUSAL = "the project's executable knip configuration resolved to a setting this scan does not apply, so the dead-code pass was not run; check the location-bearing settings it returns";

/** The refusal for a run whose workspace folders were not all confirmed. It names no cause and no client folder. */
export const UNCONFIRMED_WORKSPACES_REFUSAL = "the folders the dead-code engine takes as this project's workspaces could not all be confirmed to lie inside the project, so the dead-code pass was not run; check the workspace declarations in the project's package manager files and knip configuration";

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * GitLab #2349, 373-S1-2: a refusal the wrapper of an executable configuration reports from inside the knip child, whose
 * file the client's configuration code shares and can rewrite. It reaches the client only when it is a sentence this
 * module builds with `quote: false`, so it holds no client value or key, only this module's words, a known plugin name
 * and numbers. Anything else is replaced by a fixed sentence.
 */
export function childRefusalSentence(text: unknown): string {
  const glob = knipOwnGlob();
  if (typeof text !== "string" || !glob) return UNCHECKED_CHILD_REFUSAL;
  const plugin = `(?:${glob.pluginNames.map(escapeRegExp).join("|")})`;
  const setting = `(?:entry|project|paths|${plugin}\\.(?:config|entry|project))`;
  const label = `(?:workspaces|${setting}|workspaces\\[a key\\]\\.${setting})`;
  const position = "(?: \\(entry \\d{1,6}\\))?";
  const why = [OUTSIDE, "leads outside the project", BRACE_PARENT, "could not be checked against the dead-code engine's own pattern handling"].map(escapeRegExp).join("|");
  const shapes = [
    `the knip setting ${label}${position} (?:${why}|is \\d{1,7} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies), ${escapeRegExp(ADVICE)}`,
    `the knip setting ${label}${position} can expand to more than \\d{1,7} spellings, the most this scan checks, so the dead-code pass was not run; use fewer or shorter brace lists in ${escapeRegExp(WHERE)}`,
    escapeRegExp("the project's knip configuration could not be checked against the dead-code engine's own pattern handling, so the dead-code pass was not run"),
    escapeRegExp(UNCONFIRMED_WORKSPACES_REFUSAL),
  ];
  return new RegExp(`^(?:${shapes.join("|")})$`).test(text) ? text : UNCHECKED_CHILD_REFUSAL;
}

/** The setting names a child's verdict may report as not applied: only the ones Harvey writes over (373-S1-2). */
export function childNotApplied(names: unknown): string[] {
  return Array.isArray(names) ? names.filter((name): name is string => typeof name === "string" && Object.hasOwn(KNIP_HARVEY_VALUES, name)) : [];
}

export function refuseUnusableKnipSettings(config: Record<string, unknown>, runDir: string, boundary: string = runDir, options: { quote?: boolean } = {}): void {
  const glob = knipOwnGlob();
  if (!glob) {
    throw new KnipConfigRefusal("the project's knip configuration could not be checked against the dead-code engine's own pattern handling, so the dead-code pass was not run");
  }
  const ctx: Context = { glob, runDir: resolve(runDir), boundary: resolve(boundary), physicalBoundary: physicalOf(boundary), quote: options.quote ?? true };
  checkWorkspaceConfig(ctx, config, undefined, [""]);
  const workspaces = config.workspaces;
  if (typeof workspaces !== "object" || workspaces === null || Array.isArray(workspaces)) return;
  for (const [key, workspaceConfig] of Object.entries(workspaces as Record<string, unknown>)) {
    const dirs = workspaceDirsOf(ctx, key);
    if (typeof workspaceConfig === "object" && workspaceConfig !== null && !Array.isArray(workspaceConfig)) {
      checkWorkspaceConfig(ctx, workspaceConfig as Record<string, unknown>, key, dirs);
    }
  }
}

interface KnipOwnRun {
  createOptions: (options: { cwd: string; args: { config: string } }) => Promise<{ parsedConfig?: Record<string, unknown> }>;
  ConfigurationChief: new (options: object) => { getWorkspaces: () => Promise<unknown>; availableWorkspaceDirs: string[] };
  /** What knip's loader (dist/util/loader.js) evaluates a JavaScript or TypeScript configuration file with. */
  jiti: { import: (path: string, options?: object) => Promise<unknown> };
}

/** The parts of knip that read its options, compute its workspaces and load a configuration file; undefined when that fails. */
function knipOwnRun(): KnipOwnRun | undefined {
  try {
    const knipRequire = createRequire(realpathSync.native(KNIP_PACKAGE_JSON));
    const { createOptions } = knipRequire("./dist/util/create-options.js") as Partial<KnipOwnRun>;
    const { ConfigurationChief } = knipRequire("./dist/ConfigurationChief.js") as Partial<KnipOwnRun>;
    const { jiti } = knipRequire("./dist/util/jiti.js") as Partial<KnipOwnRun>;
    if (typeof createOptions !== "function" || typeof ConfigurationChief !== "function" || typeof jiti?.import !== "function") return undefined;
    return { createOptions, ConfigurationChief, jiti };
  } catch {
    return undefined;
  }
}

/**
 * GitLab #3535: called inside the knip child before any of the project's code, by the first import of the configuration
 * Harvey hands knip. From then on each module is judged by the real path of the file the loader resolved to: one that
 * lies in none of `allowed` (real paths of folders or files) is not run, and `onOutsideLoad` is told. There are two
 * places: Node's resolve hook, which require(), import() and require.resolve() all pass before any loader the project
 * installs, and node:vm, where jiti evaluates what it transpiles, naming the file. JSON is data and is not judged. A
 * path that resolves to no file is refused by neither, so the loader's own error stands.
 */
export function judgeModuleLoads(allowed: readonly string[], onOutsideLoad: () => void): void {
  const judge = (file: string): void => {
    if (!isAbsolute(file) || file.endsWith(".json")) return;
    let real: string | undefined;
    try {
      real = realpathSync.native(file);
    } catch {
      // Not confirmed.
    }
    if (real !== undefined && allowed.some((place) => isInside(place, real))) return;
    onOutsideLoad();
    throw new Error("Harvey did not load a module that was not confirmed to lie inside the project");
  };
  const run = vm.runInThisContext;
  vm.runInThisContext = (code, options) => {
    const file = typeof options === "string" ? options : options?.filename;
    if (file !== undefined) judge(file.startsWith("file:") ? fileURLToPath(file) : file);
    return run(code, options);
  };
  registerHooks({
    resolve: (specifier, context, nextResolve) => {
      const resolved = nextResolve(specifier, context);
      if (resolved.url.startsWith("file:")) judge(fileURLToPath(resolved.url));
      return resolved;
    },
  });
}

/**
 * GitLab #3535: called inside the knip child by the configuration Harvey hands knip, before knip reads a workspace. The
 * workspace folders are the ones knip's own code computes from `config` (its `workspaces` and `ignoreWorkspaces`) and the
 * package manager's declarations, so no second reading of those rules is kept here. Each must resolve inside `boundary`
 * (a real path), or the run is refused; what a configuration file loads is judgeModuleLoads' part. When knip's code
 * throws while computing the folders, `onUnjudged` is told and knip's loader is left with nothing it may load: knip stops
 * at the same step with its own message, and the caller refuses a run that did not stop. `configPath` is the static part
 * of the configuration, which knip's option reader needs.
 */
export async function keepKnipInside(
  config: Record<string, unknown>,
  configPath: string,
  boundary: string,
  onUnjudged: () => void,
): Promise<void> {
  const knip = knipOwnRun();
  if (!knip) throw new KnipConfigRefusal(UNCONFIRMED_WORKSPACES_REFUSAL);
  const inside = (path: string): boolean => {
    try {
      return isInside(boundary, realpathSync.native(path));
    } catch {
      return false;
    }
  };
  let confirmed = false;
  const load = knip.jiti.import.bind(knip.jiti);
  knip.jiti.import = async (path, options) => {
    if (confirmed) return load(path, options);
    throw new Error("Harvey did not load a configuration file before the project's workspace folders were confirmed");
  };
  let folders: string[];
  try {
    const options = await knip.createOptions({ cwd: process.cwd(), args: { config: configPath } });
    const chief = new knip.ConfigurationChief({ ...options, parsedConfig: { ...options.parsedConfig, workspaces: config.workspaces, ignoreWorkspaces: config.ignoreWorkspaces } });
    await chief.getWorkspaces();
    folders = [process.cwd(), ...chief.availableWorkspaceDirs];
  } catch {
    onUnjudged();
    return;
  }
  if (!folders.every(inside)) throw new KnipConfigRefusal(UNCONFIRMED_WORKSPACES_REFUSAL);
  confirmed = true;
}

/**
 * Throws when knip's report names a file outside `boundary`, as written or through a link. The settings check keeps knip
 * inside the project; this keeps anything it read from outside by a route that check did not foresee out of the
 * deliverable. The file is not named: its path is the operator's, not the client's.
 */
export function refuseKnipReportOutside(report: { files: readonly string[]; issues: ReadonlyArray<{ file: string }> }, runDir: string, boundary: string = runDir): void {
  const ctx = { runDir: resolve(runDir), boundary: resolve(boundary), physicalBoundary: physicalOf(boundary) };
  if ([...report.files, ...report.issues.map((issue) => issue.file)].some((name) => !contained(ctx, name))) {
    throw new KnipConfigRefusal("the knip dead-code engine reported a file outside the project, so its result was not used and the dead-code pass is not assessed");
  }
}

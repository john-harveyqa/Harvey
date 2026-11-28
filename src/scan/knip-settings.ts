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
// `paths` prefixes become TypeScript path mappings (ProjectPrincipal.addPaths, toAbsolute); a `workspaces` key names a
// folder (joined to the cwd) or, holding "*", a folder glob (_dirGlob). Every other key only subtracts files or issues, or
// chooses which issue types are reported, and is honoured as on main. `treatConfigHintsAsErrors` makes knip exit 1 despite
// --no-exit-code whenever it has a configuration hint (dist/cli.js), which on main sent the scan to the reduced retry tier
// with the client's settings dropped, so Harvey writes its own value and names the setting (M5-CONFIG-00).
//
// A location-bearing setting is checked as knip itself will read it: its own prependDirToPattern and the fast-glob copy
// it loads, after a length and spelling bound that holds before anything is expanded (GitLab !363's lessons: a model of
// brace expansion was bypassed with quote marks, and an undercounting bound let the expansion exhaust memory). A setting
// that would leave the project is refused, and M5 is then not assessed for that knip run, with the sentence naming it.
// This module imports nothing of Harvey's but the spelling bound, because a client's executable configuration is checked
// inside the knip child, after it resolves (src/cli/quality-scan.ts, execKnip).

import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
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
  generateTasks: (patterns: string[], options: { cwd: string; dot: boolean }) => Array<{ patterns: string[] }>;
  pluginNames: readonly string[];
}

/** knip's own pattern helpers, fast-glob copy and plugin list, from Harvey's installed knip; undefined when that fails. */
function knipOwnGlob(): KnipOwnGlob | undefined {
  try {
    const knipRequire = createRequire(realpathSync(KNIP_PACKAGE_JSON));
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

function quotedHead(value: unknown, limit = 60): string {
  const quoted = JSON.stringify(value) ?? String(value);
  return quoted.length <= limit ? quoted : `${quoted.slice(0, limit - 4)}..."`;
}

/** A setting's place in the configuration, as the client wrote it: `project`, `vite.config`, `workspaces["apps/*"].entry`. */
function labelOf(workspace: string | undefined, key: string): string {
  return workspace === undefined ? key : `workspaces[${quotedHead(workspace, 40)}].${key}`;
}

function refuse(label: string, value: string, why: string): never {
  throw new KnipConfigRefusal(`the knip setting ${label} ${quotedHead(value)} ${why}, so the dead-code pass was not run; write it inside the project, or remove it, in ${WHERE}`);
}

const OUTSIDE = "reaches outside the scanned folder once the dead-code engine expands it";

function insideOf(roots: readonly string[], path: string): boolean {
  return roots.some((root) => {
    const inside = relative(root, path);
    return inside === "" || !(inside === ".." || inside.startsWith(`..${sep}`) || isAbsolute(inside));
  });
}

interface Context {
  glob: KnipOwnGlob;
  /** The knip run's folder, as written and as the operating system resolves it (knip's cwd is the latter). */
  roots: readonly string[];
}

/**
 * One glob entry, at the workspace folder knip prefixes it with: "" for the root, the key for a literal workspace key, and
 * undefined for a glob key, whose folders are only known to knip (a ".." is then refused outright).
 */
function checkGlob(ctx: Context, label: string, pattern: string, workspaceDir: string | undefined): void {
  // A negated entry is passed to fast-glob as an ignore pattern: it removes files and reads nothing.
  if (pattern.startsWith("!")) return;
  const written = ctx.glob.removeProductionSuffix(pattern);
  if (written.length > MAX_ENTRY_LENGTH) refuse(label, pattern, `is ${written.length} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies`);
  if (written.includes("\\")) refuse(label, pattern, "holds a backslash, which this scan does not apply");
  if (isAbsolute(written) && !insideOf(ctx.roots, written)) refuse(label, pattern, "is an absolute path outside the project, which this scan does not apply");
  const joined = isAbsolute(written) || workspaceDir === undefined ? written : ctx.glob.prependDirToPattern(workspaceDir, written);
  // braces skips U+00A0 and U+FEFF while parsing, so "1.<U+00A0>.9" inside a brace is a range to it. A ".." that knip's
  // own join resolves inside the project ("src/../lib/**") is gone from `joined`; every other one is refused.
  if (joined.replace(/[\u00a0\ufeff]/g, "").includes("..")) refuse(label, pattern, 'holds "..", which this scan does not apply');
  if (braceSpellingBound(joined) > MAX_PATTERN_SPELLINGS) {
    throw new KnipConfigRefusal(`the knip setting ${label} ${quotedHead(pattern)} can expand to more than ${MAX_PATTERN_SPELLINGS} spellings, the most this scan checks, so the dead-code pass was not run; use fewer or shorter brace lists in ${WHERE}`);
  }
  let spellings: string[] | undefined;
  try {
    spellings = ctx.glob.generateTasks([joined], { cwd: ctx.roots[0]!, dot: true }).flatMap((task) => task.patterns);
  } catch {
    spellings = undefined;
  }
  if (!spellings) refuse(label, pattern, "could not be checked against the dead-code engine's own pattern handling");
  for (const spelling of spellings!) {
    if (isAbsolute(spelling) ? !insideOf(ctx.roots, spelling) : spelling.split("/").includes("..")) refuse(label, pattern, OUTSIDE);
  }
}

function checkGlobs(ctx: Context, label: string, value: unknown, workspaceDir: string | undefined): void {
  // A value of another type is knip's own schema error, which ends its run as on main.
  for (const pattern of typeof value === "string" ? [value] : Array.isArray(value) ? value : []) {
    if (typeof pattern === "string") checkGlob(ctx, label, pattern, workspaceDir);
  }
}

// ProjectPrincipal.addPaths: each prefix is toAbsolute(prefix, workspace folder), a plain path with at most one "*".
function checkPaths(ctx: Context, label: string, value: unknown, workspaceDir: string | undefined): void {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return;
  for (const prefixes of Object.values(value as Record<string, unknown>)) {
    if (!Array.isArray(prefixes)) continue;
    for (const prefix of prefixes) {
      if (typeof prefix !== "string") continue;
      if (prefix.length > MAX_ENTRY_LENGTH) refuse(label, prefix, `is ${prefix.length} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies`);
      if (isAbsolute(prefix)) {
        if (!insideOf(ctx.roots, prefix)) refuse(label, prefix, "is an absolute path outside the project, which this scan does not apply");
        continue;
      }
      const joined = workspaceDir === undefined ? prefix : posix.join(workspaceDir, prefix);
      if (workspaceDir === undefined ? prefix.includes("..") : joined === ".." || joined.startsWith("../")) refuse(label, prefix, OUTSIDE);
    }
  }
}

// normalizePluginConfig (dist/util/plugin.js): a boolean switches the plugin; a string or list is its config files; an
// object carries config, entry and project.
function checkPlugin(ctx: Context, label: string, value: unknown, workspaceDir: string | undefined): void {
  if (typeof value === "boolean") return;
  if (typeof value === "string" || Array.isArray(value)) {
    checkGlobs(ctx, `${label}.config`, value, workspaceDir);
    return;
  }
  if (typeof value !== "object" || value === null) return;
  for (const key of ["config", "entry", "project"]) checkGlobs(ctx, `${label}.${key}`, (value as Record<string, unknown>)[key], workspaceDir);
}

function checkWorkspaceConfig(ctx: Context, config: Record<string, unknown>, workspace: string | undefined, workspaceDir: string | undefined): void {
  for (const [key, value] of Object.entries(config)) {
    if (key === "entry" || key === "project") checkGlobs(ctx, labelOf(workspace, key), value, workspaceDir);
    else if (key === "paths") checkPaths(ctx, labelOf(workspace, key), value, workspaceDir);
    else if (ctx.glob.pluginNames.includes(key)) checkPlugin(ctx, labelOf(workspace, key), value, workspaceDir);
  }
}

// ConfigurationChief.getAdditionalWorkspaceNames: a key holding "*" is globbed for folders from the cwd, any other key is
// joined to it; mapWorkspaces then reads each folder's package.json.
function checkWorkspaceKey(ctx: Context, key: string): string | undefined {
  if (key === ".") return "";
  const label = "workspaces";
  if (key.includes("*")) {
    // _dirGlob globs the key as written, so it is checked as written: any ".." is refused.
    checkGlob(ctx, label, key, undefined);
    return undefined;
  }
  if (key.length > MAX_ENTRY_LENGTH) refuse(label, key, `is ${key.length} characters long, over the ${MAX_ENTRY_LENGTH}-character limit this scan applies`);
  if (isAbsolute(key)) refuse(label, key, "is an absolute path, which this scan does not apply");
  const joined = posix.normalize(key);
  if (joined === ".." || joined.startsWith("../")) refuse(label, key, OUTSIDE);
  return joined;
}

/**
 * Throws a KnipConfigRefusal naming the first setting that would make knip, run from `root`, read or load outside it.
 * `config` is the configuration knip will see: package.json#knip under the configuration file.
 */
export function refuseUnusableKnipSettings(config: Record<string, unknown>, root: string): void {
  const glob = knipOwnGlob();
  if (!glob) {
    throw new KnipConfigRefusal(`the project's knip configuration could not be checked against the dead-code engine's own pattern handling, so the dead-code pass was not run`);
  }
  let physical = root;
  try {
    physical = realpathSync(root);
  } catch {
    // An unresolvable root is knip's own failure to report; the written form still bounds the check.
  }
  const ctx: Context = { glob, roots: [...new Set([physical, resolve(root)])] };
  checkWorkspaceConfig(ctx, config, undefined, "");
  const workspaces = config.workspaces;
  if (typeof workspaces !== "object" || workspaces === null || Array.isArray(workspaces)) return;
  for (const [key, workspaceConfig] of Object.entries(workspaces as Record<string, unknown>)) {
    const workspaceDir = checkWorkspaceKey(ctx, key);
    if (typeof workspaceConfig === "object" && workspaceConfig !== null && !Array.isArray(workspaceConfig)) {
      checkWorkspaceConfig(ctx, workspaceConfig as Record<string, unknown>, key, workspaceDir);
    }
  }
}

/**
 * Throws when knip's report names a file outside `root`, the folder it ran in. The settings check keeps knip inside the
 * project; this keeps anything it read from outside by a route that check did not foresee out of the deliverable. The
 * file is not named: its path is the operator's, not the client's.
 */
export function refuseKnipReportOutside(report: { files: readonly string[]; issues: ReadonlyArray<{ file: string }> }, root: string): void {
  if ([...report.files, ...report.issues.map((issue) => issue.file)].some((name) => !insideOf([root], resolve(root, name)))) {
    throw new KnipConfigRefusal("the knip dead-code engine reported a file outside the scanned folder, so its result was not used and the dead-code pass is not assessed");
  }
}

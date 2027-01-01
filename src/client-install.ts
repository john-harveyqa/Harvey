// GitLab #2449 (operator rulings 2026-12-02 and 2026-12-03, option B): an install Harvey runs for the client's checkout
// (M8's Stryker install, the M2 stand-ups' npm install) runs, where this host has a sandbox, inside the client-code
// sandbox (src/client-sandbox.ts) with the registry network, and writes only into a throwaway copy of the checkout that
// Harvey made for that step: never the checkout's own node_modules, and never a store shared between runs (the package
// manager's cache is in the run's HOME, deleted with it). The steps after the install read the packages from that copy.
// Where the host has no sandbox, each caller installs as before, in the checkout, and says so. The corpus package
// manager installs into a clone Harvey made already; it is sandboxed at its own spawn (src/corpus-package-manager.ts).
//
// 438-R1-1, 438-R2-1, 438-R3-1, 438-R4-1, 438-S4-1, 438-R5-1: the copy is of the target's install root, never above its
// checkout or above what the operator named: the client checkout named with `--checkout-root` when one was, otherwise the
// audit target itself. The install root is the workspace root that governs the target (its package.json `workspaces` or
// pnpm-workspace.yaml `packages` name the target's folder), so a workspace member installs against its root's lockfile and
// sibling packages; otherwise the target folder alone. Nothing is installed when the governing root lies above what the
// operator named, or when the target has no lockfile of its own and a folder above it in the checkout holds one that
// does not govern it. The install and the target's later steps run in the matching subfolder of the copy. GitLab #2535: a
// refusal names a folder only inside what the operator named; a folder above it is named by `..` segments from the
// target (src/scan/ignore-above-target.ts holds the same rule for M4).
import { existsSync, lstatSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { toolDeadlineMs } from "./child-deadline.js";
import { clientChildEnv } from "./client-child-env.js";
import { leftoverNote } from "./client-run-group.js";
import { ownedRunSync } from "./client-run-sync.js";
import { type ClientSandbox, realOrSelf, sandboxedClientRun } from "./client-sandbox.js";
import { readEntriesLstatSafe } from "./fs-walk.js";
import { findOnPath, makeRunFolder, runFolderIntact } from "./mutation-sandbox.js";
import { heldCredentials, redactConfiguredSecrets, redactSecretsThen } from "./secret-redact.js";
import { copyFilteredSourceTree, SourceCopyError, type FolderLinkReplacement } from "./source-copy.js";
import { homeAsTilde, relativizeRunPaths } from "./terminal-text.js";
import ts from "typescript";
import { readWorkspaceYaml } from "./client-workspace-yaml.js";

/**
 * Said beside every result a sandboxed install's failure produced, client-facing. The security review of !438 measured
 * what the registry network reaches: TCP port 443 on any host, this machine's and its local network's included, and every
 * name the system resolver answers, which includes services this machine's local network advertises (Bonjour). GitLab #4049:
 * the security review of !455 measured a process an install left reading a file written into the copy later and reaching
 * port 443; installInRunCopy ends such a process, unless it moved to a process group of its own.
 */
export const INSTALL_SANDBOX_NOTE = "The install ran inside Harvey's client-code sandbox, in a throwaway copy of the checkout's install root (the workspace root that governs the target, or the target folder alone), never of anything above the checkout. On the network it could connect to port 443 on any host, on the internet, on the auditing machine itself and on its local network, and could look up any name through the system resolver, which also lists the services the local network advertises; nothing else. It read only the copy and named toolchain folders and wrote only the copy and a folder made for the run. Harvey ends the processes the install leaves in its process group before anything else runs in the copy; a process that moved to a process group of its own is not found or ended, and keeps that network access and its access to the copy. It did not see the auditing machine's own npm configuration, so a private registry is reached only with a credential file the engagement supplies (HARVEY_CLIENT_INSTALL_NPMRC), which the install's own scripts can read; HARVEY_CLIENT_SANDBOX=unavailable runs the install with no sandbox, in the checkout itself.";

/** Harvey did not make the copy an install needs; the message, client-facing, names the cause. */
export class InstallCopyError extends Error {}

const NOT_COPIED = new Set(["node_modules", ".git"]);
const LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"];

const unreadPattern = (pattern: string, where: string): InstallCopyError => new InstallCopyError(`${pattern} in ${where} is in a form Harvey does not read, so whether it includes the target is unknown and the install was not run`);

/**
 * The workspace patterns `dir` declares: its package.json `workspaces` (a list, or `{ packages }`) and pnpm-workspace.yaml
 * `packages`. A pnpm-workspace.yaml that is YAML and was refused all the same (GitLab#3801) throws InstallCopyError naming
 * `where`, as a pattern in a form Harvey does not read does: what it lists is unknown.
 */
function workspacePatterns(dir: string, where: string): string[] {
  const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : []);
  const patterns: string[] = [];
  try {
    const workspaces = (JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { workspaces?: unknown }).workspaces;
    patterns.push(...strings(workspaces), ...strings((workspaces as { packages?: unknown } | undefined)?.packages));
  } catch {
    // No manifest, or not JSON: it declares nothing.
  }
  let declaration: string;
  try {
    declaration = readFileSync(join(dir, "pnpm-workspace.yaml"), "utf8");
  } catch {
    return patterns;
  }
  const declared = readWorkspaceYaml(declaration, ["packages"]);
  // One that is not YAML declares nothing.
  if (declared.refused === "syntax") return patterns;
  if (declared.refused) throw unreadPattern("a workspace pattern", where);
  return patterns.concat(strings(declared.entries?.packages));
}

/**
 * Whether `patterns` include the folder `path` (relative, `/`-separated): `*` one name, `**` any depth, `?` one character,
 * `{a,b}` either alternative (not nested), a leading `!` excluding. A pattern in any other shape (a character class, a
 * nested brace) throws InstallCopyError naming `where`, and quoting the pattern only when `quote` (the folder is inside
 * what the operator named, so the pattern spells no name from above it, GitLab #2535): whether it includes the target is
 * unknown, so nothing is installed rather than installing the target alone, unlocked (438-R3-1).
 */
function workspaceIncludes(patterns: readonly string[], path: string, where: string, quote: boolean): boolean {
  const matches = (pattern: string): boolean => {
    const clean = pattern.replace(/^\.\//, "").replace(/\/+$/, "");
    if (/[[\]]|\{[^}]*\{/.test(clean) || (clean.match(/[{}]/g) ?? []).length % 2 !== 0) {
      throw unreadPattern(quote ? `the workspace pattern "${pattern}"` : "a workspace pattern", where);
    }
    const part = (text: string): string => text.replace(/[.+^$()|\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]").replace(/\{([^}]*)\}/g, (_all, list: string) => `(?:${list.split(",").join("|")})`);
    const source = clean.split("/").map((segment) => (segment === "**" ? ".*" : part(segment))).join("/");
    return new RegExp(`^${source.replace(/\/\.\*$/, "(/.*)?").replace(/^\.\*\//, "(.*/)?")}$`).test(path);
  };
  return patterns.some((pattern) => !pattern.startsWith("!") && matches(pattern)) && !patterns.some((pattern) => pattern.startsWith("!") && matches(pattern.slice(1)));
}

// The vitest files that make a folder a workspace root for M8 (src/cli/mutation-scan.ts hasVitestWorkspaceConfig).
const VITEST_WORKSPACE_FILES = ["vitest.workspace.ts", "vitest.workspace.js", "vitest.workspace.mjs", "vitest.workspace.cjs", "vitest.workspace.json"];
const VITEST_CONFIG_FILES = ["vitest.config.ts", "vitest.config.js", "vitest.config.mjs", "vitest.config.cjs", "vite.config.ts", "vite.config.js", "vite.config.mjs"];
const PROJECT_CONFIG = /(^|\/)(vitest|vite)\.(config|workspace)\.[cm]?[jt]s$|(^|\/)vitest\.workspace\.json$/;

/**
 * 455-R1-1: the folders a vitest workspace or projects list in `dir` names, read from the file's syntax, never run: the
 * array a vitest.workspace file exports by default, and `test.projects` or `test.workspace` of the object a vitest or vite
 * config exports by default, each through a `defineWorkspace`, `defineConfig` or `defineProject` call. An entry naming a
 * project's config file stands for that file's folder. `unknown` when such a list, or the export holding one, is in any
 * other shape (an inline project object, a spread, a variable, a function): whether it names a folder is then unknown.
 */
function vitestWorkspacePatterns(dir: string): { patterns: string[]; unknown: boolean } {
  const patterns: string[] = [];
  let unknown = false;
  const take = (list: ts.Expression | undefined): void => {
    if (list === undefined || !ts.isArrayLiteralExpression(list)) {
      unknown = true;
      return;
    }
    for (const element of list.elements) {
      if (!ts.isStringLiteral(element) && !ts.isNoSubstitutionTemplateLiteral(element)) unknown = true;
      else patterns.push(PROJECT_CONFIG.test(element.text) ? posix(dirname(element.text)) : element.text);
    }
  };
  const unwrap = (node: ts.Expression): ts.Expression => {
    let at = node;
    for (;;) {
      if (ts.isParenthesizedExpression(at) || ts.isAsExpression(at) || ts.isSatisfiesExpression(at)) at = at.expression;
      else if (ts.isCallExpression(at) && ts.isIdentifier(at.expression) && /^define(Workspace|Config|Project)$/.test(at.expression.text) && at.arguments.length === 1) at = at.arguments[0]!;
      else return at;
    }
  };
  const defaultExport = (path: string): ts.Expression | undefined => {
    const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
    for (const statement of source.statements) {
      if (ts.isExportAssignment(statement)) return unwrap(statement.expression);
      if (ts.isExpressionStatement(statement) && ts.isBinaryExpression(statement.expression) && statement.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken && statement.expression.left.getText(source) === "module.exports") return unwrap(statement.expression.right);
    }
    return undefined;
  };
  for (const name of VITEST_WORKSPACE_FILES) {
    const path = join(dir, name);
    if (!existsSync(path)) continue;
    try {
      if (name.endsWith(".json")) {
        const value = JSON.parse(readFileSync(path, "utf8")) as unknown;
        if (Array.isArray(value) && value.every((entry) => typeof entry === "string")) patterns.push(...value.map((entry: string) => (PROJECT_CONFIG.test(entry) ? posix(dirname(entry)) : entry)));
        else unknown = true;
      } else take(defaultExport(path));
    } catch {
      unknown = true;
    }
  }
  for (const name of VITEST_CONFIG_FILES) {
    const path = join(dir, name);
    if (!existsSync(path)) continue;
    try {
      if (!/\b(?:projects|workspace)\s*:/.test(readFileSync(path, "utf8"))) continue;
      const config = defaultExport(path);
      const test = config !== undefined && ts.isObjectLiteralExpression(config) ? config.properties.find((property) => ts.isPropertyAssignment(property) && property.name.getText() === "test") : undefined;
      const options = test !== undefined && ts.isPropertyAssignment(test) ? unwrap(test.initializer) : undefined;
      if (options === undefined || !ts.isObjectLiteralExpression(options)) {
        unknown = true;
        continue;
      }
      for (const property of options.properties) {
        if (ts.isPropertyAssignment(property) && ["projects", "workspace"].includes(property.name.getText())) take(unwrap(property.initializer));
      }
    } catch {
      unknown = true;
    }
  }
  return { patterns, unknown };
}

/**
 * GitLab #2532: whether the workspace patterns of `root` include `dir`, a folder under it: its package.json `workspaces`,
 * pnpm-workspace.yaml `packages` and (455-R1-1) the folders a vitest workspace or projects list names, which is what made
 * the folder a workspace root for M8. When a pattern is in a form Harvey does not read, or a vitest list holds an entry it
 * does not read without running the config, the reason that is unknown. The reason quotes no pattern: `root` lies above
 * the folder the operator named. Only M8's root-scoped run reads the vitest lists; installRoot does not, since a package
 * manager does not take a vitest workspace as its own.
 */
export function workspaceListsFolder(root: string, dir: string): boolean | string {
  const path = posix(relative(realOrSelf(root), realOrSelf(dir)));
  try {
    if (workspaceIncludes(workspacePatterns(root, "the workspace root"), path, "the workspace root", false)) return true;
    const vitest = vitestWorkspacePatterns(root);
    if (workspaceIncludes(vitest.patterns, path, "the workspace root", false)) return true;
    return vitest.unknown ? "one of its vitest workspace or projects entries is not a plain path Harvey reads without running the config, so whether it lists the target is unknown" : false;
  } catch (error) {
    if (error instanceof InstallCopyError) return "one of its workspace patterns is in a form Harvey does not read, so whether it lists the target is unknown";
    throw error;
  }
}

/**
 * The folders the operator named, which bound what an install's copy may take (438-S4-1, 438-R5-1): `target`, the audit
 * target the CLI was given, and `checkoutRoot`, the client checkout that holds it (`--checkout-root`, as quality-scan
 * takes it), or undefined when none was named. Both are required, so a caller that leaves one out fails the type check
 * rather than falling back to a walk bounded by `.git` alone.
 */
export interface InstallBound {
  readonly target: string;
  readonly checkoutRoot: string | undefined;
}

/** The refusal, in quality-scan's words, of a `checkoutRoot` that does not hold `target`; undefined when it does. */
export function checkoutRootProblem(target: string, checkoutRoot: string): string | undefined {
  return holds(realOrSelf(checkoutRoot), realOrSelf(target)) ? undefined : "--checkout-root must be a folder that holds the target";
}

function holds(outer: string, path: string): boolean {
  return path === outer || path.startsWith(`${outer}${sep}`);
}

const posix = (path: string): string => path.split(sep).join("/");

/**
 * `bound` at its real paths, the folder that limits the copy (the checkout root when it holds the target, else the
 * target), and how a refusal names a folder (GitLab #2535): inside the checkout root by its path there, inside the target
 * by its path there, and any other folder by its `..` segments from the target, never by name.
 */
function operatorNames(bound: InstallBound): { outer: string; byCheckoutRoot: boolean; named: (path: string) => boolean; place: (path: string) => string } {
  const target = realOrSelf(bound.target);
  const given = bound.checkoutRoot === undefined ? undefined : realOrSelf(bound.checkoutRoot);
  const checkoutRoot = given !== undefined && holds(given, target) ? given : undefined;
  const place = (path: string): string => {
    if (checkoutRoot !== undefined && holds(checkoutRoot, path)) return path === checkoutRoot ? "the top folder of the checkout" : `the checkout's folder ${posix(relative(checkoutRoot, path))}`;
    if (holds(target, path)) return path === target ? "the target folder" : `the target's folder ${posix(relative(target, path))}`;
    const up = posix(relative(target, path));
    return up.split("/").every((segment) => segment === "..") ? `the folder ${up} from the target` : "a folder outside the target";
  };
  return { outer: checkoutRoot ?? target, byCheckoutRoot: checkoutRoot !== undefined, named: (path) => holds(checkoutRoot ?? target, path), place };
}

/**
 * The folder an install for `dir` copies (438-R2-1, 438-R3-1, 438-R4-1, 438-S4-1, 438-R5-1). The operator-named limit is
 * `bound`'s checkout root when given (it holds the target), otherwise its target; when that limit holds `dir`, nothing
 * above it is copied. The walk goes up to `dir`'s checkout, the first folder at or above it that holds `.git` (a folder
 * or a worktree's or submodule's file), or, with no `.git`, to the limit; with neither, `dir` alone is copied. The
 * nearest folder above `dir` whose workspace patterns include `dir` governs it and is returned, unless it lies above the
 * limit: then InstallCopyError names it by its `..` segments from the target and names `--checkout-root`, since only the
 * operator can say whether it is the client's checkout or another repository the target was unpacked in. With no
 * governing root, `dir` (its real path) is returned when it holds a lockfile of its own or no folder above it in the walk
 * holds one; otherwise npm, pnpm and Yarn would not use that lockfile for a target its workspaces do not list, so an
 * install of the target alone would resolve versions the client never locked, and InstallCopyError says so instead.
 * GitLab #2530: its lockfile also settles which package manager M8's install runs, in the copy or in place.
 */
export function installRoot(dir: string, bound: InstallBound): string {
  const start = realOrSelf(dir);
  const home = realOrSelf(homedir());
  const { outer, byCheckoutRoot, named, place } = operatorNames(bound);
  const limit = holds(outer, start) ? outer : undefined;
  let checkout: string | undefined;
  for (let at = start; !(at === home || home.startsWith(`${at}${sep}`)); at = dirname(at)) {
    if (existsSync(join(at, ".git"))) {
      checkout = at;
      break;
    }
    if (dirname(at) === at) break;
  }
  const top = checkout ?? limit;
  if (top === undefined || top === start) return start;
  const above: string[] = [];
  for (let at = dirname(start); at === top || at.startsWith(`${top}${sep}`); at = dirname(at)) {
    above.push(at);
    if (workspaceIncludes(workspacePatterns(at, place(at)), posix(relative(at, start)), place(at), named(at))) {
      if (limit === undefined || holds(limit, at)) return at;
      // `at` lies above the limit, which holds the target, so place(at) is its `..` segments from the target.
      const fromTarget = place(at).replace(/^the folder (.*) from the target$/, "$1");
      throw new InstallCopyError(`the workspace root that lists the target is ${fromTarget} from the folder named as the audit target, above ${byCheckoutRoot ? "the folder named with --checkout-root" : "that folder"}, so nothing was copied and the install was not run; if that workspace root is the client's checkout, rerun with --checkout-root naming it (${fromTarget} from the target) to install against its lockfile, or, if the target was unpacked inside another repository, move it out of that repository and run again`);
    }
    if (at === top) break;
  }
  if (LOCKFILES.some((name) => existsSync(join(start, name)))) return start;
  for (const at of above) {
    const lockfile = LOCKFILES.find((name) => existsSync(join(at, name)));
    if (lockfile !== undefined) {
      throw new InstallCopyError(`${place(at)} holds ${lockfile}, but its workspaces do not list ${place(start)}, so an install in that folder alone would not use the client's locked versions and was not run; if the target was unpacked inside another repository, move it out of that repository and run again`);
    }
  }
  return start;
}

/**
 * 438-S6-1: how far an install's copy reached. `byCheckoutRoot`: the folder named with `--checkout-root` was the limit,
 * and it holds the copied root. `aboveTarget`: the copied root by its `..` segments from the target when it lies above
 * the target (GitLab #2535), undefined when the copy is of the target or of a folder inside it. `topOfCheckout`: the
 * copied root is the folder named with `--checkout-root` itself.
 */
export interface InstallCopyReach {
  readonly byCheckoutRoot: boolean;
  readonly aboveTarget: string | undefined;
  readonly topOfCheckout: boolean;
}

/**
 * 438-S6-1: the line a run record and stderr carry when `--checkout-root` let the copy take a root above the target, so a
 * reader of the record knows the install saw folders beyond the target and why; undefined otherwise.
 */
export function checkoutRootCopyNote(reach: InstallCopyReach): string | undefined {
  if (!reach.byCheckoutRoot || reach.aboveTarget === undefined) return undefined;
  return `the install copy's limit was the folder named with --checkout-root; copied: the workspace root ${reach.aboveTarget} from the target${reach.topOfCheckout ? ", which is the folder named with --checkout-root" : ""}`;
}

/**
 * Copies the install root of `dir` (installRoot, never above what `bound` names when that holds `dir`) into
 * `destination`, an empty folder Harvey made: every file but node_modules folders and .git, and inside `dir` only what
 * `appInclude` keeps (given a path relative to `dir`). Returns the root, the copy's folder for `dir`, and how far the
 * copy reached (InstallCopyReach). Throws
 * InstallCopyError naming the cause when the root holds a link that leads out of it, a file Harvey may not read, or a
 * lockfile the copy did not get (an install there would resolve an unlocked tree). A root outside what the operator named
 * (M8's root-scoped run, GitLab #2532) has its paths left out of that cause, since they spell folders above the target.
 */
export function copyInstallRoot(dir: string, destination: string, bound: InstallBound, appInclude: (relativePath: string) => boolean = () => true, appFolderLinks?: FolderLinkReplacement): { root: string; appDir: string; reach: InstallCopyReach } {
  return copyRootInto(installRoot(dir, bound), dir, destination, bound, appInclude, "install", appFolderLinks);
}

/**
 * GitLab #2450 (448-R2-3): the folder a step that installs nothing copies (Lighthouse's build and server, the Prisma
 * stand-up's Prisma CLI), by its own rule, not the install's: such a step resolves whatever packages the checkout already
 * installed, exactly as in place, so no lockfile governs it and a lockfile above the target refuses nothing.
 *
 * The walk goes up from `dir` to its checkout (the first folder holding `.git`) or, with none, to the filesystem root,
 * never into the home folder or a folder holding it. The folder copied is:
 *   1. the nearest folder above `dir` whose workspace patterns include it (its workspace root, whose node_modules and
 *      sibling packages it resolves), as for the install;
 *   2. else the nearest folder at or above `dir` whose node_modules holds a package `dir`'s package.json names
 *      (dependencies, devDependencies, peer and optional ones), or, when it names none, whose node_modules holds any
 *      package: where Node resolves its packages from;
 *   3. else `dir` alone (nothing it needs is installed in the walk; it builds in the copy as it would in place).
 * A chosen folder above what `bound` names is refused (InstallCopyError), naming it by its `..` segments from the target
 * and both remedies: `--checkout-root` naming it, or HARVEY_CLIENT_SANDBOX=unavailable to run the step in place.
 */
function buildRoot(dir: string, bound: InstallBound, step: string): string {
  const start = realOrSelf(dir);
  const home = realOrSelf(homedir());
  const { outer, byCheckoutRoot, named, place } = operatorNames(bound);
  const limit = holds(outer, start) ? outer : undefined;
  const walk: string[] = [];
  for (let at = start; !(at === home || home.startsWith(`${at}${sep}`)); at = dirname(at)) {
    walk.push(at);
    if (existsSync(join(at, ".git")) || dirname(at) === at) break;
  }
  const allowed = (at: string): string => {
    if (limit === undefined || holds(limit, at)) return at;
    const fromTarget = place(at).replace(/^the folder (.*) from the target$/, "$1");
    throw new InstallCopyError(`the ${step} resolves its packages from ${fromTarget} from the folder named as the audit target, above ${byCheckoutRoot ? "the folder named with --checkout-root" : "that folder"}, and Harvey copies nothing above it for a sandboxed ${step}, so the ${step} was not run; rerun with --checkout-root naming that folder (${fromTarget} from the target) to copy it, or with HARVEY_CLIENT_SANDBOX=unavailable to run the ${step} with no sandbox, in the checkout itself`);
  };
  for (const at of walk.slice(1)) {
    if (workspaceIncludes(workspacePatterns(at, place(at)), posix(relative(at, start)), place(at), named(at))) return allowed(at);
  }
  const declared = declaredPackages(start);
  const installedHere = (at: string): boolean => {
    const modules = join(at, "node_modules");
    if (declared.length > 0) return declared.some((name) => existsSync(join(modules, name, "package.json")));
    return readEntriesLstatSafe(modules).some((entry) => !entry.name.startsWith("."));
  };
  const found = walk.find((at) => existsSync(join(at, "node_modules")) && installedHere(at));
  return found === undefined ? start : allowed(found);
}

/** The package names `dir`'s package.json declares, of every dependency kind; none when it has no readable manifest. */
function declaredPackages(dir: string): string[] {
  try {
    const manifest = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as Record<string, unknown>;
    const names = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"].flatMap((kind) => {
      const value = manifest[kind];
      return value !== null && typeof value === "object" ? Object.keys(value) : [];
    });
    return [...new Set(names)];
  } catch {
    return [];
  }
}

/**
 * GitLab #2450: copyInstallRoot for a step that installs nothing (buildRoot's choice of folder), its refusals said of
 * `step` ("build", "Prisma CLI"). No lockfile check: the step installs nothing.
 */
export function copyBuildRoot(dir: string, destination: string, bound: InstallBound, step: string, appInclude: (relativePath: string) => boolean = () => true): { root: string; appDir: string; reach: InstallCopyReach } {
  return copyRootInto(buildRoot(dir, bound, step), dir, destination, bound, appInclude, step);
}

/**
 * GitLab #2450 (448-S3-1): whether `dir`, a real path inside `root`, is one of `root`'s workspace packages: a folder holding
 * a package.json, no part of whose path below `root` starts with `.` (so never .git or anything under it), that `root`'s
 * workspace patterns include. A pattern this reading does not parse includes nothing.
 */
export function isWorkspacePackage(root: string, dir: string): boolean {
  const rel = relative(root, dir);
  if (rel === "" || rel.startsWith("..") || rel.split(sep).some((part) => part.startsWith("."))) return false;
  if (!existsSync(join(dir, "package.json"))) return false;
  try {
    return workspaceIncludes(workspacePatterns(root, "the workspace root"), posix(rel), "the workspace root", false);
  } catch (error) {
    if (error instanceof InstallCopyError) return false;
    throw error;
  }
}

function copyRootInto(root: string, dir: string, destination: string, bound: InstallBound, appInclude: (relativePath: string) => boolean, step: string, appFolderLinks?: FolderLinkReplacement): { root: string; appDir: string; reach: InstallCopyReach } {
  const names = operatorNames(bound);
  const quotable = names.named(root);
  const target = realOrSelf(bound.target);
  const reach: InstallCopyReach = {
    byCheckoutRoot: names.byCheckoutRoot && holds(names.outer, root),
    aboveTarget: root !== target && holds(root, target) ? posix(relative(target, root)) : undefined,
    topOfCheckout: names.byCheckoutRoot && root === names.outer,
  };
  const app = relative(root, realOrSelf(dir)).split(sep).join("/");
  const unreadable: string[] = [];
  const include = (path: string): boolean => {
    if (NOT_COPIED.has(path.split("/").pop() ?? "")) return false;
    if (app === "") return appInclude(path);
    if (path === app || path.startsWith(`${app}/`)) return appInclude(path === app ? "" : path.slice(app.length + 1));
    return true;
  };
  // GitLab #4259: only the links inside `dir`, which Stryker walks, named from `dir`.
  const prefix = app === "" ? "" : `${app}/`;
  const folderLinks: FolderLinkReplacement | undefined = appFolderLinks && {
    applies: (path) => path.startsWith(prefix) && appFolderLinks.applies(path.slice(prefix.length)),
    mutates: (path) => path.startsWith(prefix) && appFolderLinks.mutates(path.slice(prefix.length)),
    leftOut: (path, why) => appFolderLinks.leftOut(path.slice(prefix.length), why),
  };
  try {
    copyFilteredSourceTree(root, destination, include, undefined, (path) => unreadable.push(path), undefined, undefined, undefined, undefined, folderLinks);
  } catch (error) {
    if (error instanceof SourceCopyError) throw new InstallCopyError(`the checkout's files could not be copied for the sandboxed ${step}: ${quotable ? error.message : "a link in the workspace root above the target leads out of it, or out of what Harvey copies"}`);
    const code = (error as NodeJS.ErrnoException).code;
    if (typeof code === "string") throw new InstallCopyError(`the checkout's files could not be copied for the sandboxed ${step} (${code} on a file or folder Harvey may not read)`);
    throw error;
  }
  if (unreadable.length > 0) {
    throw new InstallCopyError(`the checkout holds ${unreadable.length} file(s) Harvey may not read${quotable ? ` (the first: ${unreadable[0]})` : ""}, so the copy the sandboxed ${step} needs is incomplete and the ${step} was not run`);
  }
  const lost = step === "install" ? LOCKFILES.filter((name) => existsSync(join(root, name)) && !existsSync(join(destination, name))) : [];
  if (lost.length > 0) {
    throw new InstallCopyError(`the checkout's lockfile (${lost.join(", ")}) did not reach the copy the sandboxed install needs, so the install would have resolved an unlocked tree and was not run`);
  }
  return { root, appDir: app === "" ? destination : join(destination, ...app.split("/")), reach };
}

/**
 * A throwaway copy of the install root of `dir` (copyInstallRoot, bounded by `bound`) in a folder Harvey records
 * when it makes it (makeRunFolder, the folder-identity check of GitLab #2448), so the install and the steps that need its packages run there
 * and the checkout is never written. On any failure the folder, which holds the client's files, is removed before the
 * error is thrown. GitLab #2450 (the stand-ups' build and start under the sandbox) runs in this copy. The folder's name
 * carries this process's id (its owner record), and copies an earlier run left are swept first (sweepDeadOwnerCopies).
 */
export function stageInstallCopy(dir: string, prefix: string, bound: InstallBound): { copy: string; appDir: string; reach: InstallCopyReach } {
  sweepDeadOwnerCopies(tmpdir(), prefix, [""]);
  const copy = registerCopy(makeRunFolder(join(tmpdir(), ownedPrefix(prefix))));
  try {
    return { copy, ...copyInstallRoot(dir, copy, bound) };
  } catch (error) {
    releaseCopy(copy);
    throw error;
  }
}

// 438-R2-2, 438-R3-2: a copy holds the client's files (its .env among them) and, after an install, its whole dependency
// tree. It is removed when the process exits normally (an `exit` listener; every copy is tried, a failure is one line on
// stderr and changes no exit status). No signal listener is installed: Node runs one only when the event loop is free,
// and these processes block in synchronous children, so a listener held a SIGTERM until the child ended (MEASURED by the
// defect review of !438: a kill at 1 s acted on at 6 s). A run ended by a signal leaves its copies; each copy's folder
// name carries its owner's process id, and the next run's sweep removes the copies whose owner is gone.
// 431-S2-1 holds here too: a copy is removed only while the run folder Harvey recorded for it (the copy itself, or M8's
// work folder that holds its source copy) is still that folder, so nothing is deleted through a folder a child replaced.
const liveCopies = new Map<string, string>();
let exitListener = false;
function removeLiveCopies(): void {
  for (const [path, guard] of liveCopies) {
    try {
      if (runFolderIntact(guard)) rmSync(path, { recursive: true, force: true });
    } catch (error) {
      console.error(`⚠ a copy of the client's files was not removed (${(error as NodeJS.ErrnoException).code ?? "error"}): ${path}`);
    }
  }
  liveCopies.clear();
}

/** Registers `path`, a copy Harvey just made inside `guard` (a recorded run folder: the copy itself by default), for removal at exit. */
export function registerCopy(path: string, guard: string = path): string {
  liveCopies.set(path, guard);
  if (!exitListener) {
    exitListener = true;
    process.once("exit", removeLiveCopies);
  }
  return path;
}

/** Removes a registered copy now (a stand-up's stop(), a copy that failed) and forgets it. */
export function releaseCopy(path: string): void {
  if (runFolderIntact(liveCopies.get(path) ?? path)) rmSync(path, { recursive: true, force: true });
  liveCopies.delete(path);
}

/** `prefix` with this process's id, the owner record a later run's sweep reads: `<prefix><pid>-`. */
export function ownedPrefix(prefix: string): string {
  return `${prefix}${process.pid}-`;
}

/** Whether the process `pid` exists. One that exists but is not Harvey (a reused id) counts as alive: its copy is left. */
function ownerAlive(pid: number): boolean {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

/** A real folder at `path`: not a link, owned by this user, at its own real path. */
function ownFolder(path: string): boolean {
  try {
    const entry = lstatSync(path);
    return entry.isDirectory() && !entry.isSymbolicLink() && entry.uid === process.getuid?.() && realpathSync.native(path) === path;
  } catch {
    return false;
  }
}

/**
 * 438-R3-2: removes the copies runs ended by a signal left in `parent`: a folder named `<prefix><pid>-<6 characters>`
 * (ownedPrefix and mkdtemp) whose owner process no longer exists, and inside it each of `inside` (relative; "" is the folder
 * itself). Only real folders this user owns, at their own real paths, are entered or removed, never a link, so nothing is
 * deleted through a path a client's code could have replaced; anything else is left. A removal that fails is one line on
 * stderr.
 */
export function sweepDeadOwnerCopies(parent: string, prefix: string, inside: readonly string[]): void {
  const named = new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(\\d+)-[A-Za-z0-9]{6}$`);
  let entries: ReturnType<typeof readEntriesLstatSafe> = [];
  try {
    entries = readEntriesLstatSafe(realOrSelf(parent));
  } catch {
    return;
  }
  for (const entry of entries) {
    const owner = named.exec(entry.name)?.[1];
    if (owner === undefined || entry.isSymbolicLink || !entry.isDirectory || ownerAlive(Number(owner))) continue;
    for (const relativePath of inside) {
      let path = entry.path;
      let safe = ownFolder(path);
      for (const part of relativePath.split("/").filter(Boolean)) {
        path = join(path, part);
        safe = safe && ownFolder(path);
      }
      if (!safe) continue;
      try {
        rmSync(path, { recursive: true, force: true });
      } catch (error) {
        console.error(`⚠ a copy an earlier run left was not removed (${(error as NodeJS.ErrnoException).code ?? "error"}): ${path}`);
      }
    }
  }
}

/**
 * `bin args` run in `cwd` inside `copy`, a copy Harvey made for this step at its real path, under the client-code sandbox
 * with the registry network; the child may write the whole copy. A sandbox that did not start, a copy that is no longer
 * the folder Harvey made, and an engagement credential file that is refused throw ClientSandboxRefusal
 * (sandboxedClientRun); the caller records the step as not assessed with that reason. The install's output goes to the
 * operator's log with every held credential value hidden in it (the engagement's registry credential among them,
 * 438-S1-2), and its last lines come back for the reason with the pattern rules applied as well. `namedFolder`: the folder of
 * `copy` that holds what the operator named, when the copy is of a folder above it (GitLab #2532, ClientRunRequest).
 * GitLab #4049: what the install leaves running in its process group is ended before this returns (ownedRunSync), and
 * `leftover` says so, client-facing. When Harvey could not end all of it the install is not ok, whatever its exit status:
 * nothing else may run in a copy such a process still reads and writes.
 */
export function installInRunCopy(sandbox: ClientSandbox, copy: string, cwd: string, bin: string, args: readonly string[], grants: Record<string, string> = {}, namedFolder?: string): { ok: boolean; output: string; leftover?: string } {
  // Under the sandbox a program that is not found is sandbox-exec's own failure, not ENOENT, so it is looked up first.
  const program = findOnPath(bin, process.env.PATH);
  if (program === undefined) return { ok: false, output: `${bin} was not found on PATH` };
  const launch = sandboxedClientRun(sandbox, { checkout: copy, checkoutIsRunCopy: true, network: "registry", ...(namedFolder === undefined ? {} : { namedFolder }) }, program, args);
  let run: ReturnType<typeof ownedRunSync>;
  try {
    run = ownedRunSync(launch.file, launch.args, { cwd, timeoutMs: toolDeadlineMs(30 * 60), env: clientChildEnv(process.env, { ...grants, ...launch.env }) });
  } finally {
    launch.cleanup();
  }
  const held = heldCredentials();
  const echoed = redactConfiguredSecrets(run.output, held);
  process.stderr.write(echoed);
  const leftover = leftoverNote("the install", [run.end]);
  const left = leftover === undefined ? {} : { leftover };
  if (leftover !== undefined) console.error(`GitLab #4049: ${leftover}`);
  if (run.error !== undefined) return { ok: false, output: `${bin} did not run to completion (${run.error})`, ...left };
  if (run.status === 0 && run.end.state === "not-stopped") return { ok: false, output: "the install itself ended, but Harvey could not end every process it left running, so nothing else was run in the copy", ...left };
  // GitLab #2495 (461-S2-1's rule): the cut is made on main's redaction, the quoted values hidden on top.
  // GitLab #3432 (287-S1-2): paths are written before either cut, so a cut never leaves part of a folder of the operator's.
  const written = homeAsTilde(relativizeRunPaths(echoed.trim()));
  return { ok: run.status === 0, output: redactSecretsThen(written.slice(-2_000), held, (redacted) => redacted.slice(-400)), ...left };
}

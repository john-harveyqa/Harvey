// GitLab #1920 — decides whether a merge request's diff needs the security pass
// (`.claude/agents/security-reviewer.md`) on top of the defect review. A prose trigger ("run it when
// the change touches credential handling") is a judgement a busy supervisor skips; this one is a
// command whose answer, and the reason for it, can be quoted in the review record.
// GitLab #1921 builds the MR's risk tier (which reviews it takes) on that trigger, below.
//
// Input is parsed `git diff --unified=0` text and file contents the caller supplies, so this module
// starts no child process of its own; `src/cli/review-scope.ts` runs git.

import { createHash } from "node:crypto";
import { posix } from "node:path";
import ts from "typescript";
import { isAlias, isMap, isPair, isScalar, isSeq, parseAllDocuments, visit, type Node as YamlNode } from "yaml";
import { foldPath } from "./path-fold.js";
import { SPAWN_POLICY, SPAWN_POLICY_FOLDER } from "./spawn-policy-store.js";
import { VERIFY_ARTIFACT_DIR } from "./verify-artifacts.js";

type SecurityMatch = { path: string; reason: string };

// The launch, environment and redaction guards themselves, and the audited spawn policy with its guard.
const GUARD_PATHS: ReadonlyMap<string, string> = new Map([
  ["tools/harvey-tsx", "the guarded launcher: environment and NODE_OPTIONS refusal, core dumps off"],
  [".pnpmfile.mjs", "the pnpm-side launch guard (GitLab #1459, #1572)"],
  ["src/symlinked-modules-guard.ts", "the pnpm-side launch guard's refusal of a node_modules symlinked into another checkout (GitLab #1815, #2143)"],
  ["src/cli/sync-stdio.ts", "every exiting CLI's first import: unsafe NODE_DEBUG/NODE_OPTIONS/execArgv refusal"],
  ["src/launch-diagnostics.ts", "the unsafe Node option and diagnostic rules sync-stdio and the launchers apply"],
  ["src/secret-redact.ts", "the redaction rules every client-facing excerpt passes through"],
  ["src/secret-argv.ts", "the sanctioned ways to hand a secret to a child (never argv)"],
  [SPAWN_POLICY, "the audited child-process policy"],
  ["src/secret-spawn-guard.test.ts", "the guard that enforces the audited child-process policy"],
]);

// GitLab #3780 (operator ruling 2026-12-28): every change to the policy is High with the security pass, its notes and its
// stamps as much as its rows, so the folder is matched whole, in any letter case.
const SPAWN_POLICY_FOLDER_REASON = "a review note or a source stamp of the audited child-process policy";

// The code that reads, stamps, writes and compares the policy decides what the guard is shown, so a change to it takes the
// security pass too, by path: whether a policy row or the review CLI happens to import a module does not decide it.
const SPAWN_POLICY_CODE: ReadonlyMap<string, string> = new Map([
  ["src/spawn-policy-store.ts", "the one reader of the audited child-process policy, and the format it accepts"],
  ["src/spawn-policy-fingerprint.ts", "what a source stamp of the audited child-process policy is made from"],
  ["src/spawn-policy-layout.ts", "the code that writes the audited child-process policy in its layout and compares it row by row"],
  ["src/cli/spawn-policy-layout.ts", "the CLI that writes the audited child-process policy in its layout and compares it row by row"],
]);

/** The files and the folder of the audited spawn policy's own storage (GitLab #3780), with why; `--list` prints them too. */
export function securitySpawnPolicyPaths(): ReadonlyMap<string, string> {
  return new Map([[`${SPAWN_POLICY_FOLDER}/`, SPAWN_POLICY_FOLDER_REASON], ...SPAWN_POLICY_CODE]);
}

// GitLab #2613, #2662: files that are not guards themselves but decide what a guarded launch loads before the CLI's own
// code runs, or which tests a merge request runs. A change to one takes the security pass by path (operator ruling on
// GitLab #2613, 2026-12-07). Unlike GUARD_PATHS, their exports are not followed as guard names, and they are outside the
// GitLab #1929 sign-off set, which names the guards themselves. The lockfile, and a manifest change to dependencies or
// versions alone, are left out by the same ruling, as ordinary changes (a manifest's other keys: GitLab #2674; a lockfile
// entry that is not a plain registry resolution: GitLab #2717; both below). Both sets are read from each tree rather than listed (498-R1-1): tsconfig.json with
// the files its `extends` chain names (`launchConfigChain`), and the test-selection CLI with every module it imports
// (`testSelectionModules`). The two names below are the ones the launcher and package.json's `test:select` name.
const LAUNCH_CONFIG = "tsconfig.json";
const LAUNCH_CONFIG_SET: ReadonlySet<string> = new Set([LAUNCH_CONFIG]);
const LAUNCH_CONFIG_REASON = "the TypeScript configuration tools/harvey-tsx hands to tsx for every Harvey CLI (TSX_TSCONFIG_PATH): its `paths`, `baseUrl` and `extends` decide which file an import loads, before the CLI's own code runs";
const TEST_SELECTION_ENTRY = "src/cli/test-deps.ts";
// Wording only: every module of the entry's import closure is in the set, named here or not.
const TEST_SELECTION_REASONS: ReadonlyMap<string, string> = new Map([
  [TEST_SELECTION_ENTRY, "the test-selection CLI (`pnpm test:select`): which manifest it fetches and trusts, and which test files it runs"],
  ["src/test-deps.ts", "the test-selection rule: whether a downloaded dependency manifest may deselect a merge request's light-suite tests"],
  ["src/test-selection-policy.ts", "the reviewed path policy that sends a changed path to the full light suite, or lets it select no test"],
]);

// GitLab #2674 (operator ruling 2026-12-07): the other files that decide which tests a merge request's light run collects,
// which files leave it for the heavy job, and what main's traced run records as each test's inputs, which later merge
// requests' test selection reads. Like the test-selection set, the modules each configuration below imports are read from
// the tree (`testRoutingFiles`), in any folder of it (511-R1-2), so a module that takes over part of one is covered the day
// it lands; the files named here stay in the set whether or not a configuration still imports them. Every `.gitignore` is
// rated by file name instead (GITIGNORE below).
const TEST_ROUTING_REASONS: ReadonlyMap<string, string> = new Map([
  ["vitest.config.ts", "the light suite's Vitest configuration: what it collects, its setup files, and which files it leaves to the heavy job"],
  ["src/suite-scope.ts", "the light suite's collection allowlist (`SUITE_INCLUDE`), which vitest.config.ts collects from"],
  ["src/heavy-cli-tests.ts", "the heavy test files vitest.config.ts leaves out of a merge request's light run, read from src/heavy-test-workloads.json"],
  ["src/heavy-test-workloads.json", "the heavy-test registry: which test files leave a merge request's light run for the heavy job"],
  ["src/heavy-test-plan.mjs", "heavy-test routing: the plan and shards the heavy job runs from the registry"],
  ["vitest.guards.config.ts", "the guard-mutation shards' Vitest configuration"],
  ["src/guard-shard-vitest.ts", "the tests the guard-mutation shards leave out"],
  ["tools/test-deps.vitest.config.ts", "the configuration of main's traced light-suite run, whose record later merge requests' test selection reads"],
  ["tools/test-deps-trace-setup.ts", "the setup file that attaches the dependency tracer to main's traced light-suite run"],
  ["tools/test-deps-trace.mjs", "the dependency tracer: what main's traced run records as each test's inputs, which later merge requests' test selection reads"],
  // GitLab #2704 (operator ruling 2026-12-08, option a): vitest.config.ts names these by string path, not by import, so
  // the import closure does not reach them, and the light:delivery gates run under configurations of their own.
  ["vitest.infrastructure-errors.ts", "the light suite's reporter vitest.config.ts names: it runs after the summary of every light-suite run and can change its exit code (GitLab #2704)"],
  ["src/vitest-event-loop-probe.ts", "a setup file vitest.config.ts names: it runs in every light-suite worker before each test file (GitLab #2704)"],
  ["vitest.test-boundary-yield.ts", "a setup file vitest.config.ts names: it runs in every light-suite worker before each test file (GitLab #2704)"],
  ["vitest.sync-child-bound.ts", "a setup file vitest.config.ts names: it runs in every light-suite worker before each test file (GitLab #2704)"],
  ["tools/site-forms.vitest.config.ts", "the Vitest configuration of the light:delivery `pnpm test:site-forms` gate: which tests it collects (GitLab #2704)"],
  ["tools/journey-browser.vitest.config.ts", "the Vitest configuration of the light:delivery `pnpm test:journey-browser` gate: which tests it collects (GitLab #2704)"],
  ["tools/journey-runners.vitest.config.ts", "the Vitest configuration of the light:delivery `pnpm test:journey-runners` gate: which tests it collects (GitLab #2704)"],
  ["tools/pg-controls.vitest.config.ts", "the Vitest configuration of the light:delivery `pnpm test:pg-controls` gate: which tests it collects (GitLab #2704)"],
]);
// The files whose imports are followed. The #2704 files are followed too, so a module one of them comes to import is
// covered the day it lands.
const TEST_ROUTING_CONFIGS = [
  "vitest.config.ts",
  "vitest.guards.config.ts",
  "tools/test-deps.vitest.config.ts",
  "tools/test-deps-trace-setup.ts",
  "vitest.infrastructure-errors.ts",
  "src/vitest-event-loop-probe.ts",
  "vitest.test-boundary-yield.ts",
  "vitest.sync-child-bound.ts",
  "tools/site-forms.vitest.config.ts",
  "tools/journey-browser.vitest.config.ts",
  "tools/journey-runners.vitest.config.ts",
  "tools/pg-controls.vitest.config.ts",
] as const;

// 511-R1-3: `git ls-files --exclude-standard`, the listing the test-dependency manifest's receipts are computed over
// (src/cli/test-deps.ts), reads every .gitignore in the tree, not only the root one. Matched by file name at any depth
// outside the calibration targets and test fixtures, as pnpm-workspace.yaml is.
const GITIGNORE = ".gitignore";
const GITIGNORE_REASON = "a .gitignore: git's file universe, over which the test-dependency manifest's receipts are computed (`git ls-files --exclude-standard` reads every .gitignore in the tree)";

// GitLab #2673 (operator ruling 2026-12-07): pnpm's workspace file is its settings file too. `ignorePnpmfile: true` there
// switched off the .pnpmfile.mjs launch guard for every later `pnpm exec` and `pnpm <script>` (MEASURED on the issue), and
// `pnpmfile`, `nodeOptions` and `allowBuilds` decide what pnpm loads and runs. Any change to it is High, at any depth (pnpm
// reads the nearest one above the directory it starts in), outside the calibration targets and test fixtures.
const WORKSPACE_SETTINGS = "pnpm-workspace.yaml";
const WORKSPACE_SETTINGS_REASON = "pnpm's workspace settings file: its `ignorePnpmfile`, `pnpmfile` and `nodeOptions` settings decide whether the .pnpmfile.mjs launch guard runs and how every `pnpm` command starts Node, and `allowBuilds` which install scripts run (GitLab #2673)";

// GitLab #2717, the design note of the !516 defect review on the issue: a project .npmrc with a `registry=` line points
// every plain range, and every integrity-only lockfile resolution, at another registry (pnpm 11.1.3 honoured one, measured
// there). The lockfile rule below reads a resolution's shape only, so a change to an .npmrc is High as a whole, at any
// depth outside the calibration targets and test fixtures, as pnpm-workspace.yaml is.
const NPMRC = ".npmrc";
const NPMRC_REASON = "an .npmrc: its `registry` and scoped registry settings decide where `pnpm install` fetches every plain range and every lockfile resolution that names only an integrity, so a lockfile the rules read as registry-only can install code from another source (GitLab #2717)";

// GitLab #2674 (operator ruling 2026-12-08): a package manifest's `scripts` decide what CI runs (`pnpm verify` runs
// `verify:steps`, which runs `test:select`; `pnpm install` runs the lifecycle scripts), so a change to them is High with
// the security pass, while a change to dependencies or versions alone keeps its rating (operator rulings 2026-07-27 and
// 2026-10-27). Decided from content: the manifest at the MR's base and at its head are parsed, and any top-level key
// outside DEPENDENCY_KEYS that differs is High, as are `engines.runtime` and a non-registry specifier (both below). Fail closed: a key no one listed (`pnpm`, `imports`, `type`, a new one) is
// High; so is a manifest added, deleted, renamed, linked, or one that does not parse as one JSON object with unique keys
// (Node's own package.json reader and JSON.parse may take different copies of a repeated key).
//
// `packageManager` (511-R1-1, 511-S1-1; operator ruling 2026-12-08, "2 only on major"): Corepack runs the pnpm it names, and
// an older major skips the launch guard (MEASURED in the !511 reviews and by the executor: pnpm@10.33.4 loaded no
// .pnpmfile.mjs where pnpm@11.1.3 did). A change keeps its rating only when base and head are both `pnpm@<semver>` of one
// major; a major change, an added or removed key, another package manager, a URL or anything else is High. A pre-release
// version on either side is High too (operator ruling 2026-12-08, "yes"; the security reviewer measured 11.0.0-alpha.0 and
// 11.0.0-dev.1001 skipping the guard). A same-major release is trusted to load it: the reviewers measured 11.1.3 and 11.18.0.
const MANIFEST = "package.json";
const DEPENDENCY_KEYS: ReadonlySet<string> = new Set(["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "bundleDependencies", "bundledDependencies", "version", "engines"]);
const PACKAGE_MANAGER = "packageManager";
// Corepack 0.35.0 (parseSpec) takes `<name>@<range>` with `semver.valid(range)`, whose build metadata carries the
// `+sha512.<hex>` hash. A release version only: no pre-release part after `-`, and the looser spellings semver.valid also
// takes (`v11.1.3`) fail closed.
const PNPM_SPEC = /^pnpm@(0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const pnpmMajor = (value: unknown): string | undefined => (typeof value === "string" ? PNPM_SPEC.exec(value)?.[1] : undefined);
const MANIFEST_UNCOMPARED = "the change was not compared with the manifest at the MR's base";

// GitLab #2715 (operator ruling 2026-12-08): `engines.runtime` is the Node pnpm 11 downloads and runs every script under
// (MEASURED by the executor with pnpm 11.1.3: `"runtime": {"name": "node", "version": "20.0.0"}` made `pnpm exec node -v`
// print v20.0.0), so a change to it is High although `engines` is a version key. `engines.node` only warned and
// `engines.pnpm` only refused the install, so the other entries keep their rating.
const ENGINES = "engines";
const RUNTIME = "runtime";

// GitLab #2705 (operator ruling 2026-12-08, option a): a dependency set to a specifier that is not a plain registry
// version range is High. MEASURED by the executor: with `"tsx": "link:./vendor/tsx"` (and `file:` the same way) and its
// regenerated lockfile, `CI=true pnpm install --frozen-lockfile` linked the MR's vendor/tsx, and tools/harvey-tsx and
// `pnpm test:select` ran its file and exited 0. A specifier is plain when it is a node-semver range, or an `npm:` alias
// of one. A dependency name keeps its rating only when the head shows it installs the same registry package as at the
// base, read across every section (see nonRegistrySpecifiers), so a bump inside an alias is ordinary while a new,
// retargeted or removed alias, in its section or across sections, is High (516-R1-1, 516-S2-1, under the operator ruling
// of 2026-12-09). Everything else fails closed: `link:`, `file:`, `portal:`, `workspace:`, `catalog:`, `runtime:`, `jsr:`,
// git and hosted-git shorthands, URLs, paths, tarball names and dist-tags such as `latest`.
const SPECIFIER_KEYS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"] as const;
// 516-S1-1: the specifier is MR text, so the range check is linear by construction. It splits on `||`, then on
// whitespace, and tests each piece against an anchored pattern whose optional parts each start with a literal `.`, `-`
// or `+`, so no piece can be matched two ways. (One regular expression over the whole range backtracked exponentially on
// " || || ... ||!".)
const SEMVER_XR = "(?:[xX*]|0|[1-9]\\d*)";
const SEMVER_IDS = "[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*";
const SEMVER_PARTIAL = `v?${SEMVER_XR}(?:\\.${SEMVER_XR}(?:\\.${SEMVER_XR}(?:-${SEMVER_IDS})?(?:\\+${SEMVER_IDS})?)?)?`;
const SEMVER_OPERATOR = /^(?:<=|>=|<|>|=|~>?|\^)$/;
const SEMVER_VERSION = new RegExp(`^${SEMVER_PARTIAL}$`);
const SEMVER_COMPARATOR = new RegExp(`^(?:<=|>=|<|>|=|~>?|\\^)?${SEMVER_PARTIAL}$`);
// npm-package-arg reads a specifier ending in a tarball extension as a file, before it tries a range (`1.0.0-a.tgz`).
const TARBALL_NAME = /\.(?:tgz|tar|tar\.gz)$/i;
const PACKAGE_NAME = "(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*\\/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*";
const NPM_ALIAS = new RegExp(`^npm:(${PACKAGE_NAME})@(.*)$`);

/** One `||` part of a range: empty, a hyphen range, or comparators, an operator standing alone taking the version after it. */
function isPlainRangePart(part: string): boolean {
  const words = part.trim().split(/\s+/).filter((word) => word !== "");
  if (words.length === 3 && words[1] === "-") return SEMVER_VERSION.test(words[0]!) && SEMVER_VERSION.test(words[2]!);
  for (let i = 0; i < words.length; i++) {
    const plain = SEMVER_OPERATOR.test(words[i]!) && i + 1 < words.length ? SEMVER_VERSION.test(words[++i]!) : SEMVER_COMPARATOR.test(words[i]!);
    if (!plain) return false;
  }
  return true;
}

const isPlainRange = (spec: string): boolean => spec.length <= 256 && !TARBALL_NAME.test(spec) && spec.split("||").every(isPlainRangePart);
const isObject = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);

/** A registry specifier's alias target (`""` for the dependency's own name), or undefined when the specifier is not a plain registry range. */
function registryTarget(spec: unknown): string | undefined {
  if (typeof spec !== "string") return undefined;
  if (isPlainRange(spec)) return "";
  const alias = NPM_ALIAS.exec(spec);
  return alias && isPlainRange(alias[2]!) ? alias[1]! : undefined;
}

/**
 * The package a base specifier hands its dependency name to: `""` for the name itself, the target of an `npm:` alias
 * whatever its range, or undefined for an `npm:` specifier whose target is not read, which compares unequal to every head.
 */
function baseTarget(spec: unknown): string | undefined {
  if (typeof spec !== "string" || !spec.trimStart().toLowerCase().startsWith("npm:")) return "";
  return NPM_ALIAS.exec(spec)?.[1];
}

type DependencyEntry = { section: (typeof SPECIFIER_KEYS)[number]; name: string; spec: unknown };

/** Every dependency entry of the specifier sections, grouped by the name a case-insensitive checkout installs it under. */
function entriesByName(fields: Record<string, unknown>): Map<string, DependencyEntry[]> {
  const byName = new Map<string, DependencyEntry[]>();
  for (const section of SPECIFIER_KEYS) {
    const entries = fields[section];
    if (!isObject(entries)) continue;
    for (const [name, spec] of Object.entries(entries)) {
      // 516-S3-1: appended in place, so many spellings of one folded name cost one step each, not a copy of the group.
      const key = fold(name);
      const group = byName.get(key);
      if (group) group.push({ section, name, spec });
      else byName.set(key, [{ section, name, spec }]);
    }
  }
  return byName;
}

/**
 * GitLab #2705, 516-R1-1, 516-S2-1: each dependency name whose entries changed and whose head is not shown to resolve
 * to the same registry package as the base, as its head entries `section.name: "spec"`. A name is compared
 * across every specifier section at once, because pnpm installs one package per name from whichever section ranks
 * highest (MEASURED with pnpm 11.1.3 `install --lockfile-only`: optionalDependencies over dependencies over
 * devDependencies over peerDependencies; peerDependencies takes no alias). A change is ordinary only when every head
 * entry of the name is a plain registry range or an alias of one, all of them name one package, and every base entry
 * named that same package (or there was none and the package is the name itself). Anything else is High: a
 * non-registry specifier, a new, retargeted or removed alias in any section, an entry that disagrees with another
 * section's entry of the same name, and a base alias whose target is not read. A name the head no longer lists is a
 * removed dependency and keeps its rating.
 */
function nonRegistrySpecifiers(was: Record<string, unknown>, now: Record<string, unknown>): string[] {
  if (SPECIFIER_KEYS.every((section) => sortedJson(was[section]) === sortedJson(now[section]))) return [];
  // A section that is not one object hides which names it holds, so no name's package is known.
  const odd = SPECIFIER_KEYS.filter((section) => [was[section], now[section]].some((value) => value !== undefined && !isObject(value)));
  if (odd.length > 0) return odd.map((section) => `\`${section}\` is not one object of names to specifiers at the base or the head`);
  const [before, after] = [entriesByName(was), entriesByName(now)];
  const found: string[] = [];
  for (const [key, head] of after) {
    const base = before.get(key) ?? [];
    if (sortedJson(base) === sortedJson(head)) continue;
    const packageOf = (entry: DependencyEntry, target: (spec: unknown) => string | undefined): string | undefined => {
      const to = target(entry.spec);
      return to === "" ? entry.name : to;
    };
    const headPackages = new Set(head.map((entry) => packageOf(entry, registryTarget)));
    const basePackages = new Set(base.length === 0 ? [head[0]!.name] : base.map((entry) => packageOf(entry, baseTarget)));
    const [only] = headPackages;
    const same = only !== undefined && headPackages.size === 1 && basePackages.size === 1 && basePackages.has(only);
    // 516-S3-1: one push per entry; spreading a large group into push throws a RangeError.
    if (!same) for (const { section, name, spec } of head) found.push(`\`${section}.${name}\`: ${JSON.stringify(spec)}`);
  }
  return found;
}

// GitLab #2678, #2676: directories git ignores whose files the guarded launch or the test step runs or reads. A file
// force-added under one is a tree file that `pnpm install` and the CI checkout keep. tools/harvey-tsx runs
// node_modules/.bin/tsx, whose pnpm shim runs a `node` beside it when one is there, and tsx and every package a CLI
// imports resolve through the nearest node_modules at any depth; `pnpm test:select` reads its manifest from
// .harvey-verify/. Matched as a path segment at any depth, letter case folded. Named here rather than read from
// .gitignore: the other ignored directories hold output nothing on these paths runs or reads.
const IGNORED_RUNTIME_DIRECTORIES: ReadonlyMap<string, string> = new Map([
  ["node_modules", "a file under `node_modules/`, which git ignores but keeps once tracked: the guarded launch runs node_modules/.bin/tsx (its pnpm shim runs a `node` beside it) and resolves every package it imports through the nearest node_modules (GitLab #2678)"],
  [VERIFY_ARTIFACT_DIR, `a file under \`${VERIFY_ARTIFACT_DIR}/\`, which git ignores but keeps once tracked: \`pnpm test:select\` reads the test-dependency manifest from there, and it decides which tests a merge request runs (GitLab #2676)`],
]);

// GitLab #2677: the path rules below match a changed path through `fold` (src/path-fold.ts) as well as exactly.
const fold = foldPath;
const foldIndexes = new WeakMap<object, Map<string, string>>();

/** The key of `keys` that `path` names, exactly or by letter case and Unicode form only; exact wins. */
function foldedKey(keys: ReadonlyMap<string, unknown> | ReadonlySet<string>, path: string): string | undefined {
  if (keys.has(path)) return path;
  let index = foldIndexes.get(keys);
  if (!index) {
    index = new Map([...keys.keys()].map((key) => [fold(key), key]));
    foldIndexes.set(keys, index);
  }
  return index.get(fold(path));
}

/** The first of `paths` that names a key of `keys` (see foldedKey), with that key. */
function ruleMatch(keys: ReadonlyMap<string, unknown> | ReadonlySet<string>, paths: readonly string[]): { path: string; key: string } | undefined {
  for (const path of paths) {
    const key = foldedKey(keys, path);
    if (key !== undefined) return { path, key };
  }
  return undefined;
}

/** Said after a rule's reason when the changed path is a spelling of the rule's path rather than the path itself. */
const variantOf = (path: string, key: string): string => (path === key ? "" : `: \`${path}\` differs only in letter case or Unicode form from \`${key}\`, and a case-insensitive checkout (macOS APFS) writes one over the other`);

/**
 * GitLab #2677: the other paths of `reader`'s tree that `path` names on a case-insensitive checkout, found by walking
 * its directories with `list` and keeping every entry whose folded name matches, so a variant spelling of a directory
 * counts too. `list` is asked only for directories the tree holds under the spelling it listed them by.
 */
function caseTwins(path: string, list: (dir: string) => string[]): string[] {
  let found = [""];
  for (const part of path.split("/")) {
    const want = fold(part);
    found = found.flatMap((dir) => list(dir).filter((name) => fold(name) === want).map((name) => (dir === "" ? name : `${dir}/${name}`)));
    if (found.length === 0) return [];
  }
  return [...new Set(found)].filter((other) => other !== path).sort();
}

// A changed line in ANY file that spawns, reads a credential, or touches redaction. The policy names
// only the call sites that exist on the head, so a removed spawn or a new redaction call elsewhere
// would otherwise pass unseen.
const SENSITIVE_LINE: ReadonlyArray<readonly [RegExp, string]> = [
  [/\b(?:spawn|spawnSync|execFile|execFileSync|execSync|fork)\s*\(|\bnode:child_process\b/, "a child-process call"],
  [/\bredact\w*|\bsafeNativeDiagnostic\b|\bcredentialSecretsFrom\w+/i, "a redaction call or rule"],
  [/\bNODE_OPTIONS\b|\bNODE_DEBUG\w*\b|\bexecArgv\b/, "Node launch options"],
  [/\bHARVEY_[A-Z0-9_]*(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL)\w*\b|\b(?:authorization|bearer)\b/i, "a credential value"],
  // GitLab #1927: a credential env mapping or credential-named key under any name, not only HARVEY_
  // (`SERVICE_ROLE_KEY: "serviceKey"` at src/pentest/targets.ts:76 passed unseen). Read from the changed
  // line itself, in SCREAMING_SNAKE (`SUPABASE_JWT_SECRET`, `GITLAB_TOKEN`) or camelCase (`serviceKey`,
  // `accessToken`) form. A bare `KEY` suffix is left out: `CACHE_KEY` and `sortKey` name no secret.
  [
    /\b(?:[A-Z][A-Z0-9]*_)*(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|(?:API|SERVICE|ROLE|ANON|PRIVATE|SECRET|ACCESS|AUTH|SIGNING|ENCRYPTION|CLIENT|MASTER|SESSION)_KEY)S?\b|\b(?:api|service|serviceRole|anon|private|secret|access|auth|signing|encryption|client|master|session)Key\b|\b[a-z][A-Za-z0-9]*(?:Token|Secret|Password|Passwd)\b/,
    "a credential-named key or environment mapping",
  ],
];

// A declaration whose name says it redacts or scrubs: a function, a const/let/var, or a class or
// object method. Read from each changed file's head source, so a redactor anywhere in the tree is in
// scope without a hand-kept list; a narrowed key list or pattern beside it (a changed line that names
// no redactor) still triggers. The first review of !243 found 13 such files outside the fixed paths.
const REDACTOR_DECLARATION =
  /(?:\bfunction\s*\*?\s*|\b(?:const|let|var)\s+)((?:[A-Za-z_$][\w$]*)?(?:redact|scrub)[\w$]*)|^[ \t]+(?:(?:public|private|protected|static|async|readonly)\s+)*([A-Za-z_$]*(?:redact|scrub)[\w$]*)\s*\([^()]*\)\s*(?::[^={;]+)?\{/im;

/** The fixed guard paths and why each is in scope; `--list` prints them for the reviewer. */
export function securityGuardPaths(): ReadonlyMap<string, string> {
  return GUARD_PATHS;
}

// GitLab #2846 (review 75-S2-1): code that decides what a redaction hides without declaring a redactor by name, so the
// declaration rule never reads it. Like the deciding paths below, these are not guards: their exports are not followed as
// guard names and a change to one needs no operator sign-off; any change to the file takes the security pass.
// GitLab #2858: the same map holds the reviewed row lists a guard reads to let something through. A row added or changed
// in one approves one more quote of client source text, one more child that runs client code, one more git, psql, scanner or
// package-manager call, or one more Python mention, and holds nothing the redaction or spawn rules match. The same goes for
// the ratchet that reads the evidence rows. A removal is High too: these files are edited by hand. Every tracked JSON file and
// every test file that declares a reviewed table is classified in src/review-scope.test.ts, which fails on a new unclassified one.
const REDACTION_INPUTS: ReadonlyMap<string, string> = new Map([
  ["src/credential-name.ts", "a redaction input: the predicate that decides which credential-named paths a client clone-evidence preview hides (GitLab #2459, review 415-S1-1)"],
  ["src/evidence-source-text-rows.json", "a reviewed allowlist: the rows of the evidence source-text ratchet, each a raw quote of client source text that may reach client-facing evidence without the shared redaction step (GitLab #2858)"],
  ["src/client-child-env.test.ts", "a reviewed allowlist: the reviewed tables of children that run client code, and the environment each is granted (GitLab #2858)"],
  ["src/python-child.test.ts", "a reviewed allowlist: the reviewed list of first-party Python mentions, counted per file, beside the isolated Python launcher (GitLab #2858)"],
  ["src/client-git.test.ts", "a reviewed allowlist: REVIEWED_CODE and REVIEWED_TEXT, the git children approved outside src/client-git.ts (GitLab #2858, review 113-S1-1)"],
  ["src/psql-no-psqlrc.test.ts", "a reviewed allowlist: REVIEWED_PSQL_PROSE, the psql mentions approved without -X, which keeps a psqlrc and its shell escapes out (GitLab #2858, review 113-S1-1)"],
  ["src/scan/scanner-root.test.ts", "a reviewed allowlist: REVIEWED, the scanner spawns whose kind skips the scanner path refusal and child environment checks (GitLab #2858, review 113-S1-1)"],
  ["src/installed-lockfiles.test.ts", "a reviewed allowlist: REVIEWED, whose `none` rows say a file's package-manager calls install nothing, so its directory needs no entry in the installed directories (GitLab #2858, review 113-S1-1)"],
  ["src/launcher-diagnostics.test.ts", "a reviewed allowlist: RECORDED_COMMANDS, the lines allowed to name an unguarded launch command (GitLab #2858, found by the discovery test)"],
  ["src/evidence-source-text.test.ts", "a reviewed allowlist: the ratchet that reads src/evidence-source-text-rows.json; its producer directories, strip steps and rows path decide which quotes of client source text it checks (GitLab #2858, reviews 113-S1-1, 113-R1-1)"],
]);

/** The redaction inputs the rule names by path, with why (GitLab #2846); `--list` prints them too. */
export function securityRedactionInputs(): ReadonlyMap<string, string> {
  return REDACTION_INPUTS;
}

/** The paths the launch, test-selection and test-routing rules name, with why (GitLab #2613, #2662, #2674); `--list` prints them too. */
export function securityDecidingPaths(): ReadonlyMap<string, string> {
  return new Map([[LAUNCH_CONFIG, LAUNCH_CONFIG_REASON], ...TEST_SELECTION_REASONS, ...TEST_ROUTING_REASONS]);
}

/** The rules matched by file name at any depth outside targets/ and test fixtures (GitLab #2673, #2674), with why; `--list` prints them too. */
export function securityNamedFiles(): ReadonlyMap<string, string> {
  return new Map([
    [WORKSPACE_SETTINGS, WORKSPACE_SETTINGS_REASON],
    [MANIFEST, `a package manifest, when the change is to anything but ${[...DEPENDENCY_KEYS].map((key) => `\`${key}\``).join(", ")} or a \`${PACKAGE_MANAGER}\` pnpm version within one major, when it changes \`${ENGINES}.${RUNTIME}\`, or when it sets a dependency to a specifier that is not a plain registry version range (GitLab #2674, #2705, #2715)`],
    [GITIGNORE, GITIGNORE_REASON],
    [LOCKFILE, "a pnpm lockfile, when an entry it adds or changes is not a registry resolution of a package at an exact version: a `link:`, `file:`, directory, git or tarball resolution, a new or retargeted alias, a changed integrity, or a change outside its importers, packages and snapshots (GitLab #2717)"],
    [NPMRC, NPMRC_REASON],
  ]);
}

// 511-R2-1: Vitest loads its configuration through Vite's esbuild bundle, which resolves an extensionless specifier and a
// folder's index file with these extensions, in this order, and a `.js`, `.mjs` or `.cjs` specifier to the TypeScript file
// beside it. The declaration file beside one is a candidate too (511-R3), so a type-only import of it is placed, not
// recorded as naming nothing.
const LOADER_EXTENSIONS = [".ts", ".mts", ".js", ".mjs", ".tsx", ".cts", ".cjs", ".json"] as const;
const TYPED_SIBLINGS: readonly (readonly [RegExp, readonly string[]])[] = [[/\.js$/, [".ts", ".tsx", ".d.ts"]], [/\.mjs$/, [".mts", ".d.mts"]], [/\.cjs$/, [".cts", ".d.cts"]]];

/**
 * The test-routing files (GitLab #2674): the named ones and every module the routing configurations import, each with
 * why, and the relative imports among them that name no file of the tree (`unplaced`). Unlike the rule-code and
 * test-selection closures, an import is followed into any folder of the tree (511-R1-2), to every file the configuration
 * loader could take for it (511-R2-1): the literal path, its TypeScript sibling, and the extension and index-file
 * candidates. Every candidate the tree holds is kept, so where the loader would pick one of several, the set holds them all.
 */
function testRoutingRead(reader: TreeReader): { files: Map<string, string>; unplaced: string[] } {
  const unplaced = new Set<string>();
  const anyFolder = (from: string, specifier: string): string[] | undefined => {
    if (!specifier.startsWith("./") && !specifier.startsWith("../")) return undefined;
    const target = posix.normalize(posix.join(posix.dirname(from), specifier));
    const candidates = target === ".." || target.startsWith("../") ? [] : [
      target,
      ...TYPED_SIBLINGS.flatMap(([pattern, exts]) => (pattern.test(target) ? exts.map((ext) => target.replace(pattern, ext)) : [])),
      ...LOADER_EXTENSIONS.map((ext) => `${target}${ext}`),
      ...LOADER_EXTENSIONS.map((ext) => `${target === "." ? "" : `${target}/`}index${ext}`),
    ];
    // 511-S3-1: a candidate that is a symbolic link, or lies under one, holds the link's text, not the file the loader
    // follows it to, so it places nothing; as launchConfigChain refuses one, an import with any linked candidate is unplaced.
    const held = candidates.filter((path) => reader.read(path) !== undefined || reader.linked(path));
    const found = held.filter((path) => !reader.linked(path));
    if (found.length === 0 || found.length < held.length) unplaced.add(`${from} imports ${JSON.stringify(specifier)}`);
    return found;
  };
  const files = new Map(TEST_ROUTING_REASONS);
  const entries: string[] = [...TEST_ROUTING_CONFIGS];
  for (const config of TEST_ROUTING_CONFIGS.filter((path) => VITEST_CONFIG_FILE.test(path))) {
    const text = reader.linked(config) ? undefined : reader.read(config);
    for (const path of text === undefined ? [] : configNamedFiles(config, text, reader)) {
      if (!files.has(path)) files.set(path, `a file ${config} names by path (a setup file, reporter, environment, runner or other file Vitest loads for the run), so part of what decides how the light suite runs (516-R1-2)`);
      // A test file's imports are the code it tests, not part of the run's setup.
      if (!VITEST_TEST_FILE.test(path)) entries.push(path);
    }
  }
  for (const entry of entries) {
    for (const path of importClosure(entry, (p) => reader.read(p), anyFolder)) if (!files.has(path)) files.set(path, `a module ${entry} imports, so part of what decides which tests the light suite collects or what its traced run records`);
  }
  return { files, unplaced: [...unplaced].sort() };
}

// 516-R1-2: Vitest loads its setup files, global setup, reporters, environment and runner from paths a configuration
// names as strings, relative to the root with or without `./` (Vitest 3.2.7 resolvePath), or to the configuration through
// `new URL(..., import.meta.url)`. So every string literal of a routing configuration that names a source file of the
// tree, either way, is a routing file, whatever option or constant holds it. That takes in the test file a delivery-lane
// configuration names as its whole `include`, which is what that lane's gate checks; the imports of a named file are
// followed unless it is a test file (Vitest's default test-file name), whose imports are the code under test. Left out:
// the module specifiers of the configuration's imports, which importClosure follows. Only the configuration's own text is
// read, not the constants of a module it imports.
const VITEST_CONFIG_FILE = /\.config\.[cm]?[jt]s$/;
const VITEST_TEST_FILE = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
const HOOK_EXTENSIONS = [".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"];

function configNamedFiles(config: string, text: string, reader: Pick<TreeReader, "read" | "linked">): string[] {
  const found = new Set<string>();
  const place = (literal: string): void => {
    if (literal === "" || literal.startsWith("/") || /[*?{}[\]\s:]/.test(literal)) return;
    const bases = [...new Set([posix.normalize(literal), posix.normalize(posix.join(posix.dirname(config), literal))])].filter((base) => base !== "." && base !== ".." && !base.startsWith("../"));
    for (const base of bases) {
      for (const path of HOOK_EXTENSIONS.includes(posix.extname(base)) ? [base] : HOOK_EXTENSIONS.map((ext) => `${base}${ext}`)) {
        if (!reader.linked(path) && reader.read(path) !== undefined) found.add(path);
      }
    }
  };
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) place(node.text);
    ts.forEachChild(node, visit);
  };
  visit(parsedSource(config, text));
  return [...found].sort();
}

const unplacedReason = (unplaced: readonly string[]): string => `a test-routing module's relative import names no file of the tree (${unplaced.join("; ")}), so the file the suite loads for it is not known and every change is reviewed until the import names one (511-R2-1)`;

/** A file named `name` (letter case and Unicode form folded) at any depth, outside the calibration targets and test fixtures. */
const namedFile = (name: string, path: string): boolean => fold(posix.basename(path)) === fold(name) && !path.startsWith("targets/") && !isTestSource(path);

/** A JSON value with every object's keys sorted, so two manifests compare by content, not by key order. */
function sortedJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(sortedJson).join(",")}]`;
  if (value !== null && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${sortedJson((value as Record<string, unknown>)[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

/** A manifest's top-level fields, or undefined when it is not one JSON object or repeats a key in any object. */
function manifestFields(path: string, text: string): Record<string, unknown> | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  let repeated = false;
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      const names = node.properties.map((p) => (p.name && (ts.isStringLiteral(p.name) || ts.isIdentifier(p.name)) ? p.name.text : undefined));
      if (names.includes(undefined) || new Set(names).size !== names.length) repeated = true;
    }
    ts.forEachChild(node, visit);
  };
  visit(ts.parseJsonText(path, text));
  return repeated ? undefined : (parsed as Record<string, unknown>);
}

const manifestReason = (detail: string): string => `a package manifest change that is not to dependencies or versions alone (${detail}): its \`scripts\`, settings and \`engines.runtime\` decide what \`pnpm install\` and CI's \`pnpm verify\` run, and under which Node (GitLab #2674, #2715)`;
const specifierReason = (entries: readonly string[]): string => `a package manifest dependency whose name is not shown to install the same registry package by a plain version range (${entries.join("; ")}): a \`link:\`, \`file:\`, \`workspace:\`, git, URL or tarball specifier, a dist-tag, or a new, retargeted, removed or cross-section \`npm:\` alias is not a version range of the package the code imports: it can hand the guarded launch and CI's test step code from the MR itself or from another source (GitLab #2705, 516-S2-1)`;

/**
 * GitLab #2674, #2705, #2715: why a changed package manifest is High, or undefined when only dependencies or versions
 * changed. The manifest is read from the MR's base and its head trees, not from the diff, which shows no key a changed
 * line sits under.
 */
function manifestChange(file: FileDiff, base: Pick<TreeReader, "read" | "linked">, head: Pick<TreeReader, "read" | "linked">): string | undefined {
  if (file.oldPath !== undefined) return manifestReason(`renamed from \`${file.oldPath}\``);
  if (base.linked(file.path) || head.linked(file.path)) return manifestReason("a symbolic link, or under one, at the base or the head");
  const before = base.read(file.path);
  const after = head.read(file.path);
  if (before === undefined) return manifestReason("added");
  if (after === undefined) return manifestReason("deleted");
  const [was, now] = [manifestFields(file.path, before), manifestFields(file.path, after)];
  if (!was || !now) return manifestReason("does not parse as one JSON object with unique keys at the base or the head, so what changed is not known");
  const sameMajor = (key: string): boolean => key === PACKAGE_MANAGER && pnpmMajor(was[key]) !== undefined && pnpmMajor(was[key]) === pnpmMajor(now[key]);
  const changed = [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((key) => !DEPENDENCY_KEYS.has(key) && !sameMajor(key) && sortedJson(was[key]) !== sortedJson(now[key])).sort();
  // GitLab #2715: `engines` that is not one object on a side may hide a runtime, so a change to it is High as a whole.
  const [enginesWas, enginesNow] = [was[ENGINES], now[ENGINES]];
  if (sortedJson(enginesWas) !== sortedJson(enginesNow)) {
    if ([enginesWas, enginesNow].some((value) => value !== undefined && !isObject(value))) changed.push(ENGINES);
    else if (sortedJson((enginesWas as Record<string, unknown> | undefined)?.[RUNTIME]) !== sortedJson((enginesNow as Record<string, unknown> | undefined)?.[RUNTIME])) changed.push(`${ENGINES}.${RUNTIME}`);
  }
  const specifiers = nonRegistrySpecifiers(was, now);
  const reasons = [...(changed.length > 0 ? [manifestReason(`changes ${changed.map((key) => `\`${key}\``).join(", ")}`)] : []), ...(specifiers.length > 0 ? [specifierReason(specifiers)] : [])];
  return reasons.length > 0 ? reasons.join("; and ") : undefined;
}

// GitLab #2717 (operator ruling 2026-12-09): a pnpm-lock.yaml line that points a dependency at a local or other
// non-registry source is High, which narrows the ruling on GitLab #2613 that the lockfile is an ordinary change; a
// registry version change stays ordinary. MEASURED on the issue with pnpm 11.1.3: package.json untouched, one importer
// line changed to `version: link:vendor/tsx`, and `CI=true pnpm install --frozen-lockfile` linked the MR's vendor/tsx,
// which tools/harvey-tsx then ran. Fail closed rather than one pattern per known form: the lockfile is parsed at the MR's
// base and its head, and a change keeps its rating only when every entry it adds or changes is read as a registry
// resolution of lockfile version 9.0 (lockfileFindings). Anything else is High: a `link:`, `file:`, directory, git or
// tarball resolution in any section, a new or retargeted alias, a changed integrity of a version the base already
// resolved, any change outside importers, packages and snapshots, another lockfile version, and a file added, deleted,
// renamed, linked, or one that is not one plain YAML document (an anchor, alias, tag, merge key or repeated key, which
// pnpm's own YAML reader may read otherwise).
const LOCKFILE = "pnpm-lock.yaml";
const LOCKFILE_VERSION = "9.0";
const LOCKFILE_UNCOMPARED = "the change was not compared with the lockfile at the MR's base";
const LOCKFILE_SECTIONS: ReadonlySet<string> = new Set(["importers", "packages", "snapshots"]);
const IMPORTER_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;
// The fields pnpm 11 writes beside a registry package's `resolution`: what its own manifest declares, none of which says
// where the package is fetched from. Any other field (`version`, `name`, `dependencies`, a new one) fails closed.
const PACKAGE_FIELDS: ReadonlySet<string> = new Set(["resolution", "engines", "cpu", "os", "libc", "hasBin", "peerDependencies", "peerDependenciesMeta", "deprecated", "bundledDependencies", "bundleDependencies"]);
const SNAPSHOT_FIELDS: ReadonlySet<string> = new Set(["dependencies", "optionalDependencies", "transitivePeerDependencies", "optional", "dev"]);
const SNAPSHOT_DEPENDENCIES = ["dependencies", "optionalDependencies"] as const;
// Linear by construction, as the specifier check is (516-S1-1): each optional part starts with a literal `.`, `-` or `+`.
const SEMVER_EXACT = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
// A package name holds no `@` after its scope, so the `@` before the version is the first one after the name.
const NAME_AT_VERSION = new RegExp(`^(${PACKAGE_NAME})@([^@]+)$`);
const INTEGRITY = /^(?:sha512|sha384|sha256|sha1)-[A-Za-z0-9+/]+={0,2}$/;
const PEER_CHARACTER = /^[0-9A-Za-z@._/+~-]$/;
const RESOLUTION_LIMIT = 256;

/** Whether `suffix` is a peer suffix: one or more balanced `(...)` groups of registry names and versions, nothing that names a protocol, path, hash or patch. */
function plainPeerSuffix(suffix: string): boolean {
  if (!suffix.startsWith("(") || suffix.length > 16 * RESOLUTION_LIMIT) return false;
  let depth = 0;
  for (const character of suffix) {
    if (character === "(") depth++;
    else if (character === ")") depth--;
    else if (depth === 0 || !PEER_CHARACTER.test(character)) return false;
    if (depth < 0) return false;
  }
  return depth === 0;
}

/** A resolved version as the lockfile writes it, with its peer suffix split off when `peers` allows one; undefined when the suffix is not plain. */
function withoutPeers(value: string, peers: boolean): string | undefined {
  const open = value.indexOf("(");
  if (open < 0) return value.length <= RESOLUTION_LIMIT ? value : undefined;
  return peers && open <= RESOLUTION_LIMIT && plainPeerSuffix(value.slice(open)) ? value.slice(0, open) : undefined;
}

/**
 * The registry package a dependency's resolved version installs: `name` itself for an exact version (`4.23.15`, with a
 * peer suffix), the target of an alias (`string-width@4.2.3`), or undefined for anything else (`link:`, `file:`, a git
 * or tarball URL, a range, a tag).
 */
function registryResolution(value: unknown, name: string): string | undefined {
  if (typeof value !== "string") return undefined;
  const version = withoutPeers(value, true);
  if (version === undefined) return undefined;
  if (SEMVER_EXACT.test(version)) return name;
  const alias = NAME_AT_VERSION.exec(version);
  return alias && SEMVER_EXACT.test(alias[2]!) ? alias[1] : undefined;
}

/** Whether a `packages` (no peer suffix) or `snapshots` key names one registry package at one exact version. */
function registryKey(key: string, peers: boolean): boolean {
  const version = withoutPeers(key, peers);
  const named = version === undefined ? null : NAME_AT_VERSION.exec(version);
  return named !== null && SEMVER_EXACT.test(named[2]!);
}

/** A registry resolution: one integrity and nothing else (no `tarball`, `directory`, `repo`, `commit`, `path` or `type`). */
const integrityOnly = (resolution: unknown): boolean => isObject(resolution) && Object.keys(resolution).length === 1 && typeof resolution.integrity === "string" && resolution.integrity.length <= 1024 && INTEGRITY.test(resolution.integrity);

/** Every `name -> target` alias the base lockfile already resolves, in its importers and its snapshots. */
function lockfileAliases(lock: Record<string, unknown>): Set<string> {
  const pairs = new Set<string>();
  const add = (name: string, value: unknown): void => {
    const target = registryResolution(value, name);
    if (target !== undefined && target !== name) pairs.add(`${name}\0${target}`);
  };
  for (const importer of isObject(lock.importers) ? Object.values(lock.importers) : []) {
    for (const section of IMPORTER_SECTIONS) {
      const deps = isObject(importer) ? importer[section] : undefined;
      for (const [name, dep] of isObject(deps) ? Object.entries(deps) : []) add(name, isObject(dep) ? dep.version : undefined);
    }
  }
  for (const snapshot of isObject(lock.snapshots) ? Object.values(lock.snapshots) : []) {
    for (const section of SNAPSHOT_DEPENDENCIES) {
      const deps = isObject(snapshot) ? snapshot[section] : undefined;
      for (const [name, value] of isObject(deps) ? Object.entries(deps) : []) add(name, value);
    }
  }
  return pairs;
}

/**
 * GitLab #2717: each entry the head lockfile adds or changes that is not read as a registry resolution, named with its
 * section. An entry the head no longer holds is a removed dependency and keeps its rating; an entry equal to the base's is
 * not read, so a link the base already holds (a workspace importer's) does not make every later bump High.
 */
function lockfileFindings(was: Record<string, unknown>, now: Record<string, unknown>): string[] {
  if (was.lockfileVersion !== LOCKFILE_VERSION || now.lockfileVersion !== LOCKFILE_VERSION) return [`lockfile version ${JSON.stringify(was.lockfileVersion)} at the base and ${JSON.stringify(now.lockfileVersion)} at the head, where the rule reads only ${JSON.stringify(LOCKFILE_VERSION)}`];
  const found = [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((key) => !LOCKFILE_SECTIONS.has(key) && sortedJson(was[key]) !== sortedJson(now[key])).sort().map((key) => `changes \`${key}\``);
  const odd = [...LOCKFILE_SECTIONS].filter((section) => [was[section], now[section]].some((value) => value !== undefined && !isObject(value)));
  if (odd.length > 0) return [...found, ...odd.map((section) => `\`${section}\` is not one map at the base or the head`)];
  const section = (lock: Record<string, unknown>, name: string): Record<string, unknown> => (isObject(lock[name]) ? lock[name] : {});
  const aliases = lockfileAliases(was);
  // An alias is a registry resolution of another package; a lockfile-only change may not introduce or retarget one.
  const installs = (name: string, value: unknown): boolean => {
    const target = registryResolution(value, name);
    return target === name || (target !== undefined && aliases.has(`${name}\0${target}`));
  };
  const changed = (base: Record<string, unknown>, head: Record<string, unknown>): [string, unknown][] => Object.entries(head).filter(([key, value]) => !Object.hasOwn(base, key) || sortedJson(base[key]) !== sortedJson(value));
  for (const [path, importer] of changed(section(was, "importers"), section(now, "importers"))) {
    const baseImporter = section(was, "importers")[path];
    const before = isObject(baseImporter) ? baseImporter : {};
    if (!isObject(importer)) {
      found.push(`\`importers[${JSON.stringify(path)}]\` is not one map`);
      continue;
    }
    const other = [...new Set([...Object.keys(before), ...Object.keys(importer)])].filter((key) => !(IMPORTER_SECTIONS as readonly string[]).includes(key) && sortedJson(before[key]) !== sortedJson(importer[key]));
    for (const key of other.sort()) found.push(`changes \`importers[${JSON.stringify(path)}].${key}\``);
    for (const name of IMPORTER_SECTIONS) {
      const [deps, baseDeps] = [importer[name], before[name]];
      if (deps !== undefined && !isObject(deps)) {
        found.push(`\`importers[${JSON.stringify(path)}].${name}\` is not one map`);
        continue;
      }
      for (const [dep, entry] of changed(isObject(baseDeps) ? baseDeps : {}, deps ?? {})) {
        const fields = isObject(entry) ? Object.keys(entry).sort().join(",") : "";
        // The specifier is read as the manifest rule reads it (GitLab #2705), and the version must install the package it names.
        const target = isObject(entry) ? registryTarget(entry.specifier) : undefined;
        const plain = fields === "specifier,version" && target !== undefined && registryResolution((entry as Record<string, unknown>).version, dep) === (target === "" ? dep : target) && installs(dep, (entry as Record<string, unknown>).version);
        if (!plain) found.push(`\`importers[${JSON.stringify(path)}].${name}.${dep}\`: ${JSON.stringify(entry)}`);
      }
    }
  }
  const basePackages = section(was, "packages");
  for (const [key, entry] of changed(basePackages, section(now, "packages"))) {
    const known = isObject(basePackages[key]) ? (basePackages[key] as Record<string, unknown>).resolution : undefined;
    const plain = registryKey(key, false) && isObject(entry) && Object.keys(entry).every((field) => PACKAGE_FIELDS.has(field)) && integrityOnly(entry.resolution) && (known === undefined || sortedJson(known) === sortedJson(entry.resolution));
    if (!plain) found.push(`\`packages.${key}\`: ${JSON.stringify(isObject(entry) && Object.keys(entry).every((field) => PACKAGE_FIELDS.has(field)) ? { resolution: entry.resolution, ...(known === undefined ? {} : { baseResolution: known }) } : entry)}`);
  }
  for (const [key, entry] of changed(section(was, "snapshots"), section(now, "snapshots"))) {
    const plain = registryKey(key, true) && isObject(entry) && Object.keys(entry).every((field) => SNAPSHOT_FIELDS.has(field))
      && SNAPSHOT_DEPENDENCIES.every((name) => entry[name] === undefined || (isObject(entry[name]) && Object.entries(entry[name]).every(([dep, value]) => installs(dep, value))))
      && (entry.transitivePeerDependencies === undefined || (Array.isArray(entry.transitivePeerDependencies) && entry.transitivePeerDependencies.every((name) => typeof name === "string")))
      && ["optional", "dev"].every((flag) => entry[flag] === undefined || typeof entry[flag] === "boolean");
    if (!plain) found.push(`\`snapshots.${key}\`: ${JSON.stringify(entry)}`);
  }
  return found;
}

/** A YAML node as plain data, every map an object with no prototype; called only on a document lockfileFields accepted. */
function plainYaml(node: unknown): unknown {
  if (isMap(node)) {
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const pair of node.items) out[(pair.key as { value: string }).value] = plainYaml(pair.value);
    return out;
  }
  if (isSeq(node)) return node.items.map(plainYaml);
  return isScalar(node) ? node.value : null;
}

// The last few lockfile texts read: a history run and a rule-data comparison read the same lockfile many times.
const lockfileCache = new Map<string, Record<string, unknown> | string>();

/** A lockfile's top-level fields, or why it is not read: not one YAML document, or one that uses YAML pnpm may read otherwise. */
function lockfileFields(text: string): Record<string, unknown> | string {
  const key = createHash("sha256").update(text).digest("hex");
  const cached = lockfileCache.get(key);
  if (cached !== undefined) return cached;
  const result = parseLockfile(text);
  if (lockfileCache.size >= 8) lockfileCache.delete(lockfileCache.keys().next().value!);
  lockfileCache.set(key, result);
  return result;
}

function parseLockfile(text: string): Record<string, unknown> | string {
  const docs = parseAllDocuments(text, { uniqueKeys: true, merge: false });
  if (!Array.isArray(docs) || docs.length !== 1) return "is not one YAML document";
  const [doc] = docs;
  const problem = [...doc!.errors, ...doc!.warnings][0];
  if (problem) return `does not parse as plain YAML (${problem.code})`;
  if (doc!.directives?.yaml.explicit) return "names a YAML version";
  let odd: string | undefined;
  visit(doc!, {
    Node(_key, node: YamlNode) {
      odd = isAlias(node) ? "an alias" : node.anchor ? "an anchor" : node.tag ? "an explicit tag" : undefined;
      return odd === undefined ? undefined : visit.BREAK;
    },
    Pair(_key, pair) {
      const name = isPair(pair) && isScalar(pair.key) ? pair.key.value : undefined;
      odd = typeof name !== "string" ? "a key that is not a string" : name === "<<" ? "a merge key" : name === "__proto__" ? "a `__proto__` key" : undefined;
      return odd === undefined ? undefined : visit.BREAK;
    },
  });
  if (odd !== undefined) return `uses ${odd}, which pnpm's YAML reader may read otherwise`;
  const fields = plainYaml(doc!.contents);
  return isObject(fields) ? fields : "is not one YAML map";
}

const lockfileReason = (detail: string): string => `a pnpm lockfile change not shown to resolve every dependency it adds or changes from the registry by name and exact version (${detail}): a \`link:\`, \`file:\`, directory, git or tarball resolution, a new or retargeted alias, or a changed integrity can hand the guarded launch and CI's test step code from the MR itself or from another source (GitLab #2717)`;
const LOCKFILE_FINDINGS_SHOWN = 5;

/** GitLab #2717: why a changed pnpm-lock.yaml is High, or undefined when every entry it adds or changes is a registry resolution. Read from the base and the head trees. */
function lockfileChange(file: FileDiff, base: Pick<TreeReader, "read" | "linked">, head: Pick<TreeReader, "read" | "linked">): string | undefined {
  if (file.oldPath !== undefined) return lockfileReason(`renamed from \`${file.oldPath}\``);
  if (base.linked(file.path) || head.linked(file.path)) return lockfileReason("a symbolic link, or under one, at the base or the head");
  const before = base.read(file.path);
  const after = head.read(file.path);
  if (before === undefined) return lockfileReason("added");
  if (after === undefined) return lockfileReason("deleted");
  const [was, now] = [lockfileFields(before), lockfileFields(after)];
  if (typeof was === "string" || typeof now === "string") return lockfileReason(`${typeof was === "string" ? `at the base it ${was}` : `at the head it ${now as string}`}, so what changed is not known`);
  const found = lockfileFindings(was, now);
  if (found.length === 0) return undefined;
  const more = found.length - LOCKFILE_FINDINGS_SHOWN;
  return lockfileReason(`${found.slice(0, LOCKFILE_FINDINGS_SHOWN).join("; ")}${more > 0 ? `; and ${more} more` : ""}`);
}

// GitLab #2757: the directories under targets/ and the test fixtures whose lockfile Harvey's own tooling installs from,
// each with the install that reads it. namedFile leaves those folders out, so without this list a lockfile-only edit
// there pointed an `npm ci` at a tarball whose install script ran, rated Medium (MEASURED by the security review of
// GitHub PR 16, finding 16-S1-1). A reviewed list, not discovery: an install's working directory, or the directory it
// copies a lockfile from, is a value the code computes, so src/installed-lockfiles.test.ts counts every install call in
// the tree, file by file, against a reviewed table that names the directory each one reads, and fails on a call or a
// directory it does not account for. `*` matches one path segment, letter case and Unicode form folded.
const INSTALLED_DIRECTORIES: ReadonlyMap<string, string> = new Map([
  ["targets/calibration/test-quality", "`npm ci` in src/cli/fixture-drift.ts (`pnpm stryker-fixture-drift`) installs this directory's package-lock.json, with install scripts off and a throwaway HOME (GitLab #2805)"],
  ["src/__fixtures__/journey-run/*", "`npm ci` in src/journey-run.runners.test.ts (`pnpm test:journey-runners`, the GitLab heavy:journey-runners job) installs a copy of this fixture's package.json and package-lock.json, with install scripts off and a throwaway HOME (GitLab #2805)"],
  ["targets/sample-app", "`npm ci --ignore-scripts` in tools/sample-app-proof.mjs (`node tools/sample-app-proof.mjs`) installs a copy of this directory's package.json and package-lock.json, and the sandboxed stand-up (`dynamic-validate --execute`) installs a run copy of them where the client-code sandbox exists and in this directory itself where it does not; `npm run build` and `npm test` then run the manifest's scripts"],
]);

/** The directories Harvey's own tooling installs a lockfile from, with the install (GitLab #2757); `--list` prints them too. */
export function securityInstalledDirectories(): ReadonlyMap<string, string> {
  return INSTALLED_DIRECTORIES;
}

// 44-A1-1: npm (11.17.0, @npmcli/config loadLocalPrefix) walks up from the folder it starts in, and a parent folder whose
// package.json lists that folder under `workspaces` becomes the install root: `npm ci` then reads the parent's lockfile
// and .npmrc. So for a directory installed where it is, each folder above it, up to but not including the repository
// root, is rated as the directory itself is: its manifest (a change to `workspaces` is High, as any key but dependencies
// and versions is, and so is one that does not parse), its lockfiles and its package-manager settings files. Every
// installed directory counts as installed where it is unless COPIED_OUT names it, so a new entry gets this by default.
// (Pinning the install with `--prefix` was tried and taken out, 44-S4-1: npm then reads <prefix>/etc/npmrc, a tracked path,
// as its global settings file.)
const COPIED_OUT: ReadonlyMap<string, string> = new Map([
  ["src/__fixtures__/journey-run/*", "src/journey-run.runners.test.ts copies the fixture's package.json and package-lock.json into a cache folder under HOME and installs there, outside the repository"],
]);
const INSTALLED_IN_PLACE: readonly string[] = [...INSTALLED_DIRECTORIES.keys()].filter((dir) => !COPIED_OUT.has(dir));
const ancestorsOf = (dir: string): string[] => {
  const found: string[] = [];
  for (let at = posix.dirname(dir); at !== "." && at !== "/" && at !== ""; at = posix.dirname(at)) found.push(at);
  return found;
};

/** The INSTALLED_DIRECTORIES entry whose directory holds `path`, or the folder above an in-place one that does, folded. */
function installedDirectory(path: string): { dir: string; ancestorOf?: string } | undefined {
  const dir = fold(posix.dirname(path));
  const own = [...INSTALLED_DIRECTORIES.keys()].find((glob) => globMatches(fold(glob), dir));
  if (own !== undefined) return { dir: own };
  for (const installed of INSTALLED_IN_PLACE) {
    const ancestor = ancestorsOf(installed).find((above) => globMatches(fold(above), dir));
    if (ancestor !== undefined) return { dir: ancestor, ancestorOf: installed };
  }
  return undefined;
}

// npm's lockfile and shrinkwrap, read by shape (npmLockfileFindings). Every other file an install there reads for where
// it fetches from or what it runs first is High on any change: yarn's and bun's lockfiles, whose shapes no rule reads,
// and each package manager's settings files.
const NPM_LOCKFILES: ReadonlySet<string> = new Set(["package-lock.json", "npm-shrinkwrap.json"]);
const INSTALL_SETTINGS: ReadonlySet<string> = new Set([NPMRC, ".yarnrc", ".yarnrc.yml", "yarn.lock", "bun.lock", "bun.lockb", "bunfig.toml", WORKSPACE_SETTINGS, ".pnpmfile.cjs", ".pnpmfile.mjs"]);
type InstallInput = { dir: string; ancestorOf?: string; name: string; kind: "pnpm-lockfile" | "npm-lockfile" | "manifest" | "settings" };

/** What `path` is to an install of a directory Harvey installs from, or undefined when it is none of its inputs. */
function installInput(path: string): InstallInput | undefined {
  const where = installedDirectory(path);
  if (where === undefined) return undefined;
  const name = fold(posix.basename(path));
  const is = (names: Iterable<string>): string | undefined => [...names].find((n) => fold(n) === name);
  const pnpm = is([LOCKFILE]);
  if (pnpm) return { ...where, name: pnpm, kind: "pnpm-lockfile" };
  const npm = is(NPM_LOCKFILES);
  if (npm) return { ...where, name: npm, kind: "npm-lockfile" };
  const manifest = is([MANIFEST]);
  if (manifest) return { ...where, name: manifest, kind: "manifest" };
  const settings = is(INSTALL_SETTINGS);
  return settings ? { ...where, name: settings, kind: "settings" } : undefined;
}

const installedBy = (input: InstallInput): string =>
  input.ancestorOf === undefined
    ? `; Harvey's own tooling installs from \`${input.dir}\`: ${INSTALLED_DIRECTORIES.get(input.dir)} (GitLab #2757)`
    : `; \`${input.dir}\` is a folder above \`${input.ancestorOf}\`, which Harvey's own tooling installs in place (${INSTALLED_DIRECTORIES.get(input.ancestorOf)}), and npm takes it as the install root, reading its lockfile and settings, once its package.json lists that folder under \`workspaces\` (44-A1-1, GitLab #2757)`;

// npm 7 and later write lockfile version 3 (2 adds a copy for npm 6), and every lockfile Harvey installs is version 3, so
// the rule reads 3 only. A registry entry is one package at one exact version, fetched from the public registry's own
// tarball URL for that name and version, with an integrity. Anything else fails closed: a `link`, a git, file or other
// tarball URL, a new or retargeted alias (an entry's `name`), a changed integrity of a version the base already
// resolved, a field npm writes for none of those (`inBundle`, a new one), and any change outside `packages` but the
// root's own `name` and `version`. npm replaces the registry host of a `resolved` URL with the configured registry, which
// an .npmrc beside the lockfile sets; that file is High on any change (INSTALL_SETTINGS).
// 44-S1-1 (supervisor ruling on PR 44, the stricter reading of "an ordinary registry bump"): `npm ci` runs every package's
// install script, where pnpm at the root runs only the builds pnpm-workspace.yaml's `allowBuilds` approves. So a registry
// entry is ordinary only when it bumps a package the base lockfile already resolves, by its exact name (letter case and
// scope count), at any key, and declares no install script (`hasInstallScript`) that no base entry of that name declared.
// A new package name, direct, transitive, nested or behind an alias, and a newly declared install script are High.
const NPM_LOCKFILE_VERSION = 3;
const NPM_TOP_FREE: ReadonlySet<string> = new Set(["name", "version", "packages"]);
const NPM_ROOT_FIELDS: ReadonlySet<string> = new Set(["name", "version", "license", "engines", ...SPECIFIER_KEYS, "peerDependenciesMeta"]);
const NPM_PACKAGE_FIELDS: ReadonlySet<string> = new Set(["version", "resolved", "integrity", "name", "dev", "optional", "devOptional", "peer", "license", "engines", "bin", "cpu", "os", "libc", "funding", "hasInstallScript", "deprecated", "dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta"]);
const NPM_REGISTRY = "https://registry.npmjs.org/";
const NPM_PACKAGE_KEY = new RegExp(`^(?:node_modules/${PACKAGE_NAME}/)*node_modules/(${PACKAGE_NAME})$`);

/** Whether every specifier of an entry's dependency sections is a plain registry range or an alias of one. */
const plainSpecifiers = (entry: Record<string, unknown>): boolean =>
  SPECIFIER_KEYS.every((section) => entry[section] === undefined || (isObject(entry[section]) && Object.values(entry[section]).every((spec) => registryTarget(spec) !== undefined)));

/**
 * GitLab #2757: each entry an installed package-lock.json adds or changes that is not read as a registry resolution, as
 * lockfileFindings reads pnpm's. An entry the head no longer holds is a removed dependency and keeps its rating.
 */
function npmLockfileFindings(was: Record<string, unknown>, now: Record<string, unknown>): string[] {
  if (was.lockfileVersion !== NPM_LOCKFILE_VERSION || now.lockfileVersion !== NPM_LOCKFILE_VERSION) return [`lockfile version ${JSON.stringify(was.lockfileVersion)} at the base and ${JSON.stringify(now.lockfileVersion)} at the head, where the rule reads only ${NPM_LOCKFILE_VERSION}`];
  const found = [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((key) => !NPM_TOP_FREE.has(key) && sortedJson(was[key]) !== sortedJson(now[key])).sort().map((key) => `changes \`${key}\``);
  if ([was.packages, now.packages].some((value) => !isObject(value))) return [...found, "`packages` is not one object at the base or the head"];
  const [before, after] = [was.packages as Record<string, unknown>, now.packages as Record<string, unknown>];
  // 44-S1-1: the package names the base resolves, at any key, and those whose base entry declares an install script.
  const packageName = (key: string, entry: unknown): string | undefined => {
    const named = NPM_PACKAGE_KEY.exec(key);
    return named === null ? undefined : isObject(entry) && typeof entry.name === "string" ? entry.name : named[1];
  };
  const [baseNames, baseScripted] = [new Set<string>(), new Set<string>()];
  for (const [key, entry] of Object.entries(before)) {
    const name = packageName(key, entry);
    if (name === undefined) continue;
    baseNames.add(name);
    if (isObject(entry) && entry.hasInstallScript === true) baseScripted.add(name);
  }
  for (const [key, entry] of Object.entries(after)) {
    const base = Object.hasOwn(before, key) ? before[key] : undefined;
    if (base !== undefined && sortedJson(base) === sortedJson(entry)) continue;
    const named = NPM_PACKAGE_KEY.exec(key);
    let plain: boolean;
    if (key === "") plain = isObject(entry) && Object.keys(entry).every((field) => NPM_ROOT_FIELDS.has(field)) && plainSpecifiers(entry);
    else if (!named || !isObject(entry) || !Object.keys(entry).every((field) => NPM_PACKAGE_FIELDS.has(field))) plain = false;
    else {
      const prior = isObject(base) ? base : undefined;
      const pkg = typeof entry.name === "string" ? entry.name : named[1]!;
      const version = typeof entry.version === "string" && entry.version.length <= RESOLUTION_LIMIT && SEMVER_EXACT.test(entry.version) ? entry.version : undefined;
      const tarball = version === undefined ? undefined : `${NPM_REGISTRY}${pkg}/-/${pkg.slice(pkg.lastIndexOf("/") + 1)}-${version}.tgz`;
      plain = tarball !== undefined && entry.resolved === tarball && typeof entry.integrity === "string" && entry.integrity.length <= 1024 && INTEGRITY.test(entry.integrity)
        // An alias (`name`) may only stay what the base already resolved at this key.
        && (entry.name === undefined ? prior?.name === undefined : prior?.name === entry.name)
        && !(prior !== undefined && prior.version === entry.version && prior.resolved === entry.resolved && prior.integrity !== entry.integrity)
        && plainSpecifiers(entry);
    }
    if (!plain) {
      found.push(`\`packages[${JSON.stringify(key)}]\`: ${JSON.stringify(isObject(entry) ? { version: entry.version, resolved: entry.resolved, integrity: entry.integrity, ...(entry.name === undefined ? {} : { name: entry.name }), ...Object.fromEntries(Object.entries(entry).filter(([field]) => !NPM_PACKAGE_FIELDS.has(field))) } : entry)}`);
      continue;
    }
    const name = key === "" ? undefined : packageName(key, entry);
    if (name !== undefined && !baseNames.has(name)) found.push(`\`packages[${JSON.stringify(key)}]\`: a package the base lockfile resolves nowhere, \`${name}\`, whose install scripts \`npm ci\` runs (44-S1-1)`);
    else if (name !== undefined && isObject(entry) && entry.hasInstallScript === true && !baseScripted.has(name)) found.push(`\`packages[${JSON.stringify(key)}]\`: \`${name}\` newly declares an install script (\`hasInstallScript\`), which \`npm ci\` runs (44-S1-1)`);
  }
  return found;
}

const npmLockfileReason = (detail: string): string => `an npm lockfile change not shown to resolve every package it adds or changes from the public registry by name and exact version (${detail}): a \`link\`, a git, file or other tarball URL, a new or retargeted alias, or a changed integrity can hand the install code from the MR itself or from another source, and the install runs its scripts; and a package name the base did not resolve, or an install script no base entry of its name declared, is code \`npm ci\` runs that the diff does not show (44-S1-1)`;

/** GitLab #2757: why a changed installed package-lock.json is High, or undefined when every entry it adds or changes is a registry resolution. */
function npmLockfileChange(file: FileDiff, base: Pick<TreeReader, "read" | "linked">, head: Pick<TreeReader, "read" | "linked">): string | undefined {
  if (file.oldPath !== undefined) return npmLockfileReason(`renamed from \`${file.oldPath}\``);
  if (base.linked(file.path) || head.linked(file.path)) return npmLockfileReason("a symbolic link, or under one, at the base or the head");
  const before = base.read(file.path);
  const after = head.read(file.path);
  if (before === undefined) return npmLockfileReason("added");
  if (after === undefined) return npmLockfileReason("deleted");
  const [was, now] = [manifestFields(file.path, before), manifestFields(file.path, after)];
  if (!was || !now) return npmLockfileReason("does not parse as one JSON object with unique keys at the base or the head, so what changed is not known");
  const found = npmLockfileFindings(was, now);
  if (found.length === 0) return undefined;
  const more = found.length - LOCKFILE_FINDINGS_SHOWN;
  return npmLockfileReason(`${found.slice(0, LOCKFILE_FINDINGS_SHOWN).join("; ")}${more > 0 ? `; and ${more} more` : ""}`);
}

// GitLab #2819 (operator ruling 2026-12-11): every file behind the `pnpm verify` script chain is High with the security
// pass. CI's verify job runs `pnpm verify` (.github/workflows/ci.yml), so the exit status of the wrappers that chain
// starts (tools/local-yield.mjs, the vendored verify-guard) is the job's result for the same MR. Computed from the
// package.json, pnpm-lock.yaml and pnpm-workspace.yaml of each tree rated, not listed: the files and folders the scripts
// reached from `verify` name, and the target of every `link:` or `file:` value those three files hold (dependencies,
// overrides and resolutions, every lockfile section), so a newly linked package is covered the day it lands.
// reviewAnswer reads the chain from the MR's base, from main when the tool runs from it, and from the head, and rates a
// changed path against the union, so an MR that takes a wrapper out of the chain is still rated by the chain its base
// runs, and one that points `verify` at a new script has that script rated by its head's chain. Nothing is run: the
// scripts are read as words, by the command-word model at OPERAND_BINS: a command word it has no model for is not
// read past. Each script is followed once (a visited set), through each script call the model reads (`pnpm run
// <script>`, `pnpm <name>` where the model allows it, `node --run <script>`), and through the `pre` and `post` script of
// each name. The modules a chain file imports, and configuration a step's tool reads by itself, are not followed
// (GitLab #2823 asks the operator). Fail closed (53-S1-1, 53-S1-2, 53-S2-1): whatever the words do not model makes every
// changed path High, with the reason: a manifest or lockfile that does not parse, shell syntax (quoting, expansion,
// redirection, globbing), an environment assignment whose value is not a plain word, `env` with an option, a command
// word with no model, a command that changes folder or runs text as a command, npm, npx, yarn, bun or corepack
// anywhere, a script call that names no script or that pnpm may run as its own command, a `link:` or `file:` value the
// rule does not place, and a path or target outside the repository or through a symbolic link. A tree without a
// package.json, or whose package.json has no `verify` script, has no script chain to follow.
const VERIFY_ENTRY = "verify";
const SCRIPT_LIMIT = 4096;
const SHELL_SYNTAX = /[$`'"()<>*?[\]{}~!#\\\r\n]/;
const UNFOLLOWED_RUNNERS: ReadonlySet<string> = new Set(["npm", "npx", "yarn", "pnpx", "bun", "bunx", "corepack"]);
// Words that change the folder the rest of the script runs in, or run other text as a command (53-S1-1 (e)); not read
// wherever they stand.
const UNFOLLOWED_SHELL: ReadonlySet<string> = new Set(["cd", "pushd", "popd", "eval", "exec", "source", ".", "xargs", "sudo", "command", "builtin"]);
// 53-S2-1: the command words the rule has a model for. Every other word in command position (a segment's first word
// after its assignments, the word after `env`, after `--` and after a wrapper below) makes the chain not known.
//   - a path: a word with a slash, shaped like a file name, or naming a file or folder at the repository root. The file
//     or folder is in the chain; the words after it are read as operands.
//   - `node`: its operands are read; `--run <script>` and `--run=<script>` are followed as a script call; `-e`, `-p`,
//     `--eval` and `--print` run text as code and are not read.
//   - `pnpm`: `pnpm run <script>` (or `run-script`) is followed; a bare `pnpm <name>` only when the name holds a `:`
//     (no pnpm command does), or is one of PNPM_BARE_SCRIPTS, measured under the pinned pnpm.
//   - `env`: its assignments are read, an option is not; the word after them is a command.
//   - OPERAND_BINS, dependency binaries whose words are read as operands, and WRAPPER_BINS, a dependency binary that
//     runs the words after it as a command.
// An operand, the plain value of an assignment and a path in command position are each also followed as a script call
// when they name a script of package.json (53-S3-1), since the program handed one may run that script.
const OPERAND_BINS: ReadonlySet<string> = new Set(["eslint", "knip"]);
const WRAPPER_BINS: ReadonlySet<string> = new Set(["verify-guard"]);
// Script names this repository's verify chain calls as bare `pnpm <name>`. MEASURED 2026-12-11, hosted verify job
// 150162948305 under pnpm 11.1.3: each printed its script's command line (`$ eslint .`, `$ knip`, `$ tools/harvey-tsx
// src/cli/validate-test-only-exports.ts`), so pnpm ran the script, not a command of its own. src/review-scope.test.ts
// fails while package.json pins any other pnpm, so a pnpm that gains a command of one of these names is measured
// before it is read past. A pin a PR moves is rated by the dependency rules (GitLab #2674), not here.
const PNPM_BARE_SCRIPTS: ReadonlySet<string> = new Set(["lint", "knip", "test-only-exports"]);
const ENV_ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/;
// A value an assignment may set and still be read: one plain word, no path, option or further assignment in it.
const PLAIN_ENV_VALUE = /^[A-Za-z0-9_:,+@%]*$/;
const LOCAL_SPECIFIER = /^(?:link:|file:)/i;
const LOCAL_ANYWHERE = /(?:link|file):/i;
const BARE_PATH_SPECIFIER = /^(?:\.{1,2}\/|\/|~\/)/;
// A word shaped like a file name: an extension, or a dotfile. Read as a path whether or not the tree holds it, so a
// file the MR adds under that name is the chain's from its first commit.
const FILE_NAME_SHAPE = /^(?:[^./][^/]*\.[A-Za-z0-9]+|\.[^./][^/]*)$/;

/** The verify chain of one tree: each path, or directory, the chain runs or reads, with why; and why the chain is not known, when it is not. */
type VerifyChain = { paths: ReadonlyMap<string, string>; unread: readonly string[] };

function verifyChainOf(reader: TreeReader): VerifyChain {
  const paths = new Map<string, string>();
  const unread: string[] = [];
  const add = (from: string, target: string, why: string): void => {
    if (/^(?:\/|~|[A-Za-z]:)/.test(target)) return void unread.push(`${why} names \`${target}\`, outside the repository`);
    const path = posix.normalize(posix.join(from, target)).replace(/\/+$/, "");
    if (path === "." || path === "") return void unread.push(`${why} names the repository root`);
    if (path === ".." || path.startsWith("../")) return void unread.push(`${why} names \`${target}\`, outside the repository`);
    if (reader.linked(path)) return void unread.push(`${why} names \`${path}\`, a symbolic link or under one`);
    if (!paths.has(path)) paths.set(path, why);
  };
  // 53-S1-2: every `link:` or `file:` string value, and every map key that holds one, at any depth of `value`, each
  // resolved against `from`. A key of the form `<name>@link:<target>` (a lockfile package key) is placed by its target;
  // a value or key that holds `link:` or `file:` anywhere but at its start is not placed, so the chain is not known.
  const placeLocal = (value: unknown, from: string, where: string): void => {
    const stack: [unknown, string][] = [[value, where]];
    for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
      const [node, at] = next;
      if (typeof node === "string") {
        if (LOCAL_SPECIFIER.test(node)) add(from, node.slice(5), `the target of \`${at}\` (${JSON.stringify(node)})`);
        else if (LOCAL_ANYWHERE.test(node)) unread.push(`\`${at}\` holds ${JSON.stringify(node)}, a \`link:\` or \`file:\` value the rule does not place`);
      } else if (Array.isArray(node)) node.map((item, i): [unknown, string] => [item, `${at}[${i}]`]).reverse().forEach((entry) => stack.push(entry));
      else if (isObject(node)) {
        const children: [unknown, string][] = [];
        for (const [key, child] of Object.entries(node)) {
          const keyed = /^((?:@[^@/]+\/)?[^@]+)@((?:link|file):.*)$/i.exec(key);
          if (keyed) add(from, keyed[2]!.slice(5), `the target of the key \`${at}.${key}\``);
          else if (LOCAL_ANYWHERE.test(key)) unread.push(`\`${at}\` has the key ${JSON.stringify(key)}, a \`link:\` or \`file:\` value the rule does not place`);
          children.push([child, `${at}.${key}`]);
        }
        // Pushed last to first, so the walk reads the values in the file's order.
        children.reverse().forEach((entry) => stack.push(entry));
      }
    }
  };
  if (reader.linked(MANIFEST)) return { paths, unread: [`${MANIFEST} is a symbolic link`] };
  const text = reader.read(MANIFEST);
  if (text === undefined) return { paths, unread };
  const manifest = manifestFields(MANIFEST, text);
  if (!manifest) return { paths, unread: [`${MANIFEST} does not parse as one JSON object with unique keys`] };
  for (const section of SPECIFIER_KEYS) {
    const entries = manifest[section];
    if (entries !== undefined && !isObject(entries)) unread.push(`${MANIFEST}'s \`${section}\` is not one object of names to specifiers`);
    for (const [name, spec] of isObject(entries) ? Object.entries(entries) : []) {
      if (typeof spec !== "string") continue;
      if (LOCAL_SPECIFIER.test(spec)) add(".", spec.slice(5), `the target of the \`${section}.${name}\` dependency of ${MANIFEST} (${JSON.stringify(spec)})`);
      // A version range (`~2.9.1`) is not a path, whatever it starts with.
      else if (BARE_PATH_SPECIFIER.test(spec) && registryTarget(spec) === undefined) add(".", spec, `the target of the \`${section}.${name}\` dependency of ${MANIFEST} (${JSON.stringify(spec)})`);
    }
  }
  // 53-S1-2: the manifest's overrides and resolutions (pnpm's `pnpm.overrides` among them) can point any dependency, a
  // transitive one too, at a local folder.
  for (const key of ["pnpm", "resolutions", "overrides"]) if (manifest[key] !== undefined) placeLocal(manifest[key], ".", `${MANIFEST} ${key}`);
  for (const [file, kind] of [[LOCKFILE, "lockfile"], [WORKSPACE_SETTINGS, "workspace"]] as const) {
    if (reader.linked(file)) {
      unread.push(`${file} is a symbolic link`);
      continue;
    }
    const raw = reader.read(file);
    const fields = raw === undefined ? undefined : lockfileFields(raw);
    if (typeof fields === "string") unread.push(`${file} ${fields}`);
    if (!isObject(fields)) continue;
    if (kind === "workspace") {
      for (const [section, value] of Object.entries(fields)) placeLocal(value, ".", `${file} ${section}`);
      continue;
    }
    // A lockfile's importer entries are relative to the importer's folder; every other `link:` or `file:` value
    // (snapshots, top-level overrides, packages) to the lockfile's own folder, the repository root.
    for (const [key, entry] of isObject(fields.packages) ? Object.entries(fields.packages) : []) {
      const resolution = isObject(entry) ? entry.resolution : undefined;
      if (isObject(resolution) && typeof resolution.directory === "string") add(".", resolution.directory, `the directory \`packages.${key}\` in ${file} resolves to`);
    }
    if (fields.importers !== undefined && !isObject(fields.importers)) unread.push(`${file}'s \`importers\` is not one map`);
    for (const [importer, entry] of isObject(fields.importers) ? Object.entries(fields.importers) : []) placeLocal(entry, importer, `${file} importers[${JSON.stringify(importer)}]`);
    for (const [section, value] of Object.entries(fields)) if (section !== "importers") placeLocal(value, ".", `${file} ${section}`);
  }
  const scripts = manifest.scripts;
  if (scripts !== undefined && !isObject(scripts)) return { paths, unread: [...unread, `${MANIFEST}'s \`scripts\` is not one object`] };
  if (!isObject(scripts) || !Object.hasOwn(scripts, VERIFY_ENTRY)) return { paths, unread };
  const seen = new Set<string>();
  let rootNames: Set<string> | undefined;
  const queue = [VERIFY_ENTRY];
  for (let name = queue.shift(); name !== undefined; name = queue.shift()) {
    if (seen.has(name)) continue;
    seen.add(name);
    for (const hook of [`pre${name}`, `post${name}`]) if (Object.hasOwn(scripts, hook)) queue.push(hook);
    const script = scripts[name];
    const where = `the ${MANIFEST} script \`${name}\``;
    if (typeof script !== "string") {
      unread.push(`${where} is not a string`);
      continue;
    }
    if (script.length > SCRIPT_LIMIT) {
      unread.push(`${where} is longer than ${SCRIPT_LIMIT} characters`);
      continue;
    }
    const shell = SHELL_SYNTAX.exec(script);
    if (shell) {
      unread.push(`${where} uses shell syntax the rule does not follow (${JSON.stringify(shell[0])})`);
      continue;
    }
    // 53-S1-1 (c): a word with a slash or shaped like a file name is a path whether or not the tree holds it; any other
    // word is one when the repository root holds a file or folder of that name (read from the root's listing, so a
    // folder is never read as a file). The root itself (`eslint .`) is the tool's input, the whole repository.
    const isPath = (value: string): boolean => value.includes("/") || FILE_NAME_SHAPE.test(value) || (rootNames ??= new Set(reader.list(""))).has(value);
    // 53-S3-1: a program the chain hands a word may run the script of that name (a wrapper's `pnpm run "$1"`), so a word
    // naming a script of package.json is followed as a script call as well, wherever it stands.
    const scriptWord = (value: string): void => {
      if (Object.hasOwn(scripts, value)) queue.push(value);
    };
    const operand = (word: string): void => {
      const value = word.startsWith("-") ? (word.includes("=") ? word.slice(word.indexOf("=") + 1) : "") : word;
      if (value === "" || value.includes("://") || posix.normalize(value).replace(/\/+$/, "") === ".") return;
      scriptWord(value);
      if (isPath(value)) add(".", value, `named by ${where}`);
    };
    const callScript = (call: string, target: string | undefined): void => {
      if (target === undefined || target.startsWith("-") || !Object.hasOwn(scripts, target)) unread.push(`${where} runs \`${call}${target === undefined ? "" : ` ${target}`}\`, which does not name a script of ${MANIFEST}`);
      else queue.push(target);
    };
    for (const segment of script.split(/&&|\|\||[;|&]/)) {
      const words = segment.trim().split(/\s+/).filter((word) => word !== "");
      let command = true;
      let node = false;
      for (let i = 0; i < words.length; i++) {
        const word = words[i]!;
        // 53-S1-1 (a), (b), 53-S2-1 (4): an assignment is read only when its value is a plain word, and that word is read
        // as an operand, so a root file it names is in the chain.
        const assignment = ENV_ASSIGNMENT.exec(word);
        if (assignment) {
          if (!PLAIN_ENV_VALUE.test(assignment[2]!)) unread.push(`${where} sets \`${assignment[1]}\` to ${JSON.stringify(assignment[2])}, a value the rule does not read`);
          else operand(assignment[2]!);
          continue;
        }
        if (word === "--") {
          command = true;
          continue;
        }
        if (UNFOLLOWED_RUNNERS.has(word)) {
          unread.push(`${where} runs \`${word}\`, whose scripts or packages the rule does not follow`);
          command = false;
          continue;
        }
        // `.` runs a file only as the command; as an operand (`eslint .`) it is the repository root.
        if (UNFOLLOWED_SHELL.has(word) && (word !== "." || command)) {
          unread.push(`${where} runs \`${word}\`, which changes the folder the rest runs in or runs other text as a command`);
          command = false;
          continue;
        }
        if (word === "env") {
          // An option of env changes how it reads the words after it, so the rest of the segment is not read.
          if (words[i + 1]?.startsWith("-")) {
            unread.push(`${where} runs \`env ${words[i + 1]}\`, an option of env the rule does not read`);
            break;
          }
          command = true;
          continue;
        }
        if (word === "pnpm") {
          command = false;
          const next = words[i + 1];
          if (next === "run" || next === "run-script") {
            callScript(`pnpm ${next}`, words[i + 2]);
            i += 2;
          } else {
            // 53-S2-1 (1), (2): `pnpm <name>` runs pnpm's own command of that name when it has one (`ci`, `with`).
            if (next?.startsWith("-")) {
              // An option of pnpm changes how it reads the words after it, so the rest of the segment is not read.
              callScript("pnpm", next);
              break;
            }
            if (next === undefined || !Object.hasOwn(scripts, next)) callScript("pnpm", next);
            else if (next.includes(":")) queue.push(next);
            else if (!PNPM_BARE_SCRIPTS.has(next)) unread.push(`${where} runs \`pnpm ${next}\`, which pnpm runs as its own command when it has one of that name; only \`pnpm run ${next}\`, or a name holding \`:\`, is read as the script`);
            else queue.push(next);
            i += 1;
          }
          continue;
        }
        if (word === "node") {
          command = false;
          node = true;
          continue;
        }
        if (command) {
          command = false;
          if (WRAPPER_BINS.has(word)) command = true;
          else if (OPERAND_BINS.has(word)) continue;
          else if (!word.startsWith("-") && isPath(word)) {
            scriptWord(word);
            add(".", word, `named by ${where}`);
          } else unread.push(`${where} runs \`${word}\`, a command the rule has no model for`);
          continue;
        }
        // 53-S2-1 (3): Node runs a package.json script by `--run`.
        if (node && (word === "--run" || word.startsWith("--run="))) {
          if (word === "--run") callScript("node --run", words[++i]);
          else callScript("node --run", word.slice("--run=".length));
          continue;
        }
        if (node && /^(?:-e|-p|--eval|--print)(?:=|$)/.test(word)) {
          unread.push(`${where} runs \`node ${word}\`, which runs text as code`);
          continue;
        }
        operand(word);
      }
    }
  }
  return { paths, unread };
}

/** The chains of several trees as one: every path any of them names, and every reason any of them is not known, each with its tree. */
function verifyChainUnion(chains: readonly { label: string; chain: VerifyChain }[]): VerifyChain {
  const paths = new Map<string, string>();
  for (const { chain } of chains) for (const [path, why] of chain.paths) if (!paths.has(path)) paths.set(path, why);
  return { paths, unread: chains.flatMap(({ label, chain }) => chain.unread.map((why) => `${why}, at ${label}`)) };
}

/** The chain entry `paths` names, folded (GitLab #2677): the entry itself or a file under it. */
function verifyChainMatch(chain: VerifyChain, paths: readonly string[]): { path: string; key: string } | undefined {
  for (const path of paths) {
    const folded = fold(path);
    for (const key of chain.paths.keys()) if (folded === fold(key) || folded.startsWith(`${fold(key)}/`)) return { path, key };
  }
  return undefined;
}

const VERIFY_CHAIN_REASON = "the `pnpm verify` chain, which CI's verify job runs and whose exit status is that job's result for the same MR (GitLab #2819)";

/**
 * GitLab #2613: tsconfig.json and every file its `extends` chain names, each mapped to the file that names it
 * (tsconfig.json to itself). It does not emulate tsx's resolution; it accepts only what names one file of the tree
 * plainly, and refuses (throws) on anything else (498-S1-1): an `extends` entry that is not a relative path to a `.json`
 * file (a package specifier resolves through node_modules, a workspace link or the package's own `exports`), a target
 * outside the repository, a target or root that is a symbolic link or lies under one, and a target the tree does not
 * hold at exactly that path (a case-variant name, an ignored or untracked file). tsconfig.json itself may be absent.
 */
export function launchConfigChain(reader: Pick<TreeReader, "read" | "linked">): Map<string, string> {
  const refuse = (why: string): never => {
    throw new Error(`review-scope: ${why}; refusing to rate, because the file tsx would load for it is not one the review rules can name (GitLab #2613)`);
  };
  if (reader.linked(LAUNCH_CONFIG)) refuse(`${LAUNCH_CONFIG} is a symbolic link`);
  const chain = new Map<string, string>();
  const queue: [string, string][] = [[LAUNCH_CONFIG, LAUNCH_CONFIG]];
  for (let next = queue.shift(); next !== undefined; next = queue.shift()) {
    const [path, namedBy] = next;
    if (chain.has(path)) continue;
    chain.set(path, namedBy);
    const text = reader.read(path);
    if (text === undefined) continue;
    const parsed = ts.parseConfigFileTextToJson(path, text);
    if (parsed.error) refuse(`${path} does not parse as a TypeScript configuration (${ts.flattenDiagnosticMessageText(parsed.error.messageText, " ")}), so the files its \`extends\` names are not known`);
    const extended: unknown = (parsed.config as { extends?: unknown } | undefined)?.extends;
    for (const specifier of extended === undefined ? [] : Array.isArray(extended) ? extended : [extended]) {
      if (typeof specifier !== "string") refuse(`${path} has an \`extends\` entry that is not a string`);
      const named = JSON.stringify(specifier);
      if (!/^\.\.?\//.test(specifier as string) || !(specifier as string).endsWith(".json")) refuse(`${path} extends ${named}, which is not a relative path to a .json file`);
      const target = posix.normalize(posix.join(posix.dirname(path), specifier as string));
      if (target === ".." || target.startsWith("../")) refuse(`${path} extends ${named}, which is outside the repository`);
      if (reader.linked(target)) refuse(`${path} extends ${named}, and ${target} is a symbolic link or lies under one`);
      if (reader.read(target) === undefined) refuse(`${path} extends ${named}, and the tree holds no file at exactly ${target}`);
      queue.push([target, path]);
    }
  }
  return chain;
}

/**
 * GitLab #2662 (498-R1-1): the test-selection CLI and every `src/` module it imports, each mapped to why it is in the
 * security pass, read from the tree so a renamed or new module is covered the day it lands. The entry itself missing
 * from a tree is refused, as a missing guard is: the rule would otherwise name nothing.
 */
function testSelectionModules(reader: TreeReader): Map<string, string> {
  if (reader.read(TEST_SELECTION_ENTRY) === undefined) throw new Error(`review-scope: the test-selection CLI ${TEST_SELECTION_ENTRY} is missing from the tree under review, so the modules that decide which tests a merge request runs are not known; name its new path in src/review-scope.ts (GitLab #2662)`);
  return new Map(importClosure(TEST_SELECTION_ENTRY, (path) => reader.read(path)).map((path) => [path, TEST_SELECTION_REASONS.get(path) ?? `a module ${TEST_SELECTION_ENTRY} imports, so part of the rule that decides which tests a merge request runs`]));
}

/**
 * One file's change: its head path (or a deletion's old path), a rename's old path, changed lines (all,
 * then added and removed), and the head blob id. `unreadable` marks a change whose lines the diff does
 * not show: git printed it as binary, or it names a non-empty head blob with no hunk.
 */
export type FileDiff = { path: string; oldPath?: string; lines: string[]; added: string[]; /** The head line number of each added line, in step with `added`, when the hunk headers gave it. */ addedAt?: number[]; removed: string[]; postImage?: string; symlink: boolean; unreadable?: true };

/** Undo git's C-style path quoting (`"x\tb"`, octal UTF-8 bytes); an unquoted path is returned as is. */
function unquote(token: string): string {
  if (!token.startsWith('"')) return token;
  const escapes: Record<string, number> = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, "\\": 92 };
  const bytes: number[] = [];
  // GitLab #1933: the token ends at its closing quote, not at the line's last character (git may follow
  // it with a tab).
  for (let i = 1; i < token.length && token[i] !== '"'; i++) {
    if (token[i] !== "\\") {
      bytes.push(...Buffer.from(token[i]!, "utf8"));
      continue;
    }
    const next = token[++i]!;
    if (/[0-7]/.test(next)) {
      bytes.push(parseInt(token.slice(i, i + 3), 8));
      i += 2;
    } else bytes.push(escapes[next] ?? next.charCodeAt(0));
  }
  return Buffer.from(bytes).toString("utf8");
}

/** A path token from a diff line, unquoted and without its `a/`/`b/` prefix; undefined for /dev/null. */
function pathToken(raw: string, prefix: "a/" | "b/" | ""): string | undefined {
  const path = unquote(raw);
  if (path === "/dev/null") return undefined;
  return prefix && path.startsWith(prefix) ? path.slice(prefix.length) : path;
}

/** The two `diff --git` header paths. Unquoted paths may hold spaces, so an unrenamed `a/P b/P` splits at its middle. */
function headerPaths(rest: string): [string, string] {
  const quotedA = /^"(?:[^"\\]|\\.)*"/.exec(rest)?.[0];
  if (quotedA) return [pathToken(quotedA, "a/") ?? "", pathToken(rest.slice(quotedA.length + 1), "b/") ?? ""];
  const quotedB = rest.indexOf(' "b/');
  if (quotedB >= 0) return [pathToken(rest.slice(0, quotedB), "a/") ?? "", pathToken(rest.slice(quotedB + 1), "b/") ?? ""];
  const half = (rest.length - 1) / 2;
  if (Number.isInteger(half) && rest.slice(2, half) === rest.slice(half + 3)) return [rest.slice(2, half), rest.slice(half + 3)];
  const split = rest.indexOf(" b/");
  return split < 0 ? [rest.slice(2), rest.slice(2)] : [rest.slice(2, split), rest.slice(split + 3)];
}

// Git's id of the empty blob: a new empty file has a head blob and, rightly, no hunk.
const EMPTY_BLOB = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
const headerToken = (raw: string): string => (raw.startsWith('"') ? raw : raw.replace(/\t$/, ""));

/** Parse `git diff` text into one entry per changed file. */
export function parseUnifiedDiff(diff: string): FileDiff[] {
  const files: FileDiff[] = [];
  let current: FileDiff | undefined;
  // Inside a hunk, a removed `-- x` or added `++ x` line reads as `--- x`/`+++ x`: content, not a header.
  let inHunk = false;
  const hunks = new Set<FileDiff>();
  let headLine: number | undefined;
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      const [oldPath, path] = headerPaths(line.slice("diff --git ".length));
      current = { path, lines: [], added: [], removed: [], symlink: false, ...(oldPath !== path ? { oldPath } : {}) };
      files.push(current);
      inHunk = false;
      continue;
    }
    if (!current) continue;
    if (line.startsWith("@@")) {
      inHunk = true;
      hunks.add(current);
      const header = /^@@ -\d+(?:,\d+)? \+(\d+)/.exec(line);
      headLine = header ? Number(header[1]) : undefined;
    }
    else if (inHunk) {
      if (line.startsWith("+") || line.startsWith("-")) {
        current.lines.push(line.slice(1));
        (line.startsWith("+") ? current.added : current.removed).push(line.slice(1));
        if (line.startsWith("+")) {
          (current.addedAt ??= []).push(headLine ?? 0);
          if (headLine !== undefined) headLine++;
        }
      } else if (line.startsWith(" ") && headLine !== undefined) headLine++;
      continue;
    }
    // !246 review 246-S2-1: a `-diff` or `binary` attribute, or one NUL byte, makes git print the change
    // as binary, and then no line rule sees it.
    if (/^Binary files .* differ$/.test(line) || line === "GIT binary patch") current.unreadable = true;
    const index = /^index ([0-9a-f]+)\.\.([0-9a-f]+)(?: (\d+))?$/.exec(line);
    if (index) {
      if (!/^0+$/.test(index[2]!)) current.postImage = index[2];
      if (index[3] === "120000") current.symlink = true;
    } else if (/^(?:new file mode|deleted file mode|new mode) 120000$/.test(line)) current.symlink = true;
    else if (line.startsWith("rename from ")) current.oldPath = pathToken(line.slice("rename from ".length), "");
    else if (line.startsWith("rename to ")) current.path = pathToken(line.slice("rename to ".length), "") ?? current.path;
    // GitLab #1933: git ends a `---`/`+++` path that holds a space with a tab, which is not part of the path.
    // A quoted path is followed by that tab too; `unquote` stops at the closing quote instead.
    else if (line.startsWith("--- ")) {
      const old = pathToken(headerToken(line.slice(4)), "a/");
      if (old && old !== current.path) current.oldPath = old;
    } else if (line.startsWith("+++ ")) current.path = pathToken(headerToken(line.slice(4)), "b/") ?? current.path;
  }
  for (const file of files) if (file.postImage && !file.symlink && !hunks.has(file) && !EMPTY_BLOB.startsWith(file.postImage)) file.unreadable = true;
  // !246 review 246-S1-3: a path that is absolute or climbs out of the repository is refused, so nothing
  // outside the checkout is read or given a tier.
  for (const file of files) {
    for (const path of file.oldPath ? [file.path, file.oldPath] : [file.path]) {
      if (path === "" || posix.isAbsolute(path) || posix.normalize(path).split("/")[0] === "..") throw new Error(`review-scope: refusing a diff path outside the repository: ${JSON.stringify(path)}`);
    }
  }
  return files;
}

/**
 * The source files a TypeScript entry point is made of (254-R1-1): `entry` and every `src/` module it reaches
 * through a relative import, export-from, dynamic `import()` or type `import()`, transitively. `read` returns a
 * path's content or undefined. Package and `node:` imports are not followed. The CLI uses it to name the rule
 * code it is running, so a list of those files never has to be kept by hand. `resolve` maps an importing file and a
 * specifier to a tree path; the default keeps `src/` modules only (the test-routing closure passes one that keeps any).
 */
export function importClosure(entry: string, read: (path: string) => string | undefined, resolve: Resolver = resolveSpecifier): string[] {
  const seen = new Set<string>();
  const queue = [entry];
  for (let path = queue.shift(); path !== undefined; path = queue.shift()) {
    if (seen.has(path)) continue;
    const source = read(path);
    if (source === undefined) continue;
    seen.add(path);
    queue.push(...moduleImports(path, source, resolve));
  }
  return [...seen].sort();
}

// GitLab #2750: a file's syntax tree, parsed once per path, kind and text. An answer reads mostly the same files from the
// base, main and the head, and the CLI computes it again after each batch of reads; every caller only reads the tree.
// The oldest entry goes first past the limit, so a long `history` run holds no more than PARSED_LIMIT trees.
const PARSED_LIMIT = 512;
const parsed = new Map<string, ts.SourceFile>();
function parsedSource(path: string, text: string, kind?: ts.ScriptKind): ts.SourceFile {
  const key = `${kind ?? ""}\0${path}\0${text}`;
  const known = parsed.get(key);
  if (known) return known;
  const file = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, kind);
  parsed.set(key, file);
  if (parsed.size > PARSED_LIMIT) parsed.delete(parsed.keys().next().value!);
  return file;
}

/** The modules one file names through a relative import, export-from, dynamic `import()` or type `import()`, as `resolve` maps them (`src/` ones by default). */
/** Maps an importing file and a specifier to the tree paths it may name. */
type Resolver = (from: string, specifier: string) => string | readonly string[] | undefined;

function moduleImports(path: string, source: string, resolve: Resolver = resolveSpecifier): string[] {
  const targets: string[] = [];
  const visit = (n: ts.Node): void => {
    const specifier =
      (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier) ? n.moduleSpecifier.text
      : ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0]) ? n.arguments[0].text
      : ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal) ? n.argument.literal.text
      : undefined;
    const target = specifier === undefined ? undefined : resolve(path, specifier);
    if (typeof target === "string") targets.push(target);
    else if (target) targets.push(...target);
    ts.forEachChild(n, visit);
  };
  visit(parsedSource(path, source));
  return targets;
}

/** Every `path` value anywhere in the spawn policy: call sites, their inputs, guards, runtime tests. */
export function policyPaths(policy: unknown): Set<string> {
  const paths = new Set<string>();
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(walk);
    else if (value && typeof value === "object") {
      for (const [key, child] of Object.entries(value)) {
        if (key === "path" && typeof child === "string") paths.add(child);
        else walk(child);
      }
    }
  };
  walk(policy);
  return paths;
}

// GitLab #2436: the modules that bound what a child running client code, or reading a client's checkout, can reach:
// its environment, its sandbox and the git Harvey starts in a client checkout, each with the refusals that stop such a
// child. A module that imports one of them builds such a child's environment or holds such a refusal for its caller:
// src/scan/scanner-root.ts builds every scanner child's environment and refuses a scanner rooted in a client checkout,
// but starts no child itself, so the spawn policy does not name it. Read from each changed file's head source; a test
// file is left to the test rules.
const CLIENT_ISOLATION: ReadonlyMap<string, string> = new Map([
  ["src/client-child-env.ts", "the environment of every child that runs client code (GitLab #2350)"],
  ["src/client-git.ts", "the one place Harvey starts git in a client checkout, and its refusals (GitLab #2348)"],
  ["src/client-sandbox.ts", "the sandbox of a child that runs client code (GitLab #2383)"],
]);

type SecurityKind = "guard" | "policy" | "isolation" | "redactor" | "child-process" | "line";
type SecurityReason = SecurityMatch & { kind: SecurityKind };

/** Every reason one changed file is in the security pass's scope, strongest first. */
function securityReasons(file: FileDiff, spawnPolicyPaths: ReadonlySet<string>, source: string | undefined, guardExports: ReadonlyMap<string, string> = new Map(), guardMethods: ReadonlyMap<string, ReadonlySet<string>> = new Map(), launchConfig: ReadonlyMap<string, string> = new Map(), testSelection: ReadonlyMap<string, string> = new Map(), twins: ReadonlyMap<string, readonly string[]> = new Map(), headLinks: ReadonlySet<string> = new Set(), testRouting: ReadonlyMap<string, string> = TEST_ROUTING_REASONS, manifests?: ManifestVerdicts, routingUnplaced: readonly string[] = [], verifyChain?: VerifyChain, diffPaths: ReadonlySet<string> = new Set()): SecurityReason[] {
  const paths = file.oldPath ? [file.path, file.oldPath] : [file.path];
  const reasons: SecurityReason[] = [];
  // GitLab #2677: every path rule below that raises a file matches through `foldedKey`, so a spelling a case-insensitive
  // checkout writes over the rule's path is rated as that path is.
  const guard = ruleMatch(GUARD_PATHS, paths);
  if (guard) reasons.push({ kind: "guard", path: guard.path, reason: `${GUARD_PATHS.get(guard.key)!}${variantOf(guard.path, guard.key)}` });
  const stored = paths.find((p) => fold(p).startsWith(`${fold(SPAWN_POLICY_FOLDER)}/`));
  if (stored) reasons.push({ kind: "guard", path: stored, reason: SPAWN_POLICY_FOLDER_REASON });
  const policyCode = ruleMatch(SPAWN_POLICY_CODE, paths);
  if (policyCode) reasons.push({ kind: "guard", path: policyCode.path, reason: `${SPAWN_POLICY_CODE.get(policyCode.key)!}${variantOf(policyCode.path, policyCode.key)}` });
  const deciding = ruleMatch(LAUNCH_CONFIG_SET, paths) ??ruleMatch(launchConfig, paths) ?? ruleMatch(testSelection, paths);
  if (deciding) {
    const key = deciding.key;
    const why = key === LAUNCH_CONFIG ? LAUNCH_CONFIG_REASON : launchConfig.has(key) ? `a TypeScript configuration \`${launchConfig.get(key)}\` extends, so tsx reads it with ${LAUNCH_CONFIG} for every Harvey CLI tools/harvey-tsx starts` : testSelection.get(key)!;
    reasons.push({ kind: "guard", path: deciding.path, reason: `${why}${variantOf(deciding.path, key)}` });
  }
  const redactionInput = ruleMatch(REDACTION_INPUTS, paths);
  if (redactionInput) reasons.push({ kind: "guard", path: redactionInput.path, reason: `${REDACTION_INPUTS.get(redactionInput.key)!}${variantOf(redactionInput.path, redactionInput.key)}` });
  const routing = ruleMatch(testRouting, paths);
  if (routing) reasons.push({ kind: "guard", path: routing.path, reason: `${testRouting.get(routing.key)!}${variantOf(routing.path, routing.key)}` });
  // 511-R2-1: with a routing import placed nowhere in this tree, the file the suite loads for it may be any file (an
  // untracked one some step writes, or one behind a linked folder), so no changed path is known to be outside it.
  if (routingUnplaced.length > 0) reasons.push({ kind: "guard", path: file.path, reason: unplacedReason(routingUnplaced) });
  const ignoreFile = paths.find((p) => namedFile(GITIGNORE, p));
  if (ignoreFile) reasons.push({ kind: "guard", path: ignoreFile, reason: `${GITIGNORE_REASON}${variantOf(posix.basename(ignoreFile), GITIGNORE)}` });
  const workspace = paths.find((p) => namedFile(WORKSPACE_SETTINGS, p));
  if (workspace) reasons.push({ kind: "guard", path: workspace, reason: `${WORKSPACE_SETTINGS_REASON}${variantOf(posix.basename(workspace), WORKSPACE_SETTINGS)}` });
  // Without verdicts read from the base and the head (reviewAnswer computes them), a manifest change is not known to be
  // dependencies only, so it is High.
  const manifest = paths.find((p) => namedFile(MANIFEST, p));
  const manifestWhy = manifest === undefined ? undefined : manifests === undefined || !manifests.has(file.path) ? manifestReason(MANIFEST_UNCOMPARED) : manifests.get(file.path);
  if (manifest && manifestWhy !== undefined) reasons.push({ kind: "guard", path: manifest, reason: `${manifestWhy}${variantOf(posix.basename(manifest), MANIFEST)}` });
  // GitLab #2717: the lockfile the same way, compared with its base by reviewAnswer.
  const lockfile = paths.find((p) => namedFile(LOCKFILE, p));
  const lockfileWhy = lockfile === undefined ? undefined : manifests === undefined || !manifests.has(file.path) ? lockfileReason(LOCKFILE_UNCOMPARED) : manifests.get(file.path);
  if (lockfile && lockfileWhy !== undefined) reasons.push({ kind: "guard", path: lockfile, reason: `${lockfileWhy}${variantOf(posix.basename(lockfile), LOCKFILE)}` });
  const npmrc = paths.find((p) => namedFile(NPMRC, p));
  if (npmrc) reasons.push({ kind: "guard", path: npmrc, reason: `${NPMRC_REASON}${variantOf(posix.basename(npmrc), NPMRC)}` });
  // GitLab #2757: the inputs of an install Harvey's own tooling runs, under targets/ or a test fixture too, by the same
  // rules; the lockfile and manifest compared with their base by reviewAnswer.
  const install = paths.map((p) => ({ p, input: installInput(p) })).find((m) => m.input !== undefined);
  if (install) {
    const input = install.input!;
    const uncompared = input.kind === "manifest" ? manifestReason(MANIFEST_UNCOMPARED) : input.kind === "pnpm-lockfile" ? lockfileReason(LOCKFILE_UNCOMPARED) : npmLockfileReason(LOCKFILE_UNCOMPARED);
    const why = input.kind === "settings" ? `a \`${input.name}\` in a directory an install reads it in: it decides where the install fetches from or what it runs, and no rule reads its entries, so any change is High` : manifests === undefined || !manifests.has(file.path) ? uncompared : manifests.get(file.path);
    if (why !== undefined) reasons.push({ kind: "guard", path: install.p, reason: `${why}${installedBy(input)}${variantOf(posix.basename(install.p), input.name)}` });
  }
  // GitLab #2819: a file the verify chain runs or reads, and every changed path while the chain is not known.
  const chained = verifyChain === undefined ? undefined : verifyChainMatch(verifyChain, paths);
  if (chained) reasons.push({ kind: "guard", path: chained.path, reason: `${VERIFY_CHAIN_REASON}: \`${chained.key}\`, ${verifyChain!.paths.get(chained.key)}${fold(chained.path) === fold(chained.key) ? variantOf(chained.path, chained.key) : ""}` });
  if (verifyChain !== undefined && verifyChain.unread.length > 0) reasons.push({ kind: "guard", path: file.path, reason: `${VERIFY_CHAIN_REASON}, which is not known (${verifyChain.unread.join("; ")}), so no changed path is known to be outside it` });
  // Every segment, the last one too: a link named node_modules is the directory the launch resolves through (502-S1-2).
  const ignored = paths.flatMap((p) => p.split("/").map((dir) => ({ p, key: foldedKey(IGNORED_RUNTIME_DIRECTORIES, dir) }))).find((m) => m.key !== undefined);
  if (ignored) reasons.push({ kind: "guard", path: ignored.p, reason: IGNORED_RUNTIME_DIRECTORIES.get(ignored.key!)! });
  // 502-S1-2: a link added or changed anywhere can stand in for a directory the launch or test selection reads (a link
  // `src/cli/node_modules -> ../../vendor/nm` hands every bare import under src/cli/ to tracked vendor/ code), and the
  // files behind it then carry no rule of their own. A deleted link has no head target. Link-ness is read from the head
  // tree's entry mode (`headLinks`) as well as the diff, which prints no mode line for a pure rename (502-S2-1).
  if ((file.symlink && file.postImage) || headLinks.has(file.path)) reasons.push({ kind: "guard", path: file.path, reason: "a symbolic link added or changed: it can stand in for a directory the launch or test selection reads (a link named node_modules resolves every bare import beneath it to the files it points at), so what it points at is reviewed with it (502-S1-2)" });
  const policy = ruleMatch(spawnPolicyPaths, paths);
  if (policy) reasons.push({ kind: "policy", path: file.path, reason: `an input of an audited child-process policy row${variantOf(policy.path, policy.key)}` });
  const isolation = ruleMatch(CLIENT_ISOLATION, paths);
  if (isolation) reasons.push({ kind: "isolation", path: isolation.path, reason: `a client-isolation module: ${CLIENT_ISOLATION.get(isolation.key)}${variantOf(isolation.path, isolation.key)}` });
  else if (CODE_PATH.test(file.path) && !paths.some(isTestSource)) {
    // The head source, and the removed lines too (413-R1-2): the edit that drops a file's isolation import and hands its
    // child another environment is the one this rule exists for, and a deletion has no head source at all. A removed line
    // is read for any relative module specifier in quotes, so the `} from "..."` line of a multi-line import counts alone.
    // A removed line is resolved against the path it was removed from, a rename's old path (413-R2-1).
    const removedSpecifiers = file.removed.flatMap((line) => [...line.matchAll(/["'`](\.\.?\/[^"'`\s]+)["'`]/g)].map((m) => resolveSpecifier(file.oldPath ?? file.path, m[1]!)));
    const imports = [...(source === undefined ? [] : moduleImports(file.path, source)), ...removedSpecifiers];
    const imported = imports.find((target) => target !== undefined && foldedKey(CLIENT_ISOLATION, target) !== undefined);
    if (imported) reasons.push({ kind: "isolation", path: file.path, reason: `imports the client-isolation module \`${imported}\`, so it builds the environment of, or holds a refusal for, a child that runs client code or reads a client checkout` });
  }
  // After the path rules, so a variant of a rule path is named by that rule first.
  const twin = paths.map((p) => ({ p, others: twins.get(p) ?? [] })).find((t) => t.others.length > 0);
  if (twin) reasons.push({ kind: "guard", path: twin.p, reason: `collides with ${twin.others.map((o) => `\`${o}\``).join(", ")} in the head tree: the paths differ only in letter case or Unicode form, so a case-insensitive checkout (macOS APFS) writes one over the other (GitLab #2677)` });
  // GitLab #2846: the two redaction rules read names, so they must not read text that is not code. A JSON file declares and
  // calls nothing (its keys and strings are data); a TypeScript or JavaScript test file's string literals are fixtures and
  // expected values. Anything else, a test's identifiers and every non-test source included, is read as before.
  const data = paths.every((p) => JSON_FILE.test(p));
  const testCode = !data && paths.every((p) => CODE_PATH.test(p) && isTestSource(p)) && !(source !== undefined && (REDACTOR_DECLARATION.test(source) || file.lines.some((l) => SENSITIVE_LINE[1]![0].test(l))) && importsChangedModule(file.path, source, diffPaths));
  // Blanking only removes text, so a source the rule does not match as written is not parsed at all.
  const redactorSource = data ? undefined : testCode && source !== undefined && REDACTOR_DECLARATION.test(source) ? withoutStringLiterals(file.path, source) : source;
  const redactor = redactorSource === undefined ? undefined : REDACTOR_DECLARATION.exec(redactorSource);
  if (redactor) reasons.push({ kind: "redactor", path: file.path, reason: `declares the redactor \`${redactor[1] ?? redactor[2]}\`` });
  SENSITIVE_LINE.forEach(([pattern, label], i) => {
    if (i === 1 && data) return;
    const lines = i === 1 && testCode && source !== undefined && file.lines.some((l) => pattern.test(l)) ? [...file.removed, ...addedWithoutStrings(file, source)] : file.lines;
    if (lines.some((l) => pattern.test(l))) reasons.push({ kind: i === 0 ? "child-process" : "line", path: file.path, reason: `changes ${label}` });
  });
  for (const [name, module] of guardExports) {
    const named = new RegExp(`(?<![\\w$])${name.replace(/\$/g, "\\$")}(?![\\w$])`);
    if (module !== file.path && file.lines.some((l) => named.test(l))) {
      reasons.push({ kind: "line", path: file.path, reason: `changes a use of \`${name}\` (\`${module}\`)` });
      break;
    }
  }
  const use = source !== undefined && guardExports.size > 0 && CODE_PATH.test(file.path) && !GUARD_PATHS.has(file.path) ? guardUse(file.path, source, guardExports) : undefined;
  if (use) {
    // GitLab #1934: redaction removed through a local wrapper (`const safe = (v) => redactSecrets(v)`; `safe(x)`
    // becomes `x`) names no guard export and no redactor declaration, so the line rules above never see it.
    for (const [alias, via] of use.aliases) {
      if (file.lines.some((l) => named(alias).test(l))) {
        reasons.push({ kind: "line", path: file.path, reason: `changes a use of \`${alias}\`, a local binding of a call to \`${via}\` (\`${guardExports.get(via)}\`)` });
        break;
      }
    }
    // GitLab #1932: `state.secrets.assertArgvClean(...)` names no export, only a method of an exported class.
    // A file that imports a guard module or names its exports is the evidence the receiver is that class.
    for (const [method, modules] of guardMethods) {
      const module = [...modules].find((m) => use.modules.has(m));
      if (module !== undefined && file.lines.some((l) => new RegExp(`\\.\\s*${method.replace(/\$/g, "\\$")}\\s*(?:\\?\\.\\s*)?\\(`).test(l))) {
        reasons.push({ kind: "line", path: file.path, reason: `changes a call to \`.${method}()\`, a method of an exported class or object of \`${module}\`` });
        break;
      }
    }
  }
  return reasons;
}

const CODE_PATH = /\.[cm]?[jt]sx?$/;
const JSON_FILE = /\.json$/i;

/** Every path a diff changes, both paths of a rename. */
const changedPathSet = (files: readonly FileDiff[]): ReadonlySet<string> => new Set(files.flatMap((f) => (f.oldPath ? [f.path, f.oldPath] : [f.path])));

/**
 * Whether a test file imports, directly, a non-test module the same diff changes (GitLab #2846, review 75-S2-1): the
 * expected output of a redaction changed together with the code that produces it, so its strings are read as written.
 */
function importsChangedModule(path: string, source: string, diffPaths: ReadonlySet<string>): boolean {
  return moduleImports(path, source).some((target) => diffPaths.has(target) && !isTestSource(target));
}

// GitLab #2846: a test file's string literals are fixtures and expected values, except where one NAMES code. A literal that is
// a bare identifier (`vi.spyOn(report, "redactArtifact")`, `Reflect.get(o, "redactBody")`), a property name or quoted key
// (`"redactUrl": (s) => s`), an element access (`report["redactBody"](x)`), an argument of eval, Function or a vm
// compiler, or a module specifier (`vi.mock("../secret-redact.js")`, `import x from "./redact.js"`) is read as written.
const SPECIFIER_CALLEES = new Set(["require", "mock", "doMock", "unmock", "importActual", "importMock"]);
const CODE_STRING_CALLEES = new Set(["eval", "Function", "runInNewContext", "runInThisContext", "runInContext", "Script", "compileFunction"]);
const BARE_IDENTIFIER = /^[A-Za-z_$][\w$]*$/;

/** A test file's source with each string literal that does not name code blanked (same length, same line breaks), so a rule reads code and identifiers only. A source the parser reports errors for is returned as is. */
function withoutStringLiterals(path: string, source: string): string {
  const file = parsedSource(path, source);
  if (((file as unknown as { parseDiagnostics?: readonly unknown[] }).parseDiagnostics ?? [undefined]).length > 0) return source;
  const spans: [number, number][] = [];
  const walk = (n: ts.Node): void => {
    if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && !namesCode(n)) spans.push([n.getStart(file) + 1, n.getEnd() - 1]);
    ts.forEachChild(n, walk);
  };
  walk(file);
  const pieces: string[] = [];
  let at = 0;
  for (const [from, to] of spans) {
    pieces.push(source.slice(at, from), source.slice(from, to).replace(/[^\r\n]/g, " "));
    at = to;
  }
  pieces.push(source.slice(at));
  return pieces.join("");
}

function calleeName(callee: ts.Expression): string | undefined {
  let inner = callee;
  while (ts.isParenthesizedExpression(inner) || ts.isNonNullExpression(inner) || ts.isAsExpression(inner)) inner = inner.expression;
  if (ts.isBinaryExpression(inner) && inner.operatorToken.kind === ts.SyntaxKind.CommaToken) return calleeName(inner.right);
  return ts.isIdentifier(inner) ? inner.text : ts.isPropertyAccessExpression(inner) ? inner.name.text : undefined;
}

function namesCode(n: ts.StringLiteral | ts.NoSubstitutionTemplateLiteral): boolean {
  if (BARE_IDENTIFIER.test(n.text)) return true;
  const parent = n.parent;
  if (ts.isImportDeclaration(parent) || ts.isExportDeclaration(parent) || ts.isExternalModuleReference(parent) || ts.isLiteralTypeNode(parent)) return true;
  if (ts.isElementAccessExpression(parent) && parent.argumentExpression === n) return true;
  if (ts.isComputedPropertyName(parent)) return true;
  if ((ts.isPropertyAssignment(parent) || ts.isMethodDeclaration(parent) || ts.isPropertyDeclaration(parent) || ts.isPropertySignature(parent) || ts.isMethodSignature(parent) || ts.isGetAccessorDeclaration(parent) || ts.isSetAccessorDeclaration(parent) || ts.isEnumMember(parent) || ts.isBindingElement(parent) || ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isJsxAttribute(parent)) && parent.name === n) return true;
  if (ts.isCallExpression(parent) || ts.isNewExpression(parent)) {
    if (parent.expression.kind === ts.SyntaxKind.ImportKeyword) return true;
    const name = calleeName(parent.expression);
    if (name !== undefined && (CODE_STRING_CALLEES.has(name) || (ts.isCallExpression(parent) && SPECIFIER_CALLEES.has(name)))) return true;
  }
  return false;
}

/**
 * The added lines of a test file with their blanked strings, read from the head source's syntax tree: an added line's
 * number comes from the hunk header, and only a line equal to the head source's line at that number is mapped, so a
 * line the mapping does not place exactly is kept as written. A removed line has no head source and is not passed here.
 */
function addedWithoutStrings(file: FileDiff, source: string): string[] {
  const raw = source.split("\n");
  const blanked = withoutStringLiterals(file.path, source).split("\n");
  return file.added.map((line, i) => {
    const n = file.addedAt?.[i];
    return n !== undefined && raw[n - 1]?.replace(/\r$/, "") === line.replace(/\r$/, "") && blanked.length === raw.length ? blanked[n - 1]! : line;
  });
}
const named = (name: string): RegExp => new RegExp(`(?<![\\w$])${name.replace(/\$/g, "\\$")}(?![\\w$])`);

type GuardUse = { aliases: Map<string, string>; modules: Set<string> };
const guardUseCache = new WeakMap<ReadonlyMap<string, string>, Map<string, GuardUse>>();

/**
 * What a changed file's head source does with the guards' exports (GitLab #1932, #1934), read with the
 * TypeScript parser: the guard modules it imports or whose exports it names, and the local bindings
 * (`aliases`, alias name -> the guard export it reaches) initialised from a call or `new` of a guard
 * export or of another alias. A function-valued binding counts through what it RETURNS, so a wrapper
 * (`const safe = (v) => redactSecrets(v)`, `trimOut`) is one and a long function that happens to call a
 * guard is not; any other binding counts when its initialiser is itself the call.
 */
function guardUse(path: string, source: string, guardExports: ReadonlyMap<string, string>): GuardUse {
  const cache = guardUseCache.get(guardExports) ?? new Map<string, GuardUse>();
  guardUseCache.set(guardExports, cache);
  const key = `${path}\0${createHash("sha1").update(source).digest("hex")}`;
  const cached = cache.get(key);
  if (cached) return cached;
  const file = parsedSource(path, source);
  const modules = new Set<string>();
  const bindings: { name: string; node: ts.Node }[] = [];
  const collect = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      const module = guardExports.get(n.text);
      if (module !== undefined) modules.add(module);
    } else if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      const target = resolveSpecifier(path, n.moduleSpecifier.text);
      if (target) modules.add(target);
    } else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) bindings.push({ name: n.name.text, node: n.initializer });
    else if (ts.isFunctionDeclaration(n) && n.name && n.body) bindings.push({ name: n.name.text, node: n });
    ts.forEachChild(n, collect);
  };
  collect(file);
  const aliases = new Map<string, string>();
  const calledGuard = (node: ts.Node): string | undefined => {
    let hit: string | undefined;
    const walk = (n: ts.Node): void => {
      if (hit !== undefined) return;
      if (ts.isCallExpression(n) || ts.isNewExpression(n)) {
        const callee = n.expression;
        const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
        hit = name === undefined ? undefined : guardExports.has(name) ? name : aliases.get(name);
        if (hit !== undefined) return;
      }
      ts.forEachChild(n, walk);
    };
    walk(node);
    return hit;
  };
  const returned = (fn: ts.Node & { body?: ts.Node }): string | undefined => {
    if (!fn.body || !ts.isBlock(fn.body)) return fn.body ? calledGuard(fn.body) : undefined;
    let hit: string | undefined;
    const walk = (n: ts.Node): void => {
      if (hit !== undefined || ts.isFunctionLike(n)) return;
      if (ts.isReturnStatement(n) && n.expression) hit = calledGuard(n.expression);
      else ts.forEachChild(n, walk);
    };
    ts.forEachChild(fn.body, walk);
    return hit;
  };
  // A value binding counts only when its initialiser IS the call (`const clean = redactSecrets(x)`,
  // `const secrets = new SecretRegistry()`), not when a guard call sits somewhere inside a larger expression.
  const directCall = (node: ts.Node): string | undefined => {
    let inner = node;
    while (ts.isAwaitExpression(inner) || ts.isParenthesizedExpression(inner) || ts.isAsExpression(inner) || ts.isNonNullExpression(inner) || ts.isSatisfiesExpression(inner)) inner = inner.expression;
    if (!ts.isCallExpression(inner) && !ts.isNewExpression(inner)) return undefined;
    const callee = inner.expression;
    const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined;
    return name === undefined ? undefined : guardExports.has(name) ? name : aliases.get(name);
  };
  for (let grew = true; grew; ) {
    grew = false;
    for (const { name, node } of bindings) {
      if (aliases.has(name) || guardExports.has(name)) continue;
      const via = ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node) ? returned(node) : directCall(node);
      if (via !== undefined) {
        aliases.set(name, via);
        grew = true;
      }
    }
  }
  const result = { aliases, modules };
  cache.set(key, result);
  return result;
}

/**
 * Which changed files put this diff in the security pass's scope, and why. Empty means not in scope.
 * `headSource` returns a changed file's content at the diff's head, or undefined when it has none
 * (a deletion); the CLI checks each against the diff's own post-image blob id before passing it.
 */
export function securityScope(files: readonly FileDiff[], spawnPolicyPaths: ReadonlySet<string>, headSource: (file: FileDiff) => string | undefined, guards: Pick<TierInputs, "guardExports" | "guardMethods"> & Partial<Pick<TierInputs, "launchConfig" | "testSelection" | "testRouting" | "testRoutingUnplaced">> = { guardExports: new Map(), guardMethods: new Map() }, twins: ReadonlyMap<string, readonly string[]> = new Map(), headLinks: ReadonlySet<string> = new Set(), manifests?: ManifestVerdicts, verifyChain?: VerifyChain, diffPaths: ReadonlySet<string> = changedPathSet(files)): SecurityMatch[] {
  return files.flatMap((file) => securityReasons(file, spawnPolicyPaths, headSource(file), guards.guardExports, guards.guardMethods, guards.launchConfig, guards.testSelection, twins, headLinks, guards.testRouting, manifests, guards.testRoutingUnplaced, verifyChain, diffPaths).slice(0, 1).map(({ path, reason }) => ({ path, reason })));
}

// ---- risk tiers (GitLab #1921) -----------------------------------------------------------------
// The operator-approved table (ruling on GitLab #1921, 2026-11-16): Low is Markdown only or a generated
// baseline that only decreases, and takes the required pipeline only; Medium is everything else and
// takes the acceptance verifier; High takes the defect review, the security pass and the acceptance
// verifier. Low is granted only by a positive match, so a path no rule recognises is Medium: a new kind
// of file costs a review instead of skipping one.
//
// The operator's plain-language sign-off is a separate question (ruling on GitLab #1929, 2026-11-16,
// "narrow both"): it is required only for the CI pipeline, database migrations, the client report and
// finding schema, and the launch and redaction guard files themselves, whatever the tier.

export type Tier = "low" | "medium" | "high";
export type Review = "defect" | "security" | "acceptance" | "operator";
const TIER_REVIEWS: Readonly<Record<Tier, readonly Review[]>> = {
  low: [],
  medium: ["acceptance"],
  high: ["defect", "security", "acceptance"],
};
const TIER_RANK: Readonly<Record<Tier, number>> = { low: 0, medium: 1, high: 2 };

/** Read a file of the tree under review (undefined when absent), list a directory's entry names (`""` lists the root), and say whether a path is a symbolic link or lies under one. */
export type TreeReader = { read(path: string): string | undefined; list(dir: string): string[]; linked(path: string): boolean };

/**
 * 498-S1-1: whether `path` itself or a directory above it is one of `links`, the tree's symbolic links. 516-S2-2: only a
 * prefix no longer than `longest`, the longest link's length, can be one, so the walk stops there: a path built from MR
 * text is looked up at most once per `/` within that length, never once per segment with each whole prefix.
 */
export function underLink(path: string, links: ReadonlySet<string>, longest: number): boolean {
  for (let end = path.indexOf("/"); end !== -1 && end <= longest; end = path.indexOf("/", end + 1)) if (links.has(path.slice(0, end))) return true;
  return path.length <= longest && links.has(path);
}

/**
 * A commit's files from `git ls-tree -r -z` output: each blob's path mapped to its id. With `-z` a path is printed raw
 * and ends at NUL, so it may hold a tab or a newline: an entry splits at its first tab only (480-S1-1: splitting at
 * every tab let a committed `CLAUDE.md<TAB>z` stand in for CLAUDE.md). An entry of another shape, or a path listed
 * twice, is refused. A symbolic link (mode 120000) is a blob too; its path is also added to `links` when one is passed
 * (498-S1-1), so a reader can say which paths are links.
 */
export function parseTreeListing(listing: string, links?: Set<string>): Map<string, string> {
  const blobs = new Map<string, string>();
  const seen = new Set<string>();
  for (const entry of listing.split("\0")) {
    if (entry === "") continue;
    const tab = entry.indexOf("\t");
    const meta = tab < 0 ? null : /^([0-7]{6}) (\w+) ([0-9a-f]{40}|[0-9a-f]{64})$/.exec(entry.slice(0, tab));
    if (!meta) throw new Error(`review-scope: unreadable git ls-tree entry ${JSON.stringify(entry)}`);
    const path = entry.slice(tab + 1);
    if (seen.has(path)) throw new Error(`review-scope: git ls-tree lists ${JSON.stringify(path)} twice`);
    seen.add(path);
    if (meta[2] === "blob") blobs.set(path, meta[3]!);
    if (meta[1] === "120000") links?.add(path);
  }
  return blobs;
}

/** What the tier rule reads from the tree under review, rather than from a list kept in this file. */
type TierInputs = {
  spawnPolicyPaths: ReadonlySet<string>;
  /** Backticked paths and globs of CLAUDE.md's "Sensitive paths" bullets, outside the baseline bullet. */
  sensitive: readonly string[];
  /** The baselines that bullet names as decreasing without authorization. */
  namedBaselines: ReadonlySet<string>;
  /** Each `src/` module the report renderer reaches (see `rendererModules`), mapped to how it reaches it. */
  rendererModules: ReadonlyMap<string, string>;
  /** Each function, class or variable a TypeScript launch or redaction guard exports, mapped to that guard. */
  guardExports: ReadonlyMap<string, string>;
  /** Each instance method of a class or object those guards export, mapped to the guards that declare it. */
  guardMethods: ReadonlyMap<string, ReadonlySet<string>>;
  /** The review-tier CLI's rule code: the CLI, src/review-scope.ts and the CLI's import closure (see `ruleCodeFiles`). */
  ruleCode: ReadonlySet<string>;
  /** tsconfig.json and each checkout file its `extends` chain names, mapped to the file that names it (`launchConfigChain`). */
  launchConfig: ReadonlyMap<string, string>;
  /** The test-selection CLI and every module it imports, each mapped to why it is in the security pass (`testSelectionModules`). */
  testSelection: ReadonlyMap<string, string>;
  /** The test-routing files and every module the routing configurations import, each mapped to why (`testRoutingFiles`). */
  testRouting: ReadonlyMap<string, string>;
  /** The relative imports of the test-routing modules that name no file of the tree, as `<file> imports "<specifier>"` (511-R2-1). */
  testRoutingUnplaced: readonly string[];
};

/**
 * GitLab #2674, #2717: each changed package manifest's or lockfile's path mapped to why it is High (`manifestChange`,
 * `lockfileChange`), or to undefined when only dependencies or versions changed, by registry. A path that is not a key is
 * High as not compared.
 */
type ManifestVerdicts = ReadonlyMap<string, string | undefined>;

// The code that computes the tier: a change to it can lower every later MR's review, so it takes the heaviest one
// itself. Operator ruling on GitLab #2608 (2026-12-06): the rule covers every file of the CLI's import closure, the
// modules the CLI's own rule-code check compares (ruleCodeFor in src/cli/review-scope.ts), so a new import is covered the
// day it lands. The TypeScript configuration that check also compares is High through the security pass instead
// (launchConfigChain). This map only words the reason for three of those files.
const RULE_CODE_ENTRY = "src/cli/review-scope.ts";
const TIER_RULE_REASONS: ReadonlyMap<string, string> = new Map([
  ["src/review-scope.ts", "the review-tier and security-trigger rule itself"],
  [RULE_CODE_ENTRY, "the review-tier CLI and the review-binding gate"],
  ["src/local-verify.ts", "the prose path set the Low tier reuses"],
]);

/** The CLI, src/review-scope.ts (named whatever the closure returns) and every module the CLI imports, read from `reader`. */
function ruleCodeFiles(reader: TreeReader): Set<string> {
  return new Set([RULE_CODE_ENTRY, "src/review-scope.ts", ...importClosure(RULE_CODE_ENTRY, (path) => reader.read(path))]);
}

/** The backticked tokens of the bullets of CLAUDE.md's "Sensitive paths" section. Throws when it has none. */
function sensitivePathInputs(claudeMd: string): Pick<TierInputs, "sensitive" | "namedBaselines"> {
  const section = /^## Sensitive paths[ \t]*\n([\s\S]*?)(?=^## |(?![\s\S]))/m.exec(claudeMd)?.[1] ?? "";
  const sensitive: string[] = [];
  const namedBaselines = new Set<string>();
  for (const bullet of section.split("\n").filter((line) => line.startsWith("- "))) {
    const tokens = [...bullet.matchAll(/`([^`]+)`/g)].map((m) => m[1]!);
    if (/^- baseline files\b/i.test(bullet)) tokens.forEach((t) => namedBaselines.add(t));
    else sensitive.push(...tokens);
  }
  if (sensitive.length === 0) throw new Error('review-scope: CLAUDE.md has no "## Sensitive paths" bullets to read the High tier from');
  return { sensitive, namedBaselines };
}

// The client report and finding schema, as code (!246 reviews 246-R1-4 and 246-R2-2). A symbol-level walk
// from what the renderer actually uses, read with the TypeScript parser:
// - Seeds: the names each `report-template/*.mjs` file destructures from `loadTs("../src/x.ts")` (or
//   imports from `../src/`); a load that is not destructured seeds every export of the module.
// - In a reached module, a name reaches its top-level declaration, and the declaration reaches the
//   top-level names it mentions (types included, so `typeof import("./x.js").y` reaches `y` in x). An
//   import, re-export or `export *` is followed only when a reached declaration uses it. A module's
//   top-level statements that declare nothing (side effects) are reached with the module.
// - Bounds: a finding producer (a module under `src/scan/`, `src/detectors/` or `src/pentest/` that
//   declares a function returning `Finding[]`) is not entered; its findings reach the document through
//   `validateFindings`, which is walked. A non-test spawn-policy path is a leaf: it is High through the
//   policy rule already, never renders, and is not traversed, so process and filesystem infrastructure
//   does not join the operator's sign-off set (the #1929 ruling names only the report and schema).
// Names are matched by identifier text, so a local that shadows a top-level name over-includes: the
// walk is an upper bound on what the renderer reaches, never a lower one.
const PRODUCER_DIRECTORY = /^src\/(?:scan|detectors|pentest)\//;
const FINDING_SCHEMA = "src/findings.ts";
const FINDING_PRODUCER = /\)\s*:\s*(?:Promise<\s*)?(?:readonly\s+)?Finding\[\]/;

type Wanted = { module: string; name: string };
type ModuleShape = {
  declarations: Map<string, ts.Node[]>;
  /** Local name -> where it was imported from (`*` for a namespace import). */
  imports: Map<string, Wanted>;
  /** Exported name -> local name, or a module and name it re-exports. */
  exports: Map<string, string | Wanted>;
  starExports: string[];
  sideEffects: ts.Node[];
};

function resolveSpecifier(from: string, specifier: string): string | undefined {
  if (!specifier.startsWith("./") && !specifier.startsWith("../")) return undefined;
  const target = posix.normalize(posix.join(posix.dirname(from), specifier)).replace(/\.js$/, ".ts");
  return target.startsWith("src/") ? target : undefined;
}

const isExported = (node: ts.Node): boolean => ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);

function moduleShape(path: string, source: string): ModuleShape {
  const file = parsedSource(path, source);
  const shape: ModuleShape = { declarations: new Map(), imports: new Map(), exports: new Map(), starExports: [], sideEffects: [] };
  const declare = (name: string, node: ts.Node): void => {
    shape.declarations.set(name, [...(shape.declarations.get(name) ?? []), node]);
  };
  const bindingNames = (name: ts.BindingName): string[] =>
    ts.isIdentifier(name) ? [name.text] : name.elements.flatMap((e) => (ts.isOmittedExpression(e) ? [] : bindingNames(e.name)));
  for (const statement of file.statements) {
    if (ts.isImportDeclaration(statement)) {
      const target = ts.isStringLiteral(statement.moduleSpecifier) ? resolveSpecifier(path, statement.moduleSpecifier.text) : undefined;
      const clause = statement.importClause;
      if (!target || !clause) continue;
      if (clause.name) shape.imports.set(clause.name.text, { module: target, name: "default" });
      const bindings = clause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) shape.imports.set(bindings.name.text, { module: target, name: "*" });
      else if (bindings) for (const element of bindings.elements) shape.imports.set(element.name.text, { module: target, name: (element.propertyName ?? element.name).text });
    } else if (ts.isExportDeclaration(statement)) {
      const target = statement.moduleSpecifier && ts.isStringLiteral(statement.moduleSpecifier) ? resolveSpecifier(path, statement.moduleSpecifier.text) : undefined;
      if (statement.moduleSpecifier && !target) continue;
      if (!statement.exportClause) {
        if (target) shape.starExports.push(target);
      } else if (ts.isNamedExports(statement.exportClause)) {
        for (const element of statement.exportClause.elements) {
          const local = (element.propertyName ?? element.name).text;
          shape.exports.set(element.name.text, target ? { module: target, name: local } : local);
        }
      } else if (target) shape.exports.set(statement.exportClause.name.text, { module: target, name: "*" });
    } else if (ts.isExportAssignment(statement)) {
      declare("default", statement);
      shape.exports.set("default", "default");
    } else if (ts.isVariableStatement(statement)) {
      for (const declaration of statement.declarationList.declarations) {
        for (const name of bindingNames(declaration.name)) {
          declare(name, declaration);
          if (isExported(statement)) shape.exports.set(name, name);
        }
      }
    } else if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement) || ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement) || ts.isEnumDeclaration(statement) || ts.isModuleDeclaration(statement)) && statement.name) {
      declare(statement.name.text, statement);
      const isDefault = (ts.getModifiers(statement as ts.HasModifiers) ?? []).some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
      if (isExported(statement)) shape.exports.set(isDefault ? "default" : statement.name.text, statement.name.text);
    } else shape.sideEffects.push(statement);
  }
  return shape;
}

/** The names a node mentions, and the modules and names its type-position or dynamic `import()`s reach. */
function mentions(path: string, node: ts.Node): { names: Set<string>; imported: Wanted[] } {
  const names = new Set<string>();
  const imported: Wanted[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      const parent = n.parent;
      const isMemberName =
        (ts.isPropertyAccessExpression(parent) && parent.name === n) ||
        ((ts.isPropertyAssignment(parent) || ts.isPropertySignature(parent) || ts.isPropertyDeclaration(parent) || ts.isMethodDeclaration(parent) || ts.isMethodSignature(parent)) && parent.name === n) ||
        (ts.isQualifiedName(parent) && parent.right === n);
      if (!isMemberName) names.add(n.text);
    } else if (ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal)) {
      const target = resolveSpecifier(path, n.argument.literal.text);
      const qualifier = n.qualifier ? (ts.isIdentifier(n.qualifier) ? n.qualifier.text : n.qualifier.left.getText()) : "*";
      if (target) imported.push({ module: target, name: qualifier });
    } else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0])) {
      const target = resolveSpecifier(path, n.arguments[0].text);
      if (target) imported.push({ module: target, name: "*" });
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return { names, imported };
}

/** What each `report-template/*.mjs` file takes from `src/`: destructured `loadTs` names, or every export. */
function rendererSeeds(path: string, source: string): Wanted[] {
  const seeds: Wanted[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "loadTs" && node.arguments[0] && ts.isStringLiteralLike(node.arguments[0])) {
      const target = resolveSpecifier(path, node.arguments[0].text);
      let holder: ts.Node = node.parent;
      while (ts.isAwaitExpression(holder) || ts.isParenthesizedExpression(holder)) holder = holder.parent;
      if (target && ts.isVariableDeclaration(holder) && ts.isObjectBindingPattern(holder.name)) {
        for (const element of holder.name.elements) seeds.push({ module: target, name: (element.propertyName ?? element.name).getText() });
      } else if (target) seeds.push({ module: target, name: "*" });
    } else if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const target = resolveSpecifier(path, node.moduleSpecifier.text);
      const bindings = node.importClause?.namedBindings;
      if (target && bindings && ts.isNamedImports(bindings)) for (const element of bindings.elements) seeds.push({ module: target, name: (element.propertyName ?? element.name).text });
      else if (target) seeds.push({ module: target, name: "*" });
    }
    ts.forEachChild(node, visit);
  };
  visit(parsedSource(path, source, ts.ScriptKind.JS));
  return seeds;
}

function rendererModules(reader: TreeReader, spawnPolicyPaths: ReadonlySet<string>): Map<string, string> {
  const modules = new Map<string, string>();
  const shapes = new Map<string, ModuleShape | undefined>();
  const done = new Set<string>();
  const queue: (Wanted & { via: string })[] = [];
  const shapeOf = (module: string): ModuleShape | undefined => {
    if (!shapes.has(module)) {
      const source = reader.read(module);
      shapes.set(module, source === undefined ? undefined : moduleShape(module, source));
    }
    return shapes.get(module);
  };
  for (const name of reader.list("report-template").filter((n) => n.endsWith(".mjs")).sort()) {
    const loader = `report-template/${name}`;
    for (const seed of rendererSeeds(loader, reader.read(loader) ?? "")) queue.push({ ...seed, via: loader });
  }
  // !246 review 246-R3-1: the renderer, being JavaScript, imports no types, yet it renders the document
  // the finding schema's types describe (`conservation` is typed from src/conservation-ledger.ts). So the
  // schema's document and finding declarations are seeds too, through whichever file loads the schema.
  if (queue.length === 0) throw new Error("review-scope: no report-template/*.mjs file loads a src/ module; the renderer moved or the tree is unreadable");
  // GitLab #1939: the seed is entered only through a renderer file that loads the schema directly. If the
  // renderer stops doing that, the seed would vanish and the walk would quietly stop reaching the types the
  // document is rendered from (only the conservation-ledger test would notice); fail instead.
  const schemaLoader = queue.find((seed) => seed.module === FINDING_SCHEMA)?.via;
  if (schemaLoader === undefined) throw new Error(`review-scope: no report-template/*.mjs file loads ${FINDING_SCHEMA} directly, so the finding schema's FindingsDocument and Finding declarations are not seeded into the renderer walk; the renderer moved, or the seed in rendererModules needs a new entry point`);
  for (const name of ["FindingsDocument", "Finding"]) queue.push({ module: FINDING_SCHEMA, name, via: schemaLoader });
  const reachNode = (module: string, node: ts.Node, shape: ModuleShape): void => {
    const { names, imported } = mentions(module, node);
    for (const name of names) {
      if (shape.declarations.has(name)) queue.push({ module, name, via: module });
      const from = shape.imports.get(name);
      if (from) queue.push({ ...from, via: module });
    }
    for (const target of imported) queue.push({ ...target, via: module });
  };
  for (let item = queue.shift(); item !== undefined; item = queue.shift()) {
    const { module, name, via } = item;
    const key = `${module}#${name}`;
    if (done.has(key)) continue;
    done.add(key);
    const shape = shapeOf(module);
    if (!shape || (PRODUCER_DIRECTORY.test(module) && FINDING_PRODUCER.test(reader.read(module)!) && !via.startsWith("report-template/"))) continue;
    // A module the renderer loads itself is rendered even when the policy names it (246-R3-2).
    if (spawnPolicyPaths.has(module) && !isTestSource(module) && !via.startsWith("report-template/")) continue;
    if (!modules.has(module)) {
      modules.set(module, via.startsWith("report-template/") ? via : `${modules.get(via)?.split(" via ")[0] ?? via} via ${via}`);
      for (const statement of shape.sideEffects) reachNode(module, statement, shape);
    }
    const names = name === "*" ? [...shape.exports.keys()] : [name];
    if (name === "*") for (const star of shape.starExports) queue.push({ module: star, name: "*", via: module });
    for (const wanted of names) {
      const target = shape.exports.get(wanted);
      const local = typeof target === "string" ? target : target === undefined ? wanted : undefined;
      if (target !== undefined && typeof target !== "string") queue.push({ ...target, via: module });
      for (const node of local === undefined ? [] : shape.declarations.get(local) ?? []) reachNode(module, node, shape);
      if (local !== undefined && !shape.declarations.has(local)) {
        const from = shape.imports.get(local);
        if (from) queue.push({ ...from, via: module });
        else if (name !== "*") for (const star of shape.starExports) queue.push({ module: star, name: wanted, via: module });
      }
    }
  }
  return modules;
}

// The TypeScript launch and redaction guards (GitLab #1929 review): a changed line anywhere that names
// one of their exports (`assertNoSecretInArgv`, `splitPgPassword`, `redactSecrets`) is a security line,
// read from the guards' own source so a new export is covered the day it lands.
const EXPORTED_NAME = /^export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|const|let|var)\s+([A-Za-z_$][\w$]*)/gm;

function guardNames(reader: TreeReader): { guardExports: Map<string, string>; guardMethods: Map<string, Set<string>> } {
  const guardExports = new Map<string, string>();
  const guardMethods = new Map<string, Set<string>>();
  for (const guard of [...GUARD_PATHS.keys()].filter((p) => p.startsWith("src/") && p.endsWith(".ts") && !p.endsWith(".test.ts"))) {
    const source = reader.read(guard);
    if (source === undefined) throw new Error(`review-scope: the guard ${guard} is missing from the tree under review`);
    for (const m of source.matchAll(EXPORTED_NAME)) guardExports.set(m[1]!, guard);
    // GitLab #1932: a call through an instance (`state.secrets.assertArgvClean(...)`) names no export, only a
    // method of an exported class, or of an exported object. Instance methods only: a static one is called
    // through the class's own name, which the export-name rule already reads.
    const add = (name: ts.PropertyName | undefined): void => {
      if (name && (ts.isIdentifier(name) || ts.isStringLiteral(name))) guardMethods.set(name.text, (guardMethods.get(name.text) ?? new Set()).add(guard));
    };
    const hidden = (m: ts.ClassElement): boolean => (ts.getModifiers(m as ts.HasModifiers) ?? []).some((x) => x.kind === ts.SyntaxKind.StaticKeyword || x.kind === ts.SyntaxKind.PrivateKeyword || x.kind === ts.SyntaxKind.ProtectedKeyword);
    for (const statement of parsedSource(guard, source).statements) {
      if (!isExported(statement)) continue;
      if (ts.isClassDeclaration(statement)) for (const member of statement.members) if (ts.isMethodDeclaration(member) && !hidden(member)) add(member.name);
      if (ts.isVariableStatement(statement)) {
        for (const declaration of statement.declarationList.declarations) {
          const init = declaration.initializer;
          if (init && ts.isObjectLiteralExpression(init)) for (const p of init.properties) if (ts.isMethodDeclaration(p) || (ts.isPropertyAssignment(p) && (ts.isArrowFunction(p.initializer) || ts.isFunctionExpression(p.initializer)))) add(p.name);
        }
      }
    }
  }
  return { guardExports, guardMethods };
}

/** A tree path a rule read: a file's path, or `<dir>/` for a directory it listed. */
type Reads = ReadonlySet<string>;

/**
 * The tier inputs, each with the paths read to compute it (480-R1-1). Each input is computed through a reader of its
 * own, and reads everything it depends on itself (the renderer walk reads the spawn policy, whose paths it stops at),
 * so the paths that decide an input are recorded, not kept by hand beside it.
 */
export function tierInputs(reader: TreeReader): { inputs: TierInputs; reads: { readonly [K in TierInput]: Reads } } {
  const traced = <T>(compute: (r: TreeReader) => T): [T, Reads] => {
    const reads = new Set<string>();
    return [compute({ read: (path) => (reads.add(path), reader.read(path)), list: (dir) => (reads.add(`${dir}/`), reader.list(dir)), linked: (path) => (reads.add(path), reader.linked(path)) }), reads];
  };
  const required = (r: TreeReader, path: string): string => {
    const text = r.read(path);
    if (text === undefined) throw new Error("review-scope: CLAUDE.md or src/secret-spawn-policy.json is missing from the tree under review");
    return text;
  };
  const policyOf = (r: TreeReader): Set<string> => policyPaths(JSON.parse(required(r, SPAWN_POLICY)));
  const [claude, claudeReads] = traced((r) => sensitivePathInputs(required(r, "CLAUDE.md")));
  const [spawnPolicyPaths, policyReads] = traced(policyOf);
  const [renderer, rendererReads] = traced((r) => rendererModules(r, policyOf(r)));
  const [guards, guardReads] = traced(guardNames);
  const [ruleCode, ruleCodeReads] = traced(ruleCodeFiles);
  const [launchConfig, launchConfigReads] = traced(launchConfigChain);
  const [testSelection, testSelectionReads] = traced(testSelectionModules);
  const [routing, testRoutingReads] = traced(testRoutingRead);
  return {
    inputs: { spawnPolicyPaths, ...claude, rendererModules: renderer, ...guards, ruleCode, launchConfig, testSelection, testRouting: routing.files, testRoutingUnplaced: routing.unplaced },
    reads: { spawnPolicyPaths: policyReads, sensitive: claudeReads, namedBaselines: claudeReads, rendererModules: rendererReads, guardExports: guardReads, guardMethods: guardReads, ruleCode: ruleCodeReads, launchConfig: launchConfigReads, testSelection: testSelectionReads, testRouting: testRoutingReads, testRoutingUnplaced: testRoutingReads },
  };
}

function globMatches(glob: string, path: string): boolean {
  const pattern = glob
    .split(/(\*\*\/|\*\*|\*)/)
    .map((part) => (part === "**/" ? "(?:.*/)?" : part === "**" ? ".*" : part === "*" ? "[^/]*" : part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${pattern}$`).test(path);
}

// A baseline outside the test fixtures: `targets/` and `__fixtures__/` hold test inputs, not ratchets.
const isBaseline = (path: string): boolean => /(?:^|[/.-])baseline\.json$/.test(path) && !/^targets\/|(?:^|\/)__fixtures__\//.test(path);

/** Every added line is a removed line again (only a trailing comma moved), and at least one line is gone. */
function onlyRemovesRows(file: FileDiff): boolean {
  const norm = (line: string): string => line.trim().replace(/,$/, "");
  const left = new Map<string, number>();
  for (const line of file.removed) left.set(norm(line), (left.get(norm(line)) ?? 0) + 1);
  for (const line of file.added) {
    const count = left.get(norm(line)) ?? 0;
    if (count === 0) return false;
    left.set(norm(line), count - 1);
  }
  return file.removed.length > file.added.length;
}

type PathTier = { path: string; tier: Tier; reason: string };

// GitLab #2725: the hosted GitHub workflows and composite actions are the CI pipeline by rule, not only through the
// Sensitive-paths list, so a new file under `.github/` is rated like a change to `.gitlab-ci.yml` from its first commit.
const isCiPath = (form: string): boolean => form === ".gitlab-ci.yml" || form.startsWith("ci/gitlab/") || form.startsWith(".github/");

/**
 * GitLab #2677: a path's own rule is the higher of two readings of the same rules, one with every path compared exactly
 * (the rules as they were) and one with the changed path and each rule path folded (`fold`, `foldedKey`). The Low grants
 * (a named baseline, focused prose) read the exact path in both. So a fold can only raise: a folded match that lands in a
 * branch with a Low or Medium outcome (a baseline that loses rows, Markdown on a sensitive path) never replaces the exact
 * reading's High (502-S1-3: `report-template/findings.acme.BASELINE.json` losing rows read as a baseline and fell to Medium).
 */
function pathTier(path: string, file: FileDiff, inputs: TierInputs, focusedProse: (path: string) => boolean): Omit<PathTier, "path"> {
  const exact = pathTierRead(path, file, inputs, focusedProse, false);
  const folded = pathTierRead(path, file, inputs, focusedProse, true);
  return TIER_RANK[folded.tier] > TIER_RANK[exact.tier] ? folded : exact;
}

function pathTierRead(path: string, file: FileDiff, inputs: TierInputs, focusedProse: (path: string) => boolean, folding: boolean): Omit<PathTier, "path"> {
  const form = folding ? fold(path) : path;
  const keyOf = (keys: ReadonlyMap<string, unknown> | ReadonlySet<string>): string | undefined => (folding ? foldedKey(keys, path) : keys.has(path) ? path : undefined);
  const ruleCode = keyOf(inputs.ruleCode);
  if (ruleCode !== undefined) return { tier: "high", reason: TIER_RULE_REASONS.get(ruleCode) ?? "a module the review-tier CLI imports, so part of the rule code that rates every MR" };
  if (isCiPath(form)) return { tier: "high", reason: "the CI pipeline definition or a script it runs" };
  if (isBaseline(form)) {
    if (!onlyRemovesRows(file)) return { tier: "high", reason: "a baseline edit other than a pure decrease (CLAUDE.md, Sensitive paths: an increase, a hand edit or a format change needs authorization)" };
    return inputs.namedBaselines.has(path)
      ? { tier: "low", reason: "a generated baseline that only decreases" }
      : { tier: "medium", reason: "a baseline that only loses rows, not one CLAUDE.md names as tightened by a decrease" };
  }
  const sensitive = inputs.sensitive.find((glob) => globMatches(folding ? fold(glob) : glob, form));
  // Operator ruling on GitLab #1921 (note 4249312881): a docs-only edit to a Sensitive path is Medium.
  if (sensitive && path.endsWith(".md")) return { tier: "medium", reason: `Markdown on a sensitive path (\`${sensitive}\`, CLAUDE.md)` };
  if (sensitive) return { tier: "high", reason: `a sensitive path (\`${sensitive}\`, CLAUDE.md)` };
  if (path.endsWith(".md") && focusedProse(path) && !file.symlink) return { tier: "low", reason: "Markdown on the focused prose path" };
  if (form.startsWith("report-template/")) return { tier: "high", reason: "the client report renderer or its data" };
  const module = keyOf(inputs.rendererModules);
  if (module !== undefined) return { tier: "high", reason: `a module the client report renderer loads (\`${inputs.rendererModules.get(module)}\`)` };
  return { tier: "medium", reason: "no Low or High rule matched (the default)" };
}

// GitLab #1929 (3), failing closed after !246 review 246-S1-1: no line rule separates a routine edit of a
// spawn call site or input from one that moves a credential into a child's argv, so any change to a
// non-test file the spawn policy names is High, and so is any change to the policy itself (GitLab #3780).
// GitLab #1929 (3): a test or fixture file's spawn line is High only when the same change passes a child
// an environment or strips one: a changed line in that file naming an identifier that ends in `env`
// or `environment` (`env:`, `process.env`, `childEnv`, `childEnvironment`, `delete cleanEnv.NODE_OPTIONS`). A test's spawn with no environment
// in the change inherits the runner's, which the launch guards already cover. The test-file shapes are
// the ones src/secret-spawn-guard.test.ts leaves out of the spawn policy (TEST_FILE, OMIT_DIRECTORIES).
const TEST_SOURCE_FILE = /\.(?:test|spec|test-d|spec-d)\.[cm]?[jt]sx?$/;
const TEST_SOURCE_DIRECTORIES = new Set(["__tests__", "tests", "__fixtures__", "fixtures", "test-fixtures"]);
const isTestSource = (path: string): boolean => TEST_SOURCE_FILE.test(path) || path.split("/").slice(0, -1).some((dir) => TEST_SOURCE_DIRECTORIES.has(dir));
const ENVIRONMENT_LINE = /\b[\w$]*env(?:ironment)?\b/i;

// The doctrine gate's approval baseline (BASELINE_PATH in src/doctrine.ts). Medium, not High: every row
// records an operator approval of exact text, and `pnpm validate:doctrine`, a required pipeline step,
// resolves each row back to its approving entry in doctrine/queue.json, so a row with no approval fails
// the pipeline. What is left to check is that the entry is the one the MR claims, which is the
// acceptance verifier's work.
const DOCTRINE_BASELINE = "doctrine/baseline.json";

// GitLab #1929 (2): the launch and redaction guards whose change needs the operator's sign-off. The
// audited spawn policy and its guard test are spawn-policy work, which the ruling left out.
const SIGN_OFF_GUARDS: ReadonlySet<string> = new Set([...GUARD_PATHS.keys()].filter((p) => p !== SPAWN_POLICY && p !== "src/secret-spawn-guard.test.ts"));

function signOffReason(path: string, inputs: TierInputs): string | undefined {
  const folded = fold(path);
  if (isCiPath(folded)) return "the CI pipeline";
  if (globMatches("supabase/migrations/**", folded)) return "a database migration";
  if (folded.startsWith("report-template/") && !path.endsWith(".md")) return "the client report renderer or its data";
  const guard = foldedKey(SIGN_OFF_GUARDS, path);
  if (guard !== undefined) return `a launch or redaction guard: ${GUARD_PATHS.get(guard)}${variantOf(path, guard)}`;
  const module = foldedKey(inputs.rendererModules, path);
  if (module !== undefined) return `the client report or finding schema (a module \`${inputs.rendererModules.get(module)}\` loads)`;
  return undefined;
}

/** Whether a security reason makes its path High, or the reason it does not. */
function securityHigh(reason: SecurityReason, path: string, file: FileDiff): true | string {
  // Markdown executes nothing, so text in it that reads like a spawn, a redactor or a credential is
  // prose about one (SESSION.md naming a bearer header). Only a guard or spawn-policy path is High by name.
  if (path.endsWith(".md") && reason.kind !== "guard" && reason.kind !== "policy") return "prose";
  if (reason.kind === "policy" && isTestSource(path)) return "a test the spawn policy names: its lines are read by the test rules";
  if (reason.kind === "child-process" && isTestSource(path) && !file.lines.some((line) => ENVIRONMENT_LINE.test(line))) return "a test's child-process call that neither passes nor strips an environment";
  return true;
}

/**
 * The MR's tier: the highest tier of any changed path (both paths of a rename), with each path's reason,
 * and whether the operator's sign-off is required, with the paths that require it.
 * `headSource` returns a changed file's content at the diff's head, as for `securityScope`. `twins` maps a changed path
 * to the other paths of the head tree it collides with on a case-insensitive checkout (`caseTwins`, GitLab #2677).
 */
export function riskTier(files: readonly FileDiff[], inputs: TierInputs, headSource: (file: FileDiff) => string | undefined, focusedProse: (path: string) => boolean, twins: ReadonlyMap<string, readonly string[]> = new Map(), headLinks: ReadonlySet<string> = new Set(), manifests?: ManifestVerdicts, verifyChain?: VerifyChain) {
  if (files.length === 0) throw new Error("review-scope: no changed file to set a tier from");
  const paths: PathTier[] = [];
  const signOff: { path: string; reason: string }[] = [];
  for (const file of files) {
    const security = securityReasons(file, inputs.spawnPolicyPaths, headSource(file), inputs.guardExports, inputs.guardMethods, inputs.launchConfig, inputs.testSelection, twins, headLinks, inputs.testRouting, manifests, inputs.testRoutingUnplaced, verifyChain, changedPathSet(files));
    for (const path of file.oldPath ? [file.path, file.oldPath] : [file.path]) {
      const verdicts = security.map((reason) => ({ reason, high: securityHigh(reason, path, file) }));
      const high = verdicts.find((v) => v.high === true);
      if (file.unreadable) {
        paths.push({ path, tier: "high", reason: "a change the diff shows as binary or without lines, so no line rule read it" });
        const signOffFor = signOffReason(path, inputs);
        if (signOffFor) signOff.push({ path, reason: signOffFor });
        continue;
      }
      const own = path === DOCTRINE_BASELINE ? { tier: "medium" as const, reason: "the doctrine approval baseline: each row is an operator approval the pipeline's doctrine gate resolves" } : pathTier(path, file, inputs, focusedProse);
      const demoted = verdicts.find((v) => v.high !== true && v.high !== "prose");
      paths.push({
        path,
        ...(high
          ? { tier: "high" as const, reason: `security pass: ${high.reason.reason}` }
          : demoted && TIER_RANK[own.tier] < TIER_RANK.high
            ? { tier: "medium" as const, reason: demoted.high as string }
            : own),
      });
      const signOffFor = signOffReason(path, inputs);
      if (signOffFor) signOff.push({ path, reason: signOffFor });
    }
  }
  return tierOfPaths(paths, signOff);
}

function tierOfPaths(paths: PathTier[], signOff: { path: string; reason: string }[]) {
  const tier = paths.reduce<Tier>((max, p) => (TIER_RANK[p.tier] > TIER_RANK[max] ? p.tier : max), "low");
  const reviews: Review[] = [...TIER_REVIEWS[tier], ...(signOff.length > 0 ? (["operator"] as const) : [])];
  return { tier, reviews, operatorSignoff: signOff.length > 0 ? ("required" as const) : ("not-required" as const), operatorSignoffReasons: signOff, paths };
}

// ---- rule data from the trusted trees (GitLab #2609) ------------------------------------------------
// GitLab #1961 binds the rule CODE that rates an MR to its base. The rules also read DATA from a tree (TierInputs:
// CLAUDE.md's Sensitive paths, the spawn policy, the renderer's loaders and the modules they reach, the guards'
// exports). Read from the MR's head alone, an MR that dropped `supabase/migrations/**` from its CLAUDE.md and added a
// migration was rated Medium, and one that dropped the docs bullet and edited a runbook was rated Low with no review.
// So every input is read from each trusted tree (the MR's base, and main when the tool runs from a later one) and
// from the head; each path takes the highest of their answers, and every sign-off and security match is kept. A head
// that changes an input from its base's value is High itself: like a rule-code edit, it changes how later MRs are rated.
// Which changed file holds a changed input is read from what computing it read, at the base and at the head
// (480-R1-1: a hand-kept predicate left out the spawn policy the renderer walk reads). RULE_DATA only names each input
// for the answer; it is keyed by TierInputs, so a new input does not compile without a name.
type TierInput = keyof TierInputs;
const RULE_DATA: { readonly [K in TierInput]: string } = {
  spawnPolicyPaths: "src/secret-spawn-policy.json",
  sensitive: "CLAUDE.md, the Sensitive paths bullets",
  namedBaselines: "CLAUDE.md, the Sensitive paths baseline bullet",
  rendererModules: "report-template/*.mjs, the src/ modules they reach, and the spawn policy the walk stops at",
  guardExports: "the TypeScript launch and redaction guards",
  guardMethods: "the TypeScript launch and redaction guards",
  ruleCode: "src/cli/review-scope.ts and its import closure",
  launchConfig: "tsconfig.json and the files its extends chain names",
  testSelection: "src/cli/test-deps.ts and its import closure",
  testRouting: "the test-routing files, and the import closures of vitest.config.ts, vitest.guards.config.ts and the traced run's configuration",
  testRoutingUnplaced: "the relative imports of those closures that name no file of the tree",
};

/** Whether `path` is among `reads`: a file read, or a path under a directory listed. */
const covers = (reads: Reads, path: string): boolean => reads.has(path) || [...reads].some((read) => read.endsWith("/") && path.startsWith(read));

/** A tier input in a form two trees' values compare by: a list or set sorted, a map's entries sorted by key. */
function canonical(value: unknown): string {
  const sorted = (items: string[]): string[] => items.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (value instanceof Map) return JSON.stringify(sorted([...value.entries()].map(([key, v]) => JSON.stringify([key, canonical(v)]))));
  if (value instanceof Set || Array.isArray(value)) return JSON.stringify(sorted([...value].map((v) => canonical(v))));
  return JSON.stringify(value);
}

/** A tree the tier inputs are read from: `label` names it in the answer. */
export type TierSource = { label: string; reader: TreeReader };

/**
 * The MR's answer (GitLab #2609): its tier, reviews, sign-offs and security matches, with every tier input read from
 * each of `trusted` (the MR's base first) and from `head`. A changed file's own content is read from `head` only.
 */
export function reviewAnswer(files: readonly FileDiff[], trusted: readonly [TierSource, ...TierSource[]], head: TierSource, focusedProse: (path: string) => boolean) {
  const headSource = (file: FileDiff): string | undefined => (file.postImage && !file.symlink ? head.reader.read(file.path) : undefined);
  // GitLab #2677: which changed paths collide with another path of the head tree, read once for every tree's answer.
  const listed = new Map<string, string[]>();
  const list = (dir: string): string[] => listed.get(dir) ?? (listed.set(dir, head.reader.list(dir)), listed.get(dir)!);
  // A rename's two spellings are one file, so a case-only rename collides with nothing.
  const twins = new Map(files.flatMap((file) => {
    const own = file.oldPath ? [file.path, file.oldPath] : [file.path];
    return own.map((path) => [path, caseTwins(path, list).filter((other) => !own.includes(other))] as const);
  }).filter(([, others]) => others.length > 0));
  // 502-S2-1: which changed paths are symbolic links in the head tree (mode 120000), whatever the diff's header printed; a
  // path the head does not hold (a deletion) is none.
  const headLinks = new Set(files.map((file) => file.path).filter((path) => head.reader.linked(path) && head.reader.read(path) !== undefined));
  // GitLab #2674, #2717: each changed package manifest or lockfile compared between the MR's base and its head, once for
  // every tree's answer. A path that carries both names (a rename between them) is read as a lockfile, High as renamed.
  // GitLab #2757: an input of an install Harvey's own tooling runs is compared by the reader of its kind.
  const named = (file: FileDiff, name: string): boolean => [file.path, file.oldPath].some((p) => p !== undefined && namedFile(name, p));
  const installed = (file: FileDiff, kind: InstallInput["kind"]): boolean => [file.path, file.oldPath].some((p) => p !== undefined && installInput(p)?.kind === kind);
  const compare = (file: FileDiff) =>
    named(file, LOCKFILE) || installed(file, "pnpm-lockfile") ? lockfileChange
    : installed(file, "npm-lockfile") ? npmLockfileChange
    : named(file, MANIFEST) || installed(file, "manifest") ? manifestChange
    : undefined;
  const manifests: ManifestVerdicts = new Map(files.flatMap((file) => {
    const reader = compare(file);
    return reader ? [[file.path, reader(file, trusted[0].reader, head.reader)] as const] : [];
  }));
  // GitLab #2819: the verify chain of every tree read, as one, so each tree's answer rates a path the base's chain or the
  // head's names.
  const verifyChain = verifyChainUnion([...trusted, head].map(({ label, reader }) => ({ label, chain: verifyChainOf(reader) })));
  const rated = [...trusted, head].map(({ label, reader }) => {
    const { inputs, reads } = tierInputs(reader);
    return { label, inputs, reads, answer: riskTier(files, inputs, headSource, focusedProse, twins, headLinks, manifests, verifyChain), matches: files.map((file) => securityScope([file], inputs.spawnPolicyPaths, headSource, inputs, twins, headLinks, manifests, verifyChain, changedPathSet(files))) };
  });
  const base = rated[0]!;
  const own = rated.at(-1)!;
  const changed = (Object.keys(RULE_DATA) as TierInput[]).filter((input) => canonical(base.inputs[input]) !== canonical(own.inputs[input]));
  const holds = (input: TierInput, path: string): boolean => covers(base.reads[input], path) || covers(own.reads[input], path);
  const paths = rated[0]!.answer.paths.map((first, i) => {
    const highest = rated.slice(1).reduce((best, { label, answer }) => {
      const row = answer.paths[i]!;
      return TIER_RANK[row.tier] > TIER_RANK[best.tier] ? { ...row, reason: `${row.reason} (by the rule data of ${label})` } : best;
    }, first);
    const held = changed.filter((input) => holds(input, highest.path));
    return held.length > 0 && highest.tier !== "high"
      ? { path: highest.path, tier: "high" as const, reason: `changes rule data the review tier reads (${held.map((input) => `${input}, from ${RULE_DATA[input]}`).join("; ")}): rated by its base's and its own, and High because it changes how later MRs are rated` }
      : highest;
  });
  const unheld = changed.filter((input) => !paths.some((row) => holds(input, row.path)));
  if (unheld.length > 0) throw new Error(`review-scope: the MR changes the rule data ${unheld.join(", ")} but no changed file is among the files it was computed from, so the diff is not the whole change between the base and the head`);
  const signOff = new Map<string, string>();
  for (const { answer } of rated) for (const { path, reason } of answer.operatorSignoffReasons) if (!signOff.has(path)) signOff.set(path, reason);
  const matches = files.flatMap((_, i) => rated.find((r) => r.matches[i]!.length > 0)?.matches[i] ?? []);
  return {
    ...tierOfPaths(paths, [...signOff].map(([path, reason]) => ({ path, reason }))),
    securityPass: matches.length > 0,
    matches,
    ruleData: { readFrom: rated.map((r) => r.label), inputs: (Object.keys(RULE_DATA) as TierInput[]).map((input) => ({ input, source: RULE_DATA[input], changedByMr: changed.includes(input) })) },
  };
}

// ---- review binding (GitLab #1921) ---------------------------------------------------------------
// A verdict binds to the head it names. A new commit on the branch unbinds it. A rebase changes the sha
// without changing the work: Harvey merges semi-linearly, so every branch is rebased whenever main moves,
// and unbinding on that would re-run every review per merge. So a rebased head stays bound when
// `git range-diff <old base>..<reviewed> <new base>..<head>` pairs every commit as `=` (identical patch
// and message) and lists no other, each pair's own diff reads the same as text (GitLab #2665), and each of the
// pair's hunks sits where main's changes between the two parents move the reviewed one (GitLab #2697). Main's
// new commits are then not reviewed work: the required pipeline, which runs on the rebased head, is what
// checks the two together. A conflict resolution, a dropped or added commit, or a hunk whose context moved
// shows as `!`, `<` or `>`, and the review runs again.
// The one new commit that does not unbind is a merge of main whose only hand-resolved files are stamps of the spawn policy,
// each its merged source's (GitLab #3495, #3780, src/review-policy-merge.ts, which the CLI passes as `carry`).

/**
 * Runs a read-only git query in the repository under review; undefined when git exits non-zero. `latin1` returns each
 * byte of stdout as one character instead of decoding it as UTF-8. `input` is written to the command's stdin.
 */
export type Git = (args: readonly string[], read?: { encoding?: "latin1"; input?: string }) => string | undefined;
/** `carried` (GitLab #3495): the head a `policy-merge` verdict was written for, and each merge of main it crossed, oldest first. */
export type Binding = { binding: "exact" | "rebase-identical" | "policy-merge" | "stale"; detail: string; carried?: { from: string; merges: { merge: string; main: string }[] } };

export const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/**
 * GitLab #2750: the blobs `ids` name, read in one `git cat-file --batch` of the repository `git` runs in (one repository's
 * bytes are never another's, 480-S1-2), mapped to their text as a `git cat-file blob <id>` read decodes it (UTF-8). Only
 * an answer that is exactly `<id> blob <size>`, then that many bytes and a newline, is kept. An id the batch reports
 * missing, or answers as another type (a submodule entry's commit, a tree), is left out, and the first answer of any
 * other shape (a short or unexpected line, another id) ends the reading; every id not in the map is read alone by the
 * caller, as before. Each kept blob's bytes are hashed against its id, so a forged object is refused, not read (GitLab #2661).
 */
export function readBlobs(git: Git, ids: readonly string[]): Map<string, string> {
  const served = new Map<string, string>();
  const wanted = [...new Set(ids)];
  const bad = wanted.find((id) => !OBJECT_ID.test(id));
  if (bad !== undefined) throw new Error(`review-scope: ${JSON.stringify(bad)} is not an object id; a batch read names full ids only`);
  if (wanted.length === 0) return served;
  const out = git(["cat-file", "--batch"], { encoding: "latin1", input: `${wanted.join("\n")}\n` });
  if (out === undefined) return served;
  let at = 0;
  for (const id of wanted) {
    const eol = out.indexOf("\n", at);
    if (eol < 0) break;
    const line = out.slice(at, eol);
    if (line === `${id} missing`) {
      at = eol + 1;
      continue;
    }
    const header = /^([0-9a-f]+) ([a-z]+) (0|[1-9]\d{0,11})$/.exec(line);
    if (!header || header[1] !== id) break;
    const size = Number(header[3]);
    const end = eol + 1 + size;
    if (out.charAt(end) !== "\n") break;
    at = end + 1;
    if (header[2] !== "blob") continue;
    const bytes = Buffer.from(out.slice(eol + 1, end), "latin1");
    const digest = createHash(id.length === 40 ? "sha1" : "sha256").update(`blob ${size}\0`).update(bytes).digest("hex");
    if (digest !== id) throw new Error(`review-scope: the object store holds bytes for blob ${id} that do not hash to that id; the repository's objects are damaged or forged, so nothing read from it is trusted`);
    served.set(id, bytes.toString("utf8"));
  }
  return served;
}

/**
 * The two shas of each pair, as range-diff printed them, when its output pairs at least one commit and pairs every
 * commit as identical (`=`). MEASURED in the CI image (node:24.19.0-bookworm, git 2.39.5): range-diff prints each sha
 * abbreviated whatever --no-abbrev or --abbrev say (only core.abbrev reaches it); git 2.54.0 honours --no-abbrev.
 */
function rangeDiffPairs(output: string): (readonly [string, string])[] | undefined {
  const lines = output.split("\n").filter((line) => line.trim() !== "");
  const pairs = lines.map((line) => /^\s*\d+:\s+([0-9a-f]{4,}) = +\d+:\s+([0-9a-f]{4,}) /.exec(line));
  return lines.length > 0 && pairs.every((pair) => pair !== null) ? pairs.map((pair) => [pair[1]!, pair[2]!] as const) : undefined;
}

// GitLab #2665: range-diff's `=` compares the text its own `log -p` prints, which takes no --text and no
// --ignore-submodules. A file with a NUL byte, an attribute that unsets `diff` or says `binary` (committed or in
// .git/info/attributes), a diff driver's `binary`, core.bigFileThreshold, or a submodule's `ignore` setting each made
// both versions print one summary line (MEASURED on git 2.54.0), and range-diff skips merge commits. So each pair is
// compared again as the text of its own diff: --text here, and the gate runner's --ignore-submodules=none. Not
// `git patch-id`, which ignores whitespace and reads stdin, which the runner does not pass. 507-R1-1: read byte for
// byte, since a UTF-8 decode turns every invalid byte into U+FFFD, so 0x80 and 0xFF in a binary file read the same.
/**
 * A commit's diff as text, without what a rebase moves and range-diff also drops: blob ids, a rename's similarity
 * score (507-R1-3) and the hunks' line numbers, which samePlace checks instead. The function context after them stays
 * (507-R1-2), as range-diff keeps it.
 */
function textPatch(patch: string): string {
  return patch
    .split("\n")
    .filter((line) => !/^(index|similarity index|dissimilarity index) /.test(line))
    .map((line) => line.replace(/^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/, "@@"))
    .join("\n");
}

type Hunk = readonly [oldStart: number, oldCount: number, newStart: number, newCount: number];
type FileHunks = { from: string; hunks: Hunk[]; preimages: string[][] };

/**
 * Each file section of a diff git printed, keyed by its `--- ` line (the pre-image path as git quotes it, or
 * `--- /dev/null`), with its hunks' line ranges and each hunk's pre-image lines (its context and removed lines, without
 * their one-character prefix). A hunk's body is consumed by its own counts, so a content line never reads as a header.
 * Undefined when a hunk runs past the text.
 */
function diffHunks(patch: string): FileHunks[] | undefined {
  const files: FileHunks[] = [];
  const lines = patch.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const file = files.at(-1);
    if (line.startsWith("diff --git ")) files.push({ from: "", hunks: [], preimages: [] });
    else if (file && file.from === "" && file.hunks.length === 0 && line.startsWith("--- ")) file.from = line;
    else {
      const header = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (!header) continue;
      if (!file) return undefined;
      const hunk: Hunk = [Number(header[1]), Number(header[2] ?? 1), Number(header[3]), Number(header[4] ?? 1)];
      const preimage: string[] = [];
      file.hunks.push(hunk);
      file.preimages.push(preimage);
      let [old, added] = [hunk[1], hunk[3]];
      while (old > 0 || added > 0) {
        const body = lines[++i];
        if (body === undefined) return undefined;
        if (body.startsWith("\\")) continue;
        if (!body.startsWith("+")) {
          old--;
          preimage.push(body.slice(1));
        }
        if (!body.startsWith("-")) added--;
        if (old < 0 || added < 0) return undefined;
      }
    }
  }
  return files;
}

/** How often `window` occurs as consecutive lines of `lines`, counted up to two. */
function occurrences(lines: readonly string[], window: readonly string[]): number {
  let found = 0;
  for (let i = 0; i + window.length <= lines.length && found < 2; i++) if (window.every((line, j) => lines[i + j] === line)) found++;
  return found;
}

/**
 * GitLab #2697: whether each hunk of the rebased commit sits where main's changes between the two commits' parents move
 * the reviewed one. The text check sets line numbers aside, so the same change made to another of two identical blocks
 * read alike. Main's changes come from `git diff --unified=0 --no-renames` of the parents: a hunk of main's that touches
 * a reviewed hunk's lines (or inserts inside them) leaves no place to compare, so it reads as moved; one wholly above
 * shifts the expected line by what it added less what it removed. A hunk with no pre-image lines (a file created, or an
 * empty one filled) keeps its numbers only where main did not touch that file.
 * 35-R1-1: where main touched the file, one alignment of the parents does not say which copy of repeated lines is the
 * one reviewed (main swapping two methods with one body moved the edit under the other name, and git's own merge aligned
 * them differently). So there a hunk is placed only when its pre-image occurs exactly once in each parent's whole file,
 * read through `parents` (each commit's diff with the whole file as context); otherwise the pair reads as moved.
 */
function samePlace(was: string, now: string, moves: string, parents: () => (string | undefined)[]): boolean {
  const [before, after, main] = [diffHunks(was), diffHunks(now), diffHunks(moves)];
  if (!before || !after || !main || before.length !== after.length) return false;
  let whole: (FileHunks[] | undefined)[] | undefined;
  // File `f` of each parent, whole: the pre-image of its one hunk, when the diff carries the whole file as that hunk.
  const wholeFile = (f: number, from: string): string[][] | undefined => {
    whole ??= parents().map((patch) => (patch === undefined ? undefined : diffHunks(patch)));
    const files = whole.map((all) => all?.[f]);
    return files.length === 2 && files.every((file) => file?.from === from && file.hunks.length === 1) ? files.map((file) => file!.preimages[0]!) : undefined;
  };
  return before.every(({ from, hunks, preimages }, f) => {
    const rebased = after[f]!;
    if (rebased.from !== from || rebased.hunks.length !== hunks.length) return false;
    const mainHunks = from === "--- /dev/null" ? [] : main.filter((file) => file.from === from).flatMap((file) => file.hunks);
    if (mainHunks.length > 0 && hunks.length > 0) {
      const files = wholeFile(f, from);
      if (!files || preimages.some((preimage) => files.some((lines) => occurrences(lines, preimage) !== 1))) return false;
    }
    return hunks.every(([oldStart, oldCount, newStart, newCount], h) => {
      if (oldCount === 0 && mainHunks.length > 0) return false;
      const last = oldStart + oldCount - 1;
      let shift = 0;
      for (const [mainStart, mainRemoved, , mainAdded] of mainHunks) {
        // A hunk of main's with no removed lines inserts after its start line.
        const above = mainRemoved > 0 ? mainStart + mainRemoved - 1 < oldStart : mainStart < oldStart;
        const below = mainRemoved > 0 ? mainStart > last : mainStart >= last;
        if (above) shift += mainAdded - mainRemoved;
        else if (!below) return false;
      }
      const [start, count, end, added] = rebased.hunks[h]!;
      return start === oldStart + shift && count === oldCount && end === newStart + shift && added === newCount;
    });
  });
}

// Wide enough that git prints each changed file as one hunk holding the whole file (35-R1-1).
const WHOLE_FILE = "--unified=1000000000";

/**
 * Whether a verdict on `reviewed` still binds to `head`; `main` is the branch a rebase moved the base along. `carry`
 * answers for a head that adds commits to the reviewed one; without it every such head is stale.
 */
export function reviewBinding(reviewed: string, head: string, main: string, git: Git, carry?: () => Binding): Binding {
  if (reviewed === head) return { binding: "exact", detail: "the verdict names the head" };
  if (git(["cat-file", "-e", `${reviewed}^{commit}`]) === undefined) return { binding: "stale", detail: "the reviewed sha is not a commit in this repository" };
  if (git(["merge-base", "--is-ancestor", reviewed, head]) !== undefined) return carry?.() ?? { binding: "stale", detail: "the branch has commits since the reviewed head" };
  const oldBase = git(["merge-base", reviewed, main])?.trim();
  const newBase = git(["merge-base", head, main])?.trim();
  if (!oldBase || !newBase) return { binding: "stale", detail: `no merge base with ${main}` };
  const range = [`${oldBase}..${reviewed}`, `${newBase}..${head}`];
  const output = git(["range-diff", "--no-color", ...range]);
  if (output === undefined) return { binding: "stale", detail: "git range-diff failed" };
  const pairs = rangeDiffPairs(output);
  if (!pairs) return { binding: "stale", detail: `git range-diff ${range.join(" ")}: the rebase changed, added or dropped a commit` };
  // Each range's commits, each with its parents: a merge commit lists two or more, and range-diff skips it.
  const [before, after] = range.map((r) => git(["rev-list", "--parents", r])?.split("\n").filter(Boolean).map((line) => line.split(" ")));
  if (!before || !after || [...before, ...after].some((row) => row.length > 2)) return { binding: "stale", detail: `git range-diff ${range.join(" ")}: a range holds a merge commit, which range-diff does not compare, or git rev-list failed` };
  // A printed sha names a commit only when exactly one commit of its own range starts with it.
  const only = (rows: string[][], short: string): string | undefined => {
    const hits = rows.filter(([sha]) => sha!.startsWith(short));
    return hits.length === 1 ? hits[0]![0] : undefined;
  };
  for (const [shortLeft, shortRight] of pairs) {
    const [left, right] = [only(before, shortLeft), only(after, shortRight)];
    if (!left || !right) return { binding: "stale", detail: `git range-diff ${range.join(" ")}: ${shortLeft} or ${shortRight} is not exactly one commit of its range` };
    const [was, now] = [left, right].map((commit) => git(["diff", "--text", `${commit}^`, commit], { encoding: "latin1" }));
    if (was === undefined || now === undefined || textPatch(was) !== textPatch(now)) return { binding: "stale", detail: `git diff --text of ${left} and of ${right}: the two changes differ as text, or a diff did not run, where range-diff printed them alike` };
    const moves = git(["diff", "--text", "--no-renames", "--unified=0", `${left}^`, `${right}^`], { encoding: "latin1" });
    const parents = () => [left, right].map((commit) => git(["diff", "--text", WHOLE_FILE, `${commit}^`, commit], { encoding: "latin1" }));
    if (moves === undefined || !samePlace(was, now, moves, parents)) return { binding: "stale", detail: `git diff --text of ${left} and of ${right}: the same change sits at another place in its file than main's changes between their parents move it to, its lines occur more than once in a file main changed, or a diff did not run (GitLab #2697)` };
  }
  return { binding: "rebase-identical", detail: `git range-diff ${range.join(" ")}: every commit identical, and each pair's git diff --text too, at the place main moved it to` };
}

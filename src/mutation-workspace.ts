import { createHash } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { isSpecialFile, readAnySizeRegularFileBytes, readEntriesSafe, readRegularFileText } from "./fs-walk.js";
import { ROW_PATHS_NAMED } from "./scan/evidence-label.js";
import { productSourceInventoryForTarget, readStaticConfigObject } from "./source-inventory.js";
import { discoverWorkspaceInventory, parseJsonObject, type WorkspaceInventoryV1 } from "./workspaces.js";
import { detectTestRunner, helperReader, inTestLocation, isCensusTestFile, isSuiteTestFile, mayHoldTestSettings, packageTestGapReason, projectPath, projectPaths, projectText, noTestRunnerReason, strykerRunnerOptions, verifyMutationScope, boundedSourceGaps, unnamedEntries, type AncestorTestSignals, type PackageJsonForTestDetection } from "./mutation-scan.js";
import type { Finding } from "./findings.js";

const sourcePattern = /\.(?:[cm]?[jt]sx?|vue|svelte)$/;
const configPattern = /(?:^|\/)(?:[^/]*\.)?(?:config|setup)\.[cm]?[jt]sx?$/;
const strykerPattern = /^stryker(?:\.[^.]+)*\.(?:json|jsonc|[cm]?[jt]s)$/;
const runnerPattern = /^(?:vitest|vite|jest|mocha)\.(?:config|workspace)\.[cm]?[jt]s$|^\.mocharc\./;
const posix = (path: string): string => path.split(sep).join("/");
/**
 * A manifest read for runner detection. A file that is present but is not a JSON object yields no
 * manifest and a client-legible gap, so a broken package.json leaves that workspace unassessed instead
 * of aborting the plan for every workspace (GitLab #1681). An absent file is the inventory's own
 * observation, not a second gap here.
 */
function readManifestObject(path: string): { manifest: Record<string, unknown>; gap?: string } {
  if (!existsSync(path)) return { manifest: {} };
  let text: string;
  try { text = readRegularFileText(path); } catch { return { manifest: {}, gap: "manifest could not be read" }; }
  const manifest = parseJsonObject(text);
  return manifest ? { manifest } : { manifest: {}, gap: "manifest is not a JSON object (invalid JSON or the wrong shape)" };
}
const within = (root: string, path: string): boolean => {
  const rel = relative(root, path);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
};

export interface MutationWorkspacePlan {
  schemaVersion: 1;
  root: string;
  sourceSha256: string;
  inventory: WorkspaceInventoryV1;
  gaps: string[];
  files: Array<{ path: string; sha256: string; inventoryExcluded?: string }>;
  /** Entries that are not regular files (GitLab #4000): never opened, and named in `gaps`. */
  specialFiles: string[];
  workspaces: MutationWorkspace[];
}

export interface MutationWorkspace {
  id: string;
  directory: string;
  manifest: string;
  runner: string;
  invocationDirectory: string;
  configurationDirectory: string;
  runnerConfig?: string;
  /** Why no runner was found, for a workspace whose `runner` is "unknown". */
  noRunnerReason?: string;
  runnerConfigurations: string[];
  strykerConfigurations: Array<{ path: string; sha256: string; configuredSources: string[]; error?: string }>;
  selectedConfiguration?: string;
  configuration: Record<string, unknown>;
  productionSources: string[];
  configuredSources: string[];
  selectedSources: string[];
  unselectedSources: string[];
  candidateTests: string[];
  /** Why a package with no candidate test, or only a placeholder, is not called untested: its own settings may name tests Harvey does not count. */
  testGap?: string;
  relatedTests: { status: "pending" | "not-applicable"; paths: string[]; reason: string };
  gaps: string[];
}

/** Static scope is a census; native runner discovery supplies the actual related-test population. */
export function planMutationWorkspaces(rootInput: string, options: { selection?: readonly string[]; configPath?: string } = {}): MutationWorkspacePlan {
  const root = realpathSync.native(rootInput);
  const inventory = discoverWorkspaceInventory(root);
  const sourceInventory = productSourceInventoryForTarget(root);
  const gaps = inventory.observations.filter(row => row.kind !== "excluded").map(row => JSON.stringify(row, (_key, value: unknown) => typeof value === "string" ? projectText(value) : value));
  const sourceGaps = boundedSourceGaps(sourceInventory.unresolvedConfigurations);
  gaps.push(...sourceGaps.named.map(row => `${projectPath(row.path)}: ${projectText(row.reason)}`), ...sourceGaps.unnamed);
  const files: MutationWorkspacePlan["files"] = [];
  const specialFiles: string[] = [];
  const visited = new Set<string>();
  // Each kind has its own places and closing sentence: a folder reached by a second name is in the target, not left unassessed.
  const links = { outside: 0, broken: 0, second: 0 };
  const linkGap = (kind: keyof typeof links, line: string): void => { if (++links[kind] <= ROW_PATHS_NAMED) gaps.push(line); };
  // Linked folders are walked after real ones, so a folder in the target keeps its own name and its sources are counted there.
  const linked: string[] = [];
  const walk = (directory: string): void => {
    let physical: string;
    try { physical = realpathSync.native(directory); } catch { gaps.push(`Unreadable source directory: ${projectPath(posix(relative(root, directory)))}`); return; }
    if (!within(root, physical) || visited.has(physical)) { linkGap(within(root, physical) ? "second" : "outside", `Unresolved source directory alias: ${projectPath(posix(relative(root, directory)))}`); return; }
    visited.add(physical);
    let entries: ReturnType<typeof readEntriesSafe>;
    try { entries = readEntriesSafe(directory); } catch { gaps.push(`Unreadable source directory: ${projectPath(posix(relative(root, directory)))}`); return; }
    for (const name of entries.dangling) linkGap("broken", `Unresolved source link: ${projectPath(posix(relative(root, join(directory, name))))}`);
    for (const entry of entries.entries) {
      const path = posix(relative(root, entry.path));
      if (path.split("/").some(part => part === "node_modules" || part === ".git")) continue;
      if (entry.isLink) linked.push(entry.path);
      else if (entry.isDirectory) walk(entry.path);
      else {
        try {
          if (isSpecialFile(entry.path)) {
            specialFiles.push(path);
            continue;
          }
          if (!within(root, realpathSync.native(entry.path))) { linkGap("outside", `Source alias escapes target: ${projectPath(path)}`); continue; }
          const excluded = sourceInventory.exclusionsFor(path).map(row => row.reason).join("; ");
          files.push({ path, sha256: createHash("sha256").update(readAnySizeRegularFileBytes(entry.path)).digest("hex"), ...(excluded ? { inventoryExcluded: excluded } : {}) });
        } catch { gaps.push(`Unreadable source input: ${projectPath(path)}`); }
      }
    }
  };
  walk(root);
  for (const directory of linked) walk(directory);
  gaps.push(...unnamedEntries(links.outside, "link(s) that lead out of the target"), ...unnamedEntries(links.broken, "broken source link(s)"));
  if (links.second > ROW_PATHS_NAMED) gaps.push(`${links.second - ROW_PATHS_NAMED} more second name(s) for folders in the target are not named here (${links.second} in all); the walk had already reached each of those folders under another name`);
  // One sentence for all of them, with no file name: M8-SPECIAL-00 names them, redacted and capped (GitLab #4000).
  if (specialFiles.length) gaps.push(`Not assessed: ${specialFiles.length} entr${specialFiles.length === 1 ? "y that is not a regular file was" : "ies that are not regular files were"} not read by the workspace planner (M8-SPECIAL-00 names them)`);
  files.sort((a, b) => a.path.localeCompare(b.path));
  const allSource = files.filter(file => sourcePattern.test(file.path) && !/\.d\.[cm]?ts$/.test(file.path));
  const members = [...inventory.packages].sort((a, b) => b.dir.length - a.dir.length);
  const owner = (path: string): string | undefined => members.find(pkg => pkg.dir === "." || path.startsWith(`${pkg.dir}/`))?.id;
  const configFiles = files.filter(file => strykerPattern.test(basename(file.path)));
  const configs = configFiles.map(file => {
    const parsed = readStaticConfigObject(join(root, file.path));
    const directory = posix(dirname(file.path));
    const localSources = allSource.filter(source => within(join(root, directory), join(root, source.path))).map(source => posix(relative(join(root, directory), join(root, source.path))));
    const globs = Array.isArray(parsed.value?.mutate) && parsed.value.mutate.every(item => typeof item === "string") ? parsed.value.mutate as string[] : undefined;
    const scope = verifyMutationScope([], globs, localSources);
    return { file, directory, value: parsed.value, sources: (scope.files ?? []).map(row => posix(join(directory, row.path))), error: parsed.error ?? (!globs ? "No statically readable mutate array" : scope.files === undefined || scope.expectedFileCount === 0 ? scope.note : undefined) };
  });
  const readText = (path: string): string | undefined => { try { return readRegularFileText(join(root, path)); } catch { return undefined; } };
  // GitLab #3642: one definition of a test file for the census and the planner, each file read once.
  const listed = new Set(files.filter(file => !file.inventoryExcluded).map(file => file.path));
  const readListed = helperReader(root, listed);
  const testLocated = allSource.filter(file => !file.inventoryExcluded && isSuiteTestFile(file.path)).map(file => ({ path: file.path, text: readText(file.path) ?? "" }));
  const allTests = testLocated.filter(file => isCensusTestFile(file.path, file.text)).map(file => file.path);
  const rootManifest = readManifestObject(join(root, "package.json")).manifest;
  // 247-R1-3: a runner installed at the root serves its members; a node:test script there is the root's own suite alone.
  const installedAtRoot = detectTestRunner(rootManifest);
  const rootRunner = installedAtRoot?.plugin ? installedAtRoot.runner : undefined;
  const workspaces = inventory.packages.flatMap(pkg => {
    const manifestRead = readManifestObject(join(root, pkg.manifestPath));
    const manifest = manifestRead.manifest;
    const productionSources = allSource.filter(file => owner(file.path) === pkg.id && !file.inventoryExcluded && !inTestLocation(file.path) && !configPattern.test(file.path)).map(file => file.path);
    const relevantConfigurations = configs.filter(config => config.directory === pkg.dir || config.sources.some(path => owner(path) === pkg.id));
    const localRunner = detectTestRunner(manifest);
    const groups = new Map<string, typeof configs>();
    const orderedConfigurations = [...relevantConfigurations].sort((a, b) => b.sources.filter(path => owner(path) === pkg.id).length - a.sources.filter(path => owner(path) === pkg.id).length || a.file.path.localeCompare(b.file.path));
    for (const config of orderedConfigurations.filter(row => row.sources.some(path => owner(path) === pkg.id) || (row.error && row.directory === pkg.dir))) {
      const runner = typeof config.value?.testRunner === "string" ? config.value.testRunner : localRunner?.runner ?? rootRunner ?? "unknown";
      const settings = { ...(config.value?.[runner] as Record<string, unknown> | undefined ?? {}) };
      if (typeof settings.configFile === "string") settings.configFile = posix(join(config.directory, settings.configFile));
      // Only source selection is unioned; every other declared execution input keeps its own contract.
      const contract = { ...config.value, mutate: undefined, testRunner: runner, [runner]: settings };
      const key = config.error ? config.file.path : JSON.stringify({ directory: config.directory, contract });
      groups.set(key, [...(groups.get(key) ?? []), config]);
    }
    if (!groups.size) groups.set("default", []);
    return [...groups.values()].map((ordered, groupIndex) => {
      const relevant = ordered.length ? ordered : relevantConfigurations;
      const selected = ordered.find(config => config.value && !config.error);
      const configuredSources = [...new Set(relevant.flatMap(config => config.sources).filter(path => owner(path) === pkg.id && !inTestLocation(path)))].sort();
      const runner = typeof selected?.value?.testRunner === "string" ? selected.value.testRunner : localRunner?.runner ?? rootRunner ?? "unknown";
      const invocationDirectory = selected?.directory ?? (localRunner ? pkg.dir : ".");
      const config = structuredClone(selected?.value ?? { ...strykerRunnerOptions(runner), reporters: ["json"], thresholds: { break: null } });
      const runnerConfigurations = files.filter(file => runnerPattern.test(basename(file.path)) && (dirname(file.path) === pkg.dir || dirname(file.path) === invocationDirectory)).map(file => file.path);
      const runnerOptions = config[runner] as { configFile?: unknown } | undefined;
      const explicitRunnerConfig = typeof runnerOptions?.configFile === "string" ? posix(join(invocationDirectory, runnerOptions.configFile)) : undefined;
      const runnerConfig = explicitRunnerConfig ?? runnerConfigurations.find(path => basename(path).startsWith(`${runner}.config`)) ?? runnerConfigurations.find(path => basename(path).startsWith("vite.config"));
      const candidates = configuredSources.length ? configuredSources : productionSources;
      const selectedSources = options.selection ? candidates.filter(path => options.selection!.includes(path)) : [...candidates];
      const workspaceGaps = relevant.flatMap(row => row.error ? [`${projectPath(row.file.path)}: ${projectText(row.error)}`] : []);
      if (manifestRead.gap) workspaceGaps.push(`${projectPath(pkg.manifestPath)}: ${manifestRead.gap}, so this workspace's test script and runner dependencies were not read`);
      if (runner === "vitest" && invocationDirectory !== ".") {
        if (typeof config.tsconfigFile === "string") config.tsconfigFile = posix(join(invocationDirectory, config.tsconfigFile));
        if (typeof config.disableTypeChecks === "string") config.disableTypeChecks = posix(join(invocationDirectory, config.disableTypeChecks));
        if (config.files !== undefined || config.buildCommand !== undefined) workspaceGaps.push("Package-local Stryker files/buildCommand requires an explicit repository-root adaptation; its configured population remains unassessed");
      }
      const excludedConfigured = configuredSources.filter(path => files.find(file => file.path === path)?.inventoryExcluded);
      if (excludedConfigured.length) workspaceGaps.push(`Configured production sources excluded by inventory: ${projectPaths(excludedConfigured).join(", ")}`);
      if (selectedSources.some(path => /\.(?:vue|svelte)$/.test(path))) workspaceGaps.push("Stryker source instrumentation for Vue/Svelte requires target-specific support; these sources remain unassessed");
      const candidateTests = allTests.filter(path => owner(path) === pkg.id || (runner !== "unknown" && within(join(root, runnerConfig ? dirname(runnerConfig) : invocationDirectory), join(root, path))));
      let testGap: string | undefined;
      if (candidateTests.length <= 1) {
        const inPackage = (path: string): string => (pkg.dir === "." ? path : path.slice(pkg.dir.length + 1));
        const settings = files.filter(file => (pkg.dir === "." || file.path.startsWith(`${pkg.dir}/`)) && mayHoldTestSettings(inPackage(file.path))).map(file => ({ path: inPackage(file.path), text: readText(file.path) }));
        testGap = packageTestGapReason(manifest, settings, testLocated.filter(file => candidateTests.includes(file.path)), testLocated.filter(file => owner(file.path) === pkg.id), readListed);
      }
      return {
        id: groupIndex === 0 ? pkg.id : `${pkg.id}:configuration-${createHash("sha256").update(ordered[0]!.file.path).digest("hex").slice(0, 12)}`, directory: pkg.dir, manifest: pkg.manifestPath, runner, configurationDirectory: invocationDirectory, invocationDirectory: runner === "vitest" ? "." : invocationDirectory, runnerConfigurations,
        ...(runnerConfig ? { runnerConfig } : {}),
        ...(runner === "unknown" ? { noRunnerReason: noTestRunnerReason(manifest, "in this package's own package.json") } : {}),
        strykerConfigurations: relevant.map(row => ({ path: row.file.path, sha256: row.file.sha256, configuredSources: row.sources.filter(path => owner(path) === pkg.id), ...(row.error ? { error: row.error } : {}) })),
        ...(selected ? { selectedConfiguration: selected.file.path } : {}), configuration: config,
        productionSources, configuredSources, selectedSources,
        unselectedSources: [...new Set([...productionSources, ...configuredSources])].filter(path => !selectedSources.includes(path)),
        candidateTests, ...(testGap ? { testGap } : {}),
        relatedTests: { status: "pending" as const, paths: [], reason: "Native related-test discovery has not executed" }, gaps: workspaceGaps,
      };
    });
  });
  if (options.configPath) {
    const explicitPath = existsSync(options.configPath) ? realpathSync.native(options.configPath) : resolve(options.configPath);
    const chosen = configs.find(config => resolve(root, config.file.path) === explicitPath);
    if (chosen) {
      if (chosen.error || !chosen.sources.length) gaps.push(`Explicit mutation configuration ${projectPath(chosen.file.path)} cannot be reconciled relative to ${projectPath(chosen.directory)}: ${chosen.error === undefined ? "configured mutate globs matched zero source files" : projectText(chosen.error)}`);
      for (const workspace of workspaces) {
        const ownsConfiguration = workspace.strykerConfigurations.some(config => config.path === chosen.file.path);
        workspace.selectedSources = ownsConfiguration ? workspace.selectedSources.filter(path => chosen.sources.includes(path)) : [];
        if (ownsConfiguration) workspace.selectedConfiguration = chosen.file.path;
      }
    } else {
      const override = readStaticConfigObject(resolve(options.configPath));
      const mutate = Array.isArray(override.value?.mutate) && override.value.mutate.every(value => typeof value === "string") ? override.value.mutate as string[] : undefined;
      const scope = verifyMutationScope([], mutate, allSource.map(file => file.path));
      const error = !override.value || !scope.files?.length ? `Explicit mutation configuration ${options.configPath} cannot be reconciled relative to the repository root: ${override.error === undefined ? scope.note : projectText(override.error)}` : undefined;
      if (error) gaps.push(error);
      const paths = new Set(scope.files?.map(file => file.path) ?? []);
      for (const workspace of workspaces) {
        workspace.selectedSources = [...new Set([...workspace.productionSources, ...workspace.configuredSources])].filter(path => paths.has(path) && (!options.selection || options.selection.includes(path)));
        if (error) workspace.gaps.push(error);
        if (override.value) {
          workspace.configuration = structuredClone(override.value);
          workspace.selectedConfiguration = resolve(options.configPath);
          workspace.invocationDirectory = ".";
          workspace.configurationDirectory = ".";
          if (typeof override.value.testRunner === "string") workspace.runner = override.value.testRunner;
          const runner = override.value[workspace.runner] as { configFile?: unknown } | undefined;
          if (typeof runner?.configFile === "string") workspace.runnerConfig = runner.configFile;
        }
      }
    }
    for (const workspace of workspaces) workspace.unselectedSources = [...new Set([...workspace.productionSources, ...workspace.configuredSources])].filter(path => !workspace.selectedSources.includes(path));
    if (!workspaces.some(workspace => workspace.selectedSources.length)) gaps.push(`Explicit mutation configuration ${options.configPath} selects zero planned production sources; this is unresolved configuration scope, not a completed mutation run`);
  }
  gaps.push(...configs.filter(config => config.error && !workspaces.some(workspace => workspace.strykerConfigurations.some(row => row.path === config.file.path))).map(config => `${projectPath(config.file.path)}: ${projectText(config.error!)}`));
  for (const path of options.selection ?? []) if (!workspaces.some(workspace => workspace.selectedSources.includes(path))) gaps.push(`Requested production source was not assigned to a workspace: ${projectPath(path)}`);
  return { schemaVersion: 1, root, inventory, files, specialFiles, sourceSha256: createHash("sha256").update(JSON.stringify(files)).digest("hex"), gaps, workspaces };
}

export function mutationWorkspaceFinding(workspace: MutationWorkspace, state: string, reason: string): Finding {
  return {
    id: `M8-WORKSPACE-${createHash("sha256").update(workspace.id).digest("hex").slice(0, 12)}`,
    // The runner calls this only for a workspace whose mutation run did not complete (not "complete", not "no-production"),
    // so production files of it were left unassessed on this run (GitLab #3046).
    coverageClass: "core-not-run",
    status: "Open", category: "Test quality", severity: "Info", confidence: "N/A",
    title: `Mutation coverage: ${projectPath(workspace.directory)} — ${state}`,
    taxonomy: "M8 — Workspace mutation coverage", location: workspace.manifest,
    evidence: `${reason} Production population: ${workspace.productionSources.length}; configured: ${workspace.configuredSources.length}; selected: ${workspace.selectedSources.length}; candidate test files: ${workspace.candidateTests.length}. Unselected sources: ${projectPaths(workspace.unselectedSources).join(", ") || "none"}.`,
    impact: "This workspace contributes only its observed mutation results; unassessed source and related-test populations remain outside the score.",
    fix: "Use the retained workspace plan, configuration and command receipts to resolve this limitation, then rerun the remaining production population and prove related tests complete.",
    value: 1, ease: 1, safety: 5,
  };
}

export function readPackageJsonAt(dir: string): PackageJsonForTestDetection | undefined {
  const pkgPath = join(dir, "package.json");
  if (!existsSync(pkgPath)) return undefined;
  try {
    return parseJsonObject(readRegularFileText(pkgPath)) as PackageJsonForTestDetection | undefined;
  } catch {
    return undefined;
  }
}

// #623: a per-app invocation whose package.json has no test suite might still be an app in a
// workspace monorepo whose tests live at the ROOT (vitest workspace/projects, root test:* scripts).
// Walk the target's ancestors (bounded at the repo root) so detectRootWorkspaceTestSuite can tell
// "this app has no tests" from "this app's tests are run from the workspace root".
const VITEST_WORKSPACE_FILES = ["vitest.workspace.ts", "vitest.workspace.js", "vitest.workspace.mjs", "vitest.workspace.cjs", "vitest.workspace.json"];
const VITEST_CONFIG_FILES = ["vitest.config.ts", "vitest.config.js", "vitest.config.mjs", "vitest.config.cjs", "vite.config.ts", "vite.config.js", "vite.config.mjs"];
const VITEST_PROJECTS_KEY = /\b(?:projects|workspace)\s*:/;

function hasVitestWorkspaceConfig(dir: string): boolean {
  if (VITEST_WORKSPACE_FILES.some((f) => existsSync(join(dir, f)))) return true;
  for (const f of VITEST_CONFIG_FILES) {
    const p = join(dir, f);
    if (existsSync(p)) {
      try {
        if (VITEST_PROJECTS_KEY.test(readRegularFileText(p))) return true;
      } catch {
        /* unreadable config — no signal from it */
      }
    }
  }
  return false;
}

// `boundary` ends the walk at a folder that stands for a repository root without holding .git (the planted trees).
export function collectAncestorSignals(dir: string, boundary?: string): AncestorTestSignals[] {
  const out: AncestorTestSignals[] = [];
  let cur = resolve(dir);
  for (let i = 0; i < 12 && cur !== boundary; i++) {
    const parent = dirname(cur);
    if (parent === cur) break;
    cur = parent;
    const pkgPath = join(cur, "package.json");
    let pkg: PackageJsonForTestDetection | undefined;
    if (existsSync(pkgPath)) {
      try {
        pkg = JSON.parse(readRegularFileText(pkgPath)) as PackageJsonForTestDetection;
      } catch {
        /* unparseable ancestor package.json — no signal from it */
      }
    }
    const hasGit = existsSync(join(cur, ".git"));
    out.push({
      dir: cur,
      pkg,
      hasPnpmWorkspaceYaml: existsSync(join(cur, "pnpm-workspace.yaml")) || existsSync(join(cur, "pnpm-workspace.yml")),
      hasVitestWorkspaceConfig: hasVitestWorkspaceConfig(cur),
      hasGit,
    });
    if (hasGit) break;
  }
  return out;
}

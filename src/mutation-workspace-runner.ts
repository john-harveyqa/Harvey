import { createHash, randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { CLIENT_ENV_PASSTHROUGH, clientChildEnv } from "./client-child-env.js";
import type { Leftover } from "./client-run-group.js";
import { toolDeadlineMs } from "./child-deadline.js";
import { ownedRunSync, type SuiteRun } from "./client-run-sync.js";
import { ClientSandboxRefusal, clientSandbox, noteUnsandboxed, realPathOf, sandboxedClientRun, type ClientSandbox } from "./client-sandbox.js";
import { CHILD_FILE_BYTE_LIMIT, checkRunFolder, childFileRefusal, linksNotMirroredNote, opensInside, packagesOutsideAccess, readChildBytes, readChildFile, recordRunFolder, runFolderIntact, SANDBOXED_SUITE_NOTE, suiteNetwork, suiteReadAccess, withoutRunFolderMovedHandler } from "./mutation-sandbox.js";
import { manifestUnder, readEntriesSafe, readRegularFileText, RefusedTargetFileError, specialManifestOnLookup } from "./fs-walk.js";
import { relativizeRunPaths } from "./terminal-text.js";
import { copyFilteredSourceTree, SourceCopyError } from "./source-copy.js";
import { printedPath } from "./scan/evidence-label.js";
import { mutationWorkspaceFinding, type MutationWorkspace, type MutationWorkspacePlan, planMutationWorkspaces, collectAncestorSignals, readPackageJsonAt } from "./mutation-workspace.js";
import { commandFolder, detectDryRunFailure, detectNoTestSuite, detectRootWorkspaceTestSuite, detectTestEnv, helperCheckGapReason, helperReader, isCensusTestFile, isSuiteTestFile, mayHoldTestSettings, mutationCommandFailureReason, mutationExecutionFailureReason, noTestSuiteFinding, projectPath, projectPaths, projectText, projectWorkspaceId, summarizeMutationReport, testSelection, testSelectionGapReason, toReportRows, type StrykerReport } from "./mutation-scan.js";
import { assertCommandExecutionReceipt, createCommandExecutionReceipt, type CommandExecutionReceipt } from "./producer-execution-receipt.js";
import type { Finding } from "./findings.js";

type State = "complete" | "bounded" | "no-production" | "no-tests" | "tests-not-assessed" | "discovery-failed" | "dry-run-failed" | "unsupported-runner" | "missing-report" | "not-selected" | "runner-invalid" | "sandbox-not-assessed" | "dry-run-unconfirmed" | "folder-link";
type Unreachable = (path: string, cause: "name" | "gone", bytes?: Buffer) => void;
interface WorkspaceResult {
  id: string;
  state: State;
  reason: string;
  relatedTests: string[];
  projects: string[];
  testCount: number;
  reportedSources: string[];
  unassessedSources: string[];
  receipts: CommandExecutionReceipt[];
  /** GitLab #4049: what this workspace's commands left in their process groups; absent when nothing was left. */
  leftovers?: Leftover[];
  artifactPath?: string;
  artifact?: Record<string, unknown>;
}

const posix = (path: string): string => path.split(sep).join("/");
const inside = (root: string, path: string): boolean => {
  const rel = relative(root, path);
  return rel === "" || (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(`..${sep}`));
};
const excludedCopy = (path: string): boolean => path.split("/").some(part => part === ".git" || part === "node_modules");

function assertCopiedInputs(plan: MutationWorkspacePlan, copy: string): void {
  for (const file of plan.files) {
    // 431-S1-1: the copy is the sandboxed command's to rewrite, so each input is read only as a regular file inside it.
    // GitLab #2521 (inline, item 6): under the default bound, not HARVEY_M8_CHILD_FILE_BYTE_LIMIT, which lowers the bound
    // on files a child produced; an input larger than a lowered bound read as changed.
    let digest: string | undefined;
    try {
      digest = createHash("sha256").update(readChildBytes(copy, join(copy, file.path), CHILD_FILE_BYTE_LIMIT)).digest("hex");
    } catch { /* absent, or no longer a regular file inside the copy */ }
    if (digest !== file.sha256) throw new Error(`Native test execution changed a planned source/configuration input: ${projectPath(file.path)}`);
  }
}

// Rebase first-party links against the whole repository, including links from sibling packages. GitLab #3324: the root and
// each link are resolved by the operating system (`native`); a committed link pair kept Node's own resolver looping.
// GitLab #3317: returns the node_modules that lead outside what the suite's sandbox opens. This process is not sandboxed,
// so listing one would show the suite the names in a folder closed to it; with no sandbox there is no boundary to keep.
function dependencies(root: string, copy: string, directories: string[]): string[] {
  const realRoot = realpathSync.native(root);
  const realCopy = realpathSync.native(copy);
  const opened = clientSandbox().kind === "none" ? undefined : suiteReadAccess([root]).readTrees;
  const outside: string[] = [];
  for (const directory of directories) {
    const source = join(root, directory, "node_modules");
    const dest = join(copy, directory, "node_modules");
    // GitLab #3386: a workspace package listed inside node_modules is an installed one here: the copy holds a link to it.
    if (excludedCopy(directory) || !existsSync(source)) continue;
    if (opened !== undefined && !opensInside(opened, source)) {
      outside.push(posix(join(directory, "node_modules")));
      continue;
    }
    // GitLab #3401: the mirror makes its folder only inside the copy.
    const member = realPathOf(dirname(dest));
    if (member === undefined || !inside(realCopy, member)) throw new Error(`Installed packages' folder in the isolated copy is not inside it: ${projectPath(posix(join(directory, "node_modules")))}`);
    mkdirSync(dest, { recursive: true });
    const mirror = (part: string): void => {
      const input = join(source, part), output = join(dest, part);
      if (/^\.(?:cache|vite|vite-temp)$/.test(basename(part))) return;
      // GitLab #3386: an entry is made only in a folder whose real path is inside the copy.
      const place = realPathOf(dirname(output));
      if (place === undefined || !inside(realCopy, place)) throw new Error(`Installed package's folder in the isolated copy is not inside it: ${projectPath(posix(relative(root, input)))}`);
      if (lstatSync(input).isDirectory() && part.startsWith("@") && !part.includes("/")) {
        mkdirSync(output, { recursive: true });
        const scoped = readEntriesSafe(input);
        if (scoped.dangling.length) throw new Error(`Unresolved installed dependency links: ${projectPath(posix(join(directory, part)))}: ${projectPaths(scoped.dangling).join(", ")}`);
        for (const child of scoped.entries) mirror(`${part}/${child.name}`);
        return;
      }
      const physical = realPathOf(input);
      if (physical === undefined) throw new Error(`Unresolved installed dependency links: ${projectPath(posix(directory))}: ${projectPath(part)}`);
      const rel = relative(realRoot, physical);
      const workspace = inside(realRoot, physical) && !rel.split(sep).includes("node_modules");
      const target = workspace ? join(copy, rel) : physical;
      if (workspace && !existsSync(target)) throw new Error(`Workspace dependency source missing from isolated copy: ${projectPath(posix(rel))}`);
      symlinkSync(target, output, lstatSync(physical).isDirectory() ? "dir" : "file");
    };
    const entries = readEntriesSafe(source);
    if (entries.dangling.length) throw new Error(`Unresolved installed dependency links: ${projectPath(posix(directory))}: ${projectPaths(entries.dangling).join(", ")}`);
    for (const entry of entries.entries) mirror(entry.name);
  }
  return outside;
}

function packageInfo(cwd: string, name: string, specialManifests: Map<string, string>): { version: string; directory?: string } {
  try {
    const special = specialManifestOnLookup(cwd, name);
    if (special) {
      specialManifests.set(special, name);
      return { version: "unavailable" };
    }
    const require = createRequire(join(cwd, "package.json"));
    let path: string;
    try { path = require.resolve(`${name}/package.json`); }
    catch { path = join(dirname(require.resolve(name)), "..", "package.json"); }
    const value = JSON.parse(readRegularFileText(path)) as { version: string };
    return { version: value.version, directory: dirname(path) };
  } catch { return { version: "unavailable" }; }
}

// GitLab #2321 (368-S1-2): tsx reads tsconfig.json from the working directory, and the mutation child runs in the client
// copy, so a client tsconfig `paths` entry could replace a module Harvey's own CLI imports. That child names Harvey's
// tsconfig instead; src/cli/sync-stdio.ts removes the setting again before the CLI starts the client's tests.
const HARVEY_TSCONFIG = fileURLToPath(new URL("../tsconfig.json", import.meta.url));

// GitLab #2448: Harvey's own mutation CLI reads Harvey's checkout, so it is not run in the client-code sandbox; it runs
// the client's suite under the sandbox at its own spawns (src/cli/mutation-scan.ts runStryker and the native vitest
// comparison).
const HARVEY_OWN_PROGRAM: ClientSandbox = { kind: "none", reason: "Harvey's own mutation CLI, which sandboxes the client children it starts" };

/**
 * Runs one workspace command. `childTree` is the only folder the sandboxed command may write (the copy it runs in and the
 * folder its reports go to); `output` names Harvey's own captures, which live outside it (431-S1-1). A report inside
 * `childTree` is read once, as a regular file there, into `${output}.report.json`, which the receipt binds and the caller
 * reads. GitLab #4049: before that, what the command left in its process group is ended, and `leftovers` says so.
 */
function command(bin: string, argv: string[], cwd: string, output: string, childTree: string, plan: MutationWorkspacePlan, workspace: MutationWorkspace, toolchain: CommandExecutionReceipt["toolchain"], leftovers: Leftover[], report?: string, harveyProgram = false, timeoutMs?: number): { receipt: CommandExecutionReceipt; stdout: string; stderr: string; exit: number | null; report?: string; refused?: string } {
  const startedAt = new Date().toISOString();
  const declared = detectTestEnv(plan.files.filter(file => /(?:package\.json|(?:vitest|jest)\.(?:config|setup)\.[cm]?[jt]s|\.github\/workflows\/[^/]+\.ya?ml)$/.test(file.path)).map(file => ({ path: file.path, text: readFileSync(join(plan.root, file.path), "utf8") })));
  // GitLab #2448: the workspace's vitest runs sandboxed. It writes only in `childTree`, and reads the repository and its
  // installed packages, which the copy's node_modules links lead back to.
  const sandbox = harveyProgram ? HARVEY_OWN_PROGRAM : clientSandbox();
  if (!harveyProgram) noteUnsandboxed(sandbox, "the M8 workspace runner's vitest");
  const access = suiteReadAccess([plan.root]);
  const unreachable = sandbox.kind === "seatbelt" ? packagesOutsideAccess(plan.root, access) : undefined;
  if (unreachable) throw new ClientSandboxRefusal(unreachable);
  const launch = sandboxedClientRun(sandbox, { checkout: checkRunFolder(childTree), checkoutIsRunCopy: true, network: suiteNetwork(), ...access }, bin, argv);
  // GitLab #2350: every command here runs the workspace's own tests, so it gets the client-child allowlist. Harvey's own
  // mutation CLI cuts its environment again before it starts the suite, so it alone is granted the operator's passthrough
  // list (names only; review 380-R1-1); a command that runs the client's code directly is not. GitLab #2448: it is also
  // granted the operator's two sandbox levers, which the allowlist drops, so its own sandboxed children obey them, and
  // (GitLab #2521 item 6) the operator's bound on what it reads of a file a child left, HARVEY_M8_CHILD_FILE_BYTE_LIMIT, and
  // (GitLab #4258) the operator's tool deadline, which its install is held to.
  let result: SuiteRun;
  try {
    result = ownedRunSync(launch.file, launch.args, { cwd, suite: {}, ...(timeoutMs === undefined ? {} : { timeoutMs }), env: clientChildEnv(process.env, { ...Object.fromEntries(declared.map(row => [row.key, row.value])), CI: "true", ...launch.env, ...(harveyProgram ? { TSX_TSCONFIG_PATH: HARVEY_TSCONFIG, [CLIENT_ENV_PASSTHROUGH]: process.env[CLIENT_ENV_PASSTHROUGH], HARVEY_CLIENT_SANDBOX: process.env.HARVEY_CLIENT_SANDBOX, HARVEY_CLIENT_SANDBOX_LOOPBACK: process.env.HARVEY_CLIENT_SANDBOX_LOOPBACK, HARVEY_M8_CHILD_FILE_BYTE_LIMIT: process.env.HARVEY_M8_CHILD_FILE_BYTE_LIMIT, HARVEY_TOOL_DEADLINE_SECONDS: process.env.HARVEY_TOOL_DEADLINE_SECONDS } : {}) }) });
  } finally {
    launch.cleanup();
  }
  const { stdout, stderr, errorCode, end } = result;
  if (end.state !== "none") leftovers.push({ run: harveyProgram ? "the workspaces' mutation commands" : "the workspaces' own vitest runs", end });
  writeFileSync(`${output}.stdout`, stdout); writeFileSync(`${output}.stderr`, stderr);
  // 431-S2-1: nothing is read from `childTree` unless it is still the folder recorded for it.
  checkRunFolder(childTree);
  let bound = report;
  let refused: string | undefined;
  if (report && inside(childTree, report)) {
    bound = `${output}.report.json`;
    try {
      writeFileSync(bound, readChildBytes(childTree, report));
    } catch (error) {
      // Absent, or left as a link, a FIFO or a folder: nothing is copied, and the receipt records the report missing.
      // GitLab #2521 (item 8): one refused for its size is not called missing. The receipt binds Harvey's note of the
      // refusal (as retainedChildReport does for M8's own Stryker report), and the caller gives the size reason.
      if (error instanceof RefusedTargetFileError && error.limit !== undefined) {
        refused = childFileRefusal(error, "the report the command left in its run folder", "");
        writeFileSync(bound, `${JSON.stringify({ notRetained: refused })}\n`);
      }
    }
  }
  const receipt = createCommandExecutionReceipt({
    invocationId: randomUUID(), command: { executable: bin, argv, cwd },
    target: { identity: `${plan.root}#${workspace.id}`, value: { sourceSha256: plan.sourceSha256, sources: workspace.selectedSources } },
    configuration: { identity: workspace.id, value: workspace }, toolchain,
    startedAt, finishedAt: new Date().toISOString(), stdout, stderr,
    outcome: errorCode === "ENOBUFS"
      ? { state: "output-limit-exceeded", exitCode: null, ...(typeof result.status === "number" ? { observedExitCode: result.status } : {}), signal: result.signal, errorCode }
      : errorCode === "ETIMEDOUT"
        ? { state: "timed-out", exitCode: null, ...(typeof result.status === "number" ? { observedExitCode: result.status } : {}), signal: result.signal, errorCode }
        : errorCode
          ? { state: "spawn-failed", exitCode: null, signal: result.signal, errorCode }
          : { state: result.signal ? "signaled" : "exited", exitCode: result.status, signal: result.signal },
    ...(errorCode === "ENOBUFS" ? {
      outputCompleteness: stdout && !stderr
        ? { stdout: "truncated" as const, stderr: "unknown" as const }
        : stderr && !stdout
          ? { stdout: "unknown" as const, stderr: "truncated" as const }
          : { stdout: "unknown" as const, stderr: "unknown" as const },
    } : {}),
    artifacts: [{ role: "stdout", path: `${output}.stdout` }, { role: "stderr", path: `${output}.stderr` }, ...(bound ? [{ role: "report" as const, path: bound }] : [])],
  });
  writeFileSync(`${output}.receipt.json`, JSON.stringify(receipt, null, 2) + "\n");
  return { receipt, stdout, stderr, exit: result.status, ...(bound ? { report: bound } : {}), ...(refused ? { refused } : {}) };
}

/**
 * `path` as a JSON object; when `childTree` is given, read only as a regular file inside it (431-S1-1). GitLab #2521 (item 8):
 * a file refused for its size calls `onRefused` with the size reason, so the caller does not word it as unreadable.
 */
function parseJson(path: string, childTree?: string, onRefused?: (reason: string) => void): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(childTree === undefined ? readFileSync(path, "utf8") : readChildFile(childTree, path));
    return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
  } catch (error) {
    if (error instanceof RefusedTargetFileError && error.limit !== undefined) onRefused?.(childFileRefusal(error, "the file native Vitest wrote its root and dir to", ""));
    return undefined;
  }
}

// Resolve the generated wrapper's roots and imports within Stryker's sandbox.
function vitestConfig(copy: string, workspace: MutationWorkspace): string {
  const cwd = join(copy, workspace.invocationDirectory);
  const path = join(cwd, `.harvey-workspace-${randomUUID()}.config.ts`);
  const configPath = workspace.runnerConfig ? join(copy, workspace.runnerConfig) : undefined;
  if (configPath && (!inside(copy, configPath) || !existsSync(configPath))) throw new Error(`Runner configuration is missing or outside the copied repository: ${projectPath(workspace.runnerConfig ?? "")}`);
  const imported = configPath ? `import original from ${JSON.stringify(`./${posix(relative(cwd, configPath))}`)};` : "const original = {};";
  const sources = workspace.selectedSources.map(source => `./${posix(relative(cwd, join(copy, source)))}`);
  const invocation = posix(relative(cwd, join(copy, workspace.configurationDirectory)));
  const runnerOptions = workspace.configuration.vitest as { dir?: unknown } | undefined;
  if (runnerOptions?.dir !== undefined && typeof runnerOptions.dir !== "string") throw new Error("Vitest dir must be a statically declared directory string");
  writeFileSync(path, `${imported}\nimport { resolve, relative, isAbsolute, sep } from 'node:path';\nimport { writeFileSync } from 'node:fs';\nexport default async env => {\n const config = await (typeof original === 'function' ? original(env) : original);\n const originalCwd = resolve(__dirname, ${JSON.stringify(invocation)});\n const repository = resolve(__dirname, ${JSON.stringify(posix(relative(cwd, copy)))});\n if (config.root !== undefined && typeof config.root !== 'string') throw new Error('Vitest root must resolve to a directory string');\n const root = config.root === undefined ? originalCwd : resolve(originalCwd, config.root);\n const directory = ${JSON.stringify(runnerOptions?.dir)} ?? config.test?.dir;\n if (directory !== undefined && typeof directory !== 'string') throw new Error('Vitest dir must resolve to a directory string');\n const dir = directory === undefined ? root : resolve(originalCwd, directory);\n for (const value of [root, dir]) { const part = relative(repository, value); if (isAbsolute(part) || part === '..' || part.startsWith('..' + sep)) throw new Error('Vitest root/dir resolves outside the isolated repository'); }\n writeFileSync(resolve(__dirname, ${JSON.stringify(`${basename(path)}.native.json`)}), JSON.stringify({ root, dir }));\n return {...config, root, test: {...config.test, dir, related: ${JSON.stringify(sources)}.map(path => resolve(__dirname, path)), passWithNoTests: false, coverage: {...config.test?.coverage, enabled: false}}};\n};\n`);
  return path;
}

/**
 * The two specific states a Stryker child can be in when it exited on its own without a report (GitLab #2362).
 * Both need the upstream receipt to show a normal numeric exit with no signal, no timeout and no output-limit stop,
 * and the report to be the only missing artifact; a killed or interrupted run, however plausible its output, has none of
 * that and stays runner-invalid. They also need Stryker's own evidence: a plugin-load error, or the M8-03 finding the
 * child emits for a failed initial dry run.
 */
function specificStrykerState(artifact: Record<string, unknown> | undefined, output: string): { state: State; reason: string } | undefined {
  const receipt = artifact?.executionReceipt as CommandExecutionReceipt | undefined;
  try { assertCommandExecutionReceipt(receipt); } catch { return undefined; }
  const { outcome, artifactFailures } = receipt!;
  if (outcome.state !== "exited" || outcome.signal !== null || !Number.isInteger(outcome.exitCode)) return undefined;
  if (artifactFailures.length !== 1 || artifactFailures[0]!.role !== "report" || artifactFailures[0]!.reason !== "missing") return undefined;
  const text = stripVTControlCharacters(output);
  // The dry run is checked first: it is what the child's own M8-03 finding reports, and an unused extra plugin that Stryker only
  // warned about must not contradict it. The single lookup is detectDryRunFailure's, so this reason and M8-03 quote the same test.
  const dry = detectDryRunFailure(output, (detail) => relativizeRunPaths(detail));
  if ((artifact?.finding as Finding | undefined)?.id === "M8-03" && dry.failed) {
    const outcomeText = dry.kind === "timed-out"
      ? "Stryker's initial dry run timed out before the tests finished, so mutation testing cannot start. Reduce the suite's run time or raise Stryker's dryRunTimeoutMinutes, and rerun the M8 scan on a less loaded host"
      : dry.kind === "errored"
        ? `Stryker's initial dry run ended in an error before the tests could finish, so mutation testing cannot start (${dry.detail ?? ""}). Fix the error it names (a missing dependency, a setup file or an environment the tests need), then rerun the M8 scan`
        : `Stryker's initial dry run failed: this workspace's own tests do not pass when run unmutated under Stryker, so mutation testing cannot start (first failure: ${dry.detail ?? ""}). Fix the failing test or the environment it needs, then rerun the M8 scan`;
    return { state: "dry-run-failed", reason: `${outcomeText}; no mutation score is certified for this workspace.` };
  }
  // Only Stryker's own fatal log line counts: the PluginLoader warning is printed for any unused extra plugin, and a client's
  // test message is indented, never a timestamped ERROR line.
  const fatal = text.match(/(?:^|\n)\d{2}:\d{2}:\d{2} \(\d+\) ERROR \S+ .*?\bCannot find ([A-Za-z]+) plugin "([^"\n]{1,200})"/);
  if (fatal) {
    const name = /^[@\w./~-]+$/.test(fatal[2]!) ? `"${fatal[2]}"` : "listed in its Stryker configuration";
    return { state: "missing-report", reason: `Stryker could not find the ${fatal[1]} plugin ${name}, exited on its own (exit ${outcome.exitCode}) and wrote no mutation report. Install the Stryker plugin that provides it as a devDependency of this workspace and list it in the Stryker configuration's plugins (or drop the plugins list so Stryker loads its installed @stryker-mutator packages), then rerun the M8 scan; no mutation score is certified for this workspace.` };
  }
  return undefined;
}

// The command a reader may copy to score one package, or words for it when its folder is not safe to copy.
function ownFolderScan(directory: string): string {
  const folder = commandFolder(directory);
  return folder === undefined ? "the folder this row's location is in" : `its own folder (\`mutation-scan ${folder}\`)`;
}

/** The state the plan alone settles for a workspace, before anything runs; `undefined` when its tests are to be run. */
function workspacePlanStop(workspace: MutationWorkspace): { state: State; reason: string } | undefined {
  if (workspace.gaps.length) return { state: "discovery-failed", reason: workspace.gaps.join("; ") };
  if (workspace.productionSources.length + workspace.configuredSources.length === 0) return { state: "no-production", reason: "No executable production sources assigned to this package" };
  if (workspace.selectedSources.length === 0) return { state: "not-selected", reason: "The bounded production selection omits this workspace; its complete population remains unassessed" };
  if (workspace.runner === "node:test") return { state: "unsupported-runner", reason: `A run over several workspaces does not drive a node:test suite${workspace.directory === "." ? ", so the workspace root's own suite was not run against its sources" : `. M8 can score this package when the scan target is ${ownFolderScan(workspace.directory)}, through Stryker's command test runner`}; ${workspace.candidateTests.length} candidate test files remain unassessed` };
  if (!["vitest", "jest", "mocha"].includes(workspace.runner)) return { state: "unsupported-runner", reason: `Runner ${projectText(workspace.runner, 64)} has no supported Stryker adapter${workspace.noRunnerReason ? `: ${workspace.noRunnerReason}` : ""}. Fallback: source test-intent review or an explicitly configured supported runner; ${workspace.candidateTests.length} candidate test files remain unassessed` };
  if (workspace.testGap && !runnerAnswersTestGap(workspace)) return { state: "tests-not-assessed", reason: testGapNote(workspace.directory, workspace.testGap) };
  if (workspace.candidateTests.length === 0 && !workspace.runnerConfig) return { state: "no-tests", reason: "No candidate tests were discovered for the production population" };
  return undefined;
}

// GitLab #3642: whether running the workspace can settle what the plan could not. Native Vitest discovery reads the
// package's own settings file and finds a counted test under its default names; a jest or mocha Stryker configuration
// over counted tests or a settings file also runs. Stopping those would drop a mutation score the run can produce.
function runnerAnswersTestGap(workspace: MutationWorkspace): boolean {
  if (workspace.runner === "vitest") return workspace.runnerConfig !== undefined || workspace.candidateTests.length > 0;
  return workspace.selectedConfiguration !== undefined && (workspace.candidateTests.length > 0 || workspace.runnerConfig !== undefined);
}

// GitLab #3642: the reason, its tag and a falsifier that reads the plan's own test gap for the package.
function testGapNote(directory: string, reason: string, outcome = "none of its tests were run"): string {
  const folder = commandFolder(directory);
  const count = `const w=JSON.parse(require("fs").readFileSync(0,"utf8")).mutationWorkspacePlan.workspaces.filter((x)=>x.directory===process.env.PACKAGE);process.exit(w.length?(w.some((x)=>x.testGap)?1:0):127)`;
  const falsifier = `out=$(pnpm --silent mutation-scan "$TARGET" --plan) || exit 127; printf %s "$out" | PACKAGE=${folder === undefined ? '"$PACKAGE"' : `'${folder}'`} node -e '${count}'`;
  const settings = folder === undefined ? ", PACKAGE set to the folder this row's location is in" : "";
  return `Not assessed, not absent: ${reason}. No "no automated test suite" finding is raised and ${outcome}. [MEASURED by the workspace plan's read of the package's test files and settings; falsifier, run in Harvey's folder with TARGET set to the scanned folder${settings}: ${falsifier}]`;
}

// The nested command's two "no suite here" verdicts (M8-00, and M8-04 for a suite it could not reach). It decides them
// over again from file names, so for a package the plan marked with a test gap they are not delivered (GitLab #3642).
const isSuiteAbsenceRecord = (finding: Finding | undefined): boolean => finding?.id === "M8-00" || finding?.id === "M8-04";

function workspaceNoSuiteFinding(workspace: MutationWorkspace, reason: string): Finding {
  const key = createHash("sha256").update(workspace.id).digest("hex").slice(0, 12);
  return { ...noTestSuiteFinding(`${projectPath(workspace.directory)}: ${reason}`), id: `M8-00-${key}`, location: workspace.manifest };
}

/**
 * The "no automated test suite" findings of a tree, with nothing run: a tree with several workspaces takes each
 * member's pre-run state and any other the single-package decision, the same split src/cli/mutation-scan.ts makes.
 * `repositoryRoot` bounds the walk upward for a tree that stands for a repository without holding .git.
 */
export function suiteAbsenceFindings(root: string, repositoryRoot?: string): Finding[] {
  const plan = planMutationWorkspaces(root);
  if (plan.workspaces.length > 1) {
    return plan.workspaces.flatMap((workspace) => {
      const stopped = workspacePlanStop(workspace);
      return stopped?.state === "no-tests" ? [workspaceNoSuiteFinding(workspace, stopped.reason)] : [];
    });
  }
  const manifest = readPackageJsonAt(plan.root);
  const candidates = plan.files.filter((file) => !file.inventoryExcluded && isSuiteTestFile(file.path))
    .map((file) => ({ path: file.path, text: readFileSync(join(plan.root, file.path), "utf8") }));
  const testFiles = candidates.filter((file) => isCensusTestFile(file.path, file.text));
  const { missing, reason } = detectNoTestSuite(manifest, false, testFiles);
  if (!missing) return [];
  // The guard for a suite at the repository root, then the command's check of the runner's own settings.
  if (detectRootWorkspaceTestSuite(collectAncestorSignals(plan.root, repositoryRoot && realpathSync.native(repositoryRoot)))) return [];
  const read = (path: string): string => readFileSync(join(plan.root, path), "utf8");
  const listed = new Set(plan.files.filter((file) => !file.inventoryExcluded).map((file) => file.path));
  if (helperCheckGapReason(testFiles, helperReader(plan.root, listed))) return [];
  const rootFiles = plan.files.map((file) => ({ path: file.path, text: file.path.includes("/") && !mayHoldTestSettings(file.path) ? undefined : read(file.path) }));
  if (testSelectionGapReason(testSelection(manifest, rootFiles), testFiles, candidates)) return [];
  return [noTestSuiteFinding(reason!)];
}

function execute(plan: MutationWorkspacePlan, workspace: MutationWorkspace, storage: string, cliPath: string, flags: string[], specialManifests: ReturnType<typeof manifestUnder>[], onUnreachable?: Unreachable): WorkspaceResult {
  const result: WorkspaceResult = { id: workspace.id, state: "discovery-failed", reason: "Workspace execution did not complete", relatedTests: [], projects: [], testCount: 0, reportedSources: [], unassessedSources: [...new Set([...workspace.productionSources, ...workspace.configuredSources])], receipts: [] };
  let notMirrored: string[] = [];
  const leftovers: Leftover[] = [];
  const stop = (state: State, reason: string): WorkspaceResult => ({ ...result, ...(leftovers.length ? { leftovers } : {}), state, reason: notMirrored.length ? `${reason.replace(/\.?\s*$/, ".")} ${linksNotMirroredNote(notMirrored)}` : reason });
  // GitLab #2448: a native vitest failure under the sandbox may be the sandbox's, and the reason says so.
  const noted = (reason: string): string => (clientSandbox().kind === "seatbelt" ? `${reason} ${SANDBOXED_SUITE_NOTE}` : reason);
  const stopped = workspacePlanStop(workspace);
  if (stopped) return stop(stopped.state, stopped.reason);
  mkdirSync(storage, { recursive: true });
  // 431-S1-1: the sandboxed vitest may write only `child` (the copy it runs in and its report folder). Harvey's own
  // captures, configurations and the nested CLI's artifact stay in `storage`, which it may not write.
  // 431-S2-1: `child` is recorded at its real path when made, before any child runs in it; `storage` is not a write tree,
  // so no write root sits inside another.
  mkdirSync(join(storage, "child"), { recursive: true });
  const child = recordRunFolder(realpathSync.native(join(storage, "child")));
  const copy = join(child, "source"); mkdirSync(copy, { recursive: true });
  const reports = join(child, "out"); mkdirSync(reports);
  try {
    // GitLab #4294: an entry not found by its name is left out for the caller to name; anything else stops.
    copyFilteredSourceTree(plan.root, copy, path => !excludedCopy(path), undefined, (path, unreachable, bytes) => {
      if (!unreachable || !onUnreachable) throw new SourceCopyError(`Cannot stage source entry ${printedPath(path)}: the audit process could not read it`);
      onUnreachable(path, unreachable, bytes);
    });
    notMirrored = dependencies(plan.root, copy, plan.inventory.packages.map(pkg => pkg.dir));
    const cwd = join(copy, workspace.invocationDirectory);
    const refused = new Map<string, string>();
    const versions = [workspace.runner, "@stryker-mutator/core", `@stryker-mutator/${workspace.runner}-runner`, "typescript"].map(name => {
      const local = packageInfo(join(copy, workspace.directory), name, refused);
      return { name, ...(local.directory ? local : packageInfo(cwd, name, refused)) };
    });
    if (refused.size) {
      // Named as the target holds them; one above the copy has no such name.
      for (const [path, name] of refused) specialManifests.push(manifestUnder(copy, path, name));
      return stop("discovery-failed", "A package.json that finding the installed tooling reads is not a regular file, so the tooling was not resolved (M8-SPECIAL-00 says which)");
    }
    versions.push({ name: "node", version: process.version });
    // Make each selected package's installed tooling reachable from the repository execution root.
    for (const tool of versions.filter(row => row.name.startsWith("@stryker-mutator/") && row.directory)) {
      const local = join(cwd, "node_modules", tool.name);
      if (existsSync(local)) continue;
      mkdirSync(dirname(local), { recursive: true });
      if (!inside(copy, realpathSync.native(dirname(local)))) throw new Error("Tool dependency destination leaves the isolated copy");
      symlinkSync(tool.directory!, local, "dir");
    }
    const config = structuredClone(workspace.configuration);
    config.mutate = workspace.selectedSources.map(path => posix(relative(cwd, join(copy, path))));
    config.inPlace = false;
    let nativeConfig: string | undefined;
    if (workspace.runner === "vitest") {
      nativeConfig = vitestConfig(copy, workspace);
      writeFileSync(join(storage, "effective-vitest.ts.txt"), readFileSync(nativeConfig));
      config.vitest = { ...(config.vitest as object ?? {}), configFile: posix(relative(cwd, nativeConfig)), related: true };
      const vitest = versions.find(row => row.name === "vitest")!;
      if (!vitest.directory) return stop("discovery-failed", "Vitest is not installed in the workspace or its ancestors; native related-test discovery did not run");
      const bin = join(vitest.directory, "vitest.mjs");
      const discoveryFile = join(reports, "related-tests.json");
      const discovery = command(process.execPath, [bin, "list", "--config", nativeConfig, `--json=${discoveryFile}`], cwd, join(storage, "discovery"), child, plan, workspace, versions, leftovers, discoveryFile, false, toolDeadlineMs(10 * 60));
      result.receipts.push(discovery.receipt);
      assertCopiedInputs(plan, copy);
      const discoveryFailure = mutationCommandFailureReason(discovery.receipt);
      // GitLab #2521 (item 8): before the receipt's failure, which reads a report refused for its size as missing.
      if (discovery.refused) return stop("discovery-failed", `Native related-test discovery: ${discovery.refused}`);
      if (discoveryFailure) return stop("discovery-failed", noted(`Native related-test discovery: ${discoveryFailure}`));
      let rows: Array<{ file?: string; name?: string; projectName?: string }>;
      try { const parsed: unknown = JSON.parse(readFileSync(discovery.report!, "utf8")); if (!Array.isArray(parsed)) throw new Error("not an array"); rows = parsed; }
      catch { return stop("discovery-failed", noted(`Native related-test discovery produced no readable population (exit ${discovery.exit}); inspect discovery receipt`)); }
      // Native evaluation owns root/dir semantics, including portable import.meta expressions.
      const observedConfigPath = `${nativeConfig}.native.json`;
      let configRefused: string | undefined;
      const observedConfig = parseJson(observedConfigPath, child, (reason) => { configRefused = reason; });
      if (configRefused) return stop("discovery-failed", `Native Vitest root/dir: ${configRefused}`);
      if (typeof observedConfig?.root !== "string" || typeof observedConfig.dir !== "string" || !inside(copy, observedConfig.root) || !inside(copy, observedConfig.dir)) return stop("discovery-failed", "Native Vitest root/dir did not resolve inside the isolated repository");
      (config.vitest as { dir?: string }).dir = posix(relative(cwd, observedConfig.dir)) || ".";
      writeFileSync(join(storage, "native-vitest-directories.json"), JSON.stringify(observedConfig, null, 2) + "\n");
      result.relatedTests = [...new Set(rows.flatMap(row => typeof row.file === "string" ? [posix(relative(copy, row.file))] : []))].sort();
      result.projects = [...new Set(rows.flatMap(row => typeof row.projectName === "string" ? [row.projectName] : []))].sort();
      if ((rows.length === 0 || result.relatedTests.length === 0) && workspace.testGap) return stop("tests-not-assessed", testGapNote(workspace.directory, workspace.testGap));
      if (rows.length === 0 || result.relatedTests.length === 0) return stop(workspace.candidateTests.length === 0 ? "no-tests" : "discovery-failed", `Native runner found zero related tests for ${workspace.selectedSources.length} selected production files; ${workspace.candidateTests.length === 0 ? "no candidate test files exist for this configuration" : "this is incomplete discovery, not proof of a missing suite"}`);
      if (result.relatedTests.some(path => !inside(copy, resolve(copy, path)))) return stop("discovery-failed", "Related tests resolved outside the isolated repository");
      const baselineFile = join(reports, "baseline.json");
      const baseline = command(process.execPath, [bin, "related", "--run", "--config", nativeConfig, "--reporter=json", "--outputFile", baselineFile, ...workspace.selectedSources.map(path => join(copy, path))], cwd, join(storage, "baseline"), child, plan, workspace, versions, leftovers, baselineFile, false, toolDeadlineMs(60 * 60));
      result.receipts.push(baseline.receipt);
      assertCopiedInputs(plan, copy);
      const baselineFailure = mutationCommandFailureReason(baseline.receipt);
      if (baseline.refused) return stop("missing-report", `Native unmutated related-test baseline: ${baseline.refused}`);
      if (baselineFailure) return stop("dry-run-failed", noted(`Native unmutated related-test baseline: ${baselineFailure}`));
      if (JSON.stringify(parseJson(observedConfigPath, child)) !== JSON.stringify(observedConfig)) return stop("discovery-failed", "Native Vitest root/dir changed between discovery and baseline; no mutation score is certified");
      const baselineReport = parseJson(baseline.report!);
      result.testCount = typeof baselineReport?.numPassedTests === "number" ? baselineReport.numPassedTests : 0;
      if (result.testCount === 0 || baselineReport?.success !== true) return stop("dry-run-failed", noted(`Native unmutated related-test baseline failed or completed zero tests (exit ${baseline.exit}, passed ${result.testCount}); no mutation score is certified`));
    }
    const configPath = join(storage, "effective-stryker.json");
    writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n");
    const artifactPath = join(storage, "mutation.json");
    const run = command(process.execPath, ["--import", createRequire(import.meta.url).resolve("tsx"), cliPath, cwd, "--single-workspace", "--config", configPath, "--out", artifactPath, ...flags], cwd, join(storage, "mutation"), child, plan, workspace, versions, leftovers, artifactPath, true);
    result.receipts.push(run.receipt);
    result.artifactPath = artifactPath;
    const artifact = parseJson(artifactPath); result.artifact = artifact;
    // Order matters (1b77714ae): an interrupted measurement is never a specific state. The workspace
    // child's own receipt is judged first, and the specific states below read only the upstream
    // Stryker receipt of a child that itself completed.
    const childFailure = mutationCommandFailureReason(run.receipt);
    if (childFailure) return stop("runner-invalid", `Mutation child: ${childFailure}`);
    // 431-R2-3: a nested record the client-code sandbox caused is its own state, with its note (the reason and its
    // falsifier) as the reason, never runner-invalid with the failed receipt's text.
    const nested = artifact?.moduleRecord as { sandboxed?: unknown; leadsRow?: unknown; folderLink?: unknown; note?: unknown } | undefined;
    if (nested?.sandboxed === true && typeof nested.note === "string") return stop("sandbox-not-assessed", nested.note);
    // 431-R3-1: a dry run that failed in the nested CLI's staged copy and was not confirmed in place.
    if (nested?.leadsRow === true && typeof nested.note === "string") return stop("dry-run-unconfirmed", nested.note);
    // GitLab #4259, #4289: the nested command reads the client's Stryker rules and finds the links the copy would not carry. Matching those patterns
    // here would put a client's pattern cost in the process that writes every workspace's row. Its note already prints
    // the names once, so it is carried as it is; they start at the folder it ran in.
    if (nested?.folderLink === true && typeof nested.note === "string") return stop("folder-link", workspace.invocationDirectory === "." ? nested.note : `Link names start at the folder this workspace runs in, not the repository root. ${nested.note}`);
    const executionFailure = mutationExecutionFailureReason(artifact);
    if (executionFailure) {
      const specific = specificStrykerState(artifact, `${run.stdout}\n${run.stderr}`);
      return specific ? stop(specific.state, specific.reason) : stop("runner-invalid", `Mutation child: ${executionFailure}`);
    }
    if (!artifact) return stop("missing-report", `Mutation child produced no readable machine report (exit ${run.exit}); original command receipt remains retained`);
    const raw = artifact.rawReport as StrykerReport | undefined;
    if (!raw?.files) {
      if (workspace.testGap && isSuiteAbsenceRecord(artifact.finding as Finding | undefined)) return stop("tests-not-assessed", testGapNote(workspace.directory, workspace.testGap, "no mutation score was measured"));
      const note = (artifact.moduleRecord as { note?: string } | undefined)?.note ?? "No Stryker JSON report was produced";
      const diagnostic = `${run.stdout}\n${run.stderr}`;
      return stop(/No tests were (?:found|executed)|failed to find test files related/i.test(diagnostic) ? "discovery-failed" : (artifact.finding as Finding | undefined)?.id === "M8-03" || detectDryRunFailure(diagnostic).failed ? "dry-run-failed" : "missing-report", note);
    }
    const observedTests = Object.keys(raw.testFiles ?? {});
    if (observedTests.length === 0) return stop("discovery-failed", "Stryker produced a report but reported zero related test files");
    const normalized = (path: string): string => posix(join(workspace.invocationDirectory, path));
    if (workspace.runner !== "vitest") {
      result.relatedTests = observedTests.map(normalized);
      result.testCount = Object.values(raw.testFiles ?? {}).reduce((count, file) => count + file.tests.length, 0);
    }
    result.reportedSources = Object.keys(raw.files).map(normalized).filter(path => workspace.selectedSources.includes(path));
    const missingTests = result.relatedTests.filter(path => !observedTests.map(normalized).includes(path));
    if (missingTests.length) return stop("discovery-failed", `Stryker omitted native related test files: ${projectPaths(missingTests).join(", ")}`);
    const extraTests = observedTests.map(normalized).filter(path => !result.relatedTests.includes(path));
    if (extraTests.length) return stop("discovery-failed", `Stryker executed test files outside native related discovery: ${projectPaths(extraTests).join(", ")}; the runner configuration populations are not equivalent`);
    const reason = (artifact.moduleRecord as { note?: string } | undefined)?.note;
    if (reason) return stop("runner-invalid", reason);
    if (workspace.runner !== "vitest") return stop("runner-invalid", "Stryker executed the supported runner and retained its test/report population; independent native related-test baseline verification is supported for Vitest only. Other runner populations remain explicitly unverified");
    result.unassessedSources = result.unassessedSources.filter(path => !result.reportedSources.includes(path));
    return stop(result.unassessedSources.length ? "bounded" : "complete", `${result.reportedSources.length} production files reported; ${result.relatedTests.length || observedTests.length} related test files; ${result.unassessedSources.length} production files remain unassessed`);
  } catch (error) {
    if (error instanceof ClientSandboxRefusal) return stop("sandbox-not-assessed", error.message);
    return stop("discovery-failed", error instanceof Error ? error.message : String(error));
  }
  finally { if (runFolderIntact(child)) rmSync(child, { recursive: true, force: true }); }
}

export function runMutationWorkspaces(plan: MutationWorkspacePlan, options: { storage: string; cliPath: string; flags?: string[]; planOnly?: boolean; onUnreachable?: Unreachable }): Record<string, unknown> {
  const results: WorkspaceResult[] = [];
  const findings: Finding[] = [];
  const specialManifests: ReturnType<typeof manifestUnder>[] = [];
  const combined: StrykerReport = { files: {}, testFiles: {} };
  for (const workspace of plan.workspaces) {
    const key = createHash("sha256").update(workspace.id).digest("hex").slice(0, 12);
    // GitLab #2521 (item 1): a moved run folder is this workspace's sandbox-not-assessed state, not the end of the run.
    const result = options.planOnly
      ? { id: workspace.id, state: "not-selected" as const, reason: "Plan-only invocation; native discovery and mutation execution have not run", relatedTests: [], projects: [], testCount: 0, reportedSources: [], unassessedSources: workspace.productionSources, receipts: [] }
      : withoutRunFolderMovedHandler(() => execute(plan, workspace, join(options.storage, key), options.cliPath, options.flags ?? [], specialManifests, options.onUnreachable));
    results.push(result);
    const raw = result.artifact?.effectiveReport as StrykerReport | undefined;
    const label = plan.workspaces.filter(row => row.directory === workspace.directory).length > 1 ? `[${workspace.id}]/` : "";
    if (raw?.files && (result.state === "complete" || result.state === "bounded")) {
      for (const [path, row] of Object.entries(raw.files)) combined.files[`${label}${posix(join(workspace.invocationDirectory, path))}`] = row;
    }
    const childFindings = (result.artifact?.findings as Finding[] | undefined) ?? [];
    const singular = result.artifact?.finding as Finding | undefined;
    for (const finding of singular && !childFindings.some(row => row.id === singular.id) ? [...childFindings, singular] : childFindings) {
      if (workspace.testGap && !result.artifact?.rawReport && isSuiteAbsenceRecord(finding)) continue;
      findings.push({ ...finding, id: `${finding.id}-${key}`, location: finding.location ? posix(join(workspace.invocationDirectory, finding.location)) : workspace.manifest });
    }
    if (result.state === "no-tests") findings.push(workspaceNoSuiteFinding(workspace, result.reason));
    if (result.state !== "complete" && result.state !== "no-production") findings.push(mutationWorkspaceFinding(workspace, result.state, `${result.reason} Related tests: ${projectPaths(result.relatedTests).join(", ") || "not established"}.`));
  }
  const missing = plan.workspaces.filter(workspace => !results.some(result => result.id === workspace.id));
  const incomplete = plan.gaps.length > 0 || missing.length > 0 || results.some(result => !["complete", "no-production"].includes(result.state));
  const summary = summarizeMutationReport(combined);
  return {
    schemaVersion: 1, mutationWorkspacePlan: plan, workspaces: results, findings,
    ...(specialManifests.length ? { specialManifests } : {}),
    ...(Object.keys(combined.files).length ? { summary, reportRows: toReportRows(summary) } : {}),
    workspaceCoverage: { complete: !incomplete, planned: plan.workspaces.length, observed: results.length, missing: missing.map(row => row.id), production: [...new Set(plan.workspaces.flatMap(row => [...row.productionSources, ...row.configuredSources]))].length, reported: new Set(results.flatMap(result => result.reportedSources)).size },
    ...(incomplete ? { moduleRecord: { status: "partial", note: `Workspace mutation coverage is incomplete. ${plan.gaps.join("; ")} ${missing.map(row => `${projectWorkspaceId(row.id)}: missing execution`).join("; ")} ${results.filter(row => !["complete", "no-production"].includes(row.state)).map(row => `${projectWorkspaceId(row.id)}: ${row.state}: ${row.reason}`).join("; ")}` } } : {}),
    rawReports: results.flatMap(result => result.artifact?.rawReport ? [{ workspace: result.id, report: result.artifact.rawReport }] : []),
  };
}

/** Allocation belongs to the caller's already-validated off-target storage prefix. */
export function allocateMutationWorkspaceStorage(prefix: string): string { return realpathSync.native(mkdtempSync(prefix)); }

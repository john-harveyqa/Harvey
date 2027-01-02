// M8 mutation scan — runs StrykerJS against a target repo and shapes its JSON reporter
// output into the summary shape docs/m8-test-quality.md documents (mutation score overall +
// per module, ranked surviving-mutant list).
// Declared monorepos first reconcile a versioned workspace plan and run each selected package
// on an isolated copy. --plan retains the unexecuted plan; --mutation-selection reads a JSON
// array of repository-relative source paths and retains the complete unselected population.
// The single-workspace execution and recovery path described below also serves those children.
//
// StrykerJS is an EXTERNAL CLI TOOL, not an npm dependency of this repo. The wrapper prefers the
// target's own node_modules/.bin/stryker, falling back to PATH; it throws if neither exists.
//
// Config (#513): a target that ships its own Stryker config (`stryker.conf.json/.mjs/...`) is run
// under it (the config SHOULD set `coverageAnalysis: "perTest"` and enable the `json` reporter —
// a JSON config missing perTest draws a warning). A target with a suite but NO config — most
// third-party clients — gets a minimal config SCAFFOLDED for its detected test runner
// (vitest/jest/mocha, or node:test through a plain `node --test` test script, GitLab #3312) into an off-tree temp dir. When the Stryker packages are absent too, they
// are installed into the target via `npm install --no-save` ONLY under --install (an implicit
// install runs package lifecycle scripts inside a client repo — operator consent, not a default);
// without --install the run degrades loudly, naming the exact command. The M8 degradation ladder
// (full mutation → --stub-check deletion survival → detect-static test-intent → M8-00) is always
// stated in the machine-readable moduleRecord — a lower rung is recorded, never a silent drop.
//
// Env (#503): the wrapper detects the test env the target declares (TZ/LANG/LC_ALL in its runner
// config/setup, test script, or CI workflow) and replicates it when invoking Stryker/stub-check.
// A failed initial dry run — the suite failing unmutated — is surfaced as its own verdict (M8-03
// finding + partial moduleRecord), never a generic void.
//
// Scope (#504): the report's covered file set is verified against the configured mutate globs;
// a scoped subset run emits a partial moduleRecord alongside its summary so it can never be
// recorded as the module's measurement.
//
//   pnpm mutation-scan <target-dir> [--config <path>] [--concurrency <n>] [--incremental]
//                       [--report <path>] [--hotspots <file>] [--out <file>] [--install]
//                       [--stub-check [--test-cmd "<cmd>"]] [--detect-only]
//
// --detect-only (#470) runs ONLY the suite-absent detection (#224/#252) and never invokes
// Stryker: if the target has no meaningful suite it emits the M8-00 zero-coverage finding
// exactly as a full run would; if a suite is present it writes an empty findings array and
// says so on stderr. This is what corpus-drift.ts calls — that job deliberately does not
// provision a Stryker install (mutation scoring is corpus-m8.yml's job), and before this flag
// it crashed mid-run on "stryker binary not found" for every target with a real suite.
//
// --stub-check (#373) runs the fast pre-Stryker deletion-survival pass INSTEAD of Stryker:
// each covered exported function is stubbed to `return undefined`, the covering test files are
// re-run via --test-cmd (default `npm test --`, which gets the covering test paths appended),
// and a suite that still passes yields an M8-01-* finding (src/stub-check.ts). O(exported
// functions) suite runs, no Stryker install needed. #1357: a stubbed child that is signaled,
// timed out or cut off at the output limit is an INTERRUPTED run, reported in a partial
// moduleRecord — never a "caught" deletion. Only a child that exits non-zero caught anything.
//
// #600: for --stub-check ONLY, the mutation happens on a DISPOSABLE COPY of the target (node_modules
// symlinked in, not copied), never on the live checkout — a target's own tree is never opened for
// writing, so a SIGTERM/SIGKILL/timeout mid-run cannot leave it stubbed (a real engagement did: a
// killed run left AoP's reporting.ts stubbed in the operator's checkout). This is crash-safe by
// construction, not by a try/finally racing a signal — a signal handler can't run cleanup code
// while the process is blocked inside a synchronous child-process wait, and nothing can run at
// all after SIGKILL.
//
// #1285: a FULL mutation run (no --stub-check) is covered too. Stryker runs from a disposable copy of the target inside
// the run's work folder (stageStrykerSource, which also makes the #773 TS7 tsconfig-chain rewrite there), and every
// location a config names for its writes is REDIRECTED off-tree first, in a COPY of whichever config is about to run
// (never the target's own file). Stryker honours absolute output paths — MEASURED, see withOffTreeScratch in
// src/mutation-scan.ts. The one Stryker run whose working directory is the client's checkout is the dry run that confirms
// a failure seen in the copy (431-R2-1). Harvey never sets `inPlace`; a client's config can, and it is honoured in the
// copy. No confirming run is made for such a config (GitLab #4290).
//
// The redirect only reaches what STRYKER writes. #819's line-coverage pass runs the target's OWN
// test runner, whose caches no Stryker option can move (MEASURED: boxyhq's next/jest writes
// `.swc/plugins/<platform>/`), so that rung uses #600's other mechanism instead — a disposable copy
// with node_modules mirrored in.
//
// Enforced, not merely stated: assertTreePristine below snapshots every path under the target
// (and, for a #655 root-scoped run, under the workspace root) before Stryker is invoked, re-checks
// straight after it, and re-checks once more after the coverage pass — throwing
// `#1285 invariant violated` on a path added, removed, or changed in size/mtime, and on any source
// file whose bytes moved. That is the same invariant #600 already ran for --stub-check, widened
// from --stub-check to every Stryker rung and from content drift to the whole tree.
//
// The one config shape this cannot cover is a target-owned NON-JSON Stryker config
// (stryker.conf.mjs/.js/.cjs): reading it means executing code out of the target, which this CLI
// never does (same boundary #773's bypass draws). That degrades loudly, naming the remedy, rather
// than running Stryker into the client's tree.
//
// --report points at the mutation.json Stryker already wrote (skips re-running Stryker — use
// this to shape a report from a prior run). Without --report, this invokes `stryker run` and
// reads the json report back from the off-tree path #1285 redirected it to.
// --hotspots points at a text file, one repo-relative path per line (e.g. the M3 hotspot file
// list), used to flag surviving mutants that sit on a security/perf hotspot as top priority.
//
// TS7 (#773): TypeScript 7's native/Go rewrite broke Stryker's own sandbox tsconfig preprocessor
// (it calls the classic compiler API, which TS7's restructured package no longer exports) — every
// Stryker run against a TS7 target used to crash with no report written. Detected proactively from
// the installed `typescript/package.json` and worked around by patching a COPY of whichever Stryker
// config is about to run (see src/mutation-scan.ts's TS7_TSCONFIG_BYPASS_FILENAME comment); a
// non-JSON target config that can't be safely patched, or a crash the proactive check missed,
// degrades to a precise partial verdict naming the incompatibility instead of an opaque failure.
// Bypassing the preprocessor also disables its REAL job (rewriting a tsconfig `extends`/`references`
// chain that reaches outside the sandboxed dir — the standard monorepo shape) — MEASURED live
// against a real TS7 target: the bypass alone stops the crash but the target's own test-runner
// transform pipeline then fails with "Tsconfig not found". stageTs7TsconfigFix replicates that
// rewrite (planTsconfigRewrites, in src/mutation-scan.ts) in a disposable copy of the target, and
// Stryker runs against the copy instead of the target itself whenever there's something to rewrite.

import "./sync-stdio.js";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { closeSync, existsSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readlinkSync, readSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { stripVTControlCharacters } from "node:util";
import { clientChildEnv } from "../client-child-env.js";
import { checkoutRootCopyNote, checkoutRootProblem, copyInstallRoot, INSTALL_SANDBOX_NOTE, type InstallBound, InstallCopyError, installInRunCopy, installRoot, ownedPrefix, registerCopy, sweepDeadOwnerCopies, workspaceListsFolder } from "../client-install.js";
import { type ClientSandbox, ClientSandboxRefusal, clientSandbox, noteUnsandboxed, realOrSelf, realPathOf, sandboxedClientRun, type ClientNetwork } from "../client-sandbox.js";
import { relativizeRunPaths } from "../terminal-text.js";
import { CHILD_FILE_BYTE_LIMIT, checkRunFolder, childFileRefusal, encodedNames, findOnPath, folderLinkReason, installCopyModules, leftOutLinkReason, linksNotMirroredNote, makeRunFolder, mirrorEveryNodeModules, strykerPortNotHeld, strykerProjectInclude, openStrykerLoggingSocket, packagesOutsideAccess, readChildBytes, readChildFile, recordRunFolder, removeRunFolder, replaceChildFile, retainedChildReport, RUN_FOLDER_MOVED, runFolderIntact, SANDBOXED_SUITE_NOTE, setRunFolderMovedHandler, STRYKER_COMMAND_FILE, STRYKER_COMMAND_PROGRAM, STRYKER_LOGGING_PRELOAD, STRYKER_PORT_NOT_HELD, STRYKER_PORT_REFUSAL, strykerCommandInGroup, strykerNetwork, strykerRulesVersion, suiteNetwork, suiteReadAccess } from "../mutation-sandbox.js";
import { collectAncestorSignals, planMutationWorkspaces, readPackageJsonAt } from "../mutation-workspace.js";
import { allocateMutationWorkspaceStorage, runMutationWorkspaces } from "../mutation-workspace-runner.js";
import { specialFileRow } from "../special-file-row.js";
import { printedPath, redactedPath } from "../scan/evidence-label.js";
import { bareSpelling, spelledPath } from "../scan/target-path-identity.js";
import { readUnlessUnreadable } from "../scan/unreadable-read.js";
import { isSpecialFile, isUnreadablePathError, manifestUnder, omitUndecodableNames, readBytesInside, readEntriesLstatSafe, readAnySizeRegularFileBytes, readEntriesSafe, readRegularFileText, RefusedTargetFileError, specialManifestOnLookup, statSafe } from "../fs-walk.js";
import { productSourceInventoryForTarget, readStaticConfigObject } from "../source-inventory.js";
import type { SourceInput } from "../detectors/common.js";
import { toolDeadlineMs } from "../child-deadline.js";
import { detectPackageManager, installExtraCommand, withRestoredManifest } from "../package-manager.js";
import { discoverTargets } from "../pentest/targets.js";
import { digestObservedPaths, writeCorpusScannerScope } from "../corpus-scanner-scope.js";
import { linksReachedByTests, runStubCheck, stdoutWindowText, stubCheckInterruptedModuleRecord, stubCheckReachLimitModuleRecord, stubCheckUncheckedModuleRecord, stubCheckUnresolvedModuleRecord, stubRunReceipt, stubRunVerdict, stubSurvivalFindings, type StubRunReceipt, type StubTestRunner } from "../stub-check.js";
import { mirrorNodeModules } from "../stub-worktree.js";
import { copyFilteredSourceTree, SourceCopyError } from "../source-copy.js";
import { DescendantTree } from "../process-tree.js";
import { type Leftover, leftoverNote, leftoversNote, ownRunGroup } from "../client-run-group.js";
import { ownedRunSync, runFailure, type SuiteRun } from "../client-run-sync.js";
import type { RunGroupEnd } from "../run-group-end.js";
import { heldCredentials, redactConfiguredSecrets, redactSecrets, safeNativeDiagnostic } from "../secret-redact.js";
import { commandReceiptSucceeded, createCommandExecutionReceipt, verifyCommandExecutionReceiptArtifacts, type CommandExecutionReceipt } from "../producer-execution-receipt.js";
import {
  coveredScopeLine,
  compareMutationRuns,
  applyReportedMutation,
  clientSandboxState,
  combineClientSandboxStates,
  commandRunnerNothingDetected,
  clientFailureExcerpt,
  detectDryRunFailure,
  detectNoTestSuite,
  detectRootWorkspaceTestSuite,
  detectTestEnv,
  detectTestRunner,
  detectTs7TsconfigCrash,
  detectWorkspaceTestSuites,
  declaredTsconfigInputs,
  dryRunFailureFinding,
  dryRunFailureModuleRecord,
  sandboxedDryRunModuleRecord,
  sandboxNotAssessedModuleRecord,
  stagedDryRunModuleRecord,
  invalidManifestFinding,
  invalidManifestModuleRecord,
  envSourceLabel,
  folderAbove,
  boundedSourceGaps,
  projectPath,
  projectPaths,
  projectText,
  helperCheckGapReason,
  helperReader,
  isCensusTestFile,
  isSuiteTestFile,
  testSelection,
  testSelectionGapModuleRecord,
  testSelectionGapReason,
  mayHoldTestSettings,
  testCensusGapModuleRecord,
  isIncompatibleTypeScript7,
  mutationNotRunModuleRecord,
  noTestRunnerReason,
  perTestCoverageGap,
  usesCommandRunner,
  mutationRunnerValidityReason,
  mutationCommandFailureReason,
  noTestSuiteFinding,
  noTestSuiteModuleRecord,
  planTsconfigRewrites,
  reRootReportToApp,
  resolveJsonReporterPath,
  rootScopedMutateGlobs,
  rootWorkspaceTestFinding,
  rootWorkspaceTestModuleRecord,
  SCAFFOLD_SOURCE_DIRS,
  scaffoldStrykerConfig,
  scopedRunModuleRecord,
  noCoverageFindings,
  stubCheckBaselineModuleRecord,
  summarizeLineCoverage,
  summarizeMutationReport,
  strykerPhaseDurations,
  survivingMutantFindings,
  toReportRows,
  unverifiableScopeModuleRecord,
  vacuousTestFindings,
  verifyMutationScope,
  validateMutationRunnerReport,
  withCheckoutAsCwd,
  withOffTreeScratch,
  withClientSandboxState,
  withTs7TsconfigBypass,
  workspaceTestSuiteFinding,
  workspaceTestSuiteModuleRecord,
  type AncestorTestSignals,
  type ClientSandboxState,
  type SuiteNetwork,
  type DetectedEnvVar,
  type IstanbulCoverageSummary,
  type NativeMutationComparison,
  type PackageJsonForTestDetection,
  type StrykerReport,
  unreadableDisclosure,
  unreadableFolderName,
  wideDirectoryDisclosure,
} from "../mutation-scan.js";
import { parseJsonObject } from "../workspaces.js";

class LinkError extends SourceCopyError {}

const args = process.argv.slice(2);

function arg(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

// Positional target-dir: the first bare token that is not a flag's value, whichever order the flags come in (438-R6-2,
// as src/cli/quality-scan.ts finds its own): `--checkout-root <root> <member>` names the member, never the root.
const VALUED_FLAGS = new Set(["--config", "--concurrency", "--report", "--hotspots", "--out", "--scope-out", "--compare-run", "--test-cmd", "--mutation-selection", "--checkout-root", "--suite-timeout-s"]);
const targetArg = args.find((a, index) => !a.startsWith("--") && !VALUED_FLAGS.has(args[index - 1] ?? ""));

if (!targetArg) {
  console.error("usage: pnpm mutation-scan <target-dir> [--config <path>] [--concurrency <n>] [--incremental] [--report <path>] [--hotspots <file>] [--out <file>] [--install] [--stub-check [--test-cmd \"<cmd>\"]] [--detect-only] [--checkout-root <dir>]");
  process.exit(2);
}

const targetDir = resolve(targetArg);

// GitLab #2571: a folder this process may not list is recorded and read as empty, so one of them does not end the run
// with an uncaught EACCES and no artifact. Every artifact this run writes then names each one as not assessed
// (`M8-UNREAD-00`, and a partial moduleRecord the M8 probe turns into the row's reason): the source files and tests
// beneath it were not examined. Every name comes from unreadableFolderName, so a folder reached twice is one name;
// one outside the target (a walk rooted above it, #655) says so; the target itself still throws.
// Folders under the target, and (`unreadableOutside`) folders beside it that a walk rooted above it reached (#655).
const unreadablePaths = new Set<string>();
const unreadableOutside = new Set<string>();
// GitLab #4294: why some of them could not be reached, beside a refusal, when that happened.
const unreachableCauses = new Set<"name" | "gone">();
function recordUnreadable(root: string, absolute: string, directory: boolean, unreachable?: "name" | "gone", bytes?: Buffer): boolean {
  const named = unreadableFolderName(targetDir, root, absolute, directory);
  if (named === undefined) return false;
  if (unreachable) unreachableCauses.add(unreachable);
  // GitLab #4294: keyed on the name's bytes. A name holding a credential shape keeps its text, which printing masks.
  (named.outside ? unreadableOutside : unreadablePaths).add(bytes && redactedPath(named.path) === named.path ? spelledPath(named.path, bytes) : named.path);
  return true;
}
// GitLab #4294: a name that is not UTF-8 is left out of every listing of the target and named with the unread entries.
omitUndecodableNames(targetDir, (path, isDirectory, bytes) => { recordUnreadable(targetDir, path, isDirectory, "name", bytes); });
// GitLab #4000: a FIFO, socket or device (or a link to one) is set aside by the lister, so no walk opens it, and is
// named for M8-SPECIAL-00. `keepSpecial` is the pristine census, which only stats it.
const specialPaths = new Set<string>();
// Manifests outside the target (a folder over it, or a linked package), which M8-SPECIAL-00 states apart from the paths in it.
const specialAbove = new Set<string>();
function listFolder(root: string, dir: string, keepSpecial = false): ReturnType<typeof readEntriesSafe>["entries"] {
  try {
    return readEntriesSafe(dir).entries.filter((entry) => {
      if (keepSpecial || entry.isDirectory || !isSpecialFile(entry.path)) return true;
      const named = relative(targetDir, entry.path).split(sep).join("/");
      if (named !== ".." && !named.startsWith("../")) specialPaths.add(named);
      return false;
    });
  } catch (error) {
    if (!isUnreadablePathError(error) || !recordUnreadable(root, dir, true)) throw error;
    return [];
  }
}

// GitLab #2597: the same for one file this process may not read (mode 000, or a file in a folder it may list but not
// search). The read yields `undefined` and the file is named, without a trailing `/`, as the folders are; the file
// is then left out of whatever population the caller was building. Any other read error still ends the run.
function readOrNameUnreadable<T>(root: string, absolute: string, read: () => T): T | undefined {
  const value = readUnlessUnreadable(read);
  // The target itself, or a path outside the walk, is not a file inside the project: `recordUnreadable` declines it and
  // the refusal ends the run, as it does for a folder.
  if (value === undefined && !recordUnreadable(root, absolute, false)) return read();
  return value;
}

// GitLab #3641: a file or folder of this machine as a reason names it, relative to the target or a temporary folder.
const machinePath = (path: string): string => projectText(relativizeRunPaths(path, targetDir));

// GitLab #1440 (operator ruling 2026-12-10): a folder wider than the per-directory enumeration bound is left out of the
// disposable copy rather than ending the run, and named here, target-relative with a trailing `/`, for M8-WIDE-00.
const wideFolders = new Map<string, string>();
function recordWide(root: string, path: string, reason: string): void {
  const rel = relative(targetDir, join(root, path)).split(sep).join("/");
  wideFolders.set(rel === "" ? "./" : `${rel}/`, reason);
}

// 239-S3-1, GitLab #3313: the node_modules links left out of the copy a sandboxed suite ran in (mirrorInstalledPackages),
// target-relative. Every artifact written after that names them, and a record that says why M8 fell short says it too,
// since a package missing from the copy can be the cause.
const linksNotMirrored = new Set<string>();
// GitLab #3386: the tsconfigs stageStrykerSource left as they are, target-relative, named the same way.
const tsconfigsNotRewritten = new Set<string>();
function withCopyGaps<T extends Record<string, unknown>>(output: T): T {
  const links = [...linksNotMirrored].sort();
  const tsconfigs = [...tsconfigsNotRewritten].sort();
  const notes = [
    ...(links.length ? [linksNotMirroredNote(links)] : []),
    ...(tsconfigs.length ? [`Not rewritten in the copy the tests run in, so a relative path in them that leaves the target may not resolve there, because they lie in a node_modules folder or in a folder the copy leaves out: ${encodedNames(tsconfigs)}.`] : []),
  ];
  if (notes.length === 0) return output;
  const record = output.moduleRecord as { note?: unknown } | undefined;
  const note = typeof record?.note === "string" ? [record.note.replace(/\.?\s*$/, "."), ...notes].join(" ") : undefined;
  return {
    ...output,
    ...(links.length ? { nodeModulesLinksNotMirrored: links } : {}),
    ...(tsconfigs.length ? { tsconfigsNotRewritten: tsconfigs } : {}),
    ...(note ? { moduleRecord: { ...record, note } } : {}),
  };
}

function withUnreadable<T extends Record<string, unknown>>(unnoted: T): T {
  const output = withCopyGaps(unnoted);
  const disclosure = unreadableDisclosure([...unreadablePaths].sort(), [...unreadableOutside].sort(), unreachableCauses);
  const wide = wideDirectoryDisclosure([...wideFolders].map(([path, reason]) => ({ path, reason })));
  const special = specialFileRow([...specialPaths], "M8-SPECIAL-00", "mutation-scan", heldCredentials(), [...specialAbove]);
  if (disclosure === undefined && wide === undefined && special === undefined) return output;
  const specialCount = specialPaths.size + specialAbove.size;
  const specialNote = special && `Not assessed: ${specialCount} entr${specialCount === 1 ? "y that is not a regular file was" : "ies that are not regular files were"} not read by mutation testing (M8-SPECIAL-00).`;
  const note = [disclosure?.note, wide?.note, specialNote].filter(Boolean).join(" ");
  const record = output.moduleRecord as { note?: unknown } | undefined;
  // `noSuite` says the verdict is complete; with a folder unread it is not, so the flag is dropped and the row reads partial.
  const moduleRecord = { ...(record ?? {}), noSuite: undefined, status: "partial", note: typeof record?.note === "string" ? `${record.note.replace(/\.?\s*$/, ".")} ${note}` : note };
  const existing = Array.isArray(output.findings) ? output.findings as unknown[] : output.finding ? [output.finding] : [];
  return {
    ...output, findings: [...existing, ...(disclosure ? [disclosure.row] : []), ...(wide ? [wide.row] : []), ...(special ? [special] : [])], moduleRecord,
    ...(disclosure ? { unreadablePaths: [...unreadablePaths].sort().map(bareSpelling), ...(unreadableOutside.size ? { unreadableBesideTarget: [...unreadableOutside].sort().map(bareSpelling) } : {}) } : {}),
    ...(wide ? { wideDirectories: [...wideFolders.keys()].sort() } : {}),
  };
}
// GitLab #2449 (438-R5-1, quality-scan's --checkout-root): the client checkout that holds the target when the target is one
// app of it. --install's copy is of the target's install root, never above this folder, or above the target when it is
// not given, so a monorepo member installs against its root's lockfile only when the operator names the monorepo here.
const checkoutRootIdx = args.indexOf("--checkout-root");
const checkoutRootArg = checkoutRootIdx >= 0 ? args[checkoutRootIdx + 1] : undefined;
if (checkoutRootIdx >= 0 && (!checkoutRootArg || checkoutRootArg.startsWith("--"))) {
  console.error("--checkout-root requires the folder of the client checkout that holds the target");
  process.exit(2);
}
const checkoutRoot = checkoutRootArg === undefined ? undefined : resolve(checkoutRootArg);
if (checkoutRoot !== undefined) {
  const problem = checkoutRootProblem(targetDir, checkoutRoot);
  if (problem) {
    console.error(problem);
    process.exit(2);
  }
}
const stubCheck = process.argv.includes("--stub-check");
const detectOnly = process.argv.includes("--detect-only");
// #655: mutable — a successful root-scoped run (see attemptRootScopedRun below) redirects these to
// its own re-rooted report + reference config so the rest of the file's normal report-shaping path
// (report reading, scope verification, findings) runs unchanged, as if this were an ordinary
// per-app --report/--config invocation.
let configPath = arg("--config");
const concurrency = arg("--concurrency");
const incremental = process.argv.includes("--incremental");
let reportPath = arg("--report");
const hotspotsPath = arg("--hotspots");
const outPath = arg("--out");
const scopeOutPath = arg("--scope-out");
const compareRunPath = arg("--compare-run");
// #819: where/whose package.json the line-coverage tool run should invoke — the target itself for
// an ordinary per-app run, redirected to the workspace root by a successful #655 root-scoped run
// below (the same case where reportPath/configPath are redirected).
let coverageCwd = targetDir;
const install = process.argv.includes("--install");
// GitLab #2449 (operator ruling 2026-12-03, option B): under the client-code sandbox the Stryker packages --install adds
// go into the copy Harvey stages for Stryker (stageStrykerSource), never into the checkout; set when they are missing.
// GitLab #2525: `root` is the checkout folder the copy is of, `workFolder` the run folder holding it, and `installed` is
// set once the install there succeeded. GitLab #4049: `leftover` says what became of the processes it left running.
let copyInstall: { bin: string; args: string[]; packages: string[]; copy?: string; root?: string; workFolder?: string; installed?: boolean; aboveTarget?: string; managerNote?: string; leftover?: string } | undefined;
// GitLab #2525: the steps besides Stryker that read their runner from that copy, for the record.
const copyPackagesReadBy = new Set<string>();
// GitLab #2522: the sandbox the children that ran the client's suite ran under, set when the first one starts, and
// (455-R1-2) the widest network any of them was granted, which the record's sentence says.
let suiteSandboxKind: ClientSandbox | undefined;
let suiteNetworkUsed: SuiteNetwork = "none";
const NETWORK_WIDTH: Record<SuiteNetwork, number> = { none: 0, "logging-port": 1, loopback: 2 };
function startedSuiteChild(sandbox: ClientSandbox, network: ClientNetwork): void {
  suiteSandboxKind ??= sandbox;
  const granted: SuiteNetwork = network === "loopback" ? "loopback" : typeof network === "object" ? "logging-port" : "none";
  if (NETWORK_WIDTH[granted] > NETWORK_WIDTH[suiteNetworkUsed]) suiteNetworkUsed = granted;
}
// GitLab #2510, #4049: what the runs of the client's suite left in their process groups, for the record's sentence.
const suiteLeftovers: Leftover[] = [];
function suiteRunEnded(run: string, end: RunGroupEnd): void {
  if (end.state !== "none") suiteLeftovers.push({ run, end });
}
type SuiteSandboxRecord = ClientSandboxState & { leftovers?: readonly Leftover[] };
/** `state` with the sentence on `left`, and `left` itself, which a multi-workspace run adds up over its workspaces' records. */
function withLeftovers(state: ClientSandboxState | undefined, left: readonly Leftover[]): SuiteSandboxRecord | undefined {
  const note = leftoversNote(left);
  return state === undefined || note === undefined ? state : { ...state, note: `${state.note}. ${note}`, leftovers: left };
}
function suiteSandbox(): SuiteSandboxRecord | undefined {
  return withLeftovers(suiteSandboxKind === undefined ? undefined : clientSandboxState(suiteSandboxKind, suiteNetworkUsed), suiteLeftovers);
}
// 438-S6-1: set when --checkout-root let the install's copy take a root above the target (checkoutRootCopyNote); every
// artifact this run writes after that carries it as `installCopy.note`.
let installCopyNote: string | undefined;
let strykerExecution: CommandObservation | undefined;
let originalStrykerReportPath: string | undefined;
// 431-S2-1: a run folder that is no longer the folder Harvey recorded for it ends M8 here, whatever step found it, as
// mutation testing not assessed. The receipt is not retained: binding it would open paths through the moved folder.
setRunFolderMovedHandler(() => {
  strykerExecution = undefined;
  emitAndExit({ ...(stubCheck ? { runs: [], findings: [] } : {}), moduleRecord: sandboxNotAssessedModuleRecord(RUN_FOLDER_MOVED) }, `✗ M8: ${RUN_FOLDER_MOVED}`);
});
let rootScopedComparison: { root: string; runCwd: string; appRelative: string; report: StrykerReport } | undefined;
const protectedRoots = new Set<string>();
const protectedRootAliases = new Map<string, Set<string>>();
const protectedInputPaths = new Set<string>();

function registerProtectedRoot(root: string): void {
  const logical = resolve(root);
  const physical = realpathSync.native(logical);
  protectedRoots.add(physical);
  const aliases = protectedRootAliases.get(physical) ?? new Set<string>();
  aliases.add(logical);
  protectedRootAliases.set(physical, aliases);
}

function registerProtectedInput(path: string | undefined): void {
  if (path) protectedInputPaths.add(resolve(path));
}

for (const input of [configPath, reportPath, hotspotsPath, compareRunPath]) registerProtectedInput(input);
registerProtectedRoot(targetDir);

function receiptArtifactBesideOutput(suffix: string): string | undefined {
  if (!outPath) return undefined;
  const output = resolve(outPath);
  const physicalOutput = physicalDestination(output);
  // The CLI's existing pristine assertion runs before writing --out. Receipt sidecars must follow
  // the stronger rule and never add extra files to the audited checkout at all.
  if ([...protectedRoots].some((root) => pathInside(root, physicalOutput))) return undefined;
  const candidate = `${output}.${suffix}`;
  assertOwnedAllocationDestination(candidate, "retained capture");
  return candidate;
}

// Resolve an existing destination (including a symlink) or project a not-yet-created path from
// its nearest existing ancestor. This check has to happen before mkdir/mkdtemp: validating only
// the eventual report path lets a pre-existing engagement sidecar symlink redirect the capture
// setup itself into the client checkout.
function physicalDestination(destination: string, links = new Set<string>()): string {
  const absolute = resolve(destination);
  let link = false;
  try { link = lstatSync(absolute).isSymbolicLink(); } catch { /* missing destination */ }
  if (link) {
    if (links.has(absolute)) throw new Error(`Cyclic output destination: ${absolute}`);
    links.add(absolute);
    return physicalDestination(resolve(dirname(absolute), readlinkSync(absolute)), links);
  }
  if (existsSync(absolute)) return realpathSync.native(absolute);
  const ancestor = dirname(absolute);
  return resolve(physicalDestination(ancestor, links), relative(ancestor, absolute));
}

function pathInside(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function assertDoesNotAliasProtectedInput(destination: string, physical = physicalDestination(destination)): void {
  for (const input of protectedInputPaths) {
    if (!existsSync(input)) continue;
    if (physical === physicalDestination(input)) {
      throw new Error(`#1285 invariant violated: output destination ${destination} aliases consumed input ${input}`);
    }
  }
}

function assertOutputDoesNotAliasTarget(destination: string): void {
  const absolute = resolve(destination);
  const physical = physicalDestination(absolute);
  assertDoesNotAliasProtectedInput(destination, physical);
  for (const root of protectedRoots) {
    if (!pathInside(root, physical)) continue;
    const explicitlyOwned = [...(protectedRootAliases.get(root) ?? [])].some((logicalRoot) => {
      if (!pathInside(logicalRoot, absolute)) return false;
      return physical === resolve(root, relative(logicalRoot, absolute));
    });
    if (!explicitlyOwned) {
      throw new Error(`#1285 invariant violated: output destination ${destination} aliases a file inside the target checkout`);
    }
  }
}

function assertOwnedAllocationDestination(destination: string, label: string): void {
  const physical = physicalDestination(destination);
  assertDoesNotAliasProtectedInput(destination, physical);
  for (const root of protectedRoots) {
    if (pathInside(root, physical)) {
      throw new Error(`#1285 invariant violated: ${label} destination ${destination} resolves inside protected source root ${root}`);
    }
  }
}

function temporaryPrefix(prefix: string): string {
  const root = realpathSync.native(tmpdir());
  assertOwnedAllocationDestination(root, "temporary allocation root");
  return join(root, prefix);
}

// An explicitly requested in-target result remains supported. A path that disguises a
// different target file as an engagement output must fail before any child or export runs.
for (const destination of [outPath, scopeOutPath]) if (destination) assertOutputDoesNotAliasTarget(destination);

function writeResultFile(destination: string, contents: string): void {
  assertOutputDoesNotAliasTarget(destination);
  writeFileSync(destination, contents);
}


function warnIfNotPerTest(cfgPath: string): void {
  if (!cfgPath.endsWith(".json")) return; // .mjs/.cjs configs aren't statically inspectable here
  try {
    const cfg = JSON.parse(readRegularFileText(cfgPath)) as { coverageAnalysis?: string; testRunner?: string };
    if (usesCommandRunner(cfg)) {
      console.error("⚠ M8: Stryker's command test runner has no per-test coverage analysis, so every mutant runs the whole suite; the M8 record says so (GitLab #3312)");
    } else if (cfg.coverageAnalysis !== "perTest") {
      console.error(`⚠ ${cfgPath}: coverageAnalysis is "${cfg.coverageAnalysis ?? "unset"}", expected "perTest" — this scan will be slower and less precise than intended.`);
    }
  } catch {
    console.error(`⚠ could not read ${cfgPath} to verify coverageAnalysis`);
  }
}

const STRYKER_CONFIG_NAMES = ["stryker.conf.json", "stryker.conf.js", "stryker.conf.mjs", "stryker.conf.cjs", "stryker.config.json", "stryker.config.js", "stryker.config.mjs", "stryker.config.cjs"];

// #820: the json reporter's declared output path, read back from whichever JSON config actually
// ran (a non-JSON config can't be statically read here, same limitation as warnIfNotPerTest —
// falls back to Stryker's documented default rather than guessing).
function reporterFileNameFromConfig(cfgPath: string | undefined): string | undefined {
  if (!cfgPath || !cfgPath.endsWith(".json")) return undefined;
  try {
    // 431-S1-1: the redirected config sits in the run's work folder, which the run may have rewritten.
    return resolveJsonReporterPath(JSON.parse(readChildFile(dirname(cfgPath), cfgPath)) as { jsonReporter?: { fileName?: string } });
  } catch {
    return undefined;
  }
}

// The invoked configuration names the authoritative capture. A nearby filename is not
// evidence that the completed child produced it; accepting one can ingest another run.
function resolveReportPath(cfgPath: string | undefined, cwd: string, searchRoot: string = cwd): string {
  const expected = resolve(cwd, reporterFileNameFromConfig(cfgPath) ?? "reports/mutation/mutation.json");
  if (!existsSync(expected)) return expected;
  const stat = lstatSync(expected);
  const root = realpathSync.native(searchRoot);
  const resolved = realpathSync.native(expected);
  const rel = relative(root, resolved);
  if (!stat.isFile() || stat.isSymbolicLink() || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`Mutation report is foreign to the invocation capture: ${expected}`);
  }
  if (strykerExecution && (stat.mtimeMs < Date.parse(strykerExecution.startedAt) || stat.mtimeMs > Date.parse(strykerExecution.finishedAt) + 1000)) {
    throw new Error(`Mutation report is stale or outside the invocation time window: ${expected}`);
  }
  return expected;
}

// GitLab #1681: why a package.json that exists could not be read as a manifest, for the M8 output.
// Absent is not unreadable: detectNoTestSuite already words "no package.json found".
function unreadableManifestReason(dir: string): string | undefined {
  const pkgPath = join(dir, "package.json");
  if (!existsSync(pkgPath)) return undefined;
  try {
    return parseJsonObject(readRegularFileText(pkgPath)) ? undefined : "is not a JSON object (invalid JSON or the wrong shape)";
  } catch {
    return "could not be read";
  }
}

function readTargetPackageJson(): PackageJsonForTestDetection | undefined {
  return readPackageJsonAt(targetDir);
}

function readTypeScriptVersionAt(pkgPath: string): string | undefined {
  if (!existsSync(pkgPath)) return undefined;
  try {
    return (JSON.parse(readRegularFileText(pkgPath)) as { version?: string }).version;
  } catch {
    return undefined;
  }
}

// #1818: resolve TypeScript from STRYKER CORE'S physical module location, not merely from the
// directory Stryker is invoked in. pnpm can link an app-local `.bin/stryker` to core in the
// workspace root; when the app also has its own TypeScript version, `app/node_modules/typescript`
// and Stryker's dynamic `import("typescript")` are then different packages. Saas-Lite exposed the
// consequence: the former was 5.9 while core imported 7.0 and still crashed in
// parseConfigFileTextToJson. Resolving core first mirrors Node's lookup boundary without importing
// or executing any target code. The direct path remains a fallback for PATH-provided/fake binaries.
// GitLab #4000: Node's resolver reads the manifests on a lookup path itself and waits for ever on a FIFO, so it is not
// asked when one of them is not a regular file; that manifest is named for M8-SPECIAL-00.
function manifestsAreRegular(fromDir: string, name: string): boolean {
  const special = specialManifestOnLookup(fromDir, name);
  if (special === undefined) return true;
  const named = manifestUnder(targetDir, special, name);
  (named.above ? specialAbove : specialPaths).add(named.path);
  return false;
}

function readStrykerTypeScriptVersion(dir: string): string | undefined {
  try {
    if (!manifestsAreRegular(dir, "@stryker-mutator/core")) return undefined;
    const fromTarget = createRequire(join(dir, "package.json"));
    const coreEntry = fromTarget.resolve("@stryker-mutator/core");
    if (!manifestsAreRegular(dirname(coreEntry), "typescript")) return undefined;
    const fromCore = createRequire(coreEntry);
    return readTypeScriptVersionAt(fromCore.resolve("typescript/package.json"));
  } catch {
    return readTypeScriptVersionAt(join(dir, "node_modules", "typescript", "package.json"));
  }
}

// One tree walk shared by every census below (test files, env sources, source paths) — they only
// differ in which relative paths they keep.
//
// #944: `statSync` FOLLOWS symlinks and throws ENOENT on a dangling one (committed routinely —
// liam-hq/liam's gitignored .env symlink, dub's EE LICENSE.md symlink, both real repos the #899
// breadth sweep crashed on). `readEntriesSafe(...).entries`'s Dirent classifies the
// entry ITSELF, not its resolved target, so `isSymbolicLink()` is safe to call on a dangling link;
// `existsSync` (which also follows the link but swallows ENOENT into `false`) is what actually
// tells dangling from resolvable. A dangling link is skipped outright — there is nothing to read.
// A resolvable symlink keeps the pre-#944 behavior (recurse if it resolves to a directory, else
// treat as a file) via one more `statSync`, now only reached once existence is confirmed.
function walkRelPaths(root: string, includeContextExcluded = false, inventory = productSourceInventoryForTarget(root)): string[] {
  const paths: string[] = [];
  const aliasGaps = inventory.unresolvedConfigurations.filter((gap) => gap.kind === "source-alias");
  if (aliasGaps.length) {
    const { named, unnamed } = boundedSourceGaps(aliasGaps);
    const reason = [...named.map((gap) => projectText(gap.reason)), ...unnamed].join("; ");
    const sourceScope = {
      status: "not-assessed", reason,
      provenance: "Canonical source-alias boundaries in the selected target inventory",
      falsifier: "Re-run after the source aliases resolve to an acyclic population within the selected target tree",
    };
    if (scopeOutPath) writeResultFile(scopeOutPath, JSON.stringify(sourceScope, null, 2) + "\n");
    emitAndExit({ moduleRecord: mutationNotRunModuleRecord(reason), sourceScope }, `M8 source scope is not assessed: ${reason}`);
  }
  const walk = (dir: string) => {
    for (const { path: full, isDirectory } of listFolder(root, dir)) {
      if (isDirectory) {
        const rel = relative(root, full).split(sep).join("/");
        const exclusions = inventory.exclusionsFor(rel);
        if (exclusions.some((exclusion) => exclusion.path === "node_modules" || exclusion.path === ".git")) continue;
        if (includeContextExcluded || exclusions.length === 0) walk(full);
      } else {
        const rel = relative(root, full).split(sep).join("/");
        if (includeContextExcluded || inventory.exclusionsFor(rel).length === 0) paths.push(rel);
      }
    }
  };
  walk(root);
  return paths;
}

const readRel = (root: string, rel: string): { path: string; text: string } | undefined => {
  const absolute = join(root, ...rel.split("/"));
  const text = readOrNameUnreadable(root, absolute, () => readRegularFileText(absolute));
  return text === undefined ? undefined : { path: rel, text };
};

// Every disposable-copy rung uses the same source boundary as discovery, including exact emitted
// files inside a retained mixed source/output directory. Source aliases resolve within the copy.
const copySource = (root: string, destination: string): void => {
  const inventory = productSourceInventoryForTarget(root);
  copyFilteredSourceTree(root, destination, (path) => !inventory.excludedDirectoryFor(path), undefined, (path, unreachable, bytes) => { recordUnreadable(root, join(root, path), path.endsWith("/"), unreachable, bytes); },
    undefined, (path, reason) => recordWide(root, path, reason));
};

const refuseUnstagedLinks = (names: readonly string[]): void => {
  if (names.length) throw new SourceCopyError(`Cannot stage workspace package aliases whose source is absent from the filtered copy, or links whose real path does not resolve: ${encodedNames(names)}`);
};

// Every copy a suite of the target runs in: every node_modules folder of `root`, not only its own (GitLab #3307, #3313).
// A nested package the root manifest does not declare as a workspace keeps its own install, and with only the root's
// mirrored its tests failed the unmutated run on a missing module.
// 239-S1-3: judged against `root`, so a workspace package's node_modules is mirrored in the copy and never reached
// through a link into the client's own folder.
// 239-R1-3, 239-R2-2: a node_modules that is a link to a folder is mirrored too. 239-R2-3: one the auditor may not list
// is recorded as unread and left out.
// 239-S3-1: a link that leads outside what the suite's sandbox opens is not mirrored and is named in the artifact.
// 239-R4-1, 239-S5-2: only a host with a sandbox has a read boundary to keep, and one whose sandbox did not start keeps
// it too; with no sandbox every link is mirrored.
// Returns the links the copy could not stage, by their paths from `root`, for the caller to refuse.
const mirrorInstalledPackages = (root: string, destination: string): string[] => {
  const outside: string[] = [];
  const unresolved = mirrorEveryNodeModules(root, destination, [], {
    linked: true,
    unreadable: (folder) => { recordUnreadable(root, folder, true); },
    ...(clientSandbox().kind !== "none" ? { outside: (folder: string) => { outside.push(relative(targetDir, folder).split(sep).join("/")); } } : {}),
  });
  for (const name of outside) linksNotMirrored.add(name);
  if (outside.length) console.error(`⚠ M8: ${outside.length} node_modules link(s) lead outside what the client-code sandbox opens, or their real path does not resolve, and were not mirrored into the copy: ${outside.map(printedPath).join(", ")}`);
  return unresolved;
};

// GitLab #3313: the copies of the line-coverage run, the native vitest comparison and the stub check, where a root link to
// a member with a node_modules of its own led the runner's writes into the client's folder. A member's link to source the
// copy leaves out does not stop these, and is returned (GitLab #3316); a root link, or one whose real path does not
// resolve, stops them.
const mirrorForSuite = (root: string, destination: string): string[] => {
  const unstaged = mirrorInstalledPackages(root, destination);
  const member = unstaged.filter((link) => link.split(sep)[0] !== "node_modules" && realPathOf(join(root, link)) !== undefined);
  refuseUnstagedLinks(unstaged.filter((link) => !member.includes(link)));
  return member;
};

/** GitLab #3386: writes `text` at `path` in `copy` through the run-folder guard; false when the guard refuses it or the copy holds no such folder. */
function writeInCopy(copy: string, path: string, text: string): boolean {
  try {
    replaceChildFile(copy, path, text);
    return true;
  } catch (error) {
    if (error instanceof RefusedTargetFileError || ["ENOENT", "ENOTDIR"].includes((error as NodeJS.ErrnoException).code ?? "")) return false;
    throw error;
  }
}

// GitLab #2448 (431-R1-1): Stryker runs from a disposable copy of `dir` inside its work folder, not from `dir`. Stryker
// links every real node_modules folder of its working directory into its own sandbox, and a tool started there writes
// next to those packages: Vite writes an ESM config's bundle to <nearest node_modules>/.vite-temp (vite 7.3.7
// loadConfigFromBundledFile). From `dir` that link led into the client's node_modules, which the #1285 check does not
// watch; under the client-code sandbox the write is refused (EPERM, which Vite does not tolerate) and the dry run failed.
// MEASURED 2026-12-02 on the src/__fixtures__/mutation-runner-validity project with a real node_modules folder: Stryker
// stopped on `EPERM ... sandbox-*/node_modules/.vite-temp/vitest.config.ts.timestamp-*.mjs`. In the copy every
// node_modules folder is a mirror (mirrorEveryNodeModules, caches left out), so those writes land in the work folder.
//
// 431-R2-1: the copy holds the files Stryker itself would read from `dir` (strykerProjectInclude: everything but its
// ALWAYS_IGNORE list and what the config `cfgPath` leaves out), not the source inventory's population, which leaves out
// declared build output a suite can need (a test that runs dist/cli.js; a workspace package whose main points into its
// outDir). The inventory still decides what M8 measures.
//
// #773: planTsconfigRewrites is pure (fixture-testable). A tsconfig whose extends/references chain leaves `dir` would
// resolve against the copy's folder, so the chain is rewritten to absolute paths INTO the copy, as Stryker's own
// preprocessor does in its sandbox (the copy is what that preprocessor now sees, and on TS7 it is bypassed altogether).
// #1285 forbids writing into `dir` itself, even transiently.
function stageStrykerSource(dir: string, workFolder: string, cfgPath: string | undefined, bound: InstallBound): string {
  const copy = join(workFolder, "source");
  mkdirSync(copy);
  const config = cfgPath?.endsWith(".json") && existsSync(cfgPath) ? parseJsonObject(readRegularFileText(cfgPath)) : undefined;
  // GitLab #4259: a copy that would hold a folder link is never given to Stryker; the callers record the reason. With
  // `inPlace` Stryker mutates in this copy and makes no sandbox of it, so the link stays and the run scores (597-R2-1).
  const folderLinks: string[] = [];
  const noteFolderLink = (path: string): boolean => config?.inPlace !== true && folderLinks.push(path) > 0;
  // GitLab #4289: a link Stryker would list whose target the checkout holds and the copy leaves out. The suite loads
  // through it in place and not in the copy, so Stryker drops that test file without an error. With `inPlace` too: the
  // link is missing from Harvey's copy either way. A link that names nothing in the checkout either loses nothing.
  const include = strykerProjectInclude(dir, config);
  const leftOutLinks: string[] = [];
  const noteLeftOutLink = (path: string): void => {
    if (include(path) && existsSync(join(dir, path))) leftOutLinks.push(path);
  };
  const refuseLinks = (): void => {
    if (folderLinks.length) throw new LinkError(folderLinkReason(folderLinks.sort()));
    if (leftOutLinks.length) throw new LinkError(leftOutLinkReason(leftOutLinks.sort()));
  };
  if (copyInstall) {
    // GitLab #2449 (438-R1-1): the copy the Stryker packages are installed into is of the install's project root (the
    // workspace root and its lockfile, sibling packages), with `dir`'s own files filtered as Stryker reads them; Stryker
    // runs in `dir`'s folder inside it. A tsconfig chain that leaves `dir` resolves inside the copied root, so it is not
    // rewritten to the checkout's paths, which the sandboxed run does not read. Its inputs are still protected.
    // 438-R2-2, 438-R3-2: a copy holding a full install is removed at exit (src/client-install.ts registerCopy), and
    // those runs ended by a signal left beside this one are swept first: their capture folders' names carry their owner's
    // process id, and only their disposable parts go, as this process's own exit handler removes them.
    // 438-S4-1, 438-R5-1: `bound` is what the operator named (each caller says what); nothing above it is copied for a
    // `dir` it holds.
    sweepDeadOwnerCopies(dirname(dirname(workFolder)), CAPTURE_PREFIX, ["target/source", "target/stryker-tmp", "root-scoped/source", "root-scoped/stryker-tmp"]);
    registerCopy(copy, workFolder);
    const staged = copyInstallRoot(dir, copy, bound, include, noteFolderLink, noteLeftOutLink);
    refuseLinks();
    tsconfigChainRewrites(dir);
    copyInstall.copy = copy;
    copyInstall.root = staged.root;
    copyInstall.workFolder = workFolder;
    if (staged.reach.aboveTarget !== undefined) copyInstall.aboveTarget = staged.reach.aboveTarget;
    installCopyNote = checkoutRootCopyNote(staged.reach);
    if (installCopyNote) console.error(`GitLab #2449: ${installCopyNote}`);
    return staged.appDir;
  }
  // GitLab #2521 (item 5), decided: a link out of `dir` among the files Stryker reads (in a build-output folder too) stops
  // the run with SourceCopyError's reason, as before. Skipping it would run the suite on a copy missing a file it reads in
  // place, and following it would copy a file from outside the checkout; main ran Stryker in place, where the link led out.
  copyFilteredSourceTree(dir, copy, include, undefined, (path, unreachable, bytes) => { recordUnreadable(dir, join(dir, path), path.endsWith("/"), unreachable, bytes); },
    undefined, (path, reason) => recordWide(dir, path, reason), undefined, noteLeftOutLink, noteFolderLink);
  refuseLinks();
  // The same disclosure every disposable copy makes (refuseUnstagedLinks): a workspace package whose source the
  // copy left out would be tested as the original, so the run stops and says so.
  refuseUnstagedLinks(mirrorInstalledPackages(dir, copy));
  let rewritten = 0;
  for (const { path, text } of tsconfigChainRewrites(dir)) {
    const rel = relative(dir, path);
    // One the chain names by an absolute path outside `dir` is read where it is, not in the copy.
    if (rel.split(sep)[0] === ".." || isAbsolute(rel)) continue;
    // GitLab #3386: a path through node_modules leads to an installed package, not to the copy's own file.
    if (!rel.split(sep).includes("node_modules") && writeInCopy(copy, join(copy, rel), text)) rewritten += 1;
    else tsconfigsNotRewritten.add(relative(targetDir, path).split(sep).join("/"));
  }
  if (tsconfigsNotRewritten.size) console.error(`⚠ #773: ${tsconfigsNotRewritten.size} tsconfig(s) reach outside ${dir} and were left as they are, because they lie in a node_modules folder or in a folder the copy leaves out: ${encodedNames([...tsconfigsNotRewritten].sort())}`);
  if (rewritten) console.error(`#773: ${rewritten} tsconfig(s) under ${dir} reach outside it via extends/references — rewrote them to absolute paths in Stryker's disposable copy at ${copy}, so the target's test-runner transform pipeline still resolves them there`);
  return copy;
}

/**
 * The install of a host with no client-code sandbox, in the checkout. GitLab #4258: it leads a process group of its own,
 * so a lifecycle script it leaves running, or is waiting on at the deadline, ends with it. Throws when it did not succeed.
 */
function installInPlace(bin: string, args: readonly string[], cwd: string): void {
  const run = ownedRunSync(bin, args, { cwd, env: clientChildEnv(process.env), suite: {}, passOutput: true, timeoutMs: toolDeadlineMs(30 * 60) });
  const left = leftoverNote("the install", [run.end]);
  if (left) console.error(left);
  const failure = runFailure(run);
  if (failure !== undefined) throw new Error(`the install ${failure}${left ? `; ${left}` : ""}`);
}

/**
 * GitLab #2449: the Stryker packages --install adds, installed from `appCopy` (the target's folder in the copy of its install
 * root that stageStrykerSource made inside the run's recorded work folder) under the client-code sandbox with the registry
 * network; the install may write the whole copy. Undefined when they installed; otherwise M8's not-assessed reason,
 * client-facing.
 */
function installIntoStrykerCopy(appCopy: string, workFolder: string, request: { bin: string; args: string[]; packages: string[]; copy?: string; managerNote?: string; leftover?: string }, of: string): string | undefined {
  checkRunFolder(workFolder);
  const command = `${request.bin} ${request.args.join(" ")}`;
  console.error(`GitLab #2449: installing ${request.packages.join(" + ")} into the copy of the ${of} Harvey made for Stryker, inside the client-code sandbox (${command})...`);
  try {
    const result = installInRunCopy(clientSandbox(), request.copy ?? appCopy, appCopy, request.bin, request.args, {}, namedFolderInCopy());
    request.leftover = result.leftover;
    if (result.ok) return undefined;
    return `Mutation testing was not assessed: ${request.packages.join(" + ")} could not be installed into the copy of the ${of} Harvey made for Stryker (\`${command}\` failed: ${result.output}${result.leftover ? `; ${result.leftover}` : ""}).${request.managerNote ? ` ${request.managerNote}.` : ""} ${INSTALL_SANDBOX_NOTE}`;
  } catch (error) {
    if (!(error instanceof ClientSandboxRefusal)) throw error;
    return `Mutation testing was not assessed: ${error.message}. ${INSTALL_SANDBOX_NOTE}`;
  }
}

/**
 * GitLab #2525 (operator ruling 2026-12-04, option A): the packages a step that runs the client's suite from the checkout
 * folder `dir` reads from M8's install copy (installCopyModules), when --install put them there and `dir` has no
 * node_modules of its own; undefined otherwise, and the step reads the checkout as before. A checkout that has its own
 * packages is read as it always was.
 */
function copyPackagesFor(dir: string): { folder: string; modules: string[] } | { refused: string } | undefined {
  if (!copyInstall?.installed || copyInstall.copy === undefined || copyInstall.root === undefined || copyInstall.workFolder === undefined) return undefined;
  const real = realOrSelf(dir);
  if (existsSync(join(dir, "node_modules")) || !pathInside(copyInstall.root, real)) return undefined;
  const from = relative(copyInstall.root, real);
  return installCopyModules(copyInstall.copy, from === "" ? copyInstall.copy : join(copyInstall.copy, from), copyInstall.workFolder);
}

/**
 * GitLab #2525: the install copy's packages mirrored into a step's work folder `workDir`, whose `runDir` holds the copy of
 * the checkout folder: the folder's own node_modules into `runDir`, the copy's top one into `workDir`, where Node looks
 * next. A workspace link in the top one that leads to the copy's own source stays as it is, outside what the step may read.
 * GitLab #3386: a package in a node_modules folder at any depth of the copy is a package, not its source.
 */
function mirrorCopyPackages(packages: { folder: string; modules: string[] }, runDir: string, workDir: string): void {
  for (const modules of packages.modules) {
    if (dirname(modules) === packages.folder) refuseUnstagedLinks(mirrorNodeModules(packages.folder, runDir).unresolvedWorkspacePkgs);
    else mirrorNodeModules(dirname(modules), workDir, { source: dirname(modules), copy: workDir });
  }
}

/**
 * GitLab #2525: a step's read access with the install copy's node_modules folders added, read-only, with the contents of
 * every `.git` folder in them closed (withoutLocalState, which also closes the dot entries of a node_modules folder nested
 * in them, but not their own top-level ones such as `.modules.yaml`) and their `.env` files closed (withoutEnvFiles).
 */
function withCopyPackages(access: { readTrees: string[]; treeBounds: string[] }, packages: { modules: string[] } | undefined): { readTrees: string[]; treeBounds: string[]; withoutLocalState?: string[]; withoutEnvFiles?: string[] } {
  if (!packages) return access;
  return { readTrees: [...access.readTrees, ...packages.modules], treeBounds: [...access.treeBounds, ...packages.modules], withoutLocalState: packages.modules, withoutEnvFiles: packages.modules };
}

/** GitLab #2525: the version of `name` installed in one of `modules` (a copy the client's code wrote), read only as a regular file there. */
function copyPackageVersion(modules: readonly string[], name: string): string {
  for (const root of modules) {
    try {
      const value = JSON.parse(readBytesInside(root, join(root, ...name.split("/"), "package.json"), 1024 * 1024).toString("utf8")) as { version?: unknown };
      if (typeof value.version === "string") return value.version;
    } catch {
      // Not installed here, or not a regular file inside this folder.
    }
  }
  return "unknown";
}

/**
 * GitLab #2532: the folder of the install copy that holds what the operator named (`--checkout-root`, else the target), or
 * undefined when the copy is of a folder inside it; a refusal of the install names a file outside it only by `..` segments.
 */
function namedFolderInCopy(): string | undefined {
  if (copyInstall?.copy === undefined || copyInstall.root === undefined) return undefined;
  const target = realOrSelf(targetDir);
  const named = checkoutRoot !== undefined && pathInside(realOrSelf(checkoutRoot), target) ? realOrSelf(checkoutRoot) : target;
  return pathInside(named, copyInstall.root) || !pathInside(copyInstall.root, target) ? undefined : join(copyInstall.copy, relative(copyInstall.root, target));
}

/**
 * 438-R1-3: #773's bypass applied to the config Stryker is about to run (the redirected copy in its work folder), after the
 * install has put TypeScript in the copy. That config is Harvey's JSON (the scaffold, redirected).
 */
function bypassTs7InRedirectedConfig(cfgPath: string | undefined): void {
  if (!cfgPath) return;
  const cfg = parseJsonObject(readRegularFileText(cfgPath));
  if (cfg) replaceChildFile(dirname(cfgPath), cfgPath, JSON.stringify(withTs7TsconfigBypass(cfg), null, 2) + "\n");
}

function tsconfigChainRewrites(dir: string): { path: string; text: string }[] {
  if (!existsSync(join(dir, "tsconfig.json"))) return [];
  // The copied tsconfig may retain absolute references outside the copied root. Those files are
  // consumed by the target's transform pipeline even though Harvey need not rewrite their bytes,
  // so include the complete compiler-resolved declared chain in the immutable input set.
  for (const path of declaredTsconfigInputs(join(dir, "tsconfig.json"))) registerProtectedInput(path);
  return planTsconfigRewrites(dir, "tsconfig.json", (p) => {
    if (!existsSync(p)) return undefined;
    registerProtectedInput(p);
    return readRegularFileText(p);
  });
}

// #1285: the tree census the pristine invariant compares. Deliberately NOT walkRelPaths: that walk
// excludes `reports` and `stryker-tmp` by name, which are exactly the two directories a Stryker run
// leaves behind — a snapshot built from it could never see the thing this invariant exists to
// catch. Only node_modules and .git are skipped here (an install rung legitimately writes the
// first, and neither is what "the client's checkout gained two directories" means). Directories are
// recorded as entries too, so an EMPTY leftover dir is still a violation.
const PRISTINE_WALK_EXCLUDED_DIR = /^(node_modules|\.git)$/;

// Configs, fixtures and previous reports can affect a run even when they are not product
// source. Hash every retained file's bytes: restoring size/mtime must not certify a changed
// input as pristine. Dependency installations and Git internals retain their explicit exclusion.
function snapshotTreePaths(root: string): Map<string, string> {
  const paths = new Map<string, string>();
  const walk = (dir: string) => {
    for (const { name, path: full } of listFolder(root, dir, true)) {
      const st = statSafe(full);
      if (!st) continue; // a link that resolved during readEntriesSafe but not now
      const rel = relative(root, full).split(sep).join("/");
      // An unreadable file keeps a stamp from its size and time, so one added or removed beside it still shows as drift.
      const bytes = st.isFile() ? readOrNameUnreadable(root, full, () => readAnySizeRegularFileBytes(full)) : undefined;
      paths.set(rel, st.isDirectory() ? "dir" : `${st.size}:${st.mtimeMs}:${bytes === undefined ? "unreadable" : createHash("sha256").update(bytes).digest("hex")}`);
      if (st.isDirectory() && !PRISTINE_WALK_EXCLUDED_DIR.test(name)) walk(full);
    }
  };
  walk(root);
  return paths;
}

interface PristineSnapshot {
  root: string;
  paths: Map<string, string>;
  sources: SourceInput[];
  protectedFiles: { absolutePath: string; displayPath: string; text: string }[];
}

function snapshotPristine(root: string, sources: SourceInput[], protectedPaths: string[] = []): PristineSnapshot {
  const protectedFiles = [...new Set(protectedPaths)].flatMap((path) => {
    const absolute = resolve(path);
    const rel = relative(root, absolute);
    if (!statSafe(absolute)?.isFile()) return [];
    const displayPath = rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)
      ? rel.split(sep).join("/")
      : absolute;
    const text = readOrNameUnreadable(root, absolute, () => readRegularFileText(absolute));
    return text === undefined ? [] : [{ absolutePath: absolute, displayPath, text }];
  });
  return { root, paths: snapshotTreePaths(root), sources, protectedFiles };
}

// #600's acceptance check, widened by #1285 from --stub-check to every Stryker rung and from
// "did a source file's bytes change" to "did the tree gain ANY path". Throws — a scanner that
// wrote into a client's checkout and then reported success is the silent-omission shape this
// repo's coverage guard exists to prevent, and a wrong-but-loud exit is the lesser harm.
function assertTreePristine(before: PristineSnapshot, issueRef: string): void {
  for (const s of before.sources) {
    const now = readRegularFileText(join(before.root, ...s.path.split("/")));
    if (now !== s.text) throw new Error(`${issueRef} invariant violated: ${s.path} in ${before.root} changed during the run — the target checkout is no longer pristine`);
  }
  for (const file of before.protectedFiles) {
    let now: string | undefined;
    try { now = readRegularFileText(file.absolutePath); } catch { /* removed or unreadable */ }
    if (now !== file.text) throw new Error(`${issueRef} invariant violated: ${file.displayPath} changed during the run — a consumed input is no longer byte-identical`);
  }
  const now = snapshotTreePaths(before.root);
  const drift = [
    ...[...now.keys()].filter((p) => !before.paths.has(p)).map((p) => `+${p}`),
    ...[...before.paths.keys()].filter((p) => !now.has(p)).map((p) => `-${p}`),
    ...[...now].filter(([p, stamp]) => before.paths.has(p) && before.paths.get(p) !== stamp).map(([p]) => `~${p}`),
  ].sort();
  if (drift.length) {
    throw new Error(`${issueRef} invariant violated: ${before.root} is no longer byte-identical — ${drift.length} path(s) added(+)/removed(-)/changed(~) during the run: ${drift.slice(0, 10).join(", ")}${drift.length > 10 ? ` (+${drift.length - 10} more)` : ""}`);
  }
}

// Every source file this CLI reads back for a byte-identity check or walks for #504 scope. One
// definition rather than three identical local regexes (#1285 needed a third).
const SOURCE_PATH = /\.([cm]?[jt]s|[jt]sx)$/;

const loadSourceFiles = (root: string): SourceInput[] => walkRelPaths(root).filter((p) => SOURCE_PATH.test(p)).flatMap((rel) => readRel(root, rel) ?? []);

// Retained captures belong beside the engagement output when it is outside the client
// checkout. Without --out, retain a named temporary capture and print its location.
let strykerScratchRoot: string | undefined;
const CAPTURE_PREFIX = "harvey-stryker-capture-";
function scratchRoot(): string {
  if (!strykerScratchRoot) {
    const storage = receiptArtifactBesideOutput("stryker");
    if (storage) {
      assertOwnedAllocationDestination(storage, "capture storage");
      mkdirSync(storage, { recursive: true });
    }
    // 438-R3-2: the name carries this process's id, the owner record sweepDeadOwnerCopies reads.
    const prefix = storage ? join(storage, ownedPrefix(CAPTURE_PREFIX)) : temporaryPrefix(ownedPrefix(CAPTURE_PREFIX));
    const root = realpathSync.native(mkdtempSync(prefix));
    strykerScratchRoot = root;
    process.on("exit", () => {
      // The mutant sandboxes, and the copy Stryker ran from (431-R1-1), are disposable; the reports and receipts stay.
      // 431-S2-1: only inside a work folder that is still the folder recorded for it; a moved one is left alone.
      for (const label of ["target", "root-scoped"]) {
        const folder = join(root, label);
        if (!runFolderIntact(folder)) {
          if (existsSync(folder)) console.error(`⚠ M8: Stryker's work folder ${folder} is no longer the folder Harvey made, so nothing was deleted through it`);
          continue;
        }
        for (const scratch of ["stryker-tmp", "source"]) rmSync(join(folder, scratch), { recursive: true, force: true });
      }
    });
  }
  return strykerScratchRoot;
}

function incrementalFileFor(dir: string): string {
  const storage = receiptArtifactBesideOutput("stryker") ?? join(realpathSync.native(tmpdir()), "harvey-m8-incremental");
  const destination = join(storage, `incremental-${createHash("sha256").update(dir).digest("hex").slice(0, 16)}.json`);
  assertOwnedAllocationDestination(destination, "incremental report");
  return destination;
}

const SANDBOXED_INCREMENTAL = "incremental.json";
// 431-S1-1: what a Stryker report Harvey refused to read is, in a reason the client reads.
const REFUSED_REPORT = "not a regular file inside the run's work folder (the run left a link, a FIFO or a folder there), so Harvey did not read it";
// 431-S1-1: the Stryker run's work folder, which the sandboxed run may write; a file read back from it is read with
// readChildFile, never through a link the run left there.
let strykerWorkFolder: string | undefined;

// #1285: patch a COPY of whichever config is about to run so Stryker's output locations point
// outside the target, and hand back where the report will land. `label` keeps a root-scoped run's
// scratch from colliding with the per-app one in the same process.
function redirectStrykerWritesOffTree(cfgPath: string | undefined, label: string, dir: string): { cfgPath: string; scratchRoot: string; config: Record<string, unknown> } | { blocked: string } {
  const cannotRedirect = (why: string): { blocked: string } => ({
    blocked: `M8 must never write into the target's own checkout (#1285), and ${why} — so Stryker's sandbox parent (tempDirName) and JSON report path cannot be redirected out of ${machinePath(dir)}. Re-run with --config pointing at a JSON copy of that config.`,
  });
  if (!cfgPath) return cannotRedirect("this run reached Stryker with no config file at all");
  if (!cfgPath.endsWith(".json")) {
    // Same boundary #773's bypass draws: reading a .mjs/.js/.cjs config means executing code out of
    // the target, which this scanner does not do.
    return cannotRedirect(`the Stryker config at ${machinePath(cfgPath)} is not JSON, so Harvey cannot read it without executing code out of the target`);
  }
  let cfg: Record<string, unknown>;
  try {
    cfg = JSON.parse(readRegularFileText(cfgPath)) as Record<string, unknown>;
  } catch (err) {
    // A parser's message quotes the file (GitLab#3712); a read error quotes none of it and is the cause.
    const unparsed = `${machinePath(cfgPath)} could not be parsed as JSON`;
    return cannotRedirect(err instanceof SyntaxError ? unparsed : `${unparsed} (${clientFailureExcerpt((err as Error).message, 200, [targetDir])})`);
  }
  const root = join(scratchRoot(), label);
  const stored = incrementalFileFor(dir);
  // GitLab #2448: a sandboxed Stryker writes only inside `root`, so the incremental file it reads and rewrites is a copy
  // there, seeded from the stored one here and copied back by runStryker after the run.
  const staged = clientSandbox().kind === "seatbelt" ? join(root, SANDBOXED_INCREMENTAL) : undefined;
  const paths = { tempDir: join(root, "stryker-tmp"), reportFile: join(root, "reports", "mutation", "mutation.json"), incrementalFile: staged ?? stored };
  // 431-S2-1: recorded when made, before any child runs in it; a later redirect into the same folder checks it instead.
  if (existsSync(root)) checkRunFolder(root);
  else {
    mkdirSync(root, { recursive: true });
    recordRunFolder(root);
  }
  mkdirSync(dirname(stored), { recursive: true });
  // GitLab #2510: a sandboxed child may have run in `root` before (the existing-folder branch), so no write follows a link.
  if (staged && existsSync(stored)) replaceChildFile(root, staged, readFileSync(stored));
  const redirectedPath = join(root, "stryker.offtree-scratch.config.json");
  const redirected = withOffTreeScratch(cfg, paths);
  // GitLab #3312: the scaffold's node:test command and a client's own command-runner configuration alike.
  const command = usesCommandRunner(cfg);
  if (command) replaceChildFile(root, join(root, STRYKER_COMMAND_FILE), STRYKER_COMMAND_PROGRAM);
  if (command && (incremental || cfg.incremental === true)) console.error("⚠ M8: incremental mode is off for this run. Stryker's command test runner reports no coverage, so an incremental run would repeat old results whatever changed in the tests; every mutant runs again (GitLab #3312)");
  const written = command ? strykerCommandInGroup(redirected) : redirected;
  replaceChildFile(root, redirectedPath, JSON.stringify(written, null, 2) + "\n");
  return { cfgPath: redirectedPath, scratchRoot: root, config: written };
}

// A path the census could not read may hold tests when it is a folder (tests may lie beneath it) or a file the census
// would have counted as one.
function couldHoldTests(path: string): boolean {
  if (path.endsWith("/")) return true;
  return isSuiteTestFile(path);
}

// #252: the census behind the suite-absent threshold — every test file in the tree, with text, so
// detectNoTestSuite can tell a harness with a meaningful suite from one with zero test files or a
// single placeholder spec.
function readSuiteCandidates(root: string): { path: string; text: string }[] {
  return walkRelPaths(root)
    .filter(isSuiteTestFile)
    .flatMap((rel) => readRel(root, rel) ?? []);
}

function collectTestFiles(root: string): { path: string; text: string }[] {
  return readSuiteCandidates(root).filter((file) => isCensusTestFile(file.path, file.text));
}

// #503: the files a target can declare its test env in, ordered most-authoritative-first for
// detectTestEnv's first-wins rule: test-runner config/setup files, then package.json's scripts,
// then CI workflows (where ATC's TZ lived — the env CI sets is why CI is green).
const RUNNER_CONFIG_FILE = /^(vitest|jest)\.(config|setup|workspace)\.[cm]?[jt]sx?$|^setupTests\.[cm]?[jt]sx?$/;

function collectEnvSourceFiles(root: string): { path: string; text: string }[] {
  const all = walkRelPaths(root);
  const runnerConfigs = all.filter((p) => RUNNER_CONFIG_FILE.test(p.split("/").at(-1)!)).flatMap((rel) => readRel(root, rel) ?? []);
  const scripts = readTargetPackageJson()?.scripts;
  const pkgScripts = scripts ? [{ path: "package.json (scripts)", text: JSON.stringify(scripts) }] : [];
  const workflows = all.filter((p) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(p)).flatMap((rel) => readRel(root, rel) ?? []);
  return [...runnerConfigs, ...pkgScripts, ...workflows];
}

// #932: the inverse of collectAncestorSignals — a monorepo ROOT invoked directly whose own
// package.json has no test script/runner dep, while its own workspace CHILDREN carry the actual
// suites. discoverTargets' app enumeration already reads pnpm-workspace.yaml / package.json
// workspaces (the same glob walk quality-scan uses for per-workspace knip, #505); it falls back to
// [targetDir] itself when there's no workspace manifest, so filtering that self-entry out here
// leaves an empty list for a genuine single-package target — no false positive.
function collectWorkspaceSignals(dir: string): { path: string; pkg?: PackageJsonForTestDetection }[] {
  return discoverTargets(dir)
    .apps.map((a) => a.path)
    .filter((p) => resolve(p) !== resolve(dir))
    .map((p) => ({ path: relative(dir, p), pkg: readPackageJsonAt(p) }));
}

// #503: replicate the test env the target itself declares (TZ/LANG/LC_ALL from its runner config,
// test script, or CI workflow) when running its suite — under the audit machine's ambient env an
// env-fragile suite fails its dry run and M8 voids. Applies to stub-check, ordinary Stryker runs,
// and the root-scoped run below — computed here (ahead of the no-test-suite check) because the
// root-scoped attempt needs it before that check has finished.
if (!reportPath && !stubCheck && !detectOnly && !args.includes("--single-workspace")) {
  const selectionPath = arg("--mutation-selection");
  registerProtectedInput(selectionPath);
  const selection: unknown = selectionPath ? JSON.parse(readFileSync(resolve(selectionPath), "utf8")) : undefined;
  if (selection !== undefined && (!Array.isArray(selection) || selection.some(path => typeof path !== "string"))) throw new Error("--mutation-selection must name a JSON array of repository-relative production paths");
  const plan = planMutationWorkspaces(targetDir, { selection: selection as string[] | undefined, configPath });
  for (const path of plan.specialFiles) specialPaths.add(path);
  if (plan.workspaces.length > 1 || args.includes("--workspaces") || args.includes("--plan")) {
    if (compareRunPath) plan.gaps.push("Requested --compare-run is not assessed for independent workspace invocations: match each retained original workspace receipt before comparing mutation stability. The prior artifact remains a protected input.");
    for (const workspace of plan.workspaces) for (const config of workspace.strykerConfigurations) registerProtectedInput(join(targetDir, config.path));
    const pristine = snapshotPristine(targetDir, loadSourceFiles(targetDir), [...protectedInputPaths]);
    const storage = allocateMutationWorkspaceStorage(join(scratchRoot(), "workspaces-"));
    const forwarded = [...(concurrency ? ["--concurrency", concurrency] : []), ...(incremental ? ["--incremental"] : []), ...(install ? ["--install"] : []), ...(hotspotsPath ? ["--hotspots", resolve(hotspotsPath)] : [])];
    const output = runMutationWorkspaces(plan, { storage, cliPath: fileURLToPath(import.meta.url), flags: forwarded, planOnly: args.includes("--plan"), onUnreachable: (path, unreachable, bytes) => { recordUnreadable(plan.root, join(plan.root, path), path.endsWith("/"), unreachable, bytes); } });
    for (const manifest of (output.specialManifests as ReturnType<typeof manifestUnder>[] | undefined) ?? []) (manifest.above ? specialAbove : specialPaths).add(manifest.path);
    assertTreePristine(pristine, "#1285");
    output.targetTreeUntouched = { pristine: true, scratchDir: storage, note: `${args.includes("--plan") ? "Plan-only; no workspace commands executed." : "Invoked workspace commands used disposable source copies."} Original source, configurations and existing reports passed the complete target snapshot assertion.` };
    // GitLab #2522, 455-R2-1: the run's sandbox state as a whole. The workspace runner's own vitest (discovery, baseline)
    // ran under this process's sandbox with suiteNetwork(); each workspace's nested mutation command (--single-workspace)
    // recorded what its own children were granted (Stryker's one logging port by default). A nested record that is missing
    // although its command ran is counted, never guessed.
    const states: ClientSandboxState[] = [];
    const left: Leftover[] = [];
    let missingRecords = 0;
    for (const workspace of output.workspaces as { receipts: { command: { argv: string[] } }[]; leftovers?: Leftover[]; artifact?: { clientSandbox?: SuiteSandboxRecord } }[]) {
      left.push(...(workspace.leftovers ?? []), ...(workspace.artifact?.clientSandbox?.leftovers ?? []));
      const nested = (receipt: { command: { argv: string[] } }): boolean => receipt.command.argv.includes("--single-workspace");
      const own = workspace.receipts.some((receipt) => !nested(receipt)) ? clientSandboxState(clientSandbox(), suiteNetwork()) : undefined;
      if (own) states.push(own);
      if (!workspace.receipts.some(nested)) continue;
      const recorded = workspace.artifact?.clientSandbox;
      if (recorded && typeof recorded.note === "string" && ["seatbelt", "none", "mixed", "unknown"].includes(recorded.state)) states.push(recorded);
      else if (workspace.artifact === undefined) missingRecords++;
    }
    const json = JSON.stringify(withClientSandboxState(withUnreadable(output), withLeftovers(combineClientSandboxStates(states, missingRecords), left)), null, 2) + "\n";
    if (outPath) writeResultFile(outPath, json); else console.log(json);
    if (scopeOutPath) writeResultFile(scopeOutPath, JSON.stringify(output.workspaceCoverage, null, 2) + "\n");
    console.error(`M8 workspace plan and original command receipts retained at ${storage}`);
    process.exit(0);
  }
}

const detectedEnv: DetectedEnvVar[] = detectTestEnv(collectEnvSourceFiles(targetDir));
// GitLab #2350: the target's suite, Stryker and installs run client code, so they get the client-child allowlist with
// these grants. GitLab #2448: each suite child also gets what its sandbox run grants (HOME and TMPDIR in the run's folder).
const suiteGrants = Object.fromEntries(detectedEnv.map((e) => [e.key, e.value]));
// GitLab #2448 (431-S1-2): the socket a sandboxed Stryker's logging server is held to, opened once before any Stryker run.
const strykerLoggingSocket = !stubCheck && !detectOnly && clientSandbox().kind === "seatbelt" && strykerNetwork() === "logging-port" ? await openStrykerLoggingSocket() : undefined;
if (detectedEnv.length) {
  console.error(`replicating target-declared test env (#503): ${detectedEnv.map((e) => `${e.key}=${projectText(e.value)} (from ${envSourceLabel(e.source)})`).join(", ")}`);
}

/**
 * GitLab #2532: a root-scoped run (#655) stages, installs into and runs the suite of a folder above the named target, so it
 * takes that folder only when the target is inside the folder's own checkout and the folder's workspaces list the target
 * (workspaceListsFolder: package.json, pnpm-workspace.yaml and, 455-R1-1, a vitest workspace or projects list). The
 * checkout is the folder the operator named with --checkout-root when it holds the root (455-R1-1: a checkout delivered
 * with no `.git`, audited one member at a time); with none named, it is the `.git` the ancestor walk ended at, at or above
 * the root, with no `.git` in the target itself. A root above a named --checkout-root is refused. Otherwise M8 records why
 * the run was not attempted; a target unpacked inside an unrelated repository no longer has that repository copied and its
 * suite run. The folder is named by its `..` segments from the target (GitLab #2535), never by name.
 */
function rootScopeRefusal(root: string, ancestors: readonly AncestorTestSignals[]): string | undefined {
  const where = `the workspace root with a test suite ${relative(targetDir, root).split(sep).join("/")} from the target`;
  const refuse = (why: string): string => `the root-scoped run was not attempted, so mutation testing was not assessed: ${where} ${why}, and Harvey runs a folder above the named target only when the target is inside that folder's own checkout and its workspaces list the target. Provenance: MEASURED, the folders above the target. Falsifier: rerun M8 naming that workspace root as the target, with --checkout-root naming the client checkout that holds it, or with the target moved into a checkout of its own`;
  if (checkoutRoot !== undefined) {
    if (!pathInside(realOrSelf(checkoutRoot), realOrSelf(root))) return refuse("lies above the folder named with --checkout-root");
  } else {
    if (existsSync(join(targetDir, ".git"))) return refuse("is outside the target's own checkout (the target holds a .git of its own)");
    if (ancestors.at(-1)?.hasGit !== true) return refuse("is in no checkout Harvey found above the target (no .git at or above it, and no --checkout-root naming one)");
  }
  const listed = workspaceListsFolder(root, targetDir);
  if (listed === true) return undefined;
  return refuse(listed === false ? "does not list the target among its workspaces (package.json workspaces, pnpm-workspace.yaml packages, a vitest workspace or projects list)" : `may not list the target: ${listed}`);
}

/** The packages a scaffolded run needs; node:test needs Stryker's core alone, whose command runner drives it. */
function strykerPackages(runner: { plugin?: string }): string[] {
  return ["@stryker-mutator/core", ...(runner.plugin ? [runner.plugin] : [])];
}

// #655: given a detected workspace-root suite, try to actually MEASURE this app by invoking the
// root's own runner with mutate globs scoped to this app — the #623 gap disclosure is the fallback
// when that isn't possible, not the only outcome. Never called under --detect-only (which must
// never invoke Stryker, #470) or --stub-check (a different, non-Stryker measurement tier).
function attemptRootScopedRun(rootSuite: { root: string; levels: number; reason: string }, ancestors: AncestorTestSignals[]): { reportPath: string; refConfigPath: string } | { degradeReason: string; sandboxed?: true } {
  registerProtectedRoot(rootSuite.root);
  for (const destination of [outPath, scopeOutPath]) if (destination) assertOutputDoesNotAliasTarget(destination);
  const rootPkg = ancestors.find((a) => a.dir === rootSuite.root)?.pkg;
  const rootName = `${folderAbove(rootSuite.levels)} from the scanned folder`;
  const runner = detectTestRunner(rootPkg);
  if (!runner) return { degradeReason: noTestRunnerReason(rootPkg, `detected in the root package.json at ${rootName} to scaffold a Stryker config for`) };

  const presentDirs = SCAFFOLD_SOURCE_DIRS.filter((d) => existsSync(join(targetDir, d)));
  if (presentDirs.length === 0) return { degradeReason: `no recognized source directory (${SCAFFOLD_SOURCE_DIRS.join(", ")}) under the scanned folder to scope root-scoped mutate globs to` };

  const missingPkgs = strykerPackages(runner).filter((p) => !existsSync(join(rootSuite.root, "node_modules", ...p.split("/"))));
  // #1284/#1268: the package manager the ROOT's own lockfile implies, not a hardcoded npm — see
  // src/package-manager.ts's header for why npm was never a safe default for a pnpm/yarn tree.
  const rootPm = detectPackageManager(rootSuite.root);
  if (missingPkgs.length && !install) {
    const { bin, args } = installExtraCommand(rootPm, missingPkgs);
    return { degradeReason: `the workspace root has a ${runner.runner} suite but no Stryker install there (${missingPkgs.join(", ")} missing) — re-run with --install to provision them at the root via \`${bin} ${args.join(" ")}\` and measure this app via a root-scoped run` };
  }
  if (missingPkgs.length && clientSandbox().kind !== "none") {
    const { bin, args } = installExtraCommand(rootPm, missingPkgs);
    copyInstall = { bin, args, packages: missingPkgs };
    console.error(`GitLab #2449: ${missingPkgs.join(" + ")} will be installed into the copy of the workspace root Harvey stages for Stryker, inside the client-code sandbox (${bin} ${args.join(" ")}); the workspace root at ${rootName} is not written`);
  } else if (missingPkgs.length) {
    const { bin, args } = installExtraCommand(rootPm, missingPkgs);
    console.error(`#655/#1284: installing ${missingPkgs.join(" + ")} into the workspace root at ${rootName} (${bin} ${args.join(" ")})...`);
    try {
      withRestoredManifest(rootSuite.root, rootPm, () => installInPlace(bin, args, rootSuite.root));
    } catch (err) {
      return { degradeReason: `could not install ${missingPkgs.join(" + ")} at the workspace root (${bin} ${args.join(" ")} failed: ${clientFailureExcerpt((err as Error).message, 200, [targetDir, rootSuite.root])})` };
    }
  }

  const appCfg = scaffoldStrykerConfig(runner.runner, presentDirs);
  const appRelFromRoot = relative(rootSuite.root, targetDir).split(sep).join("/");
  const rootCfg = { ...appCfg, mutate: rootScopedMutateGlobs(appRelFromRoot, (appCfg.mutate as string[] | undefined) ?? []) };

  // #773: the reference config (rootCfg's mutate globs are read back from this for #504 scope
  // verification, not passed to Stryker) stays UNpatched — only the config Stryker actually runs
  // needs the bypass.
  const tsVersion = readStrykerTypeScriptVersion(rootSuite.root);
  const ts7 = isIncompatibleTypeScript7(tsVersion);
  const rootCfgForStryker = ts7 ? withTs7TsconfigBypass(rootCfg) : rootCfg;

  const scaffoldDir = mkdtempSync(temporaryPrefix("harvey-stryker-root-scaffold-"));
  const rootCfgPath = join(scaffoldDir, "stryker.root.config.json");
  const refCfgPath = join(scaffoldDir, "stryker.app-reference.config.json");
  writeFileSync(rootCfgPath, JSON.stringify(rootCfgForStryker, null, 2) + "\n");
  writeFileSync(refCfgPath, JSON.stringify(appCfg, null, 2) + "\n");
  console.error(`#655: root-scoped mutation run — invoking the ${runner.runner} suite at ${rootName} (${rootSuite.reason}), mutate scoped to ${projectPath(appRelFromRoot)} (${projectText(JSON.stringify(rootCfg.mutate))})`);
  if (ts7) {
    console.error(`#773: workspace root TypeScript is v${tsVersion} — bypassing Stryker's incompatible tsconfig preprocessor for this root-scoped run`);
  }

  // #1285: the root-scoped rung writes into the WORKSPACE ROOT, not the app dir — same redirect,
  // same invariant, a different tree to keep pristine.
  omitUndecodableNames(rootSuite.root, (path, isDirectory, bytes) => { recordUnreadable(rootSuite.root, path, isDirectory, "name", bytes); });
  const redirect = redirectStrykerWritesOffTree(rootCfgPath, "root-scoped", rootSuite.root);
  if ("blocked" in redirect) return { degradeReason: redirect.blocked };
  // GitLab #2448 (431-R1-1): Stryker runs from a disposable copy of the root inside its work folder; see stageStrykerSource.
  let runCwd: string;
  try {
    // GitLab #2532: the root-scoped run's `dir` lies above the target by design (#655). rootScopeRefusal has already held
    // `dir` to a workspace root that lists the target, in the target's own checkout; 455-R1-1: an operator-named checkout
    // root bounds the copy too, so it never reaches above it. An install refusal names its files only from the folder the
    // operator named (namedFolderInCopy).
    runCwd = stageStrykerSource(rootSuite.root, redirect.scratchRoot, rootCfgPath, { target: targetDir, checkoutRoot });
  } catch (error) {
    if (error instanceof InstallCopyError) return { degradeReason: `Mutation testing was not assessed: ${error.message}. ${INSTALL_SANDBOX_NOTE}`, sandboxed: true };
    if (error instanceof SourceCopyError) return { degradeReason: error.message };
    throw error;
  }
  const pristineRoot = snapshotPristine(rootSuite.root, loadSourceFiles(rootSuite.root), [...protectedInputPaths]);
  if (copyInstall) {
    const installed = installIntoStrykerCopy(runCwd, redirect.scratchRoot, copyInstall, "workspace root");
    assertTreePristine(pristineRoot, "#1285");
    if (installed) return { degradeReason: installed, sandboxed: true };
    copyInstall.installed = true;
    // 438-R1-3: the TypeScript Stryker loads is the one the install put in the copy, so #773's check reads it there.
    const installedTs = readStrykerTypeScriptVersion(runCwd);
    if (!ts7 && isIncompatibleTypeScript7(installedTs)) {
      console.error(`#773: the copy's TypeScript is v${installedTs} — bypassing Stryker's incompatible tsconfig preprocessor for this root-scoped run`);
      bypassTs7InRedirectedConfig(redirect.cfgPath);
    }
  }

  // Package directories existing (checked above) doesn't guarantee node_modules/.bin/stryker was
  // hoisted there too — pnpm workspace hoisting can differ from a plain npm install's layout — so
  // this still degrades rather than lets runStryker's ENOENT throw crash the whole CLI.
  let run: StrykerRunResult;
  try {
    run = runStryker(redirect.cfgPath, runCwd, redirect.scratchRoot, rootSuite.root);
  } catch (err) {
    assertTreePristine(pristineRoot, "#1285");
    // 431-R2-3: a refusal of the client-code sandbox is the sandbox's reason, flagged so it leads the M8 row.
    return { degradeReason: (err as Error).message, ...(err instanceof ClientSandboxRefusal ? { sandboxed: true as const } : {}) };
  }
  assertTreePristine(pristineRoot, "#1285");
  if (run.executionFailure) return { degradeReason: run.executionFailure, ...(run.portNotHeld ? { sandboxed: true as const } : {}) };
  // 431-R2-1: no finding comes of it either way; the reason says where the dry run ran.
  if (run.dryRunFailure !== undefined) return { degradeReason: `root-scoped Stryker's initial dry run failed in the copy of the workspace root Harvey staged for it: ${run.dryRunFailure}${run.sandboxed ? `. ${SANDBOXED_SUITE_NOTE}` : ""}`, ...(run.sandboxed ? { sandboxed: true as const } : {}) };
  if (run.ts7Crash) {
    return { degradeReason: `root-scoped Stryker crashed with the known Stryker/TypeScript-7 tsconfig-preprocessor incompatibility signature (#773: "parseConfigFileTextToJson is not a function") — a tooling gap, not a defect in the target` };
  }

  const rawReportPath = resolveReportPath(redirect.cfgPath, runCwd, redirect.scratchRoot);
  originalStrykerReportPath = rawReportPath;
  if (!existsSync(rawReportPath)) {
    const reason = `root-scoped Stryker run produced no report at ${machinePath(rawReportPath)} (see the Stryker output above)`;
    return clientSandbox().kind === "seatbelt" ? { degradeReason: `${reason}. ${SANDBOXED_SUITE_NOTE}`, sandboxed: true } : { degradeReason: reason };
  }

  let rawReport: StrykerReport;
  try {
    rawReport = JSON.parse(readChildFile(redirect.scratchRoot, rawReportPath)) as StrykerReport;
  } catch (error) {
    if (error instanceof RefusedTargetFileError) return { degradeReason: childFileRefusal(error, "root-scoped Stryker's report", `is ${REFUSED_REPORT}`) };
    throw error;
  }
  const executionFailure = mutationCommandFailureReason(finalizeStrykerReceipt(rawReport), rawReport);
  if (executionFailure) return { degradeReason: executionFailure };
  rootScopedComparison ={ root: rootSuite.root, runCwd, appRelative: appRelFromRoot, report: rawReport };
  const { report, dropped } = reRootReportToApp(rawReport, appRelFromRoot);
  if (dropped.length) {
    console.error(`⚠ #655: ${dropped.length} mutated file(s) from the root run fell outside ${projectPath(appRelFromRoot)} and were dropped from this app's measurement (e.g. ${projectPaths(dropped.slice(0, 3)).join(", ")}) — should not happen when mutate globs are scoped correctly`);
  }
  if (Object.keys(report.files).length === 0) {
    return { degradeReason: `root-scoped Stryker run covered zero files under ${projectPath(appRelFromRoot)} (${dropped.length} file(s) reported, all outside the app's scope)` };
  }

  const reRootedReportPath = join(scaffoldDir, "mutation.app-scoped.json");
  writeFileSync(reRootedReportPath, JSON.stringify(report, null, 2) + "\n");
  return { reportPath: reRootedReportPath, refConfigPath: refCfgPath };
}

// #224: no test script / no known test-runner dep / no Stryker config means Stryker literally
// can't run here — that's itself a High-severity M8 finding (zero automated coverage on a
// codebase in an audit's scope), not a wrapper failure. Report it and mark M8 coverage partial
// instead of falling through to runStryker()'s "binary not found"-shaped error. #252 widens the
// same finding to a harness with no meaningful suite: zero test files, or one placeholder spec.
if (!reportPath) {
  const hasStrykerConfig = configPath ? existsSync(resolve(configPath)) : STRYKER_CONFIG_NAMES.some((f) => existsSync(join(targetDir, f)));
  const detectOnlyTestFiles = collectTestFiles(targetDir);
  const targetPackageManifest = readTargetPackageJson();
  let ancestorWorkspaceSuite: string | null = null;
  let childWorkspaceSuites: string[] = [];
  const emitDetectOnlyScope = (zeroTestDisposition?: {
    status: "no-suite" | "not-applicable" | "not-assessed";
    reason: string;
    provenance: string;
    falsifier: string;
  }): void => writeCorpusScannerScope(scopeOutPath, "mutation-detect-only", {
    unitsExamined: detectOnlyTestFiles.length,
    description: detectOnlyTestFiles.length > 0
      ? `${detectOnlyTestFiles.length} test source file(s) opened by mutation detect-only suite detection`
      : "package/config suite-presence signals examined by mutation detect-only (zero test source files found)",
    observation: {
      scanner: "mutation-detect-only",
      testSources: {
        count: detectOnlyTestFiles.length,
        pathsDigest: digestObservedPaths(detectOnlyTestFiles.map((file) => file.path)),
      },
      suiteSignals: {
        packageManifest: targetPackageManifest !== undefined,
        strykerConfig: hasStrykerConfig,
        ancestorWorkspaceSuite,
        childWorkspaceSuites,
      },
      ...(detectOnlyTestFiles.length === 0 ? { zeroTestDisposition } : {}),
    },
  });
  const manifestUnreadable = unreadableManifestReason(targetDir);
  if (manifestUnreadable && !hasStrykerConfig && detectOnlyTestFiles.length > 0) {
    // M8-00 is derivable from the tree only when it holds no test files; with test files and no
    // readable manifest the runner is unknown, so say that instead of claiming the suite is absent.
    console.error(`✗ ${targetDir}: package.json ${manifestUnreadable} — M8 could not determine how the ${detectOnlyTestFiles.length} test file(s) run (#1681); measurement gap, not 'no test suite'.`);
    const output = { finding: invalidManifestFinding(manifestUnreadable, detectOnlyTestFiles.length), moduleRecord: invalidManifestModuleRecord(manifestUnreadable, detectOnlyTestFiles.length) };
    const json = JSON.stringify(withUnreadable(output), null, 2);
    if (outPath) {
      writeResultFile(outPath, json + "\n");
      console.error(`wrote M8 finding to ${outPath}`);
    } else {
      console.log(json);
    }
    if (detectOnly) emitDetectOnlyScope();
    process.exit(0);
  }
  // GitLab #2597 (479-R1-1): paths the census could not read that may hold tests. With any, "no tests" is not asserted.
  const unreadableTestPaths = [...unreadablePaths].map(bareSpelling).filter(couldHoldTests);
  const { missing, reason, censusIncomplete } = detectNoTestSuite(targetPackageManifest, hasStrykerConfig, detectOnlyTestFiles, manifestUnreadable, unreadableTestPaths);
  if (censusIncomplete) {
    const why = reason ?? "the test census was incomplete";
    console.error(`✗ ${targetDir}: ${why} — measurement gap, not 'no test suite'.`);
    const json = JSON.stringify(withUnreadable({ moduleRecord: testCensusGapModuleRecord(why) }), null, 2);
    if (outPath) {
      writeResultFile(outPath, json + "\n");
      console.error(`wrote M8 finding to ${outPath}`);
    } else {
      console.log(json);
    }
    if (detectOnly) emitDetectOnlyScope({
      status: "not-assessed",
      reason: why,
      provenance: "mutation-scan's test census could not read every path that may hold tests; the unreadable paths are named in M8-UNREAD-00",
      falsifier: "Granting the audit read access to the named paths and re-running either finds a test source (a suite is present) or finds none (then the no-suite verdict applies)",
    });
    process.exit(0);
  }
  // GitLab #3985: read ahead of the suite-at-the-root row below, which also says this folder has no test of its own.
  const listed = missing && !reportPath && !args.includes("--single-workspace") ? new Set(walkRelPaths(targetDir)) : undefined;
  const helperGap = listed && helperCheckGapReason(detectOnlyTestFiles, helperReader(targetDir, listed));
  if (missing) {
    // #623: before declaring suite-absent, check whether the target is an app whose tests live at
    // a monorepo root — a false "no test suite" on a well-tested app reads as zero coverage.
    const ancestors = collectAncestorSignals(targetDir);
    const rootSuite = detectRootWorkspaceTestSuite(ancestors);
    if (rootSuite) {
      ancestorWorkspaceSuite = rootSuite.reason;
      // #655: attempt a real root-scoped measurement — but never under --detect-only (must never
      // invoke Stryker) or --stub-check (a distinct, non-Stryker measurement tier).
      // GitLab #2532: and never on a root that does not govern the target.
      const refused = !detectOnly && !stubCheck ? rootScopeRefusal(rootSuite.root, ancestors) : undefined;
      const attempt = !detectOnly && !stubCheck && !refused ? attemptRootScopedRun(rootSuite, ancestors) : undefined;
      if (attempt && "reportPath" in attempt) {
        console.error(`✓ ${targetDir}: measured via a root-scoped mutation run at ${folderAbove(rootSuite.levels)} from the scanned folder (#655) — an app-scoped measurement, not the #623 gap disclosure.`);
        reportPath = attempt.reportPath;
        configPath = attempt.refConfigPath;
        coverageCwd = rootSuite.root; // #819: the runnable suite lives at the root, not this app
      } else if (!helperGap || attempt || refused) {
        // An attempt may have run the client's suite, so this exit records it whichever row it carries (GitLab #3985).
        const why = attempt ? ` — attempted a root-scoped run but could not complete it (${attempt.degradeReason})` : refused ? ` — ${refused}` : "";
        console.error(helperGap
          ? `✗ ${targetDir}: ${helperGap} — measurement gap, not 'no test suite' (#3985)${why}.`
          : `✗ ${targetDir}: no per-app test suite, but a workspace-ROOT suite exists at ${folderAbove(rootSuite.levels)} from the scanned folder (${rootSuite.reason}) — measurement gap, not 'no test suite' (#623)${why}.\nM8 coverage: partial (root-workspace suite not reachable per-app, #623) — emitting the measurement-gap finding instead of M8-00.`);
        // #655: an attempted-and-failed root-scoped run gets its reason folded into the
        // machine-readable note too, not just stderr — this repo's doctrine is "say so in the
        // OUTPUT", and a client report only ever sees the artifact, never this process's stderr.
        // A lone helper-checked test keeps its own row: the M8-04 one says this folder has no test of its own.
        const baseRecord = helperGap ? { status: "partial" as const, note: testSelectionGapModuleRecord(helperGap).note } : rootWorkspaceTestModuleRecord(rootSuite);
        const moduleRecord = attempt
          ? { ...baseRecord, note: `${baseRecord.note} Attempted a root-scoped run (#655) but could not complete it: ${attempt.degradeReason}.`, ...("sandboxed" in attempt && attempt.sandboxed ? { sandboxed: true } : {}) }
          : refused ? { ...baseRecord, note: `${baseRecord.note} Root-scoped run (#655): ${refused}.` } : baseRecord;
        const output = withClientSandboxState({ ...(helperGap ? {} : { finding: rootWorkspaceTestFinding(rootSuite) }), ...withInstallLeftover({ moduleRecord }), ...installCopyRecord(), ...(strykerExecution ? { executionReceipt: finalizeStrykerReceipt() } : {}) }, suiteSandbox());
        const json = JSON.stringify(withUnreadable(output), null, 2);
        if (outPath) {
          writeResultFile(outPath, json + "\n");
          console.error(`wrote M8 finding to ${outPath}`);
        } else {
          console.log(json);
        }
        if (detectOnly) emitDetectOnlyScope();
        process.exit(0);
      }
    } else {
      // #932: the inverse of #623 — this target has no ancestor-root suite covering it, but it
      // may ITSELF be a monorepo root whose test scripts/runner deps live in its own workspaces
      // (documenso: root has neither, packages/lib declares `"test": "vitest run"`, 128 tracked
      // spec files). Checked here, not before detectRootWorkspaceTestSuite, so a target that's
      // both (unusual, but not impossible) reports the ancestor-root gap first.
      const workspaceSuites = detectWorkspaceTestSuites(collectWorkspaceSignals(targetDir));
      if (workspaceSuites.length) {
        childWorkspaceSuites = workspaceSuites.map((suite) => suite.path).sort();
        console.error(`✗ ${targetDir}: no root-level test suite, but ${workspaceSuites.length} workspace(s) carry their own (e.g. ${projectPath(workspaceSuites[0]!.path)}) — measurement gap, not 'no test suite' (#932).`);
        console.error(`M8 coverage: partial (workspace test suites not reachable from the root, #932) — emitting the measurement-gap finding instead of M8-00.`);
        const output = { finding: workspaceTestSuiteFinding(workspaceSuites), moduleRecord: workspaceTestSuiteModuleRecord(workspaceSuites) };
        const json = JSON.stringify(withUnreadable(output), null, 2);
        if (outPath) {
          writeResultFile(outPath, json + "\n");
          console.error(`wrote M8 finding to ${outPath}`);
        } else {
          console.log(json);
        }
        if (detectOnly) emitDetectOnlyScope();
        process.exit(0);
      }
    }
  }
  // A root-scoped run that did measure the folder set reportPath.
  const selectionGap = missing && !reportPath && !args.includes("--single-workspace")
    ? helperGap ?? testSelectionGapReason(testSelection(targetPackageManifest, walkRelPaths(targetDir).map((path) => ({ path, text: mayHoldTestSettings(path) ? readRel(targetDir, path)?.text : undefined }))), detectOnlyTestFiles, readSuiteCandidates(targetDir))
    : undefined;
  if (selectionGap) {
    console.error(`✗ ${targetDir}: ${selectionGap} — measurement gap, not 'no test suite' (#3612).`);
    const { falsifier, ...moduleRecord } = testSelectionGapModuleRecord(selectionGap);
    const json = JSON.stringify(withUnreadable({ moduleRecord }), null, 2);
    if (outPath) {
      writeResultFile(outPath, json + "\n");
      console.error(`wrote M8 finding to ${outPath}`);
    } else {
      console.log(json);
    }
    if (detectOnly) emitDetectOnlyScope({ status: "not-assessed", reason: selectionGap, provenance: "MEASURED by mutation-scan's test census and the project's test configuration", falsifier });
    process.exit(0);
  }
  if (missing && !reportPath) {
    const why = reason ?? "no automated test suite detected";
    console.error(`✗ ${targetDir}: no automated test suite detected (${why}) — mutation testing has nothing to run against.`);
    console.error(`M8 coverage: partial (no test suite) — emitting the "no automated test suite" finding instead.`);
    const output = { finding: noTestSuiteFinding(why), moduleRecord: noTestSuiteModuleRecord(why) };
    const json = JSON.stringify(withUnreadable(output), null, 2);
    if (outPath) {
      writeResultFile(outPath, json + "\n");
      console.error(`wrote M8 finding to ${outPath}`);
    } else {
      console.log(json);
    }
    if (detectOnly) emitDetectOnlyScope({
      status: targetPackageManifest === undefined ? "not-applicable" : "no-suite",
      reason: why,
      provenance: "mutation-scan inspected package, Stryker, ancestor-workspace, child-workspace, and test-source suite signals",
      falsifier: "A discovered test source, Stryker configuration, ancestor suite, or child workspace suite invalidates this zero-unit observation",
    });
    process.exit(0);
  }

  if (detectOnly) {
    console.error(`✓ ${targetDir}: test suite detected — mutation scoring skipped (--detect-only; a real run needs a provisioned Stryker install)`);
    const json = unreadablePaths.size + unreadableOutside.size === 0 ? "[]" : JSON.stringify(withUnreadable<Record<string, unknown>>({}).findings, null, 2);
    if (outPath) writeResultFile(outPath, json + "\n");
    else console.log(json);
    emitDetectOnlyScope();
    process.exit(0);
  }
}

// #470: detect-only stops here when a suite IS present — the caller (corpus-drift) wants the
// suite-absent finding when it applies, never a Stryker invocation. An empty findings array,
// not silence: the caller can tell "suite present, mutation deferred" from a crashed run.
if (detectOnly) throw new Error("mutation detect-only reached a report-backed path without emitting its scanner-owned scope receipt");

// The end of one suite child, in the shape spawnSync gives. At the limit, or past the output limit, the child and every
// process it started are ended by ancestry (src/process-tree.ts), those in a process group of their own included.
function endedWithin(child: ReturnType<typeof spawn>, limitMs: number, outputLimit: number): Promise<{ status: number | null; signal: NodeJS.Signals | null; stderr: string; error?: NodeJS.ErrnoException }> {
  return new Promise((done) => {
    const chunks: Buffer[] = [];
    let held = 0;
    let error: NodeJS.ErrnoException | undefined;
    const stop = (code: "ETIMEDOUT" | "ENOBUFS"): void => {
      if (error) return;
      error = Object.assign(new Error(code), { code });
      const unreaped = child.exitCode === null && child.signalCode === null;
      const tree = child.pid === undefined ? undefined : new DescendantTree(child.pid, unreaped);
      tree?.signalRecorded("SIGKILL");
      child.kill("SIGKILL");
      tree?.killRemaining(false);
      // A process that left the tree can hold the pipe open; closing this end lets the run finish.
      child.stderr?.destroy();
    };
    const timer = setTimeout(() => stop("ETIMEDOUT"), limitMs);
    child.stderr?.on("data", (chunk: Buffer) => {
      held += chunk.length;
      if (held > outputLimit) stop("ENOBUFS");
      else chunks.push(chunk);
    });
    child.on("error", (cause: NodeJS.ErrnoException) => {
      error ??= cause;
    });
    child.once("close", (status, signal) => {
      clearTimeout(timer);
      done({ status, signal, stderr: Buffer.concat(chunks).toString("utf8"), ...(error ? { error } : {}) });
    });
  });
}

// #373: the fast pre-Stryker deletion-survival pass. Everything below (Stryker invocation,
// report shaping) is bypassed — this mode's output is stub-check runs + M8-01 findings.
if (stubCheck) {
  // The test command is split into an argv (bin + base args) and NEVER goes through a shell:
  // covering-test paths below are walked out of the untrusted target, and a filename may legally
  // contain shell metacharacters (`x;curl evil|sh.test.ts`), so any shell-string exec here is
  // RCE on the auditor (#765). Whitespace-tokenizing a target- or operator-supplied string is safe
  // only because each token becomes a literal argv element — no token is ever shell-interpreted.
  const [testBin, ...testBaseArgs] = (arg("--test-cmd") ?? "npm test --").trim().split(/\s+/);
  if (!testBin) {
    console.error("--test-cmd is empty");
    process.exit(2);
  }

  const suiteTimeoutS = arg("--suite-timeout-s");
  if (suiteTimeoutS !== undefined && !/^[1-9]\d{0,5}$/.test(suiteTimeoutS)) {
    console.error("--suite-timeout-s takes a whole number of seconds above zero");
    process.exit(2);
  }
  const givenLimitMs = suiteTimeoutS === undefined ? undefined : Number(suiteTimeoutS) * 1000;
  const BASELINE_LIMIT_MS = 20 * 60 * 1000;
  const STUBBED_LIMIT_FLOOR_MS = 2 * 60 * 1000;

  // #600: copy the target into a scratch dir the stubbing writes to, excluding the same heavy/
  // irrelevant dirs walkRelPaths already skips (node_modules is symlinked back in below rather
  // than copied, so the target's real dependency install is reused without re-copying it).
  // 431-S2-1: the copy's real path, recorded before any child runs in it.
  const copyDir = makeRunFolder(temporaryPrefix("harvey-stub-check-"));
  const sources = loadSourceFiles(targetDir); // read from the ORIGINAL — read-only, and the copy is a byte-identical mirror
  const pristineBefore = snapshotPristine(targetDir, sources);
  // process.exit() does NOT run pending finally blocks (it terminates before the stack unwinds),
  // so the copyDir cleanup is a real try/finally and the exit happens AFTER it, not inside it.
  let stubOutput: Record<string, unknown>;
  try {
    copySource(targetDir, copyDir);
    // #607: mirror node_modules as a real dir, re-pointing workspace-package symlinks at the copy
    // so a stub in packages/* is honored across package boundaries instead of resolving to the
    // original (unstubbed) source through a wholesale node_modules symlink.
    // GitLab #3316: a member's link to source the copy leaves out stays on the original; runs it can reach are unresolved.
    const leftOut = mirrorForSuite(targetDir, copyDir).map((path) => path.split(sep).join("/"));
    if (leftOut.length) console.error(`⚠ M8 stub-check: ${leftOut.length} workspace member link(s) lead to source the disposable copy leaves out, and still resolve to the original: ${encodedNames(leftOut)}`);
    console.error(`M8 stub-check: mutating a disposable copy at ${copyDir} — ${targetDir} is never opened for writing (#600)`);

    // In-place stub with backup/restore on the COPY. The finally here is about correctness
    // between iterations (the next stubbed export in the same file must start from unstubbed
    // text), not crash-safety — the target directory this could leak into was never written to
    // in the first place.
    // #1357: every child run — baseline and stubbed — returns its native receipt (state, exit,
    // signal, error code, stderr tail), never a bare pass/fail. A signaled, timed-out or
    // output-limited child used to fall into the `catch` as "failed", which the verdict read as
    // "the deletion was caught"; a SIGKILL mid-run then reported full deletion coverage.
    const STUB_CHILD_OUTPUT_LIMIT = 16 * 1024 * 1024;
    // GitLab #2448: the test command runs in the client-code sandbox, writing only into the copy and reading the
    // target's tree and installed packages, which the copy's node_modules links lead back to.
    const sandbox = clientSandbox();
    noteUnsandboxed(sandbox, "the M8 stub check");
    const access = suiteReadAccess([targetDir]);
    const unreachable = sandbox.kind === "seatbelt" ? packagesOutsideAccess(targetDir, access) : undefined;
    if (unreachable) throw new ClientSandboxRefusal(unreachable);
    // GitLab #3307: the suite's stdout goes to a file Harvey opens outside the copy, never a pipe, so a chatty suite
    // stays under the output limit; only its end is read back, for a failure that says nothing on stderr. 239-S1-2: a
    // new file for every run, closed after it, so no run writes at an earlier run's offset or into a later run's tail.
    const STUB_STDOUT_WINDOW = 1024 * 1024;
    // A deleted body can leave a test looping, so every run has a limit, at which the child's whole process tree ends.
    const runSuite = async (args: string[], limitMs: number): Promise<StubRunReceipt> => {
      const holder = mkdtempSync(temporaryPrefix("harvey-stub-stdout-"));
      let suiteStdout: number;
      try {
        suiteStdout = openSync(join(holder, "stdout"), "w+");
      } finally {
        rmSync(holder, { recursive: true, force: true });
      }
      let launch: ReturnType<typeof sandboxedClientRun> | undefined;
      try {
        launch = sandboxedClientRun(sandbox, { checkout: checkRunFolder(copyDir), checkoutIsRunCopy: true, network: suiteNetwork(), ...access }, testBin, args);
        startedSuiteChild(sandbox, suiteNetwork());
        let child: Awaited<ReturnType<typeof endedWithin>>;
        try {
          const started = spawn(launch.file, launch.args, { cwd: copyDir, stdio: ["ignore", suiteStdout, "pipe"], env: clientChildEnv(process.env, { ...suiteGrants, ...launch.env }), detached: true });
          const group = ownRunGroup(started);
          child = await endedWithin(started, limitMs, STUB_CHILD_OUTPUT_LIMIT);
          // GitLab #2510: before the stub is taken back or the next one written, nothing of this run's group is left.
          suiteRunEnded("the stub check's test runs", await group.end());
        } catch (error) {
          // spawn throws what spawnSync answered with (an argument list too long, for one): this run did not start.
          child = { status: null, signal: null, stderr: "", error: error as NodeJS.ErrnoException };
        }
        const size = fstatSync(suiteStdout).size;
        const window = Buffer.alloc(Math.min(size, STUB_STDOUT_WINDOW));
        readSync(suiteStdout, window, 0, window.length, size - window.length);
        return stubRunReceipt({ ...child, stdout: stdoutWindowText(window, size > window.length) });
      } finally {
        closeSync(suiteStdout);
        launch?.cleanup();
      }
    };
    // Printed in records a client reads.
    const testCmd = redactSecrets([testBin, ...testBaseArgs].join(" "), heldCredentials());

    // 431-S1-1: the suite may leave a link where the stubbed file was, so the original text comes from the target as
    // read at the start, and both the stub and its restore replace the file rather than write through what is there.
    const originals = new Map(sources.map((source) => [source.path, source.text]));
    const runner: StubTestRunner = async (stub, tests) => {
      const copyAbs = join(copyDir, stub.file);
      const original = originals.get(stub.file) ?? readChildFile(copyDir, copyAbs);
      replaceChildFile(copyDir, copyAbs, stub.stubbedText);
      try {
        return await runSuite([...testBaseArgs, ...tests], stubbedLimitMs);
      } finally {
        replaceChildFile(copyDir, copyAbs, original);
      }
    };

    // #1067: the baseline. `suitePassed` is true ONLY on exit 0, so every other outcome — a wrong
    // --test-cmd, deps missing from the scratch copy, an already-red suite, OOM — became `false`,
    // which stubSurvivalFindings reads as "the test caught the deletion". Without proof that the
    // suite passes UNMUTATED, wholesale execution failure is indistinguishable from a perfect test
    // suite, and this CLI printed the strongest possible test-quality result having measured
    // nothing. Stryker's own ladder already has this rung (dryRunFailureModuleRecord, #503); the
    // stub-check tier did not. #1357 splits "completed red" from "never finished" here too.
    const baselineStarted = performance.now();
    const baseline = await runSuite(testBaseArgs, givenLimitMs ?? BASELINE_LIMIT_MS);
    // A stubbed run covers part of what the baseline ran, so several times the baseline is room enough.
    const stubbedLimitMs = givenLimitMs ?? Math.min(BASELINE_LIMIT_MS, Math.max(STUBBED_LIMIT_FLOOR_MS, Math.ceil(3 * (performance.now() - baselineStarted))));
    const baselineVerdict = stubRunVerdict(baseline);

    if (baselineVerdict === "interrupted") {
      const moduleRecord = stubCheckInterruptedModuleRecord({ phase: "baseline", receipt: baseline, testCmd });
      console.error(`✗ M8 stub-check: the target suite's UNMUTATED run under \`${testCmd}\` was INTERRUPTED (state ${baseline.state}, signal ${baseline.signal ?? "null"}) — it neither passed nor failed, so nothing was measured.`);
      stubOutput = { runs: [], findings: [], baselineFailed: true, baselineReceipt: baseline, moduleRecord };
    } else if (baselineVerdict === "caught") {
      const { stderrTail, stdoutTail } = baseline;
      const failure = stdoutTail
        ? `exit ${baseline.exitCode}, ${stderrTail ? `stderr: ${stderrTail}, ` : ""}stdout: ${stdoutTail}`
        : stderrTail ?? `exit ${baseline.exitCode}, no output`;
      // 239-R4-1: a link left out of the copy can be why the suite failed; withLinksNotMirrored names it in the note.
      const detail = sandbox.kind === "seatbelt" ? `${failure}. ${SANDBOXED_SUITE_NOTE}` : failure;
      console.error(`✗ M8 stub-check: the target suite FAILED its own UNMUTATED run under \`${testCmd}\` — nothing was measured. ${detail}`);
      stubOutput = { runs: [], findings: [], baselineFailed: true, baselineReceipt: baseline, moduleRecord: stubCheckBaselineModuleRecord(testCmd, detail) };
    } else {
      // GitLab #3316: what the reach of a left-out link is proven from, read only when there is one.
      const project = leftOut.length === 0 ? undefined : {
        testCommand: [testBin, ...testBaseArgs],
        paths: walkRelPaths(targetDir, true),
        thirdParty: function installed(folder: string, name: string): boolean {
          const real = realPathOf(join(targetDir, folder, "node_modules", name));
          return real === undefined ? folder !== "." && installed(posix.dirname(folder), name) : real.split(sep).includes("node_modules");
        },
      };
      const reachedBy = (tests: string[]): string[] => project === undefined ? [] : linksReachedByTests(tests, sources, leftOut, project);
      const { runs, unchecked } = await runStubCheck(sources, runner, reachedBy);
      const findings = stubSurvivalFindings(runs);
      const checkedFiles = new Set(runs.map((r) => r.file)).size;
      console.error(`M8 stub-check: ${runs.length} exported function(s) stubbed across ${checkedFiles} covered file(s); ${findings.length} suite(s) survive deletion`);
      const uncheckedRecord = stubCheckUncheckedModuleRecord(unchecked, testCmd);
      if (uncheckedRecord) console.error(`⚠ ${uncheckedRecord.note}`);
      if (runs.length === 0 && unchecked.length === 0) {
        console.error("⚠ no covered source files found (no test file imports or sits beside a source file) — nothing was checked; this is NOT a clean result");
      }
      const interruptedRuns = runs.filter((r) => r.verdict === "interrupted").length;
      const interrupted = stubCheckInterruptedModuleRecord({ phase: "stubbed", runs, testCmd });
      const unresolvedRecord = stubCheckUnresolvedModuleRecord(runs, testCmd);
      const records = [interrupted, unresolvedRecord, stubCheckReachLimitModuleRecord(runs, leftOut), uncheckedRecord].flatMap((record) => record ?? []);
      const moduleRecord = records.length ? { status: "partial" as const, note: records.map((record) => record.note).join(" ") } : undefined;
      if (unresolvedRecord) console.error(`⚠ ${unresolvedRecord.note}`);
      if (interrupted) console.error(`⚠ M8 stub-check: ${interruptedRuns} of ${runs.length} stubbed run(s) were INTERRUPTED (signal/timeout/output limit) and are reported as not assessed, not as caught — the result is PARTIAL.`);
      // Recorded because it is the shape a broken invocation used to wear: with the baseline green
      // it means every deletion was caught, but the number belongs in the artifact either way.
      // #1357: only COMPLETED failures count — an interrupted child is not a caught deletion.
      const allRunsFailed = runs.length > 0 && runs.every((r) => r.verdict === "caught");
      if (allRunsFailed) console.error(`M8 stub-check: every one of the ${runs.length} stubbed run(s) completed and failed its covering tests — the suite is green unmutated, so ${unchecked.length ? `every stubbed deletion was caught; ${unchecked.length} covered file(s) were not checked in full, so this is not full deletion coverage.` : "this reads as full deletion coverage."}`);
      stubOutput = { runs, findings, unchecked, baselineFailed: false, baselineReceipt: baseline, allRunsFailed, interruptedRuns, ...(moduleRecord ? { moduleRecord } : {}) };
    }

    // #600 acceptance: prove the live checkout is still exactly what it was — fail loud (not a
    // silent pass) if anything under targetDir drifted from what was read at the start. #1285
    // moved this into a shared assertion (and added the new-path half) so the full-mutation rung
    // is held to the identical invariant rather than a second, weaker mechanism of its own.
    assertTreePristine(pristineBefore, "#600");
  } catch (error) {
    if (!(error instanceof SourceCopyError || error instanceof ClientSandboxRefusal || error instanceof RefusedTargetFileError)) throw error;
    assertTreePristine(pristineBefore, "#600");
    stubOutput = { runs: [], findings: [], moduleRecord: error instanceof ClientSandboxRefusal ? sandboxNotAssessedModuleRecord(error.message) : mutationNotRunModuleRecord(error.message) };
    console.error(`M8 stub-check did not run: ${error.message}`);
  } finally {
    // Best-effort: a killed process can't run this either, but that only leaks a scratch temp
    // dir — never the client's checkout, which this branch never wrote to. 431-S2-1: only the folder recorded for it.
    if (runFolderIntact(copyDir)) rmSync(copyDir, { recursive: true, force: true });
  }
  // GitLab #2522: the sandbox state of the stub check's test command, when it ran.
  const stubJson = JSON.stringify(withClientSandboxState(withUnreadable(stubOutput), suiteSandbox()), null, 2);
  if (outPath) {
    writeResultFile(outPath, stubJson + "\n");
    console.error(`wrote stub-check results to ${outPath}`);
  } else {
    console.log(stubJson);
  }
  process.exit(0);
}

// GitLab #2525 (operator ruling 2026-12-04): the record says where the runner was installed, and which steps read it there.
function installCopyRecord(): { installCopy?: { note?: string; packages?: string } } {
  const steps = ["Stryker", ...copyPackagesReadBy];
  const packages = copyInstall?.installed
    ? `--install put the Stryker packages, with the client's dependencies, into a copy of the install root that Harvey made for Stryker, not into the checkout; ${steps.length > 1 ? `${steps.slice(0, -1).join(", ")} and ${steps.at(-1)}` : "Stryker"} read the client's test runner from that copy${steps.length > 1 ? ", the steps after Stryker without writing there" : ""} (GitLab #2525)${copyInstall.leftover ? `. ${copyInstall.leftover}` : ""}`
    : undefined;
  if (!installCopyNote && !packages) return {};
  return { installCopy: { ...(installCopyNote ? { note: installCopyNote } : {}), ...(packages ? { packages } : {}) } };
}

// GitLab #4049: the M8 row of a run with no score reads the record's note and not `installCopy`, so what the install left is
// said there too.
function withInstallLeftover<T extends Record<string, unknown>>(output: T): T {
  const left = copyInstall?.installed ? copyInstall.leftover : undefined;
  const record = output.moduleRecord as { note?: unknown } | undefined;
  return left === undefined || typeof record?.note !== "string" ? output : { ...output, moduleRecord: { ...record, note: `${record.note.replace(/\.?\s*$/, "")}. ${left}.` } };
}

// Machine-readable partial verdicts (dry-run failure, degraded ladder rungs) exit 0 with the
// artifact — the same shape as the #224 no-suite branch, so the M8 probe reads the moduleRecord
// instead of a bare non-zero exit it could only record as a generic requires-live-run.
function emitAndExit(output: Record<string, unknown>, stderrNote: string): never {
  console.error(stderrNote);
  const json = JSON.stringify(withClientSandboxState(withUnreadable({ ...withInstallLeftover(output), ...installCopyRecord(), ...(strykerExecution ? { executionReceipt: finalizeStrykerReceipt() } : {}) }), suiteSandbox()), null, 2);
  if (outPath) {
    writeResultFile(outPath, json + "\n");
    console.error(`wrote M8 artifact to ${outPath}`);
  } else {
    console.log(json);
  }
  process.exit(0);
}

// #503: Stryker's output is captured (then echoed) rather than streamed, so a failed initial dry
// run — the target's own suite failing unmutated, which writes NO report — can be recognized and
// surfaced as its own verdict instead of falling through to "mutation report not found".
// #655: `cwd` defaults to the target (the ordinary per-app invocation) but a root-scoped run
// passes the workspace root instead — Stryker itself, and the local-bin lookup below, both need to
// execute from wherever the config's `mutate` globs are relative to.
function instrumentedFileCount(output: string): number | undefined {
  const count = output.match(/Stryker instrumented\s+(\d+)\s+(?:source\s+)?files/i)?.[1];
  return count === undefined ? undefined : Number(count);
}

interface CommandObservation {
  invocationId: string;
  executable: string;
  argv: string[];
  cwd: string;
  startedAt: string;
  finishedAt: string;
  outcome: CommandExecutionReceipt["outcome"];
  stdout: string;
  stderr: string;
  outputCompleteness?: {
    stdout: "complete" | "truncated" | "unknown";
    stderr: "complete" | "truncated" | "unknown";
  };
  expectedReportPath: string;
  configuration: unknown;
  comparisonIdentity: NonNullable<CommandExecutionReceipt["comparisonIdentity"]>;
  // Read before the run (431-S1-1): afterwards the copy Stryker ran from is the run's to rewrite.
  toolchainVersions: { stryker: string; vitest: string };
}

function finalizeStrykerReceipt(report?: StrykerReport, measurements?: CommandExecutionReceipt["measurements"]): CommandExecutionReceipt {
  if (!strykerExecution) throw new Error("No original Stryker execution to retain");
  const execution = strykerExecution;
  const source = originalStrykerReportPath ?? execution.expectedReportPath;
  // A malformed producer artifact must not erase proof that the producer completed. Retain a
  // readable report when possible; otherwise the receipt records an explicit artifactFailure
  // (directory/EISDIR, missing file, etc.) alongside the exited outcome.
  // 431-S1-1, GitLab #2520: the report sits in the run's work folder, so the receipt never opens it (retainedChildReport).
  // GitLab #2521 (item 7): a --dryRunOnly run (431-R2-1's confirming run in the checkout) writes no report, so its receipt
  // binds none and records none missing.
  const dryRunOnly = execution.argv.includes("--dryRunOnly");
  const artifacts = dryRunOnly ? [] : [retainedChildReport(strykerWorkFolder ?? dirname(source), source, () => receiptArtifactBesideOutput(`raw-stryker-${execution.invocationId}.json`) ?? join(mkdtempSync(temporaryPrefix("harvey-m8-raw-report-")), "mutation.json"))];
  return createCommandExecutionReceipt({
    invocationId: execution.invocationId,
    command: { executable: execution.executable, argv: execution.argv, cwd: execution.cwd },
    target: { identity: targetDir, value: { targetDir, invocationRoot: execution.cwd } },
    toolchain: [
      { name: report?.framework?.name ?? "StrykerJS", version: report?.framework?.version ?? execution.toolchainVersions.stryker },
      { name: "vitest", version: execution.toolchainVersions.vitest },
    ],
    configuration: { identity: "invoked-stryker-config", value: execution.configuration },
    startedAt: execution.startedAt,
    finishedAt: execution.finishedAt,
    outcome: execution.outcome,
    stdout: execution.stdout,
    stderr: execution.stderr,
    ...(execution.outputCompleteness ? { outputCompleteness: execution.outputCompleteness } : {}),
    artifacts,
    comparisonIdentity: execution.comparisonIdentity,
    ...(measurements ? { measurements } : {}),
  });
}

function persistStrykerReceipt(receipt: CommandExecutionReceipt, preferred: string): string {
  const candidates: string[] = [preferred];
  try {
    const besideOutput = receiptArtifactBesideOutput(`command-receipt-${receipt.invocationId}.json`);
    if (besideOutput) candidates.push(besideOutput);
  } catch { /* use the fresh temporary fallback below */ }
  for (const destination of candidates) {
    try {
      assertOwnedAllocationDestination(destination, "command receipt");
      // 431-S2-1: into the work folder only while it is still the folder recorded for it.
      if (strykerWorkFolder !== undefined && pathInside(strykerWorkFolder, destination)) checkRunFolder(strykerWorkFolder);
      // 431-S1-1: the preferred entry is in the run's work folder. A link there, dangling or not, counts as occupied,
      // and the receipt is created exclusively, so it is never written through a link the run left.
      let occupied = true;
      try {
        lstatSync(destination);
      } catch {
        occupied = false;
      }
      if (occupied) continue;
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, JSON.stringify(receipt, null, 2) + "\n", { flag: "wx" });
      return destination;
    } catch {
      // A child may have occupied the preferred entry with a link or directory. Preserve the
      // completed observation at the next fresh wrapper-owned location instead of overwriting it.
    }
  }
  const fallbackDir = mkdtempSync(temporaryPrefix("harvey-m8-command-receipt-"));
  const fallback = join(fallbackDir, "command-receipt.json");
  assertOwnedAllocationDestination(fallback, "command receipt");
  writeFileSync(fallback, JSON.stringify(receipt, null, 2) + "\n");
  return fallback;
}

interface StrykerRunResult {
  executionFailure?: string;
  dryRunFailure?: string;
  // 431-R1-2: the dry run failed inside the client-code sandbox, so it is not the client's failure to report.
  sandboxed?: boolean;
  // 431-R2-2: Stryker's logging server did not take the port Harvey held (strykerPortNotHeld).
  portNotHeld?: boolean;
  ts7Crash?: boolean;
  phases?: { testBaselineMs: number; mutationMs: number };
  instrumentedFileCount?: number;
  execution: CommandObservation;
}

/**
 * `workFolder` is the folder redirectStrykerWritesOffTree made for this run, which holds the config and is the only
 * folder Stryker writes; `protectedRoot` is the client tree being measured (the target, or a workspace root).
 */
function runStryker(cfgPath: string | undefined, cwd: string, workFolder: string, protectedRoot: string, extraArgs: readonly string[] = []): StrykerRunResult {
  originalStrykerReportPath = undefined;
  strykerWorkFolder = workFolder;
  const commandProgram = join(workFolder, STRYKER_COMMAND_FILE);
  // 247-R1-1: never incremental under the command runner (strykerCommandInGroup), so the flag is not passed on either.
  const incrementalRun = incremental && !existsSync(commandProgram);
  const strykerArgs = ["run"];
  if (cfgPath) strykerArgs.push(cfgPath);
  strykerArgs.push(...extraArgs);
  if (concurrency) strykerArgs.push("--concurrency", concurrency);
  if (incrementalRun) strykerArgs.push("--incremental");

  if (cfgPath) warnIfNotPerTest(cfgPath);

  // Prefer the target's own install over PATH — clients that ship Stryker have it in
  // node_modules/.bin, not globally.
  // 438-R5-1: --install put Stryker into the copy of the install root, and a workspace member's install (npm, Yarn) hoists
  // it to that root's node_modules, the copy's top folder, rather than the member's own.
  const localBin = join(cwd, "node_modules", ".bin", "stryker");
  const copyRootBin = copyInstall?.copy === undefined ? undefined : join(copyInstall.copy, "node_modules", ".bin", "stryker");
  let strykerBin = existsSync(localBin) ? localBin : copyRootBin !== undefined && existsSync(copyRootBin) ? copyRootBin : "stryker";
  if (strykerBin === "stryker" && args.includes("--single-workspace") && manifestsAreRegular(cwd, "@stryker-mutator/core")) {
    try {
      const manifest = createRequire(join(cwd, "package.json")).resolve("@stryker-mutator/core/package.json");
      const installed = join(dirname(manifest), "bin", "stryker.js");
      if (existsSync(installed)) strykerBin = installed;
    } catch { /* The ordinary missing-binary receipt remains the fallback. */ }
  }
  const startedAt = new Date().toISOString();
  const configuration = { path: cfgPath ?? null, contents: cfgPath && existsSync(cfgPath) ? readRegularFileText(cfgPath) : null };
  // A Stryker config that is not a JSON object keeps its raw text in the comparison identity instead of aborting the run.
  const selectionConfig = (cfgPath?.endsWith(".json") && configuration.contents ? parseJsonObject(configuration.contents) : undefined) ?? { contents: configuration.contents };
  // Output destinations are allocated outside the client tree by withOffTreeScratch; every execution option,
  // including test selection, concurrency and timeout policy, stays in the comparison identity.
  for (const key of ["tempDirName", "incrementalFile", "jsonReporter", "htmlReporter", "eventReporter"]) delete selectionConfig[key];
  const comparisonIdentity = {
    sourceSha256: sha256Text(JSON.stringify(walkRelPaths(cwd).sort().map((path) => [path, sha256Text(readOrNameUnreadable(cwd, resolve(cwd, path), () => readAnySizeRegularFileBytes(resolve(cwd, path))) ?? "unreadable")]))),
    selectionSha256: sha256Text(JSON.stringify({ config: selectionConfig, concurrency: concurrency ?? null, incremental: incrementalRun, timeout: "no-parent-timeout" })),
    toolchainSha256: sha256Text(JSON.stringify({ node: process.version, stryker: installedPackageVersion(cwd, "@stryker-mutator/core"), vitest: installedPackageVersion(cwd, "vitest"), executableSha256: existsSync(strykerBin) ? sha256Text(readFileSync(strykerBin)) : null })),
  };
  const toolchainVersions = { stryker: installedPackageVersion(cwd, "@stryker-mutator/core"), vitest: installedPackageVersion(cwd, "vitest") };
  // GitLab #2448: Stryker and the suite it runs are sandboxed. They write only into the run's work folder (the copy they
  // run from, its mutant copies, reports and incremental file) and read the measured tree and its installed packages.
  // Stryker core's logging server needs a socket (MEASURED: `listen EPERM 0.0.0.0` at LoggingServer.listen without one).
  // 431-S1-2 (operator ruling 2026-12-02): it gets one localhost port, the socket Harvey opened, inherited as fd 3 and
  // taken by STRYKER_LOGGING_PRELOAD; the whole loopback interface only with HARVEY_CLIENT_SANDBOX_LOOPBACK=1.
  const sandbox = clientSandbox();
  noteUnsandboxed(sandbox, "M8's Stryker run");
  const access = suiteReadAccess([protectedRoot, cwd]);
  let network: ClientNetwork = "none";
  let loggingGrants: Record<string, string> = {};
  const commandGrants: Record<string, string> = existsSync(commandProgram) ? { HARVEY_STRYKER_COMMAND: commandProgram } : {};
  let loggingFd: number | undefined;
  const preloadToken = randomUUID();
  checkRunFolder(workFolder);
  if (sandbox.kind === "seatbelt") {
    // GitLab #2525 (438-R1-3): a run from the install copy reads its packages there, not from the checkout's node_modules.
    const fromCopy = copyInstall?.copy !== undefined && pathInside(copyInstall.copy, cwd);
    const unreachable = packagesOutsideAccess(fromCopy ? cwd : protectedRoot, access);
    if (unreachable) throw new ClientSandboxRefusal(unreachable);
    if (strykerNetwork() === "loopback") network = "loopback";
    else {
      if (strykerLoggingSocket === undefined || "refused" in strykerLoggingSocket) throw new ClientSandboxRefusal(STRYKER_PORT_REFUSAL);
      const preload = join(workFolder, "harvey-stryker-logging-port.cjs");
      if (preload.includes("\"")) throw new ClientSandboxRefusal(STRYKER_PORT_REFUSAL);
      replaceChildFile(workFolder, preload, STRYKER_LOGGING_PRELOAD);
      const flag = `--require="${preload}"`;
      loggingGrants = { NODE_OPTIONS: [process.env.NODE_OPTIONS, flag].filter(Boolean).join(" "), HARVEY_STRYKER_PRELOAD_FLAG: flag, HARVEY_STRYKER_PRELOAD_TOKEN: preloadToken };
      network = { loopbackPort: strykerLoggingSocket.port };
      loggingFd = strykerLoggingSocket.fd;
    }
  }
  const launchBin = sandbox.kind === "seatbelt" ? findOnPath(strykerBin, process.env.PATH) : strykerBin;
  const launch = sandboxedClientRun(sandbox, { checkout: checkRunFolder(workFolder), checkoutIsRunCopy: true, network, ...access }, launchBin ?? strykerBin, strykerArgs);
  if (launchBin !== undefined) startedSuiteChild(sandbox, network);
  // Stryker exits non-zero when the mutation score is under its configured break threshold —
  // that's not a wrapper failure, the report is still written. Both streams are retained on
  // success as well as failure so the receipt digests the command's complete observation.
  // GitLab #4049: before anything Stryker wrote is read, what it left in its process group is ended (ownedRunSync).
  let child: SuiteRun;
  try {
    child = launchBin === undefined
      ? { status: null, signal: null, stdout: "", stderr: "", errorCode: "ENOENT", end: { state: "none" } }
      : ownedRunSync(launch.file, launch.args, { cwd, env: clientChildEnv(process.env, { ...suiteGrants, ...launch.env, ...loggingGrants, ...commandGrants }), suite: { socketFd: loggingFd } });
  } finally {
    launch.cleanup();
  }
  suiteRunEnded("Stryker", child.end);
  if (incrementalRun && launch.sandboxed) {
    // 431-S1-1: the run may have left a link to any file at the staged path; only a regular file in the work folder is
    // copied back to the store.
    let bytes: Buffer | undefined;
    try {
      bytes = readChildBytes(workFolder, join(workFolder, SANDBOXED_INCREMENTAL));
    } catch {
      console.error("⚠ M8: the incremental file the sandboxed Stryker run left is absent or not a regular file in its work folder, so the stored incremental file was not updated");
    }
    if (bytes) {
      const stored = incrementalFileFor(protectedRoot);
      mkdirSync(dirname(stored), { recursive: true });
      writeFileSync(stored, bytes);
    }
  }
  const { stdout, stderr, errorCode } = child;
  // GitLab #2367: the echo carries the client's test output, so every credential value this process holds is hidden
  // in it. By value only: the echo can be 64 MiB, and pattern redaction is quadratic on some long runs (GitLab #2396).
  const held = heldCredentials();
  process.stderr.write(redactConfiguredSecrets(stdout, held));
  process.stderr.write(redactConfiguredSecrets(stderr, held));
  const outcome = errorCode === "ENOBUFS"
    ? { state: "output-limit-exceeded" as const, exitCode: null, ...(typeof child.status === "number" ? { observedExitCode: child.status } : {}), signal: child.signal, errorCode }
    : errorCode === "ETIMEDOUT"
    ? { state: "timed-out" as const, exitCode: null, ...(typeof child.status === "number" ? { observedExitCode: child.status } : {}), signal: child.signal, errorCode }
    : errorCode
    ? { state: "spawn-failed" as const, exitCode: null, signal: child.signal, errorCode }
    : child.status !== null
    ? { state: "exited" as const, exitCode: child.status, signal: null }
    : child.signal
      ? { state: "signaled" as const, exitCode: null, signal: child.signal }
      : { state: "unknown-exit" as const, exitCode: null, signal: null };
  const outputCompleteness = errorCode === "ENOBUFS"
    ? stdout && !stderr
      ? { stdout: "truncated" as const, stderr: "unknown" as const }
      : stderr && !stdout
        ? { stdout: "unknown" as const, stderr: "truncated" as const }
        : { stdout: "unknown" as const, stderr: "unknown" as const }
    : undefined;
  const execution: CommandObservation = {
    invocationId: randomUUID(), executable: strykerBin, argv: strykerArgs, cwd, startedAt, finishedAt: new Date().toISOString(), outcome, stdout, stderr,
    expectedReportPath: resolve(cwd, reporterFileNameFromConfig(cfgPath) ?? "reports/mutation/mutation.json"),
    configuration,
    comparisonIdentity,
    toolchainVersions,
    ...(outputCompleteness ? { outputCompleteness } : {}),
  };
  strykerExecution = execution;
  // Retain upstream completion before pristine checks, parsing, or final export can fail.
  const retainedReceipt = join(dirname(cfgPath ?? execution.expectedReportPath), "command-receipt.json");
  const receipt = finalizeStrykerReceipt();
  const durableReceipt = persistStrykerReceipt(receipt, retainedReceipt);
  console.error(`M8 upstream execution receipt: ${durableReceipt}`);
  // 431-S1-2: the one port rule refuses any other listen, so a logging server the preload did not hold to Harvey's socket
  // stops Stryker with `listen EPERM`; M8 says so instead of calling it a failing suite. 431-R2-2: only when the preload
  // did not report holding the port; a client test refused its own server goes down the dry-run path.
  if (typeof network === "object" && strykerPortNotHeld(`${stdout}\n${stderr}`, preloadToken)) return { executionFailure: STRYKER_PORT_NOT_HELD, portNotHeld: true, execution };
  if (errorCode === "ENOENT") return { dryRunFailure: "stryker binary not found (neither node_modules/.bin/stryker in the target nor on PATH) — install @stryker-mutator/core in the target repo", execution };
  if (receipt.outcome.state !== "exited") return { executionFailure: mutationCommandFailureReason(receipt), execution };
  if (commandReceiptSucceeded(receipt)) {
    const phases = strykerPhaseDurations(stdout);
    const instrumented = instrumentedFileCount(stdout);
    return {
      ...(phases ? { phases } : {}), ...(instrumented === undefined ? {} : { instrumentedFileCount: instrumented }),
      execution,
    };
  }
  const captured = `${stdout}\n${stderr}`;
  const dryRun = detectDryRunFailure(captured, (detail) => relativizeRunPaths(detail, targetDir));
  if (dryRun.failed) {
    const phases = strykerPhaseDurations(captured);
    return { dryRunFailure: dryRun.detail, sandboxed: launch.sandboxed, ...(phases ? { phases } : {}), execution };
  }
  // #773: the reactive safety net — fires when the proactive TS7 bypass below wasn't applied
  // (non-JSON target config) or missed the incompatibility (TypeScript resolved from outside the
  // dir this tool checked). Caught by exact crash signature so this never falls through to the
  // opaque "mutation report not found" this incompatibility used to produce.
  if (detectTs7TsconfigCrash(captured)) {
    const phases = strykerPhaseDurations(captured);
    return { ts7Crash: true, ...(phases ? { phases } : {}), execution };
  }
  // A nonzero normal exit is only a candidate: report acceptance below must establish
  // the explicit break-threshold policy before any summary or score can be emitted.
  const phases = strykerPhaseDurations(captured);
  const instrumented = instrumentedFileCount(captured);
  return { ...(phases ? { phases } : {}), ...(instrumented === undefined ? {} : { instrumentedFileCount: instrumented }), execution };
}

// #819: the headline "coverage-vs-mutation-score gap" needs line coverage, which Stryker's own
// report never carries — this runs the target's OWN coverage-capable runner (vitest/jest, the same
// two #513 can scaffold Stryker for) with its json-summary reporter forced on, regardless of
// whatever reporter the target's own config names, so the output is always the one Istanbul schema
// summarizeLineCoverage reads. mocha has no built-in coverage (nyc/c8 wrapping is too client-
// specific to assume) and any undetected runner both degrade to a disclosed reason rather than a
// silently blank column — the 2026-07-23 amendment on #819.
interface LineCoverageResult {
  status: "ran" | "partial";
  byModule?: Record<string, number>;
  reason?: string;
}

function runLineCoverage(pkg: PackageJsonForTestDetection | undefined, cwd: string): LineCoverageResult {
  const runner = detectTestRunner(pkg);
  if (!runner) {
    return { status: "partial", reason: noTestRunnerReason(pkg, "detected to invoke a coverage tool for") };
  }
  if (runner.runner === "node:test") {
    return { status: "partial", reason: "node:test has no coverage report in the json-summary form Harvey reads (Node's own is experimental and has no such reporter) — line coverage was not auto-pulled" };
  }
  if (runner.runner === "mocha") {
    return { status: "partial", reason: "mocha has no built-in coverage tool (nyc/c8 wrapping is target-specific and was not auto-detected) — line coverage was not auto-pulled" };
  }

  // GitLab #2448: one folder Harvey made holds the copy (`run`) and the coverage output (`out`); it is the only folder the
  // sandboxed runner may write.
  const workDir = makeRunFolder(temporaryPrefix("harvey-line-coverage-"));
  const outDir = join(workDir, "out");
  // #1285: this rung runs the TARGET'S OWN test runner, whose writes no Stryker config option can
  // redirect — MEASURED 2026-07-28 against the pinned boxyhq clone, where `next/jest --coverage`
  // creates `.swc/plugins/<platform>/` in its cwd and the #1285 invariant caught it. So this one
  // uses #600's mechanism rather than the redirect: the runner executes in a disposable copy with
  // node_modules mirrored back in, and whatever cache it drops lands there.
  //
  // The copy root is realpath'd, and that incidentally closes a live #819 defect: coverage keys come
  // back as REAL paths, and summarizeLineCoverage relativizes them against the root it is handed —
  // so a target reached through a symlinked path (every macOS temp clone: /var → /private/var)
  // produced module keys like `../../private/var/...`, matched no module row, and left the Line-cov
  // column blank while lineCoverage.status still read "ran". MEASURED 2026-07-28 on `main` against
  // the pinned boxyhq clone: same clone, `/var/...` path → row has no lineCoverage,
  // `/private/var/...` path → row has lineCoverage 66.7.
  const runDir = join(workDir, "run");
  mkdirSync(runDir);
  mkdirSync(outDir);
  const cleanUp = () => removeRunFolder(workDir);
  // GitLab #2525: the runner --install put in the install copy, for a checkout folder with no packages of its own.
  const fromCopy = copyPackagesFor(cwd);
  if (fromCopy && "refused" in fromCopy) {
    cleanUp();
    return { status: "partial", reason: `${runner.runner} --coverage was not run: ${fromCopy.refused}` };
  }
  // GitLab #3323: at the folder's real path, the only one the sandbox opens when the target is named by a link.
  const localBin = (fromCopy ? fromCopy.modules : [join(realOrSelf(cwd), "node_modules")]).map((modules) => join(modules, ".bin", runner.runner)).find(existsSync);
  const bin = localBin ?? runner.runner;
  const runArgs =
    runner.runner === "vitest"
      ? ["run", "--coverage", "--coverage.reporter=json-summary", `--coverage.reportsDirectory=${outDir}`]
      : ["--coverage", "--coverageReporters=json-summary", `--coverageDirectory=${outDir}`];

  try {
    copySource(cwd, runDir);
    if (fromCopy) mirrorCopyPackages(fromCopy, runDir, workDir);
    else mirrorForSuite(cwd, runDir);
  } catch (err) {
    cleanUp();
    return { status: "partial", reason: `could not stage a disposable copy of the suite folder to run the coverage tool in (#1285 forbids running it in the target's own tree): ${(err as Error).message.slice(0, 200)}` };
  }

  const sandbox = clientSandbox();
  noteUnsandboxed(sandbox, "M8's line-coverage run");
  const access = withCopyPackages(suiteReadAccess([cwd]), fromCopy);
  const sandboxed = sandbox.kind === "seatbelt";
  const launchBin = sandboxed ? findOnPath(bin, process.env.PATH) : bin;
  const unreachable = !sandboxed ? undefined : launchBin === undefined ? `${runner.runner} is installed neither in the target's node_modules/.bin${copyInstall?.installed ? ", nor in the copy --install put the client's packages in," : ""} nor on PATH` : packagesOutsideAccess(cwd, access);
  let launch: ReturnType<typeof sandboxedClientRun>;
  try {
    if (unreachable) throw new ClientSandboxRefusal(unreachable);
    launch = sandboxedClientRun(sandbox, { checkout: checkRunFolder(workDir), checkoutIsRunCopy: true, network: suiteNetwork(), ...access }, launchBin ?? bin, runArgs);
    startedSuiteChild(sandbox, suiteNetwork());
    if (fromCopy) copyPackagesReadBy.add("the line-coverage run");
  } catch (error) {
    cleanUp();
    if (!(error instanceof ClientSandboxRefusal)) throw error;
    return { status: "partial", reason: `${runner.runner} --coverage was not run: ${error.message}` };
  }
  const noted = (reason: string): string => (sandboxed ? `${reason}. ${SANDBOXED_SUITE_NOTE}` : reason);
  const child = ownedRunSync(launch.file, launch.args, { cwd: runDir, env: clientChildEnv(process.env, { ...suiteGrants, ...launch.env }), suite: {} });
  launch.cleanup();
  suiteRunEnded("the line-coverage run", child.end);
  // A suite with failing tests still often writes coverage before exiting non-zero (both vitest
  // and jest do). Only a normal numeric exit can supply that measurement. A parent-interrupted
  // command may also leave a valid summary and even exit 0 from its termination handler.
  if (child.errorCode || child.signal || !Number.isInteger(child.status)) {
    cleanUp();
    return { status: "partial", reason: `${runner.runner} --coverage did not complete: error ${child.errorCode ?? "none"}, observed exit ${child.status ?? "null"}, signal ${child.signal ?? "null"}; a summary written before interruption is not accepted as line coverage` };
  }

  const summaryPath = join(outDir, "coverage-summary.json");
  if (!existsSync(summaryPath)) {
    cleanUp();
    return { status: "partial", reason: noted(`${runner.runner} --coverage produced no coverage-summary.json (is a coverage provider like @vitest/coverage-v8 installed, and does the suite pass?)`) };
  }
  try {
    // 431-S1-1: the summary is the run's output, read only as a regular file inside the run's folder.
    const coverage = JSON.parse(readChildFile(workDir, summaryPath)) as IstanbulCoverageSummary;
    // Keys are absolute paths inside the disposable copy, so that is the root they relativize
    // against — relativizing against targetDir here would leave every key an unrecognizable `../..`.
    return { status: "ran", byModule: summarizeLineCoverage(coverage, runDir) };
  } catch (err) {
    if (err instanceof RefusedTargetFileError) return { status: "partial", reason: childFileRefusal(err, `${runner.runner} --coverage's summary (coverage-summary.json)`, "was left as something other than a regular file in its run folder (a link, a FIFO or a folder), so Harvey did not read it") };
    return { status: "partial", reason: `could not parse the coverage tool's summary (coverage-summary.json): ${err instanceof SyntaxError ? "not valid JSON" : (err as Error).message.slice(0, 200)}` };
  } finally {
    cleanUp();
  }
}

function sha256Text(text: string | Buffer): string {
  return createHash("sha256").update(text).digest("hex");
}

function installedPackageVersion(root: string, packageName: string): string {
  try {
    const packagePath = join(root, "node_modules", ...packageName.split("/"), "package.json");
    const value = JSON.parse(readRegularFileText(packagePath)) as { version?: unknown };
    return typeof value.version === "string" ? value.version : "unknown";
  } catch {
    return "unknown";
  }
}

// What Stryker 9.6.1's instrumenter parses (getFormat, @stryker-mutator/instrumenter dist/src/parsers/create-parser.js).
const MUTABLE_SOURCE = /\.(?:[cm]?[jt]s|[jt]sx|vue|html?|svelte)$/i;
const ownSources = new Map<string, Set<string>>();
/** GitLab #3386: whether `rel` is a source file of `root` itself, in no node_modules folder. */
function isOwnSource(root: string, rel: string): boolean {
  let own = ownSources.get(root);
  if (own === undefined) ownSources.set(root, own = new Set(walkRelPaths(root, true).filter((path) => MUTABLE_SOURCE.test(path) && !path.split("/").includes("node_modules"))));
  return own.has(rel.split(sep).join("/"));
}

/** Re-run a suspect zero-completed survivor through native Vitest in a disposable copy. This is
 * a comparison oracle, not a reclassification as Killed: a suite-load error completed no tests,
 * so the effective report remains explicit RuntimeError/uncheckable. 260-R2-1: `declined` is why no comparison was made,
 * client-facing. */
function compareMutantWithNativeVitest(file: string, mutant: StrykerReport["files"][string]["mutants"][number], report: StrykerReport, receiptArtifactPath?: string, comparisonRoot = targetDir): NativeMutationComparison | { declined: string } {
  if (report.config?.testRunner !== "vitest") return { declined: "that comparison is made for a Vitest suite only, and Stryker's report does not name Vitest as its test runner" };
  const sourcePath = resolve(comparisonRoot, file);
  const rel = relative(comparisonRoot, sourcePath);
  // GitLab #3386: only a source of the target itself is compared; any other entry is refused before anything is staged.
  if (!isOwnSource(comparisonRoot, rel)) return { declined: "the file Stryker's report names is not one of the target's own source files" };

  // GitLab #2448: one folder Harvey made holds the mutated copy (`run`) and vitest's result (`result`); it is the only
  // folder the sandboxed vitest may write. The result stays when no retained artifact took a copy of it.
  const workDir = makeRunFolder(temporaryPrefix("harvey-native-mutant-"));
  const runDir = join(workDir, "run");
  const resultPath = join(workDir, "result", "vitest.json");
  mkdirSync(runDir);
  mkdirSync(dirname(resultPath));
  const selectedTests = (() => {
    const ids = new Set(mutant.coveredBy ?? []);
    const entries = Object.entries(report.testFiles ?? {});
    const selected = ids.size
      ? entries.filter(([, definition]) => definition.tests.some((test) => ids.has(test.id))).map(([path]) => path)
      : entries.map(([path]) => path);
    return [...new Set(selected)].sort();
  })();
  const vitestConfig = (report.config?.vitest && typeof report.config.vitest === "object")
    ? (report.config.vitest as { configFile?: unknown }).configFile
    : undefined;
  const sourceOperand = (path: string): string | undefined => {
    const absolute = resolve(comparisonRoot, path);
    const within = relative(comparisonRoot, absolute);
    return within && within !== ".." && !within.startsWith(`..${sep}`) && !isAbsolute(within) && existsSync(absolute) ? `./${within}` : undefined;
  };
  const testOperands = selectedTests.map(sourceOperand);
  const configOperand = typeof vitestConfig === "string" ? sourceOperand(vitestConfig) : undefined;
  if (testOperands.some((path) => !path) || (typeof vitestConfig === "string" && !configOperand)) {
    removeRunFolder(workDir);
    return { declined: "a test file or the Vitest configuration Stryker's report names is not a file of the target" };
  }
  const args = ["run", ...(configOperand ? ["--config", configOperand] : []), ...(testOperands as string[]), "--reporter=json", `--outputFile=${resultPath}`];
  // GitLab #2525: the vitest --install put in the install copy, for a checkout folder with no packages of its own.
  const copied = copyPackagesFor(comparisonRoot);
  const fromCopy = copied && !("refused" in copied) ? copied : undefined;
  const localBin = (fromCopy ? fromCopy.modules : [join(realOrSelf(comparisonRoot), "node_modules")]).map((modules) => join(modules, ".bin", "vitest")).find(existsSync);
  const bin = localBin ?? "vitest";
  const sandbox = clientSandbox();
  noteUnsandboxed(sandbox, "M8's native vitest comparison");
  const access = withCopyPackages(suiteReadAccess([comparisonRoot]), fromCopy);
  const launchBin = sandbox.kind === "seatbelt" ? findOnPath(bin, process.env.PATH) : bin;
  let launch: ReturnType<typeof sandboxedClientRun>;
  try {
    const unreachable = copied && "refused" in copied ? copied.refused : sandbox.kind !== "seatbelt" ? undefined : launchBin === undefined ? "vitest is installed neither in node_modules/.bin nor on PATH" : packagesOutsideAccess(comparisonRoot, access);
    if (unreachable) throw new ClientSandboxRefusal(unreachable);
    launch = sandboxedClientRun(sandbox, { checkout: checkRunFolder(workDir), checkoutIsRunCopy: true, network: suiteNetwork(), ...access }, launchBin ?? bin, args);
    startedSuiteChild(sandbox, suiteNetwork());
    if (fromCopy) copyPackagesReadBy.add("the native vitest comparison");
  } catch (error) {
    removeRunFolder(workDir);
    // The comparison is an oracle beside Stryker's own result; without it the survivor keeps Stryker's report.
    if (error instanceof ClientSandboxRefusal) return { declined: error.message };
    throw error;
  }
  const startedAt = new Date().toISOString();
  // GitLab #3400: a copy that could not be prepared is why no comparison was made; vitest is not started.
  try {
    copySource(comparisonRoot, runDir);
    if (fromCopy) mirrorCopyPackages(fromCopy, runDir, workDir);
    else mirrorForSuite(comparisonRoot, runDir);
    // 260-R2-1: the copy recreates a link between two of the target's files, so the file it leads to is the one changed.
    const staged = realPathOf(join(runDir, rel)) ?? join(runDir, rel);
    // GitLab #2521 (item 6): the source is the target's, so the bound the operator may lower for a child's files is not its.
    replaceChildFile(workDir, staged, applyReportedMutation(readChildFile(workDir, staged, CHILD_FILE_BYTE_LIMIT), mutant));
  } catch (error) {
    launch.cleanup();
    removeRunFolder(workDir);
    if (error instanceof RefusedTargetFileError) return { declined: "the copy the comparison runs in holds no file there that Harvey may change" };
    return { declined: `the copy the comparison runs in could not be prepared: ${clientFailureExcerpt((error as Error).message, 600, [comparisonRoot, targetDir])}` };
  }
  const { status: exitCode, signal, errorCode, stdout, stderr, end } = ownedRunSync(launch.file, launch.args, { cwd: runDir, env: clientChildEnv(process.env, { ...suiteGrants, ...launch.env }), suite: {} });
  launch.cleanup();
  suiteRunEnded("the native vitest comparison", end);
  let completedTests = 0;
  const suiteErrors: string[] = [];
  // 431-S1-1: vitest's result is the run's output in a folder the run could write, so it is read once, only as a
  // regular file inside that folder, and the receipt binds a copy Harvey owns, never the run's path.
  let resultPresent = true;
  try {
    lstatSync(resultPath);
  } catch {
    resultPresent = false;
  }
  let resultBytes: Buffer | undefined;
  if (resultPresent) {
    try {
      resultBytes = readChildBytes(workDir, resultPath);
    } catch (error) {
      if (!(error instanceof RefusedTargetFileError)) throw error;
      suiteErrors.push(childFileRefusal(error, "native Vitest's result", "was left as something other than a regular file in its run folder (a link, a FIFO or a folder), so Harvey did not read it"));
    }
  }
  if (resultBytes) {
    try {
      const result = JSON.parse(resultBytes.toString("utf8")) as {
        numPassedTests?: number; numFailedTests?: number;
        testResults?: { message?: string; assertionResults?: { status?: string; failureMessages?: string[] }[] }[];
      };
      completedTests = Number(result.numPassedTests ?? 0) + Number(result.numFailedTests ?? 0);
      for (const testFile of result.testResults ?? []) {
        if (testFile.message?.trim()) suiteErrors.push(safeNativeDiagnostic(testFile.message.trim()));
        for (const assertion of testFile.assertionResults ?? []) for (const message of assertion.failureMessages ?? []) if (message.trim()) suiteErrors.push(safeNativeDiagnostic(message.trim()));
      }
    } catch (error) {
      suiteErrors.push(safeNativeDiagnostic(`native Vitest result could not be parsed: ${error instanceof SyntaxError ? "not valid JSON" : (error as Error).message}`));
    }
  }
  if (!suiteErrors.length && exitCode !== 0) {
    const diagnostic = `${stdout}\n${stderr}`.split("\n").map((line) => line.trim()).find((line) => /(?:Error|Failed Suites|failed to load)/i.test(line));
    suiteErrors.push(safeNativeDiagnostic(diagnostic ?? "native Vitest exited before completing a test and emitted no structured suite error"));
  }
  const finishedAt = new Date().toISOString();
  const artifact = receiptArtifactPath ?? join(mkdtempSync(temporaryPrefix("harvey-native-mutant-result-")), "vitest.json");
  if (resultBytes) {
    mkdirSync(dirname(artifact), { recursive: true });
    writeFileSync(artifact, resultBytes);
  }
  const outcome = errorCode === "ENOBUFS"
    ? { state: "output-limit-exceeded" as const, exitCode: null, ...(typeof exitCode === "number" ? { observedExitCode: exitCode } : {}), signal, errorCode }
    : errorCode === "ETIMEDOUT"
    ? { state: "timed-out" as const, exitCode: null, ...(typeof exitCode === "number" ? { observedExitCode: exitCode } : {}), signal, errorCode }
    : errorCode
    ? { state: "spawn-failed" as const, exitCode: null, signal, errorCode }
    : exitCode !== null
    ? { state: "exited" as const, exitCode, signal: null }
    : signal
      ? { state: "signaled" as const, exitCode: null, signal }
      : { state: "unknown-exit" as const, exitCode: null, signal: null, ...(errorCode ? { errorCode } : {}) };
  const receipt = createCommandExecutionReceipt({
    invocationId: randomUUID(),
    command: { executable: bin, argv: args, cwd: runDir },
    target: { identity: `${file}:${mutant.id}`, value: { file, mutantId: mutant.id, replacement: mutant.replacement } },
    toolchain: [{ name: "vitest", version: fromCopy ? copyPackageVersion(fromCopy.modules, "vitest") : installedPackageVersion(comparisonRoot, "vitest") }],
    configuration: { identity: "stryker-effective-vitest-config", value: { stryker: report.config ?? {}, selectedTests } },
    startedAt,
    finishedAt,
    outcome,
    stdout,
    stderr,
    ...(errorCode === "ENOBUFS" ? {
      outputCompleteness: stdout && !stderr
        ? { stdout: "truncated" as const, stderr: "unknown" as const }
        : stderr && !stdout
          ? { stdout: "unknown" as const, stderr: "truncated" as const }
          : { stdout: "unknown" as const, stderr: "unknown" as const },
    } : {}),
    artifacts: [{ role: "report", path: artifact }],
    measurements: {
      completedTests,
      testsDiscovered: Object.values(report.testFiles ?? {}).reduce((count, testFile) => count + testFile.tests.length, 0),
      suiteLoadErrors: suiteErrors.length,
    },
  });
  removeRunFolder(workDir);
  return { command: ["vitest", ...args], selectedTests, exitCode, signal, completedTests, suiteErrors: [...new Set(suiteErrors)], stdoutSha256: sha256Text(stdout), stderrSha256: sha256Text(stderr), receipt };
}

const VITEST_CONFIG_NAMES = ["vitest.config", "vite.config"].flatMap((name) => [".ts", ".mts", ".cts", ".js", ".mjs", ".cjs"].map((extension) => `${name}${extension}`));

// Where Vitest 3 looks for a workspace file, in the folder of the configuration it was given.
const VITEST_WORKSPACE_NAMES = ["vitest.workspace", "vitest.projects"].flatMap((name) => [".ts", ".js", ".mjs", ".cjs", ".mts", ".cts", ".json"].map((extension) => `${name}${extension}`));

/** A test file Stryker's report does not name, and the client's own setting that leaves it out, when one was found. */
interface OmittedTestFile { file: string; setBy?: string }

/**
 * GitLab #4289: the test files the checkout's own Vitest loads a test from (those related to the mutated files, unless
 * Stryker's configuration turns `related` off) that Stryker's report does not name, checkout-relative; Stryker drops a test
 * file it fails to load, without an error. `notes` says what could not be compared, and `declined` why nothing was.
 * `vitest list` loads the client's configuration and test files and runs no test. What they write while loading must not
 * land in the checkout, so it runs in a copy of the whole checkout but node_modules, which is mirrored, and Git's own
 * folder; not Stryker's copy, which leaves out what its configuration ignores, nor the inventory's, which leaves out build
 * output. The checkout is asserted pristine after each run of it.
 */
function testFilesStrykerOmitted(root: string, runCwd: string, report: StrykerReport): { missing: OmittedTestFile[]; notes: string[] } | { declined: string } {
  const options = (report.config?.vitest ?? {}) as { configFile?: unknown; dir?: unknown; related?: unknown };
  /** A path the configuration or the report names, relative to the checkout; undefined when it leads outside. */
  const within = (path: string): string | undefined => {
    const base = [runCwd, realOrSelf(runCwd), root, realOrSelf(root)].find((folder) => isAbsolute(path) && pathInside(folder, path));
    const rel = base === undefined ? (isAbsolute(path) ? undefined : posix.normalize(path.split(sep).join("/"))) : relative(base, path).split(sep).join("/");
    return rel === undefined || rel === ".." || rel.startsWith("../") ? undefined : rel;
  };
  const configured = typeof options.configFile === "string" ? options.configFile : VITEST_CONFIG_NAMES.find((name) => existsSync(join(root, name)));
  const named = configured === undefined ? undefined : within(configured);
  if (configured !== undefined && named === undefined) return { declined: "the Vitest configuration Stryker names lies outside the checkout" };
  const copied = copyPackagesFor(root);
  if (copied && "refused" in copied) return { declined: copied.refused };
  let bin: string;
  // Vitest 4 takes no workspace file: it ignores one left in a tree and refuses the option that names it.
  let major: number;
  try {
    const from = copied ? dirname(copied.modules[0]!) : realOrSelf(root);
    const manifest = createRequire(join(from, "package.json")).resolve("vitest/package.json");
    bin = join(dirname(manifest), "vitest.mjs");
    major = Number.parseInt(String(parseJsonObject(readRegularFileText(manifest))?.version), 10);
  } catch {
    return { declined: "no installed Vitest was found from the checkout" };
  }
  const pristine = snapshotPristine(root, loadSourceFiles(root), [...protectedInputPaths]);
  let workDir: string | undefined;
  /** A temporary disk that runs out under the copy costs the comparison and keeps the run. */
  const unprepared = (error: unknown): { declined: string } => ({
    declined: error instanceof ClientSandboxRefusal || error instanceof SourceCopyError ? error.message
      // The system's own message holds this machine's paths, so only its code is said.
      : `Harvey could not prepare a copy of the checkout to list its test files in (${(error as NodeJS.ErrnoException).code ?? (error as Error).name})`,
  });
  try {
    let copy: string;
    let config: string;
    const leftOut = new Set<string>();
    try {
      workDir = makeRunFolder(temporaryPrefix("harvey-test-list-"));
      const runDir = join(workDir, "run");
      mkdirSync(runDir);
      copyFilteredSourceTree(root, runDir, (path) => !path.split("/").some((part) => part === "node_modules" || part === ".git"), undefined,
        (path, unreachable, bytes) => { leftOut.add(bytes ? spelledPath(path, bytes) : path); recordUnreadable(root, join(root, path), path.endsWith("/"), unreachable, bytes); },
        (path) => { leftOut.add(path); }, (path, reason) => { leftOut.add(path); recordWide(root, path, reason); }, undefined,
        (path) => { if (existsSync(join(root, path))) leftOut.add(path); });
      if (copied) mirrorCopyPackages(copied, runDir, workDir);
      else for (const link of mirrorForSuite(root, runDir)) leftOut.add(link);
      // As Stryker's copy has them (stageStrykerSource): a tsconfig chain that leaves the checkout would resolve against the
      // copy's own folder.
      for (const { path, text } of tsconfigChainRewrites(root)) {
        const rel = relative(root, path);
        if (rel.split(sep)[0] !== ".." && !isAbsolute(rel) && !rel.split(sep).includes("node_modules")) writeInCopy(runDir, join(runDir, rel), text);
      }
      copy = realpathSync.native(runDir);
      const dir = typeof options.dir === "string" ? within(options.dir) : undefined;
      const related = options.related === false ? undefined : Object.keys(report.files).flatMap((file) => { const rel = within(file); return rel === undefined ? [] : [resolve(copy, rel)]; });
      // The wrapper is outside the folder Vitest would search for a workspace file, so the client's is named to it.
      const workspace = major < 4 ? VITEST_WORKSPACE_NAMES.map((name) => join(named === undefined ? copy : dirname(join(copy, named)), name)).find(existsSync) : undefined;
      config = join(workDir, "harvey.vitest.config.mts");
      writeFileSync(config, `${named === undefined ? "const original = {};" : `import original from ${JSON.stringify(join(copy, named))};`}
import { resolve } from "node:path";
export default async (env) => {
  const config = await (typeof original === "function" ? original(env) : original);
  const root = config.root === undefined ? ${JSON.stringify(copy)} : resolve(${JSON.stringify(copy)}, config.root);
  const dir = ${JSON.stringify(dir === undefined ? null : resolve(copy, dir))} ?? config.test?.dir;
  const workspace = config.test?.projects === undefined && config.test?.workspace === undefined ? ${JSON.stringify(workspace ?? null)} : null;
  return { ...config, root, test: { ...config.test, ...(dir === undefined ? {} : { dir }), ...(workspace === null ? {} : { workspace }), ...${JSON.stringify(related ? { related } : {})}, passWithNoTests: true, typecheck: { enabled: false } } };
};
`);
    } catch (error) {
      return unprepared(error);
    }
    const folder = workDir;
    const sandbox = clientSandbox();
    noteUnsandboxed(sandbox, "M8's test file listing");
    const access = withCopyPackages(suiteReadAccess([root]), copied);
    const unreachable = sandbox.kind !== "seatbelt" ? undefined : packagesOutsideAccess(root, access);
    if (unreachable) return { declined: unreachable };
    /** The test files one `vitest list` names: those in the copy by their path in the checkout, and how many are not. */
    const list = (name: string, extra: Record<string, string>): { files: Set<string>; outside: number } | { declined: string } => {
      const listing = join(folder, name);
      const launch = sandboxedClientRun(sandbox, { checkout: checkRunFolder(folder), checkoutIsRunCopy: true, network: suiteNetwork(), ...access }, process.execPath, [bin, "list", "--config", config, `--json=${listing}`]);
      startedSuiteChild(sandbox, suiteNetwork());
      const run = ownedRunSync(launch.file, launch.args, { cwd: copy, env: clientChildEnv(process.env, { ...suiteGrants, ...extra, ...launch.env }), suite: {}, timeoutMs: toolDeadlineMs(10 * 60) });
      launch.cleanup();
      suiteRunEnded("M8's test file listing", run.end);
      assertTreePristine(pristine, "#1285");
      const failure = runFailure(run);
      if (failure !== undefined) {
        const message = errorMessageLine(`${run.stderr}\n${run.stdout}`, [copy, folder, root, targetDir]);
        return { declined: `\`vitest list\` in a copy of the checkout ${failure}${message === undefined ? "; its output is not quoted" : `: ${message}`}` };
      }
      if (!existsSync(listing)) return { declined: "Vitest wrote no list" };
      const text = readChildFile(folder, listing);
      let rows: unknown;
      try {
        rows = JSON.parse(text);
      } catch {
        return { declined: "the list Vitest wrote is not valid JSON" };
      }
      if (!Array.isArray(rows)) return { declined: "what Vitest wrote is not a list" };
      const files = new Set<string>();
      const outside = new Set<string>();
      for (const row of rows as ({ file?: unknown } | null)[]) {
        if (typeof row?.file !== "string") continue;
        // The client's code wrote this path: one that is not a file inside the copy is counted and never printed.
        const path = resolve(copy, row.file);
        if (pathInside(copy, path) && pathInside(copy, realOrSelf(path))) files.add(relative(copy, path).split(sep).join("/"));
        else outside.add(path);
      }
      return { files, outside: outside.size };
    };
    const listed = list("tests.json", {});
    if ("declined" in listed) return listed;
    const observed = new Set(Object.keys(report.testFiles ?? {}).flatMap((file) => within(file) ?? []));
    const notes = [
      ...(listed.outside ? [`${listed.outside} test file(s) Vitest lists lie outside the checkout and were not compared with Stryker's report.`] : []),
      ...(leftOut.size ? [`Harvey's copy of the checkout for that comparison left out ${leftOut.size} file(s), folder(s) or link(s), so a test file that needs one of them may not be noticed.`] : []),
    ];
    if (![...listed.files].some((file) => observed.has(file))) return { declined: "`vitest list` named none of the test files Stryker reports" };
    const missing = [...listed.files].filter((file) => !observed.has(file)).sort();
    if (missing.length === 0) return { missing: [], notes };
    // GitLab #4289: a file the client's own configuration leaves out of a Stryker run is not one Stryker failed to load.
    const ignoring = (patterns: unknown): ((file: string) => boolean) => {
      const include = strykerProjectInclude(root, { ignorePatterns: patterns });
      return (file) => file.split("/").every((_, at, parts) => include(parts.slice(0, at + 1).join("/")));
    };
    const [kept, copiedAnyway] = [ignoring(report.config?.ignorePatterns), ignoring([])];
    const testFiles = Array.isArray(report.config?.testFiles) ? report.config.testFiles.filter((entry): entry is string => typeof entry === "string") : [];
    const asWorker = list("worker-tests.json", { STRYKER_MUTATOR_WORKER: "0" });
    const setBy = (file: string): string | undefined => {
      if (copiedAnyway(file) && !kept(file)) return "Stryker's `ignorePatterns` option leaves it out of the copy Stryker runs";
      if (testFiles.length && !testFiles.some((pattern) => posix.normalize(pattern) === file || posix.matchesGlob(file, posix.normalize(pattern)))) return "Stryker's `testFiles` option does not name it";
      if (!("declined" in asWorker) && !asWorker.files.has(file)) return "the Vitest configuration does not list it when `STRYKER_MUTATOR_WORKER` is set, as it is in a Stryker run";
      return undefined;
    };
    return { missing: missing.map((file) => ({ file, setBy: setBy(file) })), notes };
  } catch (error) {
    if (error instanceof ClientSandboxRefusal || error instanceof SourceCopyError) return { declined: error.message };
    if (error instanceof RefusedTargetFileError) return { declined: "the list Vitest wrote was not a regular file Harvey may read" };
    throw error;
  } finally {
    if (workDir !== undefined) removeRunFolder(workDir);
  }
}

/**
 * The first error message line of a child's output, rewritten like every quoted child text. No stack frame or code line is
 * quoted: Vitest prints a frame in an installed package as parent steps down to the operator's own folders. Undefined when
 * there is no such line, or what is left of it still holds a path that leads out of a known folder.
 */
function errorMessageLine(output: string, folders: readonly string[]): string | undefined {
  const line = stripVTControlCharacters(output).split("\n").find((text) => /Error\b[^:]*:/.test(text))?.trim().slice(0, 2000);
  if (line === undefined) return undefined;
  const whole = clientFailureExcerpt(line, 2000, folders);
  // A parent step, a home-relative path, or a `/` that begins a path rather than continues a name or a placeholder.
  return /\.\.[\\/]|[\\/]\.\.|~[\\/]|(?<![\w.>*@-])[\\/][^\s'"]/.test(whole) ? undefined : clientFailureExcerpt(line, 300, folders);
}

/** GitLab #4289: why no score is given, naming each dropped file under what the configuration was found to say about it. */
function omittedTestFilesReason(missing: readonly OmittedTestFile[]): string {
  const groups = [...new Set(missing.map((entry) => entry.setBy))].map((setBy) => {
    const names = encodedNames(missing.filter((entry) => entry.setBy === setBy).map((entry) => entry.file));
    return setBy === undefined
      ? `No setting Harvey reads leaves out ${names}; Stryker drops a test file it cannot load without an error.`
      : `The client's own configuration leaves out ${names}: ${setBy}.`;
  });
  return `Stryker's report names no test from ${missing.length} test file(s) that the checkout's own suite loads tests from. ${groups.join(" ")} No mutation score was measured and no M8 finding comes from this run. Provenance: MEASURED, \`vitest list\` in a copy of the checkout and Stryker's report. Falsifier: rerun M8; a run whose report names every test file the checkout loads is scored`;
}

const defaultConfigPath = STRYKER_CONFIG_NAMES.map((f) => join(targetDir, f)).find(existsSync);
let effectiveConfigPath = configPath ? resolve(configPath) : defaultConfigPath;
registerProtectedInput(defaultConfigPath);
registerProtectedInput(effectiveConfigPath);

// !431 fix round 2 (item 5): the dry run's own words go into the client's record, so they pass the same step as the other
// reasons that quote a child (relativizeRunPaths): the target, Harvey's checkout and temporary folders are named
// relatively, never as this machine's absolute paths.
const dryRunDetail = (detail: string): string => relativizeRunPaths(detail, targetDir);

/** GitLab #4290 (623-R1-1): why a dry run that failed in the staged copy is not confirmed for a config that sets `inPlace`. */
function inPlaceDryRunReason(staged: string): string {
  return `Mutation testing was not assessed: Stryker's initial dry run failed in the copy of the checkout Harvey staged for it (first failure: ${staged}). Your Stryker configuration sets inPlace, so Harvey could not confirm the failure without writing into the checkout: run in place, Stryker rewrites your files, and run from a copy it can leave out files your suite reads. No finding is reported against the suite. Provenance: MEASURED, the staged dry run's own output. Falsifier: in a disposable copy of the checkout, run your own Stryker with --dryRunOnly and your configuration; if it passes there, the failure came from Harvey's copy.`;
}

// 431-R2-1: M8's reason when Stryker's dry run failed in the copy Harvey staged and the confirming run in the checkout
// itself did not fail the same way (`unconfirmed` says how it ended instead, when it did not pass).
// 431-R3-1: said as observed, with no cause: a suite that fails now and then can pass its second run by chance.
function stagedDryRunReason(staged: string, unconfirmed: string | undefined): string {
  const there = unconfirmed === undefined
    ? "did not fail when Harvey ran it again in the checkout itself"
    : `the rerun in the checkout itself did not complete (${unconfirmed})`;
  return `Mutation testing was not assessed: Stryker's initial dry run failed in the copy of the checkout Harvey staged for it (first failure: ${staged}), and ${there}. Harvey does not tell a failure its copy caused from one a suite that fails intermittently has, so no finding is reported against the suite. Provenance: MEASURED, both dry runs' own output. Falsifier: rerun M8; a dry run that passes in the staged copy is assessed, and one that fails in both is reported as a finding against the suite`;
}

/**
 * GitLab #2521 (item 2): what the cache folders Vite and Vitest keep beside the nearest node_modules (`.vite`, `.vite-temp`)
 * hold in `dir`'s own node_modules: each entry's path there and size, links not followed. The #1285 check of the checkout
 * leaves node_modules out, and the confirming dry run in the checkout itself (431-R2-1) runs Vite there, with no sandbox on a
 * host that has none.
 */
function viteCaches(dir: string): Set<string> {
  const modules = join(dir, "node_modules");
  const found = new Set<string>();
  const walk = (folder: string, depth: number): void => {
    let entries: ReturnType<typeof readEntriesLstatSafe> = [];
    try {
      entries = readEntriesLstatSafe(folder);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (folder === modules && !entry.name.startsWith(".vite")) continue;
      found.add(`${relative(modules, entry.path).split(sep).join("/")}:${entry.isDirectory ? "folder" : entry.size}`);
      if (entry.isDirectory && !entry.isSymbolicLink && depth < 8) walk(entry.path, depth + 1);
    }
  };
  walk(modules, 0);
  return found;
}

/** GitLab #2521 (item 2): the record's sentence when the confirming dry run wrote into the checkout's node_modules caches. */
function viteCacheWrites(before: Set<string>, dir: string): string {
  const written = [...viteCaches(dir)].filter((entry) => !before.has(entry)).map((entry) => entry.slice(0, entry.lastIndexOf(":")));
  if (written.length === 0) return "";
  return ` The rerun in the checkout itself also wrote into the checkout's node_modules (${projectPaths(written.slice(0, 5)).join(", ")}${written.length > 5 ? `, and ${written.length - 5} more` : ""}), where Vite and Vitest keep their caches; Harvey's check that the checkout is unchanged leaves node_modules out, so those writes stay in the checkout.`;
}

/**
 * GitLab #2521 (item 4): Stryker ran from a copy Harvey staged with the file rules of its own Stryker; when the client's
 * installed Stryker is another version, whose rules may select other files, the record says which two.
 */
function stagedRulesNote(): string {
  const rules = strykerRulesVersion();
  const client = strykerExecution?.toolchainVersions.stryker ?? "unknown";
  return client === rules ? "" : ` Harvey staged the copy Stryker ran from with the file-selection rules of Stryker ${rules}, the version Harvey ships; the client's installed Stryker is ${client}, and a version whose rules differ could have read a file the copy left out, or left out one it holds.`;
}

// 431-R2-3: M8 not assessed for a reason the client-code sandbox caused, flagged (sandboxNotAssessedModuleRecord) so the
// readers of the record lead with it rather than with the failed receipt's generic text.
function sandboxExit(note: string): never {
  emitAndExit({ moduleRecord: sandboxNotAssessedModuleRecord(note) }, `✗ M8 mutation tier was not assessed: ${note}`);
}

// `folderLink` (a folder link, or a link the copy would leave out) is what a workspace run reads from its nested command: the parent matches no client pattern itself.
// A flag, not the names: a tree can hold more link names than a record, or the parent's report, can carry.
function degradeExit(reason: string, folderLink = false): never {
  emitAndExit(
    { moduleRecord: { ...mutationNotRunModuleRecord(reason), ...(folderLink ? { folderLink } : {}) } },
    `✗ M8 mutation tier did not run: ${reason}\nM8 coverage: partial (degraded ladder rung, #513) — emitting the machine-readable verdict instead.`,
  );
}

// #773: proactive TS7 fix — applied right before the real Stryker invocation, so it covers all
// three ways a config path reaches this point (the target's own default config, --config, or the
// #513 scaffold). Returns the ORIGINAL path unchanged when TS7 isn't detected. When it is, a JSON
// config gets a patched COPY (never rewrites the target's own file); a non-JSON config can't be
// safely rewritten without executing arbitrary code from the target, so that degrades immediately
// instead of guaranteeing a crash a few lines later.
function applyTs7BypassIfNeeded(cfgPath: string | undefined, cwd: string): string | undefined {
  const tsVersion = readStrykerTypeScriptVersion(cwd);
  if (!cfgPath || !isIncompatibleTypeScript7(tsVersion)) return cfgPath;
  const incompatibility = `the target's installed TypeScript is v${tsVersion} — Stryker's core sandbox tsconfig preprocessor (ts.parseConfigFileTextToJson) requires the classic TypeScript compiler API, which TypeScript 7's native/Go rewrite no longer exports (#773); this is a known Stryker/TS7 tooling incompatibility, not a defect in the target`;
  if (!cfgPath.endsWith(".json")) {
    degradeExit(`${incompatibility}, and the Stryker config at ${machinePath(cfgPath!)} is not JSON so Harvey cannot safely patch it to bypass the incompatibility`);
  }
  let cfg: Record<string, unknown>;
  try {
    cfg = JSON.parse(readRegularFileText(cfgPath)) as Record<string, unknown>;
  } catch (err) {
    degradeExit(`${incompatibility}, and ${machinePath(cfgPath!)} could not be read to patch around it (${err instanceof SyntaxError ? "not valid JSON" : (err as Error).message.slice(0, 200)})`);
  }
  const bypassDir = mkdtempSync(temporaryPrefix("harvey-stryker-ts7-bypass-"));
  const bypassPath = join(bypassDir, "stryker.ts7-bypass.config.json");
  writeFileSync(bypassPath, JSON.stringify(withTs7TsconfigBypass(cfg), null, 2) + "\n");
  console.error(`#773: target TypeScript is v${tsVersion} — patched a copy of the Stryker config at ${bypassPath} so Stryker's tsconfig preprocessor no-ops instead of crashing on TS7's restructured compiler API`);
  return bypassPath;
}

// #513: no Stryker config anywhere — scaffold one for the target's detected test runner instead of
// requiring the client to have Stryker set up. The config goes to an off-tree temp dir; the
// packages, when missing, are installed --no-save ONLY under --install: an implicit `npm install`
// runs the packages' lifecycle scripts inside a client repo mid-audit, which needs operator
// consent, not a default (decision recorded on the issue). Without --install and without the
// packages, the ladder degrades loudly with the exact command to unlock the rung.
let scaffolded: { runner: string } | undefined;
if (!reportPath && !effectiveConfigPath) {
  const runner = detectTestRunner(readTargetPackageJson());
  if (!runner) {
    degradeExit(`target has no Stryker config and ${noTestRunnerReason(readTargetPackageJson(), "to scaffold one for")}`);
  }
  const missingPkgs = strykerPackages(runner).filter((p) => !existsSync(join(targetDir, "node_modules", ...p.split("/"))));
  // #1284/#1268: the package manager the target's lockfile implies, not a hardcoded npm — a
  // pnpm-workspace target's `npm install --no-save` here resolved only root packages (or, for a
  // pnpm-catalog dependency, failed outright with EUNSUPPORTEDPROTOCOL). GitLab #2530: the lockfile is its install
  // root's (installRoot: the workspace root that governs a member), since a member's own folder holds none and read as npm.
  let managerRoot = realOrSelf(targetDir);
  let managerRootProblem: string | undefined;
  try {
    managerRoot = installRoot(targetDir, { target: targetDir, checkoutRoot });
  } catch (error) {
    if (!(error instanceof InstallCopyError)) throw error;
    managerRootProblem = error.message;
  }
  const targetPm = detectPackageManager(managerRoot);
  // GitLab #2530: a member's install that fails says which manager ran it and where that choice came from.
  const managerNote = managerRoot === realOrSelf(targetDir) ? undefined : `M8 installs a workspace member with its workspace's own package manager, here ${targetPm}, which the lockfile of the workspace root that governs the target names`;
  if (missingPkgs.length && !install) {
    // 451-R1-1: with the install root not settled (a member whose workspace root lies above the named target), the
    // target folder's own lockfile would name the wrong manager, so no command is named; installRoot's reason names
    // --checkout-root.
    if (managerRootProblem) degradeExit(`the target has a ${runner.runner} suite but no Stryker install (${missingPkgs.join(", ")} missing), and the package manager of its install root is not settled, so no install command is named: ${managerRootProblem}`);
    const { bin, args } = installExtraCommand(targetPm, missingPkgs);
    degradeExit(`the target has a ${runner.runner} suite but no Stryker install (${missingPkgs.join(", ")} missing) — re-run with --install to provision them into the target via \`${bin} ${args.join(" ")}\` and score mutation with a scaffolded config`);
  }
  if (missingPkgs.length && clientSandbox().kind !== "none") {
    const { bin, args } = installExtraCommand(targetPm, missingPkgs);
    copyInstall = { bin, args, packages: missingPkgs, ...(managerNote ? { managerNote } : {}) };
    console.error(`GitLab #2449: ${missingPkgs.join(" + ")} will be installed into the copy of the target's install root Harvey stages for Stryker, inside the client-code sandbox (${bin} ${args.join(" ")}); the target itself is not written`);
  } else if (missingPkgs.length) {
    // GitLab #2530: in place too, the install runs with the install root's manager, and only when that root is settled; a
    // member's install also writes its workspace root's lockfile, which is restored with the member's manifest.
    if (managerRootProblem) degradeExit(`${missingPkgs.join(" + ")} could not be installed into the target with the package manager of its install root: ${managerRootProblem}`);
    const { bin, args } = installExtraCommand(targetPm, missingPkgs);
    console.error(`#513/#1284: installing ${missingPkgs.join(" + ")} into the target (${bin} ${args.join(" ")})...`);
    try {
      withRestoredManifest([managerRoot, targetDir], targetPm, () => installInPlace(bin, args, targetDir));
    } catch (err) {
      degradeExit(`could not install ${missingPkgs.join(" + ")} into the target (${bin} ${args.join(" ")} failed: ${(err as Error).message.slice(0, 200)})${managerNote ? `. ${managerNote}` : ""}`);
    }
  }
  const cfg = scaffoldStrykerConfig(runner.runner, SCAFFOLD_SOURCE_DIRS.filter((d) => existsSync(join(targetDir, d))));
  const scaffoldDir = mkdtempSync(temporaryPrefix("harvey-stryker-scaffold-"));
  effectiveConfigPath = join(scaffoldDir, "stryker.config.json");
  writeFileSync(effectiveConfigPath, JSON.stringify(cfg, null, 2) + "\n");
  scaffolded = { runner: runner.runner };
  console.error(`#513: scaffolded minimal Stryker config for ${runner.runner} at ${effectiveConfigPath} (mutate: ${JSON.stringify(cfg.mutate ?? "stryker defaults")})`);
}

// #1285: where THIS run's Stryker writes were redirected to — undefined when --report replayed a
// prior run's report instead of invoking Stryker. Carried into the artifact so a client report
// reader sees the guarantee (and where the scratch went) without grepping stderr.
let strykerScratchUsed: string | undefined;
// Held past the Stryker step so the SAME snapshot can be re-checked once everything this CLI runs
// against the target — Stryker, then #819's line-coverage pass, which invokes the target's own
// runner in its own tree — has finished.
let pristine: PristineSnapshot | undefined;
let strykerPhases: { testBaselineMs: number; mutationMs: number } | undefined;
let strykerInstrumentedFileCount: number | undefined;
let mutationInvocationRoot: string | undefined;

let resolvedReportPath: string;
if (reportPath) {
  resolvedReportPath = resolve(reportPath);
} else {
  // #1285: Stryker still runs with cwd: targetDir — the target's own suite has to run from its own
  // tree — but a patched COPY of the config points tempDirName, jsonReporter.fileName and
  // incrementalFile at an off-tree scratch dir first, and the invariant below proves the checkout
  // came through untouched rather than asserting it.
  // #773's bypass runs FIRST so a TS7 target with a non-JSON config still degrades naming the
  // incompatibility (the more specific diagnosis) rather than the redirect's; the redirect then
  // patches whichever config that step settled on.
  const strykerConfigPath = applyTs7BypassIfNeeded(effectiveConfigPath, targetDir);
  const redirect = redirectStrykerWritesOffTree(strykerConfigPath, "target", targetDir);
  if ("blocked" in redirect) degradeExit(redirect.blocked);
  strykerScratchUsed = redirect.scratchRoot;
  // GitLab #2448 (431-R1-1): Stryker runs from a disposable copy of the target inside its work folder, with every
  // node_modules folder mirrored and a tsconfig chain that leaves the target rewritten (#773); see stageStrykerSource.
  let runCwd: string;
  try {
    runCwd = stageStrykerSource(targetDir, redirect.scratchRoot, strykerConfigPath, { target: targetDir, checkoutRoot });
  } catch (error) {
    if (error instanceof InstallCopyError) sandboxExit(`Mutation testing was not assessed: ${error.message}. ${INSTALL_SANDBOX_NOTE}`);
    if (error instanceof SourceCopyError) degradeExit(error.message, error instanceof LinkError);
    throw error;
  }
  mutationInvocationRoot = runCwd;
  console.error(`M8: invoking Stryker against ${targetDir} (#1285) — its mutant sandboxes, HTML/JSON reports and incremental file are redirected to ${redirect.scratchRoot}, outside the target tree; Stryker runs from a copy of ${targetDir} Harvey staged, and a check after the run fails it if ${targetDir} changed (node_modules and .git are not compared).`);
  // The target-owned config is executable input even though it is not product source. Preserve
  // its bytes explicitly as part of the declared invocation inputs.
  pristine = snapshotPristine(targetDir, loadSourceFiles(targetDir), [...protectedInputPaths]);
  if (copyInstall) {
    const installed = installIntoStrykerCopy(runCwd, redirect.scratchRoot, copyInstall, copyInstall.aboveTarget === undefined ? "target" : `workspace root ${copyInstall.aboveTarget} from the target`);
    assertTreePristine(pristine, "#1285");
    if (installed) sandboxExit(installed);
    copyInstall.installed = true;
    // 438-R1-3: the TypeScript Stryker loads is the one the install put in the copy, so #773's check reads it there; the
    // check before the install read the checkout, which may hold none. The config here is always the scaffolded JSON.
    const installedTs = readStrykerTypeScriptVersion(runCwd);
    if (strykerConfigPath === effectiveConfigPath && isIncompatibleTypeScript7(installedTs)) {
      console.error(`#773: the copy's TypeScript is v${installedTs} — patched Stryker's redirected config so its tsconfig preprocessor no-ops instead of crashing on TS7's restructured compiler API`);
      bypassTs7InRedirectedConfig(redirect.cfgPath);
    }
  }
  let run: StrykerRunResult;
  try {
    run = runStryker(redirect.cfgPath, runCwd, redirect.scratchRoot, targetDir);
  } catch (error) {
    if (!(error instanceof ClientSandboxRefusal)) throw error;
    assertTreePristine(pristine, "#1285");
    sandboxExit(error.message);
  }
  strykerExecution = run.execution;
  strykerPhases = run.phases;
  strykerInstrumentedFileCount = run.instrumentedFileCount;
  // Before the degrade branches, not after: a crashed or dry-run-failed Stryker is exactly when a
  // half-written sandbox would be left behind, so that exit must not skip the check.
  assertTreePristine(pristine, "#1285");
  if (run.executionFailure && run.portNotHeld) sandboxExit(run.executionFailure);
  if (run.executionFailure) degradeExit(run.executionFailure);
  // 431-R1-2: a dry run that failed inside the client-code sandbox may have failed because of the sandbox, so it is not
  // reported as the client's M8-03; M8 records that mutation testing was not assessed, and why.
  if (run.dryRunFailure !== undefined && run.sandboxed) {
    emitAndExit({ moduleRecord: sandboxedDryRunModuleRecord(dryRunDetail(run.dryRunFailure), strykerNetwork()) }, `✗ Stryker's initial dry run failed inside Harvey's client-code sandbox: ${run.dryRunFailure}\nM8 coverage: partial (not assessed: the sandbox may have caused the failure; HARVEY_CLIENT_SANDBOX=unavailable reruns it without one).`);
  }
  // 431-R2-1: the dry run failed in the copy Harvey staged, with no sandbox. M8-03 is the suite's finding only once the
  // same dry run fails in the checkout itself, the way Stryker ran before staging (cwd: the target, its outputs still
  // redirected off the tree); a dry run that passes there was failed by Harvey's copy, and M8 is not assessed.
  // GitLab #4290 (623-R1-1): for a config that sets `inPlace` there is no such run. In place it would write into the
  // client's files, and as a sandbox run it leaves out files an in-place run reads (ignorePatterns, Stryker's built-in
  // exclusions, folder links), as the copy does, so a second failure would not be the suite's.
  if (run.dryRunFailure !== undefined) {
    const staged = dryRunDetail(run.dryRunFailure);
    if (redirect.config.inPlace === true) {
      const reason = inPlaceDryRunReason(staged);
      emitAndExit({ moduleRecord: stagedDryRunModuleRecord(reason) }, `✗ M8: ${reason}`);
    }
    console.error(`M8: Stryker's initial dry run failed in the copy Harvey staged (${staged}); confirming it in ${targetDir} itself before reporting it against the suite (431-R2-1)`);
    let confirmation: StrykerRunResult;
    const cachesBefore = viteCaches(targetDir);
    const confirmationConfig = join(redirect.scratchRoot, "stryker.checkout-confirmation.config.json");
    replaceChildFile(redirect.scratchRoot, confirmationConfig, JSON.stringify(withCheckoutAsCwd(redirect.config), null, 2) + "\n");
    try {
      confirmation = runStryker(confirmationConfig, targetDir, redirect.scratchRoot, targetDir, ["--dryRunOnly"]);
    } catch (error) {
      if (!(error instanceof ClientSandboxRefusal)) throw error;
      assertTreePristine(pristine, "#1285");
      degradeExit(error.message);
    }
    strykerExecution = confirmation.execution;
    assertTreePristine(pristine, "#1285");
    const cacheWrites = viteCacheWrites(cachesBefore, targetDir);
    if (confirmation.dryRunFailure !== undefined) {
      const confirmed = dryRunDetail(confirmation.dryRunFailure);
      const record = dryRunFailureModuleRecord(confirmed, detectedEnv);
      // GitLab #2521 (item 3): a suite whose dry run fails pays for it twice, each run bounded by Stryker's own dry-run
      // timeout. Accepted: only the second run tells a failure Harvey's copy caused from the suite's own, and M8-03 is
      // reported against the suite only on that evidence. The record says so.
      const twice = " Harvey ran that dry run twice, in its staged copy and then in the checkout itself, to tell a failure its copy caused from one the suite has; each run is bounded by Stryker's own dry-run timeout, so a suite that fails this way costs up to two of them.";
      emitAndExit(
        { finding: dryRunFailureFinding(confirmed, detectedEnv, cacheWrites), moduleRecord: { ...record, note: `${record.note}${twice}${cacheWrites}` } },
        `✗ Stryker's initial dry run failed in Harvey's staged copy and again in the target itself — the target suite does not pass under the invoked env: ${confirmation.dryRunFailure}\nM8 coverage: partial (dry-run failure, #503) — emitting the env-fragile-suite finding instead.`,
      );
    }
    const passed = confirmation.execution.outcome.state === "exited" && confirmation.execution.outcome.exitCode === 0 && !confirmation.executionFailure && !confirmation.ts7Crash;
    const reason = stagedDryRunReason(staged, passed ? undefined : dryRunDetail(confirmation.executionFailure ?? `the confirming run ended ${confirmation.execution.outcome.state} (exit ${confirmation.execution.outcome.exitCode ?? "none"})`));
    emitAndExit({ moduleRecord: stagedDryRunModuleRecord(`${reason}.${cacheWrites}`.replace(/\.$/, "")) }, `✗ M8: ${reason}`);
  }
  if (run.ts7Crash) {
    degradeExit(
      `Stryker crashed with the exact signature of the known Stryker/TypeScript-7 tsconfig-preprocessor incompatibility (#773: "parseConfigFileTextToJson is not a function") — TypeScript 7's native/Go rewrite no longer exports the classic compiler API Stryker's core sandbox preprocessor calls unconditionally; this is a tooling gap, not a defect in the target`,
    );
  }
  resolvedReportPath = resolveReportPath(redirect.cfgPath, runCwd, redirect.scratchRoot);
  originalStrykerReportPath = resolvedReportPath;
}

if (!existsSync(resolvedReportPath)) {
  // #1284: a scaffolded run crashing without a report is a ladder degrade (#513) — the target never
  // promised Stryker works there. A target-configured run doing the same USED to fail hard (bare
  // exit 1, no artifact) on the theory that it was anomalous enough to warrant an immediate crash —
  // but "anomalous" is exactly when a downstream ledger most needs a reason, not silence. Any dry-run
  // failure whose phrasing DRY_RUN_FAILURE doesn't recognize (a future Stryker wording change, an
  // exotic runner crash) fell through to here and exited 1 with NO artifact at all — the "absent
  // status, not a wrong one" hazard #1284 exists to close. Both branches now degrade the same way.
  const reason = scaffolded
    ? `the scaffolded ${scaffolded.runner} Stryker run produced no report at ${machinePath(resolvedReportPath)} (see the Stryker output above)`
    : `mutation report not found at ${machinePath(resolvedReportPath)} — Stryker exited without producing one and no dry-run failure signature was recognized (see the Stryker output above; pass --report <path> if Stryker wrote it elsewhere)`;
  // GitLab #2448: a sandboxed Stryker that stops before its report may have been stopped by the sandbox.
  if (strykerExecution && clientSandbox().kind === "seatbelt") sandboxExit(`${reason}. ${SANDBOXED_SUITE_NOTE}`);
  degradeExit(reason);
}

// 431-S1-1: a report this run's Stryker wrote is read only as a regular file inside its work folder.
const ownRunReport = strykerWorkFolder !== undefined && resolvedReportPath === originalStrykerReportPath;
let rawReport: StrykerReport;
try {
  rawReport = JSON.parse(ownRunReport ? readChildFile(strykerWorkFolder!, resolvedReportPath) : readFileSync(resolvedReportPath, "utf8")) as StrykerReport;
} catch (error) {
  if (!(error instanceof RefusedTargetFileError)) throw error;
  degradeExit(childFileRefusal(error, "Stryker's mutation report", `is ${REFUSED_REPORT}`));
}
if (strykerExecution) {
  const originalReport = rootScopedComparison?.report ?? rawReport;
  const executionFailure = mutationCommandFailureReason(finalizeStrykerReceipt(originalReport), originalReport);
  if (executionFailure) degradeExit(executionFailure);
}
// GitLab #3312: before any score or finding is shaped, because this report supports neither.
const nothingDetected = commandRunnerNothingDetected(rawReport, rootScopedComparison?.report);
if (nothingDetected) emitAndExit(nothingDetected, `✗ M8: ${nothingDetected.moduleRecord.note}`);
// GitLab #4289: before any score or finding is shaped. A workspace run makes this check itself, against its own discovery.
let testFileCheckGap: string | undefined;
const strykerRawReport = rootScopedComparison?.report ?? rawReport;
if (strykerExecution && !args.includes("--single-workspace") && strykerRawReport.config?.testRunner === "vitest" && Object.keys(strykerRawReport.testFiles ?? {}).length > 0) {
  const checked = testFilesStrykerOmitted(rootScopedComparison?.root ?? targetDir, rootScopedComparison?.runCwd ?? mutationInvocationRoot!, strykerRawReport);
  if ("declined" in checked) testFileCheckGap = `Harvey could not compare the test files Stryker reports with the ones the checkout's Vitest loads (${checked.declined}), so a test file Stryker dropped would not be noticed.`;
  else if (checked.missing.length) degradeExit(omittedTestFilesReason(checked.missing));
  else if (checked.notes.length) testFileCheckGap = checked.notes.join(" ");
}
const nativeComparisons = new Map<string, NativeMutationComparison | { declined: string }>();
// A replay proves only what its bound report contains. A live run can additionally reproduce a
// suspect mutant with the native runner against an isolated copy of the same target and selection.
if (strykerExecution) {
  for (const [file, fileReport] of Object.entries(rawReport.files)) {
    for (const mutant of fileReport.mutants) {
      if (mutant.status !== "Survived" || (Number.isSafeInteger(mutant.testsCompleted) && Number(mutant.testsCompleted) > 0)) continue;
      const nativeReportArtifact = receiptArtifactBesideOutput(`native-${sha256Text(`${file}\0${mutant.id}`).slice(0, 12)}.vitest.json`);
      nativeComparisons.set(`${file}\0${mutant.id}`, rootScopedComparison
        ? compareMutantWithNativeVitest(`${rootScopedComparison.appRelative}/${file}`, mutant, rootScopedComparison.report, nativeReportArtifact, rootScopedComparison.root)
        : compareMutantWithNativeVitest(file, mutant, rawReport, nativeReportArtifact));
    }
  }
}
const { report, validity: runnerValidity } = validateMutationRunnerReport(rawReport, nativeComparisons);
let executionReceipt: CommandExecutionReceipt | undefined;
if (strykerExecution) {
  const mutants = Object.values(rawReport.files).flatMap((fileReport) => fileReport.mutants);
  executionReceipt = finalizeStrykerReceipt(rootScopedComparison?.report ?? rawReport, {
      // Command-level corroboration: Stryker's report counts completed tests per mutant, so this
      // is their aggregate. The per-mutant counts remain authoritative in runnerValidity.
      completedTests: mutants.reduce((count, mutant) => count + (Number.isSafeInteger(mutant.testsCompleted) ? Number(mutant.testsCompleted) : 0), 0),
      testsDiscovered: Object.values(rawReport.testFiles ?? {}).reduce((count, testFile) => count + testFile.tests.length, 0),
      suiteLoadErrors: runnerValidity.issues.filter((issue) => issue.suiteErrors.length > 0).length,
  });
}
const hotspotFiles = hotspotsPath
  ? readFileSync(hotspotsPath, "utf8").split("\n").map((l) => l.trim()).filter(Boolean)
  : [];

const summary = summarizeMutationReport(report, hotspotFiles);

// #1356: the denominator is the summary's own `valid`, never a second subtraction over the counts.
console.error(`M8 mutation score: ${summary.overall.mutationScore}% (${summary.overall.killed + summary.overall.timeout}/${summary.overall.valid} valid mutants killed)`);
// #1076: Stryker's OTHER published score — detected/(detected+survived), i.e. over only the code
// the suite actually reached. Printed alongside so "your tests are bad" and "your tests are decent
// but reach half the code" don't collapse into one number.
const coverageGap = perTestCoverageGap(rawReport);
if (!coverageGap) console.error(`M8 mutation score (based on covered code only, excluding NoCoverage): ${summary.overall.mutationScoreBasedOnCoveredCode}%`);
// #319: never print the score without its scope — a high percentage over a scoped `mutate` set is
// "the covered files are tested well", not "the repo is tested".
console.error(`  ${coveredScopeLine(summary)}`);
console.error(`${summary.survivingMutants.length} surviving mutant(s), ${summary.survivingMutants.filter((m) => m.hotspot).length} on a flagged hotspot`);
// #386: survivors concentrated in the boundary/negation mutator families mean "the denial
// branch was never tested" — a sharper sentence than "some mutants survived".
for (const b of summary.mutatorBreakdown.filter((x) => x.denialBoundaryConcentrated)) {
  console.error(`⚠ ${projectPath(b.file)}: ${b.boundarySurvivors}/${b.boundarySurvivors + b.otherSurvivors} survivors are boundary/negation mutants (ConditionalExpression/EqualityOperator/BooleanLiteral) — denial/boundary path looks untested`);
}

// #504: verify the run covered the CONFIGURED mutate scope — a scoped subset (an alternate
// config, a --mutate override, or a replayed scoped report) must be recorded partial with its
// scope, never presented as the module's measurement. The reference scope is the target's own
// default config when one exists (the "configured" scope even when this run used --config or a
// scaffolded config); statically readable only from a JSON config's mutate array.
function readMutateGlobs(cfgPath: string | undefined): string[] | undefined {
  if (!cfgPath) return undefined;
  const cfg = readStaticConfigObject(cfgPath).value;
  return Array.isArray(cfg?.mutate) && cfg.mutate.every((g) => typeof g === "string") ? (cfg.mutate as string[]) : undefined;
}

// #1076: the report's own `config` (the EFFECTIVE resolved config Stryker ran with, MEASURED
// 2026-07-25 against the mutation-testing-report-schema) sits in the JSON already loaded — read
// first, so a target using a non-JSON stryker.conf.mjs/.js (previously "not statically readable" no
// matter what) still gets its real scope. readMutateGlobs above (an external JSON config file) is
// the fallback for a report that omitted `config` (an older Stryker, or a hand-assembled report).
function configMutateGlobs(cfg: Record<string, unknown> | undefined): string[] | undefined {
  const mutate = cfg?.mutate;
  return Array.isArray(mutate) && mutate.every((g) => typeof g === "string") ? (mutate as string[]) : undefined;
}

const toTargetRelative = (file: string): string => (isAbsolute(file) ? relative(targetDir, file) : file).split(sep).join("/");

const referenceConfigPath = defaultConfigPath ?? effectiveConfigPath;
const scopeInventory = productSourceInventoryForTarget(targetDir);
const configuredSourcePopulation = walkRelPaths(targetDir, true, scopeInventory).filter((path) => SOURCE_PATH.test(path));
const excludedReasons = Object.fromEntries(configuredSourcePopulation.flatMap((path) => {
  const reasons = scopeInventory.exclusionsFor(path).map((exclusion) => exclusion.reason);
  return reasons.length > 0 ? [[path, reasons.join("; ")]] : [];
}));
const scopeGaps = boundedSourceGaps(scopeInventory.unresolvedConfigurations);
const stagedPaths = mutationInvocationRoot === undefined
  ? undefined
  : new Set(configuredSourcePopulation.filter((path) => existsSync(join(mutationInvocationRoot, ...path.split("/")))));
const scope = {
  ...verifyMutationScope(
    Object.keys(report.files).map(toTargetRelative),
    configMutateGlobs(report.config) ?? readMutateGlobs(referenceConfigPath),
    configuredSourcePopulation,
    {
      excludedReasons,
      stagedPaths,
      inventoryGaps: [...scopeGaps.named.map((gap) => `${projectPath(gap.path)}: ${projectText(gap.reason)}`), ...scopeGaps.unnamed],
    },
  ),
  ...(strykerInstrumentedFileCount === undefined ? {} : { instrumentedFileCount: strykerInstrumentedFileCount }),
};
console.error(`M8 mutate scope (#504): ${scope.note}`);

// #819: auto-pull line coverage from the same suite Stryker just ran against, so the §3b
// "coverage-vs-mutation-score gap" no longer needs a hand-filled column. `coverageCwd`/its
// package.json follow wherever the runnable suite actually lives — the target for an ordinary
// run, the workspace root for a successful #655 root-scoped run.
const lineCoverageStarted = performance.now();
const lineCoverage: LineCoverageResult = args.includes("--single-workspace")
  ? { status: "partial", reason: "Workspace mutation executed native related tests; unrelated whole-suite line coverage was not requested" }
  : runLineCoverage(readPackageJsonAt(coverageCwd), coverageCwd);
const lineCoverageMs = performance.now() - lineCoverageStarted;
if (strykerPhases) {
  console.error(
    `M8 PHASES: test baseline ${(strykerPhases.testBaselineMs / 1000).toFixed(1)}s, `
    + `mutation ${(strykerPhases.mutationMs / 1000).toFixed(1)}s, line coverage ${(lineCoverageMs / 1000).toFixed(1)}s`,
  );
}
if (lineCoverage.status === "partial") {
  console.error(`⚠ M8 line coverage: partial — ${lineCoverage.reason} (#819; the Line-cov column is disclosed as ungenerated, not left blank/omitted)`);
} else {
  console.error(`M8 line coverage auto-pulled from ${coverageCwd}'s own coverage tool (#819)`);
}

// #435: findings from the denial/boundary-concentration mapper — a real Stryker run's survivors
// contribute report-schema findings the same way the no-test-suite branch's M8-00 already does.
// #1076: noCoverageFindings adds the "never executed at all" signal ModuleMutationSummary already
// counted but nothing turned into a Finding. #1100: vacuousTestFindings needs the raw report (the
// testFiles/coveredBy/killedBy join lives at that level, not in the collapsed MutationSummary).
const findings = [...survivingMutantFindings(summary), ...noCoverageFindings(summary), ...vacuousTestFindings(report)];
const currentRun = { rawReport: rootScopedComparison?.report ?? rawReport, executionReceipt };
let mutationStability = compareMutationRuns(currentRun);
let comparisonRun: { rawReport: StrykerReport; executionReceipt?: CommandExecutionReceipt } | undefined;
if (compareRunPath) {
  try {
    const priorRun = JSON.parse(readFileSync(resolve(compareRunPath), "utf8")) as { rawReport: StrykerReport; executionReceipt?: CommandExecutionReceipt };
    if (!priorRun.executionReceipt) throw new Error("Mutation comparison requires the prior original command receipt");
    verifyCommandExecutionReceiptArtifacts(priorRun.executionReceipt);
    const rawArtifacts = priorRun.executionReceipt.artifacts.filter((artifact) => artifact.role === "report");
    if (rawArtifacts.length !== 1 || JSON.stringify(JSON.parse(readFileSync(rawArtifacts[0]!.path, "utf8"))) !== JSON.stringify(priorRun.rawReport)) throw new Error("Mutation comparison raw report differs from the prior command's retained artifact");
    mutationStability = compareMutationRuns(currentRun, priorRun);
    comparisonRun = { rawReport: priorRun.rawReport, executionReceipt: priorRun.executionReceipt };
  } catch (error) {
    mutationStability = { ...mutationStability, reason: `Mutation comparison rejected: ${(error as Error).message}. Stability remains not assessed; rerun with an unchanged source, selection, toolchain and intact retained report.` };
  }
}
const scopeModuleRecord = scope.scoped ? scopedRunModuleRecord(scope) : !scope.verified ? unverifiableScopeModuleRecord(scope) : undefined;
const runnerReason = mutationRunnerValidityReason({ runnerValidity });
const stabilityReason = mutationStability.status === "unstable" || (compareRunPath && mutationStability.status === "not-assessed") ? mutationStability.reason : undefined;
// GitLab #3312: a run with no per-test coverage analysis is partial, since M8's row says a reason only for a module that is.
const moduleRecord = runnerReason || stabilityReason || coverageGap || testFileCheckGap ? { status: "partial" as const, note: [scopeModuleRecord?.note, coverageGap && `${coverageGap.note}.`, runnerReason, stabilityReason, testFileCheckGap].filter(Boolean).join(" ") } : scopeModuleRecord;
const output = {
  summary,
  reportRows: toReportRows(summary, lineCoverage.byModule),
  findings,
  scope,
  // #1285: machine-readable so a client-facing reader of THIS artifact sees it, not only stderr —
  // "say so in the OUTPUT" is this repo's standing rule. The claim is ASSERTED, not asserted-as-
  // belief: assertTreePristine throws before this artifact is written if the tree gained a path or
  // a source file's bytes moved, so `pristine: true` here can only mean the check ran and passed.
  ...(strykerScratchUsed
    ? { targetTreeUntouched: { pristine: true, scratchDir: strykerScratchUsed, note: `Stryker ran with its working directory set to ${mutationInvocationRoot ?? targetDir}; its mutant sandboxes, HTML/JSON reports and incremental file were redirected out of the target tree to ${strykerScratchUsed}; the target's own checkout was verified unchanged (no new paths, no changed source bytes) after the run (#1285), extending --stub-check's #600 guarantee to this rung.${stagedRulesNote()}` } }
    : {}),
  // #819: always present (never a silent blank column) — "ran" alongside the module rows above
  // when the coverage pull succeeded, "partial" + reason when it could not.
  lineCoverage: lineCoverage.status === "ran" ? { status: "ran" as const } : { status: "partial" as const, reason: lineCoverage.reason },
  phaseTimings: strykerPhases ? { ...strykerPhases, lineCoverageMs } : undefined,
  // #504: a scoped run carries the machine-readable partial verdict alongside its summary, so the
  // M8 probe records partial-with-scope instead of banking the subset score as `ran`.
  // #1309: `scope.scoped` is false on BOTH a verified full run (the only real `ran`) AND an
  // UNVERIFIABLE one (`verified: false` — a non-JSON config or unsupported glob) — the branch #504's
  // own tests skipped. Falling through to no moduleRecord on that second case let mutationVerdict
  // read a full `ran` over a scope nobody confirmed. Only `verified && !scoped` — a proven
  // full-scope run — earns no moduleRecord at all.
  ...(moduleRecord ? { moduleRecord } : {}),
  // #1076: the raw Stryker report, retained alongside the transformed summary — previously
  // discarded after JSON.parse (src/mutation-scan.ts's own header note: "No raw Stryker report is
  // retained anywhere in the repo... Retaining one would make these verifiable"). Every future
  // fixture/regression capture can now be pulled straight from a real --out artifact instead of
  // reconstructed by hand.
  runnerValidity,
  ...(coverageGap ? { perTestCoverage: coverageGap } : {}),
  mutationStability,
  ...(comparisonRun ? { comparisonRun } : {}),
  executionReceipt,
  ...installCopyRecord(),
  // Preserve the original runner result beside effectiveReport so the zero-completed
  // survivor reclassification and score denominator remain independently inspectable.
  rawReport: rootScopedComparison?.report ?? rawReport,
  ...(rootScopedComparison ? { appScopedReport: rawReport } : {}),
  effectiveReport: report,
};
if (coverageGap) console.error("⚠ M8 coverage: partial (no per-test coverage analysis under Stryker's command test runner, GitLab #3312)");
if (scope.scoped) console.error(`⚠ M8 coverage: partial (scoped mutation run, #504) — this score is a subset measurement, not the module's result.`);
else if (!scope.verified) console.error(`⚠ M8 coverage: partial (mutate scope unverifiable, #1309) — this score cannot be confirmed to cover the target's full configured mutate scope.`);
// #1285: the whole-run re-check. The assertion after Stryker covers the mutation step (and has to,
// because the degrade rungs exit before reaching here); this one also covers #819's line-coverage
// pass, which runs the target's OWN test runner in the target's own tree.
if (pristine) assertTreePristine(pristine, "#1285");
// GitLab #2522: whether the client's tests ran sandboxed, in the record and (through testQualityFromArtifact) the report.
const json = JSON.stringify(withClientSandboxState(withUnreadable(output), suiteSandbox()), null, 2);
if (outPath) {
  writeResultFile(outPath, json + "\n");
  console.error(`wrote summary to ${outPath}`);
} else {
  console.log(json);
}

// M4 (jscpd duplication) + M5 (knip dead code) wiring — runs both against a
// target repo using Harvey's own installed tooling (no install needed in the
// client repo) and shapes the output into Finding[] for §3b of the report.
// Merge the result into the engagement's findings.json alongside the M1/M2/M3
// findings and meta, then `pnpm validate:findings`.
//
//   pnpm quality-scan <target-dir> [--out findings.quality.json] [--timeout <seconds>]
//
// #505: jscpd and knip hung indefinitely (0% CPU, no output, >16 min) run over a whole multi-app
// monorepo — knip in particular got stuck in its own workspace-resolution stage when pointed at a
// root it doesn't recognize as one package. Per-app scoped runs completed in ~1 min each. Fix: run
// KNIP per workspace — discovered from the target's pnpm-workspace.yaml / package.json workspaces
// field via the same enumeration src/pentest/targets.ts already uses for M2 target coverage (a
// target with no workspace file still gets exactly one scope, its own root, so a plain
// non-monorepo target's behavior and output are unchanged) — with a hard per-invocation timeout.
// A configured root Knip workspace graph is run from that root so its overrides remain effective.
// A
// workspace that times out or crashes never takes the whole run down with it: it's recorded as a
// disclosed coverage gap (knipUnavailableFinding) alongside whatever the other workspaces
// produced — partial, not a silent stall or a silent skip.
//
// #544: jscpd, however, runs WHOLE-REPO. #519 swept it into the per-workspace change alongside
// knip, but jscpd is a text-based clone detector with NO workspace-resolution stage — it never hit
// the hang (measured: 1.9s over the whole saas-lite monorepo), and whole-repo is the CORRECT scope
// for duplication: a block copy-pasted ACROSS workspaces (a util duplicated between packages/shared
// and apps/web instead of imported) is exactly the cross-package maintenance signal M4 exists to
// surface, and per-workspace scoping structurally cannot see it. Per-workspace jscpd also silently
// dropped every workspace the shared discoverTargets glob can't expand (saas-lite's `packages/**`
// double-star) with no gap disclosure — the silent omission the coverage guard forbids. The hard
// timeout still guards a pathological tree: a jscpd that does hang is SIGKILL'd and disclosed as an
// M4-99 gap, never a silent under-count.

import "./sync-stdio.js";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, hostname, tmpdir } from "node:os";
import { basename, dirname, extname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { isSpecialFile, isUnreadablePathError, pathIsTooLong, readCitedTextInside, readEntriesSafe, readFileInside, readRegularFileText, readTextsInside, statSafe, WalkedFolders } from "../fs-walk.js";
import { renderClientText, reportFrame } from "../client-path-text.js";
import { linkedDirectoryGlobs, productInventoryKnipIgnore, productSourceInventoryForScope, productSourceInventoryForTarget, readStaticConfigObject, sourceExclusionGlob, sourceGapIdentity, type ProductSourceInventory, withUnlistedNames } from "../source-inventory.js";
import { fileURLToPath } from "node:url";
import { comparedProgrammingLanguage, divergedCloneFindings, divergedLanguageScopeFinding, divergedScopeFinding, type SecurityPathFile, tenantKeySchemaFinding, wholeRepoDivergedCloneFindings } from "../diverged-clones.js";
import type { Finding } from "../findings.js";
import { prismaTenantKeys } from "../prisma-schema-parse.js";
import { sourceLanguage } from "../detectors/load-sources.js";
import { jscpdExclusionTally } from "../jscpd-exclusion-tally.js";
import { discoverTargets } from "../pentest/targets.js";
import { discoverWorkspaceInventory } from "../workspaces.js";
import { cloneSourceIn, jscpdFailureReason, jscpdOperatorLine, runJscpd as runJscpdLive, type JscpdRun } from "../scan/duplication.js";
import { ignoreFilesAboveTarget } from "../scan/ignore-above-target.js";
import { printedPath } from "../scan/evidence-label.js";
import { checkUnreadablePaths } from "../scan/path-identity-coverage.js";
import { specialFileRow } from "../special-file-row.js";
import { buildDegradedKnipConfig, buildInferredKnipConfig, detectTargetFramework } from "../scan/framework-detect.js";
import { childNotApplied, childRefusalSentence, KNIP_HARVEY_VALUES, KnipConfigRefusal, knipSettingsNotApplied, refuseKnipReportOutside, refuseUnusableKnipSettings, UNCONFIRMED_WORKSPACES_REFUSAL } from "../scan/knip-settings.js";
import { createCitedFileReader, createInstallCheck, normalizeKnipReportPaths } from "../scan/knip-cited-files.js";
import { clientReadRoot, detectKnipSandbox, harveyReadAccess, knipChildEnv, knipEntryScript, knipFailureKind, knipFailureSentence, knipReportShapeProblem, machineValueMatcher, outwardKnipLinks, outwardKnipReferences, outwardLinkRefusal, outwardReferenceSentence, UNCONFIRMED_CONFIGURATION_REASON, KNIP_SEARCH_LIMIT, droppedKnipResultsReason, readChildFile, redactedExcerpt, verifiedKnipReport, type DroppedKnipResults } from "../scan/knip-sandbox.js";
import { realOrSelf, seatbeltCommand, seatbeltProfile } from "../client-sandbox.js";
import { heldCredentials, redactSecrets } from "../secret-redact.js";
import { digestObservedPaths, writeCorpusScannerScope } from "../corpus-scanner-scope.js";
import {
  comparedFilesByFormat,
  duplicationSummary,
  JSCPD_DISCLOSED_GLOBS,
  JSCPD_GENERATED_GLOB_REASONS,
  jscpdComparedNothingFinding,
  jscpdComparedNoCodeFinding,
  NO_CODE_COMPARED_MARKER,
  jscpdIgnoreScopeFinding,
  jscpdSettingsFinding,
  jscpdToFindings,
  jscpdUnavailableFinding,
  gapEntries,
  rowScopes,
  rowText,
  ROW_NAME_CHARS,
  sourceGapEntries,
  sourceRowGaps,
  type RowGap,
  knipEntryUncertainFinding,
  knipEntryUncertainReason,
  knipReachFinding,
  knipReducedTierFinding,
  knipSettingsFinding,
  catalogFileKey,
  isCatalogYamlFile,
  knipNoJavaScriptSourceFinding,
  knipToFindings,
  knipUnavailableFinding,
  mergeJscpdReports,
  withUnlistableFolders,
  mergeKnipReports,
  touchesSecurityPath,
  touchesTenantSupabasePath,
  unlistedImportNeedsResolvedConfig,
  gapsInTarget,
  type JscpdGlobMatch,
  type JscpdReport,
  type KnipReport,
} from "../quality-scan.js";
import { stripTerminalControls } from "../terminal-controls.js";

// node_modules/.bin shim (not require.resolve — knip's package.json "exports" map doesn't expose
// its bin script as an importable subpath). jscpd is started by runJscpd's own default (GitLab #2474).
const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const knipBin = join(repoRoot, "node_modules", ".bin", "knip");

// #810: knip's own installed plugin ids, read from its dist layout. Used to build the reduced
// (no-target-deps) retry config that disables every plugin so no target config file is loaded.
// Reading knip's REAL plugin set (not a hardcoded list) matters because knip validates config keys
// strictly — an unknown key aborts the run. If the layout can't be read (a future knip repackaging),
// the list is empty and runKnip skips the retry, falling back to the M5-00 gap disclosure — fail
// loud, never a silent degrade.
function knipPluginNames(): string[] {
  try {
    return readEntriesSafe(join(repoRoot, "node_modules", "knip", "dist", "plugins")).entries
      .filter((e) => e.isDirectory && !e.name.startsWith("_"))
      .map((e) => e.name);
  } catch {
    return [];
  }
}
const KNIP_PLUGIN_NAMES = knipPluginNames();

const args = process.argv.slice(2);
// A flag's value is never the target, whichever order the flags come in.
const VALUED_FLAGS = new Set(["--out", "--counts-out", "--scope-out", "--timeout", "--degraded-knip-reason", "--checkout-root"]);
const targetArg = args.find((a, index) => !a.startsWith("--") && !VALUED_FLAGS.has(args[index - 1] ?? ""));
const outIdx = args.indexOf("--out");
const outPath = outIdx >= 0 ? args[outIdx + 1] : undefined;
const countsOutIdx = args.indexOf("--counts-out");
const countsOutPath = countsOutIdx >= 0 ? args[countsOutIdx + 1] : undefined;
const scopeOutIdx = args.indexOf("--scope-out");
const scopeOutPath = scopeOutIdx >= 0 ? args[scopeOutIdx + 1] : undefined;
const timeoutIdx = args.indexOf("--timeout");
const timeoutSeconds = timeoutIdx >= 0 ? Number(args[timeoutIdx + 1]) : 120;
const degradedKnipIdx = args.indexOf("--degraded-knip-reason");
let degradedKnipReason = degradedKnipIdx >= 0 ? args[degradedKnipIdx + 1] : undefined;
const degradedKnipReasonStdin = args.includes("--degraded-knip-reason-stdin");
const degradedKnipUnresolvedDependencySurface = args.includes("--degraded-knip-unresolved-dependency-surface");
// #809: opt-in whole-codebase Type-3 near-miss pass, on top of the always-on security-path pass —
// see the header comment above securityPathFiles for why this stays opt-in (noisier, no security
// guarantee, review tier).
const wholeRepoDiverged = args.includes("--whole-repo-diverged");
// GitLab #2349: the operator vouches for the checkout (Harvey's own fixtures and pinned corpus). It matters only on a
// host with no sandbox, where it lets knip run the checkout's configuration code unsandboxed; without it that host
// runs the reduced tier instead, and a host with a sandbox uses it either way.
const trustedCheckout = args.includes("--trusted-checkout");
// GitLab #2349, !373 373-R2-1: the client checkout the operator gave run-audit, when it audits one app of it. The knip
// sandbox reads inside that checkout (an app's configuration imports the repository's own shared packages) and the link
// check refuses only links leaving it. Without it, the audit target (or the graph root that owns it) is that boundary.
const checkoutRootIdx = args.indexOf("--checkout-root");
const checkoutRootArg = checkoutRootIdx >= 0 ? args[checkoutRootIdx + 1] : undefined;

if (!targetArg) {
  console.error("usage: pnpm quality-scan <target-dir> [--out findings.quality.json] [--timeout <seconds>] [--whole-repo-diverged] [--trusted-checkout] [--checkout-root <dir>]");
  process.exit(2);
}
if (checkoutRootIdx >= 0 && (!checkoutRootArg || checkoutRootArg.startsWith("--"))) {
  console.error("--checkout-root requires the folder of the client checkout that holds the target");
  process.exit(2);
}
if (!Number.isFinite(timeoutSeconds) || timeoutSeconds <= 0) {
  console.error("--timeout must be a positive number of seconds");
  process.exit(2);
}
if (degradedKnipReasonStdin && degradedKnipIdx >= 0) {
  console.error("choose only one degraded Knip reason source");
  process.exit(2);
}
if (degradedKnipIdx >= 0 && (!degradedKnipReason || degradedKnipReason.startsWith("--"))) {
  console.error("--degraded-knip-reason requires a non-empty reason");
  process.exit(2);
}
if (degradedKnipUnresolvedDependencySurface && degradedKnipIdx < 0 && !degradedKnipReasonStdin) {
  console.error("--degraded-knip-unresolved-dependency-surface requires --degraded-knip-reason or --degraded-knip-reason-stdin");
  process.exit(2);
}
if (degradedKnipReasonStdin) {
  try {
    degradedKnipReason = readFileSync(0, "utf8");
  } catch {
    console.error("--degraded-knip-reason-stdin could not read stdin");
    process.exit(2);
  }
  if (!degradedKnipReason.trim()) {
    console.error("--degraded-knip-reason-stdin requires a non-empty reason");
    process.exit(2);
  }
}
const TIMEOUT_MS = timeoutSeconds * 1000;
const knipSandbox = detectKnipSandbox();
// GitLab #2349: with no sandbox, the client's configuration is not run unless the operator vouched for the checkout.
const unsandboxedReason = knipSandbox.kind === "none" && !trustedCheckout
  ? `no sandbox: ${knipSandbox.reason}, so the project's configuration files were not run and the dead-code engine's plugins were off; rerun on a host with a sandbox (macOS) for plugin-resolved findings`
  : undefined;
if (knipSandbox.kind === "none" && trustedCheckout) {
  console.error(`⚠ knip runs this checkout's configuration code without a sandbox (${knipSandbox.reason}): --trusted-checkout was given`);
}

const targetDir = resolve(targetArg);
const checkoutRoot = checkoutRootArg === undefined ? undefined : resolve(checkoutRootArg);
if (checkoutRoot !== undefined && !withinDirectory(realpathSync.native(targetDir), realpathSync.native(checkoutRoot))) {
  console.error("--checkout-root must be a folder that holds the target");
  process.exit(2);
}

/** The folder a knip run's sandbox reads and its link check is bounded by: the given checkout, or `boundary`. */
function readRootFor(boundary: string): string {
  return checkoutRoot !== undefined && withinDirectory(resolve(boundary), checkoutRoot) ? checkoutRoot : boundary;
}

const sourceInventory = productSourceInventoryForTarget(targetDir);

// #505: one scope per workspace. discoverTargets' app enumeration already falls back to the
// target's own root as a single app when there's no workspace manifest, so `scopes` is always
// non-empty; it only degrades to [targetDir] itself when the root carries no package.json at all
// (e.g. a bare source directory, as some calibration fixtures are) — same tree quality-scan always
// scanned in that case.
const packageWorkspaceDirs = discoverTargets(targetDir).apps.map((a) => a.path);
const knipWorkspaceDiscoveryFailures: string[] = [];
// The folders and files M4-UNREAD-00 names, relative to the target (GitLab #2499). Declared before the workspace
// discovery below, which adds to it.
const unreadablePaths = new Set<string>();
const specialPaths = new Set<string>();

type ScanGap = RowGap & { scope: string };

function scopeLabel(dir: string): string {
  const rel = relative(targetDir, dir);
  return rel === "" ? "(repo root)" : rel;
}

// jscpd/knip file paths come back relative to the SCOPE they were run against; re-anchor to
// relative-to-target so a monorepo's merged report still has one consistent, unambiguous location
// per file, and a single-scope run (workspaceRel === "") is untouched.
function prefixed(workspaceRel: string, relPath: string): string {
  return workspaceRel === "" ? relPath : join(workspaceRel, relPath);
}

// Node's execFileSync `timeout` option kills the child and sets `code: "ETIMEDOUT"` on the thrown
// error (MEASURED on Node 24 — the documented `killed` boolean is NOT set by execFileSync's own
// timeout path, unlike spawn's async API; a nonzero exit leaves `code` undefined, a missing binary
// sets `code: "ENOENT"`). "ETIMEDOUT" is the one code we can reach here — nothing else in this
// invocation sends a signal or times anything out — so it reliably distinguishes "we killed this
// for taking too long" from any other failure shape (missing deps, tool crash, ...).
function isTimeout(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { code?: string }).code === "ETIMEDOUT";
}

// GitLab #2371 (operator ruling 2026-11-29: redact and disclose): the client's configuration code runs inside knip and
// can read other programs' command lines on this machine, so anything knip prints may hold a credential this process
// holds. Every text knip can put in a client row or the operator's log is redacted, by pattern and by every credential
// value this process holds (heldCredentials, GitLab #2367), before it is cut. The held values join what the pattern
// rules hide on the text as printed (redactSecrets, GitLab #2411): a held value that is a credential's anchor
// (`password`, `Bearer `) leaves the secret after it hidden, and one that holds a part the rules hide is hidden whole.
// Only a bounded window of a long text is redacted (redactedExcerpt, 396-R1-1), and the project's own names in knip's
// report are left as written (verifiedKnipReport, 396-R1-2).
const held = heldCredentials();
const redactHeld = (text: string): string => redactSecrets(text, held);
// Terminal controls in the project's text can split a value, or set one apart from the word beside it, so an excerpt
// holding them is redacted with the controls removed first and again with them removed after a first pass. Where the two
// results differ, only the start they share is printed, so a value either one hides stays hidden, cut back to whitespace
// so redactedExcerpt's end-of-window rule is not handed an unfinished run behind the note. A held value is searched for as held and with its
// own controls removed.
const heldSpellings = [...new Set([...held, ...held.map(stripTerminalControls)])].filter(Boolean);
function redactWindow(window: string): string {
  const redact = (text: string): string => redactSecrets(text, heldSpellings);
  const stripped = stripTerminalControls(window);
  if (stripped === window) return redact(window);
  const stripFirst = redact(stripped);
  const redactFirst = redact(stripTerminalControls(redact(window)));
  if (stripFirst === redactFirst) return redactFirst;
  let shared = 0;
  while (shared < redactFirst.length && stripFirst[shared] === redactFirst[shared]) shared += 1;
  return `${redactFirst.slice(0, shared).replace(/\S*$/, "")}[the rest withheld: terminal controls beside a redacted value]`;
}
const excerpt = (text: string, keep: number): string => redactedExcerpt(text, keep, redactWindow, heldSpellings);
// A line of the operator's log that quotes the project's text stays one line.
const oneLogLine = (line: string): string => line.replaceAll("\n", "\\n");

// A cited file larger than this is not read to check report names against, so its names are redacted (396-R1-2).
const KNIP_CITED_FILE_LIMIT = 2 * 1024 * 1024;

// The node_modules lookups one knip run may make to tell whether a workspace's dependencies are installed (one per folder and
// package name). Past it the run stops asking and its binaries rows stay as main prints them (Confirmed), costing no more time.
const KNIP_INSTALL_STAT_LIMIT = 20_000;

function readFileInsideOrUndefined(root: string, path: string): string | undefined {
  try {
    return readFileInside(root, path);
  } catch {
    return undefined;
  }
}

function gapReason(err: unknown): string {
  if (isTimeout(err)) return `did not complete within ${timeoutSeconds}s (timed out)`;
  const e = err as { stderr?: Buffer | string; message?: string };
  const detail = (e.stderr ? e.stderr.toString() : undefined) || e.message || String(err);
  return excerpt(detail.trim(), 300);
}

/** A failure Harvey describes in its own words, about output it could not use. */
class KnipOutputError extends Error {
  /** The start of what knip printed, redacted, for the operator's log only. */
  output?: string;
}

/**
 * GitLab #2349, 373-S1-2, 373-R1-2: what an M5-98 or M5-00 row says about a failed knip child. The child's stderr and
 * failure text are not copied into that row, because the client's configuration code runs inside knip and can write
 * anything there; the operator's log keeps them (knipOperatorLine). Harvey's own errors keep their text. This covers
 * failure text only: a knip report is turned into findings as on main, and the configuration can write that report, so
 * text it learned at run time can appear in M5 finding names (GitLab #2371).
 */
function knipFailureReason(err: unknown): string {
  if (isTimeout(err)) return gapReason(err);
  const child = err as { status?: unknown; stderr?: unknown; signal?: unknown };
  if (err instanceof KnipOutputError) return `${err.message}; the engine's own output is kept in the operator's log, not quoted here`;
  if (child.stderr === undefined && child.status === undefined) return gapReason(err);
  const exit = typeof child.status === "number" ? ` (exit ${child.status})` : typeof child.signal === "string" ? ` (${child.signal})` : "";
  // 373-R2-2: the output only chooses among Harvey's own sentences; none of it is quoted.
  return knipFailureSentence(knipFailureKind(String(child.stderr ?? ""), knipSandbox.kind === "seatbelt"), exit, knipSandbox.kind === "seatbelt");
}

/** The knip child's own output, for the operator's log only. */
function knipOperatorLine(label: string, err: unknown): string {
  const printed = err instanceof KnipOutputError && err.output ? `; it printed: ${err.output}` : "";
  const stderr = (err as { stderr?: unknown }).stderr;
  const raw = isTimeout(err) || stderr === undefined ? gapReason(err) : excerpt(String(stderr).trim(), 2000);
  return oneLogLine(`knip output for ${label} (operator log only, not in the report): ${raw}${printed}`);
}

// Decision (GitLab #2253): the M4 row reaches the client, so jscpd's own stderr is shown only when it names no absolute
// path, and execFileSync's command line never is; see jscpdFailureReason. Knip's reasons keep gapReason's text.
function jscpdGapReason(err: unknown): string {
  return isTimeout(err) ? gapReason(err) : jscpdFailureReason(err, targetDir, timeoutSeconds).trim().slice(0, 300);
}

function runJscpd(dir: string): JscpdRun {
  // #1305: the invocation itself now lives in src/scan/duplication.ts so the free-tier health
  // scorecard can run the same pass. This wrapper keeps the CLI's own timeout and file-count walk.
  const inventory = productSourceInventoryForScope(targetDir, dir, sourceInventory);
  return runJscpdLive(dir, { timeoutMs: TIMEOUT_MS, sourceFileCount: () => countSourceFiles(dir, "", inventory), ignoreGlobs: inventory.jscpdIgnoreGlobs });
}

// #693/AoP#566: knip's `ignoreExportsUsedInFile` has no CLI flag (config-file only, verified on
// knip 5.88.1). We default it to { interface, type } so a type used only to annotate its own file —
// a component Props/option type exported by convention — is not reported as unused, while a type
// exported and referenced NOWHERE still is. We MERGE it into the scope's own knip config, never
// replace it: replacing would drop the target's entry config and re-flood the unused-files list.
const HARVEY_KNIP_CONFIG = ".knip.harvey.json";

// JSON/JSONC is statically mergeable. Executable configs must be evaluated by Knip, and their
// final workspace selection depends on evaluating all executable statements.
type ScopeKnipConfig =
  | { value: Record<string, unknown>; executablePath?: string; packageConfig?: Record<string, unknown> }
  | { unresolved: string; executablePath?: string; packageConfig?: Record<string, unknown> };

function scopeKnipConfig(dir: string): ScopeKnipConfig | undefined {
  const pkgPath = join(dir, "package.json");
  let packageConfig: Record<string, unknown> | undefined;
  if (existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readRegularFileText(pkgPath)) as { knip?: Record<string, unknown> };
      if (pkg.knip) packageConfig = pkg.knip;
    } catch {
      // a malformed package.json is knip's own error to report, not ours to merge
    }
  }
  const configNames = ["knip.json", "knip.jsonc", ".knip.json", ".knip.jsonc", "knip.ts", "knip.js", "knip.config.ts", "knip.config.js"];
  const configPath = configNames.map((name) => join(dir, name)).find(existsSync);
  if (!configPath) return packageConfig ? { value: packageConfig } : undefined;
  if ([".js", ".ts"].includes(extname(configPath))) {
    // Even a literal may be mutated later or passed through an executable defineConfig wrapper.
    // Keep the real config authoritative and report uncertainty about its final selection.
    return {
      unresolved: `${basename(configPath)}: executable configuration may change the exported object`,
      executablePath: configPath,
      ...(packageConfig ? { packageConfig } : {}),
    };
  }
  const parsed = readStaticConfigObject(configPath);
  if (!parsed.value) {
    return {
      unresolved: `${basename(configPath)}: ${parsed.error}`,
      ...(packageConfig ? { packageConfig } : {}),
    };
  }
  // Installed Knip shallow-merges package.json#knip first and the config file second. Preserve that
  // exact precedence before Harvey adds its product-inventory ignores.
  return {
    value: { ...packageConfig, ...parsed.value },
    ...(packageConfig ? { packageConfig } : {}),
  };
}

// Knip's configured workspace keys can add directories that the package manager never declared.
// Use Knip's own glob implementation, as dependency preparation does, so brace/extglob keys and
// the scan's receipt resolve to the same physical directories as the child process.
// The folder a discovery note names, never as an absolute path (!367 367-S1-2): the target, a folder inside it, or one of
// its ancestors.
function rootLabel(root: string): string {
  if (root === targetDir) return "the target";
  return withinDirectory(root, targetDir) ? relative(targetDir, root) : "an ancestor folder of the target";
}

// The one refusal for a `workspaces` setting whose matches were not all judged. It names no cause and no client folder.
const UNJUDGED_WORKSPACES_REFUSAL = "the knip setting workspaces could not be checked for every folder it matches, so the dead-code pass was not run; correct or remove the key in the project's knip configuration";

async function configuredKnipWorkspaceDirs(root: string, config: ScopeKnipConfig): Promise<{ dirs: string[]; refusal?: string }> {
  if (!("value" in config) || !config.value.workspaces
    || typeof config.value.workspaces !== "object" || Array.isArray(config.value.workspaces)) return { dirs: [] };
  const patterns = Object.keys(config.value.workspaces as Record<string, unknown>).filter((pattern) => pattern !== ".");
  if (patterns.length === 0) return { dirs: [] };
  // GitLab #2324: _dirGlob below expands the client's keys in this process, so they are bounded and contained first. A
  // refusal is returned, not swallowed (!367 367-R1-2), and the graph root is the boundary, as it is for that run. A
  // refused configuration still has members: its keys that pass the check on their own are expanded, so it governs a
  // target exactly where an accepted one would, and nowhere else (367-S2-1: a refused configuration above an unrelated
  // target took it over). A configuration above the target never has its values or keys quoted.
  const quote = withinDirectory(root, targetDir);
  let refusal: string | undefined;
  try {
    refuseUnusableKnipSettings(config.value, root, root, { quote });
  } catch (err) {
    if (!(err instanceof KnipConfigRefusal)) throw err;
    refusal = err.message;
  }
  const expandable = refusal === undefined ? patterns : patterns.filter((pattern) => {
    try {
      refuseUnusableKnipSettings({ workspaces: { [pattern]: {} } }, root, root, { quote });
      return true;
    } catch (err) {
      if (err instanceof KnipConfigRefusal) return false;
      throw err;
    }
  });
  if (expandable.length === 0) return { dirs: [], ...(refusal ? { refusal } : {}) };
  try {
    // This fixed module belongs to Harvey's installed toolchain, whose Knip version and lockfile
    // are already bound into the scanner identity. Never resolve it from the target's dependencies.
    const knipRequire = createRequire(realpathSync.native(join(repoRoot, "node_modules", "knip", "package.json")));
    const { _dirGlob } = knipRequire("./dist/util/glob.js") as {
      _dirGlob: (options: { cwd: string; patterns: string[]; gitignore: boolean }) => Promise<string[]>;
    };
    const physicalRoot = realpathSync.native(root);
    const dirs = await _dirGlob({ cwd: root, patterns: expandable, gitignore: false });
    let notRead = 0;
    const inside = dirs.filter((dir) => {
      try {
        const physical = realpathSync.native(resolve(root, dir));
        return physical === physicalRoot || physical.startsWith(`${physicalRoot}/`);
      } catch {
        // Each matched folder is judged on its own: one that is not read leaves the others' refusals in place.
        if (!pathIsTooLong(resolve(root, dir))) return false;
        notRead++;
        if (withinDirectory(resolve(root, dir), targetDir)) unreadablePaths.add(`${relative(targetDir, resolve(root, dir)).split(sep).join("/")}/`);
        return false;
      }
    });
    // A key whose static base is inside can still match a folder that is a link out (367-S1-4); knip would read it and
    // load its plugin configuration files, so the configuration is refused rather than noted, and the link is no member.
    if (inside.length + notRead < dirs.length) {
      refusal ??= "the knip setting workspaces matches a folder that links outside the project, which this scan does not apply, so the dead-code pass was not run; remove the link or the key in the project's knip configuration";
    }
    if (notRead > 0) refusal ??= UNJUDGED_WORKSPACES_REFUSAL;
    // A configuration above the target with a match not read takes no members, as a failed expansion does.
    if (!quote && notRead > 0) {
      knipWorkspaceDiscoveryFailures.push(`Knip configured workspace discovery at ${rootLabel(root)} failed`);
      return { dirs: [], ...(refusal ? { refusal } : {}) };
    }
    return { dirs: inside.map((dir) => resolve(root, dir)), ...(refusal ? { refusal } : {}) };
  } catch (err) {
    // GitLab #3452: whatever stopped the expansion, its matches were not judged, so the configuration is refused.
    console.error(oneLogLine(`knip workspaces expansion failed (operator log only, not in the report): ${excerpt(String((err as Error).message ?? err), 2000)}`));
    knipWorkspaceDiscoveryFailures.push(`Knip configured workspace discovery at ${rootLabel(root)} failed`);
    return { dirs: [], refusal: refusal ?? UNJUDGED_WORKSPACES_REFUSAL };
  }
}

/**
 * 373-R1-1: the paths knip's own .gitignore handling leaves out of a run from `dir` (a gitignored .venv), unless a static
 * configuration there turns `gitignore` off. An executable configuration's setting is unknown, so nothing is left out.
 * A failure to load knip's handler also leaves nothing out: the link check then counts every link, as before.
 */
async function knipGitIgnored(dir: string): Promise<(path: string) => boolean> {
  const config = scopeKnipConfig(dir);
  if (config && ("unresolved" in config || config.value.gitignore === false)) return () => false;
  try {
    const knipRequire = createRequire(realpathSync.native(join(repoRoot, "node_modules", "knip", "package.json")));
    const { getGitIgnoredHandler } = knipRequire("./dist/util/glob-core.js") as {
      getGitIgnoredHandler: (options: { cwd: string; gitignore: boolean }) => Promise<(path: string) => boolean>;
    };
    return await getGitIgnoredHandler({ cwd: dir, gitignore: true });
  } catch {
    return () => false;
  }
}

function withinDirectory(dir: string, parent: string): boolean {
  return dir === parent || dir.startsWith(`${parent}/`);
}

function excludedLabel(dir: string): string {
  if (!withinDirectory(dir, targetDir)) return "the audited folder";
  return dir === targetDir ? "the audited folder" : relative(targetDir, dir);
}

function workspaceExclusions(root: string): Map<string, string> {
  const exclusions = new Map<string, string>();
  for (const observation of discoverWorkspaceInventory(root).observations) {
    if (observation.kind !== "excluded") continue;
    const dir = observation.path.replace(/\/package\.json$/, "");
    if (dir === observation.path || dir === ".") continue;
    // A declaration inside the target quotes its own file and pattern. One above it (a repository root) is the client's
    // layout outside the audit: its file, its pattern and the folders between it and the target are not quoted, only the
    // part of the excluded folder inside the target, in fixed words (GitLab #2358).
    exclusions.set(join(root, dir), withinDirectory(root, targetDir)
      ? `${observation.sourcePath} declares ${observation.glob}, which excludes ${dir} (${observation.reason})`
      : `a workspace declaration above the audited folder excludes ${excludedLabel(join(root, dir))} (${observation.reason})`);
  }
  return exclusions;
}

interface KnipGraph {
  root: string;
  config: ScopeKnipConfig;
  members: string[];
  exclusions: Map<string, string>;
  /** GitLab #2324: the sentence refusing this graph's configuration; its run ends as not assessed with it. */
  refusal?: string;
}

// Resolve the graph once, before projecting it onto the requested subtree. Membership and
// exclusions belong to the configuration root, not to the CLI entry point. Executable configs
// may add members beyond manifests. Preserve their execution context and mark unknown membership
// incomplete; the real Knip child is the sole evaluator of that config.
async function configuredKnipGraph(root: string): Promise<KnipGraph | undefined> {
  const config = scopeKnipConfig(root);
  if (!config) return undefined;
  const inventory = discoverWorkspaceInventory(root);
  const exclusions = workspaceExclusions(root);
  const hasConfiguredWorkspaces = "value" in config && config.value.workspaces
    && typeof config.value.workspaces === "object" && !Array.isArray(config.value.workspaces);
  // Knip also builds its graph from package-manager declarations. A static root config's global
  // entry/project/ignore settings remain authoritative even without an explicit workspaces key.
  if ("value" in config && !hasConfiguredWorkspaces
    && !inventory.packages.some((pkg) => pkg.dir !== ".") && exclusions.size === 0) return undefined;
  const configured = await configuredKnipWorkspaceDirs(root, config);
  return {
    root, config, exclusions,
    members: [...new Set([
      root,
      ...inventory.packages.map((pkg) => join(root, pkg.dir)),
      ...configured.dirs,
      ...exclusions.keys(),
    ])].sort((left, right) => right.length - left.length),
    ...(configured.refusal ? { refusal: configured.refusal } : {}),
  };
}

async function effectiveKnipGraph(dir: string): Promise<KnipGraph | undefined> {
  let candidate = dir;
  for (;;) {
    const graph = await configuredKnipGraph(candidate);
    // A refused configuration governs the target only where its members reach it, as an accepted one does: its run then
    // says why it was not assessed (!367 367-R1-2), and an unrelated configuration above the target is passed by
    // (367-S2-1).
    if (graph && (candidate === dir || "unresolved" in graph.config
      || graph.members.some((member) => member !== graph.root
        && (withinDirectory(dir, member) || withinDirectory(member, dir))))) return graph;
    // Match the product inventory's repository boundary, including worktree .git files. An
    // unknown config outside a separately rooted target has no authority over that target.
    if (existsSync(join(candidate, ".git"))) return undefined;
    const parent = dirname(candidate);
    if (parent === candidate) return undefined;
    candidate = parent;
  }
}

const knipGraph = await effectiveKnipGraph(targetDir);
const scopes = knipGraph
  ? [...new Set([targetDir, ...knipGraph.members.filter((dir) => withinDirectory(dir, targetDir))])]
  : packageWorkspaceDirs.length ? packageWorkspaceDirs : [targetDir];
const excludedWorkspaceReasons = new Map<string, string>();
for (const [dir, reason] of knipGraph?.exclusions ?? workspaceExclusions(targetDir)) {
  if (withinDirectory(dir, targetDir)) excludedWorkspaceReasons.set(scopeLabel(dir), reason);
  else if (withinDirectory(targetDir, dir)) excludedWorkspaceReasons.set("(repo root)", reason);
}
const workspacePackageNames = new Set<string>();
for (const scope of scopes) {
  try {
    const parsed = JSON.parse(readRegularFileText(join(scope, "package.json"))) as { name?: unknown };
    if (typeof parsed.name === "string") workspacePackageNames.add(parsed.name);
  } catch {
    // A missing/malformed manifest asserts no workspace package identity.
  }
}

// The settings check, loaded by an executable configuration's wrapper inside the knip child (GitLab #2324).
const KNIP_SETTINGS_MODULE = fileURLToPath(new URL("../scan/knip-settings.ts", import.meta.url));

// One knip invocation against `dir`. `config`, when given, is written as HARVEY_KNIP_CONFIG and
// forced with `-c`; when undefined, knip runs against the scope's own config untouched. Throws on
// timeout, a non-zero exit (knip aborts with exit 2 when it can't LOAD a config it needs to resolve
// — the #810 missing-deps case), or non-JSON stdout.
// GitLab #2324: KNIP_HARVEY_VALUES are written over the client's settings in both arms. An executable configuration is
// the client's own code, which knip runs as on main; its resolved object is checked inside the child before knip uses
// it, against `boundary` (the audit target, or the graph root knip runs from), and the verdict comes back through a
// file in Harvey's own temporary folder. A refusal there, or a report naming a file outside `boundary`, is a
// KnipConfigRefusal, which the caller does not retry.
// GitLab #3535: both arms hand knip a wrapper, which has knip's own code compute the workspace folders and judges those
// (keepKnipInside, src/scan/knip-settings.ts), so the folders judged are the ones the run reads. The wrapper's first
// import is the guard, which judges every module loaded after it, the project's executable knip configuration included.
// !367 367-S1-3: Harvey's configuration file is written into that temporary folder and passed to knip as an absolute
// -c path (knip's createOptions takes it as written and uses its location only to print hints), never into the client's
// checkout, where a committed link at the fixed name turned the write into an overwrite of a file outside the target.
function execKnip(
  dir: string,
  config: Record<string, unknown> | undefined,
  executablePath?: string,
  packageConfig: Record<string, unknown> = {},
  inventory: ProductSourceInventory = productSourceInventoryForTarget(dir),
  boundary: string = dir,
): { report: KnipReport; settingsNotApplied: string[]; unverifiedResults: DroppedKnipResults } {
  const plainArgs = ["--reporter", "json", "--no-exit-code"];
  let args = plainArgs;
  const cleanups: Array<() => void> = [];
  let verdictPath: string | undefined;
  // GitLab #2349: one folder per run holds Harvey's configuration, the verdict, the sandbox profile and the child's
  // HOME and TMPDIR; it is the only place the child may write, and it is deleted after the run.
  const configDir = realpathSync.native(mkdtempSync(join(tmpdir(), "harvey-knip-")));
  cleanups.push(() => rmSync(configDir, { recursive: true, force: true }));
  const childHome = join(configDir, "home");
  const childTmp = join(configDir, "tmp");
  mkdirSync(childHome);
  mkdirSync(childTmp);
  const harvey = harveyReadAccess(repoRoot, KNIP_SETTINGS_MODULE);
  if (config) {
    const configPath = join(configDir, ".knip.harvey.ts");
    const staticPath = join(configDir, HARVEY_KNIP_CONFIG);
    verdictPath = join(configDir, "verdict.json");
    writeFileSync(staticPath, JSON.stringify({ ...config, ...KNIP_HARVEY_VALUES }));
    const guardPath = join(configDir, ".knip.harvey.guard.ts");
    const root = realOrSelf(readRootFor(boundary));
    writeFileSync(guardPath, [
      `import { writeFileSync } from "node:fs";`,
      `import { judgeModuleLoads } from ${JSON.stringify(KNIP_SETTINGS_MODULE)};`,
      `const verdictPath = ${JSON.stringify(verdictPath)};`,
      "const said = {};",
      "export const say = (part: object): void => writeFileSync(verdictPath, JSON.stringify(Object.assign(said, part)));",
      `judgeModuleLoads(${JSON.stringify([root, configDir, ...harvey.readTrees, ...harvey.readFiles])}, () => say({ outsideLoad: true }));`,
      "",
    ].join("\n"));
    const guard = `import { say } from ${JSON.stringify(guardPath)};`;
    const shared = [
      `import { readFileSync } from "node:fs";`,
      `import { keepKnipInside, KNIP_HARVEY_VALUES, KnipConfigRefusal, knipSettingsNotApplied, refuseUnusableKnipSettings } from ${JSON.stringify(KNIP_SETTINGS_MODULE)};`,
      `const staticPath = ${JSON.stringify(staticPath)};`,
      "async function judged<T>(check: () => T | Promise<T>): Promise<T> {",
      "  try {",
      "    return await check();",
      "  } catch (error) {",
      "    if (error instanceof KnipConfigRefusal) say({ refusal: error.message });",
      "    throw error;",
      "  }",
      "}",
      "const keepInside = (config: Record<string, unknown>): Promise<void> =>",
      `  judged(() => keepKnipInside(config, staticPath, ${JSON.stringify(root)}, () => say({ unjudged: true })));`,
    ];
    if (executablePath) {
      const inventoryIgnore = productInventoryKnipIgnore(inventory);
      const linkedDirectories = linkedDirectoryGlobs(inventory);
      writeFileSync(configPath, [
        guard,
        `import original from ${JSON.stringify(resolve(executablePath))};`,
        ...shared,
        `const packageConfig = ${JSON.stringify(packageConfig)};`,
        `const inventoryIgnore = ${JSON.stringify(inventoryIgnore)};`,
        `const linkedDirectories = ${JSON.stringify(linkedDirectories)};`,
        `const boundary = ${JSON.stringify(resolve(boundary))};`,
        "export default async function harveyKnipConfig(options: unknown) {",
        "  const resolved = typeof original === \"function\" ? await original(options) : await original;",
        "  if (!resolved || typeof resolved !== \"object\" || Array.isArray(resolved)) throw new Error(\"Knip config did not resolve to an object\");",
        "  const merged = { ...packageConfig, ...resolved };",
        "  await judged(() => refuseUnusableKnipSettings(merged, process.cwd(), boundary, { quote: false }));",
        "  say({ notApplied: knipSettingsNotApplied(merged) });",
        "  const existingIgnore = typeof merged.ignore === \"string\" ? [merged.ignore] : Array.isArray(merged.ignore) ? merged.ignore.filter((value): value is string => typeof value === \"string\") : [];",
        "  const existingWorkspaces = typeof merged.ignoreWorkspaces === \"string\" ? [merged.ignoreWorkspaces] : Array.isArray(merged.ignoreWorkspaces) ? merged.ignoreWorkspaces.filter((value): value is string => typeof value === \"string\") : [];",
        "  const config = { ...merged, ...KNIP_HARVEY_VALUES, ignoreExportsUsedInFile: merged.ignoreExportsUsedInFile ?? { interface: true, type: true }, ignore: [...new Set([...existingIgnore, ...inventoryIgnore])], ignoreWorkspaces: [...new Set([...existingWorkspaces, ...linkedDirectories])] };",
        "  await keepInside(config);",
        "  return config;",
        "}",
        "",
      ].join("\n"));
    } else {
      writeFileSync(configPath, [
        guard,
        ...shared,
        "export default async function harveyKnipConfig() {",
        "  const config = JSON.parse(readFileSync(staticPath, \"utf8\")) as Record<string, unknown>;",
        "  await keepInside(config);",
        "  return config;",
        "}",
        "",
      ].join("\n"));
    }
    args = ["-c", configPath, ...plainArgs];
  }
  // The child may rewrite the verdict: it is read without following a link or blocking (373-S1-3), and only a refusal
  // sentence of the settings module's own grammar and known setting names reach the client (373-S1-2).
  const verdict = (): { refusal?: unknown; notApplied?: unknown; outsideLoad?: unknown; unjudged?: unknown } => {
    const text = verdictPath ? readChildFile(verdictPath) : undefined;
    try {
      return text ? JSON.parse(text) as ReturnType<typeof verdict> : {};
    } catch {
      return {};
    }
  };
  let command = { file: knipBin, args };
  if (knipSandbox.kind === "seatbelt") {
    // 373-S1-1, 373-R1-3: reads are anchored at the boundary (the audit target, or the graph root that owns it), and stop
    // there (GitLab #2383): nothing above it, and not its .git contents or its node_modules state files (GitLab #2412).
    const client = clientReadRoot(readRootFor(boundary), homedir());
    const profilePath = join(configDir, "knip.sb");
    writeFileSync(profilePath, seatbeltProfile({
      readTrees: [client, ...harvey.readTrees, configDir],
      readFiles: [...harvey.readFiles, ...knipSandbox.nodeFiles],
      writeTrees: [childHome, childTmp],
      writeFiles: verdictPath ? [verdictPath] : [],
      metadataTrees: harvey.metadataTrees,
      withoutLocalState: [client],
    }));
    command = seatbeltCommand(profilePath, process.execPath, [knipEntryScript(repoRoot), ...args]);
  }
  try {
    let out: Buffer;
    try {
      out = execFileSync(command.file, command.args, {
        cwd: dir,
        env: knipChildEnv(childHome, childTmp),
        stdio: ["ignore", "pipe", "pipe"],
        timeout: TIMEOUT_MS,
        killSignal: "SIGKILL",
      });
    } catch (err) {
      const { refusal, outsideLoad } = verdict();
      if (refusal !== undefined) throw new KnipConfigRefusal(childRefusalSentence(refusal));
      if (outsideLoad === true && !isTimeout(err)) throw Object.assign(new KnipOutputError(UNCONFIRMED_CONFIGURATION_REASON), { stderr: (err as { stderr?: unknown }).stderr });
      throw err;
    }
    const { unjudged, outsideLoad } = verdict();
    if (unjudged === true) throw new KnipConfigRefusal(UNCONFIRMED_WORKSPACES_REFUSAL);
    if (outsideLoad === true) throw new KnipOutputError(UNCONFIRMED_CONFIGURATION_REASON);
    let report: KnipReport;
    try {
      report = JSON.parse(out.toString("utf8")) as KnipReport;
    } catch {
      // The parser's message quotes the output, which the client's configuration code can write to (373-S1-2).
      throw Object.assign(new KnipOutputError("the dead-code engine's report was not valid JSON"), { output: excerpt(out.toString("utf8"), 300) });
    }
    // GitLab #2473: a report missing a part Harvey reads is a failed report, refused here with its field named, before
    // anything reads it; the configuration can write the report.
    const shapeProblem = knipReportShapeProblem(report);
    if (shapeProblem !== undefined) throw new KnipOutputError(`the dead-code engine's report did not have the shape Harvey reads: ${shapeProblem}`);
    refuseKnipReportOutside(report, dir, boundary);
    // 414-R4-2, 414-S4-1: one canonical spelling per file, so the text cache below is keyed by the file, not by how
    // the report wrote its name.
    normalizeKnipReportPaths(report, dir, realOrSelf(dir));
    // GitLab #2371, 396-R1-2: the configuration can write this report itself. Names the project holds are kept as written;
    // any other name is redacted, and a result naming no file in the project is dropped and counted.
    const statSafeOrUndefined = (path: string): ReturnType<typeof statSafe> => {
      try {
        return statSafe(path);
      } catch {
        return undefined;
      }
    };
    const reportedFile = (relPath: string): ReturnType<typeof statSafe> => statSafeOrUndefined(resolve(dir, relPath));
    // Each file is read once however it is named, keyed by its device and inode (a link, or a name differing only in case
    // or Unicode form on a file system that ignores them, is the same file), and no more than KNIP_SEARCH_LIMIT
    // characters are held in all.
    const texts = createCitedFileReader(KNIP_SEARCH_LIMIT);
    const fileText = (relPath: string): string | undefined =>
      texts.read(resolve(dir, relPath), KNIP_CITED_FILE_LIMIT, (path) => readFileInsideOrUndefined(boundary, path))?.text;
    // GitLab #2452: a name spelling the audited folder, the operator's home or temporary folder, the run's own folder (the
    // child's HOME and TMPDIR), the Node binary's path or the host name is withheld.
    const machine = machineValueMatcher(
      [dir, boundary, readRootFor(boundary), targetDir, homedir(), tmpdir(), configDir, process.execPath, dirname(process.execPath)],
      [hostname()],
    );
    const verified = verifiedKnipReport(report, (relPath) => reportedFile(relPath)?.isFile() ?? false, fileText, redactHeld, machine);
    return { report: verified.report, settingsNotApplied: childNotApplied(verdict().notApplied), unverifiedResults: verified.droppedBy };
  } finally {
    for (const cleanup of cleanups) cleanup();
  }
}

function stringList(value: unknown): string[] {
  return typeof value === "string" ? [value] : Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

function withProductInventoryIgnore(config: Record<string, unknown>, inventory: ProductSourceInventory): Record<string, unknown> {
  const generated = productInventoryKnipIgnore(inventory);
  return {
    ...config,
    ignore: [...new Set([...stringList(config.ignore), ...generated])],
    ignoreWorkspaces: [...new Set([...stringList(config.ignoreWorkspaces), ...linkedDirectoryGlobs(inventory)])],
  };
}

// GitLab #2499 (457-R1-1): the folders this run found it may not list, as detectTargetFramework's source loader is
// told them (`root`-relative, a directory with a trailing `/`), so it leaves them out as the other walks do.
function unlistableFolders(root: string, inventory: ProductSourceInventory): Pick<ReadonlySet<string>, "has"> {
  const folders = new Set<string>();
  for (const gap of inventory.unresolvedConfigurations) if (gap.kind === "unreadable") folders.add(gap.path);
  for (const folder of unreadablePaths) {
    const inside = relative(root, join(targetDir, folder)).split(sep).join("/");
    if (inside !== "" && inside !== ".." && !inside.startsWith("../")) folders.add(folder.endsWith("/") ? `${inside}/` : inside);
  }
  return withUnlistedNames(inventory, root, folders);
}

function sourceOnlyKnipConfig(dir: string, inventory: ProductSourceInventory, graph?: KnipGraph): Record<string, unknown> {
  const config = buildDegradedKnipConfig(detectTargetFramework(dir, { root: dir, inventory, disclosedUnreadable: unlistableFolders(dir, inventory) }), KNIP_PLUGIN_NAMES);
  const project = ["**/*.{js,mjs,cjs,jsx,ts,tsx,mts,cts}"];
  const members = graph?.members ?? discoverTargets(dir).apps.map((app) => app.path);
  const workspaces = Object.fromEntries([...new Set([dir, ...members])].map((member) => {
    const memberInventory = productSourceInventoryForScope(dir, member, inventory);
    const inferred = member === dir ? config
      : buildDegradedKnipConfig(detectTargetFramework(member, { root: member, inventory: memberInventory, disclosedUnreadable: unlistableFolders(member, memberInventory) }), KNIP_PLUGIN_NAMES);
    return [relative(dir, member).replaceAll("\\", "/") || ".", { entry: inferred.entry, project }];
  }));
  // Knip shallow-merges package.json#knip even with -c. Reset authored selection/report settings
  // and replace every workspace override to keep member plugins disabled and cover the declared
  // source-only population. Explicit '.' preserves root entries.
  return withProductInventoryIgnore({
    ...config, project, workspaces,
    include: [], exclude: [], rules: {}, paths: {},
    ignore: [], ignoreFiles: [], ignoreWorkspaces: [], ignoreIssues: {},
    ignoreDependencies: [], ignoreBinaries: [], ignoreMembers: [], ignoreUnresolved: [],
    compilers: {}, syncCompilers: {}, asyncCompilers: {}, tags: [],
    includeEntryExports: false, treatConfigHintsAsErrors: false,
  }, inventory);
}

// #696: a config-less scope's unused-FILE findings are contingent on the entry graph WE inferred,
// so `entriesInferred` is threaded out to knipToFindings to down-rank them to review tier — a scope
// that supplied its own config keeps confirmed file findings.
// #810: `pluginsDisabled`/`reducedReason` mark a scope that only ran after the degraded retry
// (knip couldn't load the target's config/plugin configs — the missing-node_modules case).
interface KnipRunResult {
  report: KnipReport;
  entriesInferred: boolean;
  pluginsDisabled: boolean;
  reducedReason?: string;
  populationChange?: string;
  /** The client's knip settings Harvey wrote its own value over (GitLab #2324, M5-CONFIG-00). */
  settingsNotApplied: string[];
  /** Results in knip's report that named no file in the project, or past its search limit, dropped (396-R1-2, 396-R2-1, M5-00). */
  unverifiedResults: DroppedKnipResults;
}

function runKnip(
  dir: string,
  inventory: ProductSourceInventory,
  graph: KnipGraph | undefined,
  boundary: string,
): KnipRunResult {
  // First-attempt config: an inferred config for a config-less scope (#696), the
  // ignoreExportsUsedInFile default merged into a mergeable scope config (#695), or undefined to run
  // the scope's own config untouched (unmergeable knip.ts/js, or one already setting the default).
  const existing = scopeKnipConfig(dir);
  // GitLab #2324: a static configuration (package.json#knip under the file) is checked before knip starts. A refusal ends
  // this run as not assessed with its sentence; it is not retried, because the reduced tier would measure a different
  // population from the one the client configured. A member's configuration may reach a sibling member: the boundary is
  // the audit target, not the member knip runs in (!367 367-R1-1).
  if (existing && "value" in existing) refuseUnusableKnipSettings(existing.value, dir, boundary, { quote: withinDirectory(dir, targetDir) });
  const staticNotApplied = existing && "value" in existing ? knipSettingsNotApplied(existing.value) : [];
  let config: Record<string, unknown> | undefined;
  let configurationError: unknown;
  let entriesInferred = false;
  try {
    if (existing && "unresolved" in existing) {
      if (!existing.executablePath) {
        throw new Error(`Knip config is not a fully static object, so Harvey's product-source exclusions were not applied: ${existing.unresolved}`);
      }
      // Executable configs are merged at runtime by a wrapper. That preserves provider imports and
      // dynamic values while still applying the same product inventory as every static config.
      config = {};
    } else if (existing === undefined) {
      // No config of its own: knip can't infer non-app entries (tests above all) and floods the
      // unused-files list. Generate framework-derived + universal entry globs so it doesn't (#696).
      const framework = detectTargetFramework(dir, { root: dir, inventory, disclosedUnreadable: unlistableFolders(dir, inventory) });
      config = buildInferredKnipConfig(framework);
      // A package-manager workspace may keep Vite in the root manifest while the member owns the
      // Vite config. Knip's direct-member run does not inherit that dependency declaration, so its
      // plugin stays off even though Node can resolve the installed provider. Explicitly enable the
      // plugin only at that proven boundary; it then executes the member config just as Knip's root
      // workspace run does, while an uninstalled provider still follows the existing reduced tier.
      if (framework === "vite" && isViteResolvable(dir)) config.vite = {};
      entriesInferred = true;
    } else if (!("ignoreExportsUsedInFile" in existing.value)) {
      // The scope HAS its own config: merge only the ignoreExportsUsedInFile default, never override
      // its entries — they know their app (#695).
      config = { ...existing.value, ignoreExportsUsedInFile: { interface: true, type: true } };
    } else {
      config = existing.value;
    }
  } catch (err) {
    // Preserve the failure for the existing source-only retry. Running the target config without
    // inventory exclusions could succeed while silently restoring generated or vendored files.
    configurationError = err;
    config = undefined;
    entriesInferred = false;
  }
  const initialPaths = sourceFilePaths(dir, inventory);
  try {
    if (configurationError) throw configurationError;
    // GitLab #2351: this attempt loads the project's configuration files, whether or not it then succeeds (M5-SCOPE-00).
    knipRanClientConfiguration = true;
    const { report, settingsNotApplied, unverifiedResults } = execKnip(
      dir,
      config ? withProductInventoryIgnore(config, inventory) : undefined,
      existing?.executablePath,
      existing?.packageConfig,
      inventory,
      boundary,
    );
    return { report, entriesInferred, pluginsDisabled: false, settingsNotApplied: [...new Set([...staticNotApplied, ...settingsNotApplied])].sort(), unverifiedResults };
  } catch (err) {
    // #810: knip most often fails here because it tried to LOAD the target's own knip config or a
    // framework plugin config (vite.config.ts, next.config.ts, ...) whose imports don't resolve —
    // the "NEEDS the target's node_modules" prereq. Retry ONCE with every knip plugin disabled and
    // Harvey-inferred entries, so no target config file is loaded at all and dead code is reported
    // from source alone. A timeout is a different failure (a hang, #505) — don't retry it into a
    // second full timeout; and with no plugin list we can't build the retry config. Either way, let
    // the original error propagate to the M5-00 gap disclosure — fail loud, never a silent degrade.
    if (isTimeout(err) || err instanceof KnipConfigRefusal || KNIP_PLUGIN_NAMES.length === 0) throw err;
    // An executed target config may have changed source or dependency inputs. Keep framework
    // detection fresh here instead of reusing the pre-child inventory across that boundary.
    const retryInventory = productSourceInventoryForTarget(dir);
    const retryPaths = sourceFilePaths(dir, retryInventory);
    const initialDigest = digestObservedPaths(initialPaths);
    const retryDigest = digestObservedPaths(retryPaths);
    const populationChange = initialDigest !== retryDigest
      ? `Knip's product source population changed before its source-only retry: initial ${initialPaths.length} file(s), paths SHA-256 ${initialDigest}; retry ${retryPaths.length} file(s), paths SHA-256 ${retryDigest}. The original population receipt is incomplete; retry findings remain available for review. Rerun after source and configuration inputs are stable.`
      : undefined;
    const { report, unverifiedResults } = execKnip(
      dir,
      sourceOnlyKnipConfig(dir, retryInventory, graph),
      undefined,
      {},
      retryInventory,
      boundary,
    );
    console.error(knipOperatorLine(scopeLabel(dir), err));
    return { report, entriesInferred: true, pluginsDisabled: true, reducedReason: knipFailureReason(err), populationChange, settingsNotApplied: [], unverifiedResults };
  }
}

// #1871: an incomplete dependency-preparation receipt means any surviving target node_modules is
// rejected input. Do not make the normal first attempt: it may execute the target's own Knip or
// framework/provider config against that partial tree. Start directly in the same source-only tier
// as #810's retry, with every plugin disabled and Harvey-inferred entries. An empty live plugin
// catalog leaves no complete disable list; abort into M5-00 before starting Knip.
function runKnipDegraded(
  dir: string,
  reason: string,
  inventory: ProductSourceInventory,
  graph: KnipGraph | undefined,
  boundary: string,
): KnipRunResult {
  if (KNIP_PLUGIN_NAMES.length === 0) throw new Error("Knip's live plugin catalog is empty; safe source-only execution cannot be proven");
  const { report, unverifiedResults } = execKnip(
    dir,
    sourceOnlyKnipConfig(dir, inventory, graph),
    undefined,
    {},
    inventory,
    boundary,
  );
  return { report, entriesInferred: true, pluginsDisabled: true, reducedReason: reason, settingsNotApplied: [], unverifiedResults };
}

function lineCount(dir: string, relPath: string): number | undefined {
  const text = readCitedTextInside(dir, relPath, KNIP_CITED_FILE_LIMIT);
  return text === undefined ? undefined : text.split("\n").length;
}

// #360/#399: collect the security-relevant source subset for the diverged-clone pass. Skips the
// same generated/vendored/build shapes JSCPD_IGNORE_GLOBS excludes from M4, plus tests — a
// drifted copy inside a test file is not a per-handler authorization drift, and test suites
// legitimately repeat near-identical setup. A file is admitted on EITHER signal: its path names
// an auth/guard/middleware/security concern (touchesSecurityPath, v1/#360), or its body scopes a
// supabase query by a tenant key regardless of path (touchesTenantSupabasePath, v2/#399) — the
// per-entity lib/ai/tools/*/lib/stores/* copy-paste vein #399 measured outside the v1 vocabulary.
// #505: this pass is an in-process directory walk (already excluding node_modules/dist/etc via
// SKIP_DIRS), not an external tool invocation — it isn't what the issue found hanging, so it stays
// whole-target rather than per-workspace.
const SOURCE_EXT = /\.(ts|tsx|js|jsx|mjs|cjs)$/;
const SKIP_FILE = /(\.gen\.ts|\.test\.|\.spec\.)|^(database\.types|types_db)\.ts$/;

function excludedProductPath(relPath: string): boolean {
  return sourceInventory.excludedDirectoryFor(relPath) !== undefined;
}

// GitLab #2499: a folder the process may not list is recorded and read as empty, so one of them does not end every
// in-process walk below (and with it the findings file); M4-UNREAD-00 names each, relative to the target. The target
// itself, or a folder outside it, is not a folder inside the project, so its error still ends the run.
function listFolder(dir: string, rel: string): ReturnType<typeof readEntriesSafe>["entries"] {
  const path = join(dir, rel);
  try {
    return readEntriesSafe(path).entries.filter((entry) => {
      // GitLab #4000: a FIFO, socket or device (or a link to one) is never opened by a walk; M4-SPECIAL-00 names it.
      if (entry.isDirectory || !isSpecialFile(entry.path)) return true;
      const named = relative(targetDir, entry.path).split(sep).join("/");
      if (named !== ".." && !named.startsWith("../")) specialPaths.add(named);
      return false;
    });
  } catch (error) {
    const named = relative(targetDir, path).split(sep).join("/");
    if (named === "" || named === ".." || named.startsWith("../") || isAbsolute(named) || !isUnreadablePathError(error)) throw error;
    unreadablePaths.add(`${named}/`);
    return [];
  }
}

// 457-R1-3: the same for a source file the process may not read; named without a trailing `/`.
function readSource(dir: string, relPath: string): string | undefined {
  try {
    return readRegularFileText(join(dir, relPath));
  } catch (error) {
    if (!isUnreadablePathError(error)) throw error;
    unreadablePaths.add(relPath);
    return undefined;
  }
}

// GitLab #2146: the same walk lists every Prisma schema file (`prismaSchemas`, relative paths), which is where the
// diverged pass reads the target's own tenant key (prismaTenantKeys). A schema is read only as a regular file inside the
// target of at most PRISMA_SCHEMA_LIMIT bytes (PR 47 review 47-S1-1); one it does not read is disclosed in M4-TKEY-00.
const PRISMA_SCHEMA_LIMIT = 2 * 1024 * 1024;
// GitLab#3179: the same walk counts every other file the shared source inventory names a language for (sourceLanguage), by
// that language, for M5-00's method note. A JavaScript or TypeScript file the product walk does not admit (a test, a
// generated name, an .mts file) is counted under its own language, so the note is said only of a tree that holds none at all.
function securityPathFiles(dir: string, rel = "", observed?: Set<string>, walked: WalkedFolders = new WalkedFolders(join(dir, rel)), prismaSchemas?: string[], languages?: Map<string, number>): SecurityPathFile[] {
  const files: SecurityPathFile[] = [];
  for (const entry of listFolder(dir, rel)) {
    const relPath = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory) {
      if (!excludedProductPath(relPath) && walked.enter(entry)) files.push(...securityPathFiles(dir, relPath, observed, walked, prismaSchemas, languages));
    } else if (prismaSchemas && !excludedProductPath(relPath) && entry.name.endsWith(".prisma")) {
      prismaSchemas.push(relPath);
    } else if (!excludedProductPath(relPath) && SOURCE_EXT.test(entry.name) && !SKIP_FILE.test(entry.name)) {
      observed?.add(relPath);
      const source = readSource(dir, relPath);
      if (source === undefined) continue;
      if (touchesSecurityPath(relPath) || touchesTenantSupabasePath(source)) files.push({ path: relPath, source });
    } else if (languages && !excludedProductPath(relPath)) {
      const language = sourceLanguage(entry.name);
      if (language) languages.set(language, (languages.get(language) ?? 0) + 1);
    }
  }
  return files;
}

// #809: every eligible source file, for the opt-in --whole-repo-diverged pass. Same skip rules as
// securityPathFiles (generated/vendored/build dirs, test files) minus the security-relevance gate
// — the caller excludes securityPathFiles' admitted set from this to avoid double-reporting the
// same family once under each taxonomy.
function allSourceFiles(dir: string, rel = "", walked: WalkedFolders = new WalkedFolders(join(dir, rel))): SecurityPathFile[] {
  const files: SecurityPathFile[] = [];
  for (const entry of listFolder(dir, rel)) {
    const relPath = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory) {
      if (!excludedProductPath(relPath) && walked.enter(entry)) files.push(...allSourceFiles(dir, relPath, walked));
    } else if (!excludedProductPath(relPath) && SOURCE_EXT.test(entry.name) && !SKIP_FILE.test(entry.name)) {
      const source = readSource(dir, relPath);
      if (source !== undefined) files.push({ path: relPath, source });
    }
  }
  return files;
}

// #580: filesystem facts for src/quality-scan.ts's knipEntryUncertainReason. countSourceFiles
// reuses the same SKIP_DIRS/SOURCE_EXT/SKIP_FILE walk shape as securityPathFiles above (total
// count instead of a security-relevant subset) so the ratio denominator matches what knip could
// plausibly have scanned.
function countSourceFiles(dir: string, rel = "", inventory: ProductSourceInventory = sourceInventory): number {
  return sourceFilePaths(dir, inventory, rel).length;
}

function sourceFilePaths(dir: string, inventory: ProductSourceInventory, rel = "", walked: WalkedFolders = new WalkedFolders(join(dir, rel))): string[] {
  const paths: string[] = [];
  for (const entry of listFolder(dir, rel)) {
    const relPath = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory) {
      if (!inventory.excludedDirectoryFor(relPath) && walked.enter(entry)) paths.push(...sourceFilePaths(dir, inventory, relPath, walked));
    } else if (!inventory.excludedDirectoryFor(relPath) && SOURCE_EXT.test(entry.name) && !SKIP_FILE.test(entry.name)) {
      paths.push(relPath);
    }
  }
  return paths;
}

// #1080: deliberately its OWN walk, not countSourceFiles'/securityPathFiles' — those already skip
// generated/vendor/patches/demo-named directories before a file is ever seen, which would make every
// one of JSCPD_DISCLOSED_GLOBS's counts read as zero. This walk only skips the build-artifact dirs
// (node_modules/dist/.next/.git — the ones deliberately NOT in JSCPD_DISCLOSED_GLOBS, see its header)
// so it actually visits the files the disclosed globs are about.
// GitLab#3179: because it enters the excluded folders too, it also counts every JavaScript or TypeScript file of the tree
// outside dependency stores and git metadata, generated or not, so M5-00's method note is said only of a tree with none.
let javaScriptFilesInTree = 0;
function tallyJscpdIgnoredFiles(dir: string, rel = ""): JscpdGlobMatch[] {
  const configured = sourceInventory.exclusionsByName()
    .filter((entry) => entry.path !== "node_modules" && entry.path !== ".git")
    .map((entry) => ({ glob: sourceExclusionGlob(entry), reason: entry.reason, path: entry.path, match: entry.match }));
  // Configured directories are the primary allocation. A generated filename inside a package store
  // is one physical exclusion, so it contributes once here while the configured reason remains visible.
  const tally = jscpdExclusionTally([...configured, ...JSCPD_DISCLOSED_GLOBS.map((glob) => ({ glob, reason: JSCPD_GENERATED_GLOB_REASONS[glob], path: undefined, match: undefined }))]);
  const walked = new WalkedFolders(join(dir, rel));
  const walk = (curRel: string): void => {
    for (const entry of listFolder(dir, curRel)) {
      const relPath = curRel ? `${curRel}/${entry.name}` : entry.name;
      if (entry.isDirectory) {
        // The M4 run skips configured output/store directories, but this disclosure walk must
        // enter them to count the exact omitted population. Git metadata and installed dependency
        // trees are universal exclusions and intentionally have no client-facing denominator.
        if (!sourceInventory.exclusionsFor(relPath).some((exclusion) => exclusion.path === "node_modules" || exclusion.path === ".git") && walked.enter(entry)) walk(relPath);
        continue;
      }
      if (sourceLanguage(entry.name) === "javascript/typescript") javaScriptFilesInTree += 1;
      tally.count(relPath);
    }
  };
  walk(rel);
  return tally.rows();
}

const VITE_CONFIG_NAMES = ["vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.cjs", "vite.config.mts", "vite.config.cts"];

function hasViteEntryMarkers(dir: string): boolean {
  return VITE_CONFIG_NAMES.some((f) => existsSync(join(dir, f))) || existsSync(join(dir, "index.html"));
}

// Walks node_modules up the directory tree the way Node's own module resolution does — MEASURED
// (2026-07-18) as the actual gate on whether knip's Vite plugin excludes vite.config.ts from the
// unused-files list: a fixture with `vite` declared in package.json but not installed still
// reported vite.config.ts unused; installing it (`npm install vite`) stopped that. Declared-in-
// package.json alone is not enough signal — resolvability is.
function isViteResolvable(dir: string): boolean {
  let cur = dir;
  for (;;) {
    if (existsSync(join(cur, "node_modules", "vite"))) return true;
    const parent = dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

const jscpdReports: JscpdReport[] = [];
const jscpdGaps: ScanGap[] = [];
const knipReports: KnipReport[] = [];
// GitLab#4210: a gap's `reason` is held masked and bounded; `key` is its whole text, which tells two of them apart. Each
// entry is written out here: src/evidence-source-text.test.ts reads a helper around it as printing the raw text.
const knipGaps: ScanGap[] = knipWorkspaceDiscoveryFailures.map((reason) => ({ scope: "(repo root)", kind: "discovery", key: reason, reason: rowText(reason) }));
for (const gap of sourceRowGaps(sourceInventory.unresolvedConfigurations)) {
  jscpdGaps.push({ ...gap, scope: "(whole repo product inventory)" });
}
const knipUncertainScopes: ScanGap[] = [];
// GitLab#3179: the knip failures of runs from a folder with no package.json (see the knip loop).
const manifestlessKnipFailures = new Set<ScanGap>();
// GitLab #2324: the client's knip settings Harvey wrote its own value over, named in M5-CONFIG-00.
const knipSettingsNotAppliedNames = new Set<string>();
// #810: scopes that only produced findings after the degraded (all-plugins-disabled) retry.
const knipReducedScopes: ScanGap[] = [];
// GitLab #2351: whether any knip run loaded the project's configuration files, and what in the target names a file
// outside it, read before any knip child starts. Both are said in M5-SCOPE-00.
let knipRanClientConfiguration = false;
const outwardReferences = outwardKnipReferences(targetDir, (relPath) => sourceInventory.excludedDirectoryFor(relPath) !== undefined);

// Root workspace exclusions survive a successful child exit. Reconcile each product-inventory
// member with the executed graph before marking its source population examined.
function rootGraphExclusion(graph: KnipGraph, scope: string): string | undefined {
  const config = graph.config;
  const owner = graph.members.find((dir) => withinDirectory(scope, dir)) ?? graph.root;
  const member = relative(graph.root, owner).replaceAll("\\", "/") || ".";
  if ("unresolved" in config) {
    return `Knip's root workspace configuration could not be inspected for ${member}; its examined population is unverified`;
  }
  const patterns = config.value.ignoreWorkspaces;
  if (!Array.isArray(patterns)) return undefined;
  const active = patterns.filter((pattern): pattern is string => typeof pattern === "string" && !pattern.endsWith("!"));
  const exceptions = active.filter((pattern) => pattern.startsWith("!")).map((pattern) => pattern.slice(1));
  let matcher: { isMatch: (path: string, pattern: string, options?: { ignore?: string[] }) => boolean };
  try {
    const knipRequire = createRequire(realpathSync.native(join(repoRoot, "node_modules", "knip", "package.json")));
    matcher = knipRequire("picomatch") as typeof matcher;
  } catch (err) {
    return `Knip's workspace matcher could not be loaded for ${member}; its examined population is unverified: ${err instanceof Error ? err.message : String(err)}`;
  }
  const ignored = active.find((pattern) => !pattern.startsWith("!")
    && matcher.isMatch(member, pattern.replace(/^\.\//, ""), { ignore: exceptions }));
  // !367 367-S2-1: a pattern from a configuration above the target is not quoted.
  const via = withinDirectory(graph.root, targetDir) ? ` via ${ignored}` : "";
  return ignored ? `Knip root configuration ignoreWorkspaces includes ${member}${via}; this product source population was not assessed` : undefined;
}
// #696: files whose scope had Harvey-inferred entries — their unused-FILE findings are review tier.
const inferredEntryFiles = new Set<string>();
// #1050: the same scopes' package.json paths — their unused-DEPENDENCY findings are review tier for
// the same reason (config-only usages are invisible when the config could not be resolved).
const unresolvedDepScopes = new Set<string>();
// #1871: package metadata from a no-lockfile preparation failure has neither an installed graph
// nor a reproducible resolved dependency surface. It remains visible but informational. This is
// narrower than `pluginsDisabled`: automatic config-load fallback and lockfile-backed install
// failure retain the established reduced-tier semantics and corpus conservation.
const unresolvedDependencySurfacePaths = new Set<string>();
// Config-file and type-only unlisted-import verdicts need the target's resolver/config context.
// In the plugins-disabled tier the references remain visible, but these paths are informational.
const unresolvedUnlistedImportPaths = new Set<string>();
// GitLab #2463: package.json paths whose scope declares a dependency that is not installed, so an unlisted binary there may be
// one of the declared packages' own.
const uninstalledDependencyPaths = new Set<string>();

// #544: one whole-repo jscpd pass — paths already come back relative to targetDir, so no
// per-workspace re-anchoring is needed. See the header for why duplication is measured whole-repo.
// GitLab #2316: the client's jscpd settings the run did not apply, named in M4-CONFIG-00.
let jscpdSettingsNotApplied: readonly string[] = [];
// GitLab #2395: a source-inventory gap above does not stop jscpd, so the figure it gives is still disclosed.
let jscpdMeasured = false;
try {
  const run = runJscpd(targetDir);
  jscpdMeasured = true;
  jscpdSettingsNotApplied = run.settingsNotApplied;
  jscpdReports.push(run);
} catch (err) {
  const reason = jscpdGapReason(err);
  jscpdGaps.push({ scope: "(whole repo)", kind: "jscpd-failure", key: reason, reason: rowText(reason) });
  console.error(`⚠ jscpd ${isTimeout(err) ? "timed out" : "failed"} on the whole repo — M4 coverage incomplete: ${reason}`);
  // The operator's own log keeps jscpd's raw error output (stderr, or the command line), as before; it never reaches the client.
  console.error(jscpdOperatorLine(err));
}

// A configured graph has one invocation, even when the requested subtree contains additional
// package declarations. Re-running a descendant with inferred entries would overwrite the root's
// entry/project/ignore semantics. Filter the graph's real output to the requested subtree instead.
const knipRuns: Array<{ dir: string; covered: string[]; stripPrefix?: string; graph?: KnipGraph }> = knipGraph
  ? [{
      dir: knipGraph.root, covered: scopes, graph: knipGraph,
      ...(knipGraph.root === targetDir ? {} : { stripPrefix: `${relative(knipGraph.root, targetDir).replaceAll("\\", "/")}/` }),
    }]
  : scopes.map((dir) => ({ dir, covered: [dir] }));
const deepestScopes = [...scopes].sort((left, right) => right.length - left.length);
// 457-R2-1: read every eligible source file before knip runs, so the files this process may not read are known to the
// framework-detection walk below and it leaves them out instead of throwing.
const observedProductSources = new Set<string>();
const prismaSchemas: string[] = [];
const sourceLanguageCounts = new Map<string, number>();
const narrowFiles = securityPathFiles(targetDir, "", observedProductSources, undefined, prismaSchemas, sourceLanguageCounts);
const schemaRead = readTextsInside(targetDir, prismaSchemas, PRISMA_SCHEMA_LIMIT);
const tenantKeys = prismaTenantKeys(schemaRead.texts);
const confirmedRoots = new Map<string, boolean>();
/**
 * GitLab #3535: the check before the run: every folder under `root` was read, none skipped, and none holds a link out of
 * `root` to a folder or to a file with a configuration's name (outwardKnipLinks). It does not count a file link of any
 * other name: the run itself judges each module it loads by its real path (judgeModuleLoads, src/scan/knip-settings.ts).
 */
function configurationConfirmed(root: string): boolean {
  let confirmed = confirmedRoots.get(root);
  if (confirmed === undefined) {
    let unread = false;
    const links = outwardKnipLinks(root, root, undefined, [], () => { unread = true; });
    confirmedRoots.set(root, confirmed = links.length === 0 && !unread);
  }
  return confirmed;
}
const targetGaps = new Map(sourceInventory.unresolvedConfigurations.map((gap) => [sourceGapIdentity(gap), gap]));
for (const run of knipRuns) {
  const label = rowScopes(run.covered.map(scopeLabel));
  // GitLab#4210: a count in one run's gaps is of that run alone, so the run's folder is part of which gap it is.
  const runFolder = relative(targetDir, run.dir);
  // Descendants project the already-built target inventory; rediscovering their ancestor would
  // rebuild every TypeScript project once per member. An ancestor Knip graph still needs its own
  // full-root inventory to describe graph exclusions outside the requested subtree.
  const runInventory = withinDirectory(run.dir, targetDir)
    ? productSourceInventoryForScope(targetDir, run.dir, sourceInventory)
    : productSourceInventoryForTarget(run.dir);
  // !367 367-S2-1: a run from a graph root above the target reads that repository's inventory; a gap elsewhere in it is
  // counted, not named, because its path and reason belong to folders outside the audit target.
  const { named, elsewhere } = gapsInTarget(runInventory, run.stripPrefix);
  for (const gap of named) {
    // A gap several runs are handed is one gap, said as the target's own inventory says it: a run writes paths from its own folder.
    const identity = sourceGapIdentity(gap);
    const [row] = sourceRowGaps([(!run.stripPrefix && identity && targetGaps.get(identity)) || gap]);
    for (const covered of run.covered) knipGaps.push({ ...row!, key: identity ?? `${runFolder}\0${row!.key}`, scope: scopeLabel(covered) });
  }
  if (elsewhere.length > 0) {
    const reason = `${elsewhere.length} source configuration(s) elsewhere in the repository knip runs from could not be resolved, so the dead-code result for this target may be incomplete`;
    for (const covered of run.covered) knipGaps.push({ scope: scopeLabel(covered), kind: "elsewhere", key: `${runFolder}\0${reason}`, reason: rowText(reason) });
  }
  const targetRelativePath = (path: string): string => {
    if (run.stripPrefix) {
      if (!path.startsWith(run.stripPrefix)) throw new Error(`Knip emitted a path outside ${run.stripPrefix}: ${path}`);
      return path.slice(run.stripPrefix.length);
    }
    return prefixed(relative(targetDir, run.dir), path);
  };
  // GitLab #2324, !367 367-R1-1: every read must stay inside the audit target. A run from an ancestor graph root reads
  // that repository's own configuration by design (its output is projected onto the target), so its root is the bound.
  const boundary = withinDirectory(run.dir, targetDir) ? targetDir : run.dir;
  try {
    // 367-R1-2: a configuration refused during graph discovery ends the run that owns the target, in either tier.
    if (run.graph?.refusal) throw new KnipConfigRefusal(run.graph.refusal);
    // GitLab #2352: a link out of the boundary is refused before knip starts, in every tier, whatever setting or default
    // would lead knip through it. Only a place inside the target is named, never where the link leads.
    const outwardLinks = outwardKnipLinks(run.dir, readRootFor(boundary), await knipGitIgnored(run.dir)).map((link) => join(run.dir, link))
      .map((link) => withinDirectory(link, targetDir) ? relative(targetDir, link) : undefined);
    if (outwardLinks.length > 0) throw new KnipConfigRefusal(outwardLinkRefusal(outwardLinks));
    const reducedRunReason = degradedKnipReason ?? unsandboxedReason
      ?? (knipSandbox.kind === "none" && !configurationConfirmed(readRootFor(boundary)) ? UNCONFIRMED_CONFIGURATION_REASON : undefined);
    const { report, entriesInferred, pluginsDisabled, reducedReason, populationChange, settingsNotApplied, unverifiedResults } = reducedRunReason
      ? runKnipDegraded(run.dir, reducedRunReason, runInventory, run.graph, boundary)
      : runKnip(run.dir, runInventory, run.graph, boundary);
    for (const name of settingsNotApplied) knipSettingsNotAppliedNames.add(name);
    // 396-R1-2, 396-R2-1, GitLab #2490: results dropped (naming no file in the project, outside it or on the audit machine, or past the search limit) make the scope incomplete, never a clean zero; the reason says which.
    if (unverifiedResults.namingNoFile + unverifiedResults.outsideProject + unverifiedResults.overSearchLimit > 0) {
      const reason = droppedKnipResultsReason(unverifiedResults);
      for (const covered of run.covered) knipGaps.push({ scope: scopeLabel(covered), kind: "dropped-result", key: `${runFolder}\0${reason}`, reason: rowText(reason) });
    }
    if (populationChange) {
      for (const covered of run.covered) knipGaps.push({ scope: scopeLabel(covered), kind: "population-change", key: `${runFolder}\0${populationChange}`, reason: rowText(populationChange) });
    }
    const ownedByRun = (path: string): boolean => {
      if (run.stripPrefix && !path.startsWith(run.stripPrefix)) return false;
      const targetPath = targetRelativePath(path).replaceAll("\\", "/");
      const owner = deepestScopes.find((scope) => scope !== targetDir
        && targetPath.startsWith(`${relative(targetDir, scope).replaceAll("\\", "/")}/`)) ?? targetDir;
      return run.covered.includes(owner);
    };
    report.files = report.files.filter(ownedByRun);
    report.issues = report.issues.filter((issue) => ownedByRun(issue.file));
    // 436-S1-1: the report is the configuration's to size, so each file its issues cite is read once however many issues
    // name it (the reader keys by device and inode and holds no more than KNIP_SEARCH_LIMIT characters), and each manifest
    // is judged once per run (`manifestAnswers`) within a fixed number of node_modules stats.
    const runTexts = createCitedFileReader(KNIP_SEARCH_LIMIT);
    const runText = (relPath: string): string | undefined =>
      runTexts.read(resolve(run.dir, relPath), KNIP_CITED_FILE_LIMIT, (path) => readFileInsideOrUndefined(boundary, path))?.text;
    if (pluginsDisabled) {
      for (const issue of report.issues) {
        // A source read failure leaves the narrow boundary unclassified.
        if (unlistedImportNeedsResolvedConfig(issue, runText(issue.file), workspacePackageNames)) {
          unresolvedUnlistedImportPaths.add(targetRelativePath(issue.file));
        }
      }
    }
    // 436-R1-2, 436-R2-1: knip cites a binary at the file that runs it (a workflow, a config) and judges it against the
    // knip workspace that owns that file and then its ancestor workspaces, so "declared but not installed" is decided
    // there, not by the nearest package.json. A run whose workspace set is not known (an executable configuration may
    // add members) is judged on the run folder alone: knip always treats it as a workspace and an ancestor of every file.
    if (report.issues.some((issue) => issue.binaries?.length)) {
      const install = createInstallCheck({
        runDir: run.dir,
        workspaceDirs: run.graph ? ("unresolved" in run.graph.config ? [] : run.graph.members) : discoverTargets(run.dir).apps.map((app) => app.path),
        readManifest: (path) => runTexts.read(path, KNIP_CITED_FILE_LIMIT, (loaded) => readFileInsideOrUndefined(boundary, loaded)),
        statLimit: KNIP_INSTALL_STAT_LIMIT,
      });
      for (const issue of report.issues) {
        if (issue.binaries?.length && install.declaresUninstalled(issue.file)) uninstalledDependencyPaths.add(targetRelativePath(issue.file));
      }
    }
    // #810: a scope that only ran after the degraded retry is disclosed as a reduced-mode partial
    // (M5-98). Its file findings are already review-tier via entriesInferred below. The #580
    // entry-uncertain heuristic is skipped for it — its high unused ratio is the EXPECTED cost of a
    // plugins-disabled run, already explained by M5-98, not a separate mis-resolution signal.
    if (pluginsDisabled) {
      const why = reducedReason ?? "knip could not load the target's config";
      for (const covered of run.covered) knipReducedScopes.push({ scope: scopeLabel(covered), kind: "reduced-mode", key: why, reason: rowText(why) });
      console.error(oneLogLine(
        degradedKnipReason
          ? `⚠ dependency preparation was incomplete for ${label} — ran knip directly with target configs/plugins disabled; M5 file findings for it are source-only review tier (#1871, see M5-98)`
          : reducedReason?.startsWith(UNCONFIRMED_CONFIGURATION_REASON)
          ? `⚠ not every configuration file of ${label} was confirmed to lie inside the project — ran it with target configs/plugins disabled; M5 file findings for it are source-only review tier (GitLab #3535, see M5-98)`
          : unsandboxedReason
          ? `⚠ no sandbox for knip on this host — ran ${label} with target configs/plugins disabled; M5 file findings for it are source-only review tier (GitLab #2349, see M5-98)`
          : `⚠ knip could not load ${label}'s config (likely no node_modules) — re-ran with plugins disabled; M5 file findings for it are review-tier (#810, see M5-98)`,
      ));
    } else {
      // #580: computed BEFORE re-anchoring report.files below — knipEntryUncertainReason's ratio
      // only cares about the count. A root-config run spans its whole repo; direct member output
      // is selected first and uses the member's product population for that denominator.
      const observedDir = run.stripPrefix ? targetDir : run.dir;
      const observedInventory = run.stripPrefix ? sourceInventory : runInventory;
      const uncertainReason = knipEntryUncertainReason(report, countSourceFiles(observedDir, "", observedInventory), hasViteEntryMarkers(observedDir), isViteResolvable(observedDir));
      if (uncertainReason) for (const covered of run.covered) knipUncertainScopes.push({ scope: scopeLabel(covered), kind: "uncertain-entry", key: `${runFolder}\0${uncertainReason}`, reason: rowText(uncertainReason) });
    }
    report.files = report.files.map(targetRelativePath);
    for (const issue of report.issues) issue.file = targetRelativePath(issue.file);
    if (pluginsDisabled && degradedKnipUnresolvedDependencySurface) {
      for (const issue of report.issues) unresolvedDependencySurfacePaths.add(issue.file);
    }
    // #696: record the (now target-relative) files whose entries Harvey inferred, so their file
    // findings are review-tier after mergeKnipReports flattens per-scope reports into one.
    if (entriesInferred) {
      for (const f of report.files) inferredEntryFiles.add(f);
      for (const issue of report.issues) unresolvedDepScopes.add(issue.file);
    }
    knipReports.push(report);
  } catch (err) {
    // GitLab #2324: a refusal is Harvey's own bounded sentence about the client's configuration, kept whole. It quotes
    // only relative text, and is still rendered for the client frame, which withholds it whole if it holds one of the
    // operator's own folders (!367 367-S1-2).
    // 457-R1-2: a Harvey-side error keeps its text (knipFailureReason) but is rendered for the client frame too, so the
    // operator's own folders in it are not printed.
    const detail = renderClientText([err instanceof KnipConfigRefusal ? err.message : knipFailureReason(err)], reportFrame(targetDir));
    if (!(err instanceof KnipConfigRefusal)) console.error(knipOperatorLine(label, err));
    const reason = degradedKnipReason ? `${degradedKnipReason}; source-only Knip failed: ${detail}` : detail;
    // GitLab#3179: a run from a folder with no package.json had no manifest to read; on a tree with no JavaScript or
    // TypeScript either it had nothing at all, and M5-00 says so as a method note instead of this failure.
    const manifestless = !existsSync(join(run.dir, "package.json"));
    for (const covered of run.covered) {
      const gap = { scope: scopeLabel(covered), kind: "knip-failure", key: reason, reason: rowText(reason) };
      knipGaps.push(gap);
      if (manifestless) manifestlessKnipFailures.add(gap);
    }
    console.error(oneLogLine(`⚠ knip ${isTimeout(err) ? "timed out" : "failed"} on ${label} — M5 dead-code coverage skipped for this scope: ${rowText(reason)}`));
  }
}

for (const run of knipRuns) {
  if (!run.graph) continue;
  for (const scope of run.covered) {
    // The reduced retry executes Harvey's known inferred config, not the unresolved original.
    if (knipReducedScopes.some((reduced) => reduced.scope === scopeLabel(scope))) continue;
    const reason = rootGraphExclusion(run.graph, scope);
    if (reason) knipGaps.push({ scope: scopeLabel(scope), kind: "graph-exclusion", key: reason, reason: rowText(reason) });
  }
}

const jscpdReport = mergeJscpdReports(jscpdReports);

// #360/#399: the Type-3 near-miss layer jscpd structurally cannot provide — diverged copies of
// security checks. Scoped to securityPathFiles's admitted subset (touchesSecurityPath OR
// touchesTenantSupabasePath). Its walk runs before the knip loop above (457-R2-1).
const divergedFindings = divergedCloneFindings(narrowFiles, { exactClones: jscpdReport.duplicates, tenantKeys });

// #809: opt-in whole-codebase extension. Runs over the COMPLEMENT of narrowFiles — every other
// eligible source file — so a security-path family is never reported twice (once High under
// M4_DIVERGED_TAXONOMY above, once Medium under M4_DIVERGED_WIDE_TAXONOMY here).
let wholeRepoDivergedFindings: Finding[] = [];
if (wholeRepoDiverged) {
  const narrowPaths = new Set(narrowFiles.map((f) => f.path));
  const wideFiles = allSourceFiles(targetDir).filter((f) => !narrowPaths.has(f.path));
  wholeRepoDivergedFindings = wholeRepoDivergedCloneFindings(wideFiles, { exactClones: jscpdReport.duplicates, tenantKeys });
}

// #1080: disclose the security-path-only scope of the pass above when nothing wider ran — suppressed
// once --whole-repo-diverged covers the remainder itself (nothing was skipped in that case).
const eligibleFileCount = observedProductSources.size;
const memberScopes = scopes.filter((scope) => scope !== targetDir)
  .sort((left, right) => right.length - left.length);
const excludedWorkspaceDirs = [...excludedWorkspaceReasons.keys()].sort((left, right) => right.length - left.length);
const sourcePathsByScope = new Map<string, string[]>(scopes.map((scope) => [scopeLabel(scope), []]));
for (const path of observedProductSources) {
  const member = memberScopes.find((scope) => path.startsWith(`${relative(targetDir, scope).replaceAll("\\", "/")}/`));
  const excluded = excludedWorkspaceDirs.find((dir) => path.startsWith(`${dir}/`));
  const label = member ? scopeLabel(member) : excluded ?? "(repo root)";
  const paths = sourcePathsByScope.get(label);
  if (paths) paths.push(path);
  else sourcePathsByScope.set(label, [path]);
  // Knip skips a file it may not read, so its scope is not complete for the population this receipt counts.
  if (unreadablePaths.has(path)) knipGaps.push({ scope: label, kind: "unreadable-file", key: path, reason: `${rowText(printedPath(path), ROW_NAME_CHARS)}: the audit could not read this file, so Knip did not see its imports; every dead-code row of the scopes that knip run covered is shown at review tier and says so, and rows naming this file were left out` });
}
for (const [dir, reason] of excludedWorkspaceReasons) {
  const paths = sourcePathsByScope.get(dir) ?? [];
  const sentence = `${paths.length} product source file(s) were not assessed by Knip: ${reason}`;
  if (paths.length > 0) knipGaps.push({ scope: dir, kind: "excluded-workspace", key: `${dir}\0${sentence}`, reason: rowText(sentence) });
}
const unexaminedRootPaths = scopes.includes(targetDir) ? [] : sourcePathsByScope.get("(repo root)") ?? [];
if (unexaminedRootPaths.length > 0) {
  const sentence = `${unexaminedRootPaths.length} root or undeclared product source file(s) were not assessed by Knip: this target has member-scoped runs and no root Knip workspace configuration; rerun after adding a root workspace config or a root-only Knip scope.`;
  knipGaps.push({ scope: "(repo root)", kind: "unexamined-root", key: sentence, reason: rowText(sentence) });
}
const knipReceiptLabels = [...new Set([...scopes.map(scopeLabel), ...knipGaps.map((gap) => gap.scope)])].sort();
const zeroSourceDisposition = eligibleFileCount === 0 ? {
  status: "not-assessed" as const,
  reason: [
    "quality-scan read no eligible JavaScript/TypeScript product sources; its source passes were not assessed.",
    ...sourceGapEntries(sourceInventory.unresolvedConfigurations),
  ].join(" "),
  provenance: "MEASURED: quality-scan completed its in-process product-source walk with 0 admitted files after applying the target source inventory.",
  falsifier: "Rerun quality-scan --scope-out after adding an admitted product source or repairing the disclosed source boundary; a nonempty observed path digest invalidates this zero-source disposition.",
} : undefined;
const knipIncompleteScopeLabels = [...new Set(knipGaps.map((gap) => gap.scope))].sort();
const knipReducedScopeLabels = [...new Set(knipReducedScopes.map((scope) => scope.scope))].sort();
const knipCompletedScopeLabels = knipReceiptLabels.filter((scope) => !knipIncompleteScopeLabels.includes(scope));
const knipPopulations = knipReceiptLabels.map((scope) => {
  const paths = sourcePathsByScope.get(scope) ?? [];
  const gaps = knipGaps.filter((gap) => gap.scope === scope);
  const status = gaps.length > 0 ? "incomplete" as const
    : knipReducedScopeLabels.includes(scope) ? "reduced" as const : "completed" as const;
  const scopeDir = scope === "(repo root)" ? targetDir : join(targetDir, scope);
  const configuration = (scope === "(repo root)" && unexaminedRootPaths.length > 0) || excludedWorkspaceReasons.has(scope)
    ? "none" as const
    : knipReducedScopeLabels.includes(scope) ? "harvey-inferred" as const
    : knipGraph
    ? "root-workspace-config" as const
    : scopeKnipConfig(scopeDir) ? "local-config" as const : "harvey-inferred" as const;
  return {
    scope, productSources: paths.length, pathsDigest: digestObservedPaths(paths), status, configuration,
    ...(gaps.length > 0 ? { reason: gapEntries(gaps.map((gap) => ({ ...gap, scope: undefined }))).join("; ") } : {}),
  };
});
const divergedScopeDisclosure = wholeRepoDiverged || eligibleFileCount === 0
  ? undefined
  : divergedScopeFinding(narrowFiles.length, eligibleFileCount);
// GitLab#3179: what jscpd compared, per format, from its own report. The near-miss pass above reads JavaScript and TypeScript
// only, which M4-LANG-00 says with these counts when jscpd compared files in other languages.
const comparedByFormat = comparedFilesByFormat(jscpdReport);
const nearMissLanguageDisclosure = comparedByFormat ? divergedLanguageScopeFinding(eligibleFileCount, comparedByFormat) : undefined;

const knipReport = knipReports.length ? mergeKnipReports(knipReports) : undefined;

// 457-R3-1, 457-R4-1: knip never saw the imports of a source file this process may not read, so any row drawn from the
// scopes that knip run covered may be wrong (a file, export or dependency only that file uses looks unused). Each such row
// is shown at review tier with a sentence of its own (knipToFindings). The reach is the knip run: one run over a monorepo
// graph covers every scope in it, so a use can cross workspaces (MEASURED 2026-12-05, a relative import from apps/a into
// packages/b: a Confirmed "Unused file" in packages/b while the file was unreadable, none while it was readable); runs per
// scope see no other scope's files whether or not they can be read, so only that scope is affected. A row naming the
// unreadable file itself is left out: the knip gap says its own results were not assessed, and the dropped row is not a
// produced finding, so the conservation equation has nothing to balance for it.
const unreadableSourceFiles = new Set([...unreadablePaths].filter((path) => observedProductSources.has(path)));
const unreadableScopeFiles = new Map<string, string[]>();
if (knipReport && unreadableSourceFiles.size > 0) {
  const scopeOf = (file: string): string | undefined => deepestScopes.find((scope) => scope === targetDir || file.startsWith(`${relative(targetDir, scope).replaceAll("\\", "/")}/`));
  const runOf = (file: string): (typeof knipRuns)[number] | undefined => {
    const scope = scopeOf(file);
    return scope === undefined ? undefined : knipRuns.find((run) => run.covered.includes(scope));
  };
  knipReport.files = knipReport.files.filter((file) => !unreadableSourceFiles.has(file));
  knipReport.issues = knipReport.issues.filter((issue) => !unreadableSourceFiles.has(issue.file));
  const unreadableByRun = new Map<(typeof knipRuns)[number], string[]>();
  for (const file of [...unreadableSourceFiles].sort()) {
    const run = runOf(file);
    if (run) unreadableByRun.set(run, [...(unreadableByRun.get(run) ?? []), file]);
  }
  for (const path of [...knipReport.files, ...knipReport.issues.map((issue) => issue.file)]) {
    const run = runOf(path);
    const held = run ? unreadableByRun.get(run) : undefined;
    if (held) unreadableScopeFiles.set(path, held);
  }
}

const fileLineCounts: Record<string, number> = {};
if (knipReport) {
  for (const file of knipReport.files) {
    const n = lineCount(targetDir, file);
    if (n !== undefined) fileLineCounts[file] = n;
  }
}

// The files that place or word a row, read so a lineless catalog entry can be told from one of a catalog-less YAML
// (catalogHome in src/quality-scan.ts), and so a devDependency also listed in dependencies is told from an unused one
// (GitLab #2480): the YAML files knip cited for a catalog entry, the package.json beside each, and each package.json
// that cites a devDependency. Read once per file (keyed by device and inode, so a link or a name that differs only in
// case or Unicode form is the same file); no more than KNIP_SEARCH_LIMIT characters are held in all (a file past that
// gets no text, and its row says so or names no manager).
const citedFileText = new Map<string, { identity: string; text: string }>();
if (knipReport) {
  const cited = createCitedFileReader(KNIP_SEARCH_LIMIT);
  const keep = (key: string): void => {
    if (citedFileText.has(key)) return;
    const file = cited.read(resolve(targetDir, key), KNIP_CITED_FILE_LIMIT, () => readCitedTextInside(targetDir, key, KNIP_CITED_FILE_LIMIT));
    if (file?.text !== undefined) citedFileText.set(key, { identity: file.identity, text: file.text });
  };
  for (const issue of knipReport.issues) {
    if (issue.devDependencies?.length) keep(catalogFileKey(issue.file));
    if (!issue.catalog?.length || !isCatalogYamlFile(issue.file)) continue;
    const key = catalogFileKey(issue.file);
    keep(key);
    keep(catalogFileKey(posix.join(posix.dirname(key), "package.json")));
  }
}

// #1080: file counts the ignore globs excluded, disclosed as M4-SCOPE-00 (see jscpdIgnoreScopeFinding's
// header for why this is its own walk rather than reusing countSourceFiles/securityPathFiles).
const jscpdGlobMatches = tallyJscpdIgnoredFiles(targetDir);
const jscpdScopeDisclosure = jscpdIgnoreScopeFinding(jscpdGlobMatches);
// GitLab #2395: the ignore rules above the target, which M4 does not apply, are disclosed in the same row: the files inside
// the named checkout when there is one, else (operator ruling 2026-11-30) a sentence that looks at nothing above the target,
// unless the target is itself a repository root, where jscpd's own walk used to stop.
const ignoreFilesAbove: readonly string[] | "unchecked" = !jscpdMeasured ? []
  : checkoutRoot !== undefined ? ignoreFilesAboveTarget(targetDir, checkoutRoot)
  : existsSync(join(targetDir, ".git")) ? [] : "unchecked";
const jscpdSettingsDisclosure = jscpdSettingsFinding(jscpdSettingsNotApplied, ignoreFilesAbove);
const knipSettingsDisclosure = knipSettingsFinding([...knipSettingsNotAppliedNames].sort());

// GitLab #2400: each quoted clone is judged on what its two files show around the copy, read inside the target only.
// 457-S5-1: the previews fail closed on every folder this scan's own walks failed to list, the ones M4-UNREAD-00 names.
const previewReport = withUnlistableFolders(jscpdReport, [...unreadablePaths].filter((path) => path.endsWith("/")));
const findings: Finding[] = [
  ...jscpdToFindings(previewReport, cloneSourceIn(targetDir)),
  ...divergedFindings,
  ...wholeRepoDivergedFindings,
  ...(divergedScopeDisclosure ? [divergedScopeDisclosure] : []),
  ...(nearMissLanguageDisclosure ? [nearMissLanguageDisclosure] : []),
  ...tenantKeySchemaFinding(schemaRead.skipped),
  ...checkUnreadablePaths([...unreadablePaths], "M4-UNREAD-00", {
    evidenceLead: "quality-scan reads the target in place. These folders could not be listed or these files read (access was refused, or a path is longer than the system allows), so its source passes (M4 duplication, M5 dead code) did not read the files beneath them or the files named:",
    impact: "No product source beneath these folders, nor in these files, was compared for duplication or checked for dead code, so an absence of M4 or M5 findings in them is not assessed, not clean. quality-scan read every other folder it could list.",
  }),
  ...[specialFileRow([...specialPaths], "M4-SPECIAL-00", "quality-scan's own source passes (M4 duplication, M5 dead code)", held)].filter((row) => row !== undefined),
  ...(jscpdScopeDisclosure ? [jscpdScopeDisclosure] : []),
  ...(jscpdSettingsDisclosure ? [jscpdSettingsDisclosure] : []),
  ...(knipReport
    ? knipToFindings(
        knipReport,
        fileLineCounts,
        inferredEntryFiles,
        unresolvedDepScopes,
        unresolvedDependencySurfacePaths,
        unresolvedUnlistedImportPaths,
        citedFileText,
        uninstalledDependencyPaths,
        unreadableScopeFiles,
      )
    : []),
  ...(knipSettingsDisclosure ? [knipSettingsDisclosure] : []),
  // A run that examined no product source is not assessed (M5-00), so there is no result to qualify.
  ...(knipReport && !zeroSourceDisposition ? [knipReachFinding(knipRanClientConfiguration, outwardReferenceSentence(outwardReferences), knipSandbox.kind === "seatbelt" && checkoutRoot === undefined && !existsSync(join(targetDir, ".git")))] : []),
];
// #505: a gap disclosure coexists with real findings from the scopes that DID complete — unlike
// the old whole-repo-or-nothing shape, a monorepo run can be a genuine partial (2 of 3 workspaces
// scanned clean, 1 timed out).
// GitLab#3179 (operator ruling 2026-12-19): a tree with no JavaScript or TypeScript file at all (generated or excluded ones
// included), every folder of it listed and every source configuration resolved, gives knip nothing to read; M5-00 is then a
// method note naming the languages it does hold. A knip failure from a folder with no package.json is part of that; any
// other knip gap still makes M5-00 core-not-run.
const noJavaScriptSource = eligibleFileCount === 0 && !sourceLanguageCounts.has("javascript/typescript") && javaScriptFilesInTree === 0
  && unreadablePaths.size === 0 && sourceInventory.unresolvedConfigurations.length === 0;
const reportedKnipGaps = noJavaScriptSource ? knipGaps.filter((gap) => !manifestlessKnipFailures.has(gap)) : knipGaps;
if (reportedKnipGaps.length) findings.push(knipUnavailableFinding(gapEntries(reportedKnipGaps).join("; ")));
else if (noJavaScriptSource) findings.push(knipNoJavaScriptSourceFinding(Object.fromEntries(sourceLanguageCounts)));
else if (zeroSourceDisposition) findings.push(knipUnavailableFinding(zeroSourceDisposition.reason));
// GitLab#3179: M4-99 says the duplication engine did not complete (jscpdGaps: it failed, timed out, was refused, wrote no
// report despite comparable files, or a source configuration was left unresolved) or that it completed and compared no
// file. The JavaScript/TypeScript count above decides neither: jscpd compares every format it supports.
if (jscpdGaps.length) findings.push(jscpdUnavailableFinding(gapEntries(jscpdGaps).join("; ")));
else if (jscpdReport.statistics.total.lines === 0) findings.push(jscpdComparedNothingFinding());
// GitLab#3199: a report that names its formats and holds no programming language is manifests, configuration, data, markup or prose alone.
const comparedNoCode = comparedByFormat !== undefined && jscpdReport.statistics.total.lines > 0 && !jscpdGaps.length && !comparedProgrammingLanguage(comparedByFormat);
if (comparedNoCode) findings.push(jscpdComparedNoCodeFinding(comparedByFormat, jscpdReport.duplicates.length));
// #580: a completed-without-error knip run that still looks untrustworthy — disclosed separately
// from knipGaps (which is "didn't complete at all") so the two failure shapes stay distinguishable
// in the report.
if (knipUncertainScopes.length) findings.push(knipEntryUncertainFinding(gapEntries(knipUncertainScopes).join("; ")));
// #810: scopes that produced findings only via the degraded (no-target-deps) retry — a visible
// reduced-mode partial, distinct from "didn't complete" (M5-00) and "completed but uncertain" (M5-99).
if (knipReducedScopes.length) findings.push(knipReducedTierFinding(gapEntries(knipReducedScopes).join("; ")));

const dup = duplicationSummary(jscpdReport);
console.error(
  `M4 duplication: ${dup.percentage}% (${dup.duplicatedLines}/${dup.totalLines} lines) — ${jscpdReport.duplicates.length} clone cluster(s), ${dup.subThresholdCloneCount} sub-threshold small clone(s) disclosed in M4-00 (#365), ${dup.selfFileCloneCount} sub-threshold self-file clone(s) disclosed in M4-SELF-00 (#1080/#1095), ${divergedFindings.filter((f) => f.taxonomy !== "M4 — Duplication").length} diverged security-path clone famil(ies) (#360, review tier), ${divergedFindings.filter((f) => f.taxonomy === "M4 — Duplication").length} data-only duplicate famil(ies) (#1804)` +
    (jscpdGaps.length ? `, whole-repo scan incomplete (#544, see M4-99)` : "") +
    (comparedNoCode ? `, ${NO_CODE_COMPARED_MARKER} (see M4-99)` : "") +
    (jscpdScopeDisclosure ? `, ${jscpdGlobMatches.reduce((sum, m) => sum + m.count, 0)} file(s) excluded by ignore globs disclosed in M4-SCOPE-00 (#1080)` : "") +
    (jscpdSettingsNotApplied.length ? `, ${jscpdSettingsNotApplied.length} jscpd setting(s) not applied disclosed in M4-CONFIG-00 (GitLab #2316)` : "") +
    (ignoreFilesAbove === "unchecked" ? `, ignore rules above the target not applied (none looked for), disclosed in M4-CONFIG-00 (GitLab #2395)` : ignoreFilesAbove.length ? `, ${ignoreFilesAbove.length} ignore file(s) above the target not applied, disclosed in M4-CONFIG-00 (GitLab #2395)` : "") +
    (divergedScopeDisclosure ? `, diverged-clone pass covered ${narrowFiles.length}/${eligibleFileCount} eligible files (#1080, see M4-97)` : "") +
    (wholeRepoDiverged ? `, ${wholeRepoDivergedFindings.filter((f) => f.id !== "M4-98" && f.taxonomy !== "M4 — Duplication").length} diverged clone(s) outside the security path (#809, review tier)` : ""),
);
if (knipReport) {
  console.error(
    `M5 dead code across ${scopes.length} scope(s): ${knipReport.files.length} unused file(s), ${knipReport.issues.filter((i) => (i.exports?.length ?? 0) + (i.types?.length ?? 0) > 0).length} file(s) with unused exports, ` +
      `${knipReport.issues.reduce((sum, i) => sum + (i.dependencies?.length ?? 0) + (i.devDependencies?.length ?? 0), 0)} unused dependenc(ies) (#1050)` +
      (knipIncompleteScopeLabels.length ? `, ${knipIncompleteScopeLabels.length}/${scopes.length} scope(s) incomplete (#505, see M5-00)` : "") +
      (knipReducedScopeLabels.length ? `, ${knipReducedScopeLabels.length}/${scopes.length} scope(s) ran in reduced no-deps mode (#810, see M5-98)` : "") +
      (knipUncertainScopes.length ? `, ${knipUncertainScopes.length}/${scopes.length} scope(s) flagged as uncertain (#580, see M5-99)` : "") +
      (knipSettingsDisclosure ? `, ${knipSettingsNotAppliedNames.size} knip setting(s) not applied disclosed in M5-CONFIG-00 (GitLab #2324)` : ""),
  );
} else {
  console.error(noJavaScriptSource
    ? "M5 dead code: the target holds no JavaScript or TypeScript source for knip to read (GitLab#3179, see M5-00)"
    : "M5 dead code: skipped (knip failed on every scope — see warnings above)");
}

// #1109: M4's and M5's units of examination, which the audit runners read from this file (src/audit-runners.ts).
// GitLab#3595: M5's unit is a scope knip completed over product source. `knipReported` says knip returned a report, so
// the runner keeps its rows when no scope counts.
if (countsOutPath) writeFileSync(countsOutPath, JSON.stringify({ linesCompared: dup.totalLines, noCodeCompared: comparedNoCode, knipScopes: eligibleFileCount === 0 ? 0 : knipCompletedScopeLabels.length, knipReported: knipReport !== undefined }) + "\n");

const json = JSON.stringify(findings, null, 2);
if (outPath) {
  writeFileSync(outPath, json + "\n");
  console.error(`wrote ${findings.length} findings to ${outPath}`);
} else {
  console.log(json);
}
writeCorpusScannerScope(scopeOutPath, "quality-scan", {
  unitsExamined: eligibleFileCount,
  description: `${eligibleFileCount} product source file(s) read by quality-scan's in-process source passes`,
  observation: {
    scanner: "quality-scan",
    productSources: { count: eligibleFileCount, pathsDigest: digestObservedPaths([...observedProductSources]) },
    jscpd: { status: jscpdGaps.length > 0 ? "incomplete" : "completed", comparedLines: dup.totalLines },
    knip: {
      discovered: knipReceiptLabels,
      completed: knipCompletedScopeLabels,
      reduced: knipReducedScopeLabels.filter((scope) => !knipIncompleteScopeLabels.includes(scope)),
      incomplete: knipIncompleteScopeLabels,
      populations: knipPopulations,
    },
    divergedClones: {
      securityPathSources: narrowFiles.length,
      wholeRepoEnabled: wholeRepoDiverged,
      complementSources: wholeRepoDiverged ? Math.max(0, eligibleFileCount - narrowFiles.length) : 0,
    },
    ...(zeroSourceDisposition ? { zeroSourceDisposition } : {}),
  },
});
